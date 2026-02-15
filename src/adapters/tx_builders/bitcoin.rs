use async_trait::async_trait;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::blockdata::script::Builder as ScriptBuilder;
use bitcoin::script::PushBytesBuf;
use bitcoin::hashes::Hash;
use bitcoin::key::CompressedPublicKey;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::{
    absolute, transaction, Address, Amount, EcdsaSighashType, Network, NetworkKind, OutPoint,
    ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};
use serde::Deserialize;
use std::str::FromStr;

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Bitcoin address type for determining signing strategy.
#[derive(Debug, Clone, Copy)]
pub enum UtxoAddressType {
    P2PKH,        // Legacy (starts with 1)
    P2WPKH,       // Native SegWit (starts with bc1q)
    P2TR,         // Taproot (starts with bc1p)
}

impl UtxoAddressType {
    pub fn purpose(&self) -> u32 {
        match self {
            UtxoAddressType::P2PKH => 44,
            UtxoAddressType::P2WPKH => 84,
            UtxoAddressType::P2TR => 86,
        }
    }

    /// Estimated virtual bytes per input for fee calculation.
    pub fn input_vbytes(&self) -> u64 {
        match self {
            UtxoAddressType::P2PKH => 148,
            UtxoAddressType::P2WPKH => 68,
            UtxoAddressType::P2TR => 58,
        }
    }
}

/// UTXO from the Blockstream/Mempool API.
#[derive(Deserialize, Debug, Clone)]
pub struct Utxo {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
}

/// Bitcoin sweep provider for a specific address type.
pub struct BitcoinSweepProvider {
    chain_name: String,
    chain_symbol: String,
    coin_type: u32,
    address_type: UtxoAddressType,
    base_url: String,
    client: RateLimitedClient,
}

impl BitcoinSweepProvider {
    pub fn new(
        chain_name: &str,
        chain_symbol: &str,
        coin_type: u32,
        address_type: UtxoAddressType,
        base_url: &str,
        rate_limit: u32,
    ) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            coin_type,
            address_type,
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    async fn fetch_utxos(&self, address: &str) -> Result<Vec<Utxo>, DomainError> {
        let url = format!("{}/address/{}/utxo", self.base_url, address);
        self.client.get_json::<Vec<Utxo>>(&url).await.map_err(|e| {
            DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("UTXO fetch failed: {}", e),
            }
        })
    }

    async fn get_fee_rate(&self) -> Result<f64, DomainError> {
        let url = format!("{}/fee-estimates", self.base_url);
        let estimates: std::collections::HashMap<String, f64> =
            self.client.get_json(&url).await.map_err(|e| {
                DomainError::ProviderError {
                    chain: self.chain_name.clone(),
                    message: format!("Fee estimate failed: {}", e),
                }
            })?;

        // Target ~6 blocks (~1 hour for Bitcoin), fall back to higher targets
        for target in &["6", "10", "25", "144"] {
            if let Some(&rate) = estimates.get(*target) {
                return Ok(rate);
            }
        }

        // Default fallback
        Ok(10.0) // 10 sat/vB
    }

    fn derive_key(&self, seed: &[u8], account: u32, index: u32) -> Result<Xpriv, DomainError> {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Main, seed)
            .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(self.address_type.purpose())
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(self.coin_type)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(account)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(0) // change=0 (receive)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(index)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ]);

        master
            .derive_priv(&secp, &path)
            .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))
    }
}

#[async_trait]
impl FeeEstimator for BitcoinSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        let utxos = self.fetch_utxos(from).await?;
        let fee_rate = self.get_fee_rate().await?;

        if utxos.is_empty() {
            return Err(DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: "No UTXOs found".to_string(),
            });
        }

        // Estimate tx size: overhead + inputs + 1 output
        let overhead_vbytes: u64 = 11; // version(4) + locktime(4) + input count(1) + output count(1) + segwit marker(0.5)
        let input_vbytes = self.address_type.input_vbytes() * utxos.len() as u64;
        let output_vbytes: u64 = 34; // P2WPKH output size
        let total_vbytes = overhead_vbytes + input_vbytes + output_vbytes;

        let fee_sats = (total_vbytes as f64 * fee_rate).ceil() as u64;

        Ok(FeeEstimate {
            fee: fee_sats.to_string(),
            symbol: self.chain_symbol.clone(),
            gas_price: Some(format!("{:.1} sat/vB", fee_rate)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for BitcoinSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        let secp = Secp256k1::new();
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::TransactionError {
                chain: self.chain_name.clone(),
                message: "No UTXOs to spend".to_string(),
            });
        }

        let send_amount = amount.parse::<u64>().map_err(|e| DomainError::TransactionError {
            chain: self.chain_name.clone(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Parse destination address
        let dest_address = Address::from_str(to)
            .map_err(|e| DomainError::TransactionError {
                chain: self.chain_name.clone(),
                message: format!("Invalid destination address: {}", e),
            })?
            .assume_checked();

        // Derive the signing key
        let derived = self.derive_key(seed, account_index, address_index)?;
        let privkey = bitcoin::PrivateKey::new(derived.private_key, Network::Bitcoin);
        let compressed_pk = CompressedPublicKey::from_private_key(&secp, &privkey)
            .map_err(|e| DomainError::TransactionError {
                chain: self.chain_name.clone(),
                message: format!("Public key derivation failed: {}", e),
            })?;

        // Build unsigned transaction
        let inputs: Vec<TxIn> = utxos
            .iter()
            .map(|utxo| {
                let txid = Txid::from_str(&utxo.txid).expect("valid txid");
                TxIn {
                    previous_output: OutPoint::new(txid, utxo.vout),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::default(),
                }
            })
            .collect();

        let output = TxOut {
            value: Amount::from_sat(send_amount),
            script_pubkey: dest_address.script_pubkey(),
        };

        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs,
            output: vec![output],
        };

        // Build prevout info for signing
        let prevouts: Vec<TxOut> = utxos
            .iter()
            .map(|utxo| {
                let script_pubkey = match self.address_type {
                    UtxoAddressType::P2PKH => {
                        // P2PKH: OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG
                        ScriptBuf::new_p2pkh(
                            &bitcoin::PubkeyHash::from_raw_hash(
                                bitcoin::hashes::hash160::Hash::hash(
                                    &compressed_pk.to_bytes(),
                                ),
                            ),
                        )
                    }
                    UtxoAddressType::P2WPKH => {
                        ScriptBuf::new_p2wpkh(
                            &bitcoin::WPubkeyHash::from_raw_hash(
                                bitcoin::hashes::hash160::Hash::hash(
                                    &compressed_pk.to_bytes(),
                                ),
                            ),
                        )
                    }
                    UtxoAddressType::P2TR => {
                        let pubkey = privkey.public_key(&secp);
                        let (xonly, _parity) = pubkey.inner.x_only_public_key();
                        ScriptBuf::new_p2tr(&secp, xonly, None)
                    }
                };
                TxOut {
                    value: Amount::from_sat(utxo.value),
                    script_pubkey,
                }
            })
            .collect();

        // Sign each input
        match self.address_type {
            UtxoAddressType::P2PKH => {
                sign_p2pkh_inputs(&mut tx, &prevouts, &privkey, &secp)?;
            }
            UtxoAddressType::P2WPKH => {
                sign_p2wpkh_inputs(&mut tx, &prevouts, &compressed_pk, &privkey, &secp)?;
            }
            UtxoAddressType::P2TR => {
                sign_p2tr_inputs(&mut tx, &prevouts, &privkey, &secp)?;
            }
        }

        // Serialize
        let raw_tx = bitcoin::consensus::encode::serialize_hex(&tx);

        Ok(SignedTransaction {
            chain: self.chain_name.clone(),
            raw_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for BitcoinSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/tx", self.base_url);

        // Blockstream API expects raw hex as plain text body
        self.client.limiter_wait().await;
        let resp = reqwest::Client::new()
            .post(&url)
            .body(tx.raw_tx.clone())
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Broadcast failed: {}", e),
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        if status.is_success() {
            Ok(BroadcastResult {
                chain: self.chain_name.clone(),
                tx_hash: body.trim().to_string(),
                success: true,
                message: None,
            })
        } else {
            Ok(BroadcastResult {
                chain: self.chain_name.clone(),
                tx_hash: String::new(),
                success: false,
                message: Some(body),
            })
        }
    }
}

/// Sign P2PKH inputs with legacy sighash.
fn sign_p2pkh_inputs(
    tx: &mut Transaction,
    prevouts: &[TxOut],
    privkey: &bitcoin::PrivateKey,
    secp: &Secp256k1<bitcoin::secp256k1::All>,
) -> Result<(), DomainError> {
    for (i, prevout) in prevouts.iter().enumerate().take(tx.input.len()) {
        let cache = SighashCache::new(&*tx);
        let sighash = cache
            .legacy_signature_hash(i, &prevout.script_pubkey, EcdsaSighashType::All as u32)
            .map_err(|e| DomainError::TransactionError {
                chain: "Bitcoin".to_string(),
                message: format!("P2PKH sighash failed: {}", e),
            })?;

        let msg = Message::from_digest(sighash.to_byte_array());
        let sig = secp.sign_ecdsa(&msg, &privkey.inner);

        // Build scriptSig: <sig + sighash_type> <pubkey>
        let mut sig_bytes = sig.serialize_der().to_vec();
        sig_bytes.push(EcdsaSighashType::All as u8);

        let pubkey = privkey.public_key(secp);
        let sig_push = PushBytesBuf::try_from(sig_bytes).map_err(|e| DomainError::TransactionError {
            chain: "Bitcoin".to_string(),
            message: format!("Signature encoding failed: {}", e),
        })?;
        tx.input[i].script_sig = ScriptBuilder::new()
            .push_slice(sig_push.as_push_bytes())
            .push_key(&pubkey)
            .into_script();
    }
    Ok(())
}

/// Sign P2WPKH inputs with segwit v0 sighash.
fn sign_p2wpkh_inputs(
    tx: &mut Transaction,
    prevouts: &[TxOut],
    compressed_pk: &CompressedPublicKey,
    privkey: &bitcoin::PrivateKey,
    secp: &Secp256k1<bitcoin::secp256k1::All>,
) -> Result<(), DomainError> {
    #[allow(clippy::needless_range_loop)]
    for i in 0..tx.input.len() {
        let mut cache = SighashCache::new(&mut *tx);
        let sighash = cache
            .p2wpkh_signature_hash(
                i,
                &prevouts[i].script_pubkey,
                prevouts[i].value,
                EcdsaSighashType::All,
            )
            .map_err(|e| DomainError::TransactionError {
                chain: "Bitcoin".to_string(),
                message: format!("P2WPKH sighash failed: {}", e),
            })?;

        let msg = Message::from_digest(sighash.to_byte_array());
        let sig = secp.sign_ecdsa(&msg, &privkey.inner);

        let mut sig_bytes = sig.serialize_der().to_vec();
        sig_bytes.push(EcdsaSighashType::All as u8);

        // Witness: [signature, pubkey]
        let mut witness = Witness::new();
        witness.push(sig_bytes);
        witness.push(compressed_pk.to_bytes());
        cache.witness_mut(i).unwrap().clone_from(&witness);
    }
    Ok(())
}

/// Sign P2TR inputs with taproot key-spend sighash.
fn sign_p2tr_inputs(
    tx: &mut Transaction,
    prevouts: &[TxOut],
    privkey: &bitcoin::PrivateKey,
    secp: &Secp256k1<bitcoin::secp256k1::All>,
) -> Result<(), DomainError> {
    let all_prevouts = Prevouts::All(prevouts);

    for i in 0..tx.input.len() {
        let mut cache = SighashCache::new(&mut *tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(i, &all_prevouts, TapSighashType::Default)
            .map_err(|e| DomainError::TransactionError {
                chain: "Bitcoin".to_string(),
                message: format!("Taproot sighash failed: {}", e),
            })?;

        let msg = Message::from_digest(sighash.to_byte_array());
        let keypair = bitcoin::secp256k1::Keypair::from_secret_key(secp, &privkey.inner);
        let sig = secp.sign_schnorr(&msg, &keypair);

        // Witness: [schnorr_signature] (64 bytes, no sighash type for Default)
        let mut witness = Witness::new();
        witness.push(sig.as_ref());
        cache.witness_mut(i).unwrap().clone_from(&witness);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        // Mock UTXO endpoint
        Mock::given(method("GET"))
            .and(path_regex(r"/address/.+/utxo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"txid": "a".repeat(64), "vout": 0, "value": 100000},
                {"txid": "b".repeat(64), "vout": 1, "value": 50000}
            ])))
            .mount(&server)
            .await;

        // Mock fee estimates
        Mock::given(method("GET"))
            .and(path_regex(r"/fee-estimates"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "6": 15.0,
                "10": 12.0,
                "25": 8.0
            })))
            .mount(&server)
            .await;

        let provider = BitcoinSweepProvider::new(
            "Bitcoin", "BTC", 0, UtxoAddressType::P2WPKH, &server.uri(), 10,
        );

        let fee = provider
            .estimate_transfer_fee("bc1qtest", "bc1qdest", "100000")
            .await
            .unwrap();

        assert_eq!(fee.symbol, "BTC");
        let fee_val: u64 = fee.fee.parse().unwrap();
        // 2 P2WPKH inputs (68 vB each) + 1 output (34 vB) + overhead (11 vB) = 181 vB
        // At 15 sat/vB = 2715 sats
        assert!(fee_val > 0);
        assert!(fee_val < 10000); // Reasonable range
    }

    #[tokio::test]
    async fn test_build_and_sign_p2wpkh() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock UTXO endpoint
        Mock::given(method("GET"))
            .and(path_regex(r"/address/.+/utxo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"txid": "a".repeat(64), "vout": 0, "value": 100000}
            ])))
            .mount(&server)
            .await;

        let provider = BitcoinSweepProvider::new(
            "Bitcoin", "BTC", 0, UtxoAddressType::P2WPKH, &server.uri(), 10,
        );

        let fee = FeeEstimate {
            fee: "2000".to_string(),
            symbol: "BTC".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        let tx = provider
            .build_transfer(
                "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "95000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Bitcoin");
        assert!(!tx.raw_tx.is_empty());
        // Should be valid hex
        assert!(hex::decode(&tx.raw_tx).is_ok());
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/tx"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("abc123def456"),
            )
            .mount(&server)
            .await;

        let provider = BitcoinSweepProvider::new(
            "Bitcoin", "BTC", 0, UtxoAddressType::P2WPKH, &server.uri(), 10,
        );

        let tx = SignedTransaction {
            chain: "Bitcoin".to_string(),
            raw_tx: "02000000deadbeef".to_string(),
            from: "bc1q...".to_string(),
            to: "bc1q...".to_string(),
            amount: "95000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "abc123def456");
    }
}

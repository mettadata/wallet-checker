use async_trait::async_trait;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::blockdata::script::Builder as ScriptBuilder;
use bitcoin::hashes::Hash;
use bitcoin::key::CompressedPublicKey;
use bitcoin::script::PushBytesBuf;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::SighashCache;
use bitcoin::{
    absolute, transaction, Amount, EcdsaSighashType, Network, NetworkKind, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use serde::Deserialize;
use std::str::FromStr;

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

#[derive(Deserialize, Debug)]
struct BlockcypherTxRef {
    tx_hash: String,
    tx_output_n: u32,
    #[allow(dead_code)]
    value: u64,
}

#[derive(Deserialize, Debug)]
struct BlockcypherAddress {
    #[allow(dead_code)]
    balance: u64,
    txrefs: Option<Vec<BlockcypherTxRef>>,
}

/// Dogecoin sweep provider using BlockCypher API.
/// Only supports P2PKH (legacy) addresses since Dogecoin doesn't have SegWit.
pub struct DogecoinSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl DogecoinSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    async fn fetch_utxos(&self, address: &str) -> Result<Vec<BlockcypherTxRef>, DomainError> {
        let url = format!("{}/addrs/{}?unspentOnly=true", self.base_url, address);
        let resp: BlockcypherAddress =
            self.client
                .get_json(&url)
                .await
                .map_err(|e| DomainError::ProviderError {
                    chain: "Dogecoin".to_string(),
                    message: format!("UTXO fetch failed: {}", e),
                })?;
        Ok(resp.txrefs.unwrap_or_default())
    }

    fn derive_key(&self, seed: &[u8], account: u32, index: u32) -> Result<Xpriv, DomainError> {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Main, seed)
            .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(44)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(3) // coin_type = 3 for DOGE
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(account)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(0)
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
impl FeeEstimator for DogecoinSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::ProviderError {
                chain: "Dogecoin".to_string(),
                message: "No UTXOs found".to_string(),
            });
        }

        // Dogecoin is P2PKH only: ~148 bytes per input, ~34 bytes per output, ~10 bytes overhead
        let tx_size = 10 + 148 * utxos.len() as u64 + 34;
        // Dogecoin fee: 1 DOGE per kB minimum (100_000 satoshi per 1000 bytes)
        let fee_rate: u64 = 100; // 100 sat/byte (conservative)
        let fee_sats = tx_size * fee_rate;

        Ok(FeeEstimate {
            fee: fee_sats.to_string(),
            symbol: "DOGE".to_string(),
            gas_price: Some(format!("{} sat/byte", fee_rate)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for DogecoinSweepProvider {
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
                chain: "Dogecoin".to_string(),
                message: "No UTXOs to spend".to_string(),
            });
        }

        let send_amount = amount
            .parse::<u64>()
            .map_err(|e| DomainError::TransactionError {
                chain: "Dogecoin".to_string(),
                message: format!("Invalid amount: {}", e),
            })?;

        // Derive signing key
        let derived = self.derive_key(seed, account_index, address_index)?;
        let privkey = bitcoin::PrivateKey::new(derived.private_key, Network::Bitcoin);
        let compressed_pk =
            CompressedPublicKey::from_private_key(&secp, &privkey).map_err(|e| {
                DomainError::TransactionError {
                    chain: "Dogecoin".to_string(),
                    message: format!("Public key derivation failed: {}", e),
                }
            })?;

        // Build the P2PKH script for the source address (for signing)
        let pubkey_hash = bitcoin::PubkeyHash::from_raw_hash(bitcoin::hashes::hash160::Hash::hash(
            &compressed_pk.to_bytes(),
        ));
        let script_pubkey = ScriptBuf::new_p2pkh(&pubkey_hash);

        // Parse destination as raw P2PKH script
        // Dogecoin destination addresses use version byte 0x1E
        // We reconstruct the P2PKH script from the hash160 in the address
        let dest_script = decode_doge_p2pkh_to_script(to)?;

        // Build unsigned transaction
        let inputs: Vec<TxIn> = utxos
            .iter()
            .map(|utxo| {
                let txid = Txid::from_str(&utxo.tx_hash).expect("valid txid");
                TxIn {
                    previous_output: OutPoint::new(txid, utxo.tx_output_n),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::default(),
                }
            })
            .collect();

        let output = TxOut {
            value: Amount::from_sat(send_amount),
            script_pubkey: dest_script,
        };

        let mut tx = Transaction {
            version: transaction::Version::ONE,
            lock_time: absolute::LockTime::ZERO,
            input: inputs,
            output: vec![output],
        };

        // Sign each input (P2PKH legacy signing)
        for i in 0..tx.input.len() {
            let cache = SighashCache::new(&tx);
            let sighash = cache
                .legacy_signature_hash(i, &script_pubkey, EcdsaSighashType::All as u32)
                .map_err(|e| DomainError::TransactionError {
                    chain: "Dogecoin".to_string(),
                    message: format!("Sighash failed: {}", e),
                })?;

            let msg = Message::from_digest(sighash.to_byte_array());
            let sig = secp.sign_ecdsa(&msg, &privkey.inner);

            let mut sig_bytes = sig.serialize_der().to_vec();
            sig_bytes.push(EcdsaSighashType::All as u8);

            let pubkey = privkey.public_key(&secp);
            let sig_push =
                PushBytesBuf::try_from(sig_bytes).map_err(|e| DomainError::TransactionError {
                    chain: "Dogecoin".to_string(),
                    message: format!("Signature encoding failed: {}", e),
                })?;
            tx.input[i].script_sig = ScriptBuilder::new()
                .push_slice(sig_push.as_push_bytes())
                .push_key(&pubkey)
                .into_script();
        }

        // Serialize (Dogecoin tx format is identical to Bitcoin legacy)
        let raw_tx = bitcoin::consensus::encode::serialize_hex(&tx);

        Ok(SignedTransaction {
            chain: "Dogecoin".to_string(),
            raw_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for DogecoinSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/txs/push", self.base_url);

        self.client.limiter_wait().await;
        let body = serde_json::json!({ "tx": tx.raw_tx });
        let resp = reqwest::Client::new()
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "Dogecoin".to_string(),
                message: format!("Broadcast failed: {}", e),
            })?;

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            // BlockCypher returns JSON with a "tx" object containing "hash"
            let parsed: serde_json::Value = serde_json::from_str(&body_text).unwrap_or_default();
            let tx_hash = parsed
                .get("tx")
                .and_then(|t| t.get("hash"))
                .and_then(|h| h.as_str())
                .unwrap_or("")
                .to_string();

            Ok(BroadcastResult {
                chain: "Dogecoin".to_string(),
                tx_hash,
                success: true,
                message: None,
            })
        } else {
            Ok(BroadcastResult {
                chain: "Dogecoin".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(body_text),
            })
        }
    }
}

/// Decode a Dogecoin Base58Check P2PKH address to a Bitcoin script.
fn decode_doge_p2pkh_to_script(address: &str) -> Result<ScriptBuf, DomainError> {
    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|e| DomainError::TransactionError {
            chain: "Dogecoin".to_string(),
            message: format!("Invalid address: {}", e),
        })?;

    // Base58Check: version(1) + hash160(20) + checksum(4) = 25 bytes
    if decoded.len() != 25 {
        return Err(DomainError::TransactionError {
            chain: "Dogecoin".to_string(),
            message: "Invalid address length".to_string(),
        });
    }

    let hash160 = &decoded[1..21];
    let pubkey_hash = bitcoin::PubkeyHash::from_raw_hash(
        bitcoin::hashes::hash160::Hash::from_slice(hash160).map_err(|e| {
            DomainError::TransactionError {
                chain: "Dogecoin".to_string(),
                message: format!("Invalid hash160: {}", e),
            }
        })?,
    );

    Ok(ScriptBuf::new_p2pkh(&pubkey_hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/addrs/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balance": 100000000,
                "txrefs": [
                    {"tx_hash": "a".repeat(64), "tx_output_n": 0, "value": 100000000}
                ]
            })))
            .mount(&server)
            .await;

        let provider = DogecoinSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("Dtest", "Ddest", "100000000")
            .await
            .unwrap();

        assert_eq!(fee.symbol, "DOGE");
        let fee_val: u64 = fee.fee.parse().unwrap();
        assert!(fee_val > 0);
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/txs/push"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tx": {"hash": "deadbeef123"}
            })))
            .mount(&server)
            .await;

        let provider = DogecoinSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Dogecoin".to_string(),
            raw_tx: "0100000001deadbeef".to_string(),
            from: "Dtest".to_string(),
            to: "Ddest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "deadbeef123");
    }
}

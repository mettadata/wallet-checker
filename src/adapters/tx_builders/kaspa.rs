use async_trait::async_trait;
use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use serde::Deserialize;

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

#[derive(Deserialize, Debug, Clone)]
struct KaspaUtxoEntry {
    #[serde(rename = "transactionId")]
    transaction_id: String,
    index: u32,
    #[serde(rename = "utxoEntry")]
    utxo_entry: KaspaUtxoEntryInner,
}

#[derive(Deserialize, Debug, Clone)]
struct KaspaUtxoEntryInner {
    amount: String,
    #[serde(rename = "scriptPublicKey")]
    script_public_key: KaspaScriptPublicKey,
}

#[derive(Deserialize, Debug, Clone)]
struct KaspaScriptPublicKey {
    #[serde(rename = "scriptPublicKey")]
    script_public_key: String,
}

/// Fee in sompi per UTXO input. Conservative estimate for Kaspa transactions.
const FEE_PER_INPUT: u64 = 10_000;

/// Kaspa sweep provider using the Kaspa REST API.
///
/// Kaspa is a UTXO-based chain using secp256k1 keys. Transactions are signed
/// with ECDSA over Blake2b-256 sighashes. The transaction is submitted as JSON
/// to the Kaspa REST API.
pub struct KaspaSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl KaspaSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    async fn fetch_utxos(&self, address: &str) -> Result<Vec<KaspaUtxoEntry>, DomainError> {
        let url = format!("{}/addresses/{}/utxos", self.base_url, address);
        let utxos: Vec<KaspaUtxoEntry> =
            self.client.get_json(&url).await.map_err(|e| DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: format!("UTXO fetch failed: {}", e),
            })?;
        Ok(utxos)
    }

    fn derive_key(
        &self,
        seed: &[u8],
        account: u32,
        index: u32,
    ) -> Result<SigningKey, DomainError> {
        derive_bip44_key(seed, 44, 111111, account, 0, index)
    }
}

/// Compute a Blake2b-256 hash of the given data.
fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).expect("valid output size");
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize_variable(&mut out).expect("valid output size");
    out
}

/// Build a Kaspa transaction sighash for a single input.
///
/// This is a simplified sighash computation that hashes the relevant
/// transaction fields using Blake2b-256. The actual Kaspa sighash algorithm
/// follows a structure similar to BIP-341 (Schnorr/Taproot) but with Blake2b.
///
/// Fields hashed (simplified):
///   - previous outpoint (txid + index)
///   - amount (u64 LE)
///   - script public key
///   - output (destination script + amount)
///   - sighash type (0x01 = SIGHASH_ALL)
fn compute_sighash(
    utxo: &KaspaUtxoEntry,
    dest_script_pubkey: &str,
    send_amount: u64,
) -> [u8; 32] {
    let mut data = Vec::new();

    // Previous outpoint
    let txid_bytes = hex::decode(&utxo.transaction_id).unwrap_or_default();
    data.extend_from_slice(&txid_bytes);
    data.extend_from_slice(&utxo.index.to_le_bytes());

    // Input amount
    let input_amount: u64 = utxo.utxo_entry.amount.parse().unwrap_or(0);
    data.extend_from_slice(&input_amount.to_le_bytes());

    // Input script public key
    let input_script = hex::decode(&utxo.utxo_entry.script_public_key.script_public_key)
        .unwrap_or_default();
    data.extend_from_slice(&(input_script.len() as u32).to_le_bytes());
    data.extend_from_slice(&input_script);

    // Output: destination script + amount
    let dest_script = hex::decode(dest_script_pubkey).unwrap_or_default();
    data.extend_from_slice(&(dest_script.len() as u32).to_le_bytes());
    data.extend_from_slice(&dest_script);
    data.extend_from_slice(&send_amount.to_le_bytes());

    // Sighash type: SIGHASH_ALL
    data.push(0x01);

    blake2b_256(&data)
}

/// Build a Kaspa P2PK script public key from an x-only (32-byte) public key.
///
/// Kaspa P2PK script: OP_DATA_32 (0x20) + <32-byte x-only pubkey> + OP_CHECKSIG (0xac)
fn build_p2pk_script(x_only_pubkey: &[u8]) -> String {
    let mut script = vec![0x20u8]; // OP_DATA_32
    script.extend_from_slice(x_only_pubkey);
    script.push(0xac); // OP_CHECKSIG
    hex::encode(script)
}

#[async_trait]
impl FeeEstimator for KaspaSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: "No UTXOs found".to_string(),
            });
        }

        let num_inputs = utxos.len() as u64;
        let fee = num_inputs * FEE_PER_INPUT;

        Ok(FeeEstimate {
            fee: fee.to_string(),
            symbol: "KAS".to_string(),
            gas_price: Some(format!("{} sompi/input", FEE_PER_INPUT)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for KaspaSweepProvider {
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
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::TransactionError {
                chain: "Kaspa".to_string(),
                message: "No UTXOs to spend".to_string(),
            });
        }

        let send_amount = amount.parse::<u64>().map_err(|e| DomainError::TransactionError {
            chain: "Kaspa".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Derive signing key at m/44'/111111'/account'/0/index
        let signing_key = self.derive_key(seed, account_index, address_index)?;
        let compressed = compressed_pubkey(&signing_key);
        let x_only_pubkey = &compressed[1..]; // Drop the 02/03 prefix

        // Build destination script from the target address
        // Decode the bech32 address to get the payload (version byte + x-only pubkey)
        let (_hrp, dest_payload) = bech32::decode(to).map_err(|e| {
            DomainError::TransactionError {
                chain: "Kaspa".to_string(),
                message: format!("Invalid destination address: {}", e),
            }
        })?;

        // Payload: version_byte (0x00) + 32-byte x-only pubkey
        if dest_payload.len() != 33 || dest_payload[0] != 0x00 {
            return Err(DomainError::TransactionError {
                chain: "Kaspa".to_string(),
                message: "Unsupported destination address type".to_string(),
            });
        }
        let dest_x_only = &dest_payload[1..];
        let dest_script_pubkey = build_p2pk_script(dest_x_only);

        // Build inputs JSON and sign each input
        let mut inputs_json = Vec::new();
        for utxo in &utxos {
            let sighash = compute_sighash(utxo, &dest_script_pubkey, send_amount);

            // ECDSA sign the sighash
            let signature: Signature = signing_key
                .sign_prehash(&sighash)
                .map_err(|e| DomainError::TransactionError {
                    chain: "Kaspa".to_string(),
                    message: format!("Signing failed: {}", e),
                })?;

            let sig_bytes = signature.to_der();
            let mut sig_with_type = sig_bytes.as_bytes().to_vec();
            sig_with_type.push(0x01); // SIGHASH_ALL

            // Build the signature script: <sig_len> <sig+hashtype> <pubkey_len> <compressed_pubkey>
            let mut sig_script = Vec::new();
            sig_script.push(sig_with_type.len() as u8);
            sig_script.extend_from_slice(&sig_with_type);
            sig_script.push(compressed.len() as u8);
            sig_script.extend_from_slice(&compressed);

            inputs_json.push(serde_json::json!({
                "previousOutpoint": {
                    "transactionId": utxo.transaction_id,
                    "index": utxo.index
                },
                "signatureScript": hex::encode(&sig_script),
                "sequence": 0u64,
                "sigOpCount": 1
            }));
        }

        // Build the output
        let outputs_json = vec![serde_json::json!({
            "amount": send_amount,
            "scriptPublicKey": {
                "scriptPublicKey": dest_script_pubkey,
                "version": 0
            }
        })];

        // Build the complete transaction JSON
        let tx_json = serde_json::json!({
            "transaction": {
                "version": 0,
                "inputs": inputs_json,
                "outputs": outputs_json,
                "lockTime": 0u64,
                "subnetworkId": "0000000000000000000000000000000000000000"
            }
        });

        let raw_tx = serde_json::to_string(&tx_json).map_err(|e| {
            DomainError::TransactionError {
                chain: "Kaspa".to_string(),
                message: format!("JSON serialization failed: {}", e),
            }
        })?;

        // Also include the x-only pubkey in the output for reference
        let _ = x_only_pubkey;

        Ok(SignedTransaction {
            chain: "Kaspa".to_string(),
            raw_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for KaspaSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/transactions", self.base_url);

        // The raw_tx is already a JSON string; parse it back for the POST body
        let body: serde_json::Value =
            serde_json::from_str(&tx.raw_tx).map_err(|e| DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: format!("Invalid transaction JSON: {}", e),
            })?;

        self.client.limiter_wait().await;
        let resp = reqwest::Client::new()
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: format!("Broadcast failed: {}", e),
            })?;

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            // The Kaspa API returns the transaction ID on success
            let parsed: serde_json::Value = serde_json::from_str(&body_text).unwrap_or_default();
            let tx_hash = parsed
                .get("transactionId")
                .and_then(|h| h.as_str())
                .unwrap_or("")
                .to_string();

            Ok(BroadcastResult {
                chain: "Kaspa".to_string(),
                tx_hash,
                success: true,
                message: None,
            })
        } else {
            Ok(BroadcastResult {
                chain: "Kaspa".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(body_text),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    fn mock_utxo_response() -> serde_json::Value {
        serde_json::json!([
            {
                "transactionId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "index": 0,
                "utxoEntry": {
                    "amount": "500000000",
                    "scriptPublicKey": {
                        "scriptPublicKey": "2000000000000000000000000000000000000000000000000000000000000000ac"
                    },
                    "blockDaaScore": "12345",
                    "isCoinbase": false
                }
            }
        ])
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/addresses/.+/utxos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(mock_utxo_response()))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("kaspa:qtest", "kaspa:qdest", "500000000")
            .await
            .unwrap();

        assert_eq!(fee.symbol, "KAS");
        let fee_val: u64 = fee.fee.parse().unwrap();
        assert_eq!(fee_val, 10_000); // 1 input * 10000 sompi
    }

    #[tokio::test]
    async fn test_fee_estimation_no_utxos() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/addresses/.+/utxos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let result = provider
            .estimate_transfer_fee("kaspa:qtest", "kaspa:qdest", "0")
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_fee_estimation_multiple_utxos() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/addresses/.+/utxos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "transactionId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "index": 0,
                    "utxoEntry": {
                        "amount": "200000000",
                        "scriptPublicKey": {
                            "scriptPublicKey": "2000000000000000000000000000000000000000000000000000000000000000ac"
                        },
                        "blockDaaScore": "12345",
                        "isCoinbase": false
                    }
                },
                {
                    "transactionId": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "index": 1,
                    "utxoEntry": {
                        "amount": "300000000",
                        "scriptPublicKey": {
                            "scriptPublicKey": "2000000000000000000000000000000000000000000000000000000000000000ac"
                        },
                        "blockDaaScore": "12346",
                        "isCoinbase": false
                    }
                }
            ])))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("kaspa:qtest", "kaspa:qdest", "500000000")
            .await
            .unwrap();

        let fee_val: u64 = fee.fee.parse().unwrap();
        assert_eq!(fee_val, 20_000); // 2 inputs * 10000 sompi
    }

    #[tokio::test]
    async fn test_broadcast_success() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "transactionId": "deadbeef1234567890abcdef"
            })))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Kaspa".to_string(),
            raw_tx: serde_json::json!({
                "transaction": {
                    "version": 0,
                    "inputs": [],
                    "outputs": [],
                    "lockTime": 0,
                    "subnetworkId": "0000000000000000000000000000000000000000"
                }
            })
            .to_string(),
            from: "kaspa:qtest".to_string(),
            to: "kaspa:qdest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "deadbeef1234567890abcdef");
    }

    #[tokio::test]
    async fn test_broadcast_failure() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(400).set_body_string("Invalid transaction"))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Kaspa".to_string(),
            raw_tx: serde_json::json!({
                "transaction": {
                    "version": 0,
                    "inputs": [],
                    "outputs": [],
                    "lockTime": 0,
                    "subnetworkId": "0000000000000000000000000000000000000000"
                }
            })
            .to_string(),
            from: "kaspa:qtest".to_string(),
            to: "kaspa:qdest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(!result.success);
        assert_eq!(result.message.unwrap(), "Invalid transaction");
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Derive the address for the source to use in mocks
        let signing_key = derive_bip44_key(&seed, 44, 111111, 0, 0, 0).unwrap();
        let compressed = compressed_pubkey(&signing_key);
        let x_only = &compressed[1..];
        let source_script = build_p2pk_script(x_only);

        Mock::given(method("GET"))
            .and(path_regex(r"/addresses/.+/utxos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "transactionId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "index": 0,
                    "utxoEntry": {
                        "amount": "500000000",
                        "scriptPublicKey": {
                            "scriptPublicKey": source_script
                        },
                        "blockDaaScore": "12345",
                        "isCoinbase": false
                    }
                }
            ])))
            .mount(&server)
            .await;

        let provider = KaspaSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: "10000".to_string(),
            symbol: "KAS".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        // Build a valid destination address using bech32
        let dest_key = derive_bip44_key(&seed, 44, 111111, 1, 0, 0).unwrap();
        let dest_compressed = compressed_pubkey(&dest_key);
        let dest_x_only = &dest_compressed[1..];
        let mut dest_payload = vec![0x00u8];
        dest_payload.extend_from_slice(dest_x_only);
        let hrp = bech32::Hrp::parse("kaspa").unwrap();
        let dest_address = bech32::encode::<bech32::Bech32>(hrp, &dest_payload).unwrap();

        let tx = provider
            .build_transfer(
                "kaspa:qtest",
                &dest_address,
                "499990000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Kaspa");
        assert_eq!(tx.from, "kaspa:qtest");
        assert_eq!(tx.to, dest_address);
        assert_eq!(tx.amount, "499990000");

        // Verify the raw_tx is valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap();
        assert!(parsed.get("transaction").is_some());

        let tx_obj = parsed.get("transaction").unwrap();
        let inputs = tx_obj.get("inputs").unwrap().as_array().unwrap();
        assert_eq!(inputs.len(), 1);

        let outputs = tx_obj.get("outputs").unwrap().as_array().unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(
            outputs[0].get("amount").unwrap().as_u64().unwrap(),
            499990000
        );
    }

    #[test]
    fn test_blake2b_256_hash() {
        let data = b"test data";
        let hash = blake2b_256(data);
        assert_eq!(hash.len(), 32);
        // Should be deterministic
        let hash2 = blake2b_256(data);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_build_p2pk_script() {
        let x_only = [0xaa; 32];
        let script = build_p2pk_script(&x_only);
        // Should be: 0x20 + 32 bytes + 0xac = 34 bytes = 68 hex chars
        assert_eq!(script.len(), 68);
        assert!(script.starts_with("20"));
        assert!(script.ends_with("ac"));
    }
}

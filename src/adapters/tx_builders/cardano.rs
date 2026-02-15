use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_bip32::{DerivationScheme, XPrv};
use sha2::Sha512;

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

type Blake2b256 = Blake2b<U32>;

/// Conservative fixed fee: 0.2 ADA = 200_000 lovelace.
const DEFAULT_FEE_LOVELACE: u64 = 200_000;

/// Cardano sweep provider using Koios REST API.
/// Handles CBOR transaction construction and Icarus key signing.
pub struct CardanoSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl CardanoSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    /// Derives Icarus master key from mnemonic entropy.
    fn master_key_from_entropy(entropy: &[u8]) -> Result<XPrv, DomainError> {
        let mut raw = [0u8; 96];
        pbkdf2::pbkdf2_hmac::<Sha512>(b"", entropy, 4096, &mut raw);
        Ok(XPrv::normalize_bytes_force3rd(raw))
    }

    /// Derives a signing key at m/1852'/1815'/account'/0/index.
    fn derive_signing_key(
        entropy: &[u8],
        account: u32,
        index: u32,
    ) -> Result<XPrv, DomainError> {
        let master = Self::master_key_from_entropy(entropy)?;
        let child = master
            .derive(DerivationScheme::V2, 0x80000000 + 1852)
            .derive(DerivationScheme::V2, 0x80000000 + 1815)
            .derive(DerivationScheme::V2, 0x80000000 + account)
            .derive(DerivationScheme::V2, 0) // external chain
            .derive(DerivationScheme::V2, index);
        Ok(child)
    }

    /// Decode a bech32-encoded Cardano address to raw bytes.
    fn decode_address(address: &str) -> Result<Vec<u8>, DomainError> {
        let (_, data) = bech32::decode(address).map_err(|e| DomainError::TransactionError {
            chain: "Cardano".to_string(),
            message: format!("Invalid bech32 address: {}", e),
        })?;
        Ok(data)
    }

    /// Get UTXOs for an address from Koios.
    async fn get_utxos(
        &self,
        address: &str,
    ) -> Result<Vec<(String, u32, u64)>, DomainError> {
        let url = format!("{}/address_utxos", self.base_url);
        let body = serde_json::json!({ "_addresses": [address] });
        let resp: serde_json::Value = self.client.post_json(&url, &body).await?;

        let mut utxos = Vec::new();
        if let Some(arr) = resp.as_array() {
            for item in arr {
                let tx_hash = item
                    .get("tx_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let tx_index = item
                    .get("tx_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let value = item
                    .get("value")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if !tx_hash.is_empty() && value > 0 {
                    utxos.push((tx_hash, tx_index, value));
                }
            }
        }
        Ok(utxos)
    }

    /// Get current tip slot from Koios for TTL calculation.
    async fn get_current_slot(&self) -> Result<u64, DomainError> {
        let url = format!("{}/tip", self.base_url);
        let resp: serde_json::Value = self.client.get_json(&url).await?;
        let slot = resp
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|tip| tip.get("abs_slot"))
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0);
        Ok(slot)
    }
}

// ── CBOR encoding helpers ──

fn cbor_header(major: u8, value: u64) -> Vec<u8> {
    let major_bits = major << 5;
    if value < 24 {
        vec![major_bits | value as u8]
    } else if value < 256 {
        vec![major_bits | 24, value as u8]
    } else if value < 65536 {
        vec![major_bits | 25, (value >> 8) as u8, value as u8]
    } else if value < 4_294_967_296 {
        let mut v = vec![major_bits | 26];
        v.extend_from_slice(&(value as u32).to_be_bytes());
        v
    } else {
        let mut v = vec![major_bits | 27];
        v.extend_from_slice(&value.to_be_bytes());
        v
    }
}

fn cbor_uint(value: u64) -> Vec<u8> {
    cbor_header(0, value)
}

fn cbor_bytes(data: &[u8]) -> Vec<u8> {
    let mut v = cbor_header(2, data.len() as u64);
    v.extend_from_slice(data);
    v
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut v = cbor_header(4, items.len() as u64);
    for item in items {
        v.extend_from_slice(item);
    }
    v
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut v = cbor_header(5, entries.len() as u64);
    for (k, val) in entries {
        v.extend_from_slice(k);
        v.extend_from_slice(val);
    }
    v
}

/// Build a CBOR-encoded Cardano transaction.
///
/// Transaction structure:
/// ```text
/// [transaction_body, witness_set, true]
/// ```
///
/// Transaction body (map):
/// - 0: inputs  = [[tx_hash_bytes, output_index], ...]
/// - 1: outputs = [[address_bytes, amount], ...]
/// - 2: fee     = uint (lovelace)
/// - 3: ttl     = uint (slot)
fn build_transaction_cbor(
    inputs: &[(Vec<u8>, u32)],
    to_address_bytes: &[u8],
    send_amount: u64,
    fee: u64,
    ttl: u64,
) -> Vec<u8> {
    // Inputs: array of [tx_hash, index]
    let input_items: Vec<Vec<u8>> = inputs
        .iter()
        .map(|(tx_hash, idx)| cbor_array(&[cbor_bytes(tx_hash), cbor_uint(*idx as u64)]))
        .collect();
    let inputs_cbor = cbor_array(&input_items);

    // Outputs: single output [address, amount]
    let output = cbor_array(&[cbor_bytes(to_address_bytes), cbor_uint(send_amount)]);
    let outputs_cbor = cbor_array(&[output]);

    // Transaction body map
    let body = cbor_map(&[
        (cbor_uint(0), inputs_cbor),
        (cbor_uint(1), outputs_cbor),
        (cbor_uint(2), cbor_uint(fee)),
        (cbor_uint(3), cbor_uint(ttl)),
    ]);

    body
}

/// Build the full signed transaction CBOR.
fn build_signed_transaction(
    body: &[u8],
    pubkey: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    // Witness set: map { 0: [[pubkey, signature]] }
    let vkey_witness = cbor_array(&[cbor_bytes(pubkey), cbor_bytes(signature)]);
    let witness_set = cbor_map(&[(cbor_uint(0), cbor_array(&[vkey_witness]))]);

    // Transaction: [body, witness_set, true]
    // true in CBOR is 0xf5
    let mut tx = cbor_header(4, 3); // array of 3
    tx.extend_from_slice(body);
    tx.extend_from_slice(&witness_set);
    tx.push(0xf5); // CBOR true
    tx
}

#[async_trait]
impl FeeEstimator for CardanoSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Get UTXOs to verify funds exist
        let utxos = self.get_utxos(from).await?;
        let total: u64 = utxos.iter().map(|(_, _, v)| v).sum();

        if total == 0 {
            return Err(DomainError::TransactionError {
                chain: "Cardano".to_string(),
                message: "No UTXOs found".to_string(),
            });
        }

        // Cardano min fee = a + b * tx_size
        // For a simple 1-input 1-output tx: ~250 bytes → ~166,381 lovelace
        // Use conservative estimate
        let estimated_fee = DEFAULT_FEE_LOVELACE;

        Ok(FeeEstimate {
            fee: estimated_fee.to_string(),
            symbol: "ADA".to_string(),
            gas_price: None,
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for CardanoSweepProvider {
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
        // seed is actually entropy for Cardano (uses_entropy() = true)
        let entropy = seed;

        // Get UTXOs
        let utxos = self.get_utxos(from).await?;
        if utxos.is_empty() {
            return Err(DomainError::TransactionError {
                chain: "Cardano".to_string(),
                message: "No UTXOs available".to_string(),
            });
        }

        // Get current slot for TTL (2 hours from now)
        let current_slot = self.get_current_slot().await.unwrap_or(0);
        let ttl = current_slot + 7200;

        // Parse amounts
        let send_amount: u64 = amount.parse().map_err(|_| DomainError::TransactionError {
            chain: "Cardano".to_string(),
            message: "Invalid amount".to_string(),
        })?;

        // Decode destination address
        let to_bytes = Self::decode_address(to)?;

        // Build inputs from UTXOs
        let inputs: Vec<(Vec<u8>, u32)> = utxos
            .iter()
            .map(|(tx_hash, idx, _)| {
                let hash_bytes = hex::decode(tx_hash).unwrap_or_default();
                (hash_bytes, *idx)
            })
            .collect();

        // Build transaction body CBOR
        let fee = DEFAULT_FEE_LOVELACE;
        let body = build_transaction_cbor(&inputs, &to_bytes, send_amount, fee, ttl);

        // Hash the transaction body with Blake2b-256
        let body_hash = Blake2b256::digest(&body);

        // Derive signing key from entropy
        let signing_key = Self::derive_signing_key(entropy, account_index, address_index)?;
        let pubkey_bytes = signing_key.public().public_key_slice().to_vec();

        // Sign the body hash
        let sig = signing_key.sign::<Vec<u8>>(body_hash.as_slice());
        let sig_bytes = sig.to_bytes();

        // Build full signed transaction
        let signed_tx = build_signed_transaction(&body, &pubkey_bytes, sig_bytes.as_ref());
        let hex_tx = hex::encode(&signed_tx);

        Ok(SignedTransaction {
            chain: "Cardano".to_string(),
            raw_tx: hex_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for CardanoSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/submittx", self.base_url);
        let tx_bytes = hex::decode(&tx.raw_tx).map_err(|e| DomainError::TransactionError {
            chain: "Cardano".to_string(),
            message: format!("Invalid hex: {}", e),
        })?;

        // Koios /submittx expects raw CBOR bytes with Content-Type: application/cbor
        // Use raw POST via reqwest
        let client = reqwest::Client::new();
        let resp = client
            .post(&url)
            .header("Content-Type", "application/cbor")
            .body(tx_bytes)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "Cardano".to_string(),
                message: format!("Broadcast failed: {}", e),
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        if status.is_success() {
            // Response is the transaction hash
            let tx_hash = body.trim().trim_matches('"').to_string();
            Ok(BroadcastResult {
                chain: "Cardano".to_string(),
                tx_hash,
                success: true,
                message: None,
            })
        } else {
            Ok(BroadcastResult {
                chain: "Cardano".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(format!("HTTP {}: {}", status, body)),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_cbor_uint_small() {
        assert_eq!(cbor_uint(0), vec![0x00]);
        assert_eq!(cbor_uint(23), vec![0x17]);
        assert_eq!(cbor_uint(24), vec![0x18, 0x18]);
        assert_eq!(cbor_uint(255), vec![0x18, 0xff]);
        assert_eq!(cbor_uint(256), vec![0x19, 0x01, 0x00]);
    }

    #[test]
    fn test_cbor_bytes() {
        let data = vec![0x01, 0x02, 0x03];
        let encoded = cbor_bytes(&data);
        assert_eq!(encoded[0], 0x43); // major type 2, length 3
        assert_eq!(&encoded[1..], &[0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_cbor_array() {
        let items = vec![cbor_uint(1), cbor_uint(2)];
        let encoded = cbor_array(&items);
        assert_eq!(encoded[0], 0x82); // major type 4, length 2
        assert_eq!(encoded[1], 0x01); // 1
        assert_eq!(encoded[2], 0x02); // 2
    }

    #[test]
    fn test_cbor_map() {
        let entries = vec![(cbor_uint(0), cbor_uint(42))];
        let encoded = cbor_map(&entries);
        assert_eq!(encoded[0], 0xa1); // major type 5, length 1
        assert_eq!(encoded[1], 0x00); // key 0
        assert_eq!(encoded[2], 0x18); // value 42 (24..255 range)
        assert_eq!(encoded[3], 0x2a);
    }

    #[test]
    fn test_transaction_body_structure() {
        let tx_hash = vec![0xaa; 32];
        let inputs = vec![(tx_hash, 0u32)];
        let to_addr = vec![0xbb; 57]; // typical Shelley address length
        let body = build_transaction_cbor(&inputs, &to_addr, 1_000_000, 200_000, 50_000_000);

        // Should start with map header (0xa4 = map of 4 items)
        assert_eq!(body[0], 0xa4);
    }

    #[test]
    fn test_signed_transaction_structure() {
        let body = cbor_map(&[(cbor_uint(0), cbor_uint(0))]);
        let pubkey = vec![0xcc; 32];
        let signature = vec![0xdd; 64];
        let tx = build_signed_transaction(&body, &pubkey, &signature);

        // Should start with array header (0x83 = array of 3 items)
        assert_eq!(tx[0], 0x83);
        // Should end with CBOR true (0xf5)
        assert_eq!(*tx.last().unwrap(), 0xf5);
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/address_utxos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "tx_hash": "aaaa",
                    "tx_index": 0,
                    "value": "5000000"
                }
            ])))
            .mount(&server)
            .await;

        let provider = CardanoSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("addr1test", "addr1dest", "4000000")
            .await
            .unwrap();
        assert_eq!(fee.fee, DEFAULT_FEE_LOVELACE.to_string());
        assert_eq!(fee.symbol, "ADA");
    }

    #[tokio::test]
    async fn test_fee_estimation_no_utxos() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/address_utxos"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([])),
            )
            .mount(&server)
            .await;

        let provider = CardanoSweepProvider::new(&server.uri(), 10);
        let result = provider
            .estimate_transfer_fee("addr1test", "addr1dest", "4000000")
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_broadcast_success() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/submittx"))
            .respond_with(
                ResponseTemplate::new(202)
                    .set_body_string("\"abcdef1234567890abcdef1234567890\""),
            )
            .mount(&server)
            .await;

        let provider = CardanoSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Cardano".to_string(),
            raw_tx: "83a100008182008200f5".to_string(), // minimal valid hex
            from: "addr1test".to_string(),
            to: "addr1dest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "abcdef1234567890abcdef1234567890");
    }

    #[tokio::test]
    async fn test_broadcast_failure() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/submittx"))
            .respond_with(
                ResponseTemplate::new(400).set_body_string("Invalid transaction"),
            )
            .mount(&server)
            .await;

        let provider = CardanoSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Cardano".to_string(),
            raw_tx: "deadbeef".to_string(),
            from: "addr1test".to_string(),
            to: "addr1dest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(!result.success);
        assert!(result.message.is_some());
    }
}

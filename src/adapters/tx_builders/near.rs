use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// NEAR Protocol sweep provider using JSON-RPC.
///
/// NEAR implicit accounts use hex-encoded Ed25519 public keys as account IDs.
/// Transactions are Borsh-serialized, SHA-256 hashed, then Ed25519 signed.
pub struct NearSweepProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl NearSweepProvider {
    pub fn new(rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    async fn rpc_call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, DomainError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        });
        let resp: serde_json::Value = self.client.post_json(&self.rpc_url, &body).await?;
        if let Some(err) = resp.get("error") {
            let msg = err
                .get("data")
                .and_then(|d| d.as_str())
                .or_else(|| err.get("message").and_then(|m| m.as_str()))
                .unwrap_or("Unknown RPC error");
            return Err(DomainError::ProviderError {
                chain: "NEAR".to_string(),
                message: msg.to_string(),
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| DomainError::ProviderError {
                chain: "NEAR".to_string(),
                message: "Missing result in response".to_string(),
            })
    }

    /// Get the access key nonce for a given account and public key.
    async fn get_access_key_nonce(
        &self,
        account_id: &str,
        public_key_base58: &str,
    ) -> Result<u64, DomainError> {
        let result = self
            .rpc_call(
                "query",
                serde_json::json!({
                    "request_type": "view_access_key",
                    "finality": "final",
                    "account_id": account_id,
                    "public_key": format!("ed25519:{}", public_key_base58)
                }),
            )
            .await?;
        result
            .get("nonce")
            .and_then(|n| n.as_u64())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "NEAR".to_string(),
                message: "Could not get access key nonce".to_string(),
            })
    }

    /// Get the latest block hash from the network status.
    async fn get_latest_block_hash(&self) -> Result<String, DomainError> {
        let result = self
            .rpc_call("status", serde_json::json!([]))
            .await?;
        result
            .get("sync_info")
            .and_then(|s| s.get("latest_block_hash"))
            .and_then(|h| h.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "NEAR".to_string(),
                message: "Could not get latest block hash".to_string(),
            })
    }
}

/// Borsh-encode a string: u32 LE length + UTF-8 bytes.
fn borsh_encode_string(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

/// Build a Borsh-serialized NEAR transaction.
///
/// Transaction fields (in Borsh order):
///   signer_id: String
///   public_key: enum (0u8 for Ed25519 + 32 bytes)
///   nonce: u64
///   receiver_id: String
///   block_hash: [u8; 32]
///   actions: Vec<Action>
///
/// Action::Transfer = variant index 3, data = deposit (u128 LE)
fn build_borsh_transaction(
    signer_id: &str,
    public_key_bytes: &[u8; 32],
    nonce: u64,
    receiver_id: &str,
    block_hash: &[u8; 32],
    deposit: u128,
) -> Vec<u8> {
    let mut tx = Vec::new();

    // signer_id
    tx.extend_from_slice(&borsh_encode_string(signer_id));

    // public_key: enum variant 0 (Ed25519) + 32 bytes
    tx.push(0u8);
    tx.extend_from_slice(public_key_bytes);

    // nonce
    tx.extend_from_slice(&nonce.to_le_bytes());

    // receiver_id
    tx.extend_from_slice(&borsh_encode_string(receiver_id));

    // block_hash (32 bytes, raw)
    tx.extend_from_slice(block_hash);

    // actions: Vec<Action> with 1 element
    tx.extend_from_slice(&1u32.to_le_bytes()); // vec length

    // Action::Transfer = variant 3
    tx.push(3u8);
    // deposit: u128 LE
    tx.extend_from_slice(&deposit.to_le_bytes());

    tx
}

#[async_trait]
impl FeeEstimator for NearSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // NEAR transfer fee is ~0.00086 NEAR (860 TGas).
        // We use a conservative estimate of 0.001 NEAR = 1_000_000_000_000_000_000_000 yoctoNEAR.
        Ok(FeeEstimate {
            fee: "1000000000000000000000".to_string(), // 0.001 NEAR in yoctoNEAR
            symbol: "NEAR".to_string(),
            gas_price: Some("100 Tgas".to_string()),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for NearSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        _address_index: u32, // NEAR uses account index only
    ) -> Result<SignedTransaction, DomainError> {
        let deposit: u128 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "NEAR".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Derive Ed25519 key: m/44'/397'/account'
        let key_bytes = derive_all_hardened_key(seed, 44, 397, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let public_key_bytes: [u8; 32] = verifying_key.to_bytes();

        // Get the base58-encoded public key for the access key query
        let public_key_base58 = bs58::encode(&public_key_bytes).into_string();

        // Get nonce (must be incremented by 1 for the next transaction)
        let nonce = self.get_access_key_nonce(from, &public_key_base58).await? + 1;

        // Get latest block hash
        let block_hash_str = self.get_latest_block_hash().await?;
        let block_hash_bytes = bs58::decode(&block_hash_str).into_vec().map_err(|e| {
            DomainError::TransactionError {
                chain: "NEAR".to_string(),
                message: format!("Invalid block hash: {}", e),
            }
        })?;
        let block_hash: [u8; 32] =
            block_hash_bytes
                .try_into()
                .map_err(|_| DomainError::TransactionError {
                    chain: "NEAR".to_string(),
                    message: "Block hash is not 32 bytes".to_string(),
                })?;

        // Build the Borsh-serialized transaction
        let tx_bytes = build_borsh_transaction(
            from,
            &public_key_bytes,
            nonce,
            to,
            &block_hash,
            deposit,
        );

        // SHA-256 hash of the serialized transaction
        let tx_hash = Sha256::digest(&tx_bytes);

        // Sign the hash with Ed25519
        let signature = signing_key.sign(&tx_hash);

        // Build signed transaction bytes: borsh_tx + 0u8 (Ed25519 key type) + 64 bytes signature
        let mut signed_tx_bytes = tx_bytes;
        signed_tx_bytes.push(0u8); // Ed25519 key type
        signed_tx_bytes.extend_from_slice(&signature.to_bytes());

        // Encode as base64 for broadcast
        let tx_base64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &signed_tx_bytes,
        );

        Ok(SignedTransaction {
            chain: "NEAR".to_string(),
            raw_tx: tx_base64,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for NearSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let result = self
            .rpc_call(
                "broadcast_tx_commit",
                serde_json::json!([tx.raw_tx]),
            )
            .await;

        match result {
            Ok(val) => {
                let tx_hash = val
                    .get("transaction")
                    .and_then(|t| t.get("hash"))
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(BroadcastResult {
                    chain: "NEAR".to_string(),
                    tx_hash,
                    success: true,
                    message: None,
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "NEAR".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(format!("{}", e)),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let provider = NearSweepProvider::new("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("from.near", "to.near", "1000000000000000000000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "NEAR");
        assert_eq!(fee.fee, "1000000000000000000000");
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "broadcast_tx_commit"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "transaction": {
                        "hash": "6zgh2u9DqHHiXzdy9ouTP7oGky2T4nugqzqt9wJZwNFm",
                        "signer_id": "sender.near",
                        "receiver_id": "receiver.near"
                    },
                    "status": {
                        "SuccessValue": ""
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = NearSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "NEAR".to_string(),
            raw_tx: "base64encodedtx".to_string(),
            from: "sender.near".to_string(),
            to: "receiver.near".to_string(),
            amount: "1000000000000000000000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(
            result.tx_hash,
            "6zgh2u9DqHHiXzdy9ouTP7oGky2T4nugqzqt9wJZwNFm"
        );
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Derive the public key to construct the implicit account ID
        let key_bytes = derive_all_hardened_key(&seed, 44, 397, 0).unwrap();
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let public_key_bytes = signing_key.verifying_key().to_bytes();
        let from_account = hex::encode(public_key_bytes);
        let public_key_base58 = bs58::encode(&public_key_bytes).into_string();

        // Mock access key query
        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({
                "method": "query",
                "params": {
                    "request_type": "view_access_key",
                    "account_id": &from_account,
                    "public_key": format!("ed25519:{}", public_key_base58)
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "nonce": 42,
                    "permission": "FullAccess",
                    "block_height": 100000,
                    "block_hash": "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn"
                }
            })))
            .mount(&server)
            .await;

        // Mock status for latest block hash
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "status"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "sync_info": {
                        "latest_block_hash": "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn",
                        "latest_block_height": 100000
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = NearSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: "1000000000000000000000".to_string(),
            symbol: "NEAR".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        let to_account = "receiver.near";
        let tx = provider
            .build_transfer(
                &from_account,
                to_account,
                "1000000000000000000000000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "NEAR");
        assert_eq!(tx.from, from_account);
        assert_eq!(tx.to, to_account);
        assert!(!tx.raw_tx.is_empty());
        // Should be valid base64
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &tx.raw_tx,
        )
        .unwrap();
        // Minimum size: borsh tx overhead + 1 byte key type + 64 bytes signature
        assert!(decoded.len() > 64);
    }
}

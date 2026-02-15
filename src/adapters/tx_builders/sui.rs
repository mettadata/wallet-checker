use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::{Signer, SigningKey};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

type Blake2b256 = Blake2b<U32>;

/// Default gas budget for SUI transfers in MIST (conservative estimate).
const DEFAULT_GAS_BUDGET: u64 = 2_000_000;

/// SUI sweep provider using JSON-RPC 2.0.
///
/// Builds sweep transactions via `unsafe_payAllSui`, signs with intent-prefixed
/// Blake2b-256 hashing and Ed25519, and broadcasts via `sui_executeTransactionBlock`.
pub struct SuiSweepProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl SuiSweepProvider {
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
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("Unknown RPC error");
            return Err(DomainError::ProviderError {
                chain: "SUI".to_string(),
                message: msg.to_string(),
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| DomainError::ProviderError {
                chain: "SUI".to_string(),
                message: "Missing result in response".to_string(),
            })
    }

    /// Fetch all SUI coin object IDs owned by the given address.
    async fn get_coin_object_ids(&self, address: &str) -> Result<Vec<String>, DomainError> {
        let result = self
            .rpc_call(
                "suix_getCoins",
                serde_json::json!([address, "0x2::sui::SUI"]),
            )
            .await?;

        let coins = result
            .get("data")
            .and_then(|d| d.as_array())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "SUI".to_string(),
                message: "Could not parse coin objects from response".to_string(),
            })?;

        if coins.is_empty() {
            return Err(DomainError::TransactionError {
                chain: "SUI".to_string(),
                message: "No SUI coin objects found for address".to_string(),
            });
        }

        let ids: Vec<String> = coins
            .iter()
            .filter_map(|c| c.get("coinObjectId").and_then(|id| id.as_str()))
            .map(|s| s.to_string())
            .collect();

        Ok(ids)
    }

    /// Sign transaction bytes using SUI's intent-prefixed Ed25519 signing scheme.
    ///
    /// 1. Prepend intent prefix [0, 0, 0] (TransactionData intent) to raw tx bytes
    /// 2. Blake2b-256 hash the intent-prefixed message
    /// 3. Ed25519 sign the hash
    /// 4. Return serialized signature: scheme_flag(0x00) || sig(64) || pubkey(32)
    fn sign_transaction(
        tx_bytes: &[u8],
        signing_key: &SigningKey,
    ) -> Result<Vec<u8>, DomainError> {
        // Intent prefix for TransactionData
        let mut intent_msg = vec![0u8, 0, 0];
        intent_msg.extend_from_slice(tx_bytes);

        // Blake2b-256 hash
        let mut hasher = Blake2b256::new();
        hasher.update(&intent_msg);
        let digest = hasher.finalize();

        // Ed25519 sign the digest
        let signature = signing_key.sign(&digest);

        // Serialized signature: scheme_flag || signature || pubkey
        let pubkey = signing_key.verifying_key();
        let mut serialized = Vec::with_capacity(1 + 64 + 32);
        serialized.push(0x00); // Ed25519 scheme flag
        serialized.extend_from_slice(&signature.to_bytes());
        serialized.extend_from_slice(pubkey.as_bytes());

        Ok(serialized)
    }
}

#[async_trait]
impl FeeEstimator for SuiSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Fetch the reference gas price from the network
        let result = self
            .rpc_call("sui_getReferenceGasPrice", serde_json::json!([]))
            .await?;

        let gas_price = result
            .as_str()
            .unwrap_or("1000")
            .to_string();

        Ok(FeeEstimate {
            fee: DEFAULT_GAS_BUDGET.to_string(),
            symbol: "SUI".to_string(),
            gas_price: Some(format!("{} MIST/unit", gas_price)),
            gas_limit: Some(DEFAULT_GAS_BUDGET),
        })
    }
}

#[async_trait]
impl TransactionBuilder for SuiSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        _amount: &str, // ignored for sweep — sends all SUI
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        // Derive Ed25519 key: m/44'/784'/account'/0'/address_index'
        let key_bytes =
            derive_all_hardened_key_5(seed, 44, 784, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);

        // Get all SUI coin object IDs for this address
        let coin_ids = self.get_coin_object_ids(from).await?;

        // Build unsigned transaction via unsafe_payAllSui
        // Params: [signer, input_coins, recipient, gas_budget]
        let result = self
            .rpc_call(
                "unsafe_payAllSui",
                serde_json::json!([
                    from,
                    coin_ids,
                    to,
                    DEFAULT_GAS_BUDGET.to_string()
                ]),
            )
            .await?;

        let tx_bytes_b64 = result
            .get("txBytes")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::TransactionError {
                chain: "SUI".to_string(),
                message: "Missing txBytes in unsafe_payAllSui response".to_string(),
            })?;

        // Decode the transaction bytes
        let tx_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            tx_bytes_b64,
        )
        .map_err(|e| DomainError::TransactionError {
            chain: "SUI".to_string(),
            message: format!("Invalid base64 in txBytes: {}", e),
        })?;

        // Sign the transaction
        let serialized_sig = Self::sign_transaction(&tx_bytes, &signing_key)?;

        // Encode signature as base64
        let sig_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &serialized_sig,
        );

        // Pack tx_bytes + signature into the raw_tx field as JSON
        // The broadcaster will unpack these for sui_executeTransactionBlock
        let raw_tx = serde_json::json!({
            "txBytes": tx_bytes_b64,
            "signature": sig_b64
        })
        .to_string();

        Ok(SignedTransaction {
            chain: "SUI".to_string(),
            raw_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: "all".to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for SuiSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        // Unpack the signed transaction data
        let tx_data: serde_json::Value =
            serde_json::from_str(&tx.raw_tx).map_err(|e| DomainError::TransactionError {
                chain: "SUI".to_string(),
                message: format!("Invalid signed tx payload: {}", e),
            })?;

        let tx_bytes = tx_data
            .get("txBytes")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::TransactionError {
                chain: "SUI".to_string(),
                message: "Missing txBytes in signed payload".to_string(),
            })?;

        let signature = tx_data
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::TransactionError {
                chain: "SUI".to_string(),
                message: "Missing signature in signed payload".to_string(),
            })?;

        let result = self
            .rpc_call(
                "sui_executeTransactionBlock",
                serde_json::json!([
                    tx_bytes,
                    [signature],
                    {"showEffects": true},
                    "WaitForLocalExecution"
                ]),
            )
            .await;

        match result {
            Ok(val) => {
                let tx_hash = val
                    .get("digest")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string();

                let success = val
                    .get("effects")
                    .and_then(|e| e.get("status"))
                    .and_then(|s| s.get("status"))
                    .and_then(|s| s.as_str())
                    .map(|s| s == "success")
                    .unwrap_or(false);

                Ok(BroadcastResult {
                    chain: "SUI".to_string(),
                    tx_hash,
                    success,
                    message: if !success {
                        Some("Transaction effects indicate failure".to_string())
                    } else {
                        None
                    },
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "SUI".to_string(),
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
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "sui_getReferenceGasPrice"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "1000"
            })))
            .mount(&server)
            .await;

        let provider = SuiSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("0xfrom", "0xto", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "SUI");
        assert_eq!(fee.fee, DEFAULT_GAS_BUDGET.to_string());
        assert_eq!(fee.gas_price, Some("1000 MIST/unit".to_string()));
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock suix_getCoins
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "suix_getCoins"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "data": [
                        {
                            "coinType": "0x2::sui::SUI",
                            "coinObjectId": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                            "balance": "5000000000"
                        },
                        {
                            "coinType": "0x2::sui::SUI",
                            "coinObjectId": "0x1111111111111111111111111111111111111111111111111111111111111111",
                            "balance": "1000000000"
                        }
                    ],
                    "nextCursor": null,
                    "hasNextPage": false
                }
            })))
            .mount(&server)
            .await;

        // Mock unsafe_payAllSui — return fake base64-encoded tx bytes
        let fake_tx_bytes = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"fake_transaction_bytes_for_testing",
        );
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "unsafe_payAllSui"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "txBytes": fake_tx_bytes,
                    "gas": [{"objectId": "0xgas", "version": 1, "digest": "abc"}]
                }
            })))
            .mount(&server)
            .await;

        let provider = SuiSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: DEFAULT_GAS_BUDGET.to_string(),
            symbol: "SUI".to_string(),
            gas_price: Some("1000 MIST/unit".to_string()),
            gas_limit: Some(DEFAULT_GAS_BUDGET),
        };

        let tx = provider
            .build_transfer(
                "0xsender_address",
                "0xrecipient_address",
                "all",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "SUI");
        assert_eq!(tx.amount, "all");

        // Verify the raw_tx contains valid JSON with txBytes and signature
        let payload: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap();
        assert!(payload.get("txBytes").is_some());
        assert!(payload.get("signature").is_some());

        // Verify the signature is valid base64
        let sig_b64 = payload["signature"].as_str().unwrap();
        let sig_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            sig_b64,
        )
        .unwrap();
        // Should be 1 (scheme flag) + 64 (signature) + 32 (pubkey) = 97 bytes
        assert_eq!(sig_bytes.len(), 97);
        assert_eq!(sig_bytes[0], 0x00); // Ed25519 scheme flag
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "sui_executeTransactionBlock"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "digest": "7RxmRCPxjRmGKqTvRzFqXmNqBMcbJcNX8bQFUK7UJh2E",
                    "effects": {
                        "status": {
                            "status": "success"
                        },
                        "gasUsed": {
                            "computationCost": "1000000",
                            "storageCost": "988000",
                            "storageRebate": "978120"
                        }
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = SuiSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "SUI".to_string(),
            raw_tx: serde_json::json!({
                "txBytes": "dGVzdA==",
                "signature": "dGVzdHNpZw=="
            })
            .to_string(),
            from: "0xfrom".to_string(),
            to: "0xto".to_string(),
            amount: "all".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "7RxmRCPxjRmGKqTvRzFqXmNqBMcbJcNX8bQFUK7UJh2E");
        assert!(result.message.is_none());
    }
}

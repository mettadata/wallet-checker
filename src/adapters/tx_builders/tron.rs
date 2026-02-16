use async_trait::async_trait;
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_bip44_key;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// TRON sweep provider using TronGrid HTTP API.
/// Uses createtransaction endpoint to build raw tx, signs locally, broadcasts.
pub struct TronSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl TronSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }
}

#[async_trait]
impl FeeEstimator for TronSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // TRON native TRX transfers cost bandwidth, not TRX directly.
        // Each account gets 600 free bandwidth per day. A transfer costs ~270 bandwidth.
        // If no bandwidth, it costs ~0.1 TRX (100,000 sun).
        // We use a conservative estimate of 1 TRX (1,000,000 sun) to account for edge cases.
        Ok(FeeEstimate {
            fee: "1000000".to_string(), // 1 TRX in sun
            symbol: "TRX".to_string(),
            gas_price: Some("bandwidth".to_string()),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for TronSweepProvider {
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
        let amount_val: u64 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "TRON".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Use TronGrid to create the raw transaction
        let url = format!("{}/wallet/createtransaction", self.base_url);
        let body = serde_json::json!({
            "owner_address": from,
            "to_address": to,
            "amount": amount_val,
            "visible": true
        });

        let resp: serde_json::Value = self.client.post_json(&url, &body).await.map_err(|e| {
            DomainError::TransactionError {
                chain: "TRON".to_string(),
                message: format!("createtransaction failed: {}", e),
            }
        })?;

        // Check for error
        if let Some(err) = resp.get("Error") {
            return Err(DomainError::TransactionError {
                chain: "TRON".to_string(),
                message: err.as_str().unwrap_or("Unknown error").to_string(),
            });
        }

        let tx_id = resp.get("txID").and_then(|v| v.as_str()).ok_or_else(|| {
            DomainError::TransactionError {
                chain: "TRON".to_string(),
                message: "Missing txID in response".to_string(),
            }
        })?;

        // Sign the txID (which is the hash of the raw transaction)
        let tx_id_bytes = hex::decode(tx_id).map_err(|e| DomainError::TransactionError {
            chain: "TRON".to_string(),
            message: format!("Invalid txID hex: {}", e),
        })?;

        // Derive signing key: m/44'/195'/account'/0/index
        let signing_key = derive_bip44_key(seed, 44, 195, account_index, 0, address_index)?;

        let (signature, recid): (Signature, RecoveryId) = signing_key
            .sign_prehash(&tx_id_bytes)
            .map_err(|e| DomainError::TransactionError {
                chain: "TRON".to_string(),
                message: format!("Signing failed: {}", e),
            })?;

        // TRON signature format: r(32) + s(32) + v(1)
        let r = signature.r().to_bytes();
        let s = signature.s().to_bytes();
        let v = recid.to_byte() + 27; // TRON uses 27/28

        let mut sig_hex = hex::encode(r);
        sig_hex.push_str(&hex::encode(s));
        sig_hex.push_str(&hex::encode([v]));

        // Build the signed transaction JSON for broadcasting
        let mut signed_tx = resp.clone();
        signed_tx["signature"] = serde_json::json!([sig_hex]);

        Ok(SignedTransaction {
            chain: "TRON".to_string(),
            raw_tx: serde_json::to_string(&signed_tx).unwrap_or_default(),
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for TronSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/wallet/broadcasttransaction", self.base_url);

        let signed_tx: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap_or_default();

        let resp: serde_json::Value =
            self.client.post_json(&url, &signed_tx).await.map_err(|e| {
                DomainError::ProviderError {
                    chain: "TRON".to_string(),
                    message: format!("Broadcast failed: {}", e),
                }
            })?;

        let success = resp
            .get("result")
            .and_then(|r| r.as_bool())
            .unwrap_or(false);
        let tx_id = resp
            .get("txid")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let message = resp
            .get("message")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Ok(BroadcastResult {
            chain: "TRON".to_string(),
            tx_hash: tx_id,
            success,
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fee_estimation() {
        let provider = TronSweepProvider::new("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("TFrom", "TTo", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "TRX");
        assert_eq!(fee.fee, "1000000");
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/wallet/broadcasttransaction"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": true,
                "txid": "abc123"
            })))
            .mount(&server)
            .await;

        let provider = TronSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "TRON".to_string(),
            raw_tx: r#"{"txID":"abc","signature":["def"]}"#.to_string(),
            from: "TFrom".to_string(),
            to: "TTo".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "abc123");
    }
}

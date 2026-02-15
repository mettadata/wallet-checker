use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Aptos sweep provider using the Aptos REST API.
pub struct AptosSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl AptosSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    /// GET a JSON resource from the Aptos REST API.
    async fn get(&self, path: &str) -> Result<serde_json::Value, DomainError> {
        let url = format!("{}{}", self.base_url, path);
        self.client.get_json(&url).await
    }

    /// POST JSON to the Aptos REST API.
    async fn post(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, DomainError> {
        let url = format!("{}{}", self.base_url, path);
        self.client.post_json(&url, body).await
    }

    /// Fetch the account sequence number.
    async fn get_sequence_number(&self, address: &str) -> Result<u64, DomainError> {
        let resp = self.get(&format!("/accounts/{}", address)).await?;
        let seq_str = resp
            .get("sequence_number")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "Aptos".to_string(),
                message: "Missing sequence_number in account response".to_string(),
            })?;
        seq_str.parse().map_err(|e| DomainError::ProviderError {
            chain: "Aptos".to_string(),
            message: format!("Invalid sequence_number: {}", e),
        })
    }
}

#[async_trait]
impl FeeEstimator for AptosSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Conservative fixed fee: 100 octas/gas unit * 10 gas units = 1000 octas
        Ok(FeeEstimate {
            fee: "1000".to_string(),
            symbol: "APT".to_string(),
            gas_price: Some("100 octas/gas unit".to_string()),
            gas_limit: Some(10),
        })
    }
}

#[async_trait]
impl TransactionBuilder for AptosSweepProvider {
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
        // Derive Ed25519 key: m/44'/637'/account'/0'/address_index'
        let key_bytes =
            derive_all_hardened_key_5(seed, 44, 637, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key: VerifyingKey = (&signing_key).into();
        let public_key_hex = format!("0x{}", hex::encode(verifying_key.as_bytes()));

        // 1. Get account sequence number
        let sequence_number = self.get_sequence_number(from).await?;

        // 2. Build the transaction payload
        let expiration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| DomainError::TransactionError {
                chain: "Aptos".to_string(),
                message: format!("System time error: {}", e),
            })?
            .as_secs()
            + 600;

        let tx_payload = serde_json::json!({
            "sender": from,
            "sequence_number": sequence_number.to_string(),
            "max_gas_amount": "10000",
            "gas_unit_price": "100",
            "expiration_timestamp_secs": expiration.to_string(),
            "payload": {
                "type": "entry_function_payload",
                "function": "0x1::aptos_account::transfer",
                "type_arguments": [],
                "arguments": [to, amount]
            }
        });

        // 3. Encode the transaction via the REST API
        let encoded = self
            .post("/transactions/encode_submission", &tx_payload)
            .await?;
        let hex_str = encoded.as_str().ok_or_else(|| DomainError::TransactionError {
            chain: "Aptos".to_string(),
            message: "encode_submission did not return a hex string".to_string(),
        })?;

        // 4. Decode hex bytes (strip leading "0x" if present)
        let hex_clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        let bytes_to_sign = hex::decode(hex_clean).map_err(|e| DomainError::TransactionError {
            chain: "Aptos".to_string(),
            message: format!("Failed to decode BCS bytes: {}", e),
        })?;

        // 5. Sign with Ed25519
        let signature = signing_key.sign(&bytes_to_sign);
        let signature_hex = format!("0x{}", hex::encode(signature.to_bytes()));

        // 6. Build the signed submission payload (tx fields + signature)
        let mut signed_payload = tx_payload.clone();
        signed_payload["signature"] = serde_json::json!({
            "type": "ed25519_signature",
            "public_key": public_key_hex,
            "signature": signature_hex
        });

        // Store the full signed JSON as raw_tx for broadcasting
        let raw_tx = serde_json::to_string(&signed_payload).map_err(|e| {
            DomainError::TransactionError {
                chain: "Aptos".to_string(),
                message: format!("Failed to serialize signed tx: {}", e),
            }
        })?;

        Ok(SignedTransaction {
            chain: "Aptos".to_string(),
            raw_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for AptosSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let signed_payload: serde_json::Value =
            serde_json::from_str(&tx.raw_tx).map_err(|e| DomainError::TransactionError {
                chain: "Aptos".to_string(),
                message: format!("Failed to parse signed tx JSON: {}", e),
            })?;

        let result = self.post("/transactions", &signed_payload).await;

        match result {
            Ok(resp) => {
                let tx_hash = resp
                    .get("hash")
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(BroadcastResult {
                    chain: "Aptos".to_string(),
                    tx_hash,
                    success: true,
                    message: None,
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "Aptos".to_string(),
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
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let provider = AptosSweepProvider::new("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("0xfrom", "0xto", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "APT");
        assert_eq!(fee.fee, "1000");
        assert_eq!(fee.gas_price, Some("100 octas/gas unit".to_string()));
        assert_eq!(fee.gas_limit, Some(10));
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Derive the expected sender address from the test seed for account 0, address 0
        let key_bytes = derive_all_hardened_key_5(&seed, 44, 637, 0, 0, 0).unwrap();
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key: VerifyingKey = (&signing_key).into();
        let from_address = format!("0x{}", hex::encode(verifying_key.as_bytes()));

        // Mock GET /accounts/{address} -> sequence_number
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "sequence_number": "5",
                "authentication_key": from_address
            })))
            .mount(&server)
            .await;

        // Mock POST /transactions/encode_submission -> hex-encoded BCS bytes
        Mock::given(method("POST"))
            .and(path("/transactions/encode_submission"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!("0xdeadbeef01020304050607080910")),
            )
            .mount(&server)
            .await;

        let provider = AptosSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: "1000".to_string(),
            symbol: "APT".to_string(),
            gas_price: Some("100 octas/gas unit".to_string()),
            gas_limit: Some(10),
        };

        let to_address = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        let tx = provider
            .build_transfer(
                &from_address,
                to_address,
                "100000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Aptos");
        assert_eq!(tx.from, from_address);
        assert_eq!(tx.to, to_address);
        assert_eq!(tx.amount, "100000");

        // raw_tx should be valid JSON containing the signature
        let parsed: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap();
        assert!(parsed.get("signature").is_some());
        assert_eq!(
            parsed["signature"]["type"].as_str().unwrap(),
            "ed25519_signature"
        );
        assert!(parsed["signature"]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("0x"));
        assert!(parsed["signature"]["signature"]
            .as_str()
            .unwrap()
            .starts_with("0x"));
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transactions"))
            .and(body_partial_json(serde_json::json!({
                "signature": { "type": "ed25519_signature" }
            })))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "hash": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                "sender": "0x1",
                "sequence_number": "0",
                "payload": {}
            })))
            .mount(&server)
            .await;

        let provider = AptosSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Aptos".to_string(),
            raw_tx: serde_json::to_string(&serde_json::json!({
                "sender": "0x1",
                "sequence_number": "0",
                "max_gas_amount": "10000",
                "gas_unit_price": "100",
                "expiration_timestamp_secs": "9999999999",
                "payload": {
                    "type": "entry_function_payload",
                    "function": "0x1::aptos_account::transfer",
                    "type_arguments": [],
                    "arguments": ["0x2", "100000"]
                },
                "signature": {
                    "type": "ed25519_signature",
                    "public_key": "0xaabbccdd",
                    "signature": "0x11223344"
                }
            }))
            .unwrap(),
            from: "0x1".to_string(),
            to: "0x2".to_string(),
            amount: "100000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(
            result.tx_hash,
            "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        );
    }
}

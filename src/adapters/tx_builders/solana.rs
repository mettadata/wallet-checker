use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};

use crate::adapters::chains::solana::SolanaPathType;
use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::{derive_all_hardened_key, derive_all_hardened_key_4};
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Solana sweep provider using JSON-RPC.
pub struct SolanaSweepProvider {
    rpc_url: String,
    client: RateLimitedClient,
    path_type: SolanaPathType,
}

impl SolanaSweepProvider {
    pub fn new(rpc_url: &str, rate_limit: u32, path_type: SolanaPathType) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: RateLimitedClient::new(rate_limit),
            path_type,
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
                chain: "Solana".to_string(),
                message: msg.to_string(),
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| DomainError::ProviderError {
                chain: "Solana".to_string(),
                message: "Missing result in response".to_string(),
            })
    }

    async fn get_recent_blockhash(&self) -> Result<String, DomainError> {
        let result = self
            .rpc_call("getLatestBlockhash", serde_json::json!([]))
            .await?;
        result
            .get("value")
            .and_then(|v| v.get("blockhash"))
            .and_then(|b| b.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "Solana".to_string(),
                message: "Could not get blockhash".to_string(),
            })
    }
}

#[async_trait]
impl FeeEstimator for SolanaSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Solana base fee: 5000 lamports per signature (standard transfer = 1 signature)
        // Priority fees may add more but 5000 is the minimum
        Ok(FeeEstimate {
            fee: "5000".to_string(), // 5000 lamports
            symbol: "SOL".to_string(),
            gas_price: Some("5000 lamports/sig".to_string()),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for SolanaSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        _address_index: u32, // Solana uses account index only
    ) -> Result<SignedTransaction, DomainError> {
        let amount_lamports: u64 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "Solana".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Derive Ed25519 key based on path type
        let key_bytes = match self.path_type {
            SolanaPathType::Phantom => derive_all_hardened_key_4(seed, 44, 501, account_index, 0)?,
            SolanaPathType::Legacy => derive_all_hardened_key(seed, 44, 501, account_index)?,
        };
        let signing_key = SigningKey::from_bytes(&key_bytes);

        // Get recent blockhash
        let blockhash = self.get_recent_blockhash().await?;
        let blockhash_bytes =
            bs58::decode(&blockhash)
                .into_vec()
                .map_err(|e| DomainError::TransactionError {
                    chain: "Solana".to_string(),
                    message: format!("Invalid blockhash: {}", e),
                })?;

        // Decode addresses
        let from_bytes =
            bs58::decode(from)
                .into_vec()
                .map_err(|e| DomainError::TransactionError {
                    chain: "Solana".to_string(),
                    message: format!("Invalid from address: {}", e),
                })?;
        let to_bytes = bs58::decode(to)
            .into_vec()
            .map_err(|e| DomainError::TransactionError {
                chain: "Solana".to_string(),
                message: format!("Invalid to address: {}", e),
            })?;

        // System Program ID (all zeros)
        let system_program = [0u8; 32];

        // Build the transaction message
        // Message format:
        //   header: num_required_signatures(1), num_readonly_signed(0), num_readonly_unsigned(1)
        //   account_keys: [from, to, system_program]
        //   recent_blockhash: 32 bytes
        //   instructions: [transfer instruction]

        let mut message = vec![
            1u8, // num_required_signatures
            0,   // num_readonly_signed_accounts
            1,   // num_readonly_unsigned_accounts (system program)
            3,   // Compact array: 3 account keys
        ];
        message.extend_from_slice(&from_bytes);
        message.extend_from_slice(&to_bytes);
        message.extend_from_slice(&system_program);

        // Recent blockhash
        message.extend_from_slice(&blockhash_bytes);

        // Compact array: 1 instruction
        message.push(1);

        // Instruction: SystemProgram::Transfer
        message.push(2); // program_id_index (index 2 = system program)
        message.push(2); // compact array: 2 account indexes
        message.push(0); // from (index 0)
        message.push(1); // to (index 1)

        // Data: Transfer instruction (index 2 = transfer, then u64 LE amount)
        let mut instruction_data = Vec::new();
        instruction_data.extend_from_slice(&2u32.to_le_bytes()); // Transfer instruction index
        instruction_data.extend_from_slice(&amount_lamports.to_le_bytes());

        // Compact array for instruction data length
        message.push(instruction_data.len() as u8);
        message.extend_from_slice(&instruction_data);

        // Sign the message
        let signature = signing_key.sign(&message);

        // Build the full transaction
        // Format: compact_array(signatures) + message
        let mut tx_bytes = Vec::new();
        tx_bytes.push(1); // compact array: 1 signature
        tx_bytes.extend_from_slice(&signature.to_bytes());
        tx_bytes.extend_from_slice(&message);

        // Solana expects base64-encoded transaction for sendTransaction
        let tx_base64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &tx_bytes);

        Ok(SignedTransaction {
            chain: "Solana".to_string(),
            raw_tx: tx_base64,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for SolanaSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let result = self
            .rpc_call(
                "sendTransaction",
                serde_json::json!([tx.raw_tx, {"encoding": "base64"}]),
            )
            .await;

        match result {
            Ok(val) => {
                let tx_hash = val.as_str().unwrap_or("").to_string();
                Ok(BroadcastResult {
                    chain: "Solana".to_string(),
                    tx_hash,
                    success: true,
                    message: None,
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "Solana".to_string(),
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
        let provider = SolanaSweepProvider::new("https://example.com", 10, SolanaPathType::Phantom);
        let fee = provider
            .estimate_transfer_fee("From", "To", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "SOL");
        assert_eq!(fee.fee, "5000");
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock getLatestBlockhash
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getLatestBlockhash"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "value": {
                        "blockhash": "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn",
                        "lastValidBlockHeight": 100000
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = SolanaSweepProvider::new(&server.uri(), 10, SolanaPathType::Phantom);
        let fee = FeeEstimate {
            fee: "5000".to_string(),
            symbol: "SOL".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        let tx = provider
            .build_transfer(
                "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g",
                "3yMXnF7dWrhCBFDXf1jodRep3RpGUi8sAfBgoTcUFhpj",
                "1000000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Solana");
        assert!(!tx.raw_tx.is_empty());
        // Should be valid base64
        assert!(
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &tx.raw_tx).is_ok()
        );
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "sendTransaction"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
            })))
            .mount(&server)
            .await;

        let provider = SolanaSweepProvider::new(&server.uri(), 10, SolanaPathType::Phantom);
        let tx = SignedTransaction {
            chain: "Solana".to_string(),
            raw_tx: "base64encodedtx".to_string(),
            from: "From".to_string(),
            to: "To".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert!(!result.tx_hash.is_empty());
    }
}

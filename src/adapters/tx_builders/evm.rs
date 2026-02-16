use async_trait::async_trait;
use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
use sha3::{Digest, Keccak256};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_bip44_key;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// EVM sweep provider implementing fee estimation, tx building, and broadcasting.
/// Supports EIP-1559 (type 2) transactions for all EVM chains.
pub struct EvmSweepProvider {
    chain_name: String,
    chain_symbol: String,
    chain_id: u64,
    rpc_url: String,
    client: RateLimitedClient,
}

impl EvmSweepProvider {
    pub fn new(
        chain_name: &str,
        chain_symbol: &str,
        chain_id: u64,
        rpc_url: &str,
        rate_limit: u32,
    ) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            chain_id,
            rpc_url: rpc_url.to_string(),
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
                chain: self.chain_name.clone(),
                message: msg.to_string(),
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: "Missing result in RPC response".to_string(),
            })
    }

    async fn get_nonce(&self, address: &str) -> Result<u64, DomainError> {
        let result = self
            .rpc_call(
                "eth_getTransactionCount",
                serde_json::json!([address, "pending"]),
            )
            .await?;
        let hex = result.as_str().ok_or_else(|| DomainError::ProviderError {
            chain: self.chain_name.clone(),
            message: "Invalid nonce response".to_string(),
        })?;
        u64::from_str_radix(hex.trim_start_matches("0x"), 16).map_err(|e| {
            DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Failed to parse nonce: {}", e),
            }
        })
    }

    async fn get_max_priority_fee(&self) -> Result<u128, DomainError> {
        let result = self
            .rpc_call("eth_maxPriorityFeePerGas", serde_json::json!([]))
            .await?;
        let hex = result.as_str().ok_or_else(|| DomainError::ProviderError {
            chain: self.chain_name.clone(),
            message: "Invalid maxPriorityFeePerGas response".to_string(),
        })?;
        u128::from_str_radix(hex.trim_start_matches("0x"), 16).map_err(|e| {
            DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Failed to parse priority fee: {}", e),
            }
        })
    }

    async fn get_base_fee(&self) -> Result<u128, DomainError> {
        let result = self
            .rpc_call("eth_getBlockByNumber", serde_json::json!(["latest", false]))
            .await?;
        let base_fee_hex = result
            .get("baseFeePerGas")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: "No baseFeePerGas in block".to_string(),
            })?;
        u128::from_str_radix(base_fee_hex.trim_start_matches("0x"), 16).map_err(|e| {
            DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Failed to parse base fee: {}", e),
            }
        })
    }
}

#[async_trait]
impl FeeEstimator for EvmSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        let gas_limit: u64 = 21_000; // Native ETH transfer
        let base_fee = self.get_base_fee().await?;
        let priority_fee = self.get_max_priority_fee().await?;

        // max_fee_per_gas = 2 * base_fee + priority_fee (buffer for next block)
        let max_fee_per_gas = base_fee.saturating_mul(2).saturating_add(priority_fee);
        let estimated_fee = max_fee_per_gas.saturating_mul(gas_limit as u128);

        Ok(FeeEstimate {
            fee: estimated_fee.to_string(),
            symbol: self.chain_symbol.clone(),
            gas_price: Some(max_fee_per_gas.to_string()),
            gas_limit: Some(gas_limit),
        })
    }
}

#[async_trait]
impl TransactionBuilder for EvmSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        let nonce = self.get_nonce(from).await?;
        let base_fee = self.get_base_fee().await?;
        let priority_fee = self.get_max_priority_fee().await?;
        let max_fee_per_gas = base_fee.saturating_mul(2).saturating_add(priority_fee);
        let gas_limit = fee.gas_limit.unwrap_or(21_000);

        let value = amount
            .parse::<u128>()
            .map_err(|e| DomainError::TransactionError {
                chain: self.chain_name.clone(),
                message: format!("Invalid amount: {}", e),
            })?;

        // Derive signing key using BIP-44 path: m/44'/60'/account'/0/index
        let signing_key = derive_bip44_key(seed, 44, 60, account_index, 0, address_index)?;

        // Build EIP-1559 (type 2) transaction
        let raw_tx = encode_eip1559_tx(
            self.chain_id,
            nonce,
            priority_fee,
            max_fee_per_gas,
            gas_limit,
            to,
            value,
            &signing_key,
        )?;

        Ok(SignedTransaction {
            chain: self.chain_name.clone(),
            raw_tx: format!("0x{}", hex::encode(&raw_tx)),
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for EvmSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let result = self
            .rpc_call("eth_sendRawTransaction", serde_json::json!([&tx.raw_tx]))
            .await;

        match result {
            Ok(val) => {
                let tx_hash = val.as_str().unwrap_or("").to_string();
                Ok(BroadcastResult {
                    chain: self.chain_name.clone(),
                    tx_hash,
                    success: true,
                    message: None,
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: self.chain_name.clone(),
                tx_hash: String::new(),
                success: false,
                message: Some(format!("{}", e)),
            }),
        }
    }
}

/// RLP-encode and sign an EIP-1559 (type 2) transaction.
#[allow(clippy::too_many_arguments)]
fn encode_eip1559_tx(
    chain_id: u64,
    nonce: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas_limit: u64,
    to: &str,
    value: u128,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, DomainError> {
    // Decode the 'to' address (strip 0x prefix)
    let to_bytes =
        hex::decode(to.trim_start_matches("0x")).map_err(|e| DomainError::TransactionError {
            chain: "EVM".to_string(),
            message: format!("Invalid to address: {}", e),
        })?;

    // EIP-1559 unsigned tx payload:
    // [chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, access_list]
    let unsigned_payload = {
        let mut stream = rlp::RlpStream::new_list(9);
        stream.append(&chain_id);
        stream.append(&nonce);
        stream.append(&max_priority_fee_per_gas);
        stream.append(&max_fee_per_gas);
        stream.append(&gas_limit);
        stream.append(&to_bytes);
        stream.append(&value);
        stream.append(&Vec::<u8>::new()); // data (empty for native transfer)
        stream.begin_list(0); // access_list (empty)
        stream.out().to_vec()
    };

    // Hash: keccak256(0x02 || RLP(unsigned_fields))
    let mut signing_input = vec![0x02u8];
    signing_input.extend_from_slice(&unsigned_payload);
    let hash = Keccak256::digest(&signing_input);

    // Sign the hash
    let (signature, recid): (Signature, RecoveryId) =
        signing_key
            .sign_prehash(&hash)
            .map_err(|e| DomainError::TransactionError {
                chain: "EVM".to_string(),
                message: format!("Signing failed: {}", e),
            })?;

    let r = signature.r().to_bytes();
    let s = signature.s().to_bytes();
    let v = recid.to_byte(); // 0 or 1

    // Signed tx: 0x02 || RLP([chain_id, nonce, max_priority_fee, max_fee, gas_limit, to, value, data, access_list, v, r, s])
    let signed_payload = {
        let mut stream = rlp::RlpStream::new_list(12);
        stream.append(&chain_id);
        stream.append(&nonce);
        stream.append(&max_priority_fee_per_gas);
        stream.append(&max_fee_per_gas);
        stream.append(&gas_limit);
        stream.append(&to_bytes);
        stream.append(&value);
        stream.append(&Vec::<u8>::new()); // data
        stream.begin_list(0); // access_list
        stream.append(&(v as u64));
        stream.append(&(r.as_ref() as &[u8]));
        stream.append(&(s.as_ref() as &[u8]));
        stream.out().to_vec()
    };

    let mut result = vec![0x02u8];
    result.extend_from_slice(&signed_payload);
    Ok(result)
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

        // Mock eth_getBlockByNumber
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_getBlockByNumber"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "baseFeePerGas": "0x3b9aca00" // 1 gwei
                }
            })))
            .mount(&server)
            .await;

        // Mock eth_maxPriorityFeePerGas
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_maxPriorityFeePerGas"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "0x3b9aca00" // 1 gwei
            })))
            .mount(&server)
            .await;

        let provider = EvmSweepProvider::new("Ethereum", "ETH", 1, &server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("0x0", "0x1", "1000")
            .await
            .unwrap();

        assert_eq!(fee.gas_limit, Some(21_000));
        assert_eq!(fee.symbol, "ETH");
        // max_fee = 2 * 1gwei + 1gwei = 3gwei; total = 3gwei * 21000 = 63000 gwei = 63_000_000_000_000 wei
        let fee_val: u128 = fee.fee.parse().unwrap();
        assert_eq!(fee_val, 63_000_000_000_000);
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_sendRawTransaction"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "0xabc123"
            })))
            .mount(&server)
            .await;

        let provider = EvmSweepProvider::new("Ethereum", "ETH", 1, &server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Ethereum".to_string(),
            raw_tx: "0x02deadbeef".to_string(),
            from: "0x0".to_string(),
            to: "0x1".to_string(),
            amount: "1000".to_string(),
        };
        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "0xabc123");
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock eth_getTransactionCount
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_getTransactionCount"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "result": "0x0"
            })))
            .mount(&server)
            .await;

        // Mock eth_getBlockByNumber
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_getBlockByNumber"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1,
                "result": { "baseFeePerGas": "0x3b9aca00" }
            })))
            .mount(&server)
            .await;

        // Mock eth_maxPriorityFeePerGas
        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "eth_maxPriorityFeePerGas"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "result": "0x3b9aca00"
            })))
            .mount(&server)
            .await;

        let provider = EvmSweepProvider::new("Ethereum", "ETH", 1, &server.uri(), 10);
        let fee = FeeEstimate {
            fee: "63000000000000".to_string(),
            symbol: "ETH".to_string(),
            gas_price: Some("3000000000".to_string()),
            gas_limit: Some(21_000),
        };

        let tx = provider
            .build_transfer(
                "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
                "1000000000000000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Ethereum");
        assert!(tx.raw_tx.starts_with("0x02"));
        assert_eq!(tx.amount, "1000000000000000");
    }

    #[test]
    fn test_eip1559_encoding_produces_valid_bytes() {
        let seed = test_seed();
        let signing_key = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();

        let raw = encode_eip1559_tx(
            1,             // chain_id
            0,             // nonce
            1_000_000_000, // priority fee (1 gwei)
            3_000_000_000, // max fee (3 gwei)
            21_000,        // gas limit
            "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
            1_000_000_000_000_000, // 0.001 ETH
            &signing_key,
        )
        .unwrap();

        // Should start with 0x02 (EIP-1559 type)
        assert_eq!(raw[0], 0x02);
        assert!(raw.len() > 100); // Reasonable transaction size
    }
}

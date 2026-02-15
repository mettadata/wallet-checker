use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// EVM JSON-RPC balance provider using eth_getBalance.
/// Works with any standard Ethereum JSON-RPC endpoint — no API key required.
pub struct EvmRpcProvider {
    chain_name: String,
    chain_symbol: String,
    rpc_url: String,
    client: RateLimitedClient,
}

impl EvmRpcProvider {
    pub fn new(chain_name: &str, chain_symbol: &str, rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            rpc_url: rpc_url.to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }
}

#[async_trait]
impl BalanceFetcher for EvmRpcProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getBalance",
            "params": [address, "latest"]
        });

        let resp: serde_json::Value = self.client.post_json(&self.rpc_url, &body).await?;

        let balance_hex = resp
            .get("result")
            .and_then(|r| r.as_str())
            .ok_or_else(|| {
                let err_msg = resp
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("Unknown RPC error");
                DomainError::ProviderError {
                    chain: self.chain_name.clone(),
                    message: err_msg.to_string(),
                }
            })?;

        // Convert hex balance (wei) to decimal string
        let balance_wei = u128::from_str_radix(balance_hex.trim_start_matches("0x"), 16)
            .unwrap_or(0);

        Ok(BalanceResult {
            chain: self.chain_name.clone(),
            address: address.to_string(),
            native_balance: balance_wei.to_string(),
            native_symbol: self.chain_symbol.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_evm_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({"method": "eth_getBalance"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "0xde0b6b3a7640000"  // 1 ETH in wei
            })))
            .mount(&server)
            .await;

        let provider = EvmRpcProvider::new("Ethereum", "ETH", &server.uri(), 10);
        let result = provider.fetch_balance("0xABC123").await.unwrap();
        assert_eq!(result.native_balance, "1000000000000000000");
        assert_eq!(result.native_symbol, "ETH");
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({"method": "eth_getBalance"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "0x0"
            })))
            .mount(&server)
            .await;

        let provider = EvmRpcProvider::new("Ethereum", "ETH", &server.uri(), 10);
        let result = provider.fetch_balance("0xDEAD").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_rpc_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32000, "message": "execution reverted"}
            })))
            .mount(&server)
            .await;

        let provider = EvmRpcProvider::new("Ethereum", "ETH", &server.uri(), 10);
        let result = provider.fetch_balance("0xBAD").await;
        assert!(result.is_err());
    }
}

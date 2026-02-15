use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// SUI JSON-RPC provider for balance lookups.
pub struct SuiRpcProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl SuiRpcProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://fullnode.mainnet.sui.io", 3)
    }
}

#[async_trait]
impl BalanceFetcher for SuiRpcProvider {
    fn chain_name(&self) -> &str {
        "SUI"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "suix_getBalance",
            "params": [address, "0x2::sui::SUI"]
        });

        let resp = self.client.post_json(&self.base_url, &body).await?;

        let balance = resp
            .get("result")
            .and_then(|r| r.get("totalBalance"))
            .and_then(|b| b.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "SUI".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "SUI".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_sui_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "result": {
                    "coinType": "0x2::sui::SUI",
                    "coinObjectCount": 1,
                    "totalBalance": "1000000000",
                    "lockedBalance": {}
                },
                "id": 1
            })))
            .mount(&server)
            .await;

        let provider = SuiRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("0xtest").await.unwrap();
        assert_eq!(result.native_balance, "1000000000");
        assert_eq!(result.native_symbol, "SUI");
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "result": {
                    "coinType": "0x2::sui::SUI",
                    "coinObjectCount": 0,
                    "totalBalance": "0",
                    "lockedBalance": {}
                },
                "id": 1
            })))
            .mount(&server)
            .await;

        let provider = SuiRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("0xempty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

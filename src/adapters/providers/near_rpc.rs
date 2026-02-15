use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// NEAR Protocol JSON-RPC provider.
pub struct NearRpcProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl NearRpcProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://rpc.mainnet.near.org", 3)
    }
}

#[async_trait]
impl BalanceFetcher for NearRpcProvider {
    fn chain_name(&self) -> &str {
        "NEAR"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "1",
            "method": "query",
            "params": {
                "request_type": "view_account",
                "finality": "final",
                "account_id": address
            }
        });

        let resp = self.client.post_json(&self.base_url, &body).await?;

        let balance = resp
            .get("result")
            .and_then(|r| r.get("amount"))
            .and_then(|a| a.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "NEAR".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "NEAR".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_near_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "result": {
                    "amount": "999788200694421800000000",
                    "locked": "0",
                    "storage_usage": 410,
                    "block_height": 187440904,
                    "block_hash": "abc123"
                },
                "id": "1"
            })))
            .mount(&server)
            .await;

        let provider = NearRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("test.near").await.unwrap();
        assert_eq!(result.native_balance, "999788200694421800000000");
        assert_eq!(result.native_symbol, "NEAR");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "error": {
                    "name": "HANDLER_ERROR",
                    "cause": {
                        "name": "UNKNOWN_ACCOUNT"
                    }
                },
                "id": "1"
            })))
            .mount(&server)
            .await;

        let provider = NearRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("nonexistent").await.unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

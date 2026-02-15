use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// TON Center API provider for balance lookups.
pub struct TonApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl TonApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://toncenter.com/api/v2", 1)
    }
}

#[async_trait]
impl BalanceFetcher for TonApiProvider {
    fn chain_name(&self) -> &str {
        "TON"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/getAddressBalance?address={}", self.base_url, address);
        let resp: serde_json::Value = self.client.get_json(&url).await?;

        let balance = resp
            .get("result")
            .and_then(|r| r.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "TON".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "TON".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_ton_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getAddressBalance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": "5000000000"
            })))
            .mount(&server)
            .await;

        let provider = TonApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("EQtest").await.unwrap();
        assert_eq!(result.native_balance, "5000000000");
        assert_eq!(result.native_symbol, "TON");
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getAddressBalance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": "0"
            })))
            .mount(&server)
            .await;

        let provider = TonApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("EQempty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// TronGrid API client for TRON balance lookups.
pub struct TronApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl TronApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.trongrid.io", 5)
    }
}

#[derive(Deserialize, Debug)]
struct TronAccountResponse {
    #[serde(default)]
    balance: Option<u64>,
    #[serde(default)]
    address: Option<String>,
}

#[async_trait]
impl BalanceFetcher for TronApiProvider {
    fn chain_name(&self) -> &str {
        "TRON"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!(
            "{}/v1/accounts/{}",
            self.base_url, address
        );

        // TronGrid returns a wrapper with `data` array
        let resp: serde_json::Value = self.client.get_json(&url).await?;

        let balance = resp
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|arr| arr.first())
            .and_then(|acct| acct.get("balance"))
            .and_then(|b| b.as_u64())
            .unwrap_or(0);

        Ok(BalanceResult {
            chain: "TRON".to_string(),
            address: address.to_string(),
            native_balance: balance.to_string(),
            native_symbol: "TRX".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_tron_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/accounts/TTestAddr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{
                    "balance": 15000000,
                    "address": "TTestAddr",
                    "create_time": 1600000000000u64
                }],
                "success": true
            })))
            .mount(&server)
            .await;

        let provider = TronApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("TTestAddr").await.unwrap();
        assert_eq!(result.native_balance, "15000000");
        assert_eq!(result.native_symbol, "TRX");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/accounts/TNotFound"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [],
                "success": true
            })))
            .mount(&server)
            .await;

        let provider = TronApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("TNotFound").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

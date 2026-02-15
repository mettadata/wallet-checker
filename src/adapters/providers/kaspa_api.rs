use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Kaspa REST API provider for balance lookups.
///
/// Uses the official Kaspa REST API at https://api.kaspa.org.
/// Balance is returned in sompi (1 KAS = 100,000,000 sompi).
pub struct KaspaApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl KaspaApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.kaspa.org", 5)
    }
}

#[derive(Deserialize, Debug)]
struct KaspaBalanceResponse {
    #[allow(dead_code)]
    address: Option<String>,
    balance: u64,
}

#[async_trait]
impl BalanceFetcher for KaspaApiProvider {
    fn chain_name(&self) -> &str {
        "Kaspa"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/addresses/{}/balance", self.base_url, address);
        let resp = self.client.get(&url).await?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(BalanceResult {
                chain: "Kaspa".to_string(),
                address: address.to_string(),
                native_balance: "0".to_string(),
                native_symbol: "KAS".to_string(),
            });
        }

        if !status.is_success() {
            return Err(DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: format!("HTTP {}", status),
            });
        }

        let balance_resp: KaspaBalanceResponse =
            resp.json().await.map_err(|e| DomainError::ProviderError {
                chain: "Kaspa".to_string(),
                message: format!("JSON parse error: {}", e),
            })?;

        Ok(BalanceResult {
            chain: "Kaspa".to_string(),
            address: address.to_string(),
            native_balance: balance_resp.balance.to_string(),
            native_symbol: "KAS".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_parse_balance_response() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/addresses/kaspa:qtest123/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "kaspa:qtest123",
                "balance": 500000000
            })))
            .mount(&server)
            .await;

        let provider = KaspaApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("kaspa:qtest123").await.unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "KAS");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/addresses/kaspa:qempty/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "kaspa:qempty",
                "balance": 0
            })))
            .mount(&server)
            .await;

        let provider = KaspaApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("kaspa:qempty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_404_returns_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/addresses/kaspa:qnotfound/balance"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let provider = KaspaApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("kaspa:qnotfound").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_chain_name() {
        let provider = KaspaApiProvider::default_provider();
        assert_eq!(provider.chain_name(), "Kaspa");
    }
}

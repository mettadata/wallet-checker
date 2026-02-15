use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Koios API client for Cardano balance lookups.
/// Koios is a free, open-source API for Cardano (api.koios.rest).
pub struct CardanoApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl CardanoApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.koios.rest/api/v1", 3)
    }
}

#[async_trait]
impl BalanceFetcher for CardanoApiProvider {
    fn chain_name(&self) -> &str {
        "Cardano"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address_info", self.base_url);

        // Koios uses POST with _address parameter
        let body = serde_json::json!({
            "_addresses": [address]
        });

        let resp = self.client.post_json(&url, &body).await?;

        // Response is an array of address info objects
        let balance = resp
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|info| info.get("balance"))
            .and_then(|b| b.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "Cardano".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "ADA".to_string(),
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

        Mock::given(method("POST"))
            .and(path("/address_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "address": "addr1test",
                    "balance": "5000000",
                    "stake_address": "stake1test",
                    "utxo_set": []
                }
            ])))
            .mount(&server)
            .await;

        let provider = CardanoApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("addr1test").await.unwrap();
        assert_eq!(result.native_balance, "5000000");
        assert_eq!(result.native_symbol, "ADA");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_empty_response() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/address_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;

        let provider = CardanoApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("addr1empty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance_address() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/address_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {
                    "address": "addr1zero",
                    "balance": "0",
                    "stake_address": null,
                    "utxo_set": []
                }
            ])))
            .mount(&server)
            .await;

        let provider = CardanoApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("addr1zero").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

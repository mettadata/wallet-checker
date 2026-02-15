use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Monero balance provider using xmrchain.net block explorer API.
///
/// Note: Monero is a privacy coin. True balance lookups require the private view key.
/// This provider is scan-only and returns "0" balance since we cannot determine actual
/// balances from a public explorer without the view key. The scanner will still derive
/// and list addresses for record-keeping purposes.
pub struct MoneroApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl MoneroApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://xmrchain.net/api", 1)
    }
}

#[async_trait]
impl BalanceFetcher for MoneroApiProvider {
    fn chain_name(&self) -> &str {
        "Monero"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        // Attempt to query the explorer for any outputs associated with this address.
        // Without a valid view key, the explorer cannot return balance information,
        // so we always expect this to return "0" or fail gracefully.
        let url = format!(
            "{}/outputs?address={}&viewkey=none&page=0&limit=1",
            self.base_url, address
        );

        // Try the request but don't fail the scan if the explorer is unavailable
        // or rejects our request (which it will without a real view key).
        let balance = match self.client.get_json::<serde_json::Value>(&url).await {
            Ok(resp) => {
                // If somehow we get a response with outputs, report it
                resp.get("total_received")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0")
                    .to_string()
            }
            Err(_) => {
                // Expected: explorer cannot provide balance without view key
                "0".to_string()
            }
        };

        Ok(BalanceResult {
            chain: "Monero".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "XMR".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_monero_balance_with_response() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/outputs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_received": "1000000000000",
                "outputs": []
            })))
            .mount(&server)
            .await;

        let provider = MoneroApiProvider::new(&server.uri(), 10);
        let result = provider
            .fetch_balance("4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skQNBYtKQQ9eBigVTod1BEF8n7JXCLaEhpYq9MG6Amn8b6vSAj")
            .await
            .unwrap();
        assert_eq!(result.native_balance, "1000000000000");
        assert_eq!(result.native_symbol, "XMR");
        assert_eq!(result.chain, "Monero");
    }

    #[tokio::test]
    async fn test_fetch_monero_balance_explorer_error() {
        let server = MockServer::start().await;

        // Explorer returns an error (expected without view key)
        Mock::given(method("GET"))
            .and(path("/outputs"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "Invalid view key"
            })))
            .mount(&server)
            .await;

        let provider = MoneroApiProvider::new(&server.uri(), 10);
        let result = provider
            .fetch_balance("4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skQNBYtKQQ9eBigVTod1BEF8n7JXCLaEhpYq9MG6Amn8b6vSAj")
            .await
            .unwrap();
        // Should gracefully return 0 when explorer rejects the request
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_fetch_monero_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/outputs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_received": "0",
                "outputs": []
            })))
            .mount(&server)
            .await;

        let provider = MoneroApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("4test").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_chain_name() {
        let provider = MoneroApiProvider::default_provider();
        assert_eq!(provider.chain_name(), "Monero");
    }
}

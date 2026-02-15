use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Polkadot Sidecar REST API provider for balance lookups.
pub struct PolkadotRpcProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl PolkadotRpcProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new(
            "https://polkadot-public-sidecar.parity-chains.parity.io",
            3,
        )
    }
}

#[async_trait]
impl BalanceFetcher for PolkadotRpcProvider {
    fn chain_name(&self) -> &str {
        "Polkadot"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/accounts/{}/balance-info", self.base_url, address);

        let resp: serde_json::Value = match self.client.get_json(&url).await {
            Ok(v) => v,
            Err(_) => {
                return Ok(BalanceResult {
                    chain: "Polkadot".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "DOT".to_string(),
                });
            }
        };

        let balance = resp
            .get("free")
            .and_then(|f| f.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "Polkadot".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "DOT".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_polkadot_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/.*/balance-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "at": { "hash": "0xabc", "height": "100" },
                "nonce": "0",
                "tokenSymbol": "DOT",
                "free": "10000000000",
                "reserved": "0",
                "frozen": "0"
            })))
            .mount(&server)
            .await;

        let provider = PolkadotRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("1test").await.unwrap();
        assert_eq!(result.native_balance, "10000000000");
        assert_eq!(result.native_symbol, "DOT");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/.*/balance-info"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let provider = PolkadotRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("1nonexistent").await.unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

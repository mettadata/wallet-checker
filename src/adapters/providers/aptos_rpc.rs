use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Aptos REST API provider for balance lookups.
pub struct AptosRpcProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl AptosRpcProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://fullnode.mainnet.aptoslabs.com/v1", 3)
    }
}

#[async_trait]
impl BalanceFetcher for AptosRpcProvider {
    fn chain_name(&self) -> &str {
        "Aptos"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!(
            "{}/accounts/{}/resource/0x1::coin::CoinStore%3C0x1::aptos_coin::AptosCoin%3E",
            self.base_url, address
        );

        let resp: serde_json::Value = match self.client.get_json(&url).await {
            Ok(v) => v,
            Err(_) => {
                // 404 means account doesn't exist
                return Ok(BalanceResult {
                    chain: "Aptos".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "APT".to_string(),
                });
            }
        };

        let balance = resp
            .get("data")
            .and_then(|d| d.get("coin"))
            .and_then(|c| c.get("value"))
            .and_then(|v| v.as_str())
            .unwrap_or("0")
            .to_string();

        Ok(BalanceResult {
            chain: "Aptos".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "APT".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_aptos_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/.*/resource/.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "type": "0x1::coin::CoinStore<0x1::aptos_coin::AptosCoin>",
                "data": {
                    "coin": {
                        "value": "100000000"
                    },
                    "frozen": false
                }
            })))
            .mount(&server)
            .await;

        let provider = AptosRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("0xtest").await.unwrap();
        assert_eq!(result.native_balance, "100000000");
        assert_eq!(result.native_symbol, "APT");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/.*/resource/.*"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "Resource not found",
                "error_code": "resource_not_found"
            })))
            .mount(&server)
            .await;

        let provider = AptosRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("0xnonexistent").await.unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

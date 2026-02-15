use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Algorand Algod v2 REST API provider for balance lookups.
pub struct AlgorandApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl AlgorandApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://mainnet-api.algonode.cloud", 3)
    }
}

#[async_trait]
impl BalanceFetcher for AlgorandApiProvider {
    fn chain_name(&self) -> &str {
        "Algorand"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/v2/accounts/{}", self.base_url, address);

        let resp: serde_json::Value = match self.client.get_json(&url).await {
            Ok(v) => v,
            Err(_) => {
                // 404 means account doesn't exist
                return Ok(BalanceResult {
                    chain: "Algorand".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "ALGO".to_string(),
                });
            }
        };

        let balance = resp
            .get("amount")
            .and_then(|v| v.as_u64())
            .map(|v| v.to_string())
            .unwrap_or_else(|| "0".to_string());

        Ok(BalanceResult {
            chain: "Algorand".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "ALGO".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_algorand_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v2/accounts/.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "TESTADDRESS",
                "amount": 5000000,
                "amount-without-pending-rewards": 5000000,
                "min-balance": 100000,
                "pending-rewards": 0,
                "rewards": 0,
                "round": 12345678,
                "status": "Offline"
            })))
            .mount(&server)
            .await;

        let provider = AlgorandApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("TESTADDRESS").await.unwrap();
        assert_eq!(result.native_balance, "5000000");
        assert_eq!(result.native_symbol, "ALGO");
        assert_eq!(result.chain, "Algorand");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/v2/accounts/.*"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "message": "account not found"
            })))
            .mount(&server)
            .await;

        let provider = AlgorandApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("NONEXISTENT").await.unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Stellar Horizon API provider for balance lookups.
pub struct StellarApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl StellarApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://horizon.stellar.org", 3)
    }
}

#[derive(Deserialize, Debug)]
struct HorizonAccount {
    balances: Vec<HorizonBalance>,
}

#[derive(Deserialize, Debug)]
struct HorizonBalance {
    balance: String,
    asset_type: String,
}

#[async_trait]
impl BalanceFetcher for StellarApiProvider {
    fn chain_name(&self) -> &str {
        "Stellar"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/accounts/{}", self.base_url, address);

        let resp: HorizonAccount = match self.client.get_json(&url).await {
            Ok(v) => v,
            Err(_) => {
                // 404 means account doesn't exist (not funded)
                return Ok(BalanceResult {
                    chain: "Stellar".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "XLM".to_string(),
                });
            }
        };

        let native_balance = resp
            .balances
            .iter()
            .find(|b| b.asset_type == "native")
            .map(|b| b.balance.clone())
            .unwrap_or_else(|| "0".to_string());

        Ok(BalanceResult {
            chain: "Stellar".to_string(),
            address: address.to_string(),
            native_balance,
            native_symbol: "XLM".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_stellar_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/G.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "GABCDEFG",
                "account_id": "GABCDEFG",
                "balances": [
                    {
                        "balance": "100.0000000",
                        "asset_type": "native"
                    },
                    {
                        "balance": "50.0000000",
                        "asset_type": "credit_alphanum4",
                        "asset_code": "USDC",
                        "asset_issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
                    }
                ]
            })))
            .mount(&server)
            .await;

        let provider = StellarApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("GABCDEFG").await.unwrap();
        assert_eq!(result.native_balance, "100.0000000");
        assert_eq!(result.native_symbol, "XLM");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts/G.*"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "type": "https://stellar.org/horizon-errors/not_found",
                "title": "Resource Missing",
                "status": 404,
                "detail": "The resource at the url requested was not found."
            })))
            .mount(&server)
            .await;

        let provider = StellarApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("GNOTFOUND").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

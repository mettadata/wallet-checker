use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Blockcypher-compatible API client for Dogecoin balance lookups.
pub struct DogecoinApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl DogecoinApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.blockcypher.com/v1/doge/main", 3)
    }
}

#[derive(Deserialize, Debug)]
struct BlockcypherAddress {
    balance: u64,
    n_tx: u64,
}

#[async_trait]
impl BalanceFetcher for DogecoinApiProvider {
    fn chain_name(&self) -> &str {
        "Dogecoin"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/addrs/{}/balance", self.base_url, address);
        let resp: BlockcypherAddress = self.client.get_json(&url).await?;

        Ok(BalanceResult {
            chain: "Dogecoin".to_string(),
            address: address.to_string(),
            native_balance: resp.balance.to_string(),
            native_symbol: "DOGE".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let url = format!("{}/addrs/{}/balance", self.base_url, address);
        let resp: BlockcypherAddress = self.client.get_json(&url).await?;
        Ok(resp.n_tx > 0)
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
            .and(path("/addrs/DTestAddr/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DTestAddr",
                "total_received": 1000000000,
                "total_sent": 500000000,
                "balance": 500000000,
                "unconfirmed_balance": 0,
                "final_balance": 500000000,
                "n_tx": 5,
                "unconfirmed_n_tx": 0,
                "final_n_tx": 5
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("DTestAddr").await.unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "DOGE");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/addrs/DEmpty/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DEmpty",
                "total_received": 0,
                "total_sent": 0,
                "balance": 0,
                "unconfirmed_balance": 0,
                "final_balance": 0,
                "n_tx": 0,
                "unconfirmed_n_tx": 0,
                "final_n_tx": 0
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("DEmpty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_has_activity_with_spent_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/addrs/DActive/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DActive",
                "total_received": 100000000,
                "total_sent": 100000000,
                "balance": 0,
                "unconfirmed_balance": 0,
                "final_balance": 0,
                "n_tx": 2,
                "unconfirmed_n_tx": 0,
                "final_n_tx": 2
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let has = provider.has_activity("DActive").await.unwrap();
        assert!(has);
    }
}

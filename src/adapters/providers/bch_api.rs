use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Blockchain.info Haskoin API client for Bitcoin Cash balance lookups.
pub struct BchApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl BchApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.blockchain.info/haskoin-store/bch", 3)
    }
}

#[derive(Deserialize, Debug)]
struct HaskoinBalance {
    confirmed: u64,
    unconfirmed: u64,
    txs: u64,
}

#[async_trait]
impl BalanceFetcher for BchApiProvider {
    fn chain_name(&self) -> &str {
        "Bitcoin Cash"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address/{}/balance", self.base_url, address);
        let resp: HaskoinBalance = self.client.get_json(&url).await?;

        let total = resp.confirmed + resp.unconfirmed;
        Ok(BalanceResult {
            chain: "Bitcoin Cash".to_string(),
            address: address.to_string(),
            native_balance: total.to_string(),
            native_symbol: "BCH".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let url = format!("{}/address/{}/balance", self.base_url, address);
        let resp: HaskoinBalance = self.client.get_json(&url).await?;
        Ok(resp.txs > 0)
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
            .and(path("/address/1TestAddr/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bitcoincash:qp43hswh9rfd22kagwzpd8qt8rt7uuprxuhug3aj6t",
                "confirmed": 500000000,
                "unconfirmed": 0,
                "utxo": 1,
                "txs": 5,
                "received": 1000000000
            })))
            .mount(&server)
            .await;

        let provider = BchApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("1TestAddr").await.unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "BCH");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/1Empty/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bitcoincash:qEmpty",
                "confirmed": 0,
                "unconfirmed": 0,
                "utxo": 0,
                "txs": 0,
                "received": 0
            })))
            .mount(&server)
            .await;

        let provider = BchApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("1Empty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_has_activity_with_spent_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/1Active/balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bitcoincash:qActive",
                "confirmed": 0,
                "unconfirmed": 0,
                "utxo": 0,
                "txs": 2,
                "received": 100000000
            })))
            .mount(&server)
            .await;

        let provider = BchApiProvider::new(&server.uri(), 10);
        let has = provider.has_activity("1Active").await.unwrap();
        assert!(has);
    }
}

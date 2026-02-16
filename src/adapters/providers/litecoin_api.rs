use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Litecoin Space API client (compatible with Blockstream/Mempool API format).
pub struct LitecoinApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl LitecoinApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://litecoinspace.org/api", 3)
    }
}

#[derive(Deserialize, Debug)]
struct LtcAddressStats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
    tx_count: u64,
}

#[derive(Deserialize, Debug)]
struct LtcAddressResponse {
    chain_stats: LtcAddressStats,
    mempool_stats: LtcAddressStats,
}

#[async_trait]
impl BalanceFetcher for LitecoinApiProvider {
    fn chain_name(&self) -> &str {
        "Litecoin"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address/{}", self.base_url, address);
        let resp: LtcAddressResponse = self.client.get_json(&url).await?;

        let confirmed = resp
            .chain_stats
            .funded_txo_sum
            .saturating_sub(resp.chain_stats.spent_txo_sum);
        let mempool = resp
            .mempool_stats
            .funded_txo_sum
            .saturating_sub(resp.mempool_stats.spent_txo_sum);
        let total = confirmed + mempool;

        Ok(BalanceResult {
            chain: "Litecoin".to_string(),
            address: address.to_string(),
            native_balance: total.to_string(),
            native_symbol: "LTC".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let url = format!("{}/address/{}", self.base_url, address);
        let resp: LtcAddressResponse = self.client.get_json(&url).await?;
        Ok(resp.chain_stats.tx_count > 0 || resp.mempool_stats.tx_count > 0)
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
            .and(path("/address/LtcTestAddr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "LtcTestAddr",
                "chain_stats": {
                    "funded_txo_count": 3,
                    "funded_txo_sum": 500000000,
                    "spent_txo_count": 1,
                    "spent_txo_sum": 100000000,
                    "tx_count": 4
                },
                "mempool_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0
                }
            })))
            .mount(&server)
            .await;

        let provider = LitecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("LtcTestAddr").await.unwrap();
        assert_eq!(result.native_balance, "400000000");
        assert_eq!(result.native_symbol, "LTC");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/LtcEmpty"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "LtcEmpty",
                "chain_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0
                },
                "mempool_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0
                }
            })))
            .mount(&server)
            .await;

        let provider = LitecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("LtcEmpty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_has_activity() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/LtcActive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "LtcActive",
                "chain_stats": {
                    "funded_txo_count": 1,
                    "funded_txo_sum": 100000,
                    "spent_txo_count": 1,
                    "spent_txo_sum": 100000,
                    "tx_count": 2
                },
                "mempool_stats": {
                    "funded_txo_count": 0,
                    "funded_txo_sum": 0,
                    "spent_txo_count": 0,
                    "spent_txo_sum": 0,
                    "tx_count": 0
                }
            })))
            .mount(&server)
            .await;

        let provider = LitecoinApiProvider::new(&server.uri(), 10);
        let has = provider.has_activity("LtcActive").await.unwrap();
        assert!(has);
    }
}

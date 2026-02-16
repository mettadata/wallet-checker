use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Blockstream.info API client for Bitcoin balance lookups.
pub struct BlockstreamProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl BlockstreamProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_config() -> Self {
        Self::new("https://blockstream.info/api", 3)
    }
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
struct BlockstreamAddressStats {
    funded_txo_count: u64,
    funded_txo_sum: u64,
    spent_txo_count: u64,
    spent_txo_sum: u64,
    tx_count: u64,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
struct BlockstreamAddress {
    address: String,
    chain_stats: BlockstreamAddressStats,
    mempool_stats: BlockstreamAddressStats,
}

#[async_trait]
impl BalanceFetcher for BlockstreamProvider {
    fn chain_name(&self) -> &str {
        "Bitcoin"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address/{}", self.base_url, address);

        let resp: BlockstreamAddress = self.client.get_json(&url).await?;

        // Balance = funded - spent (in satoshis), including mempool
        let confirmed_balance = resp
            .chain_stats
            .funded_txo_sum
            .saturating_sub(resp.chain_stats.spent_txo_sum);
        let mempool_balance = resp
            .mempool_stats
            .funded_txo_sum
            .saturating_sub(resp.mempool_stats.spent_txo_sum);
        let total_sats = confirmed_balance + mempool_balance;

        Ok(BalanceResult {
            chain: "Bitcoin".to_string(),
            address: address.to_string(),
            native_balance: total_sats.to_string(),
            native_symbol: "BTC".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let url = format!("{}/address/{}", self.base_url, address);

        let resp: BlockstreamAddress = self.client.get_json(&url).await?;

        // Any transaction at all means activity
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
            .and(path("/address/bc1qtest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bc1qtest",
                "chain_stats": {
                    "funded_txo_count": 5,
                    "funded_txo_sum": 1000000,
                    "spent_txo_count": 2,
                    "spent_txo_sum": 300000,
                    "tx_count": 7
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

        let provider = BlockstreamProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("bc1qtest").await.unwrap();

        assert_eq!(result.native_balance, "700000"); // 1000000 - 300000
        assert_eq!(result.native_symbol, "BTC");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance_address() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/bc1qempty"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bc1qempty",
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

        let provider = BlockstreamProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("bc1qempty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_has_activity_with_transactions() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/bc1qactive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "bc1qactive",
                "chain_stats": {
                    "funded_txo_count": 1,
                    "funded_txo_sum": 50000,
                    "spent_txo_count": 1,
                    "spent_txo_sum": 50000,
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

        let provider = BlockstreamProvider::new(&server.uri(), 10);
        // Balance is 0 (all spent), but has_activity should be true
        let has = provider.has_activity("bc1qactive").await.unwrap();
        assert!(has);
    }
}

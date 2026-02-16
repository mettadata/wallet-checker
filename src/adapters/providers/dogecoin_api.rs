use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Blockbook API client for Dogecoin balance lookups.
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
        Self::new("https://dogecoin.atomicwallet.io/api/v2", 3)
    }
}

#[derive(Deserialize, Debug)]
struct BlockbookAddress {
    /// Balance in satoshis (koinus), as a string.
    balance: String,
    /// Total number of transactions.
    txs: u64,
}

#[async_trait]
impl BalanceFetcher for DogecoinApiProvider {
    fn chain_name(&self) -> &str {
        "Dogecoin"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address/{}?details=basic", self.base_url, address);
        let resp: BlockbookAddress = self.client.get_json(&url).await?;

        Ok(BalanceResult {
            chain: "Dogecoin".to_string(),
            address: address.to_string(),
            native_balance: resp.balance,
            native_symbol: "DOGE".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let url = format!("{}/address/{}?details=basic", self.base_url, address);
        let resp: BlockbookAddress = self.client.get_json(&url).await?;
        Ok(resp.txs > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn blockbook_response(balance: &str, txs: u64) -> serde_json::Value {
        serde_json::json!({
            "address": "DTestAddr",
            "balance": balance,
            "totalReceived": "0",
            "totalSent": "0",
            "unconfirmedBalance": "0",
            "unconfirmedTxs": 0,
            "txs": txs
        })
    }

    #[tokio::test]
    async fn test_chain_name() {
        let provider = DogecoinApiProvider::default_provider();
        assert_eq!(provider.chain_name(), "Dogecoin");
    }

    #[tokio::test]
    async fn test_parse_balance_response() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/DTestAddr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DTestAddr",
                "balance": "500000000",
                "totalReceived": "1000000000",
                "totalSent": "500000000",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 5
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("DTestAddr").await.unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "DOGE");
        assert_eq!(result.chain, "Dogecoin");
        assert_eq!(result.address, "DTestAddr");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/DEmpty"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DEmpty",
                "balance": "0",
                "totalReceived": "0",
                "totalSent": "0",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 0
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
            .and(path("/address/DActive"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "DActive",
                "balance": "0",
                "totalReceived": "100000000",
                "totalSent": "100000000",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 2
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let has = provider.has_activity("DActive").await.unwrap();
        assert!(has);
    }

    #[tokio::test]
    async fn test_no_activity() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/DNoActivity"))
            .respond_with(ResponseTemplate::new(200).set_body_json(blockbook_response("0", 0)))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let has = provider.has_activity("DNoActivity").await.unwrap();
        assert!(!has);
    }

    #[tokio::test]
    async fn test_large_balance() {
        let server = MockServer::start().await;

        // ~1 billion DOGE in koinus (100_000_000_000 * 100_000_000)
        Mock::given(method("GET"))
            .and(path("/address/DWhale"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(blockbook_response("10000000000000000000", 42)),
            )
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("DWhale").await.unwrap();
        assert_eq!(result.native_balance, "10000000000000000000");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_extra_fields_ignored() {
        let server = MockServer::start().await;

        // Blockbook returns extra fields like page, totalPages, etc.
        // Ensure deserialization doesn't fail on unknown fields.
        Mock::given(method("GET"))
            .and(path("/address/DExtra"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "page": 1,
                "totalPages": 1,
                "itemsOnPage": 1000,
                "address": "DExtra",
                "balance": "123456789",
                "totalReceived": "999999999",
                "totalSent": "876543210",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 10,
                "txids": ["abc123", "def456"]
            })))
            .mount(&server)
            .await;

        let provider = DogecoinApiProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("DExtra").await.unwrap();
        assert_eq!(result.native_balance, "123456789");
        let has = provider.has_activity("DExtra").await.unwrap();
        assert!(has);
    }
}

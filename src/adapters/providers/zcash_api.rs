use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Zcash balance provider using the Blockbook API.
pub struct ZcashApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl ZcashApiProvider {
    pub fn new(base_url: &str, rate_limit: u32, api_key: Option<String>) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new_with_api_key(rate_limit, api_key),
        }
    }
}

#[derive(Deserialize, Debug)]
struct BlockbookAddress {
    /// Balance in satoshis (zatoshis), as a string.
    balance: String,
    /// Total number of transactions.
    txs: u64,
}

#[async_trait]
impl BalanceFetcher for ZcashApiProvider {
    fn chain_name(&self) -> &str {
        "Zcash"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!("{}/address/{}?details=basic", self.base_url, address);
        let resp: BlockbookAddress = self.client.get_json(&url).await?;

        Ok(BalanceResult {
            chain: "Zcash".to_string(),
            address: address.to_string(),
            native_balance: resp.balance,
            native_symbol: "ZEC".to_string(),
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
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_parse_balance_response() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1TestAddr"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "page": 1,
                "totalPages": 1,
                "itemsOnPage": 1000,
                "address": "t1TestAddr",
                "balance": "500000000",
                "totalReceived": "1000000000",
                "totalSent": "500000000",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 5
            })))
            .mount(&server)
            .await;

        let provider = ZcashApiProvider::new(&server.uri(), 10, None);
        let result = provider.fetch_balance("t1TestAddr").await.unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "ZEC");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1Empty"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "page": 1,
                "totalPages": 1,
                "itemsOnPage": 1000,
                "address": "t1Empty",
                "balance": "0",
                "totalReceived": "0",
                "totalSent": "0",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 0
            })))
            .mount(&server)
            .await;

        let provider = ZcashApiProvider::new(&server.uri(), 10, None);
        let result = provider.fetch_balance("t1Empty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_has_activity_with_spent_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1Active"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "page": 1,
                "totalPages": 1,
                "itemsOnPage": 1000,
                "address": "t1Active",
                "balance": "0",
                "totalReceived": "100000000",
                "totalSent": "100000000",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 2
            })))
            .mount(&server)
            .await;

        let provider = ZcashApiProvider::new(&server.uri(), 10, None);
        let has = provider.has_activity("t1Active").await.unwrap();
        assert!(has);
    }

    #[tokio::test]
    async fn test_no_activity() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1NoActivity"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "page": 1,
                "totalPages": 1,
                "itemsOnPage": 1000,
                "address": "t1NoActivity",
                "balance": "0",
                "totalReceived": "0",
                "totalSent": "0",
                "unconfirmedBalance": "0",
                "unconfirmedTxs": 0,
                "txs": 0
            })))
            .mount(&server)
            .await;

        let provider = ZcashApiProvider::new(&server.uri(), 10, None);
        let has = provider.has_activity("t1NoActivity").await.unwrap();
        assert!(!has);
    }

    #[tokio::test]
    async fn test_sends_details_basic_query_param() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1Addr"))
            .and(query_param("details", "basic"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balance": "100",
                "txs": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = ZcashApiProvider::new(&server.uri(), 10, None);
        let result = provider.fetch_balance("t1Addr").await.unwrap();
        assert_eq!(result.native_balance, "100");
    }

    #[tokio::test]
    async fn test_sends_api_key_header_when_configured() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/address/t1Key"))
            .and(header("api-key", "test-nownodes-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balance": "999",
                "txs": 3
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider =
            ZcashApiProvider::new(&server.uri(), 10, Some("test-nownodes-key".to_string()));
        let result = provider.fetch_balance("t1Key").await.unwrap();
        assert_eq!(result.native_balance, "999");
    }
}

use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// XRP Ledger JSON-RPC client.
pub struct XrpRpcProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl XrpRpcProvider {
    pub fn new(rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://s1.ripple.com:51234", 3)
    }
}

#[derive(Deserialize, Debug)]
struct XrpAccountInfoResponse {
    result: XrpAccountResult,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
struct XrpAccountResult {
    status: String,
    account_data: Option<XrpAccountData>,
    error: Option<String>,
}

#[derive(Deserialize, Debug)]
struct XrpAccountData {
    #[serde(rename = "Balance")]
    balance: String, // In drops (1 XRP = 1,000,000 drops)
}

#[async_trait]
impl BalanceFetcher for XrpRpcProvider {
    fn chain_name(&self) -> &str {
        "XRP"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let body = serde_json::json!({
            "method": "account_info",
            "params": [{
                "account": address,
                "ledger_index": "validated"
            }]
        });

        let resp: XrpAccountInfoResponse =
            self.client.post_json_typed(&self.rpc_url, &body).await?;

        let balance = match resp.result.account_data {
            Some(data) => data.balance,
            None => "0".to_string(), // Account not found = no balance
        };

        Ok(BalanceResult {
            chain: "XRP".to_string(),
            address: address.to_string(),
            native_balance: balance,
            native_symbol: "XRP".to_string(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let body = serde_json::json!({
            "method": "account_info",
            "params": [{
                "account": address,
                "ledger_index": "validated"
            }]
        });

        let resp: XrpAccountInfoResponse =
            self.client.post_json_typed(&self.rpc_url, &body).await?;

        Ok(resp.result.account_data.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_xrp_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "success",
                    "account_data": {
                        "Account": "rTestAddr",
                        "Balance": "50000000",
                        "Flags": 0,
                        "LedgerEntryType": "AccountRoot"
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = XrpRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("rTestAddr").await.unwrap();
        assert_eq!(result.native_balance, "50000000");
        assert_eq!(result.native_symbol, "XRP");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "status": "error",
                    "error": "actNotFound",
                    "account_data": null
                }
            })))
            .mount(&server)
            .await;

        let provider = XrpRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("rNotFound").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

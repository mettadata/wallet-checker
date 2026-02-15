use async_trait::async_trait;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

/// Hedera Mirror Node REST API provider for balance lookups.
///
/// Since Hedera account IDs cannot be derived from public keys alone, the
/// address stored by the deriver is `0x` + hex(pubkey). This provider looks up
/// accounts by public key via the Mirror Node API, then sums the balances of
/// all accounts associated with that key.
pub struct HederaApiProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl HederaApiProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new(
            "https://mainnet-public.mirrornode.hedera.com/api/v1",
            3,
        )
    }
}

#[async_trait]
impl BalanceFetcher for HederaApiProvider {
    fn chain_name(&self) -> &str {
        "Hedera"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        // Address is "0x" + hex(pubkey); strip the "0x" prefix for the API query
        let pubkey_hex = address.strip_prefix("0x").unwrap_or(address);
        let url = format!(
            "{}/accounts?account.publickey={}",
            self.base_url, pubkey_hex
        );

        let resp: serde_json::Value = match self.client.get_json(&url).await {
            Ok(v) => v,
            Err(_) => {
                return Ok(BalanceResult {
                    chain: "Hedera".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "HBAR".to_string(),
                });
            }
        };

        // The response has an "accounts" array; sum up all balances
        let total_balance: u64 = resp
            .get("accounts")
            .and_then(|a| a.as_array())
            .map(|accounts| {
                accounts
                    .iter()
                    .filter_map(|acct| {
                        acct.get("balance")
                            .and_then(|b| b.get("balance"))
                            .and_then(|v| v.as_u64())
                    })
                    .sum()
            })
            .unwrap_or(0);

        Ok(BalanceResult {
            chain: "Hedera".to_string(),
            address: address.to_string(),
            native_balance: total_balance.to_string(),
            native_symbol: "HBAR".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_hedera_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts\??.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accounts": [
                    {
                        "account": "0.0.12345",
                        "balance": {
                            "balance": 500000000,
                            "timestamp": "1234567890.000000000"
                        }
                    }
                ],
                "links": { "next": null }
            })))
            .mount(&server)
            .await;

        let provider = HederaApiProvider::new(&server.uri(), 10);
        let result = provider
            .fetch_balance("0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
            .await
            .unwrap();
        assert_eq!(result.native_balance, "500000000");
        assert_eq!(result.native_symbol, "HBAR");
    }

    #[tokio::test]
    async fn test_no_account_found() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/accounts\??.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accounts": [],
                "links": { "next": null }
            })))
            .mount(&server)
            .await;

        let provider = HederaApiProvider::new(&server.uri(), 10);
        let result = provider
            .fetch_balance("0x0000000000000000000000000000000000000000000000000000000000000000")
            .await
            .unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

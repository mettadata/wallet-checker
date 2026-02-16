use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{BalanceFetcher, TokenFetcher};
use crate::domain::types::{BalanceResult, TokenBalance};

/// Solana JSON-RPC client for balance and token lookups.
pub struct SolanaRpcProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl SolanaRpcProvider {
    pub fn new(rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://api.mainnet-beta.solana.com", 2)
    }

    async fn rpc_call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, DomainError> {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        });

        self.client.limiter_wait().await;
        let resp = self.client.post_json(&self.rpc_url, &body).await?;

        let rpc_resp: RpcResponse<T> =
            serde_json::from_value(resp).map_err(|e| DomainError::ProviderError {
                chain: "Solana".to_string(),
                message: format!("JSON parse error: {}", e),
            })?;

        match rpc_resp.result {
            Some(r) => Ok(r),
            None => Err(DomainError::ProviderError {
                chain: "Solana".to_string(),
                message: format!("RPC error: {:?}", rpc_resp.error),
            }),
        }
    }
}

#[derive(Deserialize, Debug)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize, Debug)]
struct BalanceResponse {
    value: u64,
}

#[derive(Deserialize, Debug)]
struct TokenAccountsResponse {
    value: Vec<TokenAccountInfo>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
struct TokenAccountInfo {
    account: TokenAccountData,
    pubkey: String,
}

#[derive(Deserialize, Debug)]
struct TokenAccountData {
    data: TokenParsedData,
}

#[derive(Deserialize, Debug)]
struct TokenParsedData {
    parsed: TokenParsedInfo,
}

#[derive(Deserialize, Debug)]
struct TokenParsedInfo {
    info: TokenInfo,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct TokenInfo {
    mint: String,
    token_amount: TokenAmount,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct TokenAmount {
    amount: String,
    decimals: u8,
    ui_amount_string: Option<String>,
}

#[async_trait]
impl BalanceFetcher for SolanaRpcProvider {
    fn chain_name(&self) -> &str {
        "Solana"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let params = serde_json::json!([address]);
        let result: BalanceResponse = self.rpc_call("getBalance", params).await?;

        Ok(BalanceResult {
            chain: "Solana".to_string(),
            address: address.to_string(),
            native_balance: result.value.to_string(),
            native_symbol: "SOL".to_string(),
        })
    }
}

#[async_trait]
impl TokenFetcher for SolanaRpcProvider {
    fn chain_name(&self) -> &str {
        "Solana"
    }

    async fn fetch_tokens(&self, address: &str) -> Result<Vec<TokenBalance>, DomainError> {
        let params = serde_json::json!([
            address,
            {"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"},
            {"encoding": "jsonParsed"}
        ]);

        let result: TokenAccountsResponse =
            self.rpc_call("getTokenAccountsByOwner", params).await?;

        let tokens: Vec<TokenBalance> = result
            .value
            .into_iter()
            .filter(|t| t.account.data.parsed.info.token_amount.amount != "0")
            .map(|t| {
                let info = t.account.data.parsed.info;
                TokenBalance {
                    chain: "Solana".to_string(),
                    address: address.to_string(),
                    token_name: String::new(), // SPL tokens don't embed names in accounts
                    token_symbol: String::new(),
                    contract_address: info.mint,
                    balance: info.token_amount.amount,
                    decimals: info.token_amount.decimals,
                }
            })
            .collect();

        Ok(tokens)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getBalance"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "context": {"slot": 123},
                    "value": 5000000000u64
                }
            })))
            .mount(&server)
            .await;

        let provider = SolanaRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("SomeSOLAddress").await.unwrap();
        assert_eq!(result.native_balance, "5000000000");
        assert_eq!(result.native_symbol, "SOL");
    }

    #[tokio::test]
    async fn test_fetch_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getBalance"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "context": {"slot": 123},
                    "value": 0u64
                }
            })))
            .mount(&server)
            .await;

        let provider = SolanaRpcProvider::new(&server.uri(), 10);
        let result = provider.fetch_balance("EmptyAddr").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

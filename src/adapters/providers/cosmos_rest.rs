use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{BalanceFetcher, TokenFetcher};
use crate::domain::types::{BalanceResult, TokenBalance};

/// Cosmos LCD/REST API client. Works for any Cosmos SDK chain.
pub struct CosmosRestProvider {
    chain_name: String,
    chain_symbol: String,
    base_url: String,
    client: RateLimitedClient,
}

impl CosmosRestProvider {
    pub fn new(chain_name: &str, chain_symbol: &str, base_url: &str, rate_limit: u32) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn cosmos_hub() -> Self {
        Self::new(
            "Cosmos Hub",
            "ATOM",
            "https://rest.cosmos.directory/cosmoshub",
            3,
        )
    }

    pub fn osmosis() -> Self {
        Self::new(
            "Osmosis",
            "OSMO",
            "https://rest.cosmos.directory/osmosis",
            3,
        )
    }
}

#[derive(Deserialize, Debug)]
struct CosmosBalancesResponse {
    balances: Vec<CosmosCoin>,
}

#[derive(Deserialize, Debug)]
struct CosmosCoin {
    denom: String,
    amount: String,
}

#[async_trait]
impl BalanceFetcher for CosmosRestProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = format!(
            "{}/cosmos/bank/v1beta1/balances/{}",
            self.base_url, address
        );

        let resp: CosmosBalancesResponse = self.client.get_json(&url).await?;

        // Find the native denom (usually uatom, uosmo, etc.)
        let native_denom = format!("u{}", self.chain_symbol.to_lowercase());
        let native_balance = resp
            .balances
            .iter()
            .find(|c| c.denom == native_denom)
            .map(|c| c.amount.clone())
            .unwrap_or_else(|| "0".to_string());

        Ok(BalanceResult {
            chain: self.chain_name.clone(),
            address: address.to_string(),
            native_balance,
            native_symbol: self.chain_symbol.clone(),
        })
    }
}

#[async_trait]
impl TokenFetcher for CosmosRestProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_tokens(&self, address: &str) -> Result<Vec<TokenBalance>, DomainError> {
        let url = format!(
            "{}/cosmos/bank/v1beta1/balances/{}",
            self.base_url, address
        );

        let resp: CosmosBalancesResponse = self.client.get_json(&url).await?;

        let native_denom = format!("u{}", self.chain_symbol.to_lowercase());
        let tokens: Vec<TokenBalance> = resp
            .balances
            .into_iter()
            .filter(|c| c.denom != native_denom && c.amount != "0")
            .map(|c| TokenBalance {
                chain: self.chain_name.clone(),
                address: address.to_string(),
                token_name: c.denom.clone(),
                token_symbol: c.denom.clone(),
                contract_address: c.denom, // IBC denoms serve as identifiers
                balance: c.amount,
                decimals: 6, // Most Cosmos tokens use 6 decimals
            })
            .collect();

        Ok(tokens)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fetch_cosmos_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/cosmos/bank/v1beta1/balances/cosmos1test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balances": [
                    {"denom": "uatom", "amount": "5000000"},
                    {"denom": "ibc/ABC123", "amount": "1000000"}
                ],
                "pagination": {"next_key": null, "total": "2"}
            })))
            .mount(&server)
            .await;

        let provider = CosmosRestProvider::new("Cosmos Hub", "ATOM", &server.uri(), 10);
        let result = provider.fetch_balance("cosmos1test").await.unwrap();

        assert_eq!(result.native_balance, "5000000");
        assert_eq!(result.native_symbol, "ATOM");
    }

    #[tokio::test]
    async fn test_fetch_cosmos_tokens() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/cosmos/bank/v1beta1/balances/cosmos1test"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balances": [
                    {"denom": "uatom", "amount": "5000000"},
                    {"denom": "ibc/USDC_HASH", "amount": "2000000"},
                    {"denom": "ibc/OSMO_HASH", "amount": "0"}
                ],
                "pagination": {"next_key": null, "total": "3"}
            })))
            .mount(&server)
            .await;

        let provider = CosmosRestProvider::new("Cosmos Hub", "ATOM", &server.uri(), 10);
        let tokens = provider.fetch_tokens("cosmos1test").await.unwrap();

        // Should exclude native denom and zero-balance tokens
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].token_symbol, "ibc/USDC_HASH");
    }

    #[tokio::test]
    async fn test_empty_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/cosmos/bank/v1beta1/balances/cosmos1empty"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "balances": [],
                "pagination": {"next_key": null, "total": "0"}
            })))
            .mount(&server)
            .await;

        let provider = CosmosRestProvider::new("Cosmos Hub", "ATOM", &server.uri(), 10);
        let result = provider.fetch_balance("cosmos1empty").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }
}

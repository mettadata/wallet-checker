use async_trait::async_trait;
use serde::Deserialize;

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{BalanceFetcher, NftFetcher, TokenFetcher};
use crate::domain::types::{BalanceResult, NftInfo, TokenBalance};

/// Etherscan V2 API client. Uses the unified endpoint with chain IDs.
/// Works for Ethereum, Polygon, Arbitrum, BSC, Avalanche, Optimism, Base, etc.
pub struct EtherscanProvider {
    chain_name: String,
    chain_symbol: String,
    base_url: String,
    chain_id: u64,
    api_key: Option<String>,
    client: RateLimitedClient,
}

impl EtherscanProvider {
    pub fn new(
        chain_name: &str,
        chain_symbol: &str,
        base_url: &str,
        chain_id: u64,
        api_key: Option<String>,
        rate_limit: u32,
    ) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            chain_id,
            api_key,
            client: RateLimitedClient::new(rate_limit),
        }
    }

    fn build_url(&self, module: &str, action: &str, extra_params: &str) -> String {
        let key_param = match &self.api_key {
            Some(key) if !key.is_empty() => format!("&apikey={}", key),
            _ => String::new(),
        };
        format!(
            "{}?chainid={}&module={}&action={}{}{}",
            self.base_url, self.chain_id, module, action, extra_params, key_param
        )
    }
}

#[derive(Deserialize, Debug)]
struct EtherscanResponse {
    status: String,
    result: serde_json::Value,
}

#[derive(Deserialize, Debug)]
struct TokenTransferEvent {
    #[serde(rename = "contractAddress")]
    contract_address: String,
    #[serde(rename = "tokenName")]
    token_name: String,
    #[serde(rename = "tokenSymbol")]
    token_symbol: String,
    #[serde(rename = "tokenDecimal")]
    token_decimal: String,
}

#[derive(Deserialize, Debug)]
struct NftTransferEvent {
    #[serde(rename = "contractAddress")]
    contract_address: String,
    #[serde(rename = "tokenName")]
    token_name: String,
    #[serde(rename = "tokenID")]
    token_id: String,
}

#[async_trait]
impl BalanceFetcher for EtherscanProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let url = self.build_url(
            "account",
            "balance",
            &format!("&address={}&tag=latest", address),
        );

        let resp: EtherscanResponse = self.client.get_json(&url).await?;

        if resp.status != "1" && resp.status != "0" {
            return Err(DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("API error: {:?}", resp.result),
            });
        }

        let raw = resp.result.as_str().unwrap_or("0");
        // V1 deprecation messages return a string that isn't numeric — treat as error
        let balance_wei = if raw.chars().all(|c| c.is_ascii_digit()) {
            raw.to_string()
        } else {
            return Err(DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: raw.to_string(),
            });
        };

        Ok(BalanceResult {
            chain: self.chain_name.clone(),
            address: address.to_string(),
            native_balance: balance_wei,
            native_symbol: self.chain_symbol.clone(),
        })
    }

    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        // Use txlist to check if address has any transactions (more reliable than just balance)
        let url = self.build_url(
            "account",
            "txlist",
            &format!("&address={}&startblock=0&endblock=99999999&page=1&offset=1&sort=asc", address),
        );

        let resp: EtherscanResponse = self.client.get_json(&url).await?;

        // status "1" means there are results (transactions exist)
        if resp.status == "1" {
            return Ok(true);
        }

        // Also check balance as fallback
        let balance = self.fetch_balance(address).await?;
        Ok(!balance.is_empty())
    }
}

#[async_trait]
impl TokenFetcher for EtherscanProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_tokens(&self, address: &str) -> Result<Vec<TokenBalance>, DomainError> {
        let url = self.build_url(
            "account",
            "tokentx",
            &format!("&address={}&page=1&offset=100&sort=desc", address),
        );

        let resp: EtherscanResponse = self.client.get_json(&url).await?;

        if resp.status != "1" {
            return Ok(Vec::new()); // No token transfers
        }

        let events: Vec<TokenTransferEvent> = serde_json::from_value(resp.result)
            .map_err(|e| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Failed to parse token events: {}", e),
            })?;

        // Deduplicate by contract address (we just need unique tokens)
        let mut seen = std::collections::HashSet::new();
        let mut tokens = Vec::new();

        for event in events {
            if seen.insert(event.contract_address.clone()) {
                tokens.push(TokenBalance {
                    chain: self.chain_name.clone(),
                    address: address.to_string(),
                    token_name: event.token_name,
                    token_symbol: event.token_symbol,
                    contract_address: event.contract_address,
                    balance: String::new(), // Would need separate tokenbalance call
                    decimals: event.token_decimal.parse().unwrap_or(18),
                });
            }
        }

        Ok(tokens)
    }
}

#[async_trait]
impl NftFetcher for EtherscanProvider {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    async fn fetch_nfts(&self, address: &str) -> Result<Vec<NftInfo>, DomainError> {
        let url = self.build_url(
            "account",
            "tokennfttx",
            &format!("&address={}&page=1&offset=100&sort=desc", address),
        );

        let resp: EtherscanResponse = self.client.get_json(&url).await?;

        if resp.status != "1" {
            return Ok(Vec::new());
        }

        let events: Vec<NftTransferEvent> = serde_json::from_value(resp.result)
            .map_err(|e| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Failed to parse NFT events: {}", e),
            })?;

        // Deduplicate by (contract_address, token_id)
        let mut seen = std::collections::HashSet::new();
        let mut nfts = Vec::new();

        for event in events {
            let key = format!("{}:{}", event.contract_address, event.token_id);
            if seen.insert(key) {
                nfts.push(NftInfo {
                    chain: self.chain_name.clone(),
                    address: address.to_string(),
                    collection_name: event.token_name,
                    token_id: event.token_id,
                    contract_address: event.contract_address,
                });
            }
        }

        Ok(nfts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_parse_balance_response() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("module", "account"))
            .and(query_param("action", "balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "1",
                "message": "OK",
                "result": "1000000000000000000"
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new(
            "Ethereum",
            "ETH",
            &server.uri(),
            1,
            None,
            10,
        );

        let result = provider.fetch_balance("0xABC123").await.unwrap();
        assert_eq!(result.native_balance, "1000000000000000000");
        assert_eq!(result.native_symbol, "ETH");
        assert_eq!(result.chain, "Ethereum");
        assert!(!result.is_empty());
    }

    #[tokio::test]
    async fn test_parse_zero_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("action", "balance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "1",
                "message": "OK",
                "result": "0"
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new("Ethereum", "ETH", &server.uri(), 1, None, 10);
        let result = provider.fetch_balance("0xDEAD").await.unwrap();
        assert_eq!(result.native_balance, "0");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_parse_token_list() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("action", "tokentx"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "1",
                "message": "OK",
                "result": [
                    {
                        "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                        "tokenName": "Tether USD",
                        "tokenSymbol": "USDT",
                        "tokenDecimal": "6"
                    },
                    {
                        "contractAddress": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                        "tokenName": "USD Coin",
                        "tokenSymbol": "USDC",
                        "tokenDecimal": "6"
                    },
                    {
                        "contractAddress": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                        "tokenName": "Tether USD",
                        "tokenSymbol": "USDT",
                        "tokenDecimal": "6"
                    }
                ]
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new("Ethereum", "ETH", &server.uri(), 1, None, 10);
        let tokens = provider.fetch_tokens("0xABC").await.unwrap();

        // Should deduplicate — only 2 unique tokens
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].token_symbol, "USDT");
        assert_eq!(tokens[1].token_symbol, "USDC");
    }

    #[tokio::test]
    async fn test_handle_api_error_no_tokens() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("action", "tokentx"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "0",
                "message": "No transactions found",
                "result": []
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new("Ethereum", "ETH", &server.uri(), 1, None, 10);
        let tokens = provider.fetch_tokens("0xNEW").await.unwrap();
        assert!(tokens.is_empty());
    }

    #[tokio::test]
    async fn test_parse_nft_list() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("action", "tokennfttx"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "1",
                "message": "OK",
                "result": [
                    {
                        "contractAddress": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d",
                        "tokenName": "BoredApeYachtClub",
                        "tokenID": "1234"
                    },
                    {
                        "contractAddress": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d",
                        "tokenName": "BoredApeYachtClub",
                        "tokenID": "5678"
                    },
                    {
                        "contractAddress": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d",
                        "tokenName": "BoredApeYachtClub",
                        "tokenID": "1234"
                    }
                ]
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new("Ethereum", "ETH", &server.uri(), 1, None, 10);
        let nfts = provider.fetch_nfts("0xABC").await.unwrap();

        // Should deduplicate by (contract, tokenID) — only 2 unique
        assert_eq!(nfts.len(), 2);
        assert_eq!(nfts[0].collection_name, "BoredApeYachtClub");
        assert_eq!(nfts[0].token_id, "1234");
        assert_eq!(nfts[1].token_id, "5678");
    }

    #[tokio::test]
    async fn test_no_nfts() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(query_param("action", "tokennfttx"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "0",
                "message": "No transactions found",
                "result": []
            })))
            .mount(&server)
            .await;

        let provider = EtherscanProvider::new("Ethereum", "ETH", &server.uri(), 1, None, 10);
        let nfts = provider.fetch_nfts("0xNEW").await.unwrap();
        assert!(nfts.is_empty());
    }
}

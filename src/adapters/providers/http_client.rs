use governor::{Quota, RateLimiter, clock::DefaultClock, state::{InMemoryState, NotKeyed}};
use std::num::NonZeroU32;
use std::sync::Arc;

use crate::domain::error::DomainError;

/// A rate-limited HTTP client wrapper. Each provider gets its own instance.
pub struct RateLimitedClient {
    client: reqwest::Client,
    limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
}

impl RateLimitedClient {
    pub fn new(requests_per_second: u32) -> Self {
        let quota = Quota::per_second(NonZeroU32::new(requests_per_second).unwrap_or(NonZeroU32::new(1).unwrap()));
        Self {
            client: reqwest::Client::new(),
            limiter: Arc::new(RateLimiter::direct(quota)),
        }
    }

    pub async fn get(&self, url: &str) -> Result<reqwest::Response, DomainError> {
        self.limiter.until_ready().await;
        self.client
            .get(url)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "http".to_string(),
                message: e.to_string(),
            })
    }

    pub async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, DomainError> {
        let resp = self.get(url).await?;
        resp.json::<T>().await.map_err(|e| DomainError::ProviderError {
            chain: "http".to_string(),
            message: format!("JSON parse error: {}", e),
        })
    }

    /// Wait for the rate limiter (exposed for providers that build their own requests).
    pub async fn limiter_wait(&self) {
        self.limiter.until_ready().await;
    }

    /// POST JSON and return the parsed response body as serde_json::Value.
    pub async fn post_json(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, DomainError> {
        self.limiter.until_ready().await;
        let resp = self.client
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "http".to_string(),
                message: e.to_string(),
            })?;
        resp.json::<serde_json::Value>().await.map_err(|e| DomainError::ProviderError {
            chain: "http".to_string(),
            message: format!("JSON parse error: {}", e),
        })
    }

    /// POST JSON and deserialize the response to a specific type.
    pub async fn post_json_typed<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<T, DomainError> {
        self.limiter.until_ready().await;
        let resp = self.client
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "http".to_string(),
                message: e.to_string(),
            })?;
        resp.json::<T>().await.map_err(|e| DomainError::ProviderError {
            chain: "http".to_string(),
            message: format!("JSON parse error: {}", e),
        })
    }
}

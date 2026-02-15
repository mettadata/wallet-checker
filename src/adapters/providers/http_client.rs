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
}

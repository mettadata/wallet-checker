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

    /// GET and parse JSON response. Retries up to 5 times on transient errors with exponential backoff.
    pub async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, DomainError> {
        let mut last_err = None;
        for attempt in 0..5u64 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1000 * (1 << attempt))).await;
            }
            let resp = match self.get(url).await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("{}", e));
                    continue;
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
            {
                last_err = Some(format!("HTTP {}", status));
                continue;
            }

            match resp.json::<T>().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last_err = Some(format!("JSON parse error: {}", e));
                    continue;
                }
            }
        }
        Err(DomainError::ProviderError {
            chain: "http".to_string(),
            message: last_err.unwrap_or_else(|| "Unknown error".to_string()),
        })
    }

    /// Wait for the rate limiter (exposed for providers that build their own requests).
    pub async fn limiter_wait(&self) {
        self.limiter.until_ready().await;
    }

    /// POST JSON and return the parsed response body as serde_json::Value.
    /// Retries up to 5 times on transient errors (rate limiting, non-JSON responses).
    pub async fn post_json(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, DomainError> {
        let mut last_err = None;
        for attempt in 0..5u64 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1000 * (1 << attempt))).await;
            }
            self.limiter.until_ready().await;
            let resp = match self.client.post(url).json(body).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("{}", e));
                    continue;
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
            {
                last_err = Some(format!("HTTP {}", status));
                continue;
            }

            match resp.json::<serde_json::Value>().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last_err = Some(format!("JSON parse error: {}", e));
                    continue;
                }
            }
        }
        Err(DomainError::ProviderError {
            chain: "http".to_string(),
            message: last_err.unwrap_or_else(|| "Unknown error".to_string()),
        })
    }

    /// POST JSON and deserialize the response to a specific type.
    /// Retries up to 5 times on transient errors with exponential backoff.
    pub async fn post_json_typed<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<T, DomainError> {
        let mut last_err = None;
        for attempt in 0..5u64 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1000 * (1 << attempt))).await;
            }
            self.limiter.until_ready().await;
            let resp = match self.client.post(url).json(body).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(format!("{}", e));
                    continue;
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
            {
                last_err = Some(format!("HTTP {}", status));
                continue;
            }

            match resp.json::<T>().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last_err = Some(format!("JSON parse error: {}", e));
                    continue;
                }
            }
        }
        Err(DomainError::ProviderError {
            chain: "http".to_string(),
            message: last_err.unwrap_or_else(|| "Unknown error".to_string()),
        })
    }
}

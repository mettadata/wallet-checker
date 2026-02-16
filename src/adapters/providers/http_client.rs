use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use std::num::NonZeroU32;
use std::sync::Arc;

use crate::domain::error::DomainError;

/// A rate-limited HTTP client wrapper. Each provider gets its own instance.
pub struct RateLimitedClient {
    client: reqwest::Client,
    limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
    api_key: Option<String>,
}

impl RateLimitedClient {
    pub fn new(requests_per_second: u32) -> Self {
        let quota = Quota::per_second(
            NonZeroU32::new(requests_per_second).unwrap_or(NonZeroU32::new(1).unwrap()),
        );
        Self {
            client: reqwest::Client::new(),
            limiter: Arc::new(RateLimiter::direct(quota)),
            api_key: None,
        }
    }

    pub fn new_with_api_key(requests_per_second: u32, api_key: Option<String>) -> Self {
        let quota = Quota::per_second(NonZeroU32::new(requests_per_second).unwrap_or(NonZeroU32::new(1).unwrap()));
        Self {
            client: reqwest::Client::new(),
            limiter: Arc::new(RateLimiter::direct(quota)),
            api_key,
        }
    }

    pub async fn get(&self, url: &str) -> Result<reqwest::Response, DomainError> {
        self.limiter.until_ready().await;
        let mut req = self.client.get(url);
        if let Some(ref key) = self.api_key {
            req = req.header("api-key", key);
        }
        req.send()
            .await
            .map_err(|e| DomainError::ProviderError {
                chain: "http".to_string(),
                message: e.to_string(),
            })
    }

    /// GET and parse JSON response. Retries up to 5 times on transient errors with exponential backoff.
    pub async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<T, DomainError> {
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
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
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
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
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

    /// Return the stored API key (for testing).
    #[cfg(test)]
    pub fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref()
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
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_new_has_no_api_key() {
        let client = RateLimitedClient::new(10);
        assert!(client.api_key().is_none());
    }

    #[test]
    fn test_new_with_api_key_stores_key() {
        let client = RateLimitedClient::new_with_api_key(10, Some("test-key".to_string()));
        assert_eq!(client.api_key(), Some("test-key"));
    }

    #[test]
    fn test_new_with_api_key_none() {
        let client = RateLimitedClient::new_with_api_key(10, None);
        assert!(client.api_key().is_none());
    }

    #[tokio::test]
    async fn test_get_sends_api_key_header() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(header("api-key", "my-secret-key"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .expect(1)
            .mount(&server)
            .await;

        let client = RateLimitedClient::new_with_api_key(10, Some("my-secret-key".to_string()));
        let resp = client.get(&server.uri()).await.unwrap();
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn test_get_without_api_key_sends_no_header() {
        let server = MockServer::start().await;

        // This mock requires the api-key header — it should NOT match
        Mock::given(method("GET"))
            .and(header("api-key", "anything"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        // Fallback: any GET without the header
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&server)
            .await;

        let client = RateLimitedClient::new(10);
        let resp = client.get(&server.uri()).await.unwrap();
        assert_eq!(resp.status(), 200);
    }
}

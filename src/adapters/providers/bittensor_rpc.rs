use async_trait::async_trait;
use blake2::digest::consts::U16;
use blake2::{Blake2b, Digest};

use super::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::BalanceFetcher;
use crate::domain::types::BalanceResult;

type Blake2b128 = Blake2b<U16>;

/// Bittensor balance provider using direct Substrate JSON-RPC (`state_getStorage`).
/// Much faster than the Sidecar REST API.
pub struct BittensorRpcProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl BittensorRpcProvider {
    pub fn new(rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn default_provider() -> Self {
        Self::new("https://bittensor-public.nodies.app", 5)
    }
}

/// Decode an SS58 address to its raw 32-byte account ID.
fn ss58_decode(address: &str) -> Result<[u8; 32], DomainError> {
    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|e| DomainError::ProviderError {
            chain: "Bittensor".to_string(),
            message: format!("SS58 decode error: {}", e),
        })?;
    // 1 byte prefix + 32 bytes pubkey + 2 bytes checksum = 35
    if decoded.len() != 35 {
        return Err(DomainError::ProviderError {
            chain: "Bittensor".to_string(),
            message: format!("Invalid SS58 length: {}", decoded.len()),
        });
    }
    let mut account_id = [0u8; 32];
    account_id.copy_from_slice(&decoded[1..33]);
    Ok(account_id)
}

/// Build the Substrate storage key for `System::Account(account_id)`.
///
/// Key = twox_128("System") || twox_128("Account") || blake2_128_concat(account_id)
fn system_account_storage_key(account_id: &[u8; 32]) -> String {
    // Pre-computed twox_128 hashes (these are constants for all Substrate chains)
    let system_hash = "26aa394eea5630e07c48ae0c9558cef7";
    let account_hash = "b99d880ec681799c0cf30e8886371da9";

    // blake2_128_concat: blake2_128(data) || data
    let mut hasher = Blake2b128::new();
    hasher.update(account_id);
    let hash = hasher.finalize();

    format!(
        "0x{}{}{}{}",
        system_hash,
        account_hash,
        hex::encode(hash),
        hex::encode(account_id),
    )
}

/// Parse a little-endian u128 from a hex string at the given byte offset.
fn parse_le_u128(hex_data: &str, byte_offset: usize) -> u128 {
    let char_offset = byte_offset * 2;
    let char_end = char_offset + 32; // 16 bytes = 32 hex chars
    if hex_data.len() < char_end {
        return 0;
    }
    let slice = &hex_data[char_offset..char_end];
    let bytes = match hex::decode(slice) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    u128::from_le_bytes(arr)
}

#[async_trait]
impl BalanceFetcher for BittensorRpcProvider {
    fn chain_name(&self) -> &str {
        "Bittensor"
    }

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
        let account_id = match ss58_decode(address) {
            Ok(id) => id,
            Err(_) => {
                return Ok(BalanceResult {
                    chain: "Bittensor".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "TAO".to_string(),
                });
            }
        };

        let storage_key = system_account_storage_key(&account_id);

        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "state_getStorage",
            "params": [storage_key]
        });

        let resp: serde_json::Value = match self.client.post_json(&self.rpc_url, &body).await {
            Ok(v) => v,
            Err(_) => {
                return Ok(BalanceResult {
                    chain: "Bittensor".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "TAO".to_string(),
                });
            }
        };

        // result is null for accounts that don't exist on-chain
        let hex_data = match resp.get("result").and_then(|r| r.as_str()) {
            Some(h) => h.trim_start_matches("0x").to_string(),
            None => {
                return Ok(BalanceResult {
                    chain: "Bittensor".to_string(),
                    address: address.to_string(),
                    native_balance: "0".to_string(),
                    native_symbol: "TAO".to_string(),
                });
            }
        };

        // SCALE-encoded AccountInfo layout (Substrate):
        //   nonce: u32          (4 bytes, offset 0)
        //   consumers: u32      (4 bytes, offset 4)
        //   providers: u32      (4 bytes, offset 8)
        //   sufficients: u32    (4 bytes, offset 12)
        //   data.free: u128     (16 bytes, offset 16)
        let free_balance = parse_le_u128(&hex_data, 16);

        Ok(BalanceResult {
            chain: "Bittensor".to_string(),
            address: address.to_string(),
            native_balance: free_balance.to_string(),
            native_symbol: "TAO".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_ss58_decode_valid() {
        // SS58 prefix 42 address
        let address = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
        let account_id = ss58_decode(address).unwrap();
        assert_eq!(account_id.len(), 32);
    }

    #[test]
    fn test_ss58_decode_invalid() {
        assert!(ss58_decode("invalid").is_err());
    }

    #[test]
    fn test_storage_key_format() {
        let account_id = [0u8; 32];
        let key = system_account_storage_key(&account_id);
        // Should start with 0x + system hash + account hash
        assert!(
            key.starts_with("0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9")
        );
        // Total: "0x" + 32 (system) + 32 (account) + 32 (blake2_128) + 64 (account_id) = 162 chars
        assert_eq!(key.len(), 2 + 32 + 32 + 32 + 64);
    }

    #[test]
    fn test_parse_le_u128() {
        // 1_000_000_000 in little-endian hex (9 rao = 1 TAO in old denomination)
        let val: u128 = 1_000_000_000;
        let le_bytes = val.to_le_bytes();
        let hex_str = hex::encode(le_bytes);
        let parsed = parse_le_u128(&hex_str, 0);
        assert_eq!(parsed, 1_000_000_000);
    }

    #[tokio::test]
    async fn test_fetch_bittensor_balance() {
        let server = MockServer::start().await;

        // Build a mock SCALE-encoded AccountInfo response
        // nonce=0(4) + consumers=0(4) + providers=1(4) + sufficients=0(4) + free=1000000000(16) + ...
        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_le_bytes()); // nonce
        data.extend_from_slice(&0u32.to_le_bytes()); // consumers
        data.extend_from_slice(&1u32.to_le_bytes()); // providers
        data.extend_from_slice(&0u32.to_le_bytes()); // sufficients
        data.extend_from_slice(&1_000_000_000u128.to_le_bytes()); // free
        data.extend_from_slice(&0u128.to_le_bytes()); // reserved
        data.extend_from_slice(&0u128.to_le_bytes()); // frozen

        let hex_result = format!("0x{}", hex::encode(&data));

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": hex_result
            })))
            .mount(&server)
            .await;

        let provider = BittensorRpcProvider::new(&server.uri(), 10);
        // Use a well-known SS58 address (Alice on generic Substrate prefix 42)
        let result = provider
            .fetch_balance("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
            .await
            .unwrap();
        assert_eq!(result.native_balance, "1000000000");
        assert_eq!(result.native_symbol, "TAO");
    }

    #[tokio::test]
    async fn test_account_not_found() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": null
            })))
            .mount(&server)
            .await;

        let provider = BittensorRpcProvider::new(&server.uri(), 10);
        let result = provider
            .fetch_balance("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
            .await
            .unwrap();
        assert_eq!(result.native_balance, "0");
    }
}

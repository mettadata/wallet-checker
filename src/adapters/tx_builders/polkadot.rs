use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::{Signer, SigningKey};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

type Blake2b256 = Blake2b<U32>;

/// Polkadot genesis hash (constant).
const GENESIS_HASH: &str = "91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3";

/// Balances pallet index on Polkadot relay chain.
const BALANCES_PALLET: u8 = 0x05;

/// transfer_keep_alive call index within Balances pallet.
const TRANSFER_KEEP_ALIVE: u8 = 0x03;

/// Conservative fixed fee estimate: 0.015 DOT = 15_000_000_000 planck.
const DEFAULT_FEE_PLANCK: u64 = 15_000_000_000;

/// Default spec version (Polkadot runtime v1.2.6).
const DEFAULT_SPEC_VERSION: u32 = 1_002_006;

/// Default transaction version.
const DEFAULT_TX_VERSION: u32 = 26;

/// SCALE compact integer encoding.
fn encode_compact(value: u128) -> Vec<u8> {
    if value < 64 {
        // Single-byte mode: bits 0..5 = value, bits 6..7 = 0b00
        vec![(value as u8) << 2]
    } else if value < 16_384 {
        // Two-byte mode: bits 0..13 = value, bits 14..15 = 0b01
        let encoded = ((value as u16) << 2) | 0x01;
        encoded.to_le_bytes().to_vec()
    } else if value < (1u128 << 30) {
        // Four-byte mode: bits 0..29 = value, bits 30..31 = 0b10
        let encoded = ((value as u32) << 2) | 0x02;
        encoded.to_le_bytes().to_vec()
    } else {
        // Big-integer mode
        // Find minimum number of bytes needed to represent value
        let mut v = value;
        let mut bytes = Vec::new();
        while v > 0 {
            bytes.push((v & 0xFF) as u8);
            v >>= 8;
        }
        if bytes.is_empty() {
            bytes.push(0);
        }
        let num_bytes = bytes.len();
        // Header byte: upper 6 bits = (num_bytes - 4), lower 2 bits = 0b11
        let header = (((num_bytes - 4) as u8) << 2) | 0x03;
        let mut result = vec![header];
        result.extend_from_slice(&bytes);
        result
    }
}

/// Polkadot sweep provider using Substrate Sidecar REST API.
pub struct PolkadotSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl PolkadotSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    /// Fetch account nonce and free balance from Sidecar.
    async fn get_balance_info(
        &self,
        address: &str,
    ) -> Result<(u64, u128), DomainError> {
        let url = format!("{}/accounts/{}/balance-info", self.base_url, address);
        let resp: serde_json::Value = self.client.get_json(&url).await?;

        let nonce = resp
            .get("nonce")
            .and_then(|v| v.as_str().or_else(|| v.as_u64().map(|_| "")).and_then(|_| None).or_else(|| {
                v.as_str().map(|s| s.to_string()).or_else(|| v.as_u64().map(|n| n.to_string()))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|_| "") // dummy
            }))
            // Simpler approach: just parse the nonce field
            .ok_or(())
            .err();

        // Parse nonce - handle both string and numeric JSON values
        let nonce: u64 = if let Some(v) = resp.get("nonce") {
            if let Some(s) = v.as_str() {
                s.parse().map_err(|e| DomainError::ProviderError {
                    chain: "Polkadot".to_string(),
                    message: format!("Invalid nonce: {}", e),
                })?
            } else if let Some(n) = v.as_u64() {
                n
            } else {
                return Err(DomainError::ProviderError {
                    chain: "Polkadot".to_string(),
                    message: "Missing nonce in balance-info".to_string(),
                });
            }
        } else {
            return Err(DomainError::ProviderError {
                chain: "Polkadot".to_string(),
                message: "Missing nonce field in response".to_string(),
            });
        };

        // Parse free balance
        let free: u128 = if let Some(v) = resp.get("free") {
            if let Some(s) = v.as_str() {
                s.parse().map_err(|e| DomainError::ProviderError {
                    chain: "Polkadot".to_string(),
                    message: format!("Invalid free balance: {}", e),
                })?
            } else if let Some(n) = v.as_u64() {
                n as u128
            } else {
                return Err(DomainError::ProviderError {
                    chain: "Polkadot".to_string(),
                    message: "Missing free balance in balance-info".to_string(),
                });
            }
        } else {
            return Err(DomainError::ProviderError {
                chain: "Polkadot".to_string(),
                message: "Missing free field in response".to_string(),
            });
        };

        let _ = nonce;
        Ok((nonce, free))
    }

    /// Fetch runtime spec_version and transaction_version from Sidecar.
    async fn get_runtime_spec(&self) -> Result<(u32, u32), DomainError> {
        let url = format!("{}/runtime/spec", self.base_url);
        let resp: serde_json::Value = self.client.get_json(&url).await?;

        let spec_version = resp
            .get("specVersion")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .ok_or_else(|| DomainError::ProviderError {
                chain: "Polkadot".to_string(),
                message: "Missing specVersion in runtime spec".to_string(),
            })? as u32;

        let tx_version = resp
            .get("transactionVersion")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .ok_or_else(|| DomainError::ProviderError {
                chain: "Polkadot".to_string(),
                message: "Missing transactionVersion in runtime spec".to_string(),
            })? as u32;

        Ok((spec_version, tx_version))
    }

    /// Decode a SS58-encoded Polkadot address to a raw 32-byte account ID.
    fn decode_address(address: &str) -> Result<[u8; 32], DomainError> {
        let decoded = bs58::decode(address).into_vec().map_err(|e| {
            DomainError::TransactionError {
                chain: "Polkadot".to_string(),
                message: format!("Invalid SS58 address: {}", e),
            }
        })?;

        // SS58 format: prefix byte(s) + 32-byte pubkey + 2-byte checksum
        // For Polkadot (network 0), prefix is 1 byte
        if decoded.len() < 35 {
            return Err(DomainError::TransactionError {
                chain: "Polkadot".to_string(),
                message: format!(
                    "SS58 address too short: expected >=35 bytes, got {}",
                    decoded.len()
                ),
            });
        }

        let mut account_id = [0u8; 32];
        account_id.copy_from_slice(&decoded[1..33]);
        Ok(account_id)
    }

    /// Build SCALE-encoded call data for Balances::transfer_keep_alive.
    fn build_call_data(dest_pubkey: &[u8; 32], amount_planck: u128) -> Vec<u8> {
        let mut call = Vec::new();
        call.push(BALANCES_PALLET);
        call.push(TRANSFER_KEEP_ALIVE);
        // MultiAddress::Id(AccountId32): prefix 0x00 + 32-byte pubkey
        call.push(0x00);
        call.extend_from_slice(dest_pubkey);
        // Amount as SCALE compact
        call.extend_from_slice(&encode_compact(amount_planck));
        call
    }

    /// Build the signed payload that gets signed by the sender.
    fn build_signed_payload(
        call_data: &[u8],
        nonce: u64,
        spec_version: u32,
        tx_version: u32,
        genesis_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        // Call data
        payload.extend_from_slice(call_data);
        // Era: immortal
        payload.push(0x00);
        // Nonce: SCALE compact
        payload.extend_from_slice(&encode_compact(nonce as u128));
        // Tip: SCALE compact 0
        payload.extend_from_slice(&encode_compact(0));
        // spec_version: u32 LE
        payload.extend_from_slice(&spec_version.to_le_bytes());
        // transaction_version: u32 LE
        payload.extend_from_slice(&tx_version.to_le_bytes());
        // genesis_hash: 32 bytes
        payload.extend_from_slice(genesis_hash);
        // block_hash: 32 bytes (same as genesis for immortal era)
        payload.extend_from_slice(genesis_hash);
        payload
    }

    /// Assemble the full signed extrinsic ready for broadcast.
    fn build_extrinsic(
        signer_pubkey: &[u8; 32],
        signature: &[u8; 64],
        call_data: &[u8],
        nonce: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        // Version byte: 0x84 = signed transaction, extrinsic version 4
        body.push(0x84);
        // Signer: MultiAddress::Id = 0x00 + 32-byte pubkey
        body.push(0x00);
        body.extend_from_slice(signer_pubkey);
        // Signature: MultiSignature::Ed25519 = 0x00 + 64-byte signature
        body.push(0x00);
        body.extend_from_slice(signature);
        // Era: immortal
        body.push(0x00);
        // Nonce: SCALE compact
        body.extend_from_slice(&encode_compact(nonce as u128));
        // Tip: SCALE compact 0
        body.extend_from_slice(&encode_compact(0));
        // Call data
        body.extend_from_slice(call_data);

        // Length prefix (SCALE compact of body length)
        let mut extrinsic = encode_compact(body.len() as u128);
        extrinsic.extend_from_slice(&body);
        extrinsic
    }
}

#[async_trait]
impl FeeEstimator for PolkadotSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Fetch balance to verify the account exists and has sufficient funds
        let (_nonce, free) = self.get_balance_info(from).await?;

        if free < DEFAULT_FEE_PLANCK as u128 {
            return Err(DomainError::InsufficientBalance {
                chain: "Polkadot".to_string(),
                needed: DEFAULT_FEE_PLANCK.to_string(),
                available: free.to_string(),
            });
        }

        Ok(FeeEstimate {
            fee: DEFAULT_FEE_PLANCK.to_string(),
            symbol: "DOT".to_string(),
            gas_price: Some(format!("{} planck", DEFAULT_FEE_PLANCK)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for PolkadotSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        let amount_planck: u128 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "Polkadot".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Derive Ed25519 key at m/44'/354'/account'/0'/index'
        let key_bytes = derive_all_hardened_key_5(seed, 44, 354, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let signer_pubkey: [u8; 32] = signing_key.verifying_key().to_bytes();

        // Decode destination address
        let dest_pubkey = Self::decode_address(to)?;

        // Get nonce from Sidecar
        let (nonce, _free) = self.get_balance_info(from).await?;

        // Get runtime version (fall back to defaults on error)
        let (spec_version, tx_version) = self
            .get_runtime_spec()
            .await
            .unwrap_or((DEFAULT_SPEC_VERSION, DEFAULT_TX_VERSION));

        // Decode genesis hash
        let genesis_bytes = hex::decode(GENESIS_HASH).map_err(|e| {
            DomainError::TransactionError {
                chain: "Polkadot".to_string(),
                message: format!("Invalid genesis hash: {}", e),
            }
        })?;
        let mut genesis_hash = [0u8; 32];
        genesis_hash.copy_from_slice(&genesis_bytes);

        // Build call data
        let call_data = Self::build_call_data(&dest_pubkey, amount_planck);

        // Build signed payload
        let payload = Self::build_signed_payload(
            &call_data,
            nonce,
            spec_version,
            tx_version,
            &genesis_hash,
        );

        // Sign: if payload > 256 bytes, sign the Blake2b-256 hash instead
        let signature = if payload.len() > 256 {
            let mut hasher = Blake2b256::new();
            hasher.update(&payload);
            let hash = hasher.finalize();
            signing_key.sign(&hash)
        } else {
            signing_key.sign(&payload)
        };

        let sig_bytes: [u8; 64] = signature.to_bytes();

        // Assemble the full signed extrinsic
        let extrinsic = Self::build_extrinsic(&signer_pubkey, &sig_bytes, &call_data, nonce);

        // Hex-encode with 0x prefix
        let hex_tx = format!("0x{}", hex::encode(&extrinsic));

        Ok(SignedTransaction {
            chain: "Polkadot".to_string(),
            raw_tx: hex_tx,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for PolkadotSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/transaction", self.base_url);
        let body = serde_json::json!({ "tx": tx.raw_tx });

        let result: Result<serde_json::Value, DomainError> =
            self.client.post_json(&url, &body).await;

        match result {
            Ok(resp) => {
                let tx_hash = resp
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(BroadcastResult {
                    chain: "Polkadot".to_string(),
                    tx_hash,
                    success: true,
                    message: None,
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "Polkadot".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(format!("{}", e)),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[test]
    fn test_encode_compact_single_byte() {
        // 0 => 0x00
        assert_eq!(encode_compact(0), vec![0x00]);
        // 1 => 0x04
        assert_eq!(encode_compact(1), vec![0x04]);
        // 42 => 42 << 2 = 168 = 0xa8
        assert_eq!(encode_compact(42), vec![0xa8]);
        // 63 => 63 << 2 = 252 = 0xfc
        assert_eq!(encode_compact(63), vec![0xfc]);
    }

    #[test]
    fn test_encode_compact_two_byte() {
        // 64 => (64 << 2) | 1 = 257 => LE: [0x01, 0x01]
        assert_eq!(encode_compact(64), vec![0x01, 0x01]);
        // 16383 => (16383 << 2) | 1 = 65533 => LE: [0xfd, 0xff]
        assert_eq!(encode_compact(16383), vec![0xfd, 0xff]);
    }

    #[test]
    fn test_encode_compact_four_byte() {
        // 16384 => (16384 << 2) | 2 = 65538 => LE: [0x02, 0x00, 0x01, 0x00]
        assert_eq!(encode_compact(16384), vec![0x02, 0x00, 0x01, 0x00]);
    }

    #[test]
    fn test_encode_compact_big_integer() {
        // 1 << 30 = 1073741824 => big-integer mode
        let encoded = encode_compact(1u128 << 30);
        // Header: (1 - 4) would be negative, so num_bytes should be >= 4
        // Value 1073741824 = 0x40000000 = 4 bytes
        // Header: ((4-4) << 2) | 3 = 3
        assert_eq!(encoded[0], 0x03);
        assert_eq!(&encoded[1..], &[0x00, 0x00, 0x00, 0x40]);
    }

    #[test]
    fn test_build_call_data() {
        let dest = [0xABu8; 32];
        let call = PolkadotSweepProvider::build_call_data(&dest, 1_000_000_000_000);

        // pallet 0x05, call 0x03
        assert_eq!(call[0], 0x05);
        assert_eq!(call[1], 0x03);
        // MultiAddress::Id prefix
        assert_eq!(call[2], 0x00);
        // 32-byte destination
        assert_eq!(&call[3..35], &[0xAB; 32]);
        // Remaining bytes are SCALE compact of 1_000_000_000_000
        let amount_encoded = encode_compact(1_000_000_000_000);
        assert_eq!(&call[35..], &amount_encoded);
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/accounts/15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm/balance-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nonce": "0",
                "free": "100000000000000",
                "reserved": "0",
                "miscFrozen": "0",
                "feeFrozen": "0"
            })))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee(
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "1zugcag7cJVBtVRnFxv5Qftn7xKGLgpjrNhPk5Bce7WJjE",
                "50000000000000",
            )
            .await
            .unwrap();

        assert_eq!(fee.symbol, "DOT");
        assert_eq!(fee.fee, DEFAULT_FEE_PLANCK.to_string());
    }

    #[tokio::test]
    async fn test_fee_estimation_insufficient_balance() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/accounts/15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm/balance-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nonce": "0",
                "free": "1000",
                "reserved": "0",
                "miscFrozen": "0",
                "feeFrozen": "0"
            })))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let result = provider
            .estimate_transfer_fee(
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "1zugcag7cJVBtVRnFxv5Qftn7xKGLgpjrNhPk5Bce7WJjE",
                "500",
            )
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock balance-info (for nonce)
        Mock::given(method("GET"))
            .and(path("/accounts/15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm/balance-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nonce": "5",
                "free": "100000000000000",
                "reserved": "0",
                "miscFrozen": "0",
                "feeFrozen": "0"
            })))
            .mount(&server)
            .await;

        // Mock runtime spec
        Mock::given(method("GET"))
            .and(path("/runtime/spec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "specName": "polkadot",
                "specVersion": 1002006,
                "transactionVersion": 26
            })))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: DEFAULT_FEE_PLANCK.to_string(),
            symbol: "DOT".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        let tx = provider
            .build_transfer(
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "50000000000000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Polkadot");
        assert!(tx.raw_tx.starts_with("0x"));
        assert!(tx.raw_tx.len() > 10);
        // Verify it decodes to valid hex
        assert!(hex::decode(&tx.raw_tx[2..]).is_ok());
    }

    #[tokio::test]
    async fn test_build_transfer_runtime_fallback() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Mock balance-info (for nonce)
        Mock::given(method("GET"))
            .and(path("/accounts/15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm/balance-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nonce": "0",
                "free": "100000000000000",
                "reserved": "0",
                "miscFrozen": "0",
                "feeFrozen": "0"
            })))
            .mount(&server)
            .await;

        // runtime/spec returns error - should fall back to defaults
        Mock::given(method("GET"))
            .and(path("/runtime/spec"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: DEFAULT_FEE_PLANCK.to_string(),
            symbol: "DOT".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        // Should succeed even with runtime spec failure (uses defaults)
        let tx = provider
            .build_transfer(
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm",
                "50000000000000",
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "Polkadot");
        assert!(tx.raw_tx.starts_with("0x"));
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/transaction"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "hash": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
            })))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Polkadot".to_string(),
            raw_tx: "0xdeadbeef".to_string(),
            from: "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm".to_string(),
            to: "1zugcag7cJVBtVRnFxv5Qftn7xKGLgpjrNhPk5Bce7WJjE".to_string(),
            amount: "50000000000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(
            result.tx_hash,
            "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        );
    }

    #[tokio::test]
    async fn test_broadcast_failure() {
        let server = MockServer::start().await;

        // Return non-JSON so post_json fails and broadcast returns success=false
        Mock::given(method("POST"))
            .and(path("/transaction"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .mount(&server)
            .await;

        let provider = PolkadotSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Polkadot".to_string(),
            raw_tx: "0xbadtx".to_string(),
            from: "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm".to_string(),
            to: "15oF4uVJwmo4TdGW7VfQxNLavjCXviqWrztPu7CAkKWsePAm".to_string(),
            amount: "50000000000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(!result.success);
        assert!(result.message.is_some());
    }

    #[test]
    fn test_extrinsic_structure() {
        // Verify the extrinsic has correct structure
        let signer = [0x01u8; 32];
        let signature = [0x02u8; 64];
        let call_data = vec![0x05, 0x03, 0x00]; // minimal call
        let nonce = 0u64;

        let extrinsic =
            PolkadotSweepProvider::build_extrinsic(&signer, &signature, &call_data, nonce);

        // First byte(s) are SCALE compact length prefix
        // Then 0x84 (signed extrinsic v4)
        // Find where the body starts (after compact length prefix)
        let compact_len = encode_compact((1 + 1 + 32 + 1 + 64 + 1 + 1 + 1 + 3) as u128);
        let body_start = compact_len.len();

        assert_eq!(extrinsic[body_start], 0x84); // version
        assert_eq!(extrinsic[body_start + 1], 0x00); // MultiAddress::Id prefix
        assert_eq!(&extrinsic[body_start + 2..body_start + 34], &[0x01; 32]); // signer pubkey
        assert_eq!(extrinsic[body_start + 34], 0x00); // MultiSignature::Ed25519 prefix
        assert_eq!(
            &extrinsic[body_start + 35..body_start + 99],
            &[0x02; 64]
        ); // signature
        assert_eq!(extrinsic[body_start + 99], 0x00); // immortal era
    }
}

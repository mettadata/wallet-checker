use async_trait::async_trait;
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature};
use sha2::{Digest, Sha256};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Cosmos SDK sweep provider using LCD REST endpoints.
/// Works for Cosmos Hub, Osmosis, THORChain, and other Cosmos SDK chains.
/// Uses Amino JSON sign mode for transaction signing.
pub struct CosmosSweepProvider {
    chain_name: String,
    chain_symbol: String,
    chain_id: String,
    denom: String,
    coin_type: u32,
    base_url: String,
    default_fee: u64,
    client: RateLimitedClient,
}

impl CosmosSweepProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_name: &str,
        chain_symbol: &str,
        chain_id: &str,
        denom: &str,
        coin_type: u32,
        base_url: &str,
        default_fee: u64,
        rate_limit: u32,
    ) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            chain_id: chain_id.to_string(),
            denom: denom.to_string(),
            coin_type,
            base_url: base_url.trim_end_matches('/').to_string(),
            default_fee,
            client: RateLimitedClient::new(rate_limit),
        }
    }

    pub fn cosmos_hub(base_url: &str, rate_limit: u32) -> Self {
        Self::new(
            "Cosmos Hub",
            "ATOM",
            "cosmoshub-4",
            "uatom",
            118,
            base_url,
            5000,
            rate_limit,
        )
    }

    pub fn osmosis(base_url: &str, rate_limit: u32) -> Self {
        Self::new(
            "Osmosis",
            "OSMO",
            "osmosis-1",
            "uosmo",
            118,
            base_url,
            2500,
            rate_limit,
        )
    }

    pub fn thorchain(base_url: &str, rate_limit: u32) -> Self {
        Self::new(
            "THORChain",
            "RUNE",
            "thorchain-1",
            "rune",
            931,
            base_url,
            2000000,
            rate_limit, // 0.02 RUNE
        )
    }

    async fn get_account_info(&self, address: &str) -> Result<(u64, u64), DomainError> {
        let url = format!("{}/cosmos/auth/v1beta1/accounts/{}", self.base_url, address);
        let resp: serde_json::Value =
            self.client
                .get_json(&url)
                .await
                .map_err(|e| DomainError::ProviderError {
                    chain: self.chain_name.clone(),
                    message: format!("Account info fetch failed: {}", e),
                })?;

        let account = resp
            .get("account")
            .ok_or_else(|| DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: "Missing account in response".to_string(),
            })?;

        let account_number = account
            .get("account_number")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let sequence = account
            .get("sequence")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        Ok((account_number, sequence))
    }
}

#[async_trait]
impl FeeEstimator for CosmosSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        Ok(FeeEstimate {
            fee: self.default_fee.to_string(),
            symbol: self.chain_symbol.clone(),
            gas_price: Some(format!("{} {}", self.default_fee, self.denom)),
            gas_limit: Some(200_000),
        })
    }
}

#[async_trait]
impl TransactionBuilder for CosmosSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        let (account_number, sequence) = self.get_account_info(from).await?;

        let fee_amount = fee.fee.clone();
        let gas_limit = fee.gas_limit.unwrap_or(200_000);

        // Derive signing key
        let signing_key =
            derive_bip44_key(seed, 44, self.coin_type, account_index, 0, address_index)?;
        let pubkey_bytes = compressed_pubkey(&signing_key);

        // Build Amino JSON sign doc
        let sign_doc = serde_json::json!({
            "account_number": account_number.to_string(),
            "chain_id": self.chain_id,
            "fee": {
                "amount": [{"amount": fee_amount, "denom": self.denom}],
                "gas": gas_limit.to_string()
            },
            "memo": "",
            "msgs": [{
                "type": "cosmos-sdk/MsgSend",
                "value": {
                    "from_address": from,
                    "to_address": to,
                    "amount": [{"amount": amount, "denom": self.denom}]
                }
            }],
            "sequence": sequence.to_string()
        });

        // Deterministic JSON serialization (sorted keys)
        let sign_bytes = sorted_json(&sign_doc);

        // SHA256 hash
        let hash = Sha256::digest(sign_bytes.as_bytes());

        // Sign with secp256k1
        let (signature, _): (Signature, _) =
            signing_key
                .sign_prehash(&hash)
                .map_err(|e| DomainError::TransactionError {
                    chain: self.chain_name.clone(),
                    message: format!("Signing failed: {}", e),
                })?;

        let sig_bytes = signature.to_bytes();
        let sig_base64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig_bytes);
        let pubkey_base64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pubkey_bytes);

        // Build the broadcast-ready tx
        let tx = serde_json::json!({
            "tx": {
                "msg": [{
                    "type": "cosmos-sdk/MsgSend",
                    "value": {
                        "from_address": from,
                        "to_address": to,
                        "amount": [{"amount": amount, "denom": self.denom}]
                    }
                }],
                "fee": {
                    "amount": [{"amount": fee_amount, "denom": self.denom}],
                    "gas": gas_limit.to_string()
                },
                "signatures": [{
                    "pub_key": {
                        "type": "tendermint/PubKeySecp256k1",
                        "value": pubkey_base64
                    },
                    "signature": sig_base64
                }],
                "memo": ""
            },
            "mode": "sync"
        });

        Ok(SignedTransaction {
            chain: self.chain_name.clone(),
            raw_tx: serde_json::to_string(&tx).unwrap_or_default(),
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for CosmosSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/cosmos/tx/v1beta1/txs", self.base_url);

        let tx_json: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap_or_default();

        let resp: serde_json::Value = self.client.post_json(&url, &tx_json).await.map_err(|e| {
            DomainError::ProviderError {
                chain: self.chain_name.clone(),
                message: format!("Broadcast failed: {}", e),
            }
        })?;

        let tx_response = resp.get("tx_response");
        let code = tx_response
            .and_then(|r| r.get("code"))
            .and_then(|c| c.as_u64())
            .unwrap_or(1);

        let tx_hash = tx_response
            .and_then(|r| r.get("txhash"))
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();

        let raw_log = tx_response
            .and_then(|r| r.get("raw_log"))
            .and_then(|l| l.as_str())
            .map(|s| s.to_string());

        Ok(BroadcastResult {
            chain: self.chain_name.clone(),
            tx_hash,
            success: code == 0,
            message: raw_log,
        })
    }
}

/// Produce deterministic JSON with sorted keys (required for Amino signing).
fn sorted_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let entries: Vec<String> = keys
                .iter()
                .map(|k| format!("\"{}\":{}", k, sorted_json(&map[*k])))
                .collect();
            format!("{{{}}}", entries.join(","))
        }
        serde_json::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(sorted_json).collect();
            format!("[{}]", items.join(","))
        }
        serde_json::Value::String(s) => format!("\"{}\"", s),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[tokio::test]
    async fn test_fee_estimation_cosmos() {
        let provider = CosmosSweepProvider::cosmos_hub("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("cosmos1from", "cosmos1to", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "ATOM");
        assert_eq!(fee.fee, "5000");
    }

    #[tokio::test]
    async fn test_fee_estimation_osmosis() {
        let provider = CosmosSweepProvider::osmosis("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("osmo1from", "osmo1to", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "OSMO");
        assert_eq!(fee.fee, "2500");
    }

    #[tokio::test]
    async fn test_fee_estimation_thorchain() {
        let provider = CosmosSweepProvider::thorchain("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("thor1from", "thor1to", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "RUNE");
        assert_eq!(fee.fee, "2000000");
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/cosmos/tx/v1beta1/txs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tx_response": {
                    "code": 0,
                    "txhash": "ABCDEF123456",
                    "raw_log": "[]"
                }
            })))
            .mount(&server)
            .await;

        let provider = CosmosSweepProvider::cosmos_hub(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "Cosmos Hub".to_string(),
            raw_tx: r#"{"tx":{},"mode":"sync"}"#.to_string(),
            from: "cosmos1from".to_string(),
            to: "cosmos1to".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "ABCDEF123456");
    }

    #[tokio::test]
    async fn test_build_transfer() {
        let server = MockServer::start().await;
        let seed = test_seed();

        Mock::given(method("GET"))
            .and(path_regex(r"/cosmos/auth/v1beta1/accounts/.*"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "account": {
                    "account_number": "12345",
                    "sequence": "0"
                }
            })))
            .mount(&server)
            .await;

        let provider = CosmosSweepProvider::cosmos_hub(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: "5000".to_string(),
            symbol: "ATOM".to_string(),
            gas_price: None,
            gas_limit: Some(200_000),
        };

        let tx = provider
            .build_transfer("cosmos1from", "cosmos1to", "1000000", &seed, &fee, 0, 0)
            .await
            .unwrap();

        assert_eq!(tx.chain, "Cosmos Hub");
        assert!(!tx.raw_tx.is_empty());
        // Should be valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&tx.raw_tx).unwrap();
        assert!(parsed.get("tx").is_some());
    }

    #[test]
    fn test_sorted_json() {
        let val = serde_json::json!({"b": 2, "a": 1, "c": {"z": 26, "a": 1}});
        let result = sorted_json(&val);
        assert_eq!(result, r#"{"a":1,"b":2,"c":{"a":1,"z":26}}"#);
    }

    #[test]
    fn test_sorted_json_with_arrays() {
        let val = serde_json::json!({"msgs": [{"type": "send", "value": "100"}]});
        let result = sorted_json(&val);
        assert_eq!(result, r#"{"msgs":[{"type":"send","value":"100"}]}"#);
    }
}

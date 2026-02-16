use async_trait::async_trait;
use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::Digest;

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_bip44_key;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// XRP sweep provider using the XRPL JSON-RPC API.
pub struct XrpSweepProvider {
    rpc_url: String,
    client: RateLimitedClient,
}

impl XrpSweepProvider {
    pub fn new(rpc_url: &str, rate_limit: u32) -> Self {
        Self {
            rpc_url: rpc_url.to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    async fn rpc_call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, DomainError> {
        let body = serde_json::json!({
            "method": method,
            "params": [params]
        });
        let resp: serde_json::Value = self.client.post_json(&self.rpc_url, &body).await?;

        let result = resp
            .get("result")
            .cloned()
            .ok_or_else(|| DomainError::ProviderError {
                chain: "XRP".to_string(),
                message: "Missing result in RPC response".to_string(),
            })?;

        if result.get("error").is_some() {
            let msg = result
                .get("error_message")
                .and_then(|m| m.as_str())
                .unwrap_or("Unknown error");
            return Err(DomainError::ProviderError {
                chain: "XRP".to_string(),
                message: msg.to_string(),
            });
        }

        Ok(result)
    }

    async fn get_account_info(&self, address: &str) -> Result<serde_json::Value, DomainError> {
        self.rpc_call(
            "account_info",
            serde_json::json!({
                "account": address,
                "ledger_index": "validated"
            }),
        )
        .await
    }
}

#[async_trait]
impl FeeEstimator for XrpSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        _from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // XRP standard fee is 12 drops (0.000012 XRP)
        // Use a conservative estimate of 120 drops for network load
        Ok(FeeEstimate {
            fee: "120".to_string(), // 120 drops
            symbol: "XRP".to_string(),
            gas_price: Some("12 drops (base)".to_string()),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for XrpSweepProvider {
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
        // Get account sequence
        let account_info = self.get_account_info(from).await?;
        let sequence = account_info
            .get("account_data")
            .and_then(|d| d.get("Sequence"))
            .and_then(|s| s.as_u64())
            .ok_or_else(|| DomainError::TransactionError {
                chain: "XRP".to_string(),
                message: "Could not get account sequence".to_string(),
            })? as u32;

        // Get current ledger index for LastLedgerSequence
        let ledger_idx = account_info
            .get("ledger_current_index")
            .and_then(|l| l.as_u64())
            .unwrap_or(0) as u32;

        // Derive signing key: m/44'/144'/account'/0/index
        let signing_key = derive_bip44_key(seed, 44, 144, account_index, 0, address_index)?;

        // Get the compressed public key for the signing key
        let verifying_key = signing_key.verifying_key();
        let pubkey_bytes = verifying_key.to_encoded_point(true);
        let pubkey_hex = hex::encode(pubkey_bytes.as_bytes());

        let amount_drops: u64 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "XRP".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        let fee_drops: u64 = fee.fee.parse().unwrap_or(12);

        // Build XRP Payment transaction binary
        let tx_blob = build_xrp_payment(
            from,
            to,
            amount_drops,
            fee_drops,
            sequence,
            ledger_idx + 20, // LastLedgerSequence: current + 20
            &pubkey_hex,
            &signing_key,
        )?;

        Ok(SignedTransaction {
            chain: "XRP".to_string(),
            raw_tx: tx_blob,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for XrpSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let result = self
            .rpc_call(
                "submit",
                serde_json::json!({
                    "tx_blob": tx.raw_tx
                }),
            )
            .await;

        match result {
            Ok(resp) => {
                let engine_result = resp
                    .get("engine_result")
                    .and_then(|r| r.as_str())
                    .unwrap_or("");

                let _success = engine_result == "tesSUCCESS" || engine_result.starts_with("tec");

                let tx_hash = resp
                    .get("tx_json")
                    .and_then(|t| t.get("hash"))
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();

                Ok(BroadcastResult {
                    chain: "XRP".to_string(),
                    tx_hash,
                    success: engine_result == "tesSUCCESS",
                    message: Some(engine_result.to_string()),
                })
            }
            Err(e) => Ok(BroadcastResult {
                chain: "XRP".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(format!("{}", e)),
            }),
        }
    }
}

// ── XRP Binary Serialization ──

/// Decode an XRP Base58Check address to 20-byte account ID.
fn xrp_address_to_account_id(address: &str) -> Result<[u8; 20], DomainError> {
    const XRP_ALPHABET: &str = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

    let decoded = bs58::decode(address)
        .with_alphabet(&bs58::Alphabet::new(XRP_ALPHABET.as_bytes().try_into().unwrap()).unwrap())
        .into_vec()
        .map_err(|e| DomainError::TransactionError {
            chain: "XRP".to_string(),
            message: format!("Invalid XRP address: {}", e),
        })?;

    // Format: version(1) + account_id(20) + checksum(4) = 25 bytes
    if decoded.len() != 25 {
        return Err(DomainError::TransactionError {
            chain: "XRP".to_string(),
            message: format!("Invalid XRP address length: {}", decoded.len()),
        });
    }

    let mut account_id = [0u8; 20];
    account_id.copy_from_slice(&decoded[1..21]);
    Ok(account_id)
}

/// XRP uses SHA-512 with first half (256 bits) for transaction signing.
fn half_sha512(data: &[u8]) -> [u8; 32] {
    use sha2::Sha512;
    let hash = Sha512::digest(data);
    let mut result = [0u8; 32];
    result.copy_from_slice(&hash[..32]);
    result
}

/// Encode a VL (variable length) field.
fn encode_vl(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut result = Vec::new();
    if len <= 192 {
        result.push(len as u8);
    } else if len <= 12480 {
        let adjusted = len - 193;
        result.push((adjusted >> 8) as u8 + 193);
        result.push((adjusted & 0xff) as u8);
    } else {
        let adjusted = len - 12481;
        result.push(((adjusted >> 16) as u8) + 241);
        result.push(((adjusted >> 8) & 0xff) as u8);
        result.push((adjusted & 0xff) as u8);
    }
    result.extend_from_slice(data);
    result
}

/// Build and sign an XRP Payment transaction, returning the hex tx_blob.
#[allow(clippy::too_many_arguments)]
fn build_xrp_payment(
    from: &str,
    to: &str,
    amount_drops: u64,
    fee_drops: u64,
    sequence: u32,
    last_ledger_sequence: u32,
    pubkey_hex: &str,
    signing_key: &SigningKey,
) -> Result<String, DomainError> {
    let from_id = xrp_address_to_account_id(from)?;
    let to_id = xrp_address_to_account_id(to)?;

    let pubkey_bytes = hex::decode(pubkey_hex).map_err(|e| DomainError::TransactionError {
        chain: "XRP".to_string(),
        message: format!("Invalid pubkey hex: {}", e),
    })?;

    // Build the serialized transaction fields in canonical order.
    // XRP field order: by type code then field code.
    //
    // Field codes used:
    // TransactionType (UInt16, type=1, field=2)  -> 0x12
    // Flags (UInt32, type=2, field=2)            -> 0x22
    // Sequence (UInt32, type=2, field=4)         -> 0x24
    // LastLedgerSequence (UInt32, type=2, field=27) -> 0x201B
    // Amount (Amount, type=6, field=1)           -> 0x61
    // Fee (Amount, type=6, field=8)              -> 0x68
    // Destination (AccountID, type=8, field=3)   -> 0x83
    // Account (AccountID, type=8, field=1)       -> 0x81
    // SigningPubKey (Blob, type=7, field=3)      -> 0x73
    // TxnSignature (Blob, type=7, field=4)       -> 0x74

    let fields = vec![
        // TransactionType: Payment = 0
        (0x12u16, encode_uint16(0)),
        // Flags: 0
        (0x22, encode_uint32(0)),
        // Sequence
        (0x24, encode_uint32(sequence)),
        // LastLedgerSequence
        (0x201B, encode_uint32(last_ledger_sequence)),
        // Amount (drops as XRP amount encoding: positive amount in drops with high bit clear)
        (0x61, encode_xrp_amount(amount_drops)),
        // Fee (drops)
        (0x68, encode_xrp_amount(fee_drops)),
        // SigningPubKey
        (0x73, encode_vl(&pubkey_bytes)),
        // Account
        (0x81, encode_vl(&from_id)),
        // Destination
        (0x83, encode_vl(&to_id)),
    ];

    // Sort by field code (already in canonical order above)

    // Build unsigned serialized tx for signing
    let mut unsigned_bytes = Vec::new();
    for (field_id, data) in &fields {
        if *field_id <= 0xFF {
            unsigned_bytes.push(*field_id as u8);
        } else {
            unsigned_bytes.push((*field_id >> 8) as u8);
            unsigned_bytes.push(*field_id as u8);
        }
        unsigned_bytes.extend_from_slice(data);
    }

    // Hash prefix for signing: 0x53545800 ("STX\0")
    let mut signing_data = vec![0x53, 0x54, 0x58, 0x00];
    signing_data.extend_from_slice(&unsigned_bytes);
    let hash = half_sha512(&signing_data);

    // Sign
    let (signature, _recid): (Signature, _) =
        signing_key
            .sign_prehash(&hash)
            .map_err(|e| DomainError::TransactionError {
                chain: "XRP".to_string(),
                message: format!("Signing failed: {}", e),
            })?;

    let sig_der = signature.to_der();
    let sig_bytes = sig_der.as_bytes();

    // Build the final signed transaction (insert TxnSignature field)
    let mut signed_bytes = Vec::new();
    for (field_id, data) in &fields {
        if *field_id <= 0xFF {
            signed_bytes.push(*field_id as u8);
        } else {
            signed_bytes.push((*field_id >> 8) as u8);
            signed_bytes.push(*field_id as u8);
        }
        signed_bytes.extend_from_slice(data);

        // Insert TxnSignature after SigningPubKey
        if *field_id == 0x73 {
            signed_bytes.push(0x74);
            signed_bytes.extend_from_slice(&encode_vl(sig_bytes));
        }
    }

    Ok(hex::encode(signed_bytes).to_uppercase())
}

fn encode_uint16(val: u16) -> Vec<u8> {
    val.to_be_bytes().to_vec()
}

fn encode_uint32(val: u32) -> Vec<u8> {
    val.to_be_bytes().to_vec()
}

/// Encode XRP native amount (drops). Positive amount with bit 62 set (not-IOU flag).
fn encode_xrp_amount(drops: u64) -> Vec<u8> {
    // XRP amount: bit 63 = 0 (positive), bit 62 = 1 (not IOU = XRP native)
    let encoded = drops | 0x4000_0000_0000_0000;
    encoded.to_be_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fee_estimation() {
        let provider = XrpSweepProvider::new("https://example.com", 10);
        let fee = provider
            .estimate_transfer_fee("rFrom", "rTo", "1000000")
            .await
            .unwrap();
        assert_eq!(fee.symbol, "XRP");
        assert_eq!(fee.fee, "120");
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(body_partial_json(serde_json::json!({"method": "submit"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "engine_result": "tesSUCCESS",
                    "tx_json": {
                        "hash": "ABC123DEF456"
                    }
                }
            })))
            .mount(&server)
            .await;

        let provider = XrpSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "XRP".to_string(),
            raw_tx: "120000".to_string(),
            from: "rFrom".to_string(),
            to: "rTo".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "ABC123DEF456");
    }

    #[test]
    fn test_xrp_amount_encoding() {
        let encoded = encode_xrp_amount(1_000_000); // 1 XRP
        assert_eq!(encoded.len(), 8);
        // Bit 62 should be set
        assert!(encoded[0] & 0x40 != 0);
    }
}

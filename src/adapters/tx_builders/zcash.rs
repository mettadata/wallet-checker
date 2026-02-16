use async_trait::async_trait;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::hashes::Hash;
use bitcoin::key::CompressedPublicKey;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::NetworkKind;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Zcash consensus branch ID for Sapling (used in v4 transactions).
const SAPLING_BRANCH_ID: u32 = 0x76b809bb;

/// Zcash version group ID for Sapling v4 transactions.
const SAPLING_VERSION_GROUP_ID: u32 = 0x892F2085;

/// UTXO from the Blockbook API.
#[derive(Deserialize, Debug, Clone)]
struct BlockbookUtxo {
    txid: String,
    vout: u32,
    value: String,
}

/// Zcash sweep provider using the Blockbook API.
/// Only supports transparent P2PKH addresses.
/// Uses Zcash v4 (Sapling) transaction format with ZIP 243 sighash.
pub struct ZcashSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl ZcashSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32, api_key: Option<String>) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new_with_api_key(rate_limit, api_key),
        }
    }

    async fn fetch_utxos(&self, address: &str) -> Result<Vec<BlockbookUtxo>, DomainError> {
        let url = format!("{}/utxo/{}", self.base_url, address);
        let resp: Vec<BlockbookUtxo> =
            self.client
                .get_json(&url)
                .await
                .map_err(|e| DomainError::ProviderError {
                    chain: "Zcash".to_string(),
                    message: format!("UTXO fetch failed: {}", e),
                })?;
        Ok(resp)
    }

    fn derive_key(&self, seed: &[u8], account: u32, index: u32) -> Result<Xpriv, DomainError> {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Main, seed)
            .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(44)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(133) // coin_type = 133 for ZEC
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(account)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(0)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(index)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ]);

        master
            .derive_priv(&secp, &path)
            .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))
    }
}

#[async_trait]
impl FeeEstimator for ZcashSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::ProviderError {
                chain: "Zcash".to_string(),
                message: "No UTXOs found".to_string(),
            });
        }

        // Zcash v4 transparent-only tx: similar to Bitcoin legacy but with extra header fields
        // ~148 bytes per input, ~34 bytes per output, ~28 bytes overhead (v4 header + extra fields)
        let tx_size = 28 + 148 * utxos.len() as u64 + 34;
        // Zcash default fee: 10 sat/byte (1000 zatoshi/kB minimum)
        let fee_rate: u64 = 10;
        let fee_zats = tx_size * fee_rate;

        Ok(FeeEstimate {
            fee: fee_zats.to_string(),
            symbol: "ZEC".to_string(),
            gas_price: Some(format!("{} zat/byte", fee_rate)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for ZcashSweepProvider {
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
        let secp = Secp256k1::new();
        let utxos = self.fetch_utxos(from).await?;

        if utxos.is_empty() {
            return Err(DomainError::TransactionError {
                chain: "Zcash".to_string(),
                message: "No UTXOs to spend".to_string(),
            });
        }

        let send_amount = amount
            .parse::<u64>()
            .map_err(|e| DomainError::TransactionError {
                chain: "Zcash".to_string(),
                message: format!("Invalid amount: {}", e),
            })?;

        // Derive signing key
        let derived = self.derive_key(seed, account_index, address_index)?;
        let privkey = bitcoin::PrivateKey::new(derived.private_key, bitcoin::Network::Bitcoin);
        let compressed_pk =
            CompressedPublicKey::from_private_key(&secp, &privkey).map_err(|e| {
                DomainError::TransactionError {
                    chain: "Zcash".to_string(),
                    message: format!("Public key derivation failed: {}", e),
                }
            })?;

        // Build the P2PKH script for the source address (for signing)
        let pubkey_hash = bitcoin::PubkeyHash::from_raw_hash(bitcoin::hashes::hash160::Hash::hash(
            &compressed_pk.to_bytes(),
        ));
        let source_script = build_p2pkh_script(&pubkey_hash.to_byte_array());

        // Decode destination address to get hash160
        let dest_hash160 = decode_zcash_address_hash160(to)?;
        let dest_script = build_p2pkh_script(&dest_hash160);

        // Parse UTXOs into our internal format
        let parsed_utxos: Vec<ZcashUtxo> = utxos
            .iter()
            .map(|u| {
                let value = u.value.parse::<u64>().unwrap_or(0);
                let mut txid_bytes = [0u8; 32];
                if let Ok(bytes) = hex::decode(&u.txid) {
                    if bytes.len() == 32 {
                        // Reverse for internal byte order (little-endian)
                        for (i, b) in bytes.iter().enumerate() {
                            txid_bytes[31 - i] = *b;
                        }
                    }
                }
                ZcashUtxo {
                    txid: txid_bytes,
                    vout: u.vout,
                    value,
                }
            })
            .collect();

        // Build and sign Zcash v4 transparent-only transaction using ZIP 243 sighash
        let raw_tx = build_signed_zcash_v4_tx(
            &secp,
            &privkey,
            &compressed_pk,
            &parsed_utxos,
            &dest_script,
            send_amount,
            &source_script,
        )?;

        Ok(SignedTransaction {
            chain: "Zcash".to_string(),
            raw_tx: hex::encode(&raw_tx),
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for ZcashSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/sendtx/{}", self.base_url, tx.raw_tx);

        self.client.limiter_wait().await;
        let resp = reqwest::Client::new().get(&url).send().await.map_err(|e| {
            DomainError::ProviderError {
                chain: "Zcash".to_string(),
                message: format!("Broadcast failed: {}", e),
            }
        })?;

        let status = resp.status();
        let body_text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            // Blockbook returns the txid as JSON with "result" field
            let parsed: serde_json::Value = serde_json::from_str(&body_text).unwrap_or_default();
            let tx_hash = parsed
                .get("result")
                .and_then(|r| r.as_str())
                .unwrap_or(&body_text)
                .trim_matches('"')
                .to_string();

            Ok(BroadcastResult {
                chain: "Zcash".to_string(),
                tx_hash,
                success: true,
                message: None,
            })
        } else {
            Ok(BroadcastResult {
                chain: "Zcash".to_string(),
                tx_hash: String::new(),
                success: false,
                message: Some(body_text),
            })
        }
    }
}

// --- Internal types and helpers ---

struct ZcashUtxo {
    txid: [u8; 32],
    vout: u32,
    value: u64,
}

/// Decode a Zcash transparent P2PKH address (2-byte version prefix) to its hash160.
fn decode_zcash_address_hash160(address: &str) -> Result<[u8; 20], DomainError> {
    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|e| DomainError::TransactionError {
            chain: "Zcash".to_string(),
            message: format!("Invalid address: {}", e),
        })?;

    // Base58Check: version(2) + hash160(20) + checksum(4) = 26 bytes
    if decoded.len() != 26 {
        return Err(DomainError::TransactionError {
            chain: "Zcash".to_string(),
            message: format!(
                "Invalid Zcash address length: expected 26 bytes, got {}",
                decoded.len()
            ),
        });
    }

    // Verify version bytes
    if decoded[0] != 0x1C || decoded[1] != 0xB8 {
        return Err(DomainError::TransactionError {
            chain: "Zcash".to_string(),
            message: "Invalid Zcash transparent address version".to_string(),
        });
    }

    // Verify checksum
    let payload = &decoded[..22];
    let expected_checksum = &decoded[22..26];
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    if &h2[..4] != expected_checksum {
        return Err(DomainError::TransactionError {
            chain: "Zcash".to_string(),
            message: "Invalid address checksum".to_string(),
        });
    }

    let mut hash160 = [0u8; 20];
    hash160.copy_from_slice(&decoded[2..22]);
    Ok(hash160)
}

/// Build a standard P2PKH script: OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG
fn build_p2pkh_script(hash160: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(25);
    script.push(0x76); // OP_DUP
    script.push(0xa9); // OP_HASH160
    script.push(0x14); // Push 20 bytes
    script.extend_from_slice(hash160);
    script.push(0x88); // OP_EQUALVERIFY
    script.push(0xac); // OP_CHECKSIG
    script
}

/// BLAKE2b-256 with personalization, as required by ZIP 243.
/// The blake2 crate 0.10 does not expose personalization through its public API,
/// so we use a manual BLAKE2b implementation with personalization via the parameter block.
fn blake2b_256_personal(personalization: &[u8], data: &[u8]) -> [u8; 32] {
    blake2b_256_with_personalization(personalization, data)
}

/// Manual BLAKE2b-256 with personalization support.
/// Implements the BLAKE2b algorithm with a custom personalization string
/// as specified in RFC 7693 and used by Zcash ZIP 243.
fn blake2b_256_with_personalization(personalization: &[u8], data: &[u8]) -> [u8; 32] {
    // BLAKE2b initialization vector
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];

    // BLAKE2b sigma (message schedule)
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];

    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);

        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;

        if last {
            v[14] = !v[14];
        }

        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }

        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    // Build the parameter block for BLAKE2b with personalization
    // Parameter block is 64 bytes
    let mut p = [0u8; 64];
    p[0] = 32; // digest length (32 bytes = 256 bits)
    p[1] = 0; // key length
    p[2] = 1; // fanout
    p[3] = 1; // depth

    // Personalization goes in bytes 48..64
    let plen = personalization.len().min(16);
    p[48..48 + plen].copy_from_slice(&personalization[..plen]);

    // Initialize state: XOR IV with parameter block
    let mut h = IV;
    for i in 0..8 {
        let param_word = u64::from_le_bytes([
            p[i * 8],
            p[i * 8 + 1],
            p[i * 8 + 2],
            p[i * 8 + 3],
            p[i * 8 + 4],
            p[i * 8 + 5],
            p[i * 8 + 6],
            p[i * 8 + 7],
        ]);
        h[i] ^= param_word;
    }

    // Process data in 128-byte blocks
    let mut offset = 0usize;
    let data_len = data.len();

    while offset + 128 < data_len {
        let mut block = [0u8; 128];
        block.copy_from_slice(&data[offset..offset + 128]);
        offset += 128;
        compress(&mut h, &block, offset as u128, false);
    }

    // Final block (padded with zeros)
    let mut block = [0u8; 128];
    let remaining = data_len - offset;
    block[..remaining].copy_from_slice(&data[offset..]);
    compress(&mut h, &block, data_len as u128, true);

    // Output 32 bytes
    let mut out = [0u8; 32];
    for i in 0..4 {
        let bytes = h[i].to_le_bytes();
        out[i * 8..i * 8 + 8].copy_from_slice(&bytes);
    }
    out
}

/// Write a variable-length integer (Bitcoin varint encoding).
fn write_varint(buf: &mut Vec<u8>, val: u64) {
    if val < 0xfd {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffffffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

/// Compute the ZIP 243 sighash for a Zcash v4 transparent-only transaction.
///
/// ZIP 243 uses a BIP-143-like algorithm but with BLAKE2b-256 and specific personalizations.
/// Personalization string is "ZcashSigHash" followed by the 4-byte little-endian consensus branch ID.
///
/// For transparent-only P2PKH with SIGHASH_ALL:
///   sighash = BLAKE2b-256("ZcashSigHash" + branch_id,
///       header || nVersionGroupId || hashPrevouts || hashSequence || hashOutputs ||
///       hashJoinSplits || hashShieldedSpends || hashShieldedOutputs ||
///       nLocktime || nExpiryHeight || valueBalance || nHashType ||
///       outpoint || scriptCode || value || nSequence)
fn zip243_sighash(
    utxos: &[ZcashUtxo],
    outputs: &[(u64, Vec<u8>)], // (value, scriptPubKey)
    input_index: usize,
    script_code: &[u8],
    input_value: u64,
) -> [u8; 32] {
    let hash_type: u32 = 1; // SIGHASH_ALL

    // Build personalization: "ZcashSigHash" + branch_id (LE)
    let mut personalization = Vec::with_capacity(16);
    personalization.extend_from_slice(b"ZcashSigHash");
    personalization.extend_from_slice(&SAPLING_BRANCH_ID.to_le_bytes());

    // hashPrevouts = BLAKE2b-256("ZcashPrevoutHash", all prevouts)
    let hash_prevouts = {
        let mut data = Vec::new();
        for utxo in utxos {
            data.extend_from_slice(&utxo.txid);
            data.extend_from_slice(&utxo.vout.to_le_bytes());
        }
        blake2b_256_personal(b"ZcashPrevoutHash", &data)
    };

    // hashSequence = BLAKE2b-256("ZcashSequencHash", all sequences)
    let hash_sequence = {
        let mut data = Vec::new();
        for _ in utxos {
            data.extend_from_slice(&0xffffffffu32.to_le_bytes());
        }
        blake2b_256_personal(b"ZcashSequencHash", &data)
    };

    // hashOutputs = BLAKE2b-256("ZcashOutputsHash", all outputs)
    let hash_outputs = {
        let mut data = Vec::new();
        for (value, script) in outputs {
            data.extend_from_slice(&value.to_le_bytes());
            write_varint(&mut data, script.len() as u64);
            data.extend_from_slice(script);
        }
        blake2b_256_personal(b"ZcashOutputsHash", &data)
    };

    // hashJoinSplits, hashShieldedSpends, hashShieldedOutputs = all zeros (no shielded)
    let empty_hash = [0u8; 32];

    // Build the preimage
    let mut preimage = Vec::new();

    // header: version 4 with overwinter flag (bit 31 set)
    let header: u32 = 4 | (1 << 31);
    preimage.extend_from_slice(&header.to_le_bytes());

    // nVersionGroupId
    preimage.extend_from_slice(&SAPLING_VERSION_GROUP_ID.to_le_bytes());

    // hashPrevouts
    preimage.extend_from_slice(&hash_prevouts);

    // hashSequence
    preimage.extend_from_slice(&hash_sequence);

    // hashOutputs
    preimage.extend_from_slice(&hash_outputs);

    // hashJoinSplits (all zeros for transparent-only)
    preimage.extend_from_slice(&empty_hash);

    // hashShieldedSpends (all zeros for transparent-only)
    preimage.extend_from_slice(&empty_hash);

    // hashShieldedOutputs (all zeros for transparent-only)
    preimage.extend_from_slice(&empty_hash);

    // nLocktime
    preimage.extend_from_slice(&0u32.to_le_bytes());

    // nExpiryHeight
    preimage.extend_from_slice(&0u32.to_le_bytes());

    // valueBalance (0 for transparent-only)
    preimage.extend_from_slice(&0i64.to_le_bytes());

    // nHashType
    preimage.extend_from_slice(&hash_type.to_le_bytes());

    // Input being signed:
    // outpoint (txid + vout)
    preimage.extend_from_slice(&utxos[input_index].txid);
    preimage.extend_from_slice(&utxos[input_index].vout.to_le_bytes());

    // scriptCode (with varint length prefix)
    write_varint(&mut preimage, script_code.len() as u64);
    preimage.extend_from_slice(script_code);

    // value of the input
    preimage.extend_from_slice(&input_value.to_le_bytes());

    // nSequence of the input
    preimage.extend_from_slice(&0xffffffffu32.to_le_bytes());

    blake2b_256_personal(&personalization, &preimage)
}

/// Build and sign a Zcash v4 (Sapling) transparent-only transaction.
fn build_signed_zcash_v4_tx(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    privkey: &bitcoin::PrivateKey,
    compressed_pk: &CompressedPublicKey,
    utxos: &[ZcashUtxo],
    dest_script: &[u8],
    send_amount: u64,
    source_script: &[u8],
) -> Result<Vec<u8>, DomainError> {
    let outputs: Vec<(u64, Vec<u8>)> = vec![(send_amount, dest_script.to_vec())];

    // Sign each input
    let mut signatures: Vec<Vec<u8>> = Vec::new();
    for i in 0..utxos.len() {
        let sighash = zip243_sighash(utxos, &outputs, i, source_script, utxos[i].value);
        let msg = Message::from_digest(sighash);
        let sig = secp.sign_ecdsa(&msg, &privkey.inner);

        let mut sig_bytes = sig.serialize_der().to_vec();
        sig_bytes.push(0x01); // SIGHASH_ALL

        signatures.push(sig_bytes);
    }

    // Serialize the transaction
    let mut tx = Vec::new();

    // Header: version 4 with overwintered flag (bit 31 set)
    let header: u32 = 4 | (1 << 31);
    tx.extend_from_slice(&header.to_le_bytes());

    // nVersionGroupId
    tx.extend_from_slice(&SAPLING_VERSION_GROUP_ID.to_le_bytes());

    // vin
    write_varint(&mut tx, utxos.len() as u64);
    let pubkey_bytes = compressed_pk.to_bytes();
    for (i, utxo) in utxos.iter().enumerate() {
        // outpoint
        tx.extend_from_slice(&utxo.txid);
        tx.extend_from_slice(&utxo.vout.to_le_bytes());

        // scriptSig: <sig> <pubkey>
        let sig = &signatures[i];
        let script_sig_len = 1 + sig.len() + 1 + pubkey_bytes.len();
        write_varint(&mut tx, script_sig_len as u64);
        tx.push(sig.len() as u8); // push sig length
        tx.extend_from_slice(sig);
        tx.push(pubkey_bytes.len() as u8); // push pubkey length
        tx.extend_from_slice(&pubkey_bytes);

        // sequence
        tx.extend_from_slice(&0xffffffffu32.to_le_bytes());
    }

    // vout
    write_varint(&mut tx, outputs.len() as u64);
    for (value, script) in &outputs {
        tx.extend_from_slice(&value.to_le_bytes());
        write_varint(&mut tx, script.len() as u64);
        tx.extend_from_slice(script);
    }

    // nLocktime
    tx.extend_from_slice(&0u32.to_le_bytes());

    // nExpiryHeight
    tx.extend_from_slice(&0u32.to_le_bytes());

    // valueBalance (0 for transparent-only)
    tx.extend_from_slice(&0i64.to_le_bytes());

    // nShieldedSpend = 0
    write_varint(&mut tx, 0);

    // nShieldedOutput = 0
    write_varint(&mut tx, 0);

    // nJoinSplit = 0
    write_varint(&mut tx, 0);

    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/utxo/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"txid": "a".repeat(64), "vout": 0, "value": "100000000", "confirmations": 10}
            ])))
            .mount(&server)
            .await;

        let provider = ZcashSweepProvider::new(&server.uri(), 10, None);
        let fee = provider
            .estimate_transfer_fee("t1test", "t1dest", "100000000")
            .await
            .unwrap();

        assert_eq!(fee.symbol, "ZEC");
        let fee_val: u64 = fee.fee.parse().unwrap();
        assert!(fee_val > 0);
    }

    #[tokio::test]
    async fn test_fee_estimation_no_utxos() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/utxo/.+"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;

        let provider = ZcashSweepProvider::new(&server.uri(), 10, None);
        let result = provider
            .estimate_transfer_fee("t1test", "t1dest", "100000000")
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_broadcast_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/sendtx/.+"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"result": "deadbeef0123456789abcdef"})),
            )
            .mount(&server)
            .await;

        let provider = ZcashSweepProvider::new(&server.uri(), 10, None);
        let tx = SignedTransaction {
            chain: "Zcash".to_string(),
            raw_tx: "0400008085202f89deadbeef".to_string(),
            from: "t1test".to_string(),
            to: "t1dest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "deadbeef0123456789abcdef");
    }

    #[tokio::test]
    async fn test_broadcast_failure() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path_regex(r"/sendtx/.+"))
            .respond_with(ResponseTemplate::new(400).set_body_string("Invalid transaction"))
            .mount(&server)
            .await;

        let provider = ZcashSweepProvider::new(&server.uri(), 10, None);
        let tx = SignedTransaction {
            chain: "Zcash".to_string(),
            raw_tx: "invalid".to_string(),
            from: "t1test".to_string(),
            to: "t1dest".to_string(),
            amount: "1000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(!result.success);
        assert!(result.message.is_some());
    }

    #[test]
    fn test_decode_zcash_address_hash160() {
        // Build a valid Zcash address from a known hash160
        let hash160 = [0x01u8; 20];
        let mut payload = vec![0x1Cu8, 0xB8u8];
        payload.extend_from_slice(&hash160);
        let h1 = Sha256::digest(&payload);
        let h2 = Sha256::digest(&h1);
        payload.extend_from_slice(&h2[..4]);
        let address = bs58::encode(&payload).into_string();

        let decoded = decode_zcash_address_hash160(&address).unwrap();
        assert_eq!(decoded, hash160);
    }

    #[test]
    fn test_decode_invalid_address() {
        let result = decode_zcash_address_hash160("invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_build_p2pkh_script() {
        let hash160 = [0xab; 20];
        let script = build_p2pkh_script(&hash160);
        assert_eq!(script.len(), 25);
        assert_eq!(script[0], 0x76); // OP_DUP
        assert_eq!(script[1], 0xa9); // OP_HASH160
        assert_eq!(script[2], 0x14); // Push 20 bytes
        assert_eq!(&script[3..23], &hash160);
        assert_eq!(script[23], 0x88); // OP_EQUALVERIFY
        assert_eq!(script[24], 0xac); // OP_CHECKSIG
    }

    #[test]
    fn test_varint_encoding() {
        let mut buf = Vec::new();
        write_varint(&mut buf, 0);
        assert_eq!(buf, vec![0]);

        let mut buf = Vec::new();
        write_varint(&mut buf, 252);
        assert_eq!(buf, vec![252]);

        let mut buf = Vec::new();
        write_varint(&mut buf, 253);
        assert_eq!(buf, vec![0xfd, 253, 0]);

        let mut buf = Vec::new();
        write_varint(&mut buf, 0x1234);
        assert_eq!(buf, vec![0xfd, 0x34, 0x12]);
    }

    #[test]
    fn test_zip243_sighash_deterministic() {
        let utxos = vec![ZcashUtxo {
            txid: [0xaa; 32],
            vout: 0,
            value: 100000000,
        }];
        let outputs = vec![(99990000u64, build_p2pkh_script(&[0xbb; 20]))];
        let script_code = build_p2pkh_script(&[0xcc; 20]);

        let hash1 = zip243_sighash(&utxos, &outputs, 0, &script_code, 100000000);
        let hash2 = zip243_sighash(&utxos, &outputs, 0, &script_code, 100000000);
        assert_eq!(hash1, hash2);

        // Different value should produce different hash
        let hash3 = zip243_sighash(&utxos, &outputs, 0, &script_code, 99999999);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_blake2b_256_with_personalization() {
        // Verify our BLAKE2b implementation produces different outputs for different personalizations
        let data = b"test data";
        let hash1 = blake2b_256_personal(b"Personalize1\x00\x00\x00\x00", data);
        let hash2 = blake2b_256_personal(b"Personalize2\x00\x00\x00\x00", data);
        assert_ne!(hash1, hash2);

        // Same personalization and data should be deterministic
        let hash3 = blake2b_256_personal(b"Personalize1\x00\x00\x00\x00", data);
        assert_eq!(hash1, hash3);
    }

    #[test]
    fn test_blake2b_256_empty_input() {
        let hash = blake2b_256_personal(b"ZcashPrevoutHash", b"");
        // Should not panic and should produce a valid 32-byte hash
        assert_eq!(hash.len(), 32);
        // Should not be all zeros
        assert!(hash.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_build_signed_tx_structure() {
        let secp = Secp256k1::new();

        // Generate a test key
        let seed = {
            let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
            let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
            mnemonic.to_seed("").to_vec()
        };

        let master = Xpriv::new_master(NetworkKind::Main, &seed).unwrap();
        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(44).unwrap(),
            ChildNumber::from_hardened_idx(133).unwrap(),
            ChildNumber::from_hardened_idx(0).unwrap(),
            ChildNumber::from_normal_idx(0).unwrap(),
            ChildNumber::from_normal_idx(0).unwrap(),
        ]);
        let derived = master.derive_priv(&secp, &path).unwrap();
        let privkey = bitcoin::PrivateKey::new(derived.private_key, bitcoin::Network::Bitcoin);
        let compressed_pk = CompressedPublicKey::from_private_key(&secp, &privkey).unwrap();

        let pubkey_hash = bitcoin::PubkeyHash::from_raw_hash(bitcoin::hashes::hash160::Hash::hash(
            &compressed_pk.to_bytes(),
        ));
        let source_script = build_p2pkh_script(&pubkey_hash.to_byte_array());
        let dest_script = build_p2pkh_script(&[0xbb; 20]);

        let utxos = vec![ZcashUtxo {
            txid: [0xaa; 32],
            vout: 0,
            value: 100000000,
        }];

        let raw_tx = build_signed_zcash_v4_tx(
            &secp,
            &privkey,
            &compressed_pk,
            &utxos,
            &dest_script,
            99990000,
            &source_script,
        )
        .unwrap();

        // Verify header bytes: version 4 with overwintered flag
        let header = u32::from_le_bytes([raw_tx[0], raw_tx[1], raw_tx[2], raw_tx[3]]);
        assert_eq!(header, 4 | (1 << 31));

        // Verify version group ID
        let vgid = u32::from_le_bytes([raw_tx[4], raw_tx[5], raw_tx[6], raw_tx[7]]);
        assert_eq!(vgid, SAPLING_VERSION_GROUP_ID);

        // Verify vin count = 1
        assert_eq!(raw_tx[8], 1);

        // Transaction should be non-empty
        assert!(raw_tx.len() > 50);
    }
}

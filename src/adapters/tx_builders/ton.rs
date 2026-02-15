use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::adapters::providers::http_client::RateLimitedClient;
use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::{FeeEstimator, TransactionBroadcaster, TransactionBuilder};
use crate::domain::types::{BroadcastResult, FeeEstimate, SignedTransaction};

/// Default sub-wallet ID for v4R2 mainnet (same as in chains/ton.rs).
const DEFAULT_SUBWALLET_ID: u32 = 698983191;

/// Conservative fixed fee: 0.01 TON = 10_000_000 nanoTON.
const FIXED_FEE_NANOTON: u64 = 10_000_000;

// ── Cell Builder ──

/// A simplified TON Cell builder that can write bits, build cells, compute
/// hashes, and serialize as BoC (Bag of Cells).
#[derive(Clone, Debug)]
struct CellBuilder {
    /// Accumulated bits stored as individual 0/1 values.
    bits: Vec<u8>,
    /// Child cell references.
    refs: Vec<Cell>,
}

#[derive(Clone, Debug)]
struct Cell {
    /// Raw data bytes (with completion tag applied).
    data: Vec<u8>,
    /// Number of data bits (before completion tag).
    bit_len: usize,
    /// Child references.
    refs: Vec<Cell>,
}

impl CellBuilder {
    fn new() -> Self {
        Self {
            bits: Vec::new(),
            refs: Vec::new(),
        }
    }

    /// Write a single bit (0 or 1).
    fn write_bit(&mut self, bit: u8) {
        self.bits.push(bit & 1);
    }

    /// Write an unsigned integer of `bit_count` bits, big-endian.
    fn write_uint(&mut self, value: u64, bit_count: usize) {
        for i in (0..bit_count).rev() {
            self.bits.push(((value >> i) & 1) as u8);
        }
    }

    /// Write raw bytes (8 bits each).
    fn write_bytes(&mut self, data: &[u8]) {
        for &byte in data {
            for i in (0..8).rev() {
                self.bits.push((byte >> i) & 1);
            }
        }
    }

    /// Write a coins value using VarUInteger 16 encoding.
    /// Format: 4-bit length prefix (number of bytes), then the value in big-endian bytes.
    fn write_coins(&mut self, value: u64) {
        if value == 0 {
            self.write_uint(0, 4); // length = 0
            return;
        }
        let bytes = value.to_be_bytes();
        // Skip leading zeros
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let significant = &bytes[start..];
        self.write_uint(significant.len() as u64, 4);
        self.write_bytes(significant);
    }

    /// Store a reference to another cell.
    fn store_ref(&mut self, cell: Cell) {
        self.refs.push(cell);
    }

    /// Finalize this builder into a Cell. Applies the completion tag if
    /// the bit count is not byte-aligned.
    fn build(self) -> Cell {
        let bit_len = self.bits.len();

        // Convert bits to bytes with completion tag
        let mut padded = self.bits;
        // Add completion tag: a 1 bit followed by zeros to fill the byte
        let remainder = padded.len() % 8;
        if remainder != 0 {
            padded.push(1);
            while !padded.len().is_multiple_of(8) {
                padded.push(0);
            }
        }

        let mut data = Vec::with_capacity(padded.len() / 8);
        for chunk in padded.chunks(8) {
            let mut byte = 0u8;
            for (j, &bit) in chunk.iter().enumerate() {
                byte |= bit << (7 - j);
            }
            data.push(byte);
        }

        Cell {
            data,
            bit_len,
            refs: self.refs,
        }
    }
}

impl Cell {
    /// Descriptor byte d1: refs_count (bits 0-2), exotic flag (bit 3), level (bits 5-6).
    fn d1(&self) -> u8 {
        self.refs.len() as u8
    }

    /// Descriptor byte d2: ceil(data_bits/8) + floor(data_bits/8).
    fn d2(&self) -> u8 {
        let ceil = self.bit_len.div_ceil(8);
        let floor = self.bit_len / 8;
        (ceil + floor) as u8
    }

    /// Compute the representation hash (SHA-256) of this cell.
    fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([self.d1(), self.d2()]);
        hasher.update(&self.data);

        // For each reference, append depth (2 bytes BE) then hash (32 bytes)
        for r in &self.refs {
            hasher.update(r.depth().to_be_bytes());
        }
        for r in &self.refs {
            hasher.update(r.hash());
        }

        hasher.finalize().into()
    }

    /// Depth of the cell tree.
    fn depth(&self) -> u16 {
        if self.refs.is_empty() {
            0
        } else {
            self.refs.iter().map(|r| r.depth()).max().unwrap_or(0) + 1
        }
    }

    /// Collect all cells in reverse topological order (children before parents)
    /// for BoC serialization. Returns a flat list where the root is last.
    fn collect_cells_reverse_topo(&self) -> Vec<&Cell> {
        let mut result = Vec::new();
        self.collect_recursive(&mut result);
        result
    }

    fn collect_recursive<'a>(&'a self, out: &mut Vec<&'a Cell>) {
        for r in &self.refs {
            r.collect_recursive(out);
        }
        out.push(self);
    }

    /// Serialize a single cell for BoC: d1 d2 data [ref_indices...].
    /// `ref_size` is the byte width of reference indices.
    fn serialize_for_boc(&self, ref_size: usize, index_map: &[usize]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(self.d1());
        buf.push(self.d2());
        buf.extend_from_slice(&self.data);

        // Reference indices
        for r in &self.refs {
            let r_ptr = r as *const Cell as usize;
            // Find index of this ref in the cell list
            let idx = index_map
                .iter()
                .position(|&ptr| ptr == r_ptr)
                .unwrap_or(0);
            // Write index as ref_size bytes, big-endian
            for i in (0..ref_size).rev() {
                buf.push((idx >> (i * 8)) as u8);
            }
        }

        buf
    }

    /// Serialize this cell tree as a Bag of Cells (BoC).
    fn to_boc(&self) -> Vec<u8> {
        let cells = self.collect_cells_reverse_topo();
        let cell_count = cells.len();

        // Build pointer-to-index map
        let index_map: Vec<usize> = cells.iter().map(|c| *c as *const Cell as usize).collect();

        // Determine ref_size (bytes needed to encode cell indices)
        let ref_size = if cell_count <= 0xFF {
            1
        } else if cell_count <= 0xFFFF {
            2
        } else {
            3
        };

        // Serialize each cell's data
        let mut cell_data_parts: Vec<Vec<u8>> = Vec::new();
        for cell in &cells {
            cell_data_parts.push(cell.serialize_for_boc(ref_size, &index_map));
        }
        let total_data_size: usize = cell_data_parts.iter().map(|p| p.len()).sum();

        // offset_bytes: bytes needed to encode total_data_size
        let offset_bytes = if total_data_size <= 0xFF {
            1
        } else if total_data_size <= 0xFFFF {
            2
        } else {
            3
        };

        let mut boc = Vec::new();

        // Magic
        boc.extend_from_slice(&[0xb5, 0xee, 0x9c, 0x72]);

        // Flags byte: has_idx=0, has_crc32c=0, has_cache_bits=0, flags=0, ref_size
        let flags_byte = ref_size as u8;
        boc.push(flags_byte);

        // offset_bytes
        boc.push(offset_bytes as u8);

        // cells_count (ref_size bytes, big-endian)
        write_be_uint(&mut boc, cell_count as u64, ref_size);

        // roots_count = 1
        write_be_uint(&mut boc, 1, ref_size);

        // absent_count = 0
        write_be_uint(&mut boc, 0, ref_size);

        // data_size (offset_bytes bytes)
        write_be_uint(&mut boc, total_data_size as u64, offset_bytes);

        // root_index = index of root cell (which is the last one in our reverse topo order)
        write_be_uint(&mut boc, (cell_count - 1) as u64, ref_size);

        // Cell data
        for part in &cell_data_parts {
            boc.extend_from_slice(part);
        }

        boc
    }
}

/// Write a big-endian unsigned integer of `byte_count` bytes.
fn write_be_uint(buf: &mut Vec<u8>, value: u64, byte_count: usize) {
    for i in (0..byte_count).rev() {
        buf.push((value >> (i * 8)) as u8);
    }
}

// ── TON Sweep Provider ──

/// TON sweep provider implementing fee estimation, transaction building,
/// and broadcasting via the TonCenter v2 API.
pub struct TonSweepProvider {
    base_url: String,
    client: RateLimitedClient,
}

impl TonSweepProvider {
    pub fn new(base_url: &str, rate_limit: u32) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: RateLimitedClient::new(rate_limit),
        }
    }

    /// Fetch the current seqno for a v4R2 wallet address.
    async fn get_seqno(&self, address: &str) -> Result<u32, DomainError> {
        let url = format!("{}/runGetMethod", self.base_url);
        let body = serde_json::json!({
            "address": address,
            "method": "seqno",
            "stack": []
        });

        let resp: serde_json::Value = self.client.post_json(&url, &body).await?;

        // Response: {"ok": true, "result": {"stack": [["num", "0xN"]], ...}}
        let stack = resp
            .get("result")
            .and_then(|r| r.get("stack"))
            .and_then(|s| s.as_array())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "TON".to_string(),
                message: "Missing stack in seqno response".to_string(),
            })?;

        if stack.is_empty() {
            return Ok(0); // Uninitialized wallet, seqno = 0
        }

        let seqno_str = stack[0]
            .as_array()
            .and_then(|arr| arr.get(1))
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::ProviderError {
                chain: "TON".to_string(),
                message: "Invalid seqno format".to_string(),
            })?;

        // Parse hex string (0x...) or decimal
        let seqno = if let Some(hex) = seqno_str.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).map_err(|e| DomainError::ProviderError {
                chain: "TON".to_string(),
                message: format!("Invalid seqno hex: {}", e),
            })?
        } else {
            seqno_str.parse::<u32>().map_err(|e| DomainError::ProviderError {
                chain: "TON".to_string(),
                message: format!("Invalid seqno: {}", e),
            })?
        };

        Ok(seqno)
    }

    /// Fetch the balance (in nanoTON) for an address.
    async fn get_balance(&self, address: &str) -> Result<u64, DomainError> {
        let url = format!("{}/getAddressBalance?address={}", self.base_url, address);
        let resp: serde_json::Value = self.client.get_json(&url).await?;

        let balance_str = resp
            .get("result")
            .and_then(|r| r.as_str())
            .unwrap_or("0");

        balance_str.parse::<u64>().map_err(|e| DomainError::ProviderError {
            chain: "TON".to_string(),
            message: format!("Invalid balance: {}", e),
        })
    }

    /// Parse a user-friendly TON address into (workchain, hash256).
    fn parse_address(address: &str) -> Result<(i8, [u8; 32]), DomainError> {
        // Try base64url first, then standard base64
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(address)
            .or_else(|_| {
                base64::engine::general_purpose::URL_SAFE
                    .decode(address)
            })
            .or_else(|_| STANDARD.decode(address))
            .map_err(|e| DomainError::TransactionError {
                chain: "TON".to_string(),
                message: format!("Invalid TON address encoding: {}", e),
            })?;

        if decoded.len() != 36 {
            return Err(DomainError::TransactionError {
                chain: "TON".to_string(),
                message: format!(
                    "Invalid TON address length: expected 36, got {}",
                    decoded.len()
                ),
            });
        }

        let workchain = decoded[1] as i8;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&decoded[2..34]);

        Ok((workchain, hash))
    }

    /// Build the internal message cell (the actual transfer).
    fn build_internal_message(
        dest_workchain: i8,
        dest_hash: &[u8; 32],
        amount_nanoton: u64,
    ) -> Cell {
        let mut b = CellBuilder::new();

        // int_msg_info$0
        b.write_bit(0);
        // ihr_disabled: Bool = true
        b.write_bit(1);
        // bounce: Bool = false (for simple transfers to potentially uninit wallets)
        b.write_bit(0);
        // bounced: Bool = false
        b.write_bit(0);

        // src: MsgAddressExt = addr_none$00
        b.write_uint(0, 2);

        // dest: MsgAddressInt = addr_std$10 + anycast:Maybe(0) + workchain(8) + address(256)
        b.write_uint(0b10, 2); // addr_std$10
        b.write_bit(0); // no anycast
        b.write_uint(dest_workchain as u8 as u64, 8);
        b.write_bytes(dest_hash);

        // value: CurrencyCollection = coins + empty extra-currencies dict
        b.write_coins(amount_nanoton);
        b.write_bit(0); // no extra currencies

        // ihr_fee: Grams = 0
        b.write_coins(0);
        // fwd_fee: Grams = 0
        b.write_coins(0);

        // created_lt: uint64 = 0
        b.write_uint(0, 64);
        // created_at: uint32 = 0
        b.write_uint(0, 32);

        // init: Maybe = 0 (no StateInit)
        b.write_bit(0);

        // body: Either = 0 (body in this cell) + empty body
        b.write_bit(0);

        b.build()
    }

    /// Build the wallet v4R2 body cell (unsigned, for hashing/signing).
    fn build_wallet_body(seqno: u32, valid_until: u64, internal_msg: Cell) -> Cell {
        let mut b = CellBuilder::new();

        // subwallet_id (32 bits)
        b.write_uint(DEFAULT_SUBWALLET_ID as u64, 32);
        // valid_until (32 bits)
        b.write_uint(valid_until, 32);
        // seqno (32 bits)
        b.write_uint(seqno as u64, 32);
        // op_code (8 bits) = 0 for simple send
        b.write_uint(0, 8);
        // send_mode (8 bits) = 3 (pay fees from value, ignore errors)
        b.write_uint(3, 8);

        // Reference to internal message
        b.store_ref(internal_msg);

        b.build()
    }

    /// Build the external message cell containing signature + wallet body.
    fn build_external_message(
        src_workchain: i8,
        src_hash: &[u8; 32],
        signature: &[u8; 64],
        wallet_body: Cell,
    ) -> Cell {
        let mut b = CellBuilder::new();

        // ext_in_msg_info$10
        b.write_uint(0b10, 2);
        // src: MsgAddressExt = addr_none$00
        b.write_uint(0, 2);
        // dest: MsgAddressInt = addr_std$10 + anycast:Maybe(0) + workchain(8) + address(256)
        b.write_uint(0b10, 2);
        b.write_bit(0); // no anycast
        b.write_uint(src_workchain as u8 as u64, 8);
        b.write_bytes(src_hash);
        // import_fee: Grams = 0
        b.write_coins(0);

        // init: Maybe = 0 (no StateInit, wallet already deployed)
        b.write_bit(0);

        // body: Either = 1 (body in reference)
        b.write_bit(1);

        // Build body cell: signature (512 bits) + wallet body content
        let mut body_builder = CellBuilder::new();
        body_builder.write_bytes(signature);
        // Copy wallet body bits
        for &bit in bits_from_cell(&wallet_body).iter() {
            body_builder.write_bit(bit);
        }
        // Copy wallet body refs
        for r in wallet_body.refs {
            body_builder.store_ref(r);
        }
        let body_cell = body_builder.build();

        b.store_ref(body_cell);

        b.build()
    }
}

/// Extract the original bits (before completion tag) from a cell's data.
fn bits_from_cell(cell: &Cell) -> Vec<u8> {
    let mut bits = Vec::with_capacity(cell.bit_len);
    for i in 0..cell.bit_len {
        let byte_idx = i / 8;
        let bit_idx = 7 - (i % 8);
        if byte_idx < cell.data.len() {
            bits.push((cell.data[byte_idx] >> bit_idx) & 1);
        }
    }
    bits
}

#[async_trait]
impl FeeEstimator for TonSweepProvider {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        _to: &str,
        _amount: &str,
    ) -> Result<FeeEstimate, DomainError> {
        // Verify the address is valid and has balance (sanity check)
        let _balance = self.get_balance(from).await?;

        Ok(FeeEstimate {
            fee: FIXED_FEE_NANOTON.to_string(),
            symbol: "TON".to_string(),
            gas_price: Some(format!("{} nanoTON (fixed estimate)", FIXED_FEE_NANOTON)),
            gas_limit: None,
        })
    }
}

#[async_trait]
impl TransactionBuilder for TonSweepProvider {
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        _fee: &FeeEstimate,
        account_index: u32,
        _address_index: u32,
    ) -> Result<SignedTransaction, DomainError> {
        let amount_nanoton: u64 = amount.parse().map_err(|e| DomainError::TransactionError {
            chain: "TON".to_string(),
            message: format!("Invalid amount: {}", e),
        })?;

        // Derive Ed25519 key at m/44'/607'/account'
        let key_bytes = derive_all_hardened_key(seed, 44, 607, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);

        // Parse addresses
        let (src_workchain, src_hash) = Self::parse_address(from)?;
        let (dest_workchain, dest_hash) = Self::parse_address(to)?;

        // Get seqno from chain
        let seqno = self.get_seqno(from).await?;

        // valid_until = now + 60 seconds
        let valid_until = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 60;

        // Build internal message (the actual transfer)
        let internal_msg =
            Self::build_internal_message(dest_workchain, &dest_hash, amount_nanoton);

        // Build wallet v4R2 body (unsigned)
        let wallet_body = Self::build_wallet_body(seqno, valid_until, internal_msg);

        // Sign the wallet body cell hash
        let body_hash = wallet_body.hash();
        let signature = signing_key.sign(&body_hash);
        let sig_bytes: [u8; 64] = signature.to_bytes();

        // Build external message
        let external_msg = Self::build_external_message(
            src_workchain,
            &src_hash,
            &sig_bytes,
            wallet_body,
        );

        // Serialize as BoC and base64 encode
        let boc = external_msg.to_boc();
        let boc_base64 = STANDARD.encode(&boc);

        Ok(SignedTransaction {
            chain: "TON".to_string(),
            raw_tx: boc_base64,
            from: from.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
        })
    }
}

#[async_trait]
impl TransactionBroadcaster for TonSweepProvider {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError> {
        let url = format!("{}/sendBocReturnHash", self.base_url);
        let body = serde_json::json!({
            "boc": tx.raw_tx
        });

        let result: Result<serde_json::Value, _> = self.client.post_json(&url, &body).await;

        match result {
            Ok(resp) => {
                let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                let hash = resp
                    .get("result")
                    .and_then(|r| r.get("hash"))
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();

                if ok {
                    Ok(BroadcastResult {
                        chain: "TON".to_string(),
                        tx_hash: hash,
                        success: true,
                        message: None,
                    })
                } else {
                    let error_msg = resp
                        .get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or("Unknown error")
                        .to_string();
                    Ok(BroadcastResult {
                        chain: "TON".to_string(),
                        tx_hash: String::new(),
                        success: false,
                        message: Some(error_msg),
                    })
                }
            }
            Err(e) => Ok(BroadcastResult {
                chain: "TON".to_string(),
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
    use wiremock::matchers::{body_partial_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[tokio::test]
    async fn test_fee_estimation() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/getAddressBalance"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": "500000000"
            })))
            .mount(&server)
            .await;

        let provider = TonSweepProvider::new(&server.uri(), 10);
        let fee = provider
            .estimate_transfer_fee("EQtest", "EQdest", "100000000")
            .await
            .unwrap();

        assert_eq!(fee.symbol, "TON");
        assert_eq!(fee.fee, FIXED_FEE_NANOTON.to_string());
    }

    #[tokio::test]
    async fn test_broadcast() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/sendBocReturnHash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "hash": "abc123def456"
                }
            })))
            .mount(&server)
            .await;

        let provider = TonSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "TON".to_string(),
            raw_tx: STANDARD.encode(b"fake_boc_data"),
            from: "EQFrom".to_string(),
            to: "EQTo".to_string(),
            amount: "100000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(result.success);
        assert_eq!(result.tx_hash, "abc123def456");
    }

    #[tokio::test]
    async fn test_broadcast_failure() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/sendBocReturnHash"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false,
                "error": "Invalid BOC"
            })))
            .mount(&server)
            .await;

        let provider = TonSweepProvider::new(&server.uri(), 10);
        let tx = SignedTransaction {
            chain: "TON".to_string(),
            raw_tx: "bad_boc".to_string(),
            from: "EQFrom".to_string(),
            to: "EQTo".to_string(),
            amount: "100000000".to_string(),
        };

        let result = provider.broadcast(&tx).await.unwrap();
        assert!(!result.success);
        assert_eq!(result.message.unwrap(), "Invalid BOC");
    }

    #[test]
    fn test_cell_builder_empty() {
        let b = CellBuilder::new();
        let cell = b.build();
        assert_eq!(cell.bit_len, 0);
        assert!(cell.data.is_empty());
        assert!(cell.refs.is_empty());
        assert_eq!(cell.d1(), 0);
        assert_eq!(cell.d2(), 0);
    }

    #[test]
    fn test_cell_builder_write_bits() {
        let mut b = CellBuilder::new();
        b.write_bit(1);
        b.write_bit(0);
        b.write_bit(1);
        let cell = b.build();
        assert_eq!(cell.bit_len, 3);
        // Bits: 1 0 1 + completion tag: 1 0 0 0 0 => 0b10110000 = 0xB0
        // Wait - completion tag is added because 3 % 8 != 0:
        // 1 0 1 [1 0 0 0 0] = 0b10110000 = 0xB0
        assert_eq!(cell.data, vec![0xB0]);
    }

    #[test]
    fn test_cell_builder_write_uint() {
        let mut b = CellBuilder::new();
        b.write_uint(0xFF, 8);
        let cell = b.build();
        assert_eq!(cell.bit_len, 8);
        // Exactly byte-aligned, no completion tag
        assert_eq!(cell.data, vec![0xFF]);
    }

    #[test]
    fn test_cell_builder_write_bytes() {
        let mut b = CellBuilder::new();
        b.write_bytes(&[0xAB, 0xCD]);
        let cell = b.build();
        assert_eq!(cell.bit_len, 16);
        assert_eq!(cell.data, vec![0xAB, 0xCD]);
    }

    #[test]
    fn test_cell_builder_write_coins_zero() {
        let mut b = CellBuilder::new();
        b.write_coins(0);
        let cell = b.build();
        // 4 bits: 0000 + completion: 0000 [1000] => 0b00001000 = 0x08
        assert_eq!(cell.bit_len, 4);
        assert_eq!(cell.data, vec![0x08]);
    }

    #[test]
    fn test_cell_builder_write_coins_nonzero() {
        let mut b = CellBuilder::new();
        b.write_coins(1_000_000_000); // 1 TON = 0x3B9ACA00
        let cell = b.build();
        // 4-bit length = 4 (4 bytes needed for 0x3B9ACA00)
        // 0100 + 00111011 10011010 11001010 00000000
        // = 0100_0011 1011_1001 1010_1100 1010_0000 0000
        // total bits = 4 + 32 = 36 bits, need completion to fill to 40 bits (5 bytes)
        assert_eq!(cell.bit_len, 36);
        assert_eq!(cell.data.len(), 5); // ceil(40/8) after completion
    }

    #[test]
    fn test_cell_with_ref() {
        let child = CellBuilder::new().build();
        let mut parent_builder = CellBuilder::new();
        parent_builder.write_uint(42, 8);
        parent_builder.store_ref(child);
        let parent = parent_builder.build();

        assert_eq!(parent.refs.len(), 1);
        assert_eq!(parent.d1(), 1); // 1 ref
        assert_eq!(parent.depth(), 1);
    }

    #[test]
    fn test_cell_hash_deterministic() {
        let mut b = CellBuilder::new();
        b.write_uint(0xDEAD, 16);
        let cell1 = b.build();

        let mut b2 = CellBuilder::new();
        b2.write_uint(0xDEAD, 16);
        let cell2 = b2.build();

        assert_eq!(cell1.hash(), cell2.hash());
    }

    #[test]
    fn test_boc_magic_bytes() {
        let b = CellBuilder::new();
        let cell = b.build();
        let boc = cell.to_boc();

        // BoC starts with magic bytes
        assert_eq!(&boc[..4], &[0xb5, 0xee, 0x9c, 0x72]);
    }

    #[test]
    fn test_boc_single_empty_cell() {
        let b = CellBuilder::new();
        let cell = b.build();
        let boc = cell.to_boc();

        // Magic (4) + flags (1) + offset_bytes (1) + cells_count (1) + roots_count (1)
        // + absent_count (1) + data_size (1) + root_index (1) + cell data (d1=0, d2=0)
        assert!(boc.len() >= 4 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 2);
    }

    #[test]
    fn test_boc_with_data() {
        let mut b = CellBuilder::new();
        b.write_uint(0xFF, 8);
        let cell = b.build();
        let boc = cell.to_boc();

        assert_eq!(&boc[..4], &[0xb5, 0xee, 0x9c, 0x72]);
        // Should be valid non-empty BoC
        assert!(boc.len() > 12);
    }

    #[test]
    fn test_internal_message_builds() {
        let dest_hash = [0u8; 32];
        let cell = TonSweepProvider::build_internal_message(0, &dest_hash, 1_000_000_000);

        // Should have some data and no refs
        assert!(cell.bit_len > 0);
        assert!(cell.refs.is_empty());
    }

    #[test]
    fn test_wallet_body_builds() {
        let dest_hash = [0u8; 32];
        let internal_msg = TonSweepProvider::build_internal_message(0, &dest_hash, 1_000_000_000);
        let body = TonSweepProvider::build_wallet_body(0, 1700000000, internal_msg);

        // Should have 1 ref (the internal message)
        assert_eq!(body.refs.len(), 1);
        // 32 + 32 + 32 + 8 + 8 = 112 bits
        assert_eq!(body.bit_len, 112);
    }

    #[test]
    fn test_parse_address_roundtrip() {
        // Derive a real TON address and parse it back
        let seed = test_seed();
        let key_bytes = derive_all_hardened_key(&seed, 44, 607, 0).unwrap();
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let _pubkey = signing_key.verifying_key().to_bytes();

        // Use the deriver to get an address
        use crate::adapters::chains::ton::TonDeriver;
        use crate::domain::ports::AddressDeriver;
        let deriver = TonDeriver::new();
        let wallet = deriver.derive_address(&seed, 0, 0).unwrap();

        let (workchain, _hash) = TonSweepProvider::parse_address(&wallet.address).unwrap();
        assert_eq!(workchain, 0);
    }

    #[test]
    fn test_full_external_message_boc() {
        // Build a complete external message and verify it produces valid BoC
        let dest_hash = [0xAA; 32];
        let src_hash = [0xBB; 32];
        let signature = [0u8; 64];

        let internal_msg = TonSweepProvider::build_internal_message(0, &dest_hash, 500_000_000);
        let wallet_body = TonSweepProvider::build_wallet_body(1, 1700000060, internal_msg);
        let external_msg =
            TonSweepProvider::build_external_message(0, &src_hash, &signature, wallet_body);

        let boc = external_msg.to_boc();

        // Verify BoC starts with magic
        assert_eq!(&boc[..4], &[0xb5, 0xee, 0x9c, 0x72]);
        // Should be a reasonable size (external msg with refs)
        assert!(boc.len() > 100);

        // Should be valid base64
        let b64 = STANDARD.encode(&boc);
        assert!(STANDARD.decode(&b64).is_ok());
    }

    #[tokio::test]
    async fn test_build_transfer_with_mock() {
        let server = MockServer::start().await;
        let seed = test_seed();

        // Derive the address we'll use as "from"
        use crate::adapters::chains::ton::TonDeriver;
        use crate::domain::ports::AddressDeriver;
        let deriver = TonDeriver::new();
        let from_wallet = deriver.derive_address(&seed, 0, 0).unwrap();
        let to_wallet = deriver.derive_address(&seed, 1, 0).unwrap();

        // Mock seqno RPC
        Mock::given(method("POST"))
            .and(path("/runGetMethod"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": true,
                "result": {
                    "stack": [["num", "0x5"]]
                }
            })))
            .mount(&server)
            .await;

        let provider = TonSweepProvider::new(&server.uri(), 10);
        let fee = FeeEstimate {
            fee: FIXED_FEE_NANOTON.to_string(),
            symbol: "TON".to_string(),
            gas_price: None,
            gas_limit: None,
        };

        let tx = provider
            .build_transfer(
                &from_wallet.address,
                &to_wallet.address,
                "100000000", // 0.1 TON
                &seed,
                &fee,
                0,
                0,
            )
            .await
            .unwrap();

        assert_eq!(tx.chain, "TON");
        assert!(!tx.raw_tx.is_empty());
        // Should be valid base64
        assert!(STANDARD.decode(&tx.raw_tx).is_ok());
        // Decoded BoC should start with magic
        let boc = STANDARD.decode(&tx.raw_tx).unwrap();
        assert_eq!(&boc[..4], &[0xb5, 0xee, 0x9c, 0x72]);
    }
}

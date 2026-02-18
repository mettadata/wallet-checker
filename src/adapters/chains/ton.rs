use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Pre-computed SHA-256 hash of the v4R2 wallet contract code cell.
/// This is a well-known constant that never changes.
/// Source: https://github.com/ton-org/ton/blob/main/src/wallets/v4/WalletContractV4.ts
const V4R2_CODE_HASH: [u8; 32] = [
    0xfe, 0xb5, 0xff, 0x68, 0x20, 0xe2, 0xff, 0x0d, 0x94, 0x83, 0xe7, 0xe0, 0xd6, 0x2c, 0x81, 0x7d,
    0x84, 0x67, 0x89, 0xfb, 0x4a, 0xe5, 0x80, 0xc8, 0x78, 0x86, 0x6d, 0x95, 0x9d, 0xab, 0xd5, 0xc0,
];

/// Pre-computed depth of the v4R2 wallet contract code cell tree.
const V4R2_CODE_DEPTH: u16 = 7;

/// Default sub-wallet ID for v4R2 mainnet.
const DEFAULT_SUBWALLET_ID: u32 = 698983191; // 0x29A9A317

/// TON address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/607'/account' (one address per account).
/// Address is derived from the v4R2 wallet contract StateInit hash.
pub struct TonDeriver;

impl Default for TonDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl TonDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// Build the v4R2 data cell descriptor and data, returning (d1, d2, data, hash, depth).
/// The data cell contains: seqno(32b) + subwallet_id(32b) + pubkey(256b) + plugins(1b) = 321 bits.
/// It has no references.
fn compute_data_cell(pubkey: &[u8; 32]) -> ([u8; 32], u16) {
    // 321 bits = 40 full bytes + 1 bit
    let byte_len = 41usize; // ceil(321/8)
    let bit_len = 321usize;

    let num_refs: u8 = 0;
    let d1 = num_refs; // ordinary cell, 0 refs
    let d2 = (byte_len + (bit_len / 8)) as u8; // ceil(bits/8) + floor(bits/8) = 41 + 40 = 81

    let mut data = Vec::with_capacity(byte_len);
    // seqno = 0
    data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    // subwallet_id
    data.extend_from_slice(&DEFAULT_SUBWALLET_ID.to_be_bytes());
    // public key
    data.extend_from_slice(pubkey);
    // Last byte: 1 data bit (0) + tag bit (1) + 6 padding zeros = 0b01000000 = 0x40
    data.push(0x40);

    // Hash: SHA256(d1 || d2 || data)  — no refs so no depth/hash appended
    let mut hasher = Sha256::new();
    hasher.update([d1, d2]);
    hasher.update(&data);
    let hash: [u8; 32] = hasher.finalize().into();

    (hash, 0) // depth = 0 (leaf cell)
}

/// Compute the StateInit cell hash from code and data cell hashes/depths.
/// StateInit: 5 bits = 00110 (no split_depth, no special, code=1, data=1, no library).
fn compute_state_init_hash(
    code_hash: &[u8; 32],
    code_depth: u16,
    data_hash: &[u8; 32],
    data_depth: u16,
) -> [u8; 32] {
    // StateInit cell: 5 data bits, 2 references (code, data)
    let num_refs: u8 = 2;
    let byte_len = 1usize; // ceil(5/8)
    let bit_len = 5usize;
    let d1 = num_refs;
    let d2 = (byte_len + (bit_len / 8)) as u8; // 1 + 0 = 1

    // Data: 5 bits = 00110, then tag bit, then zeros → 00110_100 = 0x34
    let data = [0x34u8];

    let mut hasher = Sha256::new();
    hasher.update([d1, d2]);
    hasher.update(data);
    // Depths of refs (2 bytes each, big-endian)
    hasher.update(code_depth.to_be_bytes());
    hasher.update(data_depth.to_be_bytes());
    // Hashes of refs
    hasher.update(code_hash);
    hasher.update(data_hash);
    hasher.finalize().into()
}

/// CRC16-CCITT (XModem variant) for TON user-friendly address encoding.
fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Encode a raw TON address (workchain + hash) as a user-friendly base64url string.
fn encode_user_friendly(workchain: i8, hash: &[u8; 32], bounceable: bool) -> String {
    let mut buf = [0u8; 36];
    buf[0] = if bounceable { 0x11 } else { 0x51 };
    buf[1] = workchain as u8;
    buf[2..34].copy_from_slice(hash);
    let crc = crc16_ccitt(&buf[..34]);
    buf[34] = (crc >> 8) as u8;
    buf[35] = (crc & 0xff) as u8;
    URL_SAFE_NO_PAD.encode(buf)
}

/// Derive a TON v4R2 wallet address from a 32-byte Ed25519 public key.
fn derive_ton_address(pubkey: &[u8; 32]) -> String {
    let (data_hash, data_depth) = compute_data_cell(pubkey);
    let state_init_hash =
        compute_state_init_hash(&V4R2_CODE_HASH, V4R2_CODE_DEPTH, &data_hash, data_depth);

    // Workchain 0, non-bounceable (standard for user wallets)
    encode_user_friendly(0, &state_init_hash, false)
}

impl AddressDeriver for TonDeriver {
    fn chain_name(&self) -> &str {
        "TON"
    }

    fn chain_symbol(&self) -> &str {
        "TON"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key(seed, 44, 607, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();
        let pubkey_bytes: [u8; 32] = pubkey.to_bytes();

        let address = derive_ton_address(&pubkey_bytes);

        Ok(WalletAddress {
            chain: "TON".to_string(),
            address,
            derivation_path: format!("m/44'/607'/{}' ", account_index).trim().to_string(),
            address_type: Some("v4R2".to_string()),
            account_index,
            address_index: 0,
        })
    }

    fn supports_address_index_iteration(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[test]
    fn test_derive_ton_address_format() {
        let deriver = TonDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // TON user-friendly addresses are base64url encoded (48 chars for 36 bytes)
        assert_eq!(
            wallet.address.len(),
            48,
            "TON address should be 48 base64url chars, got: {} ({})",
            wallet.address.len(),
            wallet.address
        );
        // Should start with 'U' (0x51 for non-bounceable) base64url encoded
        assert!(
            wallet.address.starts_with('U'),
            "TON non-bounceable address should start with 'U', got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = TonDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = TonDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!TonDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path() {
        let deriver = TonDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/607'/2'");
    }

    #[test]
    fn test_crc16_validates() {
        // Decode the address and verify CRC16
        let deriver = TonDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        let decoded = URL_SAFE_NO_PAD.decode(&wallet.address).unwrap();
        assert_eq!(decoded.len(), 36);

        let payload = &decoded[..34];
        let stored_crc = ((decoded[34] as u16) << 8) | decoded[35] as u16;
        let computed_crc = crc16_ccitt(payload);
        assert_eq!(stored_crc, computed_crc, "CRC16 checksum mismatch");
    }
}

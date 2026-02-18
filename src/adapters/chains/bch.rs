use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Bitcoin Cash address deriver.
/// Path: m/44'/145'/account'/0/index
/// Outputs CashAddr format (bitcoincash:q...) for P2PKH.
pub struct BchDeriver;

impl Default for BchDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl BchDeriver {
    pub fn new() -> Self {
        Self
    }
}

// ---------------------------------------------------------------------------
// CashAddr encoding (Bitcoin Cash address format)
// Spec: https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/cashaddr.md
// ---------------------------------------------------------------------------

const CASHADDR_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn cashaddr_polymod(values: &[u8]) -> u64 {
    const GENERATORS: [u64; 5] = [
        0x98f2bc8e61,
        0x79b76d99e2,
        0xf33e5fb3c4,
        0xae2eabe2a8,
        0x1e4f43e470,
    ];
    let mut c: u64 = 1;
    for &d in values {
        let top = c >> 35;
        c = ((c & 0x07ffffffff) << 5) ^ (d as u64);
        for (i, gen) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                c ^= gen;
            }
        }
    }
    c ^ 1
}

/// Expand the "bitcoincash" prefix for checksum computation.
fn prefix_expand() -> Vec<u8> {
    // Each char of "bitcoincash" → (char & 0x1f), then a zero separator
    let prefix = b"bitcoincash";
    let mut expanded = Vec::with_capacity(prefix.len() + 1);
    for &ch in prefix {
        expanded.push(ch & 0x1f);
    }
    expanded.push(0); // separator
    expanded
}

/// Convert 8-bit bytes to 5-bit groups.
fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(((buffer >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        result.push(((buffer << (5 - bits)) & 0x1f) as u8);
    }
    result
}

/// Encode a Hash160 as a CashAddr string.
fn hash160_to_cashaddr(hash160: &[u8]) -> String {
    // Version byte: 0x00 = P2PKH, hash size 160 bits (encoded as 0 in upper 4 bits, 0 in lower 4)
    let mut payload = vec![0x00u8];
    payload.extend_from_slice(hash160);

    let payload_5bit = convert_bits_8_to_5(&payload);

    // Compute checksum
    let mut checksum_input = prefix_expand();
    checksum_input.extend_from_slice(&payload_5bit);
    checksum_input.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // 8 zero bytes for checksum template
    let polymod = cashaddr_polymod(&checksum_input);

    // Extract 8 checksum characters from the 40-bit polymod
    let mut checksum = Vec::with_capacity(8);
    for i in (0..8).rev() {
        checksum.push(((polymod >> (i * 5)) & 0x1f) as u8);
    }

    // Encode payload + checksum as CashAddr charset
    let mut address = String::from("bitcoincash:");
    for &val in payload_5bit.iter().chain(checksum.iter()) {
        address.push(CASHADDR_CHARSET[val as usize] as char);
    }
    address
}

fn pubkey_to_bch_cashaddr(compressed_pk: &[u8; 33]) -> String {
    let sha = Sha256::digest(compressed_pk);
    let ripemd = Ripemd160::digest(sha);
    hash160_to_cashaddr(&ripemd)
}

impl AddressDeriver for BchDeriver {
    fn chain_name(&self) -> &str {
        "Bitcoin Cash"
    }

    fn chain_symbol(&self) -> &str {
        "BCH"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key = derive_bip44_key(seed, 44, 145, account_index, 0, address_index)?;
        let pubkey = compressed_pubkey(&key);
        let address = pubkey_to_bch_cashaddr(&pubkey);

        Ok(WalletAddress {
            chain: "Bitcoin Cash".to_string(),
            address,
            derivation_path: format!("m/44'/145'/{}'/0/{}", account_index, address_index),
            address_type: Some("cashaddr".to_string()),
            account_index,
            address_index,
        })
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
    fn test_derive_bch_address_format() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("bitcoincash:q"),
            "Bitcoin Cash address should start with 'bitcoincash:q', got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("cashaddr"));
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = BchDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = BchDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = BchDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/145'/0'/0/0");
    }

    #[test]
    fn test_cashaddr_length() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // "bitcoincash:" prefix (12) + 34 payload chars + 8 checksum chars = 54
        assert_eq!(
            wallet.address.len(),
            54,
            "CashAddr should be 54 chars, got {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_no_change_addresses() {
        let deriver = BchDeriver::new();
        assert!(!deriver.supports_change_addresses());
    }

    #[test]
    fn test_known_address() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(
            wallet.address,
            "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6",
            "BCH address mismatch — verified against Trust Wallet"
        );
    }

    #[test]
    fn test_cashaddr_only_contains_valid_chars() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        let after_prefix = wallet.address.strip_prefix("bitcoincash:").unwrap();
        let valid_chars: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        assert!(
            after_prefix.chars().all(|c| valid_chars.contains(c)),
            "CashAddr contains invalid characters: {}",
            after_prefix
        );
    }
}

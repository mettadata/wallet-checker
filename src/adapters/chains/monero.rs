use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};

use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Monero Base58 alphabet (same order as the C reference implementation).
const MONERO_BASE58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Mainnet network byte for standard Monero addresses.
const MAINNET_NETWORK_BYTE: u8 = 0x12;

/// Monero address deriver using SLIP-0010 Ed25519 derivation.
/// Path: m/44'/128'/account' (one address per account, no address index iteration).
///
/// Monero key derivation:
/// 1. Derive 32 bytes at m/44'/128'/account' via SLIP-0010
/// 2. Reduce mod l to get the private spend key
/// 3. Private view key = Keccak-256(private_spend_key) reduced mod l
/// 4. Public keys = private_key * G (Ed25519 basepoint)
/// 5. Address = Monero-Base58(network_byte || pub_spend || pub_view || checksum)
pub struct MoneroDeriver;

impl Default for MoneroDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl MoneroDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// Reduce a 32-byte array modulo the Ed25519 group order l.
/// This clamps/reduces the scalar to be a valid Ed25519 scalar.
fn sc_reduce32(bytes: &[u8; 32]) -> Scalar {
    // Scalar::from_bytes_mod_order performs reduction mod l on 32 bytes.
    Scalar::from_bytes_mod_order(*bytes)
}

/// Encode a block of bytes (up to 8) into Monero Base58, padded to `pad_len` characters.
fn encode_block(data: &[u8], pad_len: usize) -> String {
    // Interpret the data as a big-endian integer
    let mut num: u128 = 0;
    for &byte in data {
        num = (num << 8) | byte as u128;
    }

    let mut result = Vec::with_capacity(pad_len);
    while num > 0 {
        let rem = (num % 58) as usize;
        num /= 58;
        result.push(MONERO_BASE58_ALPHABET[rem]);
    }

    // Pad with '1' (the zero digit in base58) to reach the required length
    while result.len() < pad_len {
        result.push(MONERO_BASE58_ALPHABET[0]);
    }

    result.reverse();
    String::from_utf8(result).expect("base58 alphabet is ASCII")
}

/// Encode raw bytes using Monero's custom Base58 encoding.
/// The input is split into 8-byte blocks (last block may be shorter).
/// Each 8-byte block maps to 11 base58 chars; partial blocks use a lookup table.
fn monero_base58_encode(data: &[u8]) -> String {
    // Block sizes: number of base58 chars for each byte count (1..=8)
    const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

    let full_blocks = data.len() / 8;
    let remainder = data.len() % 8;

    let mut result = String::new();

    for i in 0..full_blocks {
        let block = &data[i * 8..(i + 1) * 8];
        result.push_str(&encode_block(block, ENCODED_BLOCK_SIZES[8]));
    }

    if remainder > 0 {
        let block = &data[full_blocks * 8..];
        result.push_str(&encode_block(block, ENCODED_BLOCK_SIZES[remainder]));
    }

    result
}

impl AddressDeriver for MoneroDeriver {
    fn chain_name(&self) -> &str {
        "Monero"
    }

    fn chain_symbol(&self) -> &str {
        "XMR"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        // Step 1: Derive 32 bytes at m/44'/128'/account' using SLIP-0010 Ed25519
        let key_bytes = derive_all_hardened_key(seed, 44, 128, account_index)?;

        // Step 2: Private spend key = key_bytes reduced mod l
        let private_spend = sc_reduce32(&key_bytes);

        // Step 3: Private view key = Keccak-256(private_spend_key) reduced mod l
        let spend_bytes = private_spend.to_bytes();
        let view_hash = Keccak256::digest(spend_bytes);
        let mut view_hash_arr = [0u8; 32];
        view_hash_arr.copy_from_slice(&view_hash);
        let private_view = sc_reduce32(&view_hash_arr);

        // Step 4: Public keys = private_key * G (Ed25519 basepoint)
        let public_spend = (&private_spend * ED25519_BASEPOINT_TABLE).compress();
        let public_view = (&private_view * ED25519_BASEPOINT_TABLE).compress();

        // Step 5: Build address data = network_byte || public_spend (32) || public_view (32)
        let mut address_data = Vec::with_capacity(69);
        address_data.push(MAINNET_NETWORK_BYTE);
        address_data.extend_from_slice(public_spend.as_bytes());
        address_data.extend_from_slice(public_view.as_bytes());

        // Checksum = first 4 bytes of Keccak-256(address_data without checksum)
        let checksum_hash = Keccak256::digest(&address_data);
        address_data.extend_from_slice(&checksum_hash[..4]);

        // Step 6: Monero Base58 encode (69 bytes -> 95 chars)
        let address = monero_base58_encode(&address_data);

        Ok(WalletAddress {
            chain: "Monero".to_string(),
            address,
            derivation_path: format!("m/44'/128'/{}'", account_index),
            address_type: None,
            account_index,
            address_index: 0,
        })
    }

    fn supports_address_index_iteration(&self) -> bool {
        false // Monero: one address per account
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
    fn test_derive_monero_address_format() {
        let deriver = MoneroDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // Monero mainnet addresses are 95 characters and start with '4'
        assert_eq!(
            wallet.address.len(),
            95,
            "Monero address should be 95 characters, got {}",
            wallet.address.len()
        );
        assert!(
            wallet.address.starts_with('4'),
            "Monero mainnet address should start with '4', got '{}'",
            &wallet.address[..1]
        );
    }

    #[test]
    fn test_derive_monero_is_deterministic() {
        let deriver = MoneroDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts_different_addresses() {
        let deriver = MoneroDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        let deriver = MoneroDeriver::new();
        assert!(!deriver.supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = MoneroDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/128'/2'");
    }

    #[test]
    fn test_monero_base58_encode_block_sizes() {
        // 69 bytes should produce exactly 95 base58 characters
        // 8 full blocks of 8 bytes (88 chars) + 1 block of 5 bytes (7 chars) = 95
        let data = vec![0u8; 69];
        let encoded = monero_base58_encode(&data);
        assert_eq!(
            encoded.len(),
            95,
            "69 bytes should encode to 95 base58 chars, got {}",
            encoded.len()
        );
    }

    #[test]
    fn test_chain_metadata() {
        let deriver = MoneroDeriver::new();
        assert_eq!(deriver.chain_name(), "Monero");
        assert_eq!(deriver.chain_symbol(), "XMR");
    }
}

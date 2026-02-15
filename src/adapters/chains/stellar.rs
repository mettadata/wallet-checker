use ed25519_dalek::SigningKey;

use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Stellar address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/148'/account' (one address per account).
/// Address = StrKey-encoded Ed25519 public key (G... prefix).
pub struct StellarDeriver;

impl Default for StellarDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl StellarDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// CRC-16-CCITT (XModem variant) for Stellar StrKey encoding.
fn crc16_xmodem(data: &[u8]) -> u16 {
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

/// RFC 4648 base32 alphabet (A-Z, 2-7).
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode bytes using RFC 4648 base32 (no padding needed for 35-byte input).
/// 35 bytes = 7 groups of 5 bytes = 56 characters (no padding required).
fn base32_encode(data: &[u8]) -> String {
    let mut result = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u64 = 0;
    let mut bits_left = 0;

    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let index = ((buffer >> bits_left) & 0x1f) as usize;
            result.push(BASE32_ALPHABET[index] as char);
        }
    }

    if bits_left > 0 {
        let index = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        result.push(BASE32_ALPHABET[index] as char);
    }

    result
}

/// Encode a 32-byte Ed25519 public key as a Stellar StrKey address.
/// Format: version_byte(1) + pubkey(32) + crc16(2) -> base32 encoded (56 chars).
fn encode_strkey_public(pubkey: &[u8; 32]) -> String {
    // Version byte for Ed25519 public key: 6 << 3 = 48 (produces 'G' prefix)
    let version_byte: u8 = 6 << 3;
    let mut payload = [0u8; 35];
    payload[0] = version_byte;
    payload[1..33].copy_from_slice(pubkey);

    let crc = crc16_xmodem(&payload[..33]);
    payload[33] = (crc & 0xff) as u8; // little-endian
    payload[34] = (crc >> 8) as u8;

    base32_encode(&payload)
}

impl AddressDeriver for StellarDeriver {
    fn chain_name(&self) -> &str {
        "Stellar"
    }

    fn chain_symbol(&self) -> &str {
        "XLM"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key(seed, 44, 148, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let pubkey_bytes: [u8; 32] = *verifying_key.as_bytes();
        let address = encode_strkey_public(&pubkey_bytes);

        Ok(WalletAddress {
            chain: "Stellar".to_string(),
            address,
            derivation_path: format!("m/44'/148'/{}'", account_index),
            address_type: Some("ed25519".to_string()),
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
    fn test_derive_stellar_address_format() {
        let deriver = StellarDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Stellar addresses start with 'G' and are 56 characters
        assert!(
            wallet.address.starts_with('G'),
            "Stellar address should start with 'G', got: {}",
            wallet.address
        );
        assert_eq!(
            wallet.address.len(),
            56,
            "Stellar address should be 56 chars, got: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = StellarDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = StellarDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!StellarDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path() {
        let deriver = StellarDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/148'/2'");
    }

    #[test]
    fn test_base32_encode_roundtrip() {
        // 35 bytes should produce exactly 56 base32 characters
        let data = [0u8; 35];
        let encoded = base32_encode(&data);
        assert_eq!(encoded.len(), 56);
    }

    #[test]
    fn test_crc16_xmodem() {
        // Known test vector: CRC-16-CCITT of "123456789" = 0x31C3
        let crc = crc16_xmodem(b"123456789");
        assert_eq!(crc, 0x31C3);
    }
}

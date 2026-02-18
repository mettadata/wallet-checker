use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha512_256};

use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Algorand address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/283'/account' (one address per account).
/// Address = Base32 encoding of (32-byte pubkey + 4-byte checksum).
/// Checksum = last 4 bytes of SHA-512/256(pubkey).
pub struct AlgorandDeriver;

impl Default for AlgorandDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AlgorandDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// Encodes bytes using RFC 4648 Base32 (A-Z, 2-7), no padding.
fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut result = String::new();
    let mut buffer: u64 = 0;
    let mut bits = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            result.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        buffer <<= 5 - bits;
        result.push(ALPHABET[(buffer & 0x1f) as usize] as char);
    }
    result
}

impl AddressDeriver for AlgorandDeriver {
    fn chain_name(&self) -> &str {
        "Algorand"
    }

    fn chain_symbol(&self) -> &str {
        "ALGO"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key_5(seed, 44, 283, account_index, 0, 0)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let pubkey_bytes = verifying_key.as_bytes();

        // Checksum = last 4 bytes of SHA-512/256(pubkey)
        let hash = Sha512_256::digest(pubkey_bytes);
        let checksum = &hash[hash.len() - 4..];

        // Address = base32(pubkey + checksum), 36 bytes -> 58 chars
        let mut addr_bytes = Vec::with_capacity(36);
        addr_bytes.extend_from_slice(pubkey_bytes);
        addr_bytes.extend_from_slice(checksum);
        let address = base32_encode(&addr_bytes);

        Ok(WalletAddress {
            chain: "Algorand".to_string(),
            address,
            derivation_path: format!("m/44'/283'/{}'/0'/0'", account_index),
            address_type: Some("standard".to_string()),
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
    fn test_derive_algorand_address_format() {
        let deriver = AlgorandDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(
            wallet.address.len(),
            58,
            "Algorand address should be 58 chars, got {}",
            wallet.address.len()
        );
        assert!(
            wallet
                .address
                .chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)),
            "Algorand address should be uppercase Base32 (A-Z, 2-7), got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = AlgorandDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = AlgorandDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!AlgorandDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path() {
        let deriver = AlgorandDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/283'/2'/0'/0'");
    }
}

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Bitcoin Cash address deriver.
/// Path: m/44'/145'/account'/0/index
/// Only legacy P2PKH addresses (version byte 0x00, starts with '1').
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

fn pubkey_to_bch_address(compressed_pk: &[u8; 33]) -> Result<String, DomainError> {
    // Hash160: SHA256 → RIPEMD160
    let sha = Sha256::digest(compressed_pk);
    let ripemd = Ripemd160::digest(sha);

    // Base58Check with version byte 0x00 → starts with '1'
    let mut payload = vec![0x00u8];
    payload.extend_from_slice(&ripemd);

    let checksum = {
        let h1 = Sha256::digest(&payload);
        let h2 = Sha256::digest(h1);
        let mut out = [0u8; 4];
        out.copy_from_slice(&h2[..4]);
        out
    };

    payload.extend_from_slice(&checksum);
    Ok(bs58::encode(&payload).into_string())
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
        let address = pubkey_to_bch_address(&pubkey)?;

        Ok(WalletAddress {
            chain: "Bitcoin Cash".to_string(),
            address,
            derivation_path: format!("m/44'/145'/{}'/0/{}", account_index, address_index),
            address_type: Some("legacy".to_string()),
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
            wallet.address.starts_with('1'),
            "Bitcoin Cash address should start with 1, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("legacy"));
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
    fn test_address_length() {
        let deriver = BchDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // P2PKH addresses are typically 25-34 characters
        assert!(
            wallet.address.len() >= 25 && wallet.address.len() <= 36,
            "Unexpected address length: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_no_change_addresses() {
        let deriver = BchDeriver::new();
        assert!(!deriver.supports_change_addresses());
    }
}

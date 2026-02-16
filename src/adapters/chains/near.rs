use ed25519_dalek::SigningKey;

use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// NEAR Protocol address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/397'/account' (one address per account).
/// Address = hex-encoded 32-byte Ed25519 public key (implicit account).
pub struct NearDeriver;

impl Default for NearDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl NearDeriver {
    pub fn new() -> Self {
        Self
    }
}

impl AddressDeriver for NearDeriver {
    fn chain_name(&self) -> &str {
        "NEAR"
    }

    fn chain_symbol(&self) -> &str {
        "NEAR"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key(seed, 44, 397, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let address = hex::encode(verifying_key.as_bytes());

        Ok(WalletAddress {
            chain: "NEAR".to_string(),
            address,
            derivation_path: format!("m/44'/397'/{}'/0'", account_index),
            address_type: Some("implicit".to_string()),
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
    fn test_derive_near_address_format() {
        let deriver = NearDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // NEAR implicit addresses are 64-char hex strings
        assert_eq!(
            wallet.address.len(),
            64,
            "NEAR address should be 64 hex chars"
        );
        assert!(
            wallet.address.chars().all(|c| c.is_ascii_hexdigit()),
            "NEAR address should be hex, got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = NearDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = NearDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!NearDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path() {
        let deriver = NearDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/397'/2'/0'");
    }
}

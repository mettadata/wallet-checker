use ed25519_dalek::SigningKey;
use sha3::{Digest, Sha3_256};

use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Aptos address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/637'/account'/0'/index' (all hardened).
/// Address = SHA3-256(pubkey || 0x00), hex-encoded with 0x prefix.
pub struct AptosDeriver;

impl Default for AptosDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AptosDeriver {
    pub fn new() -> Self {
        Self
    }
}

impl AddressDeriver for AptosDeriver {
    fn chain_name(&self) -> &str {
        "Aptos"
    }

    fn chain_symbol(&self) -> &str {
        "APT"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key_5(seed, 44, 637, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();

        // Aptos address = SHA3-256(pubkey || 0x00)
        let mut hasher = Sha3_256::new();
        hasher.update(pubkey.as_bytes());
        hasher.update([0x00]); // single-key Ed25519 scheme identifier
        let hash = hasher.finalize();
        let address = format!("0x{}", hex::encode(hash));

        Ok(WalletAddress {
            chain: "Aptos".to_string(),
            address,
            derivation_path: format!(
                "m/44'/637'/{}'/0'/{}' ",
                account_index, address_index
            )
            .trim()
            .to_string(),
            address_type: None,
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
    fn test_derive_aptos_address_format() {
        let deriver = AptosDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("0x"),
            "Aptos address should start with 0x, got: {}",
            wallet.address
        );
        assert_eq!(
            wallet.address.len(),
            66,
            "Aptos address should be 66 chars (0x + 64 hex)"
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = AptosDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = AptosDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = AptosDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = AptosDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 1, 2).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/637'/1'/0'/2'");
    }
}

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::SigningKey;

use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

type Blake2b256 = Blake2b<U32>;

/// SUI address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/784'/account'/0'/index' (all hardened).
/// Address = BLAKE2b-256(0x00 || pubkey), hex-encoded with 0x prefix.
pub struct SuiDeriver;

impl Default for SuiDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl SuiDeriver {
    pub fn new() -> Self {
        Self
    }
}

impl AddressDeriver for SuiDeriver {
    fn chain_name(&self) -> &str {
        "SUI"
    }

    fn chain_symbol(&self) -> &str {
        "SUI"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes = derive_all_hardened_key_5(seed, 44, 784, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();

        // SUI address = BLAKE2b-256(scheme_flag || pubkey)
        // scheme_flag 0x00 = Ed25519
        let mut hasher = Blake2b256::new();
        hasher.update([0x00]);
        hasher.update(pubkey.as_bytes());
        let hash = hasher.finalize();
        let address = format!("0x{}", hex::encode(hash));

        Ok(WalletAddress {
            chain: "SUI".to_string(),
            address,
            derivation_path: format!(
                "m/44'/784'/{}'/0'/{}' ",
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
    fn test_derive_sui_address_format() {
        let deriver = SuiDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("0x"),
            "SUI address should start with 0x, got: {}",
            wallet.address
        );
        assert_eq!(
            wallet.address.len(),
            66,
            "SUI address should be 66 chars (0x + 64 hex)"
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = SuiDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = SuiDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = SuiDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = SuiDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 1, 2).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/784'/1'/0'/2'");
    }
}

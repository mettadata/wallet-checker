use ed25519_dalek::SigningKey;

use crate::crypto::derivation::{derive_all_hardened_key, derive_all_hardened_key_4};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Derivation path variant for Solana wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolanaPathType {
    /// Phantom/Solflare/Backpack style: m/44'/501'/account'/0' (4-level, modern standard)
    Phantom,
    /// Sollet/Trust Wallet style: m/44'/501'/account' (3-level, legacy)
    Legacy,
}

/// Solana address deriver using SLIP-0010 Ed25519 derivation.
/// Supports both Phantom (4-level) and Legacy (3-level) derivation paths.
pub struct SolanaDeriver {
    path_type: SolanaPathType,
}

impl Default for SolanaDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl SolanaDeriver {
    /// Creates a new Solana deriver using the Phantom path (modern default).
    pub fn new() -> Self {
        Self::phantom()
    }

    /// Phantom/Solflare/Backpack: m/44'/501'/account'/0'
    pub fn phantom() -> Self {
        Self {
            path_type: SolanaPathType::Phantom,
        }
    }

    /// Sollet/Trust Wallet legacy: m/44'/501'/account'
    pub fn legacy() -> Self {
        Self {
            path_type: SolanaPathType::Legacy,
        }
    }

    pub fn path_type(&self) -> SolanaPathType {
        self.path_type
    }
}

impl AddressDeriver for SolanaDeriver {
    fn chain_name(&self) -> &str {
        "Solana"
    }

    fn chain_symbol(&self) -> &str {
        "SOL"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let (key_bytes, derivation_path) = match self.path_type {
            SolanaPathType::Phantom => {
                let kb = derive_all_hardened_key_4(seed, 44, 501, account_index, 0)?;
                let path = format!("m/44'/501'/{}'/0'", account_index);
                (kb, path)
            }
            SolanaPathType::Legacy => {
                let kb = derive_all_hardened_key(seed, 44, 501, account_index)?;
                let path = format!("m/44'/501'/{}'", account_index);
                (kb, path)
            }
        };

        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let address = bs58::encode(verifying_key.as_bytes()).into_string();

        let address_type = match self.path_type {
            SolanaPathType::Phantom => Some("phantom".to_string()),
            SolanaPathType::Legacy => Some("legacy".to_string()),
        };

        Ok(WalletAddress {
            chain: "Solana".to_string(),
            address,
            derivation_path,
            address_type,
            account_index,
            address_index: 0,
        })
    }

    fn supports_address_index_iteration(&self) -> bool {
        false // Solana: one address per account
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
    fn test_derive_solana_address_format() {
        let deriver = SolanaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // Solana addresses are base58-encoded 32-byte public keys
        let decoded = bs58::decode(&wallet.address).into_vec().unwrap();
        assert_eq!(
            decoded.len(),
            32,
            "Solana address should decode to 32 bytes"
        );
    }

    #[test]
    fn test_derive_solana_is_deterministic() {
        let deriver = SolanaDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts_different_addresses() {
        let deriver = SolanaDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        let deriver = SolanaDeriver::new();
        assert!(!deriver.supports_address_index_iteration());
    }

    #[test]
    fn test_phantom_derivation_path_format() {
        let deriver = SolanaDeriver::phantom();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/501'/0'/0'");

        let wallet2 = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet2.derivation_path, "m/44'/501'/2'/0'");
    }

    #[test]
    fn test_legacy_derivation_path_format() {
        let deriver = SolanaDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/501'/0'");

        let wallet2 = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet2.derivation_path, "m/44'/501'/2'");
    }

    #[test]
    fn test_phantom_and_legacy_produce_different_addresses() {
        let seed = test_seed();
        let phantom = SolanaDeriver::phantom();
        let legacy = SolanaDeriver::legacy();

        let phantom_addr = phantom.derive_address(&seed, 0, 0).unwrap();
        let legacy_addr = legacy.derive_address(&seed, 0, 0).unwrap();
        assert_ne!(
            phantom_addr.address, legacy_addr.address,
            "Phantom and legacy paths should produce different addresses"
        );

        // Also verify for account 1
        let phantom_addr1 = phantom.derive_address(&seed, 1, 0).unwrap();
        let legacy_addr1 = legacy.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(phantom_addr1.address, legacy_addr1.address);
    }

    #[test]
    fn test_phantom_address_type() {
        let deriver = SolanaDeriver::phantom();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address_type, Some("phantom".to_string()));
    }

    #[test]
    fn test_legacy_address_type() {
        let deriver = SolanaDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address_type, Some("legacy".to_string()));
    }

    #[test]
    fn test_default_is_phantom() {
        let seed = test_seed();
        let default_deriver = SolanaDeriver::new();
        let phantom_deriver = SolanaDeriver::phantom();

        let default_addr = default_deriver.derive_address(&seed, 0, 0).unwrap();
        let phantom_addr = phantom_deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(default_addr.address, phantom_addr.address);
        assert_eq!(default_addr.derivation_path, phantom_addr.derivation_path);
    }
}

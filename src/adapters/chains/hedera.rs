use ed25519_dalek::SigningKey;

use crate::crypto::derivation::{derive_all_hardened_key_4, derive_all_hardened_key_5};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// DER prefix for Ed25519 public keys (OID 1.3.101.112).
const ED25519_DER_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Hedera derivation path variants.
/// The Hedera SDK has two Ed25519 methods:
/// - Standard: m/44'/3030'/0'/0'/index' (5 levels, current SDK default)
/// - Legacy:   m/44'/3030'/0'/0'        (4 levels, deprecated `toEd25519PrivateKey`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HederaPathType {
    Standard,
    Legacy,
}

/// Hedera address deriver using SLIP-0010 Ed25519.
///
/// Important limitation: Hedera account IDs (0.0.XXXXX) cannot be derived from
/// a public key alone. We derive the Ed25519 public key and store it as the
/// "address" in DER-encoded hex format. The actual Hedera account ID would need
/// to be looked up on-chain via the Mirror Node API.
pub struct HederaDeriver {
    path_type: HederaPathType,
}

impl Default for HederaDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl HederaDeriver {
    pub fn new() -> Self {
        Self::standard()
    }

    pub fn standard() -> Self {
        Self {
            path_type: HederaPathType::Standard,
        }
    }

    pub fn legacy() -> Self {
        Self {
            path_type: HederaPathType::Legacy,
        }
    }
}

fn pubkey_to_der_hex(verifying_key: &ed25519_dalek::VerifyingKey) -> String {
    let mut der_bytes = Vec::with_capacity(ED25519_DER_PREFIX.len() + 32);
    der_bytes.extend_from_slice(ED25519_DER_PREFIX);
    der_bytes.extend_from_slice(verifying_key.as_bytes());
    hex::encode(&der_bytes)
}

impl AddressDeriver for HederaDeriver {
    fn chain_name(&self) -> &str {
        "Hedera"
    }

    fn chain_symbol(&self) -> &str {
        "HBAR"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let (key_bytes, derivation_path, address_type) = match self.path_type {
            HederaPathType::Standard => {
                // m/44'/3030'/0'/0'/index' — 5 hardened levels (current Hedera SDK)
                let kb = derive_all_hardened_key_5(seed, 44, 3030, 0, 0, account_index)?;
                let path = format!("m/44'/3030'/0'/0'/{}'", account_index);
                (kb, path, "standard")
            }
            HederaPathType::Legacy => {
                // m/44'/3030'/account'/0' — 4 hardened levels (deprecated toEd25519PrivateKey)
                let kb = derive_all_hardened_key_4(seed, 44, 3030, account_index, 0)?;
                let path = format!("m/44'/3030'/{}'/0'", account_index);
                (kb, path, "legacy")
            }
        };

        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let address = pubkey_to_der_hex(&verifying_key);

        Ok(WalletAddress {
            chain: "Hedera".to_string(),
            address,
            derivation_path,
            address_type: Some(address_type.to_string()),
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
    fn test_standard_address_format() {
        let deriver = HederaDeriver::standard();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address.len(), 88);
        assert!(wallet.address.starts_with("302a300506032b6570032100"));
        assert_eq!(wallet.address_type.as_deref(), Some("standard"));
    }

    #[test]
    fn test_legacy_address_format() {
        let deriver = HederaDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address.len(), 88);
        assert!(wallet.address.starts_with("302a300506032b6570032100"));
        assert_eq!(wallet.address_type.as_deref(), Some("legacy"));
    }

    #[test]
    fn test_standard_and_legacy_differ() {
        let seed = test_seed();
        let std_addr = HederaDeriver::standard()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let leg_addr = HederaDeriver::legacy()
            .derive_address(&seed, 0, 0)
            .unwrap();
        assert_ne!(std_addr.address, leg_addr.address);
    }

    #[test]
    fn test_default_is_standard() {
        let seed = test_seed();
        let default_addr = HederaDeriver::new()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let standard_addr = HederaDeriver::standard()
            .derive_address(&seed, 0, 0)
            .unwrap();
        assert_eq!(default_addr.address, standard_addr.address);
    }

    #[test]
    fn test_is_deterministic() {
        let seed = test_seed();
        let a1 = HederaDeriver::standard()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let a2 = HederaDeriver::standard()
            .derive_address(&seed, 0, 0)
            .unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let seed = test_seed();
        let a0 = HederaDeriver::standard()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let a1 = HederaDeriver::standard()
            .derive_address(&seed, 1, 0)
            .unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!HederaDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_standard_derivation_path() {
        let wallet = HederaDeriver::standard()
            .derive_address(&test_seed(), 2, 0)
            .unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/3030'/0'/0'/2'");
    }

    #[test]
    fn test_legacy_derivation_path() {
        let wallet = HederaDeriver::legacy()
            .derive_address(&test_seed(), 2, 0)
            .unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/3030'/2'/0'");
    }
}

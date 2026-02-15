use ed25519_dalek::SigningKey;

use crate::crypto::derivation::derive_all_hardened_key;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Hedera address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/3030'/account' (one address per account).
///
/// Important limitation: Hedera account IDs (0.0.XXXXX) cannot be derived from
/// a public key alone. We derive the Ed25519 public key and store it as the
/// "address" in hex format: `0x` + hex(pubkey). The actual Hedera account ID
/// would need to be looked up on-chain via the Mirror Node API.
pub struct HederaDeriver;

impl Default for HederaDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl HederaDeriver {
    pub fn new() -> Self {
        Self
    }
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
        let key_bytes = derive_all_hardened_key(seed, 44, 3030, account_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        let address = format!("0x{}", hex::encode(verifying_key.as_bytes()));

        Ok(WalletAddress {
            chain: "Hedera".to_string(),
            address,
            derivation_path: format!("m/44'/3030'/{}'/0'", account_index),
            address_type: Some("pubkey".to_string()),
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
    fn test_derive_hedera_address_format() {
        let deriver = HederaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("0x"),
            "Hedera address should start with '0x', got: {}",
            wallet.address
        );
        assert_eq!(
            wallet.address.len(),
            66,
            "Hedera address should be 66 chars (0x + 64 hex), got: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = HederaDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = HederaDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_no_address_index_iteration() {
        assert!(!HederaDeriver::new().supports_address_index_iteration());
    }

    #[test]
    fn test_derivation_path() {
        let deriver = HederaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/3030'/2'/0'");
    }
}

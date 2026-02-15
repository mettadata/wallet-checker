use blake2::digest::consts::U28;
use blake2::{Blake2b, Digest};
use ed25519_bip32::{DerivationScheme, XPrv};
use sha2::Sha512;

use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

type Blake2b224 = Blake2b<U28>;

/// Cardano (Shelley era) address deriver using Icarus key derivation (BIP32-Ed25519).
/// Path: m/1852'/1815'/account'/role/index
/// Uses mnemonic entropy (not BIP-39 seed) via the `uses_entropy()` flag.
pub struct CardanoDeriver;

impl Default for CardanoDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl CardanoDeriver {
    pub fn new() -> Self {
        Self
    }

    /// Derives the Icarus master key from mnemonic entropy using PBKDF2-HMAC-SHA512.
    fn master_key_from_entropy(entropy: &[u8]) -> Result<XPrv, DomainError> {
        let mut raw = [0u8; 96];
        pbkdf2::pbkdf2_hmac::<Sha512>(b"", entropy, 4096, &mut raw);
        Ok(XPrv::normalize_bytes_force3rd(raw))
    }

    /// Derives a child key at path m/1852'/1815'/account'/role/index.
    fn derive_key(
        entropy: &[u8],
        account: u32,
        role: u32,
        index: u32,
    ) -> Result<XPrv, DomainError> {
        let master = Self::master_key_from_entropy(entropy)?;
        let child = master
            .derive(DerivationScheme::V2, 0x80000000 + 1852) // purpose (hardened)
            .derive(DerivationScheme::V2, 0x80000000 + 1815) // coin_type (hardened)
            .derive(DerivationScheme::V2, 0x80000000 + account) // account (hardened)
            .derive(DerivationScheme::V2, role) // role: 0=external, 2=staking (soft)
            .derive(DerivationScheme::V2, index); // address index (soft)
        Ok(child)
    }

    /// Builds a Shelley base address (type 0, mainnet network id 1).
    /// Format: header(0x01) + blake2b_224(payment_pubkey) + blake2b_224(staking_pubkey)
    fn build_base_address(
        entropy: &[u8],
        account: u32,
        address_index: u32,
    ) -> Result<String, DomainError> {
        // Payment key: m/1852'/1815'/account'/0/index
        let payment_key = Self::derive_key(entropy, account, 0, address_index)?;
        let payment_pub = payment_key.public();
        let payment_hash = Blake2b224::digest(payment_pub.public_key_slice());

        // Staking key: m/1852'/1815'/account'/2/0 (always index 0)
        let staking_key = Self::derive_key(entropy, account, 2, 0)?;
        let staking_pub = staking_key.public();
        let staking_hash = Blake2b224::digest(staking_pub.public_key_slice());

        // Header byte: type 0 (base address) | network 1 (mainnet) = 0x01
        let mut address_bytes = vec![0x01u8];
        address_bytes.extend_from_slice(&payment_hash);
        address_bytes.extend_from_slice(&staking_hash);

        // Bech32 encode with HRP "addr"
        let hrp = bech32::Hrp::parse("addr").map_err(|e| {
            DomainError::AddressEncoding(format!("Invalid HRP: {}", e))
        })?;
        bech32::encode::<bech32::Bech32>(hrp, &address_bytes)
            .map_err(|e| DomainError::AddressEncoding(format!("Bech32 encoding failed: {}", e)))
    }
}

impl AddressDeriver for CardanoDeriver {
    fn chain_name(&self) -> &str {
        "Cardano"
    }

    fn chain_symbol(&self) -> &str {
        "ADA"
    }

    fn uses_entropy(&self) -> bool {
        true
    }

    fn derive_address(
        &self,
        entropy: &[u8], // receives entropy (not seed) because uses_entropy() = true
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let address = Self::build_base_address(entropy, account_index, address_index)?;

        Ok(WalletAddress {
            chain: "Cardano".to_string(),
            address,
            derivation_path: format!(
                "m/1852'/1815'/{}'/0/{}",
                account_index, address_index
            ),
            address_type: Some("base".to_string()),
            account_index,
            address_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_entropy() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_entropy()
    }

    #[test]
    fn test_derive_cardano_address_format() {
        let deriver = CardanoDeriver::new();
        let wallet = deriver.derive_address(&test_entropy(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("addr1"),
            "Cardano address should start with addr1, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("base"));
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = CardanoDeriver::new();
        let entropy = test_entropy();
        let a1 = deriver.derive_address(&entropy, 0, 0).unwrap();
        let a2 = deriver.derive_address(&entropy, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = CardanoDeriver::new();
        let entropy = test_entropy();
        let a0 = deriver.derive_address(&entropy, 0, 0).unwrap();
        let a1 = deriver.derive_address(&entropy, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = CardanoDeriver::new();
        let entropy = test_entropy();
        let a0 = deriver.derive_address(&entropy, 0, 0).unwrap();
        let a1 = deriver.derive_address(&entropy, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_uses_entropy() {
        let deriver = CardanoDeriver::new();
        assert!(deriver.uses_entropy());
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = CardanoDeriver::new();
        let wallet = deriver.derive_address(&test_entropy(), 2, 1).unwrap();
        assert_eq!(wallet.derivation_path, "m/1852'/1815'/2'/0/1");
    }

    #[test]
    fn test_address_length() {
        let deriver = CardanoDeriver::new();
        let wallet = deriver.derive_address(&test_entropy(), 0, 0).unwrap();
        // Shelley base addresses are 57 bytes → ~103 bech32 characters
        assert!(
            wallet.address.len() > 50,
            "Cardano address seems too short: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }
}

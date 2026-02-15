use bech32::{Bech32, Hrp};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Kaspa address deriver.
///
/// Kaspa uses secp256k1 keys with a bech32-encoded address format:
///   - Derivation path: m/44'/111111'/account'/0/index (BIP-44, coin_type = 111111)
///   - Address: "kaspa:" prefix + bech32 encoding of (0x00 version byte + 32-byte x-only pubkey)
///   - The x-only pubkey is the compressed pubkey with the 02/03 prefix byte stripped (like Taproot)
pub struct KaspaDeriver;

impl Default for KaspaDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl KaspaDeriver {
    pub fn new() -> Self {
        Self
    }
}

impl AddressDeriver for KaspaDeriver {
    fn chain_name(&self) -> &str {
        "Kaspa"
    }

    fn chain_symbol(&self) -> &str {
        "KAS"
    }

    fn supports_address_index_iteration(&self) -> bool {
        true
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        // Derive secp256k1 key at m/44'/111111'/account'/0/index
        let key = derive_bip44_key(seed, 44, 111111, account_index, 0, address_index)?;

        // Get compressed public key (33 bytes: 02/03 prefix + 32-byte x coordinate)
        let compressed = compressed_pubkey(&key);

        // X-only pubkey: drop the 02/03 prefix byte, keeping the 32-byte x coordinate
        let x_only_pubkey = &compressed[1..];

        // Build address: "kaspa:" + bech32(0x00 + x_only_pubkey)
        // Version byte 0x00 = P2PK (pay to public key)
        let mut data = vec![0x00u8];
        data.extend_from_slice(x_only_pubkey);

        let hrp = Hrp::parse("kaspa")
            .map_err(|e| DomainError::AddressEncoding(format!("Invalid HRP: {}", e)))?;
        let address = bech32::encode::<Bech32>(hrp, &data)
            .map_err(|e| DomainError::AddressEncoding(format!("Bech32 encoding failed: {}", e)))?;

        Ok(WalletAddress {
            chain: "Kaspa".to_string(),
            address,
            derivation_path: format!(
                "m/44'/111111'/{}'/0/{}",
                account_index, address_index
            ),
            address_type: Some("p2pk".to_string()),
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
    fn test_derive_kaspa_address_starts_with_kaspa_q() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Bech32 encoding of version byte 0x00 starts with 'q'
        assert!(
            wallet.address.starts_with("kaspa1q"),
            "Kaspa address should start with 'kaspa1q', got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_derive_kaspa_address_is_deterministic() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(addr1.address, addr2.address);
    }

    #[test]
    fn test_different_indices_produce_different_addresses() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(addr0.address, addr1.address);
    }

    #[test]
    fn test_different_accounts_produce_different_addresses() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(addr0.address, addr1.address);
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 5).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/111111'/2'/0/5");
        assert_eq!(wallet.account_index, 2);
        assert_eq!(wallet.address_index, 5);
    }

    #[test]
    fn test_chain_metadata() {
        let deriver = KaspaDeriver::new();
        assert_eq!(deriver.chain_name(), "Kaspa");
        assert_eq!(deriver.chain_symbol(), "KAS");
        assert!(deriver.supports_address_index_iteration());
        assert!(!deriver.supports_change_addresses());
    }

    #[test]
    fn test_address_type_is_p2pk() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address_type.as_deref(), Some("p2pk"));
    }
}

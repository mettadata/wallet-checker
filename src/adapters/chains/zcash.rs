use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Zcash transparent address deriver.
/// Path: m/44'/133'/account'/0/index
/// Only transparent P2PKH addresses (2-byte version prefix 0x1CB8, starts with 't1').
pub struct ZcashDeriver;

impl Default for ZcashDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl ZcashDeriver {
    pub fn new() -> Self {
        Self
    }
}

fn pubkey_to_zcash_address(compressed_pk: &[u8; 33]) -> Result<String, DomainError> {
    // Hash160: SHA256 -> RIPEMD160
    let sha = Sha256::digest(compressed_pk);
    let ripemd = Ripemd160::digest(sha);

    // Base58Check with 2-byte version prefix [0x1C, 0xB8] -> starts with 't1'
    let mut payload = vec![0x1Cu8, 0xB8u8];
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

impl AddressDeriver for ZcashDeriver {
    fn chain_name(&self) -> &str {
        "Zcash"
    }

    fn chain_symbol(&self) -> &str {
        "ZEC"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key = derive_bip44_key(seed, 44, 133, account_index, 0, address_index)?;
        let pubkey = compressed_pubkey(&key);
        let address = pubkey_to_zcash_address(&pubkey)?;

        Ok(WalletAddress {
            chain: "Zcash".to_string(),
            address,
            derivation_path: format!("m/44'/133'/{}'/0/{}", account_index, address_index),
            address_type: Some("transparent".to_string()),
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
    fn test_derive_zcash_address_format() {
        let deriver = ZcashDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("t1"),
            "Zcash transparent address should start with t1, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("transparent"));
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = ZcashDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = ZcashDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = ZcashDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = ZcashDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/133'/0'/0/0");
    }

    #[test]
    fn test_address_length() {
        let deriver = ZcashDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Zcash transparent addresses are 35 characters (2-byte version + 20-byte hash + 4-byte checksum)
        assert!(
            wallet.address.len() >= 33 && wallet.address.len() <= 36,
            "Unexpected address length: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_no_change_addresses() {
        let deriver = ZcashDeriver::new();
        assert!(!deriver.supports_change_addresses());
    }

    #[test]
    fn test_chain_info() {
        let deriver = ZcashDeriver::new();
        assert_eq!(deriver.chain_name(), "Zcash");
        assert_eq!(deriver.chain_symbol(), "ZEC");
    }
}

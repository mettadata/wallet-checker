use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::crypto::derivation::{derive_bip44_key, uncompressed_pubkey};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// TRON address deriver.
/// Path: m/44'/195'/account'/0/index
/// Uses same secp256k1 key derivation as EVM, but encodes as Base58Check with 0x41 prefix.
pub struct TronDeriver;

impl Default for TronDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl TronDeriver {
    pub fn new() -> Self {
        Self
    }
}

fn pubkey_to_tron_address(uncompressed_pk: &[u8; 65]) -> Result<String, DomainError> {
    // Keccak-256 of the public key (skip 0x04 prefix)
    let hash = Keccak256::digest(&uncompressed_pk[1..]);
    // Take last 20 bytes
    let addr_bytes = &hash[12..];

    // Prepend 0x41 (TRON mainnet prefix)
    let mut payload = vec![0x41u8];
    payload.extend_from_slice(addr_bytes);

    // Base58Check encode (SHA256d checksum)
    let checksum = {
        let h1 = Sha256::digest(&payload);
        let h2 = Sha256::digest(h1);
        h2[..4].to_vec()
    };

    payload.extend_from_slice(&checksum);
    Ok(bs58::encode(&payload).into_string())
}

impl AddressDeriver for TronDeriver {
    fn chain_name(&self) -> &str {
        "TRON"
    }

    fn chain_symbol(&self) -> &str {
        "TRX"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key = derive_bip44_key(seed, 44, 195, account_index, 0, address_index)?;
        let pubkey = uncompressed_pubkey(&key);
        let address = pubkey_to_tron_address(&pubkey)?;

        Ok(WalletAddress {
            chain: "TRON".to_string(),
            address,
            derivation_path: format!("m/44'/195'/{}'/0/{}", account_index, address_index),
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
    fn test_derive_tron_address_format() {
        let deriver = TronDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // TRON addresses start with 'T'
        assert!(
            wallet.address.starts_with('T'),
            "TRON address should start with 'T', got: {}",
            wallet.address
        );
        // TRON addresses are 34 characters
        assert_eq!(
            wallet.address.len(),
            34,
            "TRON address should be 34 chars, got: {}",
            wallet.address.len()
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = TronDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = TronDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = TronDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/195'/0'/0/0");
    }
}

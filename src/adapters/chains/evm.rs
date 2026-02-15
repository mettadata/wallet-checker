use sha3::{Digest, Keccak256};

use crate::crypto::derivation::{derive_bip44_key, uncompressed_pubkey};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// EVM chain address deriver. A single struct parameterized by chain name/symbol.
/// All EVM chains share the same derivation path (m/44'/60'/acct'/0/idx)
/// and the same address format (Keccak-256 of uncompressed pubkey, last 20 bytes, EIP-55 checksum).
pub struct EvmDeriver {
    chain_name: String,
    chain_symbol: String,
}

impl EvmDeriver {
    pub fn new(chain_name: &str, chain_symbol: &str) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
        }
    }

    pub fn ethereum() -> Self {
        Self::new("Ethereum", "ETH")
    }

    pub fn polygon() -> Self {
        Self::new("Polygon", "MATIC")
    }

    pub fn arbitrum() -> Self {
        Self::new("Arbitrum", "ETH")
    }

    pub fn bsc() -> Self {
        Self::new("BSC", "BNB")
    }

    pub fn avalanche() -> Self {
        Self::new("Avalanche", "AVAX")
    }

    pub fn optimism() -> Self {
        Self::new("Optimism", "ETH")
    }

    pub fn base() -> Self {
        Self::new("Base", "ETH")
    }
}

impl AddressDeriver for EvmDeriver {
    fn chain_name(&self) -> &str {
        &self.chain_name
    }

    fn chain_symbol(&self) -> &str {
        &self.chain_symbol
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key = derive_bip44_key(seed, 44, 60, account_index, 0, address_index)?;
        let pubkey = uncompressed_pubkey(&key);

        // Keccak-256 of the public key (skip the 0x04 prefix byte)
        let hash = Keccak256::digest(&pubkey[1..]);
        // Take the last 20 bytes as the address
        let addr_bytes = &hash[12..];
        let address = eip55_checksum(addr_bytes);

        Ok(WalletAddress {
            chain: self.chain_name.clone(),
            address,
            derivation_path: format!("m/44'/60'/{}'/0/{}", account_index, address_index),
            address_type: None,
            account_index,
            address_index,
        })
    }
}

/// Compute EIP-55 mixed-case checksum address from raw address bytes (20 bytes).
fn eip55_checksum(addr_bytes: &[u8]) -> String {
    let addr_hex = hex::encode(addr_bytes);
    let hash = Keccak256::digest(addr_hex.as_bytes());

    let mut result = String::with_capacity(42);
    result.push_str("0x");

    for (i, c) in addr_hex.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            // Get the corresponding nibble from the hash
            let hash_byte = hash[i / 2];
            let nibble = if i % 2 == 0 {
                hash_byte >> 4
            } else {
                hash_byte & 0x0f
            };
            if nibble >= 8 {
                result.push(c.to_ascii_uppercase());
            } else {
                result.push(c.to_ascii_lowercase());
            }
        } else {
            result.push(c);
        }
    }

    result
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
    fn test_derive_evm_address_known_vector() {
        // "abandon x11 + about" at m/44'/60'/0'/0/0 should produce a known Ethereum address.
        // This is the well-known MetaMask first account address for this mnemonic.
        let deriver = EvmDeriver::ethereum();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // Known address for this mnemonic (verified against MetaMask / ethers.js)
        assert_eq!(
            wallet.address.to_lowercase(),
            "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_lowercase(),
            "Should match known address for abandon x11 + about mnemonic"
        );
    }

    #[test]
    fn test_derive_different_indices() {
        let deriver = EvmDeriver::ethereum();
        let seed = test_seed();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 0, 1).unwrap();
        let addr2 = deriver.derive_address(&seed, 0, 2).unwrap();

        assert_ne!(addr0.address, addr1.address);
        assert_ne!(addr1.address, addr2.address);
        assert_ne!(addr0.address, addr2.address);
    }

    #[test]
    fn test_eip55_checksum_format() {
        let deriver = EvmDeriver::ethereum();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // Should start with 0x
        assert!(wallet.address.starts_with("0x"));
        // Should be 42 chars total (0x + 40 hex chars)
        assert_eq!(wallet.address.len(), 42);
        // Verify the checksum is consistent (re-checksumming should give same result)
        let addr_bytes = hex::decode(&wallet.address[2..]).unwrap();
        let rechecked = eip55_checksum(&addr_bytes);
        assert_eq!(wallet.address, rechecked);
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = EvmDeriver::ethereum();
        let wallet = deriver.derive_address(&test_seed(), 2, 5).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/60'/2'/0/5");
        assert_eq!(wallet.account_index, 2);
        assert_eq!(wallet.address_index, 5);
    }

    #[test]
    fn test_chain_metadata() {
        let deriver = EvmDeriver::ethereum();
        assert_eq!(deriver.chain_name(), "Ethereum");
        assert_eq!(deriver.chain_symbol(), "ETH");

        let bsc = EvmDeriver::bsc();
        assert_eq!(bsc.chain_name(), "BSC");
        assert_eq!(bsc.chain_symbol(), "BNB");
    }

    #[test]
    fn test_all_evm_chains_share_same_address() {
        let seed = test_seed();
        let eth = EvmDeriver::ethereum().derive_address(&seed, 0, 0).unwrap();
        let poly = EvmDeriver::polygon().derive_address(&seed, 0, 0).unwrap();
        let arb = EvmDeriver::arbitrum().derive_address(&seed, 0, 0).unwrap();
        let bsc = EvmDeriver::bsc().derive_address(&seed, 0, 0).unwrap();

        // All EVM chains derive the same address from the same seed
        assert_eq!(eth.address, poly.address);
        assert_eq!(eth.address, arb.address);
        assert_eq!(eth.address, bsc.address);
    }
}

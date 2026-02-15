use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// XRP Ledger address deriver.
/// Path: m/44'/144'/account'/0/index
/// Address: RIPEMD160(SHA256(compressed_pubkey)), then XRP Base58Check encoding.
pub struct XrpDeriver;

impl Default for XrpDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl XrpDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// XRP uses a custom base58 alphabet (different from Bitcoin's).
const XRP_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

fn xrp_base58_encode(data: &[u8]) -> String {
    let alphabet = bs58::Alphabet::new(XRP_ALPHABET).expect("valid XRP alphabet");
    bs58::encode(data).with_alphabet(&alphabet).into_string()
}

/// Encode with XRP Base58Check (4-byte SHA256d checksum).
fn xrp_base58check_encode(payload: &[u8]) -> String {
    let checksum = {
        let hash1 = Sha256::digest(payload);
        let hash2 = Sha256::digest(hash1);
        hash2[..4].to_vec()
    };

    let mut data = payload.to_vec();
    data.extend_from_slice(&checksum);
    xrp_base58_encode(&data)
}

fn pubkey_to_xrp_address(compressed_pk: &[u8; 33]) -> Result<String, DomainError> {
    let sha_hash = Sha256::digest(compressed_pk);
    let account_id = Ripemd160::digest(sha_hash);

    // Prepend version byte 0x00 for mainnet
    let mut payload = vec![0x00u8];
    payload.extend_from_slice(&account_id);

    Ok(xrp_base58check_encode(&payload))
}

impl AddressDeriver for XrpDeriver {
    fn chain_name(&self) -> &str {
        "XRP"
    }

    fn chain_symbol(&self) -> &str {
        "XRP"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key = derive_bip44_key(seed, 44, 144, account_index, 0, address_index)?;
        let pubkey = compressed_pubkey(&key);
        let address = pubkey_to_xrp_address(&pubkey)?;

        Ok(WalletAddress {
            chain: "XRP".to_string(),
            address,
            derivation_path: format!("m/44'/144'/{}'/0/{}", account_index, address_index),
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
    fn test_derive_xrp_address_format() {
        let deriver = XrpDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // XRP addresses start with 'r'
        assert!(
            wallet.address.starts_with('r'),
            "XRP address should start with 'r', got: {}",
            wallet.address
        );
        // XRP addresses are typically 25-35 characters
        assert!(
            wallet.address.len() >= 25 && wallet.address.len() <= 35,
            "XRP address length should be 25-35, got: {}",
            wallet.address.len()
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = XrpDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices_different_addresses() {
        let deriver = XrpDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = XrpDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 1, 2).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/144'/1'/0/2");
    }
}

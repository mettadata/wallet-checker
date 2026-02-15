use blake2::digest::consts::U64;
use blake2::{Blake2b, Digest};
use ed25519_dalek::SigningKey;

use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

type Blake2b512 = Blake2b<U64>;

/// SS58 address prefix constant used in checksum computation.
const SS58_PREFIX: &[u8] = b"SS58PRE";

/// Polkadot address deriver using SLIP-0010 Ed25519.
/// Path: m/44'/354'/account'/0'/index' (all hardened).
/// Address encoded as SS58 with network prefix 0 (Polkadot).
pub struct PolkadotDeriver;

impl Default for PolkadotDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl PolkadotDeriver {
    pub fn new() -> Self {
        Self
    }
}

/// Encode a 32-byte public key as an SS58 address with the given network prefix.
fn ss58_encode(pubkey: &[u8; 32], network_prefix: u8) -> Result<String, DomainError> {
    // For simple prefixes (0-63): single byte
    // Payload: [prefix] + [pubkey]
    let mut payload = Vec::with_capacity(35);
    payload.push(network_prefix);
    payload.extend_from_slice(pubkey);

    // Checksum: Blake2b-512 of "SS58PRE" + payload, take first 2 bytes
    let mut hasher = Blake2b512::new();
    hasher.update(SS58_PREFIX);
    hasher.update(&payload);
    let hash = hasher.finalize();
    let checksum = &hash[..2];

    // Result: base58(prefix + pubkey + checksum)
    payload.extend_from_slice(checksum);
    Ok(bs58::encode(&payload).into_string())
}

impl AddressDeriver for PolkadotDeriver {
    fn chain_name(&self) -> &str {
        "Polkadot"
    }

    fn chain_symbol(&self) -> &str {
        "DOT"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let key_bytes =
            derive_all_hardened_key_5(seed, 44, 354, account_index, 0, address_index)?;
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();
        let pubkey_bytes: [u8; 32] = pubkey.to_bytes();

        // SS58 encode with Polkadot network prefix = 0
        let address = ss58_encode(&pubkey_bytes, 0)?;

        Ok(WalletAddress {
            chain: "Polkadot".to_string(),
            address,
            derivation_path: format!(
                "m/44'/354'/{}'/0'/{}' ",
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
    fn test_derive_polkadot_address_format() {
        let deriver = PolkadotDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Polkadot SS58 addresses with prefix 0 start with '1'
        assert!(
            wallet.address.starts_with('1'),
            "Polkadot address should start with '1', got: {}",
            wallet.address
        );
        // SS58 addresses are typically 47-48 characters
        assert!(
            wallet.address.len() >= 45 && wallet.address.len() <= 50,
            "Unexpected address length: {} ({})",
            wallet.address.len(),
            wallet.address
        );
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = PolkadotDeriver::new();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_different_indices() {
        let deriver = PolkadotDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_different_accounts() {
        let deriver = PolkadotDeriver::new();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_derivation_path() {
        let deriver = PolkadotDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 1, 2).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/354'/1'/0'/2'");
    }

    #[test]
    fn test_ss58_checksum_validates() {
        // Verify the address can be decoded back and checksum is valid
        let deriver = PolkadotDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        let decoded = bs58::decode(&wallet.address).into_vec().unwrap();
        // Should be 35 bytes: 1 prefix + 32 pubkey + 2 checksum
        assert_eq!(decoded.len(), 35);
        assert_eq!(decoded[0], 0); // Polkadot network prefix

        // Verify checksum
        let payload = &decoded[..33]; // prefix + pubkey
        let stored_checksum = &decoded[33..35];

        let mut hasher = Blake2b512::new();
        hasher.update(SS58_PREFIX);
        hasher.update(payload);
        let hash = hasher.finalize();
        assert_eq!(&hash[..2], stored_checksum, "SS58 checksum mismatch");
    }
}

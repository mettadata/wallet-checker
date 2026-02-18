use blake2::digest::consts::U64;
use blake2::{Blake2b, Digest};
use ed25519_dalek::SigningKey;
use schnorrkel::{ExpansionMode, MiniSecretKey};

use crate::crypto::derivation::derive_all_hardened_key_5;
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

type Blake2b512 = Blake2b<U64>;

/// SS58 address prefix constant used in checksum computation.
const SS58_PREFIX: &[u8] = b"SS58PRE";

/// Bittensor's registered SS58 network prefix.
/// See: https://github.com/paritytech/ss58-registry/blob/main/ss58-registry.json
const BITTENSOR_SS58_PREFIX: u16 = 13116;

/// Bittensor key type variants.
/// - Sr25519: Substrate-native Schnorrkel (default in Polkadot.js / btcli)
/// - Ed25519: SLIP-0010 BIP-44 derivation (used by Trust Wallet and similar)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BittensorKeyType {
    Sr25519,
    Ed25519,
}

/// Bittensor address deriver.
/// Supports both sr25519 (Substrate-native) and ed25519 (SLIP-0010 BIP-44).
/// Address encoded as SS58 with network prefix 13116 (Bittensor).
pub struct BittensorDeriver {
    key_type: BittensorKeyType,
}

impl Default for BittensorDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl BittensorDeriver {
    /// Default: sr25519 (matches Polkadot.js / btcli).
    pub fn new() -> Self {
        Self::sr25519()
    }

    pub fn sr25519() -> Self {
        Self {
            key_type: BittensorKeyType::Sr25519,
        }
    }

    pub fn ed25519() -> Self {
        Self {
            key_type: BittensorKeyType::Ed25519,
        }
    }
}

/// Encode the SS58 prefix bytes per the spec:
/// - Prefix 0-63: single byte
/// - Prefix 64-16383: two bytes with canary bits
fn ss58_prefix_bytes(prefix: u16) -> Vec<u8> {
    if prefix < 64 {
        vec![prefix as u8]
    } else {
        let first = ((prefix & 0b0000_0000_1111_1100) >> 2) as u8 | 0b0100_0000;
        let second = ((prefix >> 8) as u8) | ((prefix & 0b11) << 6) as u8;
        vec![first, second]
    }
}

/// Encode a 32-byte public key as an SS58 address with the given network prefix.
fn ss58_encode(pubkey: &[u8; 32], network_prefix: u16) -> Result<String, DomainError> {
    let prefix_bytes = ss58_prefix_bytes(network_prefix);

    let mut payload = Vec::with_capacity(prefix_bytes.len() + 32 + 2);
    payload.extend_from_slice(&prefix_bytes);
    payload.extend_from_slice(pubkey);

    // Checksum: Blake2b-512 of "SS58PRE" + payload, take first 2 bytes
    let mut hasher = Blake2b512::new();
    hasher.update(SS58_PREFIX);
    hasher.update(&payload);
    let hash = hasher.finalize();
    let checksum = &hash[..2];

    payload.extend_from_slice(checksum);
    Ok(bs58::encode(&payload).into_string())
}

/// Derive sr25519 public key from mnemonic entropy using Substrate's method.
/// This matches `substrate-bip39::mini_secret_from_entropy`:
/// PBKDF2-HMAC-SHA512(entropy, "mnemonic", 2048) → first 32 bytes → MiniSecretKey
fn sr25519_pubkey_from_entropy(entropy: &[u8]) -> Result<[u8; 32], DomainError> {
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(entropy, b"mnemonic", 2048, &mut seed);
    let mini_secret = MiniSecretKey::from_bytes(&seed[..32])
        .map_err(|e| DomainError::DerivationError(e.to_string()))?;
    let keypair = mini_secret.expand_to_keypair(ExpansionMode::Ed25519);
    Ok(keypair.public.to_bytes())
}

impl AddressDeriver for BittensorDeriver {
    fn chain_name(&self) -> &str {
        "Bittensor"
    }

    fn chain_symbol(&self) -> &str {
        "TAO"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let (pubkey_bytes, derivation_path, address_type) = match self.key_type {
            BittensorKeyType::Sr25519 => {
                // Substrate-native: entropy → PBKDF2 → sr25519
                // NOTE: receives entropy via uses_entropy() = true
                let pubkey = sr25519_pubkey_from_entropy(seed)?;
                (pubkey, "substrate".to_string(), "sr25519")
            }
            BittensorKeyType::Ed25519 => {
                // SLIP-0010 BIP-44: m/44'/354'/account'/0'/index'
                let key_bytes =
                    derive_all_hardened_key_5(seed, 44, 354, account_index, 0, address_index)?;
                let signing_key = SigningKey::from_bytes(&key_bytes);
                let pubkey = signing_key.verifying_key().to_bytes();
                let path = format!("m/44'/354'/{}'/0'/{}'", account_index, address_index);
                (pubkey, path, "ed25519")
            }
        };

        let address = ss58_encode(&pubkey_bytes, BITTENSOR_SS58_PREFIX)?;

        Ok(WalletAddress {
            chain: "Bittensor".to_string(),
            address,
            derivation_path,
            address_type: Some(address_type.to_string()),
            account_index,
            address_index,
        })
    }

    fn uses_entropy(&self) -> bool {
        matches!(self.key_type, BittensorKeyType::Sr25519)
    }

    fn supports_address_index_iteration(&self) -> bool {
        match self.key_type {
            BittensorKeyType::Sr25519 => false,
            BittensorKeyType::Ed25519 => true,
        }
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

    fn test_entropy() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        crate::crypto::mnemonic::mnemonic_to_entropy(mnemonic_str).unwrap()
    }

    #[test]
    fn test_sr25519_address_format() {
        let deriver = BittensorDeriver::sr25519();
        let wallet = deriver.derive_address(&test_entropy(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("bt"),
            "Bittensor sr25519 address should start with 'bt', got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("sr25519"));
        assert_eq!(wallet.derivation_path, "substrate");
    }

    #[test]
    fn test_ed25519_address_format() {
        let deriver = BittensorDeriver::ed25519();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("bt"),
            "Bittensor ed25519 address should start with 'bt', got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("ed25519"));
        assert_eq!(wallet.derivation_path, "m/44'/354'/0'/0'/0'");
    }

    #[test]
    fn test_sr25519_and_ed25519_differ() {
        let sr = BittensorDeriver::sr25519()
            .derive_address(&test_entropy(), 0, 0)
            .unwrap();
        let ed = BittensorDeriver::ed25519()
            .derive_address(&test_seed(), 0, 0)
            .unwrap();
        assert_ne!(sr.address, ed.address);
    }

    #[test]
    fn test_default_is_sr25519() {
        let entropy = test_entropy();
        let default_addr = BittensorDeriver::new()
            .derive_address(&entropy, 0, 0)
            .unwrap();
        let sr_addr = BittensorDeriver::sr25519()
            .derive_address(&entropy, 0, 0)
            .unwrap();
        assert_eq!(default_addr.address, sr_addr.address);
    }

    #[test]
    fn test_is_deterministic() {
        let entropy = test_entropy();
        let a1 = BittensorDeriver::sr25519()
            .derive_address(&entropy, 0, 0)
            .unwrap();
        let a2 = BittensorDeriver::sr25519()
            .derive_address(&entropy, 0, 0)
            .unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_ed25519_different_indices() {
        let seed = test_seed();
        let a0 = BittensorDeriver::ed25519()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let a1 = BittensorDeriver::ed25519()
            .derive_address(&seed, 0, 1)
            .unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_sr25519_no_address_index_iteration() {
        assert!(!BittensorDeriver::sr25519().supports_address_index_iteration());
    }

    #[test]
    fn test_ed25519_supports_address_index_iteration() {
        assert!(BittensorDeriver::ed25519().supports_address_index_iteration());
    }

    #[test]
    fn test_sr25519_uses_entropy() {
        assert!(BittensorDeriver::sr25519().uses_entropy());
        assert!(!BittensorDeriver::ed25519().uses_entropy());
    }

    #[test]
    fn test_known_sr25519_address() {
        let deriver = BittensorDeriver::sr25519();
        let wallet = deriver.derive_address(&test_entropy(), 0, 0).unwrap();
        // Verified against Polkadot.js and Crucible wallet
        assert_eq!(
            wallet.address,
            "bt5WUPmETntxaTU4UP3mpcZ47JJronvMQeJY9oBppriJofsaw",
            "Bittensor sr25519 address mismatch (prefix 13116)"
        );

        // Same public key encoded with generic Substrate prefix 42
        // (used by Crucible wallet and Polkadot.js)
        let pubkey = sr25519_pubkey_from_entropy(&test_entropy()).unwrap();
        let prefix42_addr = ss58_encode(&pubkey, 42).unwrap();
        assert_eq!(
            prefix42_addr,
            "5EPCUjPxiHAcNooYipQFWr9NmmXJKpNG5RhcntXwbtUySrgH",
            "Same key with prefix 42 should match Crucible/Polkadot.js"
        );
    }

    #[test]
    fn test_ss58_prefix_encoding() {
        assert_eq!(ss58_prefix_bytes(0), vec![0]);
        assert_eq!(ss58_prefix_bytes(42), vec![42]);
        assert_eq!(ss58_prefix_bytes(63), vec![63]);
        let bytes = ss58_prefix_bytes(13116);
        assert_eq!(bytes.len(), 2);
    }

    #[test]
    fn test_ss58_checksum_validates() {
        let deriver = BittensorDeriver::sr25519();
        let wallet = deriver.derive_address(&test_entropy(), 0, 0).unwrap();

        let decoded = bs58::decode(&wallet.address).into_vec().unwrap();
        // 2 prefix + 32 pubkey + 2 checksum = 36
        assert_eq!(decoded.len(), 36);

        let payload = &decoded[..34];
        let stored_checksum = &decoded[34..36];

        let mut hasher = Blake2b512::new();
        hasher.update(SS58_PREFIX);
        hasher.update(payload);
        let hash = hasher.finalize();
        assert_eq!(&hash[..2], stored_checksum, "SS58 checksum mismatch");
    }
}

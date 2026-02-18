use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::NetworkKind;
use hmac::{Hmac, Mac};
use k256::ecdsa::SigningKey;
use sha2::Sha512;

use crate::domain::error::DomainError;

/// Derives a secp256k1 private key from a BIP-39 seed using a standard BIP-44 path.
/// Path: m/purpose'/coin_type'/account'/change/address_index
/// First 3 levels are hardened, last 2 are normal (standard BIP-44).
pub fn derive_bip44_key(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<SigningKey, DomainError> {
    let master = Xpriv::new_master(NetworkKind::Main, seed)
        .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(purpose)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(coin_type)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(account)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_normal_idx(change)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_normal_idx(address_index)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
    ]);

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let derived = master
        .derive_priv(&secp, &path)
        .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))?;

    let key_bytes = derived.private_key.secret_bytes();
    SigningKey::from_bytes((&key_bytes).into())
        .map_err(|e| DomainError::DerivationError(format!("Invalid key: {}", e)))
}

// ---------------------------------------------------------------------------
// SLIP-0010 Ed25519 derivation (hardened-only)
//
// Reference: https://github.com/satoshilabs/slips/blob/master/slip-0010.md
//
// Master key:  HMAC-SHA512(key = "ed25519 seed", data = seed)
//              → left 32 bytes = secret key, right 32 bytes = chain code
//
// Child key (hardened only, index | 0x80000000):
//   HMAC-SHA512(key = chain_code, data = 0x00 || key || index_be)
//              → left 32 bytes = child key, right 32 bytes = child chain code
// ---------------------------------------------------------------------------

/// Derives master key + chain code per SLIP-0010 Ed25519.
fn slip0010_master(seed: &[u8]) -> Result<([u8; 32], [u8; 32]), DomainError> {
    let mut mac = Hmac::<Sha512>::new_from_slice(b"ed25519 seed")
        .map_err(|e| DomainError::DerivationError(format!("HMAC init failed: {}", e)))?;
    mac.update(seed);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    Ok((key, chain_code))
}

/// Derives a hardened child key per SLIP-0010 Ed25519.
fn slip0010_child(
    key: &[u8; 32],
    chain_code: &[u8; 32],
    index: u32,
) -> Result<([u8; 32], [u8; 32]), DomainError> {
    let hardened_index = 0x80000000u32 | index;
    let mut mac = Hmac::<Sha512>::new_from_slice(chain_code)
        .map_err(|e| DomainError::DerivationError(format!("HMAC init failed: {}", e)))?;
    mac.update(&[0x00]);
    mac.update(key);
    mac.update(&hardened_index.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let mut child_key = [0u8; 32];
    let mut child_chain_code = [0u8; 32];
    child_key.copy_from_slice(&result[..32]);
    child_chain_code.copy_from_slice(&result[32..]);
    Ok((child_key, child_chain_code))
}

/// Derives an Ed25519 key via SLIP-0010 with an arbitrary hardened path.
fn slip0010_derive(seed: &[u8], indices: &[u32]) -> Result<[u8; 32], DomainError> {
    let (mut key, mut chain_code) = slip0010_master(seed)?;
    for &idx in indices {
        let (k, cc) = slip0010_child(&key, &chain_code, idx)?;
        key = k;
        chain_code = cc;
    }
    Ok(key)
}

/// Derives an Ed25519 key via SLIP-0010 with 3 hardened path segments.
/// Path: m/purpose'/coin_type'/account'
pub fn derive_all_hardened_key(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
) -> Result<[u8; 32], DomainError> {
    slip0010_derive(seed, &[purpose, coin_type, account])
}

/// Derives an Ed25519 key via SLIP-0010 with 4 hardened path segments.
/// Path: m/purpose'/coin_type'/account'/change'
pub fn derive_all_hardened_key_4(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
) -> Result<[u8; 32], DomainError> {
    slip0010_derive(seed, &[purpose, coin_type, account, change])
}

/// Derives an Ed25519 key via SLIP-0010 with 5 hardened path segments.
/// Path: m/purpose'/coin_type'/account'/change'/address_index'
pub fn derive_all_hardened_key_5(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<[u8; 32], DomainError> {
    slip0010_derive(seed, &[purpose, coin_type, account, change, address_index])
}

/// Returns the compressed public key bytes (33 bytes) from a secp256k1 signing key.
pub fn compressed_pubkey(key: &SigningKey) -> [u8; 33] {
    let verifying_key = key.verifying_key();
    let point = verifying_key.to_encoded_point(true);
    let mut bytes = [0u8; 33];
    bytes.copy_from_slice(point.as_bytes());
    bytes
}

/// Returns the uncompressed public key bytes (65 bytes) from a secp256k1 signing key.
pub fn uncompressed_pubkey(key: &SigningKey) -> [u8; 65] {
    let verifying_key = key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let mut bytes = [0u8; 65];
    bytes.copy_from_slice(point.as_bytes());
    bytes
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
    fn test_derive_eth_key_is_deterministic() {
        let seed = test_seed();
        let key1 = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        let key2 = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        assert_eq!(key1.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_different_indices_produce_different_keys() {
        let seed = test_seed();
        let key0 = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        let key1 = derive_bip44_key(&seed, 44, 60, 0, 0, 1).unwrap();
        assert_ne!(key0.to_bytes(), key1.to_bytes());
    }

    #[test]
    fn test_different_accounts_produce_different_keys() {
        let seed = test_seed();
        let key0 = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        let key1 = derive_bip44_key(&seed, 44, 60, 1, 0, 0).unwrap();
        assert_ne!(key0.to_bytes(), key1.to_bytes());
    }

    #[test]
    fn test_compressed_pubkey_is_33_bytes() {
        let seed = test_seed();
        let key = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        let pubkey = compressed_pubkey(&key);
        assert_eq!(pubkey.len(), 33);
        assert!(pubkey[0] == 0x02 || pubkey[0] == 0x03);
    }

    #[test]
    fn test_uncompressed_pubkey_is_65_bytes() {
        let seed = test_seed();
        let key = derive_bip44_key(&seed, 44, 60, 0, 0, 0).unwrap();
        let pubkey = uncompressed_pubkey(&key);
        assert_eq!(pubkey.len(), 65);
        assert_eq!(pubkey[0], 0x04);
    }

    #[test]
    fn test_derive_all_hardened() {
        let seed = test_seed();
        let key = derive_all_hardened_key(&seed, 44, 501, 0).unwrap();
        assert_eq!(key.len(), 32);
        // Should be deterministic
        let key2 = derive_all_hardened_key(&seed, 44, 501, 0).unwrap();
        assert_eq!(key, key2);
    }

    #[test]
    fn test_slip0010_spec_test_vector_1() {
        // SLIP-0010 official test vector 1 (ed25519)
        // Seed: 000102030405060708090a0b0c0d0e0f
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();

        // Master key: m
        let (master_key, master_cc) = slip0010_master(&seed).unwrap();
        assert_eq!(
            hex::encode(master_key),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(master_cc),
            "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb"
        );

        // Child key: m/0'
        let (child_key, child_cc) = slip0010_child(&master_key, &master_cc, 0).unwrap();
        assert_eq!(
            hex::encode(child_key),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            hex::encode(child_cc),
            "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69"
        );
    }

    #[test]
    fn test_slip0010_solana_phantom_known_vector() {
        // "abandon..." 12-word mnemonic, Phantom path m/44'/501'/0'/0'
        let seed = test_seed();
        let key_bytes = derive_all_hardened_key_4(&seed, 44, 501, 0, 0).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();
        let address = bs58::encode(pubkey.as_bytes()).into_string();
        // SLIP-0010 derived Phantom address for the standard test mnemonic
        assert_eq!(address, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
    }

    #[test]
    fn test_slip0010_solana_legacy_known_vector() {
        // "abandon..." 12-word mnemonic, legacy path m/44'/501'/0'
        let seed = test_seed();
        let key_bytes = derive_all_hardened_key(&seed, 44, 501, 0).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&key_bytes);
        let pubkey = signing_key.verifying_key();
        let address = bs58::encode(pubkey.as_bytes()).into_string();
        // SLIP-0010 derived legacy address for the standard test mnemonic
        assert_eq!(address, "GjJyeC1r2RgkuoCWMyPYkCWSGSGLcz266EaAkLA27AhL");
    }
}

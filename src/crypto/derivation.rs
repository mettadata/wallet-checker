use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::NetworkKind;
use k256::ecdsa::SigningKey;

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

/// Derives a key with ALL hardened path segments (for Ed25519 chains like Solana).
/// Path: m/purpose'/coin_type'/account'/change'/address_index'
pub fn derive_all_hardened_key(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
) -> Result<[u8; 32], DomainError> {
    let master = Xpriv::new_master(NetworkKind::Main, seed)
        .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(purpose)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(coin_type)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(account)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
    ]);

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let derived = master
        .derive_priv(&secp, &path)
        .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))?;

    Ok(derived.private_key.secret_bytes())
}

/// Derives a key with ALL 4 hardened path segments (e.g. Solana Phantom: m/44'/501'/account'/0').
/// Path: m/purpose'/coin_type'/account'/change' (all hardened per SLIP-0010)
pub fn derive_all_hardened_key_4(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
) -> Result<[u8; 32], DomainError> {
    let master = Xpriv::new_master(NetworkKind::Main, seed)
        .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(purpose)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(coin_type)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(account)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(change)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
    ]);

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let derived = master
        .derive_priv(&secp, &path)
        .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))?;

    Ok(derived.private_key.secret_bytes())
}

/// Derives a key with ALL 5 hardened path segments (for Ed25519 chains like SUI, Aptos, Polkadot).
/// Path: m/purpose'/coin_type'/account'/change'/address_index' (all hardened per SLIP-0010)
pub fn derive_all_hardened_key_5(
    seed: &[u8],
    purpose: u32,
    coin_type: u32,
    account: u32,
    change: u32,
    address_index: u32,
) -> Result<[u8; 32], DomainError> {
    let master = Xpriv::new_master(NetworkKind::Main, seed)
        .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(purpose)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(coin_type)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(account)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(change)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ChildNumber::from_hardened_idx(address_index)
            .map_err(|e| DomainError::DerivationError(e.to_string()))?,
    ]);

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let derived = master
        .derive_priv(&secp, &path)
        .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))?;

    Ok(derived.private_key.secret_bytes())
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
}

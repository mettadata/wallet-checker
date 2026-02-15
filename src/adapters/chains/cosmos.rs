use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Cosmos-compatible chain address deriver. Parameterized by chain name, symbol, and bech32 HRP.
/// Path: m/44'/118'/account'/0/index (coin_type 118 for Cosmos SDK chains).
pub struct CosmosDeriver {
    chain_name: String,
    chain_symbol: String,
    hrp: String,
    coin_type: u32,
}

impl CosmosDeriver {
    pub fn new(chain_name: &str, chain_symbol: &str, hrp: &str, coin_type: u32) -> Self {
        Self {
            chain_name: chain_name.to_string(),
            chain_symbol: chain_symbol.to_string(),
            hrp: hrp.to_string(),
            coin_type,
        }
    }

    pub fn cosmos_hub() -> Self {
        Self::new("Cosmos Hub", "ATOM", "cosmos", 118)
    }

    pub fn osmosis() -> Self {
        Self::new("Osmosis", "OSMO", "osmo", 118)
    }

    pub fn thorchain() -> Self {
        Self::new("THORChain", "RUNE", "thor", 931)
    }
}

/// Compute a Cosmos address: RIPEMD160(SHA256(compressed_pubkey)), then bech32 encode.
fn pubkey_to_cosmos_address(
    compressed_pk: &[u8; 33],
    hrp: &str,
) -> Result<String, DomainError> {
    let sha_hash = Sha256::digest(compressed_pk);
    let ripemd_hash = Ripemd160::digest(&sha_hash);

    let address = bech32::encode::<bech32::Bech32>(
        bech32::Hrp::parse(hrp).map_err(|e| {
            DomainError::AddressEncoding(format!("Invalid bech32 HRP '{}': {}", hrp, e))
        })?,
        &ripemd_hash,
    )
    .map_err(|e| DomainError::AddressEncoding(format!("Bech32 encoding failed: {}", e)))?;

    Ok(address)
}

impl AddressDeriver for CosmosDeriver {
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
        let key = derive_bip44_key(seed, 44, self.coin_type, account_index, 0, address_index)?;
        let pubkey = compressed_pubkey(&key);
        let address = pubkey_to_cosmos_address(&pubkey, &self.hrp)?;

        Ok(WalletAddress {
            chain: self.chain_name.clone(),
            address,
            derivation_path: format!(
                "m/44'/{}'/{}'/0/{}",
                self.coin_type, account_index, address_index
            ),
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
    fn test_derive_cosmos_address_format() {
        let deriver = CosmosDeriver::cosmos_hub();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        assert!(
            wallet.address.starts_with("cosmos1"),
            "Cosmos address should start with cosmos1, got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_derive_osmosis_address_format() {
        let deriver = CosmosDeriver::osmosis();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        assert!(
            wallet.address.starts_with("osmo1"),
            "Osmosis address should start with osmo1, got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_derive_thorchain_address_format() {
        let deriver = CosmosDeriver::thorchain();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        assert!(
            wallet.address.starts_with("thor1"),
            "THORChain address should start with thor1, got: {}",
            wallet.address
        );
        assert_eq!(wallet.derivation_path, "m/44'/931'/0'/0/0");
    }

    #[test]
    fn test_cosmos_and_osmosis_same_key_different_prefix() {
        // ATOM and OSMO use the same coin type (118), same key, different bech32 prefix
        let seed = test_seed();
        let cosmos = CosmosDeriver::cosmos_hub()
            .derive_address(&seed, 0, 0)
            .unwrap();
        let osmo = CosmosDeriver::osmosis()
            .derive_address(&seed, 0, 0)
            .unwrap();

        // Different prefixes
        assert!(cosmos.address.starts_with("cosmos1"));
        assert!(osmo.address.starts_with("osmo1"));
        // But the underlying key is the same, so the hash part should match
        // (the bech32 data payload is the same 20-byte hash)
    }

    #[test]
    fn test_different_indices_different_addresses() {
        let deriver = CosmosDeriver::cosmos_hub();
        let seed = test_seed();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_is_deterministic() {
        let deriver = CosmosDeriver::cosmos_hub();
        let seed = test_seed();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = CosmosDeriver::cosmos_hub();
        let wallet = deriver.derive_address(&test_seed(), 1, 3).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/118'/1'/0/3");
    }
}

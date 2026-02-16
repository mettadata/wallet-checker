use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Litecoin address types.
#[derive(Debug, Clone, Copy)]
pub enum LtcAddressType {
    /// BIP-44: P2PKH legacy (version byte 0x30, starts with 'L')
    Legacy,
    /// BIP-84: P2WPKH native segwit (bech32, starts with 'ltc1q')
    NativeSegWit,
}

impl LtcAddressType {
    pub fn purpose(&self) -> u32 {
        match self {
            LtcAddressType::Legacy => 44,
            LtcAddressType::NativeSegWit => 84,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            LtcAddressType::Legacy => "legacy",
            LtcAddressType::NativeSegWit => "native_segwit",
        }
    }
}

pub struct LtcDeriver {
    address_type: LtcAddressType,
}

impl LtcDeriver {
    pub fn new(address_type: LtcAddressType) -> Self {
        Self { address_type }
    }

    pub fn legacy() -> Self {
        Self::new(LtcAddressType::Legacy)
    }

    pub fn native_segwit() -> Self {
        Self::new(LtcAddressType::NativeSegWit)
    }

    fn derive_address_inner(
        &self,
        seed: &[u8],
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<String, DomainError> {
        let key = derive_bip44_key(seed, self.address_type.purpose(), 2, account, change, index)?;
        let pubkey = compressed_pubkey(&key);
        let hash160 = hash160_pubkey(&pubkey);

        match self.address_type {
            LtcAddressType::Legacy => {
                // Base58Check with version byte 0x30
                let mut payload = vec![0x30u8];
                payload.extend_from_slice(&hash160);
                let checksum = sha256d_checksum(&payload);
                payload.extend_from_slice(&checksum);
                Ok(bs58::encode(&payload).into_string())
            }
            LtcAddressType::NativeSegWit => {
                // Bech32 segwit v0 with HRP "ltc"
                let hrp = bech32::Hrp::parse("ltc")
                    .map_err(|e| DomainError::AddressEncoding(format!("Invalid HRP: {}", e)))?;
                bech32::segwit::encode(hrp, bech32::Fe32::Q, &hash160)
                    .map_err(|e| DomainError::AddressEncoding(format!("Bech32 failed: {}", e)))
            }
        }
    }
}

fn hash160_pubkey(compressed_pk: &[u8; 33]) -> [u8; 20] {
    let sha = Sha256::digest(compressed_pk);
    let ripemd = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(&ripemd);
    out
}

fn sha256d_checksum(data: &[u8]) -> [u8; 4] {
    let h1 = Sha256::digest(data);
    let h2 = Sha256::digest(h1);
    let mut out = [0u8; 4];
    out.copy_from_slice(&h2[..4]);
    out
}

impl AddressDeriver for LtcDeriver {
    fn chain_name(&self) -> &str {
        "Litecoin"
    }

    fn chain_symbol(&self) -> &str {
        "LTC"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let address = self.derive_address_inner(seed, account_index, 0, address_index)?;

        Ok(WalletAddress {
            chain: "Litecoin".to_string(),
            address,
            derivation_path: format!(
                "m/{}'/2'/{}'/0/{}",
                self.address_type.purpose(),
                account_index,
                address_index
            ),
            address_type: Some(self.address_type.name().to_string()),
            account_index,
            address_index,
        })
    }

    fn supports_change_addresses(&self) -> bool {
        true
    }

    fn derive_change_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let address = self.derive_address_inner(seed, account_index, 1, address_index)?;

        Ok(WalletAddress {
            chain: "Litecoin".to_string(),
            address,
            derivation_path: format!(
                "m/{}'/2'/{}'/1/{}",
                self.address_type.purpose(),
                account_index,
                address_index
            ),
            address_type: Some(format!("{}_change", self.address_type.name())),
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
    fn test_derive_legacy_address_format() {
        let deriver = LtcDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with('L') || wallet.address.starts_with('M'),
            "Litecoin legacy address should start with L or M, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("legacy"));
    }

    #[test]
    fn test_derive_native_segwit_address_format() {
        let deriver = LtcDeriver::native_segwit();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert!(
            wallet.address.starts_with("ltc1q"),
            "Litecoin native segwit should start with ltc1q, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("native_segwit"));
    }

    #[test]
    fn test_different_address_types_differ() {
        let seed = test_seed();
        let legacy = LtcDeriver::legacy().derive_address(&seed, 0, 0).unwrap();
        let segwit = LtcDeriver::native_segwit()
            .derive_address(&seed, 0, 0)
            .unwrap();
        assert_ne!(legacy.address, segwit.address);
    }

    #[test]
    fn test_different_indices_differ() {
        let seed = test_seed();
        let deriver = LtcDeriver::native_segwit();
        let a0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(a0.address, a1.address);
    }

    #[test]
    fn test_change_address_differs_from_receive() {
        let seed = test_seed();
        let deriver = LtcDeriver::native_segwit();
        let receive = deriver.derive_address(&seed, 0, 0).unwrap();
        let change = deriver.derive_change_address(&seed, 0, 0).unwrap();
        assert_ne!(receive.address, change.address);
        assert!(change.address_type.as_deref().unwrap().contains("change"));
    }

    #[test]
    fn test_supports_change_addresses() {
        assert!(LtcDeriver::native_segwit().supports_change_addresses());
    }

    #[test]
    fn test_is_deterministic() {
        let seed = test_seed();
        let deriver = LtcDeriver::legacy();
        let a1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let a2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(a1.address, a2.address);
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = LtcDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 1, 3).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/2'/1'/0/3");
    }
}

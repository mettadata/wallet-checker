use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::key::CompressedPublicKey;
use bitcoin::{Address, NetworkKind, Network, PublicKey, WPubkeyHash, XOnlyPublicKey};
use bitcoin::secp256k1::Secp256k1;

use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Bitcoin address types, each with its own derivation path purpose.
#[derive(Debug, Clone, Copy)]
pub enum BtcAddressType {
    /// BIP-44: P2PKH (legacy, starts with 1)
    Legacy,
    /// BIP-49: P2SH-P2WPKH (segwit-compatible, starts with 3)
    SegWit,
    /// BIP-84: P2WPKH (native segwit, starts with bc1q)
    NativeSegWit,
    /// BIP-86: P2TR (taproot, starts with bc1p)
    Taproot,
}

impl BtcAddressType {
    pub fn purpose(&self) -> u32 {
        match self {
            BtcAddressType::Legacy => 44,
            BtcAddressType::SegWit => 49,
            BtcAddressType::NativeSegWit => 84,
            BtcAddressType::Taproot => 86,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            BtcAddressType::Legacy => "legacy",
            BtcAddressType::SegWit => "segwit",
            BtcAddressType::NativeSegWit => "native_segwit",
            BtcAddressType::Taproot => "taproot",
        }
    }
}

pub struct BtcDeriver {
    address_type: BtcAddressType,
}

impl BtcDeriver {
    pub fn new(address_type: BtcAddressType) -> Self {
        Self { address_type }
    }

    pub fn legacy() -> Self {
        Self::new(BtcAddressType::Legacy)
    }

    pub fn segwit() -> Self {
        Self::new(BtcAddressType::SegWit)
    }

    pub fn native_segwit() -> Self {
        Self::new(BtcAddressType::NativeSegWit)
    }

    pub fn taproot() -> Self {
        Self::new(BtcAddressType::Taproot)
    }

    fn derive_key(
        &self,
        seed: &[u8],
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<Xpriv, DomainError> {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Main, seed)
            .map_err(|e| DomainError::DerivationError(format!("Master key failed: {}", e)))?;

        let path = DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(self.address_type.purpose())
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(0) // coin_type = 0 for BTC
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_hardened_idx(account)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(change)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
            ChildNumber::from_normal_idx(index)
                .map_err(|e| DomainError::DerivationError(e.to_string()))?,
        ]);

        master
            .derive_priv(&secp, &path)
            .map_err(|e| DomainError::DerivationError(format!("Derivation failed: {}", e)))
    }

    fn derive_address_inner(
        &self,
        seed: &[u8],
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<String, DomainError> {
        let secp = Secp256k1::new();
        let derived = self.derive_key(seed, account, change, index)?;
        let privkey = bitcoin::PrivateKey::new(derived.private_key, Network::Bitcoin);
        let compressed = CompressedPublicKey::from_private_key(&secp, &privkey)
            .map_err(|e| DomainError::DerivationError(format!("Compressed pubkey failed: {}", e)))?;

        let address = match self.address_type {
            BtcAddressType::Legacy => {
                Address::p2pkh(compressed, Network::Bitcoin)
            }
            BtcAddressType::SegWit => {
                Address::p2shwpkh(&compressed, Network::Bitcoin)
            }
            BtcAddressType::NativeSegWit => {
                Address::p2wpkh(&compressed, Network::Bitcoin)
            }
            BtcAddressType::Taproot => {
                let pubkey = privkey.public_key(&secp);
                let (xonly, _parity) = pubkey.inner.x_only_public_key();
                Address::p2tr(&secp, xonly, None, Network::Bitcoin)
            }
        };

        Ok(address.to_string())
    }
}

impl AddressDeriver for BtcDeriver {
    fn chain_name(&self) -> &str {
        "Bitcoin"
    }

    fn chain_symbol(&self) -> &str {
        "BTC"
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        let address = self.derive_address_inner(seed, account_index, 0, address_index)?;

        Ok(WalletAddress {
            chain: "Bitcoin".to_string(),
            address,
            derivation_path: format!(
                "m/{}'/0'/{}'/0/{}",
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
            chain: "Bitcoin".to_string(),
            address,
            derivation_path: format!(
                "m/{}'/0'/{}'/1/{}",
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
    fn test_derive_legacy_address() {
        let deriver = BtcDeriver::legacy();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Legacy addresses start with '1'
        assert!(
            wallet.address.starts_with('1'),
            "Legacy address should start with 1, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("legacy"));
    }

    #[test]
    fn test_derive_segwit_address() {
        let deriver = BtcDeriver::segwit();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // P2SH-P2WPKH addresses start with '3'
        assert!(
            wallet.address.starts_with('3'),
            "SegWit address should start with 3, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("segwit"));
    }

    #[test]
    fn test_derive_native_segwit_address() {
        let deriver = BtcDeriver::native_segwit();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Native segwit addresses start with 'bc1q'
        assert!(
            wallet.address.starts_with("bc1q"),
            "Native SegWit address should start with bc1q, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("native_segwit"));
    }

    #[test]
    fn test_derive_taproot_address() {
        let deriver = BtcDeriver::taproot();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Taproot addresses start with 'bc1p'
        assert!(
            wallet.address.starts_with("bc1p"),
            "Taproot address should start with bc1p, got: {}",
            wallet.address
        );
        assert_eq!(wallet.address_type.as_deref(), Some("taproot"));
    }

    #[test]
    fn test_different_address_types_produce_different_addresses() {
        let seed = test_seed();
        let legacy = BtcDeriver::legacy().derive_address(&seed, 0, 0).unwrap();
        let segwit = BtcDeriver::segwit().derive_address(&seed, 0, 0).unwrap();
        let native = BtcDeriver::native_segwit().derive_address(&seed, 0, 0).unwrap();
        let taproot = BtcDeriver::taproot().derive_address(&seed, 0, 0).unwrap();

        assert_ne!(legacy.address, segwit.address);
        assert_ne!(segwit.address, native.address);
        assert_ne!(native.address, taproot.address);
    }

    #[test]
    fn test_different_indices_produce_different_addresses() {
        let seed = test_seed();
        let deriver = BtcDeriver::native_segwit();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(addr0.address, addr1.address);
    }

    #[test]
    fn test_change_address_differs_from_receive() {
        let seed = test_seed();
        let deriver = BtcDeriver::native_segwit();
        let receive = deriver.derive_address(&seed, 0, 0).unwrap();
        let change = deriver.derive_change_address(&seed, 0, 0).unwrap();
        assert_ne!(receive.address, change.address);
        assert!(change.address_type.as_deref().unwrap().contains("change"));
    }

    #[test]
    fn test_supports_change_addresses() {
        let deriver = BtcDeriver::native_segwit();
        assert!(deriver.supports_change_addresses());
    }
}

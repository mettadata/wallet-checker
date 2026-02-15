use async_trait::async_trait;

use super::error::DomainError;
use super::types::{
    BalanceResult, BroadcastResult, FeeEstimate, NftInfo, ScanResult, ScanSummary,
    SignedTransaction, TokenBalance, WalletAddress,
};

/// Derives blockchain addresses from a seed at a given account and address index.
pub trait AddressDeriver: Send + Sync {
    fn chain_name(&self) -> &str;
    fn chain_symbol(&self) -> &str;

    /// Derive a wallet address from seed bytes at the given account and address indices.
    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError>;

    /// Whether this chain supports iterating address indices (most do).
    /// Some chains like Solana have one address per account.
    fn supports_address_index_iteration(&self) -> bool {
        true
    }

    /// Whether this chain uses mnemonic entropy instead of BIP-39 seed for key derivation.
    /// Cardano (Icarus scheme) is the primary example.
    fn uses_entropy(&self) -> bool {
        false
    }

    /// Whether this chain has change addresses (Bitcoin-like chains).
    fn supports_change_addresses(&self) -> bool {
        false
    }

    /// Derive a change address (only for chains that support it).
    fn derive_change_address(
        &self,
        _seed: &[u8],
        _account_index: u32,
        _address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        Err(DomainError::DerivationError(
            "Change addresses not supported for this chain".to_string(),
        ))
    }
}

/// Fetches the native currency balance for an address.
#[async_trait]
pub trait BalanceFetcher: Send + Sync {
    fn chain_name(&self) -> &str;

    async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError>;

    /// Check if an address has any transaction history (even if current balance is zero).
    /// Default implementation checks if balance is non-zero.
    async fn has_activity(&self, address: &str) -> Result<bool, DomainError> {
        let balance = self.fetch_balance(address).await?;
        Ok(!balance.is_empty())
    }
}

/// Fetches token balances (ERC-20, SPL, etc.) for an address.
#[async_trait]
pub trait TokenFetcher: Send + Sync {
    fn chain_name(&self) -> &str;

    async fn fetch_tokens(&self, address: &str) -> Result<Vec<TokenBalance>, DomainError>;
}

/// Fetches NFTs owned by an address.
#[async_trait]
pub trait NftFetcher: Send + Sync {
    fn chain_name(&self) -> &str;

    async fn fetch_nfts(&self, address: &str) -> Result<Vec<NftInfo>, DomainError>;
}

/// Estimates the fee for a transfer on a given chain.
#[async_trait]
pub trait FeeEstimator: Send + Sync {
    async fn estimate_transfer_fee(
        &self,
        from: &str,
        to: &str,
        amount: &str,
    ) -> Result<FeeEstimate, DomainError>;
}

/// Builds and signs a transfer transaction.
#[async_trait]
pub trait TransactionBuilder: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn build_transfer(
        &self,
        from: &str,
        to: &str,
        amount: &str,
        seed: &[u8],
        fee: &FeeEstimate,
        account_index: u32,
        address_index: u32,
    ) -> Result<SignedTransaction, DomainError>;
}

/// Broadcasts a signed transaction to the network.
#[async_trait]
pub trait TransactionBroadcaster: Send + Sync {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError>;
}

/// Combines all chain capabilities into a single handle for the scanner.
/// A chain must at minimum derive addresses and fetch balances.
pub struct ChainHandle {
    pub deriver: Box<dyn AddressDeriver>,
    pub balance_fetcher: Box<dyn BalanceFetcher>,
    pub token_fetcher: Option<Box<dyn TokenFetcher>>,
    pub nft_fetcher: Option<Box<dyn NftFetcher>>,
    pub fee_estimator: Option<Box<dyn FeeEstimator>>,
    pub tx_builder: Option<Box<dyn TransactionBuilder>>,
    pub tx_broadcaster: Option<Box<dyn TransactionBroadcaster>>,
}

/// Persists and retrieves scan results.
#[async_trait]
pub trait Storage: Send + Sync {
    async fn initialize(&self) -> Result<(), DomainError>;
    async fn save_scan(&self, result: &ScanResult) -> Result<String, DomainError>;
    async fn get_scan(&self, scan_id: &str) -> Result<Option<ScanResult>, DomainError>;
    async fn list_scans(&self) -> Result<Vec<ScanSummary>, DomainError>;
}

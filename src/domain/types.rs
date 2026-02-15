use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAddress {
    pub chain: String,
    pub address: String,
    pub derivation_path: String,
    pub address_type: Option<String>,
    pub account_index: u32,
    pub address_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceResult {
    pub chain: String,
    pub address: String,
    pub native_balance: String,
    pub native_symbol: String,
}

impl BalanceResult {
    pub fn is_empty(&self) -> bool {
        self.native_balance == "0" || self.native_balance.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBalance {
    pub chain: String,
    pub address: String,
    pub token_name: String,
    pub token_symbol: String,
    pub contract_address: String,
    pub balance: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftInfo {
    pub chain: String,
    pub address: String,
    pub collection_name: String,
    pub token_id: String,
    pub contract_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressActivity {
    pub wallet: WalletAddress,
    pub balance: BalanceResult,
    pub tokens: Vec<TokenBalance>,
    pub nfts: Vec<NftInfo>,
}

impl AddressActivity {
    pub fn has_activity(&self) -> bool {
        !self.balance.is_empty() || !self.tokens.is_empty() || !self.nfts.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub scan_id: String,
    pub timestamp: DateTime<Utc>,
    pub activities: Vec<AddressActivity>,
    pub wallet_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub timestamp: DateTime<Utc>,
    pub total_addresses: usize,
    pub chains_scanned: Vec<String>,
    pub status: String,
    pub wallet_id: Option<String>,
}

// ── Sweep types ──

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeeEstimate {
    /// Estimated fee in the chain's smallest unit (wei, satoshi, etc.)
    pub fee: String,
    /// Human-readable fee symbol
    pub symbol: String,
    /// Gas price or fee rate (chain-specific)
    pub gas_price: Option<String>,
    /// Gas limit (for EVM chains)
    pub gas_limit: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SignedTransaction {
    /// Chain this transaction is for
    pub chain: String,
    /// Raw signed transaction bytes (hex-encoded for broadcasting)
    pub raw_tx: String,
    /// Source address
    pub from: String,
    /// Destination address
    pub to: String,
    /// Amount transferred (in smallest unit)
    pub amount: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastResult {
    pub chain: String,
    pub tx_hash: String,
    pub success: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepEntry {
    pub chain: String,
    pub from_address: String,
    pub to_address: String,
    /// Balance in smallest unit
    pub balance: String,
    /// Estimated fee in smallest unit
    pub fee: String,
    /// Amount to send (balance - fee * 1.5)
    pub send_amount: String,
    pub symbol: String,
    pub derivation_path: String,
    pub account_index: u32,
    pub address_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepPlan {
    pub entries: Vec<SweepEntry>,
    pub skipped_chains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweepResult {
    pub broadcasts: Vec<BroadcastResult>,
    pub total_chains: usize,
    pub successful: usize,
    pub failed: usize,
}

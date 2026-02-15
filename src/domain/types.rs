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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub timestamp: DateTime<Utc>,
    pub total_addresses: usize,
    pub chains_scanned: Vec<String>,
    pub status: String,
}

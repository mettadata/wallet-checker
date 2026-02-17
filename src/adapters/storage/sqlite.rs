use async_trait::async_trait;
use rusqlite::Connection;
use std::path::Path;
use std::sync::Mutex;

use crate::domain::error::DomainError;
use crate::domain::ports::Storage;
use crate::domain::types::*;

pub struct SqliteStorage {
    conn: Mutex<Connection>,
}

impl SqliteStorage {
    pub fn new(path: &Path) -> Result<Self, DomainError> {
        let conn = Connection::open(path)
            .map_err(|e| DomainError::StorageError(format!("Failed to open database: {}", e)))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn in_memory() -> Result<Self, DomainError> {
        let conn = Connection::open_in_memory().map_err(|e| {
            DomainError::StorageError(format!("Failed to open in-memory database: {}", e))
        })?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    async fn initialize(&self) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                wallet_id TEXT REFERENCES wallets(label)
            );

            CREATE TABLE IF NOT EXISTS addresses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                wallet_id TEXT REFERENCES wallets(label),
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                derivation_path TEXT NOT NULL,
                address_type TEXT,
                account_index INTEGER NOT NULL,
                address_index INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS balances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                wallet_id TEXT REFERENCES wallets(label),
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                native_balance TEXT NOT NULL,
                native_symbol TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                wallet_id TEXT REFERENCES wallets(label),
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                token_name TEXT,
                token_symbol TEXT NOT NULL,
                contract_address TEXT NOT NULL,
                balance TEXT NOT NULL,
                decimals INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nfts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                wallet_id TEXT REFERENCES wallets(label),
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                collection_name TEXT,
                token_id TEXT NOT NULL,
                contract_address TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_progress (
                scan_id TEXT NOT NULL REFERENCES scans(scan_id),
                wallet_id TEXT REFERENCES wallets(label),
                chain_name TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                PRIMARY KEY (scan_id, chain_name)
            );

            CREATE TABLE IF NOT EXISTS wallets (
                label TEXT PRIMARY KEY,
                encrypted_mnemonic BLOB NOT NULL,
                salt BLOB NOT NULL,
                nonce BLOB NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS address_book (
                label TEXT NOT NULL,
                chain TEXT NOT NULL,
                address TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (label, chain)
            );
            ",
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to create tables: {}", e)))?;

        Ok(())
    }

    async fn save_scan(&self, result: &ScanResult) -> Result<String, DomainError> {
        let conn = self.conn.lock().unwrap();

        conn.execute(
            "INSERT INTO scans (scan_id, timestamp, wallet_id) VALUES (?1, ?2, ?3)",
            rusqlite::params![
                result.scan_id,
                result.timestamp.to_rfc3339(),
                result.wallet_id
            ],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to insert scan: {}", e)))?;

        for activity in &result.activities {
            conn.execute(
                "INSERT INTO addresses (scan_id, wallet_id, chain, address, derivation_path, address_type, account_index, address_index)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    result.scan_id,
                    result.wallet_id,
                    activity.wallet.chain,
                    activity.wallet.address,
                    activity.wallet.derivation_path,
                    activity.wallet.address_type,
                    activity.wallet.account_index,
                    activity.wallet.address_index,
                ],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to insert address: {}", e)))?;

            conn.execute(
                "INSERT INTO balances (scan_id, wallet_id, chain, address, native_balance, native_symbol)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    result.scan_id,
                    result.wallet_id,
                    activity.balance.chain,
                    activity.balance.address,
                    activity.balance.native_balance,
                    activity.balance.native_symbol,
                ],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to insert balance: {}", e)))?;

            for token in &activity.tokens {
                conn.execute(
                    "INSERT INTO tokens (scan_id, wallet_id, chain, address, token_name, token_symbol, contract_address, balance, decimals)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        result.scan_id,
                        result.wallet_id,
                        token.chain,
                        token.address,
                        token.token_name,
                        token.token_symbol,
                        token.contract_address,
                        token.balance,
                        token.decimals,
                    ],
                )
                .map_err(|e| DomainError::StorageError(format!("Failed to insert token: {}", e)))?;
            }

            for nft in &activity.nfts {
                conn.execute(
                    "INSERT INTO nfts (scan_id, wallet_id, chain, address, collection_name, token_id, contract_address)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        result.scan_id,
                        result.wallet_id,
                        nft.chain,
                        nft.address,
                        nft.collection_name,
                        nft.token_id,
                        nft.contract_address,
                    ],
                )
                .map_err(|e| DomainError::StorageError(format!("Failed to insert NFT: {}", e)))?;
            }
        }

        Ok(result.scan_id.clone())
    }

    async fn get_scan(&self, scan_id: &str) -> Result<Option<ScanResult>, DomainError> {
        let conn = self.conn.lock().unwrap();

        // Get scan metadata
        let mut stmt = conn
            .prepare("SELECT scan_id, timestamp, wallet_id FROM scans WHERE scan_id = ?1")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let scan_row: Option<(String, String, Option<String>)> = stmt
            .query_row(rusqlite::params![scan_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let (sid, ts_str, wallet_id) = match scan_row {
            Some(r) => r,
            None => return Ok(None),
        };

        let timestamp = chrono::DateTime::parse_from_rfc3339(&ts_str)
            .map_err(|e| DomainError::StorageError(format!("Invalid timestamp: {}", e)))?
            .with_timezone(&chrono::Utc);

        // Get addresses
        let mut addr_stmt = conn
            .prepare(
                "SELECT chain, address, derivation_path, address_type, account_index, address_index
                 FROM addresses WHERE scan_id = ?1",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let addresses: Vec<WalletAddress> = addr_stmt
            .query_map(rusqlite::params![scan_id], |row| {
                Ok(WalletAddress {
                    chain: row.get(0)?,
                    address: row.get(1)?,
                    derivation_path: row.get(2)?,
                    address_type: row.get(3)?,
                    account_index: row.get(4)?,
                    address_index: row.get(5)?,
                })
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        // Get balances
        let mut bal_stmt = conn
            .prepare(
                "SELECT chain, address, native_balance, native_symbol
                 FROM balances WHERE scan_id = ?1",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let balances: Vec<BalanceResult> = bal_stmt
            .query_map(rusqlite::params![scan_id], |row| {
                Ok(BalanceResult {
                    chain: row.get(0)?,
                    address: row.get(1)?,
                    native_balance: row.get(2)?,
                    native_symbol: row.get(3)?,
                })
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        // Get tokens
        let mut tok_stmt = conn
            .prepare(
                "SELECT chain, address, token_name, token_symbol, contract_address, balance, decimals
                 FROM tokens WHERE scan_id = ?1",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let tokens: Vec<TokenBalance> = tok_stmt
            .query_map(rusqlite::params![scan_id], |row| {
                Ok(TokenBalance {
                    chain: row.get(0)?,
                    address: row.get(1)?,
                    token_name: row.get(2)?,
                    token_symbol: row.get(3)?,
                    contract_address: row.get(4)?,
                    balance: row.get(5)?,
                    decimals: row.get(6)?,
                })
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        // Get NFTs
        let mut nft_stmt = conn
            .prepare(
                "SELECT chain, address, collection_name, token_id, contract_address
                 FROM nfts WHERE scan_id = ?1",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let nfts: Vec<NftInfo> = nft_stmt
            .query_map(rusqlite::params![scan_id], |row| {
                Ok(NftInfo {
                    chain: row.get(0)?,
                    address: row.get(1)?,
                    collection_name: row.get(2)?,
                    token_id: row.get(3)?,
                    contract_address: row.get(4)?,
                })
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        // Rebuild activities by joining addresses with their balances/tokens/nfts
        let mut activities = Vec::new();
        for wallet in addresses {
            let balance = balances
                .iter()
                .find(|b| b.address == wallet.address && b.chain == wallet.chain)
                .cloned()
                .unwrap_or(BalanceResult {
                    chain: wallet.chain.clone(),
                    address: wallet.address.clone(),
                    native_balance: "0".to_string(),
                    native_symbol: String::new(),
                });

            let addr_tokens: Vec<TokenBalance> = tokens
                .iter()
                .filter(|t| t.address == wallet.address && t.chain == wallet.chain)
                .cloned()
                .collect();

            let addr_nfts: Vec<NftInfo> = nfts
                .iter()
                .filter(|n| n.address == wallet.address && n.chain == wallet.chain)
                .cloned()
                .collect();

            activities.push(AddressActivity {
                wallet,
                balance,
                tokens: addr_tokens,
                nfts: addr_nfts,
            });
        }

        Ok(Some(ScanResult {
            scan_id: sid,
            timestamp,
            activities,
            wallet_id,
        }))
    }

    async fn list_scans(&self) -> Result<Vec<ScanSummary>, DomainError> {
        let conn = self.conn.lock().unwrap();

        let mut stmt = conn
            .prepare(
                "SELECT s.scan_id, s.timestamp,
                        COUNT(DISTINCT a.address) as addr_count,
                        GROUP_CONCAT(DISTINCT a.chain) as chains,
                        s.status,
                        s.wallet_id
                 FROM scans s
                 LEFT JOIN addresses a ON s.scan_id = a.scan_id
                 GROUP BY s.scan_id
                 ORDER BY s.timestamp DESC",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let summaries = stmt
            .query_map([], |row| {
                let ts_str: String = row.get(1)?;
                let chains_str: Option<String> = row.get(3)?;
                let status: String = row.get(4)?;
                let wallet_id: Option<String> = row.get(5)?;
                Ok((
                    row.get::<_, String>(0)?,
                    ts_str,
                    row.get::<_, usize>(2)?,
                    chains_str,
                    status,
                    wallet_id,
                ))
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let mut result = Vec::new();
        for (scan_id, ts_str, total_addresses, chains_str, status, wallet_id) in summaries {
            let timestamp = chrono::DateTime::parse_from_rfc3339(&ts_str)
                .map_err(|e| DomainError::StorageError(format!("Invalid timestamp: {}", e)))?
                .with_timezone(&chrono::Utc);

            let chains_scanned = chains_str
                .map(|s| s.split(',').map(|c| c.to_string()).collect())
                .unwrap_or_default();

            result.push(ScanSummary {
                scan_id,
                timestamp,
                total_addresses,
                chains_scanned,
                status,
                wallet_id,
            });
        }

        Ok(result)
    }
}

impl SqliteStorage {
    pub async fn get_latest_scan_id(&self) -> Result<Option<String>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT scan_id FROM scans ORDER BY timestamp DESC LIMIT 1")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let id: Option<String> = stmt
            .query_row([], |row| row.get(0))
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(id)
    }

    /// Get the latest scan ID for a specific wallet label.
    pub async fn get_latest_scan_id_for_wallet(
        &self,
        wallet_label: &str,
    ) -> Result<Option<String>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT scan_id FROM scans WHERE wallet_id = ?1 ORDER BY timestamp DESC LIMIT 1")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let id: Option<String> = stmt
            .query_row(rusqlite::params![wallet_label], |row| row.get(0))
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(id)
    }

    /// Create a new scan record with status 'in_progress'.
    pub async fn create_scan(
        &self,
        scan_id: &str,
        timestamp: &chrono::DateTime<chrono::Utc>,
        wallet_id: Option<&str>,
    ) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO scans (scan_id, timestamp, status, wallet_id) VALUES (?1, ?2, 'in_progress', ?3)",
            rusqlite::params![scan_id, timestamp.to_rfc3339(), wallet_id],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to create scan: {}", e)))?;
        Ok(())
    }

    /// Save results for a single chain and record progress (async wrapper).
    pub async fn save_chain_result(
        &self,
        scan_id: &str,
        chain_name: &str,
        activities: &[AddressActivity],
        wallet_id: Option<&str>,
    ) -> Result<(), DomainError> {
        self.save_chain_result_sync(scan_id, chain_name, activities, wallet_id)
    }

    /// Save results for a single chain and record progress (sync, callable from non-async contexts).
    pub fn save_chain_result_sync(
        &self,
        scan_id: &str,
        chain_name: &str,
        activities: &[AddressActivity],
        wallet_id: Option<&str>,
    ) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();

        for activity in activities {
            conn.execute(
                "INSERT INTO addresses (scan_id, wallet_id, chain, address, derivation_path, address_type, account_index, address_index)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    scan_id,
                    wallet_id,
                    activity.wallet.chain,
                    activity.wallet.address,
                    activity.wallet.derivation_path,
                    activity.wallet.address_type,
                    activity.wallet.account_index,
                    activity.wallet.address_index,
                ],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to insert address: {}", e)))?;

            conn.execute(
                "INSERT INTO balances (scan_id, wallet_id, chain, address, native_balance, native_symbol)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    scan_id,
                    wallet_id,
                    activity.balance.chain,
                    activity.balance.address,
                    activity.balance.native_balance,
                    activity.balance.native_symbol,
                ],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to insert balance: {}", e)))?;

            for token in &activity.tokens {
                conn.execute(
                    "INSERT INTO tokens (scan_id, wallet_id, chain, address, token_name, token_symbol, contract_address, balance, decimals)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        scan_id,
                        wallet_id,
                        token.chain,
                        token.address,
                        token.token_name,
                        token.token_symbol,
                        token.contract_address,
                        token.balance,
                        token.decimals,
                    ],
                )
                .map_err(|e| DomainError::StorageError(format!("Failed to insert token: {}", e)))?;
            }

            for nft in &activity.nfts {
                conn.execute(
                    "INSERT INTO nfts (scan_id, wallet_id, chain, address, collection_name, token_id, contract_address)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        scan_id,
                        wallet_id,
                        nft.chain,
                        nft.address,
                        nft.collection_name,
                        nft.token_id,
                        nft.contract_address,
                    ],
                )
                .map_err(|e| DomainError::StorageError(format!("Failed to insert NFT: {}", e)))?;
            }
        }

        // Record chain progress
        conn.execute(
            "INSERT OR REPLACE INTO scan_progress (scan_id, wallet_id, chain_name, scanned_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![scan_id, wallet_id, chain_name, chrono::Utc::now().to_rfc3339()],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to record chain progress: {}", e)))?;

        Ok(())
    }

    /// Get list of chain names already scanned for a given scan.
    pub async fn get_completed_chains(&self, scan_id: &str) -> Result<Vec<String>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT chain_name FROM scan_progress WHERE scan_id = ?1")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let chains = stmt
            .query_map(rusqlite::params![scan_id], |row| row.get(0))
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<String>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(chains)
    }

    /// Mark a scan as completed.
    pub async fn mark_scan_complete(&self, scan_id: &str) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE scans SET status = 'completed' WHERE scan_id = ?1",
            rusqlite::params![scan_id],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to mark scan complete: {}", e)))?;
        Ok(())
    }

    /// Check if a scan exists.
    pub async fn scan_exists(&self, scan_id: &str) -> Result<bool, DomainError> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM scans WHERE scan_id = ?1",
                rusqlite::params![scan_id],
                |row| row.get(0),
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(count > 0)
    }

    /// Find the most recent incomplete ('in_progress') scan for a given wallet_id.
    /// If wallet_id is None, looks for scans where wallet_id IS NULL.
    pub async fn get_incomplete_scan_for_wallet(
        &self,
        wallet_id: Option<&str>,
    ) -> Result<Option<String>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = if wallet_id.is_some() {
            conn.prepare(
                "SELECT scan_id FROM scans WHERE status = 'in_progress' AND wallet_id = ?1 ORDER BY timestamp DESC LIMIT 1"
            )
        } else {
            conn.prepare(
                "SELECT scan_id FROM scans WHERE status = 'in_progress' AND wallet_id IS NULL ORDER BY timestamp DESC LIMIT 1"
            )
        }
        .map_err(|e| DomainError::StorageError(e.to_string()))?;

        let id: Option<String> = if let Some(wid) = wallet_id {
            stmt.query_row(rusqlite::params![wid], |row| row.get(0))
        } else {
            stmt.query_row([], |row| row.get(0))
        }
        .optional()
        .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(id)
    }

    // ── Wallet vault CRUD ──

    pub fn save_wallet(
        &self,
        label: &str,
        encrypted_mnemonic: &[u8],
        salt: &[u8],
        nonce: &[u8],
    ) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO wallets (label, encrypted_mnemonic, salt, nonce, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                label,
                encrypted_mnemonic,
                salt,
                nonce,
                chrono::Utc::now().to_rfc3339()
            ],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to save wallet: {}", e)))?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn get_wallet(
        &self,
        label: &str,
    ) -> Result<Option<(Vec<u8>, Vec<u8>, Vec<u8>)>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT encrypted_mnemonic, salt, nonce FROM wallets WHERE label = ?1")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let result = stmt
            .query_row(rusqlite::params![label], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(result)
    }

    #[allow(clippy::type_complexity)]
    pub fn get_latest_wallet(
        &self,
    ) -> Result<Option<(String, Vec<u8>, Vec<u8>, Vec<u8>)>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT label, encrypted_mnemonic, salt, nonce FROM wallets ORDER BY created_at DESC LIMIT 1",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let result = stmt
            .query_row([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(result)
    }

    pub fn list_wallets(&self) -> Result<Vec<(String, String)>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT label, created_at FROM wallets ORDER BY created_at DESC")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<(String, String)>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(rows)
    }

    pub fn delete_wallet(&self, label: &str) -> Result<bool, DomainError> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM wallets WHERE label = ?1",
                rusqlite::params![label],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to delete wallet: {}", e)))?;
        Ok(rows > 0)
    }

    // ── Address book CRUD ──

    pub fn save_address(&self, label: &str, chain: &str, address: &str) -> Result<(), DomainError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO address_book (label, chain, address, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![label, chain, address, chrono::Utc::now().to_rfc3339()],
        )
        .map_err(|e| DomainError::StorageError(format!("Failed to save address: {}", e)))?;
        Ok(())
    }

    pub fn get_address(&self, label: &str, chain: &str) -> Result<Option<String>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT address FROM address_book WHERE label = ?1 AND chain = ?2")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let result = stmt
            .query_row(rusqlite::params![label, chain], |row| row.get(0))
            .optional()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(result)
    }

    pub fn get_addresses(&self, label: &str) -> Result<Vec<(String, String)>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT chain, address FROM address_book WHERE label = ?1 ORDER BY chain")
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params![label], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<(String, String)>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(rows)
    }

    pub fn list_address_labels(&self) -> Result<Vec<(String, usize, String)>, DomainError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT label, COUNT(*) as cnt, MAX(created_at) FROM address_book GROUP BY label ORDER BY MAX(created_at) DESC",
            )
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get::<_, usize>(1)?, row.get(2)?))
            })
            .map_err(|e| DomainError::StorageError(e.to_string()))?
            .collect::<Result<Vec<(String, usize, String)>, _>>()
            .map_err(|e| DomainError::StorageError(e.to_string()))?;
        Ok(rows)
    }

    pub fn delete_address(&self, label: &str, chain: &str) -> Result<bool, DomainError> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM address_book WHERE label = ?1 AND chain = ?2",
                rusqlite::params![label, chain],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to delete address: {}", e)))?;
        Ok(rows > 0)
    }

    pub fn delete_address_label(&self, label: &str) -> Result<bool, DomainError> {
        let conn = self.conn.lock().unwrap();
        let rows = conn
            .execute(
                "DELETE FROM address_book WHERE label = ?1",
                rusqlite::params![label],
            )
            .map_err(|e| DomainError::StorageError(format!("Failed to delete addresses: {}", e)))?;
        Ok(rows > 0)
    }
}

// Needed for rusqlite's optional query
use rusqlite::OptionalExtension;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_test_scan() -> ScanResult {
        ScanResult {
            scan_id: "test-scan-1".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![
                AddressActivity {
                    wallet: WalletAddress {
                        chain: "Ethereum".to_string(),
                        address: "0xABC".to_string(),
                        derivation_path: "m/44'/60'/0'/0/0".to_string(),
                        address_type: None,
                        account_index: 0,
                        address_index: 0,
                    },
                    balance: BalanceResult {
                        chain: "Ethereum".to_string(),
                        address: "0xABC".to_string(),
                        native_balance: "1000000000000000000".to_string(),
                        native_symbol: "ETH".to_string(),
                    },
                    tokens: vec![TokenBalance {
                        chain: "Ethereum".to_string(),
                        address: "0xABC".to_string(),
                        token_name: "USDC".to_string(),
                        token_symbol: "USDC".to_string(),
                        contract_address: "0xA0b8...".to_string(),
                        balance: "1000000".to_string(),
                        decimals: 6,
                    }],
                    nfts: vec![],
                },
                AddressActivity {
                    wallet: WalletAddress {
                        chain: "Bitcoin".to_string(),
                        address: "bc1qtest".to_string(),
                        derivation_path: "m/84'/0'/0'/0/0".to_string(),
                        address_type: Some("native_segwit".to_string()),
                        account_index: 0,
                        address_index: 0,
                    },
                    balance: BalanceResult {
                        chain: "Bitcoin".to_string(),
                        address: "bc1qtest".to_string(),
                        native_balance: "50000".to_string(),
                        native_symbol: "BTC".to_string(),
                    },
                    tokens: vec![],
                    nfts: vec![],
                },
            ],
        }
    }

    #[tokio::test]
    async fn test_initialize_creates_tables() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        // Verify tables exist by querying them
        let conn = storage.conn.lock().unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn test_save_and_get_scan_roundtrip() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let scan = make_test_scan();
        let scan_id = storage.save_scan(&scan).await.unwrap();
        assert_eq!(scan_id, "test-scan-1");

        let retrieved = storage.get_scan("test-scan-1").await.unwrap().unwrap();
        assert_eq!(retrieved.scan_id, "test-scan-1");
        assert_eq!(retrieved.activities.len(), 2);

        // Check Ethereum activity
        let eth = &retrieved.activities[0];
        assert_eq!(eth.wallet.chain, "Ethereum");
        assert_eq!(eth.balance.native_balance, "1000000000000000000");
        assert_eq!(eth.tokens.len(), 1);
        assert_eq!(eth.tokens[0].token_symbol, "USDC");

        // Check Bitcoin activity
        let btc = &retrieved.activities[1];
        assert_eq!(btc.wallet.chain, "Bitcoin");
        assert_eq!(btc.balance.native_balance, "50000");
    }

    #[tokio::test]
    async fn test_get_nonexistent_scan_returns_none() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let result = storage.get_scan("nonexistent").await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_list_scans_returns_summaries() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let scan = make_test_scan();
        storage.save_scan(&scan).await.unwrap();

        let summaries = storage.list_scans().await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].scan_id, "test-scan-1");
        assert_eq!(summaries[0].total_addresses, 2);
        assert!(summaries[0]
            .chains_scanned
            .contains(&"Ethereum".to_string()));
        assert!(summaries[0].chains_scanned.contains(&"Bitcoin".to_string()));
    }

    #[tokio::test]
    async fn test_multiple_scans_stored_independently() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let mut scan1 = make_test_scan();
        scan1.scan_id = "scan-1".to_string();
        storage.save_scan(&scan1).await.unwrap();

        let mut scan2 = make_test_scan();
        scan2.scan_id = "scan-2".to_string();
        scan2.activities = vec![scan2.activities[0].clone()]; // Only 1 activity
        storage.save_scan(&scan2).await.unwrap();

        let summaries = storage.list_scans().await.unwrap();
        assert_eq!(summaries.len(), 2);

        let s1 = storage.get_scan("scan-1").await.unwrap().unwrap();
        assert_eq!(s1.activities.len(), 2);

        let s2 = storage.get_scan("scan-2").await.unwrap().unwrap();
        assert_eq!(s2.activities.len(), 1);
    }

    #[tokio::test]
    async fn test_wallet_save_and_get() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("main", b"enc-data", b"salt12345678", b"nonce12bytes")
            .unwrap();

        let (enc, salt, nonce) = storage.get_wallet("main").unwrap().unwrap();
        assert_eq!(enc, b"enc-data");
        assert_eq!(salt, b"salt12345678");
        assert_eq!(nonce, b"nonce12bytes");
    }

    #[tokio::test]
    async fn test_wallet_get_nonexistent() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();
        assert!(storage.get_wallet("nope").unwrap().is_none());
    }

    #[tokio::test]
    async fn test_wallet_list_and_delete() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("w1", b"enc1", b"salt12345678", b"nonce12bytes")
            .unwrap();
        storage
            .save_wallet("w2", b"enc2", b"salt12345678", b"nonce12bytes")
            .unwrap();

        let wallets = storage.list_wallets().unwrap();
        assert_eq!(wallets.len(), 2);

        assert!(storage.delete_wallet("w1").unwrap());
        assert_eq!(storage.list_wallets().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_wallet_latest() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        assert!(storage.get_latest_wallet().unwrap().is_none());

        storage
            .save_wallet("first", b"enc1", b"salt12345678", b"nonce12bytes")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        storage
            .save_wallet("second", b"enc2", b"salt12345678", b"nonce12bytes")
            .unwrap();

        let (label, _, _, _) = storage.get_latest_wallet().unwrap().unwrap();
        assert_eq!(label, "second");
    }

    #[tokio::test]
    async fn test_address_book_save_and_get() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("ledger", "ethereum", "0xABC").unwrap();
        assert_eq!(
            storage.get_address("ledger", "ethereum").unwrap().unwrap(),
            "0xABC"
        );
        assert!(storage.get_address("ledger", "bitcoin").unwrap().is_none());
    }

    #[tokio::test]
    async fn test_address_book_get_all_for_label() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("cold", "bitcoin", "bc1q...").unwrap();
        storage.save_address("cold", "ethereum", "0x123").unwrap();

        let addrs = storage.get_addresses("cold").unwrap();
        assert_eq!(addrs.len(), 2);
        // Sorted by chain
        assert_eq!(addrs[0].0, "bitcoin");
        assert_eq!(addrs[1].0, "ethereum");
    }

    #[tokio::test]
    async fn test_address_book_list_labels() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("ledger", "ethereum", "0xABC").unwrap();
        storage
            .save_address("ledger", "bitcoin", "bc1q...")
            .unwrap();
        storage
            .save_address("exchange", "ethereum", "0xDEF")
            .unwrap();

        let labels = storage.list_address_labels().unwrap();
        assert_eq!(labels.len(), 2);
        // Check counts
        let ledger = labels.iter().find(|(l, _, _)| l == "ledger").unwrap();
        assert_eq!(ledger.1, 2);
        let exchange = labels.iter().find(|(l, _, _)| l == "exchange").unwrap();
        assert_eq!(exchange.1, 1);
    }

    #[tokio::test]
    async fn test_address_book_delete_single() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("cold", "ethereum", "0x123").unwrap();
        storage.save_address("cold", "bitcoin", "bc1q...").unwrap();

        assert!(storage.delete_address("cold", "ethereum").unwrap());
        assert!(!storage.delete_address("cold", "ethereum").unwrap()); // already gone

        let addrs = storage.get_addresses("cold").unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].0, "bitcoin");
    }

    #[tokio::test]
    async fn test_address_book_delete_all_for_label() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("cold", "ethereum", "0x123").unwrap();
        storage.save_address("cold", "bitcoin", "bc1q...").unwrap();

        assert!(storage.delete_address_label("cold").unwrap());
        assert!(storage.get_addresses("cold").unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_address_book_upsert() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage.save_address("cold", "ethereum", "0xOLD").unwrap();
        storage.save_address("cold", "ethereum", "0xNEW").unwrap();

        assert_eq!(
            storage.get_address("cold", "ethereum").unwrap().unwrap(),
            "0xNEW"
        );
        assert_eq!(storage.get_addresses("cold").unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_wallet_id_roundtrip() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        // Save a wallet first (FK target)
        storage
            .save_wallet("test-wallet", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();

        let mut scan = make_test_scan();
        scan.wallet_id = Some("test-wallet".to_string());
        storage.save_scan(&scan).await.unwrap();

        // Verify wallet_id comes back from get_scan
        let retrieved = storage.get_scan("test-scan-1").await.unwrap().unwrap();
        assert_eq!(retrieved.wallet_id, Some("test-wallet".to_string()));

        // Verify wallet_id comes back from list_scans
        let summaries = storage.list_scans().await.unwrap();
        assert_eq!(summaries[0].wallet_id, Some("test-wallet".to_string()));
    }

    #[tokio::test]
    async fn test_wallet_id_none_roundtrip() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let scan = make_test_scan();
        storage.save_scan(&scan).await.unwrap();

        let retrieved = storage.get_scan("test-scan-1").await.unwrap().unwrap();
        assert_eq!(retrieved.wallet_id, None);

        let summaries = storage.list_scans().await.unwrap();
        assert_eq!(summaries[0].wallet_id, None);
    }

    #[tokio::test]
    async fn test_get_incomplete_scan_for_wallet() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("my-wallet", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();

        // No incomplete scans yet
        assert!(storage
            .get_incomplete_scan_for_wallet(Some("my-wallet"))
            .await
            .unwrap()
            .is_none());

        // Create an in_progress scan for this wallet
        let ts = Utc::now();
        storage
            .create_scan("scan-incomplete", &ts, Some("my-wallet"))
            .await
            .unwrap();

        // Should find it
        let found = storage
            .get_incomplete_scan_for_wallet(Some("my-wallet"))
            .await
            .unwrap();
        assert_eq!(found, Some("scan-incomplete".to_string()));

        // Different wallet should not find it
        assert!(storage
            .get_incomplete_scan_for_wallet(Some("other-wallet"))
            .await
            .unwrap()
            .is_none());

        // NULL wallet_id should not find it
        assert!(storage
            .get_incomplete_scan_for_wallet(None)
            .await
            .unwrap()
            .is_none());

        // Mark it complete — should no longer be found
        storage.mark_scan_complete("scan-incomplete").await.unwrap();
        assert!(storage
            .get_incomplete_scan_for_wallet(Some("my-wallet"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_get_incomplete_scan_for_null_wallet() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let ts = Utc::now();
        storage.create_scan("scan-anon", &ts, None).await.unwrap();

        // Should find anonymous incomplete scan
        let found = storage.get_incomplete_scan_for_wallet(None).await.unwrap();
        assert_eq!(found, Some("scan-anon".to_string()));

        // Named wallet should not find it
        assert!(storage
            .get_incomplete_scan_for_wallet(Some("my-wallet"))
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_wallet_export_by_label() {
        use crate::crypto::vault;

        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let password = "export-test-pass";
        let encrypted = vault::encrypt_mnemonic(mnemonic, password);
        storage
            .save_wallet(
                "export-me",
                &encrypted.ciphertext,
                &encrypted.salt,
                &encrypted.nonce,
            )
            .unwrap();

        let (enc, salt, nonce) = storage.get_wallet("export-me").unwrap().unwrap();
        let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, password).unwrap();
        assert_eq!(&*decrypted, mnemonic);
    }

    #[tokio::test]
    async fn test_wallet_export_latest() {
        use crate::crypto::vault;

        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let mnemonic1 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic2 = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
        let password = "test-pass";

        let enc1 = vault::encrypt_mnemonic(mnemonic1, password);
        storage
            .save_wallet("first", &enc1.ciphertext, &enc1.salt, &enc1.nonce)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));

        let enc2 = vault::encrypt_mnemonic(mnemonic2, password);
        storage
            .save_wallet("second", &enc2.ciphertext, &enc2.salt, &enc2.nonce)
            .unwrap();

        let (label, enc, salt, nonce) = storage.get_latest_wallet().unwrap().unwrap();
        assert_eq!(label, "second");
        let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, password).unwrap();
        assert_eq!(&*decrypted, mnemonic2);
    }

    #[tokio::test]
    async fn test_wallet_export_wrong_password_fails() {
        use crate::crypto::vault;

        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let encrypted = vault::encrypt_mnemonic(mnemonic, "correct-password");
        storage
            .save_wallet(
                "locked",
                &encrypted.ciphertext,
                &encrypted.salt,
                &encrypted.nonce,
            )
            .unwrap();

        let (enc, salt, nonce) = storage.get_wallet("locked").unwrap().unwrap();
        let result = vault::decrypt_mnemonic(&enc, &salt, &nonce, "wrong-password");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_wallet_export_nonexistent_label() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        assert!(storage.get_wallet("does-not-exist").unwrap().is_none());
    }

    #[tokio::test]
    async fn test_save_chain_result_with_wallet_id() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("my-wallet", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();

        let ts = Utc::now();
        storage
            .create_scan("chain-test", &ts, Some("my-wallet"))
            .await
            .unwrap();

        let activities = vec![AddressActivity {
            wallet: WalletAddress {
                chain: "Ethereum".to_string(),
                address: "0xABC".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
                address_type: None,
                account_index: 0,
                address_index: 0,
            },
            balance: BalanceResult {
                chain: "Ethereum".to_string(),
                address: "0xABC".to_string(),
                native_balance: "100".to_string(),
                native_symbol: "ETH".to_string(),
            },
            tokens: vec![],
            nfts: vec![],
        }];

        storage
            .save_chain_result("chain-test", "ethereum", &activities, Some("my-wallet"))
            .await
            .unwrap();

        let retrieved = storage.get_scan("chain-test").await.unwrap().unwrap();
        assert_eq!(retrieved.wallet_id, Some("my-wallet".to_string()));
        assert_eq!(retrieved.activities.len(), 1);
    }

    #[tokio::test]
    async fn test_get_latest_scan_id_for_wallet() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("wallet-a", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();
        storage
            .save_wallet("wallet-b", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();

        // No scans yet
        assert!(storage
            .get_latest_scan_id_for_wallet("wallet-a")
            .await
            .unwrap()
            .is_none());

        // Create two scans for wallet-a (older then newer)
        let ts1 = Utc::now() - chrono::Duration::seconds(10);
        storage
            .create_scan("scan-old", &ts1, Some("wallet-a"))
            .await
            .unwrap();
        let ts2 = Utc::now();
        storage
            .create_scan("scan-new", &ts2, Some("wallet-a"))
            .await
            .unwrap();

        // Create a scan for wallet-b
        storage
            .create_scan("scan-b", &ts2, Some("wallet-b"))
            .await
            .unwrap();

        // Should return the newest scan for wallet-a
        let result = storage
            .get_latest_scan_id_for_wallet("wallet-a")
            .await
            .unwrap();
        assert_eq!(result, Some("scan-new".to_string()));

        // Should return scan for wallet-b
        let result = storage
            .get_latest_scan_id_for_wallet("wallet-b")
            .await
            .unwrap();
        assert_eq!(result, Some("scan-b".to_string()));

        // Non-existent wallet returns None
        assert!(storage
            .get_latest_scan_id_for_wallet("no-such-wallet")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_get_latest_scan_id_for_wallet_ignores_other_wallets() {
        let storage = SqliteStorage::in_memory().unwrap();
        storage.initialize().await.unwrap();

        storage
            .save_wallet("wallet-x", b"enc", b"salt12345678", b"nonce12bytes")
            .unwrap();

        // Create a scan with no wallet_id
        let ts = Utc::now();
        storage.create_scan("scan-none", &ts, None).await.unwrap();

        // Should not be returned when querying for a specific wallet
        assert!(storage
            .get_latest_scan_id_for_wallet("wallet-x")
            .await
            .unwrap()
            .is_none());
    }
}

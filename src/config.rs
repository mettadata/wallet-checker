use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::domain::error::DomainError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub chains: HashMap<String, ChainConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_db_path")]
    pub database_path: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            database_path: default_db_path(),
        }
    }
}

fn default_db_path() -> String {
    "wallet_checker.db".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default = "default_gap_limit")]
    pub gap_limit: u32,
    #[serde(default = "default_max_accounts")]
    pub max_accounts: u32,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            gap_limit: default_gap_limit(),
            max_accounts: default_max_accounts(),
        }
    }
}

fn default_gap_limit() -> u32 {
    20
}
fn default_max_accounts() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_second: u32,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            api_url: None,
            api_key: None,
            rate_limit_per_second: default_rate_limit(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_rate_limit() -> u32 {
    5
}

impl AppConfig {
    /// Load config from a TOML file. Returns default config if file doesn't exist.
    pub fn load(path: &Path) -> Result<Self, DomainError> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let content = std::fs::read_to_string(path)
            .map_err(|e| DomainError::ConfigError(format!("Failed to read config: {}", e)))?;

        toml::from_str(&content)
            .map_err(|e| DomainError::ConfigError(format!("Failed to parse config: {}", e)))
    }

    /// Get config for a specific chain, falling back to defaults.
    pub fn chain_config(&self, chain_id: &str) -> ChainConfig {
        self.chains
            .get(chain_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn is_chain_enabled(&self, chain_id: &str) -> bool {
        self.chains
            .get(chain_id)
            .map(|c| c.enabled)
            .unwrap_or(true) // enabled by default
    }

    pub fn db_path(&self) -> PathBuf {
        PathBuf::from(&self.general.database_path)
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            scan: ScanConfig::default(),
            chains: HashMap::new(),
        }
    }
}

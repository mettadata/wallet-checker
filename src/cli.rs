use clap::{Parser, Subcommand};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "wallet-checker")]
#[command(
    about = "Derive and check wallet balances across all major blockchains from a BIP-39 mnemonic"
)]
#[command(version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("GIT_HASH"), ")"))]
pub struct Cli {
    /// Path to config file
    #[arg(short, long, default_value = "config.toml")]
    pub config: PathBuf,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan all chains for wallet balances using a mnemonic
    Scan {
        /// Only scan specific chains (comma-separated, e.g. "ethereum,bitcoin")
        #[arg(long)]
        chains: Option<String>,

        /// Skip specific chains (comma-separated, e.g. "ton,monero")
        #[arg(long)]
        skip_chains: Option<String>,

        /// Override gap limit for this scan
        #[arg(long)]
        gap_limit: Option<u32>,

        /// Override max accounts for this scan
        #[arg(long)]
        max_accounts: Option<u32>,

        /// Output results as JSON instead of a table
        #[arg(long)]
        json: bool,

        /// Read mnemonic from stdin instead of interactive prompt
        #[arg(long)]
        stdin: bool,

        /// Resume an incomplete scan (optionally specify scan ID; defaults to latest)
        #[arg(long, num_args = 0..=1, default_missing_value = "")]
        resume: Option<String>,

        /// Start a fresh scan even if an incomplete scan exists
        #[arg(long)]
        no_resume: bool,

        /// Use a specific saved wallet by label
        #[arg(long)]
        wallet: Option<String>,
    },

    /// List previous scan results
    History,

    /// Show details of a specific scan
    Show {
        /// Scan ID to display
        scan_id: String,

        /// Output results as JSON instead of a table
        #[arg(long)]
        json: bool,
    },

    /// Display detailed results for addresses with findings
    Results {
        /// Scan ID to display (defaults to latest scan)
        scan_id: Option<String>,

        /// Show latest results for a specific saved wallet by label
        #[arg(long)]
        wallet: Option<String>,

        /// Only show specific chains (comma-separated, e.g. "xrp,ethereum")
        #[arg(long)]
        chains: Option<String>,

        /// Output results as JSON instead of formatted text
        #[arg(long)]
        json: bool,
    },

    /// Generate a new HD wallet, encrypt and save it
    Generate {
        /// Label for the generated wallet (default: "default")
        #[arg(default_value = "default")]
        label: String,

        /// Overwrite if a wallet with this label already exists
        #[arg(long)]
        force: bool,
    },

    /// Sweep funds from a source wallet to a destination
    Sweep {
        /// Only sweep specific chains (comma-separated, e.g. "ethereum,bitcoin")
        #[arg(long)]
        chains: Option<String>,

        /// Skip specific chains (comma-separated, e.g. "ton,monero")
        #[arg(long)]
        skip_chains: Option<String>,

        /// Read source mnemonic from stdin
        #[arg(long)]
        stdin: bool,

        /// Show plan without broadcasting transactions
        #[arg(long)]
        dry_run: bool,

        /// Label of source wallet to sweep FROM (saved encrypted wallet)
        #[arg(long)]
        from: Option<String>,

        /// Label of destination to sweep TO (address book or saved wallet)
        #[arg(long)]
        to: Option<String>,

        /// Use a previous scan result instead of scanning fresh
        #[arg(long)]
        scan_id: Option<String>,
    },

    /// Derive and display all addresses for a wallet
    Addresses {
        /// Saved wallet label to derive addresses from
        #[arg(long)]
        wallet: Option<String>,

        /// Only show specific chains (comma-separated, e.g. "ethereum,solana")
        #[arg(long)]
        chains: Option<String>,

        /// Output as JSON instead of a table
        #[arg(long)]
        json: bool,

        /// Read mnemonic from stdin instead of using a saved wallet
        #[arg(long)]
        stdin: bool,
    },

    /// Manage saved encrypted wallets
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
}

#[derive(Subcommand)]
pub enum WalletAction {
    /// Save an encrypted wallet with a label
    Add {
        /// Label for the wallet (e.g. "main", "cold")
        label: String,

        /// Read mnemonic from stdin instead of interactive prompt
        #[arg(long)]
        stdin: bool,
    },

    /// List saved wallets
    List,

    /// Remove a saved wallet
    Remove {
        /// Label of the wallet to remove
        label: String,
    },

    /// Export (reveal) the mnemonic for a saved wallet
    Export {
        /// Label of the wallet to export (defaults to latest)
        label: Option<String>,
    },

    /// Manage per-chain destination addresses
    Address {
        #[command(subcommand)]
        action: AddressAction,
    },
}

#[derive(Subcommand)]
pub enum AddressAction {
    /// Save a wallet address for a specific chain
    Add {
        /// Label for this address set (e.g. "ledger", "exchange")
        label: String,

        /// Chain name (e.g. "ethereum", "bitcoin")
        #[arg(long)]
        chain: String,

        /// Wallet address
        #[arg(long)]
        address: String,
    },

    /// List saved addresses
    List {
        /// Show addresses for a specific label only
        label: Option<String>,
    },

    /// Remove saved addresses
    Remove {
        /// Label to remove
        label: String,

        /// Remove only this chain (otherwise removes all for the label)
        #[arg(long)]
        chain: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_wallet_export_with_label() {
        let cli = Cli::parse_from(["wallet-checker", "wallet", "export", "my-wallet"]);
        match cli.command {
            Commands::Wallet {
                action: WalletAction::Export { label },
            } => {
                assert_eq!(label, Some("my-wallet".to_string()));
            }
            _ => panic!("Expected Wallet Export command"),
        }
    }

    #[test]
    fn test_wallet_export_without_label() {
        let cli = Cli::parse_from(["wallet-checker", "wallet", "export"]);
        match cli.command {
            Commands::Wallet {
                action: WalletAction::Export { label },
            } => {
                assert_eq!(label, None);
            }
            _ => panic!("Expected Wallet Export command"),
        }
    }

    #[test]
    fn test_results_with_wallet_flag() {
        let cli = Cli::parse_from(["wallet-checker", "results", "--wallet", "my-wallet"]);
        match cli.command {
            Commands::Results {
                scan_id,
                wallet,
                chains,
                json,
            } => {
                assert_eq!(scan_id, None);
                assert_eq!(wallet, Some("my-wallet".to_string()));
                assert_eq!(chains, None);
                assert!(!json);
            }
            _ => panic!("Expected Results command"),
        }
    }

    #[test]
    fn test_results_without_wallet_flag() {
        let cli = Cli::parse_from(["wallet-checker", "results"]);
        match cli.command {
            Commands::Results {
                scan_id,
                wallet,
                chains,
                json,
            } => {
                assert_eq!(scan_id, None);
                assert_eq!(wallet, None);
                assert_eq!(chains, None);
                assert!(!json);
            }
            _ => panic!("Expected Results command"),
        }
    }

    #[test]
    fn test_results_wallet_with_scan_id() {
        let cli = Cli::parse_from([
            "wallet-checker",
            "results",
            "some-scan-id",
            "--wallet",
            "cold",
        ]);
        match cli.command {
            Commands::Results {
                scan_id,
                wallet,
                chains,
                json,
            } => {
                assert_eq!(scan_id, Some("some-scan-id".to_string()));
                assert_eq!(wallet, Some("cold".to_string()));
                assert_eq!(chains, None);
                assert!(!json);
            }
            _ => panic!("Expected Results command"),
        }
    }
}

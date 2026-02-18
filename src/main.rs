pub mod adapters;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod domain;
pub mod output;

use clap::{CommandFactory, Parser};

use adapters::chains::algorand::AlgorandDeriver;
use adapters::chains::aptos::AptosDeriver;
use adapters::chains::bch::BchDeriver;
use adapters::chains::bitcoin::BtcDeriver;
use adapters::chains::bittensor::BittensorDeriver;
use adapters::chains::cardano::CardanoDeriver;
use adapters::chains::cosmos::CosmosDeriver;
use adapters::chains::dogecoin::DogeDeriver;
use adapters::chains::evm::EvmDeriver;
use adapters::chains::hedera::HederaDeriver;
use adapters::chains::kaspa::KaspaDeriver;
use adapters::chains::litecoin::LtcDeriver;
use adapters::chains::monero::MoneroDeriver;
use adapters::chains::near::NearDeriver;
use adapters::chains::polkadot::PolkadotDeriver;
use adapters::chains::solana::{SolanaDeriver, SolanaPathType};
use adapters::chains::stellar::StellarDeriver;
use adapters::chains::sui::SuiDeriver;
use adapters::chains::ton::TonDeriver;
use adapters::chains::tron::TronDeriver;
use adapters::chains::xrp::XrpDeriver;
use adapters::chains::zcash::ZcashDeriver;
use adapters::providers::algorand_api::AlgorandApiProvider;
use adapters::providers::aptos_rpc::AptosRpcProvider;
use adapters::providers::bch_api::BchApiProvider;
use adapters::providers::bittensor_rpc::BittensorRpcProvider;
use adapters::providers::blockstream::BlockstreamProvider;
use adapters::providers::cardano_api::CardanoApiProvider;
use adapters::providers::coingecko;
use adapters::providers::cosmos_rest::CosmosRestProvider;
use adapters::providers::dogecoin_api::DogecoinApiProvider;
use adapters::providers::etherscan::EtherscanProvider;
use adapters::providers::evm_rpc::EvmRpcProvider;
use adapters::providers::hedera_api::HederaApiProvider;
use adapters::providers::kaspa_api::KaspaApiProvider;
use adapters::providers::litecoin_api::LitecoinApiProvider;
use adapters::providers::monero_api::MoneroApiProvider;
use adapters::providers::near_rpc::NearRpcProvider;
use adapters::providers::polkadot_rpc::PolkadotRpcProvider;
use adapters::providers::solana_rpc::SolanaRpcProvider;
use adapters::providers::stellar_api::StellarApiProvider;
use adapters::providers::sui_rpc::SuiRpcProvider;
use adapters::providers::ton_api::TonApiProvider;
use adapters::providers::tron_api::TronApiProvider;
use adapters::providers::xrp_rpc::XrpRpcProvider;
use adapters::providers::zcash_api::ZcashApiProvider;
use adapters::storage::sqlite::SqliteStorage;
use adapters::tx_builders::aptos::AptosSweepProvider;
use adapters::tx_builders::bch::BchSweepProvider;
use adapters::tx_builders::bitcoin::{BitcoinSweepProvider, UtxoAddressType};
use adapters::tx_builders::cardano::CardanoSweepProvider;
use adapters::tx_builders::cosmos::CosmosSweepProvider;
use adapters::tx_builders::dogecoin::DogecoinSweepProvider;
use adapters::tx_builders::evm::EvmSweepProvider;
use adapters::tx_builders::kaspa::KaspaSweepProvider;
use adapters::tx_builders::near::NearSweepProvider;
use adapters::tx_builders::polkadot::PolkadotSweepProvider;
use adapters::tx_builders::solana::SolanaSweepProvider;
use adapters::tx_builders::sui::SuiSweepProvider;
use adapters::tx_builders::ton::TonSweepProvider;
use adapters::tx_builders::tron::TronSweepProvider;
use adapters::tx_builders::xrp::XrpSweepProvider;
use cli::{AddressAction, Cli, Commands, WalletAction};
use config::AppConfig;
use crypto::mnemonic::{mnemonic_to_entropy, mnemonic_to_seed};
use crypto::vault;
use domain::ports::{ChainHandle, NftFetcher, Storage, TokenFetcher};
use domain::scanner::{self, ScanConfig};
use output::table::{render_detailed_results, render_scan_table};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("wallet_checker=info".parse()?),
        )
        .init();

    let cli = Cli::parse();
    let app_config = AppConfig::load(&cli.config).unwrap_or_default();

    match cli.command {
        Commands::Scan {
            chains: chain_filter,
            skip_chains,
            gap_limit,
            max_accounts,
            json,
            stdin,
            resume,
            no_resume,
            wallet,
        } => {
            run_scan(
                &app_config,
                chain_filter,
                skip_chains,
                gap_limit,
                max_accounts,
                json,
                stdin,
                resume,
                no_resume,
                wallet,
            )
            .await?;
        }
        Commands::History => {
            run_history(&app_config).await?;
        }
        Commands::Show { scan_id, json } => {
            run_show(&app_config, &scan_id, json).await?;
        }
        Commands::Results {
            scan_id,
            wallet,
            chains,
            json,
        } => {
            run_results(
                &app_config,
                scan_id.as_deref(),
                wallet.as_deref(),
                chains.as_deref(),
                json,
            )
            .await?;
        }
        Commands::Generate { label, force } => {
            run_generate(&app_config, &label, force).await?;
        }
        Commands::Wallet { action } => {
            run_wallet(&app_config, action).await?;
        }
        Commands::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "wallet-checker",
                &mut std::io::stdout(),
            );
        }
        Commands::Addresses {
            wallet,
            chains,
            json,
            stdin,
        } => {
            run_addresses(&app_config, wallet, chains, json, stdin).await?;
        }
        Commands::Sweep {
            chains,
            skip_chains,
            stdin,
            dry_run,
            from,
            to,
            scan_id,
        } => {
            run_sweep(
                &app_config,
                chains,
                skip_chains,
                stdin,
                dry_run,
                from,
                to,
                scan_id,
            )
            .await?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_scan(
    config: &AppConfig,
    chain_filter: Option<String>,
    skip_chains: Option<String>,
    gap_limit_override: Option<u32>,
    max_accounts_override: Option<u32>,
    json_output: bool,
    stdin_mode: bool,
    resume_scan_id: Option<String>,
    no_resume: bool,
    wallet_label: Option<String>,
) -> anyhow::Result<()> {
    // Resolve mnemonic: --stdin > --wallet <label> > latest saved wallet > interactive prompt
    // Track which wallet label this scan is associated with
    let (mnemonic_str, effective_wallet_id): (String, Option<String>) = if stdin_mode {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        (line.trim().to_string(), None)
    } else if let Some(label) = &wallet_label {
        // Explicit --wallet <label>
        let storage = SqliteStorage::new(&config.db_path())?;
        storage.initialize().await?;
        let (enc, salt, nonce) = storage
            .get_wallet(label)?
            .ok_or_else(|| anyhow::anyhow!("No saved wallet with label '{}'", label))?;
        let password = rpassword::prompt_password(format!("Password for wallet '{}': ", label))?;
        let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        ((*decrypted).to_string(), Some(label.clone()))
    } else {
        // Try latest saved wallet, fall back to interactive prompt
        let storage = SqliteStorage::new(&config.db_path())?;
        storage.initialize().await?;
        if let Some((label, enc, salt, nonce)) = storage.get_latest_wallet()? {
            eprintln!("Using saved wallet '{}'", label);
            let password =
                rpassword::prompt_password(format!("Password for wallet '{}': ", label))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            ((*decrypted).to_string(), Some(label))
        } else {
            (
                rpassword::prompt_password("Enter your BIP-39 mnemonic (hidden): ")?,
                None,
            )
        }
    };
    let seed = mnemonic_to_seed(&mnemonic_str)?;
    let entropy = mnemonic_to_entropy(&mnemonic_str)?;

    let scan_config = ScanConfig {
        gap_limit: gap_limit_override.unwrap_or(config.scan.gap_limit),
        max_accounts: max_accounts_override.unwrap_or(config.scan.max_accounts),
    };

    // Initialize storage upfront for incremental saves
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    // Build chain handles based on config
    let mut chains = build_chain_handles(config, chain_filter.as_deref(), skip_chains.as_deref());

    if chains.is_empty() {
        println!("No chains enabled. Check your config.toml.");
        return Ok(());
    }

    // Determine scan_id: resume existing or create new
    // Priority: --resume <id> > --resume (bare) > auto-resume incomplete > new scan
    let resume_scan_id = if let Some(ref id) = resume_scan_id {
        if id.is_empty() {
            // Bare --resume with no value: resolve to latest scan
            match storage.get_latest_scan_id().await? {
                Some(latest) => Some(latest),
                None => anyhow::bail!("No previous scans found. Cannot resume."),
            }
        } else {
            Some(id.clone())
        }
    } else if !no_resume {
        // Auto-resume: check for an incomplete scan matching this wallet
        storage
            .get_incomplete_scan_for_wallet(effective_wallet_id.as_deref())
            .await?
            .map(|id| {
                eprintln!("Auto-resuming incomplete scan {}...", id);
                id
            })
    } else {
        None
    };

    let scan_id = if let Some(ref resume_id) = resume_scan_id {
        if !storage.scan_exists(resume_id).await? {
            anyhow::bail!("Scan '{}' not found. Cannot resume.", resume_id);
        }
        let completed_chains = storage.get_completed_chains(resume_id).await?;
        let total_before = chains.len();
        chains.retain(|ch| {
            let key_data = if ch.deriver.uses_entropy() {
                entropy.as_slice()
            } else {
                seed.as_ref()
            };
            let key = scanner::progress_key_for_chain(ch, key_data);
            !completed_chains.contains(&key)
        });
        let skipped = total_before - chains.len();
        eprintln!(
            "Resuming scan {}: {}/{} chains already completed, {} remaining\n",
            resume_id,
            skipped,
            total_before,
            chains.len()
        );
        if chains.is_empty() {
            storage.mark_scan_complete(resume_id).await?;
            println!("All chains already scanned. Scan marked as completed.");
            return Ok(());
        }
        resume_id.clone()
    } else {
        let new_id = uuid::Uuid::new_v4().to_string();
        let timestamp = chrono::Utc::now();
        storage
            .create_scan(&new_id, &timestamp, effective_wallet_id.as_deref())
            .await?;
        new_id
    };

    println!(
        "Scanning {} chain(s) with gap_limit={}, max_accounts={}...\n",
        chains.len(),
        scan_config.gap_limit,
        scan_config.max_accounts,
    );

    // Use a shared reference to storage for the callback
    let scan_id_ref = scan_id.clone();
    let wallet_id_ref = effective_wallet_id.clone();
    let storage_ref = &storage;

    let mut result = scanner::scan_all_chains(
        &chains,
        seed.as_ref(),
        &entropy,
        &scan_config,
        |chain_name, activities| {
            if let Err(e) = storage_ref.save_chain_result_sync(
                &scan_id_ref,
                chain_name,
                activities,
                wallet_id_ref.as_deref(),
            ) {
                eprintln!("Warning: failed to save results for {}: {}", chain_name, e);
            }
        },
    )
    .await;

    result.wallet_id = effective_wallet_id;

    // Mark scan as completed
    storage.mark_scan_complete(&scan_id).await?;

    // Fetch USD prices for display
    let prices = fetch_prices_for_result(&result).await;

    // Display results
    if json_output {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("{}", render_scan_table(&result, prices.as_ref()));
    }

    println!(
        "\nScan saved with ID: {} ({} active addresses found)",
        scan_id,
        result.activities.len()
    );

    Ok(())
}

async fn run_history(config: &AppConfig) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    let summaries = storage.list_scans().await?;

    if summaries.is_empty() {
        println!("No previous scans found.");
        return Ok(());
    }

    println!("Previous scans:\n");
    for s in &summaries {
        let status_label = if s.status == "in_progress" {
            " [IN PROGRESS]"
        } else {
            ""
        };
        let wallet_label = s
            .wallet_id
            .as_ref()
            .map(|w| format!(" | wallet: {}", w))
            .unwrap_or_default();
        println!(
            "  {} | {} | {} addresses | chains: {}{}{}",
            s.scan_id,
            s.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            s.total_addresses,
            s.chains_scanned.join(", "),
            wallet_label,
            status_label,
        );
    }

    Ok(())
}

async fn run_show(config: &AppConfig, scan_id: &str, json_output: bool) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    match storage.get_scan(scan_id).await? {
        Some(result) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let prices = fetch_prices_for_result(&result).await;
                println!("Scan: {}", result.scan_id);
                if let Some(ref wid) = result.wallet_id {
                    println!("Wallet: {}", wid);
                }
                println!(
                    "Time: {}\n",
                    result.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
                );
                println!("{}", render_scan_table(&result, prices.as_ref()));
            }
        }
        None => {
            println!("Scan '{}' not found.", scan_id);
        }
    }

    Ok(())
}

async fn run_results(
    config: &AppConfig,
    scan_id: Option<&str>,
    wallet_label: Option<&str>,
    chain_filter: Option<&str>,
    json_output: bool,
) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    let target_id = if let Some(id) = scan_id {
        id.to_string()
    } else if let Some(label) = wallet_label {
        // Verify the wallet exists
        if storage.get_wallet(label)?.is_none() {
            anyhow::bail!("No saved wallet with label '{}'", label);
        }
        match storage.get_latest_scan_id_for_wallet(label).await? {
            Some(id) => id,
            None => {
                println!("No scans found for wallet '{}'. Run 'wallet-checker scan --wallet {}' first.", label, label);
                return Ok(());
            }
        }
    } else {
        match storage.get_latest_scan_id().await? {
            Some(id) => id,
            None => {
                println!("No scans found. Run 'wallet-checker scan' first.");
                return Ok(());
            }
        }
    };

    match storage.get_scan(&target_id).await? {
        Some(mut result) => {
            // Filter by chain if requested
            if let Some(filter) = chain_filter {
                let chains: Vec<String> =
                    filter.split(',').map(|s| s.trim().to_lowercase()).collect();
                result.activities.retain(|a| {
                    chains
                        .iter()
                        .any(|c| a.wallet.chain.to_lowercase().contains(c))
                });
            }

            if json_output {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                let prices = fetch_prices_for_result(&result).await;
                println!("{}", render_detailed_results(&result, prices.as_ref()));
            }
        }
        None => {
            println!("Scan '{}' not found.", target_id);
        }
    }

    Ok(())
}

async fn run_addresses(
    config: &AppConfig,
    wallet_label: Option<String>,
    chain_filter: Option<String>,
    json_output: bool,
    stdin_mode: bool,
) -> anyhow::Result<()> {
    let mnemonic_str = if stdin_mode {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line.trim().to_string()
    } else {
        let storage = SqliteStorage::new(&config.db_path())?;
        storage.initialize().await?;

        if let Some(label) = &wallet_label {
            let (enc, salt, nonce) = storage
                .get_wallet(label)?
                .ok_or_else(|| anyhow::anyhow!("No saved wallet with label '{}'", label))?;
            let password =
                rpassword::prompt_password(format!("Password for wallet '{}': ", label))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            (*decrypted).to_string()
        } else if let Some((label, enc, salt, nonce)) = storage.get_latest_wallet()? {
            eprintln!("Using saved wallet '{}'", label);
            let password =
                rpassword::prompt_password(format!("Password for wallet '{}': ", label))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            (*decrypted).to_string()
        } else {
            rpassword::prompt_password("Enter your BIP-39 mnemonic (hidden): ")?
        }
    };

    let seed = mnemonic_to_seed(&mnemonic_str)?;
    let entropy = mnemonic_to_entropy(&mnemonic_str)?;
    let chains = build_chain_handles(config, chain_filter.as_deref(), None);

    if chains.is_empty() {
        println!("No chains enabled. Check your config.toml.");
        return Ok(());
    }

    if json_output {
        let mut entries = Vec::new();
        for chain in &chains {
            let key_data = if chain.deriver.uses_entropy() {
                entropy.as_slice()
            } else {
                seed.as_ref()
            };
            match chain.deriver.derive_address(key_data, 0, 0) {
                Ok(wallet) => entries.push(wallet),
                Err(e) => {
                    eprintln!("  error deriving {}: {}", chain.deriver.chain_name(), e);
                }
            }
        }
        println!("{}", serde_json::to_string_pretty(&entries)?);
    } else {
        println!(
            "\n{:<20} {:<50} Path",
            "Chain", "Address"
        );
        println!("{}", "-".repeat(100));
        for chain in &chains {
            let key_data = if chain.deriver.uses_entropy() {
                entropy.as_slice()
            } else {
                seed.as_ref()
            };
            match chain.deriver.derive_address(key_data, 0, 0) {
                Ok(wallet) => {
                    let type_suffix = wallet
                        .address_type
                        .as_ref()
                        .map(|t| format!(" ({})", t))
                        .unwrap_or_default();
                    println!(
                        "{:<20} {:<50} {}",
                        format!("{}{}", chain.deriver.chain_name(), type_suffix),
                        wallet.address,
                        wallet.derivation_path,
                    );
                }
                Err(e) => {
                    eprintln!("{:<20} error: {}", chain.deriver.chain_name(), e);
                }
            }
        }
        println!();
    }

    Ok(())
}

async fn run_generate(config: &AppConfig, label: &str, force: bool) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    // Check if label already exists
    if !force && storage.get_wallet(label)?.is_some() {
        anyhow::bail!(
            "Wallet '{}' already exists. Use --force to overwrite.",
            label
        );
    }

    // Generate new 24-word mnemonic (32 bytes entropy = 24 words)
    let mut entropy = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut entropy);
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| anyhow::anyhow!("Failed to generate mnemonic: {}", e))?;
    let mnemonic_str = mnemonic.to_string();

    // Prompt for encryption password
    let password = rpassword::prompt_password("Set encryption password: ")?;
    let confirm = rpassword::prompt_password("Confirm encryption password: ")?;
    if password != confirm {
        anyhow::bail!("Passwords do not match.");
    }

    // Encrypt and save
    let encrypted = vault::encrypt_mnemonic(&mnemonic_str, &password);
    storage.save_wallet(
        label,
        &encrypted.ciphertext,
        &encrypted.salt,
        &encrypted.nonce,
    )?;

    // Derive and display addresses
    let seed = mnemonic_to_seed(&mnemonic_str)?;
    let entropy = mnemonic_to_entropy(&mnemonic_str)?;
    let chains = build_chain_handles(config, None, None);

    println!("\n=== WRITE DOWN YOUR MNEMONIC — IT WILL NOT BE SHOWN AGAIN ===\n");
    println!("{}\n", mnemonic_str);
    println!("=== END MNEMONIC ===\n");

    println!("Wallet '{}' saved (encrypted).\n", label);
    println!("Derived addresses (account 0, index 0):\n");

    // Deduplicate: for chains with multiple address types (Bitcoin, Litecoin),
    // show all variants
    for chain in &chains {
        let key_data = if chain.deriver.uses_entropy() {
            entropy.as_slice()
        } else {
            seed.as_ref()
        };
        match chain.deriver.derive_address(key_data, 0, 0) {
            Ok(wallet) => {
                let type_suffix = wallet
                    .address_type
                    .as_ref()
                    .map(|t| format!(" ({})", t))
                    .unwrap_or_default();
                println!(
                    "  {:20} {}{}",
                    chain.deriver.chain_name(),
                    wallet.address,
                    type_suffix
                );
            }
            Err(e) => {
                eprintln!("  {:20} error: {}", chain.deriver.chain_name(), e);
            }
        }
    }

    println!();
    Ok(())
}

async fn run_wallet(config: &AppConfig, action: WalletAction) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    match action {
        WalletAction::Add { label, stdin } => {
            let mnemonic = if stdin {
                let mut buf = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                buf.trim().to_string()
            } else {
                rpassword::prompt_password("Enter your BIP-39 mnemonic (hidden): ")?
            };
            // Validate the mnemonic before storing
            mnemonic_to_seed(&mnemonic)?;

            let password = rpassword::prompt_password("Set encryption password: ")?;
            let confirm = rpassword::prompt_password("Confirm encryption password: ")?;
            if password != confirm {
                anyhow::bail!("Passwords do not match.");
            }

            let encrypted = vault::encrypt_mnemonic(&mnemonic, &password);
            storage.save_wallet(
                &label,
                &encrypted.ciphertext,
                &encrypted.salt,
                &encrypted.nonce,
            )?;
            println!("Wallet '{}' saved.", label);
        }
        WalletAction::List => {
            let wallets = storage.list_wallets()?;
            if wallets.is_empty() {
                println!("No saved wallets.");
            } else {
                println!("Saved wallets:\n");
                for (label, created_at) in &wallets {
                    println!("  {} | {}", label, created_at);
                }
            }
        }
        WalletAction::Remove { label } => {
            if storage.delete_wallet(&label)? {
                println!("Wallet '{}' removed.", label);
            } else {
                println!("No wallet found with label '{}'.", label);
            }
        }
        WalletAction::Export { label } => {
            let (wallet_label, enc, salt, nonce) = if let Some(label) = label {
                let (enc, salt, nonce) = storage
                    .get_wallet(&label)?
                    .ok_or_else(|| anyhow::anyhow!("No saved wallet with label '{}'", label))?;
                (label, enc, salt, nonce)
            } else {
                storage
                    .get_latest_wallet()?
                    .ok_or_else(|| anyhow::anyhow!("No saved wallets found."))?
            };
            let password =
                rpassword::prompt_password(format!("Password for wallet '{}': ", wallet_label))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("{}", *decrypted);
        }
        WalletAction::Address { action } => {
            run_address(&storage, action)?;
        }
    }

    Ok(())
}

fn run_address(storage: &SqliteStorage, action: AddressAction) -> anyhow::Result<()> {
    match action {
        AddressAction::Add {
            label,
            chain,
            address,
        } => {
            storage.save_address(&label, &chain.to_lowercase(), &address)?;
            println!(
                "Address saved: {} / {} = {}",
                label,
                chain.to_lowercase(),
                address
            );
        }
        AddressAction::List { label } => {
            if let Some(label) = label {
                let addrs = storage.get_addresses(&label)?;
                if addrs.is_empty() {
                    println!("No addresses saved for '{}'.", label);
                } else {
                    println!("Addresses for '{}':\n", label);
                    for (chain, address) in &addrs {
                        println!("  {:12} {}", chain, address);
                    }
                }
            } else {
                let labels = storage.list_address_labels()?;
                if labels.is_empty() {
                    println!("No saved addresses.");
                } else {
                    println!("Saved address labels:\n");
                    for (label, count, created_at) in &labels {
                        println!("  {:16} {} chain(s)  {}", label, count, created_at);
                    }
                }
            }
        }
        AddressAction::Remove { label, chain } => {
            if let Some(chain) = chain {
                if storage.delete_address(&label, &chain.to_lowercase())? {
                    println!("Address removed: {} / {}", label, chain.to_lowercase());
                } else {
                    println!("No address found for '{}' on '{}'.", label, chain);
                }
            } else if storage.delete_address_label(&label)? {
                println!("All addresses removed for '{}'.", label);
            } else {
                println!("No addresses found for '{}'.", label);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sweep(
    config: &AppConfig,
    chain_filter: Option<String>,
    skip_chains: Option<String>,
    stdin_mode: bool,
    dry_run: bool,
    from_label: Option<String>,
    to_label: Option<String>,
    scan_id: Option<String>,
) -> anyhow::Result<()> {
    let storage = SqliteStorage::new(&config.db_path())?;
    storage.initialize().await?;

    // 1. Resolve source mnemonic (what to sweep FROM)
    let mnemonic_str = if stdin_mode {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line.trim().to_string()
    } else if let Some(label) = &from_label {
        let (enc, salt, nonce) = storage
            .get_wallet(label)?
            .ok_or_else(|| anyhow::anyhow!("No saved wallet with label '{}'", label))?;
        let password =
            rpassword::prompt_password(format!("Password for source wallet '{}': ", label))?;
        let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        (*decrypted).to_string()
    } else {
        // Try latest saved wallet, fall back to interactive
        if let Some((label, enc, salt, nonce)) = storage.get_latest_wallet()? {
            eprintln!("Using saved wallet '{}' as source", label);
            let password =
                rpassword::prompt_password(format!("Password for wallet '{}': ", label))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            (*decrypted).to_string()
        } else {
            rpassword::prompt_password("Enter source BIP-39 mnemonic (hidden): ")?
        }
    };
    let seed = mnemonic_to_seed(&mnemonic_str)?;
    let entropy = mnemonic_to_entropy(&mnemonic_str)?;

    // 2. Resolve destination addresses (where to sweep TO)
    let destination_map = resolve_destination_addresses(
        config,
        &storage,
        to_label.as_deref(),
        chain_filter.as_deref(),
    )
    .await?;

    if destination_map.is_empty() {
        anyhow::bail!(
            "No destination addresses found. Use 'wallet address add' to save addresses or 'wallet add'/'generate' to save a wallet."
        );
    }

    // 3. Get scan results (fresh scan or from existing scan_id)
    let chains = build_chain_handles(config, chain_filter.as_deref(), skip_chains.as_deref());
    if chains.is_empty() {
        println!("No chains enabled. Check your config.toml.");
        return Ok(());
    }

    let scan_result = if let Some(ref sid) = scan_id {
        storage
            .get_scan(sid)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Scan '{}' not found", sid))?
    } else {
        eprintln!("Scanning source wallet for balances...");
        let scan_config = ScanConfig {
            gap_limit: config.scan.gap_limit,
            max_accounts: config.scan.max_accounts,
        };
        scanner::scan_all_chains(
            &chains,
            &*seed,
            &entropy,
            &scan_config,
            |chain, _activities| {
                eprintln!("  [{}] done", chain);
            },
        )
        .await
    };

    // 4. Build sweep plan
    let plan = domain::sweeper::build_sweep_plan(&scan_result, &chains, &destination_map).await?;

    if plan.entries.is_empty() {
        println!("Nothing to sweep.");
        if !plan.skipped_chains.is_empty() {
            println!("\nSkipped:");
            for reason in &plan.skipped_chains {
                println!("  - {}", reason);
            }
        }
        return Ok(());
    }

    // 5. Display sweep plan
    println!(
        "\n{:<12} {:<44} → {:<44} {:>18} {:>14}",
        "Chain", "From", "To", "Amount", "Fee"
    );
    println!("{}", "-".repeat(136));
    for entry in &plan.entries {
        let from_short = if entry.from_address.len() > 42 {
            format!("{}...", &entry.from_address[..40])
        } else {
            entry.from_address.clone()
        };
        let to_short = if entry.to_address.len() > 42 {
            format!("{}...", &entry.to_address[..40])
        } else {
            entry.to_address.clone()
        };
        println!(
            "{:<12} {:<44} → {:<44} {:>18} {:>14}",
            entry.chain, from_short, to_short, entry.send_amount, entry.fee
        );
    }

    if !plan.skipped_chains.is_empty() {
        println!("\nSkipped:");
        for reason in &plan.skipped_chains {
            println!("  - {}", reason);
        }
    }

    if dry_run {
        println!("\n[DRY RUN] No transactions broadcast.");
        return Ok(());
    }

    // 6. Confirm and execute
    eprint!("\nProceed with sweep? [y/N] ");
    let mut confirm = String::new();
    std::io::stdin().read_line(&mut confirm)?;
    if !confirm.trim().eq_ignore_ascii_case("y") {
        println!("Aborted.");
        return Ok(());
    }

    eprintln!("Executing sweep...");
    let result = domain::sweeper::execute_sweep(&plan, &chains, &*seed).await?;

    println!(
        "\nSweep complete: {}/{} successful",
        result.successful, result.total_chains
    );
    for broadcast in &result.broadcasts {
        let status = if broadcast.success { "OK" } else { "FAIL" };
        println!(
            "  [{}] {} tx: {}",
            status,
            broadcast.chain,
            if broadcast.tx_hash.is_empty() {
                broadcast.message.as_deref().unwrap_or("no hash")
            } else {
                &broadcast.tx_hash
            }
        );
    }

    Ok(())
}

/// Resolves destination addresses for sweep. Returns a map of chain_name_lowercase -> address.
async fn resolve_destination_addresses(
    config: &AppConfig,
    storage: &SqliteStorage,
    to_label: Option<&str>,
    chain_filter: Option<&str>,
) -> anyhow::Result<std::collections::HashMap<String, String>> {
    let mut destination_map = std::collections::HashMap::new();

    let label = if let Some(l) = to_label {
        l.to_string()
    } else {
        // Try latest saved wallet label
        match storage.get_latest_wallet()? {
            Some((label, _, _, _)) => {
                eprintln!("Using saved wallet '{}' as destination", label);
                label
            }
            None => {
                return Err(anyhow::anyhow!(
                    "No --to specified and no saved wallets. Use 'wallet address add' or 'generate' first."
                ));
            }
        }
    };

    // First try address book (plain addresses, no password needed)
    let addresses = storage.get_addresses(&label)?;
    if !addresses.is_empty() {
        for (chain, addr) in &addresses {
            destination_map.insert(chain.to_lowercase(), addr.clone());
        }
    } else {
        // Try encrypted wallet — derive addresses from it
        if let Some((enc, salt, nonce)) = storage.get_wallet(&label)? {
            let password = rpassword::prompt_password(format!(
                "Password for destination wallet '{}': ",
                label
            ))?;
            let decrypted = vault::decrypt_mnemonic(&enc, &salt, &nonce, &password)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            let dest_seed = mnemonic_to_seed(&decrypted)?;

            // Derive account-0/index-0 address for each chain
            let chains = build_chain_handles(config, chain_filter, None);
            for handle in &chains {
                match handle.deriver.derive_address(&*dest_seed, 0, 0) {
                    Ok(wallet) => {
                        destination_map.insert(wallet.chain.to_lowercase(), wallet.address);
                    }
                    Err(e) => {
                        eprintln!(
                            "Warning: could not derive destination for {}: {}",
                            handle.deriver.chain_name(),
                            e
                        );
                    }
                }
            }
        } else {
            return Err(anyhow::anyhow!(
                "Label '{}' not found in address book or saved wallets",
                label
            ));
        }
    }

    // Filter to requested chains if specified
    if let Some(filter) = chain_filter {
        let allowed: Vec<String> = filter.split(',').map(|s| s.trim().to_lowercase()).collect();
        destination_map.retain(|k, _| allowed.contains(k));
    }

    Ok(destination_map)
}

fn build_chain_handles(
    config: &AppConfig,
    chain_filter: Option<&str>,
    skip_filter: Option<&str>,
) -> Vec<ChainHandle> {
    let filter: Option<Vec<String>> =
        chain_filter.map(|f| f.split(',').map(|s| s.trim().to_lowercase()).collect());

    let skip: Option<Vec<String>> =
        skip_filter.map(|f| f.split(',').map(|s| s.trim().to_lowercase()).collect());

    let should_include = |chain_id: &str| -> bool {
        if !config.is_chain_enabled(chain_id) {
            return false;
        }
        if let Some(ref s) = skip {
            if s.iter()
                .any(|c| chain_id.contains(c.as_str()) || c == chain_id)
            {
                return false;
            }
        }
        match &filter {
            Some(f) => f
                .iter()
                .any(|c| chain_id.contains(c.as_str()) || c == chain_id),
            None => true,
        }
    };

    let mut handles = Vec::new();

    // EVM chains — use free public JSON-RPC for balances, Etherscan V2 for tokens/NFTs (if key set)
    let etherscan_v2_url = "https://api.etherscan.io/v2/api";
    let evm_chains: Vec<(&str, &str, &str, u64, &str)> = vec![
        (
            "ethereum",
            "Ethereum",
            "ETH",
            1,
            "https://ethereum-rpc.publicnode.com",
        ),
        (
            "polygon",
            "Polygon",
            "MATIC",
            137,
            "https://polygon-bor-rpc.publicnode.com",
        ),
        (
            "arbitrum",
            "Arbitrum",
            "ETH",
            42161,
            "https://arbitrum-rpc.publicnode.com",
        ),
        ("bsc", "BSC", "BNB", 56, "https://bsc-rpc.publicnode.com"),
        (
            "avalanche",
            "Avalanche",
            "AVAX",
            43114,
            "https://avalanche-c-chain-rpc.publicnode.com",
        ),
        (
            "optimism",
            "Optimism",
            "ETH",
            10,
            "https://optimism-rpc.publicnode.com",
        ),
        (
            "base",
            "Base",
            "ETH",
            8453,
            "https://base-rpc.publicnode.com",
        ),
        ("cronos", "Cronos", "CRO", 25, "https://evm.cronos.org"),
        ("mantle", "Mantle", "MNT", 5000, "https://rpc.mantle.xyz"),
        (
            "etc",
            "Ethereum Classic",
            "ETC",
            61,
            "https://etc.rivet.link",
        ),
    ];

    for (id, name, symbol, chain_id, default_rpc) in evm_chains {
        if should_include(id) {
            let chain_cfg = config.chain_config(id);
            let rpc_url = chain_cfg.api_url.as_deref().unwrap_or(default_rpc);
            let rate = chain_cfg.rate_limit_per_second;
            let api_key = chain_cfg.api_key.clone();
            let has_key = api_key.as_ref().is_some_and(|k| !k.is_empty());

            let balance_provider = EvmRpcProvider::new(name, symbol, rpc_url, rate);

            let token_fetcher: Option<Box<dyn TokenFetcher>> = if has_key {
                Some(Box::new(EtherscanProvider::new(
                    name,
                    symbol,
                    etherscan_v2_url,
                    chain_id,
                    api_key.clone(),
                    rate,
                )))
            } else {
                None
            };
            let nft_fetcher: Option<Box<dyn NftFetcher>> = if has_key {
                Some(Box::new(EtherscanProvider::new(
                    name,
                    symbol,
                    etherscan_v2_url,
                    chain_id,
                    api_key,
                    rate,
                )))
            } else {
                None
            };

            let sweep = EvmSweepProvider::new(name, symbol, chain_id, rpc_url, rate);
            let sweep2 = EvmSweepProvider::new(name, symbol, chain_id, rpc_url, rate);
            let sweep3 = EvmSweepProvider::new(name, symbol, chain_id, rpc_url, rate);

            handles.push(ChainHandle {
                deriver: Box::new(EvmDeriver::new(name, symbol)),
                balance_fetcher: Box::new(balance_provider),
                token_fetcher,
                nft_fetcher,
                fee_estimator: Some(Box::new(sweep)),
                tx_builder: Some(Box::new(sweep2)),
                tx_broadcaster: Some(Box::new(sweep3)),
            });
        }
    }

    // Bitcoin — 4 address types
    if should_include("bitcoin") {
        let btc_cfg = config.chain_config("bitcoin");
        let btc_url = btc_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://blockstream.info/api");
        let btc_rate = btc_cfg.rate_limit_per_second;

        let btc_types: Vec<(BtcDeriver, UtxoAddressType)> = vec![
            (BtcDeriver::legacy(), UtxoAddressType::P2PKH),
            (BtcDeriver::native_segwit(), UtxoAddressType::P2WPKH),
            (BtcDeriver::taproot(), UtxoAddressType::P2TR),
        ];

        // SegWit (P2SH-P2WPKH) — scan-only, no sweep support yet
        handles.push(ChainHandle {
            deriver: Box::new(BtcDeriver::segwit()),
            balance_fetcher: Box::new(BlockstreamProvider::new(btc_url, btc_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        });

        for (deriver, addr_type) in btc_types {
            let sweep1 =
                BitcoinSweepProvider::new("Bitcoin", "BTC", 0, addr_type, btc_url, btc_rate);
            let sweep2 =
                BitcoinSweepProvider::new("Bitcoin", "BTC", 0, addr_type, btc_url, btc_rate);
            let sweep3 =
                BitcoinSweepProvider::new("Bitcoin", "BTC", 0, addr_type, btc_url, btc_rate);
            handles.push(ChainHandle {
                deriver: Box::new(deriver),
                balance_fetcher: Box::new(BlockstreamProvider::new(btc_url, btc_rate)),
                token_fetcher: None,
                nft_fetcher: None,
                fee_estimator: Some(Box::new(sweep1)),
                tx_builder: Some(Box::new(sweep2)),
                tx_broadcaster: Some(Box::new(sweep3)),
            });
        }
    }

    // Solana — 2 derivation path types (Phantom + Legacy)
    if should_include("solana") {
        let sol_cfg = config.chain_config("solana");
        let sol_url = sol_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://api.mainnet-beta.solana.com");
        let sol_rate = sol_cfg.rate_limit_per_second;

        let sol_types: Vec<(SolanaDeriver, SolanaPathType)> = vec![
            (SolanaDeriver::phantom(), SolanaPathType::Phantom),
            (SolanaDeriver::legacy(), SolanaPathType::Legacy),
        ];

        for (deriver, path_type) in sol_types {
            let sweep1 = SolanaSweepProvider::new(sol_url, sol_rate, path_type);
            let sweep2 = SolanaSweepProvider::new(sol_url, sol_rate, path_type);
            let sweep3 = SolanaSweepProvider::new(sol_url, sol_rate, path_type);
            handles.push(ChainHandle {
                deriver: Box::new(deriver),
                balance_fetcher: Box::new(SolanaRpcProvider::new(sol_url, sol_rate)),
                token_fetcher: Some(Box::new(SolanaRpcProvider::new(sol_url, sol_rate))),
                nft_fetcher: None,
                fee_estimator: Some(Box::new(sweep1)),
                tx_builder: Some(Box::new(sweep2)),
                tx_broadcaster: Some(Box::new(sweep3)),
            });
        }
    }

    // Cosmos Hub
    if should_include("cosmos") {
        let cosmos_cfg = config.chain_config("cosmos");
        let cosmos_url = cosmos_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://rest.cosmos.directory/cosmoshub");
        let cosmos_rate = cosmos_cfg.rate_limit_per_second;
        let sweep1 = CosmosSweepProvider::cosmos_hub(cosmos_url, cosmos_rate);
        let sweep2 = CosmosSweepProvider::cosmos_hub(cosmos_url, cosmos_rate);
        let sweep3 = CosmosSweepProvider::cosmos_hub(cosmos_url, cosmos_rate);
        handles.push(ChainHandle {
            deriver: Box::new(CosmosDeriver::cosmos_hub()),
            balance_fetcher: Box::new(CosmosRestProvider::new(
                "Cosmos Hub",
                "ATOM",
                cosmos_url,
                cosmos_rate,
            )),
            token_fetcher: Some(Box::new(CosmosRestProvider::new(
                "Cosmos Hub",
                "ATOM",
                cosmos_url,
                cosmos_rate,
            ))),
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Osmosis
    if should_include("osmosis") {
        let osmo_cfg = config.chain_config("osmosis");
        let osmo_url = osmo_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://rest.cosmos.directory/osmosis");
        let osmo_rate = osmo_cfg.rate_limit_per_second;
        let sweep1 = CosmosSweepProvider::osmosis(osmo_url, osmo_rate);
        let sweep2 = CosmosSweepProvider::osmosis(osmo_url, osmo_rate);
        let sweep3 = CosmosSweepProvider::osmosis(osmo_url, osmo_rate);
        handles.push(ChainHandle {
            deriver: Box::new(CosmosDeriver::osmosis()),
            balance_fetcher: Box::new(CosmosRestProvider::new(
                "Osmosis", "OSMO", osmo_url, osmo_rate,
            )),
            token_fetcher: Some(Box::new(CosmosRestProvider::new(
                "Osmosis", "OSMO", osmo_url, osmo_rate,
            ))),
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // THORChain (Cosmos SDK)
    if should_include("thorchain") {
        let thor_cfg = config.chain_config("thorchain");
        let thor_url = thor_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://thornode.ninerealms.com");
        let thor_rate = thor_cfg.rate_limit_per_second;
        let sweep1 = CosmosSweepProvider::thorchain(thor_url, thor_rate);
        let sweep2 = CosmosSweepProvider::thorchain(thor_url, thor_rate);
        let sweep3 = CosmosSweepProvider::thorchain(thor_url, thor_rate);
        handles.push(ChainHandle {
            deriver: Box::new(CosmosDeriver::thorchain()),
            balance_fetcher: Box::new(CosmosRestProvider::new(
                "THORChain",
                "RUNE",
                thor_url,
                thor_rate,
            )),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // XRP
    if should_include("xrp") {
        let xrp_cfg = config.chain_config("xrp");
        let xrp_url = xrp_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://s1.ripple.com:51234");
        let xrp_rate = xrp_cfg.rate_limit_per_second;
        let sweep1 = XrpSweepProvider::new(xrp_url, xrp_rate);
        let sweep2 = XrpSweepProvider::new(xrp_url, xrp_rate);
        let sweep3 = XrpSweepProvider::new(xrp_url, xrp_rate);
        handles.push(ChainHandle {
            deriver: Box::new(XrpDeriver::new()),
            balance_fetcher: Box::new(XrpRpcProvider::new(xrp_url, xrp_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // TRON
    if should_include("tron") {
        let tron_cfg = config.chain_config("tron");
        let tron_url = tron_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://api.trongrid.io");
        let tron_rate = tron_cfg.rate_limit_per_second;
        let sweep1 = TronSweepProvider::new(tron_url, tron_rate);
        let sweep2 = TronSweepProvider::new(tron_url, tron_rate);
        let sweep3 = TronSweepProvider::new(tron_url, tron_rate);
        handles.push(ChainHandle {
            deriver: Box::new(TronDeriver::new()),
            balance_fetcher: Box::new(TronApiProvider::new(tron_url, tron_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Litecoin — 2 address types (legacy + native segwit)
    if should_include("litecoin") {
        let ltc_cfg = config.chain_config("litecoin");
        let ltc_url = ltc_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://litecoinspace.org/api");
        let ltc_rate = ltc_cfg.rate_limit_per_second;

        let ltc_types: Vec<(LtcDeriver, UtxoAddressType)> = vec![
            (LtcDeriver::legacy(), UtxoAddressType::P2PKH),
            (LtcDeriver::native_segwit(), UtxoAddressType::P2WPKH),
        ];

        for (deriver, addr_type) in ltc_types {
            let sweep1 =
                BitcoinSweepProvider::new("Litecoin", "LTC", 2, addr_type, ltc_url, ltc_rate);
            let sweep2 =
                BitcoinSweepProvider::new("Litecoin", "LTC", 2, addr_type, ltc_url, ltc_rate);
            let sweep3 =
                BitcoinSweepProvider::new("Litecoin", "LTC", 2, addr_type, ltc_url, ltc_rate);
            handles.push(ChainHandle {
                deriver: Box::new(deriver),
                balance_fetcher: Box::new(LitecoinApiProvider::new(ltc_url, ltc_rate)),
                token_fetcher: None,
                nft_fetcher: None,
                fee_estimator: Some(Box::new(sweep1)),
                tx_builder: Some(Box::new(sweep2)),
                tx_broadcaster: Some(Box::new(sweep3)),
            });
        }
    }

    // Dogecoin — legacy P2PKH only
    if should_include("dogecoin") {
        let doge_cfg = config.chain_config("dogecoin");
        let doge_url = doge_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://dogecoin.atomicwallet.io/api/v2");
        let doge_rate = doge_cfg.rate_limit_per_second;
        let sweep_url = "https://api.blockcypher.com/v1/doge/main";
        let sweep1 = DogecoinSweepProvider::new(sweep_url, doge_rate);
        let sweep2 = DogecoinSweepProvider::new(sweep_url, doge_rate);
        let sweep3 = DogecoinSweepProvider::new(sweep_url, doge_rate);
        handles.push(ChainHandle {
            deriver: Box::new(DogeDeriver::new()),
            balance_fetcher: Box::new(DogecoinApiProvider::new(doge_url, doge_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Bitcoin Cash — P2PKH only
    if should_include("bch") {
        let bch_cfg = config.chain_config("bch");
        let bch_url = bch_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://api.blockchain.info/haskoin-store/bch");
        let bch_rate = bch_cfg.rate_limit_per_second;
        let sweep1 = BchSweepProvider::new(bch_url, bch_rate);
        let sweep2 = BchSweepProvider::new(bch_url, bch_rate);
        let sweep3 = BchSweepProvider::new(bch_url, bch_rate);
        handles.push(ChainHandle {
            deriver: Box::new(BchDeriver::new()),
            balance_fetcher: Box::new(BchApiProvider::new(bch_url, bch_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Zcash — transparent P2PKH only
    // The default provider (zec.blockbook.nownodes.io) requires a NowNodes API key.
    // Skip Zcash when no API key is configured.
    if should_include("zcash") {
        let zec_cfg = config.chain_config("zcash");
        let zec_api_key = zec_cfg.api_key.clone().filter(|k| !k.is_empty());
        if zec_api_key.is_none() && zec_cfg.api_url.is_none() {
            eprintln!(
                "Skipping Zcash: no API key configured (set [chains.zcash].api_key in config.toml)"
            );
        } else {
            let zec_url = zec_cfg
                .api_url
                .as_deref()
                .unwrap_or("https://zec.blockbook.nownodes.io/api/v2");
            let zec_rate = zec_cfg.rate_limit_per_second;
            let sweep1 = adapters::tx_builders::zcash::ZcashSweepProvider::new(
                zec_url,
                zec_rate,
                zec_api_key.clone(),
            );
            let sweep2 = adapters::tx_builders::zcash::ZcashSweepProvider::new(
                zec_url,
                zec_rate,
                zec_api_key.clone(),
            );
            let sweep3 = adapters::tx_builders::zcash::ZcashSweepProvider::new(
                zec_url,
                zec_rate,
                zec_api_key.clone(),
            );
            handles.push(ChainHandle {
                deriver: Box::new(ZcashDeriver::new()),
                balance_fetcher: Box::new(ZcashApiProvider::new(zec_url, zec_rate, zec_api_key)),
                token_fetcher: None,
                nft_fetcher: None,
                fee_estimator: Some(Box::new(sweep1)),
                tx_builder: Some(Box::new(sweep2)),
                tx_broadcaster: Some(Box::new(sweep3)),
            });
        }
    }

    // Cardano — Shelley base addresses (Icarus key derivation)
    if should_include("cardano") {
        let ada_cfg = config.chain_config("cardano");
        let ada_url = ada_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://api.koios.rest/api/v1");
        let ada_rate = ada_cfg.rate_limit_per_second;
        let sweep1 = CardanoSweepProvider::new(ada_url, ada_rate);
        let sweep2 = CardanoSweepProvider::new(ada_url, ada_rate);
        let sweep3 = CardanoSweepProvider::new(ada_url, ada_rate);
        handles.push(ChainHandle {
            deriver: Box::new(CardanoDeriver::new()),
            balance_fetcher: Box::new(CardanoApiProvider::new(ada_url, ada_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // TON — v4R2 wallet contract addresses
    if should_include("ton") {
        let ton_cfg = config.chain_config("ton");
        let ton_url = ton_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://toncenter.com/api/v2");
        let ton_rate = ton_cfg.rate_limit_per_second;
        let sweep1 = TonSweepProvider::new(ton_url, ton_rate);
        let sweep2 = TonSweepProvider::new(ton_url, ton_rate);
        let sweep3 = TonSweepProvider::new(ton_url, ton_rate);
        handles.push(ChainHandle {
            deriver: Box::new(TonDeriver::new()),
            balance_fetcher: Box::new(TonApiProvider::new(ton_url, ton_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Polkadot — SS58 addresses with Ed25519
    if should_include("polkadot") {
        let dot_cfg = config.chain_config("polkadot");
        let dot_url = dot_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://polkadot-public-sidecar.parity-chains.parity.io");
        let dot_rate = dot_cfg.rate_limit_per_second;
        let sweep1 = PolkadotSweepProvider::new(dot_url, dot_rate);
        let sweep2 = PolkadotSweepProvider::new(dot_url, dot_rate);
        let sweep3 = PolkadotSweepProvider::new(dot_url, dot_rate);
        handles.push(ChainHandle {
            deriver: Box::new(PolkadotDeriver::new()),
            balance_fetcher: Box::new(PolkadotRpcProvider::new(dot_url, dot_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // NEAR — implicit accounts (hex pubkey)
    if should_include("near") {
        let near_cfg = config.chain_config("near");
        let near_url = near_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://rpc.mainnet.near.org");
        let near_rate = near_cfg.rate_limit_per_second;
        let sweep1 = NearSweepProvider::new(near_url, near_rate);
        let sweep2 = NearSweepProvider::new(near_url, near_rate);
        let sweep3 = NearSweepProvider::new(near_url, near_rate);
        handles.push(ChainHandle {
            deriver: Box::new(NearDeriver::new()),
            balance_fetcher: Box::new(NearRpcProvider::new(near_url, near_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // SUI — BLAKE2b-256 addresses
    if should_include("sui") {
        let sui_cfg = config.chain_config("sui");
        let sui_url = sui_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://fullnode.mainnet.sui.io");
        let sui_rate = sui_cfg.rate_limit_per_second;
        let sweep1 = SuiSweepProvider::new(sui_url, sui_rate);
        let sweep2 = SuiSweepProvider::new(sui_url, sui_rate);
        let sweep3 = SuiSweepProvider::new(sui_url, sui_rate);
        handles.push(ChainHandle {
            deriver: Box::new(SuiDeriver::new()),
            balance_fetcher: Box::new(SuiRpcProvider::new(sui_url, sui_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Aptos — SHA3-256 addresses
    if should_include("aptos") {
        let apt_cfg = config.chain_config("aptos");
        let apt_url = apt_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://fullnode.mainnet.aptoslabs.com/v1");
        let apt_rate = apt_cfg.rate_limit_per_second;
        let sweep1 = AptosSweepProvider::new(apt_url, apt_rate);
        let sweep2 = AptosSweepProvider::new(apt_url, apt_rate);
        let sweep3 = AptosSweepProvider::new(apt_url, apt_rate);
        handles.push(ChainHandle {
            deriver: Box::new(AptosDeriver::new()),
            balance_fetcher: Box::new(AptosRpcProvider::new(apt_url, apt_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    // Stellar — StrKey Ed25519 addresses
    if should_include("stellar") {
        let xlm_cfg = config.chain_config("stellar");
        let xlm_url = xlm_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://horizon.stellar.org");
        handles.push(ChainHandle {
            deriver: Box::new(StellarDeriver::new()),
            balance_fetcher: Box::new(StellarApiProvider::new(
                xlm_url,
                xlm_cfg.rate_limit_per_second,
            )),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        });
    }

    // Algorand — Base32 Ed25519 addresses
    if should_include("algorand") {
        let algo_cfg = config.chain_config("algorand");
        let algo_url = algo_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://mainnet-api.algonode.cloud");
        handles.push(ChainHandle {
            deriver: Box::new(AlgorandDeriver::new()),
            balance_fetcher: Box::new(AlgorandApiProvider::new(
                algo_url,
                algo_cfg.rate_limit_per_second,
            )),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        });
    }

    // Hedera — Ed25519 pubkey-based lookup
    if should_include("hedera") {
        let hbar_cfg = config.chain_config("hedera");
        let hbar_url = hbar_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://mainnet-public.mirrornode.hedera.com/api/v1");
        for deriver in [HederaDeriver::standard(), HederaDeriver::legacy()] {
            handles.push(ChainHandle {
                deriver: Box::new(deriver),
                balance_fetcher: Box::new(HederaApiProvider::new(
                    hbar_url,
                    hbar_cfg.rate_limit_per_second,
                )),
                token_fetcher: None,
                nft_fetcher: None,
                fee_estimator: None,
                tx_builder: None,
                tx_broadcaster: None,
            });
        }
    }

    // Bittensor — SS58 Substrate addresses
    if should_include("bittensor") {
        let tao_cfg = config.chain_config("bittensor");
        let tao_url = tao_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://bittensor-sidecar.api.onfinality.io");
        for deriver in [BittensorDeriver::sr25519(), BittensorDeriver::ed25519()] {
            handles.push(ChainHandle {
                deriver: Box::new(deriver),
                balance_fetcher: Box::new(BittensorRpcProvider::new(
                    tao_url,
                    tao_cfg.rate_limit_per_second,
                )),
                token_fetcher: None,
                nft_fetcher: None,
                fee_estimator: None,
                tx_builder: None,
                tx_broadcaster: None,
            });
        }
    }

    // Monero — scan-only (balance cannot be checked without view key)
    if should_include("monero") {
        let xmr_cfg = config.chain_config("monero");
        let xmr_url = xmr_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://xmrchain.net/api");
        handles.push(ChainHandle {
            deriver: Box::new(MoneroDeriver::new()),
            balance_fetcher: Box::new(MoneroApiProvider::new(
                xmr_url,
                xmr_cfg.rate_limit_per_second,
            )),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        });
    }

    // Kaspa — UTXO chain with Schnorr signatures
    if should_include("kaspa") {
        let kas_cfg = config.chain_config("kaspa");
        let kas_url = kas_cfg
            .api_url
            .as_deref()
            .unwrap_or("https://api.kaspa.org");
        let kas_rate = kas_cfg.rate_limit_per_second;
        let sweep1 = KaspaSweepProvider::new(kas_url, kas_rate);
        let sweep2 = KaspaSweepProvider::new(kas_url, kas_rate);
        let sweep3 = KaspaSweepProvider::new(kas_url, kas_rate);
        handles.push(ChainHandle {
            deriver: Box::new(KaspaDeriver::new()),
            balance_fetcher: Box::new(KaspaApiProvider::new(kas_url, kas_rate)),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: Some(Box::new(sweep1)),
            tx_builder: Some(Box::new(sweep2)),
            tx_broadcaster: Some(Box::new(sweep3)),
        });
    }

    handles
}

/// Collects unique native symbols from scan results and fetches their USD prices.
/// Returns None if no prices could be fetched (non-fatal).
async fn fetch_prices_for_result(
    result: &domain::types::ScanResult,
) -> Option<std::collections::HashMap<String, f64>> {
    let symbols: Vec<String> = result
        .activities
        .iter()
        .map(|a| a.balance.native_symbol.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    if symbols.is_empty() {
        return None;
    }

    eprintln!("Fetching USD prices...");
    let prices = coingecko::fetch_prices(&symbols).await;
    if prices.is_empty() {
        eprintln!("Warning: Could not fetch USD prices. Showing balances without USD values.");
        None
    } else {
        Some(prices)
    }
}

#[cfg(test)]
mod known_address_tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Fixture {
        addresses: Vec<FixtureEntry>,
    }

    #[derive(Deserialize)]
    struct FixtureEntry {
        chain: String,
        address: String,
        derivation_path: String,
        address_type: Option<String>,
        #[serde(default)]
        verified: bool,
    }

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    fn test_entropy() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        crypto::mnemonic::mnemonic_to_entropy(mnemonic_str).unwrap()
    }

    /// Derives all addresses and checks them against the known fixture.
    /// Any address marked verified:true in the fixture has been manually
    /// confirmed against a third-party wallet and MUST NOT change.
    #[test]
    fn test_known_addresses_fixture() {
        let fixture_json =
            std::fs::read_to_string("tests/fixtures/known_addresses.json").unwrap();
        let fixture: Fixture = serde_json::from_str(&fixture_json).unwrap();

        let config = config::AppConfig::default();
        let chains = build_chain_handles(&config, None, None);
        let seed = test_seed();
        let entropy = test_entropy();

        let mut derived: Vec<domain::types::WalletAddress> = Vec::new();
        for chain in &chains {
            let key_data = if chain.deriver.uses_entropy() {
                entropy.as_slice()
            } else {
                seed.as_ref()
            };
            if let Ok(wallet) = chain.deriver.derive_address(key_data, 0, 0) {
                derived.push(wallet);
            }
        }

        for expected in &fixture.addresses {
            let matching = derived.iter().find(|w| {
                w.chain == expected.chain
                    && w.address_type == expected.address_type
                    && w.derivation_path == expected.derivation_path
            });

            let Some(actual) = matching else {
                panic!(
                    "Fixture entry not found in derived addresses: {} ({:?}) {}",
                    expected.chain, expected.address_type, expected.derivation_path
                );
            };

            assert_eq!(
                actual.address, expected.address,
                "Address mismatch for {} ({:?}) at {}\n  derived:  {}\n  fixture:  {}{}",
                expected.chain,
                expected.address_type,
                expected.derivation_path,
                actual.address,
                expected.address,
                if expected.verified {
                    "\n  *** THIS ADDRESS WAS MANUALLY VERIFIED — regression detected! ***"
                } else {
                    ""
                },
            );
        }
    }
}

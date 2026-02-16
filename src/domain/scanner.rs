use super::error::DomainError;
use super::ports::ChainHandle;
use super::types::{AddressActivity, BalanceResult, ScanResult, WalletAddress};

/// Configuration for the gap-limit scanning algorithm.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub gap_limit: u32,
    pub max_accounts: u32,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            gap_limit: 20,
            max_accounts: 5,
        }
    }
}

/// Scans all chains using gap-limit iteration to discover active addresses.
/// `seed` is the standard 64-byte BIP-39 seed used by most chains.
/// `entropy` is the raw mnemonic entropy bytes used by Cardano (Icarus scheme).
/// `on_chain_done` is called after each chain completes with the chain name and its activities.
pub async fn scan_all_chains<F>(
    chains: &[ChainHandle],
    seed: &[u8],
    entropy: &[u8],
    config: &ScanConfig,
    mut on_chain_done: F,
) -> ScanResult
where
    F: FnMut(&str, &[AddressActivity]),
{
    let mut all_activities = Vec::new();

    let total = chains.len();
    for (i, chain) in chains.iter().enumerate() {
        let name = chain.deriver.chain_name();
        let symbol = chain.deriver.chain_symbol();
        let addr_type = chain
            .deriver
            .derive_address(
                if chain.deriver.uses_entropy() {
                    entropy
                } else {
                    seed
                },
                0,
                0,
            )
            .ok()
            .and_then(|w| w.address_type)
            .unwrap_or_default();
        let type_suffix = if addr_type.is_empty() {
            String::new()
        } else {
            format!(" ({})", addr_type)
        };
        let symbol_suffix = if symbol != name {
            format!(" [{}]", symbol)
        } else {
            String::new()
        };
        eprintln!(
            "[{}/{}] {}{}{}",
            i + 1,
            total,
            name,
            type_suffix,
            symbol_suffix
        );

        // Build a unique progress key that distinguishes address-type variants
        // e.g. "Bitcoin (native_segwit)" vs "Bitcoin (legacy)"
        let chain_key = chain_progress_key(name, &addr_type);

        let key_data = if chain.deriver.uses_entropy() {
            entropy
        } else {
            seed
        };
        match scan_chain(chain, key_data, config).await {
            Ok(activities) => {
                if activities.is_empty() {
                    eprintln!("       No activity found\n");
                } else {
                    eprintln!("       {} active address(es)\n", activities.len());
                }
                on_chain_done(&chain_key, &activities);
                all_activities.extend(activities);
            }
            Err(e) => {
                eprintln!("       Error: {}\n", e);
                tracing::warn!(
                    chain = name,
                    error = %e,
                    "Chain scan failed, skipping"
                );
                // Still record progress for failed chains (with empty activities)
                on_chain_done(&chain_key, &[]);
            }
        }
    }

    ScanResult {
        scan_id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now(),
        activities: all_activities,
        wallet_id: None,
    }
}

/// Build a unique progress key for a chain handle that distinguishes address-type
/// variants (e.g. "Bitcoin (native_segwit)" vs "Bitcoin (legacy)").
/// Chains without address types just return the chain name.
fn chain_progress_key(chain_name: &str, addr_type: &str) -> String {
    if addr_type.is_empty() {
        chain_name.to_string()
    } else {
        format!("{} ({})", chain_name, addr_type)
    }
}

/// Public helper to compute the progress key for a chain handle.
/// Used by resume logic to match against stored progress.
pub fn progress_key_for_chain(chain: &super::ports::ChainHandle, key_data: &[u8]) -> String {
    let name = chain.deriver.chain_name();
    let addr_type = chain
        .deriver
        .derive_address(key_data, 0, 0)
        .ok()
        .and_then(|w| w.address_type)
        .unwrap_or_default();
    chain_progress_key(name, &addr_type)
}

/// Scans a single chain across all accounts and address indices using gap limit.
async fn scan_chain(
    chain: &ChainHandle,
    seed: &[u8],
    config: &ScanConfig,
) -> Result<Vec<AddressActivity>, DomainError> {
    let mut activities = Vec::new();

    for account in 0..config.max_accounts {
        let account_activities = scan_account(chain, seed, account, config, false).await?;

        // If this account had zero activity, stop checking further accounts
        if account_activities.is_empty() && account > 0 {
            break;
        }
        activities.extend(account_activities);

        // Also scan change addresses if supported
        if chain.deriver.supports_change_addresses() {
            let change_activities = scan_account(chain, seed, account, config, true).await?;
            activities.extend(change_activities);
        }
    }

    Ok(activities)
}

/// Scans address indices within a single account using the gap limit algorithm.
/// Fetches balances in parallel batches (up to gap_limit at a time) for speed.
async fn scan_account(
    chain: &ChainHandle,
    seed: &[u8],
    account_index: u32,
    config: &ScanConfig,
    is_change: bool,
) -> Result<Vec<AddressActivity>, DomainError> {
    let mut activities = Vec::new();
    let mut consecutive_empty = 0u32;

    let supports_idx_iteration = chain.deriver.supports_address_index_iteration();
    let max_idx = if supports_idx_iteration {
        u32::MAX
    } else {
        1 // Only check index 0 for chains like Solana
    };

    let change_label = if is_change { " (change)" } else { "" };
    let mut address_index = 0u32;

    while address_index < max_idx && consecutive_empty < config.gap_limit {
        // Derive a batch: remaining gap slots we need to fill before stopping
        let remaining_gap = config.gap_limit - consecutive_empty;
        let batch_size = remaining_gap.min(max_idx - address_index);
        let mut wallets = Vec::with_capacity(batch_size as usize);
        for i in 0..batch_size {
            let idx = address_index + i;
            let wallet = if is_change {
                chain
                    .deriver
                    .derive_change_address(seed, account_index, idx)?
            } else {
                chain.deriver.derive_address(seed, account_index, idx)?
            };
            wallets.push(wallet);
        }

        // Print what we're checking
        for w in &wallets {
            eprint!("  {} {}{} ... ", w.derivation_path, w.address, change_label);
            eprintln!("checking");
        }

        // Fetch all balances in the batch concurrently
        let balance_futures: Vec<_> = wallets
            .iter()
            .map(|w| chain.balance_fetcher.fetch_balance(&w.address))
            .collect();
        let balance_results = futures::future::join_all(balance_futures).await;

        // Pair wallets with balance results
        let mut batch_entries: Vec<(WalletAddress, Option<BalanceResult>)> =
            Vec::with_capacity(wallets.len());
        for (wallet, balance_result) in wallets.into_iter().zip(balance_results.into_iter()) {
            match balance_result {
                Ok(b) => batch_entries.push((wallet, Some(b))),
                Err(e) => {
                    eprintln!(
                        "  {} {}{} => error: {}",
                        wallet.derivation_path, wallet.address, change_label, e
                    );
                    batch_entries.push((wallet, None));
                }
            }
        }

        // Fetch tokens/NFTs concurrently for addresses that got a balance response.
        // We can't skip based on empty balance because tokens alone count as activity.
        let has_response: Vec<bool> = batch_entries.iter().map(|(_, bal)| bal.is_some()).collect();

        let mut token_map: Vec<Vec<super::types::TokenBalance>> =
            vec![Vec::new(); batch_entries.len()];
        let mut nft_map: Vec<Vec<super::types::NftInfo>> = vec![Vec::new(); batch_entries.len()];

        if chain.token_fetcher.is_some() || chain.nft_fetcher.is_some() {
            let indices_to_fetch: Vec<usize> = has_response
                .iter()
                .enumerate()
                .filter_map(|(i, &has)| if has { Some(i) } else { None })
                .collect();

            if !indices_to_fetch.is_empty() {
                if let Some(ref fetcher) = chain.token_fetcher {
                    let futs: Vec<_> = indices_to_fetch
                        .iter()
                        .map(|&i| fetcher.fetch_tokens(&batch_entries[i].0.address))
                        .collect();
                    let results = futures::future::join_all(futs).await;
                    for (&idx, res) in indices_to_fetch.iter().zip(results.into_iter()) {
                        token_map[idx] = res.unwrap_or_default();
                    }
                }
                if let Some(ref fetcher) = chain.nft_fetcher {
                    let futs: Vec<_> = indices_to_fetch
                        .iter()
                        .map(|&i| fetcher.fetch_nfts(&batch_entries[i].0.address))
                        .collect();
                    let results = futures::future::join_all(futs).await;
                    for (&idx, res) in indices_to_fetch.iter().zip(results.into_iter()) {
                        nft_map[idx] = res.unwrap_or_default();
                    }
                }
            }
        }

        // Process results in order, tracking consecutive empties
        for (i, (wallet, balance_opt)) in batch_entries.into_iter().enumerate() {
            let balance = match balance_opt {
                Some(b) => b,
                None => {
                    consecutive_empty += 1;
                    continue;
                }
            };

            let tokens = std::mem::take(&mut token_map[i]);
            let nfts = std::mem::take(&mut nft_map[i]);

            let activity = AddressActivity {
                wallet,
                balance,
                tokens,
                nfts,
            };

            if activity.has_activity() {
                let mut findings = Vec::new();
                if !activity.balance.is_empty() {
                    findings.push(format!(
                        "{} {}",
                        activity.balance.native_balance, activity.balance.native_symbol
                    ));
                }
                if !activity.tokens.is_empty() {
                    findings.push(format!("{} token(s)", activity.tokens.len()));
                }
                if !activity.nfts.is_empty() {
                    findings.push(format!("{} NFT(s)", activity.nfts.len()));
                }
                eprintln!(
                    "  {} {} => FOUND: {}",
                    activity.wallet.derivation_path,
                    activity.wallet.address,
                    findings.join(", ")
                );
                consecutive_empty = 0;
                activities.push(activity);
            } else {
                eprintln!(
                    "  {} {} => empty",
                    activity.wallet.derivation_path, activity.wallet.address
                );
                consecutive_empty += 1;
            }
        }

        address_index += batch_size;
    }

    Ok(activities)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ports::*;
    use crate::domain::types::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::Mutex;

    // --- Mock AddressDeriver ---
    struct MockDeriver {
        chain: String,
        symbol: String,
        supports_idx: bool,
        supports_change: bool,
    }

    impl MockDeriver {
        fn new(chain: &str, symbol: &str) -> Self {
            Self {
                chain: chain.to_string(),
                symbol: symbol.to_string(),
                supports_idx: true,
                supports_change: false,
            }
        }
    }

    impl AddressDeriver for MockDeriver {
        fn chain_name(&self) -> &str {
            &self.chain
        }
        fn chain_symbol(&self) -> &str {
            &self.symbol
        }
        fn derive_address(
            &self,
            _seed: &[u8],
            account_index: u32,
            address_index: u32,
        ) -> Result<WalletAddress, DomainError> {
            Ok(WalletAddress {
                chain: self.chain.clone(),
                address: format!("0x_acct{}_idx{}", account_index, address_index),
                derivation_path: format!("m/44'/60'/{}'/0/{}", account_index, address_index),
                address_type: None,
                account_index,
                address_index,
            })
        }
        fn supports_address_index_iteration(&self) -> bool {
            self.supports_idx
        }
        fn supports_change_addresses(&self) -> bool {
            self.supports_change
        }
    }

    // --- Mock BalanceFetcher ---
    struct MockBalanceFetcher {
        chain: String,
        // Map of address -> balance string. Missing = "0"
        balances: Mutex<HashMap<String, String>>,
    }

    impl MockBalanceFetcher {
        fn new(chain: &str, balances: HashMap<String, String>) -> Self {
            Self {
                chain: chain.to_string(),
                balances: Mutex::new(balances),
            }
        }

        fn empty(chain: &str) -> Self {
            Self::new(chain, HashMap::new())
        }
    }

    #[async_trait]
    impl BalanceFetcher for MockBalanceFetcher {
        fn chain_name(&self) -> &str {
            &self.chain
        }
        async fn fetch_balance(&self, address: &str) -> Result<BalanceResult, DomainError> {
            let balances = self.balances.lock().unwrap();
            let bal = balances
                .get(address)
                .cloned()
                .unwrap_or_else(|| "0".to_string());
            Ok(BalanceResult {
                chain: self.chain.clone(),
                address: address.to_string(),
                native_balance: bal,
                native_symbol: "ETH".to_string(),
            })
        }
    }

    // --- Mock TokenFetcher ---
    struct MockTokenFetcher {
        chain: String,
        tokens: Mutex<HashMap<String, Vec<TokenBalance>>>,
    }

    impl MockTokenFetcher {
        fn new(chain: &str, tokens: HashMap<String, Vec<TokenBalance>>) -> Self {
            Self {
                chain: chain.to_string(),
                tokens: Mutex::new(tokens),
            }
        }
    }

    #[async_trait]
    impl TokenFetcher for MockTokenFetcher {
        fn chain_name(&self) -> &str {
            &self.chain
        }
        async fn fetch_tokens(&self, address: &str) -> Result<Vec<TokenBalance>, DomainError> {
            let tokens = self.tokens.lock().unwrap();
            Ok(tokens.get(address).cloned().unwrap_or_default())
        }
    }

    // --- Mock failing fetcher ---
    struct FailingBalanceFetcher {
        chain: String,
    }

    #[async_trait]
    impl BalanceFetcher for FailingBalanceFetcher {
        fn chain_name(&self) -> &str {
            &self.chain
        }
        async fn fetch_balance(&self, _address: &str) -> Result<BalanceResult, DomainError> {
            Err(DomainError::ProviderError {
                chain: self.chain.clone(),
                message: "API down".to_string(),
            })
        }
    }

    fn make_chain_handle(
        deriver: impl AddressDeriver + 'static,
        fetcher: impl BalanceFetcher + 'static,
    ) -> ChainHandle {
        ChainHandle {
            deriver: Box::new(deriver),
            balance_fetcher: Box::new(fetcher),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        }
    }

    #[tokio::test]
    async fn test_scanner_stops_after_gap_limit() {
        let config = ScanConfig {
            gap_limit: 3,
            max_accounts: 1,
        };

        // All addresses are empty — scanner should stop after 3
        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::empty("Ethereum"),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert!(result.activities.is_empty());
    }

    #[tokio::test]
    async fn test_scanner_finds_active_addresses() {
        let config = ScanConfig {
            gap_limit: 3,
            max_accounts: 1,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "1000000".to_string());
        balances.insert("0x_acct0_idx2".to_string(), "500000".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 2);
        assert_eq!(result.activities[0].wallet.address, "0x_acct0_idx0");
        assert_eq!(result.activities[1].wallet.address, "0x_acct0_idx2");
    }

    #[tokio::test]
    async fn test_scanner_respects_gap_limit_after_active() {
        // Active at idx 0, then empty at 1, 2, 3 → should stop (gap=3)
        let config = ScanConfig {
            gap_limit: 3,
            max_accounts: 1,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "100".to_string());
        // idx 5 has balance but gap of 4 (1,2,3,4) > gap_limit=3, so should NOT be found
        balances.insert("0x_acct0_idx5".to_string(), "200".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 1); // Only idx 0 found
    }

    #[tokio::test]
    async fn test_scanner_iterates_multiple_accounts() {
        let config = ScanConfig {
            gap_limit: 2,
            max_accounts: 3,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "100".to_string());
        balances.insert("0x_acct1_idx0".to_string(), "200".to_string());
        balances.insert("0x_acct2_idx0".to_string(), "300".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 3);
    }

    #[tokio::test]
    async fn test_scanner_stops_accounts_on_empty() {
        // Account 0 has activity, account 1 is empty → stop, don't check account 2
        let config = ScanConfig {
            gap_limit: 2,
            max_accounts: 3,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "100".to_string());
        // Account 1 is empty
        // Account 2 has balance but should not be reached
        balances.insert("0x_acct2_idx0".to_string(), "300".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 1); // Only account 0
    }

    #[tokio::test]
    async fn test_scanner_collects_tokens() {
        let config = ScanConfig {
            gap_limit: 2,
            max_accounts: 1,
        };

        // Address has zero native balance but has tokens → counts as activity
        let mut tokens_map = HashMap::new();
        tokens_map.insert(
            "0x_acct0_idx0".to_string(),
            vec![TokenBalance {
                chain: "Ethereum".to_string(),
                address: "0x_acct0_idx0".to_string(),
                token_name: "USDC".to_string(),
                token_symbol: "USDC".to_string(),
                contract_address: "0xA0b8...".to_string(),
                balance: "1000000".to_string(),
                decimals: 6,
            }],
        );

        let chain = ChainHandle {
            deriver: Box::new(MockDeriver::new("Ethereum", "ETH")),
            balance_fetcher: Box::new(MockBalanceFetcher::empty("Ethereum")),
            token_fetcher: Some(Box::new(MockTokenFetcher::new("Ethereum", tokens_map))),
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        };

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 1);
        assert_eq!(result.activities[0].tokens.len(), 1);
        assert_eq!(result.activities[0].tokens[0].token_symbol, "USDC");
    }

    #[tokio::test]
    async fn test_scanner_handles_provider_errors_gracefully() {
        let config = ScanConfig {
            gap_limit: 2,
            max_accounts: 1,
        };

        let failing_chain = ChainHandle {
            deriver: Box::new(MockDeriver::new("FailChain", "FAIL")),
            balance_fetcher: Box::new(FailingBalanceFetcher {
                chain: "FailChain".to_string(),
            }),
            token_fetcher: None,
            nft_fetcher: None,
            fee_estimator: None,
            tx_builder: None,
            tx_broadcaster: None,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "100".to_string());
        let good_chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        // Failing chain should be skipped, good chain results preserved
        let result = scan_all_chains(
            &[failing_chain, good_chain],
            &[0u8; 64],
            &[],
            &config,
            |_, _| {},
        )
        .await;
        assert_eq!(result.activities.len(), 1);
        assert_eq!(result.activities[0].wallet.chain, "Ethereum");
    }

    #[tokio::test]
    async fn test_scanner_batch_spans_gap_boundary() {
        // Activity at the last index of a batch should trigger another batch.
        // gap_limit=3: first batch checks idx 0,1,2. If idx 2 is active,
        // consecutive_empty resets and a new batch of 3 should scan idx 3,4,5.
        let config = ScanConfig {
            gap_limit: 3,
            max_accounts: 1,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx2".to_string(), "100".to_string());
        balances.insert("0x_acct0_idx4".to_string(), "200".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 2);
        assert_eq!(result.activities[0].wallet.address, "0x_acct0_idx2");
        assert_eq!(result.activities[1].wallet.address, "0x_acct0_idx4");
    }

    #[tokio::test]
    async fn test_scanner_batch_consecutive_empty_across_batches() {
        // Verify consecutive_empty carries across batch boundaries.
        // gap_limit=4: batch 1 checks idx 0,1,2,3. idx 0 active, then 1,2,3 empty (ce=3).
        // batch 2 has remaining_gap=1, checks idx 4. If idx 4 is empty → ce=4 → stop.
        // idx 5 should NOT be found.
        let config = ScanConfig {
            gap_limit: 4,
            max_accounts: 1,
        };

        let mut balances = HashMap::new();
        balances.insert("0x_acct0_idx0".to_string(), "100".to_string());
        balances.insert("0x_acct0_idx5".to_string(), "999".to_string());

        let chain = make_chain_handle(
            MockDeriver::new("Ethereum", "ETH"),
            MockBalanceFetcher::new("Ethereum", balances),
        );

        let result = scan_all_chains(&[chain], &[0u8; 64], &[], &config, |_, _| {}).await;
        assert_eq!(result.activities.len(), 1);
        assert_eq!(result.activities[0].wallet.address, "0x_acct0_idx0");
    }
}

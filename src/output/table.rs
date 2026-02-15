use std::collections::HashMap;
use tabled::{Table, Tabled};

use crate::domain::types::ScanResult;

#[derive(Tabled)]
struct BalanceRow {
    #[tabled(rename = "Chain")]
    chain: String,
    #[tabled(rename = "Type")]
    addr_type: String,
    #[tabled(rename = "Address")]
    address: String,
    #[tabled(rename = "Path")]
    path: String,
    #[tabled(rename = "Balance")]
    balance: String,
    #[tabled(rename = "USD")]
    usd: String,
    #[tabled(rename = "Tokens")]
    token_count: usize,
    #[tabled(rename = "NFTs")]
    nft_count: usize,
}

/// Formats a USD amount with commas and 2 decimal places.
fn format_usd(amount: f64) -> String {
    if amount < 0.01 {
        return "<$0.01".to_string();
    }
    let formatted = format!("{:.2}", amount);
    let parts: Vec<&str> = formatted.split('.').collect();
    let integer = parts[0];
    let decimal = parts[1];

    // Add commas to integer part
    let mut with_commas = String::new();
    for (i, ch) in integer.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 && ch != '-' {
            with_commas.push(',');
        }
        with_commas.push(ch);
    }
    let with_commas: String = with_commas.chars().rev().collect();
    format!("${}.{}", with_commas, decimal)
}

/// Parse a human-readable balance string (e.g. "1.5") to f64.
fn parse_balance_f64(formatted: &str) -> f64 {
    formatted.parse::<f64>().unwrap_or(0.0)
}

/// Renders a scan result as a terminal table string.
pub fn render_scan_table(result: &ScanResult, prices: Option<&HashMap<String, f64>>) -> String {
    if result.activities.is_empty() {
        return "No active addresses found.".to_string();
    }

    let rows: Vec<BalanceRow> = result
        .activities
        .iter()
        .map(|activity| {
            let addr = &activity.wallet.address;
            let truncated = if addr.len() > 16 {
                format!("{}...{}", &addr[..8], &addr[addr.len() - 6..])
            } else {
                addr.clone()
            };

            let bal = format_balance(
                &activity.balance.native_balance,
                &activity.balance.native_symbol,
            );

            let usd = prices
                .and_then(|p| p.get(&activity.balance.native_symbol))
                .map(|price| {
                    let native = format_native_balance(
                        &activity.balance.native_balance,
                        &activity.balance.native_symbol,
                    );
                    let amount = parse_balance_f64(&native);
                    format_usd(amount * price)
                })
                .unwrap_or_else(|| "-".to_string());

            BalanceRow {
                chain: activity.wallet.chain.clone(),
                addr_type: activity
                    .wallet
                    .address_type
                    .clone()
                    .unwrap_or_else(|| "-".to_string()),
                address: truncated,
                path: activity.wallet.derivation_path.clone(),
                balance: bal,
                usd,
                token_count: activity.tokens.len(),
                nft_count: activity.nfts.len(),
            }
        })
        .collect();

    Table::new(rows).to_string()
}

/// Renders a detailed view of scan results, showing only addresses with findings.
/// Groups by chain, shows full addresses, balances, tokens, and NFTs.
pub fn render_detailed_results(result: &ScanResult, prices: Option<&HashMap<String, f64>>) -> String {
    if result.activities.is_empty() {
        return "No active addresses found.".to_string();
    }

    let mut out = String::new();
    let mut total_usd = 0.0;
    let has_prices = prices.is_some();

    out.push_str(&format!("Scan: {}\n", result.scan_id));
    if let Some(ref wid) = result.wallet_id {
        out.push_str(&format!("Wallet: {}\n", wid));
    }
    out.push_str(&format!(
        "Date: {}\n",
        result.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!(
        "Active addresses: {}\n",
        result.activities.len()
    ));
    out.push_str(&format!("{}\n", "=".repeat(80)));

    // Group activities by chain
    let mut by_chain: std::collections::BTreeMap<String, Vec<&crate::domain::types::AddressActivity>> =
        std::collections::BTreeMap::new();
    for activity in &result.activities {
        by_chain
            .entry(activity.wallet.chain.clone())
            .or_default()
            .push(activity);
    }

    for (chain, activities) in &by_chain {
        out.push_str(&format!("\n{}\n", chain));
        out.push_str(&format!("{}\n", "-".repeat(chain.len())));

        for activity in activities {
            let addr_type = activity
                .wallet
                .address_type
                .as_deref()
                .map(|t| format!(" ({})", t))
                .unwrap_or_default();

            out.push_str(&format!(
                "\n  Path: {}{}\n",
                activity.wallet.derivation_path, addr_type
            ));
            out.push_str(&format!("  Address:  {}\n", activity.wallet.address));
            if let Some(url) = explorer_url(chain, &activity.wallet.address) {
                out.push_str(&format!("  Explorer: {}\n", url));
            }

            // Native balance
            let bal = &activity.balance;
            if !bal.is_empty() {
                let formatted = format_native_balance(&bal.native_balance, &bal.native_symbol);
                let usd_str = prices
                    .and_then(|p| p.get(&bal.native_symbol))
                    .map(|price| {
                        let amount = parse_balance_f64(&formatted);
                        let usd_val = amount * price;
                        total_usd += usd_val;
                        format!(" ({})", format_usd(usd_val))
                    })
                    .unwrap_or_default();

                out.push_str(&format!(
                    "  Balance: {} {}{}\n",
                    formatted, bal.native_symbol, usd_str
                ));
            }

            // Tokens
            if !activity.tokens.is_empty() {
                out.push_str(&format!("  Tokens ({}):\n", activity.tokens.len()));
                for token in &activity.tokens {
                    let formatted = format_token_balance(&token.balance, token.decimals);
                    out.push_str(&format!(
                        "    - {} {} ({})\n",
                        formatted, token.token_symbol, token.token_name
                    ));
                }
            }

            // NFTs
            if !activity.nfts.is_empty() {
                out.push_str(&format!("  NFTs ({}):\n", activity.nfts.len()));
                for nft in &activity.nfts {
                    out.push_str(&format!(
                        "    - {} #{}\n",
                        nft.collection_name, nft.token_id
                    ));
                }
            }
        }
    }

    if has_prices && total_usd > 0.0 {
        out.push_str(&format!("\n{}\n", "=".repeat(80)));
        out.push_str(&format!("Total portfolio value: {}\n", format_usd(total_usd)));
    }

    out
}

/// Formats a native balance with decimal places based on known chain decimals.
fn format_native_balance(raw: &str, symbol: &str) -> String {
    let decimals: u32 = match symbol {
        "ETH" | "MATIC" | "BNB" | "AVAX" => 18,
        "BTC" | "LTC" => 8,
        "SOL" => 9,
        "ATOM" | "OSMO" => 6,
        "XRP" => 6,
        "TRX" => 6,
        "ADA" => 6,
        "DOT" => 10,
        "DOGE" => 8,
        "TON" => 9,
        "NEAR" => 24,
        "SUI" => 9,
        "APT" => 8,
        _ => return raw.to_string(),
    };
    format_with_decimals(raw, decimals)
}

/// Formats a token balance using the token's decimal places.
fn format_token_balance(raw: &str, decimals: u8) -> String {
    format_with_decimals(raw, decimals as u32)
}

/// Converts a raw integer balance string to a human-readable decimal string.
fn format_with_decimals(raw: &str, decimals: u32) -> String {
    if raw == "0" || raw.is_empty() {
        return "0".to_string();
    }

    if decimals == 0 {
        return raw.to_string();
    }

    let d = decimals as usize;
    let raw_padded = if raw.len() <= d {
        format!("{:0>width$}", raw, width = d + 1)
    } else {
        raw.to_string()
    };

    let integer_part = &raw_padded[..raw_padded.len() - d];
    let fractional_part = &raw_padded[raw_padded.len() - d..];

    // Trim trailing zeros from fractional part
    let trimmed = fractional_part.trim_end_matches('0');
    if trimmed.is_empty() {
        integer_part.to_string()
    } else {
        format!("{}.{}", integer_part, trimmed)
    }
}

/// Formats a raw balance string with its symbol.
fn format_balance(raw: &str, symbol: &str) -> String {
    if raw == "0" || raw.is_empty() {
        return format!("0 {}", symbol);
    }
    format!("{} {}", raw, symbol)
}

/// Returns a blockchain explorer URL for the given chain and address.
fn explorer_url(chain: &str, address: &str) -> Option<String> {
    let url = match chain {
        "Ethereum" => format!("https://etherscan.io/address/{}", address),
        "Polygon" => format!("https://polygonscan.com/address/{}", address),
        "Arbitrum" => format!("https://arbiscan.io/address/{}", address),
        "BSC" => format!("https://bscscan.com/address/{}", address),
        "Avalanche" => format!("https://snowtrace.io/address/{}", address),
        "Optimism" => format!("https://optimistic.etherscan.io/address/{}", address),
        "Base" => format!("https://basescan.org/address/{}", address),
        "Bitcoin" => format!("https://blockstream.info/address/{}", address),
        "Solana" => format!("https://solscan.io/account/{}", address),
        "Cosmos Hub" => format!("https://mintscan.io/cosmos/address/{}", address),
        "Osmosis" => format!("https://mintscan.io/osmosis/address/{}", address),
        "XRP" => format!("https://xrpscan.com/account/{}", address),
        "TRON" => format!("https://tronscan.org/#/address/{}", address),
        "Litecoin" => format!("https://litecoinspace.org/address/{}", address),
        "Dogecoin" => format!("https://dogechain.info/address/{}", address),
        "Cardano" => format!("https://cardanoscan.io/address/{}", address),
        "TON" => format!("https://tonscan.org/address/{}", address),
        "Polkadot" => format!("https://polkadot.subscan.io/account/{}", address),
        "NEAR" => format!("https://nearblocks.io/address/{}", address),
        "SUI" => format!("https://suiscan.xyz/mainnet/account/{}", address),
        "Aptos" => format!("https://aptoscan.com/account/{}", address),
        _ => return None,
    };
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::types::*;
    use chrono::Utc;

    #[test]
    fn test_render_empty_scan() {
        let scan = ScanResult {
            scan_id: "test".to_string(),
            timestamp: Utc::now(),
            activities: vec![],
            wallet_id: None,
        };
        let output = render_scan_table(&scan, None);
        assert_eq!(output, "No active addresses found.");
    }

    #[test]
    fn test_render_scan_with_activities() {
        let scan = ScanResult {
            scan_id: "test".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![AddressActivity {
                wallet: WalletAddress {
                    chain: "Ethereum".to_string(),
                    address: "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_string(),
                    derivation_path: "m/44'/60'/0'/0/0".to_string(),
                    address_type: None,
                    account_index: 0,
                    address_index: 0,
                },
                balance: BalanceResult {
                    chain: "Ethereum".to_string(),
                    address: "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_string(),
                    native_balance: "1000000000000000000".to_string(),
                    native_symbol: "ETH".to_string(),
                },
                tokens: vec![],
                nfts: vec![],
            }],
        };

        let output = render_scan_table(&scan, None);
        assert!(output.contains("Ethereum"));
        assert!(output.contains("ETH"));
        assert!(output.contains("0x9858Ef")); // Truncated address
        assert!(output.contains("m/44'/60'/0'/0/0"));
    }

    #[test]
    fn test_render_scan_with_prices() {
        let scan = ScanResult {
            scan_id: "test".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![AddressActivity {
                wallet: WalletAddress {
                    chain: "Ethereum".to_string(),
                    address: "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_string(),
                    derivation_path: "m/44'/60'/0'/0/0".to_string(),
                    address_type: None,
                    account_index: 0,
                    address_index: 0,
                },
                balance: BalanceResult {
                    chain: "Ethereum".to_string(),
                    address: "0x9858EfFD232B4033E47d90003D41EC34EcaEda94".to_string(),
                    native_balance: "1000000000000000000".to_string(),
                    native_symbol: "ETH".to_string(),
                },
                tokens: vec![],
                nfts: vec![],
            }],
        };

        let mut prices = HashMap::new();
        prices.insert("ETH".to_string(), 2500.0);

        let output = render_scan_table(&scan, Some(&prices));
        assert!(output.contains("$2,500.00"));
    }

    #[test]
    fn test_address_truncation() {
        let long_addr = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
        assert!(long_addr.len() > 16);
        let truncated = format!("{}...{}", &long_addr[..8], &long_addr[long_addr.len() - 6..]);
        assert!(truncated.contains("..."));
        assert!(truncated.len() < long_addr.len());
    }

    #[test]
    fn test_format_with_decimals_eth() {
        // 1 ETH = 1000000000000000000 wei (18 decimals)
        assert_eq!(format_with_decimals("1000000000000000000", 18), "1");
        // 0.5 ETH
        assert_eq!(format_with_decimals("500000000000000000", 18), "0.5");
        // 1.23 ETH
        assert_eq!(format_with_decimals("1230000000000000000", 18), "1.23");
    }

    #[test]
    fn test_format_with_decimals_btc() {
        // 1 BTC = 100000000 satoshi (8 decimals)
        assert_eq!(format_with_decimals("100000000", 8), "1");
        // 0.5 BTC
        assert_eq!(format_with_decimals("50000000", 8), "0.5");
        // 50000 satoshi = 0.0005 BTC
        assert_eq!(format_with_decimals("50000", 8), "0.0005");
    }

    #[test]
    fn test_format_with_decimals_atom() {
        // 3 ATOM (6 decimals) = 3000000 uatom
        assert_eq!(format_with_decimals("3000000", 6), "3");
    }

    #[test]
    fn test_format_with_decimals_zero() {
        assert_eq!(format_with_decimals("0", 18), "0");
        assert_eq!(format_with_decimals("", 18), "0");
    }

    #[test]
    fn test_format_with_no_decimals() {
        assert_eq!(format_with_decimals("12345", 0), "12345");
    }

    #[test]
    fn test_render_detailed_results_empty() {
        let scan = ScanResult {
            scan_id: "test".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![],
        };
        let output = render_detailed_results(&scan, None);
        assert_eq!(output, "No active addresses found.");
    }

    #[test]
    fn test_render_detailed_results_with_data() {
        let scan = ScanResult {
            scan_id: "test-123".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![
                AddressActivity {
                    wallet: WalletAddress {
                        chain: "Cosmos Hub".to_string(),
                        address: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4".to_string(),
                        derivation_path: "m/44'/118'/0'/0/0".to_string(),
                        address_type: None,
                        account_index: 0,
                        address_index: 0,
                    },
                    balance: BalanceResult {
                        chain: "Cosmos Hub".to_string(),
                        address: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4".to_string(),
                        native_balance: "3000000".to_string(),
                        native_symbol: "ATOM".to_string(),
                    },
                    tokens: vec![],
                    nfts: vec![],
                },
            ],
        };

        let output = render_detailed_results(&scan, None);
        assert!(output.contains("test-123"));
        assert!(output.contains("Cosmos Hub"));
        assert!(output.contains("cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4"));
        assert!(output.contains("3 ATOM"));
        assert!(output.contains("m/44'/118'/0'/0/0"));
    }

    #[test]
    fn test_render_detailed_results_with_prices() {
        let scan = ScanResult {
            scan_id: "test-456".to_string(),
            timestamp: Utc::now(),
            wallet_id: None,
            activities: vec![
                AddressActivity {
                    wallet: WalletAddress {
                        chain: "Cosmos Hub".to_string(),
                        address: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4".to_string(),
                        derivation_path: "m/44'/118'/0'/0/0".to_string(),
                        address_type: None,
                        account_index: 0,
                        address_index: 0,
                    },
                    balance: BalanceResult {
                        chain: "Cosmos Hub".to_string(),
                        address: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4".to_string(),
                        native_balance: "3000000".to_string(),
                        native_symbol: "ATOM".to_string(),
                    },
                    tokens: vec![],
                    nfts: vec![],
                },
            ],
        };

        let mut prices = HashMap::new();
        prices.insert("ATOM".to_string(), 10.50);

        let output = render_detailed_results(&scan, Some(&prices));
        assert!(output.contains("($31.50)"));
        assert!(output.contains("Total portfolio value: $31.50"));
    }

    #[test]
    fn test_format_usd() {
        assert_eq!(format_usd(2500.0), "$2,500.00");
        assert_eq!(format_usd(0.50), "$0.50");
        assert_eq!(format_usd(1234567.89), "$1,234,567.89");
        assert_eq!(format_usd(0.001), "<$0.01");
    }
}

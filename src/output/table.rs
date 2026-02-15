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
    #[tabled(rename = "Tokens")]
    token_count: usize,
    #[tabled(rename = "NFTs")]
    nft_count: usize,
}

/// Renders a scan result as a terminal table string.
pub fn render_scan_table(result: &ScanResult) -> String {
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
                token_count: activity.tokens.len(),
                nft_count: activity.nfts.len(),
            }
        })
        .collect();

    Table::new(rows).to_string()
}

/// Renders a detailed view of scan results, showing only addresses with findings.
/// Groups by chain, shows full addresses, balances, tokens, and NFTs.
pub fn render_detailed_results(result: &ScanResult) -> String {
    if result.activities.is_empty() {
        return "No active addresses found.".to_string();
    }

    let mut out = String::new();

    out.push_str(&format!(
        "Scan: {}\nDate: {}\n",
        result.scan_id,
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
            out.push_str(&format!("  Address: {}\n", activity.wallet.address));

            // Native balance
            let bal = &activity.balance;
            if !bal.is_empty() {
                out.push_str(&format!(
                    "  Balance: {} {}\n",
                    format_native_balance(&bal.native_balance, &bal.native_symbol),
                    bal.native_symbol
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
        };
        let output = render_scan_table(&scan);
        assert_eq!(output, "No active addresses found.");
    }

    #[test]
    fn test_render_scan_with_activities() {
        let scan = ScanResult {
            scan_id: "test".to_string(),
            timestamp: Utc::now(),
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

        let output = render_scan_table(&scan);
        assert!(output.contains("Ethereum"));
        assert!(output.contains("ETH"));
        assert!(output.contains("0x9858Ef")); // Truncated address
        assert!(output.contains("m/44'/60'/0'/0/0"));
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
            activities: vec![],
        };
        let output = render_detailed_results(&scan);
        assert_eq!(output, "No active addresses found.");
    }

    #[test]
    fn test_render_detailed_results_with_data() {
        let scan = ScanResult {
            scan_id: "test-123".to_string(),
            timestamp: Utc::now(),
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

        let output = render_detailed_results(&scan);
        assert!(output.contains("test-123"));
        assert!(output.contains("Cosmos Hub"));
        assert!(output.contains("cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4"));
        assert!(output.contains("3 ATOM"));
        assert!(output.contains("m/44'/118'/0'/0/0"));
    }
}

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

/// Formats a raw balance string with its symbol.
/// For now, just displays the raw value — proper decimal formatting is a Phase 4 enhancement.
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
}

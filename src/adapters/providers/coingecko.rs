use std::collections::HashMap;

/// Maps native token symbols to CoinGecko API IDs.
fn symbol_to_coingecko_id(symbol: &str) -> Option<&'static str> {
    match symbol {
        "ETH" => Some("ethereum"),
        "BTC" => Some("bitcoin"),
        "SOL" => Some("solana"),
        "ATOM" => Some("cosmos"),
        "OSMO" => Some("osmosis"),
        "XRP" => Some("ripple"),
        "MATIC" => Some("polygon-ecosystem-token"),
        "BNB" => Some("binancecoin"),
        "AVAX" => Some("avalanche-2"),
        "TRX" => Some("tron"),
        "ADA" => Some("cardano"),
        "DOT" => Some("polkadot"),
        "DOGE" => Some("dogecoin"),
        "LTC" => Some("litecoin"),
        "TON" => Some("the-open-network"),
        "NEAR" => Some("near"),
        "SUI" => Some("sui"),
        "APT" => Some("aptos"),
        "CRO" => Some("crypto-com-chain"),
        "MNT" => Some("mantle"),
        "ETC" => Some("ethereum-classic"),
        "RUNE" => Some("thorchain"),
        "BCH" => Some("bitcoin-cash"),
        "ZEC" => Some("zcash"),
        "XLM" => Some("stellar"),
        "ALGO" => Some("algorand"),
        "HBAR" => Some("hedera-hashgraph"),
        "TAO" => Some("bittensor"),
        "XMR" => Some("monero"),
        "KAS" => Some("kaspa"),
        _ => None,
    }
}

/// Fetches USD prices for the given symbols from CoinGecko's free API.
/// Returns a map of symbol -> USD price. On failure, returns an empty map.
pub async fn fetch_prices(symbols: &[String]) -> HashMap<String, f64> {
    let mut prices = HashMap::new();

    // Build the list of CoinGecko IDs and track which symbol maps to which ID
    let mut id_to_symbol: HashMap<&str, &str> = HashMap::new();
    let mut ids = Vec::new();

    for symbol in symbols {
        if let Some(cg_id) = symbol_to_coingecko_id(symbol) {
            if !id_to_symbol.contains_key(cg_id) {
                id_to_symbol.insert(cg_id, symbol);
                ids.push(cg_id);
            }
        }
    }

    if ids.is_empty() {
        return prices;
    }

    let ids_param = ids.join(",");
    let url = format!(
        "https://api.coingecko.com/api/v3/simple/price?ids={}&vs_currencies=usd",
        ids_param
    );

    let client = reqwest::Client::builder()
        .user_agent("wallet-checker/0.1")
        .build()
        .unwrap_or_default();

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("Failed to fetch prices from CoinGecko: {}", e);
            return prices;
        }
    };

    let data: HashMap<String, HashMap<String, f64>> = match resp.json().await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("Failed to parse CoinGecko response: {}", e);
            return prices;
        }
    };

    for (cg_id, symbol) in &id_to_symbol {
        if let Some(price_map) = data.get(*cg_id) {
            if let Some(&usd) = price_map.get("usd") {
                prices.insert(symbol.to_string(), usd);
            }
        }
    }

    prices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_symbol_mapping() {
        assert_eq!(symbol_to_coingecko_id("ETH"), Some("ethereum"));
        assert_eq!(symbol_to_coingecko_id("BTC"), Some("bitcoin"));
        assert_eq!(symbol_to_coingecko_id("UNKNOWN"), None);
    }

    #[test]
    fn test_empty_symbols() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let prices = rt.block_on(fetch_prices(&[]));
        assert!(prices.is_empty());
    }
}

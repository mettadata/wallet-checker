use super::error::DomainError;
use super::ports::ChainHandle;
use super::types::{ScanResult, SweepEntry, SweepPlan, SweepResult};

/// Builds a sweep plan from scan results: for each chain with a balance,
/// estimates fees and computes the sendable amount (balance - fee * 1.5 safety margin).
pub async fn build_sweep_plan(
    scan: &ScanResult,
    chains: &[ChainHandle],
    destination_map: &std::collections::HashMap<String, String>,
) -> Result<SweepPlan, DomainError> {
    let mut entries = Vec::new();
    let mut skipped_chains = Vec::new();

    for activity in &scan.activities {
        if activity.balance.is_empty() {
            continue;
        }

        let chain_name = &activity.balance.chain;
        let chain_name_lower = chain_name.to_lowercase();

        // Find destination address for this chain
        let destination = match destination_map.get(&chain_name_lower) {
            Some(addr) => addr.clone(),
            None => {
                skipped_chains.push(format!("{}: no destination address", chain_name));
                continue;
            }
        };

        // Find the chain handle with a fee estimator
        let handle = chains
            .iter()
            .find(|h| h.deriver.chain_name().to_lowercase() == chain_name_lower);

        let handle = match handle {
            Some(h) => h,
            None => {
                skipped_chains.push(format!("{}: chain not available", chain_name));
                continue;
            }
        };

        let fee_estimator = match &handle.fee_estimator {
            Some(fe) => fe,
            None => {
                skipped_chains.push(format!(
                    "{}: sweep not supported (no fee estimator)",
                    chain_name
                ));
                continue;
            }
        };

        // Estimate fee
        let fee_estimate = match fee_estimator
            .estimate_transfer_fee(
                &activity.wallet.address,
                &destination,
                &activity.balance.native_balance,
            )
            .await
        {
            Ok(fe) => fe,
            Err(e) => {
                skipped_chains.push(format!("{}: fee estimation failed: {}", chain_name, e));
                continue;
            }
        };

        // Compute send amount: balance - fee * 1.5 (safety margin)
        let balance = match activity.balance.native_balance.parse::<u128>() {
            Ok(b) => b,
            Err(_) => {
                skipped_chains.push(format!("{}: could not parse balance", chain_name));
                continue;
            }
        };

        let fee = match fee_estimate.fee.parse::<u128>() {
            Ok(f) => f,
            Err(_) => {
                skipped_chains.push(format!("{}: could not parse fee", chain_name));
                continue;
            }
        };

        // fee * 1.5 = fee + fee/2
        let fee_with_margin = fee.saturating_add(fee / 2);

        if balance <= fee_with_margin {
            skipped_chains.push(format!(
                "{}: balance ({}) <= fee with margin ({})",
                chain_name, balance, fee_with_margin
            ));
            continue;
        }

        let send_amount = balance - fee_with_margin;

        entries.push(SweepEntry {
            chain: chain_name.clone(),
            from_address: activity.wallet.address.clone(),
            to_address: destination,
            balance: balance.to_string(),
            fee: fee_estimate.fee.clone(),
            send_amount: send_amount.to_string(),
            symbol: activity.balance.native_symbol.clone(),
            derivation_path: activity.wallet.derivation_path.clone(),
            account_index: activity.wallet.account_index,
            address_index: activity.wallet.address_index,
        });
    }

    Ok(SweepPlan {
        entries,
        skipped_chains,
    })
}

/// Executes a sweep plan by building and broadcasting transactions for each entry.
pub async fn execute_sweep(
    plan: &SweepPlan,
    chains: &[ChainHandle],
    seed: &[u8],
) -> Result<SweepResult, DomainError> {
    let mut broadcasts = Vec::new();
    let mut successful = 0usize;
    let mut failed = 0usize;

    for entry in &plan.entries {
        let chain_name_lower = entry.chain.to_lowercase();

        let handle = chains
            .iter()
            .find(|h| h.deriver.chain_name().to_lowercase() == chain_name_lower);

        let handle = match handle {
            Some(h) => h,
            None => {
                failed += 1;
                continue;
            }
        };

        let tx_builder = match &handle.tx_builder {
            Some(tb) => tb,
            None => {
                failed += 1;
                continue;
            }
        };

        let tx_broadcaster = match &handle.tx_broadcaster {
            Some(tb) => tb,
            None => {
                failed += 1;
                continue;
            }
        };

        // Derive signing key for this address
        let wallet =
            handle
                .deriver
                .derive_address(seed, entry.account_index, entry.address_index)?;

        // Re-estimate fee at execution time
        let fee_estimator = match &handle.fee_estimator {
            Some(fe) => fe,
            None => {
                failed += 1;
                continue;
            }
        };

        let fee_estimate = fee_estimator
            .estimate_transfer_fee(&entry.from_address, &entry.to_address, &entry.send_amount)
            .await
            .map_err(|e| DomainError::TransactionError {
                chain: entry.chain.clone(),
                message: format!("Fee re-estimation failed: {}", e),
            })?;

        // Build and sign the transaction
        // The signing key is derived from the seed — tx_builder handles the chain-specific derivation
        let signed_tx = tx_builder
            .build_transfer(
                &entry.from_address,
                &entry.to_address,
                &entry.send_amount,
                seed,
                &fee_estimate,
                entry.account_index,
                entry.address_index,
            )
            .await?;

        // Broadcast
        match tx_broadcaster.broadcast(&signed_tx).await {
            Ok(result) => {
                if result.success {
                    successful += 1;
                } else {
                    failed += 1;
                }
                broadcasts.push(result);
            }
            Err(e) => {
                failed += 1;
                broadcasts.push(super::types::BroadcastResult {
                    chain: entry.chain.clone(),
                    tx_hash: String::new(),
                    success: false,
                    message: Some(format!("Broadcast failed: {}", e)),
                });
            }
        }

        // Drop wallet to ensure signing material is cleaned up
        drop(wallet);
    }

    Ok(SweepResult {
        total_chains: plan.entries.len(),
        broadcasts,
        successful,
        failed,
    })
}

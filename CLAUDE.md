# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Development Commands

```sh
just build              # cargo build
just release            # cargo build --release
just test               # cargo test
just test-verbose       # cargo test -- --nocapture
just check              # cargo clippy -- -W warnings
just fmt                # cargo fmt
just coverage           # cargo tarpaulin --skip-clean (requires cargo-tarpaulin)
```

Run a single test:
```sh
cargo test test_name
cargo test module::test_name -- --nocapture
```

Test scan with the standard BIP-39 test mnemonic:
```sh
just test-scan                          # all chains
just test-scan-chains ethereum,bitcoin  # specific chains
just test-scan-json                     # JSON output
```

## Architecture

Hexagonal/clean architecture. Domain has zero infrastructure dependencies; adapters implement domain traits.

```
CLI (main.rs, cli.rs) → Scanner (domain/scanner.rs) → Domain Ports (domain/ports.rs)
                                                              ↑
                         Adapters implement ports:  chains/* | providers/* | storage/*
```

**Key domain traits** in `domain/ports.rs`:
- `AddressDeriver` — derives wallet addresses from seed bytes for a chain
- `BalanceFetcher` — checks balance/activity for an address via API
- `TokenFetcher` / `NftFetcher` — optional token/NFT lookups
- `Storage` — persistence (SQLite implementation in `adapters/storage/sqlite.rs`)

**Scanner algorithm** (`domain/scanner.rs`): BIP-44 gap-limit scanning. Iterates account indices (0..max_accounts), then address indices until N consecutive empty addresses. Bitcoin/Litecoin also scan change addresses. Chains override `supports_address_index_iteration()` (Solana: one address per account) and `uses_entropy()` (Cardano: raw entropy instead of BIP-39 seed).

## Adding a New Chain

1. Create `adapters/chains/newchain.rs` implementing `AddressDeriver`
2. Create `adapters/providers/newchain_api.rs` implementing `BalanceFetcher` (and optionally `TokenFetcher`/`NftFetcher`)
3. Register the `ChainHandle` in `main.rs`
4. No changes needed to scanner or domain logic

## Key Patterns

- **Crypto modules** (`crypto/mnemonic.rs`, `crypto/derivation.rs`) are pure — no I/O, no async. Sensitive data uses `Zeroizing<>` wrappers.
- **EVM chains** share a single deriver (`adapters/chains/evm.rs`) parameterized by chain name/coin type. All 10 EVM chains use `m/44'/60'`.
- **Provider HTTP client** (`adapters/providers/http_client.rs`) has built-in rate limiting via `governor`.
- **Tests** are colocated in `#[cfg(test)]` modules within each source file. Providers use `wiremock` for HTTP mocking; storage tests use `tempfile`.
- **CLI** uses `clap` derive macros in `cli.rs`. Mnemonic input is hidden via `rpassword` or read from `--stdin`.

## Derivation Curve Split

- **secp256k1** (BIP-32): Ethereum (×10 EVM), Bitcoin, Litecoin, Dogecoin, Bitcoin Cash, Zcash, Kaspa, Cosmos, Osmosis, THORChain, XRP, TRON
- **Ed25519** (SLIP-0010): Solana, TON, Polkadot, Bittensor, NEAR, SUI, Aptos, Stellar, Algorand, Hedera
- **Ed25519-BIP32** (Icarus): Cardano (uses raw mnemonic entropy, not BIP-39 seed)
- **Ed25519 + CryptoNote**: Monero (SLIP-0010 derivation, then CryptoNote key expansion)

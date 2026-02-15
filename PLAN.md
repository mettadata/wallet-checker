# Wallet-Checker CLI — Implementation Plan

## Context

Build a Rust CLI tool that accepts a 12/24-word BIP-39 mnemonic, derives wallet addresses for all major blockchains, fetches balances/tokens/NFTs via free public APIs, and persists results to SQLite with a swappable storage backend.

## Development Methodology: TDD + Clean Architecture

### TDD Workflow (Red-Green-Refactor)
Every feature follows strict TDD:
1. **Red** — Write a failing test first that defines the expected behavior
2. **Green** — Write the minimum code to make the test pass
3. **Refactor** — Clean up while keeping tests green

Tests are written **before** implementation for every module. Each phase below lists tests first, then implementation.

### Architecture Principles
- **Hexagonal / Clean Architecture** — Domain logic (traits, types, derivation) has zero dependencies on infrastructure. Adapters (API clients, SQLite) depend inward on domain ports (traits). No domain code imports `reqwest`, `rusqlite`, etc.
- **SOLID**:
  - *Single Responsibility*: Each module does one thing (e.g., `mnemonic.rs` only handles mnemonic→seed, `etherscan.rs` only handles Etherscan API)
  - *Open/Closed*: New chains are added by implementing `ChainProvider` trait — no modification to core orchestration code
  - *Liskov Substitution*: All `ChainProvider` impls are interchangeable; all `Storage` impls are interchangeable
  - *Interface Segregation*: `ChainProvider` is split into `AddressDeriver` + `BalanceFetcher` + `TokenFetcher` + `NftFetcher` so chains can implement only what they support
  - *Dependency Inversion*: `main.rs` depends on traits (`Storage`, `ChainProvider`), never on concrete implementations
- **DRY**: Shared logic (secp256k1 derivation, rate-limited HTTP, BTC-like address encoding) extracted into reusable helpers
- **KISS**: No over-abstraction. Simple functions over complex generics where possible
- **YAGNI**: Only build what's needed now. No plugin system, no gRPC, no web UI

### Layer Diagram (Hexagonal)
```
┌─────────────────────────────────────────────────┐
│                    CLI (main.rs, cli.rs)         │  ← Driving adapter
├─────────────────────────────────────────────────┤
│              Application / Orchestration          │  ← Use cases (scanner.rs)
│    ScanWallets(config, seed) → ScanResult         │
├─────────────────────────────────────────────────┤
│                  Domain / Ports                   │  ← Pure traits + types
│  ChainProvider, Storage, AddressDeriver, types.rs │
├─────────────────────────────────────────────────┤
│              Driven Adapters (Infra)              │  ← Implements ports
│  etherscan.rs, blockstream.rs, sqlite.rs, etc.   │
└─────────────────────────────────────────────────┘
```

## Architecture

```
wallet-checker/
  Cargo.toml
  config.example.toml
  src/
    main.rs              # Entry: wires adapters to ports, runs CLI
    cli.rs               # Clap definitions (driving adapter)
    config.rs            # TOML config loading

    domain/              # ← PURE domain, zero infra dependencies
      mod.rs
      types.rs           # WalletAddress, BalanceResult, TokenBalance, NftInfo, ScanResult
      error.rs           # Domain error types
      ports.rs           # Trait definitions: AddressDeriver, BalanceFetcher, TokenFetcher, NftFetcher, Storage
      scanner.rs         # Core use case: orchestrate scan with gap limit iteration

    crypto/              # ← Domain-adjacent: pure crypto, no I/O
      mod.rs
      mnemonic.rs        # BIP-39 validation, seed derivation
      derivation.rs      # BIP-32/44 path helpers
      address.rs         # Address encoding helpers (keccak, bech32, base58, SS58, etc.)

    adapters/            # ← Infrastructure implementations of domain ports
      mod.rs
      chains/            # AddressDeriver implementations
        mod.rs
        evm.rs, bitcoin.rs, litecoin.rs, dogecoin.rs, solana.rs,
        cosmos.rs, cardano.rs, xrp.rs, tron.rs, ton.rs,
        polkadot.rs, near.rs, sui.rs, aptos.rs
      providers/         # BalanceFetcher/TokenFetcher implementations (API clients)
        mod.rs
        etherscan.rs, blockstream.rs, solana_rpc.rs, cosmos_rest.rs,
        blockfrost.rs, xrp_rpc.rs, tron_api.rs, ton_api.rs,
        polkadot_rpc.rs, near_rpc.rs, sui_rpc.rs, aptos_rpc.rs,
        litecoin_api.rs, dogecoin_api.rs
        http_client.rs   # Shared rate-limited HTTP client
      storage/           # Storage implementations
        mod.rs
        sqlite.rs

    output/              # ← Presentation adapter
      mod.rs
      table.rs

  tests/                 # Integration tests
    common/mod.rs        # Test helpers, mock factories
    test_derivation.rs   # BIP-39 test vectors for all chains
    test_scanner.rs      # Scanner with mock providers
    test_storage.rs      # Storage trait tests (works with any impl)
    test_providers.rs    # API client tests with wiremock
```

## Key Design Decisions

1. **Segregated chain traits** — `AddressDeriver` (derive addresses from seed+index), `BalanceFetcher`, `TokenFetcher`, `NftFetcher` are separate traits per ISP. Chains implement only what they support. EVM chains use a single parameterized struct.
2. **Gap limit scanning** — for each chain+address-type, iterate derivation indices (0, 1, 2, ...) and check each for activity. Stop after N consecutive empty addresses (default gap limit = 20, configurable in `config.toml`). This mirrors how HD wallets (BIP-44 spec) discover accounts. The scan loop per chain:
   - Derive address at index `i`
   - Fetch balance + tokens
   - If non-zero activity: record it, reset the consecutive-empty counter
   - If empty: increment consecutive-empty counter
   - Stop when consecutive-empty counter reaches gap limit
   - Also scan **account indices** (`m/purpose'/coin'/account'/...`) not just address indices, to find multiple accounts
3. **Two-level iteration** — scan both the account level (`m/44'/60'/account'/0/index`) and the address index level. Default: up to 5 account indices with gap limit 20 on address indices. Configurable.
4. **Storage trait** — async trait with `initialize()`, `save_scan()`, `get_scan()`, `list_scans()`. SQLite is the first backend. Swapping to Postgres/file-based later only requires a new impl.
5. **Security** — mnemonic entered via `rpassword` (hidden), all sensitive data wrapped in `Zeroizing<>`, private keys never stored, only public addresses persisted.
6. **Rate limiting** — per-provider `governor` rate limiters configured from TOML.
7. **Async parallelism** — `tokio::task::JoinSet` fans out balance fetches across all chains concurrently, with graceful degradation on failures.

## Derivation Paths (iterated with gap limit)

Format: `m/purpose'/coin_type'/account'/change/address_index`

The tool iterates **account** (0..max_accounts) and **address_index** (0..until gap_limit consecutive empties).

| Chain | Path Template | Curve | Notes |
|-------|--------------|-------|-------|
| EVM (all) | `m/44'/60'/{acct}'/0/{idx}` | secp256k1 | Same address on all EVM chains |
| BTC Legacy | `m/44'/0'/{acct}'/0/{idx}` | secp256k1 | Also scan change: `../1/{idx}` |
| BTC SegWit | `m/49'/0'/{acct}'/0/{idx}` | secp256k1 | Also scan change |
| BTC Native SegWit | `m/84'/0'/{acct}'/0/{idx}` | secp256k1 | Also scan change |
| BTC Taproot | `m/86'/0'/{acct}'/0/{idx}` | secp256k1 | Also scan change |
| Litecoin | `m/44'/2'/{acct}'/0/{idx}` | secp256k1 | BIP-49/84 variants too; bech32 prefix `ltc` |
| Dogecoin | `m/44'/3'/{acct}'/0/{idx}` | secp256k1 | Base58Check with version byte 0x1E (D prefix) |
| Solana | `m/44'/501'/{acct}'/0'` | Ed25519 (SLIP-0010) | Single address per account |
| Cosmos/Osmosis | `m/44'/118'/{acct}'/0/{idx}` | secp256k1 | |
| Cardano | `m/1852'/1815'/{acct}'/0/{idx}` | Ed25519-BIP32 | Also `/2/0` for staking key |
| XRP | `m/44'/144'/{acct}'/0/{idx}` | secp256k1 | ripemd160(sha256(pubkey)), custom base58 alphabet |
| TRON | `m/44'/195'/{acct}'/0/{idx}` | secp256k1 | Same as EVM key derivation, Base58Check with 0x41 prefix |
| TON | `m/44'/607'/{acct}'` | Ed25519 | Workchain 0, v4R2 wallet contract address |
| Polkadot | `m/44'/354'/{acct}'/0/{idx}` | Ed25519 | SS58 encoding, network prefix 0 |
| NEAR | `m/44'/397'/{acct}'` | Ed25519 | Implicit account = hex pubkey |
| SUI | `m/44'/784'/{acct}'/0'/{idx}'` | Ed25519 | Hex address = hash of pubkey+scheme flag |
| Aptos | `m/44'/637'/{acct}'/0'/{idx}'` | Ed25519 | Hex address = sha3-256(pubkey + 0x00) |

**Default config:**
- `gap_limit = 20` — stop after 20 consecutive empty addresses
- `max_accounts = 5` — scan account indices 0-4
- Bitcoin also scans change addresses (`change=1`) with same gap limit

## Free APIs

- **EVM**: Etherscan-compatible APIs (etherscan.io, polygonscan.com, arbiscan.io, bscscan.com, snowtrace.io, basescan.org) — free key, 5 req/s
- **Bitcoin**: blockstream.info — no key needed
- **Litecoin**: litecoinspace.org/api or blockcypher.com — no key needed
- **Dogecoin**: dogechain.info/api or blockcypher.com — no key needed
- **Solana**: public RPC `api.mainnet-beta.solana.com`
- **Cosmos**: `rest.cosmos.directory` — no key needed
- **Cardano**: Koios `api.koios.rest` — no key needed
- **XRP**: public JSON-RPC `s1.ripple.com:51234` or `xrplcluster.com` — no key
- **TRON**: TronGrid `api.trongrid.io` — free tier available
- **TON**: toncenter.com/api/v2 — free tier, or tonapi.io
- **Polkadot**: public RPC `rpc.polkadot.io` — no key
- **NEAR**: public RPC `rpc.mainnet.near.org` — no key
- **SUI**: public RPC `fullnode.mainnet.sui.io` — no key
- **Aptos**: public REST `fullnode.mainnet.aptoslabs.com` — no key

All overridable via `config.toml`.

## Key Crates

`clap`, `tokio`, `anyhow`, `thiserror`, `serde`, `toml`, `reqwest`, `rpassword`, `zeroize`, `bip39`, `bip32`, `bitcoin`, `k256`, `sha3`, `ed25519-dalek`, `slip10_ed25519`, `bech32`, `bs58`, `rusqlite` (bundled), `governor`, `tabled`, `chrono`, `uuid`, `async-trait`, `tracing`, `wiremock`

## Phased Implementation (TDD: tests first, then implementation)

### Phase 1 (MVP): Core Domain + EVM + Bitcoin

**Step 1: Scaffold + Domain types**
1. `cargo init`, set up `Cargo.toml` with all dependencies
2. Create `domain/types.rs`, `domain/error.rs` — pure data types, no logic to test yet

**Step 2: Domain ports (traits)**
3. Write `domain/ports.rs` — define `AddressDeriver`, `BalanceFetcher`, `TokenFetcher`, `NftFetcher`, `Storage` traits
4. Write `domain/scanner.rs` tests first:
   - TEST: scanner iterates indices until gap limit with mock `AddressDeriver` + `BalanceFetcher`
   - TEST: scanner stops after N consecutive empty addresses
   - TEST: scanner iterates multiple accounts
   - TEST: scanner collects tokens and NFTs from non-empty addresses
   - TEST: scanner handles provider errors gracefully (skips, logs, continues)
5. Implement `domain/scanner.rs` to pass tests

**Step 3: Crypto module**
6. Write `crypto/mnemonic.rs` tests:
   - TEST: valid 12-word mnemonic produces correct seed (BIP-39 test vector)
   - TEST: valid 24-word mnemonic produces correct seed
   - TEST: invalid mnemonic rejected
   - TEST: wrong word count rejected
7. Implement `crypto/mnemonic.rs`
8. Write `crypto/derivation.rs` tests:
   - TEST: derive child key at m/44'/60'/0'/0/0 from known seed matches expected pubkey
   - TEST: derive at different indices produces different keys
9. Implement `crypto/derivation.rs`

**Step 4: EVM chain adapter**
10. Write `adapters/chains/evm.rs` tests:
    - TEST: derive EVM address from known seed matches MetaMask-generated address
    - TEST: derive at index 0, 1, 2 produces correct addresses
    - TEST: EIP-55 checksum is correct
11. Implement `adapters/chains/evm.rs`
12. Write `adapters/providers/etherscan.rs` tests (using `wiremock`):
    - TEST: parse balance response correctly
    - TEST: parse token list response correctly
    - TEST: handle API error response
    - TEST: rate limiting respected
13. Implement `adapters/providers/etherscan.rs`

**Step 5: Bitcoin chain adapter**
14. Write `adapters/chains/bitcoin.rs` tests:
    - TEST: derive P2PKH address from known seed matches expected
    - TEST: derive P2SH-P2WPKH address matches expected
    - TEST: derive P2WPKH (bech32) address matches expected
    - TEST: derive P2TR (taproot) address matches expected
15. Implement `adapters/chains/bitcoin.rs`
16. Write `adapters/providers/blockstream.rs` tests (wiremock):
    - TEST: parse balance from blockstream response
    - TEST: handle address-not-found
17. Implement `adapters/providers/blockstream.rs`

**Step 6: Storage**
18. Write `adapters/storage/sqlite.rs` tests:
    - TEST: initialize creates tables
    - TEST: save_scan + get_scan roundtrip
    - TEST: list_scans returns summaries
    - TEST: multiple scans stored independently
19. Implement `adapters/storage/sqlite.rs`

**Step 7: Output + CLI wiring**
20. Write `output/table.rs` tests:
    - TEST: format balances into expected table string
21. Implement `output/table.rs`
22. Implement `cli.rs`, `config.rs`, `main.rs` — wire adapters to domain

### Phase 2: Solana + Cosmos + XRP + TRON
Each chain follows the same TDD cycle:
- Write address derivation tests with known test vectors → implement
- Write provider tests with wiremock → implement
- Register in config + main

23. `solana.rs` + `solana_rpc.rs` (SLIP-0010 Ed25519)
24. `cosmos.rs` + `cosmos_rest.rs` (secp256k1, bech32)
25. `xrp.rs` + `xrp_rpc.rs` (secp256k1, custom base58)
26. `tron.rs` + `tron_api.rs` (secp256k1, Base58Check 0x41)

### Phase 3: Litecoin + Dogecoin + Cardano
27. `litecoin.rs` + `litecoin_api.rs` (BTC-like, coin type 2)
28. `dogecoin.rs` + `dogecoin_api.rs` (BTC-like, coin type 3)
29. `cardano.rs` + `blockfrost.rs` (Ed25519-BIP32, CIP-1852)

### Phase 4: TON + Polkadot + NEAR + SUI + Aptos
30. `ton.rs` + `ton_api.rs`
31. `polkadot.rs` + `polkadot_rpc.rs`
32. `near.rs` + `near_rpc.rs`
33. `sui.rs` + `sui_rpc.rs`
34. `aptos.rs` + `aptos_rpc.rs`

### Phase 5: NFTs + Polish
35. NFT fetching for EVM + Solana
36. `history` subcommand, `--chain` filter, `--json` output
37. Graceful degradation on API failures

## Progress Log

### Phase 1 — COMPLETE (47 tests)
- Domain layer: types, error, ports (4 segregated traits), scanner with gap-limit
- Crypto: BIP-39 mnemonic, BIP-32/44 key derivation (bitcoin crate)
- EVM: address derivation + EIP-55 checksum for 7 chains, Etherscan provider with wiremock
- Bitcoin: P2PKH, P2SH-P2WPKH, P2WPKH, P2TR — all 4 address types + change addresses
- Blockstream provider, SQLite storage (CRUD), terminal table output
- CLI: scan/history/show subcommands, TOML config

### Phase 2 — COMPLETE (75 tests total, +28 new)
- Solana: Ed25519 derivation (m/44'/501'/acct'), SolanaRpcProvider (getBalance)
- Cosmos: secp256k1 + bech32 (cosmos1/osmo1), CosmosRestProvider (/bank/v1beta1/balances)
- XRP: secp256k1 + custom base58 alphabet, XrpRpcProvider (account_info)
- TRON: secp256k1 + Base58Check(0x41), TronApiProvider (/v1/accounts)
- All registered in main.rs with configurable URLs/rate limits

### Phase 3 — COMPLETE (106 tests total, +31 new)
- Litecoin: secp256k1 Legacy (P2PKH, version 0x30) + NativeSegWit (bech32 "ltc1q"), change addresses
- Dogecoin: secp256k1 Legacy P2PKH (version 0x1E, starts with 'D')
- Cardano: Icarus BIP32-Ed25519 key derivation (PBKDF2 from entropy), Shelley base addresses (addr1)
  - Added `uses_entropy()` to AddressDeriver trait for Cardano's entropy-based derivation
  - Scanner passes entropy (not seed) to chains that override `uses_entropy() = true`
- LitecoinApiProvider (litecoinspace.org, Blockstream-compatible format)
- DogecoinApiProvider (Blockcypher API)
- CardanoApiProvider (Koios REST API)
- All registered in main.rs with configurable URLs/rate limits

### Phase 4 — COMPLETE (143 tests total, +37 new)
- TON: v4R2 wallet contract addresses via StateInit hash (hardcoded code cell constants)
- Polkadot: SS58 encoding with Blake2b-512 checksum, Ed25519 keys (m/44'/354'/acct'/0'/idx')
- NEAR: Implicit accounts (hex Ed25519 pubkey, m/44'/397'/acct')
- SUI: BLAKE2b-256 addresses with scheme flag prefix (m/44'/784'/acct'/0'/idx')
- Aptos: SHA3-256 addresses with scheme byte suffix (m/44'/637'/acct'/0'/idx')
- Added `derive_all_hardened_key_5()` for 5-level SLIP-0010 paths
- TonApiProvider, PolkadotRpcProvider, NearRpcProvider, SuiRpcProvider, AptosRpcProvider
- All registered in main.rs with configurable URLs/rate limits

### Phase 5 — COMPLETE (145 tests total, +2 new)
- EVM NFT fetching via Etherscan tokennfttx endpoint (NftFetcher impl)
- Wired EVM token + NFT fetchers into chain handles (3 separate provider instances)
- Wired Solana token fetcher and Cosmos token fetchers into chain handles
- Added `--json` flag to `scan` and `show` commands for machine-readable output
- Improved graceful degradation: per-address balance fetch failures now skip + continue
- Added NFT count column to terminal table output

## Verification

1. `cargo build` — compiles without errors
2. `cargo test` — unit tests for address derivation using known BIP-39 test vectors
3. Run `./wallet-checker scan` with a test mnemonic, verify:
   - Addresses match those produced by well-known wallets (MetaMask, Phantom, Keplr)
   - Balances are fetched and displayed in terminal table
   - Results are saved to `wallet_checker.db` and retrievable via `./wallet-checker history`

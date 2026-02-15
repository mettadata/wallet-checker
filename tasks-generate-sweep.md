# Plan: Add `generate` and `sweep` CLI Commands

## Context

Add two new CLI commands:
1. **`generate`** — Create a new HD wallet, encrypt its mnemonic with a password, store locally
2. **`sweep`** — Transfer funds from a source mnemonic to the generated destination wallet, keeping only gas fees + 50% buffer on the source

This is a large feature. The plan is phased — **Phases 0-4 form the MVP** (generate + EVM sweep for 7 chains). Phases 5-6 add remaining chains incrementally.

---

## Phase 0: Encryption Foundation — COMPLETED (uncommitted)

Implemented as the "Encrypted Mnemonic Storage" feature. All encryption infra is in place.

**What was built:**

- **Deps added to `Cargo.toml`:** `aes-gcm = "0.10"`, `argon2 = "0.5"`, `rand = "0.8"`
- **New file: `src/crypto/vault.rs`** — encryption/decryption module
  - `EncryptedMnemonic` struct: `{ ciphertext: Vec<u8>, salt: Vec<u8>, nonce: Vec<u8> }`
  - `encrypt_mnemonic(mnemonic, password) -> EncryptedMnemonic` — Argon2id default params → AES-256-GCM (16-byte salt, 12-byte nonce)
  - `decrypt_mnemonic(ciphertext, salt, nonce, password) -> Result<Zeroizing<String>>`
  - 3 unit tests (roundtrip, wrong password, unique salt/nonce)
- **Modified: `src/crypto/mod.rs`** — registered `vault` module
- **Modified: `src/adapters/storage/sqlite.rs`** — wallet storage in existing SQLite DB (not a standalone JSON file as originally planned)
  - New `wallets` table: `label TEXT PK, encrypted_mnemonic BLOB, salt BLOB, nonce BLOB, created_at TEXT`
  - CRUD methods: `save_wallet()`, `get_wallet()`, `get_latest_wallet()`, `list_wallets()`, `delete_wallet()`
  - 4 unit tests
- **Modified: `src/cli.rs`** — added `Wallet` command with `Add`/`List`/`Remove` subcommands, added `--wallet <LABEL>` to `Scan`
- **Modified: `src/main.rs`** — added `run_wallet()` handler, updated `run_scan()` mnemonic resolution:
  - `--stdin` → `--wallet <label>` → latest saved wallet → interactive prompt

**Design differences from original plan:**
- Storage uses the existing SQLite database with a `wallets` table instead of a standalone `~/.wallet-checker/wallet.enc` JSON file. This supports **multiple labeled wallets** (e.g. "main", "cold") rather than a single wallet file.
- Encryption module is at `src/crypto/vault.rs` (not `encryption.rs`) and returns raw bytes rather than a versioned struct — the version/format concern is handled at the storage layer.
- `EncryptionError` variant was **not** added to `DomainError` — vault functions return `String` errors. `TransactionError` and `InsufficientBalance` variants should be added in Phase 2 when sweep traits are introduced.

---

## Phase 0.5: Address Book — Save per-chain destination addresses

Store plain wallet addresses (no mnemonic needed) for use as sweep destinations. This is the simplest way to set a destination — just paste an address for a chain.

**Modified: `src/adapters/storage/sqlite.rs`** — new table in `initialize()`:
```sql
CREATE TABLE IF NOT EXISTS address_book (
    label TEXT NOT NULL,
    chain TEXT NOT NULL,
    address TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (label, chain)
);
```

New storage methods:
- `save_address(label, chain, address)` — INSERT OR REPLACE
- `get_address(label, chain) -> Option<String>` — single address lookup
- `get_addresses(label) -> Vec<(chain, address)>` — all addresses for a label
- `list_address_labels() -> Vec<(label, count, created_at)>` — summary of saved labels
- `delete_address(label, chain)` — remove one entry
- `delete_address_label(label)` — remove all addresses for a label

**Modified: `src/cli.rs`** — new subcommands under `Wallet`:
```
wallet address add <LABEL> --chain <CHAIN> --address <ADDRESS>
wallet address list [LABEL]
wallet address remove <LABEL> [--chain <CHAIN>]
```

**Modified: `src/main.rs`** — dispatch address subcommands.

**How this integrates with sweep (Phase 3):**
When resolving the `--to` destination, the sweep command checks in order:
1. Address book entries for the label (plain addresses — no decryption needed)
2. Encrypted wallet with that label (decrypt mnemonic → derive addresses)

This means `--to cold` works whether "cold" is an address book label or an encrypted wallet label.

**Example flows:**
```sh
# Save a hardware wallet's receive addresses
wallet-checker wallet address add ledger --chain ethereum --address 0xABC...
wallet-checker wallet address add ledger --chain bitcoin --address bc1q...

# List what's saved
wallet-checker wallet address list ledger

# Sweep to those addresses (no mnemonic/password needed for destination)
wallet-checker sweep --to ledger --chains ethereum --dry-run

# Remove a single chain entry
wallet-checker wallet address remove ledger --chain bitcoin

# Remove all entries for a label
wallet-checker wallet address remove ledger
```

---

## Phase 1: `generate` Command

**Modify `src/cli.rs`** — add `Generate { label: Option<String>, force: bool }` variant

**Modify `src/main.rs`** — add `run_generate()`:
1. Check if wallet with label exists (abort or `--force` to overwrite)
2. Generate 24-word mnemonic via `bip39::Mnemonic::generate_in(Language::English, 24)`
3. Prompt for password twice (confirm match) via `rpassword`
4. Derive account-0/index-0 address per chain (reuse existing `AddressDeriver` impls)
5. Encrypt via `vault::encrypt_mnemonic()` + save via `storage.save_wallet(label, ...)`
6. Display mnemonic ONCE with warning, then display destination addresses table
7. Zeroize mnemonic

**Note:** The `wallet add` command already handles step 3+5 for user-provided mnemonics. `generate` differs by creating a *new* mnemonic and displaying addresses.

---

## Phase 2: Domain Traits for Sweep

**Modify `src/domain/error.rs`** — add `TransactionError { chain, message }`, `InsufficientBalance { chain, needed, available }`

**Modify `src/domain/ports.rs`** — add:
```rust
#[async_trait] pub trait FeeEstimator: Send + Sync {
    async fn estimate_transfer_fee(&self, from: &str, to: &str, amount: &str) -> Result<FeeEstimate, DomainError>;
}
#[async_trait] pub trait TransactionBuilder: Send + Sync {
    async fn build_transfer(&self, from: &str, to: &str, amount: &str, signing_key: &[u8], fee: &FeeEstimate) -> Result<SignedTransaction, DomainError>;
}
#[async_trait] pub trait TransactionBroadcaster: Send + Sync {
    async fn broadcast(&self, tx: &SignedTransaction) -> Result<BroadcastResult, DomainError>;
}
```

Extend `ChainHandle` (currently at `ports.rs:84`) with optional fields:
```rust
pub fee_estimator: Option<Box<dyn FeeEstimator>>,
pub tx_builder: Option<Box<dyn TransactionBuilder>>,
pub tx_broadcaster: Option<Box<dyn TransactionBroadcaster>>,
```

**Modify `src/domain/types.rs`** — add: `FeeEstimate`, `SignedTransaction`, `BroadcastResult`, `SweepPlan`, `SweepEntry`, `SweepChainResult`

**New file: `src/domain/sweeper.rs`** — orchestration:
- `build_sweep_plan()` — estimate fees, compute `balance - fee * 1.5`, filter positives
- `execute_sweep()` — derive keys, build txs, broadcast, collect results

---

## Phase 3: `sweep` CLI Command

**Modify `src/cli.rs`** — add:
```rust
Sweep {
    #[arg(long)] chains: Option<String>,
    #[arg(long)] stdin: bool,
    #[arg(long)] dry_run: bool,
    #[arg(long)] from: Option<String>,   // label of source wallet (mnemonic to sweep FROM)
    #[arg(long)] to: Option<String>,     // label of destination wallet (sweep INTO)
    #[arg(long)] scan_id: Option<String>,
},
```

**Modify `src/main.rs`** — add `run_sweep()`:
1. **Resolve source mnemonic** (what to sweep FROM):
   - `--from <label>` → decrypt saved wallet, prompt for its password
   - `--stdin` → read mnemonic from stdin
   - Neither → prompt interactively via rpassword
2. **Resolve destination addresses** (where to sweep TO):
   - `--to <label>` → check address book first (plain addresses, no password needed); if not found, try encrypted wallet (decrypt → derive addresses)
   - Neither → use latest saved wallet; if none saved, error out ("no destination — use `wallet address add` or `wallet add` first")
   - For each chain being swept, a destination address must exist. Chains without a destination address are skipped with a warning.
3. Scan source fresh or load from `--scan-id`
4. For each chain with a positive balance + a destination address: build sweep entry
5. Estimate fees, compute sweep amounts (`balance - fee * 1.5`), filter positives
6. Display dry-run summary table (source address → destination address, amount, estimated fee)
7. If not `--dry-run`: prompt "Proceed? [y/N]", execute, display results

**Example flows:**
```sh
# Sweep to saved addresses (e.g. hardware wallet — no password needed)
wallet-checker sweep --to ledger --chains ethereum --dry-run

# Sweep from saved "hot" wallet to saved "cold" wallet (encrypted mnemonic)
wallet-checker sweep --from hot --to cold --dry-run

# Sweep from interactive mnemonic to address book destination
wallet-checker sweep --to ledger --dry-run

# Sweep from stdin mnemonic to latest saved wallet
echo "abandon ..." | wallet-checker sweep --stdin --dry-run
```

---

## Phase 4: EVM Sweep (7 chains)

All 7 EVM chains share identical tx logic.

**New dep:** `rlp = "0.6"`

**New file: `src/adapters/tx_builders/evm.rs`** — `EvmSweepProvider` implements all 3 sweep traits:
- **Fee:** `eth_gasPrice` / EIP-1559 fees, gas limit = 21000 for native transfer
- **Build:** EIP-1559 type-2 tx, RLP encode, sign with `k256::ecdsa::SigningKey`
- **Broadcast:** `eth_sendRawTransaction` via existing RPC endpoints
- **Nonce:** `eth_getTransactionCount(addr, "pending")`

**Modify `src/main.rs`** — wire `EvmSweepProvider` into all 7 EVM `ChainHandle`s

---

## Phase 5: UTXO Chains (Bitcoin, Litecoin, Dogecoin)

**New files under `src/adapters/tx_builders/`:**
- `bitcoin.rs` — fetch UTXOs (Blockstream API), build tx consuming all → single output, sign per address type (P2PKH/P2WPKH/P2TR) using `bitcoin` crate, broadcast via POST `/tx`
- `litecoin.rs` — same pattern, different network params
- `dogecoin.rs` — P2PKH only

---

## Phase 6: Remaining Chains (incremental)

Each gets a file under `src/adapters/tx_builders/`:

| Chain | Key approach |
|-------|-------------|
| Solana | SystemProgram::Transfer, Ed25519, `sendTransaction` RPC |
| Cosmos/Osmosis | MsgSend, Amino JSON or protobuf, `broadcastTx` REST |
| XRP | Payment tx, `submit` RPC |
| TRON | `createtransaction` → sign → `broadcasttransaction` |
| Cardano | CBOR tx, UTXO model, Icarus signing |
| TON | Wallet v4R2, BOC serialization, `sendBoc` |
| Polkadot | SCALE encoding, `author_submitExtrinsic` |
| NEAR | Borsh serialization, `broadcast_tx_commit` |
| SUI | `pay_sui`, `executeTransactionBlock` |
| Aptos | Transfer payload, `submit_transaction` REST |

---

## Files Summary

**Already modified (Phase 0):** `Cargo.toml`, `src/crypto/mod.rs`, `src/adapters/storage/sqlite.rs`, `src/cli.rs`, `src/main.rs`

**Already created (Phase 0):** `src/crypto/vault.rs`

**Still to modify:** `src/domain/error.rs`, `src/domain/ports.rs`, `src/domain/types.rs`, `src/domain/mod.rs`

**Still to create:** `src/domain/sweeper.rs`, `src/adapters/tx_builders/mod.rs`, `src/adapters/tx_builders/evm.rs`, plus one file per chain in phases 5-6

## Verification

1. `cargo test` — all existing + new unit tests pass
2. `cargo r -- generate` — generates wallet, shows mnemonic + addresses, saves encrypted file
3. `cargo r -- wallet list` — shows saved wallets
4. `cargo r -- wallet address add ledger --chain ethereum --address 0x...` — saves a plain address
5. `cargo r -- wallet address list` — shows saved address book entries
6. `cargo r -- sweep --to ledger --dry-run` — sweeps to address book destination (no password needed)
7. `cargo r -- sweep --from hot --to cold --dry-run` — wallet-to-wallet sweep
8. `cargo r -- sweep --chains ethereum --dry-run` — single-chain dry run
9. Manual testnet test with small funds

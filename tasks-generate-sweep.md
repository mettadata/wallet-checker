# Plan: Add `generate` and `sweep` CLI Commands

## Context

Add two new CLI commands:
1. **`generate`** — Create a new HD wallet, encrypt its mnemonic with a password, store locally
2. **`sweep`** — Transfer funds from a source mnemonic to the generated destination wallet, keeping only gas fees + 50% buffer on the source

This is a large feature. The plan is phased — **Phases 0-4 form the MVP** (generate + EVM sweep for 7 chains). Phases 5-6 add remaining chains incrementally.

---

## Phase 0: Encryption Foundation

**New deps in `Cargo.toml`:** `aes-gcm = "0.10"`, `argon2 = "0.5"`, `rand = "0.8"`

**New file: `src/crypto/encryption.rs`**
- `EncryptedWallet` struct: `{ version: u8, salt: [u8;32], nonce: [u8;12], ciphertext: Vec<u8> }`
- `encrypt_mnemonic(mnemonic, password) -> Result<EncryptedWallet>` — Argon2id (64MB, 3 iters) → AES-256-GCM
- `decrypt_mnemonic(wallet, password) -> Result<Zeroizing<String>>`

**New file: `src/adapters/storage/wallet_store.rs`**
- `WalletStore { path: PathBuf }` — default `~/.wallet-checker/wallet.enc`
- `save()`, `load()`, `exists()` — JSON file, `chmod 600`

**Modify: `src/domain/error.rs`** — add `EncryptionError(String)`, `TransactionError { chain, message }`, `InsufficientBalance { chain, needed, available }`

**Modify:** `src/crypto/mod.rs`, `src/adapters/storage/mod.rs` — register new modules

---

## Phase 1: `generate` Command

**Modify `src/cli.rs`** — add `Generate { wallet_path: Option<PathBuf> }` variant

**Modify `src/main.rs`** — add `run_generate()`:
1. Check if wallet exists (abort or `--force` to overwrite)
2. Generate 24-word mnemonic via `bip39::Mnemonic::generate_in(Language::English, 24)`
3. Prompt for password twice (confirm match) via `rpassword`
4. Derive account-0/index-0 address per chain (reuse existing `AddressDeriver` impls)
5. Encrypt + save to `~/.wallet-checker/wallet.enc`
6. Display mnemonic ONCE with warning, then display destination addresses table
7. Zeroize mnemonic

---

## Phase 2: Domain Traits for Sweep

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
    #[arg(long)] wallet_path: Option<PathBuf>,
    #[arg(long)] scan_id: Option<String>,
},
```

**Modify `src/main.rs`** — add `run_sweep()`:
1. Load + decrypt destination wallet (prompt for wallet password)
2. Read source mnemonic (rpassword or stdin, same as `scan`)
3. Scan fresh or load from `--scan-id`
4. Estimate fees, compute sweep amounts per chain
5. Display dry-run summary table
6. If not `--dry-run`: prompt "Proceed? [y/N]", execute, display results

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

**Modified:** `Cargo.toml`, `src/domain/error.rs`, `src/domain/ports.rs`, `src/domain/types.rs`, `src/domain/mod.rs`, `src/crypto/mod.rs`, `src/cli.rs`, `src/main.rs`, `src/adapters/mod.rs`, `src/adapters/storage/mod.rs`

**New:** `src/crypto/encryption.rs`, `src/adapters/storage/wallet_store.rs`, `src/domain/sweeper.rs`, `src/adapters/tx_builders/mod.rs`, `src/adapters/tx_builders/evm.rs`, plus one file per chain in phases 5-6

## Verification

1. `cargo test` — all existing + new unit tests pass
2. `cargo r -- generate` — generates wallet, shows mnemonic + addresses, saves encrypted file
3. `cargo r -- sweep --dry-run` — scans source, shows plan without executing
4. `cargo r -- sweep --chains ethereum --dry-run` — single-chain dry run
5. Manual testnet test with small funds

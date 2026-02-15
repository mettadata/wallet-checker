# Database Schema

wallet-checker uses SQLite for persistence. The default database file is `wallet_checker.db` (configurable via `config.toml`).

## Entity-Relationship Diagram

```
┌──────────────────┐
│    wallets       │
│──────────────────│
│ label (PK)       │◄─────────────────────────────────────────────┐
│ encrypted_mnem.  │                                              │
│ salt             │                                              │
│ nonce            │                                              │
│ created_at       │                                              │
└──────────────────┘                                              │
                                                                  │ wallet_id (FK)
┌──────────────┐       ┌──────────────────┐       ┌──────────────────┐
│    scans     │       │    addresses     │       │    balances      │
│──────────────│       │──────────────────│       │──────────────────│
│ scan_id (PK) │◄──┬───│ scan_id (FK)     │   ┌───│ scan_id (FK)     │
│ timestamp    │   │   │ wallet_id (FK)   │   │   │ wallet_id (FK)   │
│ status       │   │   │ chain            │   │   │ chain            │
│ wallet_id(FK)│───┤   │ address          │───┼──►│ address          │
│              │   │   │ derivation_path  │   │   │ native_balance   │
│              │   │   │ address_type     │   │   │ native_symbol    │
│              │   │   │ account_index    │   │   └──────────────────┘
│              │   │   │ address_index    │   │
│              │   │   └──────────────────┘   │   ┌──────────────────┐
│              │   │                          │   │     tokens       │
│              │   │   ┌──────────────────┐   │   │──────────────────│
│              │   ├───│ scan_progress    │   ├───│ scan_id (FK)     │
│              │   │   │──────────────────│   │   │ wallet_id (FK)   │
│              │   │   │ scan_id (FK)     │   │   │ chain            │
│              │   │   │ wallet_id (FK)   │   │   │ address          │
│              │   │   │ chain_name       │   │   │ token_name       │
│              │   │   │ scanned_at       │   │   │ token_symbol     │
│              │   │   └──────────────────┘   │   │ contract_address │
│              │   │                          │   │ balance          │
│              │   │   ┌──────────────────┐   │   │ decimals         │
│              │   └───│     nfts         │   │   └──────────────────┘
│              │       │──────────────────│   │
└──────────────┘       │ scan_id (FK)     │   │
                       │ wallet_id (FK)   │   │
                       │ chain            │   │
                       │ address          │───┘
                       │ collection_name  │
                       │ token_id         │
                       │ contract_address │
                       └──────────────────┘

┌──────────────────┐
│  address_book    │
│──────────────────│
│ label (PK)       │
│ chain (PK)       │
│ address          │
│ created_at       │
└──────────────────┘
```

## Tables

### `scans`

Top-level record for each wallet scan session.

| Column      | Type | Constraints              | Description                                       |
|-------------|------|--------------------------|---------------------------------------------------|
| `scan_id`   | TEXT | PRIMARY KEY              | UUID identifying the scan                         |
| `timestamp` | TEXT | NOT NULL                 | ISO 8601 / RFC 3339 timestamp of when scan began  |
| `status`    | TEXT | NOT NULL DEFAULT 'completed' | `in_progress` while scanning, `completed` when done |
| `wallet_id` | TEXT | FK → wallets(label)      | Label of the wallet this scan was run against (nullable) |

### `addresses`

Every derived address that showed on-chain activity during a scan.

| Column           | Type    | Constraints                     | Description                                            |
|------------------|---------|---------------------------------|--------------------------------------------------------|
| `id`             | INTEGER | PRIMARY KEY AUTOINCREMENT       | Row ID                                                 |
| `scan_id`        | TEXT    | NOT NULL, FK → scans(scan_id)   | Parent scan                                            |
| `wallet_id`      | TEXT    | FK → wallets(label)             | Label of the wallet (nullable)                         |
| `chain`          | TEXT    | NOT NULL                        | Chain name (e.g. `Ethereum`, `Bitcoin`, `Solana`)       |
| `address`        | TEXT    | NOT NULL                        | Derived wallet address                                 |
| `derivation_path`| TEXT    | NOT NULL                        | BIP-44/SLIP-0010 path (e.g. `m/44'/60'/0'/0/0`)        |
| `address_type`   | TEXT    | nullable                        | Address format variant (e.g. `legacy`, `native_segwit`, `taproot`) |
| `account_index`  | INTEGER | NOT NULL                        | BIP-44 account index (`a` in `m/44'/coin'/a'/...`)      |
| `address_index`  | INTEGER | NOT NULL                        | BIP-44 address index (`i` in `.../0/i`)                 |

### `balances`

Native coin balance for each address found during a scan.

| Column          | Type    | Constraints                     | Description                                      |
|-----------------|---------|---------------------------------|--------------------------------------------------|
| `id`            | INTEGER | PRIMARY KEY AUTOINCREMENT       | Row ID                                           |
| `scan_id`       | TEXT    | NOT NULL, FK → scans(scan_id)   | Parent scan                                      |
| `wallet_id`     | TEXT    | FK → wallets(label)             | Label of the wallet (nullable)                   |
| `chain`         | TEXT    | NOT NULL                        | Chain name                                       |
| `address`       | TEXT    | NOT NULL                        | Wallet address                                   |
| `native_balance`| TEXT    | NOT NULL                        | Balance in smallest unit (wei, satoshi, lamports) |
| `native_symbol` | TEXT    | NOT NULL                        | Ticker symbol (ETH, BTC, SOL, etc.)              |

**Note:** Balances are stored as strings to avoid floating-point precision issues with large integers (e.g. wei values up to 10^18+).

### `tokens`

ERC-20 / SPL / fungible token balances found at each address.

| Column            | Type    | Constraints                     | Description                                    |
|-------------------|---------|---------------------------------|------------------------------------------------|
| `id`              | INTEGER | PRIMARY KEY AUTOINCREMENT       | Row ID                                         |
| `scan_id`         | TEXT    | NOT NULL, FK → scans(scan_id)   | Parent scan                                    |
| `wallet_id`       | TEXT    | FK → wallets(label)             | Label of the wallet (nullable)                 |
| `chain`           | TEXT    | NOT NULL                        | Chain name                                     |
| `address`         | TEXT    | NOT NULL                        | Wallet address holding the token               |
| `token_name`      | TEXT    | nullable                        | Human-readable token name (e.g. `USD Coin`)    |
| `token_symbol`    | TEXT    | NOT NULL                        | Token ticker (e.g. `USDC`)                     |
| `contract_address`| TEXT    | NOT NULL                        | Token contract / mint address                  |
| `balance`         | TEXT    | NOT NULL                        | Raw balance (before applying `decimals`)       |
| `decimals`        | INTEGER | NOT NULL                        | Token decimals (6 for USDC, 18 for most ERC-20)|

### `nfts`

NFTs (ERC-721, ERC-1155) found at each address.

| Column            | Type    | Constraints                     | Description                           |
|-------------------|---------|---------------------------------|---------------------------------------|
| `id`              | INTEGER | PRIMARY KEY AUTOINCREMENT       | Row ID                                |
| `scan_id`         | TEXT    | NOT NULL, FK → scans(scan_id)   | Parent scan                           |
| `wallet_id`       | TEXT    | FK → wallets(label)             | Label of the wallet (nullable)        |
| `chain`           | TEXT    | NOT NULL                        | Chain name                            |
| `address`         | TEXT    | NOT NULL                        | Wallet address holding the NFT        |
| `collection_name` | TEXT    | nullable                        | NFT collection name                   |
| `token_id`        | TEXT    | NOT NULL                        | Token ID within the collection        |
| `contract_address`| TEXT    | NOT NULL                        | NFT contract address                  |

### `scan_progress`

Tracks which chains have been scanned within a given scan session. Used for resumable scans — if a scan is interrupted, it can skip already-completed chains.

| Column       | Type | Constraints                                    | Description                               |
|--------------|------|------------------------------------------------|-------------------------------------------|
| `scan_id`    | TEXT | NOT NULL, FK → scans(scan_id), PK (composite)  | Parent scan                               |
| `wallet_id`  | TEXT | FK → wallets(label)                             | Label of the wallet (nullable)            |
| `chain_name` | TEXT | NOT NULL, PK (composite)                        | Chain name that was scanned               |
| `scanned_at` | TEXT | NOT NULL                                        | ISO 8601 timestamp when this chain finished |

### `wallets`

Encrypted mnemonic vault. Mnemonics are encrypted with AES-256-GCM using an Argon2-derived key from a user-provided password. Private key material is never stored in plaintext.

| Column              | Type | Constraints  | Description                                   |
|---------------------|------|--------------|-----------------------------------------------|
| `label`             | TEXT | PRIMARY KEY  | User-assigned wallet name (e.g. `main`, `hw`) |
| `encrypted_mnemonic`| BLOB | NOT NULL     | AES-256-GCM ciphertext of the BIP-39 mnemonic |
| `salt`              | BLOB | NOT NULL     | 16-byte random salt for Argon2 key derivation  |
| `nonce`             | BLOB | NOT NULL     | 12-byte random nonce for AES-256-GCM           |
| `created_at`        | TEXT | NOT NULL     | ISO 8601 timestamp                             |

### `address_book`

User-curated address labels for sweep destinations or monitoring.

| Column      | Type | Constraints                  | Description                              |
|-------------|------|------------------------------|------------------------------------------|
| `label`     | TEXT | NOT NULL, PK (composite)     | Descriptive name (e.g. `ledger`, `cold`) |
| `chain`     | TEXT | NOT NULL, PK (composite)     | Chain name                               |
| `address`   | TEXT | NOT NULL                     | Destination address                      |
| `created_at`| TEXT | NOT NULL                     | ISO 8601 timestamp                       |

## Relationships

- **wallets → scans/addresses/balances/tokens/nfts/scan_progress**: `wallet_id` FK on all 6 scan-related tables links each scan and its data back to the originating wallet. Nullable — scans from stdin or interactive input have no wallet association.
- **scans → addresses**: One scan produces many addresses (one per active derivation path found).
- **scans → balances**: One balance row per address per scan.
- **scans → tokens**: Zero or more token balances per address per scan.
- **scans → nfts**: Zero or more NFTs per address per scan.
- **scans → scan_progress**: One row per chain scanned, enabling resume.
- **addresses ↔ balances/tokens/nfts**: Joined by `(scan_id, chain, address)` — no explicit foreign key, joined in application code.
- **address_book** is standalone — not tied to scans or wallets.

## Query Patterns

### Get all results for the latest scan

```sql
SELECT a.chain, a.address, a.derivation_path, b.native_balance, b.native_symbol
FROM addresses a
JOIN balances b ON a.scan_id = b.scan_id AND a.chain = b.chain AND a.address = b.address
WHERE a.scan_id = (SELECT scan_id FROM scans ORDER BY timestamp DESC LIMIT 1)
ORDER BY a.chain, a.account_index, a.address_index;
```

### Get all scans for a specific wallet

```sql
SELECT scan_id, timestamp, status
FROM scans
WHERE wallet_id = ?
ORDER BY timestamp DESC;
```

### Get token holdings for an address

```sql
SELECT token_symbol, token_name, balance, decimals, contract_address
FROM tokens
WHERE scan_id = ? AND address = ?
ORDER BY token_symbol;
```

### List all scans with address counts

```sql
SELECT s.scan_id, s.timestamp, s.status, s.wallet_id,
       COUNT(DISTINCT a.address) AS addr_count,
       GROUP_CONCAT(DISTINCT a.chain) AS chains
FROM scans s
LEFT JOIN addresses a ON s.scan_id = a.scan_id
GROUP BY s.scan_id
ORDER BY s.timestamp DESC;
```

### Check resume progress for an in-progress scan

```sql
SELECT chain_name, scanned_at
FROM scan_progress
WHERE scan_id = ?
ORDER BY scanned_at;
```

## Security Notes

- Only public addresses and balances are stored — never private keys or seed phrases.
- The `wallets` table stores encrypted mnemonics only. Decryption requires the user's password at runtime.
- The encryption uses AES-256-GCM with a 16-byte random salt and 12-byte random nonce. The key is derived via Argon2 from the user's password.
- The database file should be protected with appropriate filesystem permissions.

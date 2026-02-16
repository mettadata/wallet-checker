# Supported Chains

wallet-checker supports **27 chains** across 4 cryptographic curves. With multi-address-type chains (Bitcoin, Litecoin), there are **39 total chain handles** registered.

## Overview

| Capability | Count |
|---|---|
| Total chains | 27 |
| Sweep support | 25 |
| Token detection | 13 (10 EVM + Solana + Cosmos Hub + Osmosis) |
| NFT detection | 10 (EVM only, requires Etherscan API key) |
| Scan-only (no sweep) | 6 (Zcash, Stellar, Algorand, Hedera, Bittensor, Monero) |

---

## EVM Chains

All 10 EVM chains share a single deriver (`EvmDeriver`) parameterized by chain name, symbol, and chain ID. They all derive the same addresses from `m/44'/60'/account'/0/index` using **secp256k1**.

| Chain | Symbol | Chain ID | Default RPC | Sweep | Tokens | NFTs |
|---|---|---|---|---|---|---|
| Ethereum | ETH | 1 | `ethereum-rpc.publicnode.com` | Yes | Yes | Yes |
| Polygon | MATIC | 137 | `polygon-bor-rpc.publicnode.com` | Yes | Yes | Yes |
| Arbitrum | ETH | 42161 | `arbitrum-rpc.publicnode.com` | Yes | Yes | Yes |
| BSC | BNB | 56 | `bsc-rpc.publicnode.com` | Yes | Yes | Yes |
| Avalanche | AVAX | 43114 | `avalanche-c-chain-rpc.publicnode.com` | Yes | Yes | Yes |
| Optimism | ETH | 10 | `optimism-rpc.publicnode.com` | Yes | Yes | Yes |
| Base | ETH | 8453 | `base-rpc.publicnode.com` | Yes | Yes | Yes |
| Cronos | CRO | 25 | `evm.cronos.org` | Yes | Yes | Yes |
| Mantle | MNT | 5000 | `rpc.mantle.xyz` | Yes | Yes | Yes |
| Ethereum Classic | ETC | 61 | `etc.rivet.link` | Yes | Yes | Yes |

**Limitations:**
- Token and NFT detection requires an Etherscan V2 API key set in config. Without it, only native balances are fetched via JSON-RPC.
- All EVM chains use coin type 60 (`m/44'/60'`), so the same addresses appear on every chain.

---

## Bitcoin

4 address types, all using **secp256k1** (BIP-32). Bitcoin also scans change addresses (`m/.../1/index`).

| Address Type | BIP Purpose | Path | Format | Sweep |
|---|---|---|---|---|
| Legacy (P2PKH) | 44 | `m/44'/0'/a'/0/i` | `1...` | Yes |
| SegWit (P2SH-P2WPKH) | 49 | `m/49'/0'/a'/0/i` | `3...` | No |
| Native SegWit (P2WPKH) | 84 | `m/84'/0'/a'/0/i` | `bc1q...` | Yes |
| Taproot (P2TR) | 86 | `m/86'/0'/a'/0/i` | `bc1p...` | Yes |

**API:** Blockstream (`blockstream.info/api`)

**Limitations:**
- SegWit (P2SH-P2WPKH) is scan-only; sweep not yet implemented for this address type.

---

## Litecoin

2 address types, **secp256k1** (BIP-32). Also scans change addresses.

| Address Type | BIP Purpose | Path | Format | Sweep |
|---|---|---|---|---|
| Legacy (P2PKH) | 44 | `m/44'/2'/a'/0/i` | `L...` / `M...` | Yes |
| Native SegWit (P2WPKH) | 84 | `m/84'/2'/a'/0/i` | `ltc1q...` | Yes |

**API:** Litecoin Space (`litecoinspace.org/api`)

---

## Other UTXO Chains

| Chain | Symbol | Coin Type | Path | Format | Sweep | API |
|---|---|---|---|---|---|---|
| Dogecoin | DOGE | 3 | `m/44'/3'/a'/0/i` | `D...` (P2PKH) | Yes | BlockCypher |
| Bitcoin Cash | BCH | 145 | `m/44'/145'/a'/0/i` | `1...` (P2PKH) | Yes | BlockCypher |
| Zcash | ZEC | 133 | `m/44'/133'/a'/0/i` | `t1...` (transparent) | No | Blockbook NowNodes |
| Kaspa | KAS | 111111 | `m/44'/111111'/a'/0/i` | `kaspa1q...` (Schnorr) | Yes | `api.kaspa.org` |

**Limitations:**
- **Zcash:** Transparent addresses only. No shielded (z-addr) support. Sweep not implemented.
- **Bitcoin Cash:** Legacy format only; no CashAddr encoding.

---

## Cosmos Ecosystem

All use **secp256k1** with Bech32 address encoding.

| Chain | Symbol | Coin Type | HRP | Path | Sweep | Tokens | API |
|---|---|---|---|---|---|---|---|
| Cosmos Hub | ATOM | 118 | `cosmos` | `m/44'/118'/a'/0/i` | Yes | Yes | `rest.cosmos.directory/cosmoshub` |
| Osmosis | OSMO | 118 | `osmo` | `m/44'/118'/a'/0/i` | Yes | Yes | `rest.cosmos.directory/osmosis` |
| THORChain | RUNE | 931 | `thor` | `m/44'/931'/a'/0/i` | Yes | No | `thornode.ninerealms.com` |

**Limitations:**
- Cosmos Hub and Osmosis share coin type 118 — same underlying key, different bech32 prefix.
- Token detection on Cosmos/Osmosis returns delegated/staking balances via REST, not IBC tokens.

---

## Other secp256k1 Chains

| Chain | Symbol | Coin Type | Path | Format | Sweep | API |
|---|---|---|---|---|---|---|
| XRP | XRP | 144 | `m/44'/144'/a'/0/i` | `r...` (Base58Check) | Yes | `s1.ripple.com:51234` |
| TRON | TRX | 195 | `m/44'/195'/a'/0/i` | `T...` (Base58Check) | Yes | `api.trongrid.io` |

---

## Ed25519 Chains (SLIP-0010)

These chains derive keys using SLIP-0010 Ed25519 from the BIP-39 seed.

| Chain | Symbol | Coin Type | Path | Format | Sweep | Tokens | API |
|---|---|---|---|---|---|---|---|
| Solana | SOL | 501 | `m/44'/501'/a'/0'` | Base58 (32-byte pubkey) | Yes | Yes | `api.mainnet-beta.solana.com` |
| TON | TON | 607 | `m/44'/607'/a'` | Base64url (v4R2 wallet) | Yes | No | `toncenter.com/api/v2` |
| Polkadot | DOT | 354 | `m/44'/354'/a'/0'/i'` | SS58 prefix 0 (`1...`) | Yes | No | Parity Sidecar |
| Bittensor | TAO | 354 | `m/44'/354'/a'/0'/i'` | SS58 prefix 42 (`5...`) | No | No | OnFinality Sidecar |
| NEAR | NEAR | 397 | `m/44'/397'/a'/0'` | Hex pubkey (implicit) | Yes | No | `rpc.mainnet.near.org` |
| SUI | SUI | 784 | `m/44'/784'/a'/0'/i'` | `0x...` (BLAKE2b-256) | Yes | No | `fullnode.mainnet.sui.io` |
| Aptos | APT | 637 | `m/44'/637'/a'/0'/i'` | `0x...` (SHA3-256) | Yes | No | `fullnode.mainnet.aptoslabs.com/v1` |
| Stellar | XLM | 148 | `m/44'/148'/a'` | StrKey (`G...`) | No | No | `horizon.stellar.org` |
| Algorand | ALGO | 283 | `m/44'/283'/a'/0'` | Base32 (58-char) | No | No | `mainnet-api.algonode.cloud` |
| Hedera | HBAR | 3030 | `m/44'/3030'/a'/0'` | Hex pubkey (`0x...`) | No | No | Hedera Mirror Node |

**Limitations:**
- **Solana, TON, NEAR, Stellar, Algorand, Hedera:** One address per account (no address index iteration). Scanner increments account index only.
- **Polkadot and Bittensor** share coin type 354 but use different SS58 prefixes. Both use all-hardened derivation paths.
- **Bittensor:** Scan-only; no sweep support.
- **Stellar:** Scan-only; no sweep support.
- **Algorand:** Scan-only; no sweep support.
- **Hedera:** Scan-only. The deriver returns a hex-encoded public key, not a Hedera account ID (e.g. `0.0.12345`). The provider performs a Mirror Node lookup by public key to find associated accounts.
- **TON:** Derives v4R2 wallet contract addresses only.

---

## Ed25519-BIP32 (Icarus)

| Chain | Symbol | Coin Type | Path | Format | Sweep | API |
|---|---|---|---|---|---|---|
| Cardano | ADA | 1815 | `m/1852'/1815'/a'/0/i` | Bech32 (`addr1...`) | Yes | `api.koios.rest/api/v1` |

**Limitations:**
- Uses raw mnemonic **entropy** instead of BIP-39 seed (Icarus derivation). This is the only chain with `uses_entropy() = true`.
- Shelley base addresses only (payment key + staking key). Byron-era addresses are not derived.

---

## Ed25519 + CryptoNote

| Chain | Symbol | Coin Type | Path | Format | Sweep | API |
|---|---|---|---|---|---|---|
| Monero | XMR | 128 | `m/44'/128'/a'` | Monero Base58 (`4...`, 95-char) | No | `xmrchain.net/api` |

**Limitations:**
- **Scan-only.** Monero is a privacy coin; actual balance lookups require the private view key. The provider derives addresses but cannot check balances from a public explorer. The scanner will still record derived addresses but balances will show as `0`.
- No sweep support.

---

## Derivation Curve Summary

| Curve | Chains |
|---|---|
| **secp256k1** (BIP-32) | Ethereum (x10 EVM), Bitcoin, Litecoin, Dogecoin, Bitcoin Cash, Zcash, Kaspa, Cosmos Hub, Osmosis, THORChain, XRP, TRON |
| **Ed25519** (SLIP-0010) | Solana, TON, Polkadot, Bittensor, NEAR, SUI, Aptos, Stellar, Algorand, Hedera |
| **Ed25519-BIP32** (Icarus) | Cardano |
| **Ed25519 + CryptoNote** | Monero |

---

## Scanner Behavior

The scanner uses BIP-44 gap-limit scanning by default:

- Iterates account indices `0..max_accounts` (default 5).
- For each account, iterates address indices until `gap_limit` consecutive empty addresses are seen (default 20).
- **Change addresses:** Bitcoin and Litecoin also scan the change path (`m/.../1/index`) in addition to the receive path (`m/.../0/index`).
- **Single-address chains:** Chains like Solana, TON, NEAR, Stellar, Algorand, and Hedera derive one address per account (no address index iteration).
- **Entropy-based:** Cardano receives raw mnemonic entropy instead of the BIP-39 seed.

## Rate Limiting

All API providers use a shared `RateLimitedClient` backed by the `governor` crate. Default rate limits are per-chain and configurable in `config.toml`. The defaults are suitable for public API endpoints.

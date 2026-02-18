#!/usr/bin/env node
/**
 * Verify Hedera key derivation against the official Hedera JS SDK.
 *
 * Usage:
 *   npm install @hashgraph/sdk   # one-time
 *   node tests/fixtures/verify_hedera.mjs [mnemonic]
 *
 * Defaults to the standard BIP-39 test mnemonic if none provided.
 */

import { Mnemonic } from "@hashgraph/sdk";

const mnemonic =
  process.argv.slice(2).join(" ") ||
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const m = await Mnemonic.fromString(mnemonic);

// Standard (5-level): m/44'/3030'/0'/0'/index'  — current SDK method
const std = await m.toStandardEd25519PrivateKey("", 0);
console.log("Standard (m/44'/3030'/0'/0'/0')");
console.log("  Public key (DER):", std.publicKey.toStringDer());
console.log("  Public key (raw):", std.publicKey.toStringRaw());
console.log();

// Deprecated (4-level): default indices [44, 3030, 0, 0]
try {
  const leg = await m.toEd25519PrivateKey("");
  console.log("Legacy (m/44'/3030'/0'/0' — default)");
  console.log("  Public key (DER):", leg.publicKey.toStringDer());
  console.log("  Public key (raw):", leg.publicKey.toStringRaw());
} catch (e) {
  console.log("Legacy derivation not available:", e.message);
}

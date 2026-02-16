use crate::crypto::derivation::{compressed_pubkey, derive_bip44_key};
use crate::domain::error::DomainError;
use crate::domain::ports::AddressDeriver;
use crate::domain::types::WalletAddress;

/// Kaspa address deriver.
///
/// Kaspa uses secp256k1 keys with a custom bech32-encoded address format:
///   - Derivation path: m/44'/111111'/account'/0/index (BIP-44, coin_type = 111111)
///   - Address: "kaspa:" prefix + custom bech32 encoding of (version byte + x-only pubkey)
///   - Uses Bitcoin Cash-style polymod checksum (8 chars) instead of standard bech32 (6 chars)
///   - The x-only pubkey is the compressed pubkey with the 02/03 prefix byte stripped
pub struct KaspaDeriver;

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const REV_CHARSET: [u8; 123] = [
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 15, 100, 10, 17, 21, 20, 26, 30, 7, 5, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    29, 100, 24, 13, 25, 9, 8, 23, 100, 18, 22, 31, 27, 19, 100, 1, 0, 3, 16, 11, 28, 12, 14, 6, 4,
    2,
];

/// Kaspa polymod checksum (Bitcoin Cash-style, 40-bit)
fn polymod(values: impl Iterator<Item = u8>) -> u64 {
    let mut c = 1u64;
    for d in values {
        let c0 = c >> 35;
        c = ((c & 0x07ffffffff) << 5) ^ (d as u64);
        if c0 & 0x01 != 0 {
            c ^= 0x98f2bc8e61;
        }
        if c0 & 0x02 != 0 {
            c ^= 0x79b76d99e2;
        }
        if c0 & 0x04 != 0 {
            c ^= 0xf33e5fb3c4;
        }
        if c0 & 0x08 != 0 {
            c ^= 0xae2eabe2a8;
        }
        if c0 & 0x10 != 0 {
            c ^= 0x1e4f43e470;
        }
    }
    c ^ 1
}

/// Convert 8-bit byte array to 5-bit array with right padding
fn conv8to5(payload: &[u8]) -> Vec<u8> {
    let padding = if payload.len().is_multiple_of(5) {
        0
    } else {
        1
    };
    let mut five_bit = vec![0u8; payload.len() * 8 / 5 + padding];
    let mut current_idx = 0;
    let mut buff = 0u16;
    let mut bits = 0;
    for c in payload.iter() {
        buff = (buff << 8) | *c as u16;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            five_bit[current_idx] = (buff >> bits) as u8;
            buff &= (1 << bits) - 1;
            current_idx += 1;
        }
    }
    if bits > 0 {
        five_bit[current_idx] = (buff << (5 - bits)) as u8;
    }
    five_bit
}

/// Convert 5-bit array to 8-bit array, ignoring right-side padding
fn conv5to8(payload: &[u8]) -> Vec<u8> {
    let mut eight_bit = vec![0u8; payload.len() * 5 / 8];
    let mut current_idx = 0;
    let mut buff = 0u16;
    let mut bits = 0;
    for c in payload.iter() {
        buff = (buff << 5) | *c as u16;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            eight_bit[current_idx] = (buff >> bits) as u8;
            buff &= (1 << bits) - 1;
            current_idx += 1;
        }
    }
    eight_bit
}

fn checksum(payload: &[u8], prefix: impl Iterator<Item = u8>) -> u64 {
    polymod(
        prefix
            .chain([0u8])
            .chain(payload.iter().copied())
            .chain([0u8; 8]),
    )
}

/// Encode a Kaspa address from version byte and payload
pub(crate) fn encode_kaspa_address(prefix: &str, version: u8, payload: &[u8]) -> String {
    let data = [&[version], payload].concat();
    let fivebit_payload = conv8to5(&data);
    let fivebit_prefix = prefix.as_bytes().iter().map(|c| c & 0x1f);

    let cs = checksum(&fivebit_payload, fivebit_prefix);
    let checksum_5bit = conv8to5(&cs.to_be_bytes()[3..]);

    let encoded: String = fivebit_payload
        .iter()
        .chain(checksum_5bit.iter())
        .map(|c| CHARSET[*c as usize] as char)
        .collect();

    format!("{}:{}", prefix, encoded)
}

/// Decode a Kaspa address, returning (version_byte, payload_bytes).
pub(crate) fn decode_kaspa_address(address: &str) -> Result<(u8, Vec<u8>), String> {
    let (prefix, encoded) = address.split_once(':').ok_or("Missing ':' separator")?;

    // Convert from charset to 5-bit values
    let address_u5: Vec<u8> = encoded
        .as_bytes()
        .iter()
        .map(|b| {
            let idx = *b as usize;
            if idx >= REV_CHARSET.len() {
                return Err(format!("Invalid character '{}'", *b as char));
            }
            let val = REV_CHARSET[idx];
            if val == 100 {
                return Err(format!("Invalid character '{}'", *b as char));
            }
            Ok(val)
        })
        .collect::<Result<_, _>>()?;

    if address_u5.len() < 8 {
        return Err("Address too short".to_string());
    }

    let (payload_u5, checksum_u5) = address_u5.split_at(address_u5.len() - 8);
    let fivebit_prefix = prefix.as_bytes().iter().map(|c| c & 0x1f);

    // Verify checksum
    let expected = u64::from_be_bytes(
        [vec![0u8; 3], conv5to8(checksum_u5)]
            .concat()
            .try_into()
            .map_err(|_| "Bad checksum size")?,
    );

    if checksum(payload_u5, fivebit_prefix) != expected {
        return Err("Bad checksum".to_string());
    }

    let payload_u8 = conv5to8(payload_u5);
    if payload_u8.is_empty() {
        return Err("Empty payload".to_string());
    }

    Ok((payload_u8[0], payload_u8[1..].to_vec()))
}

impl Default for KaspaDeriver {
    fn default() -> Self {
        Self::new()
    }
}

impl KaspaDeriver {
    pub fn new() -> Self {
        Self
    }
}

impl AddressDeriver for KaspaDeriver {
    fn chain_name(&self) -> &str {
        "Kaspa"
    }

    fn chain_symbol(&self) -> &str {
        "KAS"
    }

    fn supports_address_index_iteration(&self) -> bool {
        true
    }

    fn derive_address(
        &self,
        seed: &[u8],
        account_index: u32,
        address_index: u32,
    ) -> Result<WalletAddress, DomainError> {
        // Derive secp256k1 key at m/44'/111111'/account'/0/index
        let key = derive_bip44_key(seed, 44, 111111, account_index, 0, address_index)?;

        // Get compressed public key (33 bytes: 02/03 prefix + 32-byte x coordinate)
        let compressed = compressed_pubkey(&key);

        // X-only pubkey: drop the 02/03 prefix byte, keeping the 32-byte x coordinate
        let x_only_pubkey = &compressed[1..];

        // Version byte 0x00 = P2PK (pay to public key)
        let address = encode_kaspa_address("kaspa", 0x00, x_only_pubkey);

        Ok(WalletAddress {
            chain: "Kaspa".to_string(),
            address,
            derivation_path: format!("m/44'/111111'/{}'/0/{}", account_index, address_index),
            address_type: Some("p2pk".to_string()),
            account_index,
            address_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed() -> Vec<u8> {
        let mnemonic_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = bip39::Mnemonic::parse_normalized(mnemonic_str).unwrap();
        mnemonic.to_seed("").to_vec()
    }

    #[test]
    fn test_derive_kaspa_address_starts_with_kaspa_q() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // Bech32 encoding of version byte 0x00 starts with 'q'
        assert!(
            wallet.address.starts_with("kaspa:q"),
            "Kaspa address should start with 'kaspa:q', got: {}",
            wallet.address
        );
    }

    #[test]
    fn test_kaspa_address_length() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        // "kaspa:" (6) + 61 chars payload+checksum = 67 total
        let after_prefix = wallet.address.strip_prefix("kaspa:").unwrap();
        assert!(
            (61..=63).contains(&after_prefix.len()),
            "Kaspa address payload should be 61-63 chars, got {}: {}",
            after_prefix.len(),
            wallet.address
        );
    }

    #[test]
    fn test_derive_kaspa_address_is_deterministic() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr1 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr2 = deriver.derive_address(&seed, 0, 0).unwrap();
        assert_eq!(addr1.address, addr2.address);
    }

    #[test]
    fn test_different_indices_produce_different_addresses() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 0, 1).unwrap();
        assert_ne!(addr0.address, addr1.address);
    }

    #[test]
    fn test_different_accounts_produce_different_addresses() {
        let seed = test_seed();
        let deriver = KaspaDeriver::new();
        let addr0 = deriver.derive_address(&seed, 0, 0).unwrap();
        let addr1 = deriver.derive_address(&seed, 1, 0).unwrap();
        assert_ne!(addr0.address, addr1.address);
    }

    #[test]
    fn test_derivation_path_format() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 2, 5).unwrap();
        assert_eq!(wallet.derivation_path, "m/44'/111111'/2'/0/5");
        assert_eq!(wallet.account_index, 2);
        assert_eq!(wallet.address_index, 5);
    }

    #[test]
    fn test_chain_metadata() {
        let deriver = KaspaDeriver::new();
        assert_eq!(deriver.chain_name(), "Kaspa");
        assert_eq!(deriver.chain_symbol(), "KAS");
        assert!(deriver.supports_address_index_iteration());
        assert!(!deriver.supports_change_addresses());
    }

    #[test]
    fn test_address_type_is_p2pk() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        assert_eq!(wallet.address_type.as_deref(), Some("p2pk"));
    }

    #[test]
    fn test_address_only_contains_valid_bech32_chars() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        let payload = wallet.address.strip_prefix("kaspa:").unwrap();
        let charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        for c in payload.chars() {
            assert!(
                charset.contains(c),
                "Invalid character '{}' in address payload",
                c
            );
        }
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let pubkey = [0xabu8; 32];
        let encoded = encode_kaspa_address("kaspa", 0x00, &pubkey);
        let (version, decoded_payload) = decode_kaspa_address(&encoded).unwrap();
        assert_eq!(version, 0x00);
        assert_eq!(decoded_payload, pubkey);
    }

    #[test]
    fn test_encode_decode_roundtrip_derived_address() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();
        let (version, payload) = decode_kaspa_address(&wallet.address).unwrap();
        assert_eq!(version, 0x00);
        assert_eq!(payload.len(), 32);

        // Re-encode and verify it matches
        let re_encoded = encode_kaspa_address("kaspa", version, &payload);
        assert_eq!(re_encoded, wallet.address);
    }

    #[test]
    fn test_decode_rejects_invalid_checksum() {
        let deriver = KaspaDeriver::new();
        let wallet = deriver.derive_address(&test_seed(), 0, 0).unwrap();

        // Corrupt the last character of the address
        let mut corrupted = wallet.address.clone();
        let last = corrupted.pop().unwrap();
        let replacement = if last == 'q' { 'p' } else { 'q' };
        corrupted.push(replacement);

        let result = decode_kaspa_address(&corrupted);
        assert!(result.is_err(), "Should reject corrupted checksum");
    }

    #[test]
    fn test_decode_rejects_missing_separator() {
        let result = decode_kaspa_address("kaspa_nocolon");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_rejects_invalid_characters() {
        let result = decode_kaspa_address("kaspa:INVALID!");
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_rejects_too_short_address() {
        let result = decode_kaspa_address("kaspa:abc");
        assert!(result.is_err());
    }

    #[test]
    fn test_conv8to5_roundtrip() {
        let original = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        let five = conv8to5(&original);
        let eight = conv5to8(&five);
        assert_eq!(eight, original);
    }

    #[test]
    fn test_address_matches_api_format() {
        let deriver = KaspaDeriver::new();
        // Kaspa API requires: ^kaspa:[a-z0-9]{61,63}$
        for account in 0..3 {
            for index in 0..5 {
                let wallet = deriver
                    .derive_address(&test_seed(), account, index)
                    .unwrap();
                let after_prefix = wallet.address.strip_prefix("kaspa:").unwrap();
                assert!(
                    (61..=63).contains(&after_prefix.len()),
                    "Payload length {} not in 61..=63 for {}",
                    after_prefix.len(),
                    wallet.address
                );
                assert!(
                    after_prefix
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                    "Non-alphanumeric character in {}",
                    wallet.address
                );
            }
        }
    }
}

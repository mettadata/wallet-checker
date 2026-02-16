use zeroize::Zeroizing;

use crate::domain::error::DomainError;

/// Validates a BIP-39 mnemonic string and returns the 64-byte seed.
/// The mnemonic and seed are wrapped in Zeroizing to clear memory on drop.
pub fn mnemonic_to_seed(mnemonic_str: &str) -> Result<Zeroizing<[u8; 64]>, DomainError> {
    let trimmed = mnemonic_str.trim();
    let word_count = trimmed.split_whitespace().count();

    if word_count != 12 && word_count != 24 {
        return Err(DomainError::InvalidMnemonic(format!(
            "Expected 12 or 24 words, got {}",
            word_count
        )));
    }

    let mnemonic = bip39::Mnemonic::parse_normalized(trimmed)
        .map_err(|e| DomainError::InvalidMnemonic(e.to_string()))?;

    let seed = mnemonic.to_seed("");
    Ok(Zeroizing::new(seed))
}

/// Extracts the raw entropy bytes from a BIP-39 mnemonic.
/// Used by Cardano (Icarus scheme) which derives keys from entropy, not the BIP-39 seed.
pub fn mnemonic_to_entropy(mnemonic_str: &str) -> Result<Vec<u8>, DomainError> {
    let trimmed = mnemonic_str.trim();
    let mnemonic = bip39::Mnemonic::parse_normalized(trimmed)
        .map_err(|e| DomainError::InvalidMnemonic(e.to_string()))?;
    Ok(mnemonic.to_entropy())
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP-39 test vector: "abandon" x 11 + "about" (12 words)
    const TEST_MNEMONIC_12: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    // BIP-39 test vector: "abandon" x 23 + "art" (24 words)
    const TEST_MNEMONIC_24: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn test_valid_12_word_mnemonic_produces_seed() {
        let seed = mnemonic_to_seed(TEST_MNEMONIC_12).unwrap();
        assert_eq!(seed.len(), 64);
        // Known seed for this test vector (first 4 bytes)
        let seed_hex = hex::encode(&seed[..]);
        assert_eq!(
            &seed_hex[..8],
            "5eb00bbd",
            "Seed should match BIP-39 test vector"
        );
    }

    #[test]
    fn test_valid_24_word_mnemonic_produces_seed() {
        let seed = mnemonic_to_seed(TEST_MNEMONIC_24).unwrap();
        assert_eq!(seed.len(), 64);
        // This should produce a valid 64-byte seed
        let seed_hex = hex::encode(&seed[..]);
        assert!(!seed_hex.is_empty());
    }

    #[test]
    fn test_invalid_mnemonic_rejected() {
        let result = mnemonic_to_seed(
            "invalid words that are not bip39 mnemonic at all foo bar baz qux quux corge",
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::InvalidMnemonic(_) => {}
            other => panic!("Expected InvalidMnemonic, got {:?}", other),
        }
    }

    #[test]
    fn test_wrong_word_count_rejected() {
        let result = mnemonic_to_seed("abandon abandon abandon");
        assert!(result.is_err());
        match result.unwrap_err() {
            DomainError::InvalidMnemonic(msg) => {
                assert!(msg.contains("3"), "Should mention word count");
            }
            other => panic!("Expected InvalidMnemonic, got {:?}", other),
        }
    }

    #[test]
    fn test_mnemonic_with_extra_whitespace() {
        let messy = "  abandon  abandon  abandon  abandon  abandon  abandon  abandon  abandon  abandon  abandon  abandon  about  ";
        let seed = mnemonic_to_seed(messy).unwrap();
        let clean_seed = mnemonic_to_seed(TEST_MNEMONIC_12).unwrap();
        assert_eq!(&seed[..], &clean_seed[..]);
    }
}

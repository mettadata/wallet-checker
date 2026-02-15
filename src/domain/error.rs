use thiserror::Error;

#[derive(Error, Debug)]
pub enum DomainError {
    #[error("Invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("Key derivation failed: {0}")]
    DerivationError(String),

    #[error("Address encoding failed: {0}")]
    AddressEncoding(String),

    #[error("Provider error for {chain}: {message}")]
    ProviderError { chain: String, message: String },

    #[error("Storage error: {0}")]
    StorageError(String),

    #[error("Config error: {0}")]
    ConfigError(String),

    #[error("Encryption error: {0}")]
    EncryptionError(String),

    #[error("Transaction error for {chain}: {message}")]
    TransactionError { chain: String, message: String },

    #[error("Insufficient balance on {chain}: need {needed}, have {available}")]
    InsufficientBalance {
        chain: String,
        needed: String,
        available: String,
    },
}

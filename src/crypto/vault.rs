use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use rand::RngCore;
use zeroize::Zeroizing;

pub struct EncryptedMnemonic {
    pub ciphertext: Vec<u8>,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
}

fn derive_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .expect("Argon2 key derivation failed");
    key
}

#[allow(deprecated)] // Nonce::from_slice deprecated in generic-array 0.x; awaiting aes-gcm upgrade
pub fn encrypt_mnemonic(mnemonic: &str, password: &str) -> EncryptedMnemonic {
    let mut salt = vec![0u8; 16];
    let mut nonce_bytes = vec![0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let key = derive_key(password, &salt);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("Invalid key length");
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, mnemonic.as_bytes())
        .expect("Encryption failed");

    EncryptedMnemonic {
        ciphertext,
        salt,
        nonce: nonce_bytes,
    }
}

#[allow(deprecated)] // Nonce::from_slice deprecated in generic-array 0.x; awaiting aes-gcm upgrade
pub fn decrypt_mnemonic(
    ciphertext: &[u8],
    salt: &[u8],
    nonce_bytes: &[u8],
    password: &str,
) -> Result<Zeroizing<String>, String> {
    let key = derive_key(password, salt);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("Invalid key length");
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed — wrong password or corrupted data".to_string())?;

    String::from_utf8(plaintext)
        .map(Zeroizing::new)
        .map_err(|_| "Decrypted data is not valid UTF-8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let password = "test-password-123";

        let encrypted = encrypt_mnemonic(mnemonic, password);
        let decrypted = decrypt_mnemonic(
            &encrypted.ciphertext,
            &encrypted.salt,
            &encrypted.nonce,
            password,
        )
        .unwrap();

        assert_eq!(&*decrypted, mnemonic);
    }

    #[test]
    fn test_wrong_password_fails() {
        let mnemonic = "test mnemonic phrase";
        let encrypted = encrypt_mnemonic(mnemonic, "correct-password");

        let result = decrypt_mnemonic(
            &encrypted.ciphertext,
            &encrypted.salt,
            &encrypted.nonce,
            "wrong-password",
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_unique_salt_and_nonce() {
        let e1 = encrypt_mnemonic("test", "pass");
        let e2 = encrypt_mnemonic("test", "pass");

        assert_ne!(e1.salt, e2.salt);
        assert_ne!(e1.nonce, e2.nonce);
        assert_ne!(e1.ciphertext, e2.ciphertext);
    }
}

//! Reversible string encryption using AES-256-GCM (an AEAD cipher).
//!
//! A fresh random 96-bit nonce is generated for every encryption and bundled
//! with the ciphertext (`nonce || ciphertext`), then Base64-encoded so the
//! result is a single readable string. Decryption splits the nonce back off
//! and verifies the authentication tag, so tampered or wrongly-keyed data is
//! rejected rather than silently returning garbage.

use std::error::Error;

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};

/// AES-GCM standard nonce length, in bytes (96 bits).
const NONCE_LEN: usize = 12;

/// Derive a 32-byte AES-256 key from an arbitrary secret string.
///
/// SHA-256 maps any-length input to exactly the 32 bytes AES-256 requires.
/// Note: for human-chosen passwords prefer a slow password hash such as
/// Argon2 or PBKDF2; SHA-256 is used here for a simple, self-contained demo.
fn build_cipher(secret_key: &str) -> Result<Aes256Gcm, Box<dyn Error>> {
    let mut hasher = Sha256::new();
    hasher.update(secret_key.as_bytes());
    let key_bytes = hasher.finalize();

    Aes256Gcm::new_from_slice(&key_bytes)
        .map_err(|e| format!("failed to build cipher from key: {e}").into())
}

/// Encrypt `plaintext` with `secret_key`, returning a Base64 string that
/// contains the random nonce followed by the ciphertext+tag.
pub fn encrypt_message(plaintext: &str, secret_key: &str) -> Result<String, Box<dyn Error>> {
    let cipher = build_cipher(secret_key)?;

    // Unique, randomly generated nonce for this single encryption.
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_bytes())
        .map_err(|e| format!("encryption failed: {e}"))?;

    // Bundle nonce + ciphertext so decryption is self-contained.
    let mut bundled = Vec::with_capacity(nonce.len() + ciphertext.len());
    bundled.extend_from_slice(&nonce);
    bundled.extend_from_slice(&ciphertext);

    Ok(STANDARD.encode(bundled))
}

/// Decrypt a Base64 string produced by [`encrypt_message`] back into the
/// original plaintext. Fails on a wrong key, corrupted data, or tampering.
pub fn decrypt_message(encoded: &str, secret_key: &str) -> Result<String, Box<dyn Error>> {
    let cipher = build_cipher(secret_key)?;

    let bundled = STANDARD
        .decode(encoded)
        .map_err(|e| format!("invalid Base64 input: {e}"))?;

    if bundled.len() < NONCE_LEN {
        return Err("ciphertext too short to contain a nonce".into());
    }

    let (nonce_bytes, ciphertext) = bundled.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("decryption failed (wrong key or corrupted data): {e}"))?;

    String::from_utf8(plaintext).map_err(|e| format!("decrypted bytes were not valid UTF-8: {e}").into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let secret_key = "correct horse battery staple";
    let original = "Attack at dawn! Meet me at the old bridge. \u{1F5DD}\u{FE0F}";

    println!("Original : {original}");

    let encrypted = encrypt_message(original, secret_key)?;
    println!("Encrypted: {encrypted}");

    let decrypted = decrypt_message(&encrypted, secret_key)?;
    println!("Decrypted: {decrypted}");

    assert_eq!(original, decrypted, "round-trip must reproduce the input");
    println!("\nRound-trip succeeded: decrypted text matches the original.");

    // Encrypting the same message twice yields different output thanks to the
    // fresh random nonce each time.
    let again = encrypt_message(original, secret_key)?;
    println!("\nSame input, different ciphertext (random nonce):");
    println!("  #1: {encrypted}");
    println!("  #2: {again}");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_recovers_plaintext() -> Result<(), Box<dyn Error>> {
        let key = "s3cret-key";
        let msg = "hello, world";
        let encrypted = encrypt_message(msg, key)?;
        assert_eq!(decrypt_message(&encrypted, key)?, msg);
        Ok(())
    }

    #[test]
    fn wrong_key_fails_to_decrypt() -> Result<(), Box<dyn Error>> {
        let encrypted = encrypt_message("top secret", "right-key")?;
        assert!(decrypt_message(&encrypted, "wrong-key").is_err());
        Ok(())
    }

    #[test]
    fn nonce_makes_ciphertext_nondeterministic() -> Result<(), Box<dyn Error>> {
        let key = "k";
        let a = encrypt_message("same message", key)?;
        let b = encrypt_message("same message", key)?;
        assert_ne!(a, b, "random nonce should produce distinct ciphertexts");
        Ok(())
    }

    #[test]
    fn tampered_ciphertext_is_rejected() -> Result<(), Box<dyn Error>> {
        let key = "k";
        let encrypted = encrypt_message("integrity matters", key)?;
        let mut bytes = STANDARD.decode(&encrypted)?;
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01; // flip a bit in the auth tag region
        let tampered = STANDARD.encode(bytes);
        assert!(decrypt_message(&tampered, key).is_err());
        Ok(())
    }
}

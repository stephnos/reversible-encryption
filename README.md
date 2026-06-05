# reversible-encryption

A small, self-contained Rust example that performs **reversible string
encryption** using **AES-256-GCM** (authenticated encryption) via the standard
[`aes-gcm`](https://crates.io/crates/aes-gcm) crate.

## How it works

- The secret key string is hashed with SHA-256 to produce a 32-byte AES-256 key.
- A fresh, random 96-bit **nonce** is generated for **every** encryption.
- Output layout is `nonce || ciphertext+tag`, then **Base64**-encoded into one
  readable string. The nonce travels with the ciphertext so decryption is
  self-contained.
- GCM provides an authentication tag, so a wrong key, corrupted bytes, or any
  tampering causes decryption to fail loudly instead of returning garbage.

## API

```rust
fn encrypt_message(plaintext: &str, secret_key: &str) -> Result<String, Box<dyn std::error::Error>>;
fn decrypt_message(encoded: &str, secret_key: &str) -> Result<String, Box<dyn std::error::Error>>;
```

## Run

```bash
cargo run
```

## Test

```bash
cargo test
```

## Security notes

- A given (key, nonce) pair must never be reused with GCM. Random 96-bit nonces
  make accidental reuse astronomically unlikely for normal volumes.
- For **human-chosen passwords**, replace the SHA-256 key derivation with a slow
  password hash such as Argon2 or PBKDF2 to resist brute-force attacks.

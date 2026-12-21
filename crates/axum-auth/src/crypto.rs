//! Encryption of secrets at rest (such as TOTP secrets) with XChaCha20-Poly1305.
//!
//! The key does NOT come from the database (env, KMS, secret file). Every blob carries a key id,
//! so keys can be rotated: the new key = current, old keys stay in the keyring for
//! decryption only.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::AuthError;

const NONCE_LEN: usize = 24;
const BLOB_VERSION: u8 = 1;
const HEADER_LEN: usize = 1 + 4 + NONCE_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub key_id: u32,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EncryptedBlob {
    /// Compact binary form for a single `bytea`/`BLOB` column:
    /// `[version:1][key_id:4 BE][nonce:24][ciphertext+tag]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        v.push(BLOB_VERSION);
        v.extend_from_slice(&self.key_id.to_be_bytes());
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&self.ciphertext);
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, AuthError> {
        if b.len() < HEADER_LEN + 16 || b[0] != BLOB_VERSION {
            return Err(AuthError::Crypto);
        }
        let key_id = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&b[5..HEADER_LEN]);
        Ok(Self { key_id, nonce, ciphertext: b[HEADER_LEN..].to_vec() })
    }
}

#[derive(Clone)]
pub struct Keyring {
    current: u32,
    keys: HashMap<u32, Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("current", &self.current)
            .field("key_ids", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Keyring {
    pub fn new(key_id: u32, key: [u8; 32]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(key_id, Zeroizing::new(key));
        Self { current: key_id, keys }
    }

    pub fn from_base64(key_id: u32, b64: &str) -> Result<Self, AuthError> {
        Ok(Self::new(key_id, decode_key(b64)?))
    }

    /// Adds an old key that is only used for decryption.
    pub fn with_old_key(mut self, key_id: u32, key: [u8; 32]) -> Self {
        self.keys.entry(key_id).or_insert_with(|| Zeroizing::new(key));
        self
    }

    pub fn with_old_key_base64(self, key_id: u32, b64: &str) -> Result<Self, AuthError> {
        Ok(self.with_old_key(key_id, decode_key(b64)?))
    }

    /// Useful for setup: generates a new 256-bit key (base64).
    pub fn generate_key_base64() -> String {
        let mut k = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut k[..]);
        STANDARD.encode(&k[..])
    }

    pub fn current_key_id(&self) -> u32 {
        self.current
    }

    pub fn is_current(&self, blob: &EncryptedBlob) -> bool {
        blob.key_id == self.current
    }

    /// `context` is included as associated data (for example purpose + user id),
    /// so a ciphertext cannot be copied to another user or column.
    pub fn encrypt(&self, plaintext: &[u8], context: &[u8]) -> Result<EncryptedBlob, AuthError> {
        let key = self.keys.get(&self.current).ok_or(AuthError::Crypto)?;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let aad = aad(self.current, context);
        let ciphertext = cipher(key)
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| AuthError::Crypto)?;
        Ok(EncryptedBlob { key_id: self.current, nonce, ciphertext })
    }

    pub fn decrypt(&self, blob: &EncryptedBlob, context: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let key = self.keys.get(&blob.key_id).ok_or(AuthError::Crypto)?;
        let aad = aad(blob.key_id, context);
        let pt = cipher(key)
            .decrypt(XNonce::from_slice(&blob.nonce), Payload { msg: &blob.ciphertext, aad: &aad })
            .map_err(|_| AuthError::Crypto)?;
        Ok(Zeroizing::new(pt))
    }
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

fn aad(key_id: u32, context: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + context.len());
    v.extend_from_slice(&key_id.to_be_bytes());
    v.extend_from_slice(context);
    v
}

fn decode_key(b64: &str) -> Result<[u8; 32], AuthError> {
    let raw = Zeroizing::new(STANDARD.decode(b64.trim()).map_err(|_| AuthError::Crypto)?);
    if raw.len() != 32 {
        return Err(AuthError::Crypto);
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

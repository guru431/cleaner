//! Wire format shared with cleaner/storage/crypto.py. No file or environment access.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const TOKEN: &[u8] = b"CLRTOK2\0";
const NONCE: usize = 12;
const EXPORT: &[u8] = b"CLEANERKEY2";
const LEGACY: &[u8] = b"CLEANERKEY1";
const SALT: usize = 16;

#[derive(Debug)]
pub struct CryptoError;

pub fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| CryptoError)?;
    Ok(bytes)
}

pub fn seal(key: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError)?;
    let nonce = random::<NONCE>()?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad })
        .map_err(|_| CryptoError)?;
    Ok([nonce.as_slice(), &encrypted].concat())
}

pub fn unseal(key: &[u8], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError)?;
    let (nonce, msg) = blob.split_at_checked(NONCE).ok_or(CryptoError)?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg, aad })
        .map_err(|_| CryptoError)
}

fn token_key(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).map_err(|_| CryptoError)?;
    mac.update(b"cleaner/chat-token/aead/v2");
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

pub fn seal_token(secret: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok([TOKEN, &seal(&*token_key(secret)?, data, aad)?].concat())
}

pub fn unseal_token(secret: &[u8], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match blob.strip_prefix(TOKEN) {
        Some(data) => unseal(&*token_key(secret)?, data, aad),
        None => unseal(secret, blob, aad),
    }
}

pub fn seal_receipt(secret: &[u8], data: &[u8], context: &str) -> Result<String, CryptoError> {
    Ok(URL_SAFE.encode(seal_token(secret, data, context.as_bytes())?))
}

pub fn open_receipt(
    secret: &[u8],
    receipt: &str,
    context: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), CryptoError> {
    // Both Base64 alphabets were accepted by b64decode(altchars=b"-_").
    let normalized = receipt.replace('+', "-").replace('/', "_");
    let blob = URL_SAFE.decode(normalized).map_err(|_| CryptoError)?;
    let raw = Zeroizing::new(unseal_token(secret, &blob, context.as_bytes())?);
    // Idempotence is bound to the authenticated binary token, independent
    // of the spelling of the Base64 transport.
    Ok((raw, format!("{:x}", Sha256::digest(blob))))
}

fn derive(
    passphrase: &[u8],
    salt: &[u8],
    legacy: bool,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params =
        scrypt::Params::new(if legacy { 15 } else { 17 }, 8, 1, 32).map_err(|_| CryptoError)?;
    let mut key = Zeroizing::new([0; 32]);
    scrypt::scrypt(passphrase, salt, &params, &mut *key).map_err(|_| CryptoError)?;
    Ok(key)
}

pub fn export_key(key: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if key.len() != 32 {
        return Err(CryptoError);
    }
    let salt = random::<SALT>()?;
    let wrapped = seal(&*derive(passphrase, &salt, false)?, key, b"key-export")?;
    Ok([EXPORT, &salt, &wrapped].concat())
}

pub(crate) fn key_file(blob: &[u8]) -> bool {
    (blob.starts_with(LEGACY) || blob.starts_with(EXPORT))
        && blob.len() == EXPORT.len() + SALT + NONCE + 32 + 16
}

pub fn import_key(blob: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if !key_file(blob) {
        return Err(CryptoError);
    }
    let offset = EXPORT.len() + SALT;
    let key = derive(
        passphrase,
        &blob[EXPORT.len()..offset],
        blob.starts_with(LEGACY),
    )?;
    unseal(&*key, &blob[offset..], b"key-export")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn existing_receipts_and_context() {
        let key = [1; 32];
        let old = seal(&key, b"synthetic", b"item:1").unwrap();
        let new = seal_token(&key, b"synthetic", b"item:1").unwrap();
        for blob in [&old, &new] {
            assert_eq!(unseal_token(&key, blob, b"item:1").unwrap(), b"synthetic");
            assert!(unseal_token(&key, blob, b"item:2").is_err());
            for end in 0..blob.len() {
                assert!(unseal_token(&key, &blob[..end], b"item:1").is_err());
            }
        }
    }
}

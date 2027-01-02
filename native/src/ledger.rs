//! Fingerprints compatible with the encrypted agent history. The caller passes
//! canonical UTF-8 JSON, without top-level cache_control.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt::Write;

pub fn hex(bytes: [u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn tag(secret: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key size");
    for (i, part) in parts.iter().enumerate() {
        if i != 0 {
            mac.update(&[0]);
        }
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

pub fn key(secret: &[u8], conversation: bool) -> [u8; 32] {
    let label: &[u8] = if conversation {
        b"cleaner-agent-conversation"
    } else {
        b"cleaner-agent-ledger"
    };
    tag(secret, &[label])
}

pub fn block(secret: &[u8], protocol: &str, role: &str, kind: &str, node: &[u8]) -> [u8; 32] {
    tag(
        secret,
        &[protocol.as_bytes(), role.as_bytes(), kind.as_bytes(), node],
    )
}

pub fn conversation(secret: &[u8], id: &str, first: &[u8], session: &str, epoch: i64) -> [u8; 32] {
    if !session.is_empty() {
        tag(
            secret,
            &[id.as_bytes(), first, b"session", session.as_bytes()],
        )
    } else if epoch != 0 {
        tag(
            secret,
            &[id.as_bytes(), first, b"epoch", epoch.to_string().as_bytes()],
        )
    } else {
        tag(secret, &[id.as_bytes(), first])
    }
}

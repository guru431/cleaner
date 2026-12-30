//! Recognition of written address variants used in both directions. The IPv4
//! permutation is the same keyed mapping as in existing encrypted chat tables.
use crate::text::{ascii_digit, decimal, word};
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::Sha256;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

pub fn map_private(address: u32, fixed: u8, key: &[u8], reverse: bool) -> Option<u32> {
    if !(1..=24).contains(&fixed) {
        return None;
    }
    let mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
    let mut result = address & (u32::MAX << (32 - fixed));
    for bit in fixed..24 {
        let prefix = (if reverse { result } else { address }) >> (32 - bit);
        let mut step = mac.clone();
        step.update(&[bit]);
        step.update(&prefix.to_be_bytes());
        let mask = u32::from(step.finalize().into_bytes()[0] & 1);
        result |= ((address >> (31 - bit) & 1) ^ mask) << (31 - bit);
    }
    Some(result | (address & 255))
}

pub struct Address {
    pub start: usize,
    pub bare_end: usize,
    pub end: usize,
    pub bare: String,
    pub key: String,
}

fn ipv6_string(ip: Ipv6Addr) -> String {
    // Keep one representation in the index across Python 3.12 and 3.14.
    if let Some(v4) = ip.to_ipv4_mapped() {
        let v = u32::from(v4);
        format!("::ffff:{:x}:{:x}", v >> 16, v & 65535)
    } else {
        ip.to_string()
    }
}

pub fn index_key(key: String) -> String {
    if key.starts_with("::ffff:") && key.contains('.') {
        let (raw, suffix) = key.split_at(key.find('/').unwrap_or(key.len()));
        if let Ok(ip) = raw.parse() {
            return ipv6_string(ip) + suffix;
        }
    }
    key
}

pub fn addresses(text: &str, v4: bool, v6: bool, padded: bool, mut accept: impl FnMut(Address)) {
    static FOUR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\d{1,3}(?:\\{0,2}\.\d{1,3}){3})(/\d{1,2})?").unwrap());
    static SIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?:[\p{L}\p{N}_]*[[\p{L}\p{N}_]&&[^\dA-Fa-f]][\p{L}\p{N}_]*:|[\p{L}\p{N}_]{5,}:)?",
            r"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(/\d{1,3})?"
        ))
        .unwrap()
    });
    for (enabled, ipv6, pattern) in [
        (v4 && text.contains('.'), false, &FOUR),
        (v6 && text.contains(':'), true, &SIX),
    ] {
        if !enabled {
            continue;
        }
        for caps in pattern.captures_iter(text) {
            let all = caps.get(0).unwrap();
            let addr = caps.get(1).unwrap();
            let invalid_after = |end: usize| {
                let after = &text[end..];
                after
                    .chars()
                    .next()
                    .is_some_and(|c| word(c) || ipv6 && c == ':')
                    || !ipv6
                        && [".", r"\.", r"\\."].iter().any(|&sep| {
                            after
                                .strip_prefix(sep)
                                .and_then(|s| s.chars().next())
                                .is_some_and(decimal)
                        })
            };
            if text[..all.start()]
                .chars()
                .next_back()
                .is_some_and(|c| word(c) || c == '.' || ipv6 && c == ':')
            {
                continue;
            }
            let mut prefix = caps.get(2).map_or("", |m| m.as_str());
            if invalid_after(all.end()) {
                if prefix.is_empty() {
                    continue;
                }
                prefix = "";
            }
            let mut raw = addr.as_str();
            let bare = if ipv6 {
                if raw.ends_with(':') && !raw.ends_with("::") {
                    raw = &raw[..raw.len() - 1];
                }
                let Ok(ip) = raw.parse::<Ipv6Addr>() else {
                    continue;
                };
                ipv6_string(ip)
            } else {
                let sep = if raw.contains(r"\\.") {
                    r"\\."
                } else if raw.contains(r"\.") {
                    r"\."
                } else {
                    "."
                };
                if raw.matches(sep).count() != 3 {
                    continue;
                }
                let dotted = raw.replace(sep, ".");
                if dotted.contains('\\') {
                    continue;
                }
                if padded && dotted.chars().count() == 15 {
                    let dotted: String = dotted.chars().map(ascii_digit).collect();
                    let octets = dotted
                        .split('.')
                        .map(str::parse::<u8>)
                        .collect::<Result<Vec<_>, _>>();
                    let Ok(parts) = octets else {
                        continue;
                    };
                    Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]).to_string()
                } else {
                    dotted
                }
            };
            let bare_end = addr.start() + raw.len();
            let end = if prefix.is_empty() {
                bare_end
            } else {
                all.end()
            };
            let key = if padded && !prefix.is_empty() {
                let normalized: String = prefix[1..].chars().map(ascii_digit).collect();
                let length = normalized.trim_start_matches('0');
                format!("{bare}/{}", if length.is_empty() { "0" } else { length })
            } else {
                format!("{bare}{prefix}")
            };
            accept(Address {
                start: addr.start(),
                bare_end,
                end,
                bare,
                key,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn variants() {
        let s = r"Source:2A00:1450:4010:0::0065: 010.001.002.003/24 10\\.1\\.2\\.5/8";
        let mut keys = Vec::new();
        addresses(s, true, true, true, |a| keys.push(a.key));
        assert_eq!(keys, ["10.1.2.3/24", "10.1.2.5/8", "2a00:1450:4010::65"]);
    }
}

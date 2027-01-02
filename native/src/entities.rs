//! Entity keys and issuance. Counters and assigned subnets stay in the chat,
//! including numbers skipped because their surrogates occurred in the input.
use crate::{
    address::map_private,
    identifiers,
    text::{ascii_digit, decimal, normalize, word},
};
use regex::Regex;
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

#[path = "entities_edits.rs"]
pub mod edits;
#[path = "entities_implicit.rs"]
pub mod implicit;
#[path = "entities_links.rs"]
pub mod links;
#[path = "entities_marks.rs"]
pub mod marks;
#[cfg(feature = "python")]
#[path = "entities_morphology.rs"]
mod morphology;
#[path = "entities_people.rs"]
pub mod people;
#[path = "entities_restore.rs"]
pub mod post;
#[cfg(feature = "python")]
#[path = "entities_python.rs"]
mod python;
#[path = "entities_readers.rs"]
pub mod readers;
#[cfg(feature = "python")]
#[path = "entities_resolver.rs"]
mod resolver;
#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
pub(crate) use python::{host_parts, labels::system_prompt};
#[cfg(feature = "python")]
pub(crate) use resolver::snapshot::{NameParts, ResolvedSpan, resolve_pass};

#[cfg(feature = "python")]
fn entity_id() -> Option<String> {
    let mut uuid = crate::crypto::random::<16>().ok()?;
    uuid[6] = uuid[6] & 15 | 0x40;
    uuid[8] = uuid[8] & 63 | 0x80;
    Some(format!("{:032x}", u128::from_be_bytes(uuid)))
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn dotted(value: &str) -> String {
    if !value.contains(r"\.") {
        return value.to_owned();
    }
    let mut result = String::with_capacity(value.len());
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '.' && (1..=2).contains(&slashes) {
            result.truncate(result.len() - slashes);
        }
        slashes = if ch == '\\' { slashes + 1 } else { 0 };
        result.push(ch);
    }
    result
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn separator(value: &str) -> &'static str {
    if value.contains(r"\\.") {
        r"\\."
    } else if value.contains(r"\.") {
        r"\."
    } else {
        "."
    }
}

// Like int(part, 16) and int(prefix) for Python's accepted octets and CIDR suffixes.
fn integer(input: &str, radix: u32) -> Option<i64> {
    let digits: String = input.trim().chars().map(ascii_digit).collect();
    let negative = digits.starts_with('-');
    let body = digits.strip_prefix(['+', '-']).unwrap_or(&digits);
    let body = if radix == 16 && (body.starts_with("0x") || body.starts_with("0X")) {
        body[2..].strip_prefix('_').unwrap_or(&body[2..])
    } else {
        body
    };
    if body
        .split('_')
        .any(|part| part.is_empty() || !part.chars().all(|c| c.is_digit(radix)))
    {
        return None;
    }
    let n = i64::from_str_radix(&body.replace('_', ""), radix).ok()?;
    Some(if negative { -n } else { n })
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn unpadded(address: &str) -> String {
    if address.chars().count() == 15
        && address
            .split('.')
            .all(|s| s.chars().count() == 3 && s.chars().all(decimal))
    {
        return address
            .split('.')
            .map(|s| {
                let part: String = s.chars().map(ascii_digit).collect();
                let digits = part.trim_start_matches('0');
                if digits.is_empty() {
                    "0".to_string()
                } else {
                    digits.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(".");
    }
    address.to_owned()
}

pub fn parse(token: &str) -> Option<(IpAddr, Option<i64>)> {
    let value = dotted(token);
    let (address, prefix) = value.split_once('/').unwrap_or((&value, ""));
    let prefix = if prefix.is_empty() {
        None
    } else {
        Some(integer(prefix, 10)?)
    };
    let trimmed;
    let address = if address.contains([' ', '\t']) {
        trimmed = address
            .split('.')
            .map(|s| s.trim_matches([' ', '\t']))
            .collect::<Vec<_>>()
            .join(".");
        &trimmed
    } else {
        address
    };
    let ip = if (address.starts_with("0x") || address.starts_with("0X"))
        && address.matches('.').count() == 3
    {
        let mut parts = [0; 4];
        for (byte, part) in parts.iter_mut().zip(address.split('.')) {
            *byte = u8::try_from(integer(part, 16)?).ok()?;
        }
        IpAddr::V4(Ipv4Addr::from(parts))
    } else if (8..=10).contains(&address.chars().count()) && address.chars().all(decimal) {
        IpAddr::V4(Ipv4Addr::from(u32::try_from(integer(address, 10)?).ok()?))
    } else {
        let raw = address.split('%').next()?;
        if raw.contains('.') {
            unpadded(raw).parse().ok()?
        } else {
            raw.parse().ok()?
        }
    };
    Some((ip, prefix))
}

fn with_prefix(address: String, prefix: Option<i64>) -> String {
    match prefix {
        Some(n) => format!("{address}/{n}"),
        None => address,
    }
}

fn valid_prefix(ip: IpAddr, prefix: Option<i64>) -> bool {
    prefix.is_none_or(|n| (0..=if ip.is_ipv4() { 32 } else { 128 }).contains(&n))
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn ip_text(token: &str, strict: bool, mapped_dotted: bool) -> Option<String> {
    let (ip, prefix) = parse(token)?;
    if strict && !valid_prefix(ip, prefix) {
        return None;
    }
    let address = match ip {
        // CPython 3.12 renders mapped IPv6 as hexadecimal. Later versions
        // use the dotted form, with identical address bits.
        IpAddr::V6(v6) if !mapped_dotted && v6.to_ipv4_mapped().is_some() => {
            let parts = v6.segments();
            format!("::ffff:{:x}:{:x}", parts[6], parts[7])
        }
        _ => ip.to_string(),
    };
    Some(with_prefix(address, prefix))
}

pub fn is_maskable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 127 | 224..=255, ..]
                | [169, 254, ..]
                | [192, 0, 2, _]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let n = ip.to_bits();
            n > 1 && n >> 120 != 0xff && n >> 96 != 0x20010db8
        }
    }
}

pub fn private_bits(ip: IpAddr) -> Option<u8> {
    let IpAddr::V4(ip) = ip else { return None };
    match ip.octets() {
        [10, ..] => Some(8),
        [172, 16..=31, ..] => Some(12),
        [192, 168, ..] => Some(16),
        [100, 64..=127, ..] => Some(10),
        _ => None,
    }
}

pub fn shares_range(ip: IpAddr) -> bool {
    private_bits(ip).is_some() || matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

pub fn subnet_key(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V6(ip) if !ip.is_unicast_link_local() => Some(format!("{:x}", ip.to_bits() >> 64)),
        _ => None,
    }
}

/// 'host' is the next sequence number for public IPv4 or IPv6; the caller
/// commits it (and any new subnet assignment) only after a successful result.
pub fn fake_ip(
    ip: IpAddr,
    prefix: Option<i64>,
    key: &[u8],
    host: u64,
    subnet: u64,
) -> Option<String> {
    if !valid_prefix(ip, prefix) {
        return None;
    }
    let fake = match ip {
        IpAddr::V4(ip) => {
            if let Some(bits) = private_bits(ip.into()) {
                let mut mapped = map_private(ip.to_bits(), bits, key, false)?;
                if let Some(length) = prefix {
                    let mask = u32::MAX.checked_shr(length as u32).unwrap_or(0);
                    if ip.to_bits() & mask == 0 {
                        mapped &= !mask;
                    }
                }
                Ipv4Addr::from(mapped).to_string()
            } else {
                const POOL: [[u8; 3]; 3] = [[203, 0, 113], [198, 51, 100], [192, 0, 2]];
                let index = host.checked_sub(1)?;
                let [a, b, c] = *POOL.get(usize::try_from(index / 254).ok()?)?;
                Ipv4Addr::new(a, b, c, (index % 254 + 1) as u8).to_string()
            }
        }
        IpAddr::V6(ip) => {
            let high = if ip.is_unicast_link_local() {
                0xfe80_u128 << 112
            } else {
                (0x20010db8_u128 << 96) | (u128::from(u16::try_from(subnet).ok()?) << 80)
            };
            Ipv6Addr::from(high | u128::from(host)).to_string()
        }
    };
    Some(with_prefix(fake, prefix))
}

pub fn addresses<'a>(
    values: impl Iterator<Item = &'a str>,
    mapped_dotted: bool,
) -> HashSet<String> {
    let mut keys = HashSet::new();
    for value in values {
        if let Some(key) = ip_text(value, false, mapped_dotted) {
            if let Some((bare, _)) = key.split_once('/') {
                keys.insert(bare.to_owned());
            }
            keys.insert(key);
        }
    }
    keys
}

pub fn digit(c: char) -> bool {
    // Decimal digits plus Unicode Numeric_Type=Digit (superscripts, etc.).
    decimal(c)
        || matches!(c as u32,
        0xb2 | 0xb3 | 0xb9 | 0x1369..=0x1371 | 0x19da | 0x2070 | 0x2074..=0x2079 | 0x2080..=0x2089 |
        0x2460..=0x2468 | 0x2474..=0x247c | 0x2488..=0x2490 | 0x24ea | 0x24f5..=0x24fd | 0x24ff |
        0x2776..=0x277e | 0x2780..=0x2788 | 0x278a..=0x2792 | 0x10a40..=0x10a43 | 0x10e60..=0x10e68 |
        0x11052..=0x1105a | 0x1f100..=0x1f10a)
}

pub fn code_like(name: &str, ambiguous: &HashSet<String>) -> bool {
    let Some((head, tail)) = name.rsplit_once('.') else {
        return false;
    };
    name.split('.')
        .any(|s| s != s.to_lowercase() && s != s.to_uppercase())
        || head
            .split('.')
            .all(|s| !s.is_empty() && s.chars().all(digit))
        || ambiguous.contains(&tail.to_lowercase())
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn split_name(name: &str, tail: usize, fallback: bool) -> (Vec<String>, String) {
    let mut labels: Vec<_> = name
        .trim_matches('.')
        .split('.')
        .map(str::to_owned)
        .collect();
    let tail = if tail == 0 && fallback { 2 } else { tail };
    let suffix = labels.split_off(labels.len().saturating_sub(tail));
    (labels, suffix.join("."))
}

pub fn reserved_names(values: &[String], prefixes: bool) -> HashSet<String> {
    static ISSUED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?:host|sub|domain)-([0-9]{1,20})").unwrap());
    let mut result = HashSet::new();
    for value in values {
        for m in ISSUED.captures_iter(value) {
            let start = m.get(0).unwrap().start();
            let number = m.get(1).unwrap();
            let first = if prefixes {
                number.start() + 1
            } else {
                number.end()
            };
            for end in first..=number.end() {
                result.insert(value[start..end].to_owned());
            }
        }
    }
    result
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn mac_style(value: &str) -> String {
    let mut style = [".", ":", "-"]
        .into_iter()
        .find(|&sep| value.contains(sep))
        .unwrap_or("")
        .to_owned();
    style.push(if value.contains(['A', 'B', 'C', 'D', 'E', 'F']) {
        'U'
    } else {
        'l'
    });
    style
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn fake_mac(number: u64, style: &str) -> String {
    let digits = format!("020000{number:06x}");
    let separator = style.strip_suffix(['U', 'l']).unwrap_or("");
    let step = if separator == "." { 4 } else { 2 };
    let text = (0..12)
        .step_by(step)
        .map(|pos| &digits[pos..pos + step])
        .collect::<Vec<_>>()
        .join(separator);
    if style.ends_with('U') {
        text.to_ascii_uppercase()
    } else {
        text
    }
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn fake_sid_prefix(number: u64) -> String {
    format!(
        "S-1-5-21-1111111111-2222222222-{}",
        3333333330 + u128::from(number)
    )
}

pub fn reserved_sids(text: &str, open: &[String]) -> HashSet<String> {
    static SID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"S-1-5-21-\d+-\d+-\d+").unwrap());
    let mut result = HashSet::new();
    let mut add = |value: &str| result.extend(SID.find_iter(value).map(|m| m.as_str().to_owned()));
    add(text);
    for value in open {
        add(&value.to_uppercase());
    }
    result
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn org_key(value: &str) -> String {
    let end = crate::detectors::orgs::prefix_end(value);
    if end > 0 {
        return normalize(value[end..].trim_matches(['"', '\'', '«', '»', '“', '”', '„', '\\']));
    }
    let folded = normalize(value);
    let words: Vec<_> = folded
        .split(['"', '\'', '«', '»', '“', '”', '„', '.', ' '])
        .filter(|s| !s.is_empty())
        .collect();
    let name = words
        .iter()
        .copied()
        .filter(|w| {
            !matches!(
                *w,
                "ооо"
                    | "зао"
                    | "оао"
                    | "пао"
                    | "ао"
                    | "ип"
                    | "нко"
                    | "гуп"
                    | "муп"
                    | "фгуп"
                    | "llc"
                    | "inc"
                    | "ltd"
                    | "gmbh"
                    | "corp"
                    | "co"
            )
        })
        .collect::<Vec<_>>();
    if name.is_empty() {
        words.join(" ")
    } else {
        name.join(" ")
    }
}

pub fn valid_name(value: &str) -> bool {
    value
        .split('.')
        .all(|s| !s.is_empty() && s.chars().all(|c| c == '-' || word(c)))
}

static SID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\AS-1-5-21-(\d+-\d+-\d+)(?:-(\d+))?\z").unwrap());

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn entity_key(kind: &str, value: &str, written: bool, mapped_dotted: bool) -> String {
    if kind == "ORG" && !written {
        return org_key(value);
    }
    if matches!(kind, "HOST" | "DOMAIN") {
        let name = dotted(value);
        if valid_name(&name) {
            return if written { name } else { name.to_lowercase() };
        }
    }
    if kind == "MAC" && written && identifiers::canonical(kind, value).len() == 12 {
        return format!("written:{value}");
    }
    if kind == "SID"
        && let Some(sid) = SID.captures(&value.to_uppercase())
    {
        return sid[1].to_owned();
    }
    if kind == "IP"
        && let Some(address) = ip_text(value, true, mapped_dotted)
        && (!written || dotted(value) == address)
    {
        return address;
    }
    if written {
        value.to_owned()
    } else {
        identifiers::canonical(kind, value)
    }
}

pub fn valid_aliases(kind: &str, forms: &[String]) -> bool {
    static MAC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)\A(?:",
            r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}|(?:[a-f0-9]{2}-){5}[a-f0-9]{2}|",
            r"(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|[a-f0-9]{12})\z"
        ))
        .unwrap()
    });
    let mut network = None;
    forms.iter().all(|form| match kind {
        "IP" => {
            let Some((ip, prefix)) = parse(form) else {
                return false;
            };
            let pair = (ip.is_ipv6(), prefix);
            valid_prefix(ip, prefix) && *network.get_or_insert(pair) == pair
        }
        "MAC" => MAC.is_match(form),
        "SID" => SID
            .captures(&form.to_uppercase())
            .is_some_and(|m| m.get(2).is_none()),
        _ => true,
    })
}

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn bare_label(kind: &str, digits: &str) -> String {
    let digits = digits.chars().map(ascii_digit).collect::<String>();
    let number = digits.trim_start_matches('0');
    format!(
        "{}_{}",
        kind.replace('\\', "").to_uppercase(),
        if number.is_empty() { "0" } else { number }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_spellings_and_prefix() {
        for value in [
            "010.001.002.005",
            "10 . 1. 2 . 5",
            "0xa.0x1.02.5",
            "167838213",
            r"10\\.1\\.2\\.5",
        ] {
            assert_eq!(
                ip_text(value, true, true).as_deref(),
                Some("10.1.2.5"),
                "{value}"
            );
        }
        assert!(parse("01.02.03.04").is_none());
        assert_eq!(
            ip_text("fe80::a%eth0/٠٦٤", true, true).as_deref(),
            Some("fe80::a/64")
        );
        assert!(ip_text("10.0.0.0/33", true, true).is_none());
        assert!(valid_aliases(
            "IP",
            &["10.1.0.0/16".into(), "172.19.0.0/16".into()]
        ));
        assert!(!valid_aliases(
            "IP",
            &["10.1.0.0/16".into(), "172.19.0.0/15".into()]
        ));
    }
    #[test]
    fn address_pools() {
        let (ip, prefix) = parse("fe80::10/64").unwrap();
        assert_eq!(fake_ip(ip, prefix, &[], 12, 1).unwrap(), "fe80::c/64");
        let (ip, prefix) = parse("2001::a/48").unwrap();
        assert_eq!(
            fake_ip(ip, prefix, &[], 12, 65535).unwrap(),
            "2001:db8:ffff::c/48"
        );
        assert!(fake_ip(ip, prefix, &[], 12, 65536).is_none());
        let ip = "8.8.8.8".parse().unwrap();
        assert_eq!(fake_ip(ip, None, &[], 255, 0).unwrap(), "198.51.100.1");
        assert!(fake_ip(ip, None, &[], 763, 0).is_none());
    }
    #[test]
    fn host_rules() {
        assert_eq!(dotted(r"db\.a\\.b\\\.c"), r"db.a.b\\\.c");
        assert!(code_like("1.2.dev", &HashSet::new()));
        assert!(code_like("System.Net", &HashSet::new()));
        assert!(!code_like("DB.local", &HashSet::new()));
        assert_eq!(
            entity_key("SID", "s-1-5-21-1-2-3-500", false, true),
            "1-2-3"
        );
        assert_eq!(bare_label(r"bank\_account", "٠۱"), "BANK_ACCOUNT_1");
    }
}

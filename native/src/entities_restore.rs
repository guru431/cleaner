//! Postprocessing after exact and tolerant substitutions. Protected pieces,
//! restored originals and foreign links never participate in another match.
use super::{dotted, private_bits, separator};
use crate::{
    address::map_private,
    identifiers,
    restore::Piece,
    text::{ascii_digit, decimal, word},
};
#[cfg(feature = "python")]
use pyo3::prelude::*;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::LazyLock,
};

pub type Counts = HashMap<&'static str, i64>;
pub type Output = (Vec<Piece>, Counts);
type Links = Vec<(usize, usize)>;

fn plain(text: &str) -> Piece {
    (text.to_owned(), None, text.to_owned())
}

fn counter(name: &str) -> Option<&'static str> {
    Some(match name {
        "kept_by_policy" => "kept",
        "foreign_link" => "foreign_links",
        "altered" => "altered",
        "derived" => "derived",
        "unknown" => "unknown",
        "restored" => "restored",
        _ => return None,
    })
}

fn emitted(out: &mut Output, raw: &str, result: String, kind: &'static str) {
    *out.1.entry(counter(kind).unwrap()).or_default() += 1;
    out.0.push((result, Some(kind.to_owned()), raw.to_owned()));
}

// Same punctuation and word boundaries as macsid.MAC. A rejected match
// must not swallow a valid MAC starting further inside the candidate.
pub fn mac_matches(text: &str, mut emit: impl FnMut(usize, usize, &str)) {
    static MAC: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)(?:[a-f0-9]{2}:){5}[a-f0-9]{2}|(?:[a-f0-9]{2}-){5}[a-f0-9]{2}|",
            r"(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|[a-f0-9]{12}"
        ))
        .unwrap()
    });
    let mut at = 0;
    while let Some(m) = MAC.find_at(text, at) {
        let (left, right) = match m.len() {
            17 => (":.-", ":-"),
            14 => (".", "."),
            _ => ("", ""),
        };
        let mut after = text[m.end()..].chars();
        let next = after.next();
        if text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| word(c) || left.contains(c))
            || next.is_some_and(word)
            || next.is_some_and(|c| right.contains(c)) && after.next().is_some_and(word)
        {
            at = m.start() + 1;
            continue;
        }
        emit(m.start(), m.end(), m.as_str());
        at = m.end();
    }
}

fn version_before(s: &str) -> bool {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"(?i)(?:\A|[^\p{L}\p{N}]|\d)(?:vers[iİı]on|верси[яию]|ver\.?|bu[iİı]ld|release|v)[\s\x1c-\x1f]*[:=]?[\s\x1c-\x1f]*\z"
    ).unwrap()
    });
    let start = s.char_indices().rev().nth(15).map_or(0, |(i, _)| i);
    VERSION.is_match(&s[start..])
}

fn whole_network(ip: u32, bits: u8, suffix: &str) -> bool {
    let Some(s) = suffix.strip_prefix('/') else {
        return false;
    };
    let digits: String = s
        .chars()
        .take(3)
        .take_while(|&c| decimal(c))
        .map(ascii_digit)
        .collect();
    if digits.len() > 2 {
        return false;
    }
    digits
        .parse::<u8>()
        .is_ok_and(|n| n <= bits && ip & (u32::MAX >> n) == 0)
}

#[cfg_attr(feature = "python", pyclass(frozen, module = "_cleaner_core"))]
pub struct RestoreExtras {
    fake: HashSet<u32>,
    opened: HashSet<String>,
    macs: HashMap<String, String>,
}

impl RestoreExtras {
    pub fn from_rows(ips: &[String], macs: Vec<String>, opened: HashSet<String>) -> Option<Self> {
        let mut fake = HashSet::new();
        for s in ips {
            let ip = s.split('/').next()?.parse::<Ipv4Addr>().ok()?;
            fake.insert(ip.to_bits() >> 8);
        }
        let macs = macs
            .into_iter()
            .map(|s| (identifiers::canonical("MAC", &s), s))
            .collect();
        Some(Self { fake, opened, macs })
    }

    fn ip(&self, text: &str, key: &[u8], hidden: bool, out: &mut Output) {
        static IPV4: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\d{1,3}(?:\\{0,2}\.\d{1,3}){3}").unwrap());
        let mut pos = 0;
        for m in IPV4.find_iter(text) {
            let raw = m.as_str();
            let left = &text[..m.start()];
            let right = &text[m.end()..];
            let sep = separator(raw);
            if raw.matches(sep).count() != 3
                || left
                    .chars()
                    .next_back()
                    .is_some_and(|c| word(c) || c == '.')
                || right.chars().next().is_some_and(word)
                || [".", r"\.", r"\\."].iter().any(|&s| {
                    right
                        .strip_prefix(s)
                        .and_then(|s| s.chars().next())
                        .is_some_and(decimal)
                })
            {
                continue;
            }
            let bare = dotted(raw);
            let Ok(ip) = bare.parse::<Ipv4Addr>() else {
                continue;
            };
            let Some(bits) = private_bits(ip.into()) else {
                continue;
            };
            if !self.fake.contains(&(ip.to_bits() >> 8))
                || self.opened.contains(&bare)
                || whole_network(ip.to_bits(), bits, right)
                || version_before(left)
            {
                continue;
            }
            if pos < m.start() {
                out.0.push(plain(&text[pos..m.start()]));
            }
            if hidden {
                emitted(out, raw, raw.to_owned(), "kept_by_policy");
            } else {
                // A private range with an issued /24 and a valid fixed prefix.
                let mapped = map_private(ip.to_bits(), bits, key, true).unwrap();
                emitted(
                    out,
                    raw,
                    Ipv4Addr::from(mapped).to_string().replace('.', sep),
                    "derived",
                );
            }
            pos = m.end();
        }
        if pos < text.len() {
            out.0.push(plain(&text[pos..]));
        }
    }

    pub fn restore<E>(
        &self,
        pieces: Vec<Piece>,
        key: &[u8],
        policy: &str,
        mut lookup: impl FnMut(&str) -> Result<(String, bool), E>,
    ) -> Result<Output, E> {
        let mut out = Output::default();
        for piece in pieces {
            if piece.1.is_some()
                || self.fake.is_empty()
                || policy == "off"
                || !piece.0.contains('.')
            {
                out.0.push(piece);
            } else {
                self.ip(&piece.0, key, policy == "hide", &mut out);
            }
        }
        if !self.macs.is_empty() {
            for (text, kind, raw) in std::mem::take(&mut out.0) {
                if kind.is_some() {
                    out.0.push((text, kind, raw));
                    continue;
                }
                let mut hits = vec![];
                mac_matches(&text, |a, b, mac| {
                    if let Some(key) = self.macs.get(&identifiers::canonical("MAC", mac)) {
                        hits.push((a, b, key));
                    }
                });
                let mut pos = 0;
                for (a, b, fake) in hits {
                    let (result, kept) = lookup(fake)?;
                    if pos < a {
                        out.0.push(plain(&text[pos..a]));
                    }
                    let raw = &text[a..b];
                    if kept {
                        emitted(&mut out, raw, raw.to_owned(), "kept_by_policy");
                    } else {
                        emitted(&mut out, raw, result, "altered");
                    }
                    pos = b;
                }
                if pos < text.len() {
                    out.0.push(plain(&text[pos..]));
                }
            }
        }
        Ok(out)
    }
}

#[derive(Default)]
struct Node {
    children: HashMap<String, usize>,
    terminal: bool,
}

#[cfg_attr(feature = "python", pyclass(frozen, module = "_cleaner_core"))]
pub struct LinkHosts {
    nodes: Vec<Node>,
    label_domains: HashSet<String>,
    domains: HashSet<String>,
    generic: HashSet<String>,
}

impl LinkHosts {
    pub fn build(
        hosts: HashSet<String>,
        labels: Vec<(String, bool)>,
        domains: HashSet<String>,
        generic: HashSet<String>,
    ) -> Self {
        let mut result = Self {
            nodes: vec![Node::default()],
            label_domains: HashSet::new(),
            domains,
            generic,
        };
        for host in hosts {
            result.add(&host.to_lowercase());
        }
        for (text, domain) in labels {
            let bare = text.trim_matches(['<', '>', '[', ']']).to_lowercase();
            for s in [
                format!("[[{bare}]]"),
                format!("<{bare}>"),
                format!("&lt;{bare}&gt;"),
                bare,
            ] {
                result.add(&s);
                if domain {
                    result.label_domains.insert(s);
                }
            }
        }
        result
    }

    fn add(&mut self, host: &str) {
        let mut node = 0;
        for label in host.split('.') {
            let next = self.nodes.len();
            node = *self.nodes[node]
                .children
                .entry(label.to_owned())
                .or_insert(next);
            if node == next {
                self.nodes.push(Node::default());
            }
        }
        self.nodes[node].terminal = true;
    }

    fn reaches_end(&self, host: &str) -> bool {
        let labels: Vec<_> = host.split('.').collect();
        let n = labels.len();
        let mut reachable = vec![false; n + 1];
        reachable[0] = true;
        let domain = if self
            .domains
            .contains(&labels[n.saturating_sub(2)..].join("."))
        {
            2
        } else if self.label_domains.contains(labels[n - 1]) {
            1
        } else {
            0
        };
        if domain > 0 {
            for (i, &part) in labels.iter().take(n.saturating_sub(domain)).enumerate() {
                if !self.generic.contains(part) {
                    break;
                }
                reachable[i + 1] = true;
            }
        }
        for first in 0..n {
            if !reachable[first] {
                continue;
            }
            let mut node = 0;
            for (j, &part) in labels.iter().enumerate().skip(first) {
                let Some(&next) = self.nodes[node].children.get(part) else {
                    break;
                };
                node = next;
                if self.nodes[node].terminal {
                    reachable[j + 1] = true;
                }
            }
        }
        reachable[n]
    }

    pub fn own(&self, host: &str) -> bool {
        let host = if host.starts_with('[') && host.ends_with(']') && !host.starts_with("[[") {
            &host[1..host.len() - 1]
        } else {
            host
        };
        if self.reaches_end(&host.to_lowercase()) {
            return true;
        }
        static PUNCT: &str = "!\"$&'()*+,;<=>^_\x60{|}~";
        let bare = host.trim_end_matches(|c| PUNCT.contains(c));
        bare != host
            && bare
                .chars()
                .next_back()
                .is_some_and(|c| word(c) && c != '_')
            && self.reaches_end(&bare.to_lowercase())
    }
}

/// A host in operator/user text must not be a fragment of a larger name.
/// The left and right boundaries deliberately differ for a final period.
#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn trusted_host(text: &str, host: &str) -> bool {
    let Some(first) = host.chars().next() else {
        return false;
    };
    let mut start = 0;
    while let Some(offset) = text[start..].find(host) {
        let a = start + offset;
        let after = &text[a + host.len()..];
        if !text[..a]
            .chars()
            .next_back()
            .is_some_and(|c| word(c) || c == '.' || c == '-')
            && !after
                .strip_prefix('.')
                .unwrap_or(after)
                .chars()
                .next()
                .is_some_and(|c| word(c) || c == '-')
        {
            return true;
        }
        start = a + first.len_utf8();
    }
    false
}

/// Expand links to whole processed marks, coalesce overlaps, and put the
/// exact source spelling back. Counter deltas include the removed marks.
pub fn protect_links(pieces: Vec<Piece>, links: Links) -> Option<Output> {
    let mut starts = vec![0];
    let mut bytes = vec![];
    for (text, kind, _) in &pieces {
        let offsets = if kind.is_none() && !text.is_ascii() {
            text.char_indices()
                .map(|(i, _)| i)
                .chain([text.len()])
                .collect()
        } else {
            Vec::new()
        };
        bytes.push(offsets);
        starts.push(starts.last()? + text.chars().count());
    }
    let at = |pos| starts.partition_point(|&v| v <= pos) - 1;
    let offset = |i: usize, pos: usize| {
        let rel = pos - starts[i];
        if bytes[i].is_empty() {
            rel
        } else {
            bytes[i][rel]
        }
    };
    let mut spans: Links = Vec::new();
    for (mut a, mut b) in links {
        if a >= b || b > *starts.last()? {
            return None;
        }
        let first = at(a);
        let last = at(b - 1);
        if pieces[first].1.is_some() {
            a = starts[first];
        }
        if pieces[last].1.is_some() {
            b = starts[last + 1];
        }
        if let Some((previous, end)) = spans.last_mut()
            && a < *end
        {
            if *previous > a {
                return None;
            }
            *end = (*end).max(b);
        } else {
            spans.push((a, b));
        }
    }
    let mut out = Output::default();
    let mut i = 0;
    let mut pos = 0;
    for (a, b) in spans {
        while starts[i + 1] <= a {
            if pos <= starts[i] {
                out.0.push(pieces[i].clone());
            } else {
                out.0.push(plain(pieces[i].0.get(offset(i, pos)..)?));
            }
            i += 1;
        }
        if pos.max(starts[i]) < a {
            out.0.push(plain(
                pieces[i]
                    .0
                    .get(offset(i, pos.max(starts[i]))..offset(i, a))?,
            ));
        }
        let mut written = String::new();
        while i < pieces.len() && starts[i] < b {
            let (_, kind, raw) = &pieces[i];
            if let Some(kind) = kind {
                written.push_str(raw);
                *out.1.entry(counter(kind)?).or_default() -= 1;
            } else {
                written.push_str(
                    raw.get(offset(i, a.max(starts[i]))..offset(i, b.min(starts[i + 1])))?,
                );
            }
            if starts[i + 1] > b {
                break;
            }
            i += 1;
        }
        emitted(&mut out, &written, written.clone(), "foreign_link");
        pos = b;
    }
    for (k, piece) in pieces.into_iter().enumerate().skip(i) {
        if pos <= starts[k] {
            out.0.push(piece);
        } else {
            out.0.push(plain(piece.0.get(offset(k, pos)..)?));
        }
    }
    Some(out)
}

/// A complete host is composite when its fake and original have at least
/// one label before the domain. A domain can itself be a user-typed label.
pub fn host_parts(key: &str, original: Option<&str>) -> Vec<(String, String)> {
    static LABEL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?:<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\])\z").unwrap()
    });
    let fakes = key.split('.').collect::<Vec<_>>();
    let labels = original.unwrap_or_default().split('.').collect::<Vec<_>>();
    let last = fakes.last().unwrap();
    let marked = if original.is_some() {
        LABEL.is_match(
            &last
                .replace(['İ', 'ı'], "I")
                .replace('ſ', "S")
                .replace('K', "K")
                .to_ascii_uppercase(),
        )
    } else {
        LABEL.is_match(last)
    };
    let left = fakes.len().saturating_sub(if marked { 1 } else { 2 });
    if original.is_some() && (left == 0 || fakes.len() > labels.len()) {
        return Vec::new();
    }
    let mut parts = Vec::new();
    for (i, &fake) in fakes.iter().take(left).enumerate() {
        parts.push((
            fake.to_owned(),
            labels.get(i).copied().unwrap_or("").to_owned(),
        ));
    }
    parts.push((
        fakes[left..].join("."),
        labels.get(left..).unwrap_or_default().join("."),
    ));
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_links_and_unicode() {
        let input = vec![
            plain("🌿 site.ru/a"),
            ("abc".into(), Some("derived".into()), "<MASK>".into()),
            plain("абв"),
        ];
        let (pieces, count) = protect_links(input, vec![(2, 12), (11, 15)]).unwrap();
        assert_eq!(
            pieces,
            [
                plain("🌿 "),
                (
                    "site.ru/a<MASK>а".into(),
                    Some("foreign_link".into()),
                    "site.ru/a<MASK>а".into()
                ),
                plain("бв")
            ]
        );
        assert_eq!(count["derived"], -1);
        assert_eq!(count["foreign_links"], 1);
    }
    #[test]
    fn derived_values_and_boundaries() {
        let table = RestoreExtras::from_rows(
            &["10.1.2.3".into()],
            vec!["02:00:00:00:00:01".into()],
            HashSet::from(["10.1.2.7".to_owned()]),
        )
        .unwrap();
        let reply = vec![plain(r"10\.1\.2\.6 10.1.2.7 build:10.1.2.8 0200.0000.0001")];
        let (_pieces, count) = table
            .restore(reply, &[0; 32], "mask", |_| {
                Ok::<_, ()>((String::new(), false))
            })
            .unwrap();
        assert_eq!(count, HashMap::from([("derived", 1), ("altered", 1)]));
        assert!(trusted_host("use my.test. but not their.test", "my.test"));
        assert!(!trusted_host("my.test.evil other-my.test", "my.test"));
    }
    #[test]
    fn domain_ends_and_generic_parts() {
        let table = LinkHosts::build(
            HashSet::from(["host-1".into(), "domain-1.example".into()]),
            vec![("<ORG_1>".into(), true)],
            HashSet::from(["domain-1.example".into()]),
            HashSet::from(["www".into()]),
        );
        assert!(table.own("www.host-1.domain-1.example$"));
        assert!(table.own("www.host-1.[[org_1]]"));
        assert!(!table.own("www.host-1"));
        assert!(!table.own("domain-1.example.evil"));
        assert_eq!(
            host_parts("web.host-1.<ORG_1>", Some("web.ser.local.test"))[2],
            ("<ORG_1>".into(), "local.test".into())
        );
    }
}

//! Match only surrogates issued by this chat. Exact mode is used for answers,
//! loose mode protects earlier replacements during subsequent cleaning.
use crate::{
    address,
    text::{Offsets, word},
};
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

const LABEL: &str = r"(?:<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\])";
static LABELS: LazyLock<Regex> = LazyLock::new(|| Regex::new(LABEL).unwrap());
static SID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(S-1-5-21-\d+-\d+-\d+)(?:-\d+)?").unwrap());
static MAC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:[a-f0-9]{2}:){5}[a-f0-9]{2}|(?:[a-f0-9]{2}-){5}[a-f0-9]{2}|",
        r"(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|[a-f0-9]{12}"
    ))
    .unwrap()
});

fn compact_mac(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase()
}

#[derive(Default)]
struct Host {
    children: HashMap<String, Host>,
    key: Option<String>,
}

#[derive(Default)]
pub struct Table {
    keys: HashMap<String, String>,
    hosts: Host,
    macs: HashMap<String, String>,
    digits: HashMap<String, String>,
    pub addresses: HashSet<String>,
    v4: bool,
    v6: bool,
    sid: bool,
}

pub type Match = (usize, usize, String);

impl Table {
    pub fn contains(&self, key: &str) -> bool {
        self.keys.contains_key(key)
    }

    pub fn new(rows: Vec<(String, String, bool)>) -> Self {
        let mut table = Table {
            keys: HashMap::with_capacity(rows.len()),
            ..Table::default()
        };
        for (key, kind, short) in rows {
            match kind.as_str() {
                "host" if short => {
                    let mut node = &mut table.hosts;
                    for label in key.to_lowercase().split('.') {
                        node = node.children.entry(label.to_owned()).or_default();
                    }
                    node.key = Some(key.clone());
                }
                "mac" => {
                    table.macs.insert(key.to_ascii_lowercase(), key.clone());
                    table
                        .digits
                        .entry(compact_mac(&key))
                        .or_insert_with(|| key.clone());
                }
                "sid" => table.sid = true,
                "ip" | "ip6" => {
                    table.v4 |= kind == "ip";
                    table.v6 |= kind == "ip6";
                    table.addresses.insert(key.clone());
                    if let Some((bare, _)) = key.split_once('/') {
                        table.addresses.insert(bare.to_owned());
                    }
                }
                _ => (),
            }
            table.keys.insert(key, kind);
        }
        table
    }

    fn names(&self, text: &str, hits: &mut Vec<Match>) {
        static NAMES: LazyLock<[Regex; 3]> = LazyLock::new(|| {
            let part = format!(r"(?:[\p{{L}}\p{{N}}_-]+|{LABEL})");
            ["\\.", r"\\\.", r"\\\\\."].map(|sep| {
                let times = if sep == r"\." { "*" } else { "+" };
                Regex::new(&format!(r"{part}(?:{sep}{part}){times}")).unwrap()
            })
        });
        if self.hosts.children.is_empty() {
            return;
        }
        for (pattern, sep) in NAMES.iter().zip([".", r"\.", r"\\."]) {
            if sep != "." && !text.contains(sep) {
                continue;
            }
            for m in pattern.find_iter(text) {
                let before = &text[..m.start()];
                let mut start = m.start();
                if sep == "." && before.ends_with('%') {
                    if m.as_str().starts_with("40") && m.len() > 2 {
                        start += 2;
                    } else if let Some(dot) = m.as_str().find('.') {
                        // Only the first label touches a percent escape. A domain
                        // following it still starts at a valid word boundary.
                        start += dot + 1;
                    } else {
                        continue;
                    }
                }
                // A regex word boundary can itself be escaped in JSON.
                let bounded = sep != "."
                    && m.as_str().starts_with('b')
                    && before.chars().rev().take_while(|c| *c == '\\').count() == sep.len() - 1;
                self.chain(&text[start..m.end()], start, sep, hits);
                if bounded {
                    self.chain(&text[start + 1..m.end()], start + 1, sep, hits);
                }
            }
        }
    }

    fn chain(&self, name: &str, start: usize, sep: &str, hits: &mut Vec<Match>) {
        if !name.contains(sep) {
            if let Some(key) = self
                .hosts
                .children
                .get(&name.to_lowercase())
                .and_then(|n| n.key.as_ref())
            {
                hits.push((start, start + name.len(), key.clone()));
            }
            return;
        }
        let mut offset = start;
        let mut parts = Vec::new();
        for part in name.split(sep) {
            parts.push((offset, offset + part.len(), part.to_lowercase()));
            offset += part.len() + sep.len();
        }
        let mut first = 0;
        while first < parts.len() {
            let mut node = &self.hosts;
            let mut best = None;
            for (i, (_, _, label)) in parts.iter().enumerate().skip(first) {
                let Some(child) = node.children.get(label) else {
                    break;
                };
                node = child;
                if let Some(key) = &node.key {
                    best = Some((i, key));
                }
            }
            if let Some((i, key)) = best {
                hits.push((parts[first].0, parts[i].1, key.clone()));
                first = i + 1;
            } else {
                first += 1;
            }
        }
    }

    pub fn find(&self, text: &str, loose: bool) -> Vec<Match> {
        if self.keys.is_empty() {
            return vec![];
        }
        let mut hits = Vec::new();
        if text.contains('_') {
            for m in LABELS.find_iter(text) {
                if self.keys.contains_key(m.as_str()) {
                    hits.push((m.start(), m.end(), m.as_str().to_owned()));
                }
            }
        }
        address::addresses(text, self.v4, self.v6, false, |a| {
            let kind = if a.bare.contains(':') { "ip6" } else { "ip" };
            if self.keys.get(&a.key).is_some_and(|k| k == kind) {
                hits.push((a.start, a.end, a.key));
            } else if self.keys.get(&a.bare).is_some_and(|k| k == kind) {
                hits.push((a.start, a.bare_end, a.bare));
            }
        });
        if !self.macs.is_empty() {
            for m in MAC.find_iter(text) {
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
                    continue;
                }
                let key = self.macs.get(&m.as_str().to_ascii_lowercase()).or_else(|| {
                    if loose {
                        self.digits.get(&compact_mac(m.as_str()))
                    } else {
                        None
                    }
                });
                if let Some(key) = key {
                    hits.push((m.start(), m.end(), key.clone()));
                }
            }
        }
        if self.sid {
            let neighbor = |c| word(c) || c == '-';
            for caps in SID.captures_iter(text) {
                let whole = caps.get(0).unwrap();
                let prefix = caps.get(1).unwrap();
                if !text[..whole.start()]
                    .chars()
                    .next_back()
                    .is_some_and(neighbor)
                    && !text[whole.end()..].chars().next().is_some_and(neighbor)
                    && self.keys.get(prefix.as_str()).is_some_and(|k| k == "sid")
                {
                    hits.push((
                        whole.start(),
                        if loose { whole.end() } else { prefix.end() },
                        prefix.as_str().to_owned(),
                    ));
                }
            }
        }
        self.names(text, &mut hits);
        hits.sort_by_key(|(start, end, _)| (*start, std::cmp::Reverse(*end)));
        let mut last = 0;
        hits.retain(|(start, end, _)| {
            if *start < last {
                false
            } else {
                last = *end;
                true
            }
        });
        if !hits.is_empty() && !text.is_ascii() {
            let offsets = Offsets::new(text);
            for (a, b, _) in &mut hits {
                *a = offsets.character(*a);
                *b = offsets.character(*b);
            }
        }
        hits
    }
}

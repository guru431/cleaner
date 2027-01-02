//! Shared indices for dictionary detection and the independent final leak check.
//! An index owns its data, there is no process-wide cache of chat contents.
use crate::text::{Folded, decimal, letter, word};
use aho_corasick::{AhoCorasick, AhoCorasickKind, BuildError};
use std::collections::{BTreeSet, HashMap};

pub type Hit = (usize, usize, usize);

#[derive(Clone, Copy, PartialEq)]
pub enum Bounds {
    Strict,
    Letters,
    None,
}

fn bounded(text: &str, a: usize, b: usize, mode: Bounds) -> bool {
    if mode == Bounds::None {
        return true;
    }
    let mut left = text[..a].chars().rev();
    let mut right = text[b..].chars();
    let (before, after) = (left.next(), right.next());
    let mut value = text[a..b].chars();
    let first = value.next().unwrap();
    let last = value.next_back().unwrap_or(first);
    if decimal(first) && before.is_some_and(decimal) || decimal(last) && after.is_some_and(decimal)
    {
        return false;
    }
    match mode {
        Bounds::Letters => !before.is_some_and(letter) && !after.is_some_and(letter),
        Bounds::Strict => {
            let neighbor = |c| word(c) || c == '-';
            !(before.is_some_and(neighbor)
                || after.is_some_and(neighbor)
                || before == Some('.') && decimal(first) && left.next().is_some_and(decimal)
                || after == Some('.') && decimal(last) && right.next().is_some_and(decimal))
        }
        Bounds::None => true,
    }
}

struct Entry {
    mode: Bounds,
    index: usize,
    loose: bool,
    length: usize,
    order: usize,
}

pub struct Forms {
    automaton: Option<AhoCorasick>,
    entries: Vec<Entry>,
}

pub type Buckets = HashMap<(String, usize, usize), usize>;

impl Forms {
    pub fn new<'a>(forms: impl IntoIterator<Item = (&'a str, Bounds)>) -> Result<Self, BuildError> {
        Self::ordered(forms, 0, None).map(|(index, _)| index)
    }

    // Both automata use the first occurrence of a length in the full list,
    // even when the spelling that established its priority doesn't match.
    pub fn ordered<'a>(
        forms: impl IntoIterator<Item = (&'a str, Bounds)>,
        offset: usize,
        prior: Option<&Buckets>,
    ) -> Result<(Self, Buckets), BuildError> {
        let mut patterns = Vec::new();
        let mut entries = Vec::new();
        let mut buckets = HashMap::new();
        for (i, (form, mode)) in forms.into_iter().enumerate() {
            let index = i + offset;
            let needle = Folded::new(form).text;
            if needle.trim().is_empty() {
                continue;
            }
            let first = needle.chars().next().unwrap();
            let loose = mode == Bounds::None || !word(first) || first == '_';
            let length = needle.chars().count();
            // The original index visits lengths in insertion order within a
            // common first token. Preserve this order for equal-priority spans.
            let order = if loose {
                index
            } else {
                let digits = decimal(first);
                let head: String = needle
                    .chars()
                    .take_while(|&c| word(c) && c != '_' && decimal(c) == digits)
                    .collect();
                let prefix = if length > 64 { (length - 1) / 64 } else { 0 };
                let bucket = (head, prefix, length);
                *prior
                    .and_then(|base| base.get(&bucket))
                    .unwrap_or_else(|| buckets.entry(bucket).or_insert(index))
            };
            patterns.push(needle);
            entries.push(Entry {
                mode,
                index,
                loose,
                length,
                order,
            });
        }
        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(patterns)?,
            )
        };
        Ok((Self { automaton, entries }, buckets))
    }

    pub fn find(&self, text: &str) -> Vec<Hit> {
        self.find_with(text, None)
    }

    pub fn find_with(&self, text: &str, extra: Option<&Self>) -> Vec<Hit> {
        if self.automaton.is_none() && extra.is_none() {
            return Vec::new();
        }
        let text = Folded::new(text);
        let mut hits = Vec::new();
        for index in std::iter::once(self).chain(extra) {
            let Some(ac) = &index.automaton else {
                continue;
            };
            for m in ac.find_overlapping_iter(&text.text) {
                let e = &index.entries[m.pattern().as_usize()];
                if bounded(&text.text, m.start(), m.end(), e.mode) {
                    let (start, end) = text.span(m.start(), m.end());
                    hits.push((start, end, e));
                }
            }
        }
        hits.sort_by_key(|&(start, _, e)| {
            if e.loose {
                (1, e.index, 0, 0, start)
            } else {
                (0, start, (e.length - 1) / 64, e.order, e.index)
            }
        });
        hits.into_iter().map(|(a, b, e)| (a, b, e.index)).collect()
    }
}

pub const DIGIT_TYPES: [&str; 9] = [
    "PHONE",
    "INN",
    "SNILS",
    "OGRN",
    "KPP",
    "OMS",
    "CARD",
    "PASSPORT",
    "BANK_ACCOUNT",
];

pub fn digit_keys(kind: &str, form: &str) -> Vec<String> {
    if !DIGIT_TYPES.contains(&kind)
        || matches!(kind, "PASSPORT" | "BANK_ACCOUNT") && form.chars().any(letter)
    {
        return Vec::new();
    }
    let digits: String = form.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 9 {
        return Vec::new();
    }
    let intl = form.trim_start().starts_with('+');
    if kind == "PHONE"
        && ((!intl && digits.len() == 10)
            || (digits.len() == 11
                && (digits.starts_with('7') || !intl && digits.starts_with('8'))))
    {
        let tail = &digits[digits.len() - 10..];
        return BTreeSet::from([tail.to_owned(), format!("7{tail}"), format!("8{tail}")])
            .into_iter()
            .collect();
    }
    vec![digits]
}

pub fn separator(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '.' | '(' | ')' | '-' | '\u{2010}'..='\u{2015}' | '\u{2212}')
}

pub struct Digits {
    keys: HashMap<String, usize>,
    longest: usize,
}

impl Digits {
    pub fn new(keys: Vec<String>) -> Self {
        Self {
            longest: keys.iter().map(String::len).max().unwrap_or(0),
            keys: keys.into_iter().enumerate().map(|(i, k)| (k, i)).collect(),
        }
    }

    pub fn find(&self, text: &str) -> Vec<Hit> {
        self.find_with(text, None)
    }

    // Both tables participate in the same longest-match decision. Running
    // two independent scans could return a partial phone or account number.
    pub fn find_with(&self, text: &str, tail: Option<(&Self, usize)>) -> Vec<Hit> {
        let longest = self.longest.max(tail.map_or(0, |(index, _)| index.longest));
        if longest == 0 {
            return Vec::new();
        }
        let chars: Vec<char> = text.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        let mut digits = String::new();
        while i < chars.len() {
            if !chars[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let mut j = i;
            let mut best = None;
            digits.clear();
            // Only match complete digit groups. A newline always breaks a chain.
            while j < chars.len() && chars[j].is_ascii_digit() && digits.len() < longest {
                while j < chars.len() && chars[j].is_ascii_digit() && digits.len() <= longest {
                    digits.push(chars[j]);
                    j += 1;
                }
                if digits.len() >= 9
                    && let Some(payload) = self.keys.get(&digits).copied().or_else(|| {
                        tail.and_then(|(index, offset)| {
                            index.keys.get(&digits).map(|&i| i + offset)
                        })
                    })
                {
                    best = Some((j, payload));
                }
                for _ in 0..3 {
                    if j == chars.len() || !separator(chars[j]) {
                        break;
                    }
                    j += 1;
                }
            }
            if let Some((end, payload)) = best {
                let mut start = i;
                if start > 0 && chars[start - 1] == '(' {
                    let part = &chars[start..end];
                    if part.iter().filter(|&&c| c == ')').count()
                        > part.iter().filter(|&&c| c == '(').count()
                    {
                        start -= 1;
                    }
                }
                if start > 0 && chars[start - 1] == '+' {
                    start -= 1;
                }
                let side = |c| letter(c) || c == '_';
                if (start == 0 || !side(chars[start - 1]))
                    && (end == chars.len() || !side(chars[end]))
                {
                    out.push((start, end, payload));
                }
                i = end;
            } else {
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn phone_across_groups() {
        let index = Digits::new(digit_keys("PHONE", "+7 (901) 123-45-67"));
        for value in ["8 901 123 45 67", "(901) 123-45-67", "+79011234567"] {
            let hits = index.find(value);
            assert_eq!(hits.len(), 1);
            assert_eq!((hits[0].0, hits[0].1), (0, value.len()));
        }
        assert!(
            index
                .find("x9011234567 901\n123-45-67 09011234567")
                .is_empty()
        );
    }
    #[test]
    fn matching_does_not_discard_overlaps_or_duplicate_payloads() {
        use Bounds::*;
        let f = Forms::new([
            ("ла ла", Letters),
            ("Ла", Strict),
            ("ла", Letters),
            ("ла", None),
        ])
        .unwrap();
        assert_eq!(
            f.find("ЛА ла ла"),
            [
                (0, 5, 0),
                (0, 2, 1),
                (0, 2, 2),
                (3, 8, 0),
                (3, 5, 1),
                (3, 5, 2),
                (6, 8, 1),
                (6, 8, 2),
                (0, 2, 3),
                (3, 5, 3),
                (6, 8, 3)
            ]
        );
    }
}

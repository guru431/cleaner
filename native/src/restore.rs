//! Restore only unprotected pieces. URL checks happen before this stage and
//! previously processed pieces (including restored originals) are never rescanned.
use crate::{
    surrogates::Table,
    text::{ascii_digit, decimal, word},
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

#[path = "restore_hosts.rs"]
pub mod hosts;

pub type Piece = (String, Option<String>, String);

pub struct Value {
    pub kind: String,
    pub ip: bool,
    pub original: String,
    pub kept: bool,
    pub held: bool,
}

pub const TYPES: &str = "PERSON|ORG|ADDRESS|EMAIL|PHONE|BIRTHDATE|PASSPORT|INN|SNILS|OGRN|KPP|OMS|CARD|BANK_ACCOUNT|SECRET|ACCOUNT|IP|MAC|HOST|DOMAIN|SID|DN|TERM";
pub(crate) const OPEN: &str = r"(?i:&lt;|&#0*60;|&#x0*3c;)";
pub(crate) const CLOSE: &str = r"(?i:&gt;|&#0*62;|&#x0*3e;)";
pub(crate) static TOLERANT: LazyLock<Regex> = LazyLock::new(|| {
    let names = TYPES.replace('_', r"\\?_");
    // Python's Unicode \s also includes the four information separators.
    let gap = r"[\s\x1c-\x1f]*";
    Regex::new(&format!(r"(?:(\\?<|{OPEN}|\\?\[\\?\[){gap})?((?i-u:{names})){gap}\\?_{gap}(\d+)(?:{gap}(\\?>|{CLOSE}|\\?\]\\?\]))?")).unwrap()
});
pub(crate) static WRAPPED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:<|{OPEN}|\[\[)[a-zA-Z]+(?:_[a-zA-Z]+)*_\d+(?:>|{CLOSE}|\]\])"
    ))
    .unwrap()
});

pub(crate) fn label_bounds(text: &str, caps: &regex::Captures<'_>) -> bool {
    let m = caps.get(0).unwrap();
    (caps.get(1).is_some()
        || !text[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| word(c) || c == '<' || c == '['))
        && (caps.get(4).is_some() || !text[m.end()..].chars().next().is_some_and(word))
}

fn derived(left: &str, right: &str) -> bool {
    let Some(prefix) = left.strip_suffix('.') else {
        return after_part(right);
    };
    let mut previous = prefix.chars().rev();
    let mut c = previous.next();
    for _ in 0..2 {
        if c == Some('\\') {
            c = previous.next();
        }
    }
    c.is_some_and(|c| word(c) || matches!(c, '>' | ']' | '-')) || after_part(right)
}

fn after_part(text: &str) -> bool {
    [".", r"\.", r"\\."].iter().any(|&sep| {
        text.strip_prefix(sep)
            .and_then(|s| s.chars().next())
            .is_some_and(|c| word(c) && c != '_')
    })
}

pub(crate) fn render(
    value: &Value,
    raw: &str,
    left: &str,
    right: &str,
    exact: bool,
) -> (String, &'static str) {
    if value.kept {
        return (raw.to_owned(), "kept_by_policy");
    }
    if value.held {
        return (raw.to_owned(), "held");
    }
    let mut original = value.original.as_str();
    if value.ip
        && right
            .strip_prefix('/')
            .and_then(|s| s.chars().next())
            .is_some_and(decimal)
        && let Some((addr, _)) = original.split_once('/')
    {
        original = addr;
    }
    if !exact {
        return (original.to_owned(), "altered");
    }
    let mut result = original.to_owned();
    if matches!(value.kind.as_str(), "host" | "ip") && raw.contains(r"\.") {
        result = original.replace('.', if raw.contains(r"\\.") { r"\\." } else { r"\." });
    }
    if value.kind == "host"
        && raw.chars().any(char::is_uppercase)
        && !raw.chars().any(char::is_lowercase)
    {
        result = result.to_uppercase();
    }
    let kind = if matches!(value.kind.as_str(), "host" | "label") && derived(left, right) {
        "derived"
    } else {
        "restored"
    };
    (result, kind)
}

fn label(name: &str, number: &str, square: bool) -> String {
    let digits = number.chars().map(ascii_digit).collect::<String>();
    let digits = digits.trim_start_matches('0');
    let body = format!(
        "{}_{}",
        name.replace('\\', "").to_ascii_uppercase(),
        if digits.is_empty() { "0" } else { digits }
    );
    if square {
        format!("[[{body}]]")
    } else {
        format!("<{body}>")
    }
}

fn plain(text: &str) -> Piece {
    (text.to_owned(), None, text.to_owned())
}

#[derive(Default)]
pub struct ResultParts {
    pub pieces: Vec<Piece>,
    pub counters: HashMap<&'static str, usize>,
}

impl ResultParts {
    fn emit(&mut self, raw: &str, result: String, kind: &'static str) {
        let counter = if kind == "kept_by_policy" {
            "kept"
        } else {
            kind
        };
        *self.counters.entry(counter).or_default() += 1;
        self.pieces
            .push((result, Some(kind.to_owned()), raw.to_owned()));
    }
}

impl Table {
    pub fn restore<E>(
        &self,
        pieces: Vec<Piece>,
        tolerant: bool,
        square: bool,
        foreign: &HashSet<String>,
        mut lookup: impl FnMut(&str, bool) -> Result<Value, E>,
        max_bytes: Option<usize>,
    ) -> Result<Option<ResultParts>, E> {
        let mut out = ResultParts::default();
        // Account for expanded pieces before copying any more of them.
        // The host checks the final result including plain text and derived addresses.
        let mut budget = max_bytes.unwrap_or(usize::MAX);
        for (text, kind, raw) in pieces {
            if kind.is_some() {
                out.pieces.push((text, kind, raw));
                continue;
            }
            let mut cursor = 0;
            let mut chars = text.chars();
            for (a, b, key) in self.find(&text, false) {
                let previous = text.len() - chars.as_str().len();
                for _ in cursor..a {
                    chars.next();
                }
                let start = text.len() - chars.as_str().len();
                for _ in a..b {
                    chars.next();
                }
                let end = text.len() - chars.as_str().len();
                if a > cursor {
                    out.pieces.push(plain(&text[previous..start]));
                }
                let raw = &text[start..end];
                let (result, kind) = render(
                    &lookup(&key, true)?,
                    raw,
                    &text[..start],
                    &text[end..],
                    true,
                );
                let Some(left) = budget.checked_sub(result.len()) else {
                    return Ok(None);
                };
                budget = left;
                out.emit(raw, result, kind);
                cursor = b;
            }
            if !chars.as_str().is_empty() {
                out.pieces.push(plain(chars.as_str()));
            }
        }
        if !tolerant {
            return Ok(Some(out));
        }
        for wrapped in [false, true] {
            for (text, kind, raw) in std::mem::take(&mut out.pieces) {
                if kind.is_some() || !text.contains('_') {
                    out.pieces.push((text, kind, raw));
                    continue;
                }
                let mut pos = 0;
                let re = if wrapped { &*WRAPPED } else { &*TOLERANT };
                for caps in re.captures_iter(&text) {
                    let matched = caps.get(0).unwrap();
                    let (a, b) = (matched.start(), matched.end());
                    let raw = matched.as_str();
                    if foreign.contains(&raw.to_uppercase()) {
                        continue;
                    }
                    let (result, kind) = if wrapped {
                        (raw.to_owned(), "unknown")
                    } else {
                        let open = caps.get(1).is_some();
                        let close = caps.get(4).is_some();
                        if !label_bounds(&text, &caps) {
                            continue;
                        }
                        let canonical = label(&caps[2], &caps[3], square);
                        if self.contains(&canonical) {
                            render(
                                &lookup(&canonical, false)?,
                                &canonical,
                                &text[..a],
                                &text[b..],
                                false,
                            )
                        } else if open || close {
                            (raw.to_owned(), "unknown")
                        } else {
                            continue;
                        }
                    };
                    if a > pos {
                        out.pieces.push(plain(&text[pos..a]));
                    }
                    let Some(left) = budget.checked_sub(result.len()) else {
                        return Ok(None);
                    };
                    budget = left;
                    out.emit(raw, result, kind);
                    pos = b;
                }
                if pos < text.len() {
                    out.pieces.push(plain(&text[pos..]));
                }
            }
        }
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_tolerant_and_protected() {
        let table = Table::new(vec![("<EMAIL_1>".into(), "label".into(), true)]);
        let input = vec![
            plain("я <EMAIL_1> / &lt;email_٠١&gt; / <EMAIL_99>"),
            (
                "<EMAIL_1>".into(),
                Some("foreign_link".into()),
                "<EMAIL_1>".into(),
            ),
        ];
        let result = table
            .restore(
                input,
                true,
                false,
                &HashSet::new(),
                |_, _| {
                    Ok::<_, ()>(Value {
                        kind: "label".into(),
                        ip: false,
                        original: "a@b.test".into(),
                        kept: false,
                        held: false,
                    })
                },
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result
                .pieces
                .iter()
                .map(|p| p.0.as_str())
                .collect::<String>(),
            "я a@b.test / a@b.test / <EMAIL_99><EMAIL_1>"
        );
        assert_eq!(
            result.counters,
            HashMap::from([("altered", 1), ("unknown", 1), ("restored", 1)])
        );
    }
}

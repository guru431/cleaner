//! Streaming boundaries and transport-independent SSE parsing.
use crate::text::{space, word};
use regex::Regex;
use std::collections::VecDeque;
use std::sync::LazyLock;

const WS: [char; 4] = [' ', '\n', '\t', '\r'];
fn word_start(s: &str) -> usize {
    s.rfind(WS).map_or(0, |p| p + 1)
}

fn boundary(s: &str) -> usize {
    let end = word_start(s);
    let tail = &s[end..];
    let Some((cut, _)) = tail.char_indices().rev().nth(511) else {
        return end;
    };
    if cut == 0 {
        return end;
    }
    for (i, c) in tail.char_indices().rev() {
        if !word(c) && !r".:/<>[]&#;\-".contains(c) {
            return end + i + c.len_utf8();
        }
    }
    end + cut
}

pub fn safe_cut(s: &str) -> usize {
    s[..boundary(s)].chars().count()
}

// Only inspect the last 512 code points, plus a character of left context.
// A malformed label with an unbounded run of spaces must eventually pass as-is.
fn label_tail(s: &str) -> Option<usize> {
    static TAIL: LazyLock<Regex> = LazyLock::new(|| {
        let names = crate::restore::TYPES.replace('_', r"\\?_");
        let ws = r"[\s\x1c-\x1f]*";
        let suffix = format!(r"(?i-u:{names}){ws}(?:\\?_{ws}(?:\d+{ws})?)?");
        Regex::new(&format!(
            r"(?:(?:\\?<|&lt;|\\?\[\\?\[){ws}(?:{suffix})?|(?P<bare>{suffix}))\z"
        ))
        .unwrap()
    });
    let offset = s.char_indices().rev().nth(512).map_or(0, |(i, _)| i);
    let caps = TAIL.captures(&s[offset..])?;
    let start = caps.get(0)?.start() + offset;
    if caps.name("bare").is_some()
        && s[..start]
            .chars()
            .next_back()
            .is_some_and(|c| word(c) || matches!(c, '<' | '['))
    {
        return None;
    }
    let tail = &s[start..];
    (tail.chars().count() <= 512
        && tail
            .chars()
            .filter(|c| space(*c))
            .map(char::len_utf8)
            .sum::<usize>()
            <= 256)
        .then_some(start)
}

/// Character offset for the next text delta. A link candidate additionally keeps
/// the whole word containing the possible start of a replacement.
pub fn delta_cut(s: &str, links: bool) -> usize {
    let mut cut = if links { word_start(s) } else { boundary(s) };
    if let Some(start) = label_tail(&s[..cut]) {
        cut = if links {
            word_start(&s[..start])
        } else {
            start
        };
    }
    s[..cut].chars().count()
}

/// After overflow do not restore text until every open reference has ended.
pub fn raw_part(chunk: &str, ends: Vec<String>) -> (usize, Option<Vec<String>>) {
    let mut pending = VecDeque::from(ends);
    let mut rest = chunk;
    while let Some(end) = pending.front() {
        match end.as_str() {
            "attribute" | "value" => {
                rest = rest.trim_start_matches(space);
                let Some(c) = rest.chars().next() else { break };
                let equal = end == "attribute";
                pending.pop_front();
                if equal {
                    if c != '=' {
                        return (chunk.chars().count() - rest.chars().count(), None);
                    }
                    pending.push_back("value".into());
                    rest = &rest[1..];
                } else if matches!(c, '\'' | '"') {
                    pending.push_back(c.to_string());
                    rest = &rest[1..];
                }
            }
            "reference" => {
                let Some((_, tail)) = rest.split_once('\n') else {
                    break;
                };
                pending[0] = "\r\n".into();
                rest = tail;
            }
            _ => {
                let Some((i, c)) = rest.char_indices().find(|(_, c)| end.contains(*c)) else {
                    break;
                };
                rest = &rest[if WS.contains(&c) { i } else { i + c.len_utf8() }..];
                pending.pop_front();
            }
        }
    }
    if pending.is_empty()
        && let Some(i) = rest.find(WS)
    {
        return (
            chunk[..chunk.len() - rest.len() + i + 1].chars().count(),
            None,
        );
    }
    (chunk.chars().count(), Some(pending.into()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Limit,
    Utf8,
}

/// Lines are decoded lazily, so data already received can be delivered before
/// the first malformed line even when both were in the same network chunk.
pub struct Lines {
    pending: Vec<u8>,
    start: usize,
    scan: usize,
    remaining: usize,
    line_size: usize,
    remaining_lines: usize,
}

impl Lines {
    pub fn new(total: usize, line_size: usize, count: Option<usize>) -> Self {
        Self {
            pending: vec![],
            start: 0,
            scan: 0,
            remaining: total,
            line_size,
            remaining_lines: count.unwrap_or(usize::MAX),
        }
    }
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), Error> {
        self.remaining = self
            .remaining
            .checked_sub(chunk.len())
            .ok_or(Error::Limit)?;
        self.pending.drain(..self.start);
        self.scan -= self.start;
        self.start = 0;
        self.pending.extend(chunk);
        Ok(())
    }
    pub fn line(&mut self, eof: bool) -> Result<Option<&str>, Error> {
        let bytes = &self.pending;
        while self.scan < bytes.len() && !matches!(bytes[self.scan], b'\r' | b'\n') {
            self.scan += 1
        }
        let end = self.scan;
        if end - self.start > self.line_size {
            return Err(Error::Limit);
        }
        if self.start == bytes.len()
            || (!eof && (end == bytes.len() || (bytes[end] == b'\r' && end + 1 == bytes.len())))
        {
            return Ok(None);
        }
        self.remaining_lines = self.remaining_lines.checked_sub(1).ok_or(Error::Limit)?;
        let value = std::str::from_utf8(&bytes[self.start..end]).map_err(|_| Error::Utf8)?;
        self.start = if bytes[end..].starts_with(b"\r\n") {
            end + 2
        } else {
            (end + 1).min(bytes.len())
        };
        self.scan = self.start;
        Ok(Some(value))
    }
}

pub struct Events {
    data: String,
    first: bool,
    started: bool,
    limit: usize,
}
impl Events {
    pub fn new(limit: usize) -> Self {
        Self {
            data: String::new(),
            first: true,
            started: false,
            limit,
        }
    }
    pub fn feed(&mut self, line: &str) -> Result<Option<&str>, Error> {
        let line = if std::mem::take(&mut self.first) {
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        if line == "data" || line.starts_with("data:") {
            let value = line.get(5..).unwrap_or("");
            let value = value.strip_prefix(' ').unwrap_or(value);
            let extra = value.len() + usize::from(self.started);
            if !self.started {
                self.data.clear()
            }
            if self.data.len().saturating_add(extra) > self.limit {
                return Err(Error::Limit);
            }
            if self.started {
                self.data.push('\n')
            }
            self.started = true;
            self.data.push_str(value);
        } else if line.is_empty() && self.started {
            self.started = false;
            let payload = self.data.trim_matches(space);
            if !payload.is_empty() {
                return Ok(Some(payload));
            }
        }
        Ok(None)
    }
}

/// Send a visible prefix and retain just enough text to mask a connection
/// token split between two text deltas.
pub fn redact_piece(s: &str, key: &str) -> (String, String) {
    if key.is_empty() {
        return (s.to_string(), String::new());
    }
    let (mut shown, tail) = if let Some((head, tail)) = s.rsplit_once(key) {
        let mut visible = head.replace(key, "***");
        visible.push_str("***");
        (visible, tail)
    } else {
        (String::new(), s)
    };
    let mut split = tail.len();
    for (i, _) in tail.char_indices().rev().take(key.chars().count() - 1) {
        if key.starts_with(&tail[i..]) {
            split = i
        }
    }
    shown.push_str(&tail[..split]);
    (shown, tail[split..].to_string())
}

pub fn session_id(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = format!("{:032x}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

pub fn wire_secrets(values: &[&str]) -> Vec<Vec<u8>> {
    use std::fmt::Write;
    let mut variants = vec![];
    for &value in values.iter().filter(|v| !v.is_empty()) {
        let json = serde_json::to_string(value).expect("serializing a string");
        let escaped = &json[1..json.len() - 1];
        let mut ascii = String::new();
        for ch in escaped.encode_utf16() {
            if ch > 126 {
                let _ = write!(&mut ascii, r"\u{ch:04x}");
            } else {
                ascii.push(ch as u8 as char)
            }
        }
        variants.extend([
            value.as_bytes().to_vec(),
            escaped.as_bytes().to_vec(),
            ascii.into_bytes(),
        ]);
    }
    variants.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    variants.dedup();
    variants
}

fn prefix(bytes: &[u8], limit: usize, strict: bool) -> &[u8] {
    let data = &bytes[..limit.min(bytes.len())];
    if strict || data.last().is_none_or(u8::is_ascii) {
        return data;
    }
    let start = data.iter().rposition(|b| b & 0xc0 != 0x80).unwrap_or(0);
    if std::str::from_utf8(&data[start..]).is_err_and(|e| e.error_len().is_none()) {
        &data[..start]
    } else {
        data
    }
}

/// Keep all matches, even overlapping ones. One ordered iterator per token
/// avoids keeping a list of positions proportional to a malicious response.
fn occurrences<'a>(input: &'a [u8], key: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut failure = vec![0; key.len()];
    let mut j = 0;
    for i in 1..key.len() {
        while j > 0 && key[i] != key[j] {
            j = failure[j - 1]
        }
        if key[i] == key[j] {
            j += 1
        }
        failure[i] = j;
    }
    j = 0;
    let mut bytes = input.iter().enumerate();
    std::iter::from_fn(move || {
        for (i, &b) in bytes.by_ref() {
            while j > 0 && key[j] != b {
                j = failure[j - 1]
            }
            if key[j] == b {
                j += 1
            }
            if j == key.len() {
                j = failure[j - 1];
                return Some(i + 1 - key.len());
            }
        }
        None
    })
}

pub fn redact_response(raw: &[u8], secrets: &[&[u8]], limit: usize, strict: bool) -> Vec<u8> {
    if secrets.is_empty() {
        return prefix(raw, limit, strict).to_vec();
    }
    let mut matches: Vec<_> = secrets
        .iter()
        .filter(|k| !k.is_empty())
        .map(|key| (key.len(), occurrences(raw, key).peekable()))
        .collect();
    let mut out = vec![];
    let mut copied = 0;
    // The overlap beyond limit is for recognition only, never for output.
    while let Some((start, index)) = matches
        .iter_mut()
        .enumerate()
        .filter_map(|(i, (_, m))| m.peek().map(|&s| (s, i)))
        .min()
    {
        if start >= limit {
            break;
        }
        if start >= copied {
            out.extend(&raw[copied..start]);
            out.extend(b"***");
        }
        copied = copied.max(start + matches[index].0);
        matches[index].1.next();
    }
    if copied < limit.min(raw.len()) {
        out.extend(&raw[copied..limit.min(raw.len())])
    }
    out.truncate(prefix(&out, limit, strict).len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reflected_keys_and_truncated_utf8() {
        assert_eq!(
            redact_piece("🙂demo-key,dem", "demo-key"),
            ("🙂***,".into(), "dem".into())
        );
        assert_eq!(
            redact_response(b"-ababa-last", &[b"aba"], 11, false),
            b"-***-last"
        );
        assert_eq!(
            redact_response(b"token plus", &[b"token", b"plus"], 8, false),
            b"*** ***"
        );
        assert_eq!(redact_response("a🙂".as_bytes(), &[], 4, false), b"a");
        assert!(wire_secrets(&["Ё\n🙂"]).contains(&br"\u0401\n\ud83d\ude42".to_vec()));
    }
    #[test]
    fn delta_boundaries() {
        assert_eq!(safe_cut("текст <EMAIL_1>"), 6);
        assert_eq!(safe_cut(&"ю".repeat(513)), 1);
        assert_eq!(delta_cut(r"🙂 <BANK\_ACCOUNT _ 1 ", false), 2);
        assert_eq!(delta_cut("🙂 [\\[ EMail _ 1 ", false), 2);
        assert_eq!(delta_cut("fooEMAIL ", false), 9);
        assert_eq!(delta_cut("aa href=< EMail _ 1 ", true), 3);
        assert_eq!(delta_cut(&format!("<{}", " ".repeat(257)), false), 258);
        assert_eq!(
            raw_part(" = 'link' test", vec!["attribute".into()]),
            (10, None)
        );
    }
    #[test]
    fn split_lines_and_multiline_events() {
        let mut lines = Lines::new(100, 6, Some(3));
        lines.push(b"data:\r").unwrap();
        assert_eq!(lines.line(false), Ok(None));
        lines.push(b"\n\r\nend").unwrap();
        assert_eq!(lines.line(false), Ok(Some("data:")));
        assert_eq!(lines.line(false), Ok(Some("")));
        assert_eq!(lines.line(false), Ok(None));
        assert_eq!(lines.line(true), Ok(Some("end")));
        let mut events = Events::new(3);
        assert_eq!(events.feed("\u{feff}data: {"), Ok(None));
        assert_eq!(events.feed("data:}"), Ok(None));
        assert_eq!(events.feed(""), Ok(Some("{\n}")));
        assert_eq!(events.feed("data: тт"), Err(Error::Limit));
    }
}

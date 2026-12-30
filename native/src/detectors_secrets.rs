//! Contextual secret detection. Patterns with lookbehind, backreferences
//! and provider-specific syntax supply raw captures. Classification and
//! assignment parsing never depend on process-wide plugin settings.
use super::{Input, Range, Words, digit, space};
use crate::text::{ascii_digit, letter, word};

pub const TRAILING: &[char] = &['?', '!', ':', ';', ',', '.', '…'];
pub type Raw = (usize, usize, bool); // captured value, bare or quoted
pub type Candidate = (String, Raw, Option<Range>); // rule, value, optional key
pub type Secret = (usize, usize, bool, bool); // start, end, searchable, check morphology

pub fn password_like(s: &str) -> bool {
    let mut lower = false;
    let mut upper = false;
    let mut digits = false;
    let mut other = false;
    let mut count = 0;
    for c in s.chars() {
        lower |= c.is_lowercase();
        upper |= c.is_uppercase();
        digits |= digit(c);
        other |= !letter(c) && !c.is_numeric();
        count += 1;
    }
    count >= 6 && (digits || other) && ((lower || upper) || (digits && other))
}

fn russian(s: &str) -> bool {
    re!(r"(?i)^[а-яё]+(?:-[а-яё]+)*$").is_match(s)
}

fn grouped(s: &str) -> bool {
    let mut parts = s.split(['/', '_', '-']).peekable();
    let mut first = None;
    let mut same = true;
    let mut count = 0;
    while let Some(part) = parts.next() {
        count += 1;
        same &= *first.get_or_insert(part.len()) == part.len();
        if count == 1 && parts.peek().is_none() {
            return false;
        }
        // Uppercase prefix, then lower case and camel-case words. A single
        // number is allowed at either end or between two lowercase words.
        if !re!(concat!(
            r"^(?:[A-Z]*[a-z]*(?:[A-Z][a-z]+)*(?:\d{1,8})?",
            r"|\d{1,8}[A-Z]*[a-z]*(?:[A-Z][a-z]+)*|[a-z]+\d{1,8}[a-z]+)$"
        ))
        .is_match(part)
        {
            return false;
        }
    }
    !(same && count >= 3 && first.unwrap_or_default() >= 4)
}

fn template(s: &str) -> bool {
    re!(concat!(r"^(?:[*xX•·.]+|\$\{.*\}|\$\(.*|\$env:[\p{L}\p{N}_]+|%[\p{L}\p{N}_]+%|\{\{.*\}\}|<[^>]*>|\[\[[^\]]*\]\]|\$[A-Za-z_]+",
        r"|\([^)]*|\((?:[\p{L}\p{Nl}\p{No}]+(?:[./-][\p{L}\p{Nl}\p{No}]+)*\.?|\d+)\))$")).is_match(s)
}

fn trimmed(s: &str) -> &str {
    if !s.ends_with(['.', ',', ')', ']', '}']) {
        return s;
    }
    let mut balance = [0i64; 3];
    for b in s.bytes() {
        match b {
            b'(' => balance[0] += 1,
            b'[' => balance[1] += 1,
            b'{' => balance[2] += 1,
            b')' => balance[0] -= 1,
            b']' => balance[1] -= 1,
            b'}' => balance[2] -= 1,
            _ => {}
        }
    }
    s.trim_end_matches(|c| {
        let i = match c {
            '.' | ',' => return true,
            ')' => 0,
            ']' => 1,
            '}' => 2,
            _ => return false,
        };
        balance[i] += 1;
        balance[i] <= 0
    })
}

fn attribute(name: &str) -> bool {
    let boundary = |at: usize| {
        at == 0
            || at == name.len()
            || (name.as_bytes()[at - 1].is_ascii_lowercase()
                && name.as_bytes()[at].is_ascii_uppercase())
    };
    re!(r"(?i)password|passwd|passphrase|pwd|secret|token|credentials?|(?:api|access|private)_?key")
        .find_iter(name)
        .any(|m| {
            (boundary(m.start()) || name[..m.start()].ends_with('_'))
                && (boundary(m.end()) || name[m.end()..].starts_with('_'))
        })
}

fn code(mut value: &str, mut after: &str, objects: &Words) -> bool {
    while value.len() > 2 && value.starts_with('(') && value.ends_with(')') {
        value = &value[1..value.len() - 1];
        after = "";
    }
    let Some(caps) =
        re!(r"^(\$?[A-Za-z_][\p{L}\p{N}_]*)((?:\.[A-Za-z_][\p{L}\p{N}_]*)+)?[(\[]").captures(value)
    else {
        return re!(r"^((?:\$[A-Za-z_]|[a-z_])[A-Za-z_]*)(?:\.[A-Za-z_]+)*\.([A-Za-z_]+)$")
            .captures(value)
            .is_some_and(|c| {
                let first = &c[1];
                (first.starts_with('$')
                    || first.contains('_')
                    || re!(r"[a-z][A-Z]").is_match(first)
                    || objects.contains(first))
                    && attribute(&c[2])
            });
    };
    let args = &value[caps[0].len()..];
    if caps.get(2).is_some() || (args.is_empty() && after.starts_with([')', ']', '"', '\''])) {
        return true;
    }
    let end = if caps[0].ends_with('(') { ')' } else { ']' };
    let args = if let Some(inner) = args.strip_suffix(end) {
        if inner.is_empty() {
            return true;
        }
        inner
    } else if after.starts_with(',') {
        args
    } else {
        return false;
    };
    matches!(caps[1].as_bytes()[0], b'$' | b'_' | b'a'..=b'z')
        && re!(r"^[A-Za-z_][A-Za-z_.]*(?:,[A-Za-z_][A-Za-z_.]*)*$").is_match(args)
}

fn field(text: &str) -> bool {
    re!(r"^([\p{L}\p{N}_.-]+=|[A-Z][\p{L}\p{N}_.-]*(?: [A-Z][\p{L}\p{N}_.-]*)+=)").is_match(text)
}

fn assignment(key: &str, before: &str, after: &str) -> bool {
    key.is_ascii() && !before.ends_with(';') && !after.strip_prefix(';').is_some_and(field)
}

pub(super) fn usable<'a>(
    s: &'a str,
    bare: bool,
    minimum: usize,
    blocked: &Words,
) -> Option<&'a str> {
    if template(s) {
        return None;
    }
    let value = if bare { trimmed(s) } else { s };
    (value.chars().count() >= minimum
        && !blocked.contains(&value.to_lowercase())
        && (s.len() == value.len() || !template(value)))
    .then_some(value)
}

pub(super) fn net_password(s: &str, bare: bool, blocked: &Words, prose: &Words) -> bool {
    usable(s, bare, 2, blocked).is_some_and(|v| {
        let word = v.trim_end_matches(TRAILING).to_lowercase();
        !bare || !(russian(&word) || prose.contains(&word))
    })
}

fn shared(key: &str) -> bool {
    re!(r"(?i)(?:^|[_.-])(?:psk|ipsec[_.-]sec|pre[_.-]?shared[_.-]?key)$").is_match(key)
}

fn keyword() -> &'static regex::Regex {
    re!(concat!(
        r"(?i)password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key",
        r"|(?:master|signing|encryption|hmac|auth)[_-]?key|credential|пароль"
    ))
}

// Python re.IGNORECASE also folds the two Turkic I variants. Keep the
// actual key intact for value comparison and ASCII-only code detection.
fn keyword_case(key: &str) -> std::borrow::Cow<'_, str> {
    if key.contains(['İ', 'ı']) {
        key.replace('İ', "I").replace('ı', "i").into()
    } else {
        key.into()
    }
}

fn secret_key(key: &str) -> bool {
    let folded = keyword_case(key);
    let key = folded.as_ref();
    if shared(key) {
        return true;
    }
    keyword().is_match(key) && (!re!(concat!(
        r"(?i)^(?:(?:[\p{L}\p{N}_.-]*[_.-])?(?:max|min|num|total|prompt|completion|input|output|context)[_.-]?tokens?",
        r"|tokens|(?:[\p{L}\p{N}_.-]*[_.-])?tokens?[_.-]?(?:type|count|limit|usage|budget|endpoint|url|uri|ttl|lifetime|expir[\p{L}\p{N}_]*)",
        r"|[\p{L}\p{N}_.-]*tokeniz[\p{L}\p{N}_]*|[\p{L}\p{N}_.-]*(?:bypass|compass|passive|passed|passage|passenger|pass[_.-]?through)[\p{L}\p{N}_.-]*",
        r"|(?:bad|max|min)?pwd(?:lastset|properties|historylength|count|age|length)|badpasswordtime",
        r"|[\p{L}\p{N}_.-]*password[_.-]?(?:policy|length|min[\p{L}\p{N}_]*|max[\p{L}\p{N}_]*|expir[\p{L}\p{N}_]*|age|complexity|history",
        r"|last[_.-]?set|neverexpires|required|changed|reset[\p{L}\p{N}_]*))$"
    )).is_match(key) || re!(concat!(
        r"(?:^|[_.-])(?i:password|passwd|passphrase|pass|pwd|secret|token|key|credentials?|пароль)$",
        r"|[a-z](?:Password|Passwd|Passphrase|Pass|Pwd|Secret|Token|Key|Credentials?)$"
    )).is_match(key))
}

fn keyed_value(key: &str, value: &str) -> bool {
    let folded = keyword_case(key);
    let whole = keyword()
        .find(&folded)
        .is_some_and(|m| m.as_str() == folded)
        || re!(r"(?i)^(?:psk|ipsec[_.-]sec|pre[_.-]?shared[_.-]?key)$").is_match(&folded);
    let key = key.to_lowercase();
    !(value.to_lowercase() == key && !whole
        || re!(r"^(?:Get|Read|ConvertTo|ConvertFrom|Import|Invoke|New)-[A-Z][A-Za-z]*$")
            .is_match(value)
        || (value.chars().all(digit)
            && (key.contains("passes")
                || (!shared(&folded)
                    && keyword()
                        .find_iter(&folded)
                        .all(|m| m.as_str().eq_ignore_ascii_case("token")))))
        || (matches!(key.as_str(), "pwd" | "oldpwd") && value.starts_with(['/', '~'])))
}

fn next_field(s: &str, sep: char) -> bool {
    let quote = s.chars().next().filter(|c| matches!(c, '"' | '\''));
    let s = &s[usize::from(quote.is_some())..];
    let Some(name) = re!(r"^[\p{L}\p{Nl}\p{No}_][\p{L}\p{N}_.-]*").find(s) else {
        return false;
    };
    let mut tail = &s[name.end()..];
    if let Some(q) = quote {
        let Some(t) = tail.strip_prefix(q) else {
            return false;
        };
        tail = t;
    }
    let Some(after) = tail.trim_start_matches([' ', '\t']).strip_prefix(sep) else {
        return false;
    };
    if sep == ':'
        && after
            .chars()
            .next()
            .is_some_and(|c| !space(c) && c != '"' && c != '\'')
    {
        return false;
    }
    if quote.is_some() {
        return true;
    }
    let name = name.as_str();
    let mixed = name.chars().any(char::is_uppercase) && name.chars().any(char::is_lowercase);
    !(sep == '=' && after.starts_with('=')
        || mixed
            && (name.chars().any(digit)
                || sep == '=' && (after.is_empty() || after.starts_with(['\r', '\n']))))
}

// One value starting at s. Keep delimiters inside passwords except at
// boundaries between connection-string fields or URL parameters.
pub(super) fn value_at(s: &str) -> Option<(&str, bool)> {
    if let Some(q @ ('"' | '\'')) = s.chars().next() {
        let mut escaped = false;
        for (i, c) in s.char_indices().skip(1) {
            if matches!(c, '\r' | '\n') {
                break;
            }
            if !escaped && c == q {
                return (i > 1).then_some((&s[1..i], false));
            }
            escaped = !escaped && c == '\\';
        }
        return None;
    }
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        if matches!(c, ';' | '&' | ',') {
            let tail = &s[i + 1..];
            if tail
                .chars()
                .next()
                .is_none_or(|n| space(n) || ";&,".contains(n))
                || (if c == ';' {
                    field(tail)
                } else {
                    re!(r"^[\p{L}\p{N}_.-]+=").is_match(tail)
                })
            {
                end = i;
                break;
            }
        } else if space(c) || "\"'<>".contains(c) {
            end = i;
            break;
        }
    }
    (end > 0).then_some((&s[..end], true))
}

fn copula(s: &str, bare: bool) -> bool {
    bare && matches!(
        s.trim_end_matches(TRAILING).to_lowercase().as_str(),
        "это" | "is" | "was"
    )
}

struct Detector<'a> {
    input: Input<'a>,
    blocked: &'a Words,
    prose: &'a Words,
    objects: &'a Words,
    found: Vec<Secret>,
}

impl<'a> Detector<'a> {
    fn push(&mut self, start: usize, value: &str, searchable: bool, check: bool) {
        self.found
            .push((start, start + value.chars().count(), searchable, check));
    }

    fn dash(&mut self, mut start: usize, mut raw: &'a str, mut bare: bool) -> Option<()> {
        if copula(raw, bare) {
            let after = self.input.after(start + raw.chars().count())?;
            let next = after.trim_start_matches([' ', '\t']);
            if after.len() == next.len() {
                return Some(());
            }
            let Some((v, b)) = value_at(next) else {
                return Some(());
            };
            start += raw.chars().count() + after.len() - next.len() + usize::from(!b);
            raw = v;
            bare = b;
        }
        if let Some(value) = usable(raw, bare, 3, self.blocked) {
            let word = value.trim_end_matches(TRAILING);
            if !bare || (password_like(word) && !(word.contains('-') && russian(word))) {
                self.push(start, value, true, false);
            } else if !word.is_empty()
                && !self.prose.contains(&word.to_lowercase().replace('ё', "е"))
            {
                self.push(start, value, false, russian(word));
            }
        }
        Some(())
    }

    fn assignments(&mut self) -> Option<()> {
        let s = self.input.text;
        let mut parsed = 0;
        // A non-key character cannot start an assignment. A single pass
        // also bounds the cost of nested token=token=... and quoted values.
        let mut chars = s.char_indices().peekable();
        while let Some((start, c)) = chars.next() {
            let is_key = |c| word(c) || c == '.' || c == '-';
            if !is_key(c) {
                continue;
            }
            while chars.next_if(|&(_, c)| is_key(c)).is_some() {}
            let key = &s[start..chars.peek().map_or(s.len(), |&(n, _)| n)];
            if start < parsed {
                continue;
            }
            let tail = &s[start + key.len()..];
            let tail = tail
                .strip_prefix(['\'', '"'])
                .unwrap_or(tail)
                .trim_start_matches(space);
            let Some(sep @ (':' | '=')) = tail.chars().next() else {
                continue;
            };
            if !secret_key(key) {
                continue;
            }
            let next = tail[1..].trim_start_matches(space);
            let gap = &tail[1..tail.len() - next.len()];
            if gap.contains(['\n', '\r']) && next_field(next, sep) {
                continue;
            }
            let Some((raw, bare)) = value_at(next) else {
                continue;
            };
            let byte = s.len() - next.len() + usize::from(!bare);
            parsed = byte + raw.len() + usize::from(!bare);
            let pos = self.input.position(byte);
            if copula(raw, bare) {
                self.dash(pos, raw, bare)?;
            } else if let Some(value) = usable(raw, bare, 2, self.blocked)
                && !(bare
                    && assignment(key, &s[..start], &s[parsed..])
                    && code(value, &s[byte + value.len()..], self.objects))
                && keyed_value(key, value)
            {
                self.push(pos, value, true, false);
            }
        }
        Some(())
    }
}

fn status(input: &Input<'_>, word: Range, start: usize) -> Option<bool> {
    let pattern = re!(concat!(
        r"(?i)\b(?:ошибк\w*|событи\w*|возврат\w*|завершени\w*|выхода|состояни\w*|статус\w*|сбо(?:й|я|ю|ем|е)|исключени\w*",
        r"|errors?|exit|status|return\w*|events?|hresult|result|stop|exception|fault|failure|bugcheck",
        r"|ок(?:по|тмо|ато|вэд2?|огу|фс|опф|уд|пд2?|дп|см|в|еи|оф)|кбк)\b"
    ));
    if pattern.is_match(input.slice((word.1, start))?) {
        return Some(true);
    }
    let before = input.slice((word.0.saturating_sub(40), word.0))?;
    let mut previous = before.rsplit(space).filter(|s| !s.is_empty());
    let mut prev = previous.next().unwrap_or("");
    if matches!(prev.to_lowercase().as_str(), "с" | "со" | "with") {
        prev = previous.next().unwrap_or("");
    }
    Some(pattern.find(prev).is_some_and(|m| m.as_str() == prev))
}

pub fn bitlocker(key: &str) -> bool {
    key.split('-').all(|part| {
        part.chars()
            .map(ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .is_ok_and(|n| n < 65536 * 11 && n % 11 == 0)
    })
}

impl Detector<'_> {
    fn candidates(&mut self, candidates: &[Candidate]) -> Option<()> {
        let mut xml = std::collections::HashSet::new();
        for (rule, (start, end, bare), key) in candidates {
            let (start, end, bare) = (*start, *end, *bare);
            let raw = self.input.slice((start, end))?;
            let bare_url = || !template(raw);
            let matched = match rule.as_str() {
                "url" => bare_url().then_some((raw, true)),
                "pin" => Some((raw, false)),
                "docker" => super::keys::docker(raw).then_some((raw, true)),
                "net" => {
                    if !net_password(raw, bare, self.blocked, self.prose) {
                        continue;
                    }
                    Some((if bare { trimmed(raw) } else { raw }, true))
                }
                "token" | "password" => {
                    if if raw.chars().all(digit) {
                        status(&self.input, (*key)?, start)?
                    } else {
                        rule != "password" && grouped(raw)
                    } {
                        continue;
                    }
                    Some((raw, password_like(raw)))
                }
                "phrase" | "dash" if xml.contains(&(*key)?.0) => continue,
                "phrase" | "dash" if rule == "dash" || copula(raw, bare) => {
                    self.dash(start, raw, bare)?;
                    continue;
                }
                "xml" | "command" | "add" | "secure" | "auth" | "phrase" | "prose" | "wifi"
                | "space" => {
                    let minimum = if rule == "command" || rule == "add" {
                        2
                    } else {
                        3
                    };
                    if rule == "xml" {
                        let tag = (*key)?;
                        let name = self.input.slice(tag)?;
                        xml.insert(tag.1 - name.rsplit(':').next()?.chars().count());
                        if !secret_key(name) {
                            continue;
                        }
                    }
                    let Some(v) = usable(raw, bare, minimum, self.blocked) else {
                        continue;
                    };
                    let after = &self.input.text[self.input.byte(start)? + v.len()..];
                    let hyphenated = || v.contains('-') && russian(v);
                    let digits = || v.len() >= 6 && v.bytes().all(|b| b.is_ascii_digit());
                    match rule.as_str() {
                        "add" => {
                            let name = self.input.slice((*key)?)?;
                            (secret_key(name) && keyed_value(name, v)).then_some((v, true))
                        }
                        "auth" if re!(r"^[A-Za-z][a-z]*(?:[-./][A-Za-z][a-z]*)*$").is_match(v) => {
                            None
                        }
                        "phrase" if bare => {
                            let kw = (*key)?;
                            let name = self.input.slice(kw)?;
                            let ignore = name.eq_ignore_ascii_case("password")
                                && assignment(
                                    name,
                                    self.input.before(kw.0)?,
                                    self.input.after(end)?,
                                )
                                && code(v, after, self.objects);
                            (!ignore).then_some((v, true))
                        }
                        "wifi" | "prose" if digits() => Some((v, false)),
                        "prose" => (password_like(v) && !hyphenated()).then_some((v, true)),
                        "wifi" | "space" => (password_like(v)
                            && !v.starts_with('(')
                            && !v.chars().any(space)
                            && !hyphenated()
                            && !code(v, after, self.objects)
                            && !grouped(v))
                        .then_some((v, true)),
                        _ => Some((v, true)),
                    }
                }
                _ => return None,
            };
            if let Some((v, searchable)) = matched {
                self.push(start, v, searchable, false);
            }
        }
        Some(())
    }
}

pub fn detect(
    text: &str,
    candidates: &[Candidate],
    blocked: &Words,
    prose: &Words,
    objects: &Words,
) -> Option<Vec<Secret>> {
    let mut detector = Detector {
        input: Input::new(text),
        blocked,
        prose,
        objects,
        found: vec![],
    };
    detector.assignments()?;
    detector.candidates(candidates)?;
    Some(detector.found)
}

// The plugin scanner reports positions after collapsing spaces. On short
// rows find all repeats, even those outside the rule's original context.
// On dense rows recover only exact rule positions past the repeat budget.
pub type Line = (Range, Vec<(String, Vec<usize>)>);

pub fn library(text: &str, own: &[Range], rows: &[Line], repeats: usize) -> Option<Vec<Range>> {
    let input = Input::new(text);
    let mut taken = vec![false; text.len()];
    let mut found = vec![];
    for &(a, b) in own {
        taken.get_mut(input.byte(a)?..input.byte(b)?)?.fill(true);
    }
    for &((a, b), ref hits) in rows {
        let line = input.slice((a, b))?;
        let offset = input.byte(a)?;
        let mut place = |start: usize, len: usize| {
            let x = offset + start;
            let y = x + len;
            if !taken[x..y].contains(&true) {
                taken[x..y].fill(true);
                found.push((input.position(x), input.position(y)));
            }
        };
        let mut positions = vec![];
        if hits.len() > repeats {
            let mut in_spaces = false;
            for (byte, c) in line.char_indices() {
                if c != ' ' || !in_spaces {
                    positions.push(byte);
                }
                in_spaces = c == ' ';
            }
        }
        for (index, (value, starts)) in hits.iter().enumerate() {
            if value.is_empty() {
                return None;
            }
            if index < repeats {
                // Later overlapping hits are still relevant when the
                // previous one overlapped an already known token.
                let mut from = 0;
                let step = value.chars().next()?.len_utf8();
                while let Some(i) = line[from..].find(value) {
                    place(from + i, value.len());
                    from += i + step;
                }
            } else {
                for &start in starts {
                    let pos = *positions.get(start)?;
                    if line[pos..].starts_with(value.as_str()) {
                        place(pos, value.len());
                    }
                }
            }
        }
    }
    Some(found)
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn detect_secrets<'py>(
        py: Python<'py>,
        text: &str,
        candidates: &Bound<'py, PyAny>,
        lists: (Words, Words, Words),
        span: &Bound<'py, PyAny>,
        prose_word: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, pyo3::types::PyList>> {
        // Consume captures one at a time. Large log lines used to keep three
        // Python tuples per capture alive until the entire pass finished.
        let candidates = candidates
            .try_iter()?
            .map(|row| row?.extract::<Candidate>())
            .collect::<PyResult<Vec<_>>>()?;
        let (blocked, prose, objects) = lists;
        let found = py
            .detach(|| detect(text, &candidates, &blocked, &prose, &objects))
            .ok_or_else(super::invalid)?;
        let result = pyo3::types::PyList::empty(py);
        // Assignment and free-text rules can point to the exact same
        // occurrence. Keep their order and multiplicity, sharing frozen spans.
        let mut rows = std::collections::HashMap::new();
        for hit @ (a, b, searchable, check) in found {
            let row = match rows.entry(hit) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    if check && prose_word.call1((a, b))?.is_truthy()? {
                        continue;
                    }
                    e.insert(span.call1((a, b, searchable))?)
                }
            };
            result.append(&*row)?;
        }
        Ok(result)
    }

    #[pyfunction]
    fn library_secrets(
        py: Python<'_>,
        text: &str,
        own: Vec<Range>,
        rows: Vec<Line>,
        repeats: usize,
    ) -> PyResult<Vec<Range>> {
        py.detach(|| library(text, &own, &rows, repeats))
            .ok_or_else(super::invalid)
    }

    #[pyfunction]
    fn detect_keys(py: Python<'_>, text: &str) -> Vec<Range> {
        py.detach(|| super::keys::detect(text))
    }

    m.add_function(wrap_pyfunction!(detect_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(library_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(detect_keys, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fields_and_templates() {
        let text =
            "🍎 token=token=Zy1.2;User ID=web password=Read-Host\npassword=\nUser=John\npwd=Q7";
        let empty = Words::new();
        let hits = detect(text, &[], &empty, &empty, &empty).unwrap();
        let input = Input::new(text);
        let values: Vec<_> = hits
            .iter()
            .map(|&(a, b, _, _)| input.slice((a, b)).unwrap())
            .collect();
        assert_eq!(values, ["token=Zy1.2", "Q7"]);
        assert_eq!(trimmed("Pa(["), "Pa([");
        assert_eq!(trimmed("Pa(1)))..."), "Pa(1)");
        assert!(bitlocker(
            "000011-000022-000033-000044-000055-000066-000077-000088"
        ));
    }

    #[test]
    fn malformed_ranges_rejected() {
        let bad = vec![("url".into(), (1, 2, true), None)];
        let empty = Words::new();
        assert!(detect("🟢", &bad, &empty, &empty, &empty).is_none());
        assert!(library("a", &[(0, 2)], &[], 50).is_none());
    }
}

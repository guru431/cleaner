//! Key blocks and shape-based token detection. No decoded bytes are kept
//! after classifying the key or checking a Docker auth field.
use super::secrets::{bitlocker, value_at};
use crate::{
    numbers::Range,
    text::{Offsets, word},
};
use base64::{
    Engine as _, alphabet,
    engine::{GeneralPurpose, GeneralPurposeConfig},
};
use zeroize::Zeroizing;

const DASH: &[char] = &['-', '—', '–'];
const BLANK: &[char] = &[' ', '\t'];
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

fn decoded(encoded: &str, pad: bool) -> Option<Zeroizing<Vec<u8>>> {
    // Match b64decode(validate=True): redundant padding after a complete
    // triple is allowed. SSH blobs may omit padding.
    let body = encoded.trim_end_matches('=');
    let bytes = if body.len().is_multiple_of(4) {
        BASE64.decode(body)
    } else if pad && !encoded.len().is_multiple_of(4) {
        BASE64.decode(format!("{encoded}{}", "=".repeat(4 - encoded.len() % 4)))
    } else {
        BASE64.decode(encoded)
    };
    bytes.ok().map(Zeroizing::new)
}

pub fn docker(encoded: &str) -> bool {
    let Some(bytes) = decoded(encoded, false) else {
        return false;
    };
    let Ok(value) = std::str::from_utf8(&bytes) else {
        return false;
    };
    value.split_once(':').is_some_and(|(_, pw)| !pw.is_empty())
        && !re!(r"[[\p{C}\p{Z}]&&[^ ]]").is_match(value)
}

fn ssh(encoded: &str, kind: Option<&str>) -> bool {
    let Some(bytes) = decoded(encoded, true) else {
        return false;
    };
    let Some(size) = bytes.get(..4) else {
        return false;
    };
    let len = u32::from_be_bytes(size.try_into().unwrap()) as usize;
    if len == 0 || len >= bytes.len() - 4 {
        return false;
    }
    let Ok(algorithm) = std::str::from_utf8(&bytes[4..4 + len]) else {
        return false;
    };
    match kind {
        Some(expected) => algorithm == expected,
        None => re!(concat!(r"^(?:", ssh_format!(), r")$")).is_match(algorithm),
    }
}

macro_rules! ssh_format {
    () => {
        concat!(r"(?:(?:ssh-(?:ed25519|rsa|dss|mldsa44-ed25519)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?",
            r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com)")
    };
}
use ssh_format;

fn skip_linebreak(s: &str) -> Option<&str> {
    s.strip_prefix("\r\n").or_else(|| s.strip_prefix('\n'))
}

fn line(s: &str) -> &str {
    s.split(['\r', '\n']).next().unwrap()
}

// PEM, PGP and SSH2 headers support continued comment lines (RFC 4716).
fn armour(s: &str) -> &str {
    let mut tail = s
        .trim_start_matches(BLANK)
        .trim_start_matches(DASH)
        .trim_start_matches(BLANK);
    while let Some(next) = skip_linebreak(tail) {
        if !re!(r"^[ \t]*[A-Za-z][\p{L}\p{N}_-]*:[ \t]").is_match(next) {
            break;
        }
        let mut current = line(next);
        tail = &next[current.len()..];
        while current.ends_with('\\') {
            let Some(next) = skip_linebreak(tail) else {
                break;
            };
            current = line(next);
            tail = &next[current.len()..];
        }
    }
    tail
}

fn private_body(s: &str) -> Option<usize> {
    let mut tail = s;
    let first = skip_linebreak(s)?.trim_start_matches(BLANK);
    if skip_linebreak(first).is_some() {
        tail = first;
    }
    if !re!(r"^[ \t]*[A-Za-z0-9+/]{16}").is_match(skip_linebreak(tail)?) {
        return None;
    }
    while let Some(next) = skip_linebreak(tail) {
        let start = next.trim_start_matches(BLANK);
        if start.chars().next().is_none_or(super::space) {
            break;
        }
        if re!(r"^(?:[-—–]+[ \t]?)?END ").is_match(start) {
            if let Some(end) = re!(
                r"^(?:[-—–]+[ \t]?)?END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?(?:[ \t]?[-—–]+)?"
            )
            .find(start)
            {
                tail = &start[end.end()..];
            }
            break;
        }
        tail = &start[line(start).len()..];
    }
    Some(s.len() - tail.len())
}

// A rejected prefix can itself contain a valid header. Advance just over
// its initial ASCII letter, not over the entire candidate.
fn header<'a>(pattern: &regex::Regex, text: &'a str, mut from: usize) -> Option<regex::Match<'a>> {
    while let Some(m) = pattern.find_at(text, from) {
        if !text[..m.start()].ends_with(word) {
            return Some(m);
        }
        from = m.start() + 1;
    }
    None
}

fn private(text: &str, accept: &mut impl FnMut(usize, usize)) {
    if text.contains("BEGIN ") {
        let mut position = 0;
        let mut failed = 0;
        let begin = re!(r"BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?(?:[-—–]{2,})?");
        let end = re!(r"END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?[-—–]*");
        while let Some(m) = header(begin, text, position) {
            let before = &text[position..m.start()];
            let mut start = position + before.trim_end_matches(DASH).len();
            if text[start..m.start()].chars().take(2).count() == 2 && m.as_str().ends_with(DASH) {
                position = header(end, text, m.end()).map_or(text.len(), |r| r.end());
            } else if m.end() <= failed {
                position = m.end();
                continue;
            } else {
                let body = armour(&text[m.end()..]);
                let Some(length) = private_body(body) else {
                    failed = text.len() - body.len();
                    position = m.end();
                    continue;
                };
                if start == m.start() && before.ends_with(BLANK) {
                    let head = &before[..before.len() - 1];
                    let run = head.trim_end_matches(DASH).len();
                    if head[run..].chars().take(2).count() == 2 {
                        start = position + run;
                    }
                }
                position = text.len() - body.len() + length;
            }
            accept(start, position);
        }
    }
    let mut end = 0;
    for m in re!(r"PuTTY-User-Key-File-\d+:").find_iter(text) {
        if m.start() < end || text[..m.start()].ends_with(|c| word(c) || c == '-') {
            continue;
        }
        end = m.end() + line(&text[m.end()..]).len();
        let mut body = false;
        while let Some(next) = skip_linebreak(&text[end..]) {
            let field = line(next.trim_start_matches(BLANK));
            let finished = field.starts_with("Private-MAC:");
            if !(finished
                || re!(r"^[A-Z][\p{L}\p{N}_-]*:").is_match(field)
                || re!(r"^[A-Za-z0-9+/]+=*[ \t]*$").is_match(field))
            {
                break;
            }
            body |= re!(r"^[A-Za-z0-9+/]{16}").is_match(field);
            end = text.len() - next.len() + line(next).len();
            if finished {
                break;
            }
        }
        if body {
            accept(m.start(), end);
        }
    }
}

fn public(text: &str, accept: &mut impl FnMut(usize, usize)) {
    let mut prev = 0;
    let key = re!(concat!(
        r"(",
        ssh_format!(),
        r")[ \t]+(AAAA[A-Za-z0-9+/]+={0,2})"
    ));
    for c in key.captures_iter(text) {
        let m = c.get(0).unwrap();
        let start = m.start();
        let mut end = m.end();
        if start < prev
            || text[..start].ends_with(|c| word(c) || ".@-".contains(c))
            || text[end..].starts_with('=')
            || !ssh(&c[2], Some(&c[1]))
        {
            continue;
        }
        let line_start = text[prev..start]
            .rfind(['\r', '\n'])
            .map_or(0, |i| prev + i + 1);
        let quoted = if text[..start].ends_with(['\'', '"']) {
            value_at(&text[start - 1..]).map(|(v, _)| start + v.len())
        } else {
            None
        };
        if let Some(last) = quoted.filter(|&last| last >= end) {
            end = last;
        } else if line_start >= prev
            && text[line_start..start].trim_matches(BLANK).is_empty()
            && text[end..].starts_with(BLANK)
        {
            end += line(&text[end..]).trim_end_matches(BLANK).len();
        }
        accept(start, end);
        prev = end;
    }
    let mut position = 0;
    for m in re!(r"(?m)^---- BEGIN SSH2 PUBLIC KEY ----").find_iter(text) {
        if m.start() < position {
            continue;
        }
        let tail = armour(&text[m.end()..]);
        position = text.len() - tail.len();
        if let Some(c) = re!(r"^(\r?\nAAAA[A-Za-z0-9+/]+={0,2}(?:\r?\n[A-Za-z0-9+/]+={0,2})*)\r?\n---- END SSH2 PUBLIC KEY ----").captures(tail) {
            position += c[0].len();
            if ssh(&c[1].replace(['\r','\n'],""),None) { accept(m.start(),position); }
        }
    }
}

fn token_char(c: char) -> bool {
    word(c) || c == '-'
}

fn tokens(text: &str, accept: &mut impl FnMut(usize, usize)) {
    // Include a left boundary in the expression to skip long runs like
    // sk-sk-sk-... without retrying a token at each prefix.
    let jwt = re!(
        r"(?:^|[^\p{L}\p{N}_-])(eyJ[\p{L}\p{N}_-]{8,}\.eyJ[\p{L}\p{N}_-]{8,}\.[\p{L}\p{N}_-]*)"
    );
    let mut pos = 0;
    while let Some(c) = jwt.captures_at(text, pos) {
        let token = c.get(1).unwrap();
        accept(token.start(), token.end());
        pos = if token.as_str().ends_with('.') {
            token.end() - 1
        } else {
            token.end()
        };
    }
    let token = re!(concat!(
        r"(?:^|[^\p{L}\p{N}_-])(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}",
        r"|github_pat_[A-Za-z0-9_]{40,}|gl(?:pat|dt|ft|soat|rtr?|cbt|ffct|imt|ptt|agent|oas|wt)-[\p{L}\p{N}_-]{20,}",
        r"|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[\p{L}\p{N}_-]{35}",
        r"|sk-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|\d{8,10}:AA[\p{L}\p{N}_-]{33})"
    ));
    for c in token.captures_iter(text) {
        let m = c.get(1).unwrap();
        let mut end = m.end();
        if text[end..].starts_with(token_char) {
            continue;
        }
        if m.as_str().starts_with("gl")
            && let Some(suffix) = re!(r"^(?:\.[0-9a-z]{2})?\.[0-9a-z]{9}").find(&text[end..])
            && !text[end + suffix.end()..].starts_with(token_char)
        {
            end += suffix.end();
        }
        accept(m.start(), end);
    }
    for c in re!(r"(?:^|[^\p{L}\p{N}_-])(\d{6}(?:-\d{6}){7})").captures_iter(text) {
        let m = c.get(1).unwrap();
        if !text[m.end()..].starts_with(token_char) && bitlocker(m.as_str()) {
            accept(m.start(), m.end());
        }
    }
}

pub fn detect(text: &str) -> Vec<Range> {
    let mut out = vec![];
    let mut offsets = None;
    let mut accept = |start, end| {
        let pos = offsets.get_or_insert_with(|| Offsets::new(text));
        out.push((pos.character(start), pos.character(end)));
    };
    private(text, &mut accept);
    public(text, &mut accept);
    tokens(text, &mut accept);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn armor_and_formats() {
        let text = "🍎 BEGIN PRIVATE KEY\r\nVersion: test\r\n\r\n0123456789ABCDEF\r\n\r\n";
        assert_eq!(detect(text), [(2, text.chars().count() - 4)]);
        assert!(docker("dTpwdw=="));
        assert!(!docker("dTo="));
    }
}

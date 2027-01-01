//! Host fields in text that can become a link. Inspect each possible
//! destination in the spelling shown to the reader, before and after expansion.
use crate::text::{space, word};
use regex::Regex;
use std::sync::LazyLock;

static AUTHORITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)[a-zİı][a-zİı0-9+.-]{0,31}://|(?:https?|wss?|ftp):",
        r"|f[iİı]le:[/\\]{2}|[/\\]{2}|www\."
    ))
    .unwrap()
});
static BOUNDARY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[/\\?#]|https?:|wss?:|ftp:").unwrap());
static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^f[iİı]le:[/\\]{2}$").unwrap());
static DRIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[a-zİı][:|](?:[/\\?#]|\z)").unwrap());

fn scheme_part(c: char) -> bool {
    word(c) || matches!(c, '+' | '.' | '-')
}

pub fn mailto(text: &str) -> Option<usize> {
    static MAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)ma[iİı]lto:").unwrap());
    MAIL.find_iter(text)
        .find(|m| !text[..m.start()].ends_with(scheme_part))
        .map(|m| m.end())
}

pub fn has_base(text: &str) -> bool {
    static TAG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)<[\s\x1c-\x1f]*base[\s\x1c-\x1f/>]").unwrap());
    TAG.is_match(text)
}

pub fn begins(text: &str) -> bool {
    AUTHORITY.find(text).is_some_and(|m| m.start() == 0)
}

fn slash(c: char) -> bool {
    c == '/' || c == '\\'
}

fn path(c: char) -> bool {
    slash(c) || matches!(c, '?' | '#')
}

fn end(c: char) -> bool {
    path(c) || c == ':' || space(c)
}

fn field(text: &str) -> Option<&str> {
    // A bracketed IPv6 literal may include colons but cannot cross another
    // slash. At a leading colon retain an empty host: expansion of a later
    // placeholder could add an @ and change the actual destination.
    if let Some(after) = text.strip_prefix('[')
        && let Some(i) = after.find(|c| path(c) || space(c) || c == ']')
        && i > 0
        && after[i..].starts_with(']')
        && (after.len() == i + 1 || after[i + 1..].starts_with(end))
    {
        return Some(&text[..i + 2]);
    }
    let n = text.find(end).unwrap_or(text.len());
    (n > 0 || text.starts_with(':')).then_some(&text[..n])
}

fn userinfo(text: &str) -> Option<usize> {
    // The last @ wins, even when the browser will have to escape spaces.
    // Do not scan through the next special scheme in a chain of URLs.
    let stop = BOUNDARY
        .find_iter(text)
        .find(|m| m.len() == 1 || !text[..m.start()].ends_with(scheme_part))
        .map_or(text.len(), |m| m.start());
    text[..stop].rfind('@')
}

fn authority(text: &str) -> Option<(usize, &str)> {
    let tail = text.trim_start_matches(slash);
    let start = text.len() - tail.len();
    if let Some(at) = userinfo(tail) {
        let mut pos = at;
        loop {
            if let Some(host) = field(&tail[pos + 1..]) {
                return Some((start + pos + 1, host));
            }
            let Some(previous) = tail[..pos].rfind('@') else {
                break;
            };
            pos = previous;
        }
    }
    Some((start, field(tail)?))
}

fn allowed(before: &str, prefix: &str) -> bool {
    if prefix.starts_with(slash) {
        // A doubled backslash inside a path or a code literal is not a URL.
        !before.ends_with(slash)
            && (prefix == "//" || !before.ends_with(|c| word(c) || ".:%-".contains(c)))
    } else {
        prefix.ends_with("://") || !before.ends_with(scheme_part)
    }
}

/// A None entry is a local file reference. Its presence still counts for
/// the rule that permits at most one destination in an escaped path.
pub fn hosts(text: &str) -> Vec<Option<&str>> {
    let mut result = vec![];
    let mut from = 0;
    while let Some(m) = AUTHORITY.find_at(text, from) {
        let prefix = m.as_str();
        let tail = &text[m.end()..];
        if FILE.is_match(prefix) {
            if tail.starts_with(slash) && !tail[1..].starts_with(slash) {
                result.push(None);
                from = m.end() + 1;
                continue;
            }
            if DRIVE.is_match(tail) {
                result.push(None);
                from = m.end() + tail.find([':', '|']).unwrap() + 1;
                continue;
            }
        }
        if !prefix.ends_with('.')
            && allowed(&text[..m.start()], prefix)
            && let Some((start, host)) = authority(tail)
        {
            result.push(Some(host));
            from = m.end() + start + host.len();
            continue;
        }
        // Even a scheme-looking prefix can fall back to a www. link.
        if prefix
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("www."))
            && let Some(host) = field(&text[m.start()..])
        {
            result.push(Some(host));
            from = m.start() + host.len();
            continue;
        }
        from = m.start() + prefix.chars().next().unwrap().len_utf8();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_file_drive_and_empty_host_remain_distinct() {
        assert_eq!(
            hosts(r"file:///tmp/x file://C:\demo file:////host/file https://:8080"),
            [None, None, Some("host"), Some("")]
        );
        assert_eq!(
            hosts("https:local x@remote.example:80/a?x=www.example.org"),
            [Some("remote.example"), Some("www.example.org")]
        );
        assert_eq!(
            hosts(r"\\[2001:db8::1]\path https:/\local:1@outside.example"),
            [Some("[2001:db8::1]"), Some("outside.example")]
        );
        assert_eq!(
            mailto("x-mailto:🌱 mailto:<EMAIL_1>"),
            Some("x-mailto:🌱 mailto:".len())
        );
        assert!(has_base("prefix< \u{1d}BASE/>"));
    }
}

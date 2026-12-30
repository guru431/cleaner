//! Classify scanner candidates as email, URL credentials or remote login.
//! All positions refer to the unmodified input, including percent escapes.
use crate::numbers::{Detected, Range};
use regex::Regex;
use std::{collections::HashSet, sync::LazyLock};

static USERINFO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z][a-z0-9+.-]{0,31}://([^\s/?#"'<>]*)\n?\z"#).unwrap());
static REMOTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[;&|\r\n])\s*(?:sudo\s+)?(?:ssh|scp|sftp|rsync)\b[^;&|\r\n]*\n?\z")
        .unwrap()
});
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{1,3}(?:\.\d{1,3}){3}$").unwrap());

pub fn classify(
    text: &str,
    emails: &[Range],
    logins: &[Range],
    skip: &HashSet<String>,
    domains: &HashSet<String>,
) -> Option<Vec<Detected>> {
    if emails.is_empty() && logins.is_empty() {
        return Some(vec![]);
    }
    let positions: Vec<usize> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain([text.len()])
        .collect();
    let slice = |a: usize, b: usize| text.get(*positions.get(a)?..*positions.get(b)?);
    let mut out = Vec::new();
    let urls = text.contains("://");
    for &(start, stop) in emails {
        let written = slice(start, stop)?;
        let (local, domain) = written
            .rsplit_once('@')
            .or_else(|| written.rsplit_once("%40"))?;
        if !domain.contains('.') && !domains.contains(&domain.to_lowercase()) {
            continue;
        }
        let domain_start = stop - domain.chars().count();
        let mut tail = domain;
        // The scanner permits only ordinary labels or bracketed Cleaner labels.
        while let Some((head, last)) = tail.rsplit_once('.') {
            if !last.starts_with(['<', '['])
                || !head.contains('.')
                || domains.contains(&last.to_lowercase())
            {
                break;
            }
            tail = head;
        }
        let domain = tail.trim_end_matches('\\');
        let end = domain_start + domain.chars().count();
        let before = slice(start.saturating_sub(300), start)?;
        if urls
            && before.contains("://")
            && let Some(m) = USERINFO.captures(before)
            && !m[1].contains('=')
            && !local.contains(['?', '#', '=', '"', '\'', '<', '>'])
        {
            continue;
        }
        let ip = IPV4.is_match(&domain.replace(r"\\.", ".").replace(r"\.", "."));
        if ip || REMOTE.is_match(before) {
            let login = local.strip_suffix('\\').unwrap_or(local);
            if !skip.contains(&login.to_lowercase()) {
                out.push((start, start + login.chars().count(), "ACCOUNT", false));
            }
            if !ip {
                out.push((domain_start, end, "HOST", false));
            }
        } else {
            out.push((start, end, "EMAIL", true));
        }
    }
    for &(a, b) in logins {
        let login = slice(a, b)?.trim_end_matches('\\');
        if !login.is_empty() && !skip.contains(&login.to_lowercase()) {
            out.push((a, a + login.chars().count(), "ACCOUNT", false));
        }
    }
    Some(out)
}

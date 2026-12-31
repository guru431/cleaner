//! Host and account candidates with Python-compatible word boundaries.
//! Character offsets are measured in the original input. Never classify
//! an isolated component of a dotted or hyphenated name as a short host.
use super::{Input, Range};
use crate::text::word;

pub(super) fn host_candidates(text: &str) -> Vec<(usize, usize, String)> {
    let mut result = vec![];
    let mut input = None;
    let mut accept = |a: usize, b: usize, kind: &str| {
        let input = input.get_or_insert_with(|| Input::new(text));
        result.push((input.position(a), input.position(b), kind.to_owned()));
    };
    for hit in re!(r"(?i)pr[iİı]ntserver|(?:cp|srv|dc|db|fs|nas)-\d{2,3}").find_iter(text) {
        let (a, b) = (hit.start(), hit.end());
        let after = &text[b..];
        if !text[..a].ends_with(|c| word(c) || matches!(c, '.' | '-'))
            && !after.starts_with(|c| word(c) || c == '-')
            && !after.strip_prefix('.').is_some_and(|s| s.starts_with(word))
        {
            accept(a, b, "named");
        }
    }
    if text.contains('$') {
        for hit in re!(r"[A-Za-z0-9][A-Za-z0-9_-]{1,14}\$").find_iter(text) {
            let (a, b) = (hit.start(), hit.end());
            if !text[..a].ends_with(|c| word(c) || matches!(c, '.' | '$' | '-'))
                && !text[b..].starts_with(|c| word(c) || c == '$')
                && hit.as_str().bytes().any(|b| b.is_ascii_digit())
            {
                accept(a, b - 1, "machine");
            }
        }
    }
    result
}

// SharePoint uses underscores for both the @ sign and the domain's dots.
// Preserve the position of the original path segment for replacement.
pub(super) fn personal_sites(text: &str) -> Vec<(Range, String)> {
    let mut result = vec![];
    if !text.contains('/') || !text.contains('_') {
        return result;
    }
    let mut input = None;
    let part = |c| word(c) || c == '-';
    let mut cursor = 0;
    for prefix in re!(r"(?i)personal/").find_iter(text) {
        if prefix.start() < cursor || text[..prefix.start()].ends_with(part) {
            continue;
        }
        let start = prefix.end();
        let login = &text[start..];
        let end = login.find(|c| !part(c)).unwrap_or(login.len());
        let login = &login[..end];
        if login.is_empty() || login.chars().count() > 253 {
            continue;
        }
        cursor = start + end;
        if login.matches('_').count() >= 2 {
            let input = input.get_or_insert_with(|| Input::new(text));
            result.push((
                (input.position(start), input.position(cursor)),
                login.replace('_', "."),
            ));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_names_do_not_match_dotted_parts_or_another_account() {
        let text = "🌿 srv-01.dc srv-01. x-printserver printserver PC003$ ABC$ A2$x";
        let input = Input::new(text);
        let names = host_candidates(text)
            .into_iter()
            .map(|(a, b, kind)| (input.slice((a, b)).unwrap(), kind))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                ("srv-01", "named".to_string()),
                ("printserver", "named".to_string()),
                ("PC003", "machine".to_string())
            ]
        );
    }
    #[test]
    fn site_parts_have_original_unicode_offsets() {
        let text = "🌿/personal/алина_test_org/share personal/not-a-name /personal/u_test_org";
        let input = Input::new(text);
        let sites = personal_sites(text);
        assert_eq!(sites.len(), 2);
        assert_eq!(input.slice(sites[0].0), Some("алина_test_org"));
        assert_eq!(sites[0].1, "алина.test.org");
        assert_eq!(input.slice(sites[1].0), Some("u_test_org"));
    }
}

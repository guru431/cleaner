//! Network fields in log lines. The order of candidate groups is significant:
//! if several spellings overlap, earlier ones have priority in the merger.
use super::{Input, Range, infra::V4};
use crate::{
    entities::post::mac_matches,
    text::{decimal, word},
};

fn decimal_tail(after: &str) -> bool {
    [".", r"\.", r"\\."].iter().any(|sep| {
        after
            .strip_prefix(sep)
            .is_some_and(|s| s.starts_with(decimal))
    })
}

pub fn ipv4(text: &str) -> Vec<V4> {
    if !text.contains('.') && !text.chars().any(decimal) {
        return vec![];
    }
    let input = Input::new(text);
    let mut out = vec![];
    if text.contains(" .") || text.contains(". ") || text.contains('\t') {
        let pattern = re!(r"\d{1,3}(?:[ \t]*\.[ \t]*\d{1,3}){3}");
        let mut from = 0;
        while let Some(m) = pattern.find_at(text, from) {
            let after = &text[m.end()..];
            if text[..m.start()].ends_with(|c| word(c) || c == '.')
                || after.starts_with(word)
                || after
                    .strip_prefix('.')
                    .is_some_and(|s| s.starts_with(decimal))
            {
                from = m.start() + m.as_str().chars().next().unwrap().len_utf8();
                continue;
            }
            if m.as_str().contains([' ', '\t']) {
                let a = input.position(m.start());
                out.push((a, (a, input.position(m.end()))));
            }
            from = m.end();
        }
    }
    for m in re!(r"(?i)0x[\da-f]{1,2}(?:\.0x[\da-f]{1,2}){3}").find_iter(text) {
        let after = &text[m.end()..];
        if !text[..m.start()].ends_with(|c| word(c) || c == '.')
            && !after.starts_with(word)
            && !after.strip_prefix('.').is_some_and(|s| s.starts_with(word))
        {
            let a = input.position(m.start());
            out.push((a, (a, input.position(m.end()))));
        }
    }
    for caps in re!(r"(?i)(?:[iİı]pv4|[iİı]p|адрес)(?:[ \t]*[:=][ \t]*|[ \t]+)(\d{8,10})")
        .captures_iter(text)
    {
        let m = caps.get(0).unwrap();
        let after = &text[m.end()..];
        if !text[..m.start()].ends_with(word)
            && !after.starts_with(word)
            && !after
                .strip_prefix('.')
                .is_some_and(|s| s.starts_with(decimal))
        {
            out.push((
                input.position(m.start()),
                (
                    input.position(caps.get(1).unwrap().start()),
                    input.position(m.end()),
                ),
            ));
        }
    }

    // Only one separator style per address. An underscore can separate
    // addresses embedded in file names. A dotted digit suffix cannot.
    let pattern = re!(
        r"(?:\d{1,3}(?:\.\d{1,3}){3}|\d{1,3}(?:\\\.\d{1,3}){3}|\d{1,3}(?:\\\\\.\d{1,3}){3})(?:/\d{1,2})?"
    );
    let adjacent = |c| word(c) && c != '_';
    let mut from = 0;
    while let Some(m) = pattern.find_at(text, from) {
        let after = &text[m.end()..];
        let mut end = m.end();
        let invalid = if after.starts_with(adjacent) || decimal_tail(after) {
            if let Some((bare, _)) = m.as_str().split_once('/') {
                end = m.start() + bare.len();
                false
            } else {
                true
            }
        } else {
            false
        };
        if invalid || text[..m.start()].ends_with(|c| adjacent(c) || c == '.') {
            from = m.start() + m.as_str().chars().next().unwrap().len_utf8();
            continue;
        }
        let a = input.position(m.start());
        out.push((a, (a, input.position(end))));
        from = end;
    }
    out
}

pub fn ipv6(text: &str) -> Vec<Range> {
    if !re!(r":[A-Fa-f0-9]{0,4}:").is_match(text) {
        return vec![];
    }
    let input = Input::new(text);
    let pattern = re!(concat!(
        r"^(?:((?:[0-9A-Fa-f]{0,4}:){2,6}\d{1,3}(?:\.\d{1,3}){3})(?:[^\p{L}\p{N}_.]|\z)",
        r"|((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?:[^\p{L}\p{N}_:]|\z))"
    ));
    let mut out = vec![];
    let mut from = 0;
    for (colon, _) in text.match_indices(':') {
        let before = text[..colon].trim_end_matches(word);
        if before.len() < from || before.ends_with([':', '.']) {
            continue;
        }
        // "Source:2001:..." may contain a label. A short sequence of
        // hexadecimal digits before the colon is part of the address.
        let field = &text[before.len()..colon];
        let label = field.chars().nth(4).is_some()
            || field.chars().any(|c| !decimal(c) && !c.is_ascii_hexdigit());
        let start = if label { colon + 1 } else { before.len() };
        if let Some(caps) = pattern.captures(&text[start..]) {
            let address = caps.get(1).or_else(|| caps.get(2)).unwrap();
            from = start + address.end();
            out.push((input.position(start), input.position(from)));
        }
    }
    out
}

fn mac_field(before: &str) -> bool {
    let trimmed = before.trim_end_matches([' ', '\t']);
    let prefix = if let Some(label) = trimmed.strip_suffix([':', '=']) {
        label.trim_end_matches([' ', '\t'])
    } else if before.len() != trimmed.len() {
        trimmed
    } else {
        return false;
    };
    let start = prefix.char_indices().rev().nth(9).map_or(0, |(i, _)| i);
    re!(r"(?i)(?:^|[^\p{L}\p{N}_])mac(?:[- ]адрес)?\z").is_match(&prefix[start..])
}

pub fn macs(text: &str) -> Vec<Range> {
    let mut input = None;
    let mut rows = vec![];
    mac_matches(text, |a, b, _| {
        if b - a != 12 || mac_field(&text[..a]) {
            let input = input.get_or_insert_with(|| Input::new(text));
            rows.push((input.position(a), input.position(b)));
        }
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_after_a_field_and_mixed_ipv4_tails() {
        let text = "🌿 Адрес:2001:db8::1 ::ffff:10.20.30.40 64:ff9b::10.1.2.3";
        let input = Input::new(text);
        let found: Vec<_> = ipv6(text)
            .into_iter()
            .map(|r| input.slice(r).unwrap())
            .collect();
        assert_eq!(
            found,
            ["2001:db8::1", "::ffff:10.20.30.40", "64:ff9b::10.1.2.3"]
        );
    }
    #[test]
    fn escaped_dots_and_compact_mac_fields() {
        let text = r"🌿 _10.2.3.4_ 10\.2\.3\.5 10.1\.2.3 10.1.2.3.4 IP:16909060";
        let input = Input::new(text);
        let ips = ipv4(text)
            .into_iter()
            .map(|(_, r)| input.slice(r).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(ips, ["16909060", "10.2.3.4", r"10\.2\.3\.5"]);
        let text = "mac-адрес:aabbccddeeff xmac:001122334455 112233445566 00-01-02-03-04-05";
        let input = Input::new(text);
        assert_eq!(
            macs(text)
                .into_iter()
                .map(|r| input.slice(r).unwrap())
                .collect::<Vec<_>>(),
            ["aabbccddeeff", "00-01-02-03-04-05"]
        );
    }
}

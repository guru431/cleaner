//! Contextual secrets outside assignment syntax. Keep each rule's original
//! order so a second rule can cover part of an overlapping candidate.
use super::{Candidate, Input, capture_value, keyword_case};
use crate::{detectors::commands, text::word};
use regex::Regex;

fn fields(input: &Input<'_>, out: &mut Vec<Candidate>) {
    let text = input.text;
    let add = re!(concat!(
        r#"(?i)<add[\s\x1c-\x1f]+key[\s\x1c-\x1f]*=[\s\x1c-\x1f]*(?:"([^"'<>\r\n]+)"|'([^"'<>\r\n]+)')"#,
        r"[\s\x1c-\x1f]+value[\s\x1c-\x1f]*=[\s\x1c-\x1f]*"
    ));
    input.scan(add, |c| {
        let key = input.range(c.get(1).or_else(|| c.get(2))?);
        let (raw, stop) = capture_value(input, c.get(0)?.end(), false)?;
        if raw.2 {
            return None;
        }
        out.push(("add".into(), raw, Some(key)));
        Some(stop)
    });

    // Redis allows the username before the colon to be empty. The Oracle
    // thin driver uses a slash between the username and password instead.
    if text.contains('@') {
        for pattern in [
            re!(r#"(?i)\b[a-zİ][a-zİ0-9+.-]{0,31}://[^\s:/@?#"'<>]*:([^\s/?#"'<>]+)@"#),
            re!(r#"(?i)jdbc:oracle:th[iİı]n:[^\s\x1c-\x1f/@]+/([^\s\x1c-\x1f/"'<>]+)@"#),
        ] {
            simple(input, pattern, "url", out);
        }
    }

    if text.contains("</") {
        let xml = re!(concat!(
            r#"<((?:[\p{L}\p{N}_.-]+:)?([\p{L}\p{N}_.-]+))(?:[\s\x1c-\x1f]+[^<>]*)?>"#,
            r"([^<\r\n]+)</([\p{L}\p{N}_:.-]+)>"
        ));
        let key = re!(
            r"(?i)password|passwd|secret|token|(?:api|master|signing|encryption|hmac|auth)[_-]?key"
        );
        input.scan(xml, |c| {
            let tag = c.get(1)?;
            let local = c.get(2)?;
            if text[tag.start()..local.start()].chars().count() > 65
                || local.as_str().chars().count() > 142
            {
                return None;
            }
            let name = keyword_case(local.as_str());
            if !key.find_iter(&name).any(|m| {
                name[..m.start()].chars().count() <= 64 && name[m.end()..].chars().count() <= 64
            }) || keyword_case(tag.as_str()).to_lowercase() != keyword_case(&c[4]).to_lowercase()
            {
                return None;
            }
            let (a, b) = input.range(c.get(3)?);
            out.push(("xml".into(), (a, b, true), Some(input.range(tag))));
            Some(c.get(0)?.end())
        });
    }
}

fn simple(input: &Input<'_>, pattern: &Regex, name: &str, out: &mut Vec<Candidate>) {
    input.scan(pattern, |c| {
        let m = c.get(0)?;
        if input.text[..m.start()].ends_with(word) {
            return None;
        }
        let (a, b) = input.range(c.get(1)?);
        out.push((name.into(), (a, b, true), None));
        Some(m.end())
    });
}

fn auth(input: &Input<'_>, out: &mut Vec<Candidate>) {
    let secure = re!(r"(?i)ConvertTo-SecureStr[iİı]ng[\s\x1c-\x1f]+(?:-Str[iİı]ng[\s\x1c-\x1f]+)?");
    input.scan(secure, |c| {
        let (raw, stop) = capture_value(input, c.get(0)?.end(), false)?;
        if raw.2 {
            return None;
        }
        out.push(("secure".into(), raw, None));
        Some(stop)
    });
    for pattern in [
        re!(concat!(
            r#"(?i)author[iİı]zat[iİı]on[\s\x1c-\x1f]*[:=][\s\x1c-\x1f]*["']?"#,
            r#"(?:bearer|bas[iİı]c|token|negot[iİı]ate|ntlm|ap[iİı]key)[\s\x1c-\x1f]+([^\s\x1c-\x1f"'<>,;]+)"#
        )),
        re!(r"(?i)bearer[\s\x1c-\x1f]+([a-zİı0-9._~+/=-]{16,})"),
    ] {
        simple(input, pattern, "auth", out);
    }
}

fn prose(input: &Input<'_>, out: &mut Vec<Candidate>) {
    let text = input.text;
    // A long introductory phrase, or one ending with a dash, may be
    // followed by ordinary prose. Short colon phrases also use morphology.
    let phrase = re!(concat!(
        r"(?i)(?:пароль|password)(?:(?:[ \t]+[\p{L}\p{N}_-]+){0,3}([ \t]*[:=][ \t]*)",
        r"|(?:[ \t]+[\p{L}\p{N}_][\p{L}\p{N}_-]*){0,6}(?:[ \t]*[—–][ \t]*|[ \t]+--?[ \t]+)",
        r"|(?:[ \t]+[\p{L}\p{N}_][\p{L}\p{N}_-]*){4,6}[ \t]*:[ \t]+)"
    ));
    input.scan(phrase, |c| {
        let m = c.get(0)?;
        if text[..m.start()].ends_with(word) {
            return None;
        }
        let (raw, stop) = capture_value(input, m.end(), true)?;
        let start = input.position(m.start());
        let (kind, end) = match c.get(1) {
            Some(sep) => ("phrase", input.position(sep.start())),
            None => ("dash", start),
        };
        out.push((kind.into(), raw, Some((start, end))));
        Some(stop)
    });
    simple(
        input,
        re!(concat!(
            r"(?i)(?:пароль|password)(?:[\s\x1c-\x1f]+(?:[iİı]s|was))?",
            r"[\s\x1c-\x1f]+([^\s\x1c-\x1f,;:=-][^\s\x1c-\x1f,;:=]*)"
        )),
        "prose",
        out,
    );
    let space_key = re!(concat!(
        r"(?i)(?:ap[iİı][_-]?key|access[_-]?key|(?:auth|s[iİı]gn[iİı]ng|encrypt[iİı]on|master)[_-]?key",
        r"|(?:access[_-]?)?token|secret|passwd|passphrase|pwd|ключ|токен|секрет|(psk|wpa[23]?|wep|w[iİı]-?f[iİı]))",
        r"(?:[ \t]*[:=][ \t]*|[ \t]+)"
    ));
    input.scan(space_key, |c| {
        let m = c.get(0)?;
        if text[..m.start()].ends_with(|c| word(c) || matches!(c, '.' | '-'))
            || text[m.end()..].starts_with(['-', '/', ':', '='])
        {
            return None;
        }
        let (raw, stop) = capture_value(input, m.end(), true)?;
        let kind = if c.get(1).is_some() { "wifi" } else { "space" };
        out.push((kind.into(), raw, None));
        Some(stop)
    });
}

fn token_length(s: &str, pin: bool, code: bool) -> Option<usize> {
    if pin || code {
        let digits = if pin {
            re!(r"^\d{4,8}")
        } else {
            re!(r"^\d{6,8}")
        };
        if let Some(m) = digits.find(s)
            && !s[m.end()..].starts_with(word)
        {
            return Some(m.end());
        }
        if pin {
            return None;
        }
    }
    let m = re!(r"(?i)^([a-zİı0-9][a-zİı0-9_+/-]{15,})(=*)").captures(s)?;
    let token = &m[1];
    if !token.bytes().any(|b| b.is_ascii_digit()) || !token.chars().any(char::is_alphabetic) {
        return None;
    }
    if token.chars().count() >= 20 {
        Some(m[0].len())
    } else if token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.len())
    } else {
        None
    }
}

fn codes(input: &Input<'_>, pin: bool, out: &mut Vec<Candidate>) {
    let text = input.text;
    let (prefix, gap, count) = if pin {
        (
            re!(concat!(
                r"(?i)(?:пин|p[iİı]n)(?:/(?:puk|пук)2?)?",
                r"(?:[ -]?(?:код(?:а|у|ом|е|ы|ов)?|code))?"
            )),
            re!(r"^(?:[ \t]*[:=—–][ \t]*|[ \t]+(?:-[ \t]+)?)"),
            2,
        )
    } else {
        (
            re!(concat!(
                r"(?i)токе?н(?:ами|ам|ах|а|у|ом|е|ы|ов)?|tokens?",
                r"|(код(?:ами|ам|ах|а|у|ом|е|ы|ов)?|codes?)|ключ(?:ами|ам|ах|а|у|ом|ей|е|и)?|keys?",
                r"|(парол(?:ь|я|ю|ем|ей|е|и)|passwords?)"
            )),
            re!(r"^(?:[ \t]*:[ \t]*|[ \t]+)"),
            4,
        )
    };
    input.scan(prefix, |caps| {
        let m = caps.get(0)?;
        let before = &text[..m.start()];
        if before.ends_with(word)
            || pin && before.ends_with('-') && !re!(r"(?i)(?:s[iİı]m|сим)-$").is_match(before)
        {
            return None;
        }
        let kind = if pin {
            "pin"
        } else if caps.get(2).is_some() {
            "password"
        } else {
            "token"
        };
        let mut pos = m.end();
        for _ in 0..=count {
            let tail = &text[pos..];
            let start = pos + gap.find(tail)?.end();
            if let Some(n) = token_length(&text[start..], pin, caps.get(1).is_some()) {
                let end = start + n;
                let after = &text[end..];
                if !after.starts_with(|c| word(c) || "+/=-".contains(c))
                    && !after.strip_prefix('.').is_some_and(|s| s.starts_with(word))
                {
                    let raw = (input.position(start), input.position(end), true);
                    out.push((kind.into(), raw, (!pin).then(|| input.range(m))));
                    return Some(end);
                }
            }
            pos += re!(r"^[ \t]+[\p{L}\p{N}_-]+").find(tail)?.end();
        }
        None
    });
}

pub fn candidates(text: &str) -> Vec<Candidate> {
    let input = Input::new(text);
    let mut out = vec![];
    fields(&input, &mut out);
    commands::cli(&input, &mut out);
    auth(&input, &mut out);
    commands::commands(&input, &mut out);
    let docker = re!(r#""auth"[ \t]*:[ \t]*"([A-Za-z0-9+/]{4,}={0,2})""#);
    for c in docker.captures_iter(text) {
        let (a, b) = input.range(c.get(1).unwrap());
        out.push(("docker".into(), (a, b, false), None));
    }
    prose(&input, &mut out);
    codes(&input, false, &mut out);
    codes(&input, true, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_values_and_codes_are_separate_candidates() {
        let text = "📌 <ns:apiKey>abc123</NS:APIKEY> <password>bad</token> ПИН-код карты: 4821, код из СМС 847593.";
        let input = Input::new(text);
        let found = candidates(text);
        let hits: Vec<_> = found
            .iter()
            .map(|(key, (a, b, _), _)| (key.as_str(), input.slice((*a, *b)).unwrap()))
            .collect();
        assert_eq!(
            hits,
            [("xml", "abc123"), ("token", "847593"), ("pin", "4821")]
        );
    }
}

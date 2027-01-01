//! Domain logins, profile path segments and LDAP distinguished names.
use super::{Input, Login, Range, word};
use crate::text::space;

pub(super) fn logins(input: &Input<'_>) -> Vec<Login> {
    let text = input.text;
    let mut out = vec![];
    if !text.contains('\\') && !text.contains("%5") {
        return out;
    }
    let pattern =
        re!(r"([A-Za-z][A-Za-z0-9-]{1,14})(\\{1,2}|%5[Cc])([\p{L}\p{N}_][\p{L}\p{N}_.$-]*)");
    input.scan(pattern, |c| {
        let m = c.get(0)?;
        if text[..m.start()].ends_with(|ch| word(ch) || r"\./-".contains(ch)) {
            return None;
        }
        let name = c.get(3)?;
        let limit = name
            .as_str()
            .char_indices()
            .nth(64)
            .map_or(name.end(), |(i, _)| name.start() + i);
        let mut end = limit;
        loop {
            let tail = &text[end..];
            // In a JSON path a single backslash after the login starts an
            // escape (\n, \r, ...). A second path separator rejects a login.
            if !tail.starts_with(word)
                && !match &c[2] {
                    r"\\" => tail.starts_with(r"\\"),
                    r"\" => tail.starts_with('\\'),
                    _ => {
                        tail.starts_with('\\') || tail.starts_with("%5C") || tail.starts_with("%5c")
                    }
                }
            {
                break;
            }
            if !text[..end].ends_with(['.', '$', '-']) {
                return None;
            }
            end -= 1;
        }
        out.push((
            input.range(c.get(1)?),
            (input.position(name.start()), input.position(end)),
        ));
        Some(end)
    });
    out
}

fn end_of_person(tail: &str) -> bool {
    if tail.starts_with(['\\', '/', '"', '\u{60}'])
        || tail
            .strip_prefix(['\'', '’'])
            .is_some_and(|s| !s.starts_with(|c| word(c) && c != '_' && !crate::text::decimal(c)))
    {
        return true;
    }
    let after = tail.trim_start_matches(['.', ',', ';', ':', '!', '?', ')']);
    if after.len() < tail.len() && (after.is_empty() || after.starts_with(space)) {
        return true;
    }
    let end = tail.trim_start_matches([' ', '\t']);
    end.is_empty() || end.starts_with('\n') || end.starts_with("\r\n")
}

pub(super) fn profiles(input: &Input<'_>) -> Vec<Range> {
    let text = input.text;
    let mut out = vec![];
    if !text.contains(['/', '\\']) {
        return out;
    }
    let pattern = re!(concat!(
        r"(?i)([a-zİı]:\\{1,2}Users\\{1,2})|(\\{1,2}Users\\{1,2})|/home/|/Users/",
        r"|(?:/mnt|/cygdr[iİı]ve)?/[a-zİı]/Users/"
    ));
    let part = re!(r"^[\p{L}\p{Nl}\p{No}]+(?:[-'’][\p{L}\p{Nl}\p{No}]+)*");
    let simple = re!(r#"^[^\\/\s\x1c-\x1f:*?"<>|]+"#);
    input.scan(pattern, |c| {
        let m = c.get(0)?;
        let before = &text[..m.start()];
        if before.ends_with(word)
            || c.get(1).is_none() && before.ends_with('.')
            || c.get(2).is_some() && before.ends_with('\\')
        {
            return None;
        }
        let tail = &text[m.end()..];
        let mut end = simple.find(tail)?.end();
        if let Some(first) = part.find(tail) {
            let mut start = first.end();
            for _ in 0..2 {
                let Some(next) = tail[start..].strip_prefix(' ').and_then(|s| part.find(s)) else {
                    break;
                };
                start += 1 + next.end();
                if end_of_person(&tail[start..]) {
                    end = start;
                }
            }
        }
        let end = m.end() + end;
        out.push((input.position(m.end()), input.position(end)));
        Some(end)
    });
    out
}

fn component(s: &str) -> Option<usize> {
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            ',' if i > 0 => return Some(s.len() - s[i + 1..].trim_start_matches(space).len()),
            '\\' => {
                // Escaped RFC 4514 value, optionally inside a JSON string.
                let (_, ch) = chars.next()?;
                if ch == '\\' {
                    chars.next_if(|(_, c)| !matches!(c, '\r' | '\n'));
                } else if matches!(ch, '\r' | '\n') {
                    return None;
                }
            }
            ',' | ';' | '\r' | '\n' | '"' | '<' | '>' | '=' => return None,
            _ => {}
        }
    }
    None
}

pub(super) fn distinguished(input: &Input<'_>) -> Vec<Range> {
    let text = input.text;
    let mut out = vec![];
    if !text.contains('=') || !text.contains(',') {
        return out;
    }
    let field = re!(r"(?i)(?:CN|OU|O|L|ST|C|DC)=");
    let next = re!(r"(?i)^(?:CN|OU|O|L|ST|C)=");
    let dc = re!(r"(?i)^DC=[\p{L}\p{N}_-]+");
    let suffix = re!(r"(?i)^,[\s\x1c-\x1f]*DC=[\p{L}\p{N}_-]+");
    input.scan(field, |caps| {
        let m = caps.get(0)?;
        if text[..m.start()].ends_with(|c| word(c) || c == '=') {
            return None;
        }
        let mut pos = m.start();
        // Bound both loops, including when a long run has no DC at all.
        for _ in 0..16 {
            let Some(name) = next.find(&text[pos..]) else {
                break;
            };
            pos += name.end();
            pos += component(&text[pos..])?;
        }
        let only_dc = pos == m.start();
        pos += dc.find(&text[pos..])?.end();
        let first = pos;
        for _ in 0..8 {
            let Some(next) = suffix.find(&text[pos..]) else {
                break;
            };
            pos += next.end();
        }
        if only_dc && pos == first {
            return None;
        }
        out.push((input.position(m.start()), input.position(pos)));
        Some(pos)
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_terminators_and_escaped_directory_values() {
        let input = Input::new(
            r"⚙ CORP\\Петров\r\n /mnt/c/Users/Иван О'Брайен/docs /home/john is still here",
        );
        assert_eq!(input.slice(logins(&input)[0].1), Some("Петров"));
        let names = profiles(&input);
        assert_eq!(input.slice(names[0]), Some("Иван О'Брайен"));
        assert_eq!(input.slice(names[1]), Some("john"));
        let input = Input::new(r"🌿 CN=Петров\, Пётр, OU=Staff, DC=demo,DC=example, DC=ru.");
        assert_eq!(
            input.slice(distinguished(&input)[0]),
            Some(r"CN=Петров\, Пётр, OU=Staff, DC=demo,DC=example, DC=ru")
        );
    }
}

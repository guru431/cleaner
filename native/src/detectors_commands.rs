//! Context-sensitive command line arguments. Stop at the first matching
//! switch, a shell command separator or a bounded number of arguments.
use super::{
    Input,
    credentials::Command,
    secrets::{Candidate, capture_value, quoted},
    space,
};
use crate::text::word;
use regex::Regex;

fn attached(c: char) -> bool {
    word(c) || c == '-'
}

fn argument(text: &str, mut pos: usize, switch: &Regex, limit: usize) -> Option<usize> {
    for _ in 0..=limit {
        pos += re!(r"^[ \t]+").find(&text[pos..])?.end();
        let tail = &text[pos..];
        if let Some(m) = switch.find(tail) {
            return Some(pos + m.end());
        }
        pos += tail.find(|c| space(c) || "|;&".contains(c))?;
    }
    None
}

fn curl(input: &Input<'_>, m: regex::Match<'_>) -> Option<(Command, usize)> {
    let text = input.text;
    let pos = argument(text, m.end(), re!(r"^(-[uU][ \t]*|--(?:proxy-)?user)"), 20)?;
    let pos = if text[..pos].ends_with("user") {
        pos + re!(r"^(?:[ \t]+|=)").find(&text[pos..])?.end()
    } else {
        pos
    };
    let q = text[pos..]
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\''));
    let start = pos + usize::from(q.is_some());
    let login = &text[start..];
    let end = start
        + login.find(|c| match q {
            Some(q) => c == q || matches!(c, ':' | '\r' | '\n'),
            None => space(c) || matches!(c, ':' | '"' | '\''),
        })?;
    let rest = text[end..].strip_prefix(':')?;
    let a = end + 1;
    let (password, stop) = if let Some(q) = q {
        let b = a + quoted(rest, q)?.len();
        ((input.position(a), input.position(b), false), b + 1)
    } else {
        let found = capture_value(input, a, false)?;
        if !found.0.2 {
            return None;
        }
        found
    };
    Some((
        (
            (input.position(start), input.position(end)),
            password,
            false,
        ),
        stop,
    ))
}

// Both detectors must agree on the exact value and the login it belongs to.
pub(super) fn pairs(input: &Input<'_>, net: bool) -> Vec<Command> {
    let mut out = vec![];
    let pattern = if net {
        re!(r#"(?i)net[ \t]+user[ \t]+(?:"([^"\r\n]+)"|([^/*"\s\x1c-\x1f][^\s\x1c-\x1f]*))[ \t]+"#)
    } else {
        re!(r"curl(?:\.exe)?")
    };
    input.scan(pattern, |caps| {
        let m = caps.get(0)?;
        let text = input.text;
        if text[..m.start()].ends_with(attached) {
            return None;
        }
        let (command, end) = if net {
            if text[m.end()..].starts_with(['/', '*']) {
                return None;
            }
            let login = input.range(caps.get(1).or_else(|| caps.get(2))?);
            let (password, end) = capture_value(input, m.end(), true)?;
            ((login, password, true), end)
        } else {
            curl(input, m)?
        };
        out.push(command);
        Some(end)
    });
    out
}

pub(super) fn cli(input: &Input<'_>, out: &mut Vec<Candidate>) {
    // /p:Configuration=Release is an MSBuild property, /p:dGVzdDE= is a value.
    let pattern = re!(
        r"(?i)(?:--?(?:password|passwd|pwd|pass|secret|token|ap[iİı]-key)(?:[\s\x1c-\x1f]+|=)|/p(?:assword)?:)"
    );
    input.scan(pattern, |caps| {
        let m = caps.get(0)?;
        let tail = &input.text[m.end()..];
        if input.text[..m.start()].ends_with(attached)
            || m.as_str().ends_with(space) && tail.starts_with('-')
            || m.as_str().starts_with('/')
                && re!(r"(?i)^[a-zİı_][\p{L}\p{N}_-]*=[^\s\x1c-\x1f=]").is_match(tail)
        {
            return None;
        }
        let (raw, stop) = capture_value(input, m.end(), true)?;
        out.push(("command".into(), raw, None));
        Some(stop)
    });
}

pub(super) fn commands(input: &Input<'_>, out: &mut Vec<Candidate>) {
    let text = input.text;
    for (pattern, word_only, quoted, insensitive) in [
        (re!(r"(?i)requ[iİı]repass[ \t]+"), true, false, true),
        (
            re!(concat!(
                r"(?i)connect[\s\x1c-\x1f]+to[\s\x1c-\x1f]+[^\s\x1c-\x1f]+[\s\x1c-\x1f]+",
                r"user[\s\x1c-\x1f]+[^\s\x1c-\x1f]+[\s\x1c-\x1f]+us[iİı]ng[\s\x1c-\x1f]+"
            )),
            true,
            true,
            true,
        ),
        (
            re!(concat!(
                r"(?i)net[ \t]+use[ \t]+(?:(?:[a-zİı]:|\*)[ \t]+)?\\\\[^\s\x1c-\x1f\\]+",
                r"\\[^\s\x1c-\x1f]+(?:[ \t]+/[^\s\x1c-\x1f]+)*[ \t]+"
            )),
            false,
            false,
            true,
        ),
        (re!(r"m(?:ysql|ariadb)"), false, false, false),
        (re!(r"sshpass[ \t]+-p[ \t]*"), false, false, false),
    ] {
        input.scan(pattern, |caps| {
            let m = caps.get(0)?;
            if text[..m.start()].ends_with(|c| word(c) || !word_only && c == '-') {
                return None;
            }
            let mut start = m.end();
            if m.as_str().starts_with('m') {
                // mysql -pVALUE is an inline password, -P is a port.
                // Consume version suffixes only after the left boundary
                // passed, avoiding repeated scans of one long identifier.
                start += text[start..].find(|c| !word(c) && !matches!(c, '.' | '-'))?;
                start = argument(text, start, re!(r"^-p"), 20)?;
            } else if insensitive && !word_only && text[start..].starts_with(['/', '*']) {
                return None;
            }
            let (raw, stop) = capture_value(input, start, insensitive)?;
            if quoted && raw.2 {
                return None;
            }
            out.push(("command".into(), raw, None));
            Some(stop)
        });
    }
    out.extend(
        pairs(input, false)
            .into_iter()
            .map(|(_, raw, _)| ("command".into(), raw, None)),
    );
    for (pattern, switch, limit, forbidden) in [
        (
            re!(r"(?:[sS](?i:qlcmd)|[bB](?i:cp))(?:\.exe)?"),
            re!(r"^-P[ \t]*"),
            30,
            "-",
        ),
        (
            re!(r"[pP](?i:sexec)(?:64)?(?:\.exe)?"),
            re!(r"^-p[ \t]+"),
            20,
            "-/",
        ),
        (
            re!(r"[pP](?i:l[iİı]nk|scp|sftp)(?:\.exe)?"),
            re!(r"^-pw[ \t]+"),
            20,
            "",
        ),
        (
            re!(r"[sS](?i:chtasks)(?:\.exe)?"),
            re!(r"^/(?i:r?p)[ \t]+"),
            40,
            "/*",
        ),
        (
            re!(r"(?:docker|podman)(?:\.exe)?[ \t]+login"),
            re!(r"^-p(?:[ \t]+|=)"),
            20,
            "-",
        ),
    ] {
        input.scan(pattern, |caps| {
            let m = caps.get(0)?;
            if text[..m.start()].ends_with(attached) {
                return None;
            }
            let start = argument(text, m.end(), switch, limit)?;
            if !text[..start].ends_with("-P")
                && text[start..].starts_with(|c| forbidden.contains(c))
            {
                return None;
            }
            let (raw, stop) = capture_value(input, start, false)?;
            out.push(("command".into(), raw, None));
            Some(stop)
        });
    }
    out.extend(
        pairs(input, true)
            .into_iter()
            .map(|(_, raw, _)| ("net".into(), raw, None)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_and_bare_arguments_keep_their_login() {
        let input = Input::new(r#"⚙ curl --user="ivanov:сло\"во" ; net user "петров" 'Q1 ;x'"#);
        let check = |net| {
            let (login, (a, b, bare), _) = pairs(&input, net)[0];
            assert!(!bare);
            (input.slice(login).unwrap(), input.slice((a, b)).unwrap())
        };
        assert_eq!(check(false), ("ivanov", r#"сло\"во"#));
        assert_eq!(check(true), ("петров", "Q1 ;x"));
        let mut out = vec![];
        commands(
            &Input::new("mysql -P 3306 -p database; docker login -p --none; sqlcmd -Pabc123"),
            &mut out,
        );
        assert_eq!(out.len(), 1);
    }
}

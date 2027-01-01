//! Hosts carried by URL authorities, UNC paths, command flags and log records.
use super::{Host, Input, word};
use crate::text::space;
use regex::Regex;

fn host(input: &Input<'_>, start: usize, end: usize) -> Host {
    (input.position(start), input.position(end), "named".into())
}

fn listed(input: &Input<'_>, mut start: usize, rows: &mut Vec<Host>) -> Option<usize> {
    let text = input.text;
    let name = re!(r#"^["']?([\p{L}\p{N}_.-]+)["']?"#);
    let mut end = None;
    while let Some(caps) = name.captures(&text[start..]) {
        let value = caps.get(1)?;
        let a = start + value.start();
        let b = start + value.end();
        if re!(r"(?i)^[a-zİı]:").is_match(&text[a..]) {
            break;
        }
        rows.push(host(input, a, b));
        let pos = start + caps.get(0)?.end();
        end = Some(pos);
        let Some(rest) = text[pos..].strip_prefix(',') else {
            break;
        };
        let next = rest.trim_start_matches([' ', '\t']);
        // A space starts the following prose unless the next host is quoted.
        if rest.len() != next.len() && !next.starts_with(['"', '\'']) {
            break;
        }
        start = text.len() - next.len();
    }
    end
}

fn commands(input: &Input<'_>, pattern: &Regex, mut collect: impl FnMut(usize) -> Option<usize>) {
    let text = input.text;
    input.scan(pattern, |caps| {
        let m = caps.get(0)?;
        if text[..m.start()].ends_with(|c| word(c) || c == '-') {
            return None;
        }
        let mut pos = m.end();
        for _ in 0..=30 {
            pos += re!(r"^[ \t]+").find(&text[pos..])?.end();
            if let Some(end) = collect(pos) {
                return Some(end);
            }
            pos += text[pos..].find(|c| space(c) || "|&;".contains(c))?;
        }
        None
    });
}

pub(super) fn named(input: &Input<'_>) -> Vec<Host> {
    let mut rows = vec![];
    let text = input.text;
    if text.contains("://") {
        let url = re!(
            r#"(?i)[a-zİı][a-zİı0-9+.-]{0,31}://(?:[^\s\x1c-\x1f/?#"'<>]+@)?([^\s\x1c-\x1f/:?#"'<>\[\]@]+)"#
        );
        input.scan(url, |caps| {
            if text[..caps.get(0)?.start()].ends_with(word) {
                return None;
            }
            let m = caps.get(1)?;
            rows.push(host(input, m.start(), m.end()));
            Some(m.end())
        });
    }
    let unc = text.contains(r"\\");
    if unc {
        let share = re!(r"\\\\(?:\\\\)?([\p{L}\p{N}_][\p{L}\p{N}_.-]*)\\");
        input.scan(share, |caps| {
            if text[..caps.get(0)?.start()].ends_with(|c| word(c) || matches!(c, '\\' | ':')) {
                return None;
            }
            let m = caps.get(1)?;
            // An escaped dot in a regex is not the start of a share.
            if text[m.end()..].starts_with(r"\.") || text[m.end()..].starts_with(r"\\.") {
                return None;
            }
            rows.push(host(input, m.start(), m.end()));
            Some(m.end())
        });
    }
    if text.contains('-') {
        input.scan(
            re!(r"(?i)-(?:ComputerName|Server|cn)(?::|[ \t]+)"),
            |caps| {
                let m = caps.get(0)?;
                if text[..m.start()].ends_with(|c| word(c) || c == '-') {
                    return None;
                }
                listed(input, m.end(), &mut rows)
            },
        );
    }
    if text.contains('/') {
        // /S means remote machine only for commands that support it.
        let remote = re!(concat!(
            r"(?i)(?:schtasks|system[iİı]nfo|taskl[iİı]st|taskk[iİı]ll|gpresult|getmac|dr[iİı]verquery|eventcreate|openf[iİı]les",
            r"|wa[iİı]tfor|setx|takeown)(?:\.exe)?"
        ));
        commands(input, remote, |pos| {
            let flag = re!(r"(?i)^/S[ \t]+").find(&text[pos..])?;
            listed(input, pos + flag.end(), &mut rows)
        });
    }
    if unc {
        let local = re!(
            r"(?i)(?:psexec(?:64)?(?:\.exe)?|sc(?:\.exe)?|shutdown(?:\.exe)?|net(?:\.exe)?[ \t]+v[iİı]ew)"
        );
        commands(input, local, |pos| {
            let tail = text[pos..].strip_prefix(r"\\")?;
            let hosts = re!(concat!(
                r"^([\p{L}\p{N}_][\p{L}\p{N}_.-]*(?:,[\p{L}\p{N}_][\p{L}\p{N}_.-]*)*)",
                r"(?:[^\p{L}\p{N}_\\]|\z)"
            ))
            .captures(tail)?
            .get(1)?;
            let mut start = pos + 2;
            for value in hosts.as_str().split(',') {
                rows.push(host(input, start, start + value.len()));
                start += value.len() + 1;
            }
            Some(start - 1)
        });
    }
    if text.contains('/') {
        commands(input, re!(r"(?i)mstsc(?:\.exe)?"), |pos| {
            let m = re!(r#"(?i)^/v:["']?([\p{L}\p{N}_][\p{L}\p{N}_.-]*)"#)
                .captures(&text[pos..])?
                .get(1)?;
            rows.push(host(input, pos + m.start(), pos + m.end()));
            Some(pos + m.end())
        });
    }
    if text.contains(' ') && text.contains(':') {
        let syslog = re!(concat!(
            r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d\d:\d\d:\d\d",
            r"|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)",
            r" ([\p{L}\p{N}_.-]+) [\p{L}\p{N}_./-]+(?:\[\d+\])?:"
        ));
        let level = re!(
            r"(?i)^(?:[iİı]nfo|warn|warn[iİı]ng|error|err|debug|trace|fatal|not[iİı]ce|cr[iİı]t[iİı]cal|cr[iİı]t|alert|emerg|severe|f[iİı]ne)$"
        );
        input.scan(syslog, |caps| {
            let m = caps.get(0)?;
            let name = caps.get(1)?;
            if text[..m.start()].ends_with(|c| word(c) || c == ':') || level.is_match(name.as_str())
            {
                return None;
            }
            rows.push(host(input, name.start(), name.end()));
            Some(m.end())
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_do_not_turn_drive_letters_or_log_levels_into_hosts() {
        let input = Input::new(
            r#"📌 dir /s C:\Temp; tasklist /s 'pc02', "db01"; mstsc /v:rdp01:3389; Nov  9 10:01:02 INFO test: started"#,
        );
        let hits: Vec<_> = named(&input)
            .into_iter()
            .map(|(a, b, _)| input.slice((a, b)).unwrap())
            .collect();
        assert_eq!(hits, ["pc02", "db01", "rdp01"]);
    }
}

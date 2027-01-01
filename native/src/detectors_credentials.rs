//! Logins in assignments, security logs and command/password pairs.
use super::{
    Input, Range, Words,
    secrets::{self, Raw, TRAILING, net_password, password_like},
};
use crate::text::{letter, word};

pub type Key = (Range, bool, bool, usize); // keyword, quote, equals, end of assignment prefix
pub type Event = (usize, bool, Option<Range>);
pub type Command = (Range, Raw, bool); // login, password, net user
pub type Account = (usize, usize, &'static str, bool); // searchable

pub struct Logins {
    pub excluded: Words,
    pub accounts: Words,
    pub builtin: Words,
    pub objects: Words,
    pub service: Words,
    pub blocked: Words,
    pub prose: Words,
}

fn login_form(s: &str) -> bool {
    re!(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9_])?$").is_match(s)
}

impl Logins {
    fn accepts(&self, value: &str, english: bool) -> bool {
        if !login_form(value)
            || !value.bytes().any(|b| b.is_ascii_alphabetic())
            || re!(r"[a-z][A-Z]").is_match(value)
            || re!(r"^[A-Z0-9]+(?:_[A-Z0-9]+)+$").is_match(value)
            || english
                && value.as_bytes()[0].is_ascii_uppercase()
                && value.bytes().all(|b| b.is_ascii_alphabetic())
        {
            return false;
        }
        let lower = value.to_ascii_lowercase();
        if self.excluded.contains(&lower)
            || self.accounts.contains(&lower)
            || self.builtin.contains(&lower)
        {
            return false;
        }
        !lower.contains('.')
            || !(self.objects.contains(lower.split('.').next().unwrap())
                || self.excluded.contains(lower.rsplit('.').next().unwrap()))
    }
}

fn account(start: usize, login: &str) -> Account {
    let searchable = login.len() >= 5 || login.bytes().any(|c| !c.is_ascii_alphabetic());
    (start, start + login.len(), "ACCOUNT", searchable)
}

fn value_at(input: &Input<'_>, position: usize) -> Option<Raw> {
    let s = input.after(position)?;
    let cap =
        re!(r#"^(?:"([^"\r\n]{1,64})"|'([^'\r\n]{1,64})'|([^\s\x1c-\x1f"'<>,;&|(){}\[\]]{1,64}))"#)
            .captures(s)?;
    let v = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3))?;
    let bare = cap.get(3).is_some();
    if bare && s[v.end()..].starts_with(['(', '[', '{', '"', '\'']) {
        return None;
    }
    let value = if bare {
        v.as_str().trim_end_matches(TRAILING)
    } else {
        v.as_str()
    };
    let start = position + v.start();
    Some((start, start + value.chars().count(), bare))
}

fn keyed(input: &Input<'_>, rules: &Logins, ((a, b), quote, equals, end): Key) -> Option<Account> {
    let before = input.before(a)?;
    let lead = before.trim_end_matches(|c| word(c) || c == '.' || c == '-');
    let mut prefix = &before[lead.len()..];
    let mut lead = lead;
    if lead.ends_with('\\') && prefix.starts_with(['n', 't', 'r']) {
        prefix = &prefix[1..];
        lead = &before[..lead.len() + 1];
    }
    let key = &input.before(b)?[lead.len()..];
    if re!(concat!(r"(?i)^(?:last|first|max|min|num|count|total|failed|allow[\p{L}\p{N}_]*|require[\p{L}\p{N}_]*",
        r"|enable[\p{L}\p{N}_]*|disable[\p{L}\p{N}_]*|is|has|can)[_.-]?(?:user(?:[ _.-]?(?:name|id))?|uid|login)$")).is_match(key) {
        return None;
    }
    let kw = input.slice((a, b))?;
    let camel = prefix.chars().next_back().is_some_and(char::is_lowercase)
        && kw.starts_with(char::is_uppercase);
    if !prefix.is_empty()
        && !prefix.ends_with(['_', '.', '-'])
        && !camel
        && (prefix.chars().count() > 4
            || !prefix.chars().all(letter)
            || kw.eq_ignore_ascii_case("uid"))
    {
        return None;
    }
    if equals
        && matches!(
            lead.chars()
                .rev()
                .take(64)
                .find(|c| !" \t\r\n\"'".contains(*c)),
            Some('(' | ',')
        )
    {
        return None;
    }
    let (a, b, bare) = value_at(input, end)?;
    let login = input.slice((a, b))?;
    if bare && (quote || re!(r"(?i)^[\p{L}\p{N}_]+_(?:ids?|names?|obj|var|input)$").is_match(login))
    {
        return None;
    }
    if prefix.is_empty()
        && key.is_ascii()
        && !re!(r#"^[ \t]*(?:[,;"'}\])&]|\r?\n|\\[nr]|$)"#).is_match(input.after(b)?)
    {
        return None;
    }
    (login.to_lowercase() != key.to_lowercase() && rules.accepts(login, key.is_ascii()))
        .then(|| account(a, login))
}

pub struct Candidates {
    pub keys: Vec<Key>,
    pub words: Vec<usize>,
    pub events: Vec<Event>,
    pub sshd: Vec<Range>,
    pub pairs: Vec<(Range, Range)>,
    pub commands: Vec<Command>,
}

fn candidates(input: &Input<'_>, commands: Vec<Command>) -> Candidates {
    let text = input.text;
    // Match the suffix of a login assignment. keyed() checks the prefix
    // (DB_USER, dbUser, ...) without retrying from every character.
    let key = re!(
        r#"(?i)(user(?:[ _.-]?(?:name|[iİı]d))?|u[iİı]d|log[iİı]n|логин)(["']?)[ \t]*([:=])[ \t]*"#
    );
    let keys = key
        .captures_iter(text)
        .map(|caps| {
            (
                input.range(caps.get(1).unwrap()),
                !caps[2].is_empty(),
                &caps[3] == "=",
                input.position(caps.get(0).unwrap().end()),
            )
        })
        .collect();
    let mut words = vec![];
    let login = re!(r"(?i)логин(?:а|у|ом|е|ы)?(?:[ \t]*[—–][ \t]*|[ \t]+(?:-[ \t]+)?)");
    for m in login.find_iter(text) {
        if !text[..m.start()].ends_with(word) {
            words.push(input.position(m.end()));
        }
    }

    // Windows event labels are paired within the context window in detect().
    // A multiword value like NT AUTHORITY is not a login.
    let mut events = vec![];
    let label = re!(r"Account (Name|Domain):|(Имя|Домен) уч[её]тной записи:");
    let field = re!(r"^[ \t]*([^\s\x1c-\x1f]+)[ \t]*(?:\r?\n|\z)");
    for caps in label.captures_iter(text) {
        let m = caps.get(0).unwrap();
        if caps.get(1).is_some() && text[..m.start()].ends_with(word) {
            continue;
        }
        let name = m.as_str().starts_with("Account Name:") || m.as_str().starts_with("Имя ");
        let value = field.captures(&text[m.end()..]).map(|c| {
            let value = c.get(1).unwrap();
            (
                input.position(m.end() + value.start()),
                input.position(m.end() + value.end()),
            )
        });
        events.push((input.position(m.start()), name, value));
    }
    let mut sshd = vec![];
    input.scan(re!(concat!(
        r"(?:(?:Failed|Accepted) [\p{L}\p{N}_/-]+ for (?:invalid user )?|Invalid user )([^\s\x1c-\x1f(]+) from ",
        r"|session (?:opened|closed) for user ([^\s\x1c-\x1f(]+)"
    )), |caps| {
        let m = caps.get(0)?;
        if text[..m.start()].ends_with(word) {
            return None;
        }
        sshd.push(input.range(caps.get(1).or_else(|| caps.get(2))?));
        Some(m.end())
    });

    let mut pairs = vec![];
    let prefix = re!(concat!(
        r"(?i)доступ(?:ами|ам|ах|а|у|ом|е|ы|ов)?|уч[её]тк(?:а|и|у|ой|е)?",
        r"|кред(?:ы|ов|ами|ах|ам)?|creds"
    ));
    let pair = re!(concat!(
        r"^(?:[ \t]*[:—–=][ \t]*|[ \t]+)([A-Za-z0-9][\p{L}\p{N}_.-]*)",
        r"(?:[ \t]*/[ \t]*|:)([^\s\x1c-\x1f/\\:]+)(?:[\s\x1c-\x1f]|\z)"
    ));
    input.scan(prefix, |caps| {
        let m = caps.get(0)?;
        if text[..m.start()].ends_with(word) || text[m.end()..].starts_with(word) {
            return None;
        }
        let mut pos = m.end();
        // Try the closest pair first. Do not split words already skipped.
        for _ in 0..=3 {
            let tail = &text[pos..];
            if let Some(fields) = pair.captures(tail) {
                let login = fields.get(1)?;
                let password = fields.get(2)?;
                if login.as_str().chars().count() <= 64 && password.as_str().chars().count() <= 128
                {
                    let range = |m: regex::Match<'_>| {
                        (
                            input.position(pos + m.start()),
                            input.position(pos + m.end()),
                        )
                    };
                    pairs.push((range(login), range(password)));
                    return Some(pos + password.end());
                }
            }
            pos += re!(r"^[ \t]+[^\s\x1c-\x1f:/]+").find(tail)?.end();
        }
        None
    });
    Candidates {
        keys,
        words,
        events,
        sshd,
        pairs,
        commands,
    }
}

pub fn detect(text: &str, c: &Candidates, rules: &Logins) -> Option<Vec<Account>> {
    let input = Input::new(text);
    classify(&input, c, rules)
}

fn classify(input: &Input<'_>, c: &Candidates, rules: &Logins) -> Option<Vec<Account>> {
    let mut out = vec![];
    for &key @ (kw, _, _, end) in &c.keys {
        input.slice(kw)?;
        input.slice((kw.1, end))?;
        if let Some(item) = keyed(input, rules, key) {
            out.push(item);
        }
    }
    for &pos in &c.words {
        input.byte(pos)?;
        if let Some((a, b, _)) = value_at(input, pos) {
            let login = input.slice((a, b))?;
            if rules.accepts(login, true) {
                out.push(account(a, login));
            }
        }
    }

    let mut labels = [vec![], vec![]];
    for &(start, name, _) in &c.events {
        input.byte(start)?;
        labels[usize::from(name)].push(start);
    }
    for &(start, name, value) in &c.events {
        let Some(range) = value else {
            continue;
        };
        let partners = &labels[usize::from(!name)];
        let i = partners.partition_point(|&p| p < start.saturating_sub(400));
        if partners.get(i).is_none_or(|&p| p > start + 400) {
            continue;
        }
        let found = input.slice(range)?;
        if found == "-"
            || found.ends_with('$')
            || re!(r"(?i)^(?:dwm|umfd)-\d+$").is_match(found)
            || rules.builtin.contains(&found.to_lowercase())
        {
            continue;
        }
        if name && rules.accepts(found, false) {
            out.push(account(range.0, found));
        } else if !name && !found.contains('.') && login_form(found) {
            out.push((range.0, range.1, "DOMAIN", true));
        }
    }
    for &range in &c.sshd {
        let login = input.slice(range)?;
        if rules.accepts(login, false) {
            out.push(account(range.0, login));
        }
    }
    for &(range, pw) in &c.pairs {
        let login = input.slice(range)?;
        let value = input.slice(pw)?.trim_end_matches(['.', ',', ';', ':', '…']);
        if password_like(value) && value.chars().any(letter) {
            if rules.accepts(login, false) {
                out.push(account(range.0, login));
            }
            out.push((pw.0, pw.0 + value.chars().count(), "SECRET", true));
        }
    }
    for &(range, (a, b, bare), net) in &c.commands {
        let login = input.slice(range)?;
        let password = input.slice((a, b))?;
        let valid = if net {
            net_password(password, bare, &rules.blocked, &rules.prose)
        } else {
            secrets::usable(password, bare, 2, &rules.blocked).is_some()
        };
        if valid && !rules.service.contains(&login.to_lowercase()) && rules.accepts(login, false) {
            out.push(account(range.0, login));
        }
    }
    Some(out)
}

pub fn scan(text: &str, rules: &Logins) -> Option<Vec<Account>> {
    let input = Input::new(text);
    let mut commands = super::commands::pairs(&input, false);
    commands.extend(super::commands::pairs(&input, true));
    classify(&input, &candidates(&input, commands), rules)
}

#[cfg(feature = "python")]
pub(super) fn register(m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    use pyo3::prelude::*;
    type Lists = (Words, Words, Words, Words, Words, Words, Words);

    #[pyfunction]
    fn detect_credentials(py: Python<'_>, text: &str, lists: Lists) -> PyResult<Vec<Account>> {
        let (excluded, accounts, builtin, objects, service, blocked, prose) = lists;
        let rules = Logins {
            excluded,
            accounts,
            builtin,
            objects,
            service,
            blocked,
            prose,
        };
        py.detach(|| scan(text, &rules)).ok_or_else(super::invalid)
    }
    m.add_function(wrap_pyfunction!(detect_credentials, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_sources_keep_codepoint_offsets() {
        let text = "🌿 DB_USER=op01\nAccount Name: ivanov\nAccount Domain: CORP\nInvalid user foo22 from host\nДоступ к БД: petrov/abc123";
        let input = Input::new(text);
        let c = candidates(&input, vec![]);
        assert_eq!(input.slice(c.keys[0].0), Some("USER"));
        assert_eq!(input.slice(c.events[1].2.unwrap()), Some("CORP"));
        assert_eq!(input.slice(c.sshd[0]), Some("foo22"));
        assert_eq!(input.slice(c.pairs[0].1), Some("abc123"));
    }
}

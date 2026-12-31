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

pub fn detect(text: &str, c: &Candidates, rules: &Logins) -> Option<Vec<Account>> {
    let input = Input::new(text);
    let mut out = vec![];
    for &key @ (kw, _, _, end) in &c.keys {
        input.slice(kw)?;
        input.slice((kw.1, end))?;
        if let Some(item) = keyed(&input, rules, key) {
            out.push(item);
        }
    }
    for &pos in &c.words {
        input.byte(pos)?;
        if let Some((a, b, _)) = value_at(&input, pos) {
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

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    use super::capture::{Obj, first, group, matches, secret, span};
    type Lists = (Words, Words, Words, Words, Words, Words, Words);

    #[derive(FromPyObject)]
    struct Patterns<'py> {
        key: Obj<'py>,
        word: Obj<'py>,
        event: Obj<'py>,
        value: Obj<'py>,
        sshd: Obj<'py>,
        pair: Obj<'py>,
        curl: Obj<'py>,
        net: Obj<'py>,
    }

    #[pyfunction]
    fn detect_credentials<'py>(
        source: &Obj<'py>,
        patterns: Patterns<'py>,
        lists: Lists,
    ) -> PyResult<Vec<Account>> {
        let mut keys = vec![];
        for hit in matches(&patterns.key, source)? {
            let hit = hit?;
            keys.push((
                group(&hit, "word")?,
                hit.get_item("quote")?.is_truthy()?,
                hit.get_item("sep")?.eq("=")?,
                span(&hit)?.1,
            ));
        }
        let mut words = vec![];
        for hit in matches(&patterns.word, source)? {
            words.push(span(&hit?)?.1);
        }
        let mut events = vec![];
        for hit in matches(&patterns.event, source)? {
            let hit = hit?;
            let (start, end) = span(&hit)?;
            let is_name = hit.get_item("en")?.eq("Name")? || hit.get_item("ru")?.eq("Имя")?;
            let value = patterns.value.call_method1("match", (source, end))?;
            events.push((
                start,
                is_name,
                if value.is_none() {
                    None
                } else {
                    Some(group(&value, "value")?)
                },
            ));
        }
        let mut sshd = vec![];
        for hit in matches(&patterns.sshd, source)? {
            sshd.push(first(&hit?, &["login", "session"])?);
        }
        let mut pairs = vec![];
        for hit in matches(&patterns.pair, source)? {
            let hit = hit?;
            pairs.push((group(&hit, "login")?, group(&hit, "password")?));
        }
        let mut commands = vec![];
        for (regex, names, net) in [
            (&patterns.curl, &["dlogin", "slogin", "blogin"][..], false),
            (&patterns.net, &["qlogin", "login"][..], true),
        ] {
            let groups = regex.getattr("groupindex")?;
            for hit in matches(regex, source)? {
                let hit = hit?;
                commands.push((first(&hit, names)?, secret(&hit, &groups)?, net));
            }
        }
        if keys.is_empty()
            && words.is_empty()
            && events.is_empty()
            && sshd.is_empty()
            && pairs.is_empty()
            && commands.is_empty()
        {
            return Ok(vec![]);
        }
        let (excluded, accounts, builtin, objects, service, blocked, prose) = lists;
        let captures = Candidates {
            keys,
            words,
            events,
            sshd,
            pairs,
            commands,
        };
        let rules = Logins {
            excluded,
            accounts,
            builtin,
            objects,
            service,
            blocked,
            prose,
        };
        let text = source.extract::<&str>()?;
        source
            .py()
            .detach(|| detect(text, &captures, &rules))
            .ok_or_else(super::invalid)
    }
    m.add_function(wrap_pyfunction!(detect_credentials, m)?)?;
    Ok(())
}

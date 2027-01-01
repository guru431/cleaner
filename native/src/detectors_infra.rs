//! Infrastructure candidates. Public suffix data comes from Cleaner's
//! offline PSL snapshot. The vendor / tenant decision stays in the core.
use super::{Input, Words};
use crate::{
    entities::{self, dotted, is_maskable, private_bits},
    identifiers,
    numbers::{Detected, Range},
    text::word,
};
use std::net::{IpAddr, Ipv6Addr};

// Full match start (including an optional 'IP:' field), address range.
pub type V4 = (usize, Range);
pub type Login = (Range, Range);

#[path = "detectors_accounts.rs"]
mod account_fields;
#[path = "detectors_domains.rs"]
mod domains;
#[path = "detectors_named.rs"]
mod named;

pub struct Candidates {
    pub networks: Vec<Detected>,
    pub hosts: Vec<Host>,
    pub logins: Vec<Login>,
    pub profiles: Vec<Range>,
    pub sites: Vec<(Range, String)>,
    pub identifiers: Vec<Detected>,
}

pub fn candidates(text: &str) -> Option<Candidates> {
    use super::{hosts, network};
    let input = Input::new(text);
    let v4 = network::ipv4(text);
    let v6 = network::ipv6(text);
    let macs = network::macs(text);
    let networks = if v4.is_empty() && v6.is_empty() && macs.is_empty() {
        vec![]
    } else {
        addresses(text, &v4, &v6, &macs)?
    };
    let mut hosts = named::named(&input);
    hosts.extend(hosts::host_candidates(text));
    domains::collect(&input, &mut hosts);
    let logins = account_fields::logins(&input);
    let profiles = account_fields::profiles(&input);
    let sites = hosts::personal_sites(text);
    let mut identifiers = vec![];
    if text.contains("S-1-5-21-") {
        let part = |c| word(c) || c == '-';
        for hit in re!(r"S-1-5-21-\d+-\d+-\d+(?:-\d+)?").find_iter(text) {
            if !text[..hit.start()].ends_with(part) && !text[hit.end()..].starts_with(part) {
                let (a, b) = input.range(hit);
                identifiers.push((a, b, "SID", true));
            }
        }
    }
    identifiers.extend(
        account_fields::distinguished(&input)
            .into_iter()
            .map(|(a, b)| (a, b, "DN", false)),
    );
    Some(Candidates {
        networks,
        hosts,
        logins,
        profiles,
        sites,
        identifiers,
    })
}

pub fn addresses(text: &str, four: &[V4], six: &[Range], macs: &[Range]) -> Option<Vec<Detected>> {
    let input = Input::new(text);
    let mut out = vec![];
    for &(before, (a, b)) in four {
        let written = input.slice((a, b))?;
        let Some((ip @ IpAddr::V4(addr), prefix)) = entities::parse(written) else {
            continue;
        };
        let lead = input.slice((before.saturating_sub(16), before))?;
        if !is_maskable(ip) || re!(concat!(r"(?i)(?:^|[^\p{L}\p{Nl}\p{No}])(?:version|верси[яию]|ver\.?|build|сборка|release|v)",
            r"[\s\x1c-\x1f]*[:=]?[\s\x1c-\x1f]*$")).is_match(lead) {continue;}
        let mut end = b;
        if let Some(prefix) = prefix {
            end = a + written.split('/').next()?.chars().count();
            if (0..24).contains(&prefix)
                && let Some(bits) = private_bits(ip)
                && addr.to_bits() & (u32::MAX >> prefix) == 0
            {
                if prefix <= i64::from(bits) {
                    continue;
                }
                end = b;
            }
        }
        out.push((a, end, "IP", true));
    }
    for &(a, b) in six {
        let candidate = input.slice((a, b))?;
        let addr = if candidate.ends_with(':') && !candidate.ends_with("::") {
            &candidate[..candidate.len() - 1]
        } else {
            candidate
        };
        let Ok(ip) = addr.parse::<Ipv6Addr>() else {
            continue;
        };
        if let Some(v4) = ip.to_ipv4_mapped()
            && (addr.contains('.') || !is_maskable(v4.into()))
        {
            continue;
        }
        if is_maskable(ip.into()) {
            out.push((a, b - (candidate.len() - addr.len()), "IP", true));
        }
    }
    for &(a, b) in macs {
        let key = identifiers::canonical("MAC", input.slice((a, b))?);
        if !matches!(key.as_str(), "ffffffffffff" | "000000000000") {
            out.push((a, b, "MAC", true));
        }
    }
    Some(out)
}

pub fn accounts(
    text: &str,
    domain_logins: &[Login],
    profiles: &[Range],
    mut known: Words,
    builtin: &Words,
    placeholders: &Words,
) -> Option<Vec<Detected>> {
    known.extend(
        known
            .iter()
            .filter_map(|s| s.split_once('.').map(|(head, _)| head.to_owned()))
            .collect::<Vec<_>>(),
    );
    let mut out = vec![];
    let input = Input::new(text);
    for &(dom, login) in domain_logins {
        let domain = input.slice(dom)?;
        let lower = domain.to_lowercase();
        if builtin.contains(&lower)
            || matches!(lower.as_str(), "hklm" | "hkcu" | "hkcr" | "hku" | "hkcc")
            || (domain.bytes().any(|b| b.is_ascii_lowercase()) && !known.contains(&lower))
        {
            continue;
        }
        let user = input.slice(login)?.trim_end_matches(['.', '-']);
        let n = user.chars().count();
        if n < 2 || (user.starts_with(['n','t','r']) && user.chars().nth(1)?.is_uppercase())
            || re!(concat!(r"(?i)\.(?:txt|log|docx?|xlsx?|pptx?|pdf|exe|dll|ps1|psm1|bat|cmd|ini|cfg|conf|xml|json|ya?ml|csv|zip|7z|rar",
                r"|bak|tmp|sys|dat|msi|png|jpe?g|gif|lnk|reg|evtx?|py|sh|sql|db|mdb|pst|ost|html?)$")).is_match(user) {continue;}
        out.push((dom.0, dom.1, "DOMAIN", false));
        if !builtin.contains(&user.to_lowercase()) {
            out.push((login.0, login.0 + n, "ACCOUNT", false));
        }
    }
    for &range in profiles {
        let login = input
            .slice(range)?
            .trim_end_matches(&['.', ',', ';', ':', '!', '?', ')', '\'', '’'][..]);
        let lower = login.to_lowercase();
        if !login.is_empty()
            && !builtin.contains(&lower)
            && !placeholders.contains(&lower)
            && !login.contains(['%', '$'])
        {
            out.push((range.0, range.0 + login.chars().count(), "ACCOUNT", false));
        }
    }
    Some(out)
}

#[cfg_attr(feature = "python", pyo3::pyclass(frozen))]
pub struct DomainRules {
    known: Words,
    generic: Words,
    ambiguous: Words,
    longest: usize,
    suffixes: Vec<Vec<String>>,
    exceptions: Words,
}

fn matches_suffix(pattern: &[String], labels: &[&str]) -> bool {
    pattern.len() <= labels.len()
        && pattern
            .iter()
            .rev()
            .zip(labels.iter().rev())
            .all(|(p, l)| p == "*" || p == l)
}

impl DomainRules {
    pub fn from_lists(known: Words, generic: Words, ambiguous: Words, tenants: Words) -> Self {
        let longest = known
            .iter()
            .map(|n| n.chars().count())
            .max()
            .unwrap_or_default();
        let mut suffixes = vec![];
        let mut exceptions = Words::new();
        for entry in tenants {
            if let Some(name) = entry.strip_prefix('!') {
                exceptions.insert(name.to_owned());
            } else {
                suffixes.push(entry.split('.').map(str::to_owned).collect());
            }
        }
        Self {
            known,
            generic,
            ambiguous,
            longest,
            suffixes,
            exceptions,
        }
    }

    fn tenant(&self, tail: &str, domain: &str, left: &str, suffix: &str) -> usize {
        let labels: Vec<_> = tail.split('.').collect();
        let excluded = |short: &str, long: &str| {
            self.exceptions.contains(short) || self.exceptions.contains(long)
        };
        let mut found = 0;
        if !left.is_empty()
            && suffix.chars().count() > domain.chars().count()
            && !excluded(suffix, &format!("{left}.{suffix}"))
        {
            found = suffix.matches('.').count() + 1;
        }
        for entry in &self.suffixes {
            let size = entry.len();
            if size > found
                && size < labels.len()
                && matches_suffix(entry, &labels)
                && !excluded(
                    &labels[labels.len() - size..].join("."),
                    &labels[labels.len() - size - 1..].join("."),
                )
            {
                found = size;
            }
        }
        if found == 0 {
            return 0;
        }
        let bare = &labels[labels.len().saturating_sub(found + 1)..];
        if self.generic.contains(bare[0]) || (re!(concat!(r"^(?:us|eu|ap|sa|ca|me|af|il|mx|cn)(?:-gov|-iso[a-z]?)?",
            r"-(?:east|west|north|south|central|northeast|northwest|southeast|southwest)-\d{1,2}$")).is_match(bare[0])
            && ["amazonaws.com","amazon.com","amazonaws.com.cn"].iter().any(|s| tail.ends_with(&format!(".{s}")))) {
            return 0;
        }
        if self.suffixes.iter().any(|entry| {
            entry.len() == bare.len() && entry[0] != "*" && matches_suffix(entry, bare)
        }) {
            return 0;
        }
        found
    }

    pub fn lookup<E>(
        &self,
        value: &str,
        longest_never: usize,
        never: impl Fn(&str) -> Result<bool, E>,
        private: impl Fn(&str) -> Result<(String, String), E>,
        only_subdomains: bool,
    ) -> Result<(bool, usize), E> {
        let name = dotted(&value.to_lowercase());
        let name = name.trim_matches('.');
        if !name.contains('.') {
            return Ok((
                self.known.contains(name) || self.generic.contains(name) || never(name)?,
                0,
            ));
        }
        let limit = self.longest.max(longest_never);
        let mut size = 0;
        let mut tenant = 0;
        for (start, label) in name
            .rmatch_indices('.')
            .map(|(i, _)| i + 1)
            .chain([0])
            .zip(name.rsplit('.'))
        {
            if only_subdomains && start == 0 {
                break;
            }
            size += label.chars().count();
            if size > limit {
                break;
            }
            let suffix = &name[start..];
            if never(suffix)? {
                return Ok((true, 0));
            }
            if tenant == 0 && self.known.contains(suffix) {
                let tail = name
                    .rmatch_indices('.')
                    .nth(7)
                    .map_or(name, |(i, _)| &name[i + 1..]);
                let (left, psl) = private(tail)?;
                tenant = self.tenant(tail, suffix, &left, &psl);
                if only_subdomains || tenant == 0 {
                    return Ok((tenant == 0, tenant));
                }
            }
            size += 1;
        }
        Ok((false, tenant))
    }

    fn plausible(&self, value: &str, after: &str, known_suffix: bool) -> bool {
        if entities::code_like(value, &self.ambiguous)
            || after.starts_with('(')
            || (after.starts_with('[')
                && value.matches('.').count() == 1
                && value.to_lowercase().ends_with(".loc"))
        {
            return false;
        }
        known_suffix
            || re!(r"^[ \t]+\(([0-9a-fA-F:.]{2,45})\)")
                .captures(after)
                .is_some_and(|c| c[1].parse::<IpAddr>().is_ok())
    }
}

fn under(name: &str, issued: &Words) -> bool {
    if issued.is_empty() {
        return false;
    }
    let lower = name.to_lowercase();
    let mut last = lower.rmatch_indices('.');
    last.next()
        .is_some_and(|(i, _)| issued.contains(&lower[i + 1..]))
        || last
            .next()
            .is_some_and(|(i, _)| issued.contains(&lower[i + 1..]))
}

fn contains_issued(name: &str, domains: &Words, names: &Words) -> bool {
    if domains.is_empty() && names.is_empty() {
        return false;
    }
    let lower = name.to_lowercase();
    let mut previous = None;
    for part in lower.split('.') {
        if names.contains(part)
            || domains.contains(part)
            || previous.is_some_and(|p| domains.contains(&format!("{p}.{part}")))
        {
            return true;
        }
        previous = Some(part);
    }
    false
}

fn dotfile(value: &str, before: &str) -> bool {
    if !before.ends_with('.') {
        return false;
    }
    let first = value.split('.').next().unwrap();
    (re!(r"(?i)^(?:[\p{L}\p{N}_]*env|[\p{L}\p{N}_]{3,}rc|[\p{L}\p{N}_]*config|[\p{L}\p{N}_]*profile|aliases|tmux)$").is_match(first)
        && (value.matches('.').count()==1 || value.to_lowercase().ends_with(".local")))
        || re!(r"(?:<[A-Z]+(?:_[A-Z]+)*_\d+>|\[\[[A-Z]+(?:_[A-Z]+)*_\d+\]\])\\{0,2}\.$").is_match(before)
}

pub type Host = (usize, usize, String);
pub type Name = (usize, usize, bool); // force HOST, otherwise ask the PSL for the registrable domain

impl DomainRules {
    pub fn hosts<E>(
        &self,
        text: &str,
        captures: &[Host],
        issued: (&Words, &Words),
        known: impl Fn(&str) -> Result<bool, E>,
        suffix: impl Fn(&str) -> Result<bool, E>,
        invalid: impl Fn() -> E,
    ) -> Result<Vec<Name>, E> {
        let input = Input::new(text);
        let (domains, names) = issued;
        let mut out = vec![];
        for &(a, b, ref kind) in captures {
            let raw = input.slice((a, b)).ok_or_else(&invalid)?;
            if kind == "named" {
                let host = raw
                    .split(|c| !(word(c) || c == '.' || c == '-'))
                    .next()
                    .unwrap()
                    .trim_end_matches('.');
                if !host.is_empty()
                    && host.parse::<IpAddr>().is_err()
                    && (!known(host)? || under(host, domains))
                {
                    out.push((a, a + host.chars().count(), false));
                }
                continue;
            }
            if kind == "machine" {
                if !raw.bytes().all(|b| b.is_ascii_digit()) {
                    out.push((a, b, true));
                }
                continue;
            }
            let value = dotted(raw);
            let plausible = |tail: &str| -> Result<bool, E> {
                if known(tail)? {
                    return Ok(false);
                }
                let tld = suffix(tail)?;
                Ok(
                    self.plausible(tail, input.after(b).ok_or_else(&invalid)?, tld)
                        || (tld && contains_issued(&value, domains, names)),
                )
            };
            match kind.as_str() {
                "plain" | "escaped" => {
                    if kind == "escaped" && value == raw {
                        continue;
                    }
                    if dotfile(
                        &value,
                        input
                            .slice((a.saturating_sub(40), a))
                            .ok_or_else(&invalid)?,
                    ) {
                        continue;
                    }
                    if under(&value, domains) || plausible(&value)? {
                        out.push((a, b, false));
                    }
                }
                "labelled" if value.contains('.') && value.chars().count() <= 253 => {
                    let is_label = |s: &str| {
                        re!(r"(?i)^(?:<[A-Zİı]+(?:_[A-Zİı]+)*_\d+>|\[\[[A-Zİı]+(?:_[A-Zİı]+)*_\d+\]\])$").is_match(s)
                    };
                    let mut runs = vec![];
                    let mut begin = None;
                    let mut end = 0;
                    for p in re!(r"[^.\\]+").find_iter(raw) {
                        if is_label(p.as_str()) {
                            if let Some(start) = begin.take() {
                                runs.push((start, end));
                            }
                        } else {
                            begin.get_or_insert(p.start());
                            end = p.end();
                        }
                    }
                    if let Some(start) = begin {
                        runs.push((start, end));
                    }
                    let tail = begin.map_or_else(String::new, |i| dotted(&raw[i..end]));
                    if !under(&value, domains) && !(tail.contains('.') && plausible(&tail)?) {
                        continue;
                    }
                    for (left, right) in runs {
                        let run = dotted(&raw[left..right]);
                        if under(&run, domains) || !known(&run)? {
                            let byte = input.byte(a).ok_or_else(&invalid)?;
                            out.push((
                                input.position(byte + left),
                                input.position(byte + right),
                                true,
                            ));
                        }
                    }
                }
                "labelled" => {}
                _ => return Err(invalid()),
            }
        }
        Ok(out)
    }
}

#[cfg(feature = "python")]
#[path = "detectors_infra_scan.rs"]
mod scan;

#[cfg(feature = "python")]
mod bindings {
    use super::*;
    use crate::detectors::invalid;
    use pyo3::prelude::*;

    #[pymethods]
    impl DomainRules {
        #[new]
        fn new(known: Words, generic: Words, ambiguous: Words, tenants: Words) -> Self {
            Self::from_lists(known, generic, ambiguous, tenants)
        }

        fn tenant_suffix(&self, value: &str, private: &Bound<'_, PyAny>) -> PyResult<usize> {
            self.lookup(
                value,
                0,
                |_| Ok(false),
                |tail| private.call1((tail,))?.extract(),
                true,
            )
            .map(|p| p.1)
        }

        fn well_known(
            &self,
            value: &str,
            never: &Bound<'_, PyAny>,
            longest: usize,
            private: &Bound<'_, PyAny>,
        ) -> PyResult<bool> {
            self.lookup(
                value,
                longest,
                |s| never.contains(s),
                |tail| private.call1((tail,))?.extract(),
                false,
            )
            .map(|p| p.0)
        }

        pub(super) fn detect_hosts(
            &self,
            text: &str,
            captures: Vec<Host>,
            issued: (Words, Words),
            excluded: (Bound<'_, PyAny>, usize),
            private: &Bound<'_, PyAny>,
            suffix: &Bound<'_, PyAny>,
        ) -> PyResult<Vec<Name>> {
            self.hosts(
                text,
                &captures,
                (&issued.0, &issued.1),
                |value| self.well_known(value, &excluded.0, excluded.1, private),
                |tail| suffix.call1((tail,))?.extract(),
                invalid,
            )
        }
    }

    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(scan::detect_infra, m)?)?;
        m.add_class::<DomainRules>()?;
        Ok(())
    }
}

#[cfg(feature = "python")]
pub use bindings::register;

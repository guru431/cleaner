//! Restore a response or a tool argument without crossing protected boundaries.
//! The caller supplies the same compiled markup grammar as the streaming parser.
//! Look-ahead and guarded branches do not publish partial counters or text.
use super::{Lookup, Obj};
use crate::{
    entities::{
        dotted,
        implicit::{self, Check},
        links::BareLinks,
        post::{Counts, LinkHosts, Output, RestoreExtras},
        private_bits,
        readers::LinkReaders,
    },
    python::Surrogates,
    restore::{self, Piece},
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use std::{collections::HashSet, net::Ipv4Addr};

#[path = "restore_links.rs"]
mod links;
#[path = "restore_markup.rs"]
mod markup;
#[path = "restore_session.rs"]
mod session;

type Set = HashSet<String>;

#[derive(FromPyObject)]
struct Grammar<'py> {
    link: Obj<'py>,
    hosts: Obj<'py>,
    mailto: Obj<'py>,
    nested: Obj<'py>,
    arguments: Obj<'py>,
    address: Obj<'py>,
    start: Obj<'py>,
    readers: Bound<'py, LinkReaders>,
    bare: Bound<'py, BareLinks>,
    suffix: Obj<'py>,
    limit: Obj<'py>,
}

struct Engine<'py> {
    grammar: Grammar<'py>,
    restorer: Obj<'py>,
    lookup: Lookup<'py>,
    table: Bound<'py, Surrogates>,
    extras: Option<Bound<'py, RestoreExtras>>,
    key: Obj<'py>,
    policy: String,
    square: bool,
    foreign: Set,
    max_bytes: Option<usize>,
    base: bool,
    allow_arguments: bool,
}

fn address_kind(kind: &str) -> bool {
    matches!(kind, "host" | "ip" | "ip6")
}

fn unbracket(host: &str) -> &str {
    if host.starts_with('[') && host.ends_with(']') && !host.starts_with("[[") {
        &host[1..host.len() - 1]
    } else {
        host
    }
}

fn merge(counts: &mut Counts, delta: Counts) {
    for (name, count) in delta {
        *counts.entry(name).or_default() += count;
    }
}

impl<'py> Engine<'py> {
    fn new(restorer: &Obj<'py>, fixed_rank: i64, grammar: Grammar<'py>) -> PyResult<Self> {
        let state = restorer.getattr("state")?;
        let lookup = Lookup::new(restorer, fixed_rank)?;
        let policy = lookup
            .policies
            .call_method1("get", ("IP", "mask"))?
            .extract()?;
        Ok(Self {
            grammar,
            restorer: restorer.clone(),
            lookup,
            table: restorer.getattr("exact")?.getattr("native")?.cast_into()?,
            extras: restorer.getattr("_native_extras")?.extract()?,
            key: state.getattr("net_key")?,
            policy,
            square: state.getattr("label_style")?.eq("square")?,
            foreign: state.getattr("foreign_labels")?.extract()?,
            max_bytes: restorer.getattr("max_bytes")?.extract()?,
            base: restorer.getattr("base")?.is_truthy()?,
            allow_arguments: restorer.getattr("allow_code_arguments")?.is_truthy()?,
        })
    }

    fn exceeded(&self) -> PyErr {
        match self.grammar.limit.call1(("response_expansion_limit",)) {
            Ok(error) => PyErr::from_value(error),
            Err(err) => err,
        }
    }

    fn join(&self, pieces: Vec<Piece>) -> PyResult<String> {
        let mut out = String::new();
        for (text, _, _) in pieces {
            if self
                .max_bytes
                .is_some_and(|budget| out.len().saturating_add(text.len()) > budget)
            {
                return Err(self.exceeded());
            }
            out.push_str(&text);
        }
        Ok(out)
    }

    fn substitute(&self, pieces: Vec<Piece>, tolerant: bool, guard: bool) -> PyResult<Output> {
        let restored = self
            .table
            .get()
            .0
            .restore(
                pieces,
                tolerant,
                self.square,
                &self.foreign,
                |key, exact| self.lookup.resolve(key, exact, guard),
                self.max_bytes,
            )?
            .ok_or_else(|| self.exceeded())?;
        let mut counts = restored
            .counters
            .into_iter()
            .map(|(name, count)| (name, count as i64))
            .collect();
        let mut pieces = restored.pieces;
        if let Some(extras) = &self.extras {
            let (changed, delta) = extras.get().restore(
                pieces,
                self.key.extract::<&[u8]>()?,
                &self.policy,
                |key| {
                    let value = self.lookup.resolve(key, true, false)?;
                    Ok::<_, PyErr>((value.original, value.kept))
                },
            )?;
            merge(&mut counts, delta);
            pieces = changed;
        }
        Ok((pieces, counts))
    }

    fn inner(&self, text: &str, exact: bool) -> PyResult<String> {
        self.join(self.substitute(vec![plain(text)], !exact, false)?.0)
    }

    fn own(&self, host: &str) -> PyResult<bool> {
        Ok(self
            .restorer
            .getattr("_link_hosts")?
            .cast::<LinkHosts>()?
            .get()
            .own(host))
    }

    fn original(&self, host: &str) -> PyResult<bool> {
        self.restorer.getattr("_original_hosts")?.contains(host)
    }

    fn run(
        &mut self,
        text: &str,
        links: bool,
        tolerant: bool,
        guard: Option<&Obj<'py>>,
    ) -> PyResult<Output> {
        let mut pieces = vec![plain(text)];
        let mut counts = Counts::default();
        if let Some(guard) = guard
            && !tolerant
        {
            self.lookup.guarded = self.restorer.getattr("guarded")?;
            pieces = self.guarded(pieces, guard, links, &mut counts)?;
        }
        if links {
            pieces = self.protect(pieces, &mut counts)?;
        }
        let (mut pieces, restored) = self.substitute(pieces, tolerant, false)?;
        merge(&mut counts, restored);
        if links {
            let (changed, delta) = implicit::protect(
                pieces,
                self.grammar.bare.get(),
                self.grammar.readers.get(),
                |query| match query {
                    Check::Suffix(value) => self.grammar.suffix.call1((value,))?.is_truthy(),
                    Check::Original(host) => self.original(host),
                    Check::Own(host) => self.own(host),
                },
            )?
            .ok_or_else(|| PyValueError::new_err("invalid link spans"))?;
            pieces = changed;
            merge(&mut counts, delta);
        }
        Ok((pieces, counts))
    }
}

fn plain(text: &str) -> Piece {
    (text.to_owned(), None, text.to_owned())
}

// Trusted entities come solely from user and operator text. Never infer trust
// from having issued a replacement for a tool result earlier in the chat.
#[pyclass(frozen, module = "_cleaner_core")]
#[derive(Default)]
struct Trusted {
    owners: Set,
    hosts: Set,
    networks: HashSet<u32>,
}

fn private_network(address: &str) -> Option<u32> {
    let ip = address.parse::<Ipv4Addr>().ok()?;
    private_bits(ip.into()).map(|_| ip.to_bits() >> 8)
}

impl Lookup<'_> {
    fn owners(&self, key: &str) -> PyResult<Set> {
        let surrogate = self.table.as_any().get_item(key)?;
        let mut owners = Set::from([surrogate.getattr("entity_id")?.extract()?]);
        for (part, _) in self.parts(key, &surrogate)? {
            if let Some(name) = part {
                owners.insert(
                    self.table
                        .as_any()
                        .get_item(name)?
                        .getattr("entity_id")?
                        .extract()?,
                );
            }
        }
        Ok(owners)
    }

    fn hosts(&self, trusted: Option<&Set>) -> PyResult<(Set, HashSet<u32>)> {
        let mut hosts = Set::new();
        let mut networks = HashSet::new();
        for (key, surrogate) in self.table.iter() {
            let name = key.extract::<&str>()?;
            let kind = surrogate.getattr("kind")?.extract::<String>()?;
            if !address_kind(&kind) {
                continue;
            }
            if let Some(owners) = trusted
                && (!owners.contains(surrogate.getattr("entity_id")?.extract::<&str>()?)
                    || !self.owners(name)?.is_subset(owners))
            {
                continue;
            }
            let original = self.original(
                &surrogate,
                &self.entity(&surrogate)?,
                self.parts(name, &surrogate)?,
            )?;
            hosts.insert(original.to_lowercase());
            if trusted.is_some()
                && kind == "ip"
                && let Some(prefix) = private_network(name.split('/').next().unwrap())
            {
                networks.insert(prefix);
            }
        }
        Ok((hosts, networks))
    }
}

impl<'py> Engine<'py> {
    fn trusted(&self, guard: &Obj<'py>) -> PyResult<Bound<'py, Trusted>> {
        let cached = guard.getattr("sets")?;
        let state = self.restorer.getattr("state")?;
        if !cached.is_none() && cached.get_item(0)?.is(&state) {
            return Ok(cached.get_item(1)?.cast_into()?);
        }
        let mut owners = Set::new();
        for (_, _, key) in self
            .table
            .get()
            .0
            .find(guard.getattr("trusted")?.extract::<&str>()?, false)
        {
            owners.extend(self.lookup.owners(&key)?);
        }
        let (hosts, networks) = self.lookup.hosts(Some(&owners))?;
        let trusted = Bound::new(
            guard.py(),
            Trusted {
                owners,
                hosts,
                networks,
            },
        )?;
        guard.setattr("sets", (state, &trusted))?;
        Ok(trusted)
    }

    fn known(&self, host: &str, guard: &Obj<'py>) -> PyResult<bool> {
        let written = unbracket(host);
        let bare = written.to_lowercase();
        let hits = self.table.get().0.find(written, false);
        if hits.is_empty() && guard.call_method1("known", (&bare,))?.is_truthy()? {
            return Ok(true);
        }
        let trusted = self.trusted(guard)?;
        let trusted = trusted.get();
        if let [(0, end, key)] = hits.as_slice()
            && *end == written.chars().count()
        {
            let kind = self.lookup.table.as_any().get_item(key)?.getattr("kind")?;
            return Ok((address_kind(kind.extract::<&str>()?) || self.own(host)?)
                && self.lookup.owners(key)?.is_subset(&trusted.owners));
        }
        if trusted.hosts.contains(&bare) {
            return Ok(true);
        }
        if !hits.is_empty() && self.own(host)? {
            for (_, _, key) in hits {
                if !self.lookup.owners(&key)?.is_subset(&trusted.owners) {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Ok(private_network(&dotted(&bare)).is_some_and(|n| trusted.networks.contains(&n)))
    }
}

#[pyfunction]
fn restore_answer<'py>(
    restorer: &Obj<'py>,
    text: &str,
    links: bool,
    tolerant: bool,
    guard: Option<&Obj<'py>>,
    fixed_rank: i64,
    grammar: Grammar<'py>,
) -> PyResult<Vec<Piece>> {
    let (pieces, counts) =
        Engine::new(restorer, fixed_rank, grammar)?.run(text, links, tolerant, guard)?;
    session::accumulate(restorer, counts)?;
    Ok(pieces)
}

#[pyfunction]
fn known_host<'py>(
    restorer: &Obj<'py>,
    host: &str,
    guard: &Obj<'py>,
    fixed_rank: i64,
    grammar: Grammar<'py>,
) -> PyResult<bool> {
    Engine::new(restorer, fixed_rank, grammar)?.known(host, guard)
}

#[pyfunction]
fn original_hosts(restorer: &Obj<'_>, fixed_rank: i64) -> PyResult<Set> {
    Ok(Lookup::new(restorer, fixed_rank)?.hosts(None)?.0)
}

#[pyfunction]
fn link_hosts(state: &Obj<'_>, domains: Set, generic: Set, max_name: usize) -> PyResult<LinkHosts> {
    let mut hosts = Set::new();
    let mut marked = vec![];
    let mut issued = Set::new();
    let entities = state.getattr("entities")?;
    for (key, s) in state.getattr("surrogates")?.cast::<PyDict>()?.iter() {
        let text = key.extract::<String>()?;
        let kind = s.getattr("kind")?;
        let kind = kind.extract::<&str>()?;
        if address_kind(kind)
            && s.getattr("original")?
                .extract::<Option<&str>>()?
                .unwrap_or("")
                .chars()
                .count()
                <= max_name
        {
            hosts.insert(text);
        } else if kind == "label" {
            let domain = domains.contains(&text);
            if domain
                || matches!(
                    entities
                        .get_item(s.getattr("entity_id")?)?
                        .getattr("type")?
                        .extract::<&str>()?,
                    "HOST" | "DOMAIN" | "IP"
                )
            {
                marked.push((text, domain));
            }
        }
    }
    for (slot, value) in state.getattr("issued")?.cast::<PyDict>()?.iter() {
        if slot.extract::<&str>()?.ends_with("|dns") {
            issued.insert(value.extract::<&str>()?.to_lowercase());
        }
    }
    Ok(LinkHosts::build(hosts, marked, issued, generic))
}

#[pyfunction]
fn restore_hit(
    restorer: &Obj<'_>,
    hit: &Obj<'_>,
    fixed_rank: i64,
) -> PyResult<(String, &'static str)> {
    let key = hit.getattr("key")?;
    let value = Lookup::new(restorer, fixed_rank)?.resolve(key.extract::<&str>()?, true, true)?;
    let source = hit.getattr("string")?;
    let text = source.extract::<&str>()?;
    let (a, b) = hit.call_method0("span")?.extract::<(usize, usize)>()?;
    let mut chars = text.chars();
    let i = chars.nth(a).map_or(text.len(), |c| {
        text.len() - chars.as_str().len() - c.len_utf8()
    });
    let j = text[i..]
        .char_indices()
        .nth(b.saturating_sub(a))
        .map_or(text.len(), |(n, _)| i + n);
    let result = restore::render(&value, &text[i..j], &text[..i], &text[j..], true);
    if result.1 == "held" {
        restorer.setattr("held", restorer.getattr("held")?.extract::<i64>()? + 1)?;
    } else {
        let key = if result.1 == "kept_by_policy" {
            "kept"
        } else {
            result.1
        };
        session::accumulate(restorer, Counts::from([(key, 1)]))?;
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    session::register(m)?;
    markup::register(m)?;
    m.add_function(wrap_pyfunction!(restore_answer, m)?)?;
    m.add_function(wrap_pyfunction!(known_host, m)?)?;
    m.add_function(wrap_pyfunction!(original_hosts, m)?)?;
    m.add_function(wrap_pyfunction!(link_hosts, m)?)?;
    m.add_function(wrap_pyfunction!(restore_hit, m)?)?;
    Ok(())
}

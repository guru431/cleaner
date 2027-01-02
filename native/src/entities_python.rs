//! Python adapters for the chat-owned state, preserving IP version even
//! for IPv6 values whose numeric representation fits in a u32.
use super::{
    edits::bindings as edits,
    links::{self, BareLinks},
    marks,
    people::{self, Mention, Parts, Person},
    post::{self, LinkHosts, RestoreExtras},
    readers::LinkReaders,
    resolver::snapshot,
};
use crate::restore::Piece;
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[path = "entities_labels.rs"]
pub(super) mod labels;

fn invalid() -> PyErr {
    PyValueError::new_err("invalid IP address")
}

#[pyfunction]
fn parse_ip(token: &str) -> PyResult<(bool, u128, Option<i64>)> {
    let (ip, prefix) = super::parse(token).ok_or_else(invalid)?;
    let number = match ip {
        IpAddr::V4(ip) => u128::from(ip.to_bits()),
        IpAddr::V6(ip) => ip.to_bits(),
    };
    Ok((ip.is_ipv6(), number, prefix))
}

#[pyfunction]
fn ip_info(v6: bool, bits: u128) -> PyResult<(bool, Option<u8>, bool)> {
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::from(bits))
    } else {
        IpAddr::V4(Ipv4Addr::from(u32::try_from(bits).map_err(|_| invalid())?))
    };
    Ok((
        super::is_maskable(ip),
        super::private_bits(ip),
        super::shares_range(ip),
    ))
}

#[pyfunction]
fn fake_ip(
    token: &str,
    key: &[u8],
    counters: &Bound<'_, PyDict>,
    subnets: &Bound<'_, PyDict>,
) -> PyResult<Option<String>> {
    let (ip, prefix) = super::parse(token).ok_or_else(invalid)?;
    if super::private_bits(ip).is_some() {
        return Ok(super::fake_ip(ip, prefix, key, 0, 0));
    }
    let counter = if ip.is_ipv4() {
        "ip_public"
    } else {
        "ip6_host"
    };
    let current = counters
        .get_item(counter)?
        .map(|v| v.extract::<u64>())
        .transpose()?
        .unwrap_or_default();
    let Some(host) = current.checked_add(1) else {
        return Ok(None);
    };
    let subnet = super::subnet_key(ip);
    let mut number = subnets.len() as u64 + 1;
    if let Some(s) = &subnet
        && let Some(n) = subnets.get_item(s)?
    {
        number = n.extract()?;
    }
    let Some(fake) = super::fake_ip(ip, prefix, key, host, number) else {
        return Ok(None);
    };
    counters.set_item(counter, host)?;
    if let Some(s) = subnet {
        subnets.set_item(s, number)?;
    }
    Ok(Some(fake))
}

#[pyfunction]
fn ip_addresses(py: Python<'_>, values: Vec<String>, mapped_dotted: bool) -> HashSet<String> {
    py.detach(|| super::addresses(values.iter().map(String::as_str), mapped_dotted))
}

#[pyfunction]
fn code_like(name: &str, ambiguous: HashSet<String>) -> bool {
    super::code_like(name, &ambiguous)
}

#[pyfunction]
fn valid_aliases(kind: &str, forms: Vec<String>) -> bool {
    super::valid_aliases(kind, &forms)
}

#[pyfunction]
fn reserve_names(py: Python<'_>, values: Vec<String>, prefixes: bool) -> HashSet<String> {
    py.detach(|| super::reserved_names(&values, prefixes))
}

#[pyfunction]
fn name_tokens(text: &str) -> Vec<&str> {
    people::tokens(text)
}

#[pyfunction]
fn person_compatible(
    parts: Parts,
    words: Vec<String>,
    mention: Mention,
    earlier: Vec<Mention>,
) -> bool {
    Person { parts, words }.compatible(&mention, &earlier)
}

#[pyfunction]
fn person_add(parts: Parts, words: Vec<String>, mention: Mention) -> (Parts, Vec<String>) {
    let mut person = Person { parts, words };
    person.add(&mention);
    (person.parts, person.words)
}

#[pyfunction]
fn person_rank(mention: Mention) -> usize {
    people::rank(&mention)
}

#[pymethods]
impl BareLinks {
    #[new]
    fn new(letter: &str, tld: &str) -> PyResult<Self> {
        Self::compile(letter, tld).map_err(|_| PyValueError::new_err("invalid bare URL pattern"))
    }

    fn candidates(&self, py: Python<'_>, text: &str) -> Vec<links::Candidate> {
        py.detach(|| self.hosts(text))
    }

    fn addresses(&self, py: Python<'_>, text: &str) -> Vec<links::Email> {
        py.detach(|| self.emails(text))
    }
}

#[pymethods]
impl RestoreExtras {
    #[new]
    fn new(ips: Vec<String>, macs: Vec<String>, opened: HashSet<String>) -> PyResult<Self> {
        Self::from_rows(&ips, macs, opened).ok_or_else(invalid)
    }

    fn apply(
        &self,
        pieces: Vec<Piece>,
        key: &[u8],
        policy: &str,
        restorer: &Bound<'_, PyAny>,
        fixed_rank: i64,
    ) -> PyResult<post::Output> {
        let lookup = crate::restore_lookup::Lookup::new(restorer, fixed_rank)?;
        self.restore(pieces, key, policy, |fake| {
            let value = lookup.resolve(fake, true, false)?;
            Ok::<_, PyErr>((value.original, value.kept))
        })
    }
}

#[pymethods]
impl LinkHosts {
    #[new]
    fn new(
        hosts: HashSet<String>,
        labels: Vec<(String, bool)>,
        domains: HashSet<String>,
        generic: HashSet<String>,
    ) -> Self {
        Self::build(hosts, labels, domains, generic)
    }

    fn is_ours(&self, host: &str) -> bool {
        self.own(host)
    }
}

#[pymethods]
impl LinkReaders {
    #[new]
    fn new(names: HashMap<String, String>, controls: Vec<String>) -> Self {
        Self::from_tables(names, controls)
    }

    fn md(&self, py: Python<'_>, text: &str, map: bool) -> (String, Vec<usize>) {
        py.detach(|| self.markdown(text, map))
    }

    fn variants(&self, py: Python<'_>, text: &str, markdown: bool) -> Vec<String> {
        py.detach(|| self.readings(text, markdown))
    }
}

#[pyfunction]
fn foreign_links(
    py: Python<'_>,
    pieces: Vec<Piece>,
    links: Vec<(usize, usize)>,
) -> PyResult<post::Output> {
    py.detach(|| post::protect_links(pieces, links))
        .ok_or_else(|| PyValueError::new_err("invalid link spans"))
}

#[pyfunction]
pub(crate) fn host_parts(
    table: &Bound<'_, PyDict>,
    key: &str,
    original: Option<&str>,
) -> PyResult<Vec<(Option<String>, String)>> {
    post::host_parts(key, original)
        .into_iter()
        .map(|(fake, value)| {
            let part = if table.contains(&fake)? {
                Some(fake)
            } else {
                let lower = fake.to_lowercase();
                table.contains(&lower)?.then_some(lower)
            };
            Ok((part, value))
        })
        .collect()
}

#[pyfunction]
fn retained_marks(
    py: Python<'_>,
    before: &str,
    after: &str,
    spans: Vec<(usize, usize)>,
) -> Vec<(usize, usize, usize)> {
    py.detach(|| marks::retained(before, after, &spans))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    super::morphology::register(m)?;
    labels::register(m)?;
    m.add_class::<snapshot::Resolver>()?;
    m.add_class::<snapshot::ResolvedSpan>()?;
    m.add_class::<BareLinks>()?;
    m.add_class::<RestoreExtras>()?;
    m.add_class::<LinkHosts>()?;
    m.add_class::<LinkReaders>()?;
    macro_rules! register_functions {
        ($($function:path),* $(,)?) => { $(m.add_function(wrap_pyfunction!($function, m)?)?;)* };
    }
    register_functions!(
        edits::put_chat_rule,
        edits::set_restore_value,
        edits::open_values,
        edits::original,
        edits::unmasked,
        edits::split_occurrences,
        edits::retype_entity,
        edits::merge_entities,
        edits::revert_entities,
        retained_marks,
        foreign_links,
        host_parts,
        post::trusted_host,
        parse_ip,
        ip_info,
        fake_ip,
        ip_addresses,
        code_like,
        valid_aliases,
        reserve_names,
        name_tokens,
        person_compatible,
        person_add,
        person_rank,
        snapshot::name_parts,
        snapshot::name_rules,
        super::dotted,
        super::separator,
        super::unpadded,
        super::ip_text,
        super::split_name,
        super::mac_style,
        super::fake_mac,
        super::fake_sid_prefix,
        super::org_key,
        super::entity_key,
        super::bare_label,
    );
    Ok(())
}

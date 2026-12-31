//! Resolve one entire pass against a chat snapshot. Original state is untouched
//! until all spans have succeeded. Return only modified entities and issued
//! slots in insertion order, so agent snapshots retain their copy-on-write rules.
use super::{
    self as entity, SID,
    people::{Mention, NameIndex, Parts, Person},
};
use crate::{
    identifiers,
    text::{decimal, normalize},
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::LazyLock,
};
use unicode_general_category::{GeneralCategory, get_general_category};

type Map = HashMap<String, String>;
type Counters = HashMap<String, u64>;
type Set = HashSet<String>;
type Surrogate = (String, Option<String>, String);
type Row = (
    String,
    String,
    u64,
    String,
    String,
    String,
    Vec<String>,
    Parts,
    Vec<String>,
    usize,
);
type Input = (
    String,
    String,
    Option<String>,
    Vec<String>,
    bool,
    Vec<String>,
    bool,
    bool,
    Option<String>,
);
type Snapshot = (
    Vec<Row>,
    Map,
    Map,
    HashMap<String, Surrogate>,
    Counters,
    Counters,
    Set,
    Set,
);
type Options = (
    bool,
    bool,
    bool,
    usize,
    usize,
    HashMap<(String, String), String>,
    Map,
    Set,
    Set,
    HashMap<String, u8>,
    Set,
);
type Changes = (
    Vec<(String, String)>,
    Vec<Row>,
    Vec<(String, String)>,
    Vec<(String, Surrogate)>,
    Counters,
    Counters,
);
type Hit = (usize, String);

#[path = "entities_snapshot.rs"]
pub(super) mod snapshot;

// Exact-spelling chats can consult the source tables while keeping the
// current pass's writes private. A lookup never outlives this call.
struct Written<'py> {
    index: Bound<'py, PyDict>,
    entities: Bound<'py, PyDict>,
    issued: Bound<'py, PyDict>,
    surrogates: Bound<'py, PyDict>,
}

struct Record {
    id: String,
    kind: String,
    number: u64,
    key: String,
    restore: String,
    origin: String,
    forms: Vec<String>,
    person: Person,
    rank: usize,
    changed: bool,
}

impl Record {
    fn from_row((id, kind, number, key, restore, origin, forms, parts, words, rank): Row) -> Self {
        Self {
            id,
            kind,
            number,
            key,
            restore,
            origin,
            forms,
            person: Person { parts, words },
            rank,
            changed: false,
        }
    }

    fn row(self) -> Row {
        (
            self.id,
            self.kind,
            self.number,
            self.key,
            self.restore,
            self.origin,
            self.forms,
            self.person.parts,
            self.person.words,
            self.rank,
        )
    }

    fn slot(&self, name: &str) -> String {
        format!("{}|{name}", self.id)
    }
}

fn invalid() -> PyErr {
    PyValueError::new_err("invalid entity state")
}

struct Resolver<'a, 'py> {
    text: &'a str,
    key: &'a [u8],
    // Python owns the morphological model and the public suffix list.
    resources: &'a Bound<'py, PyAny>,
    original: Option<Written<'py>>,
    rows: Vec<Record>,
    ids: HashMap<String, usize>,
    index: HashMap<String, HashMap<String, usize>>,
    merged: Map,
    issued: Map,
    new_slots: Vec<(String, String)>,
    surrogates: HashMap<String, Surrogate>,
    changed: Vec<String>,
    counters: Counters,
    net6: Counters,
    reserved: Set,
    foreign: Set,
    written: bool,
    square: bool,
    mapped_dotted: bool,
    name_words: usize,
    max_name: usize,
    aliases: HashMap<(String, String), String>,
    manual: Map,
    generic: Set,
    open: Set,
    strict: HashMap<String, u8>,
    labels: Set,
    host_names: Option<Set>,
    macs: Option<Set>,
    sids: Option<Set>,
    real_ips: Set,
    text_ips: Option<Set>,
    open_ips: Option<Set>,
    searched: Option<Set>,
    spellings: Option<HashMap<String, Vec<usize>>>,
    names: Option<NameIndex>,
    runs: HashMap<usize, bool>,
}

fn resolve_entities<'py>(
    text: &str,
    key: &[u8],
    resources: &Bound<'py, PyAny>,
    snapshot: Snapshot,
    options: Options,
    spans: Vec<Input>,
    original: Option<Written<'py>>,
) -> PyResult<Changes> {
    let (entities, merged, issued, surrogates, counters, net6, reserved, foreign) = snapshot;
    let (
        written,
        square,
        mapped_dotted,
        name_words,
        max_name,
        aliases,
        manual,
        generic,
        open,
        strict,
        labels,
    ) = options;
    let mut r = Resolver {
        text,
        key,
        resources,
        original,
        rows: entities.into_iter().map(Record::from_row).collect(),
        ids: HashMap::new(),
        index: HashMap::new(),
        merged,
        issued,
        new_slots: Vec::new(),
        surrogates,
        changed: vec![],
        counters,
        net6,
        reserved,
        foreign,
        written,
        square,
        mapped_dotted,
        name_words,
        max_name,
        aliases,
        manual,
        generic,
        open,
        strict,
        labels,
        host_names: None,
        macs: None,
        sids: None,
        real_ips: Set::new(),
        text_ips: None,
        open_ips: None,
        searched: None,
        spellings: None,
        names: None,
        runs: HashMap::new(),
    };
    for (i, e) in r.rows.iter().enumerate() {
        r.ids.insert(e.id.clone(), i);
        r.index
            .entry(e.kind.clone())
            .or_default()
            .insert(e.key.clone(), i);
    }
    // Older chats can still have keys containing formatting controls or
    // percent escapes. Current keys always take precedence.
    if !r.written {
        for (i, e) in r.rows.iter().enumerate() {
            for form in &e.forms {
                if e.kind == "EMAIL" && form.contains('%')
                    || form.chars().any(|c| {
                        c == '\u{301}'
                            || !c.is_ascii() && get_general_category(c) == GeneralCategory::Format
                    })
                {
                    let k = Resolver::canonical(&e.kind, form);
                    r.index.get_mut(&e.kind).unwrap().entry(k).or_insert(i);
                }
            }
        }
    }
    for (kind, raw, ..) in &spans {
        if kind == "IP"
            && let Some(addr) = entity::ip_text(raw, true, mapped_dotted)
        {
            r.real_ips.insert(addr);
        }
    }
    let mut output = Vec::with_capacity(spans.len());
    for span in spans {
        let (i, fake) = r.resolve(span)?;
        output.push((r.rows[i].id.clone(), fake));
    }
    let rows = r
        .rows
        .into_iter()
        .filter(|e| e.changed)
        .map(Record::row)
        .collect();
    let changes = r
        .changed
        .into_iter()
        .map(|k| {
            let s = r.surrogates[&k].clone();
            (k, s)
        })
        .collect();
    Ok((output, rows, r.new_slots, changes, r.counters, r.net6))
}

impl Resolver<'_, '_> {
    fn canonical(kind: &str, value: &str) -> String {
        if kind == "ORG" {
            return entity::org_key(value);
        }
        identifiers::canonical(kind, value)
    }

    fn resolve(
        &mut self,
        (kind, raw, value, sources, searchable, forms, follows, precedes, target): Input,
    ) -> PyResult<Hit> {
        let value = value.as_deref().unwrap_or(&raw);
        if matches!(kind.as_str(), "PERSON" | "ORG")
            && let Some(id) = target.filter(|id| !id.is_empty())
        {
            let i = *self.ids.get(&id).ok_or_else(invalid)?;
            if self.rows[i].kind == kind {
                return self.label(self.known(&kind, &self.rows[i].key).unwrap_or(i));
            }
        }
        let source = |s: &str| sources.iter().any(|v| v == s);
        let origin = if source("manual") {
            "manual"
        } else if source("dict") {
            "dictionary"
        } else {
            "detector"
        };
        if !self.written && kind == "ORG" && origin == "detector" && source("ner") {
            static INITIALS: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"\A[А-ЯЁ][а-яё-]+\s+[А-ЯЁ]\.?(?:\s*[А-ЯЁ]\.?)?\z").unwrap()
            });
            if INITIALS.is_match(value) {
                let mention = self.parse_name(&format!("{}.", value.trim_end_matches('.')))?;
                let mut fitting = self.fitting(&mention, true)?;
                if fitting.len() > 1 {
                    let surname = value.split_whitespace().next().unwrap().to_lowercase();
                    fitting.retain(|&i| {
                        self.rows[i]
                            .forms
                            .iter()
                            .any(|s| s.to_lowercase().split_whitespace().any(|w| w == surname))
                    });
                }
                if let [i] = fitting.as_slice() {
                    self.remember(*i, value, searchable, &forms);
                    return self.label(*i);
                }
            }
        }
        let special = match kind.as_str() {
            "IP" => self.ip(value, origin)?,
            "MAC" => self.mac(value, origin)?,
            "SID" => self.sid(value, origin)?,
            "HOST" | "DOMAIN" => self.name(value, &kind, origin, follows, precedes)?,
            _ => None,
        };
        match special {
            Some(hit) => Ok(hit),
            None => self.labelled(&kind, value, origin, searchable, &forms),
        }
    }

    fn lookup(&self, kind: &str, key: &str) -> Option<usize> {
        self.index.get(kind)?.get(key).copied()
    }

    fn occupied(&self, kind: &str, key: &str) -> PyResult<bool> {
        if self.lookup(kind, key).is_some() {
            return Ok(true);
        }
        match &self.original {
            None => Ok(false),
            Some(snapshot) => snapshot.index.contains((kind, key)),
        }
    }

    fn load_written(&mut self, kind: &str, key: &str) -> PyResult<Option<usize>> {
        let Some(snapshot) = &self.original else {
            return Ok(None);
        };
        let Some(entity) = snapshot.index.get_item((kind, key))? else {
            return Ok(None);
        };
        let row = snapshot::entity_row(&entity)?;
        let i = self.rows.len();
        self.ids.insert(row.0.clone(), i);
        self.index
            .entry(kind.into())
            .or_default()
            .insert(key.into(), i);
        self.rows.push(Record::from_row(row));
        Ok(Some(i))
    }

    fn known(&self, kind: &str, key: &str) -> Option<usize> {
        if let Some(id) = self
            .merged
            .get(&format!("{kind}:{key}"))
            .filter(|id| !id.is_empty())
        {
            self.ids.get(id).copied()
        } else {
            self.lookup(kind, key)
        }
    }

    fn next(&mut self, kind: &str) -> PyResult<u64> {
        let n = self.counters.entry(kind.to_owned()).or_default();
        *n = n.checked_add(1).ok_or_else(invalid)?;
        Ok(*n)
    }

    fn entity(
        &mut self,
        kind: &str,
        key: &str,
        value: &str,
        origin: &str,
        searchable: bool,
        forms: &[String],
    ) -> PyResult<usize> {
        let mut found = self.known(kind, key);
        if found.is_none() && self.original.is_some() {
            found = self.load_written(kind, key)?;
        }
        if found.is_none()
            && !self.written
            && kind == "PHONE"
            && key.starts_with('7')
            && key.chars().count() == 11
            && let Some(i) = self.known(kind, &key[1..])
            && identifiers::canonical(kind, &self.rows[i].restore) == key
        {
            found = Some(i);
        }
        let i = if let Some(i) = found {
            i
        } else {
            let id = entity::entity_id().ok_or_else(invalid)?;
            let i = self.rows.len();
            if self.ids.insert(id.clone(), i).is_some()
                || (if let Some(snapshot) = &self.original {
                    snapshot.entities.contains(&id)?
                } else {
                    false
                })
            {
                return Err(invalid());
            }
            let number = self.next(kind)?;
            self.index
                .entry(kind.to_owned())
                .or_default()
                .insert(key.to_owned(), i);
            self.rows.push(Record {
                id,
                kind: kind.into(),
                key: key.into(),
                restore: value.into(),
                origin: origin.into(),
                number,
                forms: vec![],
                person: Person::default(),
                rank: 0,
                changed: true,
            });
            i
        };
        // The gateway detaches every touched entity, even when the exact
        // spelling has already been issued. Other rows remain shared.
        self.rows[i].changed |= self.written;
        self.remember(i, value, searchable, forms);
        Ok(i)
    }

    fn add_form(&mut self, i: usize, value: &str) {
        let e = &mut self.rows[i];
        e.changed = true;
        e.forms.push(value.to_owned());
        if e.kind == "PERSON"
            && let Some(map) = self.spellings.as_mut()
        {
            map.entry(normalize(value)).or_default().push(i);
        }
    }

    fn remember(&mut self, i: usize, value: &str, searchable: bool, forms: &[String]) {
        if searchable && !self.rows[i].forms.iter().any(|v| v == value) {
            self.add_form(i, value);
        }
        if !forms.is_empty() {
            if self.searched.is_none() {
                self.searched = Some(
                    self.rows
                        .iter()
                        .flat_map(|e| e.forms.iter().cloned())
                        .collect(),
                );
            }
            for form in forms {
                if self.searched.as_mut().unwrap().insert(form.clone()) {
                    self.add_form(i, form);
                }
            }
        }
    }

    fn insert(&mut self, key: &str, i: usize, original: Option<&str>, kind: &str) {
        self.surrogates.insert(
            key.to_owned(),
            (
                self.rows[i].id.clone(),
                original.map(str::to_owned),
                kind.to_owned(),
            ),
        );
        self.changed.push(key.to_owned());
    }

    fn issue(&mut self, i: usize, slot: &str, fake: String) -> Hit {
        let k = self.rows[i].slot(slot);
        self.issued.insert(k.clone(), fake.clone());
        self.new_slots.push((k, fake.clone()));
        (i, fake)
    }

    fn issued_value(&self, key: &str) -> PyResult<Option<String>> {
        if let Some(value) = self.issued.get(key) {
            return Ok(Some(value.clone()));
        }
        match &self.original {
            Some(snapshot) => snapshot
                .issued
                .get_item(key)?
                .map(|s| s.extract())
                .transpose(),
            None => Ok(None),
        }
    }

    fn prior(&self, i: usize, slot: &str) -> PyResult<Option<String>> {
        self.issued_value(&self.rows[i].slot(slot))
    }

    fn taken(&self, key: &str) -> PyResult<bool> {
        if self.surrogates.contains_key(key) {
            return Ok(true);
        }
        match &self.original {
            Some(snapshot) => snapshot.surrogates.contains(key),
            None => Ok(false),
        }
    }

    fn advance(&mut self, i: usize) -> PyResult<()> {
        let kind = self.rows[i].kind.clone();
        let number = self.next(&kind)?;
        self.rows[i].number = number;
        self.rows[i].changed = true;
        Ok(())
    }

    fn label(&mut self, i: usize) -> PyResult<Hit> {
        if let Some(fake) = self.prior(i, "label")? {
            return Ok((i, fake));
        }
        loop {
            let e = &self.rows[i];
            let bare = format!("{}_{}", e.kind, e.number);
            let angle = format!("<{bare}>");
            let square = format!("[[{bare}]]");
            let taken = |s: &str| self.reserved.contains(s) || self.foreign.contains(s);
            if !self.labels.contains(&bare) && !taken(&angle) && !taken(&square) {
                let label = if self.square { square } else { angle };
                self.insert(&label, i, None, "label");
                return Ok(self.issue(i, "label", label));
            }
            self.advance(i)?;
        }
    }

    fn labelled(
        &mut self,
        kind: &str,
        value: &str,
        origin: &str,
        searchable: bool,
        forms: &[String],
    ) -> PyResult<Hit> {
        let i = if self.written {
            self.entity(kind, value, value, origin, searchable, forms)?
        } else {
            let canonical = Self::canonical(kind, value);
            let alias = if matches!(kind, "IP" | "HOST" | "DOMAIN" | "SID") {
                entity::entity_key(kind, value, false, self.mapped_dotted)
            } else {
                canonical.clone()
            };
            let key = self
                .aliases
                .get(&(kind.to_owned(), alias))
                .cloned()
                .unwrap_or(canonical);
            if kind == "PERSON" {
                self.person(&key, value, origin, searchable, forms)?
            } else {
                self.entity(kind, &key, value, origin, searchable, forms)?
            }
        };
        self.label(i)
    }

    fn parse_name(&self, value: &str) -> PyResult<Mention> {
        self.resources.call_method1("mention", (value,))?.extract()
    }

    fn ensure(&mut self, i: usize) -> PyResult<()> {
        let e = &self.rows[i];
        if e.person.parts.is_empty() && e.person.words.is_empty() {
            for f in 0..e.forms.len() {
                let mention = self.parse_name(&self.rows[i].forms[f])?;
                self.rows[i].person.add(&mention);
            }
            self.rows[i].changed = true;
        }
        Ok(())
    }

    fn run(&mut self, i: usize) -> bool {
        *self.runs.entry(i).or_insert_with(|| {
            let e = &self.rows[i];
            e.key.split_whitespace().count() > self.name_words
                && e.forms.iter().all(|f| normalize(f) != e.key)
        })
    }

    fn fitting(&mut self, mention: &Mention, org: bool) -> PyResult<Vec<usize>> {
        let index = self.names.get_or_insert_with(|| {
            let mut index = NameIndex::default();
            for (i, e) in self.rows.iter().enumerate() {
                if e.kind == "PERSON" {
                    index.insert(i, &e.person);
                }
            }
            index
        });
        let mut found = Vec::new();
        for i in index.candidates(mention) {
            if self.rows[i].forms.is_empty() || !org && self.run(i) {
                continue;
            }
            self.ensure(i)?;
            let e = &self.rows[i];
            let earlier = e
                .forms
                .iter()
                .filter(|s| s.contains('.'))
                .map(|s| self.parse_name(s))
                .collect::<PyResult<Vec<_>>>()?;
            if e.person.compatible(mention, &earlier) {
                found.push(i);
            }
        }
        Ok(found)
    }

    fn person(
        &mut self,
        key: &str,
        value: &str,
        origin: &str,
        searchable: bool,
        forms: &[String],
    ) -> PyResult<usize> {
        let run = !forms.is_empty() && value.split_whitespace().count() > self.name_words;
        let mention = if run { vec![] } else { self.parse_name(value)? };
        let mut found = self.known("PERSON", key);
        if found.is_none() {
            let spellings = self.spellings.get_or_insert_with(|| {
                let mut index = HashMap::<_, Vec<_>>::new();
                for (i, e) in self.rows.iter().enumerate() {
                    if e.kind == "PERSON" {
                        for f in &e.forms {
                            index.entry(normalize(f)).or_default().push(i);
                        }
                    }
                }
                index
            });
            if let Some(candidates) = spellings.get(&normalize(value)).cloned() {
                found = candidates.into_iter().find(|&i| !self.run(i));
            }
        }
        if found.is_none()
            && !mention.is_empty()
            && let [i] = self.fitting(&mention, false)?.as_slice()
        {
            found = Some(*i);
            self.index
                .entry("PERSON".into())
                .or_default()
                .insert(key.to_owned(), *i);
        }
        let i = if let Some(i) = found {
            self.remember(i, value, searchable, forms);
            i
        } else {
            self.entity("PERSON", key, value, origin, searchable, forms)?
        };
        if !run {
            self.ensure(i)?;
            let e = &mut self.rows[i];
            e.person.add(&mention);
            e.changed = true;
            let score = super::people::rank(&mention);
            if e.rank != 1_000_000 && score > e.rank {
                e.rank = score;
                e.restore = value.to_owned();
            }
        }
        if let Some(index) = self.names.as_mut() {
            index.insert(i, &self.rows[i].person);
        }
        Ok(i)
    }

    fn allocate_ip(&mut self, ip: IpAddr, prefix: Option<i64>) -> Option<String> {
        if entity::private_bits(ip).is_some() {
            return entity::fake_ip(ip, prefix, self.key, 0, 0);
        }
        let counter = if ip.is_ipv4() {
            "ip_public"
        } else {
            "ip6_host"
        };
        let host = self
            .counters
            .get(counter)
            .copied()
            .unwrap_or_default()
            .checked_add(1)?;
        let subnet = entity::subnet_key(ip);
        let number = subnet
            .as_ref()
            .and_then(|s| self.net6.get(s))
            .copied()
            .unwrap_or(self.net6.len() as u64 + 1);
        let fake = entity::fake_ip(ip, prefix, self.key, host, number)?;
        self.counters.insert(counter.to_owned(), host);
        if let Some(subnet) = subnet {
            self.net6.insert(subnet, number);
        }
        Some(fake)
    }

    fn ip(&mut self, value: &str, origin: &str) -> PyResult<Option<Hit>> {
        let Some(canonical) = entity::ip_text(value, true, self.mapped_dotted) else {
            return Ok(None);
        };
        if self.written && entity::dotted(value) != canonical {
            return Ok(None);
        }
        let (ip, _) = entity::parse(&canonical).ok_or_else(invalid)?;
        let written = if ip.is_ipv6() { value } else { &canonical };
        let key = self
            .aliases
            .get(&("IP".into(), canonical.clone()))
            .cloned()
            .unwrap_or_else(|| canonical.clone());
        let i = self.entity("IP", &key, written, origin, true, &[])?;
        if !self.rows[i].forms.contains(&canonical) {
            self.add_form(i, &canonical);
        }
        let fake = if let Some(fake) = self.prior(i, "ip")? {
            fake
        } else {
            let (source, prefix) = entity::parse(&key).ok_or_else(invalid)?;
            if self.text_ips.is_none() {
                // Reserve the same real spellings as the final leak check,
                // including padded IPv4 octets and escaped separators.
                let mut tokens = Vec::new();
                crate::address::addresses(self.text, true, true, true, |a| {
                    let end = if a.bare.contains(':') {
                        a.bare_end
                    } else {
                        a.end
                    };
                    tokens.push(&self.text[a.start..end]);
                });
                self.text_ips = Some(entity::addresses(tokens.into_iter(), self.mapped_dotted));
                self.open_ips = Some(super::addresses(
                    self.open.iter().map(String::as_str),
                    self.mapped_dotted,
                ));
            }
            // Only independent sequential pools can skip an occupied number.
            let fake = loop {
                let Some(candidate) = self.allocate_ip(source, prefix) else {
                    break None;
                };
                let bare = candidate.split('/').next().unwrap();
                let occupied = |set: &Set| set.contains(&candidate) || set.contains(bare);
                let in_text = occupied(self.text_ips.as_ref().unwrap());
                if in_text && entity::private_bits(source).is_none() {
                    continue;
                }
                if in_text
                    || self.real_ips.contains(&candidate)
                    || self.occupied("IP", &candidate)?
                    || occupied(self.open_ips.as_ref().unwrap())
                    || self.claimed(&candidate, ip)?
                {
                    break None;
                }
                let kind = if candidate.contains(':') { "ip6" } else { "ip" };
                self.insert(&candidate, i, Some(written), kind);
                if candidate != bare && !self.taken(bare)? {
                    self.insert(bare, i, written.split('/').next(), kind);
                }
                break Some(candidate);
            };
            let fake = match fake {
                Some(f) => f,
                None => self.label(i)?.1,
            };
            self.issue(i, "ip", fake).1
        };
        Ok(Some((i, fake.replace('.', entity::separator(value)))))
    }

    fn claimed(&self, candidate: &str, ip: IpAddr) -> PyResult<bool> {
        for key in std::iter::once(candidate).chain(candidate.split_once('/').map(|(bare, _)| bare))
        {
            let existing = match (self.surrogates.get(key), &self.original) {
                (Some(row), _) => Some(row.clone()),
                (_, Some(snapshot)) => snapshot
                    .surrogates
                    .get_item(key)?
                    .map(|s| s.extract())
                    .transpose()?,
                _ => None,
            };
            if let Some((id, old, _)) = existing {
                if key != candidate
                    && self.issued_value(&format!("{id}|ip"))?.as_deref() != Some(key)
                {
                    continue;
                }
                if old.as_deref().and_then(entity::parse).map(|(ip, _)| ip) != Some(ip) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn mac(&mut self, value: &str, origin: &str) -> PyResult<Option<Hit>> {
        let compact = identifiers::canonical("MAC", value);
        if compact.len() != 12 {
            return Ok(None);
        }
        let key = if self.written {
            format!("written:{value}")
        } else {
            self.aliases
                .get(&("MAC".into(), compact.clone()))
                .cloned()
                .unwrap_or(compact)
        };
        let i = self.entity("MAC", &key, value, origin, true, &[])?;
        let style = entity::mac_style(value);
        let slot = format!("mac{style}");
        if let Some(fake) = self.prior(i, &slot)? {
            return Ok(Some((i, fake)));
        }
        if self.macs.is_none() {
            let mut used = Set::new();
            entity::post::mac_matches(self.text, |_, _, raw| {
                used.insert(identifiers::canonical("MAC", raw));
            });
            used.extend(self.open.iter().map(|s| identifiers::canonical("MAC", s)));
            if self.written {
                for (fake, (_, _, kind)) in &self.surrogates {
                    if kind == "mac" {
                        used.insert(identifiers::canonical("MAC", fake));
                    }
                }
                for e in &self.rows {
                    if e.kind == "MAC" {
                        used.insert(identifiers::canonical("MAC", &e.restore));
                    }
                }
            }
            self.macs = Some(used);
        }
        loop {
            let fake = entity::fake_mac(self.rows[i].number, &style);
            let k = identifiers::canonical("MAC", &fake);
            if !self.macs.as_ref().unwrap().contains(&k) && self.lookup("MAC", &k).is_none() {
                self.insert(&fake, i, Some(value), "mac");
                if self.written {
                    self.macs.as_mut().unwrap().insert(k);
                }
                return Ok(Some(self.issue(i, &slot, fake)));
            }
            self.advance(i)?;
        }
    }

    fn sid(&mut self, value: &str, origin: &str) -> PyResult<Option<Hit>> {
        let Some(m) = SID.captures(value) else {
            return Ok(None);
        };
        let id = &m[1];
        let original = format!("S-1-5-21-{id}");
        let key = self
            .aliases
            .get(&("SID".into(), id.to_owned()))
            .cloned()
            .unwrap_or_else(|| id.to_owned());
        let i = self.entity("SID", &key, &original, origin, true, &[])?;
        let prefix = if let Some(prefix) = self.prior(i, "sid")? {
            prefix
        } else {
            self.sids.get_or_insert_with(|| {
                entity::reserved_sids(self.text, &self.open.iter().cloned().collect::<Vec<_>>())
            });
            loop {
                let fake = entity::fake_sid_prefix(self.rows[i].number);
                if !self.sids.as_ref().unwrap().contains(&fake)
                    && !self.taken(&fake)?
                    && !self.occupied("SID", &fake[9..])?
                {
                    self.insert(&fake, i, Some(&original), "sid");
                    break self.issue(i, "sid", fake).1;
                }
                self.advance(i)?;
            }
        };
        Ok(Some((
            i,
            if let Some(rid) = m.get(2) {
                format!("{prefix}-{}", rid.as_str())
            } else {
                prefix
            },
        )))
    }

    fn strictness(&self, kind: &str) -> u8 {
        self.strict.get(kind).copied().unwrap_or(0)
    }

    fn manual(&mut self, part: &str, own: &str) -> PyResult<Option<Hit>> {
        if let Some(kind) = self.manual.get(&normalize(part)).cloned()
            && self.strictness(&kind) >= self.strictness(own)
        {
            return self.labelled(&kind, part, "manual", true, &[]).map(Some);
        }
        Ok(None)
    }

    fn host_part(
        &mut self,
        part: &str,
        origin: &str,
        slot: &str,
        leading: bool,
        searchable: bool,
    ) -> PyResult<Hit> {
        let kind = if slot == "name" { "HOST" } else { "DOMAIN" };
        let key = if self.written {
            part.to_owned()
        } else {
            let k = entity::entity_key(kind, part, false, self.mapped_dotted);
            self.aliases
                .get(&(kind.to_owned(), k))
                .filter(|k| !k.is_empty())
                .cloned()
                .unwrap_or_else(|| part.to_lowercase())
        };
        let i = self.entity(kind, &key, part, origin, searchable, &[])?;
        let mut fake = if let Some(fake) = self.prior(i, slot)? {
            fake
        } else {
            self.host_names.get_or_insert_with(|| {
                let values = std::iter::once(self.text.to_lowercase())
                    .chain(self.open.iter().cloned())
                    .collect::<Vec<_>>();
                entity::reserved_names(&values, true)
            });
            let prefix = if kind == "DOMAIN" {
                "domain"
            } else if leading {
                "host"
            } else {
                "sub"
            };
            loop {
                let base = format!("{prefix}-{}", self.rows[i].number);
                if !self.host_names.as_ref().unwrap().contains(&base)
                    && !self.reserved.contains(&base)
                    && !self.occupied("HOST", &base)?
                    && !self.occupied("DOMAIN", &base)?
                {
                    let fake = match slot {
                        "dns" => format!("{base}.example"),
                        "netbios" => base.to_uppercase(),
                        _ => base,
                    };
                    self.insert(&fake, i, Some(part), "host");
                    break self.issue(i, slot, fake).1;
                }
                self.advance(i)?;
            }
        };
        let upper = part.chars().any(char::is_uppercase)
            && !part.chars().any(|c| {
                c.is_lowercase() || get_general_category(c) == GeneralCategory::TitlecaseLetter
            });
        if slot == "name" && upper {
            fake.make_ascii_uppercase();
        }
        if slot == "netbios" && !upper {
            fake.make_ascii_lowercase();
        }
        Ok((i, fake))
    }

    fn name(
        &mut self,
        raw: &str,
        kind: &str,
        origin: &str,
        follows: bool,
        precedes: bool,
    ) -> PyResult<Option<Hit>> {
        let value = entity::dotted(raw);
        if !entity::valid_name(&value) {
            return Ok(None);
        }
        let whole = !follows && !precedes;
        if whole && !value.contains('.') {
            if kind == "DOMAIN" {
                return self
                    .host_part(&value, origin, "netbios", true, true)
                    .map(Some);
            }
            if let Some(hit) = self.manual(&value, "HOST")? {
                return Ok(Some(hit));
            }
            return self.host_part(&value, origin, "name", true, true).map(Some);
        }
        let (left, registrable): (Vec<String>, String) = self
            .resources
            .call_method1("split_name", (&value, precedes))?
            .extract()?;
        let kept = if registrable.is_empty() {
            value.split('.').skip(left.len()).collect::<Vec<_>>()
        } else {
            vec![]
        };
        // The registrable domain consumes its counter before host labels.
        let domain = if registrable.is_empty() {
            None
        } else if let Some(hit) = self.manual(&registrable, "DOMAIN")? {
            Some((hit, true))
        } else {
            Some((
                self.host_part(&registrable, origin, "dns", true, true)?,
                false,
            ))
        };
        let mut owners = vec![];
        let mut fakes = vec![];
        let mut leading = !follows;
        for (position, part) in left.iter().enumerate() {
            let manual = self.manual(part, "HOST")?;
            let ((i, fake), retyped) = if let Some(hit) = manual {
                (hit, true)
            } else if self.generic.contains(&part.to_lowercase()) {
                fakes.push(part.clone());
                continue;
            } else {
                let tenant = whole && !kept.is_empty() && position + 1 == left.len();
                let searchable = leading && part.chars().any(|c| c == '-' || decimal(c))
                    || tenant && part.chars().count() >= 5;
                (
                    self.host_part(part, origin, "name", leading, searchable)?,
                    false,
                )
            };
            leading = false;
            owners.push((i, retyped));
            fakes.push(fake);
        }
        if let Some(((i, fake), retyped)) = domain {
            owners.push((i, retyped));
            fakes.push(fake);
        }
        // max_by_key takes the last maximum. Reverse to retain the first
        // part on a tie after ranking by policy and manual override.
        let Some((i, _)) = owners
            .into_iter()
            .rev()
            .max_by_key(|&(i, retyped)| (self.strictness(&self.rows[i].kind), retyped))
        else {
            return Ok(None);
        };
        fakes.extend(kept.into_iter().map(str::to_owned));
        let fake = fakes.join(".");
        if !left.is_empty()
            && whole
            && value.chars().count() <= self.max_name
            && !self.taken(&fake)?
        {
            self.insert(&fake, i, Some(&value), "host");
        }
        Ok(Some((i, fake.replace('.', entity::separator(raw)))))
    }
}

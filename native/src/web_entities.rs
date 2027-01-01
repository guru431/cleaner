//! Table of replacements. Keep Python enum values as template keys, even when
//! sorting and searching by their string representations.
use super::{Dict, Obj, casefold, pagination};
use indexmap::{IndexMap, IndexSet};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySlice, PyString},
};
use std::collections::{HashMap, HashSet};

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Occurrence {
    entity_id: String,
    start: usize,
    end: usize,
}

impl Occurrence {
    fn key(&self) -> String {
        format!("{}:{}", self.start, self.end)
    }
}

#[derive(FromPyObject)]
struct Item<'py> {
    id: String,
    seq: usize,
    kind: String,
    spans: Vec<Occurrence>,
    original: Bound<'py, PyString>,
}

struct Entity<'py> {
    id: String,
    kind: Obj<'py>,
    code: String,
    number: usize,
    restore: String,
    forms: Vec<String>,
    separated: bool,
    names: Vec<String>,
}

impl Entity<'_> {
    fn matches(&self, py: Python<'_>, needle: &str) -> PyResult<bool> {
        if needle.is_empty() {
            return Ok(true);
        }
        for value in std::iter::once(&self.restore)
            .chain(&self.forms)
            .chain(&self.names)
        {
            if casefold(py, value)?.contains(needle) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn fragment(text: &Bound<'_, PyString>, start: usize, end: usize) -> PyResult<String> {
    text.get_item(PySlice::new(text.py(), start as isize, end as isize, 1))?
        .extract()
}

type Occurrences = HashMap<String, Vec<(String, usize, String, String)>>;

// A short context per item, clipped at both neighbouring replacements.
fn contexts(items: &[Item<'_>], shown: &[&Entity<'_>]) -> PyResult<Occurrences> {
    let mut uses: Occurrences = shown.iter().map(|e| (e.id.clone(), vec![])).collect();
    for item in items.iter().filter(|item| item.kind == "input") {
        let mut seen = HashSet::new();
        for (i, span) in item.spans.iter().enumerate() {
            if let Some(matches) = uses.get_mut(&span.entity_id)
                && seen.insert(&span.entity_id)
            {
                let left = if i == 0 { 0 } else { item.spans[i - 1].end };
                let right = item.spans.get(i + 1).map(|s| s.start).unwrap_or(usize::MAX);
                let from = left.max(span.start.saturating_sub(30));
                let to = right
                    .min(span.end.saturating_add(30))
                    .min(span.start.saturating_add(120));
                matches.push((
                    item.id.clone(),
                    item.seq,
                    span.key(),
                    fragment(&item.original, from, to)?,
                ));
            }
        }
    }
    Ok(uses)
}

#[pyfunction]
fn entity_page<'py>(
    state: &Obj<'py>,
    items: Vec<Item<'py>>,
    titles: &Dict<'py>,
    kind: &str,
    query: &str,
    page: &str,
    size: usize,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let mut names =
        super::review::surrogate_names(&state.getattr("surrogates")?.cast_into::<PyDict>()?)?;
    let splits = state.getattr("person_splits")?.cast_into::<PyDict>()?;
    let mut counts = HashMap::<&str, usize>::new();
    let mut variants = HashMap::<&str, IndexSet<String>>::new();
    for item in &items {
        let selected = splits.get_item(&item.id)?;
        for span in &item.spans {
            if item.kind == "input" {
                *counts.entry(&span.entity_id).or_default() += 1;
            }
            if let Some(keys) = selected.as_ref()
                && keys.contains(span.key())?
            {
                variants
                    .entry(&span.entity_id)
                    .or_default()
                    .insert(fragment(&item.original, span.start, span.end)?);
            }
        }
    }
    let mut ordered = vec![];
    for (_, entity) in state.getattr("entities")?.cast::<PyDict>()?.iter() {
        let id: String = entity.getattr("id")?.extract()?;
        let kind = entity.getattr("type")?;
        let mut forms: Vec<String> = entity.getattr("forms")?.extract()?;
        if let Some(split) = variants.remove(id.as_str()) {
            forms.extend(split);
        }
        ordered.push(Entity {
            code: kind.extract()?,
            kind,
            number: entity.getattr("number")?.extract()?,
            restore: entity.getattr("restore_value")?.extract()?,
            forms,
            separated: entity
                .getattr("key")?
                .extract::<&str>()?
                .starts_with("occurrence:"),
            names: names.swap_remove(&id).unwrap_or_default(),
            id,
        });
    }
    ordered.sort_by(|a, b| (&a.code, a.number).cmp(&(&b.code, b.number)));
    let needle = casefold(py, query)?;
    let mut by_type = IndexMap::<&str, (_, usize)>::new();
    let mut chosen = vec![];
    for e in &ordered {
        by_type.entry(&e.code).or_insert((&e.kind, 0)).1 += 1;
        if (kind.is_empty() || kind == e.code) && e.matches(py, &needle)? {
            chosen.push(e);
        }
    }
    let (number, pages) = pagination(chosen.len(), size, page)?;
    let start = (number - 1) * size;
    let shown = &chosen[start..chosen.len().min(start.saturating_add(size))];
    let mut uses = contexts(&items, shown)?;
    let rows = PyList::empty(py);
    let peers = PyDict::new(py);
    let mut peer_groups = HashMap::<&str, _>::new();
    for e in shown {
        let merge = by_type[e.code.as_str()].1 > 1;
        if merge && !peer_groups.contains_key(e.code.as_str()) {
            let group = PyList::empty(py);
            peers.set_item(&e.kind, &group)?;
            peer_groups.insert(e.code.as_str(), group);
        }
        let row = PyDict::new(py);
        row.set_item("id", &e.id)?;
        row.set_item("type", &e.kind)?;
        row.set_item("type_name", titles.as_any().get_item(&e.kind)?)?;
        row.set_item("surrogates", &e.names)?;
        row.set_item("restore_value", &e.restore)?;
        row.set_item("forms", &e.forms)?;
        row.set_item("uses", uses.remove(&e.id).unwrap_or_default())?;
        row.set_item(
            "count",
            counts.get(e.id.as_str()).copied().unwrap_or_default(),
        )?;
        row.set_item("peers", merge)?;
        row.set_item("separated", e.separated)?;
        rows.append(row)?;
    }
    for e in &ordered {
        if let Some(group) = peer_groups.get(e.code.as_str()) {
            for name in &e.names {
                group.append((name, &e.restore))?;
            }
        }
    }
    let present = PyList::empty(py);
    for (kind, count) in by_type.into_values() {
        present.append((kind, titles.as_any().get_item(kind)?, count))?;
    }
    let result = PyDict::new(py);
    result.set_item("rows", rows)?;
    result.set_item("peers", peers)?;
    result.set_item("present", present)?;
    result.set_item("total", ordered.len())?;
    result.set_item("chosen", chosen.len())?;
    result.set_item("first", start + 1)?;
    result.set_item("pages", pages)?;
    result.set_item("number", number)?;
    Ok(result)
}

#[pyfunction]
fn entity_link(kind: &str, token: &str, page: usize) -> String {
    super::review::entities_query(kind, page, token)
}

// No need to restore answers or to run the leak checker when listing
// replacements. Only an opaque search token may appear in pagination links.
#[pyfunction]
fn entity_table<'py>(
    repo: &Obj<'py>,
    chat: &str,
    params: &Obj<'py>,
    types: &Dict<'py>,
    size: usize,
) -> PyResult<Dict<'py>> {
    use crate::service::callback;
    let py = repo.py();
    let state = repo.call_method1("load_state", (chat,))?.get_item(0)?;
    let items = repo.call_method1("items", (chat,))?;
    let code = params.call_method1("get", ("type", ""))?;
    let code = code.extract::<&str>()?;
    let token = params.call_method1("get", ("search", ""))?;
    let token = token.extract::<&str>()?;
    let raw = params.call_method1("get", ("page", "1"))?;
    let (shown, search) = super::review::entity_filter(repo, chat, code, token)?;
    let table = entity_page(
        &state,
        items.extract()?,
        types,
        code,
        &search,
        raw.extract()?,
        size,
    )?;
    let number = table.as_any().get_item("number")?.extract()?;
    let back = entity_link(code, token, number);
    table.set_item("shown_type", shown)?;
    table.set_item("query", callback!(py, entity_link, code, token))?;
    table.set_item("back", back.trim_start_matches('?'))?;
    table.set_item("search", search)?;
    table.set_item("search_token", token)?;
    table.set_item("undo", repo.call_method1("undo_action", (chat,))?)?;
    Ok(table)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(entity_table, m)?)?;
    m.add_function(wrap_pyfunction!(entity_page, m)?)?;
    Ok(())
}

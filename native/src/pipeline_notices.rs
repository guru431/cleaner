//! Pasted replacements keep the effective policies of their owners and of
//! nested findings. Older chats can store these under a noncanonical spelling.
use super::{Dict, List, Obj};
use crate::{entities, policy, python::Surrogates, surrogates::Match};
use indexmap::{IndexMap, IndexSet};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PySlice, PyString, PyTuple},
};
use std::collections::{HashMap, HashSet};

// A hit owns a reference to the source string, not a second copy of the
// document. Offsets are Unicode positions, matching the rest of the API.
#[pyclass(frozen, name = "Hit", module = "cleaner.core.surrogates")]
struct Hit {
    start: usize,
    end: usize,
    #[pyo3(get)]
    key: String,
    #[pyo3(get)]
    string: Py<PyString>,
}

#[pymethods]
impl Hit {
    #[new]
    fn new(start: usize, end: usize, key: String, string: Py<PyString>) -> Self {
        Self {
            start,
            end,
            key,
            string,
        }
    }

    fn start(&self) -> usize {
        self.start
    }

    fn end(&self) -> usize {
        self.end
    }

    fn span(&self) -> (usize, usize) {
        (self.start, self.end)
    }

    fn group<'py>(&self, py: Python<'py>) -> PyResult<Obj<'py>> {
        let slice = PySlice::new(py, self.start as isize, self.end as isize, 1);
        self.string.bind(py).get_item(slice)
    }
}

#[pyfunction]
fn surrogate_hits(
    table: &Surrogates,
    source: &Bound<'_, PyString>,
    loose: bool,
) -> PyResult<Vec<Hit>> {
    let text = source.to_str()?;
    let matches = source.py().detach(|| table.0.find(text, loose));
    Ok(matches
        .into_iter()
        .map(|(a, b, key)| Hit::new(a, b, key, source.clone().unbind()))
        .collect())
}

#[pyfunction]
fn surrogate_ranges(py: Python<'_>, table: &Surrogates, text: &str) -> Vec<(usize, usize)> {
    py.detach(|| {
        table
            .0
            .find(text, true)
            .into_iter()
            .map(|(a, b, _)| (a, b))
            .collect()
    })
}

#[pyfunction]
fn surrogate_owners(table: &Dict<'_>, key: &str) -> PyResult<Vec<String>> {
    let surrogate = table.as_any().get_item(key)?;
    let mut ids = IndexSet::new();
    ids.insert(surrogate.getattr("entity_id")?.extract::<String>()?);
    if surrogate.getattr("kind")?.eq("host")? && key.contains('.') {
        for (part, _) in entities::host_parts(table, key, None)? {
            if let Some(name) = part {
                ids.insert(
                    table
                        .as_any()
                        .get_item(name)?
                        .getattr("entity_id")?
                        .extract()?,
                );
            }
        }
    }
    Ok(ids.into_iter().collect())
}

#[pyfunction]
pub(super) fn held_keys(
    table: &Dict<'_>,
    written: &str,
    finder: &Surrogates,
    loose: bool,
) -> PyResult<Vec<String>> {
    let mut keys = if table.contains(written)? {
        vec![written.to_owned()]
    } else {
        finder
            .0
            .find(written, loose)
            .into_iter()
            .map(|(_, _, key)| key)
            .collect()
    };
    let mut aliases = vec![];
    for key in &keys {
        if let Some((bare, _)) = key.split_once('/')
            && let Some(alias) = table.get_item(bare)?
        {
            let original = table.as_any().get_item(key)?;
            if matches!(original.getattr("kind")?.extract::<&str>()?, "ip" | "ip6")
                && alias
                    .getattr("entity_id")?
                    .eq(original.getattr("entity_id")?)?
            {
                aliases.push(bare.to_owned());
            }
        }
    }
    keys.extend(aliases);
    Ok(keys)
}

pub(super) fn finder<'py>(
    factory: &Obj<'py>,
    state: &Obj<'py>,
) -> PyResult<Bound<'py, Surrogates>> {
    Ok(factory
        .call1((state, true))?
        .getattr("native")?
        .cast_into()?)
}

#[pyfunction]
pub(super) fn held_types<'py>(state: &Obj<'py>, factory: &Obj<'py>) -> PyResult<Dict<'py>> {
    let held = state.getattr("surrogate_held")?.cast_into::<PyDict>()?;
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    let mut legacy = vec![];
    for (key, types) in held.iter() {
        if !table.contains(&key)? {
            legacy.push((key, types));
        }
    }
    if legacy.is_empty() {
        return Ok(held);
    }
    let canonical = held.copy()?;
    for (key, _) in &legacy {
        canonical.del_item(key)?;
    }
    let matcher = finder(factory, state)?;
    for (written, types) in legacy {
        for key in held_keys(&table, written.extract()?, matcher.get(), true)? {
            let old = canonical.get_item(&key)?;
            if types.is_none() || old.as_ref().is_some_and(|s| s.is_none()) {
                canonical.set_item(key, state.py().None())?;
                continue;
            }
            let values = PyDict::new(state.py());
            for group in old.iter().chain([&types]) {
                for kind in group.try_iter()? {
                    values.set_item(kind?, ())?;
                }
            }
            canonical.set_item(key, values.keys().to_tuple())?;
        }
    }
    Ok(canonical)
}

pub(super) fn blocked_types(settings: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut blocked = vec![];
    for pair in settings
        .getattr("policies")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = pair?;
        if pair.get_item(1)?.eq("block")? {
            blocked.push(pair.get_item(0)?.extract()?);
        }
    }
    Ok(blocked)
}

type Classes<'py> = (Obj<'py>, Obj<'py>, Obj<'py>);

pub(super) fn notices<'py>(
    state: &Obj<'py>,
    hits: &[Match],
    open: &HashSet<String>,
    blocked: &[String],
    (factory, kind, notice): Classes<'py>,
) -> PyResult<List<'py>> {
    let py = state.py();
    let result = PyList::empty(py);
    if hits.is_empty() {
        return Ok(result);
    }
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    let held = held_types(state, &factory)?;
    let entities = state.getattr("entities")?.cast_into::<PyDict>()?;
    let mut keys = IndexMap::new();
    let mut rows = vec![];
    let mut owners = HashMap::new();
    for (_, _, key) in hits {
        if keys.contains_key(key) {
            continue;
        }
        let ids = surrogate_owners(&table, key)?;
        for id in &ids {
            if !owners.contains_key(id)
                && let Some(entity) = entities.get_item(id)?
            {
                owners.insert(
                    id.clone(),
                    (
                        entity.getattr("type")?.extract()?,
                        entity.getattr("forms")?.extract()?,
                    ),
                );
            }
        }
        let nested = if let Some(row) = held.get_item(key)? {
            row.extract()?
        } else {
            Some(vec![])
        };
        rows.push((ids, nested));
        let ty = table.as_any().get_item(key)?.getattr("kind")?;
        let private = matches!(ty.extract::<&str>()?, "ip" | "ip6")
            && entities::shares_range(
                entities::parse(key)
                    .ok_or_else(|| PyValueError::new_err("invalid IP address"))?
                    .0,
            );
        keys.insert(
            key,
            if private {
                "surrogate_private_ip"
            } else {
                "surrogate_in_input"
            },
        );
    }
    let groups = policy::pasted(rows, owners, open, blocked);
    let mut types = vec![];
    for group in groups {
        let labels = group
            .into_iter()
            .map(|ty| kind.call1((ty,)))
            .collect::<PyResult<Vec<_>>>()?;
        types.push(PyTuple::new(py, labels)?);
    }
    for (a, b, key) in hits {
        let (index, _, code) = keys.get_full(key).unwrap();
        result.append(notice.call1((*code, *a, *b, &types[index]))?)?;
    }
    Ok(result)
}

#[pyfunction]
fn pasted_notices<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    hits: &List<'py>,
    open: HashSet<String>,
    classes: Classes<'py>,
) -> PyResult<List<'py>> {
    let mut rows = Vec::with_capacity(hits.len());
    for hit in hits {
        let hit = hit.cast::<Hit>()?.get();
        rows.push((hit.start, hit.end, hit.key.clone()));
    }
    notices(state, &rows, &open, &blocked_types(settings)?, classes)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SurrogateHit", m.py().get_type::<Hit>())?;
    m.add_function(wrap_pyfunction!(surrogate_hits, m)?)?;
    m.add_function(wrap_pyfunction!(surrogate_ranges, m)?)?;
    m.add_function(wrap_pyfunction!(surrogate_owners, m)?)?;
    m.add_function(wrap_pyfunction!(held_keys, m)?)?;
    m.add_function(wrap_pyfunction!(held_types, m)?)?;
    m.add_function(wrap_pyfunction!(pasted_notices, m)?)?;
    Ok(())
}

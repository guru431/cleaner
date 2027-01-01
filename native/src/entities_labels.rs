//! Canonical address spellings and registered domain boundaries used by the
//! resolver, leak checker and restoration. The suffix database is offline and
//! belongs to the Python adapter, which also supplies the active snapshot.
use crate::{entities, identifiers, text::space};
use indexmap::IndexSet;
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyFrozenSet, PyTuple},
};
use std::collections::{BTreeSet, HashMap, HashSet};

type Obj<'py> = Bound<'py, PyAny>;

// No process-global Rust cache: clear_strings also clears keys from chats
// deleted during an in-flight operation. Keep failed parses in the same bound.
#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct AddressKeys(HashMap<String, Option<String>>);

#[pymethods]
impl AddressKeys {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn clear(&mut self) {
        self.0.clear();
    }

    fn __len__(&self) -> usize {
        self.0.len()
    }

    fn key(&mut self, token: &str, mapped: bool, capacity: usize) -> Option<String> {
        if let Some(key) = self.0.get(token) {
            return key.clone();
        }
        let key = entities::ip_text(token, false, mapped);
        if self.0.len() >= capacity {
            self.clear();
        }
        self.0.insert(token.to_owned(), key.clone());
        key
    }

    fn forms(&mut self, token: &str, mapped: bool, capacity: usize) -> HashSet<String> {
        let Some(key) = self.key(token, mapped, capacity) else {
            return HashSet::new();
        };
        let mut forms = HashSet::new();
        if let Some((host, _)) = key.split_once('/') {
            forms.insert(host.to_owned());
        }
        forms.insert(key);
        forms
    }
}

#[pyfunction]
fn internal_suffixes<'py>(py: Python<'py>, lines: &str) -> PyResult<Bound<'py, PyTuple>> {
    let names = lines
        .lines()
        .map(|line| line.trim_matches(space))
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(str::to_lowercase)
        .collect::<IndexSet<_>>();
    PyTuple::new(py, names)
}

#[pyfunction]
fn normalize_suffixes<'py>(values: &Obj<'py>, builtin: &Obj<'py>) -> PyResult<Bound<'py, PyTuple>> {
    let mut names = BTreeSet::new();
    for value in values.try_iter()? {
        let name = value?.extract::<&str>()?.trim_matches(space).to_lowercase();
        if !name.is_empty() && !builtin.contains(&name)? {
            names.insert(name);
        }
    }
    PyTuple::new(values.py(), names)
}

#[pyfunction]
fn domain_size(name: &str, extract: &Obj<'_>) -> PyResult<usize> {
    let result = extract.call1((name.to_lowercase(),))?;
    let suffix = result.getattr("suffix")?;
    let suffix = suffix.extract::<&str>()?;
    if suffix.is_empty() {
        return Ok(0);
    }
    Ok(suffix.matches('.').count() + 1 + usize::from(result.getattr("domain")?.is_truthy()?))
}

#[pyfunction]
fn domain_candidate(
    value: &str,
    suffixes: &Obj<'_>,
    known: &Obj<'_>,
    builtin: &Obj<'_>,
) -> PyResult<bool> {
    if !value.contains('.')
        || !entities::valid_name(value)
        || !known.call1((value, suffixes))?.is_truthy()?
    {
        return Ok(false);
    }
    Ok(!entities::code_like(
        value,
        &builtin.call0()?.getattr("ambiguous_suffixes")?.extract()?,
    ))
}

#[pyfunction]
fn host_split(
    name: &str,
    suffixes: &Obj<'_>,
    cached: &Obj<'_>,
    full: &Obj<'_>,
    limit: usize,
    fallback: bool,
) -> PyResult<(Vec<String>, String)> {
    let lookup = if name.chars().count() <= limit {
        cached
    } else {
        full
    };
    Ok(entities::split_name(
        name,
        lookup.call1((name, suffixes))?.extract()?,
        fallback,
    ))
}

#[pyfunction]
fn format_label(style: &str, kind: &str, number: &Obj<'_>) -> PyResult<String> {
    match style {
        "angle" => Ok(format!("<{kind}_{number}>")),
        "square" => Ok(format!("[[{kind}_{number}]]")),
        _ => Err(PyKeyError::new_err(style.to_owned())),
    }
}

#[pyfunction]
fn canonical_entity(kind: &str, value: &str) -> String {
    if kind == "ORG" {
        entities::org_key(value)
    } else {
        identifiers::canonical(kind, value)
    }
}

#[pyfunction]
fn validate_aliases(kind: &str, value: &str, aliases: Vec<String>) -> PyResult<()> {
    if !aliases.is_empty() {
        let forms = std::iter::once(value.to_owned())
            .chain(aliases)
            .collect::<Vec<_>>();
        if !entities::valid_aliases(kind, &forms) {
            return Err(PyValueError::new_err(
                "Варианты должны иметь тот же формат. Для IP нужна та же версия и длина префикса, для SID — префикс без RID.",
            ));
        }
    }
    Ok(())
}

#[pyfunction]
fn masked_names<'py>(rules: &Obj<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
    let mut names = HashSet::new();
    for rule in rules.try_iter()? {
        let rule = rule?;
        if rule.getattr("action")?.eq("mask")?
            && matches!(
                rule.getattr("type")?.extract::<Option<&str>>()?,
                Some("HOST" | "DOMAIN")
            )
        {
            names.insert(entities::dotted(rule.getattr("value")?.extract()?).to_lowercase());
        }
    }
    PyFrozenSet::new(rules.py(), names)
}

#[pyfunction]
fn reserve_text_names(state: &Obj<'_>, text: &str) -> PyResult<()> {
    let names = entities::reserved_names(&[text.to_lowercase()], false);
    state
        .getattr("reserved_names")?
        .call_method1("update", (names,))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AddressKeys>()?;
    m.add_function(wrap_pyfunction!(internal_suffixes, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_suffixes, m)?)?;
    m.add_function(wrap_pyfunction!(domain_size, m)?)?;
    m.add_function(wrap_pyfunction!(domain_candidate, m)?)?;
    m.add_function(wrap_pyfunction!(host_split, m)?)?;
    m.add_function(wrap_pyfunction!(format_label, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_entity, m)?)?;
    m.add_function(wrap_pyfunction!(validate_aliases, m)?)?;
    m.add_function(wrap_pyfunction!(masked_names, m)?)?;
    m.add_function(wrap_pyfunction!(reserve_text_names, m)?)
}

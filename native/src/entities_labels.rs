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

// Keep the administrator's list in the module. Each task can instead
// pin a ContextVar snapshot, including the empty list during evaluation.
fn hostmap(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.core.entities.hostmap")
}

fn snapshot<'py>(module: &Bound<'py, PyModule>) -> PyResult<Obj<'py>> {
    let active = module.getattr("_suffix_snapshot")?.call_method0("get")?;
    if active.is_none() {
        module.getattr("extra_suffixes")
    } else {
        Ok(active)
    }
}

#[pyfunction]
fn active_suffixes(py: Python<'_>) -> PyResult<Obj<'_>> {
    snapshot(&hostmap(py)?)
}

#[pyfunction]
fn set_extra_suffixes(values: &Obj<'_>) -> PyResult<bool> {
    let module = hostmap(values.py())?;
    let normalized = normalize_suffixes(values, &module.getattr("INTERNAL_SUFFIXES")?)?;
    if module.getattr("extra_suffixes")?.eq(&normalized)? {
        return Ok(false);
    }
    module.setattr("extra_suffixes", normalized)?;
    module
        .getattr("_known_suffix")?
        .call_method0("cache_clear")?;
    Ok(true)
}

#[pyfunction]
fn private_suffix<'py>(name: &Obj<'py>) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let record = hostmap(name.py())?.call_method1("_private", (name.call_method0("lower")?,))?;
    Ok((record.getattr("domain")?, record.getattr("suffix")?))
}

#[pyfunction]
fn has_known_suffix(py: Python<'_>, name: &str) -> PyResult<bool> {
    let module = hostmap(py)?;
    module
        .call_method1("_known_suffix", (name, snapshot(&module)?))?
        .is_truthy()
}

fn host_split(py: Python<'_>, name: &str, fallback: bool) -> PyResult<(Vec<String>, String)> {
    let module = hostmap(py)?;
    let limit = module.getattr("MAX_NAME")?.extract::<usize>()?;
    let lookup = if name.chars().count() <= limit {
        "_known_suffix"
    } else {
        "_domain_size"
    };
    Ok(entities::split_name(
        name,
        module
            .call_method1(lookup, (name, snapshot(&module)?))?
            .extract()?,
        fallback,
    ))
}

#[pyfunction]
fn split_host_name(py: Python<'_>, name: &str) -> PyResult<(Vec<String>, String)> {
    host_split(py, name, false)
}

#[pyfunction]
fn host_components(py: Python<'_>, name: &str) -> PyResult<(Vec<String>, String)> {
    host_split(py, name, true)
}

#[pyfunction]
fn mirror_case<'py>(original: &Obj<'py>, fake: Obj<'py>) -> PyResult<Obj<'py>> {
    if original.call_method0("isupper")?.is_truthy()? {
        fake.call_method0("upper")
    } else {
        Ok(fake)
    }
}

#[pyfunction]
fn format_label(style: &str, kind: &str, number: &Obj<'_>) -> PyResult<String> {
    label(style, kind, number)
}

fn label(style: &str, kind: &str, number: impl std::fmt::Display) -> PyResult<String> {
    match style {
        "angle" => Ok(format!("<{kind}_{number}>")),
        "square" => Ok(format!("[[{kind}_{number}]]")),
        _ => Err(PyKeyError::new_err(style.to_owned())),
    }
}

#[pyfunction]
pub(crate) fn system_prompt(label_style: &str) -> PyResult<String> {
    let person = label(label_style, "PERSON", 1)?;
    let email = label(label_style, "EMAIL", 2)?;
    Ok(format!(
        concat!(
            "В тексте встречаются обозначения вида {0}, {1}, а также условные адреса и имена узлов. ",
            "Это непрозрачные идентификаторы, заменяющие скрытые данные. Переписывай их посимвольно: ",
            "не переводи, не склоняй, не изменяй и не придумывай новых.\n",
            "The text contains placeholders such as {0} or {1}, and stand-in addresses and host names. ",
            "They are opaque identifiers for hidden data. Copy them character for character: do not translate, ",
            "inflect, change or invent new ones."
        ),
        person, email
    ))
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
pub(in crate::entities) fn masked_names<'py>(
    rules: &Obj<'py>,
) -> PyResult<Bound<'py, PyFrozenSet>> {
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
pub(in crate::entities) fn reserve_text_names(state: &Obj<'_>, text: &str) -> PyResult<()> {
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
    m.add_function(wrap_pyfunction!(active_suffixes, m)?)?;
    m.add_function(wrap_pyfunction!(set_extra_suffixes, m)?)?;
    m.add_function(wrap_pyfunction!(private_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(has_known_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(split_host_name, m)?)?;
    m.add_function(wrap_pyfunction!(host_components, m)?)?;
    m.add_function(wrap_pyfunction!(mirror_case, m)?)?;
    m.add_function(wrap_pyfunction!(format_label, m)?)?;
    m.add_function(wrap_pyfunction!(system_prompt, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_entity, m)?)?;
    m.add_function(wrap_pyfunction!(validate_aliases, m)?)?;
    m.add_function(wrap_pyfunction!(masked_names, m)?)?;
    m.add_function(wrap_pyfunction!(reserve_text_names, m)?)
}

//! Reuse immutable dictionary prefixes without holding a lock during a
//! detached automaton build. Cache keys are the original three tuples so
//! unchanged entries can be compared without copying all spellings to Rust.
use super::Dictionary;
use pyo3::{
    exceptions::PyTimeoutError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use std::sync::atomic::{AtomicU64, Ordering};

type Obj<'py> = Bound<'py, PyAny>;
type Tuple<'py> = Bound<'py, PyTuple>;

#[pyclass(frozen, module = "_cleaner_core")]
struct DictionaryCache {
    capacity: usize,
    generation: AtomicU64,
    #[pyo3(get)]
    entries: Py<PyList>,
}

fn active(lease: &Obj<'_>) -> PyResult<bool> {
    Ok(lease.is_none() || lease.getattr("active")?.is_truthy()?)
}

fn extend<'py>(
    previous: &Obj<'py>,
    forms: &Tuple<'py>,
    digits: &Bound<'py, PyDict>,
) -> PyResult<Option<Bound<'py, Dictionary>>> {
    let old = previous.get_item(0)?.cast_into::<PyTuple>()?;
    let table = previous.get_item(1)?.cast_into::<Dictionary>()?;
    let n = table.get().base.size;
    let size = forms.get_item(0)?.len()?;
    if size <= n || size > n.saturating_mul(2) {
        return Ok(None);
    }
    for (before, after) in old.iter().zip(forms) {
        if !before
            .cast::<PyTuple>()?
            .get_slice(0, n)
            .eq(after.cast::<PyTuple>()?.get_slice(0, n))?
        {
            return Ok(None);
        }
    }
    let tail = |i| -> PyResult<Tuple<'py>> {
        Ok(forms.get_item(i)?.cast::<PyTuple>()?.get_slice(n, size))
    };
    let labels = tail(2)?;
    // Number matching must prefer the longest match across both parts.
    for label in &labels {
        if digits.contains(label)? {
            return Ok(None);
        }
    }
    let py = forms.py();
    let result = table.get().extended(
        py,
        tail(0)?.extract()?,
        tail(1)?.extract()?,
        labels.extract()?,
    )?;
    Ok(Some(Bound::new(py, result)?))
}

#[pymethods]
impl DictionaryCache {
    #[new]
    fn new(py: Python<'_>, capacity: usize) -> Self {
        Self {
            capacity,
            generation: AtomicU64::new(0),
            entries: PyList::empty(py).unbind(),
        }
    }

    fn clear(&self, py: Python<'_>) -> PyResult<()> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.entries.bind(py).call_method0("clear")?;
        Ok(())
    }

    fn compiled<'py>(
        &self,
        forms: &Tuple<'py>,
        lease: &Obj<'py>,
        digits: &Bound<'py, PyDict>,
    ) -> PyResult<Bound<'py, Dictionary>> {
        let py = forms.py();
        let generation = self.generation.load(Ordering::SeqCst);
        let entries = self.entries.bind(py);
        let mut compiled = None;
        if active(lease)? && !entries.is_empty() {
            for (i, pair) in entries.iter().enumerate() {
                if pair.get_item(0)?.eq(forms)? {
                    entries.del_item(i)?;
                    entries.append(&pair)?;
                    return Ok(pair.get_item(1)?.cast_into::<Dictionary>()?);
                }
            }
            compiled = extend(&entries.get_item(entries.len() - 1)?, forms, digits)?;
        }
        let table = match compiled {
            Some(table) => table,
            None => Bound::new(
                py,
                Dictionary::new(
                    py,
                    forms.get_item(0)?.extract()?,
                    forms.get_item(1)?.extract()?,
                    forms.get_item(2)?.extract()?,
                    digits.extract()?,
                )?,
            )?,
        };
        if generation != self.generation.load(Ordering::SeqCst) || !active(lease)? {
            py.import("cleaner.core.cache")?
                .call_method0("clear_strings")?;
        } else {
            entries.append((forms, &table))?;
            if entries.len() > self.capacity {
                entries.del_item(0)?;
            }
        }
        Ok(table)
    }
}

#[pyfunction]
fn dictionary_scan<'py>(
    table: &Dictionary,
    text: &Obj<'py>,
    patterns: &Obj<'py>,
    payloads: &Bound<'py, PyList>,
    span: &Obj<'py>,
    timeout: f64,
    error: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = text.py();
    let result = PyList::empty(py);
    for (start, end, id) in table.find(py, text.extract()?) {
        let payload = payloads.get_item(id)?;
        result.append(span.call1((start, end, payload.get_item(0)?, payload.get_item(1)?))?)?;
    }
    if patterns.is_truthy()? {
        let find = py.import("regex")?.getattr("finditer")?;
        let options = PyDict::new(py);
        options.set_item("timeout", timeout)?;
        let apply = || -> PyResult<()> {
            for pattern in patterns.try_iter()? {
                let pattern = pattern?;
                let kind = pattern.getattr("type")?;
                let matches = find.call((pattern.getattr("regex")?, text), Some(&options))?;
                for found in matches.try_iter()? {
                    let found = found?;
                    let (start, end) = found.call_method0("span")?.extract::<(usize, usize)>()?;
                    if end > start {
                        result.append(span.call1((start, end, &kind, "dict"))?)?;
                    }
                }
            }
            Ok(())
        };
        if let Err(e) = apply() {
            if !e.is_instance_of::<PyTimeoutError>(py) {
                return Err(e);
            }
            let failure = PyErr::from_value(
                error.call1(("Пользовательский шаблон выполняется слишком долго",))?,
            );
            failure.set_cause(py, Some(e));
            return Err(failure);
        }
    }
    Ok(result)
}

#[pyfunction]
fn dictionary_aliases<'py>(
    kind: &Obj<'py>,
    value: &Obj<'py>,
    aliases: &Tuple<'py>,
    inflect: &Obj<'py>,
) -> PyResult<Tuple<'py>> {
    let unique = PyDict::new(kind.py());
    for name in aliases {
        unique.set_item(name, ())?;
    }
    for name in std::iter::once(value.clone()).chain(aliases.iter()) {
        for form in inflect.call1((kind, name))?.try_iter()? {
            unique.set_item(form?, ())?;
        }
    }
    Ok(unique.keys().to_tuple())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<DictionaryCache>()?;
    m.add_function(wrap_pyfunction!(dictionary_scan, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_aliases, m)?)
}

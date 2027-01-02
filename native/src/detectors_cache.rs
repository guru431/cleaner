//! Reuse immutable dictionary prefixes without holding a lock during a
//! detached automaton build. Cache keys are the original three tuples so
//! unchanged entries can be compared without copying all spellings to Rust.
use super::Dictionary;
use crate::detectors::Span;
use pyo3::{
    exceptions::PyTimeoutError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use std::sync::atomic::{AtomicU64, Ordering};

type Obj<'py> = Bound<'py, PyAny>;
type Tuple<'py> = Bound<'py, PyTuple>;

type Triple<'py> = (
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
    Bound<'py, PyTuple>,
);

fn dictionary_key<'py>(ctx: &Obj<'py>, columns: &Bound<'py, PyDict>) -> PyResult<Triple<'py>> {
    let py = ctx.py();
    let forms = PyList::empty(py);
    let modes = PyList::empty(py);
    let values = PyList::empty(py);
    let add = |value: &Obj<'py>, kind: &Obj<'py>| -> PyResult<()> {
        forms.append(value)?;
        let row = columns.as_any().get_item(kind)?;
        let row = row.cast::<PyTuple>()?;
        modes.append(row.get_item(0)?)?;
        values.append(row.get_item(1)?)
    };
    for entry in ctx.getattr("settings")?.getattr("always")?.try_iter()? {
        let entry = entry?;
        let kind = entry.getattr("type")?;
        add(&entry.getattr("value")?, &kind)?;
        for alias in entry.getattr("aliases")?.try_iter()? {
            add(&alias?, &kind)?;
        }
    }
    for pair in ctx.getattr("known")?.try_iter()? {
        let (form, kind) = pair?.extract::<(Obj<'py>, Obj<'py>)>()?;
        add(&form, &kind)?;
    }
    for row in ctx.getattr("manual")?.try_iter()? {
        let (form, kind, bounds) = row?.extract::<(Obj<'py>, Obj<'py>, Obj<'py>)>()?;
        forms.append(form)?;
        modes.append(bounds)?;
        values.append(columns.as_any().get_item(kind)?.get_item(2)?)?;
    }
    Ok((forms.to_tuple(), modes.to_tuple(), values.to_tuple()))
}

#[pyclass(frozen, module = "_cleaner_core")]
struct DictionaryCache {
    columns: Py<PyDict>,
    digits: Py<PyDict>,
    kinds: Vec<Py<PyAny>>,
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
    fn new(
        py: Python<'_>,
        capacity: usize,
        types: &Obj<'_>,
        strict: &Obj<'_>,
        numeric: &Obj<'_>,
    ) -> PyResult<Self> {
        let columns = PyDict::new(py);
        let digits = PyDict::new(py);
        let mut kinds = vec![];
        // Even IDs are dictionary entries. Odd IDs are user rules and
        // cannot be expanded to additional numeric spellings.
        for kind in types.try_iter()? {
            let kind = kind?;
            let index = 2 * kinds.len();
            let mode = if strict.contains(&kind)? {
                "strict"
            } else {
                "letters"
            };
            columns.set_item(&kind, (mode, index, index + 1))?;
            if numeric.contains(&kind)? {
                digits.set_item(index, &kind)?;
            }
            kinds.push(kind.unbind());
        }
        Ok(Self {
            columns: columns.unbind(),
            digits: digits.unbind(),
            kinds,
            capacity,
            generation: AtomicU64::new(0),
            entries: PyList::empty(py).unbind(),
        })
    }

    fn clear(&self, py: Python<'_>) -> PyResult<()> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.entries.bind(py).call_method0("clear")?;
        Ok(())
    }

    fn detect<'py>(
        &self,
        text: &Obj<'py>,
        ctx: &Obj<'py>,
        timeout: f64,
        error: &Obj<'py>,
    ) -> PyResult<Bound<'py, PyList>> {
        let py = text.py();
        let key = dictionary_key(ctx, self.columns.bind(py))?.into_pyobject(py)?;
        let table = self.compiled(&key, &ctx.getattr("cache_lease")?, self.digits.bind(py))?;
        let patterns = ctx.getattr("settings")?.getattr("patterns")?;
        dictionary_scan(table.get(), text, &patterns, &self.kinds, timeout, error)
    }
}

impl DictionaryCache {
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
            crate::pipeline::clear_strings(py)?;
        } else {
            entries.append((forms, &table))?;
            if entries.len() > self.capacity {
                entries.del_item(0)?;
            }
        }
        Ok(table)
    }
}

fn dictionary_scan<'py>(
    table: &Dictionary,
    text: &Obj<'py>,
    patterns: &Obj<'py>,
    kinds: &[Py<PyAny>],
    timeout: f64,
    error: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = text.py();
    let result = PyList::empty(py);
    for (start, end, id) in table.find(py, text.extract()?) {
        let source = if id.is_multiple_of(2) {
            "dict"
        } else {
            "manual"
        };
        let kind = kinds
            .get(id / 2)
            .ok_or_else(crate::detectors::invalid)?
            .clone_ref(py);
        result.append(Span::new(start, end, kind, source.into(), 1.0, false, true))?;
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
                        result.append(Span::new(
                            start,
                            end,
                            kind.clone().unbind(),
                            "dict".into(),
                            1.0,
                            false,
                            true,
                        ))?;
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
pub(crate) fn dictionary_entry<'py>(
    type_: &Obj<'py>,
    value: &Obj<'py>,
    aliases: &Tuple<'py>,
    inflect: bool,
) -> PyResult<Obj<'py>> {
    let py = type_.py();
    let aliases = if inflect {
        let forms = py
            .import("cleaner.core.detect.dictionary")?
            .getattr("inflected")?;
        dictionary_aliases(type_, value, aliases, &forms)?
    } else {
        aliases.clone()
    };
    py.import("cleaner.core.types")?
        .call_method1("DictEntry", (type_, value, aliases))
}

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
    m.add_function(wrap_pyfunction!(dictionary_entry, m)?)
}

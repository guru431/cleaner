//! Fingerprints use immutable columns taken while the GIL is held. A tail
//! index is allowed only if the entire immutable base is still a prefix.
//! Dictionary entries must follow every chat spelling, so force a full
//! rebuild when a dictionary is present and the chat changes.
use super::Obj;
use crate::python::Surrogates;
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PyString, PyTuple},
};

type Tuple<'py> = Bound<'py, PyTuple>;

#[pyfunction]
fn leak_snapshot<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    opened: &Obj<'py>,
) -> PyResult<Tuple<'py>> {
    let py = state.py();
    let ids = PyList::empty(py);
    let kinds = PyList::empty(py);
    let forms = PyList::empty(py);
    for (_, entity) in state
        .getattr("entities")?
        .cast::<pyo3::types::PyDict>()?
        .iter()
    {
        ids.append(entity.getattr(pyo3::intern!(py, "id"))?)?;
        kinds.append(entity.getattr(pyo3::intern!(py, "type"))?)?;
        let variants = entity.getattr(pyo3::intern!(py, "forms"))?;
        let variants = variants.cast::<PyList>()?;
        if variants.len() == 1 {
            forms.append(variants.get_item(0)?)?;
        } else {
            forms.append(variants.to_tuple())?;
        }
    }
    let columns = PyTuple::new(py, [ids.to_tuple(), kinds.to_tuple(), forms.to_tuple()])?;
    let mut disabled = vec![];
    for pair in settings
        .getattr("policies")?
        .call_method0("items")?
        .try_iter()?
    {
        let pair = pair?;
        if pair.get_item(1)?.eq("off")? {
            disabled.push(pair.get_item(0)?);
        }
    }
    let always = py
        .get_type::<PyTuple>()
        .call1((settings.getattr("always")?,))?;
    PyTuple::new(
        py,
        [
            columns.into_any(),
            always,
            PyFrozenSet::new(py, disabled)?.into_any(),
            opened.clone(),
        ],
    )
}

fn unchanged_base(current: &Tuple<'_>, prior: &Tuple<'_>, size: usize) -> PyResult<bool> {
    for (a, b) in current.iter().zip(prior.iter()) {
        if !a
            .cast::<PyTuple>()?
            .get_slice(0, size)
            .eq(b.cast::<PyTuple>()?.get_slice(0, size))?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

type Cache<'py> = (Tuple<'py>, Obj<'py>);

#[pyfunction]
fn leak_update<'py>(
    current: &Tuple<'py>,
    cached: Option<Cache<'py>>,
    build: &Obj<'py>,
) -> PyResult<(Obj<'py>, bool)> {
    let py = current.py();
    let columns = current.get_item(0)?.cast_into::<PyTuple>()?;
    let always = current.get_item(1)?;
    let disabled = current.get_item(2)?;
    let opened = current.get_item(3)?;
    let (ids, kinds, forms) = columns.extract::<(Tuple<'py>, Tuple<'py>, Tuple<'py>)>()?;
    let mut start = 0;
    let mut factory = build.clone();
    if let Some((prior, index)) = cached
        && prior.get_slice(1, 4).eq(current.get_slice(1, 4))?
    {
        let before = prior.get_item(0)?.cast_into::<PyTuple>()?;
        if columns.eq(&before)? {
            return Ok((index, true));
        }
        let base = index.getattr("base_size")?.extract::<usize>()?;
        if !always.is_truthy()?
            && base < ids.len()
            && ids.len() <= base.saturating_mul(2)
            && unchanged_base(&columns, &before, base)?
        {
            start = base;
            factory = index.getattr("extended")?;
        }
    }
    let rows = PyList::empty(py);
    for i in start..ids.len() {
        let value = forms.get_item(i)?;
        let variants = if value.is_instance_of::<PyString>() {
            PyTuple::new(py, [value])?.into_any()
        } else {
            value
        };
        rows.append((ids.get_item(i)?, kinds.get_item(i)?, variants))?;
    }
    for entry in always.try_iter()? {
        let entry = entry?;
        let words = PyList::new(py, [entry.getattr("value")?])?;
        words.call_method1("extend", (entry.getattr("aliases")?,))?;
        rows.append((py.None(), entry.getattr("type")?, words))?;
    }
    Ok((factory.call1((opened, rows, disabled))?, false))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(clear_strings, m)?)?;
    m.add_function(wrap_pyfunction!(forget_chat, m)?)?;
    m.add_class::<CacheLease>()?;
    m.add_class::<ChatLeases>()?;
    m.add_class::<ChatIndexes>()?;
    m.add_function(wrap_pyfunction!(leak_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(leak_update, m)?)?;
    Ok(())
}

// All live state copies of a chat share a revocable lease. A lease is
// never serialized and cannot be reactivated after deletion.
#[pyclass(weakref, module = "_cleaner_core")]
struct CacheLease {
    #[pyo3(get)]
    active: bool,
}

#[pymethods]
impl CacheLease {
    #[new]
    fn new() -> Self {
        Self { active: true }
    }

    fn __copy__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __deepcopy__<'py>(slf: PyRef<'py, Self>, _memo: &Obj<'py>) -> PyRef<'py, Self> {
        slf
    }
}

#[pyclass(frozen, module = "_cleaner_core")]
struct ChatLeases {
    entries: Py<PyAny>,
    lock: Py<PyAny>,
}

#[pymethods]
impl ChatLeases {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        // CPython removes the weak entry when its last snapshot dies.
        // The registry itself never keeps a chat ID or a lease alive.
        Ok(Self {
            entries: py
                .import("weakref")?
                .call_method0("WeakValueDictionary")?
                .unbind(),
            lock: py.import("threading")?.call_method0("RLock")?.unbind(),
        })
    }

    fn lease_of<'py>(&self, state: &Obj<'py>) -> PyResult<Obj<'py>> {
        let current = state.getattr("cache_lease")?;
        if !current.is_none() {
            return Ok(current);
        }
        let py = state.py();
        let id = state.getattr("chat_id")?;
        crate::service::managed(self.lock.bind(py).clone(), |_| {
            let current = state.getattr("cache_lease")?;
            if !current.is_none() {
                return Ok(current);
            }
            let entries = self.entries.bind(py);
            let mut lease = entries.call_method1("get", (&id,))?;
            if lease.is_none() {
                lease = Bound::new(py, CacheLease::new())?.into_any();
                entries.set_item(&id, &lease)?;
            }
            state.setattr("cache_lease", &lease)?;
            Ok(lease)
        })
    }

    fn revoke(&self, py: Python<'_>, chat_id: &str) -> PyResult<()> {
        crate::service::managed(self.lock.bind(py).clone(), |_| {
            let lease = self
                .entries
                .bind(py)
                .call_method1("pop", (chat_id, py.None()))?;
            if !lease.is_none() {
                lease.cast::<CacheLease>()?.try_borrow_mut()?.active = false;
            }
            Ok(())
        })
    }

    fn invalidate_chat(&self, py: Python<'_>, chat_id: &str) -> PyResult<()> {
        // A pending index build can release the GIL. Invalidate its shared
        // lease first, then evict the rows and all ownerless spellings.
        self.revoke(py, chat_id)?;
        forget_chat(py, chat_id)
    }
}

#[pyfunction]
fn forget_chat(py: Python<'_>, chat_id: &str) -> PyResult<()> {
    for (module, attribute) in [
        ("cleaner.core.leakcheck", "_indexes"),
        ("cleaner.core.surrogates", "_tables"),
    ] {
        let index = py.import(module)?.getattr(attribute)?;
        index
            .cast::<ChatIndexes>()?
            .try_borrow_mut()?
            .forget(chat_id);
    }
    py.import("cleaner.core.detect.dictionary")?
        .call_method0("clear_cache")?;
    clear_strings(py)
}

#[pyfunction]
pub(crate) fn clear_strings(py: Python<'_>) -> PyResult<()> {
    py.import("cleaner.core.entities.netmap")?
        .getattr("_KEYS")?
        .call_method0("clear")?;
    for (module, functions) in [
        ("cleaner.core.entities.hostmap", &["_known_suffix"][..]),
        ("cleaner.core.entities.labels", &["_domain_name"][..]),
        (
            "cleaner.core.entities.names",
            &["_word", "_kind", "part_of_speech", "animate"][..],
        ),
    ] {
        let module = py.import(module)?;
        for &function in functions {
            module.getattr(function)?.call_method0("cache_clear")?;
        }
    }
    Ok(())
}

// Each cache owns at most one snapshot per chat. Never hold a PyO3 borrow
// across index construction: it releases the GIL and deletion may race it.
#[pyclass(frozen, get_all, module = "cleaner.core.surrogates")]
struct Tables {
    table: Py<PyDict>,
    native: Py<Surrogates>,
}

fn lease_of<'py>(state: &Obj<'py>) -> PyResult<Obj<'py>> {
    let lease = state.getattr("cache_lease")?;
    if lease.is_none() {
        return state
            .py()
            .import("cleaner.core.cache")?
            .call_method1("lease_of", (state,));
    }
    Ok(lease)
}

#[pyclass(module = "_cleaner_core")]
struct ChatIndexes {
    capacity: usize,
    generation: u64,
    entries: IndexMap<String, Py<PyAny>>,
}

impl ChatIndexes {
    fn lookup<'py>(
        slf: &Bound<'py, Self>,
        id: &str,
        lease: &Obj<'py>,
    ) -> PyResult<(u64, Option<Obj<'py>>)> {
        let active = lease.getattr("active")?.is_truthy()?;
        let cache = slf.try_borrow()?;
        let hit = cache
            .entries
            .get(id)
            .filter(|_| active)
            .map(|entry| entry.bind(slf.py()).clone());
        Ok((cache.generation, hit))
    }

    fn publish(
        slf: &Bound<'_, Self>,
        generation: u64,
        id: &str,
        lease: &Obj<'_>,
        value: Option<Obj<'_>>,
    ) -> PyResult<()> {
        let active = lease.getattr("active")?.is_truthy()?;
        let mut cache = slf.try_borrow_mut()?;
        if !active || generation != cache.generation {
            drop(cache);
            clear_strings(slf.py())?;
            return Ok(());
        }
        if let Some(value) = value {
            cache.entries.shift_remove(id);
            cache.entries.insert(id.to_owned(), value.unbind());
            if cache.entries.len() > cache.capacity {
                cache.entries.shift_remove_index(0);
            }
        } else if let Some(i) = cache.entries.get_index_of(id) {
            let last = cache.entries.len() - 1;
            cache.entries.move_index(i, last);
        }
        Ok(())
    }
}

#[pymethods]
impl ChatIndexes {
    #[new]
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            generation: 0,
            entries: IndexMap::new(),
        }
    }
    fn __contains__(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }
    fn forget(&mut self, id: &str) {
        self.entries.shift_remove(id);
        self.generation = self.generation.wrapping_add(1);
    }

    fn tables<'py>(
        slf: &Bound<'py, Self>,
        state: &Obj<'py>,
        max_name: usize,
    ) -> PyResult<Bound<'py, Tables>> {
        let py = state.py();
        let lease = &lease_of(state)?;
        let id = state.getattr("chat_id")?;
        let id: &str = id.extract()?;
        let (generation, cached) = Self::lookup(slf, id, lease)?;
        let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
        if let Some(cached) = cached.map(|c| c.cast_into::<Tables>()).transpose()?
            && cached.get().table.bind(py).eq(&table)?
        {
            Self::publish(slf, generation, id, lease, None)?;
            return Ok(cached);
        }
        let table = table.copy()?;
        let native = Py::new(py, Surrogates::new(py, &table, max_name)?)?;
        let built = Bound::new(
            py,
            Tables {
                table: table.unbind(),
                native,
            },
        )?;
        Self::publish(slf, generation, id, lease, Some(built.clone().into_any()))?;
        Ok(built)
    }

    fn leaks<'py>(
        slf: &Bound<'py, Self>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        build: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let opened = crate::entities::edits::bindings::open_values(state, settings)?;
        let lease = &lease_of(state)?;
        let id = state.getattr("chat_id")?;
        let id: &str = id.extract()?;
        let (generation, cached) = Self::lookup(slf, id, lease)?;
        let snapshot = leak_snapshot(state, settings, &opened)?;
        let (index, reused) =
            leak_update(&snapshot, cached.map(|c| c.extract()).transpose()?, build)?;
        let entry = if reused {
            None
        } else {
            Some((snapshot, &index).into_pyobject(slf.py())?.into_any())
        };
        Self::publish(slf, generation, id, lease, entry)?;
        Ok(index)
    }
}

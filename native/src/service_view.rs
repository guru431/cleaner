//! Views perform a new policy check on every snapshot. The cache stores
//! hashes, offsets and entity IDs only. Never hold its mutex across Python
//! callbacks: checking another chat must not wait on a model or the database.
use super::{Dict, List, Obj, changed, flag, request_counts};
use indexmap::IndexMap;
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Mutex};

type Key = [u8; 32];
type Leak = (usize, usize, Option<String>);

#[derive(Default)]
struct Results {
    leaks: IndexMap<Key, Vec<Leak>>,
    total: usize,
    stale: IndexMap<Key, bool>,
}

#[pyclass(frozen)]
struct ViewCache(Mutex<Results>);

fn fingerprint(inputs: &[u8], value: &[u8]) -> Key {
    Sha256::new()
        .chain_update(inputs)
        .chain_update(value)
        .finalize()
        .into()
}

#[pymethods]
impl ViewCache {
    #[new]
    fn new() -> Self {
        Self(Mutex::default())
    }
}

impl ViewCache {
    #[allow(clippy::too_many_arguments)]
    fn check<'py>(
        &self,
        text: &Obj<'py>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        inputs: &[u8],
        check: &Obj<'py>,
        leak: &Obj<'py>,
        limit: usize,
        max_found: usize,
    ) -> PyResult<List<'py>> {
        let py = text.py();
        let key = fingerprint(inputs, text.extract::<&str>()?.as_bytes());
        let cached = {
            let mut data = self.0.lock().unwrap();
            let rows = &mut data.leaks;
            rows.get_index_of(&key).map(|pos| {
                rows.move_index(pos, rows.len() - 1);
                rows[&key].clone()
            })
        };
        if let Some(entries) = cached {
            let found = PyList::empty(py);
            for row in entries {
                found.append(leak.call1(row)?)?;
            }
            return Ok(found);
        }
        let found = check
            .call1((text, state, settings))?
            .cast_into::<PyList>()?;
        if found.len() <= max_found && limit > 0 {
            let mut records: Vec<Leak> = Vec::with_capacity(found.len());
            for hit in &found {
                records.push((
                    hit.getattr("start")?.extract()?,
                    hit.getattr("end")?.extract()?,
                    hit.getattr("entity_id")?.extract()?,
                ));
            }
            let mut data = self.0.lock().unwrap();
            // The same scan may have completed concurrently.
            if let Some(old) = data.leaks.shift_remove(&key) {
                data.total -= old.len();
            }
            data.total += records.len();
            data.leaks.insert(key, records);
            while data.leaks.len() > limit || data.total > max_found {
                if let Some((_, old)) = data.leaks.shift_remove_index(0) {
                    data.total -= old.len();
                }
            }
        }
        Ok(found)
    }

    fn stale(
        &self,
        inputs: &[u8],
        record: &[u8],
        verify: impl FnOnce() -> PyResult<Option<bool>>,
        limit: usize,
    ) -> PyResult<bool> {
        let key = fingerprint(inputs, record);
        {
            let mut data = self.0.lock().unwrap();
            let rows = &mut data.stale;
            if let Some(pos) = rows.get_index_of(&key) {
                rows.move_index(pos, rows.len() - 1);
                return Ok(rows[&key]);
            }
        }
        let Some(stale) = verify()? else {
            // A detector failure blocks the view but must not be cached.
            return Ok(true);
        };
        let mut data = self.0.lock().unwrap();
        data.stale.insert(key, stale);
        while data.stale.len() > limit {
            data.stale.shift_remove_index(0);
        }
        Ok(stale)
    }
}

fn selected<'py>(
    repo: &Obj<'py>,
    chat: &str,
    id: Option<&str>,
    include_history: bool,
) -> PyResult<List<'py>> {
    let Some(id) = id else {
        return Ok(repo.call_method1("items", (chat,))?.cast_into::<PyList>()?);
    };
    let item = repo.call_method1("item", (chat, id))?;
    let items = PyList::empty(repo.py());
    if item.is_none() {
        return Ok(items);
    }
    if include_history
        && item.getattr("kind")?.eq("answer")?
        && !item.getattr("meta")?.contains("in_request")?
    {
        // Old answers have no persisted count. Only the history up to
        // this answer contributes, and no earlier item is displayed.
        let seq = item.getattr("seq")?;
        for old in repo.call_method1("items", (chat,))?.try_iter()? {
            let old = old?;
            if old.getattr("seq")?.le(&seq)? {
                items.append(old)?;
            }
        }
    } else {
        items.append(item)?;
    }
    Ok(items)
}

// Capture both inputs under the same lock, then do the expensive work
// without excluding other repository users. Revalidate under the lock
// immediately before the action that consumes the view.
#[pyfunction]
pub(super) fn prepare_chat_view<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: Option<&str>,
) -> PyResult<(i64, Obj<'py>, Obj<'py>)> {
    let repo = service.getattr("repo")?;
    let (version, enabled) = {
        let _lock = crate::storage::lock(&repo)?;
        (
            repo.call_method1("chat_version", (chat,))?.extract()?,
            service.call_method1("_enabled", (chat,))?,
        )
    };
    Ok((version, enabled, service.call_method1("view", (chat, id))?))
}

#[pyfunction]
pub(super) fn validate_chat_view(
    service: &Obj<'_>,
    chat: &str,
    id: Option<&str>,
    version: i64,
    enabled: &Obj<'_>,
    view: &Obj<'_>,
) -> PyResult<()> {
    let repo = service.getattr("repo")?;
    let rows = selected(&repo, chat, id, false)?;
    let entries = view.getattr("items")?.cast_into::<PyList>()?;
    if repo.call_method1("chat_version", (chat,))?.ne(version)?
        || service.call_method1("_enabled", (chat,))?.ne(enabled)?
        || view
            .getattr("settings")?
            .ne(repo.call_method0("settings")?)?
        || entries.len() != rows.len()
    {
        return changed(service.py());
    }
    for (entry, item) in entries.iter().zip(rows.iter()) {
        if entry.getattr("item")?.ne(item)? {
            return changed(service.py());
        }
    }
    Ok(())
}

fn marks<'py>(meta: &Dict<'py>, key: &str, segment: &Obj<'py>) -> PyResult<List<'py>> {
    let list = PyList::empty(meta.py());
    if let Some(values) = meta.get_item(key)? {
        for row in values.try_iter()? {
            list.append(segment.call((), Some(row?.cast::<PyDict>()?))?)?;
        }
    }
    Ok(list)
}

struct ViewInputs<'py> {
    inputs: [u8; 64],
    denied: HashSet<String>,
    patterns: Option<String>,
    encode: Obj<'py>,
    cache: Bound<'py, ViewCache>,
    limit: usize,
    max_found: usize,
}

impl<'py> ViewInputs<'py> {
    fn new(service: &Obj<'py>, state: &Obj<'py>, settings: &Obj<'py>) -> PyResult<Self> {
        let py = service.py();
        let classes = py.import("cleaner.service")?;
        // Hash the full serialized state and settings. Repr truncates long
        // regular expressions, so it cannot identify cache entries.
        let encode = py.import("pickle")?.getattr("dumps")?;
        let mut inputs = [0; 64];
        let raw_state = crate::codec::encode_state(state)?;
        let raw_settings = encode.call1((settings,))?;
        inputs[..32].copy_from_slice(&Sha256::digest(raw_state.as_slice()));
        inputs[32..].copy_from_slice(&Sha256::digest(raw_settings.extract::<&[u8]>()?));
        let mut denied = HashSet::new();
        for (kind, policy) in settings.getattr("policies")?.cast::<PyDict>()?.iter() {
            if policy.eq("block")? {
                denied.insert(kind.extract()?);
            }
        }
        Ok(Self {
            inputs,
            denied,
            patterns: super::patterns(settings)?
                .call_method1("get", ("pattern_digest",))?
                .extract()?,
            encode,
            cache: service.getattr("_view_cache")?.cast_into::<ViewCache>()?,
            limit: classes.getattr("_VIEW_RESULTS")?.extract()?,
            max_found: classes.getattr("_VIEW_FOUND")?.extract()?,
        })
    }

    fn stale(
        &self,
        service: &Obj<'py>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        item: &Obj<'py>,
    ) -> PyResult<bool> {
        let py = service.py();
        if item
            .getattr("meta")?
            .call_method1("get", ("pattern_digest",))?
            .eq(&self.patterns)?
        {
            return Ok(false);
        }
        let chat = state.getattr("chat_id")?;
        let lease = state.getattr("cache_lease")?;
        if !lease.is_none() && !lease.getattr("active")?.is_truthy()? {
            return Err(PyKeyError::new_err(chat.extract::<String>()?));
        }
        let enabled = service.call_method1("_enabled", (chat,))?;
        let (layers, _) = super::cached(item, enabled.cast::<PyDict>()?)?;
        let sanitized = item.getattr("sanitized")?;
        let key = self.encode.call1(((
            item.getattr("id")?,
            item.getattr("original")?,
            &sanitized,
            item.getattr("strict_config")?,
            layers.getattr("cached")?,
        ),))?;
        self.cache.get().stale(
            &self.inputs,
            key.extract()?,
            || {
                let copy = py.import("copy")?.call_method1("deepcopy", (state,))?;
                let result = match super::input::clean(&copy, item, settings, &layers) {
                    Err(e)
                        if e.is_instance_of::<PyValueError>(py)
                            || e.matches(
                                py,
                                py.import("cleaner.service")?.getattr("DetectorError")?,
                            )? =>
                    {
                        return Ok(None);
                    }
                    other => other?,
                };
                Ok(Some(
                    result.getattr("sanitized")?.ne(sanitized)?
                        || result.getattr("blocked")?.is_truthy()?
                        || result.getattr("blocked_surrogates")?.is_truthy()?,
                ))
            },
            self.limit,
        )
    }

    fn check(
        &self,
        service: &Obj<'py>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        item: &Obj<'py>,
    ) -> PyResult<InputView> {
        let py = item.py();
        let classes = py.import("cleaner.service")?;
        let text = item.getattr("sanitized")?;
        let text = if text.is_none() {
            pyo3::types::PyString::new(py, "").into_any()
        } else {
            text
        };
        let leaks = self.cache.get().check(
            &text,
            state,
            settings,
            &self.inputs,
            &py.import("cleaner.core.leakcheck")?.getattr("check")?,
            &classes.getattr("Leak")?,
            self.limit,
            self.max_found,
        )?;
        let blocked = super::blocked_input(
            item,
            state.getattr("entities")?.cast::<PyDict>()?,
            &self.denied,
            &classes.getattr("EntityType")?,
            state,
            settings,
        )?;
        let stale = self.stale(service, state, settings, item)?;
        Ok(InputView::new(
            item.clone().unbind(),
            leaks.unbind(),
            blocked.unbind(),
            stale,
        ))
    }
}

pub(super) fn chat_view<'py>(owner: &Obj<'py>, chat: &str, id: Option<&str>) -> PyResult<Obj<'py>> {
    let py = owner.py();
    let repo = owner.getattr("repo")?;
    let state = &repo.call_method1("load_state", (chat,))?.get_item(0)?;
    let settings = &repo.call_method0("settings")?;
    let inputs = ViewInputs::new(owner, state, settings)?;
    let service = py.import("cleaner.service")?;
    let restore = py.import("cleaner.core.restore")?;
    let result_type = restore.getattr("RestoreResult")?;
    let segment_type = restore.getattr("Segment")?;
    let views = PyList::empty(py);
    let mut restorer: Option<Obj> = None;
    let mut reconstruct = |original: &Obj<'py>| -> PyResult<Obj<'py>> {
        let worker = match &restorer {
            Some(worker) => worker,
            None => restorer.insert(
                service
                    .getattr("restore_answers")?
                    .call((state, settings), Some(&fields!(py, "raw_marks" => true)))?,
            ),
        };
        worker.call1((original,))
    };
    let items = selected(&repo, chat, id, true)?;
    let counts = request_counts(&items, &PyTuple::empty(py), None)?;
    for (item, count) in items.iter().zip(counts) {
        if let Some(id) = id
            && item.getattr("id")?.ne(id)?
        {
            continue;
        }
        if item.getattr("kind")?.eq("input")? {
            let entry = if item.getattr("status")?.eq("done")? {
                inputs.check(owner, state, settings, &item)?
            } else {
                InputView::new(
                    item.unbind(),
                    PyList::empty(py).unbind(),
                    PyList::empty(py).unbind(),
                    false,
                )
            };
            views.append(entry)?;
            continue;
        }
        let source = item.getattr("source")?;
        let original = item.getattr("original")?;
        let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
        let in_request = meta.call_method1("get", ("in_request", count))?;
        let result = if source.eq("studio_manual")? || flag(&meta, "restored_edited")? {
            let counters = meta
                .get_item("revised_counts")?
                .or(meta.get_item("received_counts")?)
                .map(|v| v.cast::<PyDict>()?.copy())
                .transpose()?
                .unwrap_or_else(|| PyDict::new(py));
            counters.set_item("in_request", in_request)?;
            counters.set_item("unknown", meta.call_method1("get", ("unknown", 0))?)?;
            let text = item
                .getattr("sanitized")?
                .extract::<Option<String>>()?
                .unwrap_or_default();
            if !source.eq("local")? && !meta.contains("restored_segments")? {
                let restored = reconstruct(&original)?;
                let spans = restore.getattr("retained_segments")?.call1((
                    restored.getattr("text")?,
                    &text,
                    restored.getattr("segments")?,
                ))?;
                result_type.call1((text, spans, counters, restored.getattr("raw_segments")?))?
            } else {
                result_type.call1((
                    text,
                    marks(&meta, "restored_segments", &segment_type)?,
                    counters,
                    marks(&meta, "raw_segments", &segment_type)?,
                ))?
            }
        } else if source.eq("local")? {
            // Local answers contain originals. Restoring apparent labels can
            // corrupt an unrelated IP address, even on a later policy change.
            result_type.call1((original, PyList::empty(py), PyDict::new(py)))?
        } else {
            let result = reconstruct(&original)?;
            result
                .getattr("counters")?
                .set_item("in_request", in_request)?;
            result
        };
        views.append(AnswerView::new(item.unbind(), result.unbind()))?;
    }
    Ok(Bound::new(
        py,
        ChatView::new(
            state.clone().unbind(),
            settings.clone().unbind(),
            views.unbind(),
        ),
    )?
    .into_any())
}

#[pyclass(module = "cleaner.service", get_all, set_all)]
struct InputView {
    item: Py<PyAny>,
    leaks: Py<PyList>,
    blocked: Py<PyList>,
    stale: bool,
}

#[pymethods]
impl InputView {
    #[new]
    #[pyo3(signature=(item, leaks, blocked, stale=false))]
    fn new(item: Py<PyAny>, leaks: Py<PyList>, blocked: Py<PyList>, stale: bool) -> Self {
        Self {
            item,
            leaks,
            blocked,
            stale,
        }
    }

    // Review is advisory. A stale input, a leak or any blocked span always
    // takes priority, including when a previous revision was reviewed.
    #[getter]
    fn readiness(&self, py: Python<'_>) -> PyResult<&'static str> {
        let item = self.item.bind(py);
        Ok(match item.getattr("status")?.extract::<&str>()? {
            "running" | "queued" => "processing",
            "done"
                if self.stale
                    || !self.leaks.bind(py).is_empty()
                    || !self.blocked.bind(py).is_empty() =>
            {
                "blocked"
            }
            "done" if item.getattr("reviewed_at")?.is_truthy()? => "reviewed",
            "done" => "review",
            _ => "failed",
        })
    }

    #[getter]
    fn deliverable(&self, py: Python<'_>) -> PyResult<bool> {
        Ok(matches!(self.readiness(py)?, "reviewed" | "review"))
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.stale == other.stale
            && self.item.bind(py).eq(other.item.bind(py))?
            && self.leaks.bind(py).eq(other.leaks.bind(py))?
            && self.blocked.bind(py).eq(other.blocked.bind(py))?)
    }
}

#[pyclass(module = "cleaner.service", get_all, set_all)]
struct AnswerView {
    item: Py<PyAny>,
    result: Py<PyAny>,
}

#[pymethods]
impl AnswerView {
    #[new]
    fn new(item: Py<PyAny>, result: Py<PyAny>) -> Self {
        Self { item, result }
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.item.bind(py).eq(other.item.bind(py))?
            && self.result.bind(py).eq(other.result.bind(py))?)
    }
}

#[pyclass(module = "cleaner.service", get_all, set_all)]
struct ChatView {
    state: Py<PyAny>,
    settings: Py<PyAny>,
    items: Py<PyList>,
}

#[pymethods]
impl ChatView {
    #[new]
    fn new(state: Py<PyAny>, settings: Py<PyAny>, items: Py<PyList>) -> Self {
        Self {
            state,
            settings,
            items,
        }
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.state.bind(py).eq(other.state.bind(py))?
            && self.settings.bind(py).eq(other.settings.bind(py))?
            && self.items.bind(py).eq(other.items.bind(py))?)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(prepare_chat_view, m)?)?;
    m.add_class::<InputView>()?;
    m.add_class::<AnswerView>()?;
    m.add_class::<ChatView>()?;
    m.add_class::<ViewCache>()?;
    m.add_function(wrap_pyfunction!(validate_chat_view, m)?)?;
    Ok(())
}

//! Views perform a new policy check on every snapshot. The cache stores
//! hashes, offsets and entity IDs only. Never hold its mutex across Python
//! callbacks: checking another chat must not wait on a model or the database.
use super::{Dict, List, Obj, changed, flag, request_counts};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use sha2::{Digest, Sha256};
use std::sync::Mutex;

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
        verify: &Obj<'_>,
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
        let Some(stale) = verify.call0()?.extract::<Option<bool>>()? else {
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

#[pyfunction]
fn validate_chat_view(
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

#[pyfunction]
fn chat_view<'py>(
    repo: &Obj<'py>,
    chat: &str,
    id: Option<&str>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    check_input: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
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
    let items = selected(repo, chat, id, true)?;
    let counts = request_counts(&items, &PyTuple::empty(py), None)?;
    for (item, count) in items.iter().zip(counts) {
        if let Some(id) = id
            && item.getattr("id")?.ne(id)?
        {
            continue;
        }
        if item.getattr("kind")?.eq("input")? {
            let entry = if item.getattr("status")?.eq("done")? {
                check_input.call1((item,))?
            } else {
                service
                    .getattr("InputView")?
                    .call1((item, PyList::empty(py), PyList::empty(py)))?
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
        views.append(service.getattr("AnswerView")?.call1((item, result))?)?;
    }
    service.getattr("ChatView")?.call1((state, settings, views))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ViewCache>()?;
    m.add_function(wrap_pyfunction!(chat_view, m)?)?;
    m.add_function(wrap_pyfunction!(validate_chat_view, m)?)?;
    Ok(())
}

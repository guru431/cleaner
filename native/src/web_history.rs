//! Agent history for an already authorized chat. Bound the number of
//! decrypted receipts kept when paging through a filtered result.
use super::{Dict, Obj, admin::http_error};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};
use std::collections::HashSet;

fn offset(raw: &str) -> usize {
    if raw.len() < 9 && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse().unwrap_or_default()
    } else {
        0
    }
}

fn matches_receipt(record: &Obj<'_>, filter: &str) -> PyResult<bool> {
    if filter == "held" {
        for (_, n) in record.get_item("withheld")?.cast::<PyDict>()?.iter() {
            if n.is_truthy()? {
                return Ok(true);
            }
        }
        Ok(false)
    } else {
        Ok(record.get_item("status")?.ge(300)?
            && record.call_method1("get", ("delivery",))?.eq("not_sent")? == (filter == "refused"))
    }
}

fn filtered<'py>(
    repo: &Obj<'py>,
    chat: &str,
    reason: &str,
    start: usize,
    size: usize,
) -> PyResult<Bound<'py, PyList>> {
    if reason.is_empty() {
        return Ok(repo
            .call_method1("agent_receipts", (chat, start, size + 1))?
            .cast_into::<PyList>()?);
    }
    let results = PyList::empty(repo.py());
    let mut skipped = 0;
    let mut cursor = 0;
    loop {
        let batch = repo.call_method1("agent_receipts", (chat, cursor, size))?;
        for record in batch.try_iter()? {
            let record = record?;
            if !matches_receipt(&record, reason)? {
                continue;
            }
            if skipped < start {
                skipped += 1;
            } else {
                results.append(record)?;
                if results.len() > size {
                    return Ok(results);
                }
            }
        }
        if batch.len()? < size {
            return Ok(results);
        }
        cursor += size;
    }
}

fn blocks(record: &Obj<'_>) -> PyResult<Vec<(String, String)>> {
    record
        .get_item("blocks")?
        .try_iter()?
        .map(|block| {
            let block = block?;
            Ok((
                block.get_item("direction")?.extract()?,
                block.get_item("digest")?.extract()?,
            ))
        })
        .collect()
}

#[pyfunction]
pub(super) fn ledger_view<'py>(
    repo: &Obj<'py>,
    chat: &str,
    query: &Obj<'py>,
    size: usize,
) -> PyResult<(Dict<'py>, Obj<'py>)> {
    if size == 0 || size >= i64::MAX as usize {
        return Err(pyo3::exceptions::PyValueError::new_err("invalid page size"));
    }
    let py = repo.py();
    let get = |key: &str| query.call_method1("get", (key, ""))?.extract::<String>();
    let selected_id = get("request")?;
    let compare_id = get("compare")?;
    let every = get("open")? == "1" && selected_id.is_empty();
    let page = if every { 0 } else { offset(&get("offset")?) };
    let start = offset(&get("receipts")?);
    let mut reason = get("reason")?;
    if !matches!(reason.as_str(), "held" | "broken" | "refused") {
        reason.clear();
    }
    let receipts = filtered(repo, chat, &reason, start, size)?;
    let receipt = |id: &str| -> PyResult<Obj<'py>> {
        let data = repo.call_method1("agent_receipt", (chat, id))?;
        if !id.is_empty() && !data.is_truthy()? {
            return Err(http_error(py, 404, "Квитанция не найдена")?);
        }
        Ok(data)
    };
    let selected = receipt(&selected_id)?;
    let compare = receipt(&compare_id)?;
    let mut changes = None;
    let (shown, more) = if selected.is_truthy()? {
        let list = blocks(&selected)?;
        if compare.is_truthy()? {
            let previous: HashSet<_> = blocks(&compare)?.into_iter().collect();
            changes = Some(
                list.iter()
                    .enumerate()
                    .filter(|(_, pair)| !previous.contains(*pair))
                    .map(|(i, _)| i + 1)
                    .collect::<Vec<_>>(),
            );
        }
        let shown = PyList::empty(py);
        let conversation = selected.get_item("conversation")?;
        let timestamp = selected.get_item("time")?;
        for direction in ["in", "out"] {
            let keys = list
                .iter()
                .filter(|(dir, _)| dir == direction)
                .map(|(_, digest)| digest.as_str())
                .collect::<Vec<_>>();
            let entries = repo
                .call_method1("ledger_get", (chat, &conversation, direction, &keys))?
                .cast_into::<PyDict>()?;
            for key in keys {
                if let Some(entry) = entries.get_item(key)? {
                    shown.append((entry, &timestamp))?;
                }
            }
        }
        (shown, false)
    } else {
        let limit = if every { -1_i64 } else { size as i64 + 1 };
        let shown = repo
            .call_method1("ledger_page", (chat, page, limit))?
            .cast_into::<PyList>()?;
        let more = !every && shown.len() > size;
        (
            if more {
                shown.get_slice(0, size)
            } else {
                shown
            },
            more,
        )
    };
    let view = PyDict::new(py);
    view.set_item("receipts", receipts.get_slice(0, size))?;
    view.set_item("next_receipts", receipts.len() > size)?;
    view.set_item("receipt_offset", start)?;
    view.set_item("reason", reason)?;
    view.set_item("selected_request", selected)?;
    view.set_item("compare", compare)?;
    view.set_item("changes", changes)?;
    view.set_item("every", every)?;
    view.set_item("more", more)?;
    view.set_item("offset", page)?;
    view.set_item("step", size)?;
    Ok((view, shown.into_any()))
}

#[pyfunction]
pub(super) fn ledger_opened(
    nodes: &Obj<'_>,
    state: &Obj<'_>,
    settings: &Obj<'_>,
    strings: &Obj<'_>,
    check: &Obj<'_>,
) -> PyResult<Vec<bool>> {
    let py = nodes.py();
    let sep = PyString::new(py, "\n\n");
    let values = PyList::empty(py);
    let mut starts = Vec::new();
    let mut position = 0;
    for node in nodes.try_iter()? {
        let text = sep.call_method1("join", (strings.call1((node?,))?,))?;
        starts.push(position);
        position += text.len()? + 2;
        values.append(text)?;
    }
    let mut opened = vec![false; starts.len()];
    if !opened.is_empty() {
        let text = sep.call_method1("join", (values,))?;
        for leak in check.call1((text, state, settings))?.try_iter()? {
            let start = leak?.getattr("start")?.extract::<usize>()?;
            opened[starts.partition_point(|&offset| offset <= start) - 1] = true;
        }
    }
    Ok(opened)
}

#[pyfunction]
fn cancel_batch(state: &Obj<'_>, user: &str, batch: &str) -> PyResult<()> {
    let rows = state
        .getattr("repo")?
        .call_method1("recent_batches", (user, batch))?;
    let mut ids = HashSet::<String>::new();
    for row in rows.try_iter()? {
        let row = row?;
        if row.get_item("status")?.eq("queued")? {
            ids.insert(row.get_item("id")?.extract()?);
        }
    }
    for pool in state.getattr("job_pools")?.try_iter()? {
        let pool = pool?;
        for task in pool.call_method1("owned", (user,))?.try_iter()? {
            let task = task?;
            if matches!(task.get_item("kind")?.extract::<&str>()?, "file" | "text")
                && ids.contains(task.get_item("item_id")?.extract::<&str>()?)
            {
                pool.call_method1("cancel", (task.get_item("id")?, user))?;
            }
        }
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ledger_view, m)?)?;
    m.add_function(wrap_pyfunction!(ledger_opened, m)?)?;
    m.add_function(wrap_pyfunction!(cancel_batch, m)?)
}

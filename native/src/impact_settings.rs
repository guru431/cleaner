//! Preview and apply the same immutable settings delta. Changes point back
//! to the original rows, including historical dictionary entries without a type.
use super::{Dict, List, Obj, settings_events};
use crate::{impact, service::fields, storage};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

const STALE: &str = "Настройки изменились или подтверждение истекло: оцените влияние ещё раз";
const UNDO: &str = "settings.impact.undo";
const TTL: f64 = 600.0;
const MAX_PENDING: usize = 128;
const MAX_BYTES: usize = 64 * 1024 * 1024;
#[path = "impact_receipts.rs"]
mod receipts;

fn field<'py>(row: &Dict<'py>, key: &str) -> PyResult<Obj<'py>> {
    row.as_any().get_item(key)
}

fn flag(row: &Obj<'_>, key: &str) -> PyResult<bool> {
    row.call_method1("get", (key,))?.is_truthy()
}

#[pyfunction]
fn impact_snapshot<'py>(repo: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let policies = PyDict::new(py);
    for (ty, policy) in repo.call_method0("policies")?.cast::<PyDict>()?.iter() {
        policies.set_item(ty.getattr("value")?, policy.getattr("value")?)?;
    }
    let rows = PyList::empty(py);
    for row in repo.call_method0("dictionary")?.try_iter()? {
        let row = row?;
        let entry = PyDict::new(py);
        for name in ["id", "list", "value", "comment", "inflect", "created_at"] {
            entry.set_item(name, row.getattr(name)?)?;
        }
        let kind = row.getattr("type")?;
        entry.set_item(
            "type",
            if kind.is_none() {
                kind
            } else {
                kind.getattr("value")?
            },
        )?;
        entry.set_item("aliases", row.getattr("aliases")?.extract::<Vec<String>>()?)?;
        rows.append(entry)?;
    }
    Ok(fields!(py, "policies" => policies, "dictionary" => rows))
}

fn diff_rows(rows: &List<'_>) -> PyResult<Vec<impact::Row>> {
    rows.iter()
        .map(|r| {
            Ok((
                r.get_item("id")?.extract()?,
                r.get_item("aliases")?.extract()?,
                r.get_item("comment")?.extract()?,
                flag(&r, "inflect")?,
            ))
        })
        .collect()
}

fn select<'py>(rows: &List<'py>, positions: Vec<usize>) -> PyResult<List<'py>> {
    let result = PyList::empty(rows.py());
    for i in positions {
        result.append(rows.get_item(i)?)?;
    }
    Ok(result)
}

#[pyfunction]
fn impact_listed<'py>(before: &Dict<'py>, config: &Dict<'py>) -> PyResult<Dict<'py>> {
    let py = before.py();
    let old = field(before, "dictionary")?.cast_into::<PyList>()?;
    let new = field(config, "dictionary")?.cast_into::<PyList>()?;
    let left = diff_rows(&old)?;
    let right = diff_rows(&new)?;
    let was = field(before, "policies")?.extract()?;
    let will = field(config, "policies")?.extract()?;
    let (removed, added, edited, policies) =
        py.detach(|| impact::compare(&left, &right, &was, &will));
    let pairs = PyList::empty(py);
    for (i, j) in edited {
        pairs.append((old.get_item(i)?, new.get_item(j)?))?;
    }
    Ok(
        fields!(py, "removed" => select(&old, removed)?, "added" => select(&new, added)?,
        "edited" => pairs, "policies" => policies),
    )
}

fn entries(rows: &List<'_>) -> PyResult<Vec<impact::Entry>> {
    rows.iter()
        .map(|row| {
            Ok((
                row.get_item("id")?.extract()?,
                row.get_item("list")?.extract()?,
                row.get_item("value")?.extract()?,
                row.call_method1("get", ("created_at",))?
                    .extract::<Option<String>>()?
                    .unwrap_or_default(),
            ))
        })
        .collect()
}

#[pyfunction]
fn impact_change<'py>(
    before: &Dict<'py>,
    operation: &Dict<'py>,
    prior: Option<&Dict<'py>>,
) -> PyResult<Dict<'py>> {
    let py = before.py();
    let policies = field(before, "policies")?.cast::<PyDict>()?.copy()?;
    let mut rows = field(before, "dictionary")?
        .call_method0("copy")?
        .cast_into::<PyList>()?;
    let current = rows.len();
    match field(operation, "kind")?.extract::<&str>()? {
        "policies" => {
            policies.call_method1("update", (field(operation, "policies")?,))?;
        }
        "add" => {
            rows.call_method1("extend", (field(operation, "rows")?,))?;
            let entries = entries(&rows)?;
            let import = flag(operation, "import")?;
            let indices = py
                .detach(|| impact::add_unique(&entries, current, import))
                .ok_or_else(|| PyValueError::new_err("Такое значение уже есть в этом списке"))?;
            rows = select(&rows, indices)?;
        }
        "delete" => {
            let id = field(operation, "id")?;
            let retained = PyList::empty(py);
            for row in &rows {
                if row.get_item("id")?.ne(&id)? {
                    retained.append(row)?;
                }
            }
            rows = retained;
        }
        "edit" => {
            let changed = field(operation, "row")?;
            let id = changed.get_item("id")?;
            let mut found = false;
            for (i, row) in rows.iter().enumerate() {
                if row.get_item("id")?.eq(&id)? {
                    rows.set_item(i, &changed)?;
                    found = true;
                }
            }
            if !found {
                return Err(PyValueError::new_err("Запись не найдена"));
            }
        }
        "undo" => {
            let prior =
                prior.ok_or_else(|| PyValueError::new_err("Предыдущей конфигурации нет"))?;
            if prior.contains("dictionary")? {
                return Ok(prior.clone()); // complete snapshots from older installations
            }
            let added: HashSet<String> = field(prior, "added")?
                .extract::<Vec<_>>()?
                .into_iter()
                .collect();
            let removed = field(prior, "removed")?;
            rows.call_method1("extend", (&removed,))?;
            if let Some(edited) = prior.get_item("edited")? {
                rows.call_method1("extend", (edited,))?;
            }
            let removed = removed.len()?;
            let entries = entries(&rows)?;
            let indices = py
                .detach(|| impact::undo(&entries, current, removed, &added))
                .ok_or_else(|| PyValueError::new_err("Предыдущей конфигурации нет"))?;
            rows = select(&rows, indices)?;
            // Keep unrelated edits made since the original confirmation.
            for (name, pair) in field(prior, "policies")?.cast::<PyDict>()?.iter() {
                if policies
                    .call_method1("get", (&name,))?
                    .eq(pair.get_item(1)?)?
                {
                    policies.set_item(name, pair.get_item(0)?)?;
                }
            }
        }
        _ => return Err(PyValueError::new_err("Неизвестная правка настроек")),
    }
    Ok(fields!(py, "dictionary" => rows, "policies" => policies))
}

#[pyfunction]
fn impact_expire(pending: &Dict<'_>, now: f64) -> PyResult<usize> {
    let mut used = 0;
    let mut expired = vec![];
    for (id, pair) in pending.iter() {
        if pair.get_item(0)?.extract::<f64>()? <= now {
            expired.push(id);
        } else {
            used += pair.get_item(1)?.len()?;
        }
    }
    for id in expired {
        pending.del_item(id)?;
    }
    Ok(used)
}

fn aliases<'py>(row: &Obj<'py>) -> PyResult<Bound<'py, PyTuple>> {
    let value = row.get_item("aliases")?;
    if let Ok(aliases) = value.cast::<PyList>() {
        Ok(aliases.to_tuple())
    } else {
        Ok(value.cast_into::<PyTuple>()?)
    }
}

fn impact_apply<'py>(
    repo: &Obj<'py>,
    user: &str,
    config: &Dict<'py>,
    changes: &Dict<'py>,
    imported: bool,
) -> PyResult<List<'py>> {
    let py = repo.py();
    let types = py.import("cleaner.core.types")?;
    let kind = types.getattr("EntityType")?;
    let policy = types.getattr("Policy")?;
    let name = "settings.impact.version";
    let version = repo.call_method1("setting", (name,))?;
    let version = if version.is_truthy()? {
        version
            .extract::<&str>()?
            .parse::<u64>()
            .map_err(|_| PyValueError::new_err("invalid settings version"))?
    } else {
        0
    };
    let next = version
        .checked_add(1)
        .ok_or_else(|| PyValueError::new_err("invalid settings version"))?;
    repo.call_method1("set_setting", (name, next.to_string()))?;
    repo.getattr("conn")?
        .call_method1("execute", ("DELETE FROM policies",))?;
    for (name, value) in field(config, "policies")?.cast::<PyDict>()?.iter() {
        repo.call_method1(
            "set_policy",
            (kind.call1((name,))?, policy.call1((value,))?),
        )?;
    }
    let removed = field(changes, "removed")?;
    for row in removed.try_iter()? {
        repo.call_method1("delete_dictionary", (row?.get_item("id")?,))?;
    }
    let stamps = repo.call_method0("dictionary_timestamps")?;
    let added = PyList::empty(py);
    for row in field(changes, "added")?.try_iter()? {
        let row = row?;
        let ty = row.get_item("type")?;
        let ty = if ty.is_truthy()? {
            kind.call1((ty,))?
        } else {
            py.None().into_bound(py)
        };
        let stamp = row.call_method1("get", ("created_at",))?;
        let stamp = if stamp.is_truthy()? {
            stamp
        } else {
            stamps.call_method0("__next__")?
        };
        let options = fields!(py, "entry_id" => row.get_item("id")?, "created_at" => stamp);
        let id = repo.call_method(
            "_insert_dictionary",
            (
                row.get_item("list")?,
                row.get_item("value")?,
                ty,
                aliases(&row)?,
                row.get_item("comment")?,
                flag(&row, "inflect")?,
            ),
            Some(&options),
        )?;
        added.append(id)?;
    }
    let edited = PyList::empty(py);
    for pair in field(changes, "edited")?.try_iter()? {
        let pair = pair?;
        edited.append(pair.get_item(0)?)?;
        let row = pair.get_item(1)?;
        repo.call_method1(
            "update_dictionary",
            (
                row.get_item("id")?,
                aliases(&row)?,
                row.get_item("comment")?,
                flag(&row, "inflect")?,
            ),
        )?;
    }
    let policies = PyDict::new(py);
    for row in field(changes, "policies")?.try_iter()? {
        let row = row?;
        policies.set_item(row.get_item(0)?, (row.get_item(1)?, row.get_item(2)?))?;
    }
    let undo = fields!(py, "added" => &added, "removed" => removed, "edited" => edited, "policies" => policies);
    let sealed = storage::seal_json(repo.getattr("global_key")?.extract()?, &undo, UNDO, true)?;
    repo.call_method1("set_setting", (UNDO, STANDARD.encode(sealed.as_bytes())))?;
    for event in settings_events(changes, imported)? {
        repo.call_method(
            "audit",
            (event.get_item(0)?, user),
            Some(event.get_item(1)?.cast::<PyDict>()?),
        )?;
    }
    repo.call_method(
        "audit",
        ("settings_changed", user),
        Some(&fields!(py, "section" => "shared", "action" => "preview_applied")),
    )?;
    Ok(added)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(impact_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(impact_listed, m)?)?;
    m.add_function(wrap_pyfunction!(impact_change, m)?)?;
    m.add_function(wrap_pyfunction!(impact_expire, m)?)?;
    receipts::register(m)?;
    Ok(())
}

//! Edits operate on one freshly loaded snapshot per attempt. Selection,
//! entity and occurrence checks must be repeated after a version conflict.
use super::{Dict, List, Obj, changed, flag, reject};
use crate::{detectors::orgs, text::normalize};
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PySet, PyTuple},
};
use std::collections::{BTreeSet, HashMap, HashSet};

fn input<'py>(items: &List<'py>, id: &str) -> PyResult<Option<Obj<'py>>> {
    for row in items {
        if row.getattr("id")?.eq(id)?
            && row.getattr("kind")?.eq("input")?
            && row.getattr("status")?.eq("done")?
        {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

fn split(
    state: &Obj<'_>,
    items: &List<'_>,
    args: &Bound<'_, PyTuple>,
    ops: &Obj<'_>,
) -> PyResult<()> {
    let py = state.py();
    let (id, selected, value): (String, Obj, Obj) = args.extract()?;
    let item = input(items, &id)?.ok_or_else(|| PyKeyError::new_err(id.clone()))?;
    let mut positions = HashMap::new();
    for span in item.getattr("spans")?.try_iter()? {
        let span = span?;
        let key = format!("{}:{}", span.get_item("start")?, span.get_item("end")?);
        positions.insert(key, span.get_item("entity_id")?.extract::<String>()?);
    }
    let chosen = selected.extract::<HashSet<String>>()?;
    if chosen.is_empty()
        || !(1..=200).contains(&value.len()?)
        || chosen.iter().any(|k| !positions.contains_key(k))
    {
        return reject(py, "Выберите вхождения и укажите имя для восстановления");
    }
    let owners: HashSet<_> = chosen.iter().map(|k| &positions[k]).collect();
    if owners.len() != 1 {
        return reject(py, "Выберите вхождения одной замены");
    }
    let owner = *owners.iter().next().unwrap();
    let entity = state.getattr("entities")?.get_item(owner)?;
    let kind = entity.getattr("type")?;
    if !kind.eq("PERSON")? {
        let forms = entity.getattr("forms")?.extract::<Vec<String>>()?;
        if !kind.eq("ORG")?
            || forms
                .iter()
                .map(|s| orgs::legal_form(s))
                .filter(|s| !s.is_empty())
                .collect::<HashSet<_>>()
                .len()
                < 2
        {
            return reject(
                py,
                "Выберите вхождения человека или организации с разными правовыми формами",
            );
        }
    }
    let mut count = 0;
    for row in items {
        if row.getattr("kind")?.eq("input")? {
            for span in row.getattr("spans")?.try_iter()? {
                count += usize::from(span?.get_item("entity_id")?.eq(owner)?);
            }
        }
    }
    if chosen.len() >= count {
        return reject(py, "Оставьте хотя бы одно вхождение под прежней заменой");
    }
    ops.call_method1("split_person", (state, id, selected, value, kind))?;
    Ok(())
}

fn change(
    state: &Obj<'_>,
    items: &List<'_>,
    action: &str,
    args: &Bound<'_, PyTuple>,
) -> PyResult<()> {
    let py = state.py();
    let ops = py.import("cleaner.core.entities.ops")?;
    if matches!(action, "merge" | "split" | "restore_value")
        && state.getattr("written")?.is_truthy()?
    {
        return reject(
            py,
            py.import("cleaner.service")?
                .getattr("_WRITTEN")?
                .extract()?,
        );
    }
    match action {
        "undo" => {
            ops.call_method1("revert", (state, args.get_item(0)?))?;
        }
        "refresh" => {}
        "mask" => {
            let (id, value, kind): (String, Obj, Obj) = args.extract()?;
            let cleaned = value.call_method0("strip")?;
            let Some(item) = input(items, &id)? else {
                return reject(py, "выделите фрагмент текста");
            };
            if !cleaned.is_truthy()? {
                return reject(py, "выделите фрагмент текста");
            }
            let original = item.getattr("original")?;
            if !normalize(original.extract()?).contains(&normalize(cleaned.extract()?)) {
                return reject(py, "такого фрагмента в тексте нет");
            }
            ops.call_method1("mask", (state, cleaned, kind))?;
        }
        "unmask" => {
            for value in args {
                ops.call_method1("unmask", (state, value))?;
            }
        }
        "retype" => {
            let (id, kind): (Obj, Obj) = args.extract()?;
            if state
                .getattr("entities")?
                .get_item(&id)?
                .getattr("key")?
                .extract::<&str>()?
                .starts_with("occurrence:")
            {
                return reject(
                    py,
                    "Для отдельного вхождения смена типа недоступна. Сначала отмените разделение или объедините его.",
                );
            }
            ops.call_method1("retype", (state, id, kind))?;
        }
        "split" => split(state, items, args, &ops)?,
        "merge" => {
            let (keep, drop): (Obj, Obj) = args.extract()?;
            let entities = state.getattr("entities")?;
            if entities
                .get_item(&keep)?
                .getattr("type")?
                .ne(entities.get_item(&drop)?.getattr("type")?)?
            {
                return reject(py, "объединять можно только сущности одного типа");
            }
            ops.call_method1("merge_entities", (state, keep, drop))?;
        }
        "restore_value" => {
            ops.call_method1(
                "set_restore_value",
                (state, args.get_item(0)?, args.get_item(1)?),
            )?;
        }
        _ => return Err(PyValueError::new_err("unknown edit")),
    }
    Ok(())
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn chat_edit<'py>(
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    on: &Dict<'py>,
    action: &str,
    args: &Bound<'py, PyTuple>,
    expected: &str,
    dry: bool,
    done: &Dict<'py>,
) -> PyResult<(Dict<'py>, Obj<'py>, Dict<'py>)> {
    let py = state.py();
    let service = py.import("cleaner.service")?;
    if !expected.is_empty()
        && service
            .getattr("_settings_digest")?
            .call1((settings, on))?
            .ne(expected)?
    {
        return changed(py);
    }
    done.clear();
    done.set_item("settings", settings)?;
    done.set_item("items", items)?;
    let before = PySet::empty(py)?;
    for rule in state.getattr("rules")?.try_iter()? {
        before.add(rule?)?;
    }
    if !dry && service.getattr("UNDOABLE")?.contains(action)? {
        done.set_item("before", service.getattr("state_to_json")?.call1((state,))?)?;
    }
    change(state, items, action, args)?;
    let added = PyDict::new(py);
    let masks = PyList::empty(py);
    for rule in state.getattr("rules")?.try_iter()? {
        let rule = rule?;
        if rule.getattr("action")?.eq("mask")? {
            let value = rule.getattr("value")?;
            let kind = rule.getattr("type")?;
            // Undo returns to rules that were checked when first applied.
            if action != "undo" && !before.contains(&rule)? {
                added.set_item(normalize(value.extract()?), &kind)?;
            }
            masks.append((value, kind))?;
        }
    }
    let ruled = service
        .getattr("resolve")?
        .call_method1("name_rules", (masks,))?;
    let ranks = PyDict::new(py);
    let strict = py.import("cleaner.core.types")?.getattr("STRICTNESS")?;
    for (kind, policy) in settings.getattr("policies")?.cast::<PyDict>()?.iter() {
        ranks.set_item(kind, strict.call_method1("get", (policy, 0))?)?;
    }
    Ok((added, ruled, ranks))
}

#[pyfunction]
fn edit_updates<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    done: &Dict<'py>,
    pairs: &List<'py>,
    leaks: usize,
    held: Option<&str>,
    check: &Obj<'py>,
) -> PyResult<List<'py>> {
    let py = state.py();
    if let Some(kind) = held {
        let policy = settings.getattr("policies")?.get_item(kind)?;
        let label = py
            .import("cleaner.service")?
            .getattr("_STRICT_POLICIES")?
            .get_item(policy)?;
        return reject(
            py,
            &format!(
                "Тип не изменён: значение найдено как {kind}, и политика этого типа («{label}») строже выбранного. Открыть значение можно, сняв с него замену"
            ),
        );
    }
    let updates = PyList::empty(py);
    let mut count = 0;
    for pair in pairs {
        let (old, fresh): (Obj, Obj) = pair.extract()?;
        let sanitized = old.getattr("sanitized")?;
        count += usize::from(fresh.getattr("sanitized")?.ne(&sanitized)?);
        let text = sanitized.extract::<Option<&str>>()?.unwrap_or_default();
        let mut opened: BTreeSet<_> = old
            .getattr("exposed")?
            .extract::<Vec<String>>()?
            .into_iter()
            .collect();
        for hit in check.call1((text, state, settings))?.try_iter()? {
            let entity = hit?.getattr("entity_id")?;
            if entity.is_truthy()? {
                opened.insert(entity.extract()?);
            }
        }
        fresh.setattr("exposed", opened.into_iter().collect::<Vec<_>>())?;
        updates.append(fresh)?;
    }
    done.set_item("pairs", pairs)?;
    done.set_item("leaks", leaks)?;
    done.set_item("changed", count)?;
    Ok(updates)
}

#[pyfunction]
fn preview_edit<'py>(
    repo: &Obj<'py>,
    chat: &str,
    action: &str,
    version: Option<i64>,
    on: &Dict<'py>,
    work: &Obj<'py>,
    done: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let service = py.import("cleaner.service")?;
    let (state, current): (Obj, i64) = repo.call_method1("load_state", (chat,))?.extract()?;
    if version.is_some_and(|v| v != current) {
        return changed(py);
    }
    let items = repo.call_method1("items", (chat,))?.cast_into::<PyList>()?;
    let settings = repo.call_method0("settings")?;
    let mut previous = vec![];
    let mut fixed = 0;
    if action == "restore_value" {
        let before = service
            .getattr("restore_answers")?
            .call1((&state, &settings))?;
        for item in &items {
            if item.getattr("kind")?.eq("answer")? && !item.getattr("source")?.eq("local")? {
                if item.getattr("source")?.eq("studio_manual")?
                    || flag(item.getattr("meta")?.cast::<PyDict>()?, "restored_edited")?
                {
                    fixed += 1;
                } else {
                    let original = item.getattr("original")?;
                    let old = before.call1((&original,))?.getattr("text")?;
                    previous.push((original, old));
                }
            }
        }
    }
    work.call1((&state, &items, &settings))?;
    let digest = service
        .getattr("_settings_digest")?
        .call1((&settings, on))?;
    let changes = service
        .getattr("_changes")?
        .call1((done.as_any().get_item("pairs")?, items))?;
    let preview = service.getattr("EditPreview")?.call(
        (
            action,
            format!("{current}.{digest}"),
            changes,
            done.as_any().get_item("leaks")?,
        ),
        Some(&fields!(py, "snapshots" => fixed)),
    )?;
    if !previous.is_empty() {
        let after = service
            .getattr("restore_answers")?
            .call1((state, settings))?;
        let mut changed = 0;
        for (original, old) in previous {
            let text = after.call1((original,))?.getattr("text")?;
            if text.ne(&old)? {
                changed += 1;
                if changed <= 3 {
                    preview
                        .getattr("examples")?
                        .cast::<PyList>()?
                        .append(service.getattr("_example")?.call1((old, text))?)?;
                }
            }
        }
        preview.setattr("answers", changed)?;
    }
    Ok(preview)
}

#[pyfunction]
fn undo_edit<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    version: &Obj<'py>,
    dry: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let classes = py.import("cleaner.service")?;
    let repo = service.getattr("repo")?;
    let snapshot = repo.call_method1("undo_snapshot", (chat,))?;
    let expected = || {
        classes
            .getattr("_edit_version")?
            .call1((version,))?
            .get_item(0)
    };
    if snapshot.is_none() {
        let stale = !version.is_none()
            && repo
                .call_method1("chat_version", (chat,))?
                .ne(expected()?)?;
        let message = if stale {
            "_UNDO_STALE"
        } else {
            "_NOTHING_TO_UNDO"
        };
        return reject(py, classes.getattr(message)?.extract()?);
    }
    let (before, kind, made, current): (Obj, Obj, Obj, Obj) = snapshot.extract()?;
    if made.ne(current)? {
        if !dry {
            repo.call_method1("clear_undo", (chat, made))?;
        }
        return reject(py, classes.getattr("_UNDO_STALE")?.extract()?);
    }
    if !version.is_none() && expected()?.ne(&made)? {
        return changed(py);
    }
    let target = if version.is_none() { &made } else { version };
    let result =
        service.call_method1("_edit", (chat, user, "undo", (before,), target, dry, &kind))?;
    if !result.is_none() {
        result.setattr("action", kind)?;
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_edit, m)?)?;
    m.add_function(wrap_pyfunction!(edit_updates, m)?)?;
    m.add_function(wrap_pyfunction!(preview_edit, m)?)?;
    m.add_function(wrap_pyfunction!(undo_edit, m)?)?;
    Ok(())
}

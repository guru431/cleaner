//! Edits operate on one freshly loaded snapshot per attempt. Selection,
//! entity and occurrence checks must be repeated after a version conflict.
use super::{Dict, List, Obj, changed, edits::replay_edit, flag, mutation::apply, reject};
use crate::{detectors::orgs, text::normalize};
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PySet, PyString, PyTuple},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) const UNDOABLE: &[(&str, &str)] = &[
    ("split", "разделение человека по вхождениям"),
    ("mask", "скрыть значение во всём чате"),
    ("unmask", "снять замену во всём чате"),
    ("retype", "сменить тип"),
    ("merge", "присоединить сущность"),
    ("restore_value", "значение при восстановлении"),
];
const UNDO_STALE: &str = "Отменить последнюю правку нельзя: после неё в чате записано новое — текст, ответ, отправка, очистка заново. Снимок до правки этого не содержит, и отмена потеряла бы новые замены. Измените правило заново";
const NOTHING_TO_UNDO: &str = "Отменять нечего: последнюю правку уже отменили или правок не было";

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
            "в чате агента разные написания — разные замены: объединять и менять значение нельзя",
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

// A submitted preview binds a chat version to the settings used for it.
// The web layer and the service accept exactly the same format.
pub(crate) fn edit_revision(raw: &str) -> Option<(i64, &str)> {
    let (version, digest) = raw.split_once('.')?;
    if !(1..=18).contains(&version.len())
        || !version.bytes().all(|c| c.is_ascii_digit())
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some((version.parse().ok()?, digest))
}

fn version(value: &Obj<'_>) -> PyResult<(Option<i64>, String)> {
    let py = value.py();
    if !value.is_instance_of::<PyString>() {
        return Ok((value.extract()?, String::new()));
    }
    let Some((number, digest)) = edit_revision(value.extract()?) else {
        return changed(py);
    };
    Ok((Some(number), digest.to_owned()))
}

fn fingerprint(settings: &Obj<'_>, on: &Dict<'_>) -> PyResult<String> {
    let py = settings.py();
    let data = py
        .import("dataclasses")?
        .call_method1("asdict", (settings,))?;
    let options =
        fields!(py, "sort_keys" => true, "default" => py.import("builtins")?.getattr("sorted")?);
    let text = py
        .import("json")?
        .call_method("dumps", ((data, on),), Some(&options))?;
    Ok(format!(
        "{:x}",
        Sha256::digest(text.extract::<&str>()?.as_bytes())
    ))
}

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
) -> PyResult<List<'py>> {
    let py = state.py();
    if !expected.is_empty() && fingerprint(settings, on)? != expected {
        return changed(py);
    }
    done.clear();
    done.set_item("items", items)?;
    let before = PySet::empty(py)?;
    for rule in state.getattr("rules")?.try_iter()? {
        before.add(rule?)?;
    }
    if !dry && UNDOABLE.iter().any(|&(name, _)| name == action) {
        done.set_item("before", crate::codec::state_to_json(py, state)?)?;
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
    let ruled = py
        .import("cleaner.core.entities.resolve")?
        .call_method1("name_rules", (masks,))?;
    let ranks = PyDict::new(py);
    let strict = py.import("cleaner.core.types")?.getattr("STRICTNESS")?;
    for (kind, policy) in settings.getattr("policies")?.cast::<PyDict>()?.iter() {
        ranks.set_item(kind, strict.call_method1("get", (policy, 0))?)?;
    }
    let (pairs, leaks, held) = replay_edit(
        state,
        items,
        settings,
        on,
        added.extract()?,
        ranks.extract()?,
        &ruled,
    )?;
    let check = py.import("cleaner.core.leakcheck")?.getattr("check")?;
    edit_updates(
        state,
        settings,
        done,
        &pairs,
        leaks,
        held.as_deref(),
        &check,
    )
}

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
        let label = match policy.extract::<&str>()? {
            "hide" => "скрывать без восстановления",
            "block" => "блокировать",
            _ => return Err(PyKeyError::new_err("unknown restrictive policy")),
        };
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

#[allow(clippy::too_many_arguments)]
fn preview_edit<'py>(
    repo: &Obj<'py>,
    chat: &str,
    action: &str,
    version: Option<i64>,
    on: &Dict<'py>,
    arguments: &Bound<'py, PyTuple>,
    expected: &str,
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
    chat_edit(
        &state, &items, &settings, on, action, arguments, expected, true, done,
    )?;
    let digest = fingerprint(&settings, on)?;
    let changes = super::text_changes(done.as_any().get_item("pairs")?.extract()?, &items)?;
    let mut preview = super::previews::EditPreview::new(
        py,
        action.into(),
        format!("{current}.{digest}")
            .into_pyobject(py)?
            .into_any()
            .unbind(),
        changes.unbind(),
        done.as_any().get_item("leaks")?.extract()?,
        0,
        fixed,
        None,
    );
    if !previous.is_empty() {
        let after = service
            .getattr("restore_answers")?
            .call1((state, settings))?;
        for (original, old) in previous {
            let text = after.call1((original,))?.getattr("text")?;
            if text.ne(&old)? {
                preview.changed_answer(py, old.extract()?, text.extract()?)?;
            }
        }
    }
    Ok(Bound::new(py, preview)?.into_any())
}

#[pyfunction]
fn validate_edit(
    service: &Obj<'_>,
    chat: &str,
    settings: &Obj<'_>,
    enabled: &Dict<'_>,
) -> PyResult<()> {
    if service
        .getattr("repo")?
        .call_method0("settings")?
        .ne(settings)?
        || service.call_method1("_enabled", (chat,))?.ne(enabled)?
    {
        return changed(service.py());
    }
    Ok(())
}

fn normalized_arguments<'py>(
    action: &str,
    args: &Bound<'py, PyTuple>,
) -> PyResult<Bound<'py, PyTuple>> {
    let py = args.py();
    match action {
        "unmask" => {
            let mut values = vec![];
            for value in args {
                let stripped = value.call_method0("strip")?;
                if stripped.is_truthy()? {
                    values.push(stripped);
                }
            }
            if values.is_empty() {
                return reject(py, "пустое значение");
            }
            PyTuple::new(py, values)
        }
        "restore_value" => {
            let value = args.get_item(1)?.call_method0("strip")?;
            if !value.is_truthy()? {
                return reject(py, "пустое значение");
            }
            PyTuple::new(py, [args.get_item(0)?, value])
        }
        "merge" if args.get_item(0)?.eq(args.get_item(1)?)? => {
            reject(py, "выберите две разные сущности")
        }
        _ => Ok(args.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_edit<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    action: &str,
    arguments: &Bound<'py, PyTuple>,
    shown: &Obj<'py>,
    dry: bool,
    undone: &str,
    summary: bool,
) -> PyResult<Option<Obj<'py>>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let arguments = &normalized_arguments(action, arguments)?;
    let (version, expected) = version(shown)?;
    let on = service
        .call_method1("_enabled", (chat,))?
        .cast_into::<PyDict>()?;
    let done = PyDict::new(py);
    if dry {
        return preview_edit(
            &repo, chat, action, version, &on, arguments, &expected, &done,
        )
        .map(Some);
    }
    let (_, committed) = apply(&repo, chat, version, |attempt| {
        attempt.updated = chat_edit(
            &attempt.state,
            &attempt.items,
            &attempt.settings,
            &on,
            action,
            arguments,
            &expected,
            false,
            &done,
        )?;
        if version.is_some() {
            attempt.validate = Some(callback!(
                py,
                validate_edit,
                service,
                chat,
                &attempt.settings,
                &on
            ));
        }
        Ok(())
    })?;
    // A concurrent writer invalidates the single-level undo snapshot.
    if let Some(before) = done.get_item("before")? {
        repo.call_method1("save_undo", (chat, before, committed, action))?;
    } else if action == "undo" {
        repo.call_method1("clear_undo", (chat, committed - 1))?;
    }
    let (event, name) = if action == "undo" {
        ("edit_undo", undone)
    } else {
        ("edit", action)
    };
    let data = done.as_any();
    repo.call_method(
        "audit",
        (event, user, chat),
        Some(&fields!(py, "action" => name, "texts" => data.get_item("changed")?)),
    )?;
    let leaks = data.get_item("leaks")?;
    if leaks.is_truthy()? {
        repo.call_method(
            "audit",
            ("leak", user, chat),
            Some(&fields!(py, "count" => &leaks)),
        )?;
    }
    if !summary {
        return Ok(None);
    }
    let changes = super::text_changes(
        data.get_item("pairs")?.extract()?,
        data.get_item("items")?.cast()?,
    )?;
    let preview = super::previews::EditPreview::new(
        py,
        action.into(),
        committed.into_pyobject(py)?.into_any().unbind(),
        changes.unbind(),
        leaks.extract()?,
        0,
        0,
        None,
    );
    Ok(Some(Bound::new(py, preview)?.into_any()))
}

pub(super) fn undo_edit<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    version: &Obj<'py>,
    dry: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let snapshot = repo.call_method1("undo_snapshot", (chat,))?;
    let expected = || self::version(version).map(|pair| pair.0);
    if snapshot.is_none() {
        let stale = !version.is_none()
            && repo
                .call_method1("chat_version", (chat,))?
                .ne(expected()?)?;
        return reject(py, if stale { UNDO_STALE } else { NOTHING_TO_UNDO });
    }
    let (before, kind, made, current): (Obj, Obj, Obj, Obj) = snapshot.extract()?;
    if made.ne(current)? {
        if !dry {
            repo.call_method1("clear_undo", (chat, made))?;
        }
        return reject(py, UNDO_STALE);
    }
    if !version.is_none() && made.ne(expected()?)? {
        return changed(py);
    }
    let target = if version.is_none() { &made } else { version };
    let result = run_edit(
        service,
        chat,
        user,
        "undo",
        &(before,).into_pyobject(py)?,
        target,
        dry,
        kind.extract()?,
        false,
    )?
    .unwrap_or_else(|| py.None().into_bound(py));
    if !result.is_none() {
        result.setattr("action", kind)?;
    }
    Ok(result)
}

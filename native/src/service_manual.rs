//! Manual transfers, both for the web chat and Studio. A saved answer keeps
//! separate marks for the original delivery and for the chosen revision.
use super::mutation;
use super::{
    Dict, List, Obj, changed, copy_attrs, flag, history, manual_turn, metadata, reject, replace,
};
use crate::{chat, crypto, storage::lock};
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PyList},
};
use sha2::{Digest, Sha256};

const STUDIO: &str = "studio_manual";
const STALE: &str = "Этот перенос уже завершён или отменён";
const INVALID: &str = "Не удалось определить состав ручного запроса: откройте перенос заново";

fn seal(
    repo: &Obj<'_>,
    chat: &str,
    items: &List<'_>,
    count: usize,
    digest: Option<String>,
) -> PyResult<String> {
    let turn = manual_turn(items)?;
    let raw = match digest {
        Some(digest) => serde_json::to_vec(&(turn, count, digest)),
        None => serde_json::to_vec(&(turn, count)),
    }
    .map_err(|_| PyValueError::new_err(INVALID))?;
    let key = repo.call_method1("chat_secret", (chat,))?;
    crypto::seal_receipt(key.extract()?, &raw, &format!("manual:{chat}"))
        .map_err(|_| PyValueError::new_err(INVALID))
}

#[pyfunction]
fn manual_snapshot(
    repo: &Obj<'_>,
    chat: &str,
    receipt: &str,
) -> PyResult<(String, usize, Option<String>)> {
    if !receipt.is_empty() && receipt.len() <= 384 {
        let key = repo.call_method1("chat_secret", (chat,))?;
        if let Ok((raw, _)) =
            crypto::open_receipt(key.extract()?, receipt, &format!("manual:{chat}"))
        {
            if let Ok((turn, count, digest)) =
                serde_json::from_slice::<(String, usize, String)>(&raw)
            {
                return Ok((turn, count, Some(digest)));
            }
            if let Ok((turn, count)) = serde_json::from_slice::<(String, usize)>(&raw) {
                return Ok((turn, count, None));
            }
        }
    }
    reject(repo.py(), INVALID)
}

#[pyfunction]
fn manual_request<'py>(service: &Obj<'py>, chat: &str, exclude: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let state = repo.call_method1("load_state", (chat,))?.get_item(0)?;
    let encode = py
        .import("cleaner.storage.codec")?
        .getattr("state_to_json")?;
    let before = encode.call1((&state,))?;
    let items = repo.call_method1("items", (chat,))?.cast_into::<PyList>()?;
    let preview = service.call_method1(
        "_build",
        (
            chat,
            &state,
            &items,
            repo.call_method0("settings")?,
            py.None(),
            "",
            exclude,
        ),
    )?;
    // Viewing a manual request must not commit new labels or invalidate undo.
    let stale = encode.call1((state,))?.ne(before)?;
    preview.setattr("stale", stale)?;
    let outgoing = preview.getattr("outgoing")?;
    if !stale && !outgoing.is_none() && outgoing.getattr("sendable")?.is_truthy()? {
        let digest = outgoing
            .getattr("context")?
            .call_method0("digest")?
            .extract()?;
        let count = preview.getattr("in_request")?.extract()?;
        preview.setattr(
            "manual_receipt",
            seal(&repo, chat, &items, count, Some(digest))?,
        )?;
    }
    Ok(preview)
}

fn digest(text: &Obj<'_>) -> PyResult<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(text.extract::<&str>()?.as_bytes())
    ))
}

#[pyfunction]
fn remember_card(repo: &Obj<'_>, chat: &str, views: &List<'_>, shown: &str) -> PyResult<String> {
    let py = repo.py();
    if views.is_empty() {
        return changed(py);
    }
    let entry = views.get_item(0)?;
    if !entry.is_instance(&py.import("cleaner.service")?.getattr("InputView")?)?
        || !entry.getattr("deliverable")?.is_truthy()?
    {
        return changed(py);
    }
    let item = entry.getattr("item")?;
    let text = item.getattr("sanitized")?;
    if text.is_none() || digest(&text)? != shown {
        return changed(py);
    }
    repo.call_method1(
        "remember_request",
        (chat, fields!(py, item.getattr("seq")? => text)),
    )?;
    seal(
        repo,
        chat,
        repo.call_method1("items", (chat,))?.cast::<PyList>()?,
        item.getattr("spans")?.len()?,
        None,
    )
}

fn received_digest<'py>(repo: &Obj<'py>, chat: &str, text: &Obj<'py>) -> PyResult<Obj<'py>> {
    let mut hash = Sha256::new();
    hash.update(b"received-answer\0");
    hash.update(text.extract::<&str>()?.as_bytes());
    repo.call_method1("manual_digest", (chat, format!("{:x}", hash.finalize())))
}

fn transfer_answer<'py>(
    repo: &Obj<'py>,
    chat: &str,
    id: &str,
    text: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    let item = repo.call_method1("item", (chat, id))?;
    if item.is_none() {
        return Ok(None);
    }
    if item.getattr("source")?.eq(STUDIO)? {
        let previous = item
            .getattr("meta")?
            .call_method1("get", ("received_raw_digest",))?;
        let matches = if previous.is_truthy()? {
            previous.eq(received_digest(repo, chat, text)?)?
        } else {
            item.getattr("original")?.eq(text)?
        };
        if matches {
            return Ok(Some(item));
        }
    }
    reject(repo.py(), STALE)
}

fn record_marks(meta: &Dict<'_>, restored: &Obj<'_>, raw: &Obj<'_>) -> PyResult<()> {
    for (name, marks) in [("restored_segments", restored), ("raw_segments", raw)] {
        let rows = PyList::empty(meta.py());
        let mut unknown = 0;
        for mark in marks.try_iter()? {
            let mark = mark?;
            let row = PyDict::new(meta.py());
            copy_attrs(&row, &mark, &["start", "end", "kind", "type"])?;
            unknown += usize::from(mark.getattr("kind")?.eq("unknown")?);
            rows.append(row)?;
        }
        meta.set_item(name, rows)?;
        if name == "restored_segments" {
            meta.set_item("unknown", unknown)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn chat_manual_answer<'py>(
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    id: &str,
    text: &Obj<'py>,
    studio: bool,
    snapshot: Option<&Obj<'py>>,
    replacements: usize,
    turn: Option<String>,
    strict: bool,
) -> PyResult<(Obj<'py>, Dict<'py>)> {
    let py = state.py();
    let service = py.import("cleaner.service")?;
    let used = snapshot.unwrap_or(state);
    let count = if snapshot.is_some()
        || (turn.is_some() && turn.as_deref() == Some(&manual_turn(items)?))
    {
        replacements
    } else if strict {
        return reject(
            py,
            "В чат уже добавлен ответ после этого переноса: откройте перенос заново",
        );
    } else {
        chat::request_counts(&history(items, None, None)?)
            .pop()
            .unwrap_or_default()
    };
    let restore = service.getattr("restore")?;
    let result = if studio {
        restore.call(
            (used, text, settings),
            Some(&fields!(py, "raw_marks" => true)),
        )?
    } else {
        restore.call1((used, text, settings))?
    };
    let counters = result.getattr("counters")?;
    let audit = counters.cast::<PyDict>()?.copy()?;
    audit.set_item("in_request", count)?;
    audit.set_item("label_style", used.getattr("label_style")?)?;
    service.getattr("sanitize")?.call(
        (state, text, settings),
        Some(&fields!(py, "answer" => true)),
    )?;
    let meta = fields!(py, "in_request" => count);
    let (source, restored) = if studio {
        meta.set_item("received_counts", counters)?;
        record_marks(
            &meta,
            &result.getattr("segments")?,
            &result.getattr("raw_segments")?,
        )?;
        (STUDIO, result.getattr("text")?)
    } else {
        ("pasted_answer", py.None().into_bound(py))
    };
    let item = service.getattr("Item")?.call(
        (id, 0, "answer", text, restored),
        Some(&fields!(py, "source" => source, "meta" => meta)),
    )?;
    Ok((item, audit))
}

#[pyfunction]
fn remember_manual(service: &Obj<'_>, chat: &str, receipt: &str) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let _lock = lock(&repo)?;
    let (_, _, digest) = manual_snapshot(&repo, chat, receipt)?;
    let Some(digest) = digest.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let preview = match service.call_method1(
        "manual",
        (chat, repo.call_method1("excluded_seqs", (chat,))?),
    ) {
        Err(err) if err.matches(py, py.import("cleaner.service")?.getattr("EditRefused")?)? => {
            return Ok(());
        }
        result => result?,
    };
    if preview.getattr("manual_receipt")?.is_truthy()?
        && preview
            .getattr("outgoing")?
            .getattr("context")?
            .call_method0("digest")?
            .eq(digest)?
    {
        repo.call_method1("remember_request", (chat, preview.getattr("elements")?))?;
    }
    Ok(())
}

#[pyfunction]
fn consume(repo: &Obj<'_>, chat: &str, transfer: &str) -> PyResult<()> {
    if !repo
        .call_method1("consume_manual_transfer", (chat, transfer))?
        .is_truthy()?
    {
        return reject(repo.py(), STALE);
    }
    Ok(())
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn add_manual_answer<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    text: &Obj<'py>,
    studio: bool,
    transfer: Option<&str>,
    receipt: &str,
    strict: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    service.call_method1("_check_length", (text,))?;
    let (snapshot, count, turn) = if let Some(id) = transfer {
        let _lock = lock(&repo)?;
        if let Some(existing) = transfer_answer(&repo, chat, id, text)? {
            return Ok(existing);
        }
        let current = repo.call_method1("manual_transfer", (chat,))?;
        if current.is_none() || current.get_item("id")?.ne(id)? {
            return reject(py, STALE);
        }
        let snapshot = repo.call_method1("manual_transfer_state", (chat, &current))?;
        (
            Some(snapshot),
            current.get_item("replacement_count")?.extract()?,
            None,
        )
    } else if !receipt.is_empty() {
        let (turn, count, _) = manual_snapshot(&repo, chat, receipt)?;
        (None, count, Some(turn))
    } else {
        (None, 0, None)
    };
    let id = match transfer {
        Some(id) => id.to_owned(),
        None => mutation::uuid(py)?,
    };
    let written = mutation::apply(&repo, chat, None, |attempt| {
        let (item, counters) = chat_manual_answer(
            &attempt.state,
            &attempt.items,
            &attempt.settings,
            &id,
            text,
            studio,
            snapshot.as_ref(),
            count,
            turn.clone(),
            strict,
        )?;
        attempt.new.append(&item)?;
        if transfer.is_some() {
            // The transfer is consumed inside the insertion transaction.
            attempt.validate = Some(callback!(py, consume, &repo, chat, &id));
        }
        Ok((item, counters))
    });
    let ((item, counters), _) = match written {
        Err(err)
            if transfer.is_some()
                && err.matches(py, py.import("cleaner.service")?.getattr("EditRefused")?)? =>
        {
            // A concurrent restoration may already have committed this same answer.
            return transfer_answer(&repo, chat, &id, text)?.ok_or(err);
        }
        other => other?,
    };
    repo.call_method("audit", ("restore", user, chat), Some(&counters))?;
    Ok(item)
}

fn revise_input<'py>(item: &Obj<'py>, text: &Obj<'py>, state: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = item.py();
    let splits = state.getattr("person_splits")?;
    let id = item.getattr("id")?;
    if splits.contains(&id)? {
        let entries = splits.get_item(&id)?.cast::<PyDict>()?.items().extract()?;
        let original = item.getattr("original")?;
        let Some(moved) = chat::move_splits(entries, original.extract()?, text.extract()?) else {
            return reject(
                py,
                "Не удалось однозначно перенести разделение вхождений. Исходник сохранён. Проверьте разделение перед изменением текста.",
            );
        };
        let rows = PyDict::new(py);
        for (range, owner) in moved {
            rows.set_item(range, owner)?;
        }
        splits.set_item(id, rows)?;
    }
    let meta = metadata(item, &["page_bounds", "layers", "error", "progress"])?;
    if item.getattr("source")?.eq("file")? {
        meta.set_item("edited", true)?;
    }
    replace(
        item,
        &fields!(py, "original" => text, "sanitized" => py.None(), "spans" => PyList::empty(py),
        "notices" => PyList::empty(py), "model_spans" => PyList::empty(py), "status" => "queued", "meta" => meta),
    )
}

#[allow(clippy::too_many_arguments)]
fn revise_answer<'py>(
    repo: &Obj<'py>,
    chat: &str,
    item: &Obj<'py>,
    previous: &Obj<'py>,
    text: &Obj<'py>,
    raw: bool,
    revision: &str,
    state: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = item.py();
    let service = py.import("cleaner.service")?;
    let settings = repo.call_method0("settings")?;
    let meta = metadata(item, &[])?;
    let source = item.getattr("source")?;
    let original = item.getattr("original")?;
    let old = previous.getattr("text")?;
    let (original, restored, segments, raw_segments) = if raw {
        if source.eq(STUDIO)? && !meta.contains("received_raw_digest")? {
            meta.set_item(
                "received_raw_digest",
                received_digest(repo, chat, &original)?,
            )?;
        }
        let result = service.getattr("restore")?.call(
            (state, text, &settings),
            Some(&fields!(py, "raw_marks" => true)),
        )?;
        let manual = if meta.contains("manual_restoration")? {
            flag(&meta, "manual_restoration")?
        } else {
            flag(&meta, "restored_edited")?
        };
        if manual && result.getattr("text")?.ne(&old)? && !matches!(revision, "keep" | "replace") {
            return Err(PyErr::from_value(
                service
                    .getattr("ConfirmRevision")?
                    .call1((old, result.getattr("text")?))?,
            ));
        }
        let keep = manual && revision == "keep";
        let chosen = if keep { previous } else { &result };
        meta.set_item("manual_restoration", keep)?;
        meta.set_item("revised_counts", chosen.getattr("counters")?)?;
        // Offsets on the incoming side always refer to the new raw text.
        (
            text.clone(),
            chosen.getattr("text")?,
            chosen.getattr("segments")?,
            result.getattr("raw_segments")?,
        )
    } else {
        meta.set_item("manual_restoration", true)?;
        let segments = py
            .import("cleaner.core.restore")?
            .getattr("retained_segments")?
            .call1((old, text, previous.getattr("segments")?))?;
        (
            original,
            text.clone(),
            segments,
            previous.getattr("raw_segments")?,
        )
    };
    if !source.eq("local")? {
        service.getattr("sanitize")?.call(
            (state, &restored, settings),
            Some(&fields!(py, "answer" => true)),
        )?;
    }
    meta.set_item("restored_edited", true)?;
    if !meta.contains("received_counts")? {
        meta.set_item("received_counts", previous.getattr("counters")?)?;
    }
    let labels = service
        .getattr("labels")?
        .getattr("WRAPPED")?
        .call_method1("finditer", (&restored,))?;
    let mut count = 0;
    for label in labels.try_iter()? {
        label?;
        count += 1;
    }
    meta.set_item("edited_labels", count)?;
    record_marks(&meta, &segments, &raw_segments)?;
    replace(
        item,
        &fields!(py, "original" => original, "sanitized" => restored, "meta" => meta),
    )
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn manual_revision<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    views: &List<'py>,
    text: &Obj<'py>,
    shown: &str,
    raw: Option<&str>,
    revision: &str,
    limit_chat: bool,
) -> PyResult<bool> {
    let py = service.py();
    let classes = py.import("cleaner.service")?;
    let repo = service.getattr("repo")?;
    if views.len() != 1 {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    let entry = views.get_item(0)?;
    let item = entry.getattr("item")?;
    let input = entry.is_instance(&classes.getattr("InputView")?)?;
    let status = item.getattr("status")?;
    let original = item.getattr("original")?;
    let previous = if input {
        original.clone()
    } else {
        entry.getattr("result")?.getattr("text")?
    };
    if !(status.eq("done")? || status.eq(if input { "failed" } else { "partial" })?)
        || digest(&previous)? != shown
    {
        return changed(py);
    }
    if let Some(raw) = raw
        && (input || item.getattr("source")?.eq("local")? || digest(&original)? != raw)
    {
        return changed(py);
    }
    let baseline = if raw.is_some() { &original } else { &previous };
    if text.eq(baseline.call_method1("replace", ("\r\n", "\n"))?)? {
        return Ok(false);
    }
    let (state, version): (Obj, i64) = repo.call_method1("load_state", (chat,))?.extract()?;
    let updated = if input {
        if limit_chat {
            let mut size = text.len()?;
            for row in repo.call_method1("items", (chat,))?.try_iter()? {
                size += row?.getattr("original")?.len()?;
            }
            if size > service.getattr("max_text_chars")?.extract::<usize>()? + previous.len()? {
                return Err(PyErr::from_value(
                    classes
                        .getattr("TextTooLong")?
                        .call1(("Достигнут предел длины диалога: начните новый",))?,
                ));
            }
        }
        revise_input(&item, text, &state)?
    } else {
        revise_answer(
            &repo,
            chat,
            &item,
            &entry.getattr("result")?,
            text,
            raw.is_some(),
            revision,
            &state,
        )?
    };
    repo.call_method(
        "commit_chat",
        (chat, state, version),
        Some(&fields!(py, "updated_items" => vec![updated])),
    )?;
    Ok(input)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(manual_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(manual_request, m)?)?;
    m.add_function(wrap_pyfunction!(remember_card, m)?)?;
    m.add_function(wrap_pyfunction!(remember_manual, m)?)?;
    m.add_function(wrap_pyfunction!(add_manual_answer, m)?)?;
    m.add_function(wrap_pyfunction!(manual_revision, m)?)?;
    Ok(())
}

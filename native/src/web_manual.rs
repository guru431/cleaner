//! Manual Studio API: project only the documented fields and keep the
//! original and restored versions of a local reply separate.
use super::{Dict, Obj};
use crate::{
    api::{api_extraction, api_replacements},
    service::fields,
    storage,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[path = "web_transfer.rs"]
mod transfer;

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

pub(super) fn heading(role: &str, headings: &HashMap<String, String>) -> PyResult<String> {
    headings
        .get(role)
        .map(|name| format!("=== {name} ===\n"))
        .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(role.to_owned()))
}

#[pyfunction]
fn manual_preview<'py>(
    context: &Obj<'py>,
    version: i64,
    headings: HashMap<String, String>,
) -> PyResult<Dict<'py>> {
    let py = context.py();
    let result = PyDict::new(py);
    let stamp = context.call_method0("digest")?;
    result.set_item(
        "digest",
        digest(&format!("{version}:{}", stamp.extract::<&str>()?)),
    )?;
    let mut body = String::new();
    for message in context.getattr("messages")?.try_iter()? {
        let message = message?;
        if !body.is_empty() {
            body.push_str("\n\n");
        }
        body.push_str(&heading(message.getattr("role")?.extract()?, &headings)?);
        body.push_str(message.getattr("text")?.extract()?);
    }
    let mut text = heading("system", &headings)?;
    text.push_str(context.getattr("system")?.extract()?);
    text.push_str("\n\n");
    text.push_str(&body);
    result.set_item("body", body)?;
    result.set_item("text", text)?;
    Ok(result)
}

#[pyfunction]
fn manual_input<'py>(
    entry: &Obj<'py>,
    entities: &Dict<'py>,
    titles: &Dict<'py>,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = entry.py();
    let item = entry.getattr("item")?;
    let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
    let status = item.getattr("status")?;
    let source = item.getattr("source")?;
    let original = item.getattr("original")?;
    let result = PyDict::new(py);
    result.set_item("id", item.getattr("id")?)?;
    result.set_item(
        "role",
        if source.eq("instruction")? {
            "system"
        } else {
            "user"
        },
    )?;
    result.set_item("source", source)?;
    result.update(api_extraction(&meta)?.as_mapping())?;
    result.set_item("text", &original)?;
    result.set_item("status", &status)?;
    result.set_item(
        "replacements",
        api_replacements(item.getattr("spans")?.cast::<PyList>()?, entities)?,
    )?;
    result.set_item("error", meta.call_method1("get", ("error", ""))?)?;
    result.set_item("readiness", entry.getattr("readiness")?)?;
    if matches!(status.extract::<&str>()?, "done" | "failed") {
        result.set_item("edit_digest", digest(original.extract()?))?;
    }
    if entry.getattr("deliverable")?.is_truthy()? {
        let sanitized = item.getattr("sanitized")?;
        result.set_item("sanitized", &sanitized)?;
        result.set_item(
            "review_digest",
            digest(sanitized.extract::<Option<&str>>()?.unwrap_or_default()),
        )?;
        let marks = PyList::empty(py);
        for (start, end, attrs) in
            super::review::review_marks(&item, entities, HashSet::new(), Some(vec![]), titles, tr)?
        {
            let mark = PyDict::new(py);
            mark.set_item("start", start)?;
            mark.set_item("end", end)?;
            mark.set_item("title", &attrs["title"])?;
            marks.append(mark)?;
        }
        result.set_item("marks", marks)?;
    } else if status.eq("done")? {
        result.set_item("blocked", true)?;
    }
    Ok(result)
}

fn answer_marks<'py>(
    view: Option<&Obj<'py>>,
    meta: &Dict<'py>,
    raw: bool,
    titles: &Dict<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let marks = PyList::empty(meta.py());
    let segments = if let Some(view) = view {
        view.getattr(if raw { "raw_segments" } else { "segments" })?
    } else {
        let Some(stored) = meta.get_item(if raw {
            "raw_segments"
        } else {
            "restored_segments"
        })?
        else {
            return Ok(marks);
        };
        stored
    };
    for segment in segments.try_iter()? {
        let segment = segment?;
        let mark = PyDict::new(meta.py());
        for field in ["start", "end", "type", "kind"] {
            let value = if view.is_some() {
                segment.getattr(field)?
            } else if field == "type" {
                segment.call_method1("get", (field,))?
            } else {
                segment.get_item(field)?
            };
            mark.set_item(field, &value)?;
            if field == "kind" {
                mark.set_item("title", titles.get_item(&value)?.unwrap_or(value))?;
            }
        }
        marks.append(mark)?;
    }
    Ok(marks)
}

#[pyfunction]
fn manual_answer<'py>(
    item: &Obj<'py>,
    titles: &Dict<'py>,
    view: Option<&Obj<'py>>,
) -> PyResult<Dict<'py>> {
    let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
    let status = item.getattr("status")?;
    let text = if let Some(view) = view {
        view.getattr("text")?
    } else {
        item.getattr("sanitized")?
    };
    let result = PyDict::new(item.py());
    result.set_item("id", item.getattr("id")?)?;
    result.set_item("role", "assistant")?;
    result.set_item("text", &text)?;
    result.set_item("status", &status)?;
    if let Some(unknown) = meta.get_item("unknown")? {
        result.set_item("unknown", unknown)?;
    } else if let Some(view) = view {
        result.set_item(
            "unknown",
            view.getattr("counters")?
                .call_method1("get", ("unknown", 0))?,
        )?;
    } else {
        result.set_item("unknown", 0)?;
    }
    result.set_item("error", meta.call_method1("get", ("error", ""))?)?;
    let raw = !item.getattr("source")?.eq("local")?;
    if raw {
        result.set_item("raw", item.getattr("original")?)?;
        if let Some(counts) = meta.get_item("received_counts")? {
            result.set_item("received_counts", counts)?;
        }
        if let Some(edited) = meta.get_item("restored_edited")?
            && edited.is_truthy()?
        {
            result.set_item("edited", true)?;
        }
    }
    if matches!(status.extract::<&str>()?, "done" | "partial") {
        result.set_item("edit_digest", digest(text.extract()?))?;
        result.set_item("marks", answer_marks(view, &meta, false, titles)?)?;
        if raw {
            result.set_item("raw_marks", answer_marks(view, &meta, true, titles)?)?;
        }
    }
    Ok(result)
}

/// Repeating a create is safe only for the same owner, kind and legacy
/// cleanup grant. Only a successful new creation produces an audit event.
#[pyfunction]
fn create_manual_chat(state: &Obj<'_>, body: &Obj<'_>, caller: &Obj<'_>) -> PyResult<bool> {
    let repo = state.getattr("repo")?;
    let created = storage::write(&repo, || insert_manual_chat(state, body, caller))?;
    if created {
        repo.call_method(
            "audit",
            (
                "chat_created",
                caller.getattr("user_id")?,
                body.getattr("id")?,
            ),
            Some(&fields!(state.py(),"via"=>"api")),
        )?;
    }
    Ok(created)
}

fn insert_manual_chat(state: &Obj<'_>, body: &Obj<'_>, caller: &Obj<'_>) -> PyResult<bool> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let title = body.getattr("title")?;
    let id = body.getattr("id")?;
    let owner = caller.getattr("user_id")?;
    let cleanup = body.getattr("cleanup_digest")?;
    let legacy = title.is_none();
    let studio = caller.getattr("studio")?.is_truthy()?;
    if (legacy && studio) == cleanup.is_none() {
        return Err(super::admin::http_error(
            py,
            422,
            "Неверные параметры удаления ручного диалога",
        )?);
    }
    let kind = if legacy { "studio_manual" } else { "chat" };
    let chat = repo.call_method1("chat", (&id,))?;
    if !chat.is_none() {
        if !chat.getattr("kind")?.eq(kind)?
            || !chat.getattr("user_id")?.eq(owner)?
            || (legacy
                && studio
                && !repo
                    .call_method1("studio_manual_cleanup", (&id,))?
                    .eq(&cleanup)?)
        {
            return Err(super::admin::http_error(py, 404, "Чат не найден")?);
        }
        return Ok(false);
    }
    let mut name = if legacy {
        "Studio".to_owned()
    } else {
        title
            .extract::<&str>()?
            .trim_matches(crate::text::space)
            .to_owned()
    };
    if name.is_empty() {
        let now = state
            .getattr("clock")?
            .call_method0("now")?
            .call_method1("astimezone", (state.getattr("tz")?,))?;
        name = now
            .call_method1("strftime", ("Чат от %d.%m.%Y %H:%M",))?
            .extract()?;
    }
    let options = PyDict::new(py);
    options.set_item("kind", kind)?;
    options.set_item("chat_id", &id)?;
    repo.call_method("create_chat", (owner, name), Some(&options))?;
    if !cleanup.is_none() {
        repo.call_method1("save_studio_manual_cleanup", (id, cleanup))?;
    }
    Ok(true)
}

#[pyfunction]
fn manual_entries<'py>(
    dialogue: &Obj<'py>,
    render: &Obj<'py>,
    tr: &Obj<'py>,
) -> PyResult<Vec<Dict<'py>>> {
    let entities = dialogue
        .getattr("state")?
        .getattr("entities")?
        .cast_into::<PyDict>()?;
    let types = render.getattr("TYPE_NAMES")?.cast_into::<PyDict>()?;
    let segments = render.getattr("SEGMENT_NAMES")?.cast_into::<PyDict>()?;
    let mut rows = vec![];
    for entry in dialogue.getattr("items")?.try_iter()? {
        let entry = entry?;
        let item = entry.getattr("item")?;
        let row = if item.getattr("kind")?.eq("input")? {
            manual_input(&entry, &entities, &types, tr)?
        } else {
            manual_answer(&item, &segments, Some(&entry.getattr("result")?))?
        };
        rows.push(row);
    }
    Ok(rows)
}

#[pyfunction]
fn manual_candidate<'py>(
    repo: &Obj<'py>,
    chat: &str,
    preview: &Obj<'py>,
    headings: HashMap<String, String>,
) -> PyResult<Dict<'py>> {
    let outgoing = preview.getattr("outgoing")?;
    let result = PyDict::new(repo.py());
    if outgoing.is_none() {
        result.set_item("error", preview.getattr("refused")?)?;
        return Ok(result);
    }
    result.set_item("stale", preview.getattr("stale")?)?;
    result.set_item("leaks", outgoing.getattr("leaks")?.len()?)?;
    result.set_item("blocked", outgoing.getattr("blocked")?)?;
    let receipt = preview.getattr("manual_receipt")?;
    if receipt.is_truthy()? {
        let version = repo.call_method1("chat_version", (chat,))?.extract()?;
        let text = manual_preview(&outgoing.getattr("context")?, version, headings)?;
        result.call_method1("update", (text,))?;
        result.set_item("receipt", receipt)?;
    }
    Ok(result)
}

#[pyfunction]
fn manual_view<'py>(
    repo: &Obj<'py>,
    chat: &str,
    preview: &Dict<'py>,
    active: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    // The internal receipt is never returned, even on a matching digest.
    preview.call_method1("pop", ("receipt", repo.py().None()))?;
    if active.is_none() {
        return Ok(None);
    }
    let digest = preview.call_method1("get", ("digest",))?;
    if !digest.is_truthy()?
        || !active
            .get_item("digest")?
            .eq(repo.call_method1("manual_digest", (chat, digest))?)?
    {
        for field in ["text", "body", "digest"] {
            preview.call_method1("pop", (field, repo.py().None()))?;
        }
    }
    active.get_item("id").map(Some)
}

#[pyfunction]
fn check_prompt(
    state: &Obj<'_>,
    chat: &str,
    body: &Obj<'_>,
    pending: &str,
    changed: &str,
) -> PyResult<bool> {
    let repo = state.getattr("repo")?;
    let items = repo.call_method1("items", (chat,))?;
    let active = repo.call_method1("manual_transfer", (chat,))?;
    let transfer = body.getattr("transfer")?;
    if !(if active.is_none() {
        transfer.is_none()
    } else {
        active.get_item("id")?.eq(transfer)?
    }) {
        return Err(super::admin::http_error(state.py(), 409, pending)?);
    }
    let previous = body.getattr("previous")?;
    let count = items.len()?;
    if !(if count == 0 {
        previous.is_none()
    } else {
        items.get_item(count - 1)?.getattr("id")?.eq(previous)?
    }) {
        return Err(super::admin::http_error(state.py(), 409, changed)?);
    }
    let limit = state
        .getattr("service")?
        .getattr("max_text_chars")?
        .extract::<usize>()?;
    let mut size = body.getattr("text")?.len()?;
    for item in items.try_iter()? {
        size = size.saturating_add(item?.getattr("original")?.len()?);
    }
    if size > limit {
        return Err(super::admin::http_error(
            state.py(),
            413,
            "Достигнут предел длины диалога: начните новый",
        )?);
    }
    Ok(!active.is_none())
}

#[pyfunction]
fn manual_transfer_id(
    repo: &Obj<'_>,
    chat: &str,
    active: &Obj<'_>,
    digest: &str,
    previous: Option<&str>,
    pending: &str,
) -> PyResult<(String, bool)> {
    if !active.is_none() {
        let id = active.get_item("id")?.extract::<String>()?;
        if active
            .get_item("digest")?
            .eq(repo.call_method1("manual_digest", (chat, digest))?)?
        {
            return Ok((id, true));
        }
        if previous != Some(&id) {
            return Err(super::admin::http_error(repo.py(), 409, pending)?);
        }
    }
    let id = repo
        .py()
        .import("uuid")?
        .call_method0("uuid4")?
        .getattr("hex")?
        .extract()?;
    Ok((id, false))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    transfer::register(m)?;
    m.add_function(wrap_pyfunction!(create_manual_chat, m)?)?;
    m.add_function(wrap_pyfunction!(manual_entries, m)?)?;
    m.add_function(wrap_pyfunction!(manual_candidate, m)?)?;
    m.add_function(wrap_pyfunction!(manual_view, m)?)?;
    m.add_function(wrap_pyfunction!(check_prompt, m)?)?;
    m.add_function(wrap_pyfunction!(manual_transfer_id, m)?)?;
    m.add_function(wrap_pyfunction!(manual_preview, m)?)?;
    m.add_function(wrap_pyfunction!(manual_input, m)?)?;
    m.add_function(wrap_pyfunction!(manual_answer, m)?)?;
    Ok(())
}

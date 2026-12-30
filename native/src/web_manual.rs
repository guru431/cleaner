//! Manual Studio API: project only the documented fields and keep the
//! original and restored versions of a local reply separate.
use super::{Dict, Obj};
use crate::api::{api_extraction, api_replacements};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn heading(role: &str, headings: &HashMap<String, String>) -> PyResult<String> {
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(manual_preview, m)?)?;
    m.add_function(wrap_pyfunction!(manual_input, m)?)?;
    m.add_function(wrap_pyfunction!(manual_answer, m)?)?;
    Ok(())
}

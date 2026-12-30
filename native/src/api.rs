//! Server response projections. Authorization and obtaining a consistent
//! repository snapshot stay in the route dependencies. Only explicit fields
//! from that snapshot are exposed by the API.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyInt, PyList, PyString},
};
use std::collections::BTreeSet;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

fn valid_json(node: &Obj<'_>, depth: usize) -> PyResult<bool> {
    if let Ok(map) = node.cast::<PyDict>() {
        if depth == 0 {
            return Ok(false);
        }
        for (key, _) in map.iter() {
            key.extract::<&str>()?;
        }
        for (_, child) in map.iter() {
            if !valid_json(&child, depth - 1)? {
                return Ok(false);
            }
        }
    } else if let Ok(list) = node.cast::<PyList>() {
        if depth == 0 {
            return Ok(false);
        }
        for child in list {
            if !valid_json(&child, depth - 1)? {
                return Ok(false);
            }
        }
    } else if node.is_instance_of::<PyString>() {
        node.extract::<&str>()?;
    }
    Ok(true)
}

#[pyfunction]
fn valid_request_strings(body: &Obj<'_>, depth: usize) -> PyResult<bool> {
    valid_json(body, depth.min(128))
}

#[pyfunction]
fn api_replacements<'py>(
    spans: &Bound<'py, PyList>,
    entities: &Dict<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = spans.py();
    let result = PyList::empty(py);
    for span in spans {
        if let Some(owner) = entities.get_item(span.get_item("entity_id")?)? {
            let item = PyDict::new(py);
            item.set_item("start", span.get_item("start")?)?;
            item.set_item("end", span.get_item("end")?)?;
            item.set_item("type", owner.getattr("type")?.getattr("value")?)?;
            item.set_item("replacement", span.get_item("surrogate")?)?;
            result.append(item)?;
        }
    }
    Ok(result)
}

#[pyfunction]
fn api_extraction<'py>(meta: &Dict<'py>) -> PyResult<Dict<'py>> {
    let result = PyDict::new(meta.py());
    for name in [
        "kind",
        "pages",
        "unread_pages",
        "failed_pages",
        "doubtful_pages",
        "hidden_sheets",
        "images",
        "omitted_attachments",
        "edited",
        "truncated_utf8",
        "ambiguous_encoding",
        "uncached_formulas",
        "formatted_columns",
        "numeric_conflicts",
    ] {
        if let Some(value) = meta.get_item(name)?
            && value.is_truthy()?
        {
            result.set_item(name, value)?;
        }
    }
    if let Some(ocr) = meta.get_item("ocr_pages")? {
        let mut pages: BTreeSet<_> = ocr.extract::<Vec<usize>>()?.into_iter().collect();
        for field in ["unread_pages", "failed_pages"] {
            if let Some(numbers) = meta.get_item(field)? {
                for n in numbers.extract::<Vec<usize>>()? {
                    pages.remove(&n);
                }
            }
        }
        if !pages.is_empty() {
            result.set_item("ocr_pages", pages.into_iter().collect::<Vec<_>>())?;
        }
    }
    Ok(result)
}

#[pyfunction]
fn api_text_result<'py>(view: &Obj<'py>, entities: &Dict<'py>) -> PyResult<Dict<'py>> {
    let py = view.py();
    let item = view.getattr("item")?;
    let result = PyDict::new(py);
    result.set_item("item_id", item.getattr("id")?)?;
    let status: String = item.getattr("status")?.extract()?;
    let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
    if matches!(status.as_str(), "queued" | "running") {
        result.set_item("status", status)?;
        return Ok(result);
    }
    if status != "done" {
        result.set_item("status", "failed")?;
        result.set_item("error", meta.call_method1("get", ("error", ""))?)?;
        return Ok(result);
    }
    result.set_item("status", "done")?;
    let deliverable = view.getattr("deliverable")?.extract::<bool>()?;
    result.set_item("deliverable", deliverable)?;
    if deliverable {
        result.set_item("sanitized", item.getattr("sanitized")?)?;
    }
    result.update(api_extraction(&meta)?.as_mapping())?;
    result.set_item(
        "replacements",
        api_replacements(item.getattr("spans")?.cast::<PyList>()?, entities)?,
    )?;
    let notices = PyList::empty(py);
    for n in item.getattr("notices")?.try_iter()? {
        let original = n?;
        let notice = PyDict::new(py);
        for name in ["code", "start", "end"] {
            notice.set_item(name, original.get_item(name)?)?;
        }
        notices.append(notice)?;
    }
    result.set_item("notices", notices)?;
    result.set_item("leaks", view.getattr("leaks")?.len()?)?;
    result.set_item("blocked", view.getattr("blocked")?.len()?)?;
    Ok(result)
}

fn required<'py>(obj: &Dict<'py>, key: &str) -> PyResult<Obj<'py>> {
    obj.get_item(key)?
        .ok_or_else(|| PyValueError::new_err("invalid receipt"))
}

fn reference(number: &Obj<'_>, len: usize) -> PyResult<usize> {
    if number.is_exact_instance_of::<PyInt>()
        && let Ok(i) = number.extract::<usize>()
        && i < len
    {
        return Ok(i);
    }
    Err(PyValueError::new_err("invalid receipt reference"))
}

// Retrieve all request counts, but include only the referenced output
// blocks. The route checks ownership before it fetches these digests.
#[pyfunction]
fn receipt_references(
    blocks: Vec<Dict<'_>>,
    messages: Vec<Dict<'_>>,
) -> PyResult<(Vec<String>, Vec<String>)> {
    let mut incoming = vec![];
    let mut outgoing = vec![];
    for block in &blocks {
        if required(block, "direction")?.eq("in")? {
            incoming.push(required(block, "digest")?.extract()?);
        }
    }
    let mut collect = |number: Obj<'_>| -> PyResult<()> {
        let block = &blocks[reference(&number, blocks.len())?];
        if required(block, "direction")?.eq("out")? {
            outgoing.push(required(block, "digest")?.extract()?);
        }
        Ok(())
    };
    for msg in messages {
        for name in ["blocks", "calls"] {
            if let Some(indices) = msg.get_item(name)? {
                for n in indices.try_iter()? {
                    collect(n?)?;
                }
            }
        }
        if let Some(n) = msg.get_item("reasoning")? {
            collect(n)?;
        }
    }
    Ok((incoming, outgoing))
}

fn append_text(out: &mut String, obj: &Obj<'_>) -> PyResult<()> {
    if let Ok(map) = obj.cast::<PyDict>()
        && let Some(s) = map.get_item("text")?
        && s.is_instance_of::<PyString>()
    {
        out.push_str(s.extract::<&str>()?);
    }
    Ok(())
}

fn append_node(out: &mut String, node: &Obj<'_>) -> PyResult<()> {
    if let Ok(map) = node.cast::<PyDict>()
        && map.contains("role")?
    {
        if let Some(content) = map.get_item("content")? {
            if content.is_instance_of::<PyString>() {
                out.push_str(content.extract::<&str>()?);
            } else if let Ok(parts) = content.cast::<PyList>() {
                for part in parts {
                    append_text(out, &part)?;
                }
            }
        }
    } else {
        append_text(out, node)?;
    }
    Ok(())
}

#[pyfunction]
fn receipt_messages<'py>(
    py: Python<'py>,
    messages: Vec<Dict<'py>>,
    wire: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let shown = PyList::empty(py);
    for message in messages {
        let row = PyDict::new(py);
        let role = required(&message, "role")?;
        row.set_item("role", &role)?;
        if let Some(content) = message.get_item("content")? {
            row.set_item("content", content)?;
        } else {
            let mut text = String::new();
            for (i, index) in required(&message, "blocks")?.try_iter()?.enumerate() {
                let node = wire.call1((index?,))?;
                append_node(&mut text, &node)?;
                if i == 0
                    && role.eq("tool")?
                    && let Ok(map) = node.cast::<PyDict>()
                {
                    for key in ["tool_call_id", "name"] {
                        if let Some(s) = map.get_item(key)?
                            && s.is_instance_of::<PyString>()
                        {
                            row.set_item(key, s)?;
                        }
                    }
                }
            }
            row.set_item("content", text)?;
            if let Some(calls) = message.get_item("calls")?
                && calls.is_truthy()?
            {
                let tools = PyList::empty(py);
                for i in calls.try_iter()? {
                    tools.append(wire.call1((i?,))?)?;
                }
                row.set_item("tool_calls", tools)?;
            }
            if let Some(i) = message.get_item("reasoning")? {
                row.set_item("reasoning_content", wire.call1((i,))?)?;
            }
        }
        shown.append(row)?;
    }
    Ok(shown)
}

// A later message can teach the chat a new spelling for an earlier
// message. Discover all forms before collecting replacements. On replay
// the caller supplies the original model spans from the sealed receipt.
type TurnResult<'py> = (Vec<Obj<'py>>, Vec<Obj<'py>>, Vec<Dict<'py>>, usize);

#[pyfunction]
fn studio_turns<'py>(
    py: Python<'py>,
    messages: Vec<Dict<'py>>,
    state: &Obj<'py>,
    sanitize: &Obj<'py>,
    turn: &Obj<'py>,
    cached: Option<Vec<Obj<'py>>>,
) -> PyResult<TurnResult<'py>> {
    if cached
        .as_ref()
        .is_some_and(|rows| rows.len() != messages.len())
    {
        return Err(PyValueError::new_err("invalid cached layers"));
    }
    let mut models = Vec::with_capacity(messages.len());
    for (number, message) in messages.iter().enumerate() {
        let hits = cached.as_ref().map(|rows| &rows[number]);
        let result = sanitize.call1((required(message, "content")?, hits))?;
        let found = result
            .getattr("model_spans")?
            .cast_into::<PyList>()?
            .to_tuple();
        models.push(found.into_any());
    }
    let mut blocked = 0;
    let mut replacements = vec![];
    let mut turns = Vec::with_capacity(messages.len());
    for (number, (message, hits)) in messages.iter().zip(&models).enumerate() {
        let role = required(message, "role")?;
        let text = required(message, "content")?;
        let result = sanitize.call1((&text, hits))?;
        blocked +=
            result.getattr("blocked")?.len()? + result.getattr("blocked_surrogates")?.len()?;
        let owners = state.getattr("entities")?;
        for span in result.getattr("spans")?.try_iter()? {
            let span = span?;
            let row = PyDict::new(py);
            row.set_item("message", number)?;
            row.set_item("start", span.getattr("start")?)?;
            row.set_item("end", span.getattr("end")?)?;
            let owner = owners.get_item(span.getattr("entity_id")?)?;
            row.set_item("type", owner.getattr("type")?.getattr("value")?)?;
            row.set_item("replacement", span.getattr("surrogate")?)?;
            replacements.push(row);
        }
        let text = if role.eq("assistant")? {
            result.getattr("sanitized")?
        } else {
            text
        };
        turns.push(turn.call1((role, text, hits))?);
    }
    Ok((turns, models, replacements, blocked))
}

#[pyfunction]
fn studio_rule_check(
    py: Python<'_>,
    texts: Vec<String>,
    rules: Vec<(String, Option<u8>)>,
    entities: Vec<(u8, Vec<String>)>,
) -> Option<&'static str> {
    py.detach(|| {
        for (value, level) in rules {
            if !texts.iter().any(|text| text.contains(&value)) {
                return Some("missing");
            }
            if let Some(level) = level {
                let value = value.to_lowercase();
                for (rank, forms) in &entities {
                    if *rank > level
                        && forms.iter().any(|form| {
                            let folded = form.to_lowercase();
                            folded.contains(&value) || value.contains(&folded)
                        })
                    {
                        return Some("weaker");
                    }
                }
            }
        }
        None
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(studio_turns, m)?)?;
    m.add_function(wrap_pyfunction!(studio_rule_check, m)?)?;
    m.add_function(wrap_pyfunction!(valid_request_strings, m)?)?;
    m.add_function(wrap_pyfunction!(api_replacements, m)?)?;
    m.add_function(wrap_pyfunction!(api_extraction, m)?)?;
    m.add_function(wrap_pyfunction!(api_text_result, m)?)?;
    m.add_function(wrap_pyfunction!(receipt_references, m)?)?;
    m.add_function(wrap_pyfunction!(receipt_messages, m)?)?;
    Ok(())
}

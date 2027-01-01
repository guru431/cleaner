//! Anthropic content-block state machine. Python owns the block dictionary and
//! its delta restorers so callback references remain visible to the GC.
use super::tools::{agent_anthropic_input, loads};
use super::*;

fn opaque(kind: &str) -> bool {
    matches!(
        kind,
        "thinking" | "redacted_thinking" | "server_tool_use" | "web_search_tool_result"
    )
}

fn text_pair<'py>(pairs: &Bound<'py, PyList>, shown: &Obj<'py>, raw: &Obj<'py>) -> PyResult<()> {
    pairs.append((block("text", shown)?, block("text", raw)?))
}

fn delta<'py>(
    out: &Bound<'py, PyList>,
    index: &Obj<'py>,
    opened: &Obj<'py>,
    value: &Obj<'py>,
    tool: bool,
) -> PyResult<()> {
    let py = out.py();
    let data = if tool {
        record!(py,"type"=>"input_json_delta","partial_json"=>value)
    } else {
        if !value.is_truthy()? {
            return Ok(());
        }
        opened.getattr("shown")?.call_method1("append", (value,))?;
        record!(py,"type"=>"text_delta","text"=>value)
    };
    out.append(record!(py,"type"=>"content_block_delta","index"=>index,"delta"=>data))
}

fn join<'py>(opened: &Obj<'py>, name: &str) -> PyResult<Obj<'py>> {
    text(opened.py(), "").call_method1("join", (opened.getattr(name)?,))
}

fn close<'py>(
    out: &Bound<'py, PyList>,
    opened: &Obj<'py>,
    index: &Obj<'py>,
    restore: Option<&Obj<'py>>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<()> {
    let start = opened.getattr("start")?.cast_into::<PyDict>()?;
    let has_parts = opened.getattr("parts")?.is_truthy()?;
    match opened.getattr("kind")?.extract::<&str>()? {
        "text" => {
            let tail = opened.getattr("restorer")?.call_method0("finish")?;
            delta(out, index, opened, &tail, false)?;
            if restore.is_some() {
                text_pair(pairs, &join(opened, "shown")?, &join(opened, "parts")?)?
            }
        }
        "tool_use" => {
            let raw = join(opened, "parts")?;
            if let Some(callback) = restore {
                if let Some(v) = agent_anthropic_input(&start, raw.extract()?, callback, pairs)? {
                    delta(out, index, opened, &v, true)?
                }
            } else if has_parts {
                delta(out, index, opened, &raw, true)?;
            }
        }
        "opaque" if restore.is_some() => {
            if has_parts {
                let Some(args) = loads(out.py(), join(opened, "parts")?.extract()?)? else {
                    return Ok(());
                };
                start.set_item("input", args)?;
            }
            pairs.append((start.copy()?, start.copy()?))?;
        }
        _ => {}
    }
    Ok(())
}

#[pyfunction]
fn agent_anthropic_close<'py>(
    opened: &Obj<'py>,
    index: &Obj<'py>,
    restore: &Obj<'py>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<Bound<'py, PyList>> {
    let out = PyList::empty(opened.py());
    close(&out, opened, index, Some(restore), pairs)?;
    Ok(out)
}

#[pyfunction]
fn agent_anthropic_cut<'py>(
    blocks: &Dict<'py>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<Bound<'py, PyList>> {
    let out = PyList::empty(blocks.py());
    for (index, opened) in blocks.iter() {
        close(&out, &opened, &index, None, pairs)?
    }
    blocks.clear();
    Ok(out)
}

fn initial<'py>(
    event: &Dict<'py>,
    start: &Dict<'py>,
    key: &str,
    value: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let out = event.copy()?;
    let empty = start.copy()?;
    empty.set_item(key, value)?;
    out.set_item("content_block", empty)?;
    Ok(out)
}

#[pyfunction]
fn agent_anthropic_feed<'py>(event: &Dict<'py>, owner: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
    let py = event.py();
    let blocks = &owner.getattr("blocks")?.cast_into::<PyDict>()?;
    let pairs = &owner.getattr("pairs")?.cast_into::<PyList>()?;
    let restore = &owner.getattr("_restore_exact")?;
    let make = |kind: &str, start: &Obj<'py>| {
        let options = PyDict::new(py);
        if kind == "text" {
            options.set_item("restorer", restoration::delta(owner)?)?;
        }
        py.import("cleaner.core.agent.stream")?
            .call_method("_Block", (kind, start), Some(&options))
    };
    let name = event_name(event)?;
    let index = field(event, "index")?;
    let out = PyList::empty(py);
    match name.as_str() {
        "message_stop" if !blocks.is_empty() => return Err(invalid("unfinished block")),
        "error" => {
            let result = agent_anthropic_cut(blocks, pairs)?;
            result.append(event)?;
            return Ok(result);
        }
        "content_block_start" => {
            let start = field(event, "content_block")?;
            let kind = tag(&start)?;
            let kind = label(&kind)?;
            if kind == "text" {
                let opened = make("text", &start)?;
                blocks.set_item(&index, &opened)?;
                let value = member(&start, "text")?.unwrap_or_else(|| text(py, ""));
                if !value.is_instance_of::<PyString>() {
                    return Err(invalid("text block"));
                }
                if value.is_truthy()? {
                    out.append(initial(event, start.cast()?, "text", &text(py, ""))?)?;
                } else {
                    out.append(event)?
                }
                opened.getattr("parts")?.call_method1("append", (&value,))?;
                let shown = opened.getattr("restorer")?.call_method1("feed", (value,))?;
                delta(&out, &index, &opened, &shown, false)?;
                return Ok(out);
            }
            if kind == "tool_use" {
                blocks.set_item(&index, make("tool_use", &start)?)?;
                if field(&start, "input")?.is_truthy()? {
                    out.append(initial(
                        event,
                        start.cast()?,
                        "input",
                        PyDict::new(py).as_any(),
                    )?)?;
                    return Ok(out);
                }
            } else if opaque(kind) {
                blocks.set_item(
                    &index,
                    make("opaque", start.cast::<PyDict>()?.copy()?.as_any())?,
                )?;
            }
        }
        "content_block_stop" => {
            if let Some(opened) = blocks.get_item(&index)? {
                blocks.del_item(&index)?;
                close(&out, &opened, &index, Some(restore), pairs)?;
            }
        }
        "content_block_delta" => {
            if let Some(opened) = blocks.get_item(&index)? {
                let d = field(event, "delta")?;
                let key = tag(&d)?;
                let key = label(&key)?;
                let parts = opened.getattr("parts")?;
                match opened.getattr("kind")?.extract::<&str>()? {
                    "opaque" => {
                        let head = opened.getattr("start")?;
                        for name in ["thinking", "signature"] {
                            let s = field(&d, name)?;
                            if s.is_instance_of::<PyString>() {
                                let previous = member(&head, name)?.unwrap_or_else(|| text(py, ""));
                                head.set_item(name, previous.add(&s)?)?;
                            }
                        }
                        if key == "input_json_delta" && label(&tag(&head)?)? == "server_tool_use" {
                            let value = field(&d, "partial_json")?;
                            if value.is_instance_of::<PyString>() {
                                parts.call_method1("append", (value,))?;
                            }
                        }
                    }
                    "text" if key == "text_delta" => {
                        let value = field(&d, "text")?;
                        if !value.is_instance_of::<PyString>() {
                            return Err(invalid("text delta"));
                        }
                        parts.call_method1("append", (&value,))?;
                        let shown = opened.getattr("restorer")?.call_method1("feed", (value,))?;
                        delta(&out, &index, &opened, &shown, false)?;
                        return Ok(out);
                    }
                    "tool_use" if key == "input_json_delta" => {
                        let value = field(&d, "partial_json")?;
                        if !value.is_instance_of::<PyString>() {
                            return Err(invalid("partial_json"));
                        }
                        parts.call_method1("append", (value,))?;
                        return Ok(out);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out.append(event)?;
    Ok(out)
}

#[pyfunction]
fn agent_anthropic_complete<'py>(
    message: &Dict<'py>,
    restore_text: &Obj<'py>,
    restore_args: &Obj<'py>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<Dict<'py>> {
    let py = message.py();
    let content = PyList::empty(py);
    for part in rows(&field(message, "content")?) {
        let kind = tag(&part)?;
        if !kind.is_instance_of::<PyString>() {
            return Err(invalid("content block"));
        }
        let input = part.cast::<PyDict>()?;
        match label(&kind)? {
            "text" => {
                let value = field(&part, "text")?;
                if !value.is_instance_of::<PyString>() {
                    return Err(invalid("text block"));
                }
                let shown = restore_text.call1((&value,))?;
                let restored = input.copy()?;
                restored.set_item("text", &shown)?;
                text_pair(pairs, &shown, &value)?;
                content.append(restored)?;
            }
            "tool_use" => {
                let value = member(input, "input")?.unwrap_or_else(|| PyDict::new(py).into_any());
                let shown = restore_args.call1((&value,))?;
                let restored = input.copy()?;
                restored.set_item("input", &shown)?;
                let node = |v: &Obj<'py>| -> PyResult<_> {
                    Ok(
                        record!(py,"type"=>"tool_use","id"=>field(input,"id")?,"name"=>field(input,"name")?,"input"=>v),
                    )
                };
                pairs.append((node(&shown)?, node(&value)?))?;
                content.append(restored)?;
            }
            kind => {
                if opaque(kind) {
                    pairs.append((input.copy()?, input.copy()?))?
                }
                content.append(input)?;
            }
        }
    }
    if content.is_empty() {
        return Err(invalid("content"));
    }
    let out = message.copy()?;
    out.set_item("content", content)?;
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_anthropic_feed,
        agent_anthropic_cut,
        agent_anthropic_close,
        agent_anthropic_complete
    );
    Ok(())
}

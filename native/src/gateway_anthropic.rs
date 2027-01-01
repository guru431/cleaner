//! Content blocks buffer raw/visible text and tool input independently. An
//! interrupted block flushes its tail without creating a history entry.
use super::restoration::{AgentStream, TextPart};
use super::tools::{agent_anthropic_input, loads};
use super::*;

#[pyclass(extends=AgentStream, module="_cleaner_core")]
struct AnthropicStream {
    #[pyo3(get)]
    blocks: Py<PyDict>,
}

#[pymethods]
impl AnthropicStream {
    #[new]
    fn new(py: Python<'_>, state: Py<PyAny>, settings: Py<PyAny>) -> PyResult<(Self, AgentStream)> {
        let stream = Self {
            blocks: PyDict::new(py).unbind(),
        };
        Ok((stream, AgentStream::new(py, state, settings)?))
    }

    #[staticmethod]
    fn finished(event: &Obj<'_>) -> PyResult<bool> {
        tag(event)?.eq("message_stop")
    }

    fn feed<'py>(slf: &Bound<'py, Self>, event: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
        agent_anthropic_feed(event, slf.as_any())
    }

    fn cut<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyList>> {
        agent_anthropic_cut(slf.as_any())
    }

    fn complete<'py>(slf: &Bound<'py, Self>, message: &Dict<'py>) -> PyResult<Dict<'py>> {
        agent_anthropic_complete(
            message,
            &slf.getattr("_restore_text")?,
            &slf.getattr("_restore_exact")?,
            slf.getattr("pairs")?.cast()?,
        )
    }
}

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
        record!(py,"type"=>"text_delta","text"=>value)
    };
    out.append(record!(py,"type"=>"content_block_delta","index"=>index,"delta"=>data))
}

enum Content {
    Text(TextPart),
    Tool {
        start: Py<PyDict>,
        raw: String,
    },
    Opaque {
        start: Py<PyDict>,
        raw: String,
        thinking: String,
        signature: String,
    },
}

#[pyclass(module = "_cleaner_core")]
struct OpenBlock(Content);

fn close<'py>(
    out: &Bound<'py, PyList>,
    owner: &Obj<'py>,
    opened: &Obj<'py>,
    index: &Obj<'py>,
    complete: bool,
) -> PyResult<()> {
    let py = out.py();
    let pairs = owner.getattr("pairs")?.cast_into::<PyList>()?;
    let mut entry = opened.cast::<OpenBlock>()?.try_borrow_mut()?;
    match &mut entry.0 {
        Content::Text(part) => {
            let tail = part.restore(owner, None)?;
            delta(out, index, &text(py, &tail), false)?;
            if complete {
                text_pair(&pairs, &text(py, &part.shown), &text(py, &part.raw))?
            }
        }
        Content::Tool { start, raw } => {
            if complete {
                let restore = owner.getattr("_restore_exact")?;
                if let Some(v) = agent_anthropic_input(start.bind(py), raw, &restore, &pairs)? {
                    delta(out, index, &v, true)?
                }
            } else if !raw.is_empty() {
                delta(out, index, &text(py, raw), true)?;
            }
        }
        Content::Opaque {
            start,
            raw,
            thinking,
            signature,
        } if complete => {
            let start = start.bind(py);
            if !raw.is_empty() {
                let Some(args) = loads(py, raw)? else {
                    return Ok(());
                };
                start.set_item("input", args)?;
            }
            for (name, value) in [("thinking", thinking), ("signature", signature)] {
                if !value.is_empty() {
                    let prefix = start.get_item(name)?.unwrap_or_else(|| text(py, ""));
                    start.set_item(name, prefix.add(value.as_str())?)?;
                }
            }
            pairs.append((start.copy()?, start.copy()?))?;
        }
        _ => {}
    }
    Ok(())
}

#[pyfunction]
fn agent_anthropic_cut<'py>(owner: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
    let blocks = owner.getattr("blocks")?.cast_into::<PyDict>()?;
    let out = PyList::empty(blocks.py());
    for (index, opened) in blocks.iter() {
        close(&out, owner, &opened, &index, false)?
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
    let make = |entry| Bound::new(py, OpenBlock(entry));
    let name = event_name(event)?;
    let index = field(event, "index")?;
    let out = PyList::empty(py);
    match name.as_str() {
        "message_stop" if !blocks.is_empty() => return Err(invalid("unfinished block")),
        "error" => {
            let result = agent_anthropic_cut(owner)?;
            result.append(event)?;
            return Ok(result);
        }
        "content_block_start" => {
            let start = field(event, "content_block")?;
            let kind = tag(&start)?;
            let kind = label(&kind)?;
            if kind == "text" {
                let mut part = TextPart::new(owner)?;
                let value = member(&start, "text")?.unwrap_or_else(|| text(py, ""));
                if !value.is_instance_of::<PyString>() {
                    return Err(invalid("text block"));
                }
                if value.is_truthy()? {
                    out.append(initial(event, start.cast()?, "text", &text(py, ""))?)?;
                } else {
                    out.append(event)?
                }
                let shown = part.restore(owner, Some(value.extract()?))?;
                blocks.set_item(&index, make(Content::Text(part))?)?;
                delta(&out, &index, &text(py, &shown), false)?;
                return Ok(out);
            }
            if kind == "tool_use" {
                blocks.set_item(
                    &index,
                    make(Content::Tool {
                        start: start.cast::<PyDict>()?.clone().unbind(),
                        raw: String::new(),
                    })?,
                )?;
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
                    make(Content::Opaque {
                        start: start.cast::<PyDict>()?.copy()?.unbind(),
                        raw: String::new(),
                        thinking: String::new(),
                        signature: String::new(),
                    })?,
                )?;
            }
        }
        "content_block_stop" => {
            if let Some(opened) = blocks.get_item(&index)? {
                blocks.del_item(&index)?;
                close(&out, owner, &opened, &index, true)?;
            }
        }
        "content_block_delta" => {
            if let Some(opened) = blocks.get_item(&index)? {
                let d = field(event, "delta")?;
                let key = tag(&d)?;
                let key = label(&key)?;
                let mut entry = opened.cast::<OpenBlock>()?.try_borrow_mut()?;
                match &mut entry.0 {
                    Content::Opaque {
                        start,
                        raw,
                        thinking,
                        signature,
                    } => {
                        thinking.push_str(label(&field(&d, "thinking")?)?);
                        signature.push_str(label(&field(&d, "signature")?)?);
                        if key == "input_json_delta"
                            && label(&tag(start.bind(py))?)? == "server_tool_use"
                        {
                            raw.push_str(label(&field(&d, "partial_json")?)?);
                        }
                    }
                    Content::Text(part) if key == "text_delta" => {
                        let value = field(&d, "text")?;
                        let chunk = value.extract::<&str>().map_err(|_| invalid("text delta"))?;
                        let shown = part.restore(owner, Some(chunk))?;
                        delta(&out, &index, &text(py, &shown), false)?;
                        return Ok(out);
                    }
                    Content::Tool { raw, .. } if key == "input_json_delta" => {
                        let value = field(&d, "partial_json")?;
                        raw.push_str(
                            value
                                .extract::<&str>()
                                .map_err(|_| invalid("partial_json"))?,
                        );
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
    m.add_class::<AnthropicStream>()?;
    export!(
        m,
        agent_anthropic_feed,
        agent_anthropic_cut,
        agent_anthropic_complete
    );
    Ok(())
}

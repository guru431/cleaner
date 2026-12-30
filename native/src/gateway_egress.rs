//! Payloads of confirmed, text-only provider requests. URLs, authentication,
//! transport and the final permission to send belong to the Python adapters.
use super::*;
use std::collections::HashMap;

#[pyfunction]
pub(super) fn agent_request<'py>(
    protocol: &str,
    context: &Obj<'py>,
    limit: &Obj<'py>,
    extra: &Dict<'py>,
) -> PyResult<Dict<'py>> {
    let py = context.py();
    let proto = Protocol::parse(protocol)?;
    let system = context.getattr("system")?;
    let messages = PyList::empty(py);
    let body = PyDict::new(py);
    if proto == Protocol::Anthropic {
        body.set_item("max_tokens", limit)?
    }
    body.update(extra.as_mapping())?;
    if proto != Protocol::Anthropic && system.is_truthy()? {
        let role = if proto == Protocol::Responses {
            "developer"
        } else {
            "system"
        };
        messages.append(record!(py,"role"=>role,"content"=>&system))?;
    }
    for message in context.getattr("messages")?.try_iter()? {
        let m = message?;
        messages.append(record!(py,"role"=>m.getattr("role")?,"content"=>m.getattr("text")?))?;
    }
    body.set_item("model", context.getattr("model")?)?;
    body.set_item(
        if proto == Protocol::Responses {
            "input"
        } else {
            "messages"
        },
        messages,
    )?;
    body.set_item("stream", true)?;
    match proto {
        Protocol::Anthropic if system.is_truthy()? => body.set_item("system", system)?,
        Protocol::Chat
            if !body.contains("max_completion_tokens")? && !body.contains("max_tokens")? =>
        {
            body.set_item("max_tokens", limit)?
        }
        Protocol::Responses => {
            body.set_item("store", false)?;
            if !body.contains("max_output_tokens")? {
                body.set_item("max_output_tokens", limit)?
            }
        }
        _ => {}
    }
    Ok(body)
}

#[pyfunction]
fn agent_choice<'py>(event: &Dict<'py>) -> PyResult<Dict<'py>> {
    let rows = field(event, "choices")?;
    if rows.is_none() {
        return Ok(PyDict::new(event.py()));
    }
    let list = rows.cast::<PyList>().map_err(|_| invalid("choices"))?;
    if list.is_empty() {
        return Ok(PyDict::new(event.py()));
    }
    if list.len() != 1 {
        return Err(invalid("choices"));
    }
    let choice = list
        .get_item(0)?
        .cast_into::<PyDict>()
        .map_err(|_| invalid("choices"))?;
    if let Some(idx) = choice.get_item("index")?
        && (!idx.is_exact_instance_of::<PyInt>() || !idx.eq(0)?)
    {
        return Err(invalid("index"));
    }
    Ok(choice)
}

#[pyfunction]
fn agent_provider_text<'py>(event: &Dict<'py>, chat: bool) -> PyResult<Option<Obj<'py>>> {
    let value = if chat {
        let delta = field(agent_choice(event)?.as_any(), "delta")?;
        if !delta.is_none() && !delta.is_instance_of::<PyDict>() {
            return Err(invalid("delta"));
        }
        field(&delta, "content")?
    } else {
        let (key, expected) = match label(&tag(event)?)? {
            "content_block_start" => ("content_block", "text"),
            "content_block_delta" => ("delta", "text_delta"),
            _ => return Ok(None),
        };
        let node = field(event, key)?;
        if label(&tag(&node)?)? != expected {
            return Ok(None);
        }
        field(&node, "text")?
    };
    Ok((value.is_instance_of::<PyString>() && value.is_truthy()?).then_some(value))
}

#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct AgentProviderStream {
    parts: HashMap<(usize, usize), String>,
    ids: HashMap<String, usize>,
}

fn index(node: &Obj<'_>, name: &str, default: usize) -> PyResult<usize> {
    let Some(value) = member(node, name)? else {
        return Ok(default);
    };
    value.extract::<usize>().map_err(|_| invalid("event"))
}

impl AgentProviderStream {
    fn locate(
        &mut self,
        event: &Obj<'_>,
        id: &Obj<'_>,
        fallback: Option<usize>,
    ) -> PyResult<usize> {
        let key = label(id)?;
        let idx = match fallback {
            Some(i) => i,
            None => index(
                event,
                "output_index",
                self.ids.get(key).copied().unwrap_or(0),
            )?,
        };
        if !key.is_empty() && *self.ids.entry(key.to_owned()).or_insert(idx) != idx {
            return Err(invalid("index"));
        }
        Ok(idx)
    }

    fn full(&mut self, key: (usize, usize), value: &Obj<'_>) -> PyResult<String> {
        let partial = self.parts.entry(key).or_default();
        let s = value.extract::<&str>().map_err(|_| invalid("final"))?;
        let tail = s
            .strip_prefix(partial.as_str())
            .ok_or_else(|| invalid("final"))?;
        partial.push_str(tail);
        Ok(tail.to_string())
    }

    fn item(&mut self, event: &Obj<'_>, item: &Obj<'_>, number: Option<usize>) -> PyResult<String> {
        if !item.is_instance_of::<PyDict>() {
            return Err(invalid("event"));
        }
        let idx = self.locate(event, &field(item, "id")?, number)?;
        let mut result = String::new();
        if label(&tag(item)?)? == "message"
            && let Some(content) = member(item, "content")?
        {
            let parts = content.cast::<PyList>().map_err(|_| invalid("event"))?;
            for (i, p) in parts.iter().enumerate() {
                if !p.is_instance_of::<PyDict>() {
                    return Err(invalid("event"));
                }
                if label(&tag(&p)?)? == "output_text" {
                    result.push_str(&self.full((idx, i), &field(&p, "text")?)?);
                }
            }
        }
        Ok(result)
    }
}

#[pymethods]
impl AgentProviderStream {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn feed(&mut self, event: &Obj<'_>) -> PyResult<Option<String>> {
        let kind = tag(event)?;
        match label(&kind)? {
            kind @ ("response.output_text.delta"
            | "response.output_text.done"
            | "response.content_part.done") => {
                let key = (
                    self.locate(event, &field(event, "item_id")?, None)?,
                    index(event, "content_index", 0)?,
                );
                if kind == "response.output_text.delta" {
                    let delta = field(event, "delta")?
                        .extract::<String>()
                        .map_err(|_| invalid("delta"))?;
                    self.parts.entry(key).or_default().push_str(&delta);
                    return Ok(Some(delta));
                }
                if kind == "response.output_text.done" {
                    return self.full(key, &field(event, "text")?).map(Some);
                }
                let part = field(event, "part")?;
                if !part.is_instance_of::<PyDict>() {
                    return Err(invalid("event"));
                }
                if label(&tag(&part)?)? == "output_text" {
                    return self.full(key, &field(&part, "text")?).map(Some);
                }
            }
            "response.output_item.added" | "response.output_item.done" => {
                return self.item(event, &field(event, "item")?, None).map(Some);
            }
            "response.completed" | "response.incomplete" => {
                let mut result = String::new();
                if let Some(response) = member(event, "response")? {
                    if !response.is_instance_of::<PyDict>() {
                        return Err(invalid("event"));
                    }
                    if let Some(value) = member(&response, "output")? {
                        let output = value.cast::<PyList>().map_err(|_| invalid("event"))?;
                        for (i, item) in output.iter().enumerate() {
                            result.push_str(&self.item(event, &item, Some(i))?);
                        }
                    }
                }
                return Ok(Some(result));
            }
            _ => {}
        }
        Ok(None)
    }
}

/// Content-only answers from confirmed sends and local consultations.
/// A Chat finish reason may precede a usage event. Responses instead requires
/// an explicit terminal response item even if the transport saw [DONE].
#[pyclass(module = "_cleaner_core")]
struct ModelAnswer {
    protocol: Protocol,
    #[pyo3(get)]
    ended: bool,
    #[pyo3(get)]
    pending: String,
}

#[pymethods]
impl ModelAnswer {
    #[new]
    fn new(protocol: &str) -> PyResult<Self> {
        let protocol = match protocol {
            "openai" | "local" => Protocol::Chat,
            other => Protocol::parse(other)?,
        };
        Ok(Self {
            protocol,
            ended: false,
            pending: String::new(),
        })
    }

    fn advance(
        &mut self,
        event: &Obj<'_>,
        outcome: &Obj<'_>,
        read: &Obj<'_>,
        key: &str,
    ) -> PyResult<(String, bool)> {
        if event.is_none() {
            self.ended |= self.protocol != Protocol::Responses;
            return Ok((String::new(), true));
        }
        let kind = tag(event)?;
        let kind = label(&kind)?;
        let mut length = false;
        let mut filtered = false;
        let mut incomplete = false;
        let mut stop = false;
        match self.protocol {
            Protocol::Chat => {
                let choice = agent_choice(event.cast::<PyDict>()?)?;
                let reason = field(&choice, "finish_reason")?;
                self.ended |= reason.is_truthy()?;
                length = reason.eq("length")?;
                filtered = reason.eq("content_filter")?;
            }
            Protocol::Anthropic if kind == "message_stop" => {
                self.ended = true;
                return Ok((String::new(), true));
            }
            Protocol::Anthropic if kind == "message_delta" => {
                let reason = field(&field(event, "delta")?, "stop_reason")?;
                self.ended |= reason.is_truthy()?;
                length = reason.eq("max_tokens")?;
            }
            Protocol::Responses if matches!(kind, "response.completed" | "response.incomplete") => {
                self.ended = true;
                stop = true;
                if kind == "response.incomplete" {
                    let details = field(&field(event, "response")?, "incomplete_details")?;
                    if !outcome.is_none()
                        && !details.is_none()
                        && !details.is_instance_of::<PyDict>()
                    {
                        return Err(invalid("event"));
                    }
                    let reason = field(&details, "reason")?;
                    length = reason.eq("max_output_tokens")?;
                    filtered = reason.eq("content_filter")?;
                    incomplete = !length;
                }
            }
            _ => {}
        }
        if !outcome.is_none() {
            if filtered {
                outcome.set_item("incomplete", "Ответ ограничен фильтром провайдера")?;
            } else if incomplete {
                outcome.set_item("incomplete", "Провайдер вернул неполный ответ")?;
            }
            if self.protocol == Protocol::Responses
                && matches!(kind, "response.refusal.delta" | "response.refusal.done")
            {
                outcome.set_item("incomplete", "Модель отказалась отвечать")?;
            }
            if length {
                outcome.set_item("truncated", true)?;
            }
        }
        let piece = read.call1((event,))?;
        if !piece.is_truthy()? {
            return Ok((String::new(), stop));
        }
        let value = piece.extract::<&str>()?;
        if key.is_empty() {
            return Ok((value.to_owned(), stop));
        }
        self.pending.push_str(value);
        let (shown, pending) = super::super::stream::redact_piece(&self.pending, key);
        self.pending = pending;
        Ok((shown, stop))
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentProviderStream>()?;
    m.add_class::<ModelAnswer>()?;
    export!(m, agent_choice, agent_provider_text, agent_request);
    Ok(())
}

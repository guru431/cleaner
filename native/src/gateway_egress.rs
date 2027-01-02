//! Payloads of confirmed, text-only provider requests. URLs, authentication,
//! transport and the final permission to send belong to the Python adapters.
use super::transport::{AgentReader, ResponseMode};
use super::*;
use pyo3::types::PyIterator;
use std::collections::HashMap;

// Keep the credential as the original immutable Python string. Native
// request preparation borrows it and repr never formats it.
#[pyclass(frozen, get_all, module = "_cleaner_core")]
pub(super) struct Connection {
    pub(super) protocol: String,
    pub(super) base_url: String,
    pub(super) auth_style: String,
    pub(super) api_key: Py<PyString>,
    pub(super) max_tokens: Py<PyAny>,
    pub(super) extra_body: Py<PyAny>,
}

#[pymethods]
impl Connection {
    #[new]
    #[pyo3(signature=(protocol, base_url, auth_style, api_key, max_tokens, extra_body=None))]
    fn new(
        py: Python<'_>,
        protocol: String,
        base_url: String,
        auth_style: String,
        api_key: Py<PyString>,
        max_tokens: Py<PyAny>,
        extra_body: Option<Py<PyAny>>,
    ) -> Self {
        Self {
            protocol,
            base_url,
            auth_style,
            api_key,
            max_tokens,
            extra_body: extra_body.unwrap_or_else(|| PyDict::new(py).into_any().unbind()),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let protocol = PyString::new(py, &self.protocol).repr()?;
        let url = PyString::new(py, &self.base_url).repr()?;
        Ok(format!("Connection(protocol={protocol}, base_url={url})"))
    }

    fn __eq__(&self, py: Python<'_>, other: &Self) -> PyResult<bool> {
        Ok(self.protocol == other.protocol
            && self.base_url == other.base_url
            && self.auth_style == other.auth_style
            && self.api_key.bind(py).as_any().eq(other.api_key.bind(py))?
            && self.max_tokens.bind(py).eq(other.max_tokens.bind(py))?
            && self.extra_body.bind(py).eq(other.extra_body.bind(py))?)
    }
}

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

fn choice<'py>(event: &Dict<'py>) -> PyResult<Dict<'py>> {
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

fn provider_error<T>(event: &Obj<'_>) -> PyResult<T> {
    Err(PyErr::from_value(transport::agent_provider_error(
        event, None,
    )?))
}

fn malformed<T>(py: Python<'_>, error: PyErr, responses: bool) -> PyResult<T> {
    if !error.is_instance_of::<PyValueError>(py) {
        return Err(error);
    }
    let reason = match (responses, error.value(py).str()?.to_str()?) {
        (false, "choices") => "провайдер вернул неверное число вариантов ответа",
        (false, "index") => "провайдер вернул неожиданный индекс варианта ответа",
        (true, "index") => "провайдер изменил индекс сообщения",
        (true, "final") => "итоговый текст провайдера расходится с потоком",
        (_, "delta") => "провайдер вернул неверный фрагмент текста",
        _ => "неверный формат события потока ответа",
    };
    Err(PyErr::from_value(
        py.import("cleaner.egress")?
            .call_method1("ProviderError", (reason,))?,
    ))
}

#[pyfunction]
fn agent_choice<'py>(event: &Dict<'py>) -> PyResult<Dict<'py>> {
    choice(event).or_else(|err| malformed(event.py(), err, false))
}

// Stateless protocol adapters use the same request builder and stop rules
// as a confirmed cloud send. Responses additionally needs a per-stream ledger.
#[pyclass(frozen, module = "_cleaner_core")]
struct ProviderProtocol(Protocol);

#[pymethods]
impl ProviderProtocol {
    #[getter]
    fn version(&self) -> &'static str {
        if self.0 == Protocol::Anthropic {
            "2023-06-01"
        } else {
            ""
        }
    }

    fn request<'py>(
        &self,
        ctx: &Obj<'py>,
        connection: &Connection,
    ) -> PyResult<(String, Dict<'py>, Dict<'py>)> {
        let protocol = match self.0 {
            Protocol::Chat => "chat",
            Protocol::Anthropic => "anthropic",
            Protocol::Responses => "responses",
        };
        let extra = PyDict::new(ctx.py());
        extra.call_method1("update", (connection.extra_body.bind(ctx.py()),))?;
        wire::agent_endpoint(
            protocol,
            ctx,
            &connection.base_url,
            connection.max_tokens.bind(ctx.py()),
            &extra,
            self.version(),
        )
    }

    fn text<'py>(&self, event: &Dict<'py>) -> PyResult<Option<Obj<'py>>> {
        agent_provider_text(event, self.0 == Protocol::Chat)
    }

    fn finish_reason<'py>(&self, event: &Dict<'py>) -> PyResult<Obj<'py>> {
        field(agent_choice(event)?.as_any(), "finish_reason")
    }

    fn finished(&self, event: &Dict<'_>) -> PyResult<bool> {
        match self.0 {
            Protocol::Chat => self.finish_reason(event)?.is_truthy(),
            Protocol::Anthropic => match label(&tag(event)?)? {
                "message_stop" => Ok(true),
                "message_delta" => field(&field(event, "delta")?, "stop_reason")?.is_truthy(),
                _ => Ok(false),
            },
            Protocol::Responses => Ok(matches!(
                label(&tag(event)?)?,
                "response.completed" | "response.incomplete"
            )),
        }
    }
}

#[pyfunction]
fn agent_provider_text<'py>(event: &Dict<'py>, chat: bool) -> PyResult<Option<Obj<'py>>> {
    let value = if chat {
        if let Some(error) = event.get_item("error")?
            && !error.is_none()
        {
            return provider_error(&error);
        }
        let delta = field(agent_choice(event)?.as_any(), "delta")?;
        if !delta.is_none() && !delta.is_instance_of::<PyDict>() {
            return malformed(event.py(), invalid("delta"), false);
        }
        field(&delta, "content")?
    } else {
        let (key, expected) = match label(&tag(event)?)? {
            "error" => return provider_error(&field(event, "error")?),
            "message_stop" => {
                return Err(PyErr::from_value(
                    event
                        .py()
                        .import("cleaner.egress")?
                        .call_method0("StreamEnd")?,
                ));
            }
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

    fn text(&mut self, event: &Obj<'_>) -> PyResult<Option<String>> {
        let py = event.py();
        match label(&tag(event)?)? {
            "error" => provider_error(
                &record!(py, "code" => field(event, "code")?, "message" => field(event, "message")?),
            ),
            "response.failed" => {
                let response =
                    member(event, "response")?.unwrap_or_else(|| PyDict::new(py).into_any());
                if !response.is_instance_of::<PyDict>() {
                    return malformed(py, invalid("event"), true);
                }
                provider_error(&field(&response, "error")?)
            }
            _ => self.feed(event).or_else(|err| malformed(py, err, true)),
        }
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

struct AnswerSource {
    events: AgentReader,
    outcome: Py<PyAny>,
    key: Py<PyString>,
    cancel: Py<PyAny>,
    local_error: Option<Py<PyAny>>,
}

/// Content-only answers from confirmed sends and local consultations.
/// A Chat finish reason may precede a usage event. Responses instead requires
/// an explicit terminal response item even if the transport saw [DONE].
#[pyclass(module = "_cleaner_core")]
struct ModelAnswer {
    protocol: Protocol,
    responses: AgentProviderStream,
    #[pyo3(get)]
    ended: bool,
    #[pyo3(get)]
    pending: String,
    stopped: bool,
    source: Option<AnswerSource>,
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
            responses: AgentProviderStream::default(),
            ended: false,
            pending: String::new(),
            stopped: false,
            source: None,
        })
    }

    #[staticmethod]
    fn from_response(
        response: &Obj<'_>,
        protocol: &str,
        cancel: Py<PyAny>,
        outcome: Py<PyAny>,
        key: Py<PyString>,
    ) -> PyResult<Self> {
        let py = response.py();
        let status = response.getattr("status_code")?.extract::<u16>()?;
        let local_error = if protocol == "local" {
            let errors = py.import("cleaner.local_llm")?.getattr("LocalLLMError")?;
            local::local_stream_status(status, &errors)?;
            Some(errors.unbind())
        } else if status >= 300 {
            let limit = py
                .import("cleaner.egress.cloud")?
                .getattr("_ERROR_BYTES")?
                .extract()?;
            return Err(PyErr::from_value(transport::cloud_error(
                response,
                key.bind(py).to_str()?,
                limit,
            )?));
        } else {
            None
        };
        let mode = if local_error.is_some() {
            ResponseMode::Local
        } else {
            ResponseMode::Cloud
        };
        let mut answer = Self::new(protocol)?;
        answer.source = Some(AnswerSource {
            events: AgentReader::response(response, Vec::new(), mode)?,
            outcome,
            key,
            cancel,
            local_error,
        });
        Ok(answer)
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<String>> {
        let Some(mut source) = self.source.take() else {
            return Ok(None);
        };
        let result = self.read_with(
            py,
            || source.events.read(py, true),
            source.outcome.bind(py),
            source.key.bind(py).to_str()?,
            source.cancel.bind(py),
        );
        match result {
            Ok(Some(piece)) => {
                self.source = Some(source);
                Ok(Some(piece))
            }
            Ok(None) if self.ended => Ok(None),
            Ok(None) => {
                let error = match source.local_error {
                    Some(errors) => errors
                        .bind(py)
                        .call1(("unavailable", "поток локальной модели оборвался"))?,
                    None => py
                        .import("cleaner.egress")?
                        .call_method1("ProviderError", ("поток ответа оборвался до конца",))?,
                };
                Err(PyErr::from_value(error))
            }
            Err(error) => {
                if let Some(errors) = source.local_error
                    && error
                        .is_instance(py, &py.import("cleaner.egress")?.getattr("ProviderError")?)
                {
                    return Err(PyErr::from_value(errors.bind(py).call1((
                        "bad_response",
                        "локальная модель отказала или превысила предел ответа",
                    ))?));
                }
                Err(error)
            }
        }
    }

    fn close(&mut self) {
        self.source = None;
    }

    fn read_from(
        &mut self,
        events: &Bound<'_, PyIterator>,
        done: &Obj<'_>,
        outcome: &Obj<'_>,
        key: &str,
        cancel: &Obj<'_>,
    ) -> PyResult<Option<String>> {
        let py = events.py();
        self.read_with(
            py,
            || {
                Ok(events.clone().next().transpose()?.map(|event| {
                    if event.is(done) {
                        py.None().into_bound(py)
                    } else {
                        event
                    }
                }))
            },
            outcome,
            key,
            cancel,
        )
    }

    fn advance(
        &mut self,
        event: &Obj<'_>,
        outcome: &Obj<'_>,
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
                let choice = choice(event.cast::<PyDict>()?)?;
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
        let piece = match self.protocol {
            Protocol::Responses => self.responses.text(event)?,
            protocol => agent_provider_text(event.cast()?, protocol == Protocol::Chat)?
                .map(|s| s.extract::<String>())
                .transpose()?,
        }
        .unwrap_or_default();
        if key.is_empty() || piece.is_empty() {
            return Ok((piece, stop));
        }
        self.pending.push_str(&piece);
        let (shown, pending) = super::super::stream::redact_piece(&self.pending, key);
        self.pending = pending;
        Ok((shown, stop))
    }
}

impl ModelAnswer {
    fn read_with<'py>(
        &mut self,
        py: Python<'py>,
        mut next: impl FnMut() -> PyResult<Option<Obj<'py>>>,
        outcome: &Obj<'py>,
        key: &str,
        cancel: &Obj<'py>,
    ) -> PyResult<Option<String>> {
        while !self.stopped {
            let Some(event) = next()? else {
                self.stopped = true;
                break;
            };
            if !cancel.is_none() && cancel.call_method0("is_set")?.is_truthy()? {
                self.ended = true;
                self.stopped = true;
                self.pending.clear();
                return Ok(None);
            }
            let (piece, stop) = match self.advance(&event, outcome, key) {
                Ok(result) => result,
                Err(err) if err.is_instance_of::<PyValueError>(py) => {
                    return malformed(py, err, false);
                }
                Err(err)
                    if err.is_instance(
                        py,
                        &py.import("cleaner.egress")?.getattr("ProviderError")?,
                    ) =>
                {
                    return Err(transport::scrubbed(err.value(py), key)?);
                }
                Err(err) => return Err(err),
            };
            self.stopped = stop;
            if !piece.is_empty() {
                return Ok(Some(piece));
            }
        }
        Ok((self.ended && !self.pending.is_empty()).then(|| std::mem::take(&mut self.pending)))
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Connection>()?;
    m.add("openai_provider", ProviderProtocol(Protocol::Chat))?;
    m.add("anthropic_provider", ProviderProtocol(Protocol::Anthropic))?;
    m.add("responses_provider", ProviderProtocol(Protocol::Responses))?;
    m.add_class::<AgentProviderStream>()?;
    m.add_class::<ModelAnswer>()?;
    export!(m, agent_choice, agent_provider_text, agent_request);
    Ok(())
}

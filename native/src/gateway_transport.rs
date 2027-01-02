//! Python owns the HTTP iterator and transport. Rust
//! consumes only byte chunks or decoded event lines and never opens a socket.
use super::super::stream::{self, Error, Events, Lines};
use super::*;
use pyo3::exceptions::{PyOverflowError, PyUnicodeError};
use pyo3::types::PyIterator;
use std::borrow::Cow;

fn transport_error(e: Error) -> PyErr {
    match e {
        Error::Limit => PyOverflowError::new_err("response limit"),
        Error::Utf8 => PyUnicodeError::new_err("invalid utf-8"),
    }
}

fn filtered<'a>(s: &'a str, py: Python<'_>, secrets: &[Py<PyBytes>]) -> PyResult<Cow<'a, str>> {
    let mut value = Cow::Borrowed(s);
    for secret in secrets {
        let token = std::str::from_utf8(secret.bind(py).as_bytes())
            .map_err(|_| invalid("invalid credential"))?;
        if !token.is_empty() && value.contains(token) {
            value = Cow::Owned(value.replace(token, "***"));
        }
    }
    Ok(value)
}

#[pyfunction]
pub(super) fn agent_passed_headers<'py>(
    headers: &Obj<'py>,
    names: Vec<String>,
    secrets: Vec<Py<PyBytes>>,
) -> PyResult<Dict<'py>> {
    let py = headers.py();
    let kept = PyDict::new(py);
    for name in names {
        if headers.contains(&name)? {
            let value = headers.get_item(&name)?;
            kept.set_item(name, filtered(value.extract()?, py, &secrets)?.as_ref())?;
        }
    }
    Ok(kept)
}

#[pyclass(module = "_cleaner_core")]
struct AgentLines(Lines, Vec<Py<PyBytes>>);
#[pymethods]
impl AgentLines {
    #[new]
    #[pyo3(signature=(total,event,max_lines,secrets=Vec::new()))]
    fn new(
        total: usize,
        event: usize,
        max_lines: Option<usize>,
        secrets: Vec<Py<PyBytes>>,
    ) -> Self {
        Self(Lines::new(total, event, max_lines), secrets)
    }
    fn push(&mut self, chunk: &[u8]) -> PyResult<()> {
        self.0.push(chunk).map_err(transport_error)
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyString>>> {
        self.read(py, false)
    }
    fn finish<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyString>>> {
        self.read(py, true)
    }
    // Pull one line at a time: never pre-read a second event before the
    // consumer has had a chance to stop or cancel the transport.
    fn read_from<'py>(
        &mut self,
        chunks: &Bound<'py, PyIterator>,
    ) -> PyResult<Option<Bound<'py, PyString>>> {
        let py = chunks.py();
        loop {
            if let Some(line) = self.read(py, false)? {
                return Ok(Some(line));
            }
            if !self.pull_chunk(chunks)? {
                return self.finish(py);
            }
        }
    }
}
impl AgentLines {
    fn pull_chunk(&mut self, chunks: &Bound<'_, PyIterator>) -> PyResult<bool> {
        let Some(chunk) = chunks.clone().next().transpose()? else {
            return Ok(false);
        };
        if let Ok(bytes) = chunk.cast::<PyBytes>() {
            self.push(bytes.as_bytes())?;
        } else {
            let bytes = chunks.py().get_type::<PyBytes>().call1((chunk,))?;
            self.push(bytes.cast::<PyBytes>()?.as_bytes())?;
        }
        Ok(true)
    }

    fn read<'py>(&mut self, py: Python<'py>, eof: bool) -> PyResult<Option<Bound<'py, PyString>>> {
        self.0
            .line(eof)
            .map_err(transport_error)?
            .map(|s| Ok(PyString::new(py, &filtered(s, py, &self.1)?)))
            .transpose()
    }
}

/// Buffer only the permitted bytes plus enough lookahead to recognize a
/// reflected credential straddling a truncated provider error message.
#[pyclass(module = "_cleaner_core")]
struct AgentBody {
    bytes: Vec<u8>,
    limit: usize,
    end: usize,
    strict: bool,
    secrets: Vec<Py<PyBytes>>,
}

#[pymethods]
impl AgentBody {
    #[new]
    fn new(py: Python<'_>, limit: usize, strict: bool, secrets: Vec<Py<PyBytes>>) -> Self {
        let lookahead = if strict {
            1
        } else {
            secrets
                .iter()
                .map(|s| s.bind(py).as_bytes().len())
                .max()
                .unwrap_or_default()
        };
        Self {
            bytes: vec![],
            limit,
            end: limit.saturating_add(lookahead),
            strict,
            secrets,
        }
    }
    fn push(&mut self, chunk: &[u8]) -> PyResult<bool> {
        self.bytes
            .extend_from_slice(&chunk[..chunk.len().min(self.end - self.bytes.len())]);
        if self.strict && self.bytes.len() > self.limit {
            return Err(transport_error(Error::Limit));
        }
        Ok(self.bytes.len() < self.end)
    }
    fn finish<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        if self.strict && self.bytes.len() > self.limit {
            return Err(transport_error(Error::Limit));
        }
        if self.strict && self.secrets.is_empty() {
            return Ok(PyBytes::new(py, &self.bytes));
        }
        let values = self.secrets.iter().map(|s| s.bind(py).clone()).collect();
        Ok(agent_redact(
            py,
            &self.bytes,
            values,
            self.limit,
            self.strict,
        ))
    }
}

#[pyfunction]
pub(super) fn agent_body<'py>(
    chunks: &Obj<'py>,
    limit: usize,
    strict: bool,
    secrets: Vec<Py<PyBytes>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let py = chunks.py();
    let mut body = AgentBody::new(py, limit, strict, secrets);
    for chunk in chunks.try_iter()? {
        if !body.push(chunk?.extract()?)? {
            break;
        }
    }
    body.finish(py)
}

#[pyfunction]
pub(super) fn agent_check_status(py: Python<'_>, status: u16, sent: bool) -> PyResult<()> {
    if (300..400).contains(&status) {
        let kwargs = PyDict::new(py);
        kwargs.set_item("status", status)?;
        if sent {
            kwargs.set_item("delivery", "responded")?;
        }
        return Err(PyErr::from_value(
            py.import("cleaner.egress")?.call_method(
                "ProviderError",
                ("провайдер ответил переадресацией — она не выполняется",),
                Some(&kwargs),
            )?,
        ));
    }
    Ok(())
}

// Keep the exception taxonomy of the active client without forwarding its
// message or request object, which may contain a subscription credential.
#[pyfunction]
pub(super) fn agent_forward_error<'py>(error: &Obj<'py>, classes: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = error.py();
    let module = py.import("cleaner.egress.forward")?;
    let is = |name| error.is_instance(&classes.getattr(name)?);
    let timeout = is("TimeoutException")?;
    let uncertain = if timeout {
        is("ReadTimeout")? || is("WriteTimeout")?
    } else {
        is("ReadError")? || is("WriteError")? || is("RemoteProtocolError")?
    };
    let kwargs = PyDict::new(py);
    kwargs.set_item("delivery", if uncertain { "unknown" } else { "not_sent" })?;
    if timeout {
        module.call_method("ProviderTimeout", (), Some(&kwargs))
    } else {
        module.call_method(
            "ProviderError",
            ("соединение с провайдером не удалось",),
            Some(&kwargs),
        )
    }
}

#[pyfunction]
pub(super) fn agent_models_response<'py>(
    response: &Obj<'py>,
    headers: &Dict<'py>,
    passed: Vec<String>,
    limit: usize,
) -> PyResult<(u16, Dict<'py>, Bound<'py, PyBytes>)> {
    let py = response.py();
    let status = response.getattr("status_code")?.extract()?;
    agent_check_status(py, status, false)?;
    let secrets = agent_secrets(py, wire::agent_login_values(headers)?.extract()?)?
        .into_iter()
        .map(Bound::unbind)
        .collect::<Vec<_>>();
    let filtered = agent_passed_headers(
        &response.getattr("headers")?,
        passed,
        secrets.iter().map(|s| s.clone_ref(py)).collect(),
    )?;
    let body = match agent_body(&response.call_method0("iter_bytes")?, limit, true, secrets) {
        Err(err) if err.is_instance_of::<PyOverflowError>(py) => {
            return Err(PyErr::from_value(
                py.import("cleaner.egress.forward")?
                    .call_method0("ProviderLimit")?,
            ));
        }
        result => result?,
    };
    Ok((status, filtered, body))
}

#[pyclass(module = "_cleaner_core")]
struct AgentEvents(Events);
#[pymethods]
impl AgentEvents {
    #[new]
    fn new(limit: usize) -> Self {
        Self(Events::new(limit))
    }
    fn feed<'py>(&mut self, py: Python<'py>, line: &str) -> PyResult<Option<Bound<'py, PyString>>> {
        Ok(self
            .0
            .feed(line)
            .map_err(transport_error)?
            .map(|s| PyString::new(py, s)))
    }
    fn read_from<'py>(
        &mut self,
        lines: &Bound<'py, PyIterator>,
        done: &Obj<'py>,
        error: &Obj<'py>,
    ) -> PyResult<Option<Obj<'py>>> {
        for line in lines.clone() {
            let Some(payload) = self.0.feed(line?.extract()?).map_err(transport_error)? else {
                continue;
            };
            if payload == "[DONE]" {
                return Ok(Some(done.clone()));
            }
            return parse_event(lines.py(), payload, error).map(Some);
        }
        // SSE discards pending data at EOF. The caller still verifies a
        // protocol-level stop event before marking a response complete.
        Ok(None)
    }
}

fn parse_event<'py>(py: Python<'py>, payload: &str, error: &Obj<'py>) -> PyResult<Obj<'py>> {
    let reason = match py.import("json")?.call_method1("loads", (payload,)) {
        Ok(event) if event.is_instance_of::<PyDict>() => return Ok(event),
        Ok(_) => "неверный формат события потока ответа",
        Err(err) if err.is_instance_of::<PyValueError>(py) => "повреждённое событие потока ответа",
        Err(err) => return Err(err),
    };
    Err(PyErr::from_value(error.call1((reason,))?))
}

// Native HTTP responses feed the SSE parser directly. A line is borrowed
// from the decompressed byte buffer until consumed by the event parser.
fn next_event<'py>(
    source: &Bound<'py, PyIterator>,
    lines: &mut AgentLines,
    events: &mut Events,
    error: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    let py = source.py();
    let mut eof = false;
    loop {
        if let Some(line) = lines.0.line(eof).map_err(transport_error)? {
            let line = filtered(line, py, &lines.1)?;
            let Some(payload) = events.feed(&line).map_err(transport_error)? else {
                continue;
            };
            if payload == "[DONE]" {
                return Ok(Some(py.None().into_bound(py)));
            }
            return parse_event(py, payload, error).map(Some);
        }
        if eof {
            return Ok(None);
        }
        eof = !lines.pull_chunk(source)?;
    }
}

enum Decoder {
    Lines(AgentLines),
    ProviderLines(AgentLines),
    Response {
        lines: AgentLines,
        events: Events,
        error: Py<PyAny>,
        provider: bool,
    },
    Events {
        parser: AgentEvents,
        marker: Py<PyAny>,
        error: Py<PyAny>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResponseMode {
    Cloud,
    Local,
    Agent,
    Lines,
}

// Holding the source only while a read can still succeed lets close(), an
// exception or [DONE] release the decoder buffers and upstream iterator at once.
#[pyclass(module = "_cleaner_core")]
pub(super) struct AgentReader(Option<(Py<PyIterator>, Decoder)>);

impl AgentReader {
    pub(super) fn upstream(upstream: &Obj<'_>) -> PyResult<Self> {
        if let Ok(response) = upstream.cast::<upstream::Upstream>() {
            return response.get().events(upstream.py());
        }
        let module = upstream.py().import("cleaner.egress.streaming")?;
        Self::events(
            &upstream.call_method0("lines")?,
            module.getattr("EVENT_BYTES")?.extract()?,
        )
    }

    pub(super) fn read<'py>(
        &mut self,
        py: Python<'py>,
        internal: bool,
    ) -> PyResult<Option<Obj<'py>>> {
        let Some((source, decoder)) = &mut self.0 else {
            return Ok(None);
        };
        let source = source.bind(py);
        let mut stop = false;
        let provider = matches!(
            decoder,
            Decoder::ProviderLines(_) | Decoder::Response { provider: true, .. }
        );
        let mut lines = false;
        let result = match decoder {
            Decoder::Response {
                lines: parser,
                events,
                error,
                ..
            } => {
                lines = true;
                let result = next_event(source, parser, events, error.bind(py));
                stop = matches!(&result, Ok(Some(event)) if event.is_none());
                result
            }
            Decoder::Lines(parser) | Decoder::ProviderLines(parser) => {
                lines = true;
                parser
                    .read_from(source)
                    .map(|piece| piece.map(Bound::into_any))
            }
            Decoder::Events {
                parser,
                marker,
                error,
            } => {
                let marker = marker.bind(py);
                let value = parser.read_from(source, marker, error.bind(py));
                if matches!(&value, Ok(Some(event)) if event.is(marker)) {
                    stop = true;
                    if internal {
                        Ok(Some(py.None().into_bound(py)))
                    } else {
                        value
                    }
                } else {
                    value
                }
            }
        };
        if stop || !matches!(result, Ok(Some(_))) {
            self.close();
        }
        match result {
            Err(error) if provider && !error.is_instance_of::<PyUnicodeError>(py) => {
                Err(upstream::read_error(py, error)?)
            }
            Err(error) if error.is_instance_of::<PyOverflowError>(py) => Err(PyErr::from_value(
                py.import("cleaner.egress.streaming")?
                    .call_method0("ResponseLimit")?,
            )),
            Err(error) if lines && error.is_instance_of::<PyUnicodeError>(py) => Err(
                PyErr::from_value(py.import("cleaner.egress")?.call_method1(
                    "ProviderError",
                    ("неверная кодировка события потока ответа",),
                )?),
            ),
            other => other,
        }
    }

    pub(super) fn response(
        response: &Obj<'_>,
        secrets: Vec<Py<PyBytes>>,
        mode: ResponseMode,
    ) -> PyResult<Self> {
        let py = response.py();
        let provider = matches!(mode, ResponseMode::Agent | ResponseMode::Lines);
        let module = py.import(if provider {
            "cleaner.egress.forward"
        } else {
            "cleaner.egress.cloud"
        })?;
        let event_bytes = module.getattr("EVENT_BYTES")?.extract()?;
        let reader = AgentLines::new(
            module.getattr("RESPONSE_BYTES")?.extract()?,
            event_bytes,
            if provider {
                module.getattr("EVENT_LINES")?.extract()?
            } else {
                None
            },
            secrets,
        );
        let decoder = if mode == ResponseMode::Lines {
            Decoder::ProviderLines(reader)
        } else {
            let streaming = py.import("cleaner.egress.streaming")?;
            let limit = if mode != ResponseMode::Cloud {
                streaming.getattr("EVENT_BYTES")?.extract()?
            } else {
                event_bytes
            };
            Decoder::Response {
                lines: reader,
                events: Events::new(limit),
                error: streaming.getattr("ProviderError")?.unbind(),
                provider,
            }
        };
        Ok(Self(Some((
            response.call_method0("iter_bytes")?.try_iter()?.unbind(),
            decoder,
        ))))
    }
}

#[pymethods]
impl AgentReader {
    #[staticmethod]
    fn lines(
        chunks: &Obj<'_>,
        total: usize,
        event: usize,
        max_lines: Option<usize>,
        secrets: Vec<Py<PyBytes>>,
    ) -> PyResult<Self> {
        let reader = AgentLines::new(total, event, max_lines, secrets);
        Ok(Self(Some((
            chunks.try_iter()?.unbind(),
            Decoder::Lines(reader),
        ))))
    }

    #[staticmethod]
    fn events(lines: &Obj<'_>, event_bytes: usize) -> PyResult<Self> {
        let module = lines.py().import("cleaner.egress.streaming")?;
        let reader = Decoder::Events {
            parser: AgentEvents::new(event_bytes),
            marker: module.getattr("DONE")?.unbind(),
            error: module.getattr("ProviderError")?.unbind(),
        };
        Ok(Self(Some((lines.try_iter()?.unbind(), reader))))
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        self.read(py, false)
    }

    fn close(&mut self) {
        self.0 = None;
    }
}

#[pyfunction]
fn agent_redact_piece(text: &str, key: &str) -> (String, String) {
    stream::redact_piece(text, key)
}

#[pyfunction]
fn agent_session_id(seed: &str) -> String {
    stream::session_id(seed)
}

#[pyfunction]
fn provider_reason(reason: &str, status: Option<i64>, kind: &str) -> (String, String) {
    // These are the only strings, apart from the adapter's own fixed reason,
    // that may enter the audit log. Provider detail remains a separate field.
    let status = status.unwrap_or_default();
    let reason = if reason.is_empty() {
        match status {
            400 => "провайдер отклонил запрос",
            401 | 403 => "провайдер отклонил ключ подключения",
            404 => "у провайдера нет такого адреса или модели",
            408 => "провайдер не ответил вовремя",
            413 => "запрос слишком длинный для провайдера",
            429 => "превышен предел запросов или средств у провайдера",
            500.. => "сбой на стороне провайдера",
            _ => "провайдер прервал ответ ошибкой",
        }
    } else {
        reason
    };
    let kind = match kind {
        "api_error"
        | "authentication_error"
        | "billing_error"
        | "context_length_exceeded"
        | "insufficient_quota"
        | "invalid_api_key"
        | "invalid_request_error"
        | "model_not_found"
        | "not_found_error"
        | "overloaded_error"
        | "permission_error"
        | "rate_limit_error"
        | "rate_limit_exceeded"
        | "request_too_large"
        | "server_error" => kind,
        _ => "",
    };
    let message = match (status, kind) {
        (0, "") => reason.to_owned(),
        (0, _) => format!("{reason} ({kind})"),
        (_, "") => format!("{reason} (код {status})"),
        _ => format!("{reason} (код {status}, {kind})"),
    };
    (message, kind.to_owned())
}

#[pyfunction]
pub(super) fn cloud_error<'py>(response: &Obj<'py>, key: &str, limit: usize) -> PyResult<Obj<'py>> {
    let py = response.py();
    let module = py.import("cleaner.egress.cloud")?;
    let status = response.getattr("status_code")?.extract::<u16>()?;
    let options = PyDict::new(py);
    options.set_item("status", status)?;
    if (300..400).contains(&status) {
        return module.call_method(
            "ProviderError",
            ("провайдер ответил переадресацией — она не выполняется",),
            Some(&options),
        );
    }
    let raw = match agent_body(&response.call_method0("iter_bytes")?, limit, true, vec![]) {
        Ok(raw) => raw,
        Err(err) if err.is_instance_of::<PyOverflowError>(py) => {
            return module.call_method("ProviderError", (), Some(&options));
        }
        Err(err) => return Err(err),
    };
    let mut body = match py.import("json")?.call_method1("loads", (&raw,)) {
        Ok(body) => body,
        Err(err) if err.is_instance_of::<PyValueError>(py) => raw
            .call_method1("decode", ("utf-8", "replace"))?
            .call_method0("strip")?,
        Err(err) => return Err(err),
    };
    if let Some(error) = member(&body, "error")?
        && error.is_truthy()?
    {
        body = error;
    }
    let (kind, detail) = wire::agent_error_details(&body)?;
    let (kind, detail) = agent_scrub(kind.extract()?, detail.extract()?, key);
    options.set_item("kind", kind)?;
    options.set_item("detail", detail)?;
    module.call_method("ProviderError", (), Some(&options))
}

#[pyfunction]
#[pyo3(signature=(error,status=None))]
pub(super) fn agent_provider_error<'py>(
    error: &Obj<'py>,
    status: Option<i64>,
) -> PyResult<Obj<'py>> {
    let py = error.py();
    let (kind, detail) = wire::agent_error_details(error)?;
    let options = PyDict::new(py);
    options.set_item("status", status)?;
    options.set_item("kind", kind)?;
    options.set_item("detail", detail)?;
    py.import("cleaner.egress")?
        .call_method("ProviderError", (), Some(&options))
}

pub(super) fn scrubbed(error: &Obj<'_>, key: &str) -> PyResult<PyErr> {
    let py = error.py();
    let (kind, detail) = agent_scrub(
        error.getattr("kind")?.extract()?,
        error.getattr("detail")?.extract()?,
        key,
    );
    let options = PyDict::new(py);
    options.set_item("status", error.getattr("status")?)?;
    options.set_item("kind", kind)?;
    options.set_item("detail", detail)?;
    Ok(PyErr::from_value(
        py.import("cleaner.egress")?
            .call_method("ProviderError", (), Some(&options))?,
    ))
}

#[pyfunction]
fn agent_scrub(kind: &str, detail: &str, key: &str) -> (String, String) {
    let kind = if !key.is_empty() && kind.contains(key) {
        ""
    } else {
        kind
    };
    let detail = if key.is_empty() {
        detail.to_string()
    } else {
        detail.replace(key, "***")
    };
    (kind.to_string(), detail.chars().take(300).collect())
}

// FR-8.8: a configured extension cannot replace the approved messages, pull
// provider-side history or enable external search, files or tools.
const FORBIDDEN: &[&str] = &[
    "model",
    "messages",
    "system",
    "stream",
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "input",
    "instructions",
    "previous_response_id",
    "conversation",
    "attachments",
    "files",
    "web_search_options",
    "mcp_servers",
    "container",
    "plugins",
    "search_parameters",
    "enable_search",
    "web_search",
    "search_options",
    "documents",
    "file_ids",
];

#[pyfunction]
#[pyo3(signature=(extra,protocol=""))]
pub(super) fn agent_check_extra(extra: &Obj<'_>, protocol: &str) -> PyResult<()> {
    let values = extra
        .cast::<PyDict>()
        .map_err(|_| invalid("дополнительные параметры — объект JSON"))?;
    if protocol == "openai"
        && let Some(n) = values.get_item("n")?
        && (!n.is_exact_instance_of::<PyInt>() || !n.eq(1)?)
    {
        return Err(invalid(
            "обычный чат поддерживает только один вариант ответа (n=1)",
        ));
    }
    let mut blocked = vec![];
    for (key, _) in values.iter() {
        if let Ok(name) = key.extract::<&str>()
            && FORBIDDEN.contains(&name)
        {
            blocked.push(name.to_owned())
        }
    }
    if !blocked.is_empty() {
        blocked.sort_unstable();
        return Err(PyValueError::new_err(format!(
            "эти поля задаёт сам Cleaner или они запрещены: {}",
            blocked.join(", ")
        )));
    }
    Ok(())
}

#[pyfunction]
fn agent_safe_cut(text: &str) -> usize {
    stream::safe_cut(text)
}
#[pyfunction]
fn agent_cut(text: &str, links: bool) -> usize {
    stream::delta_cut(text, links)
}
#[pyfunction]
fn agent_raw(text: &str, ends: Vec<String>) -> (usize, Option<Vec<String>>) {
    stream::raw_part(text, ends)
}

#[pyfunction]
pub(super) fn agent_secrets<'py>(
    py: Python<'py>,
    values: Vec<Bound<'py, PyString>>,
) -> PyResult<Vec<Bound<'py, PyBytes>>> {
    let values = values
        .iter()
        .map(PyStringMethods::to_str)
        .collect::<PyResult<Vec<_>>>()?;
    Ok(stream::wire_secrets(&values)
        .into_iter()
        .map(|s| PyBytes::new(py, &s))
        .collect())
}

#[pyfunction]
fn agent_redact<'py>(
    py: Python<'py>,
    raw: &[u8],
    secrets: Vec<Bound<'py, PyBytes>>,
    limit: usize,
    strict: bool,
) -> Bound<'py, PyBytes> {
    let secrets: Vec<_> = secrets.iter().map(PyBytesMethods::as_bytes).collect();
    let output = py.detach(|| stream::redact_response(raw, &secrets, limit, strict));
    PyBytes::new(py, &output)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "FORBIDDEN_EXTRA",
        pyo3::types::PyFrozenSet::new(m.py(), FORBIDDEN)?,
    )?;
    m.add_class::<AgentLines>()?;
    m.add_class::<AgentEvents>()?;
    m.add_class::<AgentReader>()?;
    m.add_class::<AgentBody>()?;
    export!(
        m,
        agent_body,
        agent_check_status,
        agent_forward_error,
        agent_models_response,
        agent_safe_cut,
        agent_cut,
        agent_redact_piece,
        agent_session_id,
        agent_scrub,
        agent_provider_error,
        cloud_error,
        provider_reason,
        agent_check_extra,
        agent_raw,
        agent_secrets,
        agent_passed_headers,
        agent_redact
    );
    Ok(())
}

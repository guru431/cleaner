//! Python owns the HTTP iterator, cancellation and provider exceptions. Rust
//! consumes only byte chunks or decoded event lines and never opens a socket.
use super::super::stream::{self, Error, Events, Lines};
use super::*;
use pyo3::exceptions::{PyOverflowError, PyUnicodeError};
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
fn agent_passed_headers<'py>(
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
}
impl AgentLines {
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

#[pyfunction]
fn agent_check_extra(extra: &Obj<'_>, openai: bool, forbidden: &Obj<'_>) -> PyResult<()> {
    let values = extra
        .cast::<PyDict>()
        .map_err(|_| invalid("дополнительные параметры — объект JSON"))?;
    if openai
        && let Some(n) = values.get_item("n")?
        && (!n.is_exact_instance_of::<PyInt>() || !n.eq(1)?)
    {
        return Err(invalid(
            "обычный чат поддерживает только один вариант ответа (n=1)",
        ));
    }
    let mut blocked = vec![];
    for (key, _) in values.iter() {
        if forbidden.contains(&key)? {
            blocked.push(key.extract::<String>()?)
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
fn agent_secrets<'py>(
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
    m.add_class::<AgentLines>()?;
    m.add_class::<AgentEvents>()?;
    m.add_class::<AgentBody>()?;
    export!(
        m,
        agent_safe_cut,
        agent_cut,
        agent_redact_piece,
        agent_session_id,
        agent_scrub,
        agent_check_extra,
        agent_raw,
        agent_secrets,
        agent_passed_headers,
        agent_redact
    );
    Ok(())
}

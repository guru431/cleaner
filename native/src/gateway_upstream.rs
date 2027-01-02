//! A successful POST transfers the response and the connection lease to
//! Upstream. All other paths release them here, including errors in close().
//! The Python adapter opens the socket and can interrupt a blocked HTTP read.
use super::transport::{self, AgentReader, ResponseMode};
use super::*;
use pyo3::exceptions::PyOverflowError;
use std::sync::Mutex;

fn transport_error(py: Python<'_>, error: PyErr, reading: bool) -> PyResult<PyErr> {
    let adapter = py.import("cleaner.egress.forward")?;
    let http = adapter.getattr("httpx")?;
    let reason = if reading {
        "соединение с провайдером оборвалось"
    } else {
        "соединение с провайдером не удалось"
    };
    let cause = if error.is_instance(py, &http.getattr("TimeoutException")?) {
        adapter.call_method0("ProviderTimeout")?
    } else if error.is_instance(py, &http.getattr("HTTPError")?)
        || error.is_instance(py, &http.getattr("StreamError")?)
    {
        adapter.call_method1("ProviderError", (reason,))?
    } else {
        return Ok(error);
    };
    Ok(PyErr::from_value(cause))
}

pub(super) fn read_error(py: Python<'_>, error: PyErr) -> PyResult<PyErr> {
    if error.is_instance_of::<PyOverflowError>(py) {
        return Ok(PyErr::from_value(
            py.import("cleaner.egress.forward")?
                .call_method0("ProviderLimit")?,
        ));
    }
    transport_error(py, error, true)
}

#[pyclass(frozen, module = "_cleaner_core")]
pub(super) struct Upstream {
    client: Py<PyAny>,
    owns_client: bool,
    release: Option<Py<PyAny>>,
    #[pyo3(get)]
    _response: Py<PyAny>,
    closed: Mutex<bool>,
    secrets: Vec<Py<PyBytes>>,
    #[pyo3(get)]
    status: u16,
    #[pyo3(get)]
    headers: Py<PyDict>,
}

impl Upstream {
    pub(super) fn events(&self, py: Python<'_>) -> PyResult<AgentReader> {
        self.reader(py, ResponseMode::Agent)
    }

    fn reader(&self, py: Python<'_>, mode: ResponseMode) -> PyResult<AgentReader> {
        match AgentReader::response(self._response.bind(py), self.secrets(py), mode) {
            Err(error) => Err(read_error(py, error)?),
            result => result,
        }
    }

    fn secrets(&self, py: Python<'_>) -> Vec<Py<PyBytes>> {
        self.secrets
            .iter()
            .map(|value| value.clone_ref(py))
            .collect()
    }
}

#[pymethods]
impl Upstream {
    #[new]
    #[pyo3(signature=(client,response,secrets,passed=None,*,owns_client,release=None))]
    fn new(
        client: Py<PyAny>,
        response: &Obj<'_>,
        secrets: Vec<Bound<'_, PyString>>,
        passed: Option<Vec<String>>,
        owns_client: bool,
        release: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let py = response.py();
        let passed = match passed {
            Some(passed) => passed,
            None => py
                .import("cleaner.egress.forward")?
                .getattr("_PASSED")?
                .extract()?,
        };
        let secrets = transport::agent_secrets(py, secrets)?;
        let headers = transport::agent_passed_headers(
            &response.getattr("headers")?,
            passed,
            secrets.iter().cloned().map(Bound::unbind).collect(),
        )?;
        Ok(Self {
            client,
            owns_client,
            release,
            _response: response.clone().unbind(),
            closed: Mutex::new(false),
            secrets: secrets.into_iter().map(Bound::unbind).collect(),
            status: response.getattr("status_code")?.extract()?,
            headers: headers.unbind(),
        })
    }

    fn lines(&self, py: Python<'_>) -> PyResult<AgentReader> {
        self.reader(py, ResponseMode::Lines)
    }

    #[pyo3(signature=(limit,*,strict=false))]
    fn read<'py>(
        &self,
        py: Python<'py>,
        limit: usize,
        strict: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let result = self
            ._response
            .bind(py)
            .call_method0("iter_bytes")
            .and_then(|chunks| transport::agent_body(&chunks, limit, strict, self.secrets(py)));
        match result {
            Err(error) => Err(read_error(py, error)?),
            result => result,
        }
    }

    fn abort(&self, py: Python<'_>) -> PyResult<()> {
        // A completed response may already have returned its socket to the
        // pool. The adapter checks httpx.is_closed before touching it.
        let closed = locked(py, &self.closed)?;
        if !*closed {
            py.import("cleaner.egress.forward")?
                .call_method1("abort_response", (self._response.bind(py),))?;
        }
        Ok(())
    }

    fn close(&self, py: Python<'_>) -> PyResult<()> {
        if std::mem::replace(&mut *locked(py, &self.closed)?, true) {
            return Ok(());
        }
        let response = self._response.bind(py).call_method0("close");
        let client = self
            .owns_client
            .then(|| self.client.bind(py).call_method0("close"));
        if let Some(release) = &self.release {
            release.call0(py)?;
        }
        client.transpose()?;
        response?;
        Ok(())
    }
}

// Reuse a client only for an ordinary configured origin. Pinned requests
// own a lease for the exact IP, and an injected transport owns its client.
fn acquire<'py>(
    adapter: &Bound<'py, PyModule>,
    url: &str,
    target: &Obj<'py>,
    transport: &Obj<'py>,
) -> PyResult<(Obj<'py>, Option<Py<PyAny>>)> {
    if !transport.is_none() {
        let client = adapter.call_method1("_test_client", (url, transport, !target.is_none()))?;
        let release = client.getattr("close")?;
        return Ok((client, Some(release.unbind())));
    }
    if target.is_none() {
        return Ok((adapter.call_method1("_client", (url,))?, None));
    }
    let (client, release) = adapter
        .call_method1("_lease", (url, target.getattr("address")?))?
        .extract()?;
    Ok((client, Some(release)))
}

#[pyfunction]
fn agent_reach(py: Python<'_>, base_url: &str, transport: &Obj<'_>) -> PyResult<u16> {
    let url = endpoints::provider_url(py, base_url)?;
    let adapter = py.import("cleaner.egress.forward")?;
    let verify = !url.getattr("scheme")?.eq("http")?;
    match adapter.call_method1("_probe", (url, transport, verify)) {
        Ok(status) => status.extract(),
        Err(error) => Err(transport_error(py, error, false)?),
    }
}

#[pyfunction]
fn agent_forward<'py>(
    out: &Obj<'py>,
    connection: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    passed: Vec<String>,
    transport: &Obj<'py>,
    target: &Obj<'py>,
) -> PyResult<Upstream> {
    let py = out.py();
    let adapter = py.import("cleaner.egress.forward")?;
    let (url, query, headers, secrets) = wire::agent_outbound(out, connection, state, settings)?;
    let (endpoint, headers, extensions) = wire::agent_route(&url, &query, &headers, target)?;
    let content = out.getattr("body")?;
    let (client, release) = acquire(&adapter, &url, target, transport)?;
    let send = || {
        let response = match adapter
            .call_method1("_send", (&client, endpoint, headers, extensions, content))
        {
            Ok(response) => response,
            Err(error) => {
                let http = adapter.getattr("httpx")?;
                if error.is_instance(py, &http.getattr("HTTPError")?) {
                    return Err(PyErr::from_value(transport::agent_forward_error(
                        error.value(py),
                        &http,
                    )?));
                }
                return Err(error);
            }
        };
        let take = || {
            transport::agent_check_status(py, response.getattr("status_code")?.extract()?, true)?;
            Upstream::new(
                client.unbind(),
                &response,
                secrets.extract()?,
                Some(passed),
                false,
                release.as_ref().map(|r| r.clone_ref(py)),
            )
        };
        let result = take();
        if result.is_err() {
            response.call_method0("close")?;
        }
        result
    };
    let result = send();
    if result.is_err()
        && let Some(release) = release
    {
        release.call0(py)?;
    }
    result
}

#[pyfunction]
fn agent_get<'py>(
    url: &str,
    headers: &Dict<'py>,
    target: &Obj<'py>,
    limit: usize,
    transport: &Obj<'py>,
) -> PyResult<(u16, Dict<'py>, Bound<'py, PyBytes>)> {
    let py = headers.py();
    let adapter = py.import("cleaner.egress.forward")?;
    if target.is_none() {
        return Err(invalid("не указан проверенный адрес провайдера"));
    }
    let (endpoint, sent, extensions) = wire::agent_route(url, "", headers, target)?;
    let passed = adapter.getattr("_PASSED")?.extract()?;
    let (client, release) = acquire(&adapter, url, target, transport)?;
    let result = adapter
        .call_method1("_send", (client, endpoint, sent, extensions))
        .and_then(|response| {
            let result = transport::agent_models_response(&response, headers, passed, limit);
            response.call_method0("close")?;
            result
        });
    if let Some(release) = release {
        release.call0(py)?;
    }
    match result {
        Err(error) => Err(transport_error(py, error, false)?),
        result => result,
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Upstream>()?;
    export!(m, agent_get, agent_forward, agent_reach);
    Ok(())
}

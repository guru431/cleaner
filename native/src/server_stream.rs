//! Closing an agent stream may write the last ledger block. Never close an
//! iterator while a worker is inside next(), and keep the installer waiting
//! for every deferred close, including a reply nobody started consuming.
use super::Obj;
use crate::{
    gateway::{agent_call, agent_model_names, agent_sent},
    service::{callback, fields},
    web::{
        Dict,
        http::model_list,
        response::{json, state},
    },
};
use pyo3::{
    exceptions::{PyException, PyRuntimeError},
    prelude::*,
    types::{PyBytes, PyDict},
};

fn on_done(pool: &Obj<'_>, future: &Obj<'_>, done: &Obj<'_>) -> PyResult<()> {
    if pool.hasattr("on_done")? {
        pool.call_method1("on_done", (future, done))?;
    } else {
        future.call_method1("add_done_callback", (done,))?;
    }
    Ok(())
}

#[pyfunction]
fn close_stream(close: &Obj<'_>) -> PyResult<()> {
    let py = close.py();
    if let Err(error) = close.call0() {
        if !error.is_instance_of::<PyException>(py) {
            return Err(error);
        }
        py.import("logging")?
            .call_method1("getLogger", ("cleaner.web.routes_agent",))?
            .call_method1(
                "error",
                (
                    "Agent stream close failed: kind=%s",
                    error.get_type(py).name()?,
                ),
            )?;
    }
    Ok(())
}

#[pyfunction]
fn if_cancelled(close: &Obj<'_>, future: &Obj<'_>) -> PyResult<()> {
    if future.call_method0("cancelled")?.is_truthy()? {
        close_stream(close)?;
    }
    Ok(())
}

fn schedule(pool: &Obj<'_>, close: &Obj<'_>) -> PyResult<()> {
    let py = pool.py();
    match pool.call_method1("submit", (callback!(py, close_stream, close),)) {
        Ok(done) => on_done(pool, &done, &callback!(py, if_cancelled, close)),
        Err(e) if e.is_instance_of::<PyRuntimeError>(py) => close_stream(close),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn after_read(pool: &Obj<'_>, close: &Obj<'_>, read: &Obj<'_>) -> PyResult<()> {
    if read.call_method0("cancelled")?.is_truthy()? {
        // Executor.shutdown(cancel_futures=True) holds the submission lock.
        close_stream(close)
    } else {
        schedule(pool, close)
    }
}

#[pyfunction]
fn agent_disconnect(pool: &Obj<'_>, reply: &Obj<'_>, reading: Option<&Obj<'_>>) -> PyResult<()> {
    let mut close = reply.getattr("close")?;
    if close.is_none() {
        close = reply.getattr("events")?.getattr("close")?;
    }
    if let Some(read) = reading
        && !read.call_method0("done")?.is_truthy()?
    {
        let stop = reply.getattr("stop")?;
        let stopped = if stop.is_none() {
            Ok(())
        } else {
            stop.call0().map(|_| ())
        };
        // Even a transport error interrupting a read must schedule cleanup.
        let done = callback!(pool.py(), after_read, pool, &close);
        on_done(pool, read, &done)?;
        return stopped;
    }
    schedule(pool, &close)
}

#[pyfunction]
fn unused_reply(pool: &Obj<'_>, future: &Obj<'_>) -> PyResult<()> {
    if !future.call_method0("cancelled")?.is_truthy()?
        && future.call_method0("exception")?.is_none()
    {
        let reply = future.call_method0("result")?;
        if !reply.getattr("events")?.is_none() {
            agent_disconnect(pool, &reply, None)?;
        }
    }
    Ok(())
}

#[pyfunction]
fn agent_abandoned(pool: &Obj<'_>, future: &Obj<'_>) -> PyResult<()> {
    on_done(pool, future, &callback!(pool.py(), unused_reply, pool))
}

// The ASGI response and its async generator may both observe cancellation.
// No second read may be submitted until the previous result is consumed.
#[pyclass(module = "_cleaner_core")]
struct AgentStreamDelivery {
    pool: Py<PyAny>,
    reply: Py<PyAny>,
    pending: Option<Py<PyAny>>,
    closed: bool,
}

#[pymethods]
impl AgentStreamDelivery {
    #[new]
    fn new(pool: Py<PyAny>, reply: Py<PyAny>) -> Self {
        Self {
            pool,
            reply,
            pending: None,
            closed: false,
        }
    }

    fn read<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        if self.closed {
            return Ok(None);
        }
        if self.pending.is_some() {
            return Err(PyRuntimeError::new_err(
                "An agent stream read is already in progress",
            ));
        }
        let next = py.import("builtins")?.getattr("next")?;
        let events = self.reply.bind(py).getattr("events")?;
        // The stream only produces bytes. None signals completion without
        // crossing the executor boundary with StopIteration.
        match self
            .pool
            .bind(py)
            .call_method1("submit", (next, events, py.None()))
        {
            Ok(future) => {
                self.pending = Some(future.clone().unbind());
                Ok(Some(future))
            }
            Err(error) if error.is_instance_of::<PyRuntimeError>(py) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn received(&mut self, chunk: &Obj<'_>) -> bool {
        self.pending = None;
        self.closed |= chunk.is_none();
        !self.closed
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let pending = self.pending.take();
        agent_disconnect(
            self.pool.bind(py),
            self.reply.bind(py),
            pending.as_ref().map(|future| future.bind(py)),
        )
    }
}

#[pyfunction]
fn agent_submit<'py>(
    request: &Obj<'py>,
    caller: &Obj<'py>,
    protocol: &str,
    path: &str,
    body: &Dict<'py>,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let call = agent_call(request, caller, protocol, path, Some(body))?;
    let state = state(request)?;
    let pool = state.getattr("agent_pool")?;
    let task = pool.call_method1("submit", (state.getattr("agent")?.getattr("handle")?, call))?;
    Ok((pool, task))
}

#[pyfunction]
fn agent_body_refused(request: &Obj<'_>, caller: &Obj<'_>, reason: &str) -> PyResult<()> {
    let owner = caller.getattr("user")?.getattr("id")?;
    let details =
        fields!(request.py(), "key" => caller.getattr("key")?.getattr("id")?, "reason" => reason);
    state(request)?.getattr("repo")?.call_method(
        "audit",
        ("agent_refused", owner),
        Some(&details),
    )?;
    Ok(())
}

fn raw_response<'py>(reply: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = reply.py();
    let body = reply.getattr("body")?;
    let body = if body.is_truthy()? {
        body
    } else {
        PyBytes::new(py, b"").into_any()
    };
    py.import("fastapi.responses")?.call_method1(
        "Response",
        (body, reply.getattr("status")?, reply.getattr("headers")?),
    )
}

#[pyfunction]
fn agent_response<'py>(pool: &Obj<'py>, reply: &Obj<'py>, stream: &Obj<'py>) -> PyResult<Obj<'py>> {
    if reply.getattr("events")?.is_none() {
        return raw_response(reply);
    }
    stream.call1((pool, reply))
}

#[pyfunction]
fn agent_http_models<'py>(
    request: &Obj<'py>,
    caller: &Obj<'py>,
    anthropic: bool,
) -> PyResult<Obj<'py>> {
    let state = state(request)?;
    let key = caller.getattr("key")?;
    if !anthropic && key.getattr("upstream")?.eq("client")? {
        let call = agent_call(request, caller, "chat", "/models", None)?;
        return raw_response(
            &state
                .getattr("agent")?
                .call_method1("client_models", (call,))?,
        );
    }
    let names = agent_model_names(&state.getattr("repo")?, &key)?;
    json(
        &model_list(request.py(), names.extract()?, anthropic)?,
        200,
        None,
    )
}

#[pyfunction]
fn agent_receipt_response<'py>(
    request: &Obj<'py>,
    caller: &Obj<'py>,
    chat: &str,
    request_id: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let state = state(request)?;
    let headers = fields!(py, "cache-control" => "no-store");
    match agent_sent(
        &state.getattr("repo")?,
        &state.getattr("agent")?,
        caller,
        chat,
        request_id,
    )? {
        Some(body) => json(body.cast()?, 200, Some(&headers)),
        None => {
            headers.set_item("retry-after", "1")?;
            json(&fields!(py, "status" => "pending"), 202, Some(&headers))
        }
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentStreamDelivery>()?;
    m.add_function(wrap_pyfunction!(agent_submit, m)?)?;
    m.add_function(wrap_pyfunction!(agent_body_refused, m)?)?;
    m.add_function(wrap_pyfunction!(agent_response, m)?)?;
    m.add_function(wrap_pyfunction!(agent_http_models, m)?)?;
    m.add_function(wrap_pyfunction!(agent_receipt_response, m)?)?;
    m.add_function(wrap_pyfunction!(agent_disconnect, m)?)?;
    m.add_function(wrap_pyfunction!(agent_abandoned, m)?)
}

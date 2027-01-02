//! ASGI request accounting. A reservation covers only incoming bytes, a
//! gateway slot covers the entire exchange including a streaming response.
use super::{AgentSlots, Dict, Obj};
use crate::service::callback;
use crate::web::{
    admin::http_error,
    response::{agent_busy, queue_response},
};
use pyo3::{
    exceptions::PyRuntimeError,
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[pyclass(module = "_cleaner_core")]
struct IncomingBody {
    remaining: usize,
    #[pyo3(get)]
    complete: bool,
    reservation: Option<Py<PyAny>>,
    slots: Option<Py<AgentSlots>>,
}

#[pymethods]
impl IncomingBody {
    fn receive(&mut self, message: &Dict<'_>) -> PyResult<()> {
        if self.complete {
            return Ok(());
        }
        let size = message
            .get_item("body")?
            .map(|v| v.len())
            .transpose()?
            .unwrap_or(0);
        let Some(left) = self.remaining.checked_sub(size) else {
            return Err(http_error(message.py(), 413, "Слишком большой запрос")?);
        };
        self.remaining = left;
        self.complete = message
            .get_item("type")?
            .map(|v| v.eq("http.disconnect"))
            .transpose()?
            .unwrap_or(false)
            || !message
                .get_item("more_body")?
                .map(|v| v.is_truthy())
                .transpose()?
                .unwrap_or(false);
        if self.complete
            && let Some(ticket) = self.reservation.take()
        {
            ticket.call_method0(message.py(), "release")?;
        }
        Ok(())
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(slots) = self.slots.take() {
            slots.try_borrow_mut(py)?.release()?;
        }
        if let Some(ticket) = self.reservation.take() {
            ticket.call_method0(py, "release")?;
        }
        Ok(())
    }
}

fn reserve(
    scope: &Dict<'_>,
    state: &Obj<'_>,
    limit: usize,
    per_address: usize,
) -> PyResult<Py<PyAny>> {
    let host: String = match scope.get_item("client")? {
        Some(client) if client.is_truthy()? => client.get_item(0)?.extract()?,
        _ => String::new(),
    };
    let options = PyDict::new(scope.py());
    options.set_item("count", 0)?;
    options.set_item("user_bytes", per_address)?;
    Ok(state
        .getattr("jobs")?
        .getattr("budget")?
        .call_method("reserve", (format!("адрес {host}"), limit), Some(&options))?
        .unbind())
}

#[pyfunction]
fn begin_body(
    scope: &Dict<'_>,
    plan: (usize, bool, bool),
    per_address: usize,
) -> PyResult<Option<IncomingBody>> {
    let py = scope.py();
    let (limit, needs_budget, agent) = plan;
    let state = scope
        .get_item("app")?
        .ok_or_else(|| PyRuntimeError::new_err("Missing ASGI app"))?
        .getattr("state")?;
    let slots: Option<Py<AgentSlots>> = if agent {
        state.getattr("agent_slots")?.extract()?
    } else {
        None
    };
    if let Some(ref slots) = slots
        && !slots.try_borrow_mut(py)?.acquire()
    {
        return Ok(None);
    }
    let mut body = IncomingBody {
        remaining: limit,
        complete: false,
        reservation: None,
        slots,
    };
    if needs_budget {
        match reserve(scope, &state, limit, per_address) {
            Ok(ticket) => body.reservation = Some(ticket),
            Err(err) => {
                body.close(py)?;
                return Err(err);
            }
        }
    }
    Ok(Some(body))
}

type Limits = (usize, usize, usize, usize);

fn request_plan(
    scope: &Dict<'_>,
    limits: Limits,
    include_headers: bool,
) -> PyResult<(usize, bool, bool)> {
    let py = scope.py();
    let state = scope.as_any().get_item("app")?.getattr("state")?;
    let files = py
        .import("builtins")?
        .call_method1("getattr", (&state, "max_file_bytes", 0))?
        .extract::<usize>()?;
    let (default, agent, login, overhead) = limits;
    let path = scope.as_any().get_item("path")?;
    let method = scope.call_method1("get", ("method", ""))?;
    let headers = if include_headers {
        scope.call_method1("get", ("headers", PyTuple::empty(py)))?
    } else {
        PyTuple::empty(py).into_any()
    };
    super::body_admission(
        method.extract()?,
        path.extract()?,
        &headers,
        (default, agent, login, files.saturating_add(overhead)),
    )
}

#[pyfunction]
fn body_limit(scope: &Dict<'_>, limits: Limits) -> PyResult<usize> {
    Ok(request_plan(scope, limits, false)?.0)
}

#[pyfunction]
fn admit_body<'py>(scope: &Dict<'py>, limits: Limits, per_address: usize) -> PyResult<Obj<'py>> {
    let py = scope.py();
    let plan = request_plan(scope, limits, true)?;
    match begin_body(scope, plan, per_address) {
        Ok(Some(body)) => Ok(Bound::new(py, body)?.into_any()),
        Ok(None) => {
            let slots = scope
                .as_any()
                .get_item("app")?
                .getattr("state")?
                .getattr("agent_slots")?;
            agent_busy(scope, slots.getattr("limit")?.extract()?)
        }
        Err(error)
            if error.is_instance(py, &py.import("cleaner.queueing")?.getattr("QueueFull")?) =>
        {
            let request = py.import("fastapi")?.call_method1("Request", (scope,))?;
            queue_response(&request, error.value(py).as_any())
        }
        Err(error) => Err(error),
    }
}

// Multiple executor threads may finish after an HTTP disconnect. Count
// callbacks as work too, until they have scheduled any follow-up close.
#[pyclass(frozen, module = "_cleaner_core")]
#[derive(Default)]
struct PendingWork(AtomicUsize);

#[pymethods]
impl PendingWork {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn begin(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    #[pyo3(signature = (_future=None))]
    fn finish(&self, _future: Option<&Obj<'_>>) -> PyResult<()> {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .map(|_| ())
            .map_err(|_| PyRuntimeError::new_err("No pending work"))
    }
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn submit<'py>(
        slf: &Bound<'py, Self>,
        submit: &Obj<'py>,
        function: &Obj<'py>,
        args: &Bound<'py, PyTuple>,
        kwargs: &Dict<'py>,
    ) -> PyResult<Obj<'py>> {
        let call = PyTuple::new(
            slf.py(),
            std::iter::once(function.clone())
                .chain(args.iter())
                .collect::<Vec<_>>(),
        )?;
        slf.get().begin();
        let future = match submit.call(call, Some(kwargs)) {
            Ok(future) => future,
            Err(error) => {
                slf.get().finish(None)?;
                return Err(error);
            }
        };
        future.call_method1("add_done_callback", (slf.getattr("finish")?,))?;
        Ok(future)
    }

    fn on_done(slf: &Bound<'_, Self>, future: &Obj<'_>, callback: &Obj<'_>) -> PyResult<()> {
        let done = callback!(slf.py(), follow_up, slf, callback);
        slf.get().begin();
        // A completed Future runs the callback synchronously and may
        // propagate its BaseException. Only follow_up releases this count.
        future.call_method1("add_done_callback", (done,))?;
        Ok(())
    }
}

#[pyfunction]
fn follow_up(work: &Bound<'_, PendingWork>, callback: &Obj<'_>, result: &Obj<'_>) -> PyResult<()> {
    let completed = callback.call1((result,));
    work.get().finish(None)?;
    completed.map(|_| ())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<IncomingBody>()?;
    m.add_function(wrap_pyfunction!(body_limit, m)?)?;
    m.add_function(wrap_pyfunction!(admit_body, m)?)?;
    m.add_class::<PendingWork>()?;
    m.add_function(wrap_pyfunction!(begin_body, m)?)
}

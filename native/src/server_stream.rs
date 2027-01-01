//! Closing an agent stream may write the last ledger block. Never close an
//! iterator while a worker is inside next(), and keep the installer waiting
//! for every deferred close, including a reply nobody started consuming.
use super::Obj;
use crate::service::callback;
use pyo3::{
    exceptions::{PyException, PyRuntimeError},
    prelude::*,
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(agent_disconnect, m)?)?;
    m.add_function(wrap_pyfunction!(agent_abandoned, m)?)
}

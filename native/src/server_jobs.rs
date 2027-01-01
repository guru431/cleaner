//! The queue owns the metadata. The Python subclass holds executor callbacks
//! and synchronization primitives so cycles through Future remain GC-visible.
use super::{Dict, Obj};
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Queued,
    Running,
    Cancelled,
}

#[pyclass(subclass, module = "_cleaner_core")]
struct Job {
    #[pyo3(get)]
    id: String,
    #[pyo3(get)]
    user: String,
    #[pyo3(get)]
    chat: String,
    #[pyo3(get)]
    item: String,
    #[pyo3(get)]
    kind: String,
    #[pyo3(get)]
    created: String,
    #[pyo3(get)]
    deadline: Option<f64>,
    phase: Phase,
}

#[pymethods]
impl Job {
    #[new]
    fn new(
        id: String,
        owner: (String, String, String),
        kind: String,
        created: String,
        now: f64,
        max_wait: f64,
    ) -> Self {
        // Original files are never stored. A batch of scans must be able to
        // outlive the normal timer and still run, even on a saturated pool.
        let deadline = (kind != "file").then_some(now + max_wait);
        let (user, chat, item) = owner;
        Self {
            id,
            user,
            chat,
            item,
            kind,
            created,
            deadline,
            phase: Phase::Queued,
        }
    }

    #[getter]
    fn state(&self) -> &'static str {
        match self.phase {
            Phase::Queued => "queued",
            Phase::Running => "running",
            Phase::Cancelled => "cancelled",
        }
    }

    // Under the task lock only one caller obtains the payload. Remove all
    // references to raw inputs before notifying an executor or cancelling it.
    fn claim<'py>(
        slf: &Bound<'py, Self>,
        now: Option<f64>,
    ) -> PyResult<Option<(Obj<'py>, Obj<'py>)>> {
        let run = {
            let mut job = slf.try_borrow_mut()?;
            if job.phase != Phase::Queued {
                return Ok(None);
            }
            let run = now.is_some_and(|time| job.deadline.is_none_or(|limit| time < limit));
            job.phase = if run {
                Phase::Running
            } else {
                Phase::Cancelled
            };
            run
        };
        let py = slf.py();
        let payload = if run {
            (slf.getattr("fn")?, slf.getattr("args")?)
        } else {
            (slf.getattr("cancelled")?, slf.getattr("future")?)
        };
        slf.setattr("fn", py.None())?;
        slf.setattr("args", PyTuple::empty(py))?;
        slf.setattr("cancelled", py.None())?;
        let timer = slf.getattr("timer")?;
        if !timer.is_none() {
            timer.call_method0("cancel")?;
        }
        Ok(Some(payload))
    }

    fn arm(slf: &Bound<'_, Self>, timer: &Obj<'_>, wait: f64, reason: &str) -> PyResult<()> {
        {
            let job = slf.try_borrow()?;
            if job.phase != Phase::Queued || job.deadline.is_none() {
                return Ok(());
            }
        }
        if !slf.getattr("future")?.call_method0("done")?.is_truthy()? {
            let alarm = timer.call1((wait, slf.getattr("cancel")?, (reason,)))?;
            alarm.setattr("daemon", true)?;
            slf.setattr("timer", &alarm)?;
            alarm.call_method0("start")?;
        }
        Ok(())
    }

    fn settle(slf: &Bound<'_, Self>, interrupted: &str, file_interrupted: &str) -> PyResult<()> {
        let (cancelling, file) = {
            let job = slf.try_borrow()?;
            (job.phase == Phase::Cancelled, job.kind == "file")
        };
        if slf
            .getattr("future")?
            .call_method0("cancelled")?
            .is_truthy()?
        {
            let reason = if file { file_interrupted } else { interrupted };
            slf.call_method1("cancel", (reason,))?;
        } else if !cancelling {
            slf.getattr("reservation")?.call_method0("release")?;
        }
        if cancelling {
            // The worker can finish while the cancellation handler is still
            // saving the failure. Shutdown must wait for that write too.
            slf.getattr("cancellation_done")?.call_method0("wait")?;
        }
        let timer = slf.getattr("timer")?;
        if !timer.is_none() {
            timer.call_method0("cancel")?;
        }
        Ok(())
    }
}

#[pyfunction]
fn cancel_targets<'py>(
    tasks: &Dict<'py>,
    chat: &str,
    item: Option<&str>,
) -> PyResult<Vec<Obj<'py>>> {
    let mut result = vec![];
    for (_, task) in tasks.iter() {
        let job = task.extract::<PyRef<'_, Job>>()?;
        if job.chat == chat && item.is_none_or(|id| job.item == id) {
            result.push(task.clone());
        }
    }
    Ok(result)
}

#[pyfunction]
fn owned_jobs<'py>(tasks: &Dict<'py>, user: &str) -> PyResult<Vec<Dict<'py>>> {
    let mut rows = vec![];
    for (_, task) in tasks.iter() {
        let job = task.extract::<PyRef<'_, Job>>()?;
        if job.user != user {
            continue;
        }
        let row = PyDict::new(tasks.py());
        row.set_item("id", &job.id)?;
        row.set_item("chat_id", &job.chat)?;
        row.set_item("item_id", &job.item)?;
        row.set_item("kind", &job.kind)?;
        row.set_item("status", job.state())?;
        row.set_item("created_at", &job.created)?;
        row.set_item("cancellable", job.phase == Phase::Queued)?;
        rows.push(row);
    }
    Ok(rows)
}

#[pyfunction]
fn job_overview<'py>(tasks: &Dict<'py>, workers: usize, max_wait: f64) -> PyResult<Dict<'py>> {
    let py = tasks.py();
    let (mut running, mut queued) = (0, 0);
    let (mut oldest, mut timed) = (String::new(), String::new());
    for (_, task) in tasks.iter() {
        let job = task.extract::<PyRef<'_, Job>>()?;
        match job.phase {
            Phase::Running => running += 1,
            Phase::Queued => {
                queued += 1;
                if oldest.is_empty() || job.created < oldest {
                    oldest.clone_from(&job.created);
                }
                if job.deadline.is_some() && (timed.is_empty() || job.created < timed) {
                    timed.clone_from(&job.created);
                }
            }
            Phase::Cancelled => (),
        }
    }
    let out = PyDict::new(py);
    let expires = if timed.is_empty() {
        String::new()
    } else {
        let module = py.import("datetime")?;
        let start = module
            .getattr("datetime")?
            .call_method1("fromisoformat", (timed,))?;
        let wait = module.call_method1("timedelta", (0, max_wait))?;
        start
            .call_method1("__add__", (wait,))?
            .call_method0("isoformat")?
            .extract()?
    };
    out.set_item("workers", workers)?;
    out.set_item("running", running)?;
    out.set_item("queued", queued)?;
    out.set_item("oldest", oldest)?;
    out.set_item("expires", expires)?;
    Ok(out)
}

#[pyfunction]
fn shutdown_jobs(
    pools: &Bound<'_, PyTuple>,
    monotonic: &Obj<'_>,
    wait: &Obj<'_>,
) -> PyResult<usize> {
    let py = pools.py();
    let options = PyDict::new(py);
    options.set_item("wait", false)?;
    options.set_item("cancel_futures", true)?;
    for pool in pools.iter() {
        pool.getattr("_executor")?
            .call_method("shutdown", (), Some(&options))?;
    }
    let time = || monotonic.call0()?.extract::<f64>();
    let start = time()?;
    let mut unfinished = 0;
    for pool in pools.iter() {
        let pending = pool.getattr("_pending")?.call_method0("copy")?;
        let remaining =
            (pool.getattr("_stop_wait")?.extract::<f64>()? - (time()? - start)).max(0.0);
        unfinished += wait.call1((pending, remaining))?.get_item(1)?.len()?;
    }
    Ok(unfinished)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Job>()?;
    m.add_function(wrap_pyfunction!(cancel_targets, m)?)?;
    m.add_function(wrap_pyfunction!(owned_jobs, m)?)?;
    m.add_function(wrap_pyfunction!(job_overview, m)?)?;
    m.add_function(wrap_pyfunction!(shutdown_jobs, m)?)
}

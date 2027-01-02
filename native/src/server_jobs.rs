//! The queue owns the metadata. The Python subclass holds executor callbacks
//! and synchronization primitives so cycles through Future remain GC-visible.
use super::{Dict, Obj};
use crate::service::{fields, mutation::uuid};
use crate::storage::lock;
use pyo3::{
    exceptions::PyException,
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

    fn run(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let work = {
            let _guard = lock(slf)?;
            let now = py.import("time")?.call_method0("monotonic")?.extract()?;
            Self::claim(slf, Some(now))?
        };
        let Some((function, args)) = work else {
            return Ok(());
        };
        if slf.try_borrow()?.phase == Phase::Cancelled {
            return cancelled(slf, &jobs(py)?.getattr("EXPIRED")?, function, args);
        }
        let result = function.call1(args.cast::<PyTuple>()?);
        if let Err(error) = result {
            if !error.is_instance_of::<PyException>(py) {
                return Err(error);
            }
            // Never log arguments or exception messages (SEC-11).
            let name = function
                .getattr("__name__")
                .unwrap_or_else(|_| pyo3::types::PyString::new(py, "?").into_any());
            jobs(py)?.getattr("log")?.call_method1(
                "error",
                ("фоновое задание %s: %s", name, error.get_type(py).name()?),
            )?;
        }
        Ok(())
    }

    fn cancel(slf: &Bound<'_, Self>, reason: &Obj<'_>) -> PyResult<bool> {
        let work = {
            let _guard = lock(slf)?;
            Self::claim(slf, None)?
        };
        if let Some((callback, future)) = work {
            cancelled(slf, reason, callback, future)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn finished(slf: &Bound<'_, Self>, _future: &Obj<'_>) -> PyResult<()> {
        let result = settle(slf);
        let pool = slf.getattr("pool")?;
        forget(&pool, slf)?;
        slf.setattr("pool", slf.py().None())?;
        result
    }
}

fn jobs(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.web.jobs")
}

// Neither a cancellation callback nor Future.cancel (which may call
// finished synchronously) may run under a task or pool lock.
fn cancelled(
    task: &Bound<'_, Job>,
    reason: &Obj<'_>,
    callback: Obj<'_>,
    future: Obj<'_>,
) -> PyResult<()> {
    let py = task.py();
    let notify = || -> PyResult<()> {
        if !callback.is_none()
            && let Err(error) = callback.call1((reason,))
        {
            if !error.is_instance_of::<PyException>(py) {
                return Err(error);
            }
            jobs(py)?
                .getattr("log")?
                .call_method1("error", ("отмена задания: %s", error.get_type(py).name()?))?;
        }
        Ok(())
    };
    let result = notify();
    task.getattr("reservation")?.call_method0("release")?;
    task.getattr("cancellation_done")?.call_method0("set")?;
    if !future.is_none() {
        future.call_method0("cancel")?;
    }
    result
}

fn settle(slf: &Bound<'_, Job>) -> PyResult<()> {
    let (cancelling, file) = {
        let job = slf.try_borrow()?;
        (job.phase == Phase::Cancelled, job.kind == "file")
    };
    if slf
        .getattr("future")?
        .call_method0("cancelled")?
        .is_truthy()?
    {
        let reason = if file {
            "FILE_INTERRUPTED"
        } else {
            "INTERRUPTED"
        };
        Job::cancel(slf, &jobs(slf.py())?.getattr(reason)?)?;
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

fn forget(pool: &Obj<'_>, task: &Obj<'_>) -> PyResult<()> {
    let done = task.getattr("settled")?;
    {
        let _guard = lock(pool)?;
        pool.getattr("_tasks")?.del_item(task.getattr("id")?)?;
    }
    done.call_method1("set_result", (pool.py().None(),))?;
    pool.getattr("_pending")?.call_method1("discard", (done,))?;
    Ok(())
}

fn cancel_task(task: &Obj<'_>) -> PyResult<bool> {
    let job = task.cast::<Job>()?;
    let reason = if job.try_borrow()?.kind == "file" {
        "FILE_CANCELLED"
    } else {
        "CANCELLED"
    };
    Job::cancel(job, &jobs(task.py())?.getattr(reason)?)
}

#[pyclass(subclass, module = "_cleaner_core")]
struct JobPool;

#[pymethods]
impl JobPool {
    #[new]
    #[pyo3(signature = (*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    #[pyo3(signature=(r#fn, *args))]
    fn submit<'py>(
        slf: &Bound<'py, Self>,
        r#fn: &Obj<'py>,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<()> {
        let reservation = slf.getattr("budget")?.call_method1("reserve", ("",))?;
        slf.call_method1("submit_reserved", (r#fn, args, reservation))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(r#fn, args, reservation, *, user="", chat="", item="", kind="", cancelled=None))]
    fn submit_reserved<'py>(
        slf: &Bound<'py, Self>,
        r#fn: &Obj<'py>,
        args: &Obj<'py>,
        reservation: &Obj<'py>,
        user: &str,
        chat: &str,
        item: &str,
        kind: &str,
        cancelled: Option<&Obj<'py>>,
    ) -> PyResult<()> {
        let py = slf.py();
        let prepare = || -> PyResult<_> {
            let module = jobs(py)?;
            let threading = module.getattr("threading")?;
            let created = slf.call_method0("now")?.call_method0("isoformat")?;
            let now = module.getattr("time")?.call_method0("monotonic")?;
            let task = module
                .call_method1(
                    "Task",
                    (
                        uuid(py)?,
                        (user, chat, item),
                        kind,
                        created,
                        now,
                        slf.getattr("max_wait")?,
                    ),
                )?
                .cast_into::<Job>()?;
            task.setattr("fn", r#fn)?;
            task.setattr("args", py.get_type::<PyTuple>().call1((args,))?)?;
            task.setattr("reservation", reservation)?;
            task.setattr("cancelled", cancelled)?;
            task.setattr("lock", threading.call_method0("RLock")?)?;
            task.setattr("cancellation_done", threading.call_method0("Event")?)?;
            task.setattr("future", py.None())?;
            task.setattr("timer", py.None())?;
            task.setattr("settled", module.call_method0("Future")?)?;
            Ok((task, threading.getattr("Timer")?))
        };
        match prepare() {
            Ok((task, timer)) => Self::enqueue(slf, &task, &timer),
            Err(error) => {
                reservation.call_method0("release")?;
                Err(error)
            }
        }
    }

    fn enqueue(slf: &Bound<'_, Self>, task: &Bound<'_, Job>, timer: &Obj<'_>) -> PyResult<()> {
        let reservation = task.getattr("reservation")?;
        reservation.setattr("attached", true)?;
        task.setattr("pool", slf)?;
        {
            let _guard = lock(slf)?;
            // Make shutdown wait even for a synchronous executor that has
            // started running the job but hasn't returned its Future yet.
            slf.getattr("_pending")?
                .call_method1("add", (task.getattr("settled")?,))?;
            slf.getattr("_tasks")?.set_item(task.getattr("id")?, task)?;
        }
        let future = match slf
            .getattr("_executor")?
            .call_method1("submit", (task.getattr("run")?,))
        {
            Ok(future) => future,
            Err(error) => {
                reservation.call_method0("release")?;
                forget(slf, task)?;
                return Err(error);
            }
        };
        task.setattr("future", &future)?;
        future.call_method1("add_done_callback", (task.getattr("finished")?,))?;
        let _guard = lock(task)?;
        Job::arm(
            task,
            timer,
            slf.getattr("max_wait")?.extract()?,
            &jobs(slf.py())?.getattr("EXPIRED")?.extract::<String>()?,
        )
    }

    fn owned<'py>(slf: &Bound<'py, Self>, user: &str) -> PyResult<Vec<Dict<'py>>> {
        let _guard = lock(slf)?;
        owned_jobs(slf.getattr("_tasks")?.cast()?, user)
    }

    fn overview<'py>(slf: &Bound<'py, Self>) -> PyResult<Dict<'py>> {
        let workers = slf
            .getattr("_executor")?
            .getattr("_max_workers")
            .ok()
            .map(|w| w.extract())
            .transpose()?
            .unwrap_or(0);
        let _guard = lock(slf)?;
        job_overview(
            slf.getattr("_tasks")?.cast()?,
            workers,
            slf.getattr("max_wait")?.extract()?,
        )
    }

    fn cancel(slf: &Bound<'_, Self>, task_id: &str, user: &str) -> PyResult<Option<bool>> {
        let task = {
            let _guard = lock(slf)?;
            slf.getattr("_tasks")?.cast::<PyDict>()?.get_item(task_id)?
        };
        match task {
            Some(task) if task.cast::<Job>()?.try_borrow()?.user == user => {
                cancel_task(&task).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn cancel_item(slf: &Bound<'_, Self>, chat: &str, item: &str) -> PyResult<bool> {
        for task in cancel_targets(slf, chat, Some(item))? {
            if cancel_task(&task)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn cancel_chat(slf: &Bound<'_, Self>, chat: &str) -> PyResult<()> {
        for task in cancel_targets(slf, chat, None)? {
            cancel_task(&task)?;
        }
        Ok(())
    }
}

fn cancel_targets<'py>(pool: &Obj<'py>, chat: &str, item: Option<&str>) -> PyResult<Vec<Obj<'py>>> {
    let _guard = lock(pool)?;
    let tasks = pool.getattr("_tasks")?.cast_into::<PyDict>()?;
    let mut result = vec![];
    for (_, task) in tasks.iter() {
        let job = task.extract::<PyRef<'_, Job>>()?;
        if job.chat == chat && item.is_none_or(|id| job.item == id) {
            result.push(task.clone());
        }
    }
    Ok(result)
}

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

pub(super) fn interrupt_jobs(repo: &Obj<'_>) -> PyResult<()> {
    let py = repo.py();
    let constants = jobs(py)?;
    let count = repo.call_method1(
        "fail_interrupted",
        (
            constants.getattr("INTERRUPTED")?,
            constants.getattr("FILE_INTERRUPTED")?,
        ),
    )?;
    if count.is_truthy()? {
        repo.call_method(
            "audit",
            ("jobs_interrupted",),
            Some(&fields!(py, "count" => count)),
        )?;
    }
    Ok(())
}

// Agent cleanup and the remaining job pools must finish before the CLI
// closes SQLite. Count work pending after the deadline, including streams
// detached from clients. The launcher uses that count on process exit.
#[pyfunction]
fn stop_server(
    state: &Obj<'_>,
    pools: &Bound<'_, PyTuple>,
    close_clients: &Obj<'_>,
) -> PyResult<()> {
    let py = state.py();
    let agents = state.getattr("agent_pool")?;
    let options = fields!(py, "wait" => false, "cancel_futures" => true);
    agents.call_method("shutdown", (), Some(&options))?;
    close_clients.call0()?;
    state
        .getattr("service")?
        .getattr("live")?
        .call_method0("cancel_all")?;
    let unfinished = shutdown_jobs(
        pools,
        &py.import("time")?.getattr("monotonic")?,
        &py.import("concurrent.futures")?.getattr("wait")?,
    )?;
    state.setattr(
        "unfinished_jobs",
        unfinished + agents.call_method0("pending")?.extract::<usize>()?,
    )?;
    interrupt_jobs(&state.getattr("repo")?)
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
    m.add_class::<JobPool>()?;
    m.add_function(wrap_pyfunction!(stop_server, m)?)?;
    m.add_function(wrap_pyfunction!(shutdown_jobs, m)?)
}

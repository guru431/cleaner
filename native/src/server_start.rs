//! Initialize the service and its independent job executors. The ASGI
//! lifespan owns the drain listener and passes the pools back on shutdown.
use super::{AgentSlots, IssuedKeys, ManualCopies, Obj, jobs::interrupt_jobs};
use crate::{service::fields, web::config::apply_suffixes};
use pyo3::{prelude::*, types::PyDict};

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Setup<'py> {
    host_ip: Obj<'py>,
    client_networks: Obj<'py>,
    secure_cookies: bool,
    tz: Obj<'py>,
    cert_file: Obj<'py>,
    studio_oidc: Obj<'py>,
    engines: Obj<'py>,
    cloud_send: Obj<'py>,
    max_text_chars: usize,
    max_file_mb: u32,
    drain_socket: Obj<'py>,
}

type Pools<'py> = (Obj<'py>, Obj<'py>, Obj<'py>, Obj<'py>);

fn job_pool<'py>(provided: Obj<'py>, workers: usize, prefix: &str) -> PyResult<Obj<'py>> {
    if provided.is_truthy()? {
        return Ok(provided);
    }
    let py = provided.py();
    let jobs = py.import("cleaner.web.jobs")?.getattr("Jobs")?;
    if prefix.is_empty() {
        return jobs.call0();
    }
    let executor = py
        .import("concurrent.futures")?
        .call_method1("ThreadPoolExecutor", (workers, prefix))?;
    jobs.call1((executor,))
}

#[pyfunction]
fn start_server<'py>(
    state: &Obj<'py>,
    repo: &Obj<'py>,
    clock: &Obj<'py>,
    pools: Pools<'py>,
    workers: (usize, usize, usize),
    config: Setup<'py>,
) -> PyResult<(Obj<'py>, Pools<'py>)> {
    let py = state.py();
    let access = py
        .import("cleaner.web.network_access")?
        .getattr("NetworkAccess")?
        .call_method1("load", (repo, config.host_ip, config.client_networks))?;
    // A long PDF or quality run must not consume the workers needed for
    // interactive requests. All queues still share one memory budget.
    let (send_workers, file_workers, agent_workers) = workers;
    let jobs = job_pool(pools.0, 0, "")?;
    let sends = job_pool(pools.1, send_workers, "cleaner-send")?;
    let files = job_pool(pools.2, file_workers, "cleaner-file")?;
    let measures = job_pool(pools.3, 1, "cleaner-eval")?;
    let budget = jobs.getattr("budget")?;
    for pool in [&jobs, &sends, &files, &measures] {
        pool.setattr("budget", &budget)?;
        pool.setattr("now", clock.getattr("now")?)?;
    }
    let cloud = if config.cloud_send.is_truthy()? {
        config.cloud_send
    } else {
        py.import("cleaner.egress.cloud")?.getattr("send")?
    };
    let issuer = if config.studio_oidc.is_truthy()? {
        Some(config.studio_oidc.getattr("issuer")?)
    } else {
        None
    };
    let options = fields!(py, "submit" => jobs.getattr("submit")?, "send_submit" => sends.getattr("submit")?,
        "cloud_send" => cloud, "file_submit" => files.getattr("submit")?, "budget" => &budget, "studio_issuer" => issuer);
    let service = py.import("cleaner.service")?.call_method(
        "ChatService",
        (repo, config.max_text_chars, &config.engines),
        Some(&options),
    )?;
    let drain = py.import("cleaner.web.drain")?;
    let agent_pool = drain.call_method1("AgentExecutor", (agent_workers,))?;
    let update = drain.call_method1("UpdateDrain", (&budget, &agent_pool, config.drain_socket))?;
    let agent = py
        .import("cleaner.agent_service")?
        .call_method1("AgentService", (repo, &config.engines, clock))?;

    state.setattr("repo", repo)?;
    state.setattr("network_access", access)?;
    let secret = repo.getattr("global_key")?.extract()?;
    state.setattr(
        "issued_keys",
        IssuedKeys::new(clock.clone().unbind(), secret),
    )?;
    state.setattr("manual_copies", ManualCopies::new(clock.clone().unbind()))?;
    state.setattr("clock", clock)?;
    state.setattr("engines", config.engines)?;
    state.setattr("jobs", &jobs)?;
    // The dashboard has its own column order, independent of shutdown order.
    state.setattr("job_pools", (&jobs, &files, &sends, &measures))?;
    state.setattr("measures", &measures)?;
    state.setattr("measure", fields!(py, "status" => "idle"))?;
    state.setattr("unfinished_jobs", 0)?;
    state.setattr(
        "max_file_bytes",
        u64::from(config.max_file_mb) * 1024 * 1024,
    )?;
    state.setattr("service", service)?;
    state.setattr("agent", agent)?;
    state.setattr("agent_pool", agent_pool)?;
    state.setattr("agent_slots", AgentSlots::new(agent_workers))?;
    let throttle = py.import("cleaner.web.auth")?.getattr("Throttle")?;
    for name in ["throttle", "workspace_throttle", "key_throttle"] {
        state.setattr(name, throttle.call1((clock,))?)?;
    }
    state.setattr("secure_cookies", config.secure_cookies)?;
    state.setattr("studio_oidc", config.studio_oidc)?;
    state.setattr("tz", config.tz)?;
    state.setattr("cert_file", config.cert_file)?;
    interrupt_jobs(repo)?;
    apply_suffixes(repo)?;
    Ok((update, (jobs, sends, files, measures)))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(start_server, m)?)
}

//! Ownership checks for the jobs page, polling and cancellation.
use super::{
    Dict, Obj,
    admin::http_error,
    protocol::locale::ChatDisplay,
    response::{json, web_page},
    state::{job_batches, job_positions},
};
use crate::service::fields;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[pyfunction]
fn queued_jobs(pools: &Obj<'_>, owner: &str) -> PyResult<usize> {
    let mut count = 0;
    for pool in pools.try_iter()? {
        for job in pool?.call_method1("owned", (owner,))?.try_iter()? {
            count += usize::from(job?.get_item("chat_id")?.is_truthy()?);
        }
    }
    Ok(count)
}

#[pyfunction]
fn cancel_job(pools: &Obj<'_>, owner: &str, job: &str) -> PyResult<()> {
    for pool in pools.try_iter()? {
        let cancelled = pool?.call_method1("cancel", (job, owner))?;
        if cancelled.is_none() {
            continue;
        }
        if !cancelled.is_truthy()? {
            return Err(http_error(
                pools.py(),
                409,
                "Обработка уже началась: отмена ожидающего задания недоступна",
            )?);
        }
        return Ok(());
    }
    Err(http_error(pools.py(), 404, "Задание не найдено")?)
}

fn jobs_snapshot<'py>(request: &Obj<'py>, owner: &str, names: &Dict<'py>) -> PyResult<Dict<'py>> {
    let py = request.py();
    let display = ChatDisplay::new(request)?;
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let (batches, active) = job_batches(&repo.call_method1("recent_batches", (owner,))?)?;
    let rows = PyList::empty(py);
    for pool in state.getattr("job_pools")?.try_iter()? {
        for job in pool?.call_method1("owned", (owner,))?.try_iter()? {
            let job = job?.cast_into::<PyDict>()?;
            let chat = repo.call_method1("chat", (job.as_any().get_item("chat_id")?,))?;
            if chat.is_none() || !chat.getattr("user_id")?.eq(owner)? {
                continue;
            }
            let item = repo.call_method1(
                "item",
                (chat.getattr("id")?, job.as_any().get_item("item_id")?),
            )?;
            job.set_item("chat_title", display.chat(&chat)?.getattr("title")?)?;
            let name = names.call_method1("get", (job.as_any().get_item("kind")?, "Обработка"))?;
            job.set_item("name", display.tr.call1((name,))?)?;
            if item.is_none() {
                job.set_item("progress", "")?;
            } else {
                job.set_item("progress", display.progress(item.getattr("meta")?.cast()?)?)?;
            }
            rows.append(job)?;
        }
    }
    let jobs = job_positions(&rows)?;
    let opts = fields!(py, "sort_keys" => true);
    let json = py
        .import("json")?
        .call_method("dumps", ((&jobs, &batches),), Some(&opts))?;
    let version = format!("{:x}", Sha256::digest(json.extract::<&str>()?.as_bytes()));
    Ok(
        fields!(py, "active" => active || !jobs.is_empty(), "jobs" => jobs, "batches" => batches, "version" => version),
    )
}

#[pyfunction]
fn job_status<'py>(batches: &Dict<'py>) -> PyResult<Dict<'py>> {
    let result = PyDict::new(batches.py());
    for (batch, rows) in batches.iter() {
        let mut counts = BTreeMap::<String, usize>::new();
        for row in rows.try_iter()? {
            let row = row?;
            let status = if row.get_item("cancelled")?.is_truthy()? {
                "cancelled".to_owned()
            } else {
                row.get_item("status")?.extract()?
            };
            *counts.entry(status).or_default() += 1;
        }
        result.set_item(batch, counts)?;
    }
    Ok(result)
}

/// Polls expose aggregate counts. Only build a replacement HTML fragment
/// when the client reports an older version of the list.
fn jobs_update<'py>(request: &Obj<'py>, viewer: &Obj<'py>, snapshot: &Dict<'py>) -> PyResult<()> {
    let owner = viewer.getattr("user")?.getattr("id")?;
    let pools = request
        .getattr("app")?
        .getattr("state")?
        .getattr("job_pools")?;
    snapshot.set_item("queued_jobs", queued_jobs(&pools, owner.extract()?)?)?;
    let batches = snapshot
        .as_any()
        .get_item("batches")?
        .cast_into::<PyDict>()?;
    snapshot.set_item("batches", job_status(&batches)?)?;
    let since = request
        .getattr("query_params")?
        .call_method1("get", ("since",))?;
    if since.is_truthy()? && !since.eq(snapshot.as_any().get_item("version")?)? {
        let fields =
            fields!(request.py(),"jobs"=>snapshot.as_any().get_item("jobs")?,"batches"=>batches);
        let response = web_page(request, "_job_list.html", viewer, 200, Some(&fields))?;
        snapshot.set_item("html", response.getattr("body")?.call_method0("decode")?)?;
    }
    Ok(())
}

#[pyfunction]
fn jobs_response<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    names: &Dict<'py>,
    poll: bool,
) -> PyResult<Obj<'py>> {
    let owner = viewer.getattr("user")?.getattr("id")?;
    let snapshot = jobs_snapshot(request, owner.extract()?, names)?;
    if poll {
        jobs_update(request, viewer, &snapshot)?;
        let headers = fields!(request.py(), "Cache-Control" => "no-store");
        return json(&snapshot, 200, Some(&headers));
    }
    web_page(request, "jobs.html", viewer, 200, Some(&snapshot))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(jobs_response, m)?)?;
    m.add_function(wrap_pyfunction!(queued_jobs, m)?)?;
    m.add_function(wrap_pyfunction!(cancel_job, m)?)?;
    m.add_function(wrap_pyfunction!(job_status, m)?)
}

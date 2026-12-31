//! Administrative counters are computed solely from snapshots already
//! selected for the administrator. No request text enters the quality report.
use super::{Dict, Obj};
use crate::text::space;
use pyo3::{prelude::*, types::PyDict};
use std::collections::{BTreeSet, HashMap};

#[pyfunction]
fn internal_suffix(value: &str) -> Option<String> {
    let value = value.trim_matches(space).to_lowercase();
    let value = value.trim_start_matches(['*', '.']);
    value
        .split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .then(|| value.to_owned())
}

fn enabled(rows: &Obj<'_>) -> PyResult<usize> {
    let mut count = 0;
    for row in rows.try_iter()? {
        count += usize::from(row?.getattr("enabled")?.is_truthy()?);
    }
    Ok(count)
}

#[pyfunction]
fn database_size(conn: &Obj<'_>) -> PyResult<(u64, u64)> {
    let pragma = |sql: &str, column: usize| {
        conn.call_method1("execute", (sql,))?
            .call_method0("fetchone")?
            .get_item(column)
    };
    let pages = pragma("PRAGMA page_count", 0)?.extract::<u64>()?;
    let size = pragma("PRAGMA page_size", 0)?.extract::<u64>()?;
    let path = pragma("PRAGMA database_list", 2)?.extract::<String>()?;
    let wal = if path.is_empty() {
        0
    } else {
        match std::fs::metadata(format!("{path}-wal")) {
            Ok(meta) => meta.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        }
    };
    Ok((pages * size, wal))
}

fn busy(limits: &[(u64, u64)]) -> &'static str {
    if limits.iter().any(|(usage, cap)| usage >= cap) {
        "bad"
    } else if limits
        .iter()
        .any(|&(usage, cap)| u128::from(usage) * 5 >= u128::from(cap) * 4)
    {
        "warn"
    } else {
        "good"
    }
}

// Keep the service panel limited to counters. Do not copy any job ownership
// data, gateway credentials or user-controlled text into the payload.
#[pyfunction]
fn service_panel<'py>(
    state: &Obj<'py>,
    sizes: (u64, u64),
    gold: &Obj<'py>,
    local: &Obj<'py>,
    tr: &Obj<'py>,
    pool_names: Vec<String>,
    checkpoint: (usize, Obj<'py>, usize),
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let mib = 1_048_576;
    let budget = state.getattr("jobs")?.getattr("budget")?;
    let (jobs, used): (u64, u64) = budget.call_method0("usage")?.extract()?;
    let max_jobs = budget.getattr("max_jobs")?.extract::<u64>()?;
    let max_bytes = budget.getattr("max_bytes")?.extract::<u64>()?;
    let result = PyDict::new(py);
    let limits = PyDict::new(py);
    limits.set_item("jobs", jobs)?;
    limits.set_item("max_jobs", max_jobs)?;
    limits.set_item("mib", (used as f64 / mib as f64).round_ties_even() as u64)?;
    limits.set_item("max_mib", max_bytes / mib)?;
    limits.set_item("state", busy(&[(jobs, max_jobs), (used, max_bytes)]))?;
    result.set_item("budget", limits)?;
    let now = state.getattr("clock")?.call_method0("now")?;
    let mut pools = vec![];
    let iso = py
        .import("datetime")?
        .getattr("datetime")?
        .getattr("fromisoformat")?;
    for (i, pool) in state.getattr("job_pools")?.try_iter()?.enumerate() {
        let row = pool?.call_method0("overview")?;
        let expires = row.get_item("expires")?;
        let left = if expires.is_truthy()? {
            let remaining = iso
                .call1((expires,))?
                .call_method1("__sub__", (&now,))?
                .call_method0("total_seconds")?
                .extract::<f64>()?;
            Some(remaining.max(0.0) as u64)
        } else {
            None
        };
        let name = pool_names.get(i).map_or("Другие задания", String::as_str);
        row.set_item("name", tr.call1((name,))?)?;
        row.set_item("left", left)?;
        row.set_item(
            "state",
            if row.get_item("queued")?.is_truthy()? {
                "warn"
            } else {
                "good"
            },
        )?;
        pools.push(row);
    }
    result.set_item("pools", pools)?;
    let slots = state.getattr("agent_slots")?;
    let agents = PyDict::new(py);
    let active = slots.getattr("busy")?.extract::<u64>()?;
    let limit = slots.getattr("limit")?.extract::<u64>()?;
    agents.set_item("busy", active)?;
    agents.set_item("limit", limit)?;
    agents.set_item("refused", slots.getattr("refused")?)?;
    agents.set_item("state", busy(&[(active, limit)]))?;
    result.set_item("agents", agents)?;
    let checkpoints = PyDict::new(py);
    checkpoints.set_item("count", checkpoint.0)?;
    checkpoints.set_item("last", checkpoint.1)?;
    checkpoints.set_item("days", checkpoint.2)?;
    result.set_item("checkpoint", checkpoints)?;
    let database = PyDict::new(py);
    let round = py.import("builtins")?.getattr("round")?;
    database.set_item("mib", round.call1((sizes.0 as f64 / mib as f64, 1))?)?;
    database.set_item("wal_mib", round.call1((sizes.1 as f64 / mib as f64, 1))?)?;
    result.set_item("database", database)?;
    let engines = state.getattr("engines")?;
    let models = PyDict::new(py);
    let connection = PyDict::new(py);
    connection.set_item("connected", !engines.is_none())?;
    connection.set_item("model", local.getattr("model")?)?;
    let (present, total, key) = if engines.is_none() {
        (0, 0, false)
    } else {
        let status = engines.call_method0("status")?;
        let installed = status.get_item("models")?;
        let count = installed
            .cast::<PyDict>()?
            .iter()
            .try_fold(0usize, |n, (_, v)| {
                v.is_truthy().map(|ok| n + usize::from(ok))
            })?;
        (
            count,
            installed.len()?,
            status.get_item("key")?.is_truthy()?,
        )
    };
    models.set_item("present", present)?;
    models.set_item("total", total)?;
    result.set_item("models", models)?;
    connection.set_item("key", key)?;
    result.set_item("local", connection)?;
    let ocr = local.getattr("ocr_model")?;
    result.set_item(
        "ocr",
        if ocr.is_truthy()? {
            ocr
        } else {
            tr.call1(("служба ocr-ru",))?
        },
    )?;
    let providers = state.getattr("repo")?.call_method0("providers")?;
    result.set_item(
        "providers",
        std::collections::BTreeMap::from([
            ("enabled", enabled(&providers)?),
            ("total", providers.len()?),
        ]),
    )?;
    result.set_item("gold", gold)?;
    result.set_item("measure", state.getattr("measure")?.get_item("status")?)?;
    result.set_item("not_checked", tr.call1(("не проверялось",))?)?;
    Ok(result)
}

type Counters = (usize, usize, usize, usize, usize, usize, usize);

#[pyfunction]
fn settings_totals(
    providers: &Obj<'_>,
    policies: &Dict<'_>,
    defaults: &Dict<'_>,
    dictionary: &Obj<'_>,
    patterns: &Obj<'_>,
    users: &Obj<'_>,
) -> PyResult<Counters> {
    let (mut off, mut changed, mut always, mut disabled, mut admins) = (0, 0, 0, 0, 0);
    for (kind, policy) in policies.iter() {
        off += usize::from(policy.eq("off")?);
        changed += usize::from(!policy.is(&defaults.as_any().get_item(kind)?));
    }
    for row in dictionary.try_iter()? {
        always += usize::from(row?.getattr("list")?.eq("always")?);
    }
    for user in users.try_iter()? {
        let user = user?;
        if user.getattr("disabled")?.is_truthy()? {
            disabled += 1;
        } else if user.getattr("role")?.eq("admin")? {
            admins += 1;
        }
    }
    Ok((
        enabled(providers)?,
        off,
        changed,
        always,
        enabled(patterns)?,
        disabled,
        admins,
    ))
}

#[derive(Default, FromPyObject)]
#[pyo3(from_item_all)]
struct Detected {
    entities: [i64; 2],
    mentions: [i64; 2],
    found: i64,
    correct: i64,
    typed: i64,
}

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Layer {
    types: HashMap<String, Detected>,
    chars: [i64; 3],
    overmasked: [i64; 2],
}

fn share([part, total]: [i64; 2]) -> String {
    if total == 0 {
        "—".to_owned()
    } else {
        format!("{:.3} ({part}/{total})", part as f64 / total as f64)
    }
}

type Quality = (Vec<Vec<String>>, Vec<(String, Vec<String>)>);

#[pyfunction]
fn quality_tables(layers: Vec<Layer>, template: &str) -> Quality {
    let mut metrics = vec![Vec::new(); 6];
    let mut names = BTreeSet::new();
    for layer in &layers {
        let (mut correct, mut found, mut typed) = (0, 0, 0);
        for (name, row) in &layer.types {
            names.insert(name);
            correct += row.correct;
            found += row.found;
            typed += row.typed;
        }
        let [outside, masked, remaining] = layer.chars;
        metrics[0].push(share([correct, found]));
        metrics[1].push(share([typed, correct]));
        metrics[2].push(share([outside, masked]));
        metrics[3].push(share([outside, remaining]));
        metrics[4].push(share(layer.overmasked));
        metrics[5].push((found - correct).to_string());
    }
    let empty = Detected::default();
    let by_type = names
        .into_iter()
        .map(|name| {
            let cells = layers
                .iter()
                .map(|layer| {
                    let row = layer.types.get(name).unwrap_or(&empty);
                    template
                        .replace("{entities}", &share(row.entities))
                        .replace("{mentions}", &share(row.mentions))
                        .replace("{precision}", &share([row.correct, row.found]))
                })
                .collect();
            (name.clone(), cells)
        })
        .collect();
    (metrics, by_type)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(database_size, m)?)?;
    m.add_function(wrap_pyfunction!(service_panel, m)?)?;
    m.add_function(wrap_pyfunction!(settings_totals, m)?)?;
    m.add_function(wrap_pyfunction!(internal_suffix, m)?)?;
    m.add_function(wrap_pyfunction!(quality_tables, m)?)?;
    Ok(())
}

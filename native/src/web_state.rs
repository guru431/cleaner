//! Request admission and volatile server state. Time is injected and only
//! already encrypted receipts and one-time keys are kept between requests.
use super::{Dict, Obj};
use crate::crypto;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

#[path = "web_keys.rs"]
mod keys;

#[pyclass(module = "_cleaner_core")]
struct AgentSlots {
    #[pyo3(get, set)]
    limit: usize,
    #[pyo3(get)]
    busy: usize,
    #[pyo3(get)]
    refused: usize,
}

#[pymethods]
impl AgentSlots {
    #[new]
    fn new(limit: usize) -> Self {
        Self {
            limit,
            busy: 0,
            refused: 0,
        }
    }
    fn acquire(&mut self) -> bool {
        if self.busy >= self.limit {
            self.refused += 1;
            return false;
        }
        self.busy += 1;
        true
    }
    fn release(&mut self) -> PyResult<()> {
        self.busy = self
            .busy
            .checked_sub(1)
            .ok_or_else(|| pyo3::exceptions::PyRuntimeError::new_err("Slot already released"))?;
        Ok(())
    }
}

fn upload(path: &str, prefix: &str, suffix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

#[pyfunction]
fn body_admission(
    method: &str,
    path: &str,
    headers: &Obj<'_>,
    limits: (usize, usize, usize, usize),
) -> PyResult<(usize, bool, bool)> {
    let (default, agent, login, files) = limits;
    let gateway = path.starts_with("/agent/");
    let writing = matches!(method, "POST" | "PUT" | "PATCH");
    let remote = method == "GET" && (path.ends_with("/models") || path.ends_with("/cleaner/check"));
    let file = upload(path, "/chats/", "/upload") || upload(path, "/api/v1/chats/", "/files");
    let reserve = writing && !file && path != "/login";
    let mut limit = match path {
        _ if gateway => agent,
        "/login" => login,
        "/studio/workspace" => 512,
        _ if file => files,
        _ => default,
    };
    if reserve {
        for header in headers.try_iter()? {
            let header = header?;
            if header.get_item(0)?.cast::<PyBytes>()?.as_bytes() == b"content-length" {
                let value = header.get_item(1)?;
                let digits = value.cast::<PyBytes>()?.as_bytes();
                if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
                    let declared = digits.iter().fold(0usize, |n, d| {
                        n.saturating_mul(10).saturating_add((d - b'0') as usize)
                    });
                    limit = limit.min(declared);
                }
                break;
            }
        }
    }
    Ok((limit, reserve, gateway && (writing || remote)))
}

struct Ticket {
    user: String,
    session: String,
    expires: f64,
    key_id: String,
    sealed: Vec<u8>,
}

#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct IssuedKeys {
    entries: HashMap<String, Ticket>,
}

#[pymethods]
impl IssuedKeys {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn __len__(&self) -> usize {
        self.entries.len()
    }

    fn prune(&mut self, now: f64) {
        self.entries.retain(|_, entry| entry.expires > now);
    }

    fn issue(
        &mut self,
        now: f64,
        secret: &[u8],
        session: &str,
        user: String,
        key_id: String,
        key: &str,
    ) -> PyResult<Option<String>> {
        let failed = || pyo3::exceptions::PyValueError::new_err("key encryption failed");
        let ticket = URL_SAFE_NO_PAD.encode(crypto::random::<32>().map_err(|_| failed())?);
        let aad = format!("{session}{ticket}");
        let sealed = crypto::seal(secret, key.as_bytes(), aad.as_bytes()).map_err(|_| failed())?;
        Ok(self
            .put(
                now,
                ticket.clone(),
                user,
                session.to_owned(),
                key_id,
                sealed,
            )
            .then_some(ticket))
    }

    fn reveal<'py>(
        &mut self,
        py: Python<'py>,
        now: f64,
        secret: &[u8],
        session: &str,
        ticket: &str,
    ) -> PyResult<Option<(String, Bound<'py, pyo3::types::PyString>)>> {
        let Some((id, sealed)) = self.take(now, session, ticket) else {
            return Ok(None);
        };
        let aad = format!("{session}{ticket}");
        let plain = Zeroizing::new(
            crypto::unseal(secret, &sealed, aad.as_bytes())
                .map_err(|_| pyo3::exceptions::PyValueError::new_err("key decryption failed"))?,
        );
        let key = std::str::from_utf8(&plain)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("invalid key"))?;
        Ok(Some((id, pyo3::types::PyString::new(py, key))))
    }
    fn put(
        &mut self,
        now: f64,
        ticket: String,
        user: String,
        session: String,
        key_id: String,
        sealed: Vec<u8>,
    ) -> bool {
        self.prune(now);
        if self.entries.len() >= 256
            || self.entries.values().filter(|v| v.user == user).count() >= 16
        {
            return false;
        }
        self.entries.insert(
            ticket,
            Ticket {
                user,
                session,
                expires: now + 300.,
                key_id,
                sealed,
            },
        );
        true
    }
    fn take(&mut self, now: f64, session: &str, ticket: &str) -> Option<(String, Vec<u8>)> {
        self.prune(now);
        if self.entries.get(ticket)?.session != session {
            return None;
        }
        self.entries
            .remove(ticket)
            .map(|row| (row.key_id, row.sealed))
    }
}

#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct ManualCopies {
    entries: IndexMap<(String, String), (f64, String)>,
}

#[pymethods]
impl ManualCopies {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn remember(&mut self, now: f64, session: String, chat: String, receipt: String) {
        let key = (session, chat);
        self.entries.shift_remove(&key);
        self.entries.insert(key, (now + 86400., receipt));
        if self.entries.len() > 1024 {
            self.entries.shift_remove_index(0);
        }
    }
    fn receipt(&mut self, now: f64, session: String, chat: String) -> String {
        let key = (session, chat);
        if let Some((expires, value)) = self.entries.get(&key) {
            if *expires > now {
                return value.clone();
            }
            self.entries.shift_remove(&key);
        }
        String::new()
    }
}

#[pyfunction]
fn key_options(
    form: IndexMap<String, String>,
    subscriptions: HashSet<String>,
    client: &str,
) -> Option<Vec<String>> {
    let get = |key: &str| form.get(key).map(String::as_str).unwrap_or_default();
    let provider = get("provider");
    let subscription = subscriptions.contains(provider);
    let allowed = match get("key_mode") {
        "" => true,
        "api" | "isolated" => provider.is_empty(),
        "connection" => !provider.is_empty() && !subscription && provider != client,
        "subscription" => subscription,
        mode => mode == client && provider == client,
    };
    if !allowed {
        return None;
    }
    if subscription {
        return Some(
            get("sub_models")
                .split(',')
                .map(|s| s.trim_matches(crate::text::space).to_owned())
                .collect(),
        );
    }
    let prefix = format!("m:{provider}:");
    Some(
        form.iter()
            .filter(|(_, value)| !value.is_empty())
            .filter_map(|(name, _)| name.strip_prefix(&prefix).map(str::to_owned))
            .collect(),
    )
}

/// Under the task lock a worker and a cancellation compete for the same
/// payload. An expired job uses the normal cancellation path. Clear file
/// bytes before calling any callback, including on deferred executors.
#[pyfunction]
fn claim_job<'py>(task: &Obj<'py>, now: Option<f64>) -> PyResult<Option<(Obj<'py>, Obj<'py>)>> {
    if !task.getattr("state")?.eq("queued")? {
        return Ok(None);
    }
    let py = task.py();
    let deadline = task.getattr("deadline")?.extract::<Option<f64>>()?;
    let run = now.is_some_and(|time| deadline.is_none_or(|limit| time < limit));
    let payload = if run {
        (task.getattr("fn")?, task.getattr("args")?)
    } else {
        (py.None().into_bound(py), task.getattr("future")?)
    };
    task.setattr("state", if run { "running" } else { "cancelled" })?;
    task.setattr("fn", py.None())?;
    task.setattr("args", PyTuple::empty(py))?;
    let timer = task.getattr("timer")?;
    if !timer.is_none() {
        timer.call_method0("cancel")?;
    }
    Ok(Some(payload))
}

#[pyfunction]
fn cancel_targets<'py>(
    tasks: &Dict<'py>,
    chat: &str,
    item: Option<&str>,
) -> PyResult<Vec<Obj<'py>>> {
    let mut result = vec![];
    for (_, task) in tasks.iter() {
        if task.getattr("chat")?.eq(chat)? && (item.is_none() || task.getattr("item")?.eq(item)?) {
            result.push(task);
        }
    }
    Ok(result)
}

#[pyfunction]
fn owned_jobs<'py>(tasks: &Dict<'py>, user: &str) -> PyResult<Vec<Dict<'py>>> {
    let mut rows = vec![];
    for (_, task) in tasks.iter() {
        if !task.getattr("user")?.eq(user)? {
            continue;
        }
        let row = PyDict::new(tasks.py());
        for (attr, key) in [
            ("id", "id"),
            ("chat", "chat_id"),
            ("item", "item_id"),
            ("kind", "kind"),
            ("state", "status"),
            ("created", "created_at"),
        ] {
            row.set_item(key, task.getattr(attr)?)?;
        }
        row.set_item("cancellable", task.getattr("state")?.eq("queued")?)?;
        rows.push(row);
    }
    Ok(rows)
}

#[pyfunction]
fn job_overview(
    tasks: &Dict<'_>,
    untimed: HashSet<String>,
) -> PyResult<(usize, usize, String, String)> {
    let (mut running, mut queued) = (0, 0);
    let (mut oldest, mut timed) = (String::new(), String::new());
    for (_, task) in tasks.iter() {
        match task.getattr("state")?.extract::<&str>()? {
            "running" => running += 1,
            "queued" => {
                queued += 1;
                let created: String = task.getattr("created")?.extract()?;
                if oldest.is_empty() || created < oldest {
                    oldest = created.clone();
                }
                if (timed.is_empty() || created < timed)
                    && !untimed.contains(task.getattr("kind")?.extract::<&str>()?)
                {
                    timed = created;
                }
            }
            _ => {}
        }
    }
    Ok((running, queued, oldest, timed))
}

#[pyfunction]
fn job_positions<'py>(rows: &Bound<'py, PyList>) -> PyResult<Vec<Obj<'py>>> {
    let mut ordered = vec![];
    for row in rows {
        ordered.push((row.get_item("created_at")?.extract::<String>()?, row));
    }
    ordered.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut counts = [0usize; 3];
    for (_, row) in &ordered {
        if row.get_item("status")?.eq("queued")? {
            let pool = match row.get_item("kind")?.extract::<&str>()? {
                "file" => 1,
                "send" => 2,
                _ => 0,
            };
            counts[pool] += 1;
            row.set_item("position", counts[pool])?;
        }
    }
    Ok(ordered.into_iter().map(|(_, row)| row).collect())
}

#[pyfunction]
fn job_batches<'py>(rows: &Obj<'py>) -> PyResult<(Dict<'py>, bool)> {
    let groups = PyDict::new(rows.py());
    let mut active = false;
    for row in rows.try_iter()? {
        let row = row?;
        let key = row.get_item("batch")?;
        let group = match groups.get_item(&key)? {
            Some(group) => group.cast_into::<PyList>()?,
            None => {
                let group = PyList::empty(rows.py());
                groups.set_item(key, &group)?;
                group
            }
        };
        let fields = rows.py().get_type::<PyDict>().call1((row,))?;
        let error = fields.get_item("error")?;
        fields.set_item(
            "cancelled",
            !error.is_none() && error.extract::<&str>()?.starts_with("Отменено"),
        )?;
        active |= matches!(
            fields.get_item("status")?.extract::<&str>()?,
            "queued" | "running"
        );
        group.append(fields)?;
    }
    Ok((groups, active))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    keys::register(m)?;
    m.add_class::<AgentSlots>()?;
    m.add_class::<IssuedKeys>()?;
    m.add_class::<ManualCopies>()?;
    m.add_function(wrap_pyfunction!(body_admission, m)?)?;
    m.add_function(wrap_pyfunction!(key_options, m)?)?;
    m.add_function(wrap_pyfunction!(claim_job, m)?)?;
    m.add_function(wrap_pyfunction!(cancel_targets, m)?)?;
    m.add_function(wrap_pyfunction!(owned_jobs, m)?)?;
    m.add_function(wrap_pyfunction!(job_overview, m)?)?;
    m.add_function(wrap_pyfunction!(job_positions, m)?)?;
    m.add_function(wrap_pyfunction!(job_batches, m)?)?;
    Ok(())
}

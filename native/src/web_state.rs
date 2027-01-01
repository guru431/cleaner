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
use std::sync::Mutex;
use zeroize::Zeroizing;

#[path = "server_admission.rs"]
mod admission;
#[path = "server_jobs.rs"]
mod jobs;
#[path = "web_keys.rs"]
mod keys;
#[path = "server_stream.rs"]
mod stream;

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

fn timestamp(clock: &Obj<'_>) -> PyResult<f64> {
    clock
        .call_method0("now")?
        .call_method0("timestamp")?
        .extract()
}

// Do not call into Python while holding a store mutex. In particular, a
// clock or error constructor may yield the GIL to another request.
#[pyclass(frozen, module = "_cleaner_core")]
struct IssuedKeys {
    clock: Py<PyAny>,
    secret: Py<PyBytes>,
    entries: Mutex<HashMap<String, Ticket>>,
}

#[pymethods]
impl IssuedKeys {
    #[new]
    fn new(clock: Py<PyAny>, secret: Py<PyBytes>) -> Self {
        Self {
            clock,
            secret,
            entries: Mutex::default(),
        }
    }

    #[getter]
    fn pending(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __len__(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    fn _prune(&self, py: Python<'_>) -> PyResult<()> {
        let now = timestamp(self.clock.bind(py))?;
        self.entries
            .lock()
            .unwrap()
            .retain(|_, entry| entry.expires > now);
        Ok(())
    }

    #[pyo3(signature = (session, key_id, key, *, user_id))]
    fn put(
        &self,
        py: Python<'_>,
        session: String,
        key_id: String,
        key: &str,
        user_id: String,
    ) -> PyResult<String> {
        let failed = || pyo3::exceptions::PyValueError::new_err("key encryption failed");
        let ticket = URL_SAFE_NO_PAD.encode(crypto::random::<32>().map_err(|_| failed())?);
        let aad = format!("{session}{ticket}");
        let sealed = crypto::seal(
            self.secret.bind(py).as_bytes(),
            key.as_bytes(),
            aad.as_bytes(),
        )
        .map_err(|_| failed())?;
        let now = timestamp(self.clock.bind(py))?;
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, entry| entry.expires > now);
        if entries.len() >= 256 || entries.values().filter(|v| v.user == user_id).count() >= 16 {
            drop(entries);
            return Err(super::admin::http_error(
                py,
                429,
                "Слишком много ключей ожидают показа. Покажите выпущенные ключи или повторите позже.",
            )?);
        }
        entries.insert(
            ticket.clone(),
            Ticket {
                user: user_id,
                session,
                expires: now + 300.,
                key_id,
                sealed,
            },
        );
        Ok(ticket)
    }

    fn take<'py>(
        &self,
        py: Python<'py>,
        session: &str,
        ticket: &str,
    ) -> PyResult<Option<(String, Bound<'py, pyo3::types::PyString>)>> {
        let now = timestamp(self.clock.bind(py))?;
        let entry = {
            let mut entries = self.entries.lock().unwrap();
            entries.retain(|_, entry| entry.expires > now);
            if entries
                .get(ticket)
                .is_none_or(|entry| entry.session != session)
            {
                return Ok(None);
            }
            entries.remove(ticket).unwrap()
        };
        let aad = format!("{session}{ticket}");
        let plain = Zeroizing::new(
            crypto::unseal(
                self.secret.bind(py).as_bytes(),
                &entry.sealed,
                aad.as_bytes(),
            )
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("key decryption failed"))?,
        );
        let key = std::str::from_utf8(&plain)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("invalid key"))?;
        Ok(Some((entry.key_id, pyo3::types::PyString::new(py, key))))
    }
}

type Receipts = IndexMap<(String, String), (f64, String)>;

#[pyclass(frozen, module = "_cleaner_core")]
struct ManualCopies {
    clock: Py<PyAny>,
    entries: Mutex<Receipts>,
}

#[pymethods]
impl ManualCopies {
    #[new]
    fn new(clock: Py<PyAny>) -> Self {
        Self {
            clock,
            entries: Mutex::default(),
        }
    }
    fn remember(
        &self,
        py: Python<'_>,
        session: String,
        chat_id: String,
        receipt: String,
    ) -> PyResult<()> {
        let now = timestamp(self.clock.bind(py))?;
        let key = (session, chat_id);
        let mut entries = self.entries.lock().unwrap();
        entries.shift_remove(&key);
        entries.insert(key, (now + 86400., receipt));
        if entries.len() > 1024 {
            entries.shift_remove_index(0);
        }
        Ok(())
    }
    fn receipt(&self, py: Python<'_>, session: String, chat_id: String) -> PyResult<String> {
        let now = timestamp(self.clock.bind(py))?;
        let key = (session, chat_id);
        let mut entries = self.entries.lock().unwrap();
        if let Some((expires, value)) = entries.get(&key) {
            if *expires > now {
                return Ok(value.clone());
            }
            entries.shift_remove(&key);
        }
        Ok(String::new())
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

#[pyfunction]
pub(super) fn job_positions<'py>(rows: &Bound<'py, PyList>) -> PyResult<Vec<Obj<'py>>> {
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
pub(super) fn job_batches<'py>(rows: &Obj<'py>) -> PyResult<(Dict<'py>, bool)> {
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
    jobs::register(m)?;
    stream::register(m)?;
    admission::register(m)?;
    m.add_function(wrap_pyfunction!(job_positions, m)?)?;
    m.add_function(wrap_pyfunction!(job_batches, m)?)?;
    Ok(())
}

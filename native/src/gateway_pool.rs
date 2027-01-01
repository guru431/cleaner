//! Shared clients by origin and an independent LRU for pinned IPs. A client
//! evicted while in use closes on the final release, outside the pool lock.
use super::*;
use indexmap::IndexMap;
use pyo3::exceptions::PyKeyError;
use std::sync::atomic::{AtomicBool, Ordering};

#[pyclass(module = "_cleaner_core")]
struct Lease {
    client: Py<PyAny>,
    #[pyo3(get)]
    users: usize,
    evicted: bool,
}

#[pyclass(frozen, module = "_cleaner_core")]
struct Release {
    lease: Py<Lease>,
    lock: Py<PyAny>,
    released: AtomicBool,
}

#[pymethods]
impl Release {
    fn __call__(&self, py: Python<'_>) -> PyResult<()> {
        let close = request::under(self.lock.bind(py).clone(), || {
            if self.released.swap(true, Ordering::Relaxed) {
                return Ok(None);
            }
            let mut lease = self.lease.borrow_mut(py);
            lease.users -= 1;
            Ok((lease.evicted && lease.users == 0).then(|| lease.client.bind(py).clone()))
        })?;
        if let Some(client) = close {
            client.call_method0("close")?;
        }
        Ok(())
    }
}

#[pyclass(module = "_cleaner_core")]
pub(super) struct AgentPool {
    pinned: IndexMap<String, Py<Lease>>,
    #[pyo3(get)]
    shared: Py<PyDict>,
}

fn origin(parts: &Obj<'_>) -> PyResult<(String, String)> {
    let scheme = parts.getattr("scheme")?.extract::<String>()?;
    let host = parts.getattr("hostname")?;
    let port = parts
        .getattr("port")?
        .extract::<Option<u16>>()?
        .filter(|&p| p != 0)
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let origin = format!("{scheme}://{host}:{port}");
    Ok((scheme, origin))
}

#[pymethods]
impl AgentPool {
    #[new]
    fn new(py: Python<'_>) -> Self {
        Self {
            pinned: IndexMap::new(),
            shared: PyDict::new(py).unbind(),
        }
    }

    fn client<'py>(&self, parts: &Obj<'py>, make: &Obj<'py>) -> PyResult<Obj<'py>> {
        let (scheme, key) = origin(parts)?;
        let clients = self.shared.bind(parts.py());
        if let Some(client) = clients.get_item(&key)? {
            return Ok(client);
        }
        let client = make.call1((scheme,))?;
        clients.set_item(key, &client)?;
        Ok(client)
    }

    fn __len__(&self) -> usize {
        self.pinned.len()
    }

    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<Lease>> {
        self.pinned
            .get(key)
            .map(|lease| lease.clone_ref(py))
            .ok_or_else(|| PyKeyError::new_err(key.to_owned()))
    }

    // The adapter holds the same lock used by Release. The constructor only
    // creates an HTTP client and never sends requests under that lock.
    fn acquire<'py>(
        &mut self,
        parts: &Obj<'py>,
        address: &str,
        make: &Obj<'py>,
        lock: Py<PyAny>,
        capacity: usize,
    ) -> PyResult<Obj<'py>> {
        let py = parts.py();
        let (scheme, origin) = origin(parts)?;
        let key = format!("{origin}@{address}");
        let lease = match self.pinned.shift_remove(&key) {
            Some(lease) => lease,
            None => Py::new(
                py,
                Lease {
                    client: make.call1((scheme,))?.unbind(),
                    users: 0,
                    evicted: false,
                },
            )?,
        };
        let client = {
            let mut entry = lease.borrow_mut(py);
            entry.users += 1;
            entry.client.bind(py).clone()
        };
        self.pinned.insert(key, lease.clone_ref(py));
        let idle = PyList::empty(py);
        while self.pinned.len() > capacity {
            if let Some((_, old)) = self.pinned.shift_remove_index(0) {
                let mut old = old.borrow_mut(py);
                old.evicted = true;
                if old.users == 0 {
                    idle.append(old.client.bind(py))?;
                }
            }
        }
        let release = Bound::new(
            py,
            Release {
                lease,
                lock,
                released: AtomicBool::new(false),
            },
        )?;
        Ok((client, release, idle).into_pyobject(py)?.into_any())
    }

    fn drain(&mut self, py: Python<'_>) -> Vec<Py<PyAny>> {
        let clients = self.shared.bind(py);
        let mut removed: Vec<_> = clients.iter().map(|(_, client)| client.unbind()).collect();
        clients.clear();
        removed.extend(
            self.pinned
                .drain(..)
                .map(|(_, lease)| lease.borrow(py).client.clone_ref(py)),
        );
        removed
    }
}

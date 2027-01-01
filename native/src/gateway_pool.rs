//! LRU of clients pinned to a single origin and resolved address. A client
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
#[derive(Default)]
pub(super) struct AgentPool(IndexMap<String, Py<Lease>>);

#[pymethods]
impl AgentPool {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __len__(&self) -> usize {
        self.0.len()
    }

    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<Lease>> {
        self.0
            .get(key)
            .map(|lease| lease.clone_ref(py))
            .ok_or_else(|| PyKeyError::new_err(key.to_owned()))
    }

    // The adapter holds the same lock used by Release. The constructor only
    // creates an HTTP client and never sends requests under that lock.
    #[allow(clippy::too_many_arguments)]
    fn acquire<'py>(
        &mut self,
        py: Python<'py>,
        origin: &str,
        address: &str,
        scheme: &str,
        make: &Obj<'py>,
        lock: Py<PyAny>,
        capacity: usize,
    ) -> PyResult<Obj<'py>> {
        let key = format!("{origin}@{address}");
        let lease = match self.0.shift_remove(&key) {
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
        self.0.insert(key, lease.clone_ref(py));
        let idle = PyList::empty(py);
        while self.0.len() > capacity {
            if let Some((_, old)) = self.0.shift_remove_index(0) {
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
        self.0
            .drain(..)
            .map(|(_, lease)| lease.borrow(py).client.clone_ref(py))
            .collect()
    }
}

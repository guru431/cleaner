//! An upload acquires one ticket before parsing. It can grow and then split
//! into independent jobs without competing for the same quota twice.
use super::{QueueUsage, Usage};
use pyo3::{exceptions::PyValueError, prelude::*};

#[pyclass(module = "_cleaner_core")]
struct Budget {
    #[pyo3(get, set)]
    max_jobs: u64,
    #[pyo3(get, set)]
    max_bytes: u64,
    #[pyo3(get, set)]
    user_jobs: u64,
    #[pyo3(get, set)]
    user_bytes: u64,
    queue: QueueUsage,
}

impl Budget {
    fn acquire(&mut self, user: Option<String>, cost: Usage, limit: Option<u64>) -> Option<bool> {
        let own = (self.user_jobs, limit.unwrap_or(self.user_bytes));
        self.queue
            .reserve(user, cost, own, (self.max_jobs, self.max_bytes))
    }
}

// Drop all mutable borrows before returning to Python. Constructing the
// exception can run arbitrary Python code, including another budget check.
fn refused<T>(py: Python<'_>, personal: bool) -> PyResult<T> {
    let error = py.import("cleaner.queueing")?.getattr("QueueFull")?;
    Err(PyErr::from_value(error.call1((personal,))?))
}

#[pymethods]
impl Budget {
    #[new]
    #[pyo3(signature=(jobs=64, bytes_=536870912, user_jobs=16, user_bytes=268435456))]
    fn new(jobs: u64, bytes_: u64, user_jobs: u64, user_bytes: u64) -> Self {
        Self {
            max_jobs: jobs,
            max_bytes: bytes_,
            user_jobs,
            user_bytes,
            queue: QueueUsage::default(),
        }
    }

    #[pyo3(signature=(user, size=0, count=1, user_bytes=None))]
    fn reserve(
        mut slf: PyRefMut<'_, Self>,
        user: Option<String>,
        size: u64,
        count: u64,
        user_bytes: Option<u64>,
    ) -> PyResult<Reservation> {
        let py = slf.py();
        if let Some(personal) = slf.acquire(user.clone(), (count, size), user_bytes) {
            drop(slf);
            return refused(py, personal);
        }
        Ok(Reservation::new(slf.into(), user, size, count))
    }

    fn usage(&self) -> Usage {
        self.queue.total
    }
}

// No Python lock or callbacks in a successful state change. Outstanding
// tickets keep their original budget alive even if the pool is reconfigured.
#[pyclass(module = "_cleaner_core")]
struct Reservation {
    #[pyo3(get)]
    budget: Py<Budget>,
    #[pyo3(get)]
    user: Option<String>,
    #[pyo3(get)]
    size: u64,
    #[pyo3(get)]
    count: u64,
    #[pyo3(get, set)]
    attached: bool,
    released: bool,
}

impl Reservation {
    fn new(budget: Py<Budget>, user: Option<String>, size: u64, count: u64) -> Self {
        Self {
            budget,
            user,
            size,
            count,
            attached: false,
            released: false,
        }
    }

    fn finish(&mut self, py: Python<'_>, unused: Usage) -> PyResult<()> {
        self.budget
            .try_borrow_mut(py)?
            .queue
            .release(self.user.clone(), unused)
            .ok_or_else(|| PyValueError::new_err("invalid reservation"))?;
        self.released = true;
        Ok(())
    }
}

#[pymethods]
impl Reservation {
    fn release(&mut self, py: Python<'_>) -> PyResult<()> {
        if !self.released {
            self.finish(py, (self.count, self.size))?;
        }
        Ok(())
    }
    fn release_unused(&mut self, py: Python<'_>) -> PyResult<()> {
        if !self.attached {
            self.release(py)?;
        }
        Ok(())
    }
    #[pyo3(signature=(size, count=0))]
    fn grow(mut slf: PyRefMut<'_, Self>, size: u64, count: u64) -> PyResult<()> {
        if slf.released {
            return Err(PyValueError::new_err("резерв уже освобождён"));
        }
        let py = slf.py();
        let cost = (
            count.saturating_sub(slf.count),
            size.saturating_sub(slf.size),
        );
        if cost != (0, 0) {
            let rejection = slf
                .budget
                .try_borrow_mut(py)?
                .acquire(slf.user.clone(), cost, None);
            if let Some(personal) = rejection {
                drop(slf);
                return refused(py, personal);
            }
            slf.count += cost.0;
            slf.size += cost.1;
        }
        Ok(())
    }

    fn split(&mut self, py: Python<'_>, sizes: Vec<u64>) -> PyResult<Vec<Self>> {
        let spare = sizes
            .iter()
            .try_fold(self.size, |n, &size| n.checked_sub(size));
        let slots = self.count.checked_sub(sizes.len() as u64);
        let (false, Some(bytes), Some(jobs)) = (self.released, spare, slots) else {
            return Err(PyValueError::new_err("резерв пакета недостаточен"));
        };
        self.finish(py, (jobs, bytes))?;
        Ok(sizes
            .into_iter()
            .map(|size| Self::new(self.budget.clone_ref(py), self.user.clone(), size, 1))
            .collect())
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Budget>()?;
    m.add_class::<Reservation>()
}

//! A single optimistic write path for edits, inputs and deliveries. Only
//! the repository can run the final guard under its SQLite write lock.
use super::{List, Obj, changed};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

pub(crate) struct Mutation<'py> {
    pub state: Obj<'py>,
    pub items: List<'py>,
    pub settings: Obj<'py>,
    pub new: List<'py>,
    pub updated: List<'py>,
    pub validate: Option<Obj<'py>>,
}

pub(crate) fn apply<'py, T>(
    repo: &Obj<'py>,
    chat: &str,
    expected: Option<i64>,
    mut work: impl FnMut(&mut Mutation<'py>) -> PyResult<T>,
) -> PyResult<(T, i64)> {
    let py = repo.py();
    let stale = py.import("cleaner.storage.repo")?.getattr("StaleState")?;
    for _ in 0..3 {
        let (state, version): (Obj, i64) = repo.call_method1("load_state", (chat,))?.extract()?;
        if expected.is_some_and(|v| v != version) {
            return changed(py);
        }
        let mut attempt = Mutation {
            state,
            items: repo.call_method1("items", (chat,))?.cast_into::<PyList>()?,
            settings: repo.call_method0("settings")?,
            new: PyList::empty(py),
            updated: PyList::empty(py),
            validate: None,
        };
        let result = work(&mut attempt)?;
        let args = (chat, attempt.state, version, attempt.new, attempt.updated);
        let committed = match attempt.validate {
            Some(guard) => {
                repo.call_method("commit_chat", args, Some(&fields!(py, "validate" => guard)))
            }
            None => repo.call_method1("commit_chat", args),
        };
        match committed {
            Ok(_) => return Ok((result, version + 1)),
            Err(e) if e.value(py).is_instance(&stale)? => continue,
            Err(e) => return Err(e),
        }
    }
    Err(PyErr::from_value(stale.call1((chat,))?))
}

// Publish the live handle before the new row can be observed through a
// concurrent receipt replay. Failed attempts must not leave an orphan.
pub(crate) fn start<'py, T>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    expected: Option<i64>,
    work: impl FnMut(&mut Mutation<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let repo = service.getattr("repo")?;
    let live = service.getattr("live")?;
    live.call_method1("start", (id,))?;
    match apply(&repo, chat, expected, work) {
        Ok((result, _)) => Ok(result),
        Err(error) => {
            live.call_method1("finish", (id,))?;
            Err(error)
        }
    }
}

pub(crate) fn uuid(py: Python<'_>) -> PyResult<String> {
    py.import("uuid")?
        .call_method0("uuid4")?
        .getattr("hex")?
        .extract()
}

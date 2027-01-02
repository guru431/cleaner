//! A file-backed database can be read on a separate connection. The
//! reader count protects WAL truncation until that connection is closed.
use super::*;
use crate::service::{fields, managed};

// Reader lifetimes cover opening *and closing* the snapshot connection.
// The final reader performs any deferred WAL checkpoint, even on error.
#[pyclass(module = "_cleaner_core.storage")]
pub(super) struct Reading {
    pub(super) repo: Py<PyAny>,
    pub(super) active: bool,
}

#[pymethods]
impl Reading {
    fn __enter__(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.active {
            return Err(PyRuntimeError::new_err("snapshot already open"));
        }
        let repo = self.repo.bind(py);
        let _lock = lock(repo)?;
        let count = repo.getattr("_readers")?.extract::<usize>()?;
        repo.setattr("_readers", count + 1)?;
        self.active = true;
        Ok(())
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        _ty: &Obj<'_>,
        _value: &Obj<'_>,
        _tb: &Obj<'_>,
    ) -> PyResult<()> {
        if std::mem::take(&mut self.active) {
            self.repo.call_method0(py, "_finish_reading")?;
        }
        Ok(())
    }
}

fn source<'py, T>(
    repo: &Obj<'py>,
    path: &str,
    run: impl FnOnce(&Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let py = repo.py();
    managed(repo.call_method0("reading")?, |_| {
        let conn = py.import("cleaner.storage.db")?.call_method(
            "connect",
            (path,),
            Some(&fields!(py, "read_only" => true)),
        )?;
        let result = run(&conn);
        conn.call_method0("close")?;
        result
    })
}

fn path(repo: &Obj<'_>) -> PyResult<String> {
    repo.call_method1("_one", ("PRAGMA database_list",))?
        .get_item("file")?
        .extract()
}

pub(crate) fn read<'py, T>(
    repo: &Obj<'py>,
    run: impl FnOnce(&Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let file = path(repo)?;
    if file.is_empty() {
        let _lock = lock(repo)?;
        return database::atomic(&repo.getattr("conn")?, || run(repo));
    }
    source(repo, &file, |conn| {
        conn.call_method1("execute", ("BEGIN DEFERRED",))?;
        // Establish the snapshot before loading the global key or reading
        // chat state. Closing the read-only connection ends the transaction.
        one(conn, "SELECT COUNT(*) FROM settings", ())?;
        let snap = class(repo.py(), "Repository")?.call(
            (conn, repo.getattr("master")?, repo.getattr("clock")?),
            Some(&fields!(repo.py(), "read_only" => true)),
        )?;
        run(&snap)
    })
}

pub(super) fn backup(repo: &Obj<'_>, target: &Obj<'_>) -> PyResult<()> {
    let file = path(repo)?;
    let copy = |conn: &Obj<'_>| {
        repo.py()
            .import("cleaner.storage.db")?
            .call_method1("backup", (conn, target))?;
        Ok(())
    };
    if !file.is_empty() {
        return source(repo, &file, copy);
    }
    let _lock = lock(repo)?;
    copy(&repo.getattr("conn")?)
}

// Keep the temporary connection and its cursor together. A disconnected
// client can exit the export context before fetching even the first page.
#[pyclass(module = "_cleaner_core.storage")]
pub(super) struct AuditPages {
    rows: Option<Py<PyAny>>,
    snapshot: Option<Py<PyAny>>,
    count: usize,
}

impl AuditPages {
    pub(super) fn freeze(repo: &Obj<'_>, filters: audit::Filters) -> PyResult<Self> {
        let py = repo.py();
        let snapshot = py.import("sqlite3")?.call_method(
            "connect",
            ("",),
            Some(&fields!(py, "check_same_thread" => false)),
        )?;
        let freeze = || -> PyResult<(usize, Obj<'_>)> {
            {
                let _guard = lock(repo)?;
                repo.call_method1(
                    "_purge_audit",
                    (repo.getattr("clock")?.call_method0("now")?,),
                )?;
                audit::audit_snapshot(&repo.getattr("conn")?, &snapshot, filters)?;
            }
            let count = snapshot.getattr("total_changes")?.extract()?;
            Ok((
                count,
                query(&snapshot, "SELECT * FROM events ORDER BY rowid", ())?,
            ))
        };
        match freeze() {
            Ok((count, cursor)) => Ok(Self {
                rows: Some(cursor.unbind()),
                snapshot: Some(snapshot.unbind()),
                count,
            }),
            Err(error) => {
                snapshot.call_method0("close")?;
                Err(error)
            }
        }
    }
}

#[pymethods]
impl AuditPages {
    fn __enter__(slf: PyRef<'_, Self>) -> (usize, PyRef<'_, Self>) {
        (slf.count, slf)
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Vec<Obj<'py>>>> {
        let Some(cursor) = &self.rows else {
            return Ok(None);
        };
        let page = cursor
            .bind(py)
            .call_method1("fetchmany", (256,))?
            .cast_into::<PyList>()?;
        if page.is_empty() {
            return Ok(None);
        }
        audit::audit_rows(&page).map(Some)
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        let closed = self
            .rows
            .take()
            .map(|cursor| cursor.call_method0(py, "close"))
            .transpose();
        if let Some(snapshot) = self.snapshot.take() {
            snapshot.call_method0(py, "close")?;
        }
        closed?;
        Ok(())
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        _ty: &Obj<'_>,
        _value: &Obj<'_>,
        _tb: &Obj<'_>,
    ) -> PyResult<()> {
        self.close(py)
    }
}

//! Verification on an existing connection. The CLI controls read-only mode,
//! the snapshot lifetime, sidecar checks and publication of a new backup.
use super::*;
use indexmap::IndexMap;

fn wrapped_keys(
    conn: &Obj<'_>,
    master: &[u8],
    retain: Option<&Dict<'_>>,
) -> PyResult<(Zeroizing<Vec<u8>>, usize)> {
    let py = conn.py();
    let row = one(
        conn,
        "SELECT value FROM settings WHERE key = 'global_dek'",
        (),
    )?;
    if row.is_none() {
        return Err(PyValueError::new_err("в базе нет обёртки общего ключа"));
    }
    let options = PyDict::new(py);
    options.set_item("validate", true)?;
    let blob =
        py.import("base64")?
            .call_method("b64decode", (row.get_item(0)?,), Some(&options))?;
    let global = unseal(master, &blob, "global-dek")?;
    let mut count = 0;
    for row in query(conn, "SELECT id, dek_wrapped FROM chats", ())?.try_iter()? {
        let row = row?;
        let id: String = row.get_item(0)?.extract()?;
        let wrapped = row.get_item(1)?;
        if !wrapped.is_instance_of::<PyBytes>() {
            let error = py
                .import("cleaner.storage.crypto")?
                .getattr("CryptoError")?;
            return Err(PyErr::from_value(
                error.call1(("повреждена обёртка ключа чата",))?,
            ));
        }
        let key = unseal(master, &wrapped, &format!("chat-dek:{id}"))?;
        // A lightweight check opens one key at a time. Only the full scan
        // needs a lookup table to authenticate individual content fields.
        if let Some(keys) = retain {
            keys.set_item(id, PyBytes::new(py, &key))?;
        }
        count += 1;
    }
    Ok((global, count))
}

#[pyfunction]
pub(crate) fn check_database_key(conn: &Obj<'_>, master: &[u8]) -> PyResult<usize> {
    Ok(wrapped_keys(conn, master, None)?.1)
}

type BackupReport = (i64, usize, Option<IndexMap<String, usize>>);

#[pyfunction]
pub(crate) fn verify_backup(
    conn: &Obj<'_>,
    master: &[u8],
    latest: i64,
    checks: &Dict<'_>,
    full: bool,
) -> PyResult<BackupReport> {
    let py = conn.py();
    let rows = query(conn, "PRAGMA integrity_check", ())?;
    let first = rows.call_method0("fetchone")?;
    if first.is_none()
        || !first.get_item(0)?.eq("ok")?
        || !rows.call_method0("fetchone")?.is_none()
        || !one(conn, "PRAGMA foreign_key_check", ())?.is_none()
    {
        return Err(PyValueError::new_err(
            "проверка целостности копии не пройдена",
        ));
    }
    checks.set_item("integrity", true)?;
    let version = one(conn, "PRAGMA user_version", ())?
        .get_item(0)?
        .extract::<i64>()?;
    if !(1..=latest).contains(&version) {
        return Err(PyValueError::new_err(format!(
            "неподдерживаемая версия схемы копии: {version}"
        )));
    }
    checks.set_item("schema", true)?;
    if !full {
        let count = check_database_key(conn, master)?;
        checks.set_item("keys", true)?;
        return Ok((version, count, None));
    }
    py.import("cleaner.storage.db")?
        .call_method1("verify_structure", (conn, version))?;
    checks.set_item("structure", true)?;
    let keys = PyDict::new(py);
    let (global, count) = wrapped_keys(conn, master, Some(&keys))?;
    checks.set_item("keys", true)?;
    let tables = py.import("cleaner.storage.backup")?.getattr("_TABLES")?;
    let fields = database::verify_content(conn, version, &global, &keys, &tables)?;
    Ok((version, count, Some(fields)))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(m, check_database_key, verify_backup);
    Ok(())
}

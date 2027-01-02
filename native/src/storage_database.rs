//! Apply numbered SQL scripts and check restored snapshots without
//! returning decoded plaintext or names of individual records.
use super::*;
use crate::service::fields;
use indexmap::IndexMap;
use std::collections::BTreeSet;

#[pyclass(module = "_cleaner_core.storage")]
struct Transaction {
    conn: Py<PyAny>,
}

fn rollback(conn: &Obj<'_>) -> PyResult<()> {
    if conn.getattr("in_transaction")?.is_truthy()?
        && let Err(error) = conn.call_method1("execute", ("ROLLBACK",))
        && !error.matches(conn.py(), conn.py().import("sqlite3")?.getattr("Error")?)?
    {
        return Err(error);
    }
    Ok(())
}

fn commit(conn: &Obj<'_>) -> PyResult<()> {
    if let Err(error) = conn.call_method1("execute", ("COMMIT",)) {
        // A deferred constraint may fail at COMMIT and leave the
        // transaction open on the shared connection.
        rollback(conn)?;
        return Err(error);
    }
    Ok(())
}

struct Pending<'a, 'py>(&'a Obj<'py>);

impl Drop for Pending<'_, '_> {
    fn drop(&mut self) {
        // A panic crossing the PyO3 boundary must not leave the connection
        // in a transaction. Regular failures are handled explicitly below.
        if std::thread::panicking() {
            let _ = rollback(self.0);
        }
    }
}

pub(super) fn atomic<T>(conn: &Obj<'_>, work: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    conn.call_method1("execute", ("BEGIN IMMEDIATE",))?;
    let _guard = Pending(conn);
    let result = work();
    if result.is_ok() {
        commit(conn)?;
    } else {
        rollback(conn)?;
    }
    result
}

#[pymethods]
impl Transaction {
    #[new]
    fn new(conn: Py<PyAny>) -> Self {
        Self { conn }
    }

    fn __enter__<'py>(&self, py: Python<'py>) -> PyResult<Obj<'py>> {
        let conn = self.conn.bind(py);
        conn.call_method1("execute", ("BEGIN IMMEDIATE",))?;
        Ok(conn.clone())
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        typ: &Obj<'_>,
        _error: &Obj<'_>,
        _traceback: &Obj<'_>,
    ) -> PyResult<bool> {
        let conn = self.conn.bind(py);
        if !typ.is_none() {
            rollback(conn)?;
        } else {
            commit(conn)?;
        }
        Ok(false)
    }
}

#[pyclass]
struct SealPattern {
    key: Option<Py<PyBytes>>,
}

#[pymethods]
impl SealPattern {
    fn __call__<'py>(
        &self,
        py: Python<'py>,
        value: &str,
        aad: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let Some(key) = &self.key else {
            return Err(schema_error(
                py,
                "Для переноса шаблонов нужен общий ключ".into(),
            )?);
        };
        seal(py, key.bind(py).as_bytes(), value.as_bytes(), aad)
    }
}

#[pyfunction]
fn migrate<'py>(
    conn: &Obj<'py>,
    steps: Vec<(i64, Obj<'py>)>,
    target: Option<i64>,
    schema: Obj<'py>,
    key: Option<Py<PyBytes>>,
    apply: &Obj<'py>,
) -> PyResult<()> {
    let py = conn.py();
    for (number, path) in pending_migrations(conn, steps, target, schema)? {
        let path = path.extract::<std::path::PathBuf>()?;
        let script = py
            .detach(|| std::fs::read_to_string(path))?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        if number != 22 {
            apply.call1((conn, script, number))?;
            continue;
        }
        // An empty database has no key yet and no pattern rows either.
        let callback = Py::new(
            py,
            SealPattern {
                key: key.as_ref().map(|k| k.clone_ref(py)),
            },
        )?;
        conn.call_method1("create_function", ("seal_pattern", 2, callback))?;
        let outcome = apply.call1((conn, script, number));
        conn.call_method1("create_function", ("seal_pattern", 2, py.None()))?;
        outcome?;
        if !checkpoint(conn)? {
            return Err(schema_error(
                py,
                "После переноса шаблонов не удалось усечь WAL".into(),
            )?);
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn checkpoint(conn: &Obj<'_>) -> PyResult<bool> {
    Ok(!conn
        .call_method1("execute", ("PRAGMA wal_checkpoint(TRUNCATE)",))?
        .call_method0("fetchone")?
        .get_item(0)?
        .is_truthy()?)
}

fn schema_error(py: Python<'_>, message: String) -> PyResult<PyErr> {
    let error = py.import("cleaner.storage.db")?.getattr("SchemaError")?;
    Ok(PyErr::from_value(error.call1((message,))?))
}

fn configure(conn: &Obj<'_>, read_only: bool) -> PyResult<()> {
    conn.setattr("row_factory", conn.py().import("sqlite3")?.getattr("Row")?)?;
    conn.call_method1("execute", ("PRAGMA foreign_keys = ON",))?;
    conn.call_method1("execute", ("PRAGMA busy_timeout = 5000",))?;
    if !read_only {
        conn.call_method1("execute", ("PRAGMA secure_delete = ON",))?;
        conn.call_method1("execute", ("PRAGMA journal_mode = WAL",))?;
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature = (path, *, read_only=false))]
fn connect<'py>(path: &Obj<'py>, read_only: bool) -> PyResult<Obj<'py>> {
    let py = path.py();
    let target = if read_only {
        let uri = py
            .import("pathlib")?
            .call_method1("Path", (path,))?
            .call_method0("absolute")?
            .call_method0("as_uri")?;
        format!("{uri}?mode=ro").into_pyobject(py)?.into_any()
    } else {
        path.str()?.into_any()
    };
    let options = fields!(py, "uri" => read_only, "isolation_level" => py.None(), "check_same_thread" => false);
    let conn = py
        .import("sqlite3")?
        .call_method("connect", (target,), Some(&options))?;
    if let Err(error) = configure(&conn, read_only) {
        conn.call_method0("close")?;
        return Err(error);
    }
    Ok(conn)
}

#[pyfunction]
fn backup(source: &Obj<'_>, target: &Obj<'_>) -> PyResult<()> {
    let copy = source
        .py()
        .import("sqlite3")?
        .call_method1("connect", (target,))?;
    let result = source.call_method1("backup", (&copy,));
    copy.call_method0("close")?;
    result.map(|_| ())
}

#[pyfunction]
fn schema_version(conn: &Obj<'_>, latest: i64) -> PyResult<i64> {
    let version = one(conn, "PRAGMA user_version", ())?
        .get_item(0)?
        .extract::<i64>()?;
    if version > latest {
        return Err(schema_error(
            conn.py(),
            format!("база версии {version}, программа знает версию {latest}"),
        )?);
    }
    Ok(version)
}

#[pyfunction]
fn pending_migrations<'py>(
    conn: &Obj<'py>,
    steps: Vec<(i64, Obj<'py>)>,
    target: Option<i64>,
    schema: Obj<'py>,
) -> PyResult<Vec<(i64, Obj<'py>)>> {
    let latest = target.unwrap_or_else(|| steps.last().map_or(1, |pair| pair.0));
    let version = schema_version(conn, latest)?;
    let mut pending = vec![];
    if version == 0 {
        pending.push((1, schema));
    }
    pending.extend(
        steps
            .into_iter()
            .filter(|(number, _)| version < *number && *number <= latest),
    );
    Ok(pending)
}

#[pyfunction]
fn migrations<'py>(paths: &Obj<'py>) -> PyResult<Vec<(usize, Obj<'py>)>> {
    use std::sync::LazyLock;
    static NUMBERED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\A(\d{4})_[a-z0-9_]+\.sql\z").unwrap());
    let integer = paths.py().get_type::<pyo3::types::PyInt>();
    let mut found = vec![];
    for path in paths.try_iter()? {
        let path = path?;
        let name = path.getattr("name")?;
        if let Ok(name) = name.extract::<&str>()
            && let Some(parts) = NUMBERED.captures(name)
        {
            let number = integer.call1((&parts[1],))?.extract::<usize>()?;
            found.push((number, path));
        }
    }
    found.sort_unstable_by_key(|pair| pair.0);
    let numbers = found.iter().map(|pair| pair.0).collect::<Vec<_>>();
    if numbers.iter().copied().ne(2..2 + numbers.len()) {
        return Err(PyRuntimeError::new_err(format!(
            "миграции должны идти подряд с 0002: {numbers:?}"
        )));
    }
    Ok(found)
}

#[pyfunction]
fn apply_migration(conn: &Obj<'_>, script: &str, version: i64) -> PyResult<()> {
    // Recheck the version after BEGIN IMMEDIATE. Another process may have
    // applied this script since the last read.
    atomic(conn, || apply_sql(conn, script, version))
}

fn apply_sql(conn: &Obj<'_>, script: &str, version: i64) -> PyResult<()> {
    let actual = one(conn, "PRAGMA user_version", ())?
        .get_item(0)?
        .extract::<i64>()?;
    if actual >= version {
        return Ok(());
    }
    let complete = conn.py().import("sqlite3")?.getattr("complete_statement")?;
    let mut start = 0;
    for (end, _) in script.match_indices(';') {
        let candidate = &script[start..=end];
        // Let SQLite identify complete triggers, literals and comments.
        // executescript would commit the caller's transaction.
        if complete.call1((candidate,))?.is_truthy()? {
            conn.call_method1("execute", (candidate,))?;
            start = end + 1;
        }
    }
    if !script[start..].trim().is_empty() {
        conn.call_method1("execute", (&script[start..],))?;
    }
    conn.call_method1("execute", (format!("PRAGMA user_version = {version}"),))?;
    Ok(())
}

#[pyfunction]
pub(super) fn verify_structure(conn: &Obj<'_>, version: i64) -> PyResult<()> {
    let py = conn.py();
    let db = py.import("cleaner.storage.db")?;
    let expected = py.import("sqlite3")?.call_method(
        "connect",
        (":memory:",),
        Some(&fields!(py, "isolation_level" => py.None())),
    )?;
    let result = db
        .call_method(
            "migrate",
            (&expected,),
            Some(&fields!(py, "target" => version)),
        )
        .and_then(|_| compare_columns(&expected, conn));
    expected.call_method0("close")?;
    result
}

fn compare_columns(expected: &Obj<'_>, actual: &Obj<'_>) -> PyResult<()> {
    fn columns(conn: &Obj<'_>) -> PyResult<BTreeSet<(String, String)>> {
        let rows = query(
            conn,
            "SELECT schema.name, columns.name \
            FROM sqlite_schema AS schema, pragma_table_xinfo(schema.name) AS columns \
            WHERE schema.type = 'table' AND schema.name NOT LIKE 'sqlite_%'",
            (),
        )?;
        rows.try_iter()?
            .map(|row| {
                let row = row?;
                Ok((row.get_item(0)?.extract()?, row.get_item(1)?.extract()?))
            })
            .collect()
    }
    let expected = columns(expected)?;
    let found = columns(actual)?;
    let missing = expected
        .difference(&found)
        .map(|(table, column)| format!("{table}.{column}"))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(schema_error(
            actual.py(),
            format!("в схеме копии отсутствуют столбцы: {}", missing.join(", ")),
        )?);
    }
    Ok(())
}

pub(super) fn column(name: &str) -> PyResult<&str> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(PyValueError::new_err("invalid SQLite column"));
    }
    Ok(name)
}

struct Check<'a, 'py> {
    global: &'a [u8],
    chats: &'a Dict<'py>,
    counts: IndexMap<String, usize>,
}

impl Check<'_, '_> {
    fn verify(
        &mut self,
        kind: &str,
        chat: Option<&Obj<'_>>,
        value: &Obj<'_>,
        aad: &str,
    ) -> PyResult<()> {
        let n = self.counts.get(kind).copied().unwrap_or_default();
        let error = || format!("не удалось расшифровать поле {kind} после {n} успешных проверок");
        let local;
        let key = if let Some(id) = chat {
            local = self
                .chats
                .get_item(id)?
                .filter(|key| !key.is_none())
                .ok_or_else(|| PyValueError::new_err(format!("{}: нет ключа чата", error())))?;
            local
                .cast::<PyBytes>()
                .map_err(|_| PyValueError::new_err(error()))?
                .as_bytes()
        } else {
            self.global
        };
        let blob = value
            .cast::<PyBytes>()
            .map_err(|_| PyValueError::new_err(error()))?
            .as_bytes();
        value
            .py()
            .detach(|| crypto::unseal(key, blob, aad.as_bytes()).map(Zeroizing::new))
            .map_err(|_| PyValueError::new_err(error()))?;
        *self.counts.entry(kind.into()).or_default() += 1;
        Ok(())
    }

    fn fields(&mut self, conn: &Obj<'_>, version: i64) -> PyResult<()> {
        // Only compiled identifiers may enter these SELECTs. Each field
        // carries the first schema version that stored it encrypted.
        type Table = (
            &'static str,
            &'static str,
            Option<&'static str>,
            &'static [(&'static str, i64)],
        );
        const TABLES: &[Table] = &[
            (
                "chats",
                "id",
                Some("id"),
                &[
                    ("title", 1),
                    ("state", 1),
                    ("undo", 5),
                    ("last_request", 20),
                ],
            ),
            (
                "items",
                "id",
                Some("chat_id"),
                &[("original", 1), ("sanitized", 1), ("risk", 2)],
            ),
            (
                "dictionary",
                "id",
                None,
                &[("value", 1), ("aliases", 1), ("comment", 1)],
            ),
            ("patterns", "id", None, &[("name", 22), ("regex", 22)]),
            (
                "gold",
                "id",
                None,
                &[("text", 2), ("spans", 2), ("metadata", 9)],
            ),
            ("providers", "id", None, &[("api_key", 3)]),
            ("api_keys", "id", None, &[("name", 7)]),
            (
                "studio_sessions",
                "token_hash",
                None,
                &[("access_token", 15)],
            ),
        ];
        for &(table, id, chat, fields) in TABLES {
            for &(name, since) in fields {
                if version < since {
                    continue;
                }
                let kind = format!("{table}.{name}");
                let sql = format!(
                    "SELECT {id}, {}, {name}_enc FROM {table} WHERE {name}_enc IS NOT NULL",
                    chat.unwrap_or("NULL")
                );
                for row in query(conn, &sql, ())?.try_iter()? {
                    let row = row?;
                    let record: String = row.get_item(0)?.extract()?;
                    let chat_id = row.get_item(1)?;
                    self.verify(
                        &kind,
                        chat.map(|_| &chat_id),
                        &row.get_item(2)?,
                        &format!("{kind}:{record}"),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn history(&mut self, conn: &Obj<'_>, version: i64) -> PyResult<()> {
        if version >= 8 {
            for row in query(
                conn,
                "SELECT c.chat_id, l.conversation, l.direction, l.digest, l.local_enc, l.wire_enc \
                FROM agent_ledger l LEFT JOIN agent_conversations c ON c.id = l.conversation",
                (),
            )?
            .try_iter()?
            {
                let row = row?;
                let chat = row.get_item(0)?;
                let conversation: String = row.get_item(1)?.extract()?;
                let direction: String = row.get_item(2)?.extract()?;
                let digest: String = row.get_item(3)?.extract()?;
                for (field, pos) in [("agent_ledger.local", 4), ("agent_ledger.wire", 5)] {
                    self.verify(
                        field,
                        Some(&chat),
                        &row.get_item(pos)?,
                        &format!("{field}:{conversation}:{direction}:{digest}"),
                    )?;
                }
            }
        }
        if version >= 10 {
            for row in query(
                conn,
                "SELECT c.chat_id, r.id, r.content_enc FROM agent_receipts r \
                LEFT JOIN agent_conversations c ON c.id = r.conversation",
                (),
            )?
            .try_iter()?
            {
                let row = row?;
                let id: String = row.get_item(1)?.extract()?;
                self.verify(
                    "agent_receipts.content",
                    Some(&row.get_item(0)?),
                    &row.get_item(2)?,
                    &format!("agent_receipts.content:{id}"),
                )?;
            }
        }
        if version >= 16 {
            for row in query(
                conn,
                "SELECT chat_id, id, state_enc FROM manual_transfers",
                (),
            )?
            .try_iter()?
            {
                let row = row?;
                let chat = row.get_item(0)?;
                let id: String = row.get_item(1)?.extract()?;
                self.verify(
                    "manual_transfers.state",
                    Some(&chat),
                    &row.get_item(2)?,
                    &format!("manual-transfer:{}:{id}", chat.extract::<&str>()?),
                )?;
            }
        }
        Ok(())
    }
}

#[pyfunction]
pub(super) fn verify_content(
    conn: &Obj<'_>,
    version: i64,
    global: &[u8],
    chats: &Dict<'_>,
) -> PyResult<IndexMap<String, usize>> {
    let mut check = Check {
        global,
        chats,
        counts: IndexMap::new(),
    };
    check.fields(conn, version)?;
    check.history(conn, version)?;
    let row = one(
        conn,
        "SELECT value FROM settings WHERE key = 'settings.impact.undo'",
        (),
    )?;
    if !row.is_none() && row.get_item(0)?.is_truthy()? {
        let kind = "settings.impact.undo";
        let py = conn.py();
        let args = PyDict::new(py);
        args.set_item("validate", true)?;
        let blob = py
            .import("base64")?
            .call_method("b64decode", (row.get_item(0)?,), Some(&args))
            .map_err(|_| PyValueError::new_err(format!("не удалось декодировать поле {kind}")))?;
        check.verify(kind, None, &blob, kind)?;
    }
    Ok(check.counts)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Transaction>()?;
    export!(
        m,
        connect,
        backup,
        schema_version,
        pending_migrations,
        migrations,
        apply_migration,
        migrate,
        checkpoint,
        verify_structure,
        verify_content
    );
    Ok(())
}

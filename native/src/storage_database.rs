//! Apply numbered SQL scripts and check restored snapshots without
//! returning decoded plaintext or names of individual records.
use super::*;
use indexmap::IndexMap;
use std::collections::BTreeSet;

fn schema_error(py: Python<'_>, message: String) -> PyResult<PyErr> {
    let error = py.import("cleaner.storage.db")?.getattr("SchemaError")?;
    Ok(PyErr::from_value(error.call1((message,))?))
}

#[pyfunction]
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
    transaction(conn)?;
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
fn verify_structure(expected: &Obj<'_>, actual: &Obj<'_>) -> PyResult<()> {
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

    fn fields(&mut self, conn: &Obj<'_>, tables: &Obj<'_>, version: i64) -> PyResult<()> {
        for table in tables.try_iter()? {
            let table = table?;
            let (table, id, chat, fields) =
                table.extract::<(String, String, Option<String>, Dict<'_>)>()?;
            let table = column(&table)?;
            let id = column(&id)?;
            let chat = chat.as_deref().map(column).transpose()?;
            for (name, since) in fields.iter() {
                if version < since.extract::<i64>()? {
                    continue;
                }
                let name = column(name.extract()?)?;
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
    tables: &Obj<'_>,
) -> PyResult<IndexMap<String, usize>> {
    let mut check = Check {
        global,
        chats,
        counts: IndexMap::new(),
    };
    check.fields(conn, tables, version)?;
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
    export!(
        m,
        configure,
        schema_version,
        pending_migrations,
        migrations,
        apply_migration,
        verify_structure,
        verify_content
    );
    Ok(())
}

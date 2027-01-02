//! Agent conversations, immutable replay ledger and receipts.
use super::*;
use indexmap::IndexSet;

#[pyfunction]
fn conversation<'py>(row: &Obj<'py>) -> PyResult<Obj<'py>> {
    Ok(Bound::new(
        row.py(),
        records::Conversation {
            id: row.get_item("id")?.extract()?,
            chat_id: row.get_item("chat_id")?.extract()?,
            key_id: row.get_item("key_id")?.extract()?,
            session: row.get_item("session")?.extract()?,
            first_seen: row.get_item("first_seen")?.extract()?,
            last_seen: row.get_item("last_seen")?.extract()?,
            requests: row.get_item("requests")?.extract()?,
        },
    )?
    .into_any())
}

#[pyfunction]
pub(super) fn chat_conversations<'py>(
    repo: &Obj<'py>,
    chat: &str,
    cutoff: &str,
) -> PyResult<Vec<Obj<'py>>> {
    let rows=repo.call_method1("_all",("SELECT * FROM agent_conversations WHERE chat_id = ? AND last_seen > ? ORDER BY last_seen DESC, id",
        chat,cutoff))?;
    rows.try_iter()?.map(|row| conversation(&row?)).collect()
}

#[pyfunction]
pub(super) fn active_conversation<'py>(repo: &Obj<'py>, id: &str) -> PyResult<Option<Obj<'py>>> {
    let conn = repo.getattr("conn")?;
    let row = one(
        &conn,
        "SELECT * FROM agent_conversations WHERE id = ?",
        (id,),
    )?;
    if row.is_none() {
        return Ok(None);
    }
    if row
        .get_item("last_seen")?
        .le(repo.call_method0("_ledger_cutoff")?)?
    {
        run(
            &conn,
            "DELETE FROM agent_conversations WHERE id = ? AND last_seen <= ?",
            (id, repo.call_method0("_ledger_cutoff")?),
        )?;
        repo.setattr("_wal_due", true)?;
        return Ok(None);
    }
    conversation(&row).map(Some)
}

#[pyfunction]
pub(super) fn conversation_activity<'py>(
    repo: &Obj<'py>,
    user: &str,
    cutoff: &str,
) -> PyResult<Dict<'py>> {
    let rows=repo.call_method1("_all",("SELECT a.chat_id, a.key_id, a.last_seen FROM chats c JOIN agent_conversations a ON a.chat_id = c.id \
        WHERE c.user_id = ? AND c.kind = 'agent' AND a.last_seen > ? ORDER BY a.last_seen DESC, a.id",user,cutoff))?.cast_into::<PyList>()?;
    let result = PyDict::new(rows.py());
    for row in rows.iter() {
        let chat = row.get_item("chat_id")?;
        let entries = match result.get_item(&chat)? {
            Some(entries) => entries.cast_into::<PyList>()?,
            None => {
                let entries = PyList::empty(rows.py());
                result.set_item(chat, &entries)?;
                entries
            }
        };
        entries.append((row.get_item("key_id")?, row.get_item("last_seen")?))?;
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn add_conversation<'py>(
    conn: &Obj<'py>,
    id: &str,
    chat: &str,
    key: &str,
    session: &str,
    now: &str,
) -> PyResult<Obj<'py>> {
    transaction(conn)?;
    run(
        conn,
        "INSERT OR IGNORE INTO agent_conversations(id, chat_id, key_id, session, first_seen, last_seen) \
        VALUES (?, ?, ?, ?, ?, ?)",
        (id, chat, key, session, now, now),
    )?;
    let row = one(
        conn,
        "SELECT * FROM agent_conversations WHERE id = ?",
        (id,),
    )?;
    if row.is_none() {
        return Ok(row);
    }
    conversation(&row)
}

fn entry<'py>(factory: &Obj<'py>, key: &[u8], row: &Obj<'py>) -> PyResult<Obj<'py>> {
    let conversation: String = row.get_item("conversation")?.extract()?;
    let direction: String = row.get_item("direction")?.extract()?;
    let digest: String = row.get_item("digest")?.extract()?;
    let value = |name: &str| {
        open_text(
            key,
            &row.get_item(format!("{name}_enc"))?,
            &format!("agent_ledger.{name}:{conversation}:{direction}:{digest}"),
        )
    };
    factory.call1((
        &conversation,
        &direction,
        &digest,
        value("local")?,
        value("wire")?,
        row.get_item("withheld")?,
        loads(&row.get_item("counts")?)?,
    ))
}

#[pyfunction]
pub(super) fn ledger_page<'py>(
    key: &[u8],
    rows: &Bound<'py, PyList>,
) -> PyResult<Vec<(Obj<'py>, Obj<'py>)>> {
    let factory = class(rows.py(), "LedgerEntry")?;
    rows.iter()
        .map(|row| Ok((entry(&factory, key, &row)?, row.get_item("first_seen")?)))
        .collect()
}

fn distinct(digests: Vec<String>) -> Vec<String> {
    digests
        .into_iter()
        .collect::<IndexSet<_>>()
        .into_iter()
        .collect()
}

#[pyfunction]
pub(super) fn ledger_get<'py>(
    repo: &Obj<'py>,
    key: &Bound<'py, PyBytes>,
    id: &str,
    direction: &str,
    digests: Vec<String>,
    limit: usize,
    wire: bool,
) -> PyResult<Dict<'py>> {
    if limit == 0 {
        return Err(PyValueError::new_err("invalid ledger chunk size"));
    }
    let result = PyDict::new(repo.py());
    if repo.call_method1("conversation", (id,))?.is_none() {
        return Ok(result);
    }
    let conn = repo.getattr("conn")?;
    let factory = class(repo.py(), "LedgerEntry")?;
    let columns = if wire { "digest, wire_enc" } else { "*" };
    for chunk in distinct(digests).chunks(limit) {
        let sql = format!(
            "SELECT {columns} FROM agent_ledger WHERE conversation = ? AND direction = ? AND digest IN ({})",
            placeholders(chunk.len())
        );
        let mut args = vec![id, direction];
        args.extend(chunk.iter().map(String::as_str));
        for row in query(&conn, &sql, args)?.try_iter()? {
            let row = row?;
            let digest: String = row.get_item("digest")?.extract()?;
            let value = if wire {
                repo.call_method1(
                    "_dec",
                    (
                        key,
                        row.get_item("wire_enc")?,
                        format!("agent_ledger.wire:{id}:{direction}:{digest}"),
                    ),
                )?
            } else {
                entry(&factory, key.as_bytes(), &row)?
            };
            result.set_item(digest, value)?;
        }
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn touch_ledger(
    conn: &Obj<'_>,
    id: &str,
    direction: &str,
    digests: Vec<String>,
    limit: usize,
    now: &str,
) -> PyResult<()> {
    transaction(conn)?;
    if limit == 0 {
        return Err(PyValueError::new_err("invalid ledger chunk size"));
    }
    for chunk in distinct(digests).chunks(limit) {
        let sql = format!(
            "UPDATE agent_ledger SET last_seen = ? WHERE conversation = ? AND direction = ? \
            AND last_seen != ? AND digest IN ({})",
            placeholders(chunk.len())
        );
        let mut args = vec![now, id, direction, now];
        args.extend(chunk.iter().map(String::as_str));
        run(conn, &sql, args)?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn receipt_data<'py>(receipt: &Obj<'py>) -> PyResult<Obj<'py>> {
    let data = dumps(receipt, false)?.call_method1("encode", ("utf-8",))?;
    receipt
        .py()
        .import("zlib")?
        .call_method1("compress", (data,))
}

#[pyfunction]
pub(super) fn store_receipt(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    conversation: &str,
    now: &str,
    data: &[u8],
) -> PyResult<()> {
    let content = seal(
        conn.py(),
        key,
        data,
        &format!("agent_receipts.content:{id}"),
    )?;
    run(
        conn,
        "INSERT INTO agent_receipts(id, conversation, created_at, content_enc) VALUES (?, ?, ?, ?)",
        (id, conversation, now, content),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn receipt<'py>(key: &[u8], row: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = row.py();
    let id: String = row.get_item("id")?.extract()?;
    let data = unseal(
        key,
        &row.get_item("content_enc")?,
        &format!("agent_receipts.content:{id}"),
    )?;
    let blob = PyBytes::new(py, &data);
    // Receipts written before compression start with a JSON object.
    let text = if data.starts_with(b"{") {
        blob.into_any()
    } else {
        py.import("zlib")?.call_method1("decompress", (blob,))?
    };
    let result = loads(&text)?.cast_into::<PyDict>()?;
    result.set_item("id", id)?;
    result.set_item("conversation", row.get_item("conversation")?)?;
    result.set_item("time", row.get_item("created_at")?)?;
    Ok(result)
}

#[pyfunction]
pub(super) fn receipts<'py>(key: &[u8], rows: &Bound<'py, PyList>) -> PyResult<Vec<Dict<'py>>> {
    rows.iter().map(|row| receipt(key, &row)).collect()
}

#[pyfunction]
pub(super) fn prune_agent(conn: &Obj<'_>, before: &str) -> PyResult<(i64, Vec<String>)> {
    transaction(conn)?;
    let expired = run(
        conn,
        "DELETE FROM agent_conversations WHERE last_seen <= ?",
        (before,),
    )?;
    let candidates = query(
        conn,
        "SELECT id FROM chats WHERE kind = 'agent' \
        AND NOT EXISTS (SELECT 1 FROM agent_conversations c WHERE c.chat_id = chats.id) \
        AND (created_at <= ? OR NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.chat_id = chats.id))",
        (before,),
    )?;
    let orphans = candidates
        .try_iter()?
        .map(|row| row?.get_item("id")?.extract::<String>())
        .collect::<PyResult<Vec<_>>>()?;
    let params = orphans.iter().map(|id| (id,)).collect::<Vec<_>>();
    conn.call_method1("executemany", ("DELETE FROM chats WHERE id = ?", params))?;
    Ok((expired, orphans))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        conversation,
        active_conversation,
        chat_conversations,
        conversation_activity,
        add_conversation,
        ledger_page,
        ledger_get,
        touch_ledger,
        receipt_data,
        store_receipt,
        receipt,
        receipts,
        prune_agent
    );
    Ok(())
}

//! Queue transitions, stored messages and review decisions.
use super::*;
use pyo3::types::PySet;
use sha2::{Digest, Sha256};

fn decode<'py>(factory: &Obj<'py>, key: &[u8], row: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = row.py();
    let id: String = row.get_item("id")?.extract()?;
    let clean = row.get_item("sanitized_enc")?;
    let fields = PyDict::new(py);
    fields.set_item("id", &id)?;
    for name in [
        "seq",
        "kind",
        "created_at",
        "source",
        "status",
        "risk_status",
    ] {
        fields.set_item(name, row.get_item(name)?)?;
    }
    fields.set_item(
        "original",
        open_text(
            key,
            &row.get_item("original_enc")?,
            &format!("items.original:{id}"),
        )?,
    )?;
    fields.set_item(
        "sanitized",
        if clean.is_none() {
            None
        } else {
            Some(open_text(key, &clean, &format!("items.sanitized:{id}"))?)
        },
    )?;
    for name in ["spans", "notices", "exposed", "meta", "model_spans"] {
        fields.set_item(name, loads(&row.get_item(name)?)?)?;
    }
    fields.set_item(
        "reviewed_at",
        row.get_item("reviewed_at")?
            .extract::<Option<String>>()?
            .unwrap_or_default(),
    )?;
    fields.set_item("excluded", row.get_item("excluded")?.is_truthy()?)?;
    factory.call((), Some(&fields))
}

#[pyfunction]
fn item<'py>(key: &[u8], row: &Obj<'py>) -> PyResult<Obj<'py>> {
    decode(&class(row.py(), "Item")?, key, row)
}

#[pyfunction]
pub(super) fn items<'py>(conn: &Obj<'py>, key: &[u8], chat: &str) -> PyResult<Vec<Obj<'py>>> {
    let factory = class(conn.py(), "Item")?;
    query(
        conn,
        "SELECT * FROM items WHERE chat_id = ? ORDER BY seq",
        (chat,),
    )?
    .try_iter()?
    .map(|row| decode(&factory, key, &row?))
    .collect()
}

#[pyfunction]
pub(super) fn item_states<'py>(repo: &Obj<'py>, user: &str) -> PyResult<Dict<'py>> {
    let rows=repo.call_method1("_all",("SELECT i.chat_id, i.kind, CASE WHEN json_extract(i.meta,'$.aborted') THEN 'failed' ELSE i.status END status, \
        i.reviewed_at IS NOT NULL AS reviewed FROM items i JOIN chats c ON c.id = i.chat_id \
        WHERE c.user_id = ? AND i.excluded = 0 ORDER BY i.chat_id, i.seq",user))?;
    let result = PyDict::new(rows.py());
    for r in rows.try_iter()? {
        let row = r?;
        let chat = row.get_item("chat_id")?;
        let list = match result.get_item(&chat)? {
            Some(list) => list.cast_into::<PyList>()?,
            None => {
                let list = PyList::empty(rows.py());
                result.set_item(chat, &list)?;
                list
            }
        };
        list.append((
            row.get_item("kind")?,
            row.get_item("status")?,
            row.get_item("reviewed")?.is_truthy()?,
        ))?;
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn item_risk<'py>(repo: &Obj<'py>, chat: &str, id: &str) -> PyResult<Option<Obj<'py>>> {
    let row = one(
        &repo.getattr("conn")?,
        "SELECT risk_enc FROM items WHERE id = ? AND chat_id = ?",
        (id, chat),
    )?;
    if row.is_none() || row.get_item(0)?.is_none() {
        return Ok(None);
    }
    let key = repo.call_method1("_dek", (chat,))?;
    Ok(Some(open_json(
        key.cast::<PyBytes>()?.as_bytes(),
        &row.get_item(0)?,
        &format!("items.risk:{id}"),
    )?))
}

#[pyfunction]
pub(super) fn update_meta(
    conn: &Obj<'_>,
    chat: &str,
    id: &str,
    status: Option<&str>,
    error: Option<&str>,
    cancelled: bool,
    progress: Option<&str>,
) -> PyResult<()> {
    let row = required(
        one(
            conn,
            "SELECT meta, status FROM items WHERE id = ? AND chat_id = ?",
            (id, chat),
        )?,
        id,
    )?;
    let meta = loads(&row.get_item("meta")?)?.cast_into::<PyDict>()?;
    if let Some(value) = progress {
        meta.set_item("progress", value)?;
    } else {
        for name in ["progress", "error", "retry_cancelled"] {
            if meta.contains(name)? {
                meta.del_item(name)?;
            }
        }
        if cancelled {
            meta.set_item("retry_cancelled", true)?;
        }
        if let Some(value) = error {
            meta.set_item("error", value)?;
        }
    }
    let previous = row.get_item("status")?;
    let current = match status {
        Some(s) if !s.is_empty() => s,
        _ => previous.extract()?,
    };
    run(
        conn,
        "UPDATE items SET meta = ?, status = ? WHERE id = ? AND chat_id = ?",
        (dumps(&meta, false)?, current, id, chat),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn queue_item(conn: &Obj<'_>, chat: &str, id: &str) -> PyResult<bool> {
    transaction(conn)?;
    let changed = run(
        conn,
        "UPDATE items SET status = 'queued', meta = json_remove(meta, '$.error', '$.progress') \
        WHERE id = ? AND chat_id = ? AND kind = 'input' AND status IN ('done', 'failed')",
        (id, chat),
    )? == 1;
    if changed {
        run(
            conn,
            "UPDATE chats SET version = version + 1, undo_enc = NULL, undo_action = NULL, undo_version = NULL WHERE id = ?",
            (chat,),
        )?;
    }
    Ok(changed)
}

#[pyfunction]
pub(super) fn set_original(
    conn: &Obj<'_>,
    key: &[u8],
    chat: &str,
    id: &str,
    text: &str,
    meta: &Obj<'_>,
    status: Option<&str>,
) -> PyResult<()> {
    let data = seal(
        conn.py(),
        key,
        text.as_bytes(),
        &format!("items.original:{id}"),
    )?;
    let meta = dumps(meta, false)?;
    let changed = match status {
        Some(s) => run(
            conn,
            "UPDATE items SET original_enc = ?, status = ?, meta = ? WHERE id = ? AND chat_id = ?",
            (data, s, meta, id, chat),
        )?,
        None => run(
            conn,
            "UPDATE items SET original_enc = ?, meta = ? WHERE id = ? AND chat_id = ?",
            (data, meta, id, chat),
        )?,
    };
    if changed != 1 {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    Ok(())
}

#[pyfunction]
pub(super) fn fail_interrupted(
    conn: &Obj<'_>,
    reason: &str,
    file_reason: Option<&str>,
) -> PyResult<usize> {
    transaction(conn)?;
    let rows = conn
        .call_method1(
            "execute",
            ("SELECT id, source, meta FROM items WHERE status IN ('queued', 'running')",),
        )?
        .call_method0("fetchall")?
        .cast_into::<PyList>()?;
    for row in rows.iter() {
        let meta = loads(&row.get_item("meta")?)?.cast_into::<PyDict>()?;
        if meta.contains("progress")? {
            meta.del_item("progress")?;
        }
        let unread = row.get_item("source")?.eq("file")? && !meta.contains("kind")?;
        meta.set_item(
            "error",
            if unread {
                file_reason.unwrap_or(reason)
            } else {
                reason
            },
        )?;
        run(
            conn,
            "UPDATE items SET status = 'failed', meta = ? WHERE id = ?",
            (dumps(&meta, false)?, row.get_item("id")?),
        )?;
    }
    run(
        conn,
        "UPDATE items SET risk_status = 'interrupted', risk_job = NULL WHERE risk_status IN ('queued', 'running')",
        (),
    )?;
    Ok(rows.len())
}

#[pyfunction]
pub(super) fn risk_transition(
    conn: &Obj<'_>,
    chat: &str,
    id: &str,
    job: &str,
    current: Vec<String>,
    status: Option<&str>,
) -> PyResult<bool> {
    let mut args = vec![];
    let sql = if let Some(status) = status {
        args.extend([status, id, chat, job]);
        "UPDATE items SET risk_status = ? WHERE id = ? AND chat_id = ? AND risk_job = ?"
    } else {
        args.extend([job, id, chat]);
        "UPDATE items SET risk_status = 'queued', risk_job = ? WHERE id = ? AND chat_id = ?"
    };
    args.extend(current.iter().map(String::as_str));
    let query = format!("{sql} AND risk_status IN ({})", placeholders(current.len()));
    Ok(run(conn, &query, args)? == 1)
}

// The final UPDATE must still refer to the exact ciphertext we checked,
// even when another connection changes the item during decryption.
#[pyfunction]
pub(super) fn set_item_risk(
    repo: &Obj<'_>,
    chat: &str,
    id: &str,
    job: &str,
    sanitized: &Obj<'_>,
    risk: &Obj<'_>,
) -> PyResult<bool> {
    let conn = repo.getattr("conn")?;
    let key = repo.call_method1("_dek", (chat,))?;
    let data = seal_json(
        key.cast::<PyBytes>()?.as_bytes(),
        risk,
        &format!("items.risk:{id}"),
        false,
    )?;
    let row = one(
        &conn,
        "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ? AND risk_job = ? AND risk_status = 'running'",
        (id, chat, job),
    )?;
    if row.is_none() {
        return Ok(false);
    }
    let blob = row.get_item("sanitized_enc")?;
    let matches = if blob.is_none() {
        sanitized.is_none()
    } else {
        repo.call_method1("_dec", (key, &blob, format!("items.sanitized:{id}")))?
            .eq(sanitized)?
    };
    Ok(matches
        && run(
            &conn,
            "UPDATE items SET risk_enc = ?, risk_status = 'done' WHERE id = ? AND chat_id = ? \
        AND risk_job = ? AND risk_status = 'running' AND sanitized_enc IS ?",
            (data, id, chat, job, blob),
        )? == 1)
}

#[pyfunction]
pub(super) fn mark_reviewed(repo: &Obj<'_>, chat: &str, id: &str, digest: &str) -> PyResult<bool> {
    let conn = repo.getattr("conn")?;
    let key = repo.call_method1("_dek", (chat,))?;
    let row = one(
        &conn,
        "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ? AND kind = 'input' AND status = 'done'",
        (id, chat),
    )?;
    if row.is_none() {
        return Ok(false);
    }
    let blob = row.get_item("sanitized_enc")?;
    if blob.is_none() {
        return Ok(false);
    }
    let current = repo.call_method1("_dec", (key, &blob, format!("items.sanitized:{id}")))?;
    let content = current.extract::<&str>()?;
    let hash = repo
        .py()
        .detach(|| format!("{:x}", Sha256::digest(content.as_bytes())));
    Ok(hash == digest
        && run(
            &conn,
            "UPDATE items SET reviewed_at = ? WHERE id = ? AND chat_id = ? \
        AND kind = 'input' AND status = 'done' AND sanitized_enc = ?",
            (repo.call_method0("_now")?, id, chat, blob),
        )? == 1)
}

#[pyfunction]
pub(super) fn set_excluded(
    conn: &Obj<'_>,
    chat: &str,
    shown: &Bound<'_, PySet>,
    excluded: &Bound<'_, PySet>,
) -> PyResult<()> {
    transaction(conn)?;
    let rows = query(conn, "SELECT seq FROM items WHERE chat_id = ?", (chat,))?
        .call_method0("fetchall")?;
    for r in rows.try_iter()? {
        let seq = r?.get_item(0)?;
        if shown.contains(&seq)? {
            run(
                conn,
                "UPDATE items SET excluded = ? WHERE chat_id = ? AND seq = ?",
                (excluded.contains(&seq)?, chat, seq),
            )?;
        }
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        item,
        items,
        item_states,
        item_risk,
        update_meta,
        queue_item,
        set_original,
        fail_interrupted,
        risk_transition,
        set_item_risk,
        mark_reviewed,
        set_excluded
    );
    Ok(())
}

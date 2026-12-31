//! Single-statement repository operations. The Python subclass owns the
//! connection, serialized _one/_all/_run primitives and transaction scopes.
//! Bound receivers keep callbacks overridable without borrowing Rust state
//! across SQLite calls that can release the GIL.
use super::*;
use pyo3::types::PyFrozenSet;

#[pyclass(subclass, module = "_cleaner_core.storage")]
pub(super) struct RepositoryQueries;

// These reads share a lock with key lookup, or run inside an existing
// transaction. Receipt and ledger pages are decrypted after releasing it.
#[pyfunction]
fn read_item<'py>(repo: &Obj<'py>, chat: &str, id: &str) -> PyResult<Option<Obj<'py>>> {
    let row = repo.call_method1(
        "_one",
        ("SELECT * FROM items WHERE id = ? AND chat_id = ?", id, chat),
    )?;
    if row.is_none() {
        return Ok(None);
    }
    repo.call_method1("_item", (row, repo.call_method1("_dek", (chat,))?))
        .map(Some)
}

#[pyfunction]
fn legacy_digests(repo: &Obj<'_>) -> PyResult<bool> {
    Ok(!repo
        .call_method1(
            "_one",
            ("SELECT 1 FROM manual_transfers WHERE digest NOT GLOB 'v1:*' LIMIT 1",),
        )?
        .is_none())
}

#[pyfunction]
fn history_rows<'py>(
    repo: &Obj<'py>,
    chat: &str,
    offset: i64,
    limit: i64,
    receipts: bool,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let sql = if receipts {
        "SELECT r.* FROM agent_receipts r JOIN agent_conversations c ON c.id = r.conversation \
         WHERE c.chat_id = ? AND c.last_seen > ? ORDER BY r.created_at DESC, r.rowid DESC LIMIT ? OFFSET ?"
    } else {
        "SELECT l.* FROM agent_ledger l JOIN agent_conversations c ON c.id = l.conversation \
         WHERE c.chat_id = ? AND c.last_seen > ? ORDER BY l.first_seen DESC, l.rowid DESC LIMIT ? OFFSET ?"
    };
    let key = repo.call_method1("_dek", (chat,))?;
    let rows = repo.call_method1(
        "_all",
        (
            sql,
            chat,
            repo.call_method0("_ledger_cutoff")?,
            limit,
            offset,
        ),
    )?;
    Ok((key, rows))
}

#[pyfunction]
fn read_receipt<'py>(repo: &Obj<'py>, chat: &str, id: &str) -> PyResult<Option<Dict<'py>>> {
    let row = repo.call_method1(
        "_one",
        (
            "SELECT r.* FROM agent_receipts r JOIN agent_conversations c ON c.id = r.conversation \
         WHERE c.chat_id = ? AND r.id = ? AND c.last_seen > ?",
            chat,
            id,
            repo.call_method0("_ledger_cutoff")?,
        ),
    )?;
    if row.is_none() {
        return Ok(None);
    }
    let key = repo.call_method1("_dek", (chat,))?;
    agents::receipt(key.cast::<PyBytes>()?.as_bytes(), &row).map(Some)
}

#[pyfunction]
fn delete_gold(repo: &Obj<'_>, id: &str) -> PyResult<bool> {
    repo.setattr("_gold_overview", repo.py().None())?;
    repo.call_method1("_run", ("DELETE FROM gold WHERE id = ?", id))?
        .eq(1)
}

#[pyfunction]
fn dictionary_start<'py>(repo: &Obj<'py>, step: &Obj<'py>) -> PyResult<Obj<'py>> {
    let last = one(
        &repo.getattr("conn")?,
        "SELECT max(created_at) FROM dictionary",
        (),
    )?
    .get_item(0)?;
    let now = repo.getattr("clock")?.call_method0("now")?;
    if last.is_truthy()? {
        let next = class(repo.py(), "datetime")?
            .call_method1("fromisoformat", (last,))?
            .call_method1("__add__", (step,))?;
        if next.gt(&now)? {
            return Ok(next);
        }
    }
    Ok(now)
}

#[pyfunction]
fn audit_cursor<'py>(conn: &Obj<'py>) -> PyResult<Obj<'py>> {
    query(conn, "SELECT * FROM events ORDER BY rowid", ())
}

#[pyfunction]
fn database_path(repo: &Obj<'_>) -> PyResult<String> {
    repo.call_method1("_one", ("PRAGMA database_list",))?
        .get_item("file")?
        .extract()
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RepositoryQueries>()?;
    export!(
        m,
        read_item,
        legacy_digests,
        history_rows,
        read_receipt,
        delete_gold,
        dictionary_start,
        audit_cursor,
        database_path
    );
    Ok(())
}

fn global<'py>(repo: &Obj<'py>) -> PyResult<Bound<'py, PyBytes>> {
    Ok(repo.getattr("global_key")?.cast_into::<PyBytes>()?)
}

fn lookup_key<'py>(repo: &Obj<'py>, sql: &str, value: &str) -> PyResult<Option<Obj<'py>>> {
    let row = repo.call_method1("_one", (sql, value))?;
    if row.is_none() {
        return Ok(None);
    }
    let layers = class(repo.py(), "KEY_LAYERS")?;
    access::api_key(global(repo)?.as_bytes(), &row, layers.cast::<PyDict>()?).map(Some)
}

fn ids(rows: Obj<'_>) -> PyResult<Vec<String>> {
    rows.try_iter()?
        .map(|row| row?.get_item("id")?.extract())
        .collect()
}

#[pymethods]
impl RepositoryQueries {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    #[pyo3(signature=(login,password_hash,role,*,auth_source="local"))]
    fn create_user(
        slf: &Bound<'_, Self>,
        login: &str,
        password_hash: &str,
        role: &str,
        auth_source: &str,
    ) -> PyResult<String> {
        let id: String = slf
            .py()
            .import("uuid")?
            .call_method0("uuid4")?
            .getattr("hex")?
            .extract()?;
        slf.call_method1("_run",(
            "INSERT INTO users(id, login, password_hash, role, disabled, created_at, auth_source) VALUES (?, ?, ?, ?, 0, ?, ?)",
            &id,login,password_hash,role,slf.call_method0("_now")?,auth_source))?;
        Ok(id)
    }

    fn user<'py>(slf: &Bound<'py, Self>, user_id: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
        let row = slf.call_method1("_one", ("SELECT * FROM users WHERE id = ?", user_id))?;
        (!row.is_none()).then(|| accounts::user(&row)).transpose()
    }
    fn user_by_login<'py>(slf: &Bound<'py, Self>, login: &str) -> PyResult<Option<Obj<'py>>> {
        let row = slf.call_method1("_one", ("SELECT * FROM users WHERE login = ?", login))?;
        (!row.is_none()).then(|| accounts::user(&row)).transpose()
    }
    fn users<'py>(slf: &Bound<'py, Self>) -> PyResult<Vec<Obj<'py>>> {
        accounts::users(slf.as_any())
    }
    fn chat_ids(slf: &Bound<'_, Self>, user_id: &str) -> PyResult<Vec<String>> {
        ids(slf.call_method1(
            "_all",
            (
                "SELECT id FROM chats WHERE user_id = ? ORDER BY id",
                user_id,
            ),
        )?)
    }

    /// The caller removes chats and their caches first. Never cascade a
    /// concurrently created chat or delete an account that was re-enabled.
    fn delete_user(slf: &Bound<'_, Self>, user_id: &str) -> PyResult<bool> {
        let deleted=slf.call_method1("_run",(
            "DELETE FROM users WHERE id = ? AND disabled = 1 AND NOT EXISTS (SELECT 1 FROM chats WHERE user_id = ?)",
            user_id,user_id))?.eq(1)?;
        if deleted && slf.call_method0("truncate_wal")?.eq("busy")? {
            return Err(PyErr::from_value(
                class(slf.py(), "CheckpointBusy")?.call1((user_id,))?,
            ));
        }
        Ok(deleted)
    }
    fn session<'py>(slf: &Bound<'py, Self>, token_hash: &str) -> PyResult<Option<Obj<'py>>> {
        let row = slf.call_method1(
            "_one",
            ("SELECT * FROM sessions WHERE token_hash = ?", token_hash),
        )?;
        (!row.is_none())
            .then(|| accounts::session(&row))
            .transpose()
    }
    fn sessions<'py>(slf: &Bound<'py, Self>, user_id: &str) -> PyResult<Vec<Obj<'py>>> {
        accounts::sessions(slf.as_any(), user_id)
    }
    fn delete_sessions(slf: &Bound<'_, Self>, user_id: &str) -> PyResult<i64> {
        slf.call_method1("_run", ("DELETE FROM sessions WHERE user_id = ?", user_id))?
            .extract()
    }
    fn delete_expired_sessions(
        slf: &Bound<'_, Self>,
        seen_before: &str,
        created_before: &str,
    ) -> PyResult<i64> {
        slf.call_method1(
            "_run",
            (
                "DELETE FROM sessions WHERE last_seen_at < ? OR created_at < ?",
                seen_before,
                created_before,
            ),
        )?
        .extract()
    }
    fn studio_key_enabled(
        slf: &Bound<'_, Self>,
        user_id: &str,
        issuer: Option<&str>,
    ) -> PyResult<bool> {
        let Some(issuer) = issuer.filter(|v| !v.is_empty()) else {
            return Ok(false);
        };
        Ok(!slf
            .call_method1(
                "_one",
                (
                    "SELECT 1 FROM studio_access WHERE user_id = ? AND enabled = 1 AND issuer = ?",
                    user_id,
                    issuer,
                ),
            )?
            .is_none())
    }
    fn studio_session<'py>(slf: &Bound<'py, Self>, token_hash: &str) -> PyResult<Option<Obj<'py>>> {
        let row=slf.call_method1("_one",("SELECT issuer, subject, checked_at, access_token_enc FROM studio_sessions WHERE token_hash = ?",token_hash))?;
        if row.is_none() {
            return Ok(None);
        }
        let args = PyTuple::new(
            slf.py(),
            [
                row.get_item(0)?,
                row.get_item(1)?,
                row.get_item(2)?,
                row.get_item(3)?,
            ],
        )?;
        class(slf.py(), "StudioSession")?.call1(args).map(Some)
    }
    fn studio_session_token<'py>(
        slf: &Bound<'py, Self>,
        token_hash: &str,
        session: &Obj<'py>,
    ) -> PyResult<Bound<'py, PyString>> {
        open_text(
            global(slf.as_any())?.as_bytes(),
            &session.getattr("access_token_enc")?,
            &format!("studio_sessions.access_token:{token_hash}"),
        )
    }
    fn checked_studio_session(slf: &Bound<'_, Self>, token_hash: &str) -> PyResult<bool> {
        slf.call_method1(
            "_run",
            (
                "UPDATE studio_sessions SET checked_at = ? WHERE token_hash = ?",
                slf.call_method0("_now")?,
                token_hash,
            ),
        )?
        .eq(1)
    }
    fn touch_session(slf: &Bound<'_, Self>, token_hash: &str) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                slf.call_method0("_now")?,
                token_hash,
            ),
        )?;
        Ok(())
    }
    fn delete_session(slf: &Bound<'_, Self>, token_hash: &str) -> PyResult<()> {
        slf.call_method1(
            "_run",
            ("DELETE FROM sessions WHERE token_hash = ?", token_hash),
        )?;
        Ok(())
    }

    fn chat<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Option<Obj<'py>>> {
        let row=slf.call_method1("_one",("SELECT id, user_id, title_enc, dek_wrapped, updated_at, kind, created_at FROM chats WHERE id = ?",chat_id))?;
        if row.is_none() {
            return Ok(None);
        }
        chat_rows::chat(slf.getattr("master")?.cast::<PyBytes>()?.as_bytes(), &row).map(Some)
    }
    #[pyo3(signature=(user_id, skip_kind="", *, only_kind=None))]
    fn chats<'py>(
        slf: &Bound<'py, Self>,
        user_id: &str,
        skip_kind: &str,
        only_kind: Option<Obj<'py>>,
    ) -> PyResult<Vec<Obj<'py>>> {
        let kinds = only_kind.unwrap_or_else(|| slf.py().None().into_bound(slf.py()));
        chat_rows::chats(slf.as_any(), user_id, skip_kind, &kinds)
    }
    fn chat_count(slf: &Bound<'_, Self>, user_id: &str, kind: &str) -> PyResult<i64> {
        slf.call_method1(
            "_one",
            (
                "SELECT COUNT(*) FROM chats WHERE user_id = ? AND kind = ?",
                user_id,
                kind,
            ),
        )?
        .get_item(0)?
        .extract()
    }
    fn item_states<'py>(slf: &Bound<'py, Self>, user_id: &str) -> PyResult<Dict<'py>> {
        item_rows::item_states(slf.as_any(), user_id)
    }
    fn chat_version(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<i64> {
        required(
            slf.call_method1("_one", ("SELECT version FROM chats WHERE id = ?", chat_id))?,
            chat_id,
        )?
        .get_item(0)?
        .extract()
    }
    fn undo_action(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<Option<(String, i64)>> {
        let row=slf.call_method1("_one",("SELECT undo_action, version FROM chats WHERE id = ? AND undo_enc IS NOT NULL AND undo_version = version",chat_id))?;
        if row.is_none() {
            return Ok(None);
        }
        Ok(Some((
            row.get_item(0)?.extract()?,
            row.get_item(1)?.extract()?,
        )))
    }
    fn clear_undo(slf: &Bound<'_, Self>, chat_id: &str, undo_version: i64) -> PyResult<()> {
        slf.call_method1("_run",("UPDATE chats SET undo_enc = NULL, undo_action = NULL, undo_version = NULL WHERE id = ? AND undo_version = ?",chat_id,undo_version))?;
        Ok(())
    }
    fn running_answers(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<Vec<String>> {
        ids(slf.call_method1("_all",("SELECT id FROM items WHERE chat_id = ? AND kind = 'answer' AND source IN ('api', 'local') AND status IN ('queued', 'running')",chat_id))?)
    }
    fn next_ready_input(slf: &Bound<'_, Self>, chat_id: &str, seq: i64) -> PyResult<String> {
        let row=slf.call_method1("_one",("SELECT id FROM items WHERE chat_id = ? AND seq > ? AND kind = 'input' AND status = 'done' ORDER BY seq LIMIT 1",chat_id,seq))?;
        if row.is_none() {
            Ok(String::new())
        } else {
            row.get_item(0)?.extract()
        }
    }
    /// Status polling never reads or decrypts message contents.
    fn item_status(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
    ) -> PyResult<Option<String>> {
        let row = slf.call_method1(
            "_one",
            (
                "SELECT status FROM items WHERE id = ? AND chat_id = ?",
                item_id,
                chat_id,
            ),
        )?;
        (!row.is_none())
            .then(|| row.get_item(0)?.extract())
            .transpose()
    }
    #[pyo3(signature=(chat_id,receipt_hash,*,source="api"))]
    fn accepted_request(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        receipt_hash: &str,
        source: &str,
    ) -> PyResult<Option<(String, String)>> {
        let row=slf.call_method1("_one",("SELECT id, status FROM items WHERE chat_id = ? AND source = ? AND kind = 'answer' AND json_extract(meta, '$.receipt_hash') = ?",chat_id,source,receipt_hash))?;
        if row.is_none() {
            return Ok(None);
        }
        Ok(Some((
            row.get_item(0)?.extract()?,
            row.get_item(1)?.extract()?,
        )))
    }
    fn manual_transfer<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Obj<'py>> {
        slf.call_method1(
            "_one",
            ("SELECT * FROM manual_transfers WHERE chat_id = ?", chat_id),
        )
    }
    fn studio_manual_cleanup(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<Option<String>> {
        let row = slf.call_method1(
            "_one",
            (
                "SELECT digest FROM studio_manual_cleanup WHERE chat_id = ?",
                chat_id,
            ),
        )?;
        (!row.is_none())
            .then(|| row.get_item(0)?.extract())
            .transpose()
    }
    fn studio_manual_owner(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        digest: &str,
    ) -> PyResult<Option<String>> {
        let row=slf.call_method1("_one",("SELECT c.user_id, m.digest FROM studio_manual_cleanup m JOIN chats c ON c.id = m.chat_id WHERE c.id = ? AND c.kind = 'studio_manual'",chat_id))?;
        if row.is_none()
            || !slf
                .py()
                .import("hmac")?
                .call_method1("compare_digest", (row.get_item(1)?, digest))?
                .is_truthy()?
        {
            return Ok(None);
        }
        row.get_item(0)?.extract()
    }
    fn save_studio_manual_cleanup(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        digest: &str,
    ) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "INSERT INTO studio_manual_cleanup (chat_id, digest) VALUES (?, ?)",
                chat_id,
                digest,
            ),
        )?;
        Ok(())
    }
    fn consume_manual_transfer(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        transfer_id: &str,
    ) -> PyResult<bool> {
        slf.call_method1(
            "_run",
            (
                "DELETE FROM manual_transfers WHERE chat_id = ? AND id = ?",
                chat_id,
                transfer_id,
            ),
        )?
        .eq(1)
    }
    #[pyo3(signature=(user_id,batch=None))]
    fn recent_batches<'py>(
        slf: &Bound<'py, Self>,
        user_id: &str,
        batch: Option<&str>,
    ) -> PyResult<Obj<'py>> {
        slf.call_method1("_all",("WITH files AS (
                 SELECT i.chat_id, i.id, i.status, json_extract(i.meta, '$.error') AS error,
                        json_extract(i.meta, '$.batch') AS batch, json_extract(i.meta, '$.position') AS position,
                        i.created_at, i.rowid AS ord
                 FROM items i JOIN chats c ON c.id = i.chat_id
                 WHERE c.user_id = ? AND i.source = 'file' AND json_extract(i.meta, '$.batch') IS NOT NULL
               ), recent AS (
                 SELECT batch FROM files WHERE (? IS NULL OR batch = ?)
                 GROUP BY batch ORDER BY max(created_at) DESC, max(ord) DESC LIMIT 100
               )
               SELECT files.* FROM files JOIN recent USING (batch) ORDER BY created_at DESC, ord DESC",user_id,batch,batch))
    }
    fn excluded_seqs<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
    ) -> PyResult<Bound<'py, PyFrozenSet>> {
        let rows = slf.call_method1(
            "_all",
            (
                "SELECT seq FROM items WHERE chat_id = ? AND excluded = 1",
                chat_id,
            ),
        )?;
        let seqs = rows
            .try_iter()?
            .map(|row| row?.get_item(0))
            .collect::<PyResult<Vec<_>>>()?;
        PyFrozenSet::new(slf.py(), seqs)
    }
    fn set_item_excluded(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        excluded: bool,
    ) -> PyResult<bool> {
        slf.call_method1(
            "_run",
            (
                "UPDATE items SET excluded = ? WHERE id = ? AND chat_id = ?",
                excluded,
                item_id,
                chat_id,
            ),
        )?
        .eq(1)
    }
    fn chat_layers<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Dict<'py>> {
        let row = required(
            slf.call_method1(
                "_one",
                ("SELECT layers, kind FROM chats WHERE id = ?", chat_id),
            )?,
            chat_id,
        )?;
        access::chat_layers(&row)
    }

    fn layer_defaults<'py>(slf: &Bound<'py, Self>) -> PyResult<Dict<'py>> {
        let defaults = class(slf.py(), "DEFAULT_LAYERS")?;
        let raw = slf.call_method1("setting", ("layers.default",))?;
        access::layer_defaults(defaults.cast::<PyDict>()?, &raw)
    }
    fn set_layer_defaults(slf: &Bound<'_, Self>, values: &Obj<'_>) -> PyResult<()> {
        let layers = PyDict::new(slf.py());
        for name in class(slf.py(), "DEFAULT_LAYERS")?.try_iter()? {
            let name = name?;
            layers.set_item(&name, values.get_item(&name)?.is_truthy()?)?;
        }
        slf.call_method1(
            "set_setting",
            ("layers.default", dumps(layers.as_any(), true)?),
        )?;
        Ok(())
    }
    fn label_style(slf: &Bound<'_, Self>) -> PyResult<String> {
        let style = slf.call_method1("setting", ("labels.style",))?;
        if style.is_truthy()? {
            style.extract()
        } else {
            Ok("angle".into())
        }
    }
    fn set_label_style(slf: &Bound<'_, Self>, style: &str) -> PyResult<()> {
        if !class(slf.py(), "LABEL_STYLES")?.contains(style)? {
            return Err(PyValueError::new_err(style.to_owned()));
        }
        slf.call_method1("set_setting", ("labels.style", style))?;
        Ok(())
    }
    fn providers<'py>(slf: &Bound<'py, Self>) -> PyResult<Vec<Obj<'py>>> {
        access::providers(slf.as_any(), global(slf.as_any())?.as_bytes())
    }
    fn provider<'py>(slf: &Bound<'py, Self>, provider_id: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
        let row = slf.call_method1(
            "_one",
            ("SELECT * FROM providers WHERE id = ?", provider_id),
        )?;
        if row.is_none() {
            return Ok(None);
        }
        access::provider(global(slf.as_any())?.as_bytes(), &row).map(Some)
    }
    fn delete_provider(slf: &Bound<'_, Self>, provider_id: &str) -> PyResult<bool> {
        slf.call_method1("_run", ("DELETE FROM providers WHERE id = ?", provider_id))?
            .eq(1)
    }
    fn chat_provider(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<(Option<String>, String)> {
        let row = required(
            slf.call_method1(
                "_one",
                ("SELECT provider_id, model FROM chats WHERE id = ?", chat_id),
            )?,
            chat_id,
        )?;
        Ok((row.get_item(0)?.extract()?, row.get_item(1)?.extract()?))
    }
    fn set_chat_provider(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        provider_id: Option<&str>,
        model: &str,
    ) -> PyResult<()> {
        if !slf
            .call_method1(
                "_run",
                (
                    "UPDATE chats SET provider_id = ?, model = ? WHERE id = ?",
                    provider_id,
                    model,
                    chat_id,
                ),
            )?
            .eq(1)?
        {
            return Err(PyKeyError::new_err(chat_id.to_owned()));
        }
        Ok(())
    }
    fn set_key_chat(slf: &Bound<'_, Self>, key_id: &str, chat_id: Option<&str>) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "UPDATE api_keys SET chat_id = ? WHERE id = ?",
                chat_id,
                key_id,
            ),
        )?;
        Ok(())
    }
    /// Rotate the persistent namespace for clients without a stable session id.
    fn restart_key_chat(slf: &Bound<'_, Self>, key_id: &str) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "UPDATE api_keys SET chat_id = NULL, agent_epoch = agent_epoch + 1 WHERE id = ?",
                key_id,
            ),
        )?;
        Ok(())
    }
    fn api_key_by_hash<'py>(
        slf: &Bound<'py, Self>,
        token_hash: &str,
    ) -> PyResult<Option<Obj<'py>>> {
        lookup_key(
            slf.as_any(),
            "SELECT * FROM api_keys WHERE token_hash = ?",
            token_hash,
        )
    }
    fn api_key<'py>(slf: &Bound<'py, Self>, key_id: &str) -> PyResult<Option<Obj<'py>>> {
        lookup_key(slf.as_any(), "SELECT * FROM api_keys WHERE id = ?", key_id)
    }
    fn disable_api_key(slf: &Bound<'_, Self>, key_id: &str) -> PyResult<bool> {
        slf.call_method1(
            "_run",
            ("UPDATE api_keys SET disabled = 1 WHERE id = ?", key_id),
        )?
        .eq(1)
    }
    fn disable_api_keys(slf: &Bound<'_, Self>, user_id: &str) -> PyResult<i64> {
        slf.call_method1(
            "_run",
            (
                "UPDATE api_keys SET disabled = 1 WHERE user_id = ? AND disabled = 0",
                user_id,
            ),
        )?
        .extract()
    }
    fn touch_api_key(slf: &Bound<'_, Self>, key_id: &str) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                slf.call_method0("_now")?,
                key_id,
            ),
        )?;
        Ok(())
    }
    fn touch_conversation(slf: &Bound<'_, Self>, conv_id: &str, session: &str) -> PyResult<()> {
        slf.call_method1("_run",("UPDATE agent_conversations SET last_seen = ?, requests = requests + 1, session = CASE WHEN session = '' THEN ? ELSE session END WHERE id = ?",slf.call_method0("_now")?,session,conv_id))?;
        Ok(())
    }
    fn setting(slf: &Bound<'_, Self>, key: &str) -> PyResult<Option<String>> {
        let row = slf.call_method1("_one", ("SELECT value FROM settings WHERE key = ?", key))?;
        (!row.is_none())
            .then(|| row.get_item(0)?.extract())
            .transpose()
    }
    fn set_setting(slf: &Bound<'_, Self>, key: &str, value: &str) -> PyResult<()> {
        slf.call_method1("_run",("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",key,value))?;
        Ok(())
    }
    fn gold_annotation<'py>(
        slf: &Bound<'py, Self>,
        gold_id: &str,
    ) -> PyResult<Option<(Bound<'py, PyString>, Obj<'py>)>> {
        let row = slf.call_method1(
            "_one",
            ("SELECT text_enc, spans_enc FROM gold WHERE id = ?", gold_id),
        )?;
        if row.is_none() {
            return Ok(None);
        }
        gold::gold_annotation(global(slf.as_any())?.as_bytes(), gold_id, &row).map(Some)
    }
    fn gold<'py>(slf: &Bound<'py, Self>) -> PyResult<Vec<Obj<'py>>> {
        let rows = slf.call_method1("_all", ("SELECT * FROM gold ORDER BY created_at, id",))?;
        gold::gold_rows(
            global(slf.as_any())?.as_bytes(),
            rows.cast::<PyList>()?,
            false,
        )
    }
    /// Only decrypt metadata when looking up links to training examples.
    fn gold_links<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Dict<'py>> {
        let rows = slf.call_method1(
            "_all",
            ("SELECT id, metadata_enc FROM gold WHERE metadata_enc IS NOT NULL",),
        )?;
        gold::gold_links(
            global(slf.as_any())?.as_bytes(),
            chat_id,
            rows.cast::<PyList>()?,
        )
    }
    fn dictionary<'py>(slf: &Bound<'py, Self>) -> PyResult<Vec<Obj<'py>>> {
        let rows = slf.call_method1(
            "_all",
            ("SELECT * FROM dictionary ORDER BY created_at, id",),
        )?;
        shared::dictionary(global(slf.as_any())?.as_bytes(), rows.cast::<PyList>()?)
    }
    fn in_dictionary(slf: &Bound<'_, Self>, list_: &str, value: &Obj<'_>) -> PyResult<bool> {
        shared::in_dictionary(slf.as_any(), list_, value)
    }
    fn delete_dictionary(slf: &Bound<'_, Self>, entry_id: &str) -> PyResult<()> {
        slf.call_method1("_run", ("DELETE FROM dictionary WHERE id = ?", entry_id))?;
        class(slf.py(), "dictionary")?
            .getattr("inflected")?
            .call_method0("cache_clear")?;
        Ok(())
    }
    fn patterns<'py>(slf: &Bound<'py, Self>) -> PyResult<Vec<Obj<'py>>> {
        let rows = slf.call_method1("_all", ("SELECT * FROM patterns ORDER BY rowid",))?;
        shared::patterns(global(slf.as_any())?.as_bytes(), rows.cast::<PyList>()?)
    }
    fn delete_pattern(slf: &Bound<'_, Self>, pattern_id: &str) -> PyResult<bool> {
        let deleted = slf
            .call_method1("_run", ("DELETE FROM patterns WHERE id = ?", pattern_id))?
            .eq(1)?;
        if deleted && slf.call_method0("truncate_wal")?.eq("busy")? {
            let kw = PyDict::new(slf.py());
            kw.set_item("kind", "CheckpointBusy")?;
            kw.set_item("stage", "pattern_delete")?;
            slf.call_method("audit", ("error",), Some(&kw))?;
        }
        Ok(deleted)
    }
    fn policies<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        let rows = slf.call_method1("_all", ("SELECT type, policy FROM policies",))?;
        shared::policies(rows.cast::<PyList>()?)
    }
    fn set_policy(slf: &Bound<'_, Self>, type_: &Obj<'_>, policy: &Obj<'_>) -> PyResult<()> {
        slf.call_method1(
            "_run",
            (
                "INSERT OR REPLACE INTO policies(type, policy) VALUES (?, ?)",
                type_.getattr("value")?,
                policy.getattr("value")?,
            ),
        )?;
        Ok(())
    }
    #[pyo3(signature=(event=None,user_id=None,since=None,before=None,kind=None))]
    fn audit_count(
        slf: &Bound<'_, Self>,
        event: Option<String>,
        user_id: Option<String>,
        since: Option<String>,
        before: Option<String>,
        kind: Option<String>,
    ) -> PyResult<i64> {
        let (clause, args) = audit::audit_where(event, user_id, since, before, kind);
        let mut params = vec![format!("SELECT COUNT(*) FROM audit{clause}")];
        params.extend(args);
        slf.call_method1("_one", PyTuple::new(slf.py(), params)?)?
            .get_item(0)?
            .extract()
    }
}

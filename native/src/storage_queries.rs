//! Repository operations on the Python owner's shared sqlite3 connection.
//! All SQL primitives and multi-statement writes acquire its RLock.
//! Bound receivers keep callbacks overridable without borrowing Rust state
//! across SQLite calls that can release the GIL.
use super::*;
use crate::service::{fields, mutation::uuid};
use pyo3::types::{PyFrozenSet, PySet};

const IN_CHUNK: usize = 500;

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

#[pyclass(module = "_cleaner_core.storage")]
struct DictionaryTimestamps {
    current: Py<PyAny>,
    step: Py<PyAny>,
    first: bool,
}

#[pymethods]
impl DictionaryTimestamps {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&mut self, py: Python<'_>) -> PyResult<String> {
        if !self.first {
            self.current = self.current.call_method1(py, "__add__", (&self.step,))?;
        }
        self.first = false;
        self.current
            .bind(py)
            .call_method(
                "isoformat",
                (),
                Some(&fields!(py, "timespec" => "microseconds")),
            )?
            .extract()
    }
}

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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RepositoryQueries>()?;
    export!(
        m,
        read_item,
        legacy_digests,
        history_rows,
        read_receipt,
        delete_gold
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
    access::api_key(global(repo)?.as_bytes(), &row, &key_layers(repo.py())?).map(Some)
}

fn ids(rows: Obj<'_>) -> PyResult<Vec<String>> {
    rows.try_iter()?
        .map(|row| row?.get_item("id")?.extract())
        .collect()
}

fn stamp(time: &Obj<'_>) -> PyResult<String> {
    time.call_method(
        "isoformat",
        (),
        Some(&fields!(time.py(), "timespec" => "seconds")),
    )?
    .extract()
}

fn stale<T>(py: Python<'_>, chat: &str) -> PyResult<T> {
    Err(PyErr::from_value(class(py, "StaleState")?.call1((chat,))?))
}

#[pymethods]
impl RepositoryQueries {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    // Every SQL primitive holds the same reentrant lock through fetch or
    // rowcount. sqlite3 can release the GIL inside execute and fetch.
    #[pyo3(signature=(sql, *args))]
    fn _one<'py>(
        slf: &Bound<'py, Self>,
        sql: &str,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<Obj<'py>> {
        let _lock = lock(slf.as_any())?;
        one(&slf.getattr("conn")?, sql, args)
    }

    #[pyo3(signature=(sql, *args))]
    fn _all<'py>(
        slf: &Bound<'py, Self>,
        sql: &str,
        args: &Bound<'py, PyTuple>,
    ) -> PyResult<Obj<'py>> {
        let _lock = lock(slf.as_any())?;
        query(&slf.getattr("conn")?, sql, args)?.call_method0("fetchall")
    }

    #[pyo3(signature=(sql, *args))]
    fn _run(slf: &Bound<'_, Self>, sql: &str, args: &Bound<'_, PyTuple>) -> PyResult<i64> {
        let _lock = lock(slf.as_any())?;
        run(&slf.getattr("conn")?, sql, args)
    }

    fn _now(slf: &Bound<'_, Self>) -> PyResult<String> {
        stamp(&slf.getattr("clock")?.call_method0("now")?)
    }

    #[staticmethod]
    fn _enc<'py>(
        py: Python<'py>,
        key: &[u8],
        text: &str,
        aad: &str,
    ) -> PyResult<Bound<'py, PyBytes>> {
        seal(py, key, text.as_bytes(), aad)
    }

    #[staticmethod]
    fn _dec<'py>(key: &[u8], blob: &Obj<'py>, aad: &str) -> PyResult<Bound<'py, PyString>> {
        open_text(key, blob, aad)
    }

    fn _ledger_cutoff(slf: &Bound<'_, Self>) -> PyResult<String> {
        let py = slf.py();
        let elapsed = py
            .import("datetime")?
            .call_method1("timedelta", (LEDGER_DAYS,))?;
        let now = slf.getattr("clock")?.call_method0("now")?;
        stamp(&now.call_method1("__sub__", (elapsed,))?)
    }

    fn chat_secret<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let key = Self::_dek(slf, chat_id)?;
        let secret = Zeroizing::new(crate::ledger::key(key.as_bytes(), false));
        Ok(PyBytes::new(slf.py(), &*secret))
    }

    fn _item<'py>(&self, row: &Obj<'py>, key: &[u8]) -> PyResult<Obj<'py>> {
        item_rows::item(key, row)
    }

    fn backup(slf: &Bound<'_, Self>, target: &Obj<'_>) -> PyResult<()> {
        snapshots::backup(slf, target)
    }

    fn audit_export(
        slf: &Bound<'_, Self>,
        event: Option<String>,
        user_id: Option<String>,
        since: Option<String>,
        before: Option<String>,
    ) -> PyResult<snapshots::AuditPages> {
        snapshots::AuditPages::freeze(slf, (event, user_id, since, before, None))
    }

    fn dictionary_timestamps(slf: &Bound<'_, Self>) -> PyResult<DictionaryTimestamps> {
        let step = slf
            .py()
            .import("datetime")?
            .call_method1("timedelta", (0, 0, 1))?;
        let current = dictionary_start(slf, &step)?;
        Ok(DictionaryTimestamps {
            current: current.unbind(),
            step: step.unbind(),
            first: true,
        })
    }

    #[pyo3(signature=(*, create))]
    fn _load_global_key<'py>(
        slf: &Bound<'py, Self>,
        create: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let _lock = lock(slf.as_any())?;
        chat_rows::global_key(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            create,
        )
    }

    fn truncate_wal(slf: &Bound<'_, Self>) -> PyResult<&'static str> {
        // Release the lock between busy_timeout attempts. A local reader
        // does the checkpoint itself when the last snapshot closes.
        for _ in 0..3 {
            let _lock = lock(slf.as_any())?;
            if slf.getattr("_readers")?.is_truthy()? {
                slf.setattr("_wal_due", true)?;
                return Ok("deferred");
            }
            let done = database::checkpoint(&slf.getattr("conn")?)?;
            slf.setattr("_wal_due", !done)?;
            if done {
                return Ok("truncated");
            }
        }
        Ok("busy")
    }

    fn reading(slf: &Bound<'_, Self>) -> snapshots::Reading {
        snapshots::Reading {
            repo: slf.as_any().clone().unbind(),
            active: false,
        }
    }

    fn _finish_reading(slf: &Bound<'_, Self>) -> PyResult<()> {
        let due = {
            let _lock = lock(slf.as_any())?;
            let readers = slf
                .getattr("_readers")?
                .extract::<usize>()?
                .saturating_sub(1);
            slf.setattr("_readers", readers)?;
            readers == 0 && slf.getattr("_wal_due")?.is_truthy()?
        };
        if due && slf.call_method0("truncate_wal")?.eq("busy")? {
            slf.call_method(
                "audit",
                ("error",),
                Some(&fields!(slf.py(), "kind" => "CheckpointBusy", "stage" => "deferred")),
            )?;
        }
        Ok(())
    }

    fn rotate_master(slf: &Bound<'_, Self>, new_master: &Bound<'_, PyBytes>) -> PyResult<usize> {
        let _lock = lock(slf.as_any())?;
        let conn = slf.getattr("conn")?;
        let count = database::atomic(&conn, || {
            chat_rows::rotate_master(
                &conn,
                slf.getattr("master")?.extract()?,
                new_master.as_bytes(),
                global(slf.as_any())?.as_bytes(),
            )
        })?;
        // Never publish the next key before a successful COMMIT.
        slf.setattr("master", new_master)?;
        Ok(count)
    }

    fn _dek<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let _lock = lock(slf.as_any())?;
        chat_rows::chat_key(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            chat_id,
        )
    }

    #[pyo3(signature=(user_id, title, label_style=None, kind="chat", *, chat_id=None, created_at=None))]
    fn create_chat(
        slf: &Bound<'_, Self>,
        user_id: &str,
        title: &str,
        label_style: Option<&str>,
        kind: &str,
        chat_id: Option<&str>,
        created_at: Option<&Obj<'_>>,
    ) -> PyResult<String> {
        let py = slf.py();
        let id = match chat_id.filter(|s| !s.is_empty()) {
            Some(id) => id.to_owned(),
            None => crate::service::mutation::uuid(py)?,
        };
        let label = match label_style.filter(|s| !s.is_empty()) {
            Some(style) => style.to_owned(),
            None => slf.call_method0("label_style")?.extract()?,
        };
        let net = crypto::random::<32>()
            .map(Zeroizing::new)
            .map_err(|_| PyRuntimeError::new_err("Cleaner key generation failed"))?;
        let options = fields!(py, "chat_id" => &id, "net_key" => PyBytes::new(py, &*net),
            "label_style" => label, "written" => matches!(kind, "agent" | "client"));
        let state = class(py, "ChatState")?.call((), Some(&options))?;
        let raw = crate::codec::encode_state(&state)?;
        let now = match created_at {
            Some(time) => stamp(time)?,
            None => Self::_now(slf)?,
        };
        let _lock = lock(slf.as_any())?;
        chat_rows::create_chat(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            &id,
            user_id,
            title,
            &raw,
            (&now, kind),
        )?;
        Ok(id)
    }

    fn on_chat_deleted(slf: &Bound<'_, Self>, callback: &Obj<'_>) -> PyResult<()> {
        let weak = slf
            .py()
            .import("weakref")?
            .call_method1("WeakMethod", (callback,))?;
        let _guard = lock(slf)?;
        slf.getattr("_chat_delete_hooks")?
            .cast::<PyList>()?
            .append(weak)
    }

    fn delete_chat(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<String> {
        Self::delete_chat_with_gold(slf, chat_id, None, None).map(|result| result.0)
    }

    fn _forget_chat(slf: &Bound<'_, Self>, chat_id: &str) -> PyResult<()> {
        slf.py()
            .import("cleaner.core.cache")?
            .call_method1("invalidate_chat", (chat_id,))?;
        let mut callbacks = vec![];
        {
            let _lock = lock(slf.as_any())?;
            let alive = PyList::empty(slf.py());
            for reference in slf.getattr("_chat_delete_hooks")?.try_iter()? {
                let reference = reference?;
                let callback = reference.call0()?;
                if !callback.is_none() {
                    alive.append(reference)?;
                    callbacks.push(callback);
                }
            }
            slf.setattr("_chat_delete_hooks", alive)?;
        }
        for callback in callbacks {
            callback.call1((chat_id,))?;
        }
        Ok(())
    }

    #[pyo3(signature=(chat_id, *, gold, shown))]
    fn remove_chat_rows(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        gold: Option<bool>,
        shown: Option<&str>,
    ) -> PyResult<usize> {
        write(slf.as_any(), || {
            let examples = slf
                .call_method1("gold_links", (chat_id,))?
                .cast_into::<PyDict>()?;
            if let Some(shown) = shown
                && slf
                    .call_method1("gold_links_digest", (&examples,))?
                    .ne(shown)?
            {
                return stale(slf.py(), chat_id);
            }
            if !examples.is_empty() {
                slf.setattr("_gold_overview", slf.py().None())?;
            }
            gold::remove_chat_rows(
                &slf.getattr("conn")?,
                global(slf.as_any())?.as_bytes(),
                chat_id,
                &examples,
                gold.unwrap_or(false),
            )?;
            Ok(examples.len())
        })
    }

    fn finish_deletion(slf: &Bound<'_, Self>, chat_id: &str, count: usize) -> PyResult<String> {
        slf.call_method1("_forget_chat", (chat_id,))?;
        let wal = slf.call_method0("truncate_wal")?;
        if wal.eq("busy")? {
            let py = slf.py();
            return Err(PyErr::from_value(
                class(py, "CheckpointBusy")?
                    .call((chat_id,), Some(&fields!(py, "gold_count" => count)))?,
            ));
        }
        wal.extract()
    }

    #[pyo3(signature=(chat_id, item, *, validate=None))]
    fn add_item<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item: &Obj<'py>,
        validate: Option<&Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let now = Self::_now(slf)?;
        let seq = write(slf.as_any(), || {
            let key = Self::_dek(slf, chat_id)?;
            if let Some(validate) = validate {
                validate.call0()?;
            }
            enqueue_item(slf.getattr("conn")?, key, chat_id, item, now.clone())
        })?;
        py.import("dataclasses")?.call_method(
            "replace",
            (item,),
            Some(&fields!(py, "seq" => seq, "created_at" => now)),
        )
    }

    // One transaction covers validation, version compare-and-swap, item
    // revisions, risk/review invalidation, and delivered ledger blocks.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(chat_id, state, version, new_items=None, updated_items=None, ledger=None, *, validate=None))]
    fn commit_chat<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        state: &Obj<'py>,
        version: i64,
        new_items: Option<Obj<'py>>,
        updated_items: Option<Obj<'py>>,
        ledger: Option<Obj<'py>>,
        validate: Option<&Obj<'py>>,
    ) -> PyResult<()> {
        let py = slf.py();
        let now = Self::_now(slf)?;
        write(slf.as_any(), || {
            let key = Self::_dek(slf, chat_id)?;
            if let Some(validate) = validate {
                validate.call0()?;
            }
            let empty = || PyTuple::empty(py).into_any();
            let changes = (
                new_items.unwrap_or_else(empty),
                updated_items.unwrap_or_else(empty),
                ledger.unwrap_or_else(empty),
            );
            let raw = crate::codec::encode_state(state)?;
            if !super::commit_chat(
                slf.getattr("conn")?,
                key,
                chat_id,
                &raw,
                version,
                now,
                changes,
            )? {
                return stale(py, chat_id);
            }
            Ok(())
        })
    }

    fn prune_agent(slf: &Bound<'_, Self>, before: &str) -> PyResult<usize> {
        let py = slf.py();
        let (expired, orphans) = write(slf.as_any(), || {
            let removed = agents::prune_agent(&slf.getattr("conn")?, before)?;
            if !removed.1.is_empty() {
                slf.call_method(
                    "audit",
                    ("agent_pruned",),
                    Some(&fields!(py, "chats" => removed.1.len())),
                )?;
            }
            Ok(removed)
        })?;
        for chat in &orphans {
            slf.call_method1("_forget_chat", (chat,))?;
        }
        let due = {
            let _lock = lock(slf.as_any())?;
            if expired > 0 || !orphans.is_empty() {
                slf.setattr("_wal_due", true)?;
            }
            slf.getattr("_wal_due")?.is_truthy()?
        };
        if due && slf.call_method0("truncate_wal")?.eq("busy")? {
            let details = fields!(py, "kind" => "CheckpointBusy", "stage" => "agent_prune", "chats" => orphans.len());
            slf.call_method("audit", ("error",), Some(&details))?;
            let first = orphans.first().map_or("", String::as_str);
            return Err(PyErr::from_value(
                class(py, "CheckpointBusy")?.call1((first,))?,
            ));
        }
        Ok(orphans.len())
    }

    #[pyo3(signature=(event, user_id=None, chat_id=None, **details))]
    fn audit(
        slf: &Bound<'_, Self>,
        event: &str,
        user_id: Option<&str>,
        chat_id: Option<&str>,
        details: Option<&Dict<'_>>,
    ) -> PyResult<()> {
        let now = slf.getattr("clock")?.call_method0("now")?;
        let _lock = lock(slf.as_any())?;
        let conn = slf.getattr("conn")?;
        let details = details.cloned().unwrap_or_else(|| PyDict::new(slf.py()));
        audit::audit_row(&conn, &stamp(&now)?, event, user_id, chat_id, &details)?;
        if !conn.getattr("in_transaction")?.is_truthy()? {
            Self::_purge_audit(slf, &now)?;
        }
        Ok(())
    }

    fn _purge_audit(slf: &Bound<'_, Self>, now: &Obj<'_>) -> PyResult<()> {
        let day = now.call_method0("date")?.call_method0("isoformat")?;
        if slf.getattr("_audit_purged")?.ne(&day)? {
            let py = slf.py();
            let days = AUDIT_DAYS;
            let conn = slf.getattr("conn")?;
            database::atomic(&conn, || {
                let elapsed = py.import("datetime")?.call_method1("timedelta", (days,))?;
                let before = now.call_method1("__sub__", (elapsed,))?;
                audit::purge_audit(&conn, &stamp(now)?, &stamp(&before)?, days)
            })?;
            slf.setattr("_audit_purged", day)?;
        }
        Ok(())
    }

    fn create_local_user<'py>(
        slf: &Bound<'py, Self>,
        login: &Obj<'py>,
        password_hash: &str,
        role: &str,
    ) -> PyResult<Obj<'py>> {
        write(slf.as_any(), || {
            accounts::create_local_user(slf.as_any(), login, password_hash, role)
        })
    }

    #[pyo3(signature=(user_id, password_hash, *, expected_hash=None, session_hash=None))]
    fn set_password(
        slf: &Bound<'_, Self>,
        user_id: &str,
        password_hash: &str,
        expected_hash: Option<&str>,
        session_hash: Option<&str>,
    ) -> PyResult<bool> {
        write(slf.as_any(), || {
            accounts::set_password(
                &slf.getattr("conn")?,
                user_id,
                password_hash,
                expected_hash,
                session_hash,
            )
        })
    }

    fn set_role(slf: &Bound<'_, Self>, user_id: &str, role: &str) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        accounts::set_role(&slf.getattr("conn")?, user_id, role)
    }

    fn set_disabled(slf: &Bound<'_, Self>, user_id: &str, disabled: bool) -> PyResult<bool> {
        write(slf.as_any(), || {
            accounts::set_disabled(&slf.getattr("conn")?, user_id, disabled)
        })
    }

    fn create_session(
        slf: &Bound<'_, Self>,
        token_hash: &str,
        user_id: &str,
        csrf: &str,
        password_hash: &str,
    ) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        accounts::create_session(
            &slf.getattr("conn")?,
            token_hash,
            user_id,
            csrf,
            password_hash,
            &Self::_now(slf)?,
        )
    }

    fn studio_access<'py>(slf: &Bound<'py, Self>, issuer: &str) -> PyResult<Vec<Obj<'py>>> {
        accounts::studio_access(slf.as_any(), issuer)
    }

    fn set_studio_access(
        slf: &Bound<'_, Self>,
        issuer: &str,
        subject: &str,
        enabled: bool,
    ) -> PyResult<bool> {
        write(slf.as_any(), || {
            accounts::set_studio_access(&slf.getattr("conn")?, issuer, subject, enabled)
        })
    }

    fn consume_studio_flow(
        slf: &Bound<'_, Self>,
        state_hash: &str,
        expires_at: &str,
    ) -> PyResult<bool> {
        write(slf.as_any(), || {
            accounts::consume_studio_flow(
                &slf.getattr("conn")?,
                state_hash,
                expires_at,
                &Self::_now(slf)?,
            )
        })
    }

    fn create_studio_session<'py>(
        slf: &Bound<'py, Self>,
        issuer: &str,
        subject: &str,
        login: &Obj<'py>,
        token_hash: &str,
        csrf: &str,
        access_token: &str,
    ) -> PyResult<Option<Obj<'py>>> {
        write(slf.as_any(), || {
            accounts::create_studio_session(
                slf.as_any(),
                issuer,
                subject,
                login,
                token_hash,
                csrf,
                access_token,
            )
        })
    }

    fn studio_user<'py>(
        slf: &Bound<'py, Self>,
        issuer: &str,
        subject: &str,
        login: &Obj<'py>,
    ) -> PyResult<Option<Obj<'py>>> {
        write(slf.as_any(), || {
            accounts::studio_user(slf.as_any(), issuer, subject, login)
        })
    }

    fn _studio_user<'py>(
        slf: &Bound<'py, Self>,
        issuer: &str,
        subject: &str,
        login: &Obj<'py>,
    ) -> PyResult<Option<Obj<'py>>> {
        accounts::studio_user(slf.as_any(), issuer, subject, login)
    }

    fn rename_chat(slf: &Bound<'_, Self>, chat_id: &str, title: &str) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        chat_rows::rename_chat(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            chat_id,
            title,
            &Self::_now(slf)?,
        )
    }

    fn load_state<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<(Obj<'py>, i64)> {
        let _lock = lock(slf.as_any())?;
        chat_rows::load_state(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            chat_id,
        )
    }

    fn save_undo(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        before: &[u8],
        version: i64,
        action: &str,
    ) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        chat_rows::save_undo(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            chat_id,
            before,
            version,
            action,
        )
    }

    fn undo_snapshot<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
    ) -> PyResult<Option<(Obj<'py>, String, i64, i64)>> {
        let _lock = lock(slf.as_any())?;
        chat_rows::undo_snapshot(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            chat_id,
        )
    }

    fn items<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Vec<Obj<'py>>> {
        let _lock = lock(slf.as_any())?;
        item_rows::items(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            chat_id,
        )
    }

    fn item<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item_id: &str,
    ) -> PyResult<Option<Obj<'py>>> {
        let _lock = lock(slf.as_any())?;
        read_item(slf.as_any(), chat_id, item_id)
    }

    fn last_request<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Option<Dict<'py>>> {
        let _lock = lock(slf.as_any())?;
        chat_rows::last_request(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            chat_id,
        )
    }

    fn remember_request(slf: &Bound<'_, Self>, chat_id: &str, elements: &Obj<'_>) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        chat_rows::remember_request(
            &slf.getattr("conn")?,
            slf.getattr("master")?.extract()?,
            chat_id,
            elements,
        )
    }

    #[pyo3(signature=(chat_id, item_id, status, error=None, *, cancelled=false))]
    fn set_item_status(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        status: &str,
        error: Option<&str>,
        cancelled: bool,
    ) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        item_rows::update_meta(
            &slf.getattr("conn")?,
            chat_id,
            item_id,
            Some(status),
            error,
            cancelled,
            None,
        )
    }

    fn queue_item(slf: &Bound<'_, Self>, chat_id: &str, item_id: &str) -> PyResult<bool> {
        write(slf.as_any(), || {
            item_rows::queue_item(&slf.getattr("conn")?, chat_id, item_id)
        })
    }

    fn set_item_progress(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        progress: &str,
    ) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        item_rows::update_meta(
            &slf.getattr("conn")?,
            chat_id,
            item_id,
            None,
            None,
            false,
            Some(progress),
        )
    }

    fn set_item_original(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        text: &str,
        meta: &Obj<'_>,
    ) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        item_rows::set_original(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            chat_id,
            item_id,
            text,
            meta,
            None,
        )
    }

    fn finish_answer(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        text: &str,
        status: &str,
        meta: &Obj<'_>,
    ) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        item_rows::set_original(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            chat_id,
            item_id,
            text,
            meta,
            Some(status),
        )
    }

    #[pyo3(signature=(reason, file_reason=None))]
    fn fail_interrupted(
        slf: &Bound<'_, Self>,
        reason: &str,
        file_reason: Option<&str>,
    ) -> PyResult<usize> {
        write(slf.as_any(), || {
            item_rows::fail_interrupted(&slf.getattr("conn")?, reason, file_reason)
        })
    }

    fn set_item_risk_status(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        job: &str,
        status: &str,
        current: Vec<String>,
    ) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        item_rows::risk_transition(
            &slf.getattr("conn")?,
            chat_id,
            item_id,
            job,
            current,
            Some(status),
        )
    }

    fn set_item_risk(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        job: &str,
        sanitized: &Obj<'_>,
        risk: &Obj<'_>,
    ) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        item_rows::set_item_risk(slf.as_any(), chat_id, item_id, job, sanitized, risk)
    }

    fn mark_reviewed(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        digest: &str,
    ) -> PyResult<bool> {
        let _lock = lock(slf.as_any())?;
        item_rows::mark_reviewed(slf.as_any(), chat_id, item_id, digest)
    }

    fn item_risk<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        item_id: &str,
    ) -> PyResult<Option<Obj<'py>>> {
        let _lock = lock(slf.as_any())?;
        item_rows::item_risk(slf.as_any(), chat_id, item_id)
    }

    #[pyo3(signature=(user_id=None))]
    fn api_keys<'py>(slf: &Bound<'py, Self>, user_id: Option<&str>) -> PyResult<Vec<Obj<'py>>> {
        access::api_keys(
            slf.as_any(),
            global(slf.as_any())?.as_bytes(),
            &key_layers(slf.py())?,
            user_id,
        )
    }

    fn update_provider(
        slf: &Bound<'_, Self>,
        provider: &Obj<'_>,
        api_key: Option<&str>,
    ) -> PyResult<()> {
        write(slf.as_any(), || {
            access::save_provider(
                &slf.getattr("conn")?,
                global(slf.as_any())?.as_bytes(),
                provider.getattr("id")?.extract()?,
                provider,
                api_key,
                None,
            )
        })
    }

    fn conversation<'py>(slf: &Bound<'py, Self>, conv_id: &str) -> PyResult<Option<Obj<'py>>> {
        let _lock = lock(slf.as_any())?;
        agents::active_conversation(slf.as_any(), conv_id)
    }

    fn chat_conversations<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Vec<Obj<'py>>> {
        agents::chat_conversations(
            slf.as_any(),
            chat_id,
            slf.call_method0("_ledger_cutoff")?.extract()?,
        )
    }

    fn agent_conversation_activity<'py>(
        slf: &Bound<'py, Self>,
        user_id: &str,
    ) -> PyResult<Dict<'py>> {
        agents::conversation_activity(
            slf.as_any(),
            user_id,
            slf.call_method0("_ledger_cutoff")?.extract()?,
        )
    }

    fn add_conversation<'py>(
        slf: &Bound<'py, Self>,
        conv_id: &str,
        chat_id: &str,
        key_id: &str,
        session: &str,
    ) -> PyResult<Obj<'py>> {
        write(slf.as_any(), || {
            agents::add_conversation(
                &slf.getattr("conn")?,
                conv_id,
                chat_id,
                key_id,
                session,
                &Self::_now(slf)?,
            )
        })
    }

    fn add_ledger<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        entries: &Obj<'py>,
    ) -> PyResult<Bound<'py, PyList>> {
        write(slf.as_any(), || {
            store_ledger(
                slf.getattr("conn")?,
                Self::_dek(slf, chat_id)?,
                entries,
                Self::_now(slf)?,
            )
        })
    }

    fn ledger_get<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        conversation: &str,
        direction: &str,
        digests: Vec<String>,
    ) -> PyResult<Dict<'py>> {
        let _lock = lock(slf.as_any())?;
        agents::ledger_get(
            slf.as_any(),
            &Self::_dek(slf, chat_id)?,
            conversation,
            direction,
            digests,
            IN_CHUNK,
            false,
        )
    }

    fn agent_receipt<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        request_id: &str,
    ) -> PyResult<Option<Dict<'py>>> {
        let _lock = lock(slf.as_any())?;
        read_receipt(slf.as_any(), chat_id, request_id)
    }

    fn gold_item_revision(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        text: &str,
    ) -> PyResult<String> {
        let _lock = lock(slf.as_any())?;
        gold::gold_revision(
            &slf.getattr("conn")?,
            global(slf.as_any())?.as_bytes(),
            item_id,
            text,
            slf.call_method1("gold_links", (chat_id,))?
                .cast::<PyDict>()?,
        )
    }

    fn set_chat_layer(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        layer: &str,
        enabled: bool,
    ) -> PyResult<()> {
        let _lock = lock(slf)?;
        let conn = slf.getattr("conn")?;
        let set = || access::set_chat_layer(&conn, chat_id, layer, enabled);
        // Initial layer choices participate in the chat creation transaction.
        if conn.getattr("in_transaction")?.is_truthy()? {
            set()
        } else {
            database::atomic(&conn, set)
        }
    }

    fn provider_usage<'py>(slf: &Bound<'py, Self>, provider: &Obj<'py>) -> PyResult<Dict<'py>> {
        let _lock = lock(slf.as_any())?;
        access::provider_usage(
            &slf.getattr("conn")?,
            provider.getattr("id")?.extract()?,
            provider.getattr("models")?.extract()?,
        )
    }

    #[pyo3(signature=(chat_id, *, gold, shown=None))]
    fn delete_chat_with_gold(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        gold: Option<bool>,
        shown: Option<&str>,
    ) -> PyResult<(String, usize)> {
        let count = Self::remove_chat_rows(slf, chat_id, gold, shown)?;
        Ok((Self::finish_deletion(slf, chat_id, count)?, count))
    }

    fn _protect_manual_digests(slf: &Bound<'_, Self>) -> PyResult<()> {
        if legacy_digests(slf.as_any())? {
            write(slf.as_any(), || {
                chat_rows::protect_manual_digests(
                    &slf.getattr("conn")?,
                    slf.getattr("master")?.extract()?,
                )
            })?;
            slf.call_method0("truncate_wal")?;
        }
        Ok(())
    }

    fn manual_digest(slf: &Bound<'_, Self>, chat_id: &str, digest: &Obj<'_>) -> PyResult<String> {
        let value = digest.call_method1("encode", ("ascii",))?;
        Ok(chat_rows::manual_digest(
            Self::_dek(slf, chat_id)?.as_bytes(),
            value.extract()?,
        ))
    }

    fn save_manual_transfer(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        transfer_id: &str,
        digest: &Obj<'_>,
        count: i64,
        state: &Obj<'_>,
    ) -> PyResult<()> {
        let _lock = lock(slf.as_any())?;
        let key = Self::_dek(slf, chat_id)?;
        let value = digest.call_method1("encode", ("ascii",))?;
        let raw = crate::codec::encode_state(state)?;
        chat_rows::save_manual_transfer(
            &slf.getattr("conn")?,
            key.as_bytes(),
            chat_id,
            transfer_id,
            value.extract()?,
            count,
            &raw,
        )
    }

    fn manual_transfer_state<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        transfer: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let _lock = lock(slf.as_any())?;
        chat_rows::manual_transfer_state(Self::_dek(slf, chat_id)?.as_bytes(), chat_id, transfer)
    }

    fn queue_risk(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        item_id: &str,
        current: Vec<String>,
    ) -> PyResult<Option<String>> {
        let job = uuid(slf.py())?;
        let _lock = lock(slf.as_any())?;
        let queued = item_rows::risk_transition(
            &slf.getattr("conn")?,
            chat_id,
            item_id,
            &job,
            current,
            None,
        )?;
        Ok(queued.then_some(job))
    }

    fn set_excluded(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        shown: &Obj<'_>,
        excluded: &Obj<'_>,
    ) -> PyResult<()> {
        let set = slf.py().get_type::<PySet>();
        let shown = set.call1((shown,))?.cast_into::<PySet>()?;
        let excluded = set.call1((excluded,))?.cast_into::<PySet>()?;
        write(slf.as_any(), || {
            item_rows::set_excluded(&slf.getattr("conn")?, chat_id, &shown, &excluded)
        })
    }

    fn add_provider(slf: &Bound<'_, Self>, provider: &Obj<'_>) -> PyResult<String> {
        let id = uuid(slf.py())?;
        let _lock = lock(slf.as_any())?;
        access::save_provider(
            &slf.getattr("conn")?,
            global(slf.as_any())?.as_bytes(),
            &id,
            provider,
            provider.getattr("api_key")?.extract()?,
            Some(&Self::_now(slf)?),
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(user_id, name, token_hash, tail, upstream=None, models=None, layers=None, hold_secrets=true))]
    fn add_api_key<'py>(
        slf: &Bound<'py, Self>,
        user_id: &str,
        name: &str,
        token_hash: &str,
        tail: &str,
        upstream: Option<Obj<'py>>,
        models: Option<Obj<'py>>,
        layers: Option<Dict<'py>>,
        hold_secrets: bool,
    ) -> PyResult<String> {
        let py = slf.py();
        let id = uuid(py)?;
        let defaults = key_layers(py)?;
        let layers = layers
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| defaults.clone());
        let access = (
            upstream.unwrap_or_else(|| py.None().into_bound(py)),
            models.unwrap_or_else(|| PyTuple::empty(py).into_any()),
            layers,
            hold_secrets,
        );
        let _lock = lock(slf.as_any())?;
        access::add_api_key(
            &slf.getattr("conn")?,
            global(slf.as_any())?.as_bytes(),
            (&id, user_id, name, token_hash, tail),
            access,
            &defaults,
            &Self::_now(slf)?,
        )?;
        Ok(id)
    }

    fn ledger_wire<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        conversation: &str,
        direction: &str,
        digests: Vec<String>,
    ) -> PyResult<Dict<'py>> {
        if digests.is_empty() {
            return Ok(PyDict::new(slf.py()));
        }
        let _lock = lock(slf.as_any())?;
        agents::ledger_get(
            slf.as_any(),
            &Self::_dek(slf, chat_id)?,
            conversation,
            direction,
            digests,
            IN_CHUNK,
            true,
        )
    }

    fn touch_ledger(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        conversation: &str,
        direction: &str,
        digests: Vec<String>,
    ) -> PyResult<()> {
        let _ = chat_id;
        if digests.is_empty() {
            return Ok(());
        }
        let now = Self::_now(slf)?;
        write(slf.as_any(), || {
            agents::touch_ledger(
                &slf.getattr("conn")?,
                conversation,
                direction,
                digests,
                IN_CHUNK,
                &now,
            )
        })
    }

    fn ledger_page<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        offset: i64,
        limit: i64,
    ) -> PyResult<Vec<(Obj<'py>, Obj<'py>)>> {
        let (key, rows) = {
            let _lock = lock(slf.as_any())?;
            history_rows(slf.as_any(), chat_id, offset, limit, false)?
        };
        agents::ledger_page(key.extract()?, rows.cast::<PyList>()?)
    }

    #[pyo3(signature=(chat_id, conversation, receipt, receipt_id=None))]
    fn add_agent_receipt(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        conversation: &str,
        receipt: &Obj<'_>,
        receipt_id: Option<&str>,
    ) -> PyResult<String> {
        let id = match receipt_id.filter(|s| !s.is_empty()) {
            Some(id) => id.to_owned(),
            None => uuid(slf.py())?,
        };
        // Compression and page decoding should not block other requests.
        let compressed = agents::receipt_data(receipt)?;
        let _lock = lock(slf.as_any())?;
        agents::store_receipt(
            &slf.getattr("conn")?,
            Self::_dek(slf, chat_id)?.as_bytes(),
            &id,
            conversation,
            &Self::_now(slf)?,
            compressed.extract()?,
        )?;
        Ok(id)
    }

    #[pyo3(signature=(chat_id, offset=0, limit=20))]
    fn agent_receipts<'py>(
        slf: &Bound<'py, Self>,
        chat_id: &str,
        offset: i64,
        limit: i64,
    ) -> PyResult<Vec<Dict<'py>>> {
        let (key, rows) = {
            let _lock = lock(slf.as_any())?;
            history_rows(slf.as_any(), chat_id, offset, limit, true)?
        };
        agents::receipts(key.extract()?, rows.cast::<PyList>()?)
    }

    #[pyo3(signature=(user_id, text, spans, metadata=None, *, source_item=None, shown=None))]
    fn add_gold(
        slf: &Bound<'_, Self>,
        user_id: Option<&str>,
        text: &str,
        spans: &Obj<'_>,
        metadata: Option<&Dict<'_>>,
        source_item: Option<(&str, &str, i64)>,
        shown: Option<&str>,
    ) -> PyResult<String> {
        let meta = metadata.cloned().unwrap_or_else(|| PyDict::new(slf.py()));
        write(slf.as_any(), || {
            gold::save_gold(
                slf.as_any(),
                user_id,
                text,
                spans,
                &meta,
                source_item,
                shown,
            )
        })
    }

    fn gold_overview<'py>(slf: &Bound<'py, Self>) -> PyResult<(usize, Obj<'py>)> {
        let matrix = slf
            .py()
            .import("cleaner.eval.coverage")?
            .getattr("matrix")?;
        let _lock = lock(slf.as_any())?;
        gold::gold_overview(slf.as_any(), &matrix)
    }

    fn delete_gold(slf: &Bound<'_, Self>, gold_id: &str) -> PyResult<bool> {
        let deleted = {
            let _lock = lock(slf.as_any())?;
            delete_gold(slf.as_any(), gold_id)?
        };
        if deleted && slf.call_method0("truncate_wal")?.eq("busy")? {
            slf.call_method(
                "audit",
                ("error",),
                Some(&fields!(slf.py(), "kind" => "CheckpointBusy", "stage" => "gold_delete")),
            )?;
        }
        Ok(deleted)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(list_, value, type_, aliases, comment, inflect=false, *, entry_id="", created_at=""))]
    fn _insert_dictionary(
        slf: &Bound<'_, Self>,
        list_: &str,
        value: &str,
        type_: Option<&str>,
        aliases: &Obj<'_>,
        comment: &str,
        inflect: bool,
        entry_id: &str,
        created_at: &str,
    ) -> PyResult<String> {
        let id = if entry_id.is_empty() {
            uuid(slf.py())?
        } else {
            entry_id.to_owned()
        };
        let stamp = if created_at.is_empty() {
            slf.call_method0("dictionary_timestamps")?
                .call_method0("__next__")?
                .extract::<String>()?
        } else {
            created_at.to_owned()
        };
        shared::insert_dictionary(
            &slf.getattr("conn")?,
            global(slf.as_any())?.as_bytes(),
            (&id, list_, type_),
            value,
            aliases,
            comment,
            (&stamp, inflect),
        )?;
        Ok(id)
    }

    #[pyo3(signature=(list_, value, type_=None, aliases=None, comment="", inflect=false))]
    fn add_dictionary(
        slf: &Bound<'_, Self>,
        list_: &str,
        value: &str,
        type_: Option<&str>,
        aliases: Option<&Obj<'_>>,
        comment: &str,
        inflect: bool,
    ) -> PyResult<String> {
        write(slf.as_any(), || {
            if slf
                .call_method1("in_dictionary", (list_, value))?
                .is_truthy()?
            {
                return Err(PyValueError::new_err(
                    "Такое значение уже есть в этом списке",
                ));
            }
            let aliases = aliases
                .cloned()
                .unwrap_or_else(|| PyTuple::empty(slf.py()).into_any());
            Self::_insert_dictionary(slf, list_, value, type_, &aliases, comment, inflect, "", "")
        })
    }

    #[pyo3(signature=(list_, values, type_=None, inflect=false, aliases=None))]
    fn add_dictionary_many(
        slf: &Bound<'_, Self>,
        list_: &str,
        values: &Obj<'_>,
        type_: Option<&str>,
        inflect: bool,
        aliases: Option<&Dict<'_>>,
    ) -> PyResult<usize> {
        let aliases = aliases.cloned().unwrap_or_else(|| PyDict::new(slf.py()));
        write(slf.as_any(), || {
            shared::import_dictionary(slf.as_any(), list_, values, type_, inflect, &aliases)
        })
    }

    fn update_dictionary(
        slf: &Bound<'_, Self>,
        entry_id: &str,
        aliases: &Obj<'_>,
        comment: &str,
        inflect: bool,
    ) -> PyResult<()> {
        {
            let _lock = lock(slf.as_any())?;
            shared::update_dictionary(
                &slf.getattr("conn")?,
                global(slf.as_any())?.as_bytes(),
                entry_id,
                aliases,
                comment,
                inflect,
            )?;
        }
        class(slf.py(), "dictionary")?
            .getattr("inflected")?
            .call_method0("cache_clear")?;
        Ok(())
    }

    fn add_pattern(
        slf: &Bound<'_, Self>,
        name: &str,
        regex: &str,
        type_: &str,
    ) -> PyResult<String> {
        let id = uuid(slf.py())?;
        let _lock = lock(slf.as_any())?;
        shared::add_pattern(
            &slf.getattr("conn")?,
            global(slf.as_any())?.as_bytes(),
            &id,
            name,
            regex,
            type_,
        )?;
        Ok(id)
    }

    fn internal_suffixes<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let data = slf.call_method1("setting", (SUFFIXES_KEY,))?;
        if !data.is_truthy()? {
            return Ok(PyTuple::empty(py).into_any());
        }
        let items = py.get_type::<PyTuple>().call1((loads(&data)?,))?;
        py.import("cleaner.core.entities.hostmap")?
            .call_method1("normalize_suffixes", (items,))
    }

    #[pyo3(signature=(*, apply_suffixes=true))]
    fn settings<'py>(slf: &Bound<'py, Self>, apply_suffixes: bool) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let suffixes = slf.call_method0("internal_suffixes")?;
        if apply_suffixes
            && py
                .import("cleaner.core.entities.hostmap")?
                .call_method1("set_extra_suffixes", (&suffixes,))?
                .is_truthy()?
        {
            crate::pipeline::clear_strings(py)?;
        }
        shared::settings(
            slf.as_any(),
            slf.call_method0("dictionary")?.cast::<PyList>()?,
            &suffixes,
        )
    }

    #[pyo3(signature=(event, fields, counters, since=None, before=None))]
    fn audit_sums<'py>(
        slf: &Bound<'py, Self>,
        event: String,
        fields: Vec<String>,
        counters: Vec<String>,
        since: Option<String>,
        before: Option<String>,
    ) -> PyResult<Vec<Obj<'py>>> {
        let _lock = lock(slf.as_any())?;
        audit::audit_sums(
            &slf.getattr("conn")?,
            event,
            fields,
            counters,
            since,
            before,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(event=None, user_id=None, since=None, before=None, limit=Some(200), kind=None, offset=0))]
    fn audit_events<'py>(
        slf: &Bound<'py, Self>,
        event: Option<String>,
        user_id: Option<String>,
        since: Option<String>,
        before: Option<String>,
        limit: Option<i64>,
        kind: Option<String>,
        offset: i64,
    ) -> PyResult<Vec<Obj<'py>>> {
        audit::audit_events(
            slf.as_any(),
            (event, user_id, since, before, kind),
            limit,
            offset,
        )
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
        Ok(Some(
            Bound::new(
                slf.py(),
                records::StudioSession {
                    issuer: row.get_item(0)?.extract()?,
                    subject: row.get_item(1)?.extract()?,
                    checked_at: row.get_item(2)?.extract()?,
                    access_token_enc: row.get_item(3)?.extract()?,
                },
            )?
            .into_any(),
        ))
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
        let defaults = default_chat_layers(slf.py())?;
        let raw = slf.call_method1("setting", ("layers.default",))?;
        access::layer_defaults(&defaults, &raw)
    }
    fn set_layer_defaults(slf: &Bound<'_, Self>, values: &Obj<'_>) -> PyResult<()> {
        let layers = PyDict::new(slf.py());
        for name in crate::service::LAYERS {
            layers.set_item(name, values.get_item(name)?.is_truthy()?)?;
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
        if !LABEL_STYLES.contains(&style) {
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
    #[staticmethod]
    fn gold_links_digest(examples: &Dict<'_>) -> PyResult<String> {
        gold::links_digest(examples)
    }

    fn chat_gold<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Bound<'py, PyList>> {
        Ok(Self::gold_links(slf, chat_id)?.keys())
    }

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

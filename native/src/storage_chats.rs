//! Chat key wrapping, snapshots and manual transfers.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn new_key() -> PyResult<Zeroizing<[u8; 32]>> {
    crypto::random::<32>()
        .map(Zeroizing::new)
        .map_err(|_| PyRuntimeError::new_err("Cleaner key generation failed"))
}

#[pyfunction]
pub(super) fn global_key<'py>(
    conn: &Obj<'py>,
    master: &[u8],
    create: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let py = conn.py();
    let row = one(
        conn,
        "SELECT value FROM settings WHERE key = 'global_dek'",
        (),
    )?;
    if !row.is_none() {
        // The original decoder accepts line breaks in base64.
        let wrapped = py
            .import("base64")?
            .call_method1("b64decode", (row.get_item(0)?,))?;
        let key = unseal(master, &wrapped, "global-dek")?;
        return Ok(PyBytes::new(py, &key));
    }
    if !create {
        let error = py
            .import("cleaner.storage.crypto")?
            .getattr("CryptoError")?;
        return Err(PyErr::from_value(
            error.call1(("Ключ словаря отсутствует в базе",))?,
        ));
    }
    let key = new_key()?;
    let wrapped = seal(py, master, &*key, "global-dek")?;
    run(
        conn,
        "INSERT INTO settings(key, value) VALUES ('global_dek', ?)",
        (STANDARD.encode(wrapped.as_bytes()),),
    )?;
    Ok(PyBytes::new(py, &*key))
}

#[pyfunction]
pub(super) fn chat_key<'py>(
    conn: &Obj<'py>,
    master: &[u8],
    id: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let row = required(
        one(conn, "SELECT dek_wrapped FROM chats WHERE id = ?", (id,))?,
        id,
    )?;
    let key = dek(master, &row, id)?;
    Ok(PyBytes::new(conn.py(), &key))
}

fn dek(master: &[u8], row: &Obj<'_>, chat: &str) -> PyResult<Zeroizing<Vec<u8>>> {
    unseal(
        master,
        &row.get_item("dek_wrapped")?,
        &format!("chat-dek:{chat}"),
    )
}

#[pyfunction]
pub(super) fn rotate_master(
    conn: &Obj<'_>,
    master: &[u8],
    next: &[u8],
    global: &[u8],
) -> PyResult<usize> {
    transaction(conn)?;
    let py = conn.py();
    let rows = query(conn, "SELECT id, dek_wrapped FROM chats", ())?
        .call_method0("fetchall")?
        .cast_into::<PyList>()?;
    for row in rows.iter() {
        let id: String = row.get_item("id")?.extract()?;
        let key = dek(master, &row, &id)?;
        let wrapped = seal(py, next, &key, &format!("chat-dek:{id}"))?;
        run(
            conn,
            "UPDATE chats SET dek_wrapped = ? WHERE id = ?",
            (wrapped, id),
        )?;
    }
    let wrapped = seal(py, next, global, "global-dek")?;
    run(
        conn,
        "UPDATE settings SET value = ? WHERE key = 'global_dek'",
        (STANDARD.encode(wrapped.as_bytes()),),
    )?;
    Ok(rows.len())
}

#[pyfunction]
pub(super) fn create_chat(
    conn: &Obj<'_>,
    master: &[u8],
    chat: &str,
    user: &str,
    title: &str,
    state: &[u8],
    stamp: (&str, &str),
) -> PyResult<()> {
    let (now, kind) = stamp;
    let py = conn.py();
    let key = new_key()?;
    let wrapped = seal(py, master, &*key, &format!("chat-dek:{chat}"))?;
    let title = seal(py, &*key, title.as_bytes(), &format!("chats.title:{chat}"))?;
    let data = seal(py, &*key, state, &format!("chats.state:{chat}"))?;
    run(
        conn,
        "INSERT INTO chats(id, user_id, title_enc, dek_wrapped, state_enc, version, created_at, updated_at, kind) \
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)",
        (chat, user, title, wrapped, data, now, now, kind),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn chat<'py>(master: &[u8], row: &Obj<'py>) -> PyResult<Obj<'py>> {
    let id: String = row.get_item("id")?.extract()?;
    let key = dek(master, row, &id)?;
    let title = open_text(
        &key,
        &row.get_item("title_enc")?,
        &format!("chats.title:{id}"),
    )?;
    Ok(Bound::new(
        row.py(),
        records::Chat::new(
            id,
            row.get_item("user_id")?.extract()?,
            title.extract()?,
            row.get_item("updated_at")?.extract()?,
            row.get_item("kind")?.extract()?,
            row.get_item("created_at")?.extract()?,
        ),
    )?
    .into_any())
}

#[pyfunction]
pub(super) fn chats<'py>(
    repo: &Obj<'py>,
    owner: &str,
    skip: &str,
    only: &Obj<'py>,
) -> PyResult<Vec<Obj<'py>>> {
    let (clause, kinds) = if only.is_none() {
        ("kind != ?".to_owned(), vec![skip.to_owned()])
    } else {
        let kinds = if only.is_instance_of::<PyTuple>() {
            only.extract::<Vec<String>>()?
        } else {
            vec![only.extract()?]
        };
        (format!("kind IN ({})", placeholders(kinds.len())), kinds)
    };
    let sql = format!(
        "SELECT id, user_id, title_enc, dek_wrapped, updated_at, kind, created_at \
        FROM chats WHERE user_id = ? AND {clause} ORDER BY updated_at DESC, id"
    );
    let mut args = vec![sql, owner.to_owned()];
    args.extend(kinds);
    // Keep the title and key together if another request deletes the chat.
    let rows = repo
        .call_method1("_all", PyTuple::new(repo.py(), args)?)?
        .cast_into::<PyList>()?;
    let master = repo.getattr("master")?;
    let master = master.cast::<PyBytes>()?.as_bytes();
    rows.iter().map(|row| chat(master, &row)).collect()
}

#[pyfunction]
pub(super) fn rename_chat(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    title: &str,
    now: &str,
) -> PyResult<()> {
    let sealed = seal(
        conn.py(),
        key,
        title.as_bytes(),
        &format!("chats.title:{id}"),
    )?;
    run(
        conn,
        "UPDATE chats SET title_enc = ?, updated_at = ? WHERE id = ?",
        (sealed, now, id),
    )?;
    Ok(())
}

fn restore_legacy_holds(conn: &Obj<'_>, id: &str, state: &Obj<'_>) -> PyResult<()> {
    let held = state.getattr("surrogate_held")?.cast_into::<PyDict>()?;
    let mut legacy = HashSet::new();
    for (key, value) in held.iter() {
        if value.is_none() {
            legacy.insert(key.extract::<String>()?);
        }
    }
    if legacy.is_empty() {
        return Ok(());
    }
    let mut found = BTreeMap::<String, BTreeSet<String>>::new();
    for row in query(
        conn,
        "SELECT spans FROM items WHERE chat_id = ? AND kind = 'input'",
        (id,),
    )?
    .try_iter()?
    {
        for span in loads(&row?.get_item("spans")?)?.try_iter()? {
            let span = span?.cast_into::<PyDict>()?;
            if let Some(key) = span
                .get_item("surrogate")?
                .and_then(|key| key.extract::<String>().ok())
                && legacy.contains(&key)
            {
                let types = found.entry(key).or_default();
                if let Some(names) = span.get_item("held")? {
                    types.extend(names.extract::<Vec<String>>()?);
                }
            }
        }
    }
    let py = conn.py();
    let kind = class(py, "EntityType")?;
    for (key, types) in found {
        let types = types
            .into_iter()
            .map(|name| kind.call1((name,)))
            .collect::<PyResult<Vec<_>>>()?;
        held.set_item(key, PyTuple::new(py, types)?)?;
    }
    Ok(())
}

fn state<'py>(key: &[u8], blob: &Obj<'py>, aad: &str) -> PyResult<Obj<'py>> {
    let raw = unseal(key, blob, aad)?;
    crate::codec::state_from_json(blob.py(), &raw)
}

#[pyfunction]
pub(super) fn load_state<'py>(
    conn: &Obj<'py>,
    master: &[u8],
    id: &str,
) -> PyResult<(Obj<'py>, i64)> {
    let row = required(
        one(
            conn,
            "SELECT dek_wrapped, state_enc, version FROM chats WHERE id = ?",
            (id,),
        )?,
        id,
    )?;
    let key = dek(master, &row, id)?;
    let state = state(
        &key,
        &row.get_item("state_enc")?,
        &format!("chats.state:{id}"),
    )?;
    restore_legacy_holds(conn, id, &state)?;
    Ok((state, row.get_item("version")?.extract()?))
}

#[pyfunction]
pub(super) fn save_undo(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    before: &[u8],
    version: i64,
    action: &str,
) -> PyResult<bool> {
    let blob = seal(conn.py(), key, before, &format!("chats.undo:{id}"))?;
    Ok(run(
        conn,
        "UPDATE chats SET undo_enc = ?, undo_action = ?, undo_version = ? WHERE id = ? AND version = ?",
        (blob, action, version, id, version),
    )? == 1)
}

#[pyfunction]
pub(super) fn undo_snapshot<'py>(
    conn: &Obj<'py>,
    master: &[u8],
    id: &str,
) -> PyResult<Option<(Obj<'py>, String, i64, i64)>> {
    let row = required(
        one(
            conn,
            "SELECT dek_wrapped, undo_enc, undo_action, undo_version, version FROM chats WHERE id = ?",
            (id,),
        )?,
        id,
    )?;
    let blob = row.get_item("undo_enc")?;
    if blob.is_none() {
        return Ok(None);
    }
    let key = dek(master, &row, id)?;
    Ok(Some((
        state(&key, &blob, &format!("chats.undo:{id}"))?,
        row.get_item("undo_action")?.extract()?,
        row.get_item("undo_version")?.extract()?,
        row.get_item("version")?.extract()?,
    )))
}

#[pyfunction]
pub(super) fn remember_request(
    conn: &Obj<'_>,
    master: &[u8],
    id: &str,
    elements: &Obj<'_>,
) -> PyResult<()> {
    let row = one(conn, "SELECT dek_wrapped FROM chats WHERE id = ?", (id,))?;
    if !row.is_none() {
        let key = dek(master, &row, id)?;
        let blob = seal_json(&key, elements, &format!("chats.last_request:{id}"), false)?;
        run(
            conn,
            "UPDATE chats SET last_request_enc = ? WHERE id = ?",
            (blob, id),
        )?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn last_request<'py>(
    conn: &Obj<'py>,
    master: &[u8],
    id: &str,
) -> PyResult<Option<Dict<'py>>> {
    let row = one(
        conn,
        "SELECT dek_wrapped, last_request_enc FROM chats WHERE id = ?",
        (id,),
    )?;
    if row.is_none() || row.get_item("last_request_enc")?.is_none() {
        return Ok(None);
    }
    let key = dek(master, &row, id)?;
    let data = open_json(
        &key,
        &row.get_item("last_request_enc")?,
        &format!("chats.last_request:{id}"),
    )?
    .cast_into::<PyDict>()?;
    let result = PyDict::new(conn.py());
    let integer = conn.py().get_type::<pyo3::types::PyInt>();
    for (seq, text) in data.iter() {
        result.set_item(integer.call1((seq,))?, text)?;
    }
    Ok(Some(result))
}

#[pyfunction]
pub(super) fn manual_digest(key: &[u8], digest: &[u8]) -> String {
    let secret = Zeroizing::new(crate::ledger::key(key, false));
    let mut mac = Hmac::<Sha256>::new_from_slice(&*secret).expect("HMAC accepts any key size");
    mac.update(b"manual-transfer\0");
    mac.update(digest);
    format!("v1:{:x}", mac.finalize().into_bytes())
}

#[pyfunction]
pub(super) fn protect_manual_digests(conn: &Obj<'_>, master: &[u8]) -> PyResult<()> {
    transaction(conn)?;
    let rows = query(
        conn,
        "SELECT m.chat_id, m.digest, c.dek_wrapped FROM manual_transfers m \
        LEFT JOIN chats c ON c.id = m.chat_id WHERE m.digest NOT GLOB 'v1:*'",
        (),
    )?
    .call_method0("fetchall")?;
    for row in rows.try_iter()? {
        let row = row?;
        let id: String = row.get_item("chat_id")?.extract()?;
        let key = dek(master, &row, &id)?;
        let digest = row.get_item("digest")?.call_method1("encode", ("ascii",))?;
        run(
            conn,
            "UPDATE manual_transfers SET digest = ? WHERE chat_id = ?",
            (
                manual_digest(&key, digest.cast::<PyBytes>()?.as_bytes()),
                id,
            ),
        )?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn save_manual_transfer(
    conn: &Obj<'_>,
    key: &[u8],
    id: &str,
    transfer: &str,
    digest: &[u8],
    count: i64,
    raw: &[u8],
) -> PyResult<()> {
    let blob = seal(
        conn.py(),
        key,
        raw,
        &format!("manual-transfer:{id}:{transfer}"),
    )?;
    run(
        conn,
        "INSERT INTO manual_transfers VALUES (?, ?, ?, ?, ?)",
        (id, transfer, manual_digest(key, digest), blob, count),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn manual_transfer_state<'py>(
    key: &[u8],
    id: &str,
    transfer: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let tid: String = transfer.get_item("id")?.extract()?;
    state(
        key,
        &transfer.get_item("state_enc")?,
        &format!("manual-transfer:{id}:{tid}"),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        global_key,
        chat_key,
        rotate_master,
        create_chat,
        rename_chat,
        chat,
        chats,
        load_state,
        save_undo,
        undo_snapshot,
        remember_request,
        last_request,
        manual_digest,
        protect_manual_digests,
        save_manual_transfer,
        manual_transfer_state
    );
    Ok(())
}

//! Write operations on the repository's existing sqlite3 connection.
//! The caller owns its lock, BEGIN IMMEDIATE and rollback on any exception.
//! No second connection, commit, file path or independent clock here.
use crate::crypto;
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};

type Obj<'py> = Bound<'py, PyAny>;

struct Write<'py> {
    conn: Obj<'py>,
    key: Bound<'py, PyBytes>,
    dumps: Obj<'py>,
    utf8: Bound<'py, PyDict>,
    now: String,
}

impl<'py> Write<'py> {
    fn new(conn: Obj<'py>, key: Bound<'py, PyBytes>, now: String) -> PyResult<Self> {
        if !conn.getattr("in_transaction")?.is_truthy()? {
            return Err(PyRuntimeError::new_err(
                "Cleaner write requires an active transaction",
            ));
        }
        let py = conn.py();
        let dumps = py.import("json")?.getattr("dumps")?;
        let utf8 = PyDict::new(py);
        utf8.set_item("ensure_ascii", false)?;
        Ok(Self {
            conn,
            key,
            dumps,
            utf8,
            now,
        })
    }
    fn seal(&self, data: &[u8], aad: &str) -> PyResult<Bound<'py, PyBytes>> {
        let py = self.conn.py();
        let key = self.key.as_bytes();
        let encrypted = py
            .detach(|| crypto::seal(key, data, aad.as_bytes()))
            .map_err(|_| PyValueError::new_err("invalid Cleaner data"))?;
        Ok(PyBytes::new(py, &encrypted))
    }
    fn field(
        &self,
        obj: &Obj<'py>,
        name: &str,
        aad: &str,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let value = obj.getattr(name)?;
        if value.is_none() && name == "sanitized" {
            return Ok(None);
        }
        self.seal(value.extract::<&str>()?.as_bytes(), aad)
            .map(Some)
    }
    fn next_seq(&self, chat: &str) -> PyResult<i64> {
        self.conn
            .call_method1(
                "execute",
                (
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM items WHERE chat_id = ?",
                    (chat,),
                ),
            )?
            .call_method0("fetchone")?
            .get_item(0)?
            .extract()
    }
    fn item(&self, chat: &str, item: &Obj<'py>, insert: Option<i64>) -> PyResult<()> {
        let py = self.conn.py();
        let id: String = item.getattr("id")?.extract()?;
        let parameters = PyDict::new(py);
        let aad = format!("items.sanitized:{id}");
        parameters.set_item("chat", chat)?;
        parameters.set_item("id", &id)?;
        parameters.set_item(
            "original",
            self.field(item, "original", &format!("items.original:{id}"))?,
        )?;
        parameters.set_item("clean", self.field(item, "sanitized", &aad)?)?;
        for name in ["spans", "notices", "exposed", "model_spans"] {
            parameters.set_item(name, self.dumps.call1((item.getattr(name)?,))?)?;
        }
        parameters.set_item(
            "meta",
            self.dumps
                .call((item.getattr("meta")?,), Some(&self.utf8))?,
        )?;
        parameters.set_item("status", item.getattr("status")?)?;
        let sql = if let Some(seq) = insert {
            parameters.set_item("seq", seq)?;
            parameters.set_item("kind", item.getattr("kind")?)?;
            parameters.set_item("source", item.getattr("source")?)?;
            parameters.set_item("now", &self.now)?;
            "INSERT INTO items(id, chat_id, seq, kind, original_enc, sanitized_enc, spans, notices, exposed, created_at, \
             source, status, meta, model_spans) VALUES (:id,:chat,:seq,:kind,:original,:clean,:spans,:notices,:exposed,\
             :now,:source,:status,:meta,:model_spans)"
        } else {
            // Compare plaintext, since encryption generates a fresh nonce.
            let row = self
                .conn
                .call_method1(
                    "execute",
                    (
                        "SELECT sanitized_enc FROM items WHERE id = ? AND chat_id = ?",
                        (&id, chat),
                    ),
                )?
                .call_method0("fetchone")?;
            let sealed = if row.is_none() {
                py.None().into_bound(py)
            } else {
                row.get_item(0)?
            };
            let clean = item.getattr("sanitized")?;
            let changed = if sealed.is_none() {
                !clean.is_none()
            } else {
                let key = self.key.as_bytes();
                let blob = sealed.cast::<PyBytes>()?.as_bytes();
                let Ok(previous) = py.detach(|| crypto::unseal(key, blob, aad.as_bytes())) else {
                    let error = py
                        .import("cleaner.storage.crypto")?
                        .getattr("CryptoError")?;
                    return Err(PyErr::from_value(error.call1((
                        "данные не расшифровываются: другой ключ или повреждение",
                    ))?));
                };
                let previous = zeroize::Zeroizing::new(previous);
                clean.is_none() || previous.as_slice() != clean.extract::<&str>()?.as_bytes()
            };
            if changed {
                self.conn.call_method1(
                    "execute",
                    (
                        "UPDATE items SET risk_enc = NULL, risk_status = '', risk_job = NULL, \
                    reviewed_at = NULL WHERE id = ? AND chat_id = ?",
                        (&id, chat),
                    ),
                )?;
            }
            "UPDATE items SET original_enc=:original,sanitized_enc=:clean,spans=:spans,notices=:notices,exposed=:exposed,\
             status=:status,meta=:meta,model_spans=:model_spans WHERE id=:id AND chat_id=:chat"
        };
        self.conn.call_method1("execute", (sql, parameters))?;
        Ok(())
    }
    fn ledger(&self, entries: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
        let ignored = PyList::empty(self.conn.py());
        for entry in entries.try_iter()? {
            let e = entry?;
            let conversation: String = e.getattr("conversation")?.extract()?;
            let direction: String = e.getattr("direction")?.extract()?;
            let digest: String = e.getattr("digest")?.extract()?;
            let aad =
                |name: &str| format!("agent_ledger.{name}:{conversation}:{direction}:{digest}");
            let local = self.field(&e, "local", &aad("local"))?;
            let wire = self.field(&e, "wire", &aad("wire"))?;
            let counts = self.dumps.call1((e.getattr("counts")?,))?;
            let cursor=self.conn.call_method1("execute",(
                "INSERT OR IGNORE INTO agent_ledger(conversation,direction,digest,local_enc,wire_enc,withheld,counts,\
                 first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                (conversation,direction,digest,local,wire,e.getattr("withheld")?,counts,&self.now,&self.now)))?;
            if cursor.getattr("rowcount")?.extract::<i64>()? == 0 {
                ignored.append(e)?;
            }
        }
        Ok(ignored)
    }
}

#[pyfunction]
fn store_ledger<'py>(
    conn: Obj<'py>,
    key: Bound<'py, PyBytes>,
    entries: &Obj<'py>,
    now: String,
) -> PyResult<Bound<'py, PyList>> {
    Write::new(conn, key, now)?.ledger(entries)
}

#[pyfunction]
fn enqueue_item<'py>(
    conn: Obj<'py>,
    key: Bound<'py, PyBytes>,
    chat: &str,
    item: &Obj<'py>,
    now: String,
) -> PyResult<i64> {
    let store = Write::new(conn, key, now)?;
    let seq = store.next_seq(chat)?;
    store.item(chat, item, Some(seq))?;
    store.conn.call_method1(
        "execute",
        (
            "UPDATE chats SET updated_at = ? WHERE id = ?",
            (&store.now, chat),
        ),
    )?;
    Ok(seq)
}

#[pyfunction]
fn commit_chat<'py>(
    conn: Obj<'py>,
    key: Bound<'py, PyBytes>,
    chat: &str,
    raw: &[u8],
    version: i64,
    now: String,
    changes: (Obj<'py>, Obj<'py>, Obj<'py>),
) -> PyResult<bool> {
    let store = Write::new(conn, key, now)?;
    let state = store.seal(raw, &format!("chats.state:{chat}"))?;
    let cursor = store.conn.call_method1(
        "execute",
        (
            "UPDATE chats SET state_enc = ?, version = version + 1, updated_at = ?, \
         undo_enc = NULL, undo_action = NULL, undo_version = NULL WHERE id = ? AND version = ?",
            (state, &store.now, chat, version),
        ),
    )?;
    if cursor.getattr("rowcount")?.extract::<i64>()? != 1 {
        return Ok(false);
    }
    let (new_items, updated_items, ledger) = changes;
    store.ledger(&ledger)?;
    let mut seq = store.next_seq(chat)?;
    for item in new_items.try_iter()? {
        store.item(chat, &item?, Some(seq))?;
        seq = seq
            .checked_add(1)
            .ok_or_else(|| PyValueError::new_err("invalid sequence"))?;
    }
    for item in updated_items.try_iter()? {
        store.item(chat, &item?, None)?;
    }
    Ok(true)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(commit_chat, m)?)?;
    m.add_function(wrap_pyfunction!(enqueue_item, m)?)?;
    m.add_function(wrap_pyfunction!(store_ledger, m)?)?;
    Ok(())
}

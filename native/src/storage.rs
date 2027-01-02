//! Operations on the repository's existing sqlite3 connection.
//! RepositoryQueries acquires the shared lock and manages BEGIN IMMEDIATE,
//! COMMIT and rollback. Time comes from the repository's injected clock.
use crate::crypto;
use pyo3::{
    exceptions::{PyKeyError, PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyString, PyTuple},
};
use zeroize::Zeroizing;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;
const MASTER_KEY_ENV: &str = "CLEANER_MASTER_KEY";
const LABEL_STYLES: [&str; 2] = ["angle", "square"];
const SUFFIXES_KEY: &str = "internal_suffixes.extra";
const LEDGER_DAYS: i64 = 30;
const AUDIT_DAYS: i64 = 365;

fn key_layers(py: Python<'_>) -> PyResult<Dict<'_>> {
    Ok(crate::service::fields!(py, "ner" => false, "llm" => false))
}

fn default_chat_layers(py: Python<'_>) -> PyResult<Dict<'_>> {
    Ok(crate::service::fields!(py, "ner" => true, "llm" => false))
}

// Use the very same reentrant lock as the Python connection owner. The
// guard releases it even when a nested operation returns an exception.
pub(crate) struct RepositoryLock<'py>(Obj<'py>);

pub(crate) fn lock<'py>(repo: &Obj<'py>) -> PyResult<RepositoryLock<'py>> {
    let lock = repo.getattr("lock")?;
    lock.call_method0("acquire")?;
    Ok(RepositoryLock(lock))
}

impl Drop for RepositoryLock<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.0.call_method0("release") {
            err.write_unraisable(self.0.py(), Some(&self.0));
        }
    }
}

pub(crate) fn write<T>(repo: &Obj<'_>, work: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    let _lock = lock(repo)?;
    database::atomic(&repo.getattr("conn")?, work)
}

macro_rules! export {
    ($m:ident, $($func:ident),+ $(,)?) => {
        $($m.add_function(wrap_pyfunction!($func, $m)?)?;)+
    };
}

fn transaction(conn: &Obj<'_>) -> PyResult<()> {
    if !conn.getattr("in_transaction")?.is_truthy()? {
        return Err(PyRuntimeError::new_err(
            "Cleaner write requires an active transaction",
        ));
    }
    Ok(())
}

fn query<'py>(conn: &Obj<'py>, sql: &str, args: impl IntoPyObject<'py>) -> PyResult<Obj<'py>> {
    conn.call_method1("execute", (sql, args))
}

fn run<'py>(conn: &Obj<'py>, sql: &str, args: impl IntoPyObject<'py>) -> PyResult<i64> {
    query(conn, sql, args)?.getattr("rowcount")?.extract()
}

fn one<'py>(conn: &Obj<'py>, sql: &str, args: impl IntoPyObject<'py>) -> PyResult<Obj<'py>> {
    query(conn, sql, args)?.call_method0("fetchone")
}

fn required<'py>(row: Obj<'py>, id: &str) -> PyResult<Obj<'py>> {
    if row.is_none() {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    Ok(row)
}

fn class<'py>(py: Python<'py>, name: &str) -> PyResult<Obj<'py>> {
    py.import("cleaner.storage.repo")?.getattr(name)
}

#[pyfunction]
fn encode_key(key: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    STANDARD.encode(key)
}

#[pyfunction]
pub(crate) fn key_line(key: &[u8]) -> String {
    format!("{MASTER_KEY_ENV}={}", encode_key(key))
}

#[pyfunction]
#[pyo3(signature=(environ=None))]
pub(crate) fn master_key_from_env<'py>(
    py: Python<'py>,
    environ: Option<Obj<'py>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let environ = match environ {
        Some(mapping) => mapping,
        None => py.import("os")?.getattr("environ")?,
    };
    master_key(
        MASTER_KEY_ENV,
        &environ.call_method1("get", (MASTER_KEY_ENV, ""))?,
    )
}

#[pyfunction]
fn master_key<'py>(name: &str, value: &Obj<'py>) -> PyResult<Bound<'py, PyBytes>> {
    use base64::{
        Engine as _, alphabet,
        engine::general_purpose::{GeneralPurpose, PAD},
    };
    let py = value.py();
    let error = |message: String| -> PyResult<Bound<'py, PyBytes>> {
        Err(PyErr::from_value(
            py.import("cleaner.storage.crypto")?
                .getattr("CryptoError")?
                .call1((message,))?,
        ))
    };
    if !value.is_truthy()? {
        return error(format!("не задана переменная {name}"));
    }
    // Match b64decode(validate=True) for existing environment files: the
    // standard alphabet and padding are required, unused pad bits ignored.
    const DECODER: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        PAD.with_decode_allow_trailing_bits(true),
    );
    let Some(key) = value
        .extract::<&str>()
        .ok()
        .and_then(|s| DECODER.decode(s).ok())
        .map(Zeroizing::new)
    else {
        return error(format!("{name} — не base64"));
    };
    if key.len() != 32 {
        return error(format!("{name} должна содержать 32 байта"));
    }
    Ok(PyBytes::new(py, &key))
}

// Keep the exact JSON representation, including floats, arbitrary precision
// integers and older payloads. Some fields are compared byte for byte.
fn loads<'py>(data: &Obj<'py>) -> PyResult<Obj<'py>> {
    data.py().import("json")?.call_method1("loads", (data,))
}

fn dumps<'py>(data: &Obj<'py>, ascii: bool) -> PyResult<Obj<'py>> {
    let py = data.py();
    let json = py.import("json")?;
    if ascii {
        return json.call_method1("dumps", (data,));
    }
    let kwargs = PyDict::new(py);
    kwargs.set_item("ensure_ascii", false)?;
    json.call_method("dumps", (data,), Some(&kwargs))
}

fn seal<'py>(py: Python<'py>, key: &[u8], data: &[u8], aad: &str) -> PyResult<Bound<'py, PyBytes>> {
    let encrypted = py
        .detach(|| crypto::seal(key, data, aad.as_bytes()))
        .map_err(|_| PyValueError::new_err("invalid Cleaner data"))?;
    Ok(PyBytes::new(py, &encrypted))
}

pub(crate) fn decrypt_error(py: Python<'_>) -> PyResult<PyErr> {
    let error = py
        .import("cleaner.storage.crypto")?
        .getattr("CryptoError")?;
    Ok(PyErr::from_value(error.call1((
        "данные не расшифровываются: другой ключ или повреждение",
    ))?))
}

fn unseal(key: &[u8], data: &Obj<'_>, aad: &str) -> PyResult<Zeroizing<Vec<u8>>> {
    let py = data.py();
    let blob = data.cast::<PyBytes>()?.as_bytes();
    match py.detach(|| crypto::unseal(key, blob, aad.as_bytes())) {
        Ok(raw) => Ok(Zeroizing::new(raw)),
        Err(_) => Err(decrypt_error(py)?),
    }
}

fn open_text<'py>(key: &[u8], data: &Obj<'py>, aad: &str) -> PyResult<Bound<'py, PyString>> {
    let raw = unseal(key, data, aad)?;
    Ok(PyString::new(data.py(), std::str::from_utf8(&raw)?))
}

pub(crate) fn seal_json<'py>(
    key: &[u8],
    data: &Obj<'py>,
    aad: &str,
    ascii: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let json = dumps(data, ascii)?;
    seal(data.py(), key, json.extract::<&str>()?.as_bytes(), aad)
}

pub(crate) fn open_json<'py>(key: &[u8], data: &Obj<'py>, aad: &str) -> PyResult<Obj<'py>> {
    loads(open_text(key, data, aad)?.as_any())
}

fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

#[path = "storage_access.rs"]
mod access;
pub(crate) use access::local_settings;
#[path = "storage_accounts.rs"]
mod accounts;
#[path = "storage_agents.rs"]
mod agents;
#[path = "storage_audit.rs"]
mod audit;
#[path = "storage_chats.rs"]
mod chat_rows;
#[path = "storage_database.rs"]
mod database;
#[path = "storage_gold.rs"]
mod gold;
#[path = "storage_items.rs"]
mod item_rows;
#[path = "storage_queries.rs"]
mod queries;
#[path = "storage_records.rs"]
mod records;
#[path = "storage_dictionary.rs"]
pub(crate) mod shared;
#[path = "storage_snapshots.rs"]
pub(crate) mod snapshots;
#[path = "storage_verify.rs"]
pub(crate) mod verify;

struct Write<'py> {
    conn: Obj<'py>,
    key: Bound<'py, PyBytes>,
    dumps: Obj<'py>,
    utf8: Bound<'py, PyDict>,
    now: String,
}

impl<'py> Write<'py> {
    fn new(conn: Obj<'py>, key: Bound<'py, PyBytes>, now: String) -> PyResult<Self> {
        transaction(&conn)?;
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
        seal(self.conn.py(), self.key.as_bytes(), data, aad)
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
                let previous = unseal(self.key.as_bytes(), &sealed, &aad)?;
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
    let storage = PyModule::new(m.py(), "storage")?;
    storage.add("MASTER_KEY_ENV", MASTER_KEY_ENV)?;
    storage.add("LEDGER_DAYS", LEDGER_DAYS)?;
    storage.add("AUDIT_DAYS", AUDIT_DAYS)?;
    storage.add("SUFFIXES_KEY", SUFFIXES_KEY)?;
    storage.add("LABEL_STYLES", PyTuple::new(m.py(), LABEL_STYLES)?)?;
    storage.add("KEY_LAYERS", key_layers(m.py())?)?;
    storage.add("DEFAULT_LAYERS", default_chat_layers(m.py())?)?;
    storage.add_function(wrap_pyfunction!(key_line, &storage)?)?;
    storage.add_function(wrap_pyfunction!(master_key_from_env, &storage)?)?;
    storage.add_function(wrap_pyfunction!(encode_key, &storage)?)?;
    storage.add_function(wrap_pyfunction!(master_key, &storage)?)?;
    queries::register(&storage)?;
    records::register(&storage)?;
    item_rows::register(&storage)?;
    audit::register(&storage)?;
    database::register(&storage)?;
    gold::register(&storage)?;
    shared::register(&storage)?;
    access::register(&storage)?;
    accounts::register(&storage)?;
    agents::register(&storage)?;
    chat_rows::register(&storage)?;
    verify::register(&storage)?;
    m.add_submodule(&storage)?;
    Ok(())
}

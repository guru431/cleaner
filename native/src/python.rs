//! Python adapters. No Python objects are retained by a Rust search index.
use crate::contacts;
use crate::ledger;
use crate::restore;
use crate::{
    address, config, crypto, identifiers, ingest, leak,
    matching::{self, Bounds},
    merge, models, numbers, policy, settings, surrogates, text,
};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::collections::{HashMap, HashSet};

fn invalid() -> PyErr {
    PyValueError::new_err("invalid Cleaner data")
}

#[pyfunction]
fn classify_contacts(
    py: Python<'_>,
    text: &str,
    emails: Vec<numbers::Range>,
    logins: Vec<numbers::Range>,
    skip: std::collections::HashSet<String>,
    domains: std::collections::HashSet<String>,
) -> PyResult<Vec<numbers::Detected>> {
    py.detach(|| contacts::classify(text, &emails, &logins, &skip, &domains))
        .ok_or_else(invalid)
}

#[pyfunction]
fn ledger_key<'py>(py: Python<'py>, secret: &[u8], conversation: bool) -> Bound<'py, PyBytes> {
    PyBytes::new(
        py,
        &*zeroize::Zeroizing::new(ledger::key(secret, conversation)),
    )
}

#[pyfunction]
#[pyo3(signature=(data, *, warnings=None, encoding=""))]
fn decode_text(
    py: Python<'_>,
    data: &[u8],
    warnings: Option<&Bound<'_, PyAny>>,
    encoding: &str,
) -> PyResult<String> {
    let (text, warning) = match py.detach(|| ingest::decode(data, encoding)) {
        Ok(decoded) => decoded,
        Err(message) => {
            return Err(PyErr::from_value(
                py.import("cleaner.ingest.textfiles")?
                    .call_method1("NotText", (message,))?,
            ));
        }
    };
    if let (Some(warning), Some(warnings)) = (warning, warnings) {
        warnings.call_method1("add", (warning,))?;
    }
    Ok(text)
}

type FindingRow = (usize, usize, String, String, bool, bool, u8);
type MergedRow = (
    usize,
    usize,
    usize,
    Vec<usize>,
    bool,
    Vec<usize>,
    Vec<usize>,
    bool,
    bool,
    bool,
);

#[pyfunction]
fn merge_spans(
    rows: Vec<FindingRow>,
    opened: &Bound<'_, PyAny>,
    keep: &Bound<'_, PyAny>,
) -> PyResult<Vec<MergedRow>> {
    let rows: Vec<_> = rows
        .into_iter()
        .map(
            |(start, end, kind, source, validated, searchable, strictness)| merge::Finding {
                start,
                end,
                kind,
                source,
                validated,
                searchable,
                strictness,
            },
        )
        .collect();
    let spans = merge::merge::<PyErr>(
        &rows,
        |a, b, i, ip| opened.call1((a, b, i, ip))?.extract(),
        |group, a, b| keep.call1((group.to_vec(), a, b))?.extract(),
    )?;
    Ok(spans
        .into_iter()
        .map(|s| {
            (
                s.start,
                s.end,
                s.selected,
                s.sources,
                s.searchable,
                s.forms,
                s.ruled,
                s.mail,
                s.parted,
                s.validated,
            )
        })
        .collect())
}

#[pyfunction]
fn pasted_types(
    py: Python<'_>,
    rows: Vec<policy::Pasted>,
    owners: HashMap<String, (String, Vec<String>)>,
    open: HashSet<String>,
    blocked: Vec<String>,
) -> Vec<Vec<String>> {
    py.detach(|| policy::pasted(rows, owners, &open, &blocked))
}

#[pyfunction]
fn hash_model_file(py: Python<'_>, path: std::path::PathBuf) -> PyResult<String> {
    py.detach(|| models::hash_file(&path))
        .map_err(PyValueError::new_err)
}

#[pyfunction]
fn load_config(py: Python<'_>, path: std::path::PathBuf) -> PyResult<settings::Settings> {
    let text = py.detach(|| std::fs::read_to_string(path))?;
    settings::parse(&text).map_err(PyValueError::new_err)
}

#[pyfunction]
fn check_transport(config: &settings::Settings) -> PyResult<()> {
    let tls = !config.tls_cert.is_empty() && !config.tls_key.is_empty();
    settings::check_transport(&config.host, tls).map_err(PyValueError::new_err)
}

#[pyfunction]
fn valid(kind: &str, value: &str, bik: &str) -> bool {
    identifiers::valid(kind, value, bik)
}

#[pyfunction]
fn canonical(kind: &str, value: &str) -> String {
    identifiers::canonical(kind, value)
}

fn bounds(mode: &str) -> PyResult<Bounds> {
    match mode {
        "letters" => Ok(Bounds::Letters),
        "strict" => Ok(Bounds::Strict),
        "none" => Ok(Bounds::None),
        _ => Err(invalid()),
    }
}

#[pyclass(frozen, module = "_cleaner_core")]
pub(crate) struct Surrogates(pub(crate) surrogates::Table);

type Restored = (Vec<restore::Piece>, HashMap<&'static str, usize>);

#[pymethods]
impl Surrogates {
    #[allow(clippy::too_many_arguments)]
    fn restore(
        &self,
        pieces: Vec<restore::Piece>,
        tolerant: bool,
        square: bool,
        foreign: std::collections::HashSet<String>,
        restorer: &Bound<'_, PyAny>,
        fixed_rank: i64,
        max_bytes: Option<usize>,
    ) -> PyResult<Option<Restored>> {
        let lookup = crate::restore_lookup::Lookup::new(restorer, fixed_rank)?;
        let out = self.0.restore(
            pieces,
            tolerant,
            square,
            &foreign,
            |key, exact| lookup.resolve(key, exact, true),
            max_bytes,
        )?;
        Ok(out.map(|out| (out.pieces, out.counters)))
    }

    #[new]
    pub(crate) fn new(
        py: Python<'_>,
        table: &Bound<'_, PyDict>,
        max_name: usize,
    ) -> PyResult<Self> {
        // Avoid allocating a Python tuple for every replacement in a large chat.
        let mut rows = Vec::with_capacity(table.len());
        for (key, slot) in table.iter() {
            let kind = slot
                .getattr(pyo3::intern!(py, "kind"))?
                .extract::<String>()?;
            let short = if kind == "host" {
                let original = slot.getattr(pyo3::intern!(py, "original"))?;
                original.is_none() || original.len()? <= max_name
            } else {
                false
            };
            rows.push((key.extract()?, kind, short));
        }
        Ok(Self(py.detach(|| surrogates::Table::new(rows))))
    }

    fn find(&self, py: Python<'_>, text: &str, loose: bool) -> Vec<surrogates::Match> {
        py.detach(|| self.0.find(text, loose))
    }
}

#[pyclass(frozen, eq, hash, get_all, module = "cleaner.core.leakcheck")]
#[derive(PartialEq, Eq, Hash)]
struct Leak {
    start: usize,
    end: usize,
    // A hit from the organization dictionary has no chat owner.
    entity_id: Option<String>,
}

#[pymethods]
impl Leak {
    #[new]
    fn new(start: usize, end: usize, entity_id: Option<String>) -> Self {
        Self {
            start,
            end,
            entity_id,
        }
    }
}

#[pyclass(frozen, module = "_cleaner_core")]
struct Leaks {
    base: std::sync::Arc<leak::Index>,
    #[pyo3(get)]
    base_size: usize,
    tail: Option<leak::Index>,
}

#[pymethods]
impl Leaks {
    #[new]
    fn new(
        py: Python<'_>,
        open: HashSet<String>,
        rows: Vec<policy::Source>,
        disabled: HashSet<String>,
    ) -> PyResult<Self> {
        let base_size = rows.len();
        py.detach(|| policy::index(open, rows, &disabled))
            .map(|index| Self {
                base: index.into(),
                base_size,
                tail: None,
            })
            .map_err(|_| invalid())
    }

    fn extended(
        &self,
        py: Python<'_>,
        open: HashSet<String>,
        rows: Vec<policy::Source>,
        disabled: HashSet<String>,
    ) -> PyResult<Self> {
        let tail = py
            .detach(|| policy::index(open, rows, &disabled))
            .map_err(|_| invalid())?;
        Ok(Self {
            base: self.base.clone(),
            base_size: self.base_size,
            tail: Some(tail),
        })
    }

    fn check(&self, py: Python<'_>, text: &str, table: &Surrogates) -> Vec<Leak> {
        py.detach(|| {
            self.base
                .check_with(text, &table.0, self.tail.as_ref())
                .into_iter()
                .map(|(start, end, id)| Leak::new(start, end, id))
                .collect()
        })
    }
}

#[pyfunction]
fn map_private(address: u32, fixed: u8, key: &[u8], reverse: bool) -> PyResult<u32> {
    address::map_private(address, fixed, key, reverse).ok_or_else(invalid)
}

// The matcher sees only strings and offsets. Arbitrary Python payloads
// live beside the search index and never enter a detached computation.
#[pyclass(frozen, module = "cleaner.core.match")]
struct Forms {
    index: matching::Forms,
    entries: Py<pyo3::types::PyTuple>,
}

type PayloadHit<'py> = (usize, usize, Bound<'py, PyAny>);

impl Forms {
    fn build<'py>(py: Python<'py>, entries: Vec<Bound<'py, PyAny>>) -> PyResult<Self> {
        let inputs = entries
            .iter()
            .map(|entry| {
                let value = entry.get_item(0)?.extract::<String>()?;
                let mode = bounds(entry.get_item(1)?.extract()?)?;
                if entry.len()? != 3 {
                    return Err(invalid());
                }
                Ok((value, mode))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let index = py
            .detach(|| {
                matching::Forms::new(inputs.iter().map(|(value, mode)| (value.as_str(), *mode)))
            })
            .map_err(|_| invalid())?;
        Ok(Self {
            index,
            entries: pyo3::types::PyTuple::new(py, entries)?.unbind(),
        })
    }
}

#[pymethods]
impl Forms {
    #[new]
    fn new(forms: &Bound<'_, PyAny>) -> PyResult<Self> {
        Self::build(forms.py(), forms.try_iter()?.collect::<PyResult<Vec<_>>>()?)
    }

    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, pyo3::types::PyType>,
        item: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        cls.py()
            .import("types")?
            .call_method1("GenericAlias", (cls, item))
    }

    fn extended(&self, forms: &Bound<'_, PyAny>) -> PyResult<Self> {
        let py = forms.py();
        let mut entries = self.entries.bind(py).iter().collect::<Vec<_>>();
        for entry in forms.try_iter()? {
            entries.push(entry?);
        }
        Self::build(py, entries)
    }

    fn find<'py>(&self, py: Python<'py>, text: &str) -> PyResult<Vec<PayloadHit<'py>>> {
        let entries = self.entries.bind(py);
        py.detach(|| self.index.find(text))
            .into_iter()
            .map(|(a, b, i)| Ok((a, b, entries.get_item(i)?.get_item(2)?)))
            .collect()
    }

    fn __traverse__(
        &self,
        visit: pyo3::class::PyVisit<'_>,
    ) -> Result<(), pyo3::class::PyTraverseError> {
        visit.call(&self.entries)
    }
}

#[pyfunction]
fn find_forms<'py>(text: &str, forms: &Bound<'py, PyAny>) -> PyResult<Vec<PayloadHit<'py>>> {
    Forms::new(forms)?.find(forms.py(), text)
}

#[pyfunction]
fn normalize(text: &str) -> String {
    text::normalize(text)
}

#[pyfunction]
fn detect_config(py: Python<'_>, text: &str) -> PyResult<Vec<crate::detectors::Span>> {
    let rows = match py.detach(|| config::detect(text)) {
        Ok(rows) => rows,
        Err(line) => {
            let error = py
                .import("cleaner.core.detect.base")?
                .getattr("DetectorError")?;
            return Err(PyErr::from_value(error.call1((format!(
                "Строка {line} не подходит для строгой очистки .env"
            ),))?));
        }
    };
    crate::detectors::Span::from_rows(
        py,
        "secrets",
        rows.into_iter()
            .map(|(a, b, searchable)| (a, b, "SECRET", false, searchable)),
    )
}

#[pyfunction]
fn replace(py: Python<'_>, text: &str, spans: Vec<text::Replacement>) -> PyResult<String> {
    py.detach(|| text::replace(text, &spans))
        .ok_or_else(invalid)
}

#[pyfunction]
fn new_key(py: Python<'_>) -> PyResult<Bound<'_, PyBytes>> {
    Ok(PyBytes::new(
        py,
        &crypto::random::<32>().map_err(|_| invalid())?,
    ))
}

macro_rules! wrap_aead {
    ($name:ident, $key:ident, $input:ident, $decrypt:expr) => {
        #[pyfunction]
        fn $name<'py>(
            py: Python<'py>,
            $key: &[u8],
            $input: &[u8],
            aad: &str,
        ) -> PyResult<Bound<'py, PyBytes>> {
            let result = match py.detach(|| crypto::$name($key, $input, aad.as_bytes())) {
                Ok(bytes) => bytes,
                Err(_) if $decrypt => return Err(crate::storage::decrypt_error(py)?),
                Err(_) => return Err(invalid()),
            };
            Ok(PyBytes::new(py, &zeroize::Zeroizing::new(result)))
        }
    };
}
wrap_aead!(seal, key, data, false);
wrap_aead!(unseal, key, blob, true);
wrap_aead!(seal_token, secret, data, false);
wrap_aead!(unseal_token, secret, blob, true);

#[pyfunction]
fn seal_receipt(py: Python<'_>, secret: &[u8], data: &[u8], context: &str) -> PyResult<String> {
    py.detach(|| crypto::seal_receipt(secret, data, context))
        .map_err(|_| invalid())
}

#[pyfunction]
fn open_receipt<'py>(
    py: Python<'py>,
    secret: &[u8],
    receipt: &str,
    context: &str,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    let (data, stamp) = py
        .detach(|| crypto::open_receipt(secret, receipt, context))
        .map_err(|_| invalid())?;
    Ok((PyBytes::new(py, &data), stamp))
}

#[pyfunction]
fn export_key<'py>(py: Python<'py>, key: &[u8], passphrase: &str) -> PyResult<Bound<'py, PyBytes>> {
    let blob = py
        .detach(|| crypto::export_key(key, passphrase.as_bytes()))
        .map_err(|_| invalid())?;
    Ok(PyBytes::new(py, &blob))
}

#[pyfunction]
fn import_key<'py>(
    py: Python<'py>,
    blob: &[u8],
    passphrase: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let key = match py.detach(|| crypto::import_key(blob, passphrase.as_bytes())) {
        Ok(key) => key,
        Err(_) if !crypto::key_file(blob) => {
            return Err(PyErr::from_value(
                py.import("cleaner.storage.crypto")?
                    .call_method1("CryptoError", ("это не файл ключа Cleaner",))?,
            ));
        }
        Err(_) => return Err(crate::storage::decrypt_error(py)?),
    };
    Ok(PyBytes::new(py, &zeroize::Zeroizing::new(key)))
}

#[pymodule]
fn _cleaner_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    crate::chat::register(m)?;
    crate::admission::register(m)?;
    crate::administration::register(m)?;
    crate::annotations::register(m)?;
    crate::api::register(m)?;
    crate::codec::register(m)?;
    crate::detectors::register(m)?;
    crate::documents::register(m)?;
    crate::document_io::register(m)?;
    crate::fingerprint::register(m)?;
    m.add_class::<crate::office::OfficeScan>()?;
    crate::entities::register(m)?;
    crate::exchange::register(m)?;
    crate::gateway::register(m)?;
    crate::review::register(m)?;
    crate::impact::register(m)?;
    crate::impact_preview::register(m)?;
    crate::model_passes::register(m)?;
    crate::models::register(m)?;
    crate::pipeline::register(m)?;
    crate::quality::register(m)?;
    crate::restore_lookup::register(m)?;
    crate::service::register(m)?;
    crate::storage::register(m)?;
    crate::stream_restore::register(m)?;
    crate::visible::register(m)?;
    crate::web::register(m)?;
    m.add("SOURCE_ID", option_env!("CLEANER_SOURCE_ID").unwrap_or(""))?;
    m.add_class::<Forms>()?;
    m.add_function(wrap_pyfunction!(find_forms, m)?)?;
    m.add("DIGIT_TYPES", matching::DIGIT_TYPES)?;
    m.add_function(wrap_pyfunction!(classify_contacts, m)?)?;
    m.add_function(wrap_pyfunction!(ledger_key, m)?)?;
    m.add_function(wrap_pyfunction!(decode_text, m)?)?;
    m.add_function(wrap_pyfunction!(merge_spans, m)?)?;
    m.add_function(wrap_pyfunction!(pasted_types, m)?)?;
    m.add_function(wrap_pyfunction!(hash_model_file, m)?)?;
    m.add_class::<settings::Settings>()?;
    m.add_function(wrap_pyfunction!(load_config, m)?)?;
    m.add_function(wrap_pyfunction!(check_transport, m)?)?;
    m.add_function(wrap_pyfunction!(valid, m)?)?;
    m.add_function(wrap_pyfunction!(canonical, m)?)?;
    m.add_class::<Leak>()?;
    m.add_class::<Leaks>()?;
    m.add_class::<Surrogates>()?;
    m.add("TYPES", restore::TYPES)?;
    m.add_function(wrap_pyfunction!(map_private, m)?)?;
    m.add_function(wrap_pyfunction!(normalize, m)?)?;
    m.add_function(wrap_pyfunction!(detect_config, m)?)?;
    m.add_function(wrap_pyfunction!(replace, m)?)?;
    m.add_function(wrap_pyfunction!(new_key, m)?)?;
    m.add("TOKEN_MAGIC", PyBytes::new(m.py(), crypto::TOKEN))?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(unseal, m)?)?;
    m.add_function(wrap_pyfunction!(seal_token, m)?)?;
    m.add_function(wrap_pyfunction!(unseal_token, m)?)?;
    m.add_function(wrap_pyfunction!(seal_receipt, m)?)?;
    m.add_function(wrap_pyfunction!(open_receipt, m)?)?;
    m.add_function(wrap_pyfunction!(export_key, m)?)?;
    m.add_function(wrap_pyfunction!(import_key, m)?)?;
    Ok(())
}

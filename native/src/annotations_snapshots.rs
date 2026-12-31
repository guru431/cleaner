//! Public evaluation snapshots. Metadata is an allow-list: unrecognised
//! dataset names, revision text and filesystem paths never enter the passport.
use crate::service::fields;
use pyo3::{
    prelude::*,
    types::{PyBool, PyBytes, PyDict, PyInt, PyList},
};
use sha2::{Digest, Sha256};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

const MISSING: &str = "нет манифеста: источник, ревизия и версия конвертера неизвестны";
const MISMATCH: &str = "файл не совпадает с манифестом (sha256): снимок изменён после загрузки";
const DIFFERENT: &str =
    "версия конвертера снимка отличается: скачайте наборы заново (scripts/fetch_open_sets.py)";

#[pyfunction]
fn snapshot_hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[pyfunction]
fn snapshot_data<'py>(records: &Obj<'py>) -> PyResult<(Bound<'py, PyBytes>, String, usize)> {
    let py = records.py();
    let mut count = 0;
    let mut bytes = vec![];
    let encode = py.import("json")?.getattr("dumps")?;
    let options = fields!(py, "ensure_ascii" => false);
    for record in records.try_iter()? {
        let record = record?;
        if record.get_item("spans")?.is_truthy()? {
            let line = encode.call((record,), Some(&options))?;
            bytes.extend_from_slice(line.extract::<&str>()?.as_bytes());
            bytes.push(b'\n');
            count += 1;
        }
    }
    let digest = py.detach(|| snapshot_hash(&bytes));
    Ok((PyBytes::new(py, &bytes), digest, count))
}

#[pyfunction]
fn snapshot_check<'py>(
    stem: &str,
    raw: &Obj<'py>,
    sha: Option<&str>,
    current: u32,
) -> PyResult<(String, Option<Dict<'py>>, Vec<String>)> {
    let Ok(data) = raw.cast::<PyDict>() else {
        return Ok((stem.to_owned(), None, vec![MISSING.to_owned()]));
    };
    let mut problems = vec![];
    if data.call_method1("get", ("sha256",))?.ne(sha)? {
        problems.push(MISMATCH.into());
    }
    let version = data.call_method1("get", ("converter",))?;
    let valid = version.is_exact_instance_of::<PyInt>();
    if !valid || version.ne(current)? {
        let shown = if valid {
            version.to_string()
        } else {
            "неизвестно".to_owned()
        };
        problems.push(format!("снимок собран конвертером версии {shown}, нынешняя — {current}: скачайте наборы заново (scripts/fetch_open_sets.py)"));
    }
    let name = data.call_method1("get", ("name",))?;
    let name = if name.is_truthy()? {
        name.to_string()
    } else {
        stem.to_owned()
    };
    Ok((name, Some(data.clone()), problems))
}

fn hexadecimal(value: &Obj<'_>, min: usize) -> bool {
    value.extract::<&str>().is_ok_and(|s| {
        (min..=64).contains(&s.len()) && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[pyfunction]
fn snapshot_metadata<'py>(
    raw: &Dict<'py>,
    public: &Dict<'py>,
    current: u32,
) -> PyResult<Dict<'py>> {
    let meta = PyDict::new(raw.py());
    let state = raw.call_method1("get", ("manifest_status",))?;
    let status = state.extract::<&str>().unwrap_or_default();
    if matches!(status, "match" | "mismatch" | "missing") {
        meta.set_item("manifest_status", status)?;
    }
    if let Some(value) = raw.get_item("sha256")?
        && hexadecimal(&value, 64)
    {
        meta.set_item("sha256", value)?;
    }
    for key in ["converter", "examples"] {
        if let Some(value) = raw.get_item(key)?
            && value.is_exact_instance_of::<PyInt>()
            && value.extract::<i32>().is_ok_and(|v| v >= 0)
        {
            meta.set_item(key, value)?;
        }
    }
    let name = raw.call_method1("get", ("name",))?;
    if let Ok(name) = name.extract::<&str>()
        && let Some(source) = public.get_item(name)?
        && raw.call_method1("get", ("source",))?.eq(&source)?
    {
        meta.set_item("name", name)?;
        meta.set_item("source", source)?;
        if let Some(revision) = raw.get_item("revision")?
            && hexadecimal(&revision, 7)
        {
            meta.set_item("revision", revision)?;
        }
        if let Some(pinned) = raw.get_item("pinned")?
            && pinned.is_instance_of::<PyBool>()
        {
            meta.set_item("pinned", pinned)?;
        }
    }
    let warnings = PyList::empty(raw.py());
    if status == "missing" {
        warnings.append(MISSING)?;
    } else if matches!(status, "match" | "mismatch") {
        if status == "mismatch" {
            warnings.append(MISMATCH)?;
        }
        if meta.call_method1("get", ("converter",))?.ne(current)? {
            warnings.append(DIFFERENT)?;
        }
    } else {
        return Ok(meta);
    }
    meta.set_item("warnings", warnings)?;
    Ok(meta)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(snapshot_hash, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_data, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_check, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_metadata, m)?)?;
    Ok(())
}

//! Public evaluation snapshots. Metadata is an allow-list: unrecognised
//! dataset names, revision text and filesystem paths never enter the passport.
use crate::service::fields;
use pyo3::{
    prelude::*,
    types::{PyBool, PyBytes, PyDict, PyInt, PyList},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

pub(crate) const CONVERTER: u32 = 4;
const SOURCES: &[(&str, &str)] = &[
    ("pii_benchmark", "redmadrobot-rnd/pii_benchmark"),
    ("hivetrace", "hivetrace/pii-bench"),
    ("jayguard", "just-ai/jayguard-ner-benchmark"),
];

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
pub(crate) fn snapshot_metadata<'py>(raw: &Dict<'py>) -> PyResult<Dict<'py>> {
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
        && let Some(&(_, source)) = SOURCES.iter().find(|(id, _)| *id == name)
        && raw.call_method1("get", ("source",))?.eq(source)?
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
        if meta.call_method1("get", ("converter",))?.ne(CONVERTER)? {
            warnings.append(DIFFERENT)?;
        }
    } else {
        return Ok(meta);
    }
    meta.set_item("warnings", warnings)?;
    Ok(meta)
}

fn atomic_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let nonce = crate::crypto::random::<16>()
        .map_err(|_| io::Error::other("cannot allocate snapshot name"))?;
    let temp = path.with_file_name(format!(".cleaner-{:032x}.tmp", u128::from_le_bytes(nonce)));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let written = file.write_all(bytes).and_then(|_| file.flush());
    drop(file);
    if let Err(err) = written.and_then(|_| fs::rename(&temp, path)) {
        let _ = fs::remove_file(temp);
        return Err(err);
    }
    Ok(())
}

#[pyfunction]
fn write_snapshot(
    out: PathBuf,
    name: &str,
    records: &Obj<'_>,
    source: &str,
    revision: &str,
    pinned: bool,
) -> PyResult<PathBuf> {
    let py = records.py();
    let (data, digest, kept) = snapshot_data(records)?;
    let path = out.join(format!("{name}.jsonl"));
    let manifest = fields!(py, "name" => name, "source" => source, "revision" => revision,
        "pinned" => pinned, "sha256" => &digest, "converter" => CONVERTER, "examples" => kept);
    let encoded = py.import("json")?.call_method(
        "dumps",
        (manifest,),
        Some(&fields!(py, "ensure_ascii" => false, "indent" => 1)),
    )?;
    let text: &str = encoded.extract()?;
    let raw = data.as_bytes();
    py.detach(|| -> io::Result<()> {
        let meta = path.with_extension("manifest.json");
        if path.try_exists()? {
            let previous = snapshot_hash(&fs::read(&path)?);
            if previous != digest {
                let old = out.join(format!("{name}-{}.jsonl", &previous[..12]));
                fs::rename(&path, &old)?;
                if meta.try_exists()? {
                    fs::rename(&meta, old.with_extension("manifest.json"))?;
                }
            }
        }
        atomic_file(&path, raw)?;
        atomic_file(&meta, text.as_bytes())
    })?;
    Ok(path)
}

type Snapshot<'py> = (String, Option<Dict<'py>>, Vec<String>);
#[pyfunction]
#[pyo3(signature=(path, *, sha256=None))]
fn inspect_snapshot<'py>(
    py: Python<'py>,
    path: PathBuf,
    sha256: Option<String>,
) -> PyResult<Snapshot<'py>> {
    let raw = py.detach(|| fs::read_to_string(path.with_extension("manifest.json")));
    let manifest = match raw {
        Ok(text) => match py.import("json")?.call_method1("loads", (text,)) {
            Ok(value) => value,
            Err(error) if error.is_instance_of::<pyo3::exceptions::PyValueError>(py) => {
                py.None().into_bound(py)
            }
            Err(error) => return Err(error),
        },
        Err(_) => py.None().into_bound(py),
    };
    let digest = if sha256.is_none() && manifest.is_instance_of::<PyDict>() {
        Some(py.detach(|| fs::read(&path).map(|data| snapshot_hash(&data)))?)
    } else {
        sha256
    };
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    snapshot_check(&stem, &manifest, digest.as_deref(), CONVERTER)
}

#[pyfunction]
pub(crate) fn read_snapshot<'py>(
    py: Python<'py>,
    path: PathBuf,
) -> PyResult<(String, Bound<'py, PyBytes>, Dict<'py>)> {
    // Hash and parse the same bytes even if the snapshot is concurrently replaced.
    let data = py.detach(|| fs::read(&path))?;
    let digest = py.detach(|| snapshot_hash(&data));
    let (_, manifest, warnings) = inspect_snapshot(py, path, Some(digest.clone()))?;
    let status = match &manifest {
        None => "missing",
        Some(meta) if meta.call_method1("get", ("sha256",))?.eq(&digest)? => "match",
        _ => "mismatch",
    };
    let raw = manifest.unwrap_or_else(|| PyDict::new(py));
    raw.set_item("sha256", digest)?;
    raw.set_item("manifest_status", status)?;
    let source = snapshot_metadata(&raw)?;
    source.set_item("warnings", warnings)?;
    let name = source.call_method1("get", ("name", ""))?.extract()?;
    Ok((name, PyBytes::new(py, &data), source))
}

#[pyfunction]
fn manifest_path(path: PathBuf) -> PathBuf {
    path.with_extension("manifest.json")
}

#[pyfunction]
fn file_sha256(py: Python<'_>, path: PathBuf) -> PyResult<String> {
    Ok(py.detach(|| fs::read(&path).map(|data| snapshot_hash(&data)))?)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DATASET_CONVERTER", CONVERTER)?;
    m.add(
        "PUBLIC_SOURCES",
        SOURCES
            .iter()
            .copied()
            .collect::<indexmap::IndexMap<_, _>>(),
    )?;
    m.add_function(wrap_pyfunction!(file_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(manifest_path, m)?)?;
    m.add_function(wrap_pyfunction!(write_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(read_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_hash, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_data, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_check, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot_metadata, m)?)?;
    Ok(())
}

//! Offline verification and staging of pinned Cleaner model distributions.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::Path,
};

const MANIFEST: &str = ".cleaner-manifest.json";
const LINK: &str = "Ссылки в каталоге модели запрещены";
const IO: &str = "не удалось прочитать файл модели";
const DAMAGED: &str = "нет манифеста или он повреждён";

#[cfg(feature = "python")]
#[path = "models_install.rs"]
mod install;
#[cfg(feature = "python")]
pub(crate) use install::{install_spec, model_status, verify_spec};

#[derive(Deserialize)]
pub struct Spec {
    pub directory: String,
    source: String,
    revision: String,
    required: Vec<String>,
    hashes: Vec<String>,
}

#[derive(Deserialize)]
struct Manifest {
    source: String,
    revision: String,
    files: BTreeMap<String, String>,
}

pub fn specs() -> Vec<Spec> {
    serde_json::from_str(include_str!("../../cleaner/data/model-specs.json")).expect("model specs")
}

fn metadata(path: &Path) -> Result<fs::Metadata, &'static str> {
    let stat = fs::symlink_metadata(path).map_err(|_| IO)?;
    if stat.is_symlink() {
        return Err(LINK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Reject NTFS junctions and other reparse points as well.
        if stat.file_attributes() & 0x400 != 0 {
            return Err(LINK);
        }
    }
    Ok(stat)
}

pub fn hash_file(path: &Path) -> Result<String, &'static str> {
    if !metadata(path)?.is_file() {
        return Err(IO);
    }
    let mut file = File::open(path).map_err(|_| IO)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let size = file.read(&mut buffer).map_err(|_| IO)?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn files(root: &Path) -> Result<BTreeMap<String, String>, &'static str> {
    if !metadata(root)?.is_dir() {
        return Err(IO);
    }
    let mut result = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(dir) = todo.pop() {
        let entries = fs::read_dir(dir).map_err(|_| IO)?;
        for entry in entries {
            let path = entry.map_err(|_| IO)?.path();
            let stat = metadata(&path)?;
            if stat.is_dir() {
                todo.push(path);
            } else if !stat.is_file() {
                return Err(IO);
            } else if path.file_name().is_some_and(|name| name != MANIFEST) {
                let name = path
                    .strip_prefix(root)
                    .map_err(|_| IO)?
                    .to_str()
                    .ok_or(IO)?;
                result.insert(
                    name.replace(std::path::MAIN_SEPARATOR, "/"),
                    hash_file(&path)?,
                );
            }
        }
    }
    Ok(result)
}

const DOWNLOAD: &str = "удалите каталог и выполните models download";
const NOT_PINNED: &str = "контрольные суммы не совпадают с закреплёнными";

fn ascii_json(encoded: &str) -> String {
    use std::fmt::Write as _;
    // Preserve the sorted, compact, ASCII-escaped JSON used by installed
    // manifests, including UTF-16 surrogate pairs in file names.
    let mut canonical = String::with_capacity(encoded.len());
    for unit in encoded.encode_utf16() {
        if unit < 127 {
            canonical.push(unit as u8 as char);
        } else {
            write!(canonical, "\\u{unit:04x}").expect("write to string");
        }
    }
    canonical
}

fn approved(expected: &BTreeMap<String, String>, hashes: &[String]) -> Result<(), &'static str> {
    let encoded = serde_json::to_string(expected).map_err(|_| DAMAGED)?;
    let digest = format!("{:x}", Sha256::digest(ascii_json(&encoded).as_bytes()));
    hashes.contains(&digest).then_some(()).ok_or(NOT_PINNED)
}

fn report(models: &Path, spec: &Spec) -> Result<Vec<String>, &'static str> {
    let root = models.join(&spec.directory);
    match metadata(&root) {
        Err(LINK) => return Err(LINK),
        Ok(stat) if stat.is_dir() => (),
        _ => return Err("нет каталога: выполните models download"),
    }
    let path = root.join(MANIFEST);
    let meta = metadata(&path).map_err(|err| if err == LINK { LINK } else { DAMAGED })?;
    if !meta.is_file() || meta.len() > 1 << 20 {
        return Err(DAMAGED);
    }
    let manifest: Manifest =
        serde_json::from_reader(File::open(&path).map_err(|_| DAMAGED)?).map_err(|_| DAMAGED)?;
    let expected = manifest.files;
    if expected.values().any(|digest| {
        digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }) {
        return Err(DAMAGED);
    }
    let mut errors = Vec::new();
    if expected.is_empty() {
        errors.push(format!("в манифесте нет файлов: {DOWNLOAD}"));
    }
    if manifest.source != spec.source {
        errors.push(format!(
            "источник {} вместо {}: {DOWNLOAD}",
            manifest.source, spec.source
        ));
    }
    if manifest.revision != spec.revision {
        errors.push(format!(
            "ревизия {} вместо закреплённой {}: {DOWNLOAD}",
            manifest.revision, spec.revision
        ));
    }
    for name in &spec.required {
        if !expected.contains_key(name) {
            errors.push(format!("в манифесте нет обязательного файла {name}"));
        }
    }
    if !spec.hashes.is_empty() {
        approved(&expected, &spec.hashes)?;
    }
    // Never open a path taken from a manifest.
    let actual = files(&root)?;
    for (key, value) in &expected {
        if actual.get(key).is_some_and(|v| v != value) {
            errors.push(format!("изменён файл {key}"));
        }
    }
    for key in expected.keys().filter(|k| !actual.contains_key(*k)) {
        errors.push(format!("нет файла {key}"));
    }
    for key in actual.keys().filter(|k| !expected.contains_key(*k)) {
        errors.push(format!("лишний файл {key}"));
    }
    Ok(errors)
}

pub fn verify(models: &Path, spec: &Spec) -> Result<(), String> {
    if spec.hashes.is_empty() {
        return Err(NOT_PINNED.into());
    }
    let errors = report(models, spec)?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

#[cfg(feature = "python")]
fn inventory(
    root: &Path,
    directory: &str,
    required: &[String],
    hashes: &[String],
) -> pyo3::PyResult<BTreeMap<String, String>> {
    use pyo3::exceptions::PyValueError;
    let inventory = files(root).map_err(PyValueError::new_err)?;
    if !hashes.is_empty() {
        approved(&inventory, hashes)
            .map_err(|err| PyValueError::new_err(format!("{directory}: {err}")))?;
    }
    if inventory.is_empty() || required.iter().any(|f| !inventory.contains_key(f)) {
        return Err(PyValueError::new_err(format!(
            "{directory}: загрузчик не подготовил все обязательные файлы"
        )));
    }
    Ok(inventory)
}

#[cfg(feature = "python")]
fn issues(models: &Path, spec: &Spec) -> Vec<String> {
    match report(models, spec) {
        Ok(issues) => issues,
        Err(NOT_PINNED) => vec![format!("{}: {NOT_PINNED}", spec.directory)],
        Err(error) => vec![error.to_string()],
    }
}

#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::prelude::*;
    use std::path::PathBuf;

    #[pyfunction]
    fn model_installation(
        py: Python<'_>,
        root: PathBuf,
        directory: String,
        required: Vec<String>,
        hashes: Vec<String>,
    ) -> PyResult<BTreeMap<String, String>> {
        py.detach(|| inventory(&root, &directory, &required, &hashes))
    }

    #[pyfunction]
    fn model_issues(
        py: Python<'_>,
        models: PathBuf,
        directory: String,
        source: String,
        revision: String,
        required: Vec<String>,
        hashes: Vec<String>,
    ) -> Vec<String> {
        let spec = Spec {
            directory,
            source,
            revision,
            required,
            hashes,
        };
        py.detach(|| issues(&models, &spec))
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        install::register(m)?;
        m.add_function(wrap_pyfunction!(model_installation, m)?)?;
        m.add_function(wrap_pyfunction!(model_issues, m)?)
    }
}

#[cfg(feature = "python")]
pub use python::register;

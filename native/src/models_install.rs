//! Installation inside a private staging directory on the destination volume.
//! Downloads and GLiNER conversion use the existing Python adapters. Only a
//! complete, verified directory is published; competing installers re-verify
//! the winner instead of merging partially downloaded files.
use super::*;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use serde::Serialize;
use std::io::{ErrorKind, Write};
use std::path::{Component, PathBuf};

type Obj<'py> = Bound<'py, PyAny>;

#[pyfunction]
fn model_reset_download(env: &Obj<'_>, previous: &Bound<'_, PyDict>) -> PyResult<()> {
    for (name, value) in previous.iter() {
        if value.is_none() {
            env.call_method1("pop", (name, env.py().None()))?;
        } else {
            env.set_item(name, value)?;
        }
    }
    Ok(())
}

// Use the Python environment mapping: the model libraries read it when first
// imported. Save only the variables this command changes, including absence.
#[pyfunction]
fn model_download_env<'py>(env: &Obj<'py>, cache: &Obj<'py>) -> PyResult<Bound<'py, PyDict>> {
    let py = env.py();
    let hub = cache.call_method1("joinpath", ("hub",))?.str()?;
    let xet = cache.call_method1("joinpath", ("xet",))?.str()?;
    let updates = [
        ("HF_HOME", Some(cache.str()?)),
        ("HF_HUB_CACHE", Some(hub.clone())),
        ("HUGGINGFACE_HUB_CACHE", Some(hub)),
        ("HF_XET_CACHE", Some(xet)),
        (
            "HF_HUB_DISABLE_TELEMETRY",
            Some(pyo3::types::PyString::new(py, "1")),
        ),
        ("HF_HUB_OFFLINE", None),
        ("TRANSFORMERS_OFFLINE", None),
    ];
    let previous = PyDict::new(py);
    for (name, value) in updates {
        let update = || {
            previous.set_item(name, env.call_method1("get", (name,))?)?;
            if let Some(value) = value {
                env.set_item(name, value)
            } else {
                env.call_method1("pop", (name, py.None())).map(|_| ())
            }
        };
        if let Err(error) = update() {
            model_reset_download(env, &previous)?;
            return Err(error);
        }
    }
    Ok(previous)
}

#[pyclass(frozen, module = "_cleaner_core")]
struct ModelRevision(String);

#[pymethods]
impl ModelRevision {
    fn __call__(&self) -> &str {
        &self.0
    }
}

#[pyfunction]
fn model_catalog<'py>(
    factory: &Obj<'py>,
    fetch: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyTuple>> {
    let py = factory.py();
    let output = PyList::empty(py);
    for spec in specs() {
        // Docling resolves the installed package version at verification
        // time. The two NER revisions are pinned by model-specs.json.
        let revision = if spec.directory == "docling" {
            py.import("functools")?.call_method1(
                "partial",
                (
                    py.import("importlib.metadata")?.getattr("version")?,
                    "docling-slim",
                ),
            )?
        } else {
            Bound::new(py, ModelRevision(spec.revision))?.into_any()
        };
        let download = fetch.as_any().get_item(&spec.directory)?;
        output.append(factory.call1((
            spec.directory,
            spec.source,
            revision,
            download,
            PyTuple::new(py, spec.required)?,
            PyTuple::new(py, spec.hashes)?,
        ))?)?;
    }
    Ok(output.to_tuple())
}

fn model_downloads(
    directory: &str,
    target: &Path,
    add: impl Fn(&str, &str, &Path, &[&str]) -> PyResult<()>,
) -> PyResult<()> {
    let spec = specs()
        .into_iter()
        .find(|spec| spec.directory == directory)
        .ok_or_else(|| PyValueError::new_err("неизвестная модель"))?;
    match directory {
        "rubert-base-pii-ner" => add(
            &spec.source,
            &spec.revision,
            target,
            &[
                "config.json",
                "model.safetensors",
                "tokenizer.json",
                "tokenizer_config.json",
                "LICENSE",
                "README.md",
            ],
        )?,
        "gliner-pii-base-v1.0" => add(
            &spec.source,
            &spec.revision,
            target,
            &[
                "gliner_config.json",
                "pytorch_model.bin",
                "onnx/model_quint8.onnx",
                "tokenizer*.json",
                "spm.model",
                "special_tokens_map.json",
                "added_tokens.json",
            ],
        )?,
        "docling" => {
            add(
                "docling-project/docling-layout-heron",
                "8f39ad3c0b4c58e9c2d2c84a38465abf757272d8",
                &target.join("docling-project--docling-layout-heron"),
                &[
                    "config.json",
                    "preprocessor_config.json",
                    "model.safetensors",
                ],
            )?;
            add(
                "docling-project/docling-models",
                "fc0f2d45e2218ea24bce5045f58a389aed16dc23",
                &target.join("docling-project--docling-models"),
                &[
                    "config.json",
                    "model_artifacts/tableformer/*/*.json",
                    "model_artifacts/tableformer/*/*.safetensors",
                ],
            )?;
        }
        _ => return Err(PyValueError::new_err("неизвестная модель")),
    }
    Ok(())
}

fn checked(path: &Path, directory: bool) -> PyResult<()> {
    let stat = metadata(path).map_err(PyValueError::new_err)?;
    if (directory && stat.is_dir()) || (!directory && stat.is_file()) {
        return Ok(());
    }
    Err(PyValueError::new_err(IO))
}

#[pyfunction]
fn model_fetch(
    py: Python<'_>,
    directory: &str,
    target: PathBuf,
    snapshot: &Obj<'_>,
    convert: &Obj<'_>,
) -> PyResult<()> {
    let path = py.import("pathlib")?.getattr("Path")?;
    let download = |source: &str, revision: &str, dest: &Path, patterns: &[&str]| -> PyResult<()> {
        let options = PyDict::new(py);
        options.set_item("revision", revision)?;
        options.set_item("local_dir", path.call1((dest,))?)?;
        options.set_item("allow_patterns", PyList::new(py, patterns)?)?;
        snapshot.call((source,), Some(&options))?;
        Ok(())
    };
    if directory != "gliner-pii-base-v1.0" {
        return model_downloads(directory, &target, download);
    }
    let options = PyDict::new(py);
    options.set_item("dir", target.parent())?;
    options.set_item("prefix", ".gliner-source-")?;
    let temp = py
        .import("tempfile")?
        .call_method("TemporaryDirectory", (), Some(&options))?;
    let stage = || {
        let source: PathBuf = temp.getattr("name")?.extract()?;
        model_downloads(directory, &source, download)?;
        gliner(py, &source, &target, || {
            convert.call1((&source, &target)).map(|_| ())
        })
    };
    let result = stage();
    temp.call_method0("cleanup")?;
    result
}

#[pyfunction]
fn model_gliner(
    py: Python<'_>,
    source: PathBuf,
    target: PathBuf,
    convert: &Obj<'_>,
) -> PyResult<()> {
    gliner(py, &source, &target, || convert.call0().map(|_| ()))
}

fn gliner(
    py: Python<'_>,
    source: &Path,
    target: &Path,
    convert: impl FnOnce() -> PyResult<()>,
) -> PyResult<()> {
    // Check the binary weights *before* loading them in PyTorch. The converted
    // safetensors, ONNX model and tokenizer have a separate pinned tree hash.
    py.detach(|| -> PyResult<()> {
        checked(source, true)?;
        checked(&source.join("gliner_config.json"), false)?;
        let config: serde_json::Value =
            serde_json::from_reader(File::open(source.join("gliner_config.json"))?)
                .map_err(|_| PyValueError::new_err("GLiNER: неверная конфигурация основы"))?;
        if config["encoder_config"]
            .as_object()
            .is_none_or(|v| v.is_empty())
            || !source.join("tokenizer.json").is_file()
        {
            return Err(PyValueError::new_err(
                "GLiNER: нет конфигурации основы или токенизатора",
            ));
        }
        checked(&source.join("tokenizer.json"), false)?;
        let hash = hash_file(&source.join("pytorch_model.bin")).map_err(PyValueError::new_err)?;
        if hash != "da21d12e61e3da22cb93d2663b8593e752c440479a68a647b061447bcd8f9e42" {
            return Err(PyValueError::new_err(
                "GLiNER: неверная контрольная сумма весов",
            ));
        }
        checked(&source.join("onnx"), true)?;
        checked(&source.join("onnx/model_quint8.onnx"), false)?;
        checked(target, true)
    })?;
    convert()?;
    py.detach(|| {
        checked(target, true)?;
        let dir = target.join("onnx");
        if !dir.try_exists()? {
            fs::create_dir(&dir)?;
        }
        checked(&dir, true)?;
        let mut out = File::create_new(dir.join("model_quint8.onnx"))?;
        std::io::copy(
            &mut File::open(source.join("onnx/model_quint8.onnx"))?,
            &mut out,
        )?;
        Ok(())
    })
}

fn directory(name: &str) -> PyResult<()> {
    // ModelSpec is also used by callers with synthetic distributions. Prevent
    // a name from escaping either the staging area or the publication root.
    if !name.contains(['/', '\\', ':'])
        && matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        )
    {
        return Ok(());
    }
    Err(PyValueError::new_err("недопустимый каталог модели"))
}

fn present(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

// Move loader-only cache trees outside the published model. TemporaryDirectory
// removes them with the rest of the private staging area even after an error.
fn set_aside_caches(work: &Path, root: &Path) -> PyResult<()> {
    checked(root, true)?;
    let mut pending = vec![root.to_owned()];
    let mut count = 0;
    while let Some(dir) = pending.pop() {
        let entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        for entry in entries {
            let path = entry.path();
            let stat = metadata(&path).map_err(PyValueError::new_err)?;
            if !stat.is_dir() {
                continue;
            }
            if entry.file_name() == ".cache" {
                count += 1;
                fs::rename(path, work.join(format!(".discard-{count}")))?;
            } else {
                pending.push(path);
            }
        }
    }
    Ok(())
}

fn existing(models: &Path, spec: &Spec) -> PyResult<()> {
    let issues = issues(models, spec);
    if !issues.is_empty() {
        return Err(PyValueError::new_err(format!(
            "{0}: {1}. Удалите каталог и выполните models download --only {0}",
            spec.directory,
            issues.join("; ")
        )));
    }
    Ok(())
}

fn publish(work: &Path, incoming: &Path, models: &Path, spec: &Spec) -> PyResult<()> {
    set_aside_caches(work, incoming)?;
    let files = inventory(incoming, &spec.directory, &spec.required, &spec.hashes)?;
    let value =
        serde_json::json!({"source": spec.source, "revision": spec.revision, "files": files});
    let mut encoded = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    value
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut encoded,
            formatter,
        ))
        .map_err(|_| PyValueError::new_err(DAMAGED))?;
    let manifest =
        ascii_json(std::str::from_utf8(&encoded).map_err(|_| PyValueError::new_err(DAMAGED))?);
    if manifest.len() > 1 << 20 {
        return Err(PyValueError::new_err(DAMAGED));
    }
    File::create_new(incoming.join(MANIFEST))?.write_all(manifest.as_bytes())?;
    let target = models.join(&spec.directory);
    if present(&target)? {
        return existing(models, spec);
    }
    match fs::rename(incoming, &target) {
        Ok(()) => Ok(()),
        Err(_) if present(&target)? => existing(models, spec),
        Err(err) => Err(err.into()),
    }
}

fn model_spec(spec: &Obj<'_>) -> PyResult<Spec> {
    Ok(Spec {
        directory: spec.getattr("directory")?.extract()?,
        source: spec.getattr("source")?.extract()?,
        revision: spec.call_method0("revision")?.extract()?,
        required: spec.getattr("required")?.extract()?,
        hashes: spec.getattr("hashes")?.extract()?,
    })
}

#[pyfunction]
pub(crate) fn verify_spec(
    py: Python<'_>,
    models_dir: PathBuf,
    spec: &Obj<'_>,
) -> PyResult<Vec<String>> {
    let spec = model_spec(spec)?;
    Ok(py.detach(|| issues(&models_dir, &spec)))
}

#[pyfunction(name="model_install", signature=(models_dir, spec, fetch=None))]
pub(crate) fn install_spec(
    py: Python<'_>,
    models_dir: PathBuf,
    spec: &Obj<'_>,
    fetch: Option<&Obj<'_>>,
) -> PyResult<PathBuf> {
    let models = models_dir;
    let fetch = match fetch {
        Some(fetch) if fetch.is_truthy()? => fetch.clone(),
        _ => spec.getattr("fetch")?,
    };
    let spec = model_spec(spec)?;
    directory(&spec.directory)?;
    let target = models.join(&spec.directory);
    if py.detach(|| present(&target))? {
        py.detach(|| existing(&models, &spec))?;
        return Ok(target);
    }
    py.detach(|| fs::create_dir_all(&models))?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("prefix", format!(".{}.incoming-", spec.directory))?;
    kwargs.set_item("dir", &models)?;
    let temp = py
        .import("tempfile")?
        .call_method("TemporaryDirectory", (), Some(&kwargs))?;
    let stage = || -> PyResult<()> {
        let work: PathBuf = temp.getattr("name")?.extract()?;
        let incoming = work.join(&spec.directory);
        fs::create_dir(&incoming)?;
        fetch.call1((py.import("pathlib")?.call_method1("Path", (&incoming,))?,))?;
        py.detach(|| publish(&work, &incoming, &models, &spec))
    };
    let result = stage();
    temp.call_method0("cleanup")?;
    result?;
    Ok(target)
}

#[pyfunction]
pub(crate) fn model_status<'py>(
    py: Python<'py>,
    root: PathBuf,
    specs: &Obj<'py>,
    has_key: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let names = specs
        .try_iter()?
        .map(|s| s?.getattr("directory")?.extract::<String>())
        .collect::<PyResult<Vec<_>>>()?;
    let present = py.detach(|| {
        names
            .into_iter()
            .map(|name| {
                let ok = metadata(&root.join(&name)).is_ok_and(|stat| stat.is_dir());
                (name, ok)
            })
            .collect::<Vec<_>>()
    });
    let models = PyDict::new(py);
    for (name, available) in present {
        models.set_item(name, available)?;
    }
    let status = PyDict::new(py);
    status.set_item("key", has_key)?;
    status.set_item("models", models)?;
    Ok(status)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(model_download_env, m)?)?;
    m.add_function(wrap_pyfunction!(model_reset_download, m)?)?;
    m.add_function(wrap_pyfunction!(model_fetch, m)?)?;
    m.add_function(wrap_pyfunction!(model_status, m)?)?;
    m.add_function(wrap_pyfunction!(model_catalog, m)?)?;
    m.add_function(wrap_pyfunction!(model_gliner, m)?)?;
    m.add_function(wrap_pyfunction!(verify_spec, m)?)?;
    m.add_function(wrap_pyfunction!(install_spec, m)?)
}

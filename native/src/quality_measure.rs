//! Evaluate against an immutable configuration. A browser run stages all
//! partitions together. A CLI run merges its row under the SQLite writer lock.
use super::{Dict, Obj, eval_compare, eval_measurement, eval_record, eval_update_baseline};
use crate::{
    quality::examples::{eval_composition, eval_fingerprints, eval_settings},
    service::fields,
    storage,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::{collections::BTreeMap, path::PathBuf};

#[pyfunction]
fn eval_revisions(
    directory: Option<PathBuf>,
    names: Vec<String>,
    manifest: &str,
) -> BTreeMap<String, String> {
    let Some(directory) = directory else {
        return BTreeMap::new();
    };
    names
        .into_iter()
        .map(|name| {
            let version = std::fs::read(directory.join(&name).join(manifest))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|data| data.get("revision")?.as_str().map(str::to_owned))
                .unwrap_or_else(|| "нет".into());
            (name, version)
        })
        .collect()
}

fn load<'py>(repo: &Obj<'py>, key: &str) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let raw = repo.call_method1("setting", (key,))?;
    if raw.is_truthy()? {
        return py
            .import("json")?
            .call_method1("loads", (raw,))?
            .cast_into::<PyDict>()
            .map_err(Into::into);
    }
    Ok(PyDict::new(py))
}

pub(super) fn json<'py>(value: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = value.py();
    py.import("json")?.call_method(
        "dumps",
        (value,),
        Some(&fields!(py, "ensure_ascii" => false)),
    )
}

#[pyfunction]
fn eval_baselines<'py>(repo: &Obj<'py>, key: &str) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let data = load(repo, key)?;
    if !data.is_empty() && !data.call_method1("get", ("version",))?.eq(2)? {
        // Legacy entries lack denominators. Preserve the names so QA-6
        // reports missing comparisons instead of accepting them as passes.
        let legacy = PyDict::new(py);
        for (name, _) in data.iter() {
            legacy.set_item(name, PyDict::new(py))?;
        }
        return Ok(fields!(py, "gold" => legacy));
    }
    data.call_method1("get", ("datasets", PyDict::new(py)))?
        .cast_into::<PyDict>()
        .map_err(Into::into)
}

#[pyfunction]
fn eval_passport<'py>(repo: &Obj<'py>, key: &str) -> PyResult<Dict<'py>> {
    let stored = load(repo, key)?;
    let py = repo.py();
    let metadata = py
        .import("cleaner.eval.datasets")?
        .getattr("snapshot_metadata")?;
    for (_, entry) in stored.iter() {
        let source = entry.call_method1("get", ("source",))?;
        let source = if source.is_truthy()? {
            source
        } else {
            PyDict::new(py).into_any()
        };
        entry.set_item("source", metadata.call1((source,))?)?;
    }
    Ok(stored)
}

#[pyfunction]
pub(super) fn eval_save<'py>(
    repo: &Obj<'py>,
    dataset: &str,
    results: &Dict<'py>,
    fp: &str,
    examples: usize,
    replace: bool,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let runner = py.import("cleaner.eval.runner")?;
    let key = runner.getattr("BASELINE_KEY")?;
    storage::write(repo, || {
        let stored = eval_baselines(repo, key.extract()?)?;
        let previous = stored
            .call_method1("get", (dataset, PyDict::new(py)))?
            .cast_into::<PyDict>()?;
        let comparison = eval_compare(
            results,
            &previous,
            fp,
            examples,
            &runner.getattr("Comparison")?,
        )?;
        if let Some(layers) =
            eval_update_baseline(&previous, results, &comparison, fp, examples, replace)?
        {
            stored.set_item(dataset, layers)?;
            let data = fields!(py, "version" => 2, "datasets" => stored);
            repo.call_method1("set_setting", (key, json(&data)?))?;
        }
        Ok(comparison)
    })
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn eval_measure<'py>(
    repo: &Obj<'py>,
    dataset: &str,
    examples: &Obj<'py>,
    layers: &Obj<'py>,
    engines: &Obj<'py>,
    models_dir: &Obj<'py>,
    unit: &str,
    source: &Dict<'py>,
    snapshot: Option<&Dict<'py>>,
    pending: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let runner = py.import("cleaner.eval.runner")?;
    let snapshot = snapshot.filter(|s| !s.is_empty());
    let settings = match snapshot {
        Some(s) => s.as_any().get_item("settings")?,
        None => repo.call_method(
            "settings",
            (),
            Some(&fields!(py, "apply_suffixes" => false)),
        )?,
    };
    let key = repo.getattr("global_key")?;
    let (fp, ids) = eval_fingerprints(examples, key.extract()?, true)?;
    let mut needs_models = false;
    for name in layers.try_iter()? {
        needs_models |= !name?.eq("1-3")?;
    }
    let models = if needs_models {
        runner.call_method1("model_revisions", (models_dir,))?
    } else {
        PyDict::new(py).into_any()
    };
    let versions = fields!(py,
        "code" => runner.call_method0("code_fingerprint")?,
        "settings" => eval_settings(&settings, key.extract()?)?, "models" => models);
    let transitions = PyList::empty(py);
    let negatives = (dataset == "gold").then(|| PyDict::new(py));
    let options = fields!(py, "transitions" => &transitions, "versions" => &versions,
        "negative_controls" => &negatives, "identifiers" => ids);
    if let Some(s) = snapshot {
        options.set_item("prepared_layers", s.as_any().get_item("layers")?)?;
        options.set_item("predictions", s.get_item("predictions")?)?;
    }
    // The adapter binds the snapshot's suffixes for the duration of this
    // run. No repository transaction is held across model inference.
    let results = runner
        .call_method("run", (examples, settings, layers, engines), Some(&options))?
        .cast_into::<PyDict>()?;
    let (time, id): (String, String) = if let Some(s) = snapshot {
        (
            s.as_any().get_item("time")?.extract()?,
            s.as_any().get_item("id")?.extract()?,
        )
    } else {
        let now = repo.getattr("clock")?.call_method0("now")?;
        (
            now.call_method("isoformat", (), Some(&fields!(py, "timespec" => "seconds")))?
                .extract()?,
            String::new(),
        )
    };
    let meta = py
        .import("cleaner.eval.datasets")?
        .call_method1("snapshot_metadata", (source,))?;
    let entry = eval_measurement(
        examples,
        &results,
        &fp,
        &versions,
        &transitions,
        negatives.as_ref(),
        unit,
        meta.cast::<PyDict>()?,
        &time,
        &id,
        py.import("cleaner.eval.controls")?.as_any(),
    )?;
    if let Some(s) = snapshot
        && let Some(rows) = s.get_item("rows")?
    {
        let purpose = dataset.split_once(':').map_or("", |(_, p)| p);
        let current = eval_composition(&rows, key.extract()?, purpose)?;
        let previous = s
            .as_any()
            .get_item("passport")?
            .call_method1("get", (dataset, PyDict::new(py)))?
            .call_method1("get", ("composition",))?;
        let changes = if previous.is_none() {
            vec![]
        } else {
            crate::quality::composition(&previous.extract()?, &current.extract()?)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid composition"))?
        };
        entry.set_item("composition", current)?;
        entry.set_item("composition_changes", changes)?;
    }
    let comparison = runner.getattr("Comparison")?;
    let record = |baseline: &Dict<'py>, stored: &Dict<'py>| {
        eval_record(dataset, &results, &entry, baseline, stored, &comparison)
    };
    let compared = if let Some(s) = snapshot {
        let pending = pending
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("missing pending passport"))?;
        record(s.as_any().get_item("baseline")?.cast::<PyDict>()?, pending)?
    } else {
        storage::write(repo, || {
            let key = runner.getattr("PASSPORT_KEY")?;
            let stored = eval_passport(repo, key.extract()?)?;
            let baseline = eval_baselines(repo, runner.getattr("BASELINE_KEY")?.extract()?)?;
            let result = record(&baseline, &stored)?;
            repo.call_method1("set_setting", (key, json(&stored)?))?;
            Ok(result)
        })?
    };
    runner.call_method1(
        "Measurement",
        (
            results,
            compared,
            fp,
            examples.len()?,
            transitions,
            entry.as_any().get_item("controls")?,
        ),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_revisions, m)?)?;
    m.add_function(wrap_pyfunction!(eval_baselines, m)?)?;
    m.add_function(wrap_pyfunction!(eval_passport, m)?)?;
    m.add_function(wrap_pyfunction!(eval_save, m)?)?;
    m.add_function(wrap_pyfunction!(eval_measure, m)?)
}

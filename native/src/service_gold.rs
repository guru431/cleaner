//! Capture a reviewed input and its annotation in one repository transaction.
//! Only the number of spans goes into the audit log.
use super::{Dict, Obj, changed, gold_spans, input::input, reject};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[pyfunction]
fn chat_gold_digest(item: &Obj<'_>, state: &Obj<'_>, revision: &str) -> PyResult<String> {
    let py = item.py();
    let entities = state.getattr("entities")?;
    let spans = item.getattr("spans")?;
    let kinds = PyList::empty(py);
    for span in spans.try_iter()? {
        let entity = entities.get_item(span?.get_item("entity_id")?)?;
        kinds.append(entity.getattr("type")?.getattr("value")?)?;
    }
    // Preserve the sorted, ASCII-escaped legacy confirmation bytes.
    let fields = (
        item.getattr("original")?,
        spans,
        kinds,
        item.getattr("strict_config")?,
        revision,
    );
    let value = py.import("json")?.call_method(
        "dumps",
        (fields,),
        Some(&fields!(py, "sort_keys" => true)),
    )?;
    Ok(format!(
        "{:x}",
        Sha256::digest(value.extract::<&str>()?.as_bytes())
    ))
}

fn location(span: &Obj<'_>) -> PyResult<(usize, usize)> {
    Ok((
        span.get_item("start")?.extract()?,
        span.get_item("end")?.extract()?,
    ))
}

#[pyfunction]
fn chat_gold_defaults<'py>(
    repo: &Obj<'py>,
    chat: &str,
    item: &Obj<'py>,
) -> PyResult<(Dict<'py>, Dict<'py>)> {
    let py = repo.py();
    let mut previous = PyDict::new(py);
    let result = PyDict::new(py);
    for (id, meta) in repo
        .call_method1("gold_links", (chat,))?
        .cast::<PyDict>()?
        .iter()
    {
        if meta
            .call_method1("get", ("item",))?
            .ne(item.getattr("id")?)?
        {
            continue;
        }
        let row = repo.call_method1("gold_annotation", (id,))?;
        if row.is_none() || row.get_item(0)?.ne(item.getattr("original")?)? {
            previous = meta.cast::<PyDict>()?.copy()?;
            previous.set_item("checks", PyList::empty(py))?;
            continue;
        }
        let mut contexts = HashMap::new();
        for mark in row.get_item(1)?.try_iter()? {
            let mark = mark?;
            contexts.insert(
                location(&mark)?,
                mark.call_method1("get", ("secret_context", ""))?
                    .extract::<String>()?,
            );
        }
        for mark in item.getattr("spans")?.try_iter()? {
            let mark = mark?;
            let context = contexts
                .get(&location(&mark)?)
                .map(String::as_str)
                .unwrap_or_default();
            result.set_item(mark.get_item("entity_id")?, context)?;
        }
        return Ok((meta.cast_into::<PyDict>()?, result));
    }
    Ok((previous, result))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn chat_save_gold<'py>(
    repo: &Obj<'py>,
    chat: &str,
    user: &str,
    id: &str,
    scenario: Option<Obj<'py>>,
    checks: Option<Obj<'py>>,
    purpose: &str,
    source: Option<Obj<'py>>,
    contexts: Option<&Dict<'py>>,
    shown: Option<&str>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let (state, version): (Obj, i64) = repo.call_method1("load_state", (chat,))?.extract()?;
    let item = input(repo, chat, id, true)?;
    let original = item.getattr("original")?;
    let revision = if let Some(shown) = shown {
        let revision = repo.call_method1("gold_item_revision", (chat, id, &original))?;
        if chat_gold_digest(&item, &state, revision.extract()?)? != shown {
            return changed(py);
        }
        Some(revision)
    } else {
        None
    };
    let (previous, merged) = chat_gold_defaults(repo, chat, &item)?;
    let scenario = scenario.unwrap_or(previous.call_method1("get", ("scenario", ""))?);
    let checks = checks.unwrap_or(previous.call_method1("get", ("checks", PyTuple::empty(py)))?);
    let purpose = if purpose.is_empty() {
        previous.call_method1("get", ("purpose", ""))?.extract()?
    } else {
        purpose.to_owned()
    };
    let source = source.unwrap_or(previous.call_method1("get", ("source",))?);
    let source = if source.is_truthy()? {
        source.extract::<String>()?
    } else {
        format!("chat:{chat}")
    };
    let labeled = py
        .import("cleaner.eval.coverage")?
        .getattr("metadata")?
        .call1((scenario, checks, purpose, source));
    let reviewed = match labeled {
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            return reject(py, &err.value(py).to_string());
        }
        value => value?,
    };
    reviewed.set_item("strict_config", item.getattr("strict_config")?)?;
    if let Some(contexts) = contexts {
        merged.update(contexts.as_mapping())?;
    }
    for value in merged.values() {
        if !matches!(value.extract::<&str>(), Ok("" | "format_key" | "free")) {
            return reject(py, "Неизвестный вид эталонного секрета");
        }
    }
    let spans = gold_spans(
        item.getattr("spans")?.cast::<PyList>()?,
        state.getattr("entities")?.cast::<PyDict>()?,
        &merged,
    )?;
    let options = fields!(py, "source_item" => (chat, id, version), "shown" => revision);
    let added = repo.call_method(
        "add_gold",
        (user, original, &spans, reviewed),
        Some(&options),
    );
    let gold = match added {
        Err(err)
            if err
                .value(py)
                .is_instance(&py.import("cleaner.service")?.getattr("StaleState")?)? =>
        {
            return changed(py);
        }
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            return reject(py, &err.value(py).to_string());
        }
        value => value?,
    };
    repo.call_method(
        "audit",
        ("gold_added", user, chat),
        Some(&fields!(py, "spans" => spans.len())),
    )?;
    Ok(gold)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_gold_digest, m)?)?;
    m.add_function(wrap_pyfunction!(chat_gold_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(chat_save_gold, m)?)?;
    Ok(())
}

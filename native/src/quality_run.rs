//! Evaluate examples one at a time; predictions may be reused across
//! partitions, but only for the same layer set, strict mode and complete text.
use super::{Example, Report, classes::RULES, python::publish};
use crate::{
    review::Range,
    service::fields,
    text::{Offsets, word},
};
use indexmap::IndexMap;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use regex::Regex;
use std::sync::LazyLock;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

#[pyfunction]
fn eval_candidates(text: &str, well_known: &Obj<'_>, context: &Obj<'_>) -> PyResult<Vec<Range>> {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"v?\d+\.\d+(?:\.\d+)?").unwrap());
    static ERROR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r"0[xX][0-9A-Fa-f]{4,8}|[A-Z]{2,10}-\d{3,6}|(?i:HTTP|код|code|error|ошибка)[\s\x1c-\x1f]+\d{3,5}"
    ).unwrap()
    });
    static DOMAIN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+").unwrap());
    let mut hits = vec![];
    let offsets = Offsets::new(text);
    for (pattern, left, right, check) in [
        (&*VERSION, ".", ".", false),
        (&*ERROR, "-", "-", false),
        (&*DOMAIN, ".-", "-", true),
    ] {
        for found in pattern.find_iter(text) {
            if text[..found.start()]
                .chars()
                .next_back()
                .is_some_and(|c| word(c) || left.contains(c))
                || text[found.end()..]
                    .chars()
                    .next()
                    .is_some_and(|c| word(c) || right.contains(c))
            {
                continue;
            }
            if !check || well_known.call1((found.as_str(), context))?.is_truthy()? {
                hits.push((
                    offsets.character(found.start()),
                    offsets.character(found.end()),
                ));
            }
        }
    }
    Ok(hits)
}

#[pyfunction]
fn eval_covered(start: usize, end: usize, mut ranges: Vec<Range>) -> bool {
    ranges.sort_unstable();
    let mut position = start;
    for (a, b) in ranges {
        if a > position || position >= end {
            break;
        }
        position = position.max(b);
    }
    position >= end
}

fn evaluate_rows<'py>(
    examples: &Obj<'py>,
    identifiers: Option<&Obj<'py>>,
    predict: impl Fn(&Obj<'py>, bool) -> PyResult<Obj<'py>>,
    watch: bool,
    mut observe: impl FnMut(Vec<String>, bool) -> PyResult<()>,
) -> PyResult<Report> {
    let py = examples.py();
    let mut scores = Report::default();
    let keyed = identifiers
        .map(|ids| ids.is_truthy())
        .transpose()?
        .unwrap_or(false);
    let well_known = py
        .import("cleaner.core.detect.infra")?
        .getattr("well_known")?;
    let context = py
        .import("cleaner.core.detect.base")?
        .getattr("DetectContext")?;
    let settings = py.import("cleaner.core.types")?.getattr("Settings")?;
    for (index, row) in examples.try_iter()?.enumerate() {
        let row = row?;
        let text = row.getattr("text")?;
        let mut annotated = vec![];
        for span in row.getattr("spans")?.try_iter()? {
            let span = span?;
            let origin = if span.getattr("origin")?.eq("dictionary")? {
                "dictionary"
            } else {
                ""
            };
            let context = span.getattr("secret_context")?;
            annotated.push((
                span.getattr("start")?.extract()?,
                span.getattr("end")?.extract()?,
                span.getattr("type")?.extract()?,
                span.getattr("entity")?.str()?.extract()?,
                origin.to_owned(),
                context.extract::<&str>().unwrap_or_default().to_owned(),
            ));
        }
        let identifier = if let Some(ids) = identifiers
            && keyed
            && !annotated.is_empty()
        {
            ids.get_item(index)?.extract()?
        } else {
            None
        };
        let example = Example {
            length: text.len()?,
            predicted: predict(&text, row.getattr("strict_config")?.is_truthy()?)?.extract()?,
            annotated,
            candidates: eval_candidates(
                text.extract()?,
                &well_known,
                &context.call1((settings.call0()?,))?,
            )?,
            source: row
                .getattr("source")?
                .extract::<Option<String>>()?
                .unwrap_or_default(),
            scenario: row.getattr("scenario")?.extract()?,
            identifier,
        };
        let observed = py.detach(|| scores.add(&RULES, example, watch));
        for (classes, hidden) in observed {
            observe(classes, hidden)?;
        }
    }
    Ok(scores)
}

#[pyfunction]
#[pyo3(signature=(examples, predict, observe=None, *, strict_predict=None, identifiers=None))]
fn eval_rows<'py>(
    examples: &Obj<'py>,
    predict: &Obj<'py>,
    observe: Option<&Obj<'py>>,
    strict_predict: Option<&Obj<'py>>,
    identifiers: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = examples.py();
    let metrics = py.import("cleaner.eval.metrics")?;
    let scores = evaluate_rows(
        examples,
        identifiers,
        |text, strict| {
            let predict = if strict {
                strict_predict.unwrap_or(predict)
            } else {
                predict
            };
            predict.call1((text,))
        },
        observe.is_some(),
        |classes, hidden| {
            if let Some(record) = observe {
                record.call1((PyTuple::new(py, classes)?, hidden))?;
            }
            Ok(())
        },
    )?;
    let report = metrics.getattr("Report")?.call0()?;
    publish(scores, &report, &metrics.getattr("EntityType")?)?;
    Ok(report)
}

fn record_model(versions: &Dict<'_>, layers: &Obj<'_>) -> PyResult<()> {
    let layer = layers.getattr("llm")?;
    if !layer.is_none() && layer.hasattr("completer")? {
        let client = layer.getattr("completer")?;
        if client.hasattr("config")? {
            let config = client.getattr("config")?;
            if !config.is_none() {
                versions.set_item("local_model", config.getattr("model")?)?;
                let schema = if layer.getattr("send_schema")?.is_truthy()? {
                    "response_format"
                } else {
                    "prompt"
                };
                versions.set_item("local_schema", schema)?;
            }
        }
    }
    Ok(())
}

pub(crate) const LAYER_SETS: [&str; 3] = ["1-3", "1-4", "1-5"];

#[pyfunction]
fn eval_layers<'py>(name: &str, engines: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = engines.py();
    let layers = py.import("cleaner.core.pipeline")?.getattr("Layers")?;
    let args = PyDict::new(py);
    if name != "1-3" {
        args.set_item("ner", engines.call_method0("ner")?)?;
        if name != "1-4" {
            args.set_item("llm", engines.call_method0("llm")?)?;
        }
    }
    layers.call((), Some(&args))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature=(examples, settings, layer_sets, engines, *, transitions=None, versions=None, negative_controls=None, identifiers=None, prepared_layers=None, predictions=None))]
fn eval_run<'py>(
    examples: &Obj<'py>,
    settings: &Obj<'py>,
    layer_sets: &Obj<'py>,
    engines: &Obj<'py>,
    transitions: Option<&Bound<'py, PyList>>,
    versions: Option<&Dict<'py>>,
    negative_controls: Option<&Dict<'py>>,
    identifiers: Option<&Obj<'py>>,
    prepared_layers: Option<&Dict<'py>>,
    predictions: Option<&Dict<'py>>,
) -> PyResult<Dict<'py>> {
    let py = examples.py();
    // Apply each requested layer set once, in the order used by QA-5.
    let suffixes = py
        .import("cleaner.core.entities.hostmap")?
        .call_method1("using_suffixes", (settings.getattr("internal_suffixes")?,))?;
    crate::service::managed(suffixes, |_| {
        let runner = py.import("cleaner.eval.runner")?;
        let metrics = py.import("cleaner.eval.metrics")?;
        let factory = runner.getattr("predictor")?;
        let results = PyDict::new(py);
        let mut previous = Vec::<bool>::new();
        let mut preceding: Option<String> = None;
        for layer in LAYER_SETS {
            if !layer_sets.contains(layer)? {
                continue;
            }
            let name = layer.to_owned();
            let active = if let Some(prepared) = prepared_layers
                && !prepared.is_empty()
            {
                prepared.as_any().get_item(&name)?
            } else {
                runner.getattr("layers_for")?.call1((&name, engines))?
            };
            if let Some(versions) = versions
                && name == "1-5"
            {
                record_model(versions, &active)?;
            }
            let predict = factory.call1((settings, &active))?;
            let cached = |text: &Obj<'py>, strict: bool| -> PyResult<Obj<'py>> {
                let key = (&name, strict, text);
                if let Some(cache) = predictions
                    && let Some(hits) = cache.get_item(key)?
                {
                    return Ok(hits);
                }
                let predictor = if strict {
                    factory.call((settings, &active), Some(&fields!(py, "strict" => true)))?
                } else {
                    predict.clone()
                };
                let hits = predictor.call1((text,))?;
                if let Some(cache) = predictions {
                    cache.set_item(key, &hits)?;
                }
                Ok(hits)
            };
            let mut changes = IndexMap::<String, [usize; 2]>::new();
            let mut current = vec![];
            let scores = evaluate_rows(
                examples,
                identifiers,
                cached,
                transitions.is_some(),
                |classes, hidden| {
                    if preceding.is_some() {
                        let &was = previous
                            .get(current.len())
                            .ok_or_else(|| PyValueError::new_err("unaligned evaluation"))?;
                        for title in classes {
                            let [gained, lost] = changes.entry(title).or_default();
                            *gained += usize::from(!was && hidden);
                            *lost += usize::from(was && !hidden);
                        }
                    }
                    current.push(hidden);
                    Ok(())
                },
            )?;
            let report = metrics.getattr("Report")?.call0()?;
            publish(scores, &report, &metrics.getattr("EntityType")?)?;
            results.set_item(&name, report)?;
            if let Some(negative) = negative_controls {
                negative.set_item(
                    &name,
                    runner
                        .getattr("controls")?
                        .call_method1("negatives", (predict,))?,
                )?;
            }
            if let (Some(transitions), Some(previous_name)) = (transitions, preceding) {
                let classes = PyDict::new(py);
                for (title, [gained, lost]) in changes {
                    classes.set_item(title, fields!(py, "gained" => gained, "lost" => lost))?;
                }
                transitions.append(
                    fields!(py, "from" => previous_name, "to" => &name, "classes" => classes),
                )?;
            }
            previous = current;
            preceding = Some(name);
        }
        Ok(results)
    })
}

#[pyfunction]
fn eval_predict<'py>(
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    strict: bool,
    sanitize: &Obj<'py>,
    text: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = settings.py();
    let state = py.import("cleaner.core.types")?.call_method1(
        "ChatState",
        ("eval", pyo3::types::PyBytes::new(py, &[0; 32])),
    )?;
    let result = sanitize.call(
        (&state, text, settings, layers),
        Some(&fields!(py, "strict_config" => strict)),
    )?;
    let entities = state.getattr("entities")?;
    let hits = PyList::empty(py);
    for span in result.getattr("spans")?.try_iter()? {
        let span = span?;
        let kind = entities
            .get_item(span.getattr("entity_id")?)?
            .getattr("type")?;
        hits.append((span.getattr("start")?, span.getattr("end")?, kind))?;
    }
    Ok(hits)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("LAYER_SETS", PyTuple::new(m.py(), LAYER_SETS)?)?;
    m.add_function(wrap_pyfunction!(eval_layers, m)?)?;
    m.add_function(wrap_pyfunction!(eval_predict, m)?)?;
    m.add_function(wrap_pyfunction!(eval_candidates, m)?)?;
    m.add_function(wrap_pyfunction!(eval_covered, m)?)?;
    m.add_function(wrap_pyfunction!(eval_rows, m)?)?;
    m.add_function(wrap_pyfunction!(eval_run, m)?)?;
    Ok(())
}

//! Count independent control sources without returning a source identifier.
use super::{
    Entity, Rules,
    python::{RuleTable, parse_rules},
};
use crate::service::fields;
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use std::collections::{BTreeSet, HashMap};

type Obj<'py> = Bound<'py, PyAny>;

#[pyfunction]
fn eval_metadata<'py>(
    py: Python<'py>,
    scenario: &str,
    checks: Vec<String>,
    purpose: &str,
    source: &str,
    scenarios: &Bound<'py, PyDict>,
    allowed: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PyDict>> {
    if !scenario.is_empty() && !scenarios.contains(scenario)? {
        return Err(PyValueError::new_err("Неизвестный сценарий эталона"));
    }
    let mut selected = BTreeSet::new();
    for check in checks {
        if !allowed.contains(&check)? {
            return Err(PyValueError::new_err(
                "Неизвестная отметка проверки эталона",
            ));
        }
        selected.insert(check);
    }
    if !matches!(purpose, "" | "tuning" | "control") {
        return Err(PyValueError::new_err("Неизвестное назначение эталона"));
    }
    let result =
        fields!(py, "scenario" => scenario, "checks" => selected.into_iter().collect::<Vec<_>>());
    if !purpose.is_empty() {
        if source.is_empty() || source.chars().count() > 256 {
            return Err(PyValueError::new_err(
                "Укажите источник документа (до 256 знаков)",
            ));
        }
        result.set_item("purpose", purpose)?;
        result.set_item("source", source)?;
    }
    Ok(result)
}

#[pyfunction]
fn eval_entity_classes(
    mentions: Vec<(String, String, String)>,
    table: RuleTable,
) -> PyResult<Vec<String>> {
    let rules = parse_rules(table)?;
    let mut entity = Entity::default();
    for (kind, origin, context) in mentions {
        rules.record(&mut entity, &kind, &origin, &context, false);
    }
    Ok(rules.titles(&entity).cloned().collect())
}

pub(super) fn grouped(row: &Obj<'_>, rules: &Rules) -> PyResult<HashMap<String, Entity>> {
    let mut entities = HashMap::<String, Entity>::new();
    for span in row.getattr("spans")?.try_iter()? {
        let span = span?;
        let id = span.get_item("entity")?.repr()?.extract::<String>()?;
        let origin = span.call_method1("get", ("origin",))?;
        let context = span.call_method1("get", ("secret_context",))?;
        let kind = span.get_item("type")?;
        let kind = kind.extract::<&str>()?;
        if !rules
            .classes
            .contains_key(&(kind.to_owned(), false, String::new()))
        {
            return Err(PyValueError::new_err("invalid entity type"));
        }
        rules.record(
            entities.entry(id).or_default(),
            kind,
            origin.extract::<&str>().unwrap_or_default(),
            context.extract::<&str>().unwrap_or_default(),
            false,
        );
    }
    Ok(entities)
}

#[derive(Default)]
struct Sources {
    scenarios: HashMap<String, usize>,
    documents: HashMap<Option<String>, usize>,
}

type Distribution = (String, usize, usize, usize, String);

#[pyfunction]
fn eval_independence(
    rows: &Obj<'_>,
    table: RuleTable,
    targets: Vec<String>,
    scenarios: Vec<(String, String)>,
) -> PyResult<Vec<Distribution>> {
    let rules = parse_rules(table)?;
    let mut sources = HashMap::<String, Sources>::new();
    for row in rows.try_iter()? {
        let row = row?;
        let meta = row.getattr("metadata")?;
        if meta.call_method1("get", ("purpose",))?.ne("control")? {
            continue;
        }
        let scenario = meta
            .call_method1("get", ("scenario",))?
            .extract::<Option<String>>()?
            .unwrap_or_default();
        let source = meta
            .call_method1("get", ("source",))?
            .extract::<Option<String>>()?;
        for entity in grouped(&row, &rules)?.into_values() {
            for title in rules.titles(&entity) {
                let counts = sources.entry(title.clone()).or_default();
                *counts.scenarios.entry(scenario.clone()).or_default() += 1;
                *counts.documents.entry(source.clone()).or_default() += 1;
            }
        }
    }
    let mut result = vec![];
    for title in targets {
        let counts = sources.remove(&title).unwrap_or_default();
        let total = counts.documents.values().sum::<usize>();
        let maximum = counts.documents.values().max().copied().unwrap_or_default();
        let documents = counts
            .documents
            .keys()
            .flatten()
            .filter(|s| !s.is_empty())
            .count();
        let percent = if total > 0 {
            (100. * maximum as f64 / total as f64).round_ties_even() as usize
        } else {
            0
        };
        let least = scenarios
            .iter()
            .min_by_key(|(id, _)| counts.scenarios.get(id).copied().unwrap_or_default())
            .ok_or_else(|| PyValueError::new_err("empty scenarios"))?;
        result.push((title, documents, total, percent, least.1.clone()));
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_metadata, m)?)?;
    m.add_function(wrap_pyfunction!(eval_entity_classes, m)?)?;
    m.add_function(wrap_pyfunction!(eval_independence, m)?)?;
    Ok(())
}

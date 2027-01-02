//! Count independent control sources without returning a source identifier.
use super::{
    Entity, Rules,
    classes::{RULES, targets},
};
use crate::service::fields;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use std::collections::{BTreeSet, HashMap, HashSet};

type Obj<'py> = Bound<'py, PyAny>;

const SCENARIOS: &[(&str, &str)] = &[
    ("log", "Журнал"),
    ("config", "Конфигурация"),
    ("correspondence", "Переписка"),
    ("document", "Документ"),
    ("agent", "Диалог агента"),
];
const CHECKS: &[(&str, &str)] = &[
    ("word_forms", "Формы слов проверены"),
    ("repeated", "Все повторные упоминания проверены"),
    ("false_positives", "Ложные срабатывания проверены"),
    ("extraction", "Полнота извлечения проверена"),
];

#[pyfunction]
#[pyo3(signature=(scenario="", checks=Vec::new(), purpose="", source=""))]
fn eval_metadata<'py>(
    py: Python<'py>,
    scenario: &str,
    checks: Vec<String>,
    purpose: &str,
    source: &str,
) -> PyResult<Bound<'py, PyDict>> {
    if !scenario.is_empty() && !SCENARIOS.iter().any(|&(code, _)| code == scenario) {
        return Err(PyValueError::new_err("Неизвестный сценарий эталона"));
    }
    let mut selected = BTreeSet::new();
    for check in checks {
        if !CHECKS.iter().any(|&(code, _)| code == check) {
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
fn eval_entity_classes<'py>(mentions: &Obj<'py>) -> PyResult<Bound<'py, PyTuple>> {
    let mut entity = Entity::default();
    for row in mentions.try_iter()? {
        let row = row?;
        let (kind, origin, context) = row.extract::<(&str, &str, &str)>()?;
        RULES.record(&mut entity, kind, origin, context, false);
    }
    PyTuple::new(mentions.py(), RULES.titles(&entity).collect::<Vec<_>>())
}

#[pyfunction]
fn coverage_matrix<'py>(examples: &Obj<'py>) -> PyResult<Bound<'py, PyDict>> {
    let py = examples.py();
    let mut cells = vec![vec![0; SCENARIOS.len() + 1]; RULES.titles.len()];
    let mut checked = [0usize; CHECKS.len()];
    let mut repeated = 0;
    for row in examples.try_iter()? {
        let row = row?;
        let meta = row.getattr("metadata")?;
        let scenario = meta.call_method1("get", ("scenario",))?;
        let scenario = scenario.extract::<&str>().unwrap_or_default();
        let col = SCENARIOS
            .iter()
            .position(|&(code, _)| code == scenario)
            .unwrap_or(SCENARIOS.len());
        if let Some(done) = meta.cast::<PyDict>()?.get_item("checks")? {
            for (n, &(key, _)) in CHECKS.iter().enumerate() {
                checked[n] += usize::from(done.contains(key)?);
            }
        }
        // A document contributes once to a class, however many annotated
        // entities it contains. Repeated mentions are counted by entity.
        let mut present = HashSet::new();
        for entity in grouped(&row, &RULES)?.into_values() {
            repeated += usize::from(entity.mentions > 1);
            for i in entity.classes {
                if !entity.dictionary || !RULES.excluded.contains(&i) {
                    present.insert(i);
                }
            }
        }
        for i in present {
            cells[i][col] += 1;
        }
    }
    let rows = PyList::empty(py);
    for (title, row) in RULES.titles.iter().zip(cells) {
        rows.append(fields!(py, "title" => title, "cells" => row))?;
    }
    let checks = PyList::new(
        py,
        CHECKS.iter().zip(checked).map(|((_, label), n)| (label, n)),
    )?;
    let mut scenarios = SCENARIOS.to_vec();
    scenarios.push(("", "Не указан"));
    Ok(
        fields!(py, "scenarios" => PyTuple::new(py, scenarios)?, "rows" => rows, "checks" => checks, "repeated" => repeated),
    )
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
fn eval_independence(rows: &Obj<'_>) -> PyResult<Vec<Distribution>> {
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
        for entity in grouped(&row, &RULES)?.into_values() {
            for title in RULES.titles(&entity) {
                let counts = sources.entry(title.clone()).or_default();
                *counts.scenarios.entry(scenario.clone()).or_default() += 1;
                *counts.documents.entry(source.clone()).or_default() += 1;
            }
        }
    }
    let mut result = vec![];
    for (title, target) in targets() {
        if target.is_none() {
            continue;
        }
        let counts = sources.remove(title).unwrap_or_default();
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
        let least = SCENARIOS
            .iter()
            .min_by_key(|(id, _)| counts.scenarios.get(*id).copied().unwrap_or_default())
            .expect("QA scenarios");
        result.push((
            title.to_owned(),
            documents,
            total,
            percent,
            least.1.to_owned(),
        ));
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("GOLD_SCENARIOS", PyTuple::new(m.py(), SCENARIOS)?)?;
    m.add("GOLD_CHECKS", PyTuple::new(m.py(), CHECKS)?)?;
    m.add_function(wrap_pyfunction!(coverage_matrix, m)?)?;
    m.add_function(wrap_pyfunction!(eval_metadata, m)?)?;
    m.add_function(wrap_pyfunction!(eval_entity_classes, m)?)?;
    m.add_function(wrap_pyfunction!(eval_independence, m)?)?;
    Ok(())
}

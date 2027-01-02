//! Offline synthetic checks. Only aggregate outcomes leave the controls.
use crate::service::fields;
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

const NEGATIVES: &[(&str, [&str; 2])] = &[
    (
        "log",
        [
            "INFO: очередь пуста, ожидаем новую работу",
            "DEBUG: проверка завершилась успешно",
        ],
    ),
    (
        "config",
        [
            "enabled = true\nmode = automatic",
            "retry_count: 3\npreview: false",
        ],
    ),
    (
        "correspondence",
        [
            "Добрый день! Черновик готов к проверке.",
            "Спасибо за комментарии. Продолжим после обеда.",
        ],
    ),
];

#[pyfunction]
fn eval_negatives<'py>(predict: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = predict.py();
    let result = PyDict::new(py);
    for (scenario, texts) in NEGATIVES {
        let mut changed = 0usize;
        let mut chars = 0i64;
        for text in texts {
            let spans = predict.call1((text,))?;
            changed += usize::from(spans.is_truthy()?);
            for span in spans.try_iter()? {
                let span = span?;
                chars +=
                    span.get_item(1)?.extract::<i64>()? - span.get_item(0)?.extract::<i64>()?;
            }
        }
        result.set_item(
            scenario,
            fields!(py, "documents" => texts.len(), "changed" => changed, "chars" => chars),
        )?;
    }
    Ok(result)
}

#[derive(Default)]
struct Cycle {
    cases: usize,
    restored: usize,
    kept: usize,
    unknown: usize,
    errors: usize,
}

const CONTACT: &str = "Адрес для связи: example@example.test";
const ORIGINAL: &str = "Адрес: example@example.test";
const PHONE: &str = "+7 900 000-00-01 добавочный 5";

#[pyfunction]
fn eval_restoration(py: Python<'_>) -> PyResult<Bound<'_, PyList>> {
    let sanitize = py.import("cleaner.core.pipeline")?.getattr("sanitize")?;
    let restore = py.import("cleaner.core.restore")?.getattr("restore")?;
    let types = py.import("cleaner.core.types")?;
    let mut groups = IndexMap::<(&str, &str), Cycle>::new();
    let nested = format!("Запись: {PHONE}");
    for (scenario, prompt, answer, expected_text, expected, issued) in [
        (
            "correspondence",
            CONTACT,
            "Адрес: <EMAIL_1>",
            ORIGINAL,
            "restored",
            "<EMAIL_1>",
        ),
        (
            "correspondence",
            CONTACT,
            "Адрес: [[email _ 01]]",
            ORIGINAL,
            "altered",
            "<EMAIL_1>",
        ),
        (
            "document",
            nested.as_str(),
            "Запись: <TERM_1>",
            "Запись: <TERM_1>",
            "kept_by_policy",
            "<TERM_1>",
        ),
        (
            "log",
            "Очередь готова.",
            "Повтор: <PERSON_42>",
            "Повтор: <PERSON_42>",
            "unknown",
            "",
        ),
    ] {
        let state = types.call_method1("ChatState", ("control", PyBytes::new(py, &[0; 32])))?;
        let policies = PyDict::new(py);
        let policy = if expected == "kept_by_policy" {
            let kind = types.getattr("EntityType")?;
            policies.set_item(
                kind.getattr("PHONE")?,
                types.getattr("Policy")?.getattr("HIDE")?,
            )?;
            py.import("cleaner.core.entities.ops")?
                .call_method1("mask", (&state, PHONE, kind.getattr("TERM")?))?;
            "nested_hide"
        } else {
            "mask"
        };
        let settings =
            types.call_method("Settings", (), Some(&fields!(py, "policies" => policies)))?;
        let cleaned = sanitize
            .call1((&state, prompt, &settings))?
            .getattr("sanitized")?;
        let result = restore.call1((state, answer, settings))?;
        let group = groups.entry((scenario, policy)).or_default();
        group.cases += 1;
        let mut kinds: Vec<String> = vec![];
        for segment in result.getattr("segments")?.try_iter()? {
            let kind = segment?.getattr("kind")?;
            if kind.is_truthy()? {
                kinds.push(kind.extract()?);
            }
        }
        if (!issued.is_empty() && !cleaned.contains(issued)?)
            || result.getattr("text")?.ne(expected_text)?
            || kinds.len() != 1
            || kinds[0] != expected
        {
            group.errors += 1;
        } else {
            match expected {
                "kept_by_policy" => group.kept += 1,
                "unknown" => group.unknown += 1,
                _ => group.restored += 1,
            }
        }
    }
    let results = PyList::empty(py);
    for ((scenario, policy), counts) in groups {
        results.append(fields!(py, "scenario" => scenario, "policy" => policy, "cases" => counts.cases,
            "restored" => counts.restored, "kept" => counts.kept, "unknown" => counts.unknown, "errors" => counts.errors))?;
    }
    Ok(results)
}

#[pyfunction]
fn eval_variants(py: Python<'_>) -> PyResult<Dict<'_>> {
    let sanitize = py.import("cleaner.core.pipeline")?.getattr("sanitize")?;
    let restore = py.import("cleaner.core.restore")?.getattr("restore")?;
    let types = py.import("cleaner.core.types")?;
    let kind = types.getattr("EntityType")?;
    let policies = types.getattr("Policy")?;
    let entry = types.getattr("DictEntry")?;
    let phone = entry.call1((kind.getattr("PHONE")?, "123456789"))?;
    let term = entry.call1((kind.getattr("TERM")?, "123"))?;
    let errors = PyDict::new(py);
    for name in ["spacing", "order", "case", "separator", "messages"] {
        let mut mismatches = 0;
        for policy in ["MASK", "HIDE", "BLOCK"] {
            for alternate in [false, true] {
                let state = types
                    .getattr("ChatState")?
                    .call1(("variants", PyBytes::new(py, &[0; 32])))?;
                let (ty, entries, text) = match name {
                    "separator" => ("MAC", PyTuple::empty(py), "00:1A:2B:3C:4D:5E"),
                    "case" | "messages" => ("EMAIL", PyTuple::empty(py), "test@example.org"),
                    _ => {
                        let pair = if name == "order" && alternate {
                            [&term, &phone]
                        } else {
                            [&phone, &term]
                        };
                        let text = if name == "order" || alternate {
                            "123 456 789"
                        } else {
                            "123456789"
                        };
                        ("PHONE", PyTuple::new(py, pair)?, text)
                    }
                };
                let policy_map = fields!(py, kind.getattr(ty)? => policies.getattr(policy)?);
                let options = fields!(py, "always" => entries, "policies" => policy_map);
                let settings = types.getattr("Settings")?.call((), Some(&options))?;
                if name == "messages" && alternate {
                    sanitize.call1((&state, text, &settings))?;
                }
                let result = sanitize.call1((&state, text, &settings))?;
                let sanitized = result.getattr("sanitized")?.extract::<String>()?;
                let echo = match (name, alternate) {
                    ("case", true) => sanitized.to_lowercase(),
                    ("separator", true) => sanitized.replace(':', "-"),
                    _ => sanitized.clone(),
                };
                let original = restore
                    .call1((state, &echo, settings))?
                    .getattr("text")?
                    .extract::<String>()?;
                let blocked = result.getattr("blocked")?.is_truthy()?
                    || result.getattr("leaks")?.is_truthy()?;
                mismatches += usize::from(
                    blocked != (policy == "BLOCK")
                        || sanitized == text
                        || policy == "HIDE" && original.to_lowercase() != echo.to_lowercase()
                        || policy == "MASK" && original.to_lowercase() != text.to_lowercase(),
                );
            }
        }
        errors.set_item(name, mismatches)?;
    }
    Ok(errors)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_negatives, m)?)?;
    m.add_function(wrap_pyfunction!(eval_restoration, m)?)?;
    m.add_function(wrap_pyfunction!(eval_variants, m)?)?;
    Ok(())
}

//! Offline synthetic checks. Only aggregate outcomes leave the controls.
use crate::service::fields;
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

#[pyfunction]
fn eval_negatives<'py>(cases: &Dict<'py>, predict: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = cases.py();
    let result = PyDict::new(py);
    for (scenario, texts) in cases.iter() {
        let mut changed = 0usize;
        let mut chars = 0i64;
        for text in texts.try_iter()? {
            let spans = predict.call1((text?,))?;
            changed += usize::from(spans.is_truthy()?);
            for span in spans.try_iter()? {
                let span = span?;
                chars +=
                    span.get_item(1)?.extract::<i64>()? - span.get_item(0)?.extract::<i64>()?;
            }
        }
        result.set_item(
            scenario,
            fields!(py, "documents" => texts.len()?, "changed" => changed, "chars" => chars),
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

#[pyfunction]
fn eval_restoration<'py>(
    cases: &Obj<'py>,
    sanitize: &Obj<'py>,
    restore: &Obj<'py>,
    mask: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = cases.py();
    let types = py.import("cleaner.core.types")?;
    let hide = types.getattr("Policy")?.getattr("HIDE")?;
    let mut groups = IndexMap::<(String, String), Cycle>::new();
    for case in cases.try_iter()? {
        let case = case?;
        let state = types.call_method1("ChatState", ("control", PyBytes::new(py, &[0; 32])))?;
        let policies = PyDict::new(py);
        for kind in case.getattr("hidden")?.try_iter()? {
            policies.set_item(kind?, &hide)?;
        }
        let settings =
            types.call_method("Settings", (), Some(&fields!(py, "policies" => policies)))?;
        for rule in case.getattr("rules")?.try_iter()? {
            let rule = rule?;
            mask.call1((&state, rule.get_item(0)?, rule.get_item(1)?))?;
        }
        let cleaned = sanitize
            .call1((&state, case.getattr("prompt")?, &settings))?
            .getattr("sanitized")?;
        let result = restore.call1((state, case.getattr("answer")?, settings))?;
        let expected = case.getattr("kind")?.extract::<String>()?;
        let issued = case.getattr("issued")?;
        let group = groups
            .entry((
                case.getattr("scenario")?.extract()?,
                case.getattr("policy")?.extract()?,
            ))
            .or_default();
        group.cases += 1;
        let mut kinds: Vec<String> = vec![];
        for segment in result.getattr("segments")?.try_iter()? {
            let kind = segment?.getattr("kind")?;
            if kind.is_truthy()? {
                kinds.push(kind.extract()?);
            }
        }
        if (issued.is_truthy()? && !cleaned.contains(issued)?)
            || result.getattr("text")?.ne(case.getattr("expected")?)?
            || kinds.len() != 1
            || kinds[0] != expected
        {
            group.errors += 1;
        } else {
            match expected.as_str() {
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
fn eval_variants<'py>(sanitize: &Obj<'py>, restore: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = sanitize.py();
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

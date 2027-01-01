//! Selection, exit codes and reporting for the same evaluation used by
//! the web console. The JSON path never emits a filename or a source label.
use super::{
    Obj, eval_format, eval_json, eval_targets,
    measure::{eval_save, json},
};
use crate::service::fields;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};

#[pyfunction]
fn eval_verdict(comparison: &Obj<'_>) -> PyResult<&'static str> {
    Ok(if comparison.getattr("drops")?.is_truthy()? {
        "QA-6: полнота упала — изменение не принимается."
    } else if comparison.getattr("unchecked")?.is_truthy()? {
        "QA-6 не проверена: сопоставимого базового замера нет — это не «ухудшений нет»."
    } else {
        "QA-6: ни один класс не упал против базового замера."
    })
}

#[pyfunction]
fn eval_lines(comparison: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut lines = vec![];
    for (field, label) in [("drops", "ПОЛНОТА УПАЛА"), ("unchecked", "НЕ ПРОВЕРЕНО")]
    {
        for line in comparison.getattr(field)?.try_iter()? {
            lines.push(format!("{label}: {}", line?));
        }
    }
    for (layer, changes) in comparison.getattr("changes")?.cast::<PyDict>()?.iter() {
        for (title, row) in changes.cast::<PyDict>()?.iter() {
            lines.push(format!(
                "{layer} · {title} · исправлено {}, новых пропусков {}",
                row.get_item("gained")?,
                row.get_item("lost")?
            ));
        }
    }
    for warning in comparison.getattr("warnings")?.try_iter()? {
        lines.push(format!("ПОЛЕЗНОСТЬ: {}", warning?));
    }
    lines.push(eval_verdict(comparison)?.into());
    Ok(lines)
}

struct Sample<'py> {
    dataset: String,
    unit: String,
    examples: Obj<'py>,
    source: Option<Obj<'py>>,
}

fn select<'py>(
    runner: &Obj<'py>,
    args: &Obj<'py>,
    repo: &Obj<'py>,
    output: &Obj<'py>,
    machine: bool,
) -> PyResult<Sample<'py>> {
    let py = repo.py();
    let file = args.getattr("jsonl")?;
    if !file.is_truthy()? {
        let partition: String = args.getattr("partition")?.extract()?;
        let dataset = if partition.is_empty() {
            "gold".into()
        } else {
            format!("gold:{partition}")
        };
        return Ok(Sample {
            dataset,
            unit: runner.getattr("UNIT_GOLD")?.extract()?,
            examples: runner.call_method1("gold_examples", (repo, partition))?,
            source: None,
        });
    }
    let data = py.import("cleaner.eval.datasets")?;
    let path = py.import("pathlib")?.call_method1("Path", (file,))?;
    let snapshot = data.call_method1("read_snapshot", (&path,))?;
    let name = snapshot.get_item(0)?;
    let source = snapshot.get_item(2)?;
    if !machine {
        for problem in source.get_item("warnings")?.try_iter()? {
            output.call1((format!("НАБОР: {}", problem?),))?;
        }
    }
    let label = if name.is_truthy()? {
        name
    } else {
        runner.call_method1("file_label", (&path, repo.getattr("global_key")?))?
    };
    let verified = source.get_item("manifest_status")?.eq("match")?
        && source
            .call_method1("get", ("converter",))?
            .eq(data.getattr("CONVERTER")?)?;
    let unit = runner
        .getattr(if verified { "UNIT_OPEN" } else { "UNIT_FILE" })?
        .extract()?;
    let examples = runner.call_method(
        "jsonl_examples",
        (path,),
        Some(&fields!(py, "data" => snapshot.get_item(1)?)),
    )?;
    Ok(Sample {
        dataset: format!("open:{label}"),
        unit,
        examples,
        source: Some(source),
    })
}

fn save_summary(comparison: &Obj<'_>, saved: bool, results: &Obj<'_>) -> PyResult<Vec<String>> {
    if !saved {
        if comparison.getattr("drops")?.is_truthy()? {
            return Ok(vec!["Замер не сохранён как базовый: полнота упала.".into()]);
        }
        let names = comparison
            .getattr("replace")?
            .extract::<Vec<String>>()?
            .join(", ");
        return Ok(vec![format!(
            "Замер не сохранён как базовый: у слоёв {names} базовый замер снят на другом наборе или в прежнем формате. Принять новый замер — явным решением, ключом --replace-baseline."
        )]);
    }
    let layers = results
        .cast::<PyDict>()?
        .keys()
        .extract::<Vec<String>>()?
        .join(", ");
    let mut lines = vec![format!(
        "Замер сохранён как базовый для слоёв {layers} (QA-6)."
    )];
    let updates = comparison.getattr("updates")?;
    for (key, label) in [
        ("saved", "Добавлены"),
        ("replaced", "Заменены"),
        ("retained", "Сохранены прежние"),
        ("excluded", "Исключены из сравнения"),
    ] {
        let names = updates.get_item(key)?.extract::<Vec<String>>()?.join(", ");
        lines.push(format!(
            "{label} {}",
            if names.is_empty() { "—" } else { &names }
        ));
    }
    Ok(lines)
}

#[pyfunction]
fn eval_command<'py>(
    args: &Obj<'py>,
    repo: &Obj<'py>,
    directory: &Obj<'py>,
    engine_type: &Obj<'py>,
    output: &Obj<'py>,
    stderr: &Obj<'py>,
) -> PyResult<u8> {
    let py = args.py();
    let runner = py.import("cleaner.eval.runner")?;
    let flag = |name| args.getattr(name)?.is_truthy();
    let machine = flag("json")?;
    let targets = flag("require_targets")?;
    let errors = fields!(py, "file" => stderr);
    let sample = select(&runner, args, repo, output, machine)?;
    if !sample.examples.is_truthy()? {
        if !targets {
            return Err(PyValueError::new_err(
                "эталонный набор пуст: примеры сохраняются кнопкой «Сохранить как эталон» на экране проверки",
            ));
        }
        let failure = "контрольный набор пуст";
        if machine {
            let comparison = runner.call_method0("Comparison")?;
            let report = eval_json(None, &comparison, &PyList::new(py, [failure])?, true, false)?;
            output.call1((json(&report)?,))?;
        } else {
            output.call((format!("QA-3: {failure}."),), Some(&errors))?;
        }
        return Ok(3);
    }
    let engines = engine_type.call1((repo, directory))?;
    let done = runner.call_method1(
        "measure",
        (
            repo,
            &sample.dataset,
            sample.examples,
            args.getattr("layers")?,
            engines,
            directory,
            &sample.unit,
            &sample.source,
        ),
    )?;
    let results = done.getattr("results")?.cast_into::<PyDict>()?;
    let count = done.getattr("examples")?.extract::<usize>()?;
    let thresholds = || runner.call_method0("_targets")?.extract::<super::Targets>();
    let failures = if targets {
        eval_targets(&results, thresholds()?)?
    } else {
        vec![]
    };
    let replace = flag("replace_baseline")?;
    let saving = (replace || flag("save_baseline")?) && failures.is_empty();
    let comparison = if saving {
        eval_save(
            repo,
            &sample.dataset,
            &results,
            done.getattr("fingerprint")?.extract()?,
            count,
            replace,
        )?
    } else {
        done.getattr("comparison")?
    };
    let drops = comparison.getattr("drops")?.is_truthy()?;
    let saved = saving && (replace || !(drops || comparison.getattr("replace")?.is_truthy()?));
    let status = if !failures.is_empty() {
        3
    } else if drops {
        1
    } else if comparison.getattr("unchecked")?.is_truthy()? {
        2
    } else {
        0
    };
    if machine {
        let report = eval_json(
            Some(&done),
            &comparison,
            &PyList::new(py, failures)?,
            targets,
            saved,
        )?;
        output.call1((json(&report)?,))?;
        return Ok(status);
    }
    output.call1((format!(
        "Набор: {}; единица подсчёта — {}",
        sample.dataset, sample.unit
    ),))?;
    if let Some(source) = sample.source {
        let field = |key, fallback: &str| -> PyResult<String> {
            let value = source.call_method1("get", (key,))?;
            if value.is_truthy()? {
                value.extract()
            } else {
                Ok(fallback.to_owned())
            }
        };
        output.call1((format!(
            "Снимок: {} @ {}, sha256 {}",
            field("source", "файл JSONL")?,
            field("revision", "—")?,
            source.get_item("sha256")?
        ),))?;
    }
    output.call1((eval_format(
        &results,
        count,
        !sample.dataset.starts_with("open:"),
        thresholds()?,
        &done.getattr("transitions")?,
    )?,))?;
    output.call0()?;
    for line in eval_lines(&comparison)? {
        output.call1((line,))?;
    }
    for failure in failures {
        output.call((format!("QA-3: {failure}"),), Some(&errors))?;
    }
    if saving {
        for line in save_summary(&comparison, saved, &results)? {
            output.call1((line,))?;
        }
    }
    Ok(status)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_verdict, m)?)?;
    m.add_function(wrap_pyfunction!(eval_lines, m)?)?;
    m.add_function(wrap_pyfunction!(eval_command, m)?)
}

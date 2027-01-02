//! QA-3 and QA-6 reporting. A baseline can be compared only with the
//! original sample and denominators. A gain in one class never offsets a loss.
use super::{Counts, classes::targets, compare_outcomes};
use crate::service::fields;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::{BTreeMap, BTreeSet};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

#[path = "quality_command.rs"]
mod command;
#[path = "quality_measure.rs"]
mod measure;

#[pyfunction]
fn eval_interval(hidden: usize, total: usize) -> Option<(f64, f64)> {
    if total == 0 {
        return None;
    }
    let z = 1.959963984540054;
    let n = total as f64;
    let p = hidden as f64 / n;
    let denom = 1. + z * z / n;
    let center = (p + z * z / (2. * n)) / denom;
    let width = z * (p * (1. - p) / n + z * z / (4. * n * n)).sqrt() / denom;
    Some(((center - width).max(0.), (center + width).min(1.)))
}

#[pyfunction(name = "eval_share")]
fn share(part: i64, whole: i64) -> String {
    if whole == 0 {
        "—".to_owned()
    } else {
        format!("{:.3} ({part}/{whole})", part as f64 / whole as f64)
    }
}

#[pyfunction]
pub(crate) fn eval_confidence(part: usize, whole: usize) -> String {
    let fraction = share(part as i64, whole as i64);
    if let Some((lower, upper)) = eval_interval(part, whole) {
        format!("{fraction}; 95% [{lower:.3}, {upper:.3}]")
    } else {
        fraction
    }
}

#[derive(Default)]
struct TypeCounts {
    entities: i64,
    protected: i64,
    mentions: i64,
    hidden: i64,
    found: i64,
    correct: i64,
    typed: i64,
}

struct Summary {
    types: BTreeMap<String, TypeCounts>,
    sources: usize,
    outside: i64,
    masked: i64,
    free: i64,
    overmasked: i64,
    candidates: i64,
}

impl Summary {
    fn read(report: &Obj<'_>) -> PyResult<Self> {
        let mut types = BTreeMap::new();
        for key in ["entities", "found"] {
            for kind in report.getattr(key)?.try_iter()? {
                let kind = kind?;
                let name: String = kind.extract()?;
                if types.contains_key(&name) {
                    continue;
                }
                let count = |key| {
                    report
                        .getattr(key)?
                        .call_method1("get", (&kind, 0))?
                        .extract()
                };
                types.insert(
                    name,
                    TypeCounts {
                        entities: count("entities")?,
                        protected: count("protected")?,
                        mentions: count("mentions")?,
                        hidden: count("mentions_hidden")?,
                        found: count("found")?,
                        correct: count("correct")?,
                        typed: count("typed")?,
                    },
                );
            }
        }
        Ok(Self {
            types,
            sources: report.getattr("sources")?.len()?,
            outside: report.getattr("chars_outside")?.extract()?,
            masked: report.getattr("chars_masked")?.extract()?,
            free: report.getattr("chars_free")?.extract()?,
            overmasked: report.getattr("overmasked")?.extract()?,
            candidates: report.getattr("candidates")?.extract()?,
        })
    }

    fn false_positives(&self) -> i64 {
        self.types.values().map(|t| t.found - t.correct).sum()
    }
}

#[pyfunction]
fn eval_summary<'py>(report: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = report.py();
    let summary = Summary::read(report)?;
    let classes: Counts = report.getattr("classes")?.extract()?;
    let types = PyDict::new(py);
    for (name, counts) in summary.types {
        let row = fields!(py, "entities" => [counts.protected, counts.entities], "mentions" => [counts.hidden, counts.mentions],
            "found" => counts.found, "correct" => counts.correct, "typed" => counts.typed);
        types.set_item(name, row)?;
    }
    Ok(
        fields!(py, "classes" => classes, "scenarios" => report.getattr("scenarios")?, "sources" => summary.sources,
        "types" => types, "chars" => [summary.outside, summary.masked, summary.free],
        "overmasked" => [summary.overmasked, summary.candidates]),
    )
}

#[pyfunction]
fn eval_recall(report: &Obj<'_>) -> PyResult<indexmap::IndexMap<String, f64>> {
    let classes: Counts = report.getattr("classes")?.extract()?;
    Ok(classes
        .into_iter()
        .filter(|(_, row)| row[1] > 0)
        .map(|(title, [hidden, total])| (title, hidden as f64 / total as f64))
        .collect())
}

#[pyfunction]
fn eval_targets(results: &Dict<'_>) -> PyResult<Vec<String>> {
    let mut failures = vec![];
    for (name, report) in results.iter() {
        let classes: Counts = report.getattr("classes")?.extract()?;
        for (title, target) in targets() {
            let Some(target) = target else { continue };
            let [hidden, total] = classes.get(title).copied().unwrap_or_default();
            if total == 0 {
                failures.push(format!("слои {name}, «{title}»: нет размеченных сущностей"));
            } else {
                let recall = hidden as f64 / total as f64;
                if recall < target {
                    failures.push(format!("слои {name}, «{title}»: {recall:.3} < {target:.2}"));
                }
            }
        }
    }
    Ok(failures)
}

#[pyfunction]
fn eval_format(
    results: &Dict<'_>,
    count: usize,
    own: bool,
    transitions: &Obj<'_>,
) -> PyResult<String> {
    let mut lines = vec![
        format!("Примеров: {count}"),
        "Полнота — по сущностям (QA-2: скрыты все упоминания) и по упоминаниям. Точность — по пересечению: найденный фрагмент верен, если задел любой эталонный, без учёта типа и лишнего захвата; точность типа — доля задевших эталон с тем же типом, что у эталона.".into(),
    ];
    for (name, report) in results.iter() {
        let summary = Summary::read(&report)?;
        let classes: Counts = report.getattr("classes")?.extract()?;
        lines.extend([String::new(), format!("Слои {name}"),
            "Тип | полнота по сущностям (скрыто/всего) | по упоминаниям | точность по пересечению (задели эталон/найдено) | точность типа (тот же тип/задели эталон)".into()]);
        for (kind, t) in &summary.types {
            lines.push(format!(
                "{} | {} | {} | {} | {}",
                kind,
                share(t.protected, t.entities),
                share(t.hidden, t.mentions),
                share(t.correct, t.found),
                share(t.typed, t.correct)
            ));
        }
        lines.push(
            if own {
                "Класс QA-3 | полнота (скрыто/всего) | цель"
            } else {
                "Класс | полнота (скрыто/всего)"
            }
            .into(),
        );
        for (title, target) in targets() {
            let Some(&[hidden, total]) = classes.get(title) else {
                continue;
            };
            if total == 0 {
                continue;
            }
            let mut line = format!("{title} | {}", eval_confidence(hidden, total));
            if own {
                let verdict = if let Some(target) = target {
                    let passed = hidden as f64 / total as f64 >= target;
                    format!(
                        "{target:.2} — {}",
                        if passed {
                            "достигнута"
                        } else {
                            "не достигнута"
                        }
                    )
                } else {
                    "цель не задана".into()
                };
                line.push_str(" | ");
                line.push_str(&verdict);
            }
            lines.push(line);
        }
        lines.push(format!("95% Wilson — описательный интервал по сущностям, зависимость внутри документа ограничивает перенос. Источников: {}; объём и разнообразие контрольного набора не заменяются точечной долей.", summary.sources));
        lines.push(format!(
            "Скрыто знаков вне эталона: {} от скрытых, {} от текста вне эталона",
            share(summary.outside, summary.masked),
            share(summary.outside, summary.free)
        ));
        lines.push(format!(
            "Лишние замены среди версий, кодов ошибок и общеизвестных доменов: {}",
            share(summary.overmasked, summary.candidates)
        ));
        lines.push(format!(
            "Ложные срабатывания вне эталона: {}",
            summary.false_positives()
        ));
    }
    for pair in transitions.try_iter()? {
        let pair = pair?;
        lines.extend([
            String::new(),
            format!("Слои {} → {}", pair.get_item("from")?, pair.get_item("to")?),
            "Класс | стали скрыты | перестали скрываться".into(),
        ]);
        for (title, counts) in pair.get_item("classes")?.cast::<PyDict>()?.iter() {
            lines.push(format!(
                "{} | {} | {}",
                title,
                counts.get_item("gained")?,
                counts.get_item("lost")?
            ));
        }
    }
    Ok(lines.join("\n"))
}

fn names(rows: &Dict<'_>) -> PyResult<BTreeSet<String>> {
    rows.iter().map(|(name, _)| name.extract()).collect()
}

fn utility(
    name: &str,
    before: &Dict<'_>,
    report: &Obj<'_>,
    warnings: &mut Vec<String>,
) -> PyResult<()> {
    if let (Some(chars), Some(types)) = (before.get_item("chars")?, before.get_item("types")?) {
        let previous = chars.get_item(0)?.extract::<i64>()?;
        let current = Summary::read(report)?;
        if current.outside > previous {
            warnings.push(format!(
                "слои {name}: лишне скрытых знаков было {previous}, стало {}",
                current.outside
            ));
        }
        let mut previous_fp = 0;
        for (_, row) in types.cast::<PyDict>()?.iter() {
            previous_fp += row.get_item("found")?.extract::<i64>()?
                - row.get_item("correct")?.extract::<i64>()?;
        }
        let current_fp = current.false_positives();
        if current_fp > previous_fp {
            warnings.push(format!(
                "слои {name}: ложных срабатываний было {previous_fp}, стало {current_fp}"
            ));
        }
    } else {
        warnings.push(format!(
            "слои {name}: полезность не сравнивалась — в базовом замере нет счётчиков"
        ));
    }
    Ok(())
}

#[pyfunction]
fn eval_compare<'py>(
    results: &Dict<'py>,
    baseline: &Dict<'py>,
    fingerprint: &str,
    examples: usize,
    comparison: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = results.py();
    let mut unchecked = vec![];
    let mut warnings = vec![];
    let mut drops = vec![];
    let mut replace = vec![];
    let changes = PyDict::new(py);
    for name in names(baseline)?.difference(&names(results)?) {
        unchecked.push(format!(
            "слои {name}: базовый замер есть, в этом прогоне не измерялись"
        ));
    }
    for (layer, report) in results.iter() {
        let name = layer.extract::<&str>()?;
        let Some(before) = baseline.get_item(name)? else {
            unchecked.push(format!("слои {name}: базового замера нет"));
            continue;
        };
        let before = before.cast::<PyDict>()?;
        let Some(previous_id) = before.get_item("fingerprint")? else {
            unchecked.push(format!(
                "слои {name}: базовый замер прежнего формата — без отпечатка набора и знаменателей"
            ));
            replace.push(name.to_owned());
            continue;
        };
        if previous_id.ne(fingerprint)? {
            let count = before.as_any().get_item("examples")?;
            unchecked.push(format!("слои {name}: базовый замер снят на другом наборе (примеров было {count}, сейчас {examples})"));
            replace.push(name.to_owned());
            continue;
        }
        let old: Counts = before.as_any().get_item("classes")?.extract()?;
        let new: Counts = report.getattr("classes")?.extract()?;
        if !new.values().any(|v| v[1] > 0) {
            unchecked.push(format!(
                "слои {name}: нет размеченных сущностей для проверки полноты"
            ));
        }
        let previous = before.call_method1("get", ("outcomes", PyDict::new(py)))?;
        let differences = PyDict::new(py);
        for (title, actual) in report.getattr("outcomes")?.cast::<PyDict>()?.iter() {
            let prior = previous.call_method1("get", (&title, PyDict::new(py)))?;
            if let Some((gained, lost)) = compare_outcomes(&prior.extract()?, &actual.extract()?) {
                differences.set_item(title, fields!(py, "gained" => gained, "lost" => lost))?;
            }
        }
        if !differences.is_empty() {
            changes.set_item(name, differences)?;
        }
        utility(name, before, &report, &mut warnings)?;
        let mut incompatible = false;
        for title in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
            let [hidden, total] = old.get(title).copied().unwrap_or_default();
            let [now, current] = new.get(title).copied().unwrap_or_default();
            if total != current {
                unchecked.push(format!(
                    "слои {name}, «{title}»: сущностей класса было {total}, сейчас {current}"
                ));
                incompatible = true;
            } else if now < hidden {
                drops.push(format!(
                    "слои {name}, «{title}»: {:.3} → {:.3} ({hidden} → {now} из {total})",
                    hidden as f64 / total as f64,
                    now as f64 / total as f64
                ));
            }
        }
        if incompatible {
            replace.push(name.to_owned());
        }
    }
    comparison.call(
        (),
        Some(
            &fields!(py, "unchecked" => unchecked, "drops" => drops, "warnings" => warnings,
        "replace" => replace, "changes" => changes),
        ),
    )
}

fn totals(entry: &Obj<'_>) -> PyResult<BTreeMap<String, usize>> {
    let mut totals = BTreeMap::new();
    if let Some(classes) = entry.cast::<PyDict>()?.get_item("classes")? {
        for (title, row) in classes.cast::<PyDict>()?.iter() {
            totals.insert(title.extract()?, row.get_item(1)?.extract()?);
        }
    }
    Ok(totals)
}

#[pyfunction]
fn eval_update_baseline<'py>(
    previous: &Dict<'py>,
    results: &Dict<'py>,
    comparison: &Obj<'py>,
    fp: &str,
    examples: usize,
    replace: bool,
) -> PyResult<Option<Dict<'py>>> {
    if !replace
        && (comparison.getattr("drops")?.is_truthy()?
            || comparison.getattr("replace")?.is_truthy()?)
    {
        return Ok(None);
    }
    let py = results.py();
    let updates = PyDict::new(py);
    for (name, report) in results.iter() {
        let entry = fields!(py, "fingerprint" => fp, "examples" => examples, "outcomes" => report.getattr("outcomes")?);
        entry.update(eval_summary(&report)?.as_mapping())?;
        updates.set_item(name, entry)?;
    }
    let denominators = updates
        .iter()
        .next()
        .map(|(_, row)| totals(&row))
        .transpose()?;
    let retained = PyDict::new(py);
    for (name, entry) in previous.iter() {
        if entry.is_truthy()?
            && (!replace
                || (entry.call_method1("get", ("fingerprint",))?.eq(fp)?
                    && (denominators.is_none() || Some(&totals(&entry)?) == denominators.as_ref())))
        {
            retained.set_item(name, entry)?;
        }
    }
    let old = names(previous)?;
    let new = names(&updates)?;
    let kept = names(&retained)?;
    comparison.setattr("updates", fields!(py, "saved" => new.difference(&old).collect::<Vec<_>>(),
        "replaced" => new.intersection(&old).collect::<Vec<_>>(), "retained" => kept.difference(&new).collect::<Vec<_>>(),
        "excluded" => old.difference(&kept).filter(|k| !new.contains(*k)).collect::<Vec<_>>()))?;
    retained.update(updates.as_mapping())?;
    Ok(Some(retained))
}

#[pyfunction]
#[pyo3(signature=(done, comparison, failures, *, targets, saved))]
fn eval_json<'py>(
    done: Option<&Obj<'py>>,
    comparison: &Obj<'py>,
    failures: &Bound<'py, PyList>,
    targets: bool,
    saved: bool,
) -> PyResult<Dict<'py>> {
    let py = comparison.py();
    let drops = comparison.getattr("drops")?;
    let unchecked = comparison.getattr("unchecked")?;
    let qa6 = if drops.is_truthy()? {
        "failed"
    } else if done.is_none() || unchecked.is_truthy()? {
        "unchecked"
    } else {
        "passed"
    };
    let qa3 = if !targets {
        "unchecked"
    } else if failures.is_empty() {
        "passed"
    } else {
        "failed"
    };
    let layers = PyDict::new(py);
    let output = fields!(py, "version" => 1,
        "examples" => done.map(|d| d.getattr("examples")?.extract::<usize>()).transpose()?.unwrap_or_default(),
        "fingerprint" => done.map(|d| d.getattr("fingerprint")).transpose()?, "layers" => &layers);
    if let Some(done) = done {
        for (name, report) in done.getattr("results")?.cast::<PyDict>()?.iter() {
            layers.set_item(name, eval_summary(&report)?)?;
        }
        output.set_item("transitions", done.getattr("transitions")?)?;
        output.set_item("controls", done.getattr("controls")?)?;
    } else {
        output.set_item("transitions", PyList::empty(py))?;
        output.set_item("controls", PyDict::new(py))?;
    }
    output.set_item("qa3", fields!(py, "status" => qa3, "failures" => failures))?;
    output.set_item("qa6", fields!(py, "status" => qa6, "drops" => drops, "unchecked" => unchecked,
        "warnings" => comparison.getattr("warnings")?, "baseline_saved" => saved,
        "baseline_layers" => comparison.getattr("updates")?, "changes" => comparison.getattr("changes")?))?;
    Ok(output)
}

#[pyfunction]
fn eval_impact<'py>(old: &Dict<'py>, new: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
    let py = old.py();
    let rows = PyList::empty(py);
    let fraction = |classes: &Dict<'py>, title: &str| -> PyResult<String> {
        let [yes, all] = classes
            .get_item(title)?
            .map(|v| v.extract::<[i64; 2]>())
            .transpose()?
            .unwrap_or_default();
        Ok(share(yes, all))
    };
    for title in names(old)?.union(&names(new)?) {
        rows.append(fields!(py, "title" => title, "before" => fraction(old, title)?, "after" => fraction(new, title)?))?;
    }
    Ok(rows)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn eval_measurement<'py>(
    examples: &Obj<'py>,
    results: &Dict<'py>,
    fp: &str,
    versions: &Dict<'py>,
    transitions: &Bound<'py, PyList>,
    negatives: Option<&Dict<'py>>,
    unit: &str,
    source: &Dict<'py>,
    measured: &str,
    run_id: &str,
    controls: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = results.py();
    let synthetic = PyDict::new(py);
    let variants = if let Some(negatives) = negatives {
        synthetic.set_item(
            "negatives",
            negatives.call_method1("get", ("1-3", PyDict::new(py)))?,
        )?;
        synthetic.set_item("negative_layers", negatives)?;
        synthetic.set_item("restoration", controls.call_method0("restoration")?)?;
        controls.call_method0("variants")?
    } else {
        PyDict::new(py).into_any()
    };
    let mut strict = 0;
    let mut unknown = 0;
    for example in examples.try_iter()? {
        let mode = example?.getattr("strict_config")?;
        strict += usize::from(mode.extract::<bool>().unwrap_or(false));
        unknown += usize::from(mode.is_none());
    }
    let layers = PyDict::new(py);
    for (name, report) in results.iter() {
        layers.set_item(name, eval_summary(&report)?)?;
    }
    Ok(
        fields!(py, "measured_at" => measured, "run_id" => run_id, "examples" => examples.len()?,
        "fingerprint" => fp, "strict" => strict, "unknown_mode" => unknown,
        "unit" => unit, "versions" => versions, "source" => source,
        "layers" => layers, "transitions" => transitions, "controls" => synthetic, "variants" => variants),
    )
}

#[pyfunction]
fn eval_record<'py>(
    dataset: &str,
    results: &Dict<'py>,
    entry: &Dict<'py>,
    baseline: &Dict<'py>,
    stored: &Dict<'py>,
    comparison: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = results.py();
    let previous = baseline.call_method1("get", (dataset, PyDict::new(py)))?;
    let result = eval_compare(
        results,
        previous.cast::<PyDict>()?,
        entry.as_any().get_item("fingerprint")?.extract()?,
        entry.as_any().get_item("examples")?.extract()?,
        comparison,
    )?;
    let record = entry.copy()?;
    for name in ["drops", "unchecked", "warnings", "changes"] {
        record.set_item(name, result.getattr(name)?)?;
    }
    stored.set_item(dataset, record)?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    measure::register(m)?;
    command::register(m)?;
    m.add_function(wrap_pyfunction!(share, m)?)?;
    m.add_function(wrap_pyfunction!(eval_impact, m)?)?;
    m.add_function(wrap_pyfunction!(eval_measurement, m)?)?;
    m.add_function(wrap_pyfunction!(eval_record, m)?)?;
    m.add_function(wrap_pyfunction!(eval_interval, m)?)?;
    m.add_function(wrap_pyfunction!(eval_confidence, m)?)?;
    m.add_function(wrap_pyfunction!(eval_summary, m)?)?;
    m.add_function(wrap_pyfunction!(eval_recall, m)?)?;
    m.add_function(wrap_pyfunction!(eval_targets, m)?)?;
    m.add_function(wrap_pyfunction!(eval_format, m)?)?;
    m.add_function(wrap_pyfunction!(eval_compare, m)?)?;
    m.add_function(wrap_pyfunction!(eval_update_baseline, m)?)?;
    m.add_function(wrap_pyfunction!(eval_json, m)?)?;
    Ok(())
}

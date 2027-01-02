//! Projection of stored QA runs for the administrator. Legacy passports
//! share CLI comparison text, so translate only the known message formats.
use super::{Dict, Obj, message};
use crate::{quality::reports::eval_confidence, service::fields};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use regex::Regex;
use std::sync::LazyLock;

fn note(tr: &Obj<'_>, text: &str) -> PyResult<String> {
    static HEADER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^слои ([\d-]+)(?:, «([^»]+)»)?: (.+)$").unwrap());
    static DETAILS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        [
        (r"базовый замер снят на другом наборе \(примеров было (?P<before>\d+), сейчас (?P<after>\d+)\)",
         "базовый замер снят на другом наборе (примеров было {before}, сейчас {after})"),
        (r"лишне скрытых знаков было (?P<before>\d+), стало (?P<after>\d+)",
         "лишне скрытых знаков было {before}, стало {after}"),
        (r"ложных срабатываний было (?P<before>\d+), стало (?P<after>\d+)",
         "ложных срабатываний было {before}, стало {after}"),
        (r"сущностей класса было (?P<before>\d+), сейчас (?P<after>\d+)",
         "сущностей класса было {before}, сейчас {after}"),
        (r"(?P<before>[\d.]+) → (?P<after>[\d.]+) \((?P<was>\d+) → (?P<now>\d+) из (?P<total>\d+)\)",
         "{before} → {after} ({was} → {now} из {total})"),
    ].into_iter().map(|(pattern,template)|(Regex::new(&format!("^{pattern}$")).unwrap(),template)).collect()
    });
    let Some(captures) = HEADER.captures(text) else {
        return Ok(text.to_owned());
    };
    let layers = &captures[1];
    let detail = &captures[3];
    let mut translated = None;
    for (pattern, template) in DETAILS.iter() {
        if let Some(fields) = pattern.captures(detail) {
            let kwargs = PyDict::new(tr.py());
            for key in pattern.capture_names().flatten() {
                kwargs.set_item(key, &fields[key])?;
            }
            translated = Some(tr.call((*template,), Some(&kwargs))?);
            break;
        }
    }
    let note = match translated {
        Some(found) => found,
        None => tr.call1((detail,))?,
    };
    let args = fields!(tr.py(),"layers"=>layers,"note"=>note);
    let title = if let Some(title) = captures.get(2) {
        args.set_item("title", tr.call1((title.as_str(),))?)?;
        "слои {layers}, «{title}»: {note}"
    } else {
        "слои {layers}: {note}"
    };
    tr.call((title,), Some(&args))?.extract()
}

fn prefix(value: &Obj<'_>) -> String {
    value.to_string().chars().take(12).collect()
}

fn versions<'py>(entry: &Obj<'py>, page: &Dict<'py>, own: bool, tr: &Obj<'py>) -> PyResult<()> {
    let py = entry.py();
    let versions = entry.get_item("versions")?.cast_into::<PyDict>()?;
    let shown = PyList::empty(py);
    for (field, label) in [
        ("code", "Код ядра"),
        ("settings", "Настройки распознавания"),
    ] {
        shown.append((label, prefix(&versions.as_any().get_item(field)?)))?;
    }
    if let Some(models) = versions.get_item("models")? {
        for (dir, rev) in models.cast::<PyDict>()?.iter() {
            shown.append((
                message(tr, "Модель {model}", [("model", dir)])?,
                prefix(&rev),
            ))?;
        }
    }
    if let Some(model) = versions.get_item("local_model")? {
        shown.append(("Локальная модель слоя 5", model))?;
        if let Some(schema) = versions.get_item("local_schema")?
            && schema.is_truthy()?
        {
            shown.append(("Схема ответа слоя 5", schema))?;
        }
    }
    let source = entry.call_method1("get", ("source",))?;
    let source = if source.is_none() {
        PyDict::new(py).into_any()
    } else {
        source
    };
    let get = |key: &str| source.call_method1("get", (key,));
    let status = get("manifest_status")?;
    let mut warnings = source.call_method1("get", ("warnings", PyList::empty(py)))?;
    let name = get("source")?;
    if name.is_truthy()? {
        let pinned = if get("pinned")?.is_truthy()? {
            String::new()
        } else {
            tr.call1((", ревизия на момент загрузки",))?.extract()?
        };
        let revision = get("revision")?;
        let revision = if revision.is_truthy()? {
            prefix(&revision)
        } else {
            "—".to_owned()
        };
        let args = fields!(py,"source"=>name,"revision"=>revision,"pinned"=>pinned,"converter"=>get("converter")?);
        let info = tr.call(
            ("{source} @ {revision}{pinned}; конвертер {converter}",),
            Some(&args),
        )?;
        shown.append(("Снимок", info))?;
    }
    if !own && !status.is_truthy()? {
        warnings = PyList::new(
            py,
            ["В прежнем замере SHA-256 прочитанного файла не записан. Для сверки повторите замер."],
        )?
        .into_any();
    }
    page.set_item("versions", shown)?;
    page.set_item("manifest_checked", status.eq("match")?)?;
    page.set_item("source_warnings", warnings)?;
    if status.is_truthy()? {
        page.set_item("source_digest", source.call_method1("get", ("sha256", ""))?)
    } else {
        page.set_item("source_digest", "")
    }
}

type Counts = IndexMap<String, [usize; 2]>;

#[derive(Default)]
struct Run {
    classes: Counts,
    scenarios: IndexMap<Option<String>, Counts>,
    sources: usize,
}

fn recall(row: Option<&[usize; 2]>) -> String {
    let [a, b] = row.copied().unwrap_or_default();
    eval_confidence(a, b)
}

fn tables<'py>(
    page: &Dict<'py>,
    layers: &Dict<'py>,
    control: bool,
    targets: &Obj<'py>,
    names: &Dict<'py>,
) -> PyResult<()> {
    let py = page.py();
    let mut source = IndexMap::<String, Run>::new();
    for (name, row) in layers.iter() {
        let run = Run {
            classes: row.get_item("classes")?.extract()?,
            scenarios: row
                .call_method1("get", ("scenarios", PyDict::new(py)))?
                .extract()?,
            sources: row.call_method1("get", ("sources", 0))?.extract()?,
        };
        source.insert(name.extract()?, run);
    }
    let empty = Run::default();
    let first = source.values().next().unwrap_or(&empty);
    let mut classes = vec![];
    for row in targets.try_iter()? {
        let row = row?;
        let title = row.get_item(0)?.extract::<String>()?;
        let Some([_, total]) = first.classes.get(&title) else {
            continue;
        };
        let target = row
            .get_item(2)?
            .extract::<Option<f64>>()?
            .map(|v| format!("{v:.2}"))
            .unwrap_or_else(|| "не задана".to_owned());
        let recalls = source
            .values()
            .map(|layer| recall(layer.classes.get(&title)))
            .collect::<Vec<_>>();
        classes.push(fields!(py,"title"=>title,"total"=>total,"target"=>target,"recalls"=>recalls));
    }
    let mut misses = vec![];
    if control {
        for (name, run) in &source {
            for (title, &[hidden, total]) in &run.classes {
                misses.push((
                    name,
                    title,
                    total as i128 - hidden as i128,
                    eval_confidence(hidden, total),
                ));
            }
        }
    }
    let mut scenarios = vec![];
    for (code, values) in &first.scenarios {
        let name = names.call_method1("get", (code, "Не указан"))?;
        for title in values.keys() {
            let calls = source
                .values()
                .map(|run| recall(run.scenarios.get(code).and_then(|v| v.get(title))))
                .collect::<Vec<_>>();
            scenarios.push((name.clone(), title, calls));
        }
    }
    page.set_item("classes", classes)?;
    page.set_item("sources", first.sources)?;
    page.set_item("scenarios", scenarios)?;
    page.set_item("misses", misses)
}

#[pyfunction]
pub(super) fn passport_page<'py>(
    dataset: &str,
    entry: &Obj<'py>,
    current: Option<&str>,
    tr: &Obj<'py>,
    translate: bool,
    catalog: (Obj<'py>, Obj<'py>, Dict<'py>),
    quality: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = entry.py();
    let (runner, targets, scenarios) = catalog;
    let partitions = runner.getattr("PARTITIONS")?;
    let prefix_name = runner.getattr("OPEN_PREFIX")?;
    let open = dataset.strip_prefix(prefix_name.extract::<&str>()?);
    let title = if runner.getattr("GOLD")?.eq(dataset)? {
        "Собственный набор".to_owned()
    } else {
        let label = message(
            tr,
            "Открытый набор «{dataset}»",
            [("dataset", open.unwrap_or(dataset))],
        )?;
        partitions
            .call_method1(
                "get",
                (dataset.strip_prefix("gold:").unwrap_or(dataset), label),
            )?
            .extract()?
    };
    let layers = entry.get_item("layers")?.cast_into::<PyDict>()?;
    let (summary, types): (Obj, Obj) = quality.call1((&layers, tr))?.extract()?;
    let fingerprint = entry.get_item("fingerprint")?;
    let own = open.is_none();
    let page = fields!(py,"title"=>title,"layers"=>layers.keys(),"quality"=>summary,"types"=>types,
        "own"=>own,"fingerprint"=>prefix(&fingerprint),
        "changed"=>current.is_some() && !fingerprint.eq(current)?);
    for field in ["measured_at", "examples", "unit"] {
        page.set_item(field, entry.get_item(field)?)?;
    }
    for field in ["changes", "variants", "controls"] {
        page.set_item(field, entry.call_method1("get", (field, PyDict::new(py)))?)?;
    }
    page.set_item(
        "transitions",
        entry.call_method1("get", ("transitions", PyList::empty(py)))?,
    )?;
    page.set_item("strict", entry.call_method1("get", ("strict", 0))?)?;
    page.set_item(
        "unknown_mode",
        entry.call_method1("get", ("unknown_mode", entry.get_item("examples")?))?,
    )?;
    let mut changes = vec![];
    for row in entry
        .call_method1("get", ("composition_changes", PyList::empty(py)))?
        .try_iter()?
    {
        let row = row?;
        changes.push((
            partitions.call_method1("get", (row.get_item(0)?, "Не назначено"))?,
            scenarios.call_method1("get", (row.get_item(1)?, "Не указан"))?,
            row.get_item(2)?,
            row.get_item(3)?,
            row.get_item(4)?,
        ));
    }
    page.set_item("composition_changes", changes)?;
    for key in ["drops", "unchecked", "warnings"] {
        let mut notes = entry
            .call_method1("get", (key, PyList::empty(py)))?
            .extract::<Vec<String>>()?;
        if translate {
            for text in &mut notes {
                *text = note(tr, text)?;
            }
        }
        page.set_item(key, notes)?;
    }
    versions(entry, &page, own, tr)?;
    tables(
        &page,
        &layers,
        dataset == "gold:control",
        &targets,
        &scenarios,
    )?;
    Ok(page)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(passport_page, m)?)
}

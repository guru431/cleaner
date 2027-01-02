//! Administration of the locally annotated evaluation set. A run uses one
//! immutable snapshot for all partitions; only the completed reports are
//! persisted. The page and the audit receive counters, not example texts.
use super::{Dict, Obj, admin::http_error};
use crate::{
    service::{callback, fields, managed, mutation::uuid},
    storage,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::BTreeMap;

fn partitions(runner: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut datasets = vec![runner.getattr("GOLD")?.extract()?];
    for key in runner.getattr("PARTITIONS")?.try_iter()? {
        datasets.push(format!("gold:{}", key?));
    }
    Ok(datasets)
}

fn measure_layers(repo: &Obj<'_>) -> PyResult<Vec<&'static str>> {
    let mut layers = vec!["1-3", "1-4"];
    if repo
        .call_method0("layer_defaults")?
        .get_item("llm")?
        .is_truthy()?
    {
        layers.push("1-5");
    }
    Ok(layers)
}

#[pyfunction]
fn check_gold(state: &Obj<'_>, runner: &Obj<'_>) -> PyResult<Vec<&'static str>> {
    let py = state.py();
    if state.getattr("engines")?.is_none() {
        return Err(http_error(
            py,
            400,
            "Модели слоя 4 не подключены к приложению",
        )?);
    }
    let repo = state.getattr("repo")?;
    let rows = repo.call_method0("gold")?;
    if rows.is_empty()? {
        return Err(http_error(
            py,
            400,
            "Эталонный набор пуст: измерять нечего",
        )?);
    }
    for row in rows.try_iter()? {
        if !runner
            .call_method1("valid_annotation", (row?,))?
            .is_truthy()?
        {
            return Err(http_error(
                py,
                409,
                "Разметка эталона требует сверки с исходным текстом",
            )?);
        }
    }
    measure_layers(&repo)
}

fn snapshot<'py>(repo: &Obj<'py>, runner: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let _lock = storage::lock(repo)?;
    let rows = repo.call_method0("gold")?;
    let time = repo.getattr("clock")?.call_method0("now")?.call_method(
        "isoformat",
        (),
        Some(&fields!(py,"timespec"=>"seconds")),
    )?;
    Ok(fields!(py,"id"=>uuid(py)?, "time"=>time, "rows"=>rows,
        "settings"=>repo.call_method("settings",(),Some(&fields!(py,"apply_suffixes"=>false)))?,
        "baseline"=>runner.call_method1("baselines",(repo,))?,
        "passport"=>runner.call_method1("passport",(repo,))?,
        "predictions"=>PyDict::new(py)))
}

fn measure<'py>(state: &Obj<'py>, layers: &Obj<'py>, runner: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let engines = state.getattr("engines")?;
    let data = snapshot(&repo, runner)?;
    let rows = data.as_any().get_item("rows")?;
    let detectors = PyDict::new(py);
    for layer in layers.try_iter()? {
        let layer = layer?;
        detectors.set_item(
            &layer,
            runner.call_method1("layers_for", (&layer, &engines))?,
        )?;
    }
    data.set_item("layers", detectors)?;
    let pending = PyDict::new(py);
    let parts = PyDict::new(py);
    let datasets = partitions(runner)?;
    let (mut drops, mut unchecked) = (0usize, 0usize);
    for (i, dataset) in datasets.iter().enumerate() {
        let purpose = dataset.split_once(':').map(|(_, p)| p).unwrap_or_default();
        let examples = runner.call_method(
            "gold_examples",
            (&repo, purpose),
            Some(&fields!(py,"rows"=>&rows)),
        )?;
        let (status, d, u) = if i > 0 && examples.is_empty()? {
            ("empty", 0, 0)
        } else {
            let options = fields!(py,"snapshot"=>&data,"pending"=>&pending);
            let report = runner.call_method(
                "measure",
                (
                    &repo,
                    dataset,
                    examples,
                    layers,
                    &engines,
                    engines.getattr("models_dir")?,
                ),
                Some(&options),
            )?;
            let compared = report.getattr("comparison")?;
            let d = compared.getattr("drops")?.len()?;
            let u = compared.getattr("unchecked")?.len()?;
            (
                if d > 0 {
                    "failed"
                } else if u > 0 {
                    "unchecked"
                } else {
                    "passed"
                },
                d,
                u,
            )
        };
        parts.set_item(
            dataset,
            fields!(py,"status"=>status,"drops"=>d,"unchecked"=>u),
        )?;
        drops += d;
        unchecked += u;
    }
    storage::write(&repo, || {
        let stored = runner
            .call_method1("passport", (&repo,))?
            .cast_into::<PyDict>()?;
        for name in datasets {
            stored.call_method1("pop", (name, py.None()))?;
        }
        stored.update(pending.as_mapping())?;
        let json = py.import("json")?.call_method(
            "dumps",
            (stored,),
            Some(&fields!(py,"ensure_ascii"=>false)),
        )?;
        repo.call_method1("set_setting", (runner.getattr("PASSPORT_KEY")?, json))?;
        Ok(())
    })?;
    Ok(
        fields!(py, "examples"=>rows.len()?, "run_id"=>data.as_any().get_item("id")?,
        "parts"=>parts, "drops"=>drops, "unchecked"=>unchecked),
    )
}

#[pyfunction]
fn measure_gold<'py>(app: &Obj<'py>, actor: &str, layers: &Obj<'py>) -> PyResult<()> {
    let py = app.py();
    let runner = py.import("cleaner.eval.runner")?;
    let state = app.getattr("state")?;
    let repo = state.getattr("repo")?;
    let job = state.getattr("measure")?;
    job.set_item("status", "running")?;
    let info = fields!(py,"dataset"=>runner.getattr("GOLD")?,"layers"=>layers);
    match measure(&state, layers, &runner) {
        Ok(details) => {
            info.update(details.as_mapping())?;
            info.set_item("outcome", "done")?;
            repo.call_method("audit", ("eval_run", actor), Some(&info))?;
            job.set_item("status", "done")
        }
        Err(err) => {
            let detector = err.matches(
                py,
                py.import("cleaner.core.detect.base")?
                    .getattr("DetectorError")?,
            )?;
            let failure = if detector {
                fields!(py,"status"=>"failed","error"=>"Замер не выполнен: {detail}","error_detail"=>err.value(py).to_string())
            } else {
                fields!(py,"status"=>"failed","error"=>"Замер не выполнен: внутренняя ошибка")
            };
            job.call_method1("update", (failure,))?;
            info.set_item("outcome", "failed")?;
            repo.call_method("audit", ("eval_run", actor), Some(&info))?;
            if detector { Ok(()) } else { Err(err) }
        }
    }
}

#[pyfunction]
fn cancel_measure(job: &Dict<'_>, reason: &Obj<'_>) -> PyResult<()> {
    job.update(fields!(job.py(),"status"=>"failed","error"=>reason).as_mapping())
}

// Keep the check and submission under the same lock. Cancellation must
// always update the captured job, never a later job in the app state.
#[pyfunction]
fn queue_gold(app: &Obj<'_>, actor: &str, runner: &Obj<'_>, lock: &Obj<'_>) -> PyResult<()> {
    let py = app.py();
    let state = app.getattr("state")?;
    let layers = PyList::new(py, check_gold(&state, runner)?)?;
    managed(lock.clone(), |_| {
        let current = state.getattr("measure")?.get_item("status")?;
        if matches!(current.extract::<&str>()?, "queued" | "running") {
            return Ok(());
        }
        let pool = state.getattr("measures")?;
        let job = fields!(py,"status"=>"queued","layers"=>&layers);
        let options = fields!(py,"user"=>actor,"kind"=>"measure","cancelled"=>callback!(py,cancel_measure,&job));
        let worker = wrap_pyfunction!(measure_gold, py)?;
        state.setattr("measure", &job)?;
        let result = pool
            .getattr("budget")?
            .call_method1("reserve", (actor,))
            .and_then(|reservation| {
                let args = (app, actor, &layers);
                let result = pool.call_method(
                    "submit_reserved",
                    (worker, args, &reservation),
                    Some(&options),
                );
                if result.is_err() {
                    reservation.call_method0("release")?;
                }
                result
            });
        if let Err(err) = result {
            job.update(fields!(py,"status"=>"failed","error"=>"Замер не поставлен в очередь: повторите позже").as_mapping())?;
            return Err(err);
        }
        Ok(())
    })
}

#[pyfunction]
fn gold_page<'py>(
    request: &Obj<'py>,
    runner: &Obj<'py>,
    coverage: &Obj<'py>,
    targets: &Obj<'py>,
    scenarios: &Dict<'py>,
    quality: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = request.py();
    let i18n = py.import("cleaner.web.i18n")?;
    let tr = super::protocol::locale::translator(request)?;
    let translate = !tr.is(&i18n.getattr("identity")?);
    let passport = |name: &str, entry: &Obj<'py>, current: Option<&str>| {
        super::passport::passport_page(
            name,
            entry,
            current,
            &tr,
            translate,
            (runner.clone(), targets.clone(), scenarios.clone()),
            quality,
        )
    };
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let users = super::audit::logins(&repo.call_method0("users")?)?;
    let purposes = runner.getattr("PARTITIONS")?;
    let valid = PyList::empty(py);
    let mut rows = vec![];
    for row in repo.call_method0("gold")?.try_iter()? {
        let row = row?;
        let ok = runner
            .call_method1("valid_annotation", (&row,))?
            .is_truthy()?;
        if ok {
            valid.append(&row)?;
        }
        let mut totals = BTreeMap::<String, usize>::new();
        for span in row.getattr("spans")?.try_iter()? {
            *totals
                .entry(span?.get_item("type")?.extract()?)
                .or_default() += 1;
        }
        let types = totals
            .into_iter()
            .map(|(name, n)| format!("{name} — {n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let meta = row.getattr("metadata")?;
        rows.push(fields!(py, "id"=>row.getattr("id")?, "created_at"=>row.getattr("created_at")?,
            "login"=>users.call_method1("get",(row.getattr("user_id")?,"—"))?,
            "length"=>row.getattr("text")?.len()?, "invalid"=>!ok, "types"=>types,
            "scenario"=>scenarios.call_method1("get",(meta.call_method1("get",("scenario",))?,"Не указан"))?,
            "purpose"=>purposes.call_method1("get",(meta.call_method1("get",("purpose",))?,"Не назначено"))?));
    }
    let stored = runner
        .call_method1("passport", (&repo,))?
        .cast_into::<PyDict>()?;
    let mut own = None;
    let mut selected = vec![];
    for (i, name) in partitions(runner)?.iter().enumerate() {
        let Some(entry) = stored.get_item(name)? else {
            continue;
        };
        let purpose = name.split_once(':').map(|(_, s)| s).unwrap_or_default();
        let examples = runner.call_method(
            "gold_examples",
            (&repo, purpose),
            Some(&fields!(py,"rows"=>&valid)),
        )?;
        let current =
            runner.call_method1("fingerprint", (examples, repo.getattr("global_key")?))?;
        let row = passport(name, &entry, current.extract()?)?;
        if i == 0 {
            own = Some(row);
        } else {
            selected.push(row);
        }
    }
    let prefix = runner.getattr("OPEN_PREFIX")?;
    let mut open = vec![];
    let mut names = stored.keys().extract::<Vec<String>>()?;
    names.sort();
    for name in names {
        if name.starts_with(prefix.extract::<&str>()?) {
            open.push(passport(&name, &stored.as_any().get_item(&name)?, None)?);
        }
    }
    Ok(
        fields!(py, "rows"=>rows, "own"=>own, "opened"=>open, "partitions"=>selected,
        "measure_layers"=>measure_layers(&repo)?, "engines"=>!state.getattr("engines")?.is_none(),
        "measure"=>state.getattr("measure")?, "scenario_names"=>scenarios,
        "coverage"=>coverage.call_method1("matrix",(&valid,))?,
        "independence"=>coverage.call_method1("independence",(valid,))?),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(queue_gold, m)?)?;
    m.add_function(wrap_pyfunction!(gold_page, m)?)?;
    m.add_function(wrap_pyfunction!(check_gold, m)?)
}

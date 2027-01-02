//! Settings previews and one-use confirmations bound to the owner, the
//! active settings and the tuning set. Ordinary chat traffic remains independent.
use super::*;

#[pyfunction]
fn impact_defaults<'py>(settings: &Obj<'py>, config: &Dict<'py>) -> PyResult<Obj<'py>> {
    let py = settings.py();
    let rows = field(config, "dictionary")?.cast_into::<PyList>()?;
    let options = storage::shared::dictionary_fields(&rows)?;
    let types = py.import("cleaner.core.types")?;
    let kind = types.getattr("EntityType")?;
    let policy = types.getattr("Policy")?;
    let policies = PyDict::new(py);
    for (name, value) in field(config, "policies")?.cast::<PyDict>()?.iter() {
        policies.set_item(kind.call1((name,))?, policy.call1((value,))?)?;
    }
    options.set_item("policies", policies)?;
    py.import("dataclasses")?
        .call_method("replace", (settings,), Some(&options))
}

fn intersection<'py>(config: &Dict<'py>) -> PyResult<Dict<'py>> {
    let py = config.py();
    let kind = py.import("cleaner.core.types")?.getattr("EntityType")?;
    let entry = py
        .import("cleaner.core.detect.dictionary")?
        .getattr("entry")?;
    let rows = field(config, "dictionary")?.cast_into::<PyList>()?;
    let mut forms = Vec::with_capacity(rows.len());
    for row in &rows {
        let value: String = row.get_item("value")?.extract()?;
        let ty = row.get_item("type")?;
        let mut values = vec![value.clone()];
        let variants = aliases(&row)?;
        let ty = if ty.is_truthy()? {
            let ty = kind.call1((ty,))?;
            let expanded = entry.call1((&ty, &value, variants, flag(&row, "inflect")?))?;
            values.extend(expanded.getattr("aliases")?.extract::<Vec<String>>()?);
            Some(ty.extract()?)
        } else {
            values.extend(variants.extract::<Vec<String>>()?);
            None
        };
        let id = row.get_item("id")?;
        let id = if id.is_truthy()? {
            id.extract()?
        } else {
            format!("{}:{value}", row.get_item("list")?)
        };
        forms.push((id, ty, values));
    }
    let policies = field(config, "policies")?.extract()?;
    let result = PyDict::new(py);
    for (key, i, j, reason, decisions) in py.detach(|| impact::conflicts(&forms, &policies)) {
        result.set_item(
            key,
            (rows.get_item(i)?, rows.get_item(j)?, reason, decisions),
        )?;
    }
    Ok(result)
}

#[pyfunction]
fn impact_conflicts<'py>(before: &Dict<'py>, after: &Dict<'py>) -> PyResult<List<'py>> {
    super::super::conflict_changes(&intersection(before)?, &intersection(after)?, 100)
}

fn binding(
    repo: &Obj<'_>,
    config: &Dict<'_>,
    settings: &Obj<'_>,
    tuning: &Obj<'_>,
) -> PyResult<String> {
    let py = repo.py();
    let runner = py.import("cleaner.eval.runner")?;
    let key = repo.getattr("global_key")?;
    let raw = (
        config,
        runner.call_method1("settings_fingerprint", (settings, &key))?,
        runner.call_method1("fingerprint", (tuning, &key))?,
        repo.call_method1("setting", ("settings.impact.version",))?,
    );
    let options = fields!(py, "ensure_ascii" => false, "sort_keys" => true);
    let data = py
        .import("json")?
        .call_method("dumps", (raw,), Some(&options))?;
    Ok(format!(
        "{:x}",
        Sha256::digest(data.extract::<&str>()?.as_bytes())
    ))
}

fn undo<'py>(repo: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let raw = repo.call_method1("setting", (UNDO,))?;
    if !raw.is_truthy()? {
        return Err(PyValueError::new_err("Предыдущей конфигурации нет"));
    }
    let bytes = STANDARD
        .decode(raw.extract::<&str>()?)
        .map_err(|_| PyValueError::new_err("Повреждён снимок настроек"))?;
    Ok(storage::open_json(
        repo.getattr("global_key")?.extract()?,
        &PyBytes::new(py, &bytes),
        UNDO,
    )?
    .cast_into::<PyDict>()?)
}

#[pyfunction]
fn impact_changed<'py>(
    repo: &Obj<'py>,
    operation: &Dict<'py>,
    before: &Dict<'py>,
) -> PyResult<(Dict<'py>, bool)> {
    let prior = field(operation, "kind")?
        .eq("undo")?
        .then(|| undo(repo))
        .transpose()?;
    let former = match &prior {
        Some(snapshot) => snapshot.contains("dictionary")?,
        None => false,
    };
    Ok((impact_change(before, operation, prior.as_ref())?, former))
}

fn now(repo: &Obj<'_>) -> PyResult<f64> {
    repo.getattr("clock")?
        .call_method0("now")?
        .call_method0("timestamp")?
        .extract()
}

fn issue(repo: &Obj<'_>, user: &str, digest: &str, operation: &Dict<'_>) -> PyResult<String> {
    let py = repo.py();
    let receipt: String = py
        .import("secrets")?
        .call_method1("token_urlsafe", (24,))?
        .extract()?;
    let payload = fields!(py, "user" => user, "binding" => digest, "operation" => operation);
    let sealed = storage::seal_json(
        repo.getattr("global_key")?.extract()?,
        &payload,
        &format!("settings-impact{receipt}"),
        false,
    )?;
    let _lock = storage::lock(repo)?;
    let pending = repo.getattr("settings_previews")?.cast_into::<PyDict>()?;
    let clock = now(repo)?;
    let used = impact_expire(&pending, clock)?;
    if pending.len() >= MAX_PENDING || used.saturating_add(sealed.as_bytes().len()) > MAX_BYTES {
        return Err(PyValueError::new_err(
            "Слишком много ожидающих подтверждений: примените готовую правку или повторите позже",
        ));
    }
    pending.set_item(&receipt, (clock + TTL, sealed))?;
    Ok(receipt)
}

fn any_changes(changes: &Dict<'_>) -> PyResult<bool> {
    for (_, value) in changes.iter() {
        if value.is_truthy()? {
            return Ok(true);
        }
    }
    Ok(false)
}

type Preview<'py> = (Dict<'py>, Dict<'py>, Dict<'py>, String);

#[pyfunction]
fn impact_preview<'py>(
    repo: &Obj<'py>,
    user_id: &str,
    operation: &Dict<'py>,
) -> PyResult<Dict<'py>> {
    let preview =
        storage::snapshots::read(repo, |snap| compare_settings(snap, user_id, operation))?;
    // Release the snapshot before writing the audit entry or a receipt.
    impact_finish(repo, user_id, operation, preview)
}

fn compare_settings<'py>(
    snap: &Obj<'py>,
    user: &str,
    operation: &Dict<'py>,
) -> PyResult<Preview<'py>> {
    let py = snap.py();
    let module = py.import("cleaner.settings_impact")?;
    let runner = module.getattr("runner")?;
    let config = impact_snapshot(snap)?;
    let (proposed, former) = impact_changed(snap, operation, &config)?;
    let before = snap.call_method(
        "settings",
        (),
        Some(&fields!(py, "apply_suffixes" => false)),
    )?;
    let after = impact_defaults(&before, &proposed)?;
    let totals = super::super::impact_chats(
        snap,
        user,
        &before,
        &after,
        &module.getattr("restore")?,
        module.getattr("MIN_OWNERS")?.extract()?,
    )?;
    let examples = runner.call_method1("gold_examples", (snap, "tuning"))?;
    let comparable = PyList::empty(py);
    let state = py.import("cleaner.core.types")?.getattr("ChatState")?;
    'cases: for example in examples.try_iter()? {
        let example = example?;
        if example.getattr("strict_config")?.is_truthy()? {
            for settings in [&before, &after] {
                let synthetic = state.call1(("eval", PyBytes::new(py, &[0; 32])))?;
                let result =
                    super::super::trial(&synthetic, &example.getattr("text")?, settings, None)?;
                if result.0.is_none() {
                    continue 'cases;
                }
            }
        }
        comparable.append(example)?;
    }
    let classes = |settings: &Obj<'py>| {
        runner
            .call_method1("run", (&comparable, settings, vec!["1-3"], py.None()))?
            .get_item("1-3")?
            .getattr("classes")
    };
    let quality = module
        .getattr("rust")?
        .call_method1("eval_impact", (classes(&before)?, classes(&after)?))?;
    totals.set_item("quality", quality)?;
    totals.set_item("tuning_examples", comparable.len())?;
    totals.set_item("strict_skipped", examples.len()? - comparable.len())?;
    totals.set_item("former", former)?;
    let digest = binding(snap, &config, &before, &examples)?;
    Ok((totals, config, proposed, digest))
}

fn impact_finish<'py>(
    repo: &Obj<'py>,
    user: &str,
    operation: &Dict<'py>,
    preview: Preview<'py>,
) -> PyResult<Dict<'py>> {
    let (totals, original, proposed, digest) = preview;
    let changes = impact_listed(&original, &proposed)?;
    let kind = field(operation, "kind")?;
    let details = PyDict::new(repo.py());
    for (name, rows) in changes.iter() {
        details.set_item(name, rows.len()?)?;
    }
    if flag(operation, "import")? {
        details.set_item("kind", "import")?;
    } else {
        details.set_item("kind", &kind)?;
    }
    repo.call_method("audit", ("settings_previewed", user), Some(&details))?;
    totals.set_item("conflicts", impact_conflicts(&original, &proposed)?)?;
    let receipt = any_changes(&changes)?
        .then(|| issue(repo, user, &digest, operation))
        .transpose()?;
    totals.set_item("receipt", receipt)?;
    totals.set_item("kind", kind)?;
    totals.set_item("changes", changes)?;
    Ok(totals)
}

#[pyfunction]
fn impact_confirm<'py>(repo: &Obj<'py>, user_id: &str, receipt: &str) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let _lock = storage::lock(repo)?;
    let pending = repo.getattr("settings_previews")?.cast_into::<PyDict>()?;
    impact_expire(&pending, now(repo)?)?;
    let entry = pending
        .get_item(receipt)?
        .ok_or_else(|| PyValueError::new_err(STALE))?;
    let payload = storage::open_json(
        repo.getattr("global_key")?.extract()?,
        &entry.get_item(1)?,
        &format!("settings-impact{receipt}"),
    )?;
    if payload.get_item("user")?.ne(user_id)? {
        return Err(PyValueError::new_err("Предпросмотр недействителен"));
    }
    let operation = payload.get_item("operation")?.cast_into::<PyDict>()?;
    let added = storage::write(repo, || {
        let current = impact_snapshot(repo)?;
        let settings = repo.call_method(
            "settings",
            (),
            Some(&fields!(py, "apply_suffixes" => false)),
        )?;
        let examples = py
            .import("cleaner.eval.runner")?
            .call_method1("gold_examples", (repo, "tuning"))?;
        if payload
            .get_item("binding")?
            .ne(binding(repo, &current, &settings, &examples)?)?
        {
            return Err(PyValueError::new_err(STALE));
        }
        let (config, _) = impact_changed(repo, &operation, &current)?;
        let changes = impact_listed(&current, &config)?;
        if !any_changes(&changes)? {
            return Ok(PyList::empty(py));
        }
        impact_apply(
            repo,
            user_id,
            &config,
            &changes,
            flag(&operation, "import")?,
        )
    })?;
    pending.del_item(receipt)?;
    let destination = operation.call_method1("get", ("return",))?;
    if destination.is_truthy()? && !added.is_empty() && !flag(&destination, "focus")? {
        destination.set_item("focus", added.get_item(0)?)?;
    }
    Ok(destination)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(impact_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(impact_conflicts, m)?)?;
    m.add_function(wrap_pyfunction!(impact_changed, m)?)?;
    m.add_function(wrap_pyfunction!(impact_preview, m)?)?;
    m.add_function(wrap_pyfunction!(impact_confirm, m)?)?;
    Ok(())
}

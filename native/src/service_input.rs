//! Input lifecycle. Queue admission and worker execution belong to the
//! application. Job identifiers guard every asynchronous risk transition.
use super::{
    Dict, List, Obj, changed, extraction_meta, flag, metadata, record_models, record_spans, reject,
    replace, sanitize_report,
};
use pyo3::{
    exceptions::PyKeyError,
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};

#[pyfunction]
fn chat_layers<'py>(repo: &Obj<'py>, chat: &str) -> PyResult<Dict<'py>> {
    let choice = repo.call_method1("chat_layers", (chat,))?;
    let result = PyDict::new(repo.py());
    for (name, default) in repo
        .call_method0("layer_defaults")?
        .cast::<PyDict>()?
        .iter()
    {
        result.set_item(&name, choice.call_method1("get", (&name, default))?)?;
    }
    Ok(result)
}

#[pyfunction]
fn chat_set_layer(
    repo: &Obj<'_>,
    chat: &str,
    user: &str,
    layer: &str,
    enabled: bool,
    names: &Obj<'_>,
) -> PyResult<()> {
    let py = repo.py();
    if !names.contains(layer)? {
        return reject(py, "отключать можно только слои 4 и 5");
    }
    repo.call_method1("set_chat_layer", (chat, layer, enabled))?;
    repo.call_method(
        "audit",
        ("layer_changed", user, chat),
        Some(&fields!(py, "layer" => layer, "enabled" => enabled)),
    )?;
    Ok(())
}

#[pyfunction]
fn chat_live_layers<'py>(
    engines: &Obj<'py>,
    enabled: &Dict<'py>,
    names: Vec<String>,
    layers: &Obj<'py>,
) -> PyResult<(Obj<'py>, Vec<String>)> {
    let args = PyDict::new(engines.py());
    let mut ran = vec![];
    for name in names {
        if enabled.as_any().get_item(&name)?.is_truthy()? {
            args.set_item(&name, engines.call_method0(name.as_str())?)?;
            ran.push(name);
        }
    }
    Ok((layers.call((), Some(&args))?, ran))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn chat_queue_input<'py>(
    repo: &Obj<'py>,
    chat: &str,
    id: &str,
    text: &Obj<'py>,
    source: &str,
    strict: bool,
    upload: Option<(Dict<'py>, String, usize, bool)>,
    validate: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let service = py.import("cleaner.service")?;
    let meta = if let Some((meta, batch, position, raw)) = upload {
        if raw {
            meta.set_item("csv_raw", true)?;
        }
        if !batch.is_empty() {
            meta.set_item("batch", batch)?;
            meta.set_item("position", position)?;
        }
        meta
    } else {
        if !service.getattr("INPUT_SOURCES")?.contains(source)? {
            return reject(py, "неизвестный вид текста");
        }
        PyDict::new(py)
    };
    if strict {
        meta.set_item("strict_config", true)?;
    }
    let options = fields!(py, "source" => source, "status" => "queued", "meta" => meta);
    let item = service
        .getattr("Item")?
        .call((id, 0, "input", text, py.None()), Some(&options))?;
    repo.call_method(
        "add_item",
        (chat, item),
        Some(&fields!(py, "validate" => validate)),
    )
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn chat_extract<'py>(
    service: &Obj<'py>,
    chat: &str,
    item: &Obj<'py>,
    data: &Obj<'py>,
    filename: &str,
    all: bool,
    encoding: &str,
    progress: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let ingest = py.import("cleaner.ingest.extract")?;
    let failure = ingest.getattr("ExtractError")?;
    let engines = service.getattr("engines")?;
    if engines.is_none() {
        return Err(PyErr::from_value(
            failure.call1(("Разбор файлов не подключён",))?,
        ));
    }
    let kind = ingest.getattr("detect_kind")?.call1((filename, data))?;
    let strict = item.getattr("strict_config")?.is_truthy()?;
    if strict && !kind.eq("text")? {
        return Err(PyErr::from_value(
            failure.call1(("Для строгой очистки .env нужен текстовый файл",))?,
        ));
    }
    let limit = service.getattr("max_text_chars")?.extract::<usize>()?;
    // UTF-8/32, the BOM and at most three unused trailing bytes.
    if kind.eq("text")? && data.len()? > limit.saturating_mul(4).saturating_add(6) {
        let reason = format!("Файл слишком большой для текста до {limit} знаков");
        return Err(PyErr::from_value(
            py.import("cleaner.service")?
                .getattr("TextTooLong")?
                .call1((reason,))?,
        ));
    }
    let options = fields!(py, "ocr_all" => all);
    if !encoding.is_empty() {
        options.set_item("encoding", encoding)?;
    }
    if strict || flag(item.getattr("meta")?.cast::<PyDict>()?, "csv_raw")? {
        options.set_item("csv_raw", true)?;
    }
    let extracted = engines.call_method0("extractor")?.call_method(
        "extract",
        (filename, data, progress),
        Some(&options),
    )?;
    let text = extracted.getattr("text")?;
    service.call_method1("_check_length", (&text,))?;
    let meta = extraction_meta(item, &extracted, all)?;
    service.getattr("repo")?.call_method1(
        "set_item_original",
        (chat, item.getattr("id")?, &text, &meta),
    )?;
    replace(item, &fields!(py, "original" => text, "meta" => meta))
}

fn clean<'py>(
    state: &Obj<'py>,
    item: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = state.py();
    let args = fields!(py, "strict_config" => item.getattr("strict_config")?, "item_id" => item.getattr("id")?);
    py.import("cleaner.service")?.getattr("sanitize")?.call(
        (state, item.getattr("original")?, settings, layers),
        Some(&args),
    )
}

fn completed<'py>(
    item: &Obj<'py>,
    result: &Obj<'py>,
    settings: &Obj<'py>,
    ran: Option<&List<'py>>,
) -> PyResult<Obj<'py>> {
    let py = item.py();
    let meta = if ran.is_some() {
        metadata(item, &["error", "progress"])?
    } else {
        metadata(item, &["error", "retry_cancelled", "pattern_digest"])?
    };
    meta.call_method1(
        "update",
        (py.import("cleaner.service")?
            .getattr("_patterns")?
            .call1((settings,))?,),
    )?;
    let fields = fields!(py, "status" => "done", "meta" => &meta,
        "spans" => record_spans(&result.getattr("spans")?, false)?,
        "notices" => record_spans(&result.getattr("notices")?, true)?);
    if let Some(ran) = ran {
        meta.set_item("layers", ran)?;
        fields.set_item("sanitized", result.getattr("sanitized")?)?;
        fields.set_item(
            "model_spans",
            record_models(result.getattr("model_spans")?.cast::<PyList>()?)?,
        )?;
    }
    replace(item, &fields)
}

type Sanitized<'py> = (Obj<'py>, Bound<'py, PyTuple>, Dict<'py>);

#[pyfunction]
fn chat_sanitize_item<'py>(
    state: &Obj<'py>,
    item: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    ran: &List<'py>,
) -> PyResult<Sanitized<'py>> {
    let result = clean(state, item, settings, layers)?;
    let cached = result.getattr("model_spans")?.cast::<PyList>()?.to_tuple();
    let report = sanitize_report(
        &result,
        state.getattr("entities")?.cast::<PyDict>()?,
        item,
        ran,
    )?;
    Ok((
        completed(item, &result, settings, Some(ran))?,
        cached,
        report,
    ))
}

#[pyfunction]
fn chat_resume_input<'py>(
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    id: &str,
    enabled: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    let py = state.py();
    for item in items {
        if item.getattr("id")?.ne(id)? {
            continue;
        }
        let previous = item.getattr("sanitized")?;
        if item.getattr("status")?.ne("failed")?
            || previous.is_none()
            || !flag(item.getattr("meta")?.cast::<PyDict>()?, "retry_cancelled")?
        {
            return changed(py);
        }
        let cached = py
            .import("cleaner.service")?
            .getattr("_cached_layers")?
            .call1((&item, enabled))?
            .get_item(0)?;
        let result = clean(state, &item, settings, &cached)?;
        if result.getattr("leaks")?.is_truthy()?
            || result.getattr("blocked")?.is_truthy()?
            || result.getattr("blocked_surrogates")?.is_truthy()?
            || result.getattr("sanitized")?.ne(previous)?
        {
            return reject(py, "Правила изменились. Очистите текст заново.");
        }
        return completed(&item, &result, settings, None);
    }
    changed(py)
}

pub(super) fn input<'py>(repo: &Obj<'py>, chat: &str, id: &str, ready: bool) -> PyResult<Obj<'py>> {
    let item = repo.call_method1("item", (chat, id))?;
    if item.is_none() || item.getattr("kind")?.ne("input")? {
        return Err(PyKeyError::new_err(id.to_owned()));
    }
    if ready && item.getattr("status")?.ne("done")? {
        return reject(repo.py(), "текст ещё не очищен");
    }
    Ok(item)
}

#[pyfunction]
fn chat_retry_input(repo: &Obj<'_>, chat: &str, id: &str) -> PyResult<()> {
    let item = input(repo, chat, id, false)?;
    let message = "текст ещё обрабатывается";
    if matches!(
        item.getattr("status")?.extract::<&str>()?,
        "running" | "queued"
    ) {
        return reject(repo.py(), message);
    }
    if !item.getattr("original")?.is_truthy()? {
        return reject(
            repo.py(),
            "текст файла не был извлечён, а сам файл не хранится: загрузите его ещё раз",
        );
    }
    if !repo.call_method1("queue_item", (chat, id))?.is_truthy()? {
        return reject(repo.py(), message);
    }
    Ok(())
}

#[pyfunction]
fn chat_queue_risk<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    idle: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let repo = service.getattr("repo")?;
    input(&repo, chat, id, true)?;
    if service.getattr("engines")?.is_none() {
        return reject(repo.py(), "локальная модель не подключена");
    }
    let job = repo.call_method1("queue_risk", (chat, id, idle))?;
    if job.is_none() {
        return reject(repo.py(), "проверка уже идёт");
    }
    Ok(job)
}

#[pyfunction]
fn chat_run_risk(
    service: &Obj<'_>,
    chat: &str,
    id: &str,
    job: &str,
    serialize: &Obj<'_>,
) -> PyResult<Option<usize>> {
    let repo = service.getattr("repo")?;
    if !repo
        .call_method1(
            "set_item_risk_status",
            (chat, id, job, "running", ("queued",)),
        )?
        .is_truthy()?
    {
        return Ok(None);
    }
    let item = repo.call_method1("item", (chat, id))?;
    if item.is_none() {
        return Ok(None);
    }
    let text = item.getattr("sanitized")?;
    let guesses = service
        .getattr("engines")?
        .call_method0("risk")?
        .call1((text.extract::<Option<&str>>()?.unwrap_or_default(),))?;
    let stored = repo.call_method1(
        "set_item_risk",
        (chat, id, job, text, serialize.call1((&guesses,))?),
    )?;
    if stored.is_truthy()? {
        Ok(Some(guesses.len()?))
    } else {
        Ok(None)
    }
}

#[pyfunction]
fn chat_mark_reviewed(
    repo: &Obj<'_>,
    chat: &str,
    user: &str,
    id: &str,
    digest: &str,
) -> PyResult<()> {
    let item = input(repo, chat, id, false)?;
    if !repo
        .call_method1("mark_reviewed", (chat, id, digest))?
        .is_truthy()?
    {
        return reject(
            repo.py(),
            "Текст изменился после показа или ещё не очищен: проверьте его ещё раз",
        );
    }
    repo.call_method(
        "audit",
        ("reviewed", user, chat),
        Some(&fields!(repo.py(), "seq" => item.getattr("seq")?)),
    )?;
    Ok(())
}

#[pyfunction]
fn chat_cancelled(
    repo: &Obj<'_>,
    chat: &str,
    id: &str,
    kind: &str,
    args: &Obj<'_>,
    reason: &str,
) -> PyResult<()> {
    if kind == "risk" {
        let status = if reason.starts_with("Время ожидания") {
            "expired"
        } else if reason.starts_with("Отменено") {
            "cancelled"
        } else {
            "interrupted"
        };
        repo.call_method1(
            "set_item_risk_status",
            (chat, id, args.get_item(3)?, status, ("queued",)),
        )?;
    } else if !repo.call_method1("item", (chat, id))?.is_none() {
        repo.call_method(
            "set_item_status",
            (chat, id, "failed", reason),
            Some(&fields!(repo.py(), "cancelled" => kind == "text")),
        )?;
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_layers, m)?)?;
    m.add_function(wrap_pyfunction!(chat_set_layer, m)?)?;
    m.add_function(wrap_pyfunction!(chat_live_layers, m)?)?;
    m.add_function(wrap_pyfunction!(chat_queue_input, m)?)?;
    m.add_function(wrap_pyfunction!(chat_extract, m)?)?;
    m.add_function(wrap_pyfunction!(chat_sanitize_item, m)?)?;
    m.add_function(wrap_pyfunction!(chat_resume_input, m)?)?;
    m.add_function(wrap_pyfunction!(chat_retry_input, m)?)?;
    m.add_function(wrap_pyfunction!(chat_queue_risk, m)?)?;
    m.add_function(wrap_pyfunction!(chat_run_risk, m)?)?;
    m.add_function(wrap_pyfunction!(chat_mark_reviewed, m)?)?;
    m.add_function(wrap_pyfunction!(chat_cancelled, m)?)?;
    Ok(())
}

//! Admission of files, state transitions and error reporting. Exceptions
//! from external libraries may contain originals; never persist those strings.
use super::{Dict, List, Obj, input, mutation, replace};
use crate::storage::lock;
use pyo3::{
    exceptions::{PyException, PyKeyError},
    prelude::*,
    types::{PyDict, PyString, PyTuple},
};

#[pyfunction]
fn admitted<'py>(
    work: &Obj<'py>,
    args: &Bound<'py, PyTuple>,
    kwargs: &Dict<'py>,
    values: &Dict<'py>,
    kind: &str,
    supplied: Option<Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = work.py();
    let service = args.get_item(0)?;
    let user = values.as_any().get_item("user_id")?;
    let chat = values.as_any().get_item("chat_id")?;
    let local = service.getattr("_admission")?;
    let previous = py
        .import("builtins")?
        .call_method1("getattr", (&local, "current", py.None()))?;
    let reservation = match supplied {
        Some(reservation) if reservation.is_truthy()? => reservation,
        _ => {
            // Original text and working copy at four bytes per character,
            // plus two copies of the upload while the document is parsed.
            let upload = values
                .get_item("data")?
                .map(|v| v.len())
                .transpose()?
                .unwrap_or(0);
            let limit = service.getattr("max_text_chars")?.extract::<usize>()?;
            let bytes = upload
                .saturating_mul(2)
                .saturating_add(limit.saturating_mul(8));
            service
                .getattr("budget")?
                .call_method1("reserve", (&user, bytes))?
        }
    };
    local.setattr("current", (&reservation, user, chat, kind))?;
    let result = work.call(args, Some(kwargs));
    local.setattr("current", previous)?;
    reservation.call_method0("release_unused")?;
    result
}

pub(super) fn log_error(py: Python<'_>, context: &str, error: &PyErr) -> PyResult<()> {
    py.import("cleaner.service")?.getattr("log")?.call_method1(
        "error",
        (format!("{context}: %s"), error.get_type(py).name()?),
    )?;
    Ok(())
}

pub(super) fn audit_error(
    repo: &Obj<'_>,
    chat: &str,
    user: &str,
    stage: &str,
    err: &PyErr,
) -> PyResult<()> {
    let py = repo.py();
    let fields = fields!(py, "kind" => err.get_type(py).name()?, "stage" => stage);
    repo.call_method("audit", ("error", user, chat), Some(&fields))?;
    Ok(())
}

fn failed(repo: &Obj<'_>, chat: &str, id: &str, user: &str, error: &PyErr) -> PyResult<()> {
    let py = repo.py();
    let classes = py.import("cleaner.service")?;
    let reason = if error.matches(
        py,
        py.import("cleaner.ingest.extract")?
            .getattr("ExtractError")?,
    )? || error.matches(py, classes.getattr("DetectorError")?)?
        || error.matches(py, classes.getattr("TextTooLong")?)?
    {
        error.value(py).str()?.into_any()
    } else if error.matches(py, classes.getattr("StaleState")?)? {
        classes.getattr("_BUSY")?
    } else {
        classes.getattr("_INTERNAL")?
    };
    log_error(py, "обработка текста", error)?;
    match repo.call_method1("set_item_status", (chat, id, "failed", reason)) {
        Err(err) if err.is_instance_of::<PyKeyError>(py) => Ok(()),
        Err(err) => Err(err),
        Ok(_) => audit_error(repo, chat, user, "process", error),
    }
}

#[pyfunction]
fn validate_input(service: &Obj<'_>, chat: &str, validate: Option<&Obj<'_>>) -> PyResult<()> {
    if let Some(validate) = validate {
        validate.call0()?;
    }
    service.call_method1("require_no_transfer", (chat,))?;
    Ok(())
}

#[pyfunction]
fn add_text<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    text: &Obj<'py>,
    source: &str,
    strict: bool,
    validate: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    service.call_method1("_check_length", (text,))?;
    let id = mutation::uuid(py)?;
    let check = callback!(py, validate_input, service, chat, validate);
    let queued = input::chat_queue_input(&repo, chat, &id, text, source, strict, None, &check)?;
    service.call_method1(
        "_submit",
        (
            service.getattr("submit")?,
            service.getattr("process")?,
            chat,
            &id,
            user,
        ),
    )?;
    let item = repo.call_method1("item", (chat, &id))?;
    Ok(if item.is_none() { queued } else { item })
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn add_file<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    name: &str,
    data: &Obj<'py>,
    all: bool,
    strict: bool,
    batch: String,
    position: usize,
    encoding: &str,
    raw: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let ingest = py.import("cleaner.ingest.extract")?;
    service.call_method1("require_no_transfer", (chat,))?;
    let meta = PyDict::new(py);
    let preflight = || -> PyResult<()> {
        if !service.getattr("engines")?.is_none()
            && ingest
                .call_method1("detect_kind", (name, data))?
                .eq("pdf")?
        {
            let estimate = ingest.call_method1("estimate_pdf", (data, all))?;
            let details = PyDict::new(py);
            super::copy_attrs(&details, &estimate, &["pages", "ocr_pages", "minutes"])?;
            meta.set_item("progress", estimate.call_method0("summary")?)?;
            meta.set_item("estimate", details)?;
            estimate.call_method1("check", (service.getattr("max_text_chars")?,))?;
        }
        Ok(())
    };
    let refused = match preflight() {
        // An unreadable PDF gets its normal extraction error in the worker.
        Err(err) if err.matches(py, ingest.getattr("ExtractError")?)? => {
            (!meta.is_empty()).then_some(err)
        }
        Err(err) => return Err(err),
        Ok(()) => None,
    };
    let id = mutation::uuid(py)?;
    let check = callback!(py, validate_input, service, chat, py.None());
    let queued = input::chat_queue_input(
        &repo,
        chat,
        &id,
        &PyString::new(py, ""),
        "file",
        strict,
        Some((meta, batch, position, raw)),
        &check,
    )?;
    if let Some(err) = refused {
        failed(&repo, chat, &id, user, &err)?;
    } else {
        service.call_method1(
            "_submit",
            (
                service.getattr("file_submit")?,
                service.getattr("process")?,
                chat,
                &id,
                user,
                data,
                name,
                all,
                encoding,
            ),
        )?;
    }
    let item = repo.call_method1("item", (chat, &id))?;
    Ok(if item.is_none() { queued } else { item })
}

#[pyfunction]
fn progress(
    repo: &Obj<'_>,
    chat: &str,
    id: &str,
    model: &str,
    done: usize,
    total: usize,
) -> PyResult<()> {
    let prefix = if model.is_empty() {
        String::new()
    } else {
        format!("{model} ")
    };
    repo.call_method1(
        "set_item_progress",
        (chat, id, format!("{prefix}{done}/{total}")),
    )?;
    Ok(())
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn process_input<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    user: &str,
    data: Option<&Obj<'py>>,
    filename: &str,
    all: bool,
    encoding: &str,
) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let process = || -> PyResult<Option<Dict<'py>>> {
        let mut item = repo.call_method1("item", (chat, id))?;
        if item.is_none() {
            return Ok(None);
        }
        repo.call_method1("set_item_status", (chat, id, "running"))?;
        if let Some(data) = data {
            let report = callback!(py, progress, &repo, chat, id, "");
            item =
                input::chat_extract(service, chat, &item, data, filename, all, encoding, &report)?;
        }
        let text = item.getattr("original")?;
        service.call_method1("_check_length", (&text,))?;
        let (mut layers, ran): (Obj, List) =
            service.call_method1("_live_layers", (chat,))?.extract()?;
        let ner = layers.getattr("ner")?;
        if text.len()? >= 10_000 {
            let class = py.import("cleaner.core.detect.ner")?.getattr("NerLayer")?;
            if ner.is_instance(&class)? {
                let report = callback!(py, progress, &repo, chat, id);
                let worker = class.call1((ner.getattr("taggers")?, report))?;
                layers = replace(&layers, &fields!(py, "ner" => worker))?;
            }
        }
        // On contention replay model spans against the new snapshot, without
        // evaluating the models twice.
        let mut cache: Option<Bound<PyTuple>> = None;
        let (report, _) = mutation::apply(&repo, chat, None, |attempt| {
            let enabled = match &cache {
                None => layers.clone(),
                Some(hits) => py
                    .import("cleaner.service")?
                    .getattr("Layers")?
                    .call((), Some(&fields!(py, "cached" => hits)))?,
            };
            let (done, hits, report) = input::chat_sanitize_item(
                &attempt.state,
                &item,
                &attempt.settings,
                &enabled,
                &ran,
            )?;
            cache = Some(hits);
            attempt.updated.append(done)?;
            Ok(report)
        })?;
        Ok(Some(report))
    };
    let report = match process() {
        Ok(Some(report)) => report,
        Ok(None) => return Ok(()),
        Err(e)
            if e.is_instance_of::<PyKeyError>(py)
                && repo.call_method1("chat", (chat,))?.is_none() =>
        {
            return Ok(());
        }
        Err(e) if e.is_instance_of::<PyException>(py) => return failed(&repo, chat, id, user, &e),
        Err(e) => return Err(e),
    };
    repo.call_method("audit", ("sanitize", user, chat), Some(&report))?;
    let leaks = report.as_any().get_item("leaks")?;
    if leaks.is_truthy()? {
        repo.call_method(
            "audit",
            ("leak", user, chat),
            Some(&fields!(py, "count" => leaks)),
        )?;
    }
    Ok(())
}

#[pyfunction]
fn resume_input(service: &Obj<'_>, chat: &str, user: &str, id: &str) -> PyResult<()> {
    let repo = service.getattr("repo")?;
    {
        let _lock = lock(&repo)?;
        mutation::apply(&repo, chat, None, |attempt| {
            let enabled = service.call_method1("_enabled", (chat,))?;
            let item = input::chat_resume_input(
                &attempt.state,
                &attempt.items,
                &attempt.settings,
                id,
                enabled.cast::<PyDict>()?,
            )?;
            attempt.updated.append(item)
        })?;
    }
    repo.call_method(
        "audit",
        ("sanitize", user, chat),
        Some(&fields!(service.py(), "resumed" => true)),
    )?;
    Ok(())
}

#[pyfunction]
fn run_risk(service: &Obj<'_>, chat: &str, id: &str, user: &str, job: &str) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let serialize = py.import("cleaner.core.risk")?.getattr("to_dict")?;
    match input::chat_run_risk(service, chat, id, job, &serialize) {
        Ok(Some(n)) => {
            repo.call_method(
                "audit",
                ("risk_check", user, chat),
                Some(&fields!(py, "guesses" => n)),
            )?;
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(e)
            if e.is_instance_of::<PyKeyError>(py)
                && repo.call_method1("chat", (chat,))?.is_none() =>
        {
            Ok(())
        }
        Err(e) if e.is_instance_of::<PyException>(py) => {
            log_error(py, "проверка риска", &e)?;
            repo.call_method1(
                "set_item_risk_status",
                (chat, id, job, "failed", ("running",)),
            )?;
            audit_error(&repo, chat, user, "risk", &e)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn cancelled(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    id: &str,
    kind: &str,
    risk_job: &Obj<'_>,
    reason: &str,
) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let record = || -> PyResult<()> {
        input::chat_cancelled(&repo, chat, id, kind, risk_job, reason)?;
        let _lock = lock(&repo)?;
        if !repo.call_method1("chat", (chat,))?.is_none() {
            repo.call_method(
                "audit",
                ("job_cancelled", user, chat),
                Some(&fields!(py, "item_id" => id)),
            )?;
        }
        Ok(())
    };
    let status = record();
    // Let SSE report completion only after changing the stored status.
    service.getattr("live")?.call_method1("finish", (id,))?;
    match status {
        Err(e) if e.is_instance_of::<PyKeyError>(py) => Ok(()),
        result => result,
    }
}

#[pyfunction]
fn submit_reserved<'py>(
    service: &Obj<'py>,
    pool: &Obj<'py>,
    work: &Obj<'py>,
    args: &Bound<'py, PyTuple>,
    admission: &Obj<'py>,
) -> PyResult<()> {
    let py = service.py();
    let (reservation, user, chat, kind): (Obj, Obj, Obj, String) = admission.extract()?;
    let id = args.get_item(1)?;
    // In particular, do not retain file bytes or provider credentials in
    // the cancellation handler when the job has started running.
    let risk_job = if kind == "risk" {
        args.get_item(3)?
    } else {
        py.None().into_bound(py)
    };
    let cancel = callback!(py, cancelled, service, &chat, &user, &id, &kind, risk_job);
    let options = fields!(py, "user" => user, "chat" => chat, "item" => id, "kind" => kind, "cancelled" => &cancel);
    if let Err(error) =
        pool.call_method("submit_reserved", (work, args, reservation), Some(&options))
    {
        if error.is_instance_of::<PyException>(py) {
            cancel.call1(("Служба не приняла задание: повторите позже",))?;
        }
        return Err(error);
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(admitted, m)?)?;
    m.add_function(wrap_pyfunction!(submit_reserved, m)?)?;
    m.add_function(wrap_pyfunction!(add_text, m)?)?;
    m.add_function(wrap_pyfunction!(add_file, m)?)?;
    m.add_function(wrap_pyfunction!(process_input, m)?)?;
    m.add_function(wrap_pyfunction!(resume_input, m)?)?;
    m.add_function(wrap_pyfunction!(run_risk, m)?)?;
    Ok(())
}

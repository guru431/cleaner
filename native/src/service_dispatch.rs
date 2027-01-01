//! Dispatch a confirmed request. The transport is still the application's
//! injected HTTP adapter and learns only the context approved by the pipeline.
use super::{
    Dict, Obj, delivery,
    jobs::{audit_error, log_error},
    mutation, refused,
};
use crate::storage::lock;
use pyo3::{
    exceptions::{PyException, PyKeyError},
    prelude::*,
    types::{PyDict, PyList},
};

#[pyfunction]
fn require_idle(service: &Obj<'_>, chat: &str) -> PyResult<()> {
    service.call_method1("require_no_transfer", (chat,))?;
    Ok(())
}

#[pyfunction]
fn current<'py>(service: &Obj<'py>, chat: &str) -> PyResult<Obj<'py>> {
    service.call_method1("_connection", (chat,))
}

pub(crate) fn guard<'py>(
    service: &Obj<'py>,
    user: &str,
    provider: &Obj<'py>,
    model: &str,
    settings: &Obj<'py>,
    current: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    use delivery::check_queued_cloud;
    let py = service.py();
    let binding = provider.call_method0("binding")?;
    let policies = settings.getattr("policies")?.cast::<PyDict>()?.copy()?;
    Ok(callback!(
        py,
        check_queued_cloud,
        service,
        user,
        current,
        binding,
        model,
        policies
    ))
}

#[pyfunction]
fn send_chat<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    digest: &str,
    exclude: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    require_idle(service, chat)?;
    let (provider, model): (Obj, String) = current(service, chat)?.extract()?;
    let id = mutation::uuid(py)?;
    let (item, preview, sent, validate) = mutation::start(service, chat, &id, None, |attempt| {
        let (item, preview, sent) = delivery::chat_cloud_submission(
            service,
            chat,
            &id,
            &attempt.state,
            &attempt.items,
            &attempt.settings,
            &provider,
            &model,
            exclude,
            digest,
        )?;
        let current = callback!(py, current, service, chat);
        let validate = guard(
            service,
            user,
            &provider,
            &model,
            &attempt.settings,
            &current,
        )?;
        attempt.validate = Some(callback!(py, require_idle, service, chat));
        attempt.new.append(&item)?;
        Ok((item, preview, sent, validate))
    })?;
    let connection = py
        .import("cleaner.service")?
        .call_method1("link", (provider,))?;
    service.call_method1(
        "_submit",
        (
            service.getattr("send_submit")?,
            service.getattr("run_send")?,
            chat,
            id,
            user,
            preview.getattr("outgoing")?.getattr("context")?,
            connection,
            preview.getattr("in_request")?,
            py.None(),
            sent,
            validate,
            preview.getattr("elements")?,
        ),
    )?;
    Ok(item)
}

#[pyfunction]
fn ask_local<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    shown: Option<&str>,
    confirm: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    require_idle(service, chat)?;
    if service.getattr("engines")?.is_none() {
        return refused(py, "Локальная модель не подключена", "conflict");
    }
    let repo = service.getattr("repo")?;
    let classes = py.import("cleaner.service")?;
    let target = classes.call_method1("local_settings", (&repo,))?;
    if !classes
        .call_method1("is_loopback", (target.getattr("url")?,))?
        .is_truthy()?
        && !(confirm && shown.is_some_and(|s| !s.is_empty()))
    {
        return refused(
            py,
            "Подтвердите отправку оригиналов на указанный узел",
            "conflict",
        );
    }
    let ((item, messages), _) = mutation::apply(&repo, chat, None, |attempt| {
        let (item, messages) = delivery::chat_local_submission(
            service,
            &mutation::uuid(py)?,
            &attempt.state,
            &attempt.items,
            &attempt.settings,
            &target,
            shown,
        )?;
        attempt.validate = Some(callback!(py, require_idle, service, chat));
        attempt.new.append(&item)?;
        Ok((item, messages))
    })?;
    service.call_method1(
        "_submit",
        (
            service.getattr("submit")?,
            service.getattr("run_local")?,
            chat,
            item.getattr("id")?,
            user,
            messages,
            target,
        ),
    )?;
    Ok(item)
}

#[pyfunction]
fn run_local(
    service: &Obj<'_>,
    chat: &str,
    id: &str,
    user: &str,
    messages: &Obj<'_>,
    target: &Obj<'_>,
) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let classes = py.import("cleaner.service")?;
    let send = || -> PyResult<()> {
        repo.call_method1("set_item_status", (chat, id, "running"))?;
        let client = {
            let _lock = lock(&repo)?;
            service.call_method1("_require_active_sender", (user,))?;
            if classes
                .call_method1("local_settings", (&repo,))?
                .ne(target)?
            {
                return Err(PyErr::from_value(classes.getattr("DetectorError")?.call1(
                    ("Адрес или модель изменились. Подтвердите запрос заново.",),
                )?));
            }
            service.getattr("engines")?.call_method0("client")?
        };
        repo.call_method(
            "audit",
            ("local_answer", user, chat),
            Some(&fields!(py, "messages" => messages.len()?)),
        )?;
        let (text, truncated): (Obj, Obj) = client
            .call_method(
                "answer",
                (messages,),
                Some(&fields!(py, "max_tokens" => classes.getattr("LOCAL_ANSWER_TOKENS")?)),
            )?
            .extract()?;
        delivery::finish_local(&repo, chat, id, &text, &truncated)
    };
    let err = match send() {
        Ok(()) => return Ok(()),
        Err(e) if e.is_instance_of::<PyKeyError>(py) => return Ok(()),
        Err(e) if e.is_instance_of::<PyException>(py) => e,
        Err(e) => return Err(e),
    };
    let reason = if err.matches(py, classes.getattr("DetectorError")?)?
        || err.matches(py, classes.getattr("CompletionError")?)?
        || err.matches(py, classes.getattr("SendRefused")?)?
    {
        err.value(py).str()?.into_any()
    } else {
        classes.getattr("_SEND_INTERNAL")?
    };
    log_error(py, "ответ локальной модели", &err)?;
    match repo.call_method1(
        "finish_answer",
        (chat, id, "", "failed", fields!(py, "error" => reason)),
    ) {
        Err(e) if e.is_instance_of::<PyKeyError>(py) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => audit_error(&repo, chat, user, "local_answer", &err),
    }
}

#[pyfunction]
fn before_send(
    repo: &Obj<'_>,
    chat: &str,
    user: &str,
    live: &Obj<'_>,
    sent: Option<&Dict<'_>>,
    validate: Option<&Obj<'_>>,
) -> PyResult<()> {
    let _lock = lock(repo)?;
    delivery::chat_before_send(repo, chat, user, live, sent, validate, None)?;
    Ok(())
}

#[pyfunction]
fn on_open(
    repo: &Obj<'_>,
    chat: &str,
    live: &Obj<'_>,
    elements: Option<&Obj<'_>>,
    close: &Obj<'_>,
) -> PyResult<()> {
    live.call_method1("on_open", (close,))?;
    if let Some(elements) = elements {
        repo.call_method1("remember_request", (chat, elements))?;
    }
    Ok(())
}

fn send_error(
    repo: &Obj<'_>,
    chat: &str,
    user: &str,
    live: &Obj<'_>,
    err: PyErr,
) -> PyResult<(String, bool)> {
    let py = repo.py();
    let classes = py.import("cleaner.service")?;
    if err.matches(py, classes.getattr("cloud")?.getattr("LeakDetected")?)? {
        let details = fields!(py, "count" => err.value(py).getattr("count")?, "stage" => "send");
        repo.call_method("audit", ("leak", user, chat), Some(&details))?;
        return Ok((
            "В исходящем тексте найден оригинал: запрос не отправлен".to_owned(),
            false,
        ));
    }
    if err.matches(py, classes.getattr("SendRefused")?)? {
        if !live
            .getattr("cancel")?
            .call_method0("is_set")?
            .is_truthy()?
        {
            audit_error(repo, chat, user, "send", &err)?;
        }
        return Ok((err.value(py).str()?.extract()?, false));
    }
    if err.matches(py, classes.getattr("ProviderError")?)?
        || err.matches(py, classes.getattr("CompletionError")?)?
    {
        let status = py
            .import("builtins")?
            .call_method1("getattr", (err.value(py), "status", py.None()))?;
        let details =
            fields!(py, "kind" => err.get_type(py).name()?, "stage" => "send", "status" => status);
        repo.call_method("audit", ("error", user, chat), Some(&details))?;
        return Ok((err.value(py).str()?.extract()?, true));
    }
    log_error(py, "отправка", &err)?;
    audit_error(repo, chat, user, "send", &err)?;
    Ok((classes.getattr("_SEND_INTERNAL")?.extract()?, false))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn run_send<'py>(
    service: &Obj<'py>,
    chat: &str,
    id: &str,
    user: &str,
    context: &Obj<'py>,
    connection: &Obj<'py>,
    count: usize,
    local: Option<&Obj<'py>>,
    sent: Option<&Dict<'py>>,
    validate: Option<&Obj<'py>>,
    elements: Option<&Obj<'py>>,
) -> PyResult<()> {
    let py = service.py();
    let classes = py.import("cleaner.service")?;
    let repo = service.getattr("repo")?;
    let answers = service.getattr("live")?;
    let live = answers.call_method1("start", (id,))?;
    let mut snapshot = None;
    let mut send = || -> PyResult<(String, bool)> {
        if !service.getattr("budget")?.is_none()
            && repo.call_method1("item_status", (chat, id))?.eq("queued")?
        {
            repo.call_method1("set_item_status", (chat, id, "running"))?;
        }
        let state = repo.call_method1("load_state", (chat,))?.get_item(0)?;
        let settings = repo.call_method0("settings")?;
        snapshot = Some((state.clone(), settings.clone()));
        let outcome = PyDict::new(py);
        let options = fields!(py, "cancel" => live.getattr("cancel")?, "outcome" => &outcome);
        let stream = if let Some(get_client) = local {
            let messages = PyList::empty(py);
            for message in context.getattr("messages")?.try_iter()? {
                let message = message?;
                messages.append(fields!(py, "role" => message.getattr("role")?, "content" => message.getattr("text")?))?;
            }
            let client = {
                let _lock = lock(&repo)?;
                delivery::chat_before_send(&repo, chat, user, &live, sent, None, Some(get_client))?
                    .expect("local client requested")
            };
            options.set_item("max_tokens", classes.getattr("LOCAL_ANSWER_TOKENS")?)?;
            options.set_item("on_open", live.getattr("on_open")?)?;
            client.call_method("answer_stream", (messages,), Some(&options))?
        } else {
            options.set_item(
                "on_open",
                callback!(py, on_open, &repo, chat, &live, elements),
            )?;
            options.set_item(
                "before_send",
                callback!(py, before_send, &repo, chat, user, &live, sent, validate),
            )?;
            service.call_method(
                "cloud_send",
                (context, connection, state, settings),
                Some(&options),
            )?
        };
        delivery::read_answer(
            &live,
            &stream,
            service.getattr("max_text_chars")?.extract()?,
            &outcome,
            connection,
        )
    };
    let (error, aborted) = match send() {
        Ok(result) => result,
        Err(e)
            if e.is_instance_of::<PyKeyError>(py)
                && repo.call_method1("chat", (chat,))?.is_none() =>
        {
            answers.call_method1("finish", (id,))?;
            return Ok(());
        }
        Err(e) if e.is_instance_of::<PyException>(py) => send_error(&repo, chat, user, &live, e)?,
        Err(e) => return Err(e),
    };
    let text = live.call_method0("text")?;
    // SSE can publish the final event only after the row is persisted.
    let finished = delivery::finish_stream(&repo, chat, id, &text, &error, aborted);
    answers.call_method1("finish", (id,))?;
    if let Err(e) = finished
        && !e.is_instance_of::<PyKeyError>(py)
    {
        return Err(e);
    }
    if live
        .getattr("cancel")?
        .call_method0("is_set")?
        .is_truthy()?
    {
        let reason = live.getattr("reason")?;
        if !reason.is_truthy()? || reason.eq(classes.getattr("_STOPPED")?)? {
            repo.call_method(
                "audit",
                ("job_cancelled", user, chat),
                Some(&fields!(py, "item_id" => id)),
            )?;
        }
    }
    if local.is_none()
        && text.is_truthy()?
        && let Some((state, settings)) = snapshot
    {
        let restored = classes.call_method1("restore", (&state, text, settings))?;
        let counters = restored.getattr("counters")?.cast::<PyDict>()?.copy()?;
        counters.set_item("in_request", count)?;
        counters.set_item("label_style", state.getattr("label_style")?)?;
        for key in ["provider", "model"] {
            counters.set_item(key, sent.map(|s| s.get_item(key)).transpose()?.flatten())?;
        }
        repo.call_method("audit", ("restore", user, chat), Some(&counters))?;
    }
    Ok(())
}

#[pyfunction]
fn stop_answer(service: &Obj<'_>, chat: &str, id: &str) -> PyResult<()> {
    let repo = service.getattr("repo")?;
    let live = {
        let _lock = lock(&repo)?;
        delivery::chat_stop_target(service, chat, id)?
    };
    let sender = service.getattr("send_submit")?;
    if sender.hasattr("__self__")? {
        let pool = sender.getattr("__self__")?;
        if pool.hasattr("cancel_item")?
            && pool.call_method1("cancel_item", (chat, id))?.is_truthy()?
        {
            return Ok(());
        }
    }
    live.call_method1(
        "stop",
        (service
            .py()
            .import("cleaner.service")?
            .getattr("_STOPPED")?,),
    )?;
    Ok(())
}

#[pyfunction]
fn stop_chat(service: &Obj<'_>, chat: &str, answers: Option<&Obj<'_>>) -> PyResult<()> {
    let active = service.getattr("live")?;
    let selected = match answers {
        Some(answers) => answers.clone(),
        None => service
            .getattr("repo")?
            .call_method1("running_answers", (chat,))?,
    };
    for id in selected.try_iter()? {
        let live = active.call_method1("get", (id?,))?;
        if !live.is_none() {
            live.call_method1("stop", ("Чат удалён",))?;
        }
    }
    Ok(())
}

#[pyfunction]
fn delete_chat(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    via: Option<&str>,
    gold: bool,
    shown: Option<&str>,
    cleanup: Option<&str>,
) -> PyResult<()> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let removed = {
        let _lock = lock(&repo)?;
        delivery::chat_delete_rows(&repo, chat, user, via, gold, shown, cleanup)?
    };
    let Some((answers, mut count)) = removed else {
        return Ok(());
    };
    // Connection closers may wait on the job being stopped. No DB lock here.
    service.call_method1("stop_chat", (chat, answers))?;
    for name in ["submit", "file_submit", "send_submit"] {
        let submit = service.getattr(name)?;
        if submit.hasattr("__self__")? {
            let pool = submit.getattr("__self__")?;
            if pool.hasattr("cancel_chat")? {
                pool.call_method1("cancel_chat", (chat,))?;
            }
        }
    }
    let details = PyDict::new(py);
    match repo.call_method1("finish_deletion", (chat, count)) {
        Ok(wal) if wal.eq("deferred")? => details.set_item("wal", wal)?,
        Ok(_) => {}
        Err(e)
            if e.matches(
                py,
                py.import("cleaner.storage.repo")?
                    .getattr("CheckpointBusy")?,
            )? =>
        {
            count = e.value(py).getattr("gold_count")?.extract()?;
            log_error(py, "удаление чата", &e)?;
            audit_error(&repo, chat, user, "delete", &e)?;
        }
        Err(e) => return Err(e),
    }
    if let Some(via) = via.filter(|s| !s.is_empty()) {
        details.set_item("via", via)?;
    }
    if count > 0 {
        details.set_item(if gold { "gold" } else { "gold_kept" }, count)?;
    }
    repo.call_method("audit", ("chat_deleted", user, chat), Some(&details))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(stop_answer, m)?)?;
    m.add_function(wrap_pyfunction!(stop_chat, m)?)?;
    m.add_function(wrap_pyfunction!(send_chat, m)?)?;
    m.add_function(wrap_pyfunction!(ask_local, m)?)?;
    m.add_function(wrap_pyfunction!(run_local, m)?)?;
    m.add_function(wrap_pyfunction!(run_send, m)?)?;
    m.add_function(wrap_pyfunction!(delete_chat, m)?)?;
    Ok(())
}

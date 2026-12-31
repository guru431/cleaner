//! Studio preview and idempotent acceptance. The client never supplies
//! outbound messages at send time, only the authenticated preview receipt.
use super::{Dict, Obj, required, studio_preview, studio_rule_check};
use crate::{
    crypto,
    service::{delivery::answer, pending_answer, refused},
};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};

const INVALID: &str = "Предпросмотр недействителен";
const CHANGED: &str = "Подключение или слои изменились: проверьте запрос ещё раз";

#[pyfunction]
fn studio_provider<'py>(
    repo: &Obj<'py>,
    key: &Obj<'py>,
    model: Option<&str>,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let py = repo.py();
    let access = key.getattr("upstream")?;
    let Some(id) = access
        .extract::<Option<&str>>()?
        .and_then(|s| s.strip_prefix("provider:"))
    else {
        return no_provider(py);
    };
    let provider = repo.call_method1("provider", (id,))?;
    if provider.is_none() || !provider.getattr("enabled")?.is_truthy()? {
        return no_provider(py);
    }
    let models = provider.call_method1("allowed_models", (key.getattr("models")?,))?;
    if let Some(model) = model
        && !models.contains(model)?
    {
        return refused(py, "Модель недоступна этому ключу Cleaner", "conflict");
    }
    Ok((provider, models))
}

fn no_provider<T>(py: Python<'_>) -> PyResult<T> {
    refused(
        py,
        "Для подключения Studio нужен ключ Cleaner с доступом к облачному подключению",
        "conflict",
    )
}

#[pyfunction]
fn studio_input(messages: &Bound<'_, PyList>, limit: usize, local: bool) -> PyResult<()> {
    let py = messages.py();
    let mut length = 0;
    let mut first = None;
    for message in messages {
        length += message.get_item("content")?.len()?;
        if length > limit {
            return too_long(py, &format!("текст длиннее {limit} знаков"));
        }
        let role = message.get_item("role")?;
        if first.is_none() && !role.eq("system")? {
            first = Some(role.eq("user")?);
        }
    }
    if !local && first != Some(true) {
        return refused(
            py,
            "Первым сообщением после инструкции должен быть вопрос",
            "conflict",
        );
    }
    Ok(())
}

fn too_long<T>(py: Python<'_>, message: &str) -> PyResult<T> {
    Err(PyErr::from_value(
        py.import("cleaner.service")?
            .getattr("TextTooLong")?
            .call1((message,))?,
    ))
}

#[pyfunction]
fn studio_apply_rules(
    messages: &Bound<'_, PyList>,
    state: &Obj<'_>,
    settings: &Obj<'_>,
    rules: Vec<Dict<'_>>,
    kinds: &Obj<'_>,
    ranks: &Dict<'_>,
    ops: &Obj<'_>,
) -> PyResult<()> {
    let py = state.py();
    let policies = settings.getattr("policies")?;
    let level = |kind: &Obj<'_>| -> PyResult<u8> {
        let policy = policies.call_method1("get", (kind,))?;
        ranks.call_method1("get", (policy, 0))?.extract()
    };
    let texts = messages
        .iter()
        .map(|msg| msg.get_item("content")?.extract())
        .collect::<PyResult<_>>()?;
    let mut applicable = vec![];
    let mut checks = vec![];
    for rule in &rules {
        let value = required(rule, "value")?;
        let kind = if required(rule, "action")?.eq("mask")? {
            let raw = required(rule, "type")?;
            Some(if raw.is_truthy()? {
                kinds.call1((raw,))?
            } else {
                kinds.call1(("TERM",))?
            })
        } else {
            None
        };
        checks.push((value.extract()?, kind.as_ref().map(level).transpose()?));
        applicable.push((value, kind));
    }
    let mut entities = vec![];
    for (_, entity) in state.getattr("entities")?.cast::<PyDict>()?.iter() {
        entities.push((
            level(&entity.getattr("type")?)?,
            entity.getattr("forms")?.extract()?,
        ));
    }
    if let Some(reason) = studio_rule_check(py, texts, checks, entities) {
        let message = if reason == "missing" {
            "Фрагмента для правки нет в текущем запросе"
        } else {
            "Правка ослабляет политику найденного типа: выберите более строгий тип"
        };
        return refused(py, message, "conflict");
    }
    for (value, kind) in applicable {
        if let Some(kind) = kind {
            ops.call_method1("mask", (state, value, kind))?;
        } else {
            ops.call_method1("unmask", (state, value))?;
        }
    }
    Ok(())
}

fn timestamp(repo: &Obj<'_>) -> PyResult<f64> {
    repo.getattr("clock")?
        .call_method0("now")?
        .call_method0("timestamp")?
        .extract()
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn studio_issue<'py>(
    service: &Obj<'py>,
    chat: &str,
    key: &Obj<'py>,
    messages: &Bound<'py, PyList>,
    recipient: &Obj<'py>,
    prepared: Option<&Obj<'py>>,
    model: &str,
    ran: &Obj<'py>,
    limit: Option<usize>,
) -> PyResult<Dict<'py>> {
    let py = service.py();
    let api = py.import("cleaner.integration")?;
    let repo = service.getattr("repo")?;
    let payload = PyDict::new(py);
    payload.set_item("key", key.getattr("id")?)?;
    // Called by commit_chat inside its write transaction. An oversize
    // receipt rolls back both the table of replacements and its version.
    let version = repo
        .call_method1("chat_version", (chat,))?
        .extract::<i64>()?;
    payload.set_item("version", version + 1)?;
    payload.set_item(
        "expires",
        timestamp(&repo)? + api.getattr("RECEIPT_SECONDS")?.extract::<f64>()?,
    )?;
    payload.set_item("messages", messages)?;
    if let Some(result) = prepared {
        let snapshot = PyDict::new(py);
        for layer in api.getattr("LAYERS")?.try_iter()? {
            let layer = layer?;
            snapshot.set_item(&layer, ran.contains(&layer)?)?;
        }
        let outgoing = result.get_item(0)?;
        payload.set_item("provider", recipient.call_method0("binding")?)?;
        payload.set_item("model", model)?;
        payload.set_item("cached", result.get_item(1)?)?;
        payload.set_item(
            "digest",
            outgoing.getattr("context")?.call_method0("digest")?,
        )?;
        payload.set_item("deliverable", outgoing.getattr("sendable")?)?;
        payload.set_item("layer_snapshot", snapshot)?;
    } else {
        payload.set_item("mode", "local")?;
        payload.set_item(
            "local",
            service.call_method1("_local_binding", (recipient,))?,
        )?;
    }
    let secret = repo.call_method1("chat_secret", (chat,))?;
    let receipt = api.getattr("_receipt")?.call1((secret, chat, &payload))?;
    if let Some(max) = limit
        && receipt.len()? > max
    {
        let message = if prepared.is_none() {
            "Локальная квитанция превышает предел отправки: сократите историю запроса"
        } else {
            "Облачная квитанция превышает предел отправки: сократите историю запроса"
        };
        return too_long(py, message);
    }
    let expires = api.getattr("_expires_at")?.call1((&payload,))?;
    if let Some(result) = prepared {
        return studio_preview(
            &result.get_item(0)?,
            result.get_item(2)?.cast::<PyList>()?,
            receipt.extract()?,
            expires.extract()?,
        );
    }
    let config = recipient.getattr("config")?;
    let destination = PyDict::new(py);
    destination.set_item("url", config.getattr("base_url")?)?;
    destination.set_item("model", config.getattr("model")?)?;
    let output = PyDict::new(py);
    output.set_item("receipt", receipt)?;
    output.set_item("expires_at", expires)?;
    output.set_item("deliverable", true)?;
    output.set_item("messages", messages)?;
    output.set_item("counts", PyDict::new(py))?;
    output.set_item("replacements", PyList::empty(py))?;
    output.set_item("blocked", 0)?;
    output.set_item("leaks", 0)?;
    output.set_item("destination", destination)?;
    output.set_item("route", "local")?;
    output.set_item("originals", true)?;
    Ok(output)
}

#[pyfunction]
fn studio_send<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    key: &Obj<'py>,
    receipt: &str,
    local: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let secret = repo.call_method1("chat_secret", (chat,))?;
    let Ok((raw, fingerprint)) =
        crypto::open_receipt(secret.extract()?, receipt, &format!("request:{chat}"))
    else {
        let message = if local {
            INVALID
        } else {
            "Предпросмотр недействителен: проверьте запрос ещё раз"
        };
        return refused(py, message, "receipt_invalid");
    };
    let json = py.import("json")?;
    let payload = match json.call_method1("loads", (PyBytes::new(py, &raw),)) {
        Ok(value) if value.is_instance_of::<PyDict>() => value.cast_into::<PyDict>()?,
        _ => return refused(py, INVALID, "receipt_invalid"),
    };
    drop(raw);
    let route = payload.get_item("mode")?;
    let is_local = route
        .as_ref()
        .is_some_and(|s| s.extract::<&str>().ok() == Some("local"));
    let Some(owner) = payload.get_item("key")? else {
        return refused(py, INVALID, "receipt_invalid");
    };
    if owner.ne(key.getattr("id")?)? || (local && !is_local) {
        return refused(py, INVALID, "receipt_invalid");
    }
    let Some(expires) = payload
        .get_item("expires")?
        .and_then(|v| v.extract::<f64>().ok())
        .filter(|v| v.is_finite())
    else {
        return refused(py, INVALID, "receipt_invalid");
    };
    if expires <= timestamp(&repo)? {
        return refused(
            py,
            "Предпросмотр истёк: проверьте запрос ещё раз",
            "receipt_expired",
        );
    }
    if !local && route.is_some() {
        return refused(
            py,
            "Локальный предпросмотр нельзя отправить в облако",
            "receipt_invalid",
        );
    }
    // A replay of this key's accepted receipt must not dispatch another
    // answer. Only the authenticated fingerprint, never its spelling, is stored.
    let options = PyDict::new(py);
    options.set_item("source", if local { "local" } else { "api" })?;
    let accepted = || repo.call_method("accepted_request", (chat, &fingerprint), Some(&options));
    let existing = accepted()?;
    if !existing.is_none() {
        return Ok(existing);
    }
    if !local
        && !payload
            .get_item("deliverable")?
            .is_some_and(|v| v.extract::<bool>().unwrap_or(false))
    {
        return refused(
            py,
            "Предпросмотр не разрешал отправку: проверьте запрос ещё раз",
            "receipt_blocked",
        );
    }
    let dispatch = if local {
        service.call_method1("_send_local_prepared", (chat, user, payload, &fingerprint))
    } else {
        service.call_method1("_send_prepared", (chat, user, key, payload, &fingerprint))
    };
    let item = match dispatch {
        Ok(item) => item,
        Err(err) => {
            let classes = py.import("cleaner.service")?;
            if err
                .value(py)
                .is_instance(&classes.getattr("EditRefused")?)?
                || err.value(py).is_instance(&classes.getattr("StaleState")?)?
            {
                // A concurrent request can win between lookup and COMMIT.
                let existing = accepted()?;
                if !existing.is_none() {
                    return Ok(existing);
                }
            }
            return Err(err);
        }
    };
    let id = item.getattr("id")?;
    let status = repo.call_method1("item_status", (chat, &id))?;
    let status = if status.is_truthy()? {
        status
    } else {
        item.getattr("status")?
    };
    Ok(PyTuple::new(py, [id, status])?.into_any())
}

#[pyfunction]
fn studio_layers(service: &Obj<'_>, chat: &str, payload: &Dict<'_>) -> PyResult<()> {
    let active = service.call_method1("_enabled", (chat,))?;
    if !payload
        .call_method1("get", ("layer_snapshot",))?
        .eq(active)?
    {
        return refused(service.py(), CHANGED, "receipt_changed");
    }
    Ok(())
}

#[pyfunction]
fn studio_local_client<'py>(
    service: &Obj<'py>,
    user: &str,
    payload: &Dict<'py>,
    queued: bool,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let changed = "Локальное подключение изменилось: проверьте запрос ещё раз";
    if queued {
        service.call_method1("_require_active_key", (required(payload, "key")?, user))?;
    }
    let client = match service.call_method0("_local_client") {
        Err(err)
            if queued
                && err
                    .value(py)
                    .is_instance(&py.import("cleaner.service")?.getattr("DetectorError")?)? =>
        {
            return refused(py, changed, "receipt_changed");
        }
        result => result?,
    };
    if required(payload, "local")?.ne(service.call_method1("_local_binding", (&client,))?)? {
        let message = if queued {
            changed
        } else {
            "Локальное подключение или предпросмотр изменились: проверьте запрос ещё раз"
        };
        return refused(py, message, "receipt_changed");
    }
    Ok(client)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn studio_answer<'py>(
    service: &Obj<'py>,
    id: &str,
    payload: &Dict<'py>,
    fingerprint: &str,
    items: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    provider: Option<&Obj<'py>>,
    model: &str,
) -> PyResult<(Obj<'py>, Option<Obj<'py>>, usize)> {
    let py = service.py();
    if pending_answer(items, None)? {
        return refused(py, "Предыдущий ответ ещё идёт", "answer_pending");
    }
    let meta = PyDict::new(py);
    meta.set_item("model", model)?;
    meta.set_item("receipt_hash", fingerprint)?;
    let Some(provider) = provider else {
        return Ok((answer(py, id, "local", "running", &meta)?, None, 0));
    };
    let layers = py.import("cleaner.service")?.getattr("Layers")?.call0()?;
    let result = service.call_method1(
        "_build_request",
        (
            state,
            settings,
            required(payload, "messages")?,
            provider,
            model,
            layers,
            required(payload, "cached")?,
        ),
    )?;
    let outgoing = result.get_item(0)?;
    let context = outgoing.getattr("context")?;
    if context
        .call_method0("digest")?
        .ne(required(payload, "digest")?)?
        || !outgoing.getattr("sendable")?.is_truthy()?
    {
        return refused(
            py,
            "Запрос изменился или заблокирован: проверьте его ещё раз",
            "receipt_changed",
        );
    }
    let count = result.get_item(2)?.len()?;
    meta.set_item("provider", provider.getattr("name")?)?;
    meta.set_item("in_request", count)?;
    Ok((
        answer(py, id, "api", "running", &meta)?,
        Some(context),
        count,
    ))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(studio_provider, m)?)?;
    m.add_function(wrap_pyfunction!(studio_input, m)?)?;
    m.add_function(wrap_pyfunction!(studio_apply_rules, m)?)?;
    m.add_function(wrap_pyfunction!(studio_issue, m)?)?;
    m.add_function(wrap_pyfunction!(studio_send, m)?)?;
    m.add_function(wrap_pyfunction!(studio_layers, m)?)?;
    m.add_function(wrap_pyfunction!(studio_local_client, m)?)?;
    m.add_function(wrap_pyfunction!(studio_answer, m)?)?;
    Ok(())
}

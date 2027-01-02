//! Studio preview and idempotent acceptance. The client never supplies
//! outbound messages at send time, only the authenticated preview receipt.
use super::{Dict, Obj, required, studio_preview, studio_rule_check};
use crate::{
    crypto,
    service::{callback, delivery::answer, dispatch, fields, mutation, pending_answer, refused},
};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PyTuple},
};
use sha2::{Digest, Sha256};

const INVALID: &str = "Предпросмотр недействителен";
const RECEIPT_SECONDS: u32 = 600;
const CHANGED: &str = "Подключение или слои изменились: проверьте запрос ещё раз";

#[pyfunction]
fn studio_receipt(secret: &[u8], chat_id: &str, payload: &Dict<'_>) -> PyResult<String> {
    let raw = zeroize::Zeroizing::new(crate::gateway::encode_json(payload)?);
    payload
        .py()
        .detach(|| crypto::seal_receipt(secret, &raw, &format!("request:{chat_id}")))
        .map_err(|_| pyo3::exceptions::PyValueError::new_err(INVALID))
}

fn local_client<'py>(service: &Obj<'py>) -> PyResult<Obj<'py>> {
    let engines = service.getattr("engines")?;
    if engines.is_none() {
        return refused(service.py(), "Локальная модель не подключена", "conflict");
    }
    // Revalidate the local destination on every preview and dispatch.
    engines.call_method0("client")
}

#[pyfunction]
fn studio_local_binding(client: &Obj<'_>) -> PyResult<String> {
    let py = client.py();
    let config = py
        .import("dataclasses")?
        .call_method1("asdict", (client.getattr("config")?,))?;
    let text = py.import("json")?.call_method(
        "dumps",
        (config,),
        Some(&fields!(py, "sort_keys" => true)),
    )?;
    Ok(format!(
        "{:x}",
        Sha256::digest(text.extract::<&str>()?.as_bytes())
    ))
}

#[pyfunction]
fn clean<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    text: &Obj<'py>,
    hits: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = state.py();
    let pipeline = py.import("cleaner.core.pipeline")?;
    let enabled = match hits {
        Some(hits) => pipeline
            .getattr("Layers")?
            .call((), Some(&fields!(py, "cached" => hits)))?,
        None => layers.clone(),
    };
    pipeline.call_method1("sanitize", (state, text, settings, enabled))
}

#[pyfunction]
fn studio_build<'py>(
    state: &Obj<'py>,
    settings: &Obj<'py>,
    messages: Vec<Dict<'py>>,
    provider: &Obj<'py>,
    model: &str,
    layers: &Obj<'py>,
    cached: Option<Vec<Vec<Dict<'py>>>>,
) -> PyResult<Bound<'py, PyTuple>> {
    let py = state.py();
    let types = py.import("cleaner.core.types")?;
    let pipeline = py.import("cleaner.core.pipeline")?;
    let cleaner = callback!(py, clean, state, settings, layers);
    let (turns, models, replacements, blocked) = super::studio_turns(
        messages,
        state,
        &cleaner,
        &pipeline.getattr("Turn")?,
        &types.getattr("Span")?,
        &types.getattr("EntityType")?,
        cached,
    )?;
    let outgoing = pipeline.call_method1(
        "build_outgoing",
        (state, turns, settings, provider.getattr("id")?, model),
    )?;
    outgoing.setattr(
        "blocked",
        blocked.max(outgoing.getattr("blocked")?.extract()?),
    )?;
    PyTuple::new(
        py,
        [
            outgoing,
            PyList::new(py, models)?.into_any(),
            PyList::new(py, replacements)?.into_any(),
        ],
    )
}

#[pyfunction]
#[pyo3(signature=(repo, key, model=None))]
pub(crate) fn studio_provider<'py>(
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
    let repo = service.getattr("repo")?;
    let payload = PyDict::new(py);
    payload.set_item("key", key.getattr("id")?)?;
    // Called by commit_chat inside its write transaction. An oversize
    // receipt rolls back both the table of replacements and its version.
    let version = repo
        .call_method1("chat_version", (chat,))?
        .extract::<i64>()?;
    payload.set_item("version", version + 1)?;
    payload.set_item("expires", timestamp(&repo)? + f64::from(RECEIPT_SECONDS))?;
    payload.set_item("messages", messages)?;
    if let Some(result) = prepared {
        let snapshot = PyDict::new(py);
        for layer in crate::service::LAYERS {
            snapshot.set_item(layer, ran.contains(layer)?)?;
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
        payload.set_item("local", studio_local_binding(recipient)?)?;
    }
    let secret = repo.call_method1("chat_secret", (chat,))?;
    let receipt = studio_receipt(secret.extract()?, chat, &payload)?;
    if let Some(max) = limit
        && receipt.len() > max
    {
        let message = if prepared.is_none() {
            "Локальная квитанция превышает предел отправки: сократите историю запроса"
        } else {
            "Облачная квитанция превышает предел отправки: сократите историю запроса"
        };
        return too_long(py, message);
    }
    let dt = py.import("datetime")?;
    let expires = dt
        .getattr("datetime")?
        .call_method1(
            "fromtimestamp",
            (
                required(&payload, "expires")?,
                dt.getattr("timezone")?.getattr("utc")?,
            ),
        )?
        .call_method0("isoformat")?;
    if let Some(result) = prepared {
        return studio_preview(
            &result.get_item(0)?,
            result.get_item(2)?.cast::<PyList>()?,
            &receipt,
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
    // A replay above does not need another place in the queue.
    let dispatch = crate::service::admit(
        service,
        chat,
        user,
        if local { "local" } else { "send" },
        0,
        None,
        || {
            studio_dispatch(
                service,
                chat,
                user,
                (!local).then_some(key),
                &payload,
                &fingerprint,
            )
        },
    );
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
    let client = match local_client(service) {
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
    if required(payload, "local")?.ne(studio_local_binding(&client)?)? {
        let message = if queued {
            changed
        } else {
            "Локальное подключение или предпросмотр изменились: проверьте запрос ещё раз"
        };
        return refused(py, message, "receipt_changed");
    }
    Ok(client)
}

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

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn issue_inside_commit<'py>(
    out: &Dict<'py>,
    service: &Obj<'py>,
    chat: &str,
    key: &Obj<'py>,
    messages: &Bound<'py, PyList>,
    recipient: &Obj<'py>,
    prepared: Option<&Obj<'py>>,
    model: &str,
    ran: &Obj<'py>,
    limit: Option<usize>,
) -> PyResult<()> {
    let preview = studio_issue(
        service, chat, key, messages, recipient, prepared, model, ran, limit,
    )?;
    out.update(preview.as_mapping())
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn studio_prepare<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    key: &Obj<'py>,
    messages: &Bound<'py, PyList>,
    model: Option<&str>,
    rules: Vec<Dict<'py>>,
    limit: Option<usize>,
) -> PyResult<Dict<'py>> {
    crate::service::admit(service, chat, user, "text", 0, None, || {
        prepare_request(service, chat, user, key, messages, model, rules, limit)
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_request<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    key: &Obj<'py>,
    messages: &Bound<'py, PyList>,
    model: Option<&str>,
    rules: Vec<Dict<'py>>,
    limit: Option<usize>,
) -> PyResult<Dict<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    studio_input(
        messages,
        service.getattr("max_text_chars")?.extract()?,
        model.is_none(),
    )?;
    let (recipient, layers, ran) = if let Some(model) = model {
        let (provider, _) = studio_provider(&repo, key, Some(model))?;
        let (layers, ran): (Obj, Obj) = service.call_method1("_live_layers", (chat,))?.extract()?;
        (provider, layers, ran)
    } else {
        (
            local_client(service)?,
            py.None().into_bound(py),
            PyTuple::empty(py).into_any(),
        )
    };
    let (preview, _) = mutation::apply(&repo, chat, None, |attempt| {
        let preview = PyDict::new(py);
        let prepared = if let Some(model) = model {
            let build = |cache: Option<Obj<'py>>| {
                service.call_method1(
                    "_build_request",
                    (
                        &attempt.state,
                        &attempt.settings,
                        messages,
                        &recipient,
                        model,
                        &layers,
                        cache,
                    ),
                )
            };
            let cache = if rules.is_empty() {
                None
            } else {
                // Discover more restrictive policies before applying a manual mask.
                let discovered = build(None)?;
                let kinds = py.import("cleaner.core.types")?;
                studio_apply_rules(
                    messages,
                    &attempt.state,
                    &attempt.settings,
                    rules.clone(),
                    &kinds.getattr("EntityType")?,
                    kinds.getattr("STRICTNESS")?.cast::<PyDict>()?,
                    py.import("cleaner.core.entities.ops")?.as_any(),
                )?;
                Some(discovered.get_item(1)?)
            };
            Some(build(cache)?)
        } else {
            None
        };
        attempt.validate = Some(callback!(
            py,
            issue_inside_commit,
            &preview,
            service,
            chat,
            key,
            messages,
            &recipient,
            prepared,
            model.unwrap_or_default(),
            &ran,
            limit
        ));
        Ok(preview)
    })?;
    let details = fields!(py, "messages" => messages.len());
    if model.is_some() {
        details.set_item("layers", ran)?;
    } else {
        details.set_item("route", "local")?;
    }
    repo.call_method("audit", ("request_prepared", user, chat), Some(&details))?;
    Ok(preview)
}

#[pyfunction]
fn current_provider<'py>(
    service: &Obj<'py>,
    user: &str,
    key: &str,
    model: &str,
) -> PyResult<(Obj<'py>, String)> {
    let active = service.call_method1("_require_active_key", (key, user))?;
    let (provider, _) = studio_provider(&service.getattr("repo")?, &active, Some(model))?;
    Ok((provider, model.to_owned()))
}

#[pyfunction]
fn before_accept(service: &Obj<'_>, chat: &str, cloud: Option<&Dict<'_>>) -> PyResult<()> {
    service.call_method1("require_no_transfer", (chat,))?;
    if let Some(payload) = cloud {
        studio_layers(service, chat, payload)?;
    }
    Ok(())
}

#[pyfunction]
fn before_dispatch(
    service: &Obj<'_>,
    chat: &str,
    payload: &Dict<'_>,
    guard: &Obj<'_>,
) -> PyResult<()> {
    studio_layers(service, chat, payload)?;
    guard.call0()?;
    Ok(())
}

fn studio_dispatch<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    key: Option<&Obj<'py>>,
    payload: &Dict<'py>,
    fingerprint: &str,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    service.call_method1("require_no_transfer", (chat,))?;
    let version = required(payload, "version")?.extract()?;
    let id = mutation::uuid(py)?;
    let submit = service.getattr("send_submit")?;
    let run = service.getattr("run_send")?;
    if let Some(key) = key {
        let model = required(payload, "model")?.extract::<String>()?;
        let (provider, _) = studio_provider(&service.getattr("repo")?, key, Some(&model))?;
        if required(payload, "provider")?.ne(provider.call_method0("binding")?)? {
            return refused(py, CHANGED, "receipt_changed");
        }
        studio_layers(service, chat, payload)?;
        let (item, context, count, guard) =
            mutation::start(service, chat, &id, Some(version), |attempt| {
                let (item, context, count) = studio_answer(
                    service,
                    &id,
                    payload,
                    fingerprint,
                    &attempt.items,
                    &attempt.state,
                    &attempt.settings,
                    Some(&provider),
                    &model,
                )?;
                let current = callback!(
                    py,
                    current_provider,
                    service,
                    user,
                    key.getattr("id")?,
                    &model
                );
                let guard = dispatch::guard(
                    service,
                    user,
                    &provider,
                    &model,
                    &attempt.settings,
                    &current,
                )?;
                attempt.validate = Some(callback!(py, before_accept, service, chat, payload));
                attempt.new.append(&item)?;
                Ok((item, context.expect("cloud context"), count, guard))
            })?;
        let sent = fields!(py, "provider" => provider.getattr("id")?, "model" => model, "messages" => context.getattr("messages")?.len()?);
        let validate = callback!(py, before_dispatch, service, chat, payload, guard);
        let connection = crate::service::provider_connection(&provider)?;
        service.call_method1(
            "_submit",
            (
                submit,
                run,
                chat,
                id,
                user,
                context,
                connection,
                count,
                py.None(),
                sent,
                validate,
            ),
        )?;
        Ok(item)
    } else {
        let client = studio_local_client(service, user, payload, false)?;
        let model = client
            .getattr("config")?
            .getattr("model")?
            .extract::<String>()?;
        let messages = required(payload, "messages")?;
        let context = py
            .import("cleaner.core.pipeline")?
            .call_method1("local_context", (chat, &model, &messages))?;
        let item = mutation::start(service, chat, &id, Some(version), |attempt| {
            let (item, _, _) = studio_answer(
                service,
                &id,
                payload,
                fingerprint,
                &attempt.items,
                &attempt.state,
                &attempt.settings,
                None,
                &model,
            )?;
            attempt.validate = Some(callback!(py, before_accept, service, chat, py.None()));
            attempt.new.append(&item)?;
            Ok(item)
        })?;
        let current = callback!(py, studio_local_client, service, user, payload, true);
        let sent = fields!(py, "messages" => messages.len()?, "via" => "api");
        service.call_method1(
            "_submit",
            (
                submit,
                run,
                chat,
                id,
                user,
                context,
                py.None(),
                0,
                current,
                sent,
            ),
        )?;
        Ok(item)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("RECEIPT_SECONDS", RECEIPT_SECONDS)?;
    m.add_function(wrap_pyfunction!(studio_receipt, m)?)?;
    m.add_function(wrap_pyfunction!(studio_local_binding, m)?)?;
    m.add_function(wrap_pyfunction!(studio_provider, m)?)?;
    m.add_function(wrap_pyfunction!(studio_build, m)?)?;
    m.add_function(wrap_pyfunction!(studio_prepare, m)?)?;
    m.add_function(wrap_pyfunction!(studio_send, m)?)?;
    Ok(())
}

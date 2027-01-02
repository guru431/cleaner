//! Program API. Routing is based on the resolved endpoint, never a path
//! fragment supplied by the caller. A cleanup token has no ordinary API rights.
use super::{Dict, Obj, api_chat_allowed, api_grant, token_hash, web_chat_allowed};
use crate::{
    api::{api_entities, api_restore, api_text_result, studio_provider},
    service::fields,
    storage,
    text::space,
    web::{
        admin::http_error, answers::deletion_token, inspection::input_view, review::surrogate_names,
    },
};
use pyo3::{
    exceptions::{PyKeyError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PyString},
};

const READ_ONLY: &str = "Чат агента только для просмотра: в него пишет шлюз, правки распознавания — в таблице соответствий";
const MISSING: &str = "Чат не найден";

// Pydantic may accept an unpaired JSON surrogate. Check CPython's UTF-8
// view in place instead of encoding a second full copy of every string.
#[pyfunction]
fn api_field<'py>(value: Obj<'py>) -> PyResult<Obj<'py>> {
    if let Ok(text) = value.cast::<PyString>() {
        text.to_str()
            .map_err(|_| PyValueError::new_err("строка не в UTF-8"))?;
    }
    Ok(value)
}

#[pyclass(module = "cleaner.web.deps", frozen, get_all)]
pub(super) struct ApiCaller {
    pub(super) user: Py<PyAny>,
    pub(super) key: Py<PyAny>,
}

#[pymethods]
impl ApiCaller {
    #[new]
    fn new(user: Py<PyAny>, key: Py<PyAny>) -> Self {
        Self { user, key }
    }
}

#[pyfunction]
pub(super) fn authenticate_api(request: &Obj<'_>) -> PyResult<ApiCaller> {
    let prefix = request
        .py()
        .import("cleaner.web.auth")?
        .getattr("API_KEY_PREFIX")?;
    let presented = crate::web::requests::request_key(request, prefix.extract()?)?;
    let header = request
        .getattr("headers")?
        .call_method1("get", ("x-cleaner-key", ""))?;
    let (user, key) = api_caller(request, &presented, prefix.extract()?, header.extract()?)?;
    Ok(ApiCaller::new(user.unbind(), key.unbind()))
}

fn if_present<T>(py: Python<'_>, result: PyResult<T>) -> PyResult<T> {
    match result {
        Err(e) if e.is_instance_of::<PyKeyError>(py) => Err(http_error(py, 404, MISSING)?),
        other => other,
    }
}

// Keep the refusal code for clients that can request a new preview.
// For cloud preparation a detector exception is always a generic failure,
// never a validation message containing the text sent to a detector.
fn request_result<T>(
    py: Python<'_>,
    result: PyResult<T>,
    local: bool,
    preview: bool,
) -> PyResult<T> {
    let error = match if_present(py, result) {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let service = py.import("cleaner.service")?;
    let instance = error.value(py);
    if preview && error.is_instance(py, &service.getattr("TextTooLong")?) {
        return Err(http_error(py, 413, instance.str()?.extract()?)?);
    }
    let detector = error.is_instance(
        py,
        &py.import("cleaner.core.detect.base")?
            .getattr("DetectorError")?,
    );
    if !local
        && preview
        && (detector
            || error.is_instance(
                py,
                &py.import("cleaner.core.detect.llm")?
                    .getattr("CompletionError")?,
            ))
    {
        return Err(http_error(
            py,
            503,
            "Очистка не выполнена: запрос не отправлен облачной модели",
        )?);
    }
    let send = error.is_instance(py, &service.getattr("SendRefused")?);
    if send || (detector && local) || error.is_instance(py, &service.getattr("EditRefused")?) {
        let conflict = http_error(py, 409, instance.str()?.extract()?)?;
        if send {
            conflict
                .value(py)
                .setattr("reason", instance.getattr("code")?)?;
        } else {
            conflict.value(py).setattr("reason", "conflict")?;
        }
        return Err(conflict);
    }
    Err(error)
}

#[pyfunction]
fn api_stop(state: &Obj<'_>, chat: &str, item: &str, caller: &Obj<'_>) -> PyResult<()> {
    let repo = state.getattr("repo")?;
    authorized_chat(&repo, chat, caller, false, false, false)?;
    let answer = repo.call_method1("item", (chat, item))?;
    let py = state.py();
    if answer.is_none()
        || !answer.getattr("kind")?.eq("answer")?
        || !matches!(
            answer.getattr("source")?.extract::<&str>()?,
            "api" | "local"
        )
    {
        return Err(http_error(py, 404, "Ответ не найден")?);
    }
    match state.getattr("service")?.call_method1("stop", (chat, item)) {
        // The worker may finish after the ownership check.
        Err(error) if error.is_instance_of::<PyKeyError>(py) => Ok(()),
        result => request_result(py, result.map(|_| ()), false, false),
    }
}

fn failed_key(request: &Obj<'_>, message: &str) -> PyResult<PyErr> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let client = request.getattr("client")?;
    let host: String = if client.is_none() {
        String::new()
    } else {
        client.getattr("host")?.extract()?
    };
    let wait: f64 = state
        .getattr("key_throttle")?
        .call_method1("attempt", (host,))?
        .extract()?;
    if wait > 0.0 {
        let headers = PyDict::new(py);
        headers.set_item("Retry-After", wait.ceil().to_string())?;
        let error = http_error(py, 429, "Слишком много неверных ключей")?;
        error.value(py).setattr("headers", headers)?;
        return Ok(error);
    }
    state
        .getattr("repo")?
        .call_method1("audit", ("api_auth_failed",))?;
    http_error(py, 401, message)
}

fn api_caller<'py>(
    request: &Obj<'py>,
    presented: &str,
    prefix: &str,
    header: &str,
) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let Some((user, key, reason)) = api_grant(&state, presented, prefix, header)? else {
        return Err(failed_key(request, "Нужен действующий ключ доступа")?);
    };
    let (status, kind, message) = match reason {
        "" => return Ok((user, key)),
        "client_login" => (
            401,
            "authentication_error",
            "ключ Cleaner — в X-Cleaner-Key, ключ провайдера — в Authorization: Bearer",
        ),
        _ => (
            403,
            "permission_error",
            "ключ Studio действует только у администратора",
        ),
    };
    if request
        .getattr("url")?
        .getattr("path")?
        .extract::<&str>()?
        .starts_with("/agent/")
    {
        let options = PyDict::new(py);
        options.set_item("reason", reason)?;
        return Err(PyErr::from_value(
            py.import("cleaner.agent_service")?
                .getattr("AgentRefused")?
                .call(
                    (status, kind, format!("Cleaner: {message}")),
                    Some(&options),
                )?,
        ));
    }
    let mut chars = message.chars();
    let capitalized = chars
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .chain(chars)
        .collect::<String>();
    Err(http_error(py, status, &capitalized)?)
}

#[pyfunction]
fn api_scope(
    key: &Obj<'_>,
    endpoint: &Obj<'_>,
    create: &Obj<'_>,
    cleaning: &Obj<'_>,
) -> PyResult<()> {
    let upstream = key.getattr("upstream")?;
    if !endpoint.is(create) {
        if upstream.eq("isolated")? && !cleaning.contains(endpoint)? {
            return Err(http_error(
                key.py(),
                403,
                "Изолированный ключ действует только для очистки и восстановления в собственных чатах",
            )?);
        }
        if upstream.eq("client")? {
            return Err(http_error(
                key.py(),
                403,
                "Ключу Studio (client) на /api/v1 открыты только создание и удаление контекстов",
            )?);
        }
    }
    Ok(())
}

#[pyfunction]
pub(in crate::web) fn authorized_chat<'py>(
    repo: &Obj<'py>,
    chat_id: &str,
    actor: &Obj<'py>,
    browser: bool,
    special: bool,
    write: bool,
) -> PyResult<Obj<'py>> {
    let chat = repo.call_method1("chat", (chat_id,))?;
    let allowed = if browser {
        web_chat_allowed(
            &chat,
            actor.getattr("user")?.getattr("id")?.extract()?,
            special,
        )?
    } else {
        api_chat_allowed(&chat, actor, special)?
    };
    if !allowed {
        return Err(http_error(repo.py(), 404, MISSING)?);
    }
    if write && chat.getattr("kind")?.eq("agent")? {
        return Err(http_error(
            repo.py(),
            if browser { 400 } else { 409 },
            READ_ONLY,
        )?);
    }
    Ok(chat)
}

#[pyfunction]
pub(in crate::web) fn browser_chat<'py>(
    request: &Obj<'py>,
    chat_id: &str,
    viewer: &Obj<'py>,
    allow_client: bool,
    write: bool,
) -> PyResult<Obj<'py>> {
    let repo = crate::web::response::state(request)?.getattr("repo")?;
    let chat = authorized_chat(&repo, chat_id, viewer, true, allow_client, write)?;
    crate::web::protocol::locale::ChatDisplay::new(request)?.chat(&chat)
}

#[pyfunction]
fn api_delete(request: &Obj<'_>, chat_id: &str) -> PyResult<()> {
    let token = crate::web::requests::request_bearer(request)?;
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let opts = PyDict::new(request.py());
    opts.set_item("via", "api")?;
    let owner = if deletion_token(&token) {
        let digest = token_hash(&token, false);
        let _lock = storage::lock(&repo)?;
        let owner = repo.call_method1("studio_manual_owner", (chat_id, &digest))?;
        if owner.is_none() {
            return Err(failed_key(request, "Нужен действующий ключ удаления")?);
        }
        opts.set_item("cleanup_digest", digest)?;
        owner
    } else {
        let caller = Bound::new(request.py(), authenticate_api(request)?)?;
        let upstream = caller.getattr("key")?.getattr("upstream")?;
        let manual = !upstream.is_truthy()? || upstream.extract::<&str>()?.starts_with("provider:");
        authorized_chat(&repo, chat_id, &caller, false, manual, false)?.getattr("user_id")?
    };
    if_present(
        request.py(),
        state
            .getattr("service")?
            .call_method("delete_chat", (chat_id, owner), Some(&opts)),
    )?;
    Ok(())
}

#[pyfunction]
fn api_upload<'py>(
    state: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
    upload: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    authorized_chat(&state.getattr("repo")?, chat, caller, false, false, true)?;
    let name = upload.getattr("filename")?;
    let data = upload.getattr("data")?;
    if caller.getattr("key")?.getattr("upstream")?.eq("isolated")? {
        let extract = py.import("cleaner.ingest.extract")?;
        match extract.call_method1("detect_kind", (&name, &data)) {
            Ok(kind) if kind.eq("text")? => (),
            Ok(_) => {
                return Err(http_error(
                    py,
                    403,
                    "Изолированный ключ принимает только текстовые файлы без OCR",
                )?);
            }
            Err(e) if e.is_instance(py, &extract.getattr("ExtractError")?) => {
                return Err(http_error(py, 400, e.value(py).str()?.extract()?)?);
            }
            Err(e) => return Err(e),
        }
    }
    let options = PyDict::new(py);
    for field in ["strict_config", "reservation", "encoding"] {
        options.set_item(field, upload.getattr(field)?)?;
    }
    let item = if_present(
        py,
        state.getattr("service")?.call_method(
            "add_file",
            (
                chat,
                caller.getattr("user")?.getattr("id")?,
                name,
                data,
                upload.getattr("ocr_all")?,
            ),
            Some(&options),
        ),
    )?;
    let result = PyDict::new(py);
    result.set_item("item_id", item.getattr("id")?)?;
    result.set_item("status", item.getattr("status")?)?;
    if let Some(estimate) = item
        .getattr("meta")?
        .cast::<PyDict>()?
        .get_item("estimate")?
    {
        result.set_item("estimate", estimate)?;
    }
    Ok(result)
}

#[pyfunction]
fn api_input<'py>(
    state: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
    body: &Obj<'py>,
    answer: bool,
) -> PyResult<Obj<'py>> {
    let py = state.py();
    match if_present(py, input(state, chat, caller, body, answer)) {
        Err(e) if e.matches(py, py.import("cleaner.service")?.getattr("TextTooLong")?)? => {
            Err(http_error(py, 413, e.value(py).str()?.extract()?)?)
        }
        other => other,
    }
}

#[pyfunction]
fn api_item<'py>(service: &Obj<'py>, chat: &str, item: &str) -> PyResult<Dict<'py>> {
    let view = if_present(service.py(), service.call_method1("view", (chat, item)))?;
    let input = input_view(&view, item)?;
    api_text_result(&input, view.getattr("state")?.getattr("entities")?.cast()?)
}

// Do not decrypt an item (or the rest of the dialogue) to poll a job.
#[pyfunction]
fn api_item_status<'py>(request: &Obj<'py>, chat_id: &str, item_id: &str) -> PyResult<Obj<'py>> {
    crate::web::response::state(request)?
        .getattr("repo")?
        .call_method1("item_status", (chat_id, item_id))
}

#[pyfunction]
fn api_poll<'py>(
    request: &Obj<'py>,
    chat: &str,
    item: &str,
    deadline: f64,
    monotonic: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    use crate::web::response::{json, state};
    let py = request.py();
    let status = api_item_status(request, chat, item)?;
    if status.is_none() {
        return Err(http_error(py, 404, MISSING)?);
    }
    if matches!(status.extract::<&str>()?, "queued" | "running") {
        if monotonic.call0()?.extract::<f64>()? < deadline {
            return Ok(None);
        }
        let body = fields!(py, "item_id" => item, "status" => status);
        return json(&body, 202, None).map(Some);
    }
    let body = api_item(&state(request)?.getattr("service")?, chat, item)?;
    json(&body, 200, None).map(Some)
}

#[pyfunction]
fn api_entity_list<'py>(
    repo: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = repo.py();
    let (state, items) = {
        let _lock = storage::lock(repo)?;
        authorized_chat(repo, chat, caller, false, false, false)?;
        let state = if_present(py, repo.call_method1("load_state", (chat,)))?.get_item(0)?;
        let items = if_present(py, repo.call_method1("items", (chat,)))?;
        (state, items)
    };
    let names = surrogate_names(state.getattr("surrogates")?.cast()?)?;
    api_entities(state.getattr("entities")?.cast()?, names, items.cast()?)
}

#[pyfunction]
fn api_models<'py>(repo: &Obj<'py>, key: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let (_, models) = match studio_provider(repo, key, None) {
        Err(e) if e.matches(py, py.import("cleaner.service")?.getattr("SendRefused")?)? => {
            return Err(http_error(py, 403, e.value(py).str()?.extract()?)?);
        }
        other => other?,
    };
    let rows = PyList::empty(py);
    for model in models.try_iter()? {
        rows.append(fields!(py, "id" => model?))?;
    }
    Ok(fields!(py, "data" => rows))
}

fn input<'py>(
    state: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
    body: &Obj<'py>,
    answer: bool,
) -> PyResult<Obj<'py>> {
    authorized_chat(&state.getattr("repo")?, chat, caller, false, false, true)?;
    let py = state.py();
    let text = body.getattr("text")?;
    if text.extract::<&str>()?.trim_matches(space).is_empty() {
        return Err(http_error(py, 422, "Пустой текст")?);
    }
    let user = caller.getattr("user")?.getattr("id")?;
    let service = state.getattr("service")?;
    if !answer {
        let options = PyDict::new(py);
        options.set_item("strict_config", body.getattr("strict_config")?)?;
        let item =
            service.call_method("add_input", (chat, user, text, "program"), Some(&options))?;
        return item.getattr("id");
    }
    let id = service
        .call_method1("add_answer", (chat, user, text))?
        .getattr("id")?;
    let items = service
        .call_method1("view", (chat, &id))?
        .getattr("items")?;
    if items.len()? != 1 {
        return Err(PyKeyError::new_err(MISSING));
    }
    let result = items.get_item(0)?.getattr("result")?;
    Ok(api_restore(id.extract()?, &result)?.into_any())
}

fn dump_models<'py>(values: &Obj<'py>) -> PyResult<Bound<'py, PyList>> {
    let models = PyList::empty(values.py());
    for model in values.try_iter()? {
        models.append(model?.call_method0("model_dump")?)?;
    }
    Ok(models)
}

#[pyfunction]
fn api_preview<'py>(
    service: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
    body: &Obj<'py>,
    limit: usize,
    local: bool,
) -> PyResult<Obj<'py>> {
    let py = body.py();
    let messages = body.getattr("messages")?;
    if messages.is_empty()? || !messages.get_item(-1)?.getattr("role")?.eq("user")? {
        return Err(http_error(
            py,
            422,
            "Последним в запросе должен быть вопрос",
        )?);
    }
    let options = PyDict::new(py);
    options.set_item("receipt_limit", limit)?;
    let messages = dump_models(&messages)?;
    let user = caller.getattr("user")?.getattr("id")?;
    let key = caller.getattr("key")?;
    let result = if local {
        service.call_method(
            "prepare_local_request",
            (chat, user, key, messages),
            Some(&options),
        )
    } else {
        let rules = dump_models(&body.getattr("rules")?)?;
        service.call_method(
            "prepare_request",
            (chat, user, key, body.getattr("model")?, messages, rules),
            Some(&options),
        )
    };
    request_result(py, result, local, true)
}

#[pyfunction]
fn api_send<'py>(
    service: &Obj<'py>,
    chat: &str,
    caller: &Obj<'py>,
    receipt: &str,
    local: bool,
) -> PyResult<Dict<'py>> {
    let method = if local {
        "send_local_request"
    } else {
        "send_request"
    };
    let item = request_result(
        service.py(),
        service.call_method1(
            method,
            (
                chat,
                caller.getattr("user")?.getattr("id")?,
                caller.getattr("key")?,
                receipt,
            ),
        ),
        local,
        false,
    )?;
    let result = PyDict::new(service.py());
    result.set_item("item_id", item.get_item(0)?)?;
    result.set_item("status", item.get_item(1)?)?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(api_field, m)?)?;
    m.add_class::<ApiCaller>()?;
    m.add_function(wrap_pyfunction!(authenticate_api, m)?)?;
    m.add_function(wrap_pyfunction!(api_stop, m)?)?;
    m.add_function(wrap_pyfunction!(api_scope, m)?)?;
    m.add_function(wrap_pyfunction!(authorized_chat, m)?)?;
    m.add_function(wrap_pyfunction!(browser_chat, m)?)?;
    m.add_function(wrap_pyfunction!(api_delete, m)?)?;
    m.add_function(wrap_pyfunction!(api_upload, m)?)?;
    m.add_function(wrap_pyfunction!(api_input, m)?)?;
    m.add_function(wrap_pyfunction!(api_item, m)?)?;
    m.add_function(wrap_pyfunction!(api_item_status, m)?)?;
    m.add_function(wrap_pyfunction!(api_poll, m)?)?;
    m.add_function(wrap_pyfunction!(api_entity_list, m)?)?;
    m.add_function(wrap_pyfunction!(api_models, m)?)?;
    m.add_function(wrap_pyfunction!(api_preview, m)?)?;
    m.add_function(wrap_pyfunction!(api_send, m)?)
}

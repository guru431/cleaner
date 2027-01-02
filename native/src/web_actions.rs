//! Browser operations on an already authenticated, owner-checked chat.
//! No handler may bypass the service's admission or final receipt checks.
use super::{
    Dict, Obj,
    admin::{field, http_error},
};
use crate::{
    service::{fields, mutation::uuid},
    text::space,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};

pub(super) const MISSING_CHAT: &str = "Чат не найден";
pub(super) const MISSING_ITEM: &str = "Текст не найден";

// Only the service's public validation errors are suitable for the response.
// Internal errors must still go through the application's generic handler.
pub(super) fn service_result<T>(
    py: Python<'_>,
    result: PyResult<T>,
    refusal: u16,
    missing: &str,
) -> PyResult<T> {
    let Err(err) = result else { return result };
    if err.is_instance_of::<pyo3::exceptions::PyKeyError>(py) {
        return Err(http_error(py, 404, missing)?);
    }
    let service = py.import("cleaner.service")?;
    let status = if err.is_instance(py, &service.getattr("TextTooLong")?) {
        413
    } else if err.is_instance(py, &service.getattr("EditRefused")?) {
        refusal
    } else {
        return Err(err);
    };
    Err(http_error(py, status, err.value(py).str()?.extract()?)?)
}

fn advanced(form: &Dict<'_>) -> PyResult<&'static str> {
    Ok(if field(form, "back")? == "advanced" {
        "/advanced"
    } else {
        ""
    })
}

#[pyfunction]
fn chat_title(
    state: &Obj<'_>,
    user: &str,
    form: &Dict<'_>,
    limit: usize,
    existing: Option<&str>,
) -> PyResult<String> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let mut title: String = field(form, "title")?
        .trim_matches(space)
        .chars()
        .take(limit)
        .collect();
    if let Some(chat) = existing {
        if title.is_empty() {
            return Err(http_error(py, 400, "Название не может быть пустым")?);
        }
        repo.call_method1("rename_chat", (chat, title))?;
        return Ok(format!("/chats/{chat}{}", advanced(form)?));
    }
    let now = state.getattr("clock")?.call_method0("now")?;
    if title.is_empty() {
        title = now
            .call_method1("astimezone", (state.getattr("tz")?,))?
            .call_method1("strftime", ("Чат от %d.%m.%Y %H:%M",))?
            .extract()?;
    }
    let id = repo.call_method(
        "create_chat",
        (user, title),
        Some(&fields!(py,"created_at"=>now)),
    )?;
    repo.call_method1("audit", ("chat_created", user, &id))?;
    Ok(format!("/chats/{id}"))
}

#[pyfunction]
fn confirm_deletion(
    service: &Obj<'_>,
    user: &str,
    chat: &str,
    form: &Dict<'_>,
) -> PyResult<String> {
    let py = service.py();
    if field(form, "confirm")? != "yes" {
        return Err(http_error(py, 400, "Подтвердите удаление")?);
    }
    // A missing checkbox means "keep" only if the page actually offered
    // the choice. Legacy forms still remove the examples with the chat.
    let keep = field(form, "gold_shown")? == "yes" && field(form, "gold")? != "yes";
    let args = fields!(py,"gold"=>!keep,"shown"=>form.call_method1("get",("gold_revision",))?);
    match service.call_method("delete_chat", (chat, user), Some(&args)) {
        Err(err)
            if err.is_instance(
                py,
                &py.import("cleaner.storage.repo")?.getattr("StaleState")?,
            ) =>
        {
            Ok(format!(
                "/chats/{chat}{}?gold_changed=1#delete-chat",
                advanced(form)?
            ))
        }
        Err(err) => Err(err),
        Ok(_) => Ok("/chats".to_owned()),
    }
}

fn content(form: &Dict<'_>, key: &str, status: u16) -> PyResult<String> {
    let text = field(form, key)?.replace("\r\n", "\n");
    if text.trim_matches(space).is_empty() {
        let detail = if key == "answer" {
            "Вставьте ответ модели"
        } else {
            "Вставьте текст"
        };
        return Err(http_error(form.py(), status, detail)?);
    }
    Ok(text)
}

#[pyfunction]
fn chat_text(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    form: &Dict<'_>,
    expanded: bool,
) -> PyResult<String> {
    let text = content(form, "text", 400)?;
    let source = if field(form, "strict_config")? == "yes" {
        "config".to_owned()
    } else {
        form.call_method1("get", ("source", "paste"))?.extract()?
    };
    let id = service_result(
        service.py(),
        service.call_method1("add_input", (chat, user, text, source)),
        400,
        MISSING_CHAT,
    )?
    .getattr("id")?;
    Ok(if expanded {
        format!("/chats/{chat}/advanced#item-{id}")
    } else if field(form, "back")? == "conversation" {
        format!("/chats/{chat}#item-{id}")
    } else {
        format!("/chats/{chat}/items/{id}")
    })
}

#[pyfunction]
fn chat_upload(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    files: &Bound<'_, PyList>,
    expanded: bool,
) -> PyResult<String> {
    let py = service.py();
    let batch = uuid(py)?;
    let count = files.len();
    let mut target = format!("/chats/{chat}/advanced");
    for i in 1..=count {
        let file = files.get_item(0)?;
        let params = fields!(py,
            "strict_config"=>file.getattr("strict_config")?, "reservation"=>file.getattr("reservation")?,
            "batch"=>&batch, "position"=>i, "encoding"=>file.getattr("encoding")?, "csv_raw"=>file.getattr("csv_raw")?,
        );
        let item = service_result(
            py,
            service.call_method(
                "add_file",
                (
                    chat,
                    user,
                    file.getattr("filename")?,
                    file.getattr("data")?,
                    file.getattr("ocr_all")?,
                ),
                Some(&params),
            ),
            400,
            MISSING_CHAT,
        )?;
        // Drop the dependency's reference only after submission; on error
        // its cleanup still owns all remaining reservations.
        files.del_item(0)?;
        if i == count && (expanded || count == 1) {
            let id = item.getattr("id")?;
            target = if expanded {
                format!("{target}#item-{id}")
            } else {
                format!("/chats/{chat}/items/{id}")
            };
        }
    }
    Ok(target)
}

#[pyfunction]
fn chat_answer(state: &Obj<'_>, chat: &str, viewer: &Obj<'_>, form: &Dict<'_>) -> PyResult<String> {
    let answer = content(form, "answer", 400)?;
    let service = state.getattr("service")?;
    let user = viewer.getattr("user")?.getattr("id")?;
    let active = service_result(
        state.py(),
        state
            .getattr("repo")?
            .call_method1("manual_transfer", (chat,)),
        409,
        MISSING_CHAT,
    )?;
    let mut transfer = field(form, "transfer")?;
    if transfer.is_empty() && active.is_truthy()? {
        transfer = active.get_item("id")?.extract()?;
    }
    let result = if transfer.is_empty() {
        let session = viewer.getattr("session")?.getattr("token_hash")?;
        let receipt = state
            .getattr("manual_copies")?
            .call_method1("receipt", (session, chat))?;
        service.call_method(
            "add_answer",
            (chat, user, answer, field(form, "manual_receipt")?),
            Some(&fields!(state.py(),"remembered_receipt"=>receipt)),
        )
    } else {
        service.call_method1("restore_transfer", (chat, user, transfer, answer))
    };
    let item = service_result(state.py(), result, 409, MISSING_CHAT)?;
    Ok(format!(
        "/chats/{chat}{}#item-{}",
        advanced(form)?,
        item.getattr("id")?
    ))
}

fn revise_text<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    item: &str,
    form: &Dict<'_>,
) -> PyResult<Option<Obj<'py>>> {
    let py = service.py();
    let text = content(form, "text", 422)?;
    let raw = field(form, "raw_digest")?;
    let options = fields!(service.py(),"raw_digest"=>(!raw.is_empty()).then_some(raw),"revision"=>field(form,"revision")?);
    let result = service.call_method(
        "replace_manual_text",
        (chat, user, item, text, field(form, "digest")?),
        Some(&options),
    );
    match result {
        Err(err)
            if err.is_instance(
                py,
                &py.import("cleaner.service")?.getattr("ConfirmRevision")?,
            ) =>
        {
            Ok(Some(err.into_value(py).into_bound(py).into_any()))
        }
        Err(err)
            if err.is_instance(
                py,
                &py.import("cleaner.storage.repo")?.getattr("StaleState")?,
            ) =>
        {
            Err(http_error(
                py,
                409,
                "Запрос изменился: проверьте его ещё раз",
            )?)
        }
        other => service_result(py, other, 409, MISSING_ITEM).map(|_| None),
    }
}

#[pyfunction]
fn revision_response<'py>(
    request: &Obj<'py>,
    chat: &str,
    viewer: &Obj<'py>,
    item: &str,
    form: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    use super::response::{redirect, state, web_page};
    let actor = viewer.getattr("user")?.getattr("id")?;
    let service = state(request)?.getattr("service")?;
    let Some(choice) = revise_text(&service, chat, actor.extract()?, item, form)? else {
        return redirect(request.py(), &format!("/chats/{chat}#item-{item}"));
    };
    let fields =
        fields!(request.py(), "choice" => choice, "form" => form, "cid" => chat, "item_id" => item);
    web_page(request, "confirm_revision.html", viewer, 200, Some(&fields))
}

#[pyfunction]
fn gold_form<'py>(form: &Dict<'py>, checks: &Obj<'py>) -> PyResult<Dict<'py>> {
    let py = form.py();
    let mut specified = form.contains("gold_digest")?;
    let mut checked = vec![];
    for pair in checks.try_iter()? {
        let key = pair?.get_item(0)?;
        if let Some(value) = form.get_item(&key)? {
            specified = true;
            if value.eq("yes")? {
                checked.push(key);
            }
        }
    }
    let secrets = PyDict::new(py);
    for (name, value) in form.iter() {
        if let Some(key) = name.extract::<&str>()?.strip_prefix("secret-") {
            secrets.set_item(key, value)?;
        }
    }
    let source = form
        .get_item("source")?
        .map(|v| v.call_method0("strip"))
        .transpose()?;
    Ok(
        fields!(py,"scenario"=>form.get_item("scenario")?,"shown"=>form.get_item("gold_digest")?,
        "checks"=>if specified{Some(PyTuple::new(py,checked)?)}else{None},
        "purpose"=>field(form,"purpose")?,"source"=>source,"secret_contexts"=>secrets),
    )
}

#[pyfunction]
fn item_action(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    item: &str,
    action: &str,
    form: &Dict<'_>,
) -> PyResult<String> {
    let py = service.py();
    let args = (chat, user, item);
    let result = match action {
        "retry" => service.call_method1("retry", args),
        "risk" => service.call_method1("check_risk", args),
        "resume" => service.call_method1("resume_previous", args),
        "reviewed" => {
            service.call_method1("mark_reviewed", (chat, user, item, field(form, "digest")?))
        }
        "gold" => {
            let checks = py.import("cleaner.eval.coverage")?.getattr("CHECKS")?;
            service.call_method("save_gold", args, Some(&gold_form(form, &checks)?))
        }
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "unknown item action",
            ));
        }
    };
    service_result(
        py,
        result,
        if action == "resume" { 409 } else { 400 },
        MISSING_ITEM,
    )?;
    let mut target = format!("/chats/{chat}/items/{item}");
    if action == "reviewed" {
        target.push_str("?offer=gold");
        if field(form, "back")? == "advanced" {
            target.push_str("&back=advanced");
        }
    }
    Ok(target)
}

pub(super) fn gateway_ready(state: &Obj<'_>) -> PyResult<bool> {
    let engines = state.getattr("engines")?;
    Ok(!engines.is_none()
        && state
            .py()
            .import("builtins")?
            .call_method1("getattr", (&engines, "key", true))?
            .is_truthy()?)
}

#[pyfunction]
fn chat_layer(state: &Obj<'_>, chat: &str, user: &str, form: &Dict<'_>) -> PyResult<()> {
    let layer = field(form, "layer")?;
    let enabled = field(form, "enabled")? == "yes";
    if enabled && layer == "llm" && !gateway_ready(state)? {
        return Err(http_error(
            state.py(),
            400,
            "Укажите CLEANER_GATEWAY_KEY в окружении службы",
        )?);
    }
    let result = state
        .getattr("service")?
        .call_method1("set_layer", (chat, user, layer, enabled));
    service_result(state.py(), result, 400, MISSING_CHAT)?;
    Ok(())
}

#[pyfunction]
fn item_progress<'py>(
    repo: &Obj<'py>,
    chat: &str,
    item: &str,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let item = repo.call_method1("item", (chat, item))?;
    if item.is_none() {
        return Err(http_error(repo.py(), 404, MISSING_ITEM)?);
    }
    Ok(
        fields!(repo.py(), "status"=>item.getattr("status")?, "risk"=>item.getattr("risk_status")?,
        "progress"=>super::protocol::locale::localized_progress(tr, item.getattr("meta")?.cast()?)?),
    )
}

#[pyfunction]
fn cancel_copy(repo: &Obj<'_>, chat: &str, form: &Dict<'_>) -> PyResult<String> {
    repo.call_method1("consume_manual_transfer", (chat, field(form, "transfer")?))?;
    Ok(format!("/chats/{chat}{}", advanced(form)?))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(cancel_copy, m)?)?;
    m.add_function(wrap_pyfunction!(chat_layer, m)?)?;
    m.add_function(wrap_pyfunction!(item_progress, m)?)?;
    m.add_function(wrap_pyfunction!(item_action, m)?)?;
    m.add_function(wrap_pyfunction!(chat_title, m)?)?;
    m.add_function(wrap_pyfunction!(confirm_deletion, m)?)?;
    m.add_function(wrap_pyfunction!(chat_text, m)?)?;
    m.add_function(wrap_pyfunction!(chat_upload, m)?)?;
    m.add_function(wrap_pyfunction!(chat_answer, m)?)?;
    m.add_function(wrap_pyfunction!(revision_response, m)?)?;
    m.add_function(wrap_pyfunction!(gold_form, m)?)
}

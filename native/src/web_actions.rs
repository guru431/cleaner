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
    let id = service
        .call_method1("add_input", (chat, user, text, source))?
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
        let item = service.call_method(
            "add_file",
            (
                chat,
                user,
                file.getattr("filename")?,
                file.getattr("data")?,
                file.getattr("ocr_all")?,
            ),
            Some(&params),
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
    let active = state
        .getattr("repo")?
        .call_method1("manual_transfer", (chat,))?;
    let mut transfer = field(form, "transfer")?;
    if transfer.is_empty() && active.is_truthy()? {
        transfer = active.get_item("id")?.extract()?;
    }
    let item = if transfer.is_empty() {
        let session = viewer.getattr("session")?.getattr("token_hash")?;
        let receipt = state
            .getattr("manual_copies")?
            .call_method1("receipt", (session, chat))?;
        service.call_method(
            "add_answer",
            (chat, user, answer, field(form, "manual_receipt")?),
            Some(&fields!(state.py(),"remembered_receipt"=>receipt)),
        )?
    } else {
        service.call_method1("restore_transfer", (chat, user, transfer, answer))?
    };
    Ok(format!(
        "/chats/{chat}{}#item-{}",
        advanced(form)?,
        item.getattr("id")?
    ))
}

#[pyfunction]
fn revise_text(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    item: &str,
    form: &Dict<'_>,
) -> PyResult<()> {
    let text = content(form, "text", 422)?;
    let raw = field(form, "raw_digest")?;
    let options = fields!(service.py(),"raw_digest"=>(!raw.is_empty()).then_some(raw),"revision"=>field(form,"revision")?);
    service.call_method(
        "replace_manual_text",
        (chat, user, item, text, field(form, "digest")?),
        Some(&options),
    )?;
    Ok(())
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_title, m)?)?;
    m.add_function(wrap_pyfunction!(confirm_deletion, m)?)?;
    m.add_function(wrap_pyfunction!(chat_text, m)?)?;
    m.add_function(wrap_pyfunction!(chat_upload, m)?)?;
    m.add_function(wrap_pyfunction!(chat_answer, m)?)?;
    m.add_function(wrap_pyfunction!(revise_text, m)?)?;
    m.add_function(wrap_pyfunction!(gold_form, m)?)
}

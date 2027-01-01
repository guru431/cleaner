//! Manual Studio operations. Revalidate each preview while the repository
//! is locked and persist its snapshot, consumption and receipt atomically.
use super::{
    Dict, Obj, check_prompt, digest, manual_answer, manual_candidate, manual_entries,
    manual_transfer_id, manual_view,
};
use crate::{
    service::{callback, fields, last_included, with_current_view},
    storage,
    web::{
        actions::{MISSING_CHAT, MISSING_ITEM, service_result},
        admin::http_error,
    },
};
use pyo3::{
    exceptions::PyKeyError,
    prelude::*,
    types::{PyDict, PyList},
};

const CHANGED: &str = "Запрос изменился: проверьте его ещё раз";
const PENDING: &str = "Сначала восстановите ответ или отмените перенос";

#[pyfunction]
fn manual_owner<'py>(repo: &Obj<'py>, chat: &str, user: &str, history: bool) -> PyResult<Obj<'py>> {
    let chat = repo.call_method1("chat", (chat,))?;
    if chat.is_none()
        || !chat.getattr("user_id")?.eq(user)?
        || !(chat.getattr("kind")?.eq("chat")?
            || !history && chat.getattr("kind")?.eq("studio_manual")?)
    {
        return Err(http_error(repo.py(), 404, "Чат не найден")?);
    }
    Ok(chat)
}

#[pyfunction]
fn manual_chats<'py>(
    request: &Obj<'py>,
    user: &str,
    history: bool,
    display: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = request.py();
    let repo = request.getattr("app")?.getattr("state")?.getattr("repo")?;
    let options = PyDict::new(py);
    let states = if history {
        options.set_item("only_kind", "chat")?;
        None
    } else {
        options.set_item("only_kind", ("chat", "studio_manual"))?;
        Some(
            repo.call_method1("item_states", (user,))?
                .cast_into::<PyDict>()?,
        )
    };
    let mut items = vec![];
    for chat in repo
        .call_method("chats", (user,), Some(&options))?
        .try_iter()?
    {
        let chat = chat?;
        let id = chat.getattr("id")?;
        let title = display.call1((request, &chat))?.getattr("title")?;
        let item = fields!(py, "id" => &id, "title" => title);
        if let Some(states) = &states {
            let entries = states
                .get_item(&id)?
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or_default();
            item.set_item("state", crate::web::chats::chat_list_state(entries))?;
            item.set_item("updated_at", chat.getattr("updated_at")?)?;
        }
        items.push(item);
    }
    Ok(fields!(py, "items" => items))
}

fn preview<'py>(
    state: &Obj<'py>,
    chat: &str,
    last: Option<&Obj<'py>>,
    render: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let Some(last) = last else {
        return Ok(PyDict::new(py));
    };
    if last.getattr("kind")?.eq("answer")? || !last.getattr("status")?.eq("done")? {
        return Ok(PyDict::new(py));
    }
    let repo = state.getattr("repo")?;
    let excluded = repo.call_method1("excluded_seqs", (chat,))?;
    let current = match state
        .getattr("service")?
        .call_method1("manual", (chat, excluded))
    {
        Ok(value) => value,
        Err(err)
            if err
                .value(py)
                .is_instance(&py.import("cleaner.service")?.getattr("EditRefused")?)? =>
        {
            return Ok(fields!(py, "error" => err.value(py).to_string()));
        }
        Err(err) => return Err(err),
    };
    manual_candidate(
        &repo,
        chat,
        &current,
        render.getattr("ROLE_NAMES")?.extract()?,
    )
}

#[pyfunction]
fn manual_dialogue<'py>(
    request: &Obj<'py>,
    chat: &str,
    history_owner: Option<&str>,
    render: &Obj<'py>,
    tr: &Obj<'py>,
    display: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let history = if let Some(user) = history_owner {
        let _lock = storage::lock(&repo)?;
        Some(manual_owner(&repo, chat, user, true)?)
    } else {
        None
    };
    let result = with_current_view(&state.getattr("service")?, chat, None, |dialogue| {
        if let Some(record) = history {
            let entries = manual_entries(&dialogue, render, tr)?;
            let title = display.call1((request, record))?.getattr("title")?;
            Ok(fields!(request.py(),"title"=>title,"items"=>entries))
        } else {
            manual_workspace(request, chat, &dialogue, render, tr, display)
        }
    });
    service_result(request.py(), result, 409, MISSING_CHAT)
}

// Called inside ChatService.current_view, after version and policies have
// been checked. The API response cannot contain the internal receipt.
#[pyfunction]
fn manual_workspace<'py>(
    request: &Obj<'py>,
    chat: &str,
    dialogue: &Obj<'py>,
    render: &Obj<'py>,
    tr: &Obj<'py>,
    display: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let active = repo.call_method1("manual_transfer", (chat,))?;
    let items = PyList::empty(py);
    for e in dialogue.getattr("items")?.try_iter()? {
        items.append(e?.getattr("item")?)?;
    }
    let shown = preview(&state, chat, last_included(&items)?.as_ref(), render)?;
    let transfer = manual_view(&repo, chat, &shown, &active)?;
    let entries = manual_entries(dialogue, render, tr)?;
    let title = display
        .call1((request, repo.call_method1("chat", (chat,))?))?
        .getattr("title")?;
    Ok(fields!(py,"title"=>title,"items"=>entries,"preview"=>shown,"transfer"=>transfer))
}

fn start_transfer(
    state: &Obj<'_>,
    chat: &str,
    shown: &Dict<'_>,
    previous: Option<&str>,
) -> PyResult<String> {
    let repo = state.getattr("repo")?;
    let active = repo.call_method1("manual_transfer", (chat,))?;
    let digest = shown.as_any().get_item("digest")?;
    let (id, reused) =
        manual_transfer_id(&repo, chat, &active, digest.extract()?, previous, PENDING)?;
    if reused {
        return Ok(id);
    }
    let service = state.getattr("service")?;
    let receipt = shown.as_any().get_item("receipt")?;
    let count = service
        .call_method1("manual_snapshot", (chat, &receipt))?
        .get_item(1)?;
    let snapshot = repo.call_method1("load_state", (chat,))?.get_item(0)?;
    storage::write(&repo, || {
        if !active.is_none() {
            repo.call_method1("consume_manual_transfer", (chat, active.get_item("id")?))?;
        }
        repo.call_method1("save_manual_transfer", (chat, &id, digest, count, snapshot))?;
        service.call_method1("remember_manual_request", (chat, receipt))?;
        Ok(())
    })?;
    Ok(id)
}

#[pyfunction]
fn manual_copy<'py>(
    state: &Obj<'py>,
    chat: &str,
    digest: &str,
    render: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    service_result(
        state.py(),
        copy_current(state, chat, digest, render),
        409,
        MISSING_CHAT,
    )
}

fn copy_current<'py>(
    state: &Obj<'py>,
    chat: &str,
    digest: &str,
    render: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let repo = state.getattr("repo")?;
    let _lock = storage::lock(&repo)?;
    let items = repo.call_method1("items", (chat,))?;
    let last = last_included(items.cast::<PyList>()?)?;
    let shown = preview(state, chat, last.as_ref(), render)?;
    if !shown.call_method1("get", ("digest",))?.eq(digest)? {
        return Err(http_error(state.py(), 409, CHANGED)?);
    }
    let id = start_transfer(state, chat, &shown, None)?;
    Ok(fields!(state.py(), "transfer" => id, "text" => shown.as_any().get_item("text")?))
}

#[pyfunction]
fn manual_copy_item<'py>(
    state: &Obj<'py>,
    chat: &str,
    item: &str,
    body: &Obj<'py>,
    render: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let result = with_current_view(&state.getattr("service")?, chat, Some(item), |current| {
        copy_current_item(state, chat, item, body, &current, render)
    });
    service_result(state.py(), result, 409, MISSING_ITEM)
}

fn copy_current_item<'py>(
    state: &Obj<'py>,
    chat: &str,
    item: &str,
    body: &Obj<'py>,
    current: &Obj<'py>,
    render: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let entries = current.getattr("items")?;
    if entries.len()? != 1 {
        return Err(PyKeyError::new_err(item.to_owned()));
    }
    let entry = entries.get_item(0)?;
    let row = entry.getattr("item")?;
    if !row.getattr("kind")?.eq("input")? || !row.getattr("id")?.eq(item)? {
        return Err(PyKeyError::new_err(item.to_owned()));
    }
    let text = row.getattr("sanitized")?;
    if !entry.getattr("deliverable")?.is_truthy()?
        || !body
            .getattr("digest")?
            .eq(digest(text.extract::<Option<&str>>()?.unwrap_or_default()))?
    {
        return Err(http_error(py, 409, CHANGED)?);
    }
    let items = state.getattr("repo")?.call_method1("items", (chat,))?;
    let mut transfer = None;
    if let Some(last) = last_included(items.cast::<PyList>()?)?
        && last.getattr("id")?.eq(item)?
    {
        let shown = preview(state, chat, Some(&last), render)?;
        if !shown.call_method1("get", ("digest",))?.is_truthy()? {
            return Err(http_error(py, 409, CHANGED)?);
        }
        transfer = Some(start_transfer(
            state,
            chat,
            &shown,
            body.getattr("transfer")?.extract()?,
        )?);
    }
    Ok(fields!(py, "transfer" => transfer, "text" => text))
}

#[pyfunction]
fn consume(repo: &Obj<'_>, chat: &str, transfer: &str) -> PyResult<()> {
    if !repo
        .call_method1("consume_manual_transfer", (chat, transfer))?
        .is_truthy()?
    {
        let refused = repo
            .py()
            .import("cleaner.service")?
            .getattr("EditRefused")?;
        return Err(PyErr::from_value(refused.call1((CHANGED,))?));
    }
    Ok(())
}

fn required_text<'py>(body: &Obj<'py>) -> PyResult<Obj<'py>> {
    let text = body.getattr("text")?;
    if text
        .extract::<&str>()?
        .trim_matches(crate::text::space)
        .is_empty()
    {
        return Err(http_error(body.py(), 422, "Пустой текст")?);
    }
    Ok(text)
}

#[pyfunction]
fn manual_item(
    service: &Obj<'_>,
    chat: &str,
    user: &str,
    item: &str,
    body: &Obj<'_>,
    edit: bool,
) -> PyResult<()> {
    let digest = body.getattr("digest")?;
    let result = if edit {
        service.call_method(
            "replace_manual_text",
            (chat, user, item, required_text(body)?, digest),
            Some(&fields!(service.py(),"limit_chat"=>true)),
        )
    } else {
        service.call_method1("mark_reviewed", (chat, user, item, digest))
    };
    service_result(service.py(), result, 409, MISSING_ITEM)?;
    Ok(())
}

#[pyfunction]
fn manual_restore<'py>(
    service: &Obj<'py>,
    chat: &str,
    user: &str,
    body: &Obj<'py>,
    titles: &Dict<'py>,
) -> PyResult<Dict<'py>> {
    let result = service.call_method1(
        "restore_transfer",
        (chat, user, body.getattr("transfer")?, required_text(body)?),
    );
    let item = service_result(service.py(), result, 409, MISSING_CHAT)?;
    manual_answer(&item, titles, None)
}

#[pyfunction]
fn manual_prompt<'py>(
    state: &Obj<'py>,
    chat: &str,
    owner: &str,
    body: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let text = required_text(body)?;
    service_result(
        state.py(),
        add_prompt(state, chat, owner, body, &text),
        409,
        MISSING_CHAT,
    )
}

fn add_prompt<'py>(
    state: &Obj<'py>,
    chat: &str,
    owner: &str,
    body: &Obj<'py>,
    text: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let _lock = storage::lock(&repo)?;
    let active = check_prompt(state, chat, body, PENDING, CHANGED)?;
    let validate = if active {
        Some(callback!(
            py,
            consume,
            &repo,
            chat,
            body.getattr("transfer")?
        ))
    } else {
        None
    };
    let item = state.getattr("service")?.call_method(
        "add_input",
        (chat, owner, text, "program"),
        Some(&fields!(py, "validate" => validate)),
    )?;
    Ok(fields!(py, "item_id" => item.getattr("id")?))
}

#[pyfunction]
fn manual_refresh(state: &Obj<'_>, chat: &str, user: &str, item: Option<&str>) -> PyResult<()> {
    service_result(
        state.py(),
        refresh(state, chat, user, item),
        409,
        MISSING_CHAT,
    )
}

fn refresh(state: &Obj<'_>, chat: &str, user: &str, item: Option<&str>) -> PyResult<()> {
    let service = state.getattr("service")?;
    if let Some(item) = item {
        service.call_method1("retry", (chat, user, item))?;
        return Ok(());
    }
    let mut failed = vec![];
    for entry in state
        .getattr("repo")?
        .call_method1("items", (chat,))?
        .try_iter()?
    {
        let entry = entry?;
        if entry.getattr("kind")?.eq("input")? && entry.getattr("status")?.eq("failed")? {
            if !entry.getattr("original")?.is_truthy()? {
                return Err(http_error(
                    state.py(),
                    409,
                    "Файл не был извлечён. Загрузите его ещё раз.",
                )?);
            }
            failed.push(entry.getattr("id")?);
        }
    }
    if failed.is_empty() {
        service.call_method1("refresh", (chat, user))?;
    }
    for id in failed {
        service.call_method1("retry", (chat, user, id))?;
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(manual_item, m)?)?;
    m.add_function(wrap_pyfunction!(manual_restore, m)?)?;
    m.add_function(wrap_pyfunction!(manual_dialogue, m)?)?;
    m.add_function(wrap_pyfunction!(manual_owner, m)?)?;
    m.add_function(wrap_pyfunction!(manual_chats, m)?)?;
    m.add_function(wrap_pyfunction!(manual_workspace, m)?)?;
    m.add_function(wrap_pyfunction!(manual_copy, m)?)?;
    m.add_function(wrap_pyfunction!(manual_copy_item, m)?)?;
    m.add_function(wrap_pyfunction!(manual_prompt, m)?)?;
    m.add_function(wrap_pyfunction!(manual_refresh, m)?)
}

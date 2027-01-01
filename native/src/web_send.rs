//! Render the exact preview approved by the pipeline. Leak positions are
//! relative to each message, with -1 reserved for the system instructions.
use super::{Dict, Obj, chats::request_choices, html, manual::heading, review::notice};
use super::{
    actions::{MISSING_CHAT, service_result},
    admin::{field, http_error},
    chats::request_selection,
};
use crate::{review::Mark, service::fields};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::collections::HashMap;

#[pyfunction]
fn request_page<'py>(
    preview: &Obj<'py>,
    items: &Obj<'py>,
    roles: &Dict<'py>,
    tr: &Obj<'py>,
    max_pages: usize,
    manual: bool,
) -> PyResult<Dict<'py>> {
    let py = preview.py();
    let page = request_choices(preview, items, roles, max_pages, tr)?;
    page.set_item(
        "change_example",
        py.import("cleaner.service")?.getattr("_example")?,
    )?;
    let refused = py
        .import("cleaner.web.i18n")?
        .call_method1("error_text", (tr, preview.getattr("refused")?))?;
    page.set_item("refused", refused.extract::<&str>()?.trim_end_matches('.'))?;
    let mut skipped = vec![];
    for pair in preview.getattr("skipped")?.try_iter()? {
        let pair = pair?;
        skipped.push((pair.get_item(0)?, tr.call1((pair.get_item(1)?,))?));
    }
    page.set_item("skipped", skipped)?;
    let outgoing = preview.getattr("outgoing")?;
    page.set_item("outgoing", &outgoing)?;
    if manual {
        page.set_item("text", py.None())?;
    } else {
        page.set_item("digest", "")?;
        page.set_item("model", "")?;
    }
    if outgoing.is_none() {
        page.set_item("sendable", false)?;
        page.set_item("leaks", 0)?;
        page.set_item("blocked", 0)?;
        return Ok(page);
    }
    let leaks = outgoing.getattr("leaks")?;
    let context = outgoing.getattr("context")?;
    let messages = context.getattr("messages")?;
    page.set_item("sendable", outgoing.getattr("sendable")?)?;
    page.set_item("blocked", outgoing.getattr("blocked")?)?;
    page.set_item("leaks", leaks.len()?)?;
    page.set_item("count", messages.len()?)?;
    let mut marks = HashMap::<isize, Vec<Mark>>::new();
    if !leaks.is_empty()? {
        let title = tr.call1(("Оригинал в исходящем тексте",))?;
        for entry in leaks.try_iter()? {
            let entry = entry?;
            let leak = entry.get_item(1)?;
            let range = (
                leak.getattr("start")?.extract()?,
                leak.getattr("end")?.extract()?,
            );
            marks
                .entry(entry.get_item(0)?.extract()?)
                .or_default()
                .push(notice(range, "leak", title.extract()?));
        }
    }
    let mut headings = HashMap::new();
    let compose = manual && !preview.getattr("stale")?.is_truthy()?;
    if compose {
        for (role, label) in roles.iter() {
            headings.insert(role.extract()?, tr.call1((label,))?.extract()?);
        }
    }
    let markup = py.import("markupsafe")?.getattr("Markup")?;
    let mut total = 0usize;
    let mut dialogue = String::new();
    let mut rows = vec![];
    let mut ends_cr = false;
    for n in 0..=messages.len()? {
        let (role, text) = if n == 0 {
            ("system".to_owned(), context.getattr("system")?)
        } else {
            let m = messages.get_item(n - 1)?;
            (m.getattr("role")?.extract::<String>()?, m.getattr("text")?)
        };
        total += text.len()?;
        if manual && !compose {
            continue;
        }
        let text = text.extract::<&str>()?;
        let marked = html(
            py,
            text,
            marks
                .get(&(n as isize - 1))
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )?;
        if compose {
            // The browser's textContent normalizes CRLF even across the
            // boundary between a message and the next heading.
            if n > 0 {
                dialogue.push_str("\n\n");
                total += 2 - usize::from(ends_cr);
            }
            ends_cr = text.ends_with('\r');
            let header = heading(&role, &headings)?;
            total += header.chars().count();
            total -= text.matches("\r\n").count();
            dialogue.push_str(&html(py, &header, &[])?);
            dialogue.push_str(&marked);
        } else if n == 0 {
            page.set_item("system", markup.call1((marked,))?)?;
        } else {
            rows.push((role, markup.call1((marked,))?));
        }
    }
    if compose {
        page.set_item("text", markup.call1((dialogue,))?)?;
    } else if !manual {
        page.set_item("messages", rows)?;
        page.set_item("model", context.getattr("model")?)?;
        page.set_item("digest", context.call_method0("digest")?)?;
    }
    page.set_item("total", total)?;
    Ok(page)
}

#[pyfunction]
fn transfer_page<'py>(
    state: &Obj<'py>,
    chat: &str,
    roles: &Dict<'py>,
    tr: &Obj<'py>,
    max_pages: usize,
    manual: bool,
) -> PyResult<Dict<'py>> {
    let py = state.py();
    let service = state.getattr("service")?;
    let repo = state.getattr("repo")?;
    let excluded = repo.call_method1("excluded_seqs", (chat,))?;
    let request =
        service.call_method1(if manual { "manual" } else { "outgoing" }, (chat, excluded));
    let preview = match request {
        Err(err)
            if manual
                && err.is_instance(py, &py.import("cleaner.service")?.getattr("EditRefused")?) =>
        {
            // The manual page can explain a refusal even with no request to copy.
            py.import("cleaner.service")?.getattr("Preview")?.call(
                (py.None(), py.None(), PyList::empty(py)),
                Some(&fields!(py,"refused"=>err.value(py).str()?)),
            )?
        }
        other => service_result(py, other, 409, MISSING_CHAT)?,
    };
    let items = repo.call_method1("items", (chat,))?;
    let page = request_page(&preview, &items, roles, tr, max_pages, manual)?;
    page.set_item("back", if manual { "manual" } else { "send" })?;
    page.set_item(
        "request_changes",
        service.call_method1("request_changes", (chat, &preview))?,
    )?;
    if manual {
        page.set_item("stale", preview.getattr("stale")?)?;
        page.set_item("manual_receipt", preview.getattr("manual_receipt")?)?;
    } else {
        page.set_item("provider", preview.getattr("provider")?)?;
    }
    Ok(page)
}

#[pyfunction]
fn choose_provider(service: &Obj<'_>, chat: &str, form: &Dict<'_>) -> PyResult<()> {
    let choice = field(form, "choice")?;
    let (provider, model) = choice.split_once('|').unwrap_or((&choice, ""));
    let result = service.call_method1(
        "set_provider",
        (chat, (!provider.is_empty()).then_some(provider), model),
    );
    service_result(service.py(), result, 400, MISSING_CHAT)?;
    Ok(())
}

#[pyfunction]
fn remember_copy(state: &Obj<'_>, session: &str, chat: &str, form: &Dict<'_>) -> PyResult<()> {
    let service = state.getattr("service")?;
    let card = field(form, "card")?;
    let receipt = if card.is_empty() {
        let receipt = field(form, "receipt")?;
        service_result(
            state.py(),
            service.call_method1("remember_manual_request", (chat, &receipt)),
            409,
            MISSING_CHAT,
        )?;
        receipt
    } else {
        service_result(
            state.py(),
            service.call_method1("remember_card", (chat, card, field(form, "digest")?)),
            409,
            MISSING_CHAT,
        )?
        .extract()?
    };
    state
        .getattr("manual_copies")?
        .call_method1("remember", (session, chat, receipt))?;
    Ok(())
}

#[pyfunction]
fn select_items(
    repo: &Obj<'_>,
    chat: &str,
    form: &Dict<'_>,
    item: Option<&str>,
) -> PyResult<String> {
    let back = field(form, "back")?;
    if let Some(item) = item {
        let excluded = field(form, "excluded")? == "yes";
        if !repo
            .call_method1("set_item_excluded", (chat, item, excluded))?
            .is_truthy()?
        {
            return Err(http_error(repo.py(), 404, "Элемент не найден")?);
        }
        let mode = if back == "conversation" {
            ""
        } else {
            "/advanced"
        };
        return Ok(format!("/chats/{chat}{mode}#item-{item}"));
    }
    let (shown, excluded) = request_selection(form, false)?;
    repo.call_method1("set_excluded", (chat, shown, excluded))?;
    let mode = if back == "manual" { "manual" } else { "send" };
    Ok(format!("/chats/{chat}/{mode}"))
}

// Local requests use their own explicit consent token. Cloud requests always
// combine on-screen exclusions with changes made in other tabs and leave the
// final digest comparison and leak check to the chat service.
#[pyfunction]
fn send_message(
    state: &Obj<'_>,
    chat: &str,
    user: &str,
    form: &Dict<'_>,
    local: bool,
) -> PyResult<String> {
    let service = state.getattr("service")?;
    let result = if local {
        let consent = field(form, "confirm_originals")? == "yes";
        service.call_method(
            "ask_local",
            (chat, user, form.get_item("selection")?),
            Some(&fields!(state.py(),"confirm_originals"=>consent)),
        )
    } else {
        let (_, confirmed) = request_selection(form, true)?;
        let exclude = state
            .getattr("repo")?
            .call_method1("excluded_seqs", (chat,))?
            .call_method1("union", (confirmed,))?;
        service.call_method1("send", (chat, user, field(form, "digest")?, exclude))
    };
    let item = service_result(state.py(), result, 400, MISSING_CHAT)?.getattr("id")?;
    Ok(format!("/chats/{chat}/advanced#item-{item}"))
}

#[pyfunction]
fn stop_message(service: &Obj<'_>, chat: &str, item: &str) -> PyResult<String> {
    let result = service.call_method1("stop", (chat, item));
    service_result(service.py(), result, 409, "Ответ уже получен или не найден")?;
    Ok(format!("/chats/{chat}/advanced#item-{item}"))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(transfer_page, m)?)?;
    m.add_function(wrap_pyfunction!(choose_provider, m)?)?;
    m.add_function(wrap_pyfunction!(remember_copy, m)?)?;
    m.add_function(wrap_pyfunction!(select_items, m)?)?;
    m.add_function(wrap_pyfunction!(send_message, m)?)?;
    m.add_function(wrap_pyfunction!(stop_message, m)?)?;
    m.add_function(wrap_pyfunction!(request_page, m)?)
}

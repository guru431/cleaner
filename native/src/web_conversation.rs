//! Sidebar, readiness and the common chat page context. Only inspect the
//! owner's ordinary and agent chats. Studio contexts have a separate page.
use super::{
    Dict, Obj,
    access::workspace_request,
    chats::{chat_index, chat_route},
    message,
    protocol::locale::ChatDisplay,
    response::{preference, redirect, web_page},
    timeline::chat_timeline,
};
use crate::service::{fields, last_included, local_pending};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::HashMap;

const KIND: (&str, &str) = ("cleaner-chat-kind", "__Host-cleaner-workspace-chat-kind");

fn chat_filter(request: &Obj<'_>, workspace: bool) -> PyResult<String> {
    let cookie = if workspace { KIND.1 } else { KIND.0 };
    let stored = request
        .getattr("cookies")?
        .call_method1("get", (cookie, "all"))?;
    let selected = request
        .getattr("query_params")?
        .call_method1("get", ("kind", stored))?;
    let selected = match selected.extract::<&str>()? {
        kind @ ("all" | "chat" | "agent") => kind,
        _ => "all",
    };
    request.getattr("state")?.setattr("chat_kind", selected)?;
    Ok(selected.to_owned())
}

// Never echo a search term in a redirect, including old GET bookmarks.
// Query text is accepted only from a POST form after the router checks CSRF.
#[pyfunction]
fn chats_page<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: Option<&Dict<'py>>,
    limit: usize,
    client: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let params = request.getattr("query_params")?;
    let query = if let Some(fields) = form {
        super::admin::field(fields, "q")?
            .chars()
            .take(limit)
            .collect::<String>()
    } else if params.contains("q")? {
        let url = request
            .getattr("url")?
            .call_method1("remove_query_params", ("q",))?;
        let mut path = url.getattr("path")?.extract::<String>()?;
        let rest = url.getattr("query")?;
        if rest.is_truthy()? {
            path.push('?');
            path.push_str(rest.extract()?);
        }
        return redirect(py, &path);
    } else {
        String::new()
    };
    let query = query.trim_matches(crate::text::space);
    let workspace = workspace_request(request)?;
    let user = viewer.getattr("user")?.getattr("id")?;
    let display = ChatDisplay::new(request)?;
    let chats = chat_sidebar(request, user.extract()?, query, workspace, client, &display)?;
    let fields = fields!(py, "chats" => chats, "q" => query);
    let response = web_page(request, "chats.html", viewer, 200, Some(&fields))?;
    if params.contains("kind")? {
        let kind = request.getattr("state")?.getattr("chat_kind")?;
        preference(request, &response, workspace, KIND, kind.extract()?)?;
    }
    if form.is_some() {
        response
            .getattr("headers")?
            .set_item("Cache-Control", "no-store")?;
    }
    Ok(response)
}

fn chat_sidebar<'py>(
    request: &Obj<'py>,
    owner: &str,
    query: &str,
    workspace: bool,
    client: &str,
    display: &ChatDisplay<'py>,
) -> PyResult<Vec<Dict<'py>>> {
    let py = request.py();
    let selected = chat_filter(request, workspace)?;
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let mut keys = HashMap::new();
    for key in repo.call_method1("api_keys", (owner,))?.try_iter()? {
        let key = key?;
        keys.insert(
            key.getattr("id")?.extract()?,
            key.getattr("name")?.extract()?,
        );
    }
    let states = repo.call_method1("item_states", (owner,))?;
    let mut displayed = vec![];
    let mut chats = vec![];
    let mut agents = false;
    for chat in repo
        .call_method("chats", (owner,), Some(&fields!(py,"skip_kind"=>client)))?
        .try_iter()?
    {
        let shown = display.chat(&chat?)?;
        let kind = shown.getattr("kind")?.extract::<String>()?;
        agents |= kind == "agent";
        chats.push((
            shown.getattr("id")?.extract()?,
            shown.getattr("title")?.extract()?,
            kind,
        ));
        displayed.push(shown);
    }
    let activity = if agents && matches!(selected.as_str(), "all" | "agent") {
        repo.call_method1("agent_conversation_activity", (owner,))?
            .extract()?
    } else {
        HashMap::new()
    };
    let need = request
        .getattr("query_params")?
        .call_method1("get", ("need",))?
        .eq("1")?;
    let rows = chat_index(
        chats,
        keys,
        states.extract()?,
        activity,
        &selected,
        need,
        query,
    );
    let zone = state.getattr("tz")?;
    let date = |dt: Obj<'py>| {
        dt.call_method1("astimezone", (&zone,))?
            .call_method0("date")
    };
    let today = date(state.getattr("clock")?.call_method0("now")?)?;
    let parse = py
        .import("datetime")?
        .getattr("datetime")?
        .getattr("fromisoformat")?;
    let mut result = Vec::with_capacity(rows.len());
    for (i, names, last, badge, total, duplicate) in rows {
        let chat = &displayed[i];
        let stamp = date(parse.call1((chat.getattr("updated_at")?,))?)?;
        let days = today
            .call_method1("__sub__", (stamp,))?
            .getattr("days")?
            .extract::<i64>()?;
        let group = match days {
            ..=0 => "Сегодня",
            1 => "Вчера",
            _ => "Раньше",
        };
        result.push(
            fields!(py, "id" => chat.getattr("id")?, "title" => chat.getattr("title")?,
            "updated_at" => chat.getattr("updated_at")?, "kind" => chat.getattr("kind")?,
            "agent_key" => names, "last_request" => last, "state" => badge,
            "messages" => total, "duplicate" => duplicate, "group" => group),
        );
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn provider_unavailable(
    repo: &Obj<'_>,
    provider_id: Option<&str>,
    model: &str,
    tr: &Obj<'_>,
) -> PyResult<String> {
    let Some(id) = provider_id.filter(|v| !v.is_empty()) else {
        return Ok(String::new());
    };
    let provider = repo.call_method1("provider", (id,))?;
    if provider.is_none() || !provider.getattr("models")?.contains(model)? {
        return Ok("Выбранной модели больше нет в подключениях: выберите модель ниже или скопируйте очищенное вручную".to_owned());
    }
    if !provider.getattr("enabled")?.is_truthy()? {
        return message(
            tr,
            "Подключение «{provider}» выключено администратором: выберите другую модель ниже или скопируйте очищенное вручную, ответ — во вкладку «Ответ вручную»",
            [("provider", provider.getattr("name")?)],
        );
    }
    Ok(String::new())
}

fn choices(repo: &Obj<'_>) -> PyResult<Vec<(String, String)>> {
    let mut choices = vec![];
    for provider in repo.call_method0("providers")?.try_iter()? {
        let provider = provider?;
        if !provider.getattr("enabled")?.is_truthy()? {
            continue;
        }
        let id = provider.getattr("id")?;
        let name = provider.getattr("name")?;
        for model in provider.getattr("models")?.try_iter()? {
            let model = model?;
            choices.push((format!("{id}|{model}"), format!("{name} — {model}")));
        }
    }
    Ok(choices)
}

fn local_hint(address: &Obj<'_>, remote: bool, tr: &Obj<'_>) -> PyResult<String> {
    // Never echo credentials, query strings or paths from the URL.
    let py = address.py();
    let parts = py
        .import("urllib.parse")?
        .call_method1("urlsplit", (address,))?;
    let host = parts
        .getattr("hostname")?
        .extract::<Option<String>>()?
        .unwrap_or_default();
    let mut node = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    match parts.getattr("port") {
        Ok(port) if port.is_truthy()? => node.push_str(&format!(":{port}")),
        Err(err) if !err.is_instance_of::<PyValueError>(py) => return Err(err),
        _ => {}
    }
    let label = if remote {
        "Без очистки: оригиналы уходят локальной модели на узел {node}"
    } else {
        "Без очистки: оригиналы остаются на этом сервере (локальная модель по адресу {node})"
    };
    message(tr, label, [("node", node)])
}

fn local_question(items: &Bound<'_, PyList>) -> PyResult<String> {
    if local_pending(items.as_any())? {
        return items
            .py()
            .import("cleaner.service")?
            .getattr("LOCAL_PENDING")?
            .extract();
    }
    for i in (0..items.len()).rev() {
        let item = items.get_item(i)?;
        if item.getattr("excluded")?.is_truthy()?
            || item.getattr("source")?.eq("instruction")?
            || !item.getattr("original")?.is_truthy()?
            || item
                .getattr("meta")?
                .call_method1("get", ("aborted",))?
                .is_truthy()?
        {
            continue;
        }
        if item.getattr("kind")?.eq("input")? {
            return Ok(String::new());
        }
        if matches!(
            item.getattr("status")?.extract::<&str>()?,
            "done" | "partial"
        ) {
            break;
        }
    }
    Ok("Добавьте вопрос".to_owned())
}

#[pyfunction]
fn conversation_page<'py>(
    request: &Obj<'py>,
    chat: &str,
    view: &Obj<'py>,
    tr: &Obj<'py>,
    max_pages: usize,
    damaged: Obj<'py>,
    local: Option<(Obj<'py>, bool)>,
) -> PyResult<Dict<'py>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let service = state.getattr("service")?;
    let entries = view.getattr("items")?;
    let items = PyList::empty(py);
    let mut pick = false;
    for entry in entries.try_iter()? {
        let item = entry?.getattr("item")?;
        pick |= item.getattr("kind")?.eq("input")? && item.getattr("status")?.eq("done")?;
        items.append(item)?;
    }
    let last = last_included(&items)?;
    let hint = match &last {
        None => "В чате ещё нет текста: сначала добавьте текст или вопрос",
        Some(item) if item.getattr("kind")?.eq("answer")? => {
            "Последним в чате стоит ответ: сначала добавьте текст или вопрос"
        }
        _ => "",
    };
    let transfer = repo.call_method1("manual_transfer", (chat,))?;
    let links = repo.call_method1("gold_links", (chat,))?;
    let mut purposes = vec![];
    for info in links.call_method0("values")?.try_iter()? {
        let purpose = info?.call_method1("get", ("purpose",))?;
        purposes.push(purpose.is_truthy()?.then_some(purpose));
    }
    let page = fields!(py,
        "max_chars"=>service.getattr("max_text_chars")?,"no_question"=>hint,"transfer"=>&transfer,
        "entries"=>chat_timeline(view,local.is_none(),tr.clone(),max_pages,damaged)?,
        "gold_count"=>links.len()?,"gold_purposes"=>purposes,
        "gold_revision"=>repo.call_method1("gold_links_digest",(links,))?,
        "gold_changed"=>request.getattr("query_params")?.call_method1("get",("gold_changed",))?.eq("1")?
    );
    let Some((target, remote)) = local else {
        page.set_item("can_pick", pick)?;
        return Ok(page);
    };
    let (id, model): (Option<String>, String) =
        repo.call_method1("chat_provider", (chat,))?.extract()?;
    let id = id.as_deref().filter(|s| !s.is_empty());
    let off = provider_unavailable(&repo, id, &model, tr)?;
    let progress = chat_route(
        py,
        &entries,
        chat,
        id.is_some() && off.is_empty(),
        &off,
        last.as_ref(),
    )?;
    if transfer.is_truthy()?
        && let Some(action) = progress.get_item("action")?
        && action.is_truthy()?
    {
        let url = action.get_item(1)?;
        let url = url.extract::<&str>()?;
        if url.ends_with("/manual") || url.ends_with("/send") {
            progress.set_item("action", py.None())?;
        }
    }
    let selection = service.call_method1("local_selection", (&target, view))?;
    let configured = !state.getattr("engines")?.is_none();
    page.set_item("route", progress)?;
    page.set_item("choices", choices(&repo)?)?;
    page.set_item(
        "chosen",
        id.map(|id| format!("{id}|{model}")).unwrap_or_default(),
    )?;
    page.set_item(
        "max_file_mb",
        state.getattr("max_file_bytes")?.extract::<usize>()? / 1_048_576,
    )?;
    page.set_item("layers", service.call_method1("layers", (chat,))?)?;
    page.set_item("local", configured)?;
    page.set_item("local_selection", selection.get_item(0)?)?;
    page.set_item("local_numbers", selection.get_item(1)?)?;
    page.set_item("local_model", target.getattr("model")?)?;
    page.set_item("local_pending", local_question(&items)?)?;
    page.set_item("remote_gateway", remote)?;
    page.set_item(
        "local_hint",
        if configured {
            local_hint(&target.getattr("url")?, remote, tr)?
        } else {
            String::new()
        },
    )?;
    Ok(page)
}

type Screen<'py> = (&'static str, Dict<'py>);

// The router has checked ownership. Studio contexts have a counts-only
// projection even for their owner. Never request the conversation view or
// ledger for those contexts.
fn chat_screen<'py>(
    request: &Obj<'py>,
    chat: &Obj<'py>,
    tr: &Obj<'py>,
    client: &str,
    advanced: bool,
) -> PyResult<Screen<'py>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let ui = py.import("cleaner.web.routes_chats")?;
    let id = chat.getattr("id")?;
    let id = id.extract::<&str>()?;
    let kind = chat.getattr("kind")?;
    let query = request.getattr("query_params")?;
    let types = py
        .import("cleaner.web.render")?
        .getattr("TYPE_NAMES")?
        .cast_into::<PyDict>()?;
    let screen = || {
        if kind.eq(client)? {
            let totals = super::ledger::client_totals(&repo, id, &query, &types, tr)?;
            return Ok(("client_chat.html", totals));
        }
        if kind.eq("agent")? {
            let labels = (
                types,
                ui.getattr("BLOCK_NAMES")?.cast_into()?,
                ui.getattr("REASON_NAMES")?.cast_into()?,
                ui.getattr("_UNREADABLE_NODE")?.cast_into()?,
            );
            let checks = (
                py.import("cleaner.core.agent.walk")?
                    .getattr("strings_of")?,
                py.import("cleaner.core.leakcheck")?.getattr("check")?,
            );
            let rows = super::ledger::ledger_page(
                &repo,
                chat,
                &query,
                ui.getattr("LEDGER_PAGE")?.extract()?,
                tr,
                labels,
                checks,
            )?;
            return Ok(("agent_chat.html", rows));
        }
        let view = state.getattr("service")?.call_method1("view", (id,))?;
        let local = if advanced {
            let target = py
                .import("cleaner.engines")?
                .call_method1("local_settings", (&repo,))?;
            let remote = !py
                .import("cleaner.local_llm")?
                .call_method1("is_loopback", (target.getattr("url")?,))?
                .is_truthy()?;
            Some((target, remote))
        } else {
            None
        };
        let damaged = py
            .import("cleaner.core.entities.labels")?
            .getattr("DAMAGED")?;
        let page = conversation_page(
            request,
            id,
            &view,
            tr,
            ui.getattr("_LISTED_PAGES")?.extract()?,
            damaged,
            local,
        )?;
        if advanced {
            page.set_item("gateway", super::actions::gateway_ready(&state)?)?;
            page.set_item("ocr_all", ui.getattr("OCR_ALL")?)?;
            page.set_item("layer_names", ui.getattr("LAYER_NAMES")?)?;
            page.set_item("layer_labels", ui.getattr("LAYER_LABELS")?)?;
            page.set_item("stages", ui.getattr("STAGES")?)?;
            Ok(("chat.html", page))
        } else {
            Ok(("conversation.html", page))
        }
    };
    super::actions::service_result(py, screen(), 409, super::actions::MISSING_CHAT)
}

#[pyfunction]
fn chat_response<'py>(
    request: &Obj<'py>,
    chat: &Obj<'py>,
    viewer: &Obj<'py>,
    client: &str,
    advanced: bool,
) -> PyResult<Obj<'py>> {
    let display = ChatDisplay::new(request)?;
    let (name, context) = chat_screen(request, chat, &display.tr, client, advanced)?;
    let owner = viewer.getattr("user")?.getattr("id")?;
    let chats = chat_sidebar(
        request,
        owner.extract()?,
        "",
        workspace_request(request)?,
        client,
        &display,
    )?;
    context.set_item("chat", chat)?;
    context.set_item("chats", chats)?;
    web_page(request, name, viewer, 200, Some(&context))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_response, m)?)?;
    m.add_function(wrap_pyfunction!(chats_page, m)?)?;
    m.add_function(wrap_pyfunction!(provider_unavailable, m)?)?;
    m.add_function(wrap_pyfunction!(conversation_page, m)?)
}

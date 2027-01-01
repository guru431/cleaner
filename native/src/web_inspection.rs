//! Present a single input from a fresh service view. Pending inputs have no
//! review or transfer controls, and a download must check deliverability again.
use super::{
    Dict, Obj,
    actions::{MISSING_ITEM, gateway_ready},
    admin::http_error,
    conversation::provider_unavailable,
    details::{review_reasons, review_suggestions, unchecked_items},
    extraction::review_extraction,
    review::{review_clues, review_content, surrogate_names},
    timeline::{can_retry, clean, digest, layers_ran},
};
use crate::{
    service::{fields, last_included},
    storage,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

#[pyfunction]
pub(super) fn input_view<'py>(view: &Obj<'py>, item_id: &str) -> PyResult<Obj<'py>> {
    let py = view.py();
    let input = py.import("cleaner.service")?.getattr("InputView")?;
    for entry in view.getattr("items")?.try_iter()? {
        let entry = entry?;
        if entry.is_instance(&input)? && entry.getattr("item")?.getattr("id")?.eq(item_id)? {
            return Ok(entry);
        }
    }
    Err(http_error(py, 404, MISSING_ITEM)?)
}

#[pyfunction]
fn download_input<'py>(
    service: &Obj<'py>,
    chat: &str,
    item_id: &str,
) -> PyResult<(Obj<'py>, String)> {
    let entry = input_view(&service.call_method1("view", (chat, item_id))?, item_id)?;
    if !entry.getattr("deliverable")?.is_truthy()? {
        return Err(http_error(
            service.py(),
            409,
            "Выдача заблокирована: текст не обработан, в нём найден оригинал или фрагмент запрещённого типа",
        )?);
    }
    let item = entry.getattr("item")?;
    let seq = item.getattr("seq")?.extract::<usize>()?;
    Ok((item.getattr("sanitized")?, format!("cleaned-{seq}.txt")))
}

#[pyfunction]
fn review_explanations<'py>(
    item: &Obj<'py>,
    state: &Obj<'py>,
    policies: &Obj<'py>,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = item.py();
    let render = py.import("cleaner.web.render")?;
    let ui = py.import("cleaner.web.routes_review")?;
    let policy_names = py
        .import("cleaner.web.routes_settings")?
        .getattr("POLICY_NAMES")?;
    let mut types = std::collections::HashMap::new();
    for (kind, label) in render.getattr("TYPE_NAMES")?.cast::<PyDict>()?.iter() {
        let rule = policies.call_method1("get", (&kind, "mask"))?;
        let name = tr.call1((policy_names.get_item(&rule)?,))?.extract()?;
        types.insert(
            kind.extract()?,
            (tr.call1((label,))?.extract()?, rule, name),
        );
    }
    let short = ui.getattr("SOURCE_SHORT")?.cast_into::<PyDict>()?;
    let mut sources = indexmap::IndexMap::new();
    for (code, label) in render.getattr("SOURCE_NAMES")?.cast::<PyDict>()?.iter() {
        let brief = short.get_item(&code)?.unwrap_or_else(|| label.clone());
        sources.insert(
            code.extract()?,
            (
                tr.call1((brief,))?.extract()?,
                tr.call1((label,))?.extract()?,
            ),
        );
    }
    let seniority = tr.call1((ui.getattr("_SENIORITY")?,))?;
    review_reasons(
        item,
        state.getattr("entities")?.cast()?,
        types,
        sources,
        seniority.extract()?,
        tr,
    )
}

fn gold_fields(
    page: &Dict<'_>,
    state: &Obj<'_>,
    chat: &str,
    item: &Obj<'_>,
    snapshot: &Obj<'_>,
) -> PyResult<()> {
    let repo = state.getattr("repo")?;
    let service = state.getattr("service")?;
    let (defaults, revision) = {
        let _lock = storage::lock(&repo)?;
        let defaults = service.call_method1("gold_defaults", (chat, item))?;
        let revision = repo.call_method1(
            "gold_item_revision",
            (chat, item.getattr("id")?, item.getattr("original")?),
        )?;
        (defaults, revision)
    };
    page.set_item("gold", defaults.get_item(0)?)?;
    page.set_item("contexts", defaults.get_item(1)?)?;
    page.set_item(
        "gold_digest",
        service.call_method1("gold_digest", (item, snapshot, revision))?,
    )
}

fn transfer_fields(
    page: &Dict<'_>,
    repo: &Obj<'_>,
    chat: &str,
    item: &str,
    seq: usize,
    tr: &Obj<'_>,
) -> PyResult<()> {
    let items = repo.call_method1("items", (chat,))?;
    let last = last_included(items.cast::<PyList>()?)?;
    let allowed = match last {
        None => false,
        Some(last) => last.getattr("kind")?.eq("input")?,
    };
    let provider = repo.call_method1("chat_provider", (chat,))?;
    let id = provider.get_item(0)?;
    let unavailable =
        provider_unavailable(repo, id.extract()?, provider.get_item(1)?.extract()?, tr)?;
    let send = id.is_truthy()? && unavailable.is_empty();
    page.set_item("transfer", if send { "send" } else { "manual" })?;
    page.set_item("transfer_note", unavailable)?;
    page.set_item("can_transfer", allowed)?;
    page.set_item("unchecked", unchecked_items(&items, item, seq)?)?;
    page.set_item(
        "next_review",
        repo.call_method1("next_ready_input", (chat, seq))?,
    )?;
    page.set_item("undo", repo.call_method1("undo_action", (chat,))?)
}

#[pyfunction]
fn review_page<'py>(
    request: &Obj<'py>,
    chat: &str,
    id: &str,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let view = state.getattr("service")?.call_method1("view", (chat, id))?;
    let entry = input_view(&view, id)?;
    let item = entry.getattr("item")?;
    let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
    let pending = !item.getattr("status")?.eq("done")?;
    let page = fields!(py,"item"=>&item,"pending"=>pending,"retry"=>can_retry(&item)?);
    if pending {
        let i18n = py.import("cleaner.web.i18n")?;
        page.set_item("progress", i18n.call_method1("progress_text", (tr, &meta))?)?;
        page.set_item(
            "error",
            i18n.call_method1("error_text", (tr, meta.call_method1("get", ("error", ""))?))?,
        )?;
        return Ok(page);
    }
    let snapshot = view.getattr("state")?;
    let render = py.import("cleaner.web.render")?;
    let ui = py.import("cleaner.web.routes_review")?;
    let chats = py.import("cleaner.web.routes_chats")?;
    let names = surrogate_names(snapshot.getattr("surrogates")?.cast()?)?.into_pyobject(py)?;
    let why = review_explanations(
        &item,
        &snapshot,
        &view.getattr("settings")?.getattr("policies")?,
        tr,
    )?;
    let types = render.getattr("TYPE_NAMES")?.cast_into::<PyDict>()?;
    let labels = (
        ui.getattr("_NOTICES")?.cast_into()?,
        render.getattr("SOURCE_NAMES")?.cast_into()?,
        render.getattr("OPENED")?.extract()?,
    );
    let content = review_content(&entry, &snapshot, &why, &names, tr, &types, labels)?;
    page.update(content.as_mapping())?;
    let extraction = review_extraction(
        &meta,
        tr,
        chats.getattr("OCR_ALL")?.extract()?,
        chats.getattr("LAYER_NAMES")?.cast()?,
        chats.getattr("LAYER_LABELS")?.cast()?,
    )?;
    page.update(extraction.as_mapping())?;
    let (hints, splits, secrets) = review_suggestions(
        &item,
        &snapshot,
        &names,
        (
            tr.call1(("Номер рядом с валютой или единицей измерения. Проверьте сумму.",))?
                .extract()?,
            tr.call1(("Разные правовые формы под одной меткой",))?
                .extract()?,
            tr.call1(("Секрет",))?.extract()?,
        ),
    )?;
    let repo = state.getattr("repo")?;
    let risk = if item.getattr("risk_status")?.eq("done")? {
        repo.call_method1("item_risk", (chat, id))?
    } else {
        py.None().into_bound(py)
    };
    let readiness = entry.getattr("readiness")?;
    let offer = request
        .getattr("query_params")?
        .call_method1("get", ("offer",))?
        .eq("gold")?
        && readiness.eq("reviewed")?;
    page.set_item("why", why)?;
    page.set_item("types", types)?;
    page.set_item("hints", hints)?;
    page.set_item("split_occurrences", splits)?;
    page.set_item("gold_secrets", secrets)?;
    page.set_item("clues", review_clues(&item, &risk)?)?;
    page.set_item("risk", risk)?;
    page.set_item("offer_gold", offer)?;
    page.set_item("gateway", gateway_ready(&state)?)?;
    page.set_item("layers_ran", layers_ran(&item)?)?;
    page.set_item("shown", digest(&clean(&item)?)?)?;
    page.set_item("stale", entry.getattr("stale")?)?;
    page.set_item("deliverable", entry.getattr("deliverable")?)?;
    page.set_item("readiness", readiness)?;
    page.set_item("leaks", entry.getattr("leaks")?.len()?)?;
    page.set_item("blocked", entry.getattr("blocked")?.len()?)?;
    transfer_fields(&page, &repo, chat, id, item.getattr("seq")?.extract()?, tr)?;
    gold_fields(&page, &state, chat, &item, &snapshot)?;
    Ok(page)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(review_page, m)?)?;
    m.add_function(wrap_pyfunction!(input_view, m)?)?;
    m.add_function(wrap_pyfunction!(download_input, m)?)?;
    m.add_function(wrap_pyfunction!(review_explanations, m)?)
}

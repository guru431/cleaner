//! Server-side projections over a consistent repository snapshot. Neither
//! plaintext originals nor model responses go into persisted span metadata.
use crate::{chat, text};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyFloat, PyList, PyTuple},
};
use std::collections::{BTreeSet, HashMap, HashSet};

macro_rules! fields {
    ($py:expr, $($key:expr => $value:expr),+ $(,)?) => {{
        let fields = PyDict::new($py);
        $(fields.set_item($key, $value)?;)+
        fields
    }};
}
pub(crate) use fields;

// Keep callbacks as ordinary Python callables for queue and storage adapters.
macro_rules! callback {
    ($py:expr, $function:ident, $($arg:expr),+ $(,)?) => {
        $py.import("functools")?.call_method1("partial", (pyo3::wrap_pyfunction!($function, $py)?, $($arg,)+))?
    };
}
pub(crate) use callback;

#[path = "service_delivery.rs"]
pub(crate) mod delivery;
#[path = "service_dispatch.rs"]
pub(crate) mod dispatch;
#[path = "service_edits.rs"]
mod edits;
#[path = "service_gold.rs"]
mod gold;
#[path = "service_input.rs"]
mod input;
#[path = "service_jobs.rs"]
mod jobs;
#[path = "service_manual.rs"]
mod manual;
#[path = "service_mutation.rs"]
pub(crate) mod mutation;
#[path = "service_operations.rs"]
mod operations;
#[path = "service_previews.rs"]
mod previews;
pub(crate) use operations::admit;
#[path = "service_rules.rs"]
mod rules;
pub(crate) use rules::edit_revision;
#[path = "service_view.rs"]
mod view;

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;
type Dict<'py> = Bound<'py, PyDict>;

pub(crate) const LAYERS: [&str; 2] = ["ner", "llm"];
const CHANGED: &str =
    "Чат изменился после предпросмотра: правка не применена — проверьте её последствия ещё раз";
const LOCAL_PENDING: &str = "Предыдущий ответ локальной модели ещё идёт: дождитесь его";

// Internal context managers release their resources and propagate errors.
pub(crate) fn managed<'py, T>(
    context: Obj<'py>,
    run: impl FnOnce(Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let py = context.py();
    let resource = context.call_method0("__enter__")?;
    let result = run(resource);
    match &result {
        Ok(_) => context.call_method1("__exit__", (py.None(), py.None(), py.None()))?,
        Err(e) => {
            context.call_method1("__exit__", (e.get_type(py), e.value(py), e.traceback(py)))?
        }
    };
    result
}

pub(crate) fn with_current_view<'py, T>(
    service: &Obj<'py>,
    chat: &str,
    item: Option<&str>,
    run: impl FnOnce(Obj<'py>) -> PyResult<T>,
) -> PyResult<T> {
    let (version, enabled, snapshot) = view::prepare_chat_view(service, chat, item)?;
    let _lock = crate::storage::lock(&service.getattr("repo")?)?;
    view::validate_chat_view(service, chat, item, version, &enabled, &snapshot)?;
    run(snapshot)
}

fn reject<T>(py: Python<'_>, message: &str) -> PyResult<T> {
    Err(PyErr::from_value(
        py.import("cleaner.service")?
            .getattr("EditRefused")?
            .call1((message,))?,
    ))
}

fn changed<T>(py: Python<'_>) -> PyResult<T> {
    reject(py, CHANGED)
}

pub(crate) fn refused<T>(py: Python<'_>, message: &str, code: &str) -> PyResult<T> {
    let class = py.import("cleaner.service")?.getattr("SendRefused")?;
    Err(PyErr::from_value(
        class.call((message,), Some(&fields!(py, "code" => code)))?,
    ))
}

fn replace<'py>(row: &Obj<'py>, fields: &Dict<'py>) -> PyResult<Obj<'py>> {
    row.py()
        .import("dataclasses")?
        .getattr("replace")?
        .call((row,), Some(fields))
}

fn metadata<'py>(item: &Obj<'py>, omit: &[&str]) -> PyResult<Dict<'py>> {
    let meta = item.getattr("meta")?.cast::<PyDict>()?.copy()?;
    for &key in omit {
        if meta.contains(key)? {
            meta.del_item(key)?;
        }
    }
    Ok(meta)
}

fn flag(map: &Dict<'_>, key: &str) -> PyResult<bool> {
    Ok(map
        .get_item(key)?
        .map(|v| v.is_truthy())
        .transpose()?
        .unwrap_or(false))
}

fn history(
    items: &List<'_>,
    exclude: Option<&Obj<'_>>,
    counts: Option<&Dict<'_>>,
) -> PyResult<Vec<chat::Item>> {
    items
        .iter()
        .map(|item| {
            let seq = item.getattr("seq")?.extract()?;
            let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
            Ok(chat::Item {
                seq,
                kind: item.getattr("kind")?.extract()?,
                source: item.getattr("source")?.extract()?,
                status: item.getattr("status")?.extract()?,
                original: item.getattr("original")?.is_truthy()?,
                edited: flag(&meta, "restored_edited")?,
                aborted: flag(&meta, "aborted")?,
                excluded: match exclude {
                    Some(ids) => ids.contains(seq)?,
                    None => item.getattr("excluded")?.is_truthy()?,
                },
                replacements: match counts {
                    Some(map) => map
                        .get_item(seq)?
                        .map(|v| v.extract())
                        .transpose()?
                        .unwrap_or(0),
                    None => item.getattr("spans")?.len()?,
                },
            })
        })
        .collect()
}

#[pyfunction]
fn request_counts(
    items: &List<'_>,
    exclude: &Obj<'_>,
    counts: Option<&Dict<'_>>,
) -> PyResult<Vec<usize>> {
    Ok(chat::request_counts(&history(
        items,
        Some(exclude),
        counts,
    )?))
}

#[pyfunction]
pub(crate) fn last_included<'py>(items: &List<'py>) -> PyResult<Option<Obj<'py>>> {
    for i in (0..items.len()).rev() {
        let item = items.get_item(i)?;
        if item.getattr("excluded")?.is_truthy()?
            || matches!(
                item.getattr("source")?.extract::<&str>()?,
                "instruction" | "local"
            )
            || flag(item.getattr("meta")?.cast::<PyDict>()?, "aborted")?
        {
            continue;
        }
        let status = item.getattr("status")?;
        if !status.eq("failed")?
            && (!item.getattr("kind")?.eq("answer")?
                || matches!(status.extract::<&str>()?, "queued" | "running")
                || item.getattr("original")?.is_truthy()?)
        {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

#[pyfunction]
fn manual_turn(items: &List<'_>) -> PyResult<String> {
    for i in (0..items.len()).rev() {
        let item = items.get_item(i)?;
        if item.getattr("kind")?.eq("answer")?
            && !item.getattr("source")?.eq("local")?
            && !flag(item.getattr("meta")?.cast::<PyDict>()?, "aborted")?
        {
            return item.getattr("id")?.extract();
        }
    }
    Ok(String::new())
}

#[pyfunction]
pub(crate) fn local_pending(items: &Obj<'_>) -> PyResult<bool> {
    pending_answer(items, Some("local"))
}

pub(crate) fn pending_answer(items: &Obj<'_>, source: Option<&str>) -> PyResult<bool> {
    for item in items.try_iter()? {
        let item = item?;
        if item.getattr("kind")?.eq("answer")?
            && (source.is_none() || item.getattr("source")?.eq(source)?)
            && matches!(
                item.getattr("status")?.extract::<&str>()?,
                "queued" | "running"
            )
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn cached_layers<'py>(
    item: &Obj<'py>,
    enabled: &Dict<'py>,
    span: &Obj<'py>,
    kind: &Obj<'py>,
) -> PyResult<(Bound<'py, PyTuple>, Vec<String>)> {
    let mut ran = vec![];
    if let Some(layers) = item.getattr("meta")?.cast::<PyDict>()?.get_item("layers")? {
        for name in layers.try_iter()? {
            let name = name?.extract::<String>()?;
            if flag(enabled, &name)? {
                ran.push(name);
            }
        }
    }
    let mut cached = vec![];
    for row in item.getattr("model_spans")?.try_iter()? {
        let row = row?;
        let source = row.get_item("source")?.extract::<String>()?;
        if ran.contains(&source) {
            let score = item
                .py()
                .get_type::<PyFloat>()
                .call1((row.call_method1("get", ("score", 1.0))?,))?;
            cached.push(span.call1((
                row.get_item("start")?,
                row.get_item("end")?,
                kind.call1((row.get_item("type")?,))?,
                source,
                score,
            ))?);
        }
    }
    Ok((PyTuple::new(item.py(), cached)?, ran))
}

#[pyfunction]
pub(crate) fn cached<'py>(item: &Obj<'py>, on: &Dict<'py>) -> PyResult<(Obj<'py>, Vec<String>)> {
    let py = item.py();
    let service = py.import("cleaner.service")?;
    let (hits, ran) = cached_layers(
        item,
        on,
        &service.getattr("Span")?,
        &service.getattr("EntityType")?,
    )?;
    let layers = service
        .getattr("Layers")?
        .call((), Some(&fields!(py, "cached" => hits)))?;
    Ok((layers, ran))
}

fn patterns<'py>(settings: &Obj<'py>) -> PyResult<Dict<'py>> {
    use sha2::{Digest, Sha256};
    let fields = PyDict::new(settings.py());
    let patterns = settings.getattr("patterns")?;
    if patterns.is_truthy()? {
        let hash = Sha256::digest(patterns.repr()?.to_str()?.as_bytes());
        fields.set_item("pattern_digest", format!("{hash:x}"))?;
    }
    Ok(fields)
}

#[pyfunction]
pub(crate) fn provider_connection<'py>(provider: &Obj<'py>) -> PyResult<Obj<'py>> {
    provider.py().import("cleaner.egress.cloud")?.call_method1(
        "Connection",
        (
            provider.getattr("protocol")?,
            provider.getattr("base_url")?,
            provider.getattr("auth_style")?,
            provider.getattr("api_key")?,
            provider.getattr("max_tokens")?,
            provider.getattr("extra_body")?,
        ),
    )
}

type Turns<'py> = (
    List<'py>,
    Vec<usize>,
    Vec<(usize, &'static str)>,
    Vec<(usize, &'static str, usize)>,
);
#[pyfunction]
fn cloud_turns<'py>(
    service: &Obj<'py>,
    chat_id: &str,
    items: &List<'py>,
    exclude: &Obj<'py>,
) -> PyResult<Turns<'py>> {
    let classes = items.py().import("cleaner.service")?;
    let enabled = service
        .call_method1("_enabled", (chat_id,))?
        .cast_into::<PyDict>()?;
    let turn = classes.getattr("Turn")?;
    let span = classes.getattr("Span")?;
    let kind = classes.getattr("EntityType")?;
    let rows = history(items, Some(exclude), None)?;
    let (choices, skipped) = match chat::cloud(&rows) {
        Ok(plan) => plan,
        Err(seq) => {
            return Err(PyErr::from_value(classes.getattr("SendRefused")?.call1(
                (format!("Текст {seq} ещё обрабатывается: дождитесь очистки"),),
            )?));
        }
    };
    let turns = PyList::empty(items.py());
    let mut seqs = vec![];
    let mut candidates = vec![];
    for (i, role, edited, supplied) in choices {
        let item = items.get_item(i)?;
        let text = if edited {
            item.getattr("sanitized")?
                .extract::<Option<String>>()?
                .unwrap_or_default()
                .into_pyobject(items.py())?
                .into_any()
        } else {
            item.getattr("original")?
        };
        let row = &rows[i];
        candidates.push((row.seq, role, text.len()?));
        let candidate = if role == "assistant" {
            turn.call1((role, text, PyTuple::empty(items.py()), false, "", supplied))?
        } else {
            let (cached, _) = cached_layers(&item, &enabled, &span, &kind)?;
            turn.call1((
                role,
                text,
                cached,
                item.getattr("strict_config")?,
                item.getattr("id")?,
            ))?
        };
        if !row.excluded {
            seqs.push(row.seq);
            turns.append(candidate)?;
        }
    }
    Ok((turns, seqs, skipped, candidates))
}

fn local_messages<'py>(
    items: &List<'py>,
    require_question: bool,
    restore: &Obj<'py>,
    seqs: Option<&List<'py>>,
) -> PyResult<Option<List<'py>>> {
    let history = history(items, None, None)?;
    let Some(plan) = chat::local(&history, require_question) else {
        return Ok(None);
    };
    let mut rows = vec![];
    for (i, role, source) in plan {
        let item = items.get_item(i)?;
        let text = match source {
            "edited" => item
                .getattr("sanitized")?
                .extract::<Option<String>>()?
                .unwrap_or_default(),
            "restore" => restore
                .call1((item.getattr("original")?,))?
                .getattr("text")?
                .extract()?,
            _ => item.getattr("original")?.extract()?,
        };
        rows.push((role.to_owned(), text));
        if let Some(seqs) = seqs {
            seqs.append(history[i].seq)?;
        }
    }
    let messages = PyList::empty(items.py());
    for (role, text) in chat::dialogue(rows) {
        let message = PyDict::new(items.py());
        message.set_item("role", role)?;
        message.set_item("content", text)?;
        messages.append(message)?;
    }
    Ok(Some(messages))
}

fn preview_changes<'py>(
    repo: &Obj<'py>,
    chat: &str,
    preview: &Obj<'py>,
) -> PyResult<Option<List<'py>>> {
    let outgoing = preview.getattr("outgoing")?;
    if outgoing.is_none()
        || !outgoing.getattr("sendable")?.is_truthy()?
        || preview.getattr("stale")?.is_truthy()?
    {
        return Ok(None);
    }
    let previous = repo.call_method1("last_request", (chat,))?;
    if previous.is_none() {
        return Ok(None);
    }
    request_changes(
        previous.cast::<PyDict>()?,
        preview.getattr("elements")?.cast::<PyDict>()?,
    )
    .map(Some)
}

fn request_changes<'py>(previous: &Dict<'py>, current: &Dict<'py>) -> PyResult<List<'py>> {
    let mut keys = BTreeSet::new();
    for map in [previous, current] {
        for (seq, _) in map.iter() {
            keys.insert(seq.extract::<usize>()?);
        }
    }
    let result = PyList::empty(previous.py());
    for seq in keys {
        match (previous.get_item(seq)?, current.get_item(seq)?) {
            (Some(old), Some(new)) if old.ne(&new)? => result.append((seq, "changed", old, new))?,
            (None, Some(new)) => result.append((seq, "added", "", new))?,
            (Some(old), None) => result.append((seq, "removed", old, ""))?,
            _ => {}
        }
    }
    Ok(result)
}

#[pyfunction]
fn extraction_meta<'py>(
    item: &Obj<'py>,
    extracted: &Obj<'py>,
    ocr_all: bool,
) -> PyResult<Dict<'py>> {
    let py = item.py();
    let meta = PyDict::new(py);
    let source = item.getattr("meta")?.cast_into::<PyDict>()?;
    meta.set_item("kind", extracted.getattr("kind")?)?;
    if source.contains("batch")? {
        meta.set_item("batch", source.as_any().get_item("batch")?)?;
        meta.set_item("position", source.as_any().get_item("position")?)?;
    }
    if item.getattr("strict_config")?.is_truthy()? {
        meta.set_item("strict_config", true)?;
    }
    if let Some(estimate) = source.get_item("estimate")? {
        meta.set_item("estimate", estimate)?;
    }
    for key in [
        "omissions",
        "truncated_utf8",
        "ambiguous_encoding",
        "uncached_formulas",
        "pages",
        "page_bounds",
        "hidden_sheets",
        "images",
        "omitted_attachments",
    ] {
        let value = extracted.getattr(key)?;
        if value.is_truthy()? {
            meta.set_item(key, value)?;
        }
    }
    for key in [
        "formatted_columns",
        "numeric_conflicts",
        "ocr_pages",
        "unread_pages",
        "failed_pages",
        "doubtful_pages",
    ] {
        let values = extracted.getattr(key)?;
        if values.is_truthy()? {
            meta.set_item(key, values.cast::<PyTuple>()?.to_list())?;
        }
    }
    if ocr_all {
        meta.set_item("ocr_all", true)?;
    }
    Ok(meta)
}

fn copy_attrs(row: &Dict<'_>, obj: &Obj<'_>, fields: &[&str]) -> PyResult<()> {
    for &name in fields {
        row.set_item(name, obj.getattr(name)?)?;
    }
    Ok(())
}

#[pyfunction]
fn record_spans<'py>(values: &Obj<'py>, notices: bool) -> PyResult<List<'py>> {
    let out = PyList::empty(values.py());
    for entry in values.try_iter()? {
        let entry = entry?;
        let row = PyDict::new(values.py());
        if notices {
            copy_attrs(&row, &entry, &["code", "start", "end"])?;
        } else {
            copy_attrs(&row, &entry, &["start", "end", "entity_id", "surrogate"])?;
            row.set_item(
                "sources",
                entry.getattr("sources")?.extract::<Vec<String>>()?,
            )?;
            if entry.getattr("validated")?.is_truthy()? {
                row.set_item("validated", true)?;
            }
        }
        let held = entry.getattr("held")?.extract::<Vec<String>>()?;
        if !held.is_empty() {
            row.set_item("held", held)?;
        }
        out.append(row)?;
    }
    Ok(out)
}

#[pyfunction]
fn record_models<'py>(values: &List<'py>) -> PyResult<List<'py>> {
    let out = PyList::empty(values.py());
    for entry in values {
        let row = PyDict::new(values.py());
        copy_attrs(&row, &entry, &["start", "end"])?;
        row.set_item("type", entry.getattr("type")?.getattr("value")?)?;
        row.set_item("source", entry.getattr("source")?)?;
        row.set_item(
            "score",
            entry.getattr("score")?.call_method1("__round__", (4,))?,
        )?;
        out.append(row)?;
    }
    Ok(out)
}

#[pyfunction]
fn sanitize_report<'py>(
    result: &Obj<'py>,
    entities: &Dict<'py>,
    item: &Obj<'py>,
    ran: &List<'py>,
) -> PyResult<Dict<'py>> {
    let report = PyDict::new(result.py());
    let mut counts = IndexMap::<String, usize>::new();
    for span in result.getattr("spans")?.try_iter()? {
        let entity = entities.as_any().get_item(span?.getattr("entity_id")?)?;
        *counts
            .entry(entity.getattr("type")?.extract()?)
            .or_default() += 1;
    }
    report.set_item("replaced", counts)?;
    report.set_item("notices", result.getattr("notices")?.len()?)?;
    report.set_item("leaks", result.getattr("leaks")?.len()?)?;
    report.set_item(
        "blocked",
        result.getattr("blocked")?.len()? + result.getattr("blocked_surrogates")?.len()?,
    )?;
    report.set_item("source", item.getattr("source")?)?;
    report.set_item("layers", ran)?;
    if let Some(kind) = item.getattr("meta")?.cast::<PyDict>()?.get_item("kind")?
        && kind.is_truthy()?
    {
        report.set_item("kind", kind)?;
    }
    Ok(report)
}

fn blocked_input<'py>(
    item: &Obj<'py>,
    entities: &Dict<'py>,
    denied: &HashSet<String>,
    kind: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
) -> PyResult<List<'py>> {
    let blocked = PyList::empty(item.py());
    let held = |row: &Obj<'py>| -> PyResult<bool> {
        if let Some(types) = row.cast::<PyDict>()?.get_item("held")? {
            for name in types.try_iter()? {
                if denied.contains(kind.call1((name?,))?.extract::<&str>()?) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    };
    for row in item.getattr("spans")?.try_iter()? {
        let row = row?;
        if let Some(owner) = entities.get_item(row.get_item("entity_id")?)?
            && (denied.contains(owner.getattr("type")?.extract::<&str>()?) || held(&row)?)
        {
            blocked.append(row)?;
        }
    }
    if !denied.is_empty() {
        for notice in item.getattr("notices")?.try_iter()? {
            if matches!(
                notice?.get_item("code")?.extract::<&str>()?,
                "surrogate_in_input" | "surrogate_private_ip"
            ) {
                let py = state.py();
                let finder = py
                    .import("cleaner.core.surrogates")?
                    .getattr("Finder")?
                    .call((state,), Some(&fields!(py, "loose" => true)))?;
                let hits = finder.call_method1("finditer", (item.getattr("original")?,))?;
                let notices = py
                    .import("cleaner.core.pipeline")?
                    .call_method1("pasted_notices", (state, settings, hits))?;
                for notice in &record_spans(&notices, true)? {
                    if held(&notice)? {
                        blocked.append(notice)?;
                    }
                }
                break;
            }
        }
    }
    Ok(blocked)
}

#[pyfunction]
fn gold_spans<'py>(
    spans: &List<'py>,
    entities: &Dict<'py>,
    contexts: &Dict<'py>,
) -> PyResult<List<'py>> {
    let mut sorted = Vec::with_capacity(spans.len());
    for row in spans {
        sorted.push((row.get_item("start")?.extract::<usize>()?, row));
    }
    sorted.sort_by_key(|row| row.0);
    let out = PyList::empty(spans.py());
    let mut numbers = HashMap::new();
    for (start, span) in sorted {
        let Some(entity) = entities.get_item(span.get_item("entity_id")?)? else {
            continue;
        };
        let id = entity.getattr("id")?.extract::<String>()?;
        let kind = entity.getattr("type")?.getattr("value")?;
        let next = numbers.len();
        let row = PyDict::new(spans.py());
        row.set_item("start", start)?;
        row.set_item("end", span.get_item("end")?)?;
        row.set_item("type", &kind)?;
        row.set_item("entity", *numbers.entry(id.clone()).or_insert(next))?;
        row.set_item("origin", entity.getattr("origin")?)?;
        if kind.eq("SECRET")? {
            row.set_item("secret_context", contexts.call_method1("get", (id, ""))?)?;
        }
        out.append(row)?;
    }
    Ok(out)
}

fn positions(item: &Obj<'_>) -> PyResult<Vec<text::Replacement>> {
    item.getattr("spans")?
        .try_iter()?
        .map(|row| {
            let row = row?;
            Ok((
                row.get_item("start")?.extract()?,
                row.get_item("end")?.extract()?,
                row.get_item("surrogate")?.extract()?,
            ))
        })
        .collect()
}

#[pyclass(module = "cleaner.service", get_all, set_all, eq)]
#[derive(PartialEq)]
struct TextChange {
    item_id: String,
    seq: usize,
    hidden: usize,
    opened: usize,
    relabeled: usize,
    exposed: usize,
    sent: bool,
    uncertain: bool,
    source: String,
    before: String,
    after: String,
}

#[pymethods]
impl TextChange {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(item_id, seq, hidden, opened, relabeled, exposed, sent, uncertain=false, source="paste".to_owned(), before=String::new(), after=String::new()))]
    fn new(
        item_id: String,
        seq: usize,
        hidden: usize,
        opened: usize,
        relabeled: usize,
        exposed: usize,
        sent: bool,
        uncertain: bool,
        source: String,
        before: String,
        after: String,
    ) -> Self {
        Self {
            item_id,
            seq,
            hidden,
            opened,
            relabeled,
            exposed,
            sent,
            uncertain,
            source,
            before,
            after,
        }
    }
}

#[pyfunction]
fn text_changes<'py>(pairs: Vec<(Obj<'py>, Obj<'py>)>, items: &List<'py>) -> PyResult<List<'py>> {
    let mut sent = HashSet::new();
    let mut uncertain = 0;
    for item in items {
        let source = item.getattr("source")?;
        let included = item
            .getattr("meta")?
            .cast::<PyDict>()?
            .get_item("included")?;
        if let Some(included) = included
            && included.is_truthy()?
        {
            if source.eq("api")? && item.getattr("original")?.is_truthy()? {
                sent.extend(included.extract::<Vec<usize>>()?);
            }
        } else if item.getattr("kind")?.eq("answer")? && !source.eq("local")? {
            uncertain = uncertain.max(item.getattr("seq")?.extract::<usize>()?);
        }
    }
    let changes = PyList::empty(items.py());
    for (old, new) in pairs {
        let before = old.getattr("sanitized")?;
        let after = new.getattr("sanitized")?;
        if before.eq(&after)? {
            continue;
        }
        let seq = old.getattr("seq")?.extract::<usize>()?;
        let (hidden, opened, relabeled, exposed) = chat::changes(
            positions(&old)?,
            positions(&new)?,
            old.getattr("exposed")?
                .extract::<Vec<String>>()?
                .into_iter()
                .collect(),
            new.getattr("exposed")?
                .extract::<Vec<String>>()?
                .into_iter()
                .collect(),
        );
        let shown = sent.contains(&seq);
        let (before, after) = if changes.len() < 5 {
            chat::example(
                before.extract::<Option<&str>>()?.unwrap_or_default(),
                after.extract::<Option<&str>>()?.unwrap_or_default(),
                chat::EXAMPLE_CONTEXT,
                chat::EXAMPLE_WIDTH,
            )
        } else {
            Default::default()
        };
        changes.append(TextChange {
            item_id: old.getattr("id")?.extract()?,
            seq,
            hidden,
            opened,
            relabeled,
            exposed,
            sent: shown,
            uncertain: !shown && seq < uncertain,
            source: old.getattr("source")?.extract()?,
            before,
            after,
        })?;
    }
    Ok(changes)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("LAYERS", PyTuple::new(m.py(), LAYERS)?)?;
    m.add("LOCAL_PENDING", LOCAL_PENDING)?;
    m.add("INPUT_SOURCES", PyTuple::new(m.py(), input::INPUT_SOURCES)?)?;
    m.add(
        "UNDOABLE",
        rules::UNDOABLE.iter().copied().collect::<IndexMap<_, _>>(),
    )?;
    delivery::register(m)?;
    jobs::register(m)?;
    m.add_class::<operations::ChatOperations>()?;
    m.add_class::<TextChange>()?;
    m.add_class::<previews::Preview>()?;
    m.add_class::<previews::EditPreview>()?;
    m.add_function(wrap_pyfunction!(provider_connection, m)?)?;
    m.add_function(wrap_pyfunction!(cached, m)?)?;
    view::register(m)?;
    m.add_function(wrap_pyfunction!(request_counts, m)?)?;
    m.add_function(wrap_pyfunction!(last_included, m)?)?;
    m.add_function(wrap_pyfunction!(manual_turn, m)?)?;
    m.add_function(wrap_pyfunction!(local_pending, m)?)?;
    m.add_function(wrap_pyfunction!(cached_layers, m)?)?;
    m.add_function(wrap_pyfunction!(cloud_turns, m)?)?;
    m.add_function(wrap_pyfunction!(extraction_meta, m)?)?;
    m.add_function(wrap_pyfunction!(record_spans, m)?)?;
    m.add_function(wrap_pyfunction!(record_models, m)?)?;
    m.add_function(wrap_pyfunction!(sanitize_report, m)?)?;
    m.add_function(wrap_pyfunction!(gold_spans, m)?)?;
    m.add_function(wrap_pyfunction!(text_changes, m)?)?;
    Ok(())
}

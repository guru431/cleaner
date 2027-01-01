//! Sidebar, next action in a dialogue, and confirmation-page selection.
use super::{Dict, Obj};
use crate::text::space;
use indexmap::IndexSet;
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::collections::{HashMap, HashSet};

type ItemState = (String, String, bool);

fn state(items: &[ItemState]) -> &'static str {
    let (mut seen_answer, mut processing, mut answering, mut review) = (false, false, false, false);
    for (kind, status, reviewed) in items.iter().rev() {
        match (kind.as_str(), status.as_str()) {
            ("input", "failed") => return "failed",
            ("input", "queued" | "running") => processing = true,
            ("input", "done") if !reviewed => review = true,
            ("answer", status) => {
                if !seen_answer {
                    // Only the most recent answer can require a retry.
                    if status == "failed" {
                        return "failed";
                    }
                    seen_answer = true;
                }
                answering |= matches!(status, "queued" | "running");
            }
            _ => {}
        }
    }
    if processing {
        "processing"
    } else if answering {
        "answering"
    } else if review {
        "review"
    } else {
        ""
    }
}

#[pyfunction]
pub(super) fn chat_list_state(items: Vec<ItemState>) -> &'static str {
    state(&items)
}

type Listed = (usize, String, String, &'static str, usize, bool);

#[pyfunction]
pub(super) fn chat_index(
    chats: Vec<(String, String, String)>,
    keys: HashMap<String, String>,
    states: HashMap<String, Vec<ItemState>>,
    activity: HashMap<String, Vec<(String, String)>>,
    selected: &str,
    needs_action: bool,
    query: &str,
) -> Vec<Listed> {
    let mut titles = HashMap::<&str, usize>::new();
    for (_, title, _) in &chats {
        *titles.entry(title).or_default() += 1;
    }
    let needle = query.trim_matches(space).to_lowercase();
    let mut result = vec![];
    for (i, (id, title, kind)) in chats.iter().enumerate() {
        if selected != "all" && selected != kind {
            continue;
        }
        let items = states.get(id).map(Vec::as_slice).unwrap_or_default();
        let badge = if kind == "agent" { "" } else { state(items) };
        if needs_action && !matches!(badge, "review" | "failed") {
            continue;
        }
        let mut names = IndexSet::new();
        let mut last = "";
        for (key, ts) in activity.get(id).into_iter().flatten() {
            if let Some(name) = keys.get(key) {
                names.insert(name.as_str());
            }
            last = last.max(ts.as_str());
        }
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        if !needle.is_empty() && !format!("{title} {names}").to_lowercase().contains(&needle) {
            continue;
        }
        result.push((
            i,
            names,
            last.to_owned(),
            badge,
            items.len(),
            titles[title.as_str()] > 1,
        ));
    }
    result
}

#[pyfunction]
pub(super) fn chat_route<'py>(
    py: Python<'py>,
    entries: &Obj<'py>,
    chat: &str,
    chosen: bool,
    off: &str,
    last: Option<&Obj<'py>>,
) -> PyResult<Dict<'py>> {
    let route = |stage: u8, state: &str, action: Option<(&str, String)>, hint: &str| {
        let row = PyDict::new(py);
        row.set_item("stage", stage)?;
        row.set_item("state", state)?;
        row.set_item("action", action)?;
        row.set_item("hint", hint)?;
        Ok(row)
    };
    let empty = || route(0, "", None, "Вставьте текст или загрузите файл ниже");
    let mut inputs = vec![];
    let mut tail = None;
    for entry in entries.try_iter()? {
        let entry = entry?;
        let item = entry.getattr("item")?;
        if item.getattr("excluded")?.is_truthy()? || item.getattr("source")?.eq("local")? {
            continue;
        }
        let answer = item.getattr("kind")?.eq("answer")?;
        tail = Some(answer);
        if !answer {
            inputs.push((
                entry.getattr("readiness")?.extract::<String>()?,
                item.getattr("id")?.extract::<String>()?,
            ));
        }
    }
    let Some(answer) = tail else {
        return empty();
    };
    if let Some(item) = last
        && item.getattr("kind")?.eq("answer")?
    {
        let waiting = matches!(
            item.getattr("status")?.extract::<&str>()?,
            "queued" | "running"
        );
        let text = if waiting {
            "Модель отвечает…"
        } else {
            "Продолжить — следующий текст или вопрос ниже"
        };
        let row = route(3, "", None, text)?;
        let skipped = inputs
            .iter()
            .any(|(s, _)| !matches!(s.as_str(), "reviewed" | "failed"));
        row.set_item("skipped", PyTuple::new(py, skipped.then_some(1))?)?;
        return Ok(row);
    }
    if inputs.iter().any(|(s, _)| s == "processing") {
        return route(0, "processing", None, "Дождитесь очистки");
    }
    if answer && last.is_some() {
        return route(
            2,
            "failed",
            chosen.then(|| ("Повторить", format!("/chats/{chat}/send"))),
            "Ответ не получен",
        );
    }
    for readiness in ["blocked", "review"] {
        if let Some((_, id)) = inputs.iter().find(|(s, _)| s == readiness) {
            return route(
                1,
                readiness,
                Some(("Проверить", format!("/chats/{chat}/items/{id}"))),
                "",
            );
        }
    }
    if !inputs.iter().any(|(s, _)| s == "reviewed") {
        let action = inputs
            .last()
            .map(|(_, id)| ("Открыть", format!("#item-{id}")));
        return route(0, if action.is_some() { "failed" } else { "" }, action, "");
    }
    if last.is_none() {
        return empty();
    }
    if chosen {
        return route(
            2,
            "reviewed",
            Some(("Подтвердить отправку…", format!("/chats/{chat}/send"))),
            "",
        );
    }
    let hint = if off.is_empty() {
        "ответ модели — затем во вкладку «Ответ вручную»"
    } else {
        off
    };
    route(
        2,
        "reviewed",
        Some(("Подготовить диалог…", format!("/chats/{chat}/manual"))),
        hint,
    )
}

fn numbers(form: &Dict<'_>, name: &str) -> PyResult<HashSet<u32>> {
    let Some(field) = form.get_item(name)? else {
        return Ok(HashSet::new());
    };
    Ok(field
        .extract::<&str>()?
        .split(',')
        .filter(|s| s.len() < 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|s| s.parse().ok())
        .collect())
}

// A pick updates only checkboxes whose state changed since the page was
// shown, so an unrelated edit in a second tab survives the rebuild.
#[pyfunction]
pub(super) fn request_selection(
    form: &Dict<'_>,
    sending: bool,
) -> PyResult<(HashSet<u32>, HashSet<u32>)> {
    let mut shown = numbers(form, "shown")?;
    let mut excluded = HashSet::new();
    for &seq in &shown {
        if !form.contains(format!("in-{seq}"))? {
            excluded.insert(seq);
        }
    }
    if sending {
        let confirmed = numbers(form, "exclude")?;
        if form.contains("shown")? && excluded != confirmed {
            return Err(super::admin::http_error(
                form.py(),
                400,
                "Состав изменился. Пересоберите запрос.",
            )?);
        }
        excluded = confirmed;
    } else if form.contains("initial")? {
        let original = numbers(form, "initial")?;
        shown.retain(|seq| original.contains(seq) != excluded.contains(seq));
    }
    Ok((shown, excluded))
}

type Candidate = (usize, String, usize);

// Excluding an assistant turn glues the nearest retained user turns on
// either side. Multiple excluded turns can share the same two neighbours.
fn glued_turns(candidates: &[Candidate], excluded: &HashSet<usize>) -> Vec<usize> {
    let mut result = vec![];
    let mut pending = vec![];
    let mut user = false;
    for (seq, role, _) in candidates {
        if role == "system" {
            continue;
        }
        if excluded.contains(seq) {
            if user && role == "assistant" {
                pending.push(*seq);
            }
        } else {
            user = role == "user";
            if user {
                result.append(&mut pending);
            } else {
                pending.clear();
            }
        }
    }
    result
}

pub(super) fn request_choices<'py>(
    preview: &Obj<'py>,
    items: &Obj<'py>,
    roles: &Dict<'py>,
    max_pages: usize,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = preview.py();
    let outgoing = preview.getattr("outgoing")?;
    let ready = !outgoing.is_none()
        && outgoing.getattr("sendable")?.is_truthy()?
        && !preview.getattr("stale")?.is_truthy()?;
    let mut candidates: Vec<Candidate> = preview.getattr("candidates")?.extract()?;
    let excluded: Vec<usize> = preview.getattr("excluded")?.extract()?;
    let off: HashSet<_> = excluded.iter().copied().collect();
    let elements = preview.getattr("elements")?.cast_into::<PyDict>()?;
    let mut by_seq = HashMap::<usize, _>::new();
    for item in items.try_iter()? {
        let item = item?;
        by_seq.insert(item.getattr("seq")?.extract()?, item);
    }
    let glued = glued_turns(&candidates, &off);
    candidates.sort_by_key(|(_, role, _)| role != "system");
    let mut picks = vec![];
    let mut ignored = vec![];
    let mut numbers = vec![];
    for (seq, role, chars) in candidates {
        let row = PyDict::new(py);
        let on = !off.contains(&seq);
        let item = by_seq.get(&seq);
        let text = elements.get_item(seq)?;
        row.set_item("seq", seq)?;
        row.set_item(
            "role",
            tr.call1((roles
                .get_item(&role)?
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(role))?,))?,
        )?;
        row.set_item("chars", chars)?;
        row.set_item("clean", text.as_ref().map(|s| s.len()).transpose()?)?;
        row.set_item("on", on)?;
        row.set_item("item", item)?;
        let fragment = if let Some(s) = text
            && ready
        {
            s.extract::<&str>()?.chars().take(240).collect::<String>()
        } else {
            String::new()
        };
        row.set_item("fragment", fragment)?;
        if let Some(i) = item
            && on
        {
            row.set_item(
                "partial",
                super::review::extraction_summary(
                    i.getattr("meta")?.cast::<PyDict>()?,
                    tr,
                    max_pages,
                )?,
            )?;
        } else {
            row.set_item("partial", "")?;
        }
        if !on {
            ignored.push(row.clone());
        }
        picks.push(row);
        numbers.push(seq.to_string());
    }
    let result = PyDict::new(py);
    result.set_item("picks", picks)?;
    result.set_item("excluded", ignored)?;
    result.set_item("glued", glued)?;
    result.set_item("shown", numbers.join(","))?;
    result.set_item(
        "exclude",
        excluded
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_list_state, m)?)?;
    m.add_function(wrap_pyfunction!(chat_index, m)?)?;
    m.add_function(wrap_pyfunction!(chat_route, m)?)?;
    m.add_function(wrap_pyfunction!(request_selection, m)?)?;
    Ok(())
}

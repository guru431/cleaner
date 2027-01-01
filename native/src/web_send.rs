//! Render the exact preview approved by the pipeline. Leak positions are
//! relative to each message, with -1 reserved for the system instructions.
use super::{Dict, Obj, chats::request_choices, html, manual::heading, review::notice};
use crate::review::Mark;
use pyo3::prelude::*;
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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(request_page, m)?)
}

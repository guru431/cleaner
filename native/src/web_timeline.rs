//! Build the timeline only from a ChatService view. The renderer is
//! responsible for HTML escaping and locale-specific message formatting.
use super::{Dict, Obj, review};
use indexmap::IndexSet;
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};
use sha2::{Digest, Sha256};

pub(super) fn digest(text: &Obj<'_>) -> PyResult<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(text.extract::<&str>()?.as_bytes())
    ))
}
pub(super) fn clean<'py>(item: &Obj<'py>) -> PyResult<Obj<'py>> {
    let sanitized = item.getattr("sanitized")?;
    if sanitized.is_none() {
        Ok(PyString::new(item.py(), "").into_any())
    } else {
        Ok(sanitized)
    }
}

#[pyfunction]
pub(super) fn can_retry(item: &Obj<'_>) -> PyResult<bool> {
    Ok(item.getattr("kind")?.eq("input")?
        && matches!(
            item.getattr("status")?.extract::<&str>()?,
            "done" | "failed"
        )
        && item.getattr("original")?.is_truthy()?)
}

#[pyfunction]
pub(super) fn layers_ran(item: &Obj<'_>) -> PyResult<String> {
    let layers = item.getattr("meta")?.call_method1("get", ("layers",))?;
    let mut ran = vec!["1–3"];
    if layers.is_truthy()? {
        for (layer, label) in [("ner", "4"), ("llm", "5")] {
            if layers.contains(layer)? {
                ran.push(label);
            }
        }
    }
    Ok(ran.join(", "))
}

struct Timeline<'py> {
    state: Obj<'py>,
    names: Dict<'py>,
    types: Dict<'py>,
    segments: Dict<'py>,
    markup: Obj<'py>,
    i18n: Bound<'py, PyModule>,
    tr: Obj<'py>,
    editing: bool,
    max_pages: usize,
    damaged: Obj<'py>,
}

impl<'py> Timeline<'py> {
    fn error(&self, meta: &Obj<'py>) -> PyResult<Obj<'py>> {
        self.i18n.call_method1(
            "error_text",
            (&self.tr, meta.call_method1("get", ("error", ""))?),
        )
    }
    fn input(
        &self,
        row: &Dict<'py>,
        item: &Obj<'py>,
        entry: &Obj<'py>,
        meta: &Obj<'py>,
    ) -> PyResult<()> {
        let deliverable = entry.getattr("deliverable")?.is_truthy()?;
        let text = clean(item)?;
        row.set_item("kind", "input")?;
        row.set_item("stale", entry.getattr("stale")?)?;
        row.set_item("readiness", entry.getattr("readiness")?)?;
        row.set_item("original", item.getattr("original")?)?;
        row.set_item(
            "clean_digest",
            if deliverable {
                digest(&text)?
            } else {
                String::new()
            },
        )?;
        for key in ["batch", "position"] {
            row.set_item(key, meta.call_method1("get", (key,))?)?;
        }
        let retry = can_retry(item)?;
        if self.editing && retry {
            row.set_item("edit_digest", digest(&item.getattr("original")?)?)?;
        }
        if !item.getattr("status")?.eq("done")? {
            row.set_item("error", self.error(meta)?)?;
            row.set_item(
                "progress",
                self.i18n.call_method1("progress_text", (&self.tr, meta))?,
            )?;
            row.set_item("retry", retry)?;
            return Ok(());
        }
        let leaks = entry.getattr("leaks")?;
        let blocked = entry.getattr("blocked")?;
        row.set_item("deliverable", deliverable)?;
        row.set_item("leaks", leaks.len()?)?;
        row.set_item("blocked", blocked.len()?)?;
        row.set_item(
            "partial",
            review::extraction_summary(meta.cast::<PyDict>()?, &self.tr, self.max_pages)?,
        )?;
        row.set_item("layers", layers_ran(item)?)?;
        let pages = meta.call_method1("get", ("ocr_pages",))?;
        row.set_item("ocr", if pages.is_none() { 0 } else { pages.len()? })?;
        row.set_item("exposed", super::review::exposed_names(&self.names, item)?)?;
        let marks = review::review_marks(
            item,
            self.state.getattr("entities")?.cast::<PyDict>()?,
            review::blocked_at(&blocked)?,
            Some(review::leak_ranges(&leaks)?),
            &self.types,
            &self.tr,
        )?;
        row.set_item(
            "html",
            self.markup
                .call1((super::html(item.py(), text.extract()?, &marks)?,))?,
        )?;
        row.set_item("pickable", true)
    }

    fn answer(
        &self,
        row: &Dict<'py>,
        item: &Obj<'py>,
        entry: &Obj<'py>,
        meta: &Obj<'py>,
    ) -> PyResult<()> {
        let raw = item.getattr("original")?;
        let result = entry.getattr("result")?;
        let restored = result.getattr("text")?;
        row.set_item("kind", "answer")?;
        row.set_item("raw", &raw)?;
        row.set_item("error", self.error(meta)?)?;
        for key in ["provider", "model"] {
            row.set_item(key, meta.call_method1("get", (key, ""))?)?;
        }
        for key in ["received_counts", "edited_labels"] {
            row.set_item(key, meta.call_method1("get", (key,))?)?;
        }
        row.set_item("counters", result.getattr("counters")?)?;
        row.set_item(
            "edited",
            meta.call_method1("get", ("restored_edited", false))?,
        )?;
        row.set_item("raw_edited", meta.contains("revised_counts")?)?;
        let mut suspect = IndexSet::<String>::new();
        for found in self.damaged.call_method1("findall", (&raw,))?.try_iter()? {
            suspect.insert(found?.extract()?);
            if suspect.len() == 20 {
                break;
            }
        }
        row.set_item("suspect", suspect.into_iter().collect::<Vec<_>>())?;
        for (name, text, attr) in [
            ("html", &restored, "segments"),
            ("raw_html", &raw, "raw_segments"),
        ] {
            let marks = review::restored_marks(&result.getattr(attr)?, &self.segments, &self.tr)?;
            row.set_item(
                name,
                self.markup
                    .call1((super::html(item.py(), text.extract()?, &marks)?,))?,
            )?;
        }
        let ready = matches!(
            item.getattr("status")?.extract::<&str>()?,
            "done" | "partial"
        );
        let remote = !item.getattr("source")?.eq("local")? && raw.is_truthy()?;
        row.set_item(
            "pickable",
            remote && ready && !meta.call_method1("get", ("aborted",))?.is_truthy()?,
        )?;
        if self.editing && ready {
            row.set_item("edit_digest", digest(&restored)?)?;
            if remote {
                row.set_item("raw_digest", digest(&raw)?)?;
            }
        }
        Ok(())
    }
}

#[pyfunction]
pub(super) fn chat_timeline<'py>(
    view: &Obj<'py>,
    editing: bool,
    tr: Obj<'py>,
    max_pages: usize,
    damaged: Obj<'py>,
) -> PyResult<Vec<Dict<'py>>> {
    let py = view.py();
    let state = view.getattr("state")?;
    let render = py.import("cleaner.web.render")?;
    let names = review::surrogate_names(state.getattr("surrogates")?.cast::<PyDict>()?)?;
    let table = Timeline {
        state,
        names: names.into_pyobject(py)?,
        types: render.getattr("TYPE_NAMES")?.cast_into::<PyDict>()?,
        segments: render.getattr("SEGMENT_NAMES")?.cast_into::<PyDict>()?,
        markup: py.import("markupsafe")?.getattr("Markup")?,
        i18n: py.import("cleaner.web.i18n")?,
        tr,
        editing,
        max_pages,
        damaged,
    };
    let mut rows = vec![];
    for entry in view.getattr("items")?.try_iter()? {
        let entry = entry?;
        let item = entry.getattr("item")?;
        let row = PyDict::new(py);
        for key in ["id", "seq", "source", "status", "excluded"] {
            row.set_item(key, item.getattr(key)?)?;
        }
        let meta = item.getattr("meta")?;
        if item.getattr("kind")?.eq("input")? {
            table.input(&row, &item, &entry, &meta)?;
        } else {
            table.answer(&row, &item, &entry, &meta)?;
        }
        rows.push(row);
    }
    Ok(rows)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(chat_timeline, m)?)?;
    m.add_function(wrap_pyfunction!(layers_ran, m)?)?;
    m.add_function(wrap_pyfunction!(can_retry, m)?)
}

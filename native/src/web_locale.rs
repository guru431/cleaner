//! Translation catalogs and localized defaults. A custom title is never
//! rewritten, even when it starts like a generated title.
use crate::web::{Dict, Obj};
use indexmap::IndexMap;
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use serde::de::{Deserializer, MapAccess, Visitor};
use std::path::PathBuf;

type Messages = IndexMap<String, String>;

struct UniqueMessages;
impl<'de> Visitor<'de> for UniqueMessages {
    type Value = Messages;

    fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str("translation catalog")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Messages, A::Error> {
        let mut messages = Messages::new();
        while let Some((key, value)) = source.next_entry::<String, String>()? {
            if messages.contains_key(&key) {
                return Err(serde::de::Error::custom(format!("Повтор перевода {key:?}")));
            }
            messages.insert(key, value);
        }
        Ok(messages)
    }
}

#[pyfunction]
fn locale_catalog(directory: PathBuf) -> PyResult<(Messages, Messages)> {
    let mut files = std::fs::read_dir(directory)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    files.sort();
    let mut all = Messages::new();
    let mut client = None;
    for path in files {
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let bytes = std::fs::read(&path)?;
        let mut parser = serde_json::Deserializer::from_slice(&bytes);
        let entries = (&mut parser)
            .deserialize_map(UniqueMessages)
            .and_then(|entries| parser.end().map(|()| entries))
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        if entries.keys().any(|k| all.contains_key(k)) {
            return Err(PyValueError::new_err(format!(
                "Повтор перевода в {}",
                path.file_name().unwrap_or_default().to_string_lossy()
            )));
        }
        if path.ends_with("client.json") {
            client = Some(entries.clone());
        }
        all.extend(entries);
    }
    Ok((
        all,
        client.ok_or_else(|| PyValueError::new_err("Missing client.json"))?,
    ))
}

#[pyfunction]
fn requested_language(method: &str, values: Vec<String>) -> Option<String> {
    match values.as_slice() {
        [one] if method == "GET" && matches!(one.as_str(), "ru" | "en") => Some(one.clone()),
        _ => None,
    }
}

#[pyfunction]
fn progress_text<'py>(meta: &Dict<'py>, translate: &Obj<'py>, english: bool) -> PyResult<Obj<'py>> {
    let progress = meta.call_method1("get", ("progress", ""))?;
    if english
        && let Some(estimate) = meta.get_item("estimate")?
        && estimate.is_truthy()?
        && estimate.contains("pages")?
        && progress.extract::<&str>()?.starts_with("страниц ")
    {
        let fields = estimate.cast::<PyDict>()?;
        let text = if fields.call_method1("get", ("ocr_pages",))?.is_truthy()?
            && fields.contains("minutes")?
        {
            "страниц {pages}, из них сканов {ocr_pages}, ≈{minutes} мин распознавания"
        } else {
            "страниц {pages}"
        };
        return translate.call((text,), Some(fields));
    }
    Ok(progress)
}

#[pyfunction]
fn display_chat<'py>(
    chat: &Obj<'py>,
    tz: &Obj<'py>,
    tr: &Obj<'py>,
    english: bool,
) -> PyResult<Obj<'py>> {
    let py = chat.py();
    let kind = chat.getattr("kind")?;
    let title: String = chat.getattr("title")?.extract()?;
    let created = chat.getattr("created_at")?;
    let parsed = || {
        py.import("datetime")?
            .getattr("datetime")?
            .call_method1("fromisoformat", (&created,))
    };
    let fields = PyDict::new(py);
    let values = PyDict::new(py);
    let date_pattern = if english {
        "%Y-%m-%d %H:%M"
    } else {
        "%d.%m.%Y %H:%M"
    };
    let default = |local: &Obj<'py>| -> PyResult<()> {
        values.set_item("date", local.call_method1("strftime", (date_pattern,))?)?;
        fields.set_item("title", tr.call(("Чат от {date}",), Some(&values))?)
    };
    if kind.eq("studio_manual")? {
        fields.set_item("kind", "chat")?;
        if title == "Studio" {
            default(&parsed()?.call_method1("astimezone", (tz,))?)?;
        }
    } else if kind.eq("chat")?
        && created.is_truthy()?
        && let Some(suffix) = title
            .strip_prefix("Консультация от ")
            .or_else(|| title.strip_prefix("Чат от "))
    {
        let local = parsed()?.call_method1("astimezone", (tz,))?;
        if local
            .call_method1("strftime", ("%d.%m.%Y %H:%M",))?
            .eq(suffix)?
        {
            default(&local)?;
        }
    } else if english
        && kind.eq("agent")?
        && created.is_truthy()?
        && let Some((name, date)) = title
            .strip_prefix("Агент: ")
            .and_then(|s| s.rsplit_once(", "))
    {
        let time = parsed()?;
        if time.call_method1("strftime", ("%d.%m.%Y",))?.eq(date)? {
            values.set_item("name", name)?;
            values.set_item("date", time.call_method1("strftime", ("%Y-%m-%d",))?)?;
            fields.set_item("title", tr.call(("Агент: {name}, {date}",), Some(&values))?)?;
        }
    }
    if fields.is_empty() {
        return Ok(chat.clone());
    }
    py.import("dataclasses")?
        .call_method("replace", (chat,), Some(&fields))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(locale_catalog, m)?)?;
    m.add_function(wrap_pyfunction!(requested_language, m)?)?;
    m.add_function(wrap_pyfunction!(progress_text, m)?)?;
    m.add_function(wrap_pyfunction!(display_chat, m)?)
}

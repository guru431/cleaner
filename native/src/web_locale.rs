//! Translation catalogs and localized defaults. A custom title is never
//! rewritten, even when it starts like a generated title.
use crate::{
    service::fields,
    web::{Dict, Obj, access::workspace_request, http::language_link},
};
use indexmap::IndexMap;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyTuple},
};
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

struct Language {
    code: &'static str,
    workspace: bool,
    save: bool,
}

fn language(request: &Obj<'_>, names: (&str, &str)) -> PyResult<Language> {
    let workspace = workspace_request(request)?;
    let stored = request
        .getattr("cookies")?
        .call_method1("get", (if workspace { names.1 } else { names.0 }, "ru"))?;
    let explicit = requested_language(
        request.getattr("method")?.extract()?,
        request
            .getattr("query_params")?
            .call_method1("getlist", ("lang",))?
            .extract()?,
    );
    let english = match explicit.as_deref() {
        Some(code) => code == "en",
        None => stored.eq("en")?,
    };
    let code = if english { "en" } else { "ru" };
    Ok(Language {
        code,
        workspace,
        save: explicit.is_some() && stored.ne(code)?,
    })
}

#[pyfunction]
fn english_request(request: &Obj<'_>, names: (&str, &str)) -> PyResult<bool> {
    let path = request.getattr("scope")?.call_method1("get", ("path",))?;
    if path.is_none() {
        return Ok(false);
    }
    let path: &str = path.extract()?;
    Ok(!path.starts_with("/api/")
        && !path.starts_with("/agent/")
        && language(request, names)?.code == "en")
}

type Page<'py> = (Dict<'py>, &'static str, bool, bool);

#[pyfunction]
fn page_context<'py>(
    request: &Obj<'py>,
    name: &str,
    viewer: &Obj<'py>,
    context: &Dict<'py>,
    i18n: &Obj<'py>,
) -> PyResult<Page<'py>> {
    let py = request.py();
    let names = i18n.getattr("LANGUAGE_COOKIES")?;
    let Language {
        code,
        workspace,
        save,
    } = language(request, names.extract()?)?;
    let state = request.getattr("app")?.getattr("state")?;
    let csrf = if viewer.is_none() {
        String::new()
    } else {
        viewer.getattr("session")?.getattr("csrf")?.extract()?
    };
    let origin = if workspace && !viewer.is_none() {
        state
            .getattr("studio_oidc")?
            .getattr("issuer")?
            .extract::<String>()?
    } else {
        String::new()
    };
    let back = match context.get_item("back")? {
        Some(value) if value.is_instance_of::<PyTuple>() && !value.is_empty()? => {
            Some(value.get_item(0)?.str()?.to_string())
        }
        _ => None,
    };
    let url = language_link(
        request.getattr("method")?.extract()?,
        request.getattr("url")?.getattr("path")?.extract()?,
        name,
        code,
        request
            .getattr("query_params")?
            .call_method0("multi_items")?
            .extract()?,
        back.as_deref(),
    );
    let messages = if code == "en" {
        i18n.getattr("CLIENT_MESSAGES")?
    } else {
        PyDict::new(py).into_any()
    };
    let result = fields!(py, "viewer" => viewer, "csrf" => csrf, "tz" => state.getattr("tz")?,
        "workspace_origin" => origin, "language" => code, "translate" => i18n.getattr(if code == "en" { "english" } else { "identity" })?,
        "language_url" => url, "client_messages" => messages);
    result.update(context.as_mapping())?;
    Ok((result, code, workspace, save))
}

fn date_pattern(english: bool) -> &'static str {
    if english {
        "%Y-%m-%d %H:%M"
    } else {
        "%d.%m.%Y %H:%M"
    }
}

#[pyfunction]
#[pyo3(signature=(iso, tz, language="ru"))]
fn local_date(iso: &str, tz: &Obj<'_>, language: &str) -> PyResult<String> {
    tz.py()
        .import("datetime")?
        .getattr("datetime")?
        .call_method1("fromisoformat", (iso,))?
        .call_method1("astimezone", (tz,))?
        .call_method1("strftime", (date_pattern(language == "en"),))?
        .extract()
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
    let date_pattern = date_pattern(english);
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
    m.add_function(wrap_pyfunction!(english_request, m)?)?;
    m.add_function(wrap_pyfunction!(page_context, m)?)?;
    m.add_function(wrap_pyfunction!(local_date, m)?)?;
    m.add_function(wrap_pyfunction!(progress_text, m)?)?;
    m.add_function(wrap_pyfunction!(display_chat, m)?)
}

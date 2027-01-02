//! Translation catalogs and localized defaults. A custom title is never
//! rewritten, even when it starts like a generated title.
use crate::{
    service::fields,
    web::{
        Dict, Obj,
        access::workspace_request,
        http::{language_link, plural_form},
        response::redirect,
    },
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

// Jinja and native page builders use the same callable. Keep the original
// object (including Markup) when no translation or formatting is requested.
#[pyclass(module = "_cleaner_core", frozen)]
pub(in crate::web) struct WebTranslation {
    pub catalog: Option<Py<PyDict>>,
}

#[pymethods]
impl WebTranslation {
    #[new]
    fn new(catalog: Option<Py<PyDict>>) -> Self {
        Self { catalog }
    }

    #[pyo3(signature=(message, /, **values))]
    fn __call__<'py>(&self, message: &Obj<'py>, values: Option<&Dict<'py>>) -> PyResult<Obj<'py>> {
        let label = match &self.catalog {
            Some(catalog) => catalog
                .bind(message.py())
                .get_item(message)?
                .unwrap_or_else(|| message.clone()),
            None => message.clone(),
        };
        match values {
            Some(values) if !values.is_empty() => label.call_method("format", (), Some(values)),
            _ => Ok(label),
        }
    }

    fn plural<'py>(
        &self,
        count: i128,
        one: &Obj<'py>,
        few: &Obj<'py>,
        many: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let form = [one, few, many][plural_form(count, self.catalog.is_some())];
        self.__call__(form, None)
    }
}

fn english(tr: &Obj<'_>) -> bool {
    tr.cast::<WebTranslation>()
        .is_ok_and(|tr| tr.get().catalog.is_some())
}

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

fn requested_language(request: &Obj<'_>) -> PyResult<Option<String>> {
    let values = request
        .getattr("query_params")?
        .call_method1("getlist", ("lang",))?
        .extract::<Vec<String>>()?;
    Ok(match values.as_slice() {
        [one] if request.getattr("method")?.eq("GET")? && matches!(one.as_str(), "ru" | "en") => {
            Some(one.clone())
        }
        _ => None,
    })
}

#[pyfunction]
fn home_response<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    match requested_language(request)? {
        Some(code) => redirect(request.py(), &format!("/chats?lang={code}")),
        None => redirect(request.py(), "/chats"),
    }
}

#[pyfunction]
fn switch_url(
    request: &Obj<'_>,
    template: &str,
    language: &str,
    back: Option<Obj<'_>>,
) -> PyResult<String> {
    let back = match back {
        Some(value) if value.is_instance_of::<PyTuple>() && !value.is_empty()? => {
            Some(value.get_item(0)?.str()?.to_string())
        }
        _ => None,
    };
    Ok(language_link(
        request.getattr("method")?.extract()?,
        request.getattr("url")?.getattr("path")?.extract()?,
        template,
        language,
        request
            .getattr("query_params")?
            .call_method0("multi_items")?
            .extract()?,
        back.as_deref(),
    ))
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
    let explicit = requested_language(request)?;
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

#[pyfunction]
pub(in crate::web) fn translator<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    let i18n = request.py().import("cleaner.web.i18n")?;
    let english = english_request(request, i18n.getattr("LANGUAGE_COOKIES")?.extract()?)?;
    i18n.getattr(if english { "english" } else { "identity" })
}

// Resolve locale and time zone once for a whole list. In particular a
// Studio history request never adopts the browser's preferred language.
pub(in crate::web) struct ChatDisplay<'py> {
    zone: Obj<'py>,
    pub tr: Obj<'py>,
    english: bool,
}

impl<'py> ChatDisplay<'py> {
    pub fn new(request: &Obj<'py>) -> PyResult<Self> {
        let tr = translator(request)?;
        let english = english(&tr);
        let zone = request.getattr("app")?.getattr("state")?.getattr("tz")?;
        Ok(Self { zone, tr, english })
    }

    pub fn chat(&self, chat: &Obj<'py>) -> PyResult<Obj<'py>> {
        display_chat(chat, &self.zone, &self.tr, self.english)
    }

    pub fn progress(&self, meta: &Dict<'py>) -> PyResult<Obj<'py>> {
        progress_text(meta, &self.tr, self.english)
    }
}

#[pyfunction]
pub(in crate::web) fn localized_progress<'py>(
    translate: &Obj<'py>,
    meta: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    progress_text(meta, translate, english(translate))
}

type Page<'py> = (Dict<'py>, &'static str, bool, bool);

pub(in crate::web) fn page_context<'py>(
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
    let url = switch_url(request, name, code, context.get_item("back")?)?;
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
    let date_pattern = date_pattern(english);
    let default = |local: &Obj<'py>| -> PyResult<Obj<'py>> {
        let values = fields!(py, "date" => local.call_method1("strftime", (date_pattern,))?);
        tr.call(("Чат от {date}",), Some(&values))
    };
    if kind.eq("studio_manual")? {
        let shown = if title == "Studio" {
            default(&parsed()?.call_method1("astimezone", (tz,))?)?
        } else {
            chat.getattr("title")?
        };
        return chat.call_method1("with_title", (shown, "chat"));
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
            return chat.call_method1("with_title", (default(&local)?,));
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
            let values = fields!(py, "name" => name, "date" => time.call_method1("strftime", ("%Y-%m-%d",))?);
            let title = tr.call(("Агент: {name}, {date}",), Some(&values))?;
            return chat.call_method1("with_title", (title,));
        }
    }
    Ok(chat.clone())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(locale_catalog, m)?)?;
    m.add_class::<WebTranslation>()?;
    m.add_function(wrap_pyfunction!(home_response, m)?)?;
    m.add_function(wrap_pyfunction!(switch_url, m)?)?;
    m.add_function(wrap_pyfunction!(translator, m)?)?;
    m.add_function(wrap_pyfunction!(localized_progress, m)?)?;
    m.add_function(wrap_pyfunction!(local_date, m)?)?;
    Ok(())
}

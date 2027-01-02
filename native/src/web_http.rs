//! Public response shapes for agent endpoints and safe query construction.
use super::{Dict, Obj};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

pub(super) fn model_list(
    py: Python<'_>,
    names: Vec<String>,
    anthropic: bool,
) -> PyResult<Dict<'_>> {
    let response = PyDict::new(py);
    let data = PyList::empty(py);
    for name in &names {
        let row = PyDict::new(py);
        row.set_item("id", name)?;
        if anthropic {
            row.set_item("type", "model")?;
            row.set_item("display_name", name)?;
            row.set_item("created_at", "1970-01-01T00:00:00Z")?;
        } else {
            row.set_item("object", "model")?;
            row.set_item("created", 0)?;
            row.set_item("owned_by", "cleaner")?;
        }
        data.append(row)?;
    }
    if anthropic {
        response.set_item("has_more", false)?;
        response.set_item("first_id", names.first())?;
        response.set_item("last_id", names.last())?;
    } else {
        response.set_item("object", "list")?;
    }
    response.set_item("data", data)?;
    Ok(response)
}

#[pyfunction]
pub(crate) fn receipt_counts(
    digests: Vec<String>,
    entries: &Dict<'_>,
) -> PyResult<IndexMap<String, i128>> {
    let mut totals = IndexMap::<String, i128>::new();
    for digest in digests {
        if let Some(entry) = entries.get_item(&digest)? {
            for (name, count) in entry.getattr("counts")?.cast::<PyDict>()?.iter() {
                *totals.entry(name.extract()?).or_default() += count.extract::<i64>()? as i128;
            }
        }
    }
    Ok(totals)
}

fn quote(value: &str, result: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        match b {
            b' ' => result.push('+'),
            b'-' | b'.' | b'_' | b'~' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => {
                result.push(b as char)
            }
            _ => {
                result.push('%');
                result.push(HEX[(b >> 4) as usize] as char);
                result.push(HEX[(b & 15) as usize] as char);
            }
        }
    }
}

pub(super) fn parameter(url: &mut String, key: &str, value: &str) {
    if !url.ends_with('?') {
        url.push('&');
    }
    quote(key, url);
    url.push('=');
    quote(value, url);
}

pub(super) fn language_link(
    method: &str,
    path: &str,
    template: &str,
    language: &str,
    params: Vec<(String, String)>,
    back: Option<&str>,
) -> String {
    let target = if language == "ru" { "en" } else { "ru" };
    let search = path == "/chats/search";
    match template {
        "login.html" => return format!("/login?lang={target}"),
        "studio_workspace.html" | "studio_redirect.html" => return String::new(),
        "error.html" if !search && method != "GET" => {
            return back
                .map(|path| format!("{path}?lang={target}"))
                .unwrap_or_default();
        }
        _ if !search && method != "GET" => return String::new(),
        _ => {}
    }
    let mut url = String::from(if search { "/chats?" } else { "?" });
    for (name, value) in params {
        let keep = if search {
            matches!(name.as_str(), "kind" | "need")
        } else {
            name != "lang" && (name != "q" || !path.starts_with("/chats"))
        };
        if keep {
            parameter(&mut url, &name, &value);
        }
    }
    parameter(&mut url, "lang", target);
    url
}

#[pyfunction]
pub(super) fn audit_links(
    filters: IndexMap<String, String>,
    offset: usize,
    size: usize,
    shown: usize,
    total: usize,
) -> (String, String) {
    let link = |start: usize| {
        let mut path = String::from("/settings/audit?");
        for (key, value) in &filters {
            if !value.is_empty() {
                parameter(&mut path, key, value);
            }
        }
        if start > 0 {
            parameter(&mut path, "offset", &start.to_string());
        }
        path
    };
    (
        if offset == 0 {
            String::new()
        } else {
            link(offset.saturating_sub(size))
        },
        if offset.saturating_add(shown) < total {
            link(offset.saturating_add(size))
        } else {
            String::new()
        },
    )
}

pub(super) fn plural_form(count: i128, english: bool) -> usize {
    if english {
        return if count == 1 { 0 } else { 2 };
    }
    if (11..=14).contains(&count.rem_euclid(100)) {
        return 2;
    }
    match count.rem_euclid(10) {
        1 => 0,
        2..=4 => 1,
        _ => 2,
    }
}

pub(super) fn error_navigation(
    request: &Obj<'_>,
    viewer: &Obj<'_>,
    pages: &Dict<'_>,
) -> PyResult<Option<(String, &'static str)>> {
    let path = request.getattr("url")?.getattr("path")?;
    let path: &str = path.extract()?;
    let admin = viewer.getattr("is_admin")?.is_truthy()?;
    let mut parts = path.trim_matches('/').split('/');
    let root = parts.next().unwrap_or_default();
    let section = parts.next();
    let (target, label, chat) = match (root, section) {
        ("chats", Some(id)) => (
            format!("/chats/{id}"),
            "Вернуться в чат",
            Some(id.to_owned()),
        ),
        ("settings", _) if admin => (
            pages
                .call_method1("get", (section.unwrap_or_default(), "/settings"))?
                .extract()?,
            "Вернуться в настройки",
            None,
        ),
        ("keys", _) => (String::from("/keys"), "Вернуться к ключам", None),
        ("account", Some(id)) => (format!("/account/{id}"), "Вернуться", None),
        _ => return Ok(None),
    };
    if path == target && request.getattr("method")?.eq("GET")? {
        return Ok(None);
    }
    if let Some(id) = chat {
        let repo = request.getattr("app")?.getattr("state")?.getattr("repo")?;
        let chat = repo.call_method1("chat", (id,))?;
        if chat.is_none()
            || chat
                .getattr("user_id")?
                .ne(viewer.getattr("user")?.getattr("id")?)?
        {
            return Ok(None);
        }
    }
    Ok(Some((target, label)))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(receipt_counts, m)?)?;
    m.add_function(wrap_pyfunction!(audit_links, m)?)?;
    Ok(())
}

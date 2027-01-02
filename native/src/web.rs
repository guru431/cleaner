//! HTTP access decisions, request policies and view models. The ASGI adapter
//! owns network I/O and calls Studio for online verification.
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

#[path = "web_access.rs"]
mod access;
#[path = "web_actions.rs"]
mod actions;
#[path = "web_admin.rs"]
mod admin;
#[path = "web_answers.rs"]
mod answers;
#[path = "web_audit.rs"]
mod audit;
#[path = "web_chats.rs"]
mod chats;
#[path = "web_config.rs"]
mod config;
#[path = "web_connections.rs"]
mod connections;
#[path = "web_conversation.rs"]
mod conversation;
#[path = "web_dashboard.rs"]
mod dashboard;
#[path = "web_details.rs"]
mod details;
#[path = "web_dictionary.rs"]
mod dictionary;
#[path = "web_edits.rs"]
mod edits;
#[path = "web_entities.rs"]
mod entities;
#[path = "web_errors.rs"]
mod errors;
#[path = "web_extraction.rs"]
mod extraction;
#[path = "web_history.rs"]
mod history;
#[path = "web_http.rs"]
mod http;
#[path = "web_inspection.rs"]
mod inspection;
#[path = "web_jobs.rs"]
mod jobs;
#[path = "web_ledger.rs"]
mod ledger;
#[path = "web_manual.rs"]
mod manual;
#[path = "web_passport.rs"]
mod passport;
#[path = "web_protocol.rs"]
mod protocol;
#[path = "web_quality.rs"]
mod quality;
#[path = "web_requests.rs"]
mod requests;
#[path = "web_response.rs"]
mod response;
#[path = "web_review.rs"]
mod review;
#[path = "web_send.rs"]
mod send;
#[path = "web_settings.rs"]
mod settings;
#[path = "web_state.rs"]
mod state;
#[path = "web_timeline.rs"]
mod timeline;

pub(crate) use http::receipt_counts;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

fn message<'py, T: IntoPyObject<'py>>(
    tr: &Obj<'py>,
    label: &str,
    fields: impl IntoIterator<Item = (&'static str, T)>,
) -> PyResult<String> {
    let kw = PyDict::new(tr.py());
    for (name, value) in fields {
        kw.set_item(name, value)?;
    }
    tr.call((label,), Some(&kw))?.extract()
}

fn html(py: Python<'_>, value: &str, marks: &[crate::review::Mark]) -> PyResult<String> {
    py.detach(|| crate::review::render(value, marks))
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid mark attribute"))
}

// Keep Python's full Unicode case folding for searches and alias collisions.
fn casefold(py: Python<'_>, value: &str) -> PyResult<String> {
    PyString::new(py, value).call_method0("casefold")?.extract()
}

fn index(raw: &str) -> Option<usize> {
    if raw.len() < 7 && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse().ok()
    } else {
        None
    }
}

fn pagination(count: usize, size: usize, page: &str) -> PyResult<(usize, usize)> {
    if size == 0 {
        return Err(pyo3::exceptions::PyValueError::new_err("Invalid page size"));
    }
    let pages = count.div_ceil(size).max(1);
    Ok((index(page).unwrap_or(1).clamp(1, pages), pages))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    access::register(m)?;
    actions::register(m)?;
    admin::register(m)?;
    answers::register(m)?;
    audit::register(m)?;
    chats::register(m)?;
    config::register(m)?;
    connections::register(m)?;
    conversation::register(m)?;
    dashboard::register(m)?;
    details::register(m)?;
    dictionary::register(m)?;
    edits::register(m)?;
    entities::register(m)?;
    errors::register(m)?;
    extraction::register(m)?;
    history::register(m)?;
    http::register(m)?;
    inspection::register(m)?;
    jobs::register(m)?;
    ledger::register(m)?;
    manual::register(m)?;
    passport::register(m)?;
    protocol::register(m)?;
    quality::register(m)?;
    requests::register(m)?;
    response::register(m)?;
    review::register(m)?;
    send::register(m)?;
    settings::register(m)?;
    state::register(m)?;
    timeline::register(m)?;
    Ok(())
}

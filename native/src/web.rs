//! HTTP request policies and view models. Authentication, repository snapshots,
//! and actual transmission remain with FastAPI.
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

#[path = "web_chats.rs"]
mod chats;
#[path = "web_dashboard.rs"]
mod dashboard;
#[path = "web_details.rs"]
mod details;
#[path = "web_entities.rs"]
mod entities;
#[path = "web_http.rs"]
mod http;
#[path = "web_manual.rs"]
mod manual;
#[path = "web_requests.rs"]
mod requests;
#[path = "web_review.rs"]
mod review;
#[path = "web_settings.rs"]
mod settings;
#[path = "web_state.rs"]
mod state;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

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
    chats::register(m)?;
    dashboard::register(m)?;
    details::register(m)?;
    entities::register(m)?;
    http::register(m)?;
    manual::register(m)?;
    requests::register(m)?;
    review::register(m)?;
    settings::register(m)?;
    state::register(m)?;
    Ok(())
}

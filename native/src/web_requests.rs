//! Parse form and protocol fields before entering the FastAPI authorization
//! and resource reservation paths. This module has no repository access.
use super::{Dict, Obj};
use crate::text::space;
use indexmap::{IndexMap, IndexSet};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};
use std::collections::HashSet;

fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

#[pyfunction]
fn bearer_token(values: Vec<String>) -> String {
    match values.as_slice() {
        [value] => bearer(value).unwrap_or_default().to_owned(),
        _ => String::new(),
    }
}

#[pyfunction]
fn presented_key(
    prefix: &str,
    authorization: &str,
    cleaner: Option<&str>,
    api: Option<&str>,
) -> String {
    let choices = [cleaner, bearer(authorization.trim_matches(space)), api];
    let mut keys = choices
        .into_iter()
        .flatten()
        .map(|key| key.trim_matches(space));
    keys.clone()
        .find(|k| k.starts_with(prefix))
        .or_else(|| keys.next())
        .unwrap_or_default()
        .to_owned()
}

#[pyclass(module = "_cleaner_core")]
struct UploadBudget {
    declared: u64,
    per_file: u64,
    capacity: u64,
    limit: u64,
}

#[pymethods]
impl UploadBudget {
    #[new]
    fn new(
        length: &str,
        limit: u64,
        overhead: u64,
        per_file: u64,
        capacity: u64,
    ) -> PyResult<Self> {
        if length.is_empty() || !length.bytes().all(|c| c.is_ascii_digit()) {
            return Err(PyValueError::new_err("Неверный размер запроса"));
        }
        let declared = if length.len() > 12 {
            u64::MAX
        } else {
            length.parse::<u64>().unwrap_or(u64::MAX)
        };
        Ok(Self {
            declared,
            per_file,
            capacity,
            limit: limit.saturating_add(overhead),
        })
    }
    // Return the two distinct 413 causes to the localized application.
    fn cost(&self, received: u64, files: u64) -> (bool, Option<u64>) {
        let size = self.declared.max(received);
        if size > self.limit {
            return (true, None);
        }
        let total = size
            .checked_mul(2)
            .and_then(|bytes| self.per_file.checked_mul(files)?.checked_add(bytes));
        (false, total.filter(|n| *n <= self.capacity))
    }
    fn allocations(&self, sizes: Vec<u64>) -> PyResult<Vec<u64>> {
        sizes
            .into_iter()
            .map(|n| {
                n.checked_mul(2)
                    .and_then(|size| size.checked_add(self.per_file))
                    .ok_or_else(|| PyValueError::new_err("Invalid upload allocation"))
            })
            .collect()
    }
}

#[pyfunction]
fn upload_options(
    values: IndexMap<String, String>,
    count: usize,
) -> Vec<(bool, bool, String, bool)> {
    let get = |prefix: &str, n: usize| values.get(&format!("{prefix}-{n}")).map(String::as_str);
    (0..count)
        .map(|i| {
            (
                get("ocr", i).or_else(|| values.get("ocr").map(String::as_str)) == Some("all"),
                get("strict", i).or_else(|| values.get("strict_config").map(String::as_str))
                    == Some("yes"),
                get("encoding", i).unwrap_or_default().to_owned(),
                get("csv-raw", i) == Some("yes"),
            )
        })
        .collect()
}

// The issuer callback accepts the original four fields and a legacy
// fifth, empty field only. Session binding and expiry are checked by Python.
fn token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[pyfunction]
fn studio_flow(raw: &[u8], code: &str) -> PyResult<(String, String, String, String)> {
    let refused = || PyValueError::new_err("Invalid Studio login flow");
    let mut fields: Vec<String> = serde_json::from_slice(raw).map_err(|_| refused())?;
    if fields.len() == 5 && fields.last().is_some_and(String::is_empty) {
        fields.pop();
    }
    let [state, nonce, verifier, expiry]: [String; 4] = fields.try_into().map_err(|_| refused())?;
    if !token(code) || !token(&state) || !token(&nonce) || !token(&verifier) {
        return Err(refused());
    }
    Ok((state, nonce, verifier, expiry))
}

#[pyfunction]
fn session_rows<'py>(
    sessions: &Obj<'py>,
    current: &str,
    parse: &Obj<'py>,
    age: &Obj<'py>,
    idle: &Obj<'py>,
) -> PyResult<Vec<Dict<'py>>> {
    let py = sessions.py();
    let kwargs = PyDict::new(py);
    kwargs.set_item("timespec", "seconds")?;
    let mut result = vec![];
    for session in sessions.try_iter()? {
        let session = session?;
        let created = session.getattr("created_at")?;
        let seen = session.getattr("last_seen_at")?;
        let absolute = parse.call1((&created,))?.call_method1("__add__", (age,))?;
        let inactive = parse.call1((&seen,))?.call_method1("__add__", (idle,))?;
        let expires = if inactive.lt(&absolute)? {
            inactive
        } else {
            absolute
        };
        let row = PyDict::new(py);
        row.set_item("current", session.getattr("token_hash")?.eq(current)?)?;
        row.set_item("created_at", created)?;
        row.set_item("last_seen_at", seen)?;
        row.set_item(
            "expires_at",
            expires.call_method("isoformat", (), Some(&kwargs))?,
        )?;
        result.push(row);
    }
    Ok(result)
}

type ProviderFields = (String, String, String, String, Vec<String>, Option<String>);
#[pyfunction]
fn provider_fields(
    form: IndexMap<String, String>,
    protocols: HashSet<String>,
    auth: HashSet<String>,
    editing: bool,
) -> PyResult<ProviderFields> {
    let get = |key: &str| form.get(key).map(String::as_str).unwrap_or_default();
    let name = get("name").trim_matches(space);
    let url = get("base_url").trim_matches(space);
    let protocol = get("protocol");
    let style = get("auth_style");
    let models: IndexSet<_> = get("models")
        .split([
            '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
        ])
        .map(|s| s.trim_matches(space))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let key = get("api_key").trim_matches(space);
    if name.is_empty() || url.is_empty() || models.is_empty() {
        return Err(PyValueError::new_err(
            "Укажите название, адрес и хотя бы одну модель",
        ));
    }
    if !protocols.contains(protocol) || !auth.contains(style) {
        return Err(PyValueError::new_err(
            "Неизвестный протокол или способ передачи ключа",
        ));
    }
    if key.is_empty() && !editing {
        return Err(PyValueError::new_err("Укажите ключ"));
    }
    Ok((
        name.into(),
        url.into(),
        protocol.into(),
        style.into(),
        models.into_iter().collect(),
        (!key.is_empty()).then(|| key.to_owned()),
    ))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(bearer_token, m)?)?;
    m.add_function(wrap_pyfunction!(presented_key, m)?)?;
    m.add_function(wrap_pyfunction!(upload_options, m)?)?;
    m.add_function(wrap_pyfunction!(session_rows, m)?)?;
    m.add_function(wrap_pyfunction!(provider_fields, m)?)?;
    m.add_function(wrap_pyfunction!(studio_flow, m)?)?;
    m.add_class::<UploadBudget>()?;
    Ok(())
}

//! Parse form and protocol fields before entering the FastAPI authorization
//! and resource reservation paths. This module has no repository access.
use super::{Dict, Obj, access::sessions::same_secret, admin::http_error};
use crate::text::space;
use indexmap::{IndexMap, IndexSet};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict, PyString},
};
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
    file_limit: u64,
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
            file_limit: limit,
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

    // MemoryMultipart replaces every Starlette spool before receiving bytes.
    // Read only those in-memory buffers and keep the original reservation
    // intact until the whole batch, including all form fields, is valid.
    fn unpack<'py>(
        &self,
        form: &Obj<'py>,
        csrf: Option<&str>,
        reserve: &Obj<'py>,
        too_large: &str,
        upload_class: &Obj<'py>,
        memory_class: &Obj<'py>,
    ) -> PyResult<Vec<Obj<'py>>> {
        let py = form.py();
        let fields = form_strings(form, csrf)?;
        let files = form.call_method1("getlist", ("file",))?;
        let required = || http_error(py, 400, "Выберите файл");
        if files.is_empty()? {
            return Err(required()?);
        }
        let file_type = py
            .import("starlette.datastructures")?
            .getattr("UploadFile")?;
        let mut batch = Vec::new();
        for file in files.try_iter()? {
            let file = file?;
            if !file.is_instance(&file_type)? || !file.getattr("filename")?.is_truthy()? {
                return Err(required()?);
            }
            let buffer = file.getattr("file")?;
            if !buffer.is_instance(memory_class)? {
                return Err(required()?);
            }
            batch.push((file.getattr("filename")?, buffer));
        }
        for pair in form.call_method0("multi_items")?.try_iter()? {
            let pair = pair?;
            if !pair.get_item(0)?.eq("file")? && pair.get_item(1)?.is_instance(&file_type)? {
                return Err(http_error(py, 400, "Неверное поле файла")?);
            }
        }
        let options = upload_options(fields.extract()?, batch.len());
        let mut remaining = self.file_limit;
        let mut sizes = Vec::with_capacity(batch.len());
        let mut parts = Vec::with_capacity(batch.len());
        for ((filename, buffer), flags) in batch.into_iter().zip(options) {
            let data = buffer.call_method1("read", (remaining.saturating_add(1),))?;
            let size = data.cast::<PyBytes>()?.as_bytes().len() as u64;
            let Some(left) = remaining.checked_sub(size) else {
                return Err(http_error(py, 413, too_large)?);
            };
            remaining = left;
            sizes.push(size);
            parts.push((filename, data, flags));
        }
        let tickets = reserve.call_method1("split", (self.allocations(sizes)?,))?;
        let result: PyResult<Vec<_>> = parts
            .into_iter()
            .enumerate()
            .map(|(i, (name, data, (ocr, strict, encoding, raw)))| {
                upload_class.call1((name, data, ocr, tickets.get_item(i)?, strict, encoding, raw))
            })
            .collect();
        if result.is_err() {
            for ticket in tickets.try_iter()? {
                ticket?.call_method0("release")?;
            }
        }
        result
    }
}

#[pyfunction]
fn form_strings<'py>(form: &Obj<'py>, csrf: Option<&str>) -> PyResult<Dict<'py>> {
    let py = form.py();
    if let Some(expected) = csrf {
        let provided = form.call_method1("get", ("csrf", ""))?.str()?;
        if !same_secret(py, provided.extract()?, expected)? {
            return Err(http_error(py, 403, "Форма устарела — обновите страницу")?);
        }
    }
    let fields = PyDict::new(py);
    for pair in form.call_method0("items")?.try_iter()? {
        let pair = pair?;
        let value = pair.get_item(1)?;
        if value.is_instance_of::<PyString>() {
            fields.set_item(pair.get_item(0)?, value)?;
        }
    }
    Ok(fields)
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
// fifth, empty field only. The session layer verifies binding and expiry.
fn token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[pyfunction]
pub(super) fn studio_flow(raw: &[u8], code: &str) -> PyResult<(String, String, String, String)> {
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
pub(super) fn provider_fields(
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
    m.add_function(wrap_pyfunction!(form_strings, m)?)?;
    m.add_function(wrap_pyfunction!(bearer_token, m)?)?;
    m.add_function(wrap_pyfunction!(presented_key, m)?)?;
    m.add_function(wrap_pyfunction!(upload_options, m)?)?;
    m.add_function(wrap_pyfunction!(session_rows, m)?)?;
    m.add_function(wrap_pyfunction!(provider_fields, m)?)?;
    m.add_function(wrap_pyfunction!(studio_flow, m)?)?;
    m.add_class::<UploadBudget>()?;
    Ok(())
}

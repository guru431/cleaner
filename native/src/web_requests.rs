//! Parse form and protocol fields before entering the FastAPI authorization
//! and resource reservation paths. This module has no repository access.
use super::{Dict, Obj, access::sessions::same_secret, admin::http_error};
use crate::service::fields;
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

fn bearer_token(values: Vec<String>) -> String {
    match values.as_slice() {
        [value] => bearer(value).unwrap_or_default().to_owned(),
        _ => String::new(),
    }
}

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

#[pyfunction]
pub(super) fn request_bearer(request: &Obj<'_>) -> PyResult<String> {
    let values = request
        .getattr("headers")?
        .call_method1("getlist", ("authorization",))?;
    Ok(bearer_token(values.extract()?))
}

// Subscription clients use Authorization for the provider. Prefer the
// Cleaner credential among all supported headers, even when it comes last.
#[pyfunction]
pub(super) fn request_key(request: &Obj<'_>, prefix: &str) -> PyResult<String> {
    let headers = request.getattr("headers")?;
    Ok(presented_key(
        prefix,
        headers
            .call_method1("get", ("authorization", ""))?
            .extract()?,
        headers.call_method1("get", ("x-cleaner-key",))?.extract()?,
        headers.call_method1("get", ("x-api-key",))?.extract()?,
    ))
}

// Keep the bytes object from BytesIO without copying sensitive contents.
// The filename is inspected for its extension only and is never persisted.
#[pyclass(module = "cleaner.web.deps", frozen, get_all)]
struct Upload {
    filename: String,
    data: Py<PyBytes>,
    ocr_all: bool,
    reservation: Option<Py<PyAny>>,
    strict_config: bool,
    encoding: String,
    csv_raw: bool,
}

#[pymethods]
impl Upload {
    #[new]
    #[pyo3(signature=(filename, data, ocr_all=false, reservation=None, strict_config=false, encoding=String::new(), csv_raw=false))]
    fn new(
        filename: String,
        data: Py<PyBytes>,
        ocr_all: bool,
        reservation: Option<Py<PyAny>>,
        strict_config: bool,
        encoding: String,
        csv_raw: bool,
    ) -> Self {
        Self {
            filename,
            data,
            ocr_all,
            reservation,
            strict_config,
            encoding,
            csv_raw,
        }
    }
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

// The parser owns the only live reference besides the async reader.
// Neither the declared length nor a newly discovered file may bypass a
// reservation. Grow it before handing each chunk to the multipart parser.
#[pyclass(module = "_cleaner_core")]
struct IncomingUpload {
    plan: UploadBudget,
    ticket: Py<PyAny>,
    overhead: u64,
    received: u64,
    too_large: String,
    over_budget: String,
}

impl UploadBudget {
    fn charge(
        &self,
        py: Python<'_>,
        bytes: u64,
        files: u64,
        large: &str,
        full: &str,
    ) -> PyResult<u64> {
        match self.cost(bytes, files) {
            (_, Some(size)) => Ok(size),
            (exceeds, _) => Err(http_error(py, 413, if exceeds { large } else { full })?),
        }
    }
}

#[pymethods]
impl IncomingUpload {
    #[new]
    fn new(request: &Obj<'_>, user: &str, overhead: u64, translate: &Obj<'_>) -> PyResult<Self> {
        let py = request.py();
        let state = request.getattr("app")?.getattr("state")?;
        let limit: u64 = state.getattr("max_file_bytes")?.extract()?;
        let chars: u64 = state
            .getattr("service")?
            .getattr("max_text_chars")?
            .extract()?;
        let budget = state.getattr("jobs")?.getattr("budget")?;
        let capacity = budget
            .getattr("max_bytes")?
            .extract::<u64>()?
            .min(budget.getattr("user_bytes")?.extract()?);
        let length = request
            .getattr("headers")?
            .call_method1("get", ("content-length", "0"))?;
        let plan = match UploadBudget::new(
            length.extract()?,
            limit,
            overhead,
            chars.saturating_mul(8),
            capacity,
        ) {
            Ok(plan) => plan,
            Err(error) => return Err(http_error(py, 400, error.value(py).str()?.extract()?)?),
        };
        let too_large: String = translate
            .call(
                ("Файл больше {limit} МБ",),
                Some(&fields!(py, "limit" => limit / (1024 * 1024))),
            )?
            .extract()?;
        let over_budget: String = translate
            .call1(("Размер загрузки превышает бюджет памяти обработки",))?
            .extract()?;
        let size = plan.charge(py, 0, 1, &too_large, &over_budget)?;
        let ticket = budget.call_method1("reserve", (user, size))?.unbind();
        Ok(Self {
            plan,
            ticket,
            overhead,
            received: 0,
            too_large,
            over_budget,
        })
    }

    fn grow(&self, py: Python<'_>, parts: u64) -> PyResult<()> {
        let size =
            self.plan
                .charge(py, self.received, parts, &self.too_large, &self.over_budget)?;
        self.ticket.call_method1(py, "grow", (size, parts))?;
        Ok(())
    }

    fn parser<'py>(
        slf: PyRef<'py, Self>,
        headers: &Obj<'py>,
        stream: &Obj<'py>,
        parser: &Obj<'py>,
        count: u32,
    ) -> PyResult<Obj<'py>> {
        let py = headers.py();
        let content = headers.call_method1("get", ("content-type", ""))?;
        if !content
            .extract::<&str>()?
            .to_ascii_lowercase()
            .starts_with("multipart/form-data")
        {
            return Err(http_error(py, 400, "Выберите файл")?);
        }
        let options = fields!(py, "max_files" => count, "max_fields" => 4 + 3 * u64::from(count), "max_part_size" => slf.overhead);
        let multipart = parser.call((headers, stream), Some(&options))?;
        multipart.setattr("incoming", slf)?;
        Ok(multipart)
    }

    // Starlette invokes this before any file bytes are received. A file
    // cannot reach its spool or memory buffer before the reservation grows.
    fn start_part(&self, parser: &Obj<'_>, memory: &Obj<'_>) -> PyResult<()> {
        let upload = parser.getattr("_current_part")?.getattr("file")?;
        if upload.is_none() {
            return Ok(());
        }
        self.grow(parser.py(), parser.getattr("_current_files")?.extract()?)?;
        let spool = upload.getattr("file")?;
        spool.call_method0("close")?;
        let buffer = memory.call0()?;
        upload.setattr("file", &buffer)?;
        let cleanup = parser.getattr("_files_to_close_on_error")?;
        cleanup.call_method1("remove", (spool,))?;
        cleanup.call_method1("append", (buffer,))?;
        Ok(())
    }

    fn receive(&mut self, chunk: &Obj<'_>) -> PyResult<()> {
        let py = chunk.py();
        self.received = self.received.saturating_add(chunk.len()? as u64);
        self.grow(py, self.ticket.bind(py).getattr("count")?.extract()?)
    }

    fn unpack<'py>(
        &self,
        form: &Obj<'py>,
        csrf: Option<&str>,
        memory: &Obj<'py>,
    ) -> PyResult<Vec<Obj<'py>>> {
        self.plan.unpack(
            form,
            csrf,
            self.ticket.bind(form.py()),
            &self.too_large,
            form.py().get_type::<Upload>().as_any(),
            memory,
        )
    }

    #[pyo3(signature=(parser=None))]
    fn close(&self, py: Python<'_>, parser: Option<&Obj<'_>>) -> PyResult<()> {
        // The ASGI reader calls this on cancellation and disconnect as well
        // as multipart errors. Always release the parent reservation.
        let close = || {
            if let Some(parser) = parser {
                for file in parser.getattr("_files_to_close_on_error")?.try_iter()? {
                    file?.call_method0("close")?;
                }
            }
            Ok(())
        };
        let result = close();
        self.ticket.call_method0(py, "release")?;
        result
    }
}

#[pyfunction]
fn release_uploads(uploads: &Obj<'_>) -> PyResult<()> {
    for upload in uploads.try_iter()? {
        upload?
            .getattr("reservation")?
            .call_method0("release_unused")?;
    }
    Ok(())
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

pub(super) fn session_rows<'py>(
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
    m.add_class::<Upload>()?;
    m.add_function(wrap_pyfunction!(request_bearer, m)?)?;
    m.add_function(wrap_pyfunction!(request_key, m)?)?;
    m.add_function(wrap_pyfunction!(form_strings, m)?)?;
    m.add_function(wrap_pyfunction!(upload_options, m)?)?;
    m.add_function(wrap_pyfunction!(release_uploads, m)?)?;
    m.add_function(wrap_pyfunction!(provider_fields, m)?)?;
    m.add_function(wrap_pyfunction!(studio_flow, m)?)?;
    m.add_class::<UploadBudget>()?;
    m.add_class::<IncomingUpload>()?;
    Ok(())
}

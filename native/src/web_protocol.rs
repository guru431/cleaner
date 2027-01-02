//! Uniform errors for the browser, Cleaner API and both agent protocols.
//! Neither validation inputs nor exception descriptions are serialized here.
use super::{Dict, Obj, admin::http_error};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict},
};
use std::{collections::BTreeMap, path::PathBuf};

#[path = "web_locale.rs"]
pub(super) mod locale;

#[derive(Clone, Copy, PartialEq)]
enum Target {
    Browser,
    Api,
    Anthropic,
    OpenAi,
}
impl Target {
    fn from_path(path: &str) -> Self {
        if path.starts_with("/agent/openai/") {
            Self::OpenAi
        } else if path.starts_with("/agent/anthropic/") {
            Self::Anthropic
        } else if path.starts_with("/api/") {
            Self::Api
        } else {
            Self::Browser
        }
    }

    fn agent(self) -> bool {
        matches!(self, Self::Anthropic | Self::OpenAi)
    }
}

fn api_code(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        401 => "invalid_key",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "body_timeout",
        409 => "conflict",
        413 => "request_too_large",
        415 => "unsupported_media_type",
        422 => "invalid_input",
        429 => "rate_limited",
        500 => "internal_error",
        503 => "unavailable",
        _ => "request_failed",
    }
}

fn agent_kind(status: u16, openai: bool) -> &'static str {
    match status {
        400 | 415 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        500.. if openai => "server_error",
        _ if openai => "invalid_request_error",
        413 => "request_too_large",
        503 => "overloaded_error",
        _ => "api_error",
    }
}

fn attributed(message: &str) -> String {
    if message.starts_with("Cleaner:") {
        return message.to_owned();
    }
    let mut chars = message.chars();
    let mut result = String::from("Cleaner: ");
    if let Some(first) = chars.next() {
        result.extend(first.to_lowercase());
        result.push_str(chars.as_str());
    }
    result
}

type Reply<'py> = (u16, String, Option<Dict<'py>>);
pub(super) fn http_failure<'py>(
    py: Python<'py>,
    path: &str,
    status: u16,
    detail: &str,
    event: &str,
    reason: &str,
    kind: &str,
) -> PyResult<Reply<'py>> {
    let mut target = Target::from_path(path);
    if matches!(event, "busy" | "agent") && !target.agent() {
        target = Target::Anthropic;
    }
    let status = if event == "validation" && target == Target::Api {
        422
    } else {
        status
    };
    let message = match event {
        "internal" if target.agent() => {
            "внутренняя ошибка, проверьте состояние доставки перед повтором"
        }
        "internal" => "Внутренняя ошибка. Текст не обработан и никуда не передан.",
        "validation" => "Неверный запрос",
        "update" => "Служба готовится к обновлению. Повторите запрос позже.",
        "http" if status == 404 && detail == "Not Found" => "Страница не найдена",
        "http" if status == 405 && detail == "Method Not Allowed" => {
            "Такое действие здесь не поддерживается"
        }
        _ => detail,
    };
    if target == Target::Browser {
        return Ok((status, message.into(), None));
    }
    let body = PyDict::new(py);
    let error = PyDict::new(py);
    if target == Target::Api {
        error.set_item(
            "code",
            if !reason.is_empty() {
                reason
            } else {
                api_code(status)
            },
        )?;
        error.set_item("message", message)?;
    } else if target == Target::Anthropic {
        body.set_item("type", "error")?;
        error.set_item(
            "type",
            if !kind.is_empty() {
                kind
            } else {
                agent_kind(status, false)
            },
        )?;
        error.set_item("message", attributed(message))?;
    } else {
        let code = match event {
            "busy" => "agent_busy",
            "queue" => "queue_full",
            "update" => "service_updating",
            "agent" if !reason.is_empty() => reason,
            _ if matches!(status, 400 | 401 | 408 | 429 | 500) => api_code(status),
            _ => "",
        };
        error.set_item("message", attributed(message))?;
        error.set_item("type", agent_kind(status, true))?;
        if code.is_empty() {
            let http = py.import("http")?.getattr("HTTPStatus")?.call1((status,))?;
            error.set_item("code", http.getattr("name")?.call_method0("lower")?)?;
        } else {
            error.set_item("code", code)?;
        }
    }
    body.set_item("error", error)?;
    Ok((status, String::new(), Some(body)))
}

const HSTS: &str = "max-age=31536000";

#[pyfunction]
pub(super) fn response_headers(
    secure: bool,
    issuer: Option<&str>,
) -> BTreeMap<&'static str, String> {
    let frame = issuer.unwrap_or("'none'");
    let mut headers = BTreeMap::from([
        (
            "Content-Security-Policy",
            format!(
                "default-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors {frame}; object-src 'none'; form-action 'self'; base-uri 'none'"
            ),
        ),
        ("X-Content-Type-Options", "nosniff".into()),
        ("Referrer-Policy", "no-referrer".into()),
        ("Cache-Control", "no-store".into()),
    ]);
    if secure {
        headers.insert("Strict-Transport-Security", HSTS.into());
    }
    headers
}

// A combined PEM can contain the private key before or after a certificate.
// Only copy complete certificate sections, never a nested PEM block.
#[pyfunction]
fn public_certificates<'py>(py: Python<'py>, pem: &[u8]) -> Bound<'py, PyBytes> {
    let mut result = Vec::new();
    let mut start = None;
    let mut offset = 0;
    for line in pem.split_inclusive(|&b| b == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        if text == b"-----BEGIN CERTIFICATE-----" {
            start = Some(offset);
        } else if text == b"-----END CERTIFICATE-----" {
            if let Some(i) = start.take() {
                result.extend_from_slice(&pem[i..offset + text.len()]);
                result.push(b'\n');
            }
        } else if !text
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b' ' | b'\t'))
        {
            start = None;
        }
        offset += line.len();
    }
    PyBytes::new(py, &result)
}

#[pyfunction]
fn certificate_file(py: Python<'_>, path: PathBuf) -> PyResult<Bound<'_, PyBytes>> {
    let missing = || http_error(py, 404, "Not Found");
    if path.as_os_str().is_empty() {
        return Err(missing()?);
    }
    let pem = match py.detach(|| std::fs::read(path)) {
        Ok(bytes) => zeroize::Zeroizing::new(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing()?),
        Err(_) => return Err(http_error(py, 503, "Service Unavailable")?),
    };
    let certs = public_certificates(py, &pem);
    if certs.as_bytes().is_empty() {
        return Err(missing()?);
    }
    Ok(certs)
}

fn update_gate(method: &str, path: &str, starting: bool, draining: bool) -> &'static str {
    if starting && (method, path) != ("GET", "/login") {
        "busy"
    } else if path.starts_with("/static/") {
        "static"
    } else if draining {
        "busy"
    } else {
        "admit"
    }
}

type UpdateReport<'py> = (Bound<'py, PyBytes>, bool, Option<f64>);

// Installer and HTTP handlers share one ASGI event loop. There is no
// suspension between checking the gates and recording the active request.
#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
struct UpdateGate {
    requests: usize,
    #[pyo3(get)]
    installer: Option<Py<PyAny>>,
}

#[pymethods]
impl UpdateGate {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn enter(
        slf: &Bound<'_, Self>,
        scope: &Dict<'_>,
        startup: Option<PathBuf>,
        draining: bool,
    ) -> PyResult<&'static str> {
        let app = scope.as_any().get_item("app")?;
        let access = app.getattr("state")?.getattr("network_access")?;
        if !access.is_none() {
            let host = match scope.get_item("client")? {
                Some(pair) if pair.is_truthy()? => pair.get_item(0)?.extract::<String>()?,
                _ => String::new(),
            };
            if !access.call_method1("permits", (host,))?.is_truthy()? {
                return Ok("forbidden");
            }
        }
        let method = scope.as_any().get_item("method")?;
        let path = scope.as_any().get_item("path")?;
        let starting = startup.is_some_and(|path| path.exists());
        let mut state = slf.try_borrow_mut()?;
        let gate = update_gate(
            method.extract()?,
            path.extract()?,
            starting,
            draining || state.installer.is_some(),
        );
        if gate == "admit" {
            state.requests += 1;
        }
        Ok(gate)
    }

    fn leave(&mut self) -> PyResult<()> {
        self.requests = self
            .requests
            .checked_sub(1)
            .ok_or_else(|| pyo3::exceptions::PyRuntimeError::new_err("No active HTTP request"))?;
        Ok(())
    }

    // Rejected requests and static assets never join the drain counter.
    // Only admitted requests must release it after the last ASGI body frame.
    fn admit<'py>(
        slf: &Bound<'_, Self>,
        scope: &Dict<'py>,
        startup: Option<PathBuf>,
        secure: bool,
    ) -> PyResult<(bool, Option<Obj<'py>>)> {
        let py = scope.py();
        let response = match Self::enter(slf, scope, startup, false)? {
            "admit" => return Ok((true, None)),
            "static" => return Ok((false, None)),
            "forbidden" => py
                .import("fastapi.responses")?
                .call_method1("Response", (py.None(), 403, response_headers(secure, None)))?,
            _ => {
                let request = py.import("fastapi")?.call_method1("Request", (scope,))?;
                let busy =
                    super::response::failure_response(&request, 503, "", "update", None, "", "")?;
                super::response::secure_response(&request, &busy, secure)?;
                busy.getattr("headers")?.set_item("Retry-After", "5")?;
                busy
            }
        };
        Ok((false, Some(response)))
    }

    fn count(slf: &Bound<'_, Self>, budget: &Obj<'_>, agents: &Obj<'_>) -> PyResult<usize> {
        let jobs = budget
            .call_method0("usage")?
            .get_item(0)?
            .extract::<usize>()?;
        let detached = agents.call_method0("pending")?.extract::<usize>()?;
        Ok(slf.try_borrow()?.requests + jobs + detached)
    }

    // The first worker that connects owns admission until its socket closes.
    // A competing updater cannot release that gate, even after a failed write.
    fn drain_report<'py>(
        slf: &Bound<'py, Self>,
        writer: &Obj<'py>,
        budget: &Obj<'py>,
        agents: &Obj<'py>,
    ) -> PyResult<UpdateReport<'py>> {
        let py = slf.py();
        {
            let mut gate = slf.try_borrow_mut()?;
            if let Some(owner) = &gate.installer {
                if !owner.bind(py).is(writer) {
                    return Ok((PyBytes::new(py, b"busy\n"), false, None));
                }
            } else {
                gate.installer = Some(writer.clone().unbind());
            }
        }
        let pending = Self::count(slf, budget, agents)?;
        // Once idle, keep the gate shut without polling. A request byte or
        // disconnect from the updater wakes the ASGI reader.
        let timeout = (pending != 0).then_some(0.25);
        Ok((
            PyBytes::new(py, format!("{pending}\n").as_bytes()),
            true,
            timeout,
        ))
    }

    fn disconnect(&mut self, writer: &Obj<'_>) {
        if self
            .installer
            .as_ref()
            .is_some_and(|owner| owner.bind(writer.py()).is(writer))
        {
            self.installer = None;
        }
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    locale::register(m)?;
    m.add("HSTS", HSTS)?;
    m.add_function(wrap_pyfunction!(response_headers, m)?)?;
    m.add_function(wrap_pyfunction!(public_certificates, m)?)?;
    m.add_function(wrap_pyfunction!(certificate_file, m)?)?;
    m.add_class::<UpdateGate>()
}

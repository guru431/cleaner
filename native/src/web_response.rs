//! Browser responses share the same Jinja context, cookie policy and
//! security headers, including responses produced outside the router.
use super::{
    Dict, Obj,
    access::workspace_request,
    http::error_navigation,
    protocol::{http_failure, locale::page_context, response_headers},
};
use crate::service::fields;
use pyo3::{
    exceptions::PyException,
    prelude::*,
    types::{PyBytes, PyDict, PyString},
};

pub(super) fn state<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    request.getattr("app")?.getattr("state")
}

pub(super) fn redirect<'py>(py: Python<'py>, target: &str) -> PyResult<Obj<'py>> {
    py.import("fastapi.responses")?
        .call_method1("RedirectResponse", (target, 303))
}

pub(super) fn json<'py>(
    body: &Dict<'py>,
    status: u16,
    headers: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    body.py()
        .import("fastapi.responses")?
        .call_method1("JSONResponse", (body, status, headers))
}

pub(super) fn partitioned(
    response: &Obj<'_>,
    name: &str,
    value: &str,
    age: Option<u32>,
) -> PyResult<()> {
    // Let Starlette encode and quote the value. Python 3.12 does not
    // recognize Partitioned, so append it to just this Set-Cookie field.
    let py = response.py();
    let options = fields!(py, "path" => "/", "secure" => true, "httponly" => true,
        "samesite" => "none", "max_age" => age, "expires" => age.filter(|n| *n == 0));
    response.call_method("set_cookie", (name, value), Some(&options))?;
    let headers = response.getattr("raw_headers")?;
    let last = headers.get_item(-1)?;
    let mut raw = last.get_item(1)?.cast::<PyBytes>()?.as_bytes().to_vec();
    raw.extend_from_slice(b"; Partitioned");
    headers.set_item(-1, (last.get_item(0)?, PyBytes::new(py, &raw)))
}

pub(super) fn preference(
    request: &Obj<'_>,
    response: &Obj<'_>,
    workspace: bool,
    names: (&str, &str),
    value: &str,
) -> PyResult<()> {
    const YEAR: u32 = 365 * 86400;
    if workspace {
        return partitioned(response, names.1, value, Some(YEAR));
    }
    let options = fields!(request.py(), "max_age" => YEAR, "httponly" => true,
        "samesite" => "lax", "secure" => state(request)?.getattr("secure_cookies")?);
    response.call_method("set_cookie", (names.0, value), Some(&options))?;
    Ok(())
}

#[pyfunction]
#[pyo3(signature=(request, name, viewer, status_code=200, **context))]
pub(super) fn web_page<'py>(
    request: &Obj<'py>,
    name: &str,
    viewer: &Obj<'py>,
    status_code: u16,
    context: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let i18n = py.import("cleaner.web.i18n")?;
    let empty;
    let context = match context {
        Some(context) => context,
        None => {
            empty = PyDict::new(py);
            &empty
        }
    };
    let (fields, code, workspace, save) = page_context(request, name, viewer, context, &i18n)?;
    let response = py
        .import("cleaner.web.deps")?
        .getattr("templates")?
        .call_method(
            "TemplateResponse",
            (request, name, fields),
            Some(&fields!(py, "status_code" => status_code)),
        )?;
    response
        .getattr("headers")?
        .set_item("Content-Language", code)?;
    if save {
        preference(
            request,
            &response,
            workspace,
            i18n.getattr("LANGUAGE_COOKIES")?.extract()?,
            code,
        )?;
    }
    Ok(response)
}

#[pyfunction]
pub(super) fn secure_response(request: &Obj<'_>, response: &Obj<'_>, secure: bool) -> PyResult<()> {
    let issuer = if workspace_request(request)? {
        Some(
            state(request)?
                .getattr("studio_oidc")?
                .getattr("issuer")?
                .extract::<String>()?,
        )
    } else {
        None
    };
    response
        .getattr("headers")?
        .call_method1("update", (response_headers(secure, issuer.as_deref()),))?;
    Ok(())
}

#[pyfunction]
fn login_required<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = request.py();
    if !workspace_request(request)? {
        return redirect(py, "/login");
    }
    if request
        .getattr("headers")?
        .call_method1("get", ("sec-fetch-dest",))?
        .eq("iframe")?
    {
        let context = fields!(py, "studio_origin" => state(request)?.getattr("studio_oidc")?.getattr("issuer")?, "expired" => true);
        return web_page(
            request,
            "studio_workspace.html",
            &py.None().into_bound(py),
            401,
            Some(&context),
        );
    }
    py.import("fastapi.responses")?
        .call_method1("Response", (py.None(), 401))
}

fn error_page<'py>(
    request: &Obj<'py>,
    status: u16,
    message: &str,
    updating: bool,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let context = fields!(py, "code" => status, "message" => message, "back" => py.None());
    // During an update even the error page must not read the database.
    if !updating {
        let translate = super::protocol::locale::translator(request)?;
        context.set_item(
            "message",
            super::errors::localized_error(&translate, PyString::new(py, message).as_any())?,
        )?;
        let with_menu = || {
            let viewer = super::access::browser_viewer(request, false)?;
            let pages = py.import("cleaner.web.routes_settings")?.getattr("PAGES")?;
            context.set_item("back", error_navigation(request, &viewer, pages.cast()?)?)?;
            web_page(request, "error.html", &viewer, status, Some(&context))
        };
        match with_menu() {
            Err(error) if error.is_instance_of::<PyException>(py) => {
                context.set_item("back", py.None())?
            }
            result => return result,
        }
    }
    web_page(
        request,
        "error.html",
        &py.None().into_bound(py),
        status,
        Some(&context),
    )
}

#[pyfunction]
#[pyo3(signature=(request, status, detail="", *, event="", headers=None, reason="", kind=""))]
pub(super) fn failure_response<'py>(
    request: &Obj<'py>,
    status: u16,
    detail: &str,
    event: &str,
    headers: Option<&Obj<'py>>,
    reason: &str,
    kind: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let path = request.getattr("url")?.getattr("path")?;
    let (status, message, body) =
        http_failure(py, path.extract()?, status, detail, event, reason, kind)?;
    if let Some(body) = body {
        return json(&body, status, headers);
    }
    let response = error_page(request, status, &message, event == "update")?;
    if let Some(fields) = headers {
        response
            .getattr("headers")?
            .call_method1("update", (fields,))?;
    }
    Ok(response)
}

#[pyfunction]
pub(super) fn queue_response<'py>(request: &Obj<'py>, error: &Obj<'py>) -> PyResult<Obj<'py>> {
    let retry = fields!(request.py(), "Retry-After" => error.getattr("retry_after")?.str()?);
    failure_response(
        request,
        error.getattr("status")?.extract()?,
        error.str()?.extract()?,
        "queue",
        Some(&retry),
        "",
        "",
    )
}

// Never pass an unexpected exception to the worker or the log sink. Its
// message and traceback may contain request contents. The audit writer can
// itself be unavailable, which must not bypass the generic failure response.
#[pyfunction]
fn internal_response<'py>(request: &Obj<'py>, kind: &str, log: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = request.py();
    let path = request.getattr("url")?.getattr("path")?;
    log.call_method1(
        "error",
        (
            "ошибка %s при %s %s",
            kind,
            request.getattr("method")?,
            &path,
        ),
    )?;
    let details = fields!(py, "kind" => kind, "path" => path);
    if let Err(error) =
        state(request)?
            .getattr("repo")?
            .call_method("audit", ("error",), Some(&details))
    {
        if !error.is_instance_of::<PyException>(py) {
            return Err(error);
        }
        log.call_method1(
            "error",
            (
                "не удалось записать ошибку в журнал: %s",
                error.get_type(py).name()?,
            ),
        )?;
    }
    failure_response(request, 500, "", "internal", None, "", "")
}

// Only known public refusals carry details and upstream retry headers.
#[pyfunction]
fn refusal_response<'py>(request: &Obj<'py>, error: &Obj<'py>, agent: bool) -> PyResult<Obj<'py>> {
    let headers = error.getattr("headers")?;
    let headers = (!headers.is_none()).then_some(&headers);
    if agent {
        failure_response(
            request,
            error.getattr("status")?.extract()?,
            error.getattr("message")?.extract()?,
            "agent",
            headers,
            error.getattr("reason")?.extract()?,
            error.getattr("kind")?.extract()?,
        )
    } else {
        let reason = request
            .py()
            .import("builtins")?
            .call_method1("getattr", (error, "reason", ""))?;
        failure_response(
            request,
            error.getattr("status_code")?.extract()?,
            error.getattr("detail")?.str()?.extract()?,
            "http",
            headers,
            reason.extract()?,
            "",
        )
    }
}

pub(super) fn agent_busy<'py>(scope: &Obj<'py>, limit: usize) -> PyResult<Obj<'py>> {
    let py = scope.py();
    let message =
        format!("шлюз агентов занят: одновременно идут {limit} запросов, повторите позже");
    let path = scope.get_item("path")?;
    let (_, _, body) = http_failure(py, path.extract()?, 429, &message, "busy", "", "")?;
    let headers = fields!(py, "Retry-After" => "5");
    json(
        &body.expect("busy errors always target an agent"),
        429,
        Some(&headers),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(web_page, m)?)?;
    m.add_function(wrap_pyfunction!(secure_response, m)?)?;
    m.add_function(wrap_pyfunction!(login_required, m)?)?;
    m.add_function(wrap_pyfunction!(failure_response, m)?)?;
    m.add_function(wrap_pyfunction!(internal_response, m)?)?;
    m.add_function(wrap_pyfunction!(refusal_response, m)?)?;
    m.add_function(wrap_pyfunction!(queue_response, m)?)
}

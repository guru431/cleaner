//! Browser and Studio session transitions. The ASGI handlers wait for the
//! Argon2 executor between attempts and results, never under a database lock.
use super::{accept_login, account_keys, login_account, retry_error, sessions, workspace_request};
use crate::{
    service::fields,
    web::{
        Obj,
        admin::http_error,
        protocol::locale::translator,
        response::{json, partitioned, redirect, state, web_page},
    },
};
use pyo3::{prelude::*, types::PyDict};

const SESSION: &str = "cleaner_session";
const WORKSPACE: &str = "__Host-cleaner_workspace";
const CSRF: &str = "cleaner_login";
const FLOW: &str = "__Host-cleaner_studio_login";
type Limits<'py> = (Obj<'py>, Obj<'py>);

fn strict_cookie(
    request: &Obj<'_>,
    response: &Obj<'_>,
    name: &str,
    value: &str,
    path: &str,
) -> PyResult<()> {
    let options = fields!(request.py(), "path" => path, "secure" => state(request)?.getattr("secure_cookies")?,
        "httponly" => true, "samesite" => "strict");
    response.call_method("set_cookie", (name, value), Some(&options))?;
    Ok(())
}

fn open_session(request: &Obj<'_>, response: &Obj<'_>, token: &str) -> PyResult<()> {
    strict_cookie(request, response, SESSION, token, "/")?;
    response.call_method1("delete_cookie", (CSRF, "/login"))?;
    Ok(())
}

fn login_page<'py>(
    request: &Obj<'py>,
    token: &str,
    status: u16,
    error: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let context = fields!(py, "login_csrf" => token, "error" => error,
        "studio_login" => !state(request)?.getattr("studio_oidc")?.is_none());
    let response = web_page(
        request,
        "login.html",
        &py.None().into_bound(py),
        status,
        Some(&context),
    )?;
    strict_cookie(request, &response, CSRF, token, "/login")?;
    Ok(response)
}

#[pyfunction]
fn login_form<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    login_page(request, &sessions::new_token()?, 200, "")
}

// Keep the verified account snapshot across the await. SQLite compares the
// password hash again while issuing the session, even on a successful check.
#[pyclass(module = "_cleaner_core", frozen)]
struct LoginAttempt {
    user: Py<PyAny>,
    expected: String,
    name: String,
}

#[pyfunction]
fn begin_login<'py>(request: &Obj<'py>, form: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = request.py();
    let expected = request
        .getattr("cookies")?
        .call_method1("get", (CSRF, ""))?
        .extract::<String>()?;
    let Some((name, raw)) = sessions::login_fields(form, &expected)? else {
        return login_page(
            request,
            &sessions::new_token()?,
            403,
            "Форма устарела — попробуйте ещё раз",
        );
    };
    let (wait, user) = login_account(&state(request)?, &name, raw.extract()?)?;
    let Some(user) = user else {
        let error = retry_error(wait, &translator(request)?)?;
        return login_page(request, &expected, 429, error.extract()?);
    };
    Ok(Bound::new(
        py,
        LoginAttempt {
            user: user.unbind(),
            name,
            expected,
        },
    )?
    .into_any())
}

#[pymethods]
impl LoginAttempt {
    #[getter]
    fn password_hash<'py>(&self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        let user = self.user.bind(py);
        if user.is_none() {
            Ok(None)
        } else {
            Ok(Some(user.getattr("password_hash")?))
        }
    }

    fn finish<'py>(
        &self,
        request: &Obj<'py>,
        verified: Option<bool>,
        limits: Limits<'py>,
    ) -> PyResult<Obj<'py>> {
        let py = request.py();
        let state = state(request)?;
        let Some(verified) = verified else {
            state
                .getattr("throttle")?
                .call_method1("cancel", (&self.name,))?;
            return login_page(
                request,
                &self.expected,
                503,
                "Сервер занят проверкой других входов — попробуйте позже",
            );
        };
        let Some(token) = accept_login(&state, &self.name, self.user.bind(py), verified, limits)?
        else {
            return login_page(request, &self.expected, 401, "Неверный логин или пароль");
        };
        let response = redirect(py, "/")?;
        open_session(request, &response, &token)?;
        Ok(response)
    }
}

fn signed_out<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    if workspace_request(request)? {
        let response = redirect(request.py(), "/chats")?;
        partitioned(&response, WORKSPACE, "", Some(0))?;
        return Ok(response);
    }
    let response = redirect(request.py(), "/login")?;
    response.call_method1("delete_cookie", (SESSION, "/"))?;
    Ok(response)
}

#[pyfunction]
fn logout_response<'py>(request: &Obj<'py>, session: &Obj<'py>) -> PyResult<Obj<'py>> {
    if !session.is_none() {
        sessions::end_sessions(
            &state(request)?.getattr("repo")?,
            session.getattr("user_id")?.extract()?,
            Some(session.getattr("token_hash")?.extract()?),
        )?;
    }
    signed_out(request)
}

#[pyfunction]
fn logout_everywhere<'py>(
    request: &Obj<'py>,
    user: &str,
    limits: Limits<'py>,
) -> PyResult<Obj<'py>> {
    let state = state(request)?;
    sessions::drop_expired(&state, limits)?;
    sessions::end_sessions(&state.getattr("repo")?, user, None)?;
    signed_out(request)
}

fn password_page<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    status: u16,
    message: &str,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let keys = account_keys(
        &state(request)?.getattr("repo")?,
        &viewer.getattr("user")?.getattr("id")?,
    )?;
    let context = fields!(py, "error" => message, "active_keys" => keys,
        "min_password" => py.import("cleaner.web.auth")?.getattr("MIN_PASSWORD")?);
    web_page(
        request,
        "account_password.html",
        viewer,
        status,
        Some(&context),
    )
}

#[pyfunction]
fn begin_password_change<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    form: Option<&Obj<'py>>,
) -> PyResult<Option<Obj<'py>>> {
    let user = viewer.getattr("user")?;
    let tr = translator(request)?;
    let minimum = request
        .py()
        .import("cleaner.web.auth")?
        .getattr("MIN_PASSWORD")?
        .extract()?;
    let error = sessions::password_form(&user, form, minimum, &tr)?;
    if let Some(message) = error {
        return password_page(request, viewer, 400, message.extract()?).map(Some);
    }
    if form.is_none() {
        return password_page(request, viewer, 200, "").map(Some);
    }
    let throttle = state(request)?.getattr("throttle")?;
    let wait = throttle
        .call_method1("attempt", (user.getattr("login")?,))?
        .extract::<f64>()?;
    if wait > 0.0 {
        return password_page(request, viewer, 429, retry_error(wait, &tr)?.extract()?).map(Some);
    }
    Ok(None)
}

#[pyfunction]
fn finish_password_change<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    verified: Option<bool>,
    hashed: &str,
    limits: Limits<'py>,
) -> PyResult<Obj<'py>> {
    let state = state(request)?;
    let Some(verified) = verified else {
        let login = viewer.getattr("user")?.getattr("login")?;
        state
            .getattr("throttle")?
            .call_method1("cancel", (login,))?;
        return password_page(
            request,
            viewer,
            503,
            "Сервер занят проверкой паролей — попробуйте позже",
        );
    };
    if sessions::change_own_password(&state, viewer, verified, hashed, limits)? {
        signed_out(request)
    } else {
        password_page(request, viewer, 400, "Текущий пароль неверен")
    }
}

fn provider<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    let oidc = state(request)?.getattr("studio_oidc")?;
    if oidc.is_none() {
        return Err(http_error(request.py(), 404, "Not Found")?);
    }
    Ok(oidc)
}

#[pyfunction]
fn studio_workspace<'py>(request: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = request.py();
    if !request
        .getattr("headers")?
        .call_method1("get", ("sec-fetch-dest",))?
        .eq("iframe")?
    {
        return Err(http_error(py, 404, "Not Found")?);
    }
    let context = fields!(py, "studio_origin" => provider(request)?.getattr("issuer")?);
    web_page(
        request,
        "studio_workspace.html",
        &py.None().into_bound(py),
        200,
        Some(&context),
    )
}

#[pyfunction]
fn enter_workspace<'py>(
    request: &Obj<'py>,
    grant: &str,
    chat: &str,
    limits: Limits<'py>,
) -> PyResult<Obj<'py>> {
    let (token, target) =
        sessions::workspace_login(request, &provider(request)?, grant, WORKSPACE, chat, limits)?;
    let response = json(&fields!(request.py(), "target" => target), 200, None)?;
    partitioned(&response, WORKSPACE, &token, None)?;
    Ok(response)
}

fn flow_cookie(py: Python<'_>) -> PyResult<super::Dict<'_>> {
    Ok(fields!(py, "path" => "/", "secure" => true, "httponly" => true, "samesite" => "lax"))
}

#[pyfunction]
fn begin_studio<'py>(request: &Obj<'py>, lifetime: &Obj<'py>) -> PyResult<Obj<'py>> {
    let (url, cookie) = sessions::studio_login(&state(request)?, &provider(request)?, lifetime)?;
    let response = redirect(request.py(), url.extract()?)?;
    let options = flow_cookie(request.py())?;
    options.set_item(
        "max_age",
        lifetime.call_method0("total_seconds")?.extract::<f64>()? as u64,
    )?;
    response.call_method("set_cookie", (FLOW, cookie), Some(&options))?;
    Ok(response)
}

#[pyfunction]
fn finish_studio<'py>(request: &Obj<'py>, limits: Limits<'py>) -> PyResult<Obj<'py>> {
    let py = request.py();
    let oidc = py.import("cleaner.egress.studio_oidc")?;
    let failed = |status, message| login_page(request, &sessions::new_token()?, status, message);
    let response = match sessions::studio_callback(request, &provider(request)?, FLOW, limits) {
        Ok(Some(token)) => {
            // End cross-site navigation before the browser sends its strict cookie.
            let context = fields!(py, "target" => "/chats", "label" => "Открыть Cleaner");
            let response = web_page(
                request,
                "studio_redirect.html",
                &py.None().into_bound(py),
                200,
                Some(&context),
            )?;
            open_session(request, &response, &token)?;
            response
        }
        Ok(None) => failed(
            403,
            "Доступ к Cleaner для этой учётной записи Студии отключён.",
        )?,
        Err(e) if e.is_instance(py, &oidc.getattr("Refused")?) => failed(
            403,
            "Не удалось завершить вход через Студию. Начните вход заново.",
        )?,
        Err(e) if e.is_instance(py, &oidc.getattr("Unavailable")?) => {
            failed(503, "Студия пока недоступна для входа. Попробуйте ещё раз.")?
        }
        Err(e) => return Err(e),
    };
    response.call_method("delete_cookie", (FLOW,), Some(&flow_cookie(py)?))?;
    Ok(response)
}

#[pyfunction]
fn studio_access_response<'py>(
    request: &Obj<'py>,
    subject: &str,
    enabled: Option<&str>,
    actor: &str,
) -> PyResult<Obj<'py>> {
    let issuer = provider(request)?.getattr("issuer")?;
    sessions::change_studio_access(
        &state(request)?.getattr("repo")?,
        issuer.extract()?,
        subject,
        enabled,
        actor,
    )?;
    redirect(request.py(), "/settings/users")
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SESSION_COOKIE", SESSION)?;
    m.add("WORKSPACE_COOKIE", WORKSPACE)?;
    m.add_class::<LoginAttempt>()?;
    m.add_function(wrap_pyfunction!(login_form, m)?)?;
    m.add_function(wrap_pyfunction!(begin_login, m)?)?;
    m.add_function(wrap_pyfunction!(logout_response, m)?)?;
    m.add_function(wrap_pyfunction!(logout_everywhere, m)?)?;
    m.add_function(wrap_pyfunction!(begin_password_change, m)?)?;
    m.add_function(wrap_pyfunction!(finish_password_change, m)?)?;
    m.add_function(wrap_pyfunction!(studio_workspace, m)?)?;
    m.add_function(wrap_pyfunction!(enter_workspace, m)?)?;
    m.add_function(wrap_pyfunction!(begin_studio, m)?)?;
    m.add_function(wrap_pyfunction!(finish_studio, m)?)?;
    m.add_function(wrap_pyfunction!(studio_access_response, m)?)
}

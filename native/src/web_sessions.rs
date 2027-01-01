//! Session lifecycle. Only the identity provider and password verifier perform
//! external work. A successful exchange does not by itself open a session.
use super::{Obj, token_hash};
use crate::{
    crypto,
    web::{admin::http_error, requests::studio_flow},
};
use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict},
};

#[pyfunction]
pub(super) fn new_token() -> PyResult<String> {
    let bytes =
        crypto::random::<32>().map_err(|_| PyRuntimeError::new_err("Token generation failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(in crate::web) fn same_secret(py: Python<'_>, left: &str, right: &str) -> PyResult<bool> {
    py.import("hmac")?
        .call_method1(
            "compare_digest",
            (
                PyBytes::new(py, left.as_bytes()),
                PyBytes::new(py, right.as_bytes()),
            ),
        )?
        .extract()
}

fn seconds(value: &Obj<'_>) -> PyResult<String> {
    let options = PyDict::new(value.py());
    options.set_item("timespec", "seconds")?;
    value
        .call_method("isoformat", (), Some(&options))?
        .extract()
}

#[pyfunction]
pub(super) fn drop_expired(state: &Obj<'_>, limits: (Obj<'_>, Obj<'_>)) -> PyResult<()> {
    let now = state.getattr("clock")?.call_method0("now")?;
    let cutoff = |delta: &Obj<'_>| seconds(&now.call_method1("__sub__", (delta,))?);
    state.getattr("repo")?.call_method1(
        "delete_expired_sessions",
        (cutoff(&limits.0)?, cutoff(&limits.1)?),
    )?;
    Ok(())
}

#[pyfunction]
fn end_sessions(repo: &Obj<'_>, user: &str, token: Option<&str>) -> PyResult<()> {
    if let Some(hash) = token {
        repo.call_method1("delete_session", (hash,))?;
        repo.call_method1("audit", ("logout", user))?;
    } else {
        let kwargs = PyDict::new(repo.py());
        kwargs.set_item("sessions", repo.call_method1("delete_sessions", (user,))?)?;
        repo.call_method("audit", ("logout_all", user), Some(&kwargs))?;
    }
    Ok(())
}

#[pyfunction]
fn change_own_password(
    state: &Obj<'_>,
    viewer: &Obj<'_>,
    verified: bool,
    hashed: &str,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<bool> {
    let user = viewer.getattr("user")?;
    let id = user.getattr("id")?;
    let repo = state.getattr("repo")?;
    let details = PyDict::new(state.py());
    if !verified {
        details.set_item("stage", "password_change")?;
        repo.call_method("audit", ("login_failed", &id), Some(&details))?;
        return Ok(false);
    }
    drop_expired(state, limits)?;
    let expected = PyDict::new(state.py());
    expected.set_item("expected_hash", user.getattr("password_hash")?)?;
    expected.set_item(
        "session_hash",
        viewer.getattr("session")?.getattr("token_hash")?,
    )?;
    // A concurrent reset or revocation also logs the browser out, without
    // resetting the throttle or reporting a password change.
    if repo
        .call_method("set_password", (&id, hashed), Some(&expected))?
        .is_truthy()?
    {
        state
            .getattr("throttle")?
            .call_method1("succeeded", (user.getattr("login")?,))?;
        details.set_item("target", &id)?;
        details.set_item("by", "self")?;
        repo.call_method("audit", ("password_changed", id), Some(&details))?;
    }
    Ok(true)
}

type Flow = (String, String, String, String);
fn begin_studio_flow(key: &[u8], aad: &str, expiry: &Obj<'_>) -> PyResult<Flow> {
    let (state, nonce, verifier) = (new_token()?, new_token()?, new_token()?);
    let flow = serde_json::to_vec(&[&state, &nonce, &verifier, &seconds(expiry)?])
        .map_err(|_| PyValueError::new_err("Invalid Studio login flow"))?;
    let sealed = crypto::seal(key, &flow, aad.as_bytes())
        .map_err(|_| PyValueError::new_err("Cannot seal Studio login flow"))?;
    Ok((state, nonce, verifier, URL_SAFE.encode(sealed)))
}

fn open_studio_flow(
    request: &Obj<'_>,
    name: &str,
    key: &[u8],
    aad: &str,
    now: &Obj<'_>,
) -> PyResult<(String, String, String, String, String)> {
    let refused = || PyValueError::new_err("Invalid Studio login flow");
    let cookie: String = request
        .getattr("cookies")?
        .call_method1("get", (name, ""))?
        .extract()?;
    if cookie.len() > 1024 || request.getattr("scope")?.get_item("query_string")?.len()? > 2048 {
        return Err(refused());
    }
    let params = request.getattr("query_params")?;
    let unique = |key| -> PyResult<String> {
        let entries = params.call_method1("getlist", (key,))?;
        if entries.len()? != 1 {
            return Err(refused());
        }
        entries.get_item(0)?.extract()
    };
    if params.contains("error")? {
        return Err(refused());
    }
    let code = unique("code")?;
    let provided = unique("state")?;
    let encrypted = URL_SAFE.decode(cookie).map_err(|_| refused())?;
    let raw = crypto::unseal(key, &encrypted, aad.as_bytes()).map_err(|_| refused())?;
    let (state, nonce, verifier, expiry) = studio_flow(&raw, &code)?;
    let expires = request
        .py()
        .import("datetime")?
        .getattr("datetime")?
        .call_method1("fromisoformat", (&expiry,))?;
    if expires.le(now)? || !same_secret(request.py(), &provided, &state)? {
        return Err(refused());
    }
    Ok((code, state, nonce, verifier, expiry))
}

fn login_event(repo: &Obj<'_>, user: &Obj<'_>) -> PyResult<()> {
    let via = PyDict::new(repo.py());
    via.set_item("via", "studio")?;
    repo.call_method("audit", ("login", user), Some(&via))?;
    Ok(())
}

fn profile_login(identity: &Obj<'_>) -> PyResult<String> {
    let name = identity.getattr("login")?;
    validated_name(&name)
}

fn validated_name(name: &Obj<'_>) -> PyResult<String> {
    let pattern = name
        .py()
        .import("cleaner.egress.studio_oidc")?
        .getattr("PROFILE_LOGIN")?;
    if pattern.call_method1("fullmatch", (name,))?.is_none() {
        return Ok(String::new());
    }
    name.extract()
}

fn complete_studio_flow(
    state: &Obj<'_>,
    issuer: &str,
    identity: &Obj<'_>,
    flow: &str,
    expiry: &str,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<Option<String>> {
    let repo = state.getattr("repo")?;
    if !repo
        .call_method1("consume_studio_flow", (token_hash(flow, false), expiry))?
        .is_truthy()?
    {
        return Err(PyErr::from_value(
            state
                .py()
                .import("cleaner.egress.studio_oidc")?
                .getattr("Refused")?
                .call0()?,
        ));
    }
    let token = new_token()?;
    let user = repo.call_method1(
        "create_studio_session",
        (
            issuer,
            identity.getattr("subject")?,
            profile_login(identity)?,
            token_hash(&token, false),
            new_token()?,
            identity.getattr("access_token")?,
        ),
    )?;
    if user.is_none() {
        return Ok(None);
    }
    drop_expired(state, limits)?;
    login_event(&repo, &user)?;
    Ok(Some(token))
}

#[pyfunction]
fn studio_aad(oidc: &Obj<'_>) -> PyResult<String> {
    Ok(format!(
        "studio_login:{}:{}",
        oidc.getattr("issuer")?,
        oidc.getattr("redirect_uri")?
    ))
}

#[pyfunction]
fn studio_login<'py>(
    state: &Obj<'py>,
    oidc: &Obj<'py>,
    lifetime: &Obj<'py>,
) -> PyResult<(Obj<'py>, String)> {
    let key = state.getattr("repo")?.getattr("global_key")?;
    let expiry = state
        .getattr("clock")?
        .call_method0("now")?
        .call_method1("__add__", (lifetime,))?;
    let (flow, nonce, verifier, cookie) =
        begin_studio_flow(key.extract()?, &studio_aad(oidc)?, &expiry)?;
    Ok((
        oidc.call_method1("authorize", (flow, nonce, verifier))?,
        cookie,
    ))
}

#[pyfunction]
fn studio_callback(
    request: &Obj<'_>,
    oidc: &Obj<'_>,
    cookie: &str,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<Option<String>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let now = state.getattr("clock")?.call_method0("now")?;
    let key = state.getattr("repo")?.getattr("global_key")?;
    let (code, flow, nonce, verifier, expiry) =
        match open_studio_flow(request, cookie, key.extract()?, &studio_aad(oidc)?, &now) {
            Err(e)
                if e.is_instance_of::<PyValueError>(py)
                    || e.is_instance_of::<pyo3::exceptions::PyTypeError>(py) =>
            {
                return Err(PyErr::from_value(
                    py.import("cleaner.egress.studio_oidc")?
                        .call_method0("Refused")?,
                ));
            }
            other => other?,
        };
    // The injected OIDC adapter owns the HTTPS connection and signature verification.
    let identity = oidc.call_method1("exchange", (code, verifier, nonce, now))?;
    complete_studio_flow(
        &state,
        oidc.getattr("issuer")?.extract()?,
        &identity,
        &flow,
        &expiry,
        limits,
    )
}

#[pyfunction]
fn manual_access(
    request: &Obj<'_>,
    token: &str,
    authenticate: &Obj<'_>,
) -> PyResult<(String, bool)> {
    let py = request.py();
    let oidc = py.import("cleaner.egress.studio_oidc")?;
    if !token.starts_with(oidc.getattr("MANUAL_PREFIX")?.extract::<&str>()?) {
        let caller = authenticate.call1((request,))?;
        let upstream = caller.getattr("key")?.getattr("upstream")?;
        if upstream.is_truthy()? && !upstream.extract::<&str>()?.starts_with("provider:") {
            return Err(http_error(
                py,
                403,
                "Для ручной очистки выберите ключ Cleaner «Личный API» или «Агент через подключение». Ключи подписок, Studio client и изолированной очистки не подходят.",
            )?);
        }
        return Ok((caller.getattr("user")?.getattr("id")?.extract()?, false));
    }
    let state = request.getattr("app")?.getattr("state")?;
    let provider = state.getattr("studio_oidc")?;
    if provider.is_none() {
        return Err(http_error(
            py,
            403,
            "Вход через Studio в Cleaner не настроен",
        )?);
    }
    let identity = match provider.call_method1("manual_identity", (token,)) {
        Err(e) if e.is_instance(py, &oidc.getattr("Refused")?) => {
            return Err(http_error(
                py,
                401,
                "Studio не подтвердила доступ к ручной очистке",
            )?);
        }
        Err(e) if e.is_instance(py, &oidc.getattr("Unavailable")?) => {
            return Err(http_error(
                py,
                503,
                "Studio пока недоступна для проверки доступа",
            )?);
        }
        result => result?,
    };
    let user = state.getattr("repo")?.call_method1(
        "studio_user",
        (
            provider.getattr("issuer")?,
            identity.get_item(0)?,
            validated_name(&identity.get_item(1)?)?,
        ),
    )?;
    if user.is_none() {
        return Err(http_error(
            py,
            403,
            "Доступ к Cleaner для этой учётной записи Studio отключён",
        )?);
    }
    Ok((user.extract()?, true))
}

#[pyfunction]
fn workspace_login(
    request: &Obj<'_>,
    provider: &Obj<'_>,
    grant: &str,
    cookie: &str,
    chat: &str,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<(String, String)> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let failure = |status| {
        py.import("fastapi")?
            .getattr("HTTPException")?
            .call1((status,))
            .map(PyErr::from_value)
    };
    if !super::workspace_request(request)?
        || !request
            .getattr("headers")?
            .call_method1("get", ("sec-fetch-dest",))?
            .eq("empty")?
    {
        return Err(failure(403)?);
    }
    let throttle = state.getattr("workspace_throttle")?;
    let client = request.getattr("client")?;
    let address: String = if client.is_none() {
        String::new()
    } else {
        client.getattr("host")?.extract()?
    };
    let wait = throttle
        .call_method1("attempt", (&address,))?
        .extract::<f64>()?;
    if wait > 0.0 {
        let error = failure(429)?;
        let headers = PyDict::new(py);
        headers.set_item("Retry-After", ((wait as u64) + 1).to_string())?;
        error.value(py).setattr("headers", headers)?;
        return Err(error);
    }
    let oidc = py.import("cleaner.egress.studio_oidc")?;
    let identity = match provider.call_method1("workspace_identity", (grant,)) {
        Err(e) if e.is_instance(py, &oidc.getattr("Refused")?) => {
            return Err(http_error(py, 403, "Studio не подтвердила вход в Cleaner")?);
        }
        Err(e) if e.is_instance(py, &oidc.getattr("Unavailable")?) => {
            throttle.call_method1("cancel", (address,))?;
            return Err(http_error(py, 503, "Studio пока недоступна для входа")?);
        }
        result => result?,
    };
    throttle.call_method1("succeeded", (address,))?;
    let token = request
        .getattr("cookies")?
        .call_method1("get", (cookie, ""))?;
    workspace_session(
        &state,
        provider.getattr("issuer")?.extract()?,
        &identity,
        token.extract()?,
        chat,
        limits,
    )
}

fn workspace_session(
    state: &Obj<'_>,
    issuer: &str,
    identity: &Obj<'_>,
    token: &str,
    chat: &str,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<(String, String)> {
    let repo = state.getattr("repo")?;
    let subject = identity.getattr("subject")?;
    let login = profile_login(identity)?;
    let access = identity.getattr("access_token")?;
    drop_expired(state, limits)?;
    let hash = token_hash(token, true);
    let existing = if token.is_empty() {
        None
    } else {
        Some(repo.call_method1("session", (&hash,))?).filter(|s| !s.is_none())
    };
    let denied = || {
        http_error(
            state.py(),
            403,
            "Доступ к Cleaner для этой учётной записи Studio отключён",
        )
    };
    let user = repo.call_method1("studio_user", (issuer, &subject, &login))?;
    if user.is_none() {
        return Err(denied()?);
    }
    let reuse = if let Some(session) = &existing {
        let studio = repo.call_method1("studio_session", (&hash,))?;
        session.getattr("user_id")?.eq(&user)?
            && !studio.is_none()
            && studio.getattr("issuer")?.eq(issuer)?
            && studio.getattr("subject")?.eq(&subject)?
            && same_secret(
                state.py(),
                repo.call_method1("studio_session_token", (&hash, studio))?
                    .extract()?,
                access.extract()?,
            )?
            && repo
                .call_method1("checked_studio_session", (&hash,))?
                .is_truthy()?
    } else {
        false
    };
    let token = if reuse {
        token.to_owned()
    } else {
        let fresh = new_token()?;
        if !repo
            .call_method1(
                "create_studio_session",
                (
                    issuer,
                    subject,
                    login,
                    token_hash(&fresh, true),
                    new_token()?,
                    access,
                ),
            )?
            .is_truthy()?
        {
            return Err(denied()?);
        }
        if existing.is_some() {
            repo.call_method1("delete_session", (hash,))?;
        }
        login_event(&repo, &user)?;
        fresh
    };
    Ok((
        token,
        super::workspace_target(&repo, chat, user.extract()?)?,
    ))
}

#[pyfunction]
fn change_studio_access(
    repo: &Obj<'_>,
    issuer: &str,
    subject: &str,
    enabled: Option<&str>,
    actor: &str,
) -> PyResult<()> {
    let py = repo.py();
    let pattern = py
        .import("cleaner.egress.studio_oidc")?
        .getattr("SUBJECT")?;
    if !matches!(enabled, Some("yes" | "no"))
        || pattern.call_method1("fullmatch", (subject,))?.is_none()
    {
        return Err(http_error(
            py,
            400,
            "Неверное изменение доступа через Студию",
        )?);
    }
    let grant = enabled == Some("yes");
    if !repo
        .call_method1("set_studio_access", (issuer, subject, grant))?
        .is_truthy()?
    {
        return Err(http_error(py, 404, "Разрешение на вход не найдено")?);
    }
    let event = if grant {
        "studio_access_granted"
    } else {
        "studio_access_revoked"
    };
    repo.call_method1("audit", (event, actor))?;
    Ok(())
}

#[pyfunction]
fn login_fields<'py>(form: &Obj<'py>, expected: &str) -> PyResult<Option<(String, Obj<'py>)>> {
    let provided = form.call_method1("get", ("csrf", ""))?;
    if expected.is_empty() || !same_secret(form.py(), provided.extract()?, expected)? {
        return Ok(None);
    }
    let login = form.call_method1("get", ("login", ""))?;
    Ok(Some((
        login
            .extract::<&str>()?
            .trim_matches(crate::text::space)
            .to_owned(),
        login,
    )))
}

#[pyfunction]
fn password_form<'py>(
    user: &Obj<'py>,
    form: Option<&Obj<'py>>,
    minimum: usize,
    translate: &Obj<'py>,
) -> PyResult<Option<Obj<'py>>> {
    if user.getattr("auth_source")?.eq("studio")? {
        return Err(http_error(
            user.py(),
            403,
            "Пароль этой учётной записи меняется в Студии",
        )?);
    }
    let Some(form) = form else { return Ok(None) };
    let password = form.call_method1("get", ("password", ""))?;
    if password.ne(form.call_method1("get", ("repeat", ""))?)? {
        return Ok(Some(
            translate.call1(("Новый пароль и повтор не совпадают",))?,
        ));
    }
    if password.len()? < minimum {
        let fields = PyDict::new(form.py());
        fields.set_item("length", minimum)?;
        return Ok(Some(
            translate.call(("Новый пароль короче {length} знаков",), Some(&fields))?,
        ));
    }
    Ok(None)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(login_fields, m)?)?;
    m.add_function(wrap_pyfunction!(password_form, m)?)?;
    m.add_function(wrap_pyfunction!(new_token, m)?)?;
    m.add_function(wrap_pyfunction!(drop_expired, m)?)?;
    m.add_function(wrap_pyfunction!(end_sessions, m)?)?;
    m.add_function(wrap_pyfunction!(change_own_password, m)?)?;
    m.add_function(wrap_pyfunction!(studio_aad, m)?)?;
    m.add_function(wrap_pyfunction!(studio_login, m)?)?;
    m.add_function(wrap_pyfunction!(studio_callback, m)?)?;
    m.add_function(wrap_pyfunction!(manual_access, m)?)?;
    m.add_function(wrap_pyfunction!(workspace_login, m)?)?;
    m.add_function(wrap_pyfunction!(change_studio_access, m)?)
}

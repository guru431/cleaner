//! HTTP access decisions. Session times are compared as aware datetimes.
//! An overdue Studio session may be used only after an online recheck.
use super::{Dict, Obj};
use crate::{service::fields, text::space};
use pyo3::{prelude::*, types::PyDict};
use sha2::{Digest, Sha256};

#[path = "web_api.rs"]
mod api;
#[path = "web_sessions.rs"]
pub(super) mod sessions;

#[pyfunction]
#[pyo3(signature=(token, workspace=false))]
fn token_hash(token: &str, workspace: bool) -> String {
    let mut sha = Sha256::new();
    if workspace {
        sha.update(b"workspace:");
    }
    sha.update(token.as_bytes());
    format!("{:x}", sha.finalize())
}

#[pyfunction]
pub(super) fn workspace_request(request: &Obj<'_>) -> PyResult<bool> {
    if request
        .getattr("app")?
        .getattr("state")?
        .getattr("studio_oidc")?
        .is_none()
    {
        return Ok(false);
    }
    let headers = request.getattr("headers")?;
    let header = |name: &str, value: &str| headers.call_method1("get", (name,))?.eq(value);
    if header("sec-fetch-dest", "iframe")? {
        return Ok(true);
    }
    if !header("sec-fetch-dest", "empty")? || !header("sec-fetch-site", "same-origin")? {
        return Ok(false);
    }
    let query = request.getattr("query_params")?;
    Ok(header("x-cleaner-workspace", "1")?
        || query.call_method1("get", ("workspace_stream",))?.eq("1")?
        || (request.getattr("method")?.eq("GET")?
            && request
                .getattr("url")?
                .getattr("path")?
                .call_method1("endswith", ("/download",))?
                .is_truthy()?
            && query
                .call_method1("get", ("workspace_download",))?
                .eq("1")?))
}

type Login<'py> = (Obj<'py>, Obj<'py>);

fn session_cookie(request: &Obj<'_>, names: (&str, &str)) -> PyResult<(bool, String)> {
    let framed = workspace_request(request)?;
    let name = if framed { names.1 } else { names.0 };
    let token = request
        .getattr("cookies")?
        .call_method1("get", (name, ""))?
        .extract()?;
    Ok((framed, token))
}

// Logout needs the CSRF token even when the identity provider is down.
#[pyfunction]
fn logout_session<'py>(request: &Obj<'py>, names: (&str, &str)) -> PyResult<Option<Obj<'py>>> {
    let (framed, token) = session_cookie(request, names)?;
    if token.is_empty() {
        return Ok(None);
    }
    let repo = request.getattr("app")?.getattr("state")?.getattr("repo")?;
    let session = repo.call_method1("session", (token_hash(&token, framed),))?;
    Ok((!session.is_none()).then_some(session))
}

#[pyfunction]
fn viewer_session<'py>(
    request: &Obj<'py>,
    names: (&str, &str),
    check_studio: bool,
    limits: (Obj<'py>, Obj<'py>, Obj<'py>),
) -> PyResult<Option<Login<'py>>> {
    let (framed, token) = session_cookie(request, names)?;
    if token.is_empty() {
        return Ok(None);
    }
    let state = request.getattr("app")?.getattr("state")?;
    let (idle, age, recheck) = limits;
    let recheck = if framed {
        request
            .py()
            .import("datetime")?
            .call_method1("timedelta", (0, 15))?
    } else {
        recheck
    };
    let repo = state.getattr("repo")?;
    let hash = token_hash(&token, framed);
    let session = repo.call_method1("session", (&hash,))?;
    if session.is_none() {
        return Ok(None);
    }
    let user = repo.call_method1("user", (session.getattr("user_id")?,))?;
    let now = state.getattr("clock")?.call_method0("now")?;
    let parse = state
        .py()
        .import("datetime")?
        .getattr("datetime")?
        .getattr("fromisoformat")?;
    let elapsed = |obj: &Obj<'py>, field: &str| {
        now.call_method1("__sub__", (parse.call1((obj.getattr(field)?,))?,))
    };
    if user.is_none()
        || user.getattr("disabled")?.is_truthy()?
        || elapsed(&session, "last_seen_at")?.gt(idle)?
        || elapsed(&session, "created_at")?.gt(age)?
    {
        repo.call_method1("delete_session", (&hash,))?;
        return Ok(None);
    }
    let studio = repo.call_method1("studio_session", (&hash,))?;
    if studio.is_none() {
        if framed {
            return Ok(None);
        }
    } else {
        let provider = state.getattr("studio_oidc")?;
        if provider.is_none() || !provider.getattr("issuer")?.eq(studio.getattr("issuer")?)? {
            repo.call_method1("delete_session", (&hash,))?;
            return Ok(None);
        }
        if elapsed(&studio, "checked_at")?.ge(recheck)? {
            // An error page is allowed to use cached authentication only.
            if !check_studio {
                return Ok(None);
            }
            let py = state.py();
            let oidc = py.import("cleaner.egress.studio_oidc")?;
            let check = || -> PyResult<()> {
                let access = repo.call_method1("studio_session_token", (&hash, &studio))?;
                provider.call_method1("check", (studio.getattr("subject")?, access))?;
                Ok(())
            };
            if let Err(e) = check() {
                if e.is_instance(py, &oidc.getattr("Refused")?) {
                    repo.call_method1("delete_session", (&hash,))?;
                    return Ok(None);
                }
                if e.is_instance(py, &oidc.getattr("Unavailable")?) {
                    return Err(super::admin::http_error(
                        py,
                        503,
                        "Студия пока недоступна для проверки входа. Попробуйте ещё раз.",
                    )?);
                }
                return Err(e);
            }
            if !repo
                .call_method1("checked_studio_session", (&hash,))?
                .is_truthy()?
            {
                return Ok(None);
            }
        }
    }
    repo.call_method1("touch_session", (hash,))?;
    Ok(Some((user, session)))
}

#[pyfunction]
fn login_account<'py>(
    state: &Obj<'py>,
    name: &str,
    raw: &str,
) -> PyResult<(f64, Option<Obj<'py>>)> {
    let wait: f64 = state
        .getattr("throttle")?
        .call_method1("attempt", (name,))?
        .extract()?;
    if wait > 0.0 {
        return Ok((wait, None));
    }
    let repo = state.getattr("repo")?;
    let mut user = repo.call_method1("user_by_login", (name,))?;
    if user.is_none() && name != raw {
        user = repo.call_method1("user_by_login", (raw,))?;
    }
    Ok((wait, Some(user)))
}

// Opening the session rechecks the verified password hash in SQLite. An
// account disabled during Argon2 verification cannot obtain a cookie.
#[pyfunction]
fn accept_login(
    state: &Obj<'_>,
    name: &str,
    user: &Obj<'_>,
    verified: bool,
    limits: (Obj<'_>, Obj<'_>),
) -> PyResult<Option<String>> {
    let repo = state.getattr("repo")?;
    let token = sessions::new_token()?;
    let id = if user.is_none() {
        None
    } else {
        Some(user.getattr("id")?)
    };
    if !verified
        || user.is_none()
        || user.getattr("disabled")?.is_truthy()?
        || !repo
            .call_method1(
                "create_session",
                (
                    token_hash(&token, false),
                    &id,
                    sessions::new_token()?,
                    user.getattr("password_hash")?,
                ),
            )?
            .is_truthy()?
    {
        repo.call_method1("audit", ("login_failed", id))?;
        return Ok(None);
    }
    state
        .getattr("throttle")?
        .call_method1("succeeded", (name,))?;
    sessions::drop_expired(state, limits)?;
    repo.call_method1("audit", ("login", id))?;
    Ok(Some(token))
}

#[pyfunction]
fn account_keys<'py>(repo: &Obj<'py>, owner: &Obj<'py>) -> PyResult<Vec<Obj<'py>>> {
    let mut keys = vec![];
    for key in repo.call_method1("api_keys", (owner,))?.try_iter()? {
        let key = key?;
        if !key.getattr("disabled")?.is_truthy()? {
            keys.push(key);
        }
    }
    Ok(keys)
}

#[pyfunction]
fn account_sessions<'py>(
    state: &Obj<'py>,
    viewer: &Obj<'py>,
    limits: (Obj<'py>, Obj<'py>),
) -> PyResult<Dict<'py>> {
    let py = state.py();
    sessions::drop_expired(state, limits.clone())?;
    let repo = state.getattr("repo")?;
    let id = viewer.getattr("user")?.getattr("id")?;
    let active = repo.call_method1("sessions", (&id,))?;
    let current = viewer.getattr("session")?.getattr("token_hash")?;
    let dates = py.import("datetime")?;
    let parse = dates.getattr("datetime")?.getattr("fromisoformat")?;
    let (idle, age) = limits;
    let rows = super::requests::session_rows(&active, current.extract()?, &parse, &age, &idle)?;
    let hour = dates.call_method1("timedelta", (0, 3600))?;
    Ok(
        fields!(py, "rows" => rows, "active_keys" => account_keys(&repo, &id)?,
        "idle_hours" => idle.call_method1("__floordiv__", (&hour,))?,
        "max_age_hours" => age.call_method1("__floordiv__", (&hour,))?),
    )
}

#[pyfunction]
fn retry_error<'py>(wait: f64, translate: &Obj<'py>) -> PyResult<Obj<'py>> {
    let seconds = wait.ceil() as u64;
    let message = if seconds == 1 {
        "Слишком много попыток. Повторите через {seconds} секунду"
    } else {
        "Слишком много попыток. Повторите через {seconds} с"
    };
    translate.call(
        (message,),
        Some(&fields!(translate.py(), "seconds" => seconds)),
    )
}

type Grant<'py> = (Obj<'py>, Obj<'py>, &'static str);
#[pyfunction]
fn api_grant<'py>(
    state: &Obj<'py>,
    presented: &str,
    prefix: &str,
    header: &str,
) -> PyResult<Option<Grant<'py>>> {
    if !presented.starts_with(prefix) {
        return Ok(None);
    }
    let repo = state.getattr("repo")?;
    let key = repo.call_method1("api_key_by_hash", (token_hash(presented, false),))?;
    if key.is_none() || key.getattr("disabled")?.is_truthy()? {
        return Ok(None);
    }
    let user = repo.call_method1("user", (key.getattr("user_id")?,))?;
    if user.is_none() || user.getattr("disabled")?.is_truthy()? {
        return Ok(None);
    }
    let id = user.getattr("id")?;
    if user.getattr("auth_source")?.eq("studio")? {
        let oidc = state.getattr("studio_oidc")?;
        if oidc.is_none()
            || !repo
                .call_method1("studio_key_enabled", (&id, oidc.getattr("issuer")?))?
                .is_truthy()?
        {
            return Ok(None);
        }
    }
    let key_id = key.getattr("id")?;
    if key.getattr("upstream")?.eq("client")? {
        if header.trim_matches(space) != presented {
            return Ok(Some((user, key, "client_login")));
        }
        if !user.getattr("role")?.eq("admin")? {
            let kwargs = PyDict::new(state.py());
            kwargs.set_item("key", key_id)?;
            kwargs.set_item("reason", "client_role")?;
            repo.call_method("audit", ("agent_refused", id), Some(&kwargs))?;
            return Ok(Some((user, key, "client_role")));
        }
    }
    repo.call_method1("touch_api_key", (key_id,))?;
    Ok(Some((user, key, "")))
}

#[pyfunction]
fn web_chat_allowed(chat: &Obj<'_>, owner: &str, allow_client: bool) -> PyResult<bool> {
    Ok(!chat.is_none()
        && chat.getattr("user_id")?.eq(owner)?
        && (allow_client || !chat.getattr("kind")?.eq("client")?))
}

#[pyfunction]
fn api_chat_allowed(chat: &Obj<'_>, caller: &Obj<'_>, allow_manual: bool) -> PyResult<bool> {
    if chat.is_none()
        || !chat
            .getattr("user_id")?
            .eq(caller.getattr("user")?.getattr("id")?)?
    {
        return Ok(false);
    }
    let kind: String = chat.getattr("kind")?.extract()?;
    let key = caller.getattr("key")?;
    let upstream = key.getattr("upstream")?;
    if upstream.eq("isolated")? {
        return match kind.strip_prefix("isolated:") {
            Some(id) if !id.is_empty() => key.getattr("id")?.eq(id),
            _ => Ok(false),
        };
    }
    Ok((kind == "client") == upstream.eq("client")?
        && !kind.starts_with("isolated:")
        && (kind != "studio_manual" || allow_manual))
}

#[pyfunction]
fn workspace_target(repo: &Obj<'_>, id: &str, owner: &str) -> PyResult<String> {
    if id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
    {
        let chat = repo.call_method1("chat", (id,))?;
        if web_chat_allowed(&chat, owner, false)?
            && matches!(
                chat.getattr("kind")?.extract::<String>()?.as_str(),
                "chat" | "agent" | "studio_manual"
            )
        {
            return Ok(format!("/chats/{id}"));
        }
    }
    Ok("/chats".into())
}

#[pyfunction]
fn api_chat_list<'py>(chats: &Obj<'py>) -> PyResult<Vec<Dict<'py>>> {
    let mut result = vec![];
    for chat in chats.try_iter()? {
        let chat = chat?;
        let kind = chat.getattr("kind")?.extract::<String>()?;
        if matches!(kind.as_str(), "client" | "studio_manual") || kind.starts_with("isolated:") {
            continue;
        }
        let item = PyDict::new(chats.py());
        for key in ["id", "title", "updated_at"] {
            item.set_item(key, chat.getattr(key)?)?;
        }
        result.push(item);
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    sessions::register(m)?;
    api::register(m)?;
    m.add_function(wrap_pyfunction!(token_hash, m)?)?;
    m.add_function(wrap_pyfunction!(workspace_request, m)?)?;
    m.add_function(wrap_pyfunction!(viewer_session, m)?)?;
    m.add_function(wrap_pyfunction!(logout_session, m)?)?;
    m.add_function(wrap_pyfunction!(account_keys, m)?)?;
    m.add_function(wrap_pyfunction!(account_sessions, m)?)?;
    m.add_function(wrap_pyfunction!(retry_error, m)?)?;
    m.add_function(wrap_pyfunction!(login_account, m)?)?;
    m.add_function(wrap_pyfunction!(accept_login, m)?)?;
    m.add_function(wrap_pyfunction!(api_grant, m)?)?;
    m.add_function(wrap_pyfunction!(web_chat_allowed, m)?)?;
    m.add_function(wrap_pyfunction!(api_chat_allowed, m)?)?;
    m.add_function(wrap_pyfunction!(workspace_target, m)?)?;
    m.add_function(wrap_pyfunction!(api_chat_list, m)?)
}

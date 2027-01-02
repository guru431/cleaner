//! Server administration shared with the Python CLI. Password input,
//! Argon2, random token creation and the output stream stay with the host.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::collections::{HashMap, HashSet};
type Obj<'py> = Bound<'py, PyAny>;
#[path = "administration_cli.rs"]
mod cli;
#[path = "administration_files.rs"]
mod files;
#[path = "administration_options.rs"]
mod options;

/// The watcher re-reads configuration for every decision. Disabled providers
/// can still be checked by the administrator. Revoked keys never open a
/// subscription target. URL parsing is the same one as the transport's.
#[pyfunction]
fn server_targets(
    repo: &Obj<'_>,
    local: &str,
    subscriptions: &Bound<'_, PyDict>,
    issuer: Option<String>,
) -> PyResult<Vec<(String, i64)>> {
    let py = repo.py();
    let mut urls = vec![local.to_owned()];
    for provider in repo.call_method0("providers")?.try_iter()? {
        urls.push(provider?.getattr("base_url")?.extract()?);
    }
    let mut active = HashSet::<String>::new();
    for key in repo.call_method0("api_keys")?.try_iter()? {
        let key = key?;
        if !key.getattr("disabled")?.is_truthy()?
            && let Some(name) = key.getattr("upstream")?.extract()?
        {
            active.insert(name);
        }
    }
    for (name, target) in subscriptions.iter() {
        if active.contains(name.extract::<&str>()?) {
            urls.push(target.get_item(1)?.extract()?);
        }
    }
    urls.extend(issuer.filter(|url| !url.is_empty()));
    let parse = py.import("urllib.parse")?.getattr("urlsplit")?;
    let endpoint = |url: String| -> PyResult<Option<(String, i64)>> {
        let parts = parse.call1((url,))?;
        let Some(host) = parts
            .getattr("hostname")?
            .extract::<Option<String>>()?
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let port = parts
            .getattr("port")?
            .extract::<Option<i64>>()?
            .filter(|&v| v != 0);
        let default = if parts.getattr("scheme")?.eq("https")? {
            443
        } else {
            80
        };
        Ok(Some((host, port.unwrap_or(default))))
    };
    let mut targets = vec![];
    for url in urls {
        match endpoint(url) {
            Err(e) if e.is_instance_of::<PyValueError>(py) => continue,
            other => targets.extend(other?),
        }
    }
    Ok(targets)
}

#[pyfunction]
fn user_command(repo: &Obj<'_>, args: &Obj<'_>, auth: &Obj<'_>, secret: &Obj<'_>) -> PyResult<()> {
    let py = repo.py();
    let action: String = args.getattr("action")?.extract()?;
    let login: String = args.getattr("login")?.extract()?;
    let role = args.getattr("role")?.extract::<Option<String>>()?;
    let fields = PyDict::new(py);
    fields.set_item("by", "cli")?;
    let password = |prompt: String| {
        let raw = secret.call1((args.getattr("password_file")?, prompt))?;
        auth.call_method1("hash_password", (raw,))
    };
    let missing = || PyValueError::new_err(format!("нет пользователя {login}"));
    let last = || {
        PyValueError::new_err(format!(
            "{login} — последний активный администратор: сначала назначьте другого"
        ))
    };
    let event = if action == "add" {
        let name = auth.call_method1("local_login", (&login,))?;
        let hash = password(format!("Пароль {name}: "))?;
        let role = role.as_deref().unwrap_or("user");
        let target = repo.call_method1("create_local_user", (name, hash, role))?;
        fields.set_item("target", target)?;
        fields.set_item("role", role)?;
        "user_created"
    } else {
        let user = repo.call_method1("user_by_login", (&login,))?;
        if user.is_none() {
            return Err(missing());
        }
        let id = user.getattr("id")?;
        fields.set_item("target", &id)?;
        match action.as_str() {
            "role" => {
                let role =
                    role.ok_or_else(|| PyValueError::new_err("укажите роль: --role admin|user"))?;
                if !repo.call_method1("set_role", (id, &role))?.is_truthy()? {
                    return Err(last());
                }
                fields.set_item("role", role)?;
                "user_role_changed"
            }
            "disable" => {
                if !repo.call_method1("set_disabled", (id, true))?.is_truthy()? {
                    return Err(last());
                }
                "user_disabled"
            }
            "passwd" => {
                if user.getattr("auth_source")?.eq("studio")? {
                    return Err(PyValueError::new_err(
                        "Пароль этой учётной записи меняется в Студии",
                    ));
                }
                let hash = password(format!("Новый пароль {login}: "))?;
                if !repo.call_method1("set_password", (id, hash))?.is_truthy()? {
                    return Err(missing());
                }
                "password_changed"
            }
            _ => return Err(PyValueError::new_err("unknown user action")),
        }
    };
    repo.call_method("audit", (event,), Some(&fields))?;
    Ok(())
}

#[pyfunction]
fn key_command(
    repo: &Obj<'_>,
    args: &Obj<'_>,
    auth: &Obj<'_>,
    access: &Obj<'_>,
) -> PyResult<Vec<String>> {
    let py = repo.py();
    let action = args.getattr("action")?.extract::<String>()?;
    let target = args.getattr("target")?.extract::<String>()?;
    let mut lines = vec![];
    let fields = PyDict::new(py);
    fields.set_item("by", "cli")?;
    match action.as_str() {
        "list" => {
            let mut logins = HashMap::<String, String>::new();
            for user in repo.call_method0("users")?.try_iter()? {
                let user = user?;
                logins.insert(
                    user.getattr("id")?.extract()?,
                    user.getattr("login")?.extract()?,
                );
            }
            for key in repo.call_method0("api_keys")?.try_iter()? {
                let key = key?;
                let state = if key.getattr("disabled")?.is_truthy()? {
                    "disabled"
                } else {
                    "active"
                };
                let owner = key.getattr("user_id")?;
                let login = logins
                    .get(owner.extract::<&str>()?)
                    .map_or("?", String::as_str);
                let upstream = key.getattr("upstream")?.extract::<Option<String>>()?;
                lines.push(format!(
                    "{}\t{login}\t{}\t…{}\t{state}\t{}",
                    key.getattr("id")?,
                    key.getattr("name")?,
                    key.getattr("tail")?,
                    upstream.as_deref().filter(|s| !s.is_empty()).unwrap_or("-")
                ));
            }
        }
        "add" => {
            let user = repo.call_method1("user_by_login", (&target,))?;
            if user.is_none() {
                return Err(PyValueError::new_err(format!("нет пользователя {target}")));
            }
            let owner = user.getattr("id")?;
            let name = auth.call_method1(
                "api_key_name",
                (args
                    .getattr("name")?
                    .extract::<Option<String>>()?
                    .unwrap_or_default(),),
            )?;
            let client = args.getattr("client")?.is_truthy()?;
            let provider = args.getattr("provider")?.extract::<String>()?;
            let subscription = args.getattr("subscription")?.extract::<Option<String>>()?;
            if [!provider.is_empty(), subscription.is_some(), client]
                .into_iter()
                .filter(|v| *v)
                .count()
                > 1
            {
                return Err(PyValueError::new_err(
                    "--provider, --subscription и --client вместе не задаются: у ключа один доступ к модели",
                ));
            }
            let route = if client {
                "client".to_owned()
            } else if let Some(sub) = subscription {
                format!("{sub}-subscription")
            } else {
                provider
            };
            let (upstream, models) = if route.is_empty() {
                (py.None().into_bound(py), PyTuple::empty(py).into_any())
            } else {
                let kwargs = PyDict::new(py);
                kwargs.set_item("admin", user.getattr("role")?.eq("admin")?)?;
                let models = PyTuple::new(py, args.getattr("model")?.extract::<Vec<String>>()?)?;
                let grant = access.call((repo, route, models), Some(&kwargs))?;
                (grant.get_item(0)?, grant.get_item(1)?)
            };
            let key = auth.call_method0("new_api_key")?;
            let hash = auth.call_method1("token_hash", (&key,))?;
            let tail = key.get_item(pyo3::types::PySlice::new(py, -4, key.len()? as isize, 1))?;
            let id =
                repo.call_method1("add_api_key", (&owner, name, hash, tail, upstream, models))?;
            fields.set_item("id", id)?;
            fields.set_item("owner", owner)?;
            repo.call_method("audit", ("key_created",), Some(&fields))?;
            lines.push(key.extract()?);
        }
        "disable" => {
            let key = repo.call_method1("api_key", (&target,))?;
            if key.is_none()
                || !repo
                    .call_method1("disable_api_key", (&target,))?
                    .is_truthy()?
            {
                return Err(PyValueError::new_err(format!("нет ключа {target}")));
            }
            fields.set_item("id", target)?;
            fields.set_item("owner", key.getattr("user_id")?)?;
            repo.call_method("audit", ("key_disabled",), Some(&fields))?;
        }
        _ => return Err(PyValueError::new_err("unknown key action")),
    }
    Ok(lines)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    cli::register(m)?;
    m.add_function(wrap_pyfunction!(files::write_private, m)?)?;
    m.add_function(wrap_pyfunction!(files::cli_secret, m)?)?;
    m.add_function(wrap_pyfunction!(server_targets, m)?)?;
    m.add_function(wrap_pyfunction!(user_command, m)?)?;
    m.add_function(wrap_pyfunction!(key_command, m)?)
}

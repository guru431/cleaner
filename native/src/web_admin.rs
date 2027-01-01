//! Administration actions. The router authenticates the administrator and
//! checks CSRF before passing its verified actor id to these functions.
use super::{Dict, Obj};
use crate::text::space;
use pyo3::{exceptions::PyValueError, prelude::*, types::PyDict};

pub(super) fn field(form: &Dict<'_>, name: &str) -> PyResult<String> {
    form.get_item(name)?
        .map(|v| v.extract())
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn http_error(py: Python<'_>, status: u16, message: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        py.import("fastapi")?
            .getattr("HTTPException")?
            .call1((status, message))?,
    ))
}

#[pyfunction]
fn admin_account(
    state: &Obj<'_>,
    actor: &str,
    target: &str,
    action: &str,
    form: &Dict<'_>,
) -> PyResult<()> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let user = repo.call_method1("user", (target,))?;
    if user.is_none() {
        return Err(http_error(py, 404, "Пользователь не найден")?);
    }
    let details = PyDict::new(py);
    details.set_item("target", target)?;
    let event = match action {
        "password" => {
            if user.getattr("auth_source")?.eq("studio")? {
                return Err(http_error(
                    py,
                    403,
                    "Пароль этой учётной записи меняется в Студии",
                )?);
            }
            // Argon2 runs in its bounded pool without the database lock.
            let hash = super::config::password(form)?;
            if !repo
                .call_method1("set_password", (target, hash))?
                .is_truthy()?
            {
                return Err(http_error(py, 404, "Учётная запись не найдена")?);
            }
            "password_changed"
        }
        "role" => {
            let role = field(form, "role")?;
            if !matches!(role.as_str(), "admin" | "user") {
                return Err(http_error(py, 400, "Неизвестная роль")?);
            }
            if role != "admin" && target == actor {
                return Err(http_error(
                    py,
                    400,
                    "Нельзя снять роль администратора с себя",
                )?);
            }
            if !repo
                .call_method1("set_role", (target, &role))?
                .is_truthy()?
            {
                return Err(http_error(
                    py,
                    400,
                    "Нельзя снять роль с последнего активного администратора",
                )?);
            }
            details.set_item("role", role)?;
            "user_role_changed"
        }
        "disable" => {
            let disabled = field(form, "disabled")? == "yes";
            if disabled && target == actor {
                return Err(http_error(
                    py,
                    400,
                    "Нельзя отключить собственную учётную запись",
                )?);
            }
            if !repo
                .call_method1("set_disabled", (target, disabled))?
                .is_truthy()?
            {
                return Err(http_error(
                    py,
                    400,
                    "Нельзя отключить последнего активного администратора",
                )?);
            }
            if disabled {
                "user_disabled"
            } else {
                "user_enabled"
            }
        }
        "delete" => {
            if !user.getattr("disabled")?.is_truthy()? {
                return Err(http_error(
                    py,
                    400,
                    "Удалить можно только отключённую учётную запись",
                )?);
            }
            if !user
                .getattr("login")?
                .eq(field(form, "confirm")?.trim_matches(space))?
            {
                return Err(http_error(
                    py,
                    400,
                    "Для подтверждения введите логин удаляемой учётной записи",
                )?);
            }
            // Use the service's deletion path to stop jobs and clear caches.
            let service = state.getattr("service")?;
            let ids = repo.call_method1("chat_ids", (target,))?;
            let params = PyDict::new(py);
            params.set_item("via", "user_deleted")?;
            for id in ids.try_iter()? {
                service.call_method("delete_chat", (id?, actor), Some(&params))?;
            }
            let busy = py
                .import("cleaner.storage.repo")?
                .getattr("CheckpointBusy")?;
            match repo.call_method1("delete_user", (target,)) {
                Err(error) if error.matches(py, &busy)? => {
                    let info = PyDict::new(py);
                    info.set_item("kind", error.get_type(py).name()?)?;
                    info.set_item("stage", "delete_user")?;
                    repo.call_method("audit", ("error", actor), Some(&info))?;
                }
                Err(error) => return Err(error),
                Ok(ok) if !ok.is_truthy()? => {
                    return Err(http_error(
                        py,
                        409,
                        "Пока удалялись чаты, у учётной записи появились новые — повторите удаление",
                    )?);
                }
                _ => {}
            }
            details.set_item("chats", ids.len()?)?;
            "user_deleted"
        }
        _ => return Err(PyValueError::new_err("unknown account action")),
    };
    repo.call_method("audit", (event, actor), Some(&details))?;
    Ok(())
}

#[pyfunction]
pub(super) fn policy_form<'py>(
    repo: &Obj<'py>,
    actor: &str,
    form: &Dict<'py>,
    defaults: &Dict<'py>,
    policy: &Obj<'py>,
) -> PyResult<Option<Dict<'py>>> {
    let py = repo.py();
    let wanted = PyDict::new(py);
    for kind in defaults.keys().iter() {
        let name = kind.getattr("value")?;
        if let Some(value) = form.get_item(format!("policy-{name}"))? {
            let rule = match policy.call1((value,)) {
                Err(e) if e.is_instance_of::<PyValueError>(py) => {
                    return Err(http_error(py, 400, "Неизвестная политика")?);
                }
                other => other?,
            };
            wanted.set_item(kind, rule)?;
        }
    }
    let reset = field(form, "reset")?;
    if !reset.is_empty() {
        let Some((kind, rule)) = defaults.iter().find(|(k, _)| {
            k.getattr("value")
                .and_then(|v| v.eq(&reset))
                .unwrap_or(false)
        }) else {
            return Err(http_error(py, 400, "Неизвестный тип")?);
        };
        wanted.set_item(kind, rule)?;
    }
    if !reset.is_empty() || field(form, "action")? == "impact" {
        let changes = PyDict::new(py);
        for (kind, rule) in wanted.iter() {
            changes.set_item(kind.getattr("value")?, rule.getattr("value")?)?;
        }
        return Ok(Some(changes));
    }
    let current = repo.call_method0("policies")?;
    for (kind, rule) in wanted.iter() {
        if !current.get_item(&kind)?.is(&rule) {
            repo.call_method1("set_policy", (&kind, &rule))?;
            let details = PyDict::new(py);
            details.set_item("type", kind.getattr("value")?)?;
            details.set_item("policy", rule.getattr("value")?)?;
            repo.call_method("audit", ("policy_changed", actor), Some(&details))?;
        }
    }
    Ok(None)
}

#[pyfunction]
pub(super) fn provider_moved(old: &Obj<'_>, new: &Obj<'_>) -> PyResult<bool> {
    let py = old.py();
    if !old.getattr("auth_style")?.eq(new.getattr("auth_style")?)? {
        return Ok(true);
    }
    let parse = py.import("urllib.parse")?.getattr("urlsplit")?;
    let compare = || -> PyResult<bool> {
        let before = parse.call1((old.getattr("base_url")?,))?;
        let after = parse.call1((new.getattr("base_url")?,))?;
        for key in ["scheme", "hostname", "port"] {
            if !before.getattr(key)?.eq(after.getattr(key)?)? {
                return Ok(true);
            }
        }
        Ok(false)
    };
    match compare() {
        Err(err) if err.is_instance_of::<PyValueError>(py) => Ok(true),
        other => other,
    }
}

#[pyfunction]
pub(super) fn local_fields<'py>(form: &Dict<'py>, settings: &Obj<'py>) -> PyResult<Obj<'py>> {
    let url = field(form, "url")?;
    let url = url.trim_matches(space);
    let model = field(form, "model")?;
    let model = model.trim_matches(space);
    if url.is_empty() || model.is_empty() {
        return Err(http_error(form.py(), 400, "Укажите адрес и модель")?);
    }
    let trusted = field(form, "trusted")?;
    let names = trusted
        .split([
            '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
        ])
        .map(|line| line.trim_matches(space))
        .filter(|line| !line.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    let trusted = pyo3::types::PyFrozenSet::new(form.py(), names)?;
    settings.call1((
        url,
        model,
        trusted,
        field(form, "schema")? != "prompt",
        field(form, "ocr_model")?.trim_matches(space),
    ))
}

#[pyfunction]
fn admin_delete(repo: &Obj<'_>, actor: &str, section: &str, id: &str) -> PyResult<()> {
    let py = repo.py();
    let details = PyDict::new(py);
    let (method, event, missing) = match section {
        "gold" => ("delete_gold", "gold_deleted", "Пример не найден"),
        "pattern" => {
            details.set_item("action", "delete")?;
            ("delete_pattern", "pattern_changed", "Шаблон не найден")
        }
        "provider" => {
            details.set_item("action", "delete")?;
            details.set_item("id", id)?;
            (
                "delete_provider",
                "provider_changed",
                "Подключение не найдено",
            )
        }
        _ => return Err(PyValueError::new_err("unknown administrator action")),
    };
    if !repo.call_method1(method, (id,))?.is_truthy()? {
        return Err(http_error(py, 404, missing)?);
    }
    repo.call_method("audit", (event, actor), Some(&details))?;
    Ok(())
}

#[pyfunction]
fn save_label_style(
    repo: &Obj<'_>,
    actor: &str,
    form: &Dict<'_>,
    styles: &Dict<'_>,
) -> PyResult<()> {
    let style = field(form, "style")?;
    if !styles.contains(&style)? {
        return Err(http_error(repo.py(), 400, "Неизвестный вид метки")?);
    }
    repo.call_method1("set_label_style", (&style,))?;
    let details = PyDict::new(repo.py());
    details.set_item("section", "label_style")?;
    details.set_item("style", style)?;
    repo.call_method("audit", ("settings_changed", actor), Some(&details))?;
    Ok(())
}

#[pyfunction]
fn users_page<'py>(state: &Obj<'py>) -> PyResult<Dict<'py>> {
    let repo = state.getattr("repo")?;
    let studio = state.getattr("studio_oidc")?;
    let users = repo.call_method0("users")?;
    let access = if studio.is_truthy()? {
        Some(repo.call_method1("studio_access", (studio.getattr("issuer")?,))?)
    } else {
        None
    };
    let result = PyDict::new(state.py());
    result.set_item("studio_logins", super::audit::logins(&users)?)?;
    result.set_item("studio_access", access)?;
    result.set_item("rows", users)?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(users_page, m)?)?;
    m.add_function(wrap_pyfunction!(admin_delete, m)?)?;
    m.add_function(wrap_pyfunction!(save_label_style, m)?)?;
    m.add_function(wrap_pyfunction!(admin_account, m)?)?;
    m.add_function(wrap_pyfunction!(policy_form, m)?)?;
    m.add_function(wrap_pyfunction!(provider_moved, m)?)?;
    m.add_function(wrap_pyfunction!(local_fields, m)?)
}

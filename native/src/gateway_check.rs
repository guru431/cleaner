//! Self-check uses the same key, provider and layer rules as dispatch. It never
//! receives provider credentials, response bodies, or request text.
use super::access::{provider, service_module};
use super::*;

fn add(rows: &Bound<'_, PyList>, name: &str, ok: Option<bool>, detail: &str) -> PyResult<()> {
    rows.append(record!(rows.py(), "name" => name, "ok" => ok, "detail" => detail))
}

#[pyfunction]
fn agent_check_plan<'py>(
    service: &Obj<'py>,
    key: &Obj<'py>,
    user: &Obj<'py>,
    family: &str,
    model: &str,
    login: bool,
) -> PyResult<(Bound<'py, PyList>, String)> {
    let py = key.py();
    let rows = PyList::empty(py);
    add(&rows, "key", Some(true), "ключ действует")?;
    let upstream = key.getattr("upstream")?;
    let subscriptions = service_module(py)?.getattr("SUBSCRIPTIONS")?;
    let mut unrestricted = false;
    let (protocol, url, allowed): (String, String, Vec<String>) = if upstream.eq("client")? {
        add(
            &rows,
            "access",
            Some(true),
            "ключ Studio: адрес и ключ провайдера — в запросе",
        )?;
        add(
            &rows,
            "protocol",
            Some(family == "openai"),
            "агенту — /agent/openai/v1/chat/completions",
        )?;
        return Ok((rows, String::new()));
    } else if !upstream.is_truthy()? || upstream.eq("isolated")? {
        add(
            &rows,
            "access",
            Some(false),
            "у ключа нет доступа к модели — он только для /api/v1",
        )?;
        return Ok((rows, String::new()));
    } else if subscriptions.contains(&upstream)? {
        let admin = user.getattr("role")?.eq("admin")?;
        add(
            &rows,
            "access",
            Some(admin),
            if admin {
                "подписка"
            } else {
                "доступ по подписке — только у администратора"
            },
        )?;
        add(
            &rows,
            "login",
            login.then_some(true),
            if login {
                "агент прислал вход подписки"
            } else {
                "вход подписки агента проверяется на первом запросе"
            },
        )?;
        let models = key.getattr("models")?;
        unrestricted = !models.is_truthy()?;
        (
            subscriptions.get_item(&upstream)?.get_item(0)?.extract()?,
            service
                .getattr("subscription_urls")?
                .get_item(&upstream)?
                .extract()?,
            models.extract()?,
        )
    } else {
        let provider = provider(&service.getattr("repo")?, upstream.extract()?)?;
        let p = match provider {
            Some(p) if p.getattr("enabled")?.is_truthy()? => p,
            _ => {
                add(
                    &rows,
                    "access",
                    Some(false),
                    "подключение ключа удалено или выключено",
                )?;
                return Ok((rows, String::new()));
            }
        };
        add(&rows, "access", Some(true), "подключение Cleaner")?;
        (
            p.getattr("protocol")?.extract()?,
            p.getattr("base_url")?.extract()?,
            p.call_method1("allowed_models", (key.getattr("models")?,))?
                .extract()?,
        )
    };
    let endpoint = match protocol.as_str() {
        "anthropic" => "/agent/anthropic",
        "openai" => "/agent/openai/v1/chat/completions",
        "responses" => "/agent/openai/v1/responses",
        _ => return Err(invalid("protocol")),
    };
    let matches = (family == "anthropic") == (protocol == "anthropic");
    add(
        &rows,
        "protocol",
        Some(matches),
        &format!("агенту — {endpoint}"),
    )?;
    if !model.is_empty() {
        let permitted = unrestricted || allowed.iter().any(|name| name == model);
        add(
            &rows,
            "model",
            Some(permitted),
            if permitted {
                "модель разрешена ключу"
            } else {
                "модель не разрешена ключу"
            },
        )?;
    } else if unrestricted {
        add(&rows, "model", Some(true), "разрешены все модели")?;
    } else if allowed.is_empty() {
        add(&rows, "model", Some(false), "нет разрешённых моделей")?;
    } else {
        add(
            &rows,
            "model",
            Some(true),
            &format!("разрешены: {}", allowed.join(", ")),
        )?;
    }
    Ok((rows, url))
}

pub(super) fn checks(key: &Obj<'_>) -> PyResult<Vec<&'static str>> {
    let mut enabled = vec![];
    let layers = key.getattr("layers")?;
    for name in ["ner", "llm"] {
        if layers.call_method1("get", (name,))?.is_truthy()? {
            enabled.push(name);
        }
    }
    Ok(enabled)
}

#[pyfunction]
fn agent_layers<'py>(engines: &Obj<'py>, key: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
    let enabled = checks(key)?;
    if enabled.is_empty() {
        return Ok(None);
    }
    let py = engines.py();
    let module = service_module(py)?;
    if engines.is_none() {
        return Err(PyErr::from_value(
            module
                .getattr("DetectorError")?
                .call1(("слоёв 4–5 в службе нет",))?,
        ));
    }
    let options = PyDict::new(py);
    for name in enabled {
        let mut layer = engines.call_method0(name)?;
        if name == "llm" {
            layer = module.getattr("_Checked")?.call1((layer,))?;
        }
        options.set_item(name, layer)?;
    }
    Ok(Some(module.getattr("pipeline")?.call_method(
        "Layers",
        (),
        Some(&options),
    )?))
}

#[pyfunction]
fn agent_check_result<'py>(
    rows: &Bound<'py, PyList>,
    layers: Option<bool>,
    tls: bool,
    client: bool,
    authorized: bool,
    outcome: &Obj<'py>,
    limit: usize,
) -> PyResult<Obj<'py>> {
    if let Some(ok) = layers {
        add(
            rows,
            "layers",
            Some(ok),
            if ok {
                "слои 4–5 ключа доступны"
            } else {
                "включённый для ключа слой очистки недоступен — запросы получат 503"
            },
        )?;
    }
    add(
        rows,
        "tls",
        tls.then_some(true),
        if tls {
            "соединение по TLS: сертификат службы принят"
        } else {
            "служба работает без TLS"
        },
    )?;
    if !outcome.is_none() {
        let refused = outcome.eq("refused")?;
        if client {
            add(
                rows,
                "upstream",
                Some(!refused),
                if refused {
                    "адрес провайдера должен быть публичным https-адресом"
                } else {
                    "адрес провайдера публичный"
                },
            )?;
        }
        if !refused {
            let (ok, message) = match label(outcome)? {
                "timeout" => (false, "провайдер не ответил вовремя".to_owned()),
                "limit" => (
                    false,
                    format!("список моделей больше {} МиБ", limit / (1024 * 1024)),
                ),
                "unavailable" => (false, "провайдер недоступен".to_owned()),
                _ => match outcome.extract::<u16>()? {
                    404 if client => (
                        false,
                        "маршрута /models у провайдера нет — проверьте базовый адрес".to_owned(),
                    ),
                    401 | 403 if client && authorized => {
                        (false, "провайдер не принял ключ".to_owned())
                    }
                    status => (status < 500, format!("провайдер ответил HTTP {status}")),
                },
            };
            add(rows, "provider", Some(ok), &message)?;
        }
    }
    let mut ok = true;
    for row in rows.iter() {
        let value = row.get_item("ok")?;
        ok &= value.is_none() || value.is_truthy()?;
    }
    Ok(record!(rows.py(), "ok" => ok, "checks" => rows))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(m, agent_check_plan, agent_check_result, agent_layers);
    Ok(())
}

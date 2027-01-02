//! Access checks run at both key issuance and use. In particular a subscription
//! must still belong to an administrator when a request arrives. The client
//! branch only prepares the connection; DNS and pinning are done by egress.
use super::*;
use crate::text::space;
use indexmap::IndexSet;
use pyo3::types::PyFrozenSet;

// Neither a request nor a provider setting may redirect subscription
// credentials. Test services can still inject their own loopback transports.
const SUBSCRIPTIONS: [(&str, &str, &str); 2] = [
    (
        "claude-subscription",
        "anthropic",
        "https://api.anthropic.com",
    ),
    (
        "chatgpt-subscription",
        "responses",
        "https://chatgpt.com/backend-api/codex",
    ),
];

pub(super) fn subscription(key: &str) -> Option<&'static str> {
    SUBSCRIPTIONS
        .into_iter()
        .find(|(name, _, _)| *name == key)
        .map(|(_, protocol, _)| protocol)
}

#[pyfunction]
fn subscription_urls<'py>(overrides: &Obj<'py>) -> PyResult<Dict<'py>> {
    let urls = PyDict::new(overrides.py());
    for (name, _, url) in SUBSCRIPTIONS {
        urls.set_item(name, url)?;
    }
    if overrides.is_truthy()? {
        urls.call_method1("update", (overrides,))?;
    }
    Ok(urls)
}

// Only the checked address may change between authentication and dispatch.
// The original grant remains immutable outside the request's DNS scope.
#[pyclass(frozen, get_all, module = "_cleaner_core")]
struct AgentAccess {
    id: String,
    connection: Py<PyAny>,
    headers: Py<PyAny>,
    target: Option<Py<PyAny>>,
    hold: Py<PyFrozenSet>,
}

#[pymethods]
impl AgentAccess {
    #[new]
    #[pyo3(signature=(id, connection, headers, target=None, hold=None))]
    fn new(
        py: Python<'_>,
        id: String,
        connection: Py<PyAny>,
        headers: Py<PyAny>,
        target: Option<Py<PyAny>>,
        hold: Option<Py<PyFrozenSet>>,
    ) -> PyResult<Self> {
        let hold = match hold {
            Some(names) => names,
            None => PyFrozenSet::empty(py)?.unbind(),
        };
        Ok(Self {
            id,
            connection,
            headers,
            target,
            hold,
        })
    }
}

pub(super) fn pinned<'py>(access: &Obj<'py>, target: Obj<'py>) -> PyResult<Obj<'py>> {
    let py = access.py();
    let grant = access.cast::<AgentAccess>()?.get();
    Ok(Bound::new(
        py,
        AgentAccess {
            id: grant.id.clone(),
            connection: grant.connection.clone_ref(py),
            headers: grant.headers.clone_ref(py),
            target: Some(target.unbind()),
            hold: grant.hold.clone_ref(py),
        },
    )?
    .into_any())
}

pub(super) fn service_module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.agent_service")
}

pub(super) fn reject<T>(
    service: &Obj<'_>,
    call: &Obj<'_>,
    chat: Option<&str>,
    status: u16,
    reason: &str,
    message: &str,
) -> PyResult<T> {
    let py = call.py();
    let kind = match status {
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        503 => "overloaded_error",
        500.. => "api_error",
        _ => "invalid_request_error",
    };
    let kw = PyDict::new(py);
    kw.set_item("key", call.getattr("key")?.getattr("id")?)?;
    kw.set_item("reason", reason)?;
    service.getattr("repo")?.call_method(
        "audit",
        ("agent_refused", call.getattr("user")?.getattr("id")?, chat),
        Some(&kw),
    )?;
    kw.del_item("key")?;
    if status == 503 {
        kw.set_item("headers", service_module(py)?.getattr("_RETRY")?)?;
    }
    Err(PyErr::from_value(
        service_module(py)?
            .getattr("AgentRefused")?
            .call((status, kind, format!("Cleaner: {message}")), Some(&kw))?,
    ))
}

pub(super) fn error<T>(
    py: Python<'_>,
    status: u16,
    kind: &str,
    reason: &str,
    message: &str,
) -> PyResult<T> {
    let kw = PyDict::new(py);
    kw.set_item("reason", reason)?;
    Err(PyErr::from_value(
        service_module(py)?
            .getattr("AgentRefused")?
            .call((status, kind, format!("Cleaner: {message}")), Some(&kw))?,
    ))
}

pub(super) fn provider<'py>(repo: &Obj<'py>, upstream: &str) -> PyResult<Option<Obj<'py>>> {
    let Some(id) = upstream.strip_prefix("provider:") else {
        return Ok(None);
    };
    let found = repo.call_method1("provider", (id,))?;
    Ok((!found.is_none()).then_some(found))
}

#[pyfunction]
#[pyo3(signature=(repo, access, models, *, admin))]
fn agent_key_access<'py>(
    repo: &Obj<'py>,
    access: &str,
    models: Vec<String>,
    admin: bool,
) -> PyResult<(String, Bound<'py, PyTuple>)> {
    let py = repo.py();
    let module = service_module(py)?;
    let names: IndexSet<_> = models.into_iter().collect();
    if access == "client" {
        if !admin {
            return Err(invalid("доступ Studio (client) — только у администратора"));
        }
        if names.iter().any(|name| !name.is_empty()) {
            return Err(invalid("у доступа Studio (client) модели не задаются"));
        }
        return Ok((access.to_owned(), PyTuple::empty(py)));
    }
    if subscription(access).is_some() {
        if !admin {
            return Err(invalid("доступ по подписке — только у администратора"));
        }
        let mut names = names;
        names.shift_remove("");
        return Ok((access.to_owned(), PyTuple::new(py, names)?));
    }
    let provider = repo.call_method1("provider", (access,))?;
    if provider.is_none() || !provider.getattr("enabled")?.is_truthy()? {
        return Err(invalid("подключение не найдено или выключено"));
    }
    if !module
        .getattr("GATEWAY_PROTOCOLS")?
        .contains(provider.getattr("protocol")?)?
    {
        return Err(invalid(
            "шлюз для агентов не работает с протоколом этого подключения",
        ));
    }
    let listed = provider.getattr("models")?;
    for name in &names {
        if !listed.contains(name)? {
            return Err(invalid("таких моделей нет в подключении"));
        }
    }
    Ok((
        format!("provider:{}", provider.getattr("id")?),
        PyTuple::new(py, names)?,
    ))
}

#[pyfunction]
pub(crate) fn agent_model_names<'py>(repo: &Obj<'py>, key: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let upstream = key.getattr("upstream")?;
    if subscription(label(&upstream)?).is_some() {
        return error(
            py,
            404,
            "not_found_error",
            "",
            "у ключа с подпиской списка моделей нет",
        );
    }
    if upstream.eq("client")? {
        return error(
            py,
            404,
            "not_found_error",
            "",
            "ключу Studio список моделей — /agent/openai/v1/models",
        );
    }
    let Some(provider) = provider(repo, label(&upstream)?)? else {
        return error(
            py,
            403,
            "permission_error",
            "",
            "у ключа нет доступа к модели — он только для /api/v1",
        );
    };
    provider.call_method1("allowed_models", (key.getattr("models")?,))
}

// A Cleaner credential must never be treated as an upstream login.
#[pyfunction]
pub(super) fn agent_has_login(authorization: &str, prefix: &str) -> bool {
    authorization.split_once(' ').is_some_and(|(_, token)| {
        let token = token.trim_matches(space);
        !token.is_empty() && !token.starts_with(prefix)
    })
}

#[pyfunction]
pub(super) fn agent_access<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    proto: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let module = service_module(py)?;
    let grant =
        |id: String, connection: Obj<'py>, headers: Obj<'py>, hold: Option<Py<PyFrozenSet>>| {
            Ok(Bound::new(
                py,
                AgentAccess::new(py, id, connection.unbind(), headers.unbind(), None, hold)?,
            )?
            .into_any())
        };
    let connect = py.get_type::<egress::Connection>();
    let key = call.getattr("key")?;
    let upstream = key.getattr("upstream")?;
    let name = proto.getattr("name")?;
    let protocol = proto.getattr("provider_protocol")?;
    let allowed = proto.getattr("headers")?;
    let headers = call.getattr("headers")?;
    let get = |field: &str| {
        headers
            .call_method1("get", (field, ""))?
            .str()?
            .extract::<String>()
    };
    let prefix = module.getattr("API_KEY_PREFIX")?;
    let has_login =
        || -> PyResult<bool> { Ok(agent_has_login(&get("authorization")?, prefix.extract()?)) };
    let refuse =
        |status, reason, message: &str| reject(service, call, None, status, reason, message);
    let no_model = || refuse(400, "model", "эта модель ключу не разрешена");
    if upstream.eq("client")? {
        if !name.eq("chat")? {
            return refuse(
                400,
                "protocol",
                "ключ Studio работает только с /chat/completions",
            );
        }
        let cleaner = get("x-cleaner-key")?;
        let cleaner = cleaner.trim_matches(space);
        if !cleaner.starts_with(prefix.extract::<&str>()?) || !has_login()? {
            return refuse(
                401,
                "client_login",
                "ключ Cleaner — в X-Cleaner-Key, ключ провайдера — в Authorization: Bearer",
            );
        }
        let limit = module.getattr("HOLD_TOOLS")?.extract::<usize>()?;
        let raw = get("x-cleaner-hold-tools")?;
        let Some(names) = wire::agent_hold_names(raw.trim_matches(space), limit) else {
            return refuse(
                400,
                "hold_tools",
                &format!("X-Cleaner-Hold-Tools — до {limit} имён инструментов через запятую"),
            );
        };
        let url = get("x-cleaner-upstream")?;
        // Never forward the Cleaner key: the passthrough adapter uses it only
        // to redact accidental echoes in response bodies and headers.
        let connection =
            connect.call1((protocol, url.trim_matches(space), "passthrough", cleaner, 0))?;
        let passed = allowed.call_method1("union", (("authorization",),))?;
        return grant(
            "client".to_owned(),
            connection,
            passed,
            Some(PyFrozenSet::new(py, names)?.unbind()),
        );
    }
    if !upstream.is_truthy()? || upstream.eq("isolated")? {
        return refuse(
            403,
            "no_upstream",
            "у ключа нет доступа к модели — он только для /api/v1",
        );
    }
    let model = field(&call.getattr("body")?, "model")?;
    let models = key.getattr("models")?;
    if let Some(expected) = subscription(label(&upstream)?) {
        if !call.getattr("user")?.getattr("role")?.eq("admin")? {
            return refuse(
                403,
                "subscription_role",
                "доступ по подписке — только у администратора",
            );
        }
        if !name.eq(expected)? {
            return refuse(400, "protocol", "протокол агента и подписки не совпадает");
        }
        if !has_login()? {
            return refuse(401, "subscription_login", "агент не прислал вход подписки");
        }
        if models.is_truthy()? && !models.contains(model)? {
            return no_model();
        }
        let url = service.getattr("subscription_urls")?.get_item(&upstream)?;
        let connection = connect.call1((protocol, url, "passthrough", "", 0))?;
        let passed = allowed.call_method1("union", (proto.getattr("subscription_headers")?,))?;
        return grant(upstream.extract()?, connection, passed, None);
    }
    let provider = provider(&service.getattr("repo")?, upstream.extract()?)?;
    let gone = || {
        refuse(
            400,
            "connection_gone",
            "подключение ключа удалено или выключено",
        )
    };
    let Some(provider) = provider else {
        return gone();
    };
    if !provider.getattr("enabled")?.is_truthy()? {
        return gone();
    }
    if !provider
        .call_method1("allowed_models", (models,))?
        .contains(model)?
    {
        return no_model();
    }
    if !provider.getattr("protocol")?.eq(&protocol)? {
        return refuse(
            400,
            "protocol",
            "протокол агента и подключения не совпадает",
        );
    }
    let connection = crate::service::provider_connection(&provider)?;
    grant(
        provider.getattr("id")?.extract()?,
        connection,
        allowed,
        None,
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentAccess>()?;
    let subscriptions = PyDict::new(m.py());
    for (name, protocol, url) in SUBSCRIPTIONS {
        subscriptions.set_item(name, (protocol, url))?;
    }
    m.add("SUBSCRIPTIONS", subscriptions)?;
    m.add_function(wrap_pyfunction!(subscription_urls, m)?)?;
    export!(
        m,
        agent_key_access,
        agent_model_names,
        agent_has_login,
        agent_access
    );
    Ok(())
}

//! Key issuance, access checks and the keys page.
use super::{Dict, IndexMap, Obj, PyDict, PyList, PyTuple, key_options};
use crate::{
    storage,
    web::{
        access::{api_key_name, new_api_key, token_hash},
        admin::http_error,
        message,
        response::{redirect, web_page},
    },
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet};

#[path = "web_key_settings.rs"]
mod settings;

type Options<'py> = (Option<String>, Bound<'py, PyTuple>, Option<Dict<'py>>, bool);

#[pyfunction]
fn web_key_form<'py>(
    repo: &Obj<'py>,
    form: IndexMap<String, String>,
    admin: bool,
    subscriptions: HashSet<String>,
    client: &str,
    access: &Obj<'py>,
) -> PyResult<Option<Options<'py>>> {
    let py = repo.py();
    let Some(names) = key_options(form.clone(), subscriptions, client) else {
        return Ok(None);
    };
    let get = |key: &str| form.get(key).map(String::as_str).unwrap_or_default();
    let provider = get("provider");
    let hold = get("restore_foreign") != "1";
    if provider.is_empty() {
        let mode = (get("key_mode") == "isolated").then(|| "isolated".to_owned());
        return Ok(Some((mode, PyTuple::empty(py), None, hold)));
    }
    let options = PyDict::new(py);
    options.set_item("admin", admin)?;
    let (upstream, models): (String, Bound<'py, PyTuple>) = access
        .call((repo, provider, PyTuple::new(py, names)?), Some(&options))?
        .extract()?;
    let layers = PyDict::new(py);
    for name in ["ner", "llm"] {
        layers.set_item(name, get(name) == "1")?;
    }
    // A client response is displayed in a browser. This guard is mandatory.
    let hold = hold || upstream == client;
    Ok(Some((Some(upstream), models, Some(layers), hold)))
}

fn audit(repo: &Obj<'_>, event: &str, user: &Obj<'_>, name: &str, value: &Obj<'_>) -> PyResult<()> {
    let fields = PyDict::new(repo.py());
    fields.set_item(name, value)?;
    repo.call_method("audit", (event, user), Some(&fields))?;
    Ok(())
}

// The caller wraps creation, audit and ticket reservation in one transaction.
// The only value returned to the redirect is the opaque receipt identifier.
fn web_key_issue<'py>(
    repo: &Obj<'py>,
    viewer: &Obj<'py>,
    name: &str,
    options: Options<'py>,
    issued: &Obj<'py>,
    prefix: &str,
) -> PyResult<Obj<'py>> {
    let user = viewer.getattr("user")?.getattr("id")?;
    let session = viewer.getattr("session")?.getattr("token_hash")?;
    let (upstream, models, layers, hold) = options;
    let key = new_api_key(prefix)?;
    let hash = token_hash(&key, false);
    let tail = &key[key.len() - 4..]; // fixed-length URL-safe base64 token
    let id = repo.call_method1(
        "add_api_key",
        (&user, name, hash, tail, upstream, models, layers, hold),
    )?;
    audit(repo, "key_created", &user, "id", &id)?;
    let owner = PyDict::new(repo.py());
    owner.set_item("user_id", user)?;
    issued.call_method("put", (session, id, key), Some(&owner))
}

#[pyfunction]
fn web_key_revoke_all(repo: &Obj<'_>, user: &Obj<'_>, shown: Option<&str>) -> PyResult<bool> {
    if let Some(shown) = shown {
        let mut active = HashSet::new();
        for key in repo.call_method1("api_keys", (user,))?.try_iter()? {
            let key = key?;
            if !key.getattr("disabled")?.is_truthy()? {
                active.insert(key.getattr("id")?.extract::<String>()?);
            }
        }
        let mut expected = HashSet::new();
        if !shown.is_empty() {
            expected.extend(shown.split(',').map(str::to_owned));
        }
        if expected != active {
            return Ok(false);
        }
    }
    let total = repo.call_method1("disable_api_keys", (user,))?;
    audit(repo, "api_keys_revoked_all", user, "keys", &total)?;
    Ok(true)
}

#[pyfunction]
fn web_key_action(repo: &Obj<'_>, viewer: &Obj<'_>, id: &str, restart: bool) -> PyResult<()> {
    let user = viewer.getattr("user")?.getattr("id")?;
    let key = repo.call_method1("api_key", (id,))?;
    if key.is_none()
        || (!key.getattr("user_id")?.eq(&user)? && !viewer.getattr("is_admin")?.is_truthy()?)
    {
        return Err(http_error(repo.py(), 404, "Ключ не найден")?);
    }
    let (action, event) = if restart {
        ("restart_key_chat", "key_restarted")
    } else {
        ("disable_api_key", "key_disabled")
    };
    let id = key.getattr("id")?;
    repo.call_method1(action, (&id,))?;
    audit(repo, event, &user, "id", &id)
}

fn translated<'py>(catalog: &Dict<'py>, translate: &Obj<'py>) -> PyResult<Dict<'py>> {
    let result = PyDict::new(catalog.py());
    for (name, label) in catalog.iter() {
        result.set_item(name, translate.call1((label,))?)?;
    }
    Ok(result)
}

fn details<'py>(
    key: &Obj<'py>,
    channel: &str,
    protocol: &str,
    translate: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    if matches!(channel, "api" | "isolated") {
        return translate.call1(("Слои по настройкам чата",));
    }
    let enabled = key.getattr("layers")?;
    let mut layers = "1–3".to_owned();
    for (name, suffix) in [("ner", ", 4"), ("llm", ", 5")] {
        if enabled.is_truthy()? && enabled.call_method1("get", (name,))?.is_truthy()? {
            layers.push_str(suffix);
        }
    }
    let options = PyDict::new(key.py());
    options.set_item("protocol", protocol)?;
    options.set_item("layers", layers)?;
    if key.getattr("hold_secrets")?.is_truthy()? {
        options.set_item("guard", "")?;
    } else {
        options.set_item(
            "guard",
            translate.call1((" · секреты в адресах чужих узлов восстанавливаются",))?,
        )?;
    }
    let template = if protocol.is_empty() {
        "Слои {layers}{guard} · автоматическая отправка"
    } else {
        "{protocol} · слои {layers}{guard} · автоматическая отправка"
    };
    translate.call((template,), Some(&options))
}

#[pyfunction]
fn web_keys_page<'py>(
    request: &Obj<'py>,
    viewer: &Obj<'py>,
    translate: &Obj<'py>,
    allowed: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let state = request.getattr("app")?.getattr("state")?;
    let repo = state.getattr("repo")?;
    let query = request.getattr("query_params")?;
    let session = viewer.getattr("session")?.getattr("token_hash")?;
    let ticket = query.call_method1("get", ("issued", ""))?;
    let grant = state
        .getattr("issued_keys")?
        .call_method1("take", (session, ticket))?;
    let (issued, stored) = if grant.is_none() {
        (
            pyo3::types::PyString::new(py, "").into_any(),
            py.None().into_bound(py),
        )
    } else {
        (
            grant.get_item(1)?,
            repo.call_method1("api_key", (grant.get_item(0)?,))?,
        )
    };
    let issued = issued.extract::<&str>()?;
    let base = request.getattr("base_url")?.str()?;
    let base = base.extract::<&str>()?;
    let tls = state.getattr("cert_file")?.is_truthy()?;
    let strings = py.import("cleaner.web.routes_keys")?;
    let protocols = strings.getattr("PROTOCOL_LABELS")?;
    let permissions = strings.getattr("RIGHTS")?;
    let subscriptions = strings
        .getattr("SUBSCRIPTION_NAMES")?
        .cast_into::<PyDict>()?;
    let client = translate.call1((strings.getattr("CLIENT_NAME")?,))?;
    let admin = viewer.getattr("is_admin")?.is_truthy()?;
    let mine = !admin || !issued.is_empty() || query.call_method1("get", ("scope",))?.eq("mine")?;
    let owner = if mine {
        Some(viewer.getattr("user")?.getattr("id")?)
    } else {
        None
    };
    let keys = repo.call_method1("api_keys", (owner,))?;
    let logins = if admin {
        crate::web::audit::logins(&repo.call_method0("users")?)?
    } else {
        PyDict::new(py)
    };
    let gateway = PyList::empty(py);
    let names = PyDict::new(py);
    let mut providers = HashMap::new();
    for provider in repo.call_method0("providers")?.try_iter()? {
        let provider = provider?;
        let id = format!("provider:{}", provider.getattr("id")?);
        if provider.getattr("enabled")?.is_truthy()?
            && allowed.contains(provider.getattr("protocol")?)?
        {
            gateway.append(&provider)?;
        }
        names.set_item(&id, provider.getattr("name")?)?;
        providers.insert(id, provider);
    }
    names.update(translated(&subscriptions, translate)?.as_mapping())?;
    names.set_item("api", translate.call1(("Личный API",))?)?;
    names.set_item("isolated", translate.call1(("Изолированная очистка",))?)?;
    names.set_item("client", &client)?;
    let state = query
        .call_method1("get", ("state", ""))?
        .extract::<String>()?;
    let channel = query
        .call_method1("get", ("channel", ""))?
        .extract::<String>()?;
    let access = PyDict::new(py);
    let rights = PyDict::new(py);
    let availability = PyDict::new(py);
    let summary = PyDict::new(py);
    let visible = PyList::empty(py);
    let mut channels = BTreeSet::new();
    let deleted = translate.call1(("подключение удалено",))?;
    let all = translate.call1(("все модели",))?;
    for key in keys.try_iter()? {
        let key = key?;
        let upstream = key
            .getattr("upstream")?
            .extract::<Option<String>>()?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "api".to_owned());
        channels.insert(upstream.clone());
        if (!channel.is_empty() && channel != upstream)
            || (matches!(state.as_str(), "active" | "disabled")
                && key.getattr("disabled")?.is_truthy()? != (state == "disabled"))
        {
            continue;
        }
        visible.append(&key)?;
        let id = key.getattr("id")?;
        let models = key.getattr("models")?;
        let name = names
            .get_item(&upstream)?
            .unwrap_or_else(|| deleted.clone());
        if matches!(upstream.as_str(), "api" | "isolated" | "client") {
            access.set_item(&id, name)?;
        } else {
            let list = models.extract::<Vec<String>>()?.join(", ");
            let label = if list.is_empty() {
                all.extract::<&str>()?
            } else {
                &list
            };
            access.set_item(&id, format!("{name}: {label}"))?;
        }
        let provider = providers.get(&upstream);
        let protocol = match upstream.as_str() {
            "claude-subscription" => "anthropic".to_owned(),
            "chatgpt-subscription" => "responses".to_owned(),
            "client" => "openai".to_owned(),
            _ => match provider {
                Some(p) => p.getattr("protocol")?.extract()?,
                None => String::new(),
            },
        };
        let label = protocols.call_method1("get", (protocol, ""))?;
        summary.set_item(&id, details(&key, &upstream, label.extract()?, translate)?)?;
        let mode = if upstream.starts_with("provider:") {
            let models = match provider {
                Some(p) if p.getattr("enabled")?.is_truthy()? => p
                    .call_method1("allowed_models", (models,))?
                    .extract::<Vec<String>>()?
                    .join(", "),
                _ => String::new(),
            };
            availability.set_item(&id, models)?;
            "connection"
        } else if subscriptions.contains(&upstream)? {
            "subscription"
        } else {
            &upstream
        };
        rights.set_item(
            id,
            permissions.call_method1("get", (mode, "подключение удалено"))?,
        )?;
    }
    let cert = translate.call1((strings.getattr("CERT")?,))?;
    let (snippets, check) = settings::snippets(
        &stored,
        issued,
        base,
        tls,
        &providers,
        translate,
        cert.extract()?,
    )?;
    let data = PyDict::new(py);
    data.set_item("keys", visible)?;
    data.set_item("logins", logins)?;
    data.set_item("issued", issued)?;
    data.set_item("endpoint", format!("{base}api/v1/chats"))?;
    data.set_item("rights", rights)?;
    data.set_item("permissions", permissions)?;
    data.set_item("mine", mine)?;
    data.set_item("channels", PyList::new(py, channels)?)?;
    data.set_item("names", names)?;
    data.set_item("availability", availability)?;
    data.set_item("access", access)?;
    data.set_item("gateway", gateway)?;
    data.set_item("protocols", protocols)?;
    data.set_item("agent_settings", snippets)?;
    data.set_item("cert", tls)?;
    data.set_item("key_details", summary)?;
    data.set_item("check_command", check)?;
    data.set_item(
        "issued_client",
        !stored.is_none() && stored.getattr("upstream")?.eq("client")?,
    )?;
    if admin {
        data.set_item("client_name", client)?;
        data.set_item(
            "subscriptions",
            translated(strings.getattr("SUBSCRIPTION_OPTIONS")?.cast()?, translate)?,
        )?;
    } else {
        data.set_item("client_name", "")?;
        data.set_item("subscriptions", PyDict::new(py))?;
    }
    let response = web_page(request, "keys.html", viewer, 200, Some(&data))?;
    let headers = response.getattr("headers")?;
    headers.set_item("cache-control", "no-store")?;
    headers.set_item("referrer-policy", "no-referrer")?;
    Ok(response)
}

#[pyfunction]
fn issue_key<'py>(
    state: &Obj<'py>,
    viewer: &Obj<'py>,
    form: IndexMap<String, String>,
    subscriptions: HashSet<String>,
    client: &str,
    access: &Obj<'py>,
    tr: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = state.py();
    let repo = state.getattr("repo")?;
    let auth = py.import("cleaner.web.auth")?;
    let name = match api_key_name(
        form.get("name").map(String::as_str).unwrap_or_default(),
        auth.getattr("API_KEY_NAME")?.extract()?,
    ) {
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            return Err(http_error(py, 400, &err.value(py).to_string())?);
        }
        result => result?.to_owned(),
    };
    let admin = viewer.getattr("is_admin")?.is_truthy()?;
    let options = match web_key_form(&repo, form, admin, subscriptions, client, access) {
        Ok(Some(options)) => options,
        Ok(None) => {
            return Err(http_error(
                py,
                400,
                "Режим ключа не соответствует выбранному доступу к модели",
            )?);
        }
        Err(err) if err.is_instance_of::<PyValueError>(py) => {
            let reason = tr.call1((err.value(py).to_string(),))?;
            let text = message(tr, "Доступ к модели: {reason}", [("reason", reason)])?;
            return Err(http_error(py, 400, &text)?);
        }
        Err(err) => return Err(err),
    };
    let ticket = storage::write(&repo, || {
        web_key_issue(
            &repo,
            viewer,
            &name,
            options,
            &state.getattr("issued_keys")?,
            auth.getattr("API_KEY_PREFIX")?.extract()?,
        )
    })?;
    // The secret never enters the redirect. Its one-use ticket is bound
    // to the current session when the transaction creates the key.
    let response = redirect(py, &format!("/keys?issued={ticket}"))?;
    response
        .getattr("headers")?
        .set_item("cache-control", "no-store")?;
    Ok(response)
}

#[pyfunction]
fn revoke_keys(repo: &Obj<'_>, user: &Obj<'_>, shown: Option<&str>) -> PyResult<()> {
    storage::write(repo, || {
        if !web_key_revoke_all(repo, user, shown)? {
            return Err(http_error(
                repo.py(),
                409,
                "Список ключей изменился: откройте подтверждение заново",
            )?);
        }
        Ok(())
    })
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(issue_key, m)?)?;
    m.add_function(wrap_pyfunction!(revoke_keys, m)?)?;
    m.add_function(wrap_pyfunction!(web_keys_page, m)?)?;
    m.add_function(wrap_pyfunction!(web_key_form, m)?)?;
    m.add_function(wrap_pyfunction!(web_key_revoke_all, m)?)?;
    m.add_function(wrap_pyfunction!(web_key_action, m)?)?;
    Ok(())
}

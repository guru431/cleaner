//! Protocol envelopes and reply metadata. The Python adapter uses the HTTP
//! client's URL parser and sends only the resulting request.
use super::*;
use crate::text::space;
use pyo3::exceptions::PyTypeError;

fn valid_list(node: &Obj<'_>, name: &str) -> PyResult<bool> {
    let value = field(node, name)?;
    Ok(value.is_none() || value.is_instance_of::<PyList>())
}

#[pyfunction]
pub(super) fn agent_valid_lists(body: &Dict<'_>) -> PyResult<bool> {
    if !valid_list(body, "tools")? || !valid_list(body, "messages")? {
        return Ok(false);
    }
    for (name, nested) in [("messages", "tool_calls"), ("input", "tools")] {
        for item in rows(&field(body, name)?) {
            if !valid_list(&item, nested)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[pyfunction]
pub(super) fn agent_hold_names(raw: &str, limit: usize) -> Option<Vec<&str>> {
    let mut names = vec![];
    if !raw.is_empty() {
        for name in raw.split(',').map(|s| s.trim_matches(space)) {
            if names.len() == limit
                || name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            {
                return None;
            }
            names.push(name);
        }
    }
    Some(names)
}

#[pyfunction]
pub(super) fn agent_session(
    protocol: &str,
    headers: &Obj<'_>,
    session_name: &str,
) -> PyResult<Option<(String, bool)>> {
    let get = |key: &str| headers.call_method1("get", (key, ""));
    let explicit = get("x-cleaner-conversation-id")?;
    let mut id = explicit.clone();
    if !id.is_truthy()? && protocol == "responses" {
        id = get("thread-id")?
    }
    if !id.is_truthy()? {
        id = get(session_name)?
    }
    if !id.is_instance_of::<PyString>() || id.len()? > 1024 {
        return Ok(None);
    }
    let mut legacy = !explicit.is_truthy()?;
    let identity = if id.is_truthy()? && protocol == "anthropic" {
        let agent = get("x-claude-code-agent-id")?;
        legacy &= !agent.is_truthy()?;
        let parts =
            (id, agent, get("x-claude-code-parent-agent-id")?).into_pyobject(headers.py())?;
        String::from_utf8(Format::Sse.encode(&parts)?).map_err(|_| invalid("session"))?
    } else {
        id.extract::<String>()?
    };
    Ok(Some((identity, legacy)))
}

#[pyfunction]
pub(super) fn agent_chat_options<'py>(
    body: &Dict<'py>,
) -> PyResult<(Obj<'py>, Bound<'py, PyList>)> {
    let py = body.py();
    let n = field(body, "n")?;
    let count = if n.is_exact_instance_of::<PyInt>() && n.gt(0)? {
        n
    } else {
        1usize.into_pyobject(py)?.into_any()
    };
    let names = PyList::empty(py);
    for unit in walk::units(Protocol::Chat, body)? {
        if unit.kind == "tool_def"
            && let Some(name) = walk::agent_function_name(&unit.node)?
        {
            names.append(name)?;
        }
    }
    Ok((count, names))
}

#[pyfunction]
fn agent_endpoint<'py>(
    protocol: &str,
    context: &Obj<'py>,
    base: &str,
    limit: &Obj<'py>,
    extra: &Dict<'py>,
    version: &str,
) -> PyResult<(String, Dict<'py>, Dict<'py>)> {
    let headers = PyDict::new(context.py());
    let path = match Protocol::parse(protocol)? {
        Protocol::Chat => "/chat/completions",
        Protocol::Responses => "/responses",
        Protocol::Anthropic => {
            headers.set_item("anthropic-version", version)?;
            "/v1/messages"
        }
    };
    let body = egress::agent_request(protocol, context, limit, extra)?;
    Ok((
        format!("{}{path}", base.trim_end_matches('/')),
        headers,
        body,
    ))
}

#[pyfunction]
fn agent_auth<'py>(style: &str, key: &Obj<'py>) -> PyResult<Dict<'py>> {
    let out = PyDict::new(key.py());
    match style {
        "passthrough" => {}
        "x-api-key" => out.set_item("x-api-key", key)?,
        _ => out.set_item("Authorization", format!("Bearer {key}"))?,
    }
    Ok(out)
}

#[pyfunction]
fn agent_pinned_headers<'py>(headers: &Dict<'py>, host: &Dict<'py>) -> PyResult<Dict<'py>> {
    let out = PyDict::new(headers.py());
    for (name, value) in headers.iter() {
        if !label(&name)?.eq_ignore_ascii_case("host") {
            out.set_item(name, value)?;
        }
    }
    out.update(host.as_mapping())?;
    Ok(out)
}

#[pyfunction]
pub(super) fn agent_login_values<'py>(headers: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
    let values = PyList::empty(headers.py());
    for (name, value) in headers.iter() {
        if label(&name)?.eq_ignore_ascii_case("authorization") {
            values.append(&value)?;
            if let Some((_, token)) = value.extract::<&str>()?.split_once(' ') {
                values.append(token.trim_matches(space))?;
            }
        }
    }
    Ok(values)
}

// Attach the validated query only after the pin check. Host is always derived
// from the verified target, even when a caller supplied a differently cased key.
#[pyfunction]
fn agent_route<'py>(
    url: &str,
    query: &str,
    headers: &Dict<'py>,
    target: &Obj<'py>,
) -> PyResult<(Obj<'py>, Dict<'py>, Dict<'py>)> {
    let py = headers.py();
    if target.is_none() {
        let endpoint = if query.is_empty() {
            text(py, url)
        } else {
            text(py, &format!("{url}?{query}"))
        };
        return Ok((endpoint, headers.clone(), PyDict::new(py)));
    }
    let (mut endpoint, host, extensions): (Obj<'_>, Dict<'_>, Dict<'_>) = py
        .import("cleaner.egress.forward")?
        .call_method1("_pin", (url, target))?
        .extract()?;
    if !query.is_empty() {
        if !query.is_ascii() {
            return Err(invalid("unsupported_query"));
        }
        let options = PyDict::new(py);
        options.set_item("query", PyBytes::new(py, query.as_bytes()))?;
        endpoint = endpoint.call_method("copy_with", (), Some(&options))?;
    }
    Ok((endpoint, agent_pinned_headers(headers, &host)?, extensions))
}

#[pyfunction]
pub(super) fn agent_reply_headers<'py>(
    upstream: &Dict<'py>,
    streaming: bool,
    unavailable: bool,
) -> PyResult<Dict<'py>> {
    let out = if streaming {
        PyDict::new(upstream.py())
    } else {
        upstream.copy()?
    };
    if streaming {
        out.set_item("content-type", "text/event-stream")?;
        out.set_item("cache-control", "no-cache")?;
        for (name, value) in upstream.iter() {
            if !matches!(label(&name)?, "content-type" | "retry-after") {
                out.set_item(name, value)?;
            }
        }
    } else {
        out.set_item("content-type", "application/json")?;
    }
    if unavailable {
        out.set_item("x-cleaner-journal", "unavailable")?;
    }
    Ok(out)
}

#[pyfunction]
fn agent_error_details<'py>(error: &Obj<'py>) -> PyResult<(Obj<'py>, Obj<'py>)> {
    let empty = text(error.py(), "");
    let display = |s: Obj<'py>| -> PyResult<Obj<'py>> {
        if s.is_truthy()? {
            Ok(s.str()?.into_any())
        } else {
            Ok(empty.clone())
        }
    };
    if error.is_instance_of::<PyDict>() {
        let mut kind = field(error, "type")?;
        if !kind.is_truthy()? {
            kind = field(error, "code")?;
        }
        Ok((display(kind)?, display(field(error, "message")?)?))
    } else {
        Ok((empty.clone(), display(error.clone())?))
    }
}

/// Derive coverage again from the exact serialized body, independent of the
/// checks supplied by the pipeline. Retain the application's decoder for
/// Python-sized integers and its handling of duplicate JSON keys.
#[pyfunction]
fn agent_recheck<'py>(out: &Obj<'py>) -> PyResult<(String, Bound<'py, PyTuple>)> {
    let py = out.py();
    let path = out.getattr("path")?;
    let path = path.extract::<&str>()?;
    let query = out.getattr("query")?;
    let headers = out
        .getattr("headers")?
        .extract::<Vec<crate::exchange::Header>>()?;
    let (canonical, transport) = crate::exchange::transport(query.extract()?, &headers, path)
        .ok_or_else(|| invalid("unsupported_query"))?;
    let protocol = out.getattr("protocol")?;
    let protocol = match protocol.extract::<&str>()? {
        "" if path.contains("/messages") => "anthropic",
        "" if path.contains("/responses") => "responses",
        "" => "chat",
        explicit => explicit,
    };
    let decoded = py
        .import("json")?
        .call_method1("loads", (out.getattr("body")?,))?
        .cast_into::<PyDict>()
        .map_err(|_| invalid("body"))?;
    let body = coverage::agent_checked(&decoded, protocol, out.getattr("frozen")?.extract()?)?;
    let checked = PyList::empty(py);
    checked.call_method1("extend", (out.getattr("checked")?,))?;
    for item in transport {
        checked.append(item)?;
    }
    checked.call_method1("extend", (body,))?;
    Ok((canonical, checked.to_tuple()))
}

// Keep both SEC-1 type checks next to the last leak checks. No transport
// callback or credential is needed until every outbound field has passed.
#[pyfunction]
fn agent_outbound<'py>(
    out: &Obj<'py>,
    connection: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = out.py();
    let module = py.import("cleaner.egress.forward")?;
    if !out.is_instance(&module.getattr("AgentOutgoing")?)? {
        return Err(PyTypeError::new_err(
            "egress.forward принимает только AgentOutgoing, собранный pipeline",
        ));
    }
    let (query, checked) = agent_recheck(out)?;
    let leaks = module.call_method1("checked_leaks", (checked, state, settings))?;
    if leaks.is_truthy()? {
        return Err(PyErr::from_value(
            module.call_method1("LeakDetected", (leaks.len()?,))?,
        ));
    }
    let base = connection.getattr("base_url")?;
    module.call_method1("check_url", (&base,))?;
    let url = format!(
        "{}{}",
        base.extract::<&str>()?.trim_end_matches('/'),
        out.getattr("path")?
    );
    let headers = PyDict::new(py);
    headers.call_method1("update", (out.getattr("headers")?,))?;
    let secrets = agent_login_values(&headers)?;
    secrets.insert(0, connection.getattr("api_key")?)?;
    headers.update(
        module
            .call_method1("_headers", (connection,))?
            .cast::<PyDict>()?
            .as_mapping(),
    )?;
    Ok((url, query, headers, secrets.to_tuple())
        .into_pyobject(py)?
        .into_any())
}

#[pyfunction]
fn cloud_outbound<'py>(
    ctx: &Obj<'py>,
    connection: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = ctx.py();
    let module = py.import("cleaner.egress.cloud")?;
    if !ctx.is_instance(&module.getattr("OutgoingContext")?)? {
        return Err(PyTypeError::new_err(
            "egress принимает только OutgoingContext, собранный pipeline",
        ));
    }
    if !state.is_none() {
        let check = module.getattr("leakcheck")?.getattr("check")?;
        let mut count = 0;
        for value in ctx.call_method0("texts")?.try_iter()? {
            count += check.call1((value?, state, settings))?.len()?;
        }
        if count > 0 {
            return Err(PyErr::from_value(
                module.call_method1("LeakDetected", (count,))?,
            ));
        }
    }
    let base = connection.getattr("base_url")?;
    module.call_method1("check_url", (&base,))?;
    let name = connection.getattr("protocol")?;
    let extra = PyDict::new(py);
    extra.call_method1("update", (connection.getattr("extra_body")?,))?;
    if let Err(err) = module.call_method1("check_extra_body", (&extra, &name)) {
        if err.is_instance_of::<PyValueError>(py) {
            return Err(PyErr::from_value(
                module.call_method1("ProviderError", (err.value(py).str()?,))?,
            ));
        }
        return Err(err);
    }
    let adapter = module.getattr("PROTOCOLS")?.get_item(&name)?;
    let protocol = name.extract::<&str>()?;
    let version = if protocol == "anthropic" {
        adapter.getattr("VERSION")?.extract::<String>()?
    } else {
        String::new()
    };
    let (url, headers, body) = agent_endpoint(
        if protocol == "openai" {
            "chat"
        } else {
            protocol
        },
        ctx,
        base.extract()?,
        &connection.getattr("max_tokens")?,
        &extra,
        &version,
    )?;
    let mut seed = ctx.getattr("chat_id")?;
    if !seed.is_truthy()? {
        seed = module
            .getattr("secrets")?
            .call_method1("token_hex", (16,))?;
    }
    let session = module.call_method1("session_headers", (base, seed))?;
    headers.update(session.cast::<PyDict>()?.as_mapping())?;
    headers.update(
        module
            .call_method1("_headers", (connection,))?
            .cast::<PyDict>()?
            .as_mapping(),
    )?;
    Ok((protocol, url, headers, body).into_pyobject(py)?.into_any())
}

fn replay_count(groups: &Dict<'_>) -> PyResult<usize> {
    let mut total = 0;
    for (_, values) in groups.iter() {
        total += values.len()?;
    }
    Ok(total)
}

#[pyfunction]
pub(super) fn agent_send_audit<'py>(
    identity: (String, String, String),
    new: usize,
    repeated: &Dict<'py>,
    withheld: &Dict<'py>,
    replaced: &Dict<'py>,
    elapsed: usize,
) -> PyResult<Obj<'py>> {
    let (key, access, model) = identity;
    let mut count = 0usize;
    for (_, n) in withheld.iter() {
        count += n.extract::<usize>()?;
    }
    Ok(
        record!(repeated.py(),"key"=>key,"access"=>access,"model"=>model.chars().take(100).collect::<String>(),
        "blocks_new"=>new,"blocks_repeated"=>replay_count(repeated)?,"withheld"=>count,"replaced"=>replaced.copy()?,
        "ms_prepare"=>elapsed),
    )
}

// Only receipt fields cross this boundary. In particular neither the
// credentials nor the original header and query values are accepted.
type Summary<'py> = (
    usize,
    Dict<'py>,
    Dict<'py>,
    Bound<'py, PyList>,
    usize,
    Bound<'py, PyList>,
    usize,
    usize,
);

#[pyfunction]
pub(super) fn agent_receipt<'py>(
    identity: (String, String, String),
    result: (usize, String, usize),
    layers: &Obj<'py>,
    mut headers: Vec<String>,
    beta: bool,
    subscription: bool,
    summary: Option<Summary<'py>>,
) -> PyResult<Obj<'py>> {
    let py = layers.py();
    let (protocol, access, model) = identity;
    let (status, reason, elapsed) = result;
    let mut enabled = vec![1, 2, 3];
    for (name, n) in [("ner", 4), ("llm", 5)] {
        if layers.call_method1("get", (name,))?.is_truthy()? {
            enabled.push(n);
        }
    }
    let (new, repeated, withheld, blocks, held, unfamiliar, model_blocks, model_fresh) = summary
        .unwrap_or_else(|| {
            (
                0,
                PyDict::new(py),
                PyDict::new(py),
                PyList::empty(py),
                0,
                PyList::empty(py),
                0,
                0,
            )
        });
    let channels = vec![
        "JSON: новые значения и ключи объектов",
        "JSON: служебные параметры",
        "URL: разобранные параметры",
        "HTTP: разрешённые заголовки",
    ];
    let parameters = if beta { vec!["beta"] } else { vec![] };
    let auth = if subscription {
        "Authorization подписки"
    } else if access == "client" {
        "Authorization клиента"
    } else {
        "ключ подключения"
    };
    headers.sort_unstable();
    Ok(
        record!(py,"protocol"=>protocol,"access"=>access,"model"=>model.chars().take(100).collect::<String>(),
        "status"=>status,"reason"=>reason,"ms_total"=>elapsed,"layers"=>enabled,"new"=>new,
        "repeated"=>replay_count(&repeated)?,"withheld"=>withheld.copy()?,"blocks"=>blocks,"held_secrets"=>held,
        "unfamiliar"=>unfamiliar,"model_blocks"=>model_blocks,"model_fresh"=>model_fresh,
        "channels"=>channels,"headers"=>headers,"parameters"=>parameters,"credential_channel"=>auth),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_valid_lists,
        agent_outbound,
        cloud_outbound,
        agent_hold_names,
        agent_session,
        agent_chat_options,
        agent_recheck,
        agent_receipt,
        agent_send_audit,
        agent_endpoint,
        agent_auth,
        agent_pinned_headers,
        agent_route,
        agent_login_values,
        agent_reply_headers,
        agent_error_details
    );
    Ok(())
}

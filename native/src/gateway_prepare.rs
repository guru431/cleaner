//! Steps 5–7 of an agent request. The service holds the chat lock, models and
//! ledger lookups are callbacks, and only the pipeline constructs AgentOutgoing.
use super::access::{error, reject, service_module};
use super::history::AgentHistory;
use super::*;

// This state outlives the chat lock while both the transport and the answer
// read its detached snapshot. Do not expose the secret in a generated repr.
#[pyclass(module = "_cleaner_core", get_all, set_all)]
struct AgentPrepared {
    secret: Py<PyBytes>,
    settings: Py<PyAny>,
    state: Py<PyAny>,
    repeated: Py<PyDict>,
    out: Option<Py<PyAny>>,
    new: usize,
    withheld: Py<PyDict>,
    replaced: Py<PyDict>,
    blocks: Py<PyList>,
    guard: Option<Py<PyAny>>,
    trusted: Py<PyString>,
    unfamiliar: Py<PyList>,
    model_blocks: usize,
    model_fresh: usize,
    sent: Option<Py<PyAny>>,
    delivery: String,
    pending: Py<PyList>,
    journal_error: bool,
    request_journal_error: bool,
    usage: Py<PyDict>,
}

#[pymethods]
impl AgentPrepared {
    #[new]
    fn new(
        py: Python<'_>,
        secret: Py<PyBytes>,
        settings: Py<PyAny>,
        state: Py<PyAny>,
        repeated: Py<PyDict>,
    ) -> PyResult<Self> {
        let counter = py.import("collections")?.getattr("Counter")?;
        Ok(Self {
            secret,
            settings,
            state,
            repeated,
            out: None,
            new: 0,
            withheld: counter.call0()?.cast_into::<PyDict>()?.unbind(),
            replaced: counter.call0()?.cast_into::<PyDict>()?.unbind(),
            blocks: PyList::empty(py).unbind(),
            guard: None,
            trusted: PyString::new(py, "").unbind(),
            unfamiliar: PyList::empty(py).unbind(),
            model_blocks: 0,
            model_fresh: 0,
            sent: None,
            delivery: "not_sent".to_owned(),
            pending: PyList::empty(py).unbind(),
            journal_error: false,
            request_journal_error: false,
            usage: PyDict::new(py).unbind(),
        })
    }
}

#[pyfunction]
fn agent_snapshot<'py>(state: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = state.py();
    let replace = py.import("dataclasses")?.getattr("replace")?;
    let changes = PyDict::new(py);
    for name in [
        "surrogates",
        "issued",
        "rules",
        "key_alias",
        "foreign_labels",
        "reserved_names",
        "counters",
        "net6",
        "surrogate_held",
    ] {
        changes.set_item(name, state.getattr(name)?.call_method0("copy")?)?;
    }
    let splits = PyDict::new(py);
    for (name, value) in state.getattr("person_splits")?.cast::<PyDict>()?.iter() {
        splits.set_item(name, value.call_method0("copy")?)?;
    }
    changes.set_item("person_splits", splits)?;
    // Written-mode resolver already detaches an entity on its first mutation.
    let entities = state.getattr("entities")?.cast_into::<PyDict>()?;
    let copied = if state.getattr("written")?.is_truthy()? {
        entities.copy()?
    } else {
        let out = PyDict::new(py);
        for (id, entity) in entities.iter() {
            let fields = PyDict::new(py);
            for name in ["forms", "parts", "words"] {
                fields.set_item(name, entity.getattr(name)?.call_method0("copy")?)?;
            }
            out.set_item(id, replace.call((entity,), Some(&fields))?)?;
        }
        out
    };
    changes.set_item("entities", copied)?;
    replace.call((state,), Some(&changes))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub(super) fn agent_prepare<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    proto: &Obj<'py>,
    chat: &str,
    conv: &str,
    access: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    attempts: usize,
    entity_limit: usize,
    stale: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let repo = service.getattr("repo")?;
    let down = service_module(py)?.getattr("_LayerDown")?;
    for _ in 0..attempts {
        let (state, version): (Obj<'_>, i64) = service.call_method1("_load", (chat,))?.extract()?;
        let clean = service.call_method1(
            "_clean",
            (call, proto, chat, conv, access, state, settings, layers),
        );
        let discard = || service.call_method1("_remember", (chat, version, py.None()));
        let (prepared, entries): (Obj<'_>, Obj<'_>) = match clean {
            Ok(value) => value.extract()?,
            Err(err) => {
                discard()?;
                if err.is_instance(py, &down) {
                    return reject(
                        service,
                        call,
                        Some(chat),
                        503,
                        "layer_down",
                        "локальная модель недоступна",
                    );
                }
                return Err(err);
            }
        };
        let state = prepared.getattr("state")?;
        if !entries.is_truthy()? {
            service.call_method1("_remember", (chat, version, state))?;
            return Ok(prepared);
        }
        if let Err(err) = repo.call_method1("commit_chat", (chat, &state, version)) {
            if err.is_instance(py, stale) {
                discard()?;
                continue;
            }
            return Err(err);
        }
        prepared.setattr("pending", entries)?;
        service.call_method1("_remember", (chat, version + 1, &state))?;
        if state.getattr("entities")?.len()? >= entity_limit {
            let key = call.getattr("key")?.getattr("id")?;
            if repo
                .call_method1("api_key", (&key,))?
                .getattr("chat_id")?
                .eq(chat)?
            {
                repo.call_method1("set_key_chat", (key, py.None()))?;
            }
        }
        return Ok(prepared);
    }
    reject(
        service,
        call,
        Some(chat),
        503,
        "busy",
        "чат шлюза меняют в интерфейсе, повторите запрос",
    )
}

pub(super) fn leak<T>(
    service: &Obj<'_>,
    call: &Obj<'_>,
    chat: &str,
    reason: &str,
    count: usize,
) -> PyResult<T> {
    let py = service.py();
    let details = PyDict::new(py);
    details.set_item("key", call.getattr("key")?.getattr("id")?)?;
    details.set_item("reason", reason)?;
    details.set_item("count", count)?;
    service.getattr("repo")?.call_method(
        "audit",
        ("agent_refused", call.getattr("user")?.getattr("id")?, chat),
        Some(&details),
    )?;
    let location = if reason == "leak_structural" {
        "в служебном поле запроса (имя инструмента, metadata, модель)"
    } else {
        "в исходящем тексте"
    };
    error(
        py,
        400,
        "invalid_request_error",
        reason,
        &format!("{location} найдено известное значение ({count}), запрос не отправлен"),
    )
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub(super) fn agent_clean<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    proto: &Obj<'py>,
    chat: &str,
    conv: &str,
    access: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
) -> PyResult<(Obj<'py>, Bound<'py, PyList>)> {
    let py = call.py();
    let module = service_module(py)?;
    let repo = service.getattr("repo")?;
    let repeated = record!(py, "in" => PyList::empty(py), "out" => PyList::empty(py));
    let prepared = Bound::new(
        py,
        AgentPrepared::new(
            py,
            repo.call_method1("chat_secret", (chat,))?
                .cast_into::<PyBytes>()?
                .unbind(),
            settings.clone().unbind(),
            state.clone().unbind(),
            repeated.cast_into::<PyDict>()?.unbind(),
        )?,
    )?
    .into_any();
    let lookup = py
        .import("functools")?
        .call_method1("partial", (repo.getattr("ledger_wire")?, chat, conv))?;
    let pipeline = module.getattr("pipeline")?;
    let body = call.getattr("body")?.cast_into::<PyDict>()?;
    if let Err(err) = coverage::agent_validate(&body) {
        if err.is_instance_of::<PyValueError>(py) {
            return reject(
                service,
                call,
                Some(chat),
                400,
                "cache_control",
                "неверный cache_control",
            );
        }
        return Err(err);
    }
    // X-Cleaner-Hold-Tools is checked just like any other structural field.
    let structural = proto
        .call_method1("structural", (&body,))?
        .cast_into::<PyList>()?;
    let mut hold = access
        .getattr("hold")?
        .try_iter()?
        .map(|s| s?.extract::<String>())
        .collect::<PyResult<Vec<_>>>()?;
    hold.sort_unstable();
    for name in hold {
        structural.append(name)?;
    }
    let session = endpoints::provider_session(
        py,
        access
            .getattr("connection")?
            .getattr("base_url")?
            .extract()?,
        conv,
    )?;
    let key = call.getattr("key")?;
    let checks = check::checks(&key)?
        .into_iter()
        .map(str::to_owned)
        .collect();
    let history = AgentHistory::new(
        proto.getattr("name")?.extract()?,
        &body,
        &prepared,
        checks,
        &lookup,
        &module.getattr("walk")?.getattr("Unit")?,
    );
    let history = match history {
        Ok(history) => history,
        Err(err)
            if err.is_instance_of::<PyValueError>(py)
                && matches!(
                    err.value(py).str()?.to_str()?,
                    "invalid_attribution" | "invalid_opaque_role"
                ) =>
        {
            return reject(
                service,
                call,
                Some(chat),
                400,
                "opaque",
                "неверный непрозрачный блок",
            );
        }
        Err(err) => return Err(err),
    };
    let mut state = state.clone();
    if history.fresh > 0 {
        state = module.call_method1("_snapshot", (state,))?;
        prepared.setattr("state", &state)?;
    }
    let instruction = pipeline.call_method1("system_prompt", (state.getattr("label_style")?,))?;
    let client = access.getattr("id")?.eq("client")?;
    let trust = key.getattr("hold_secrets")?.is_truthy()? || client;
    let headers = PyDict::new(py);
    headers.call_method1("update", (call.getattr("headers")?,))?;
    headers.call_method1("update", (&session,))?;
    let options = PyDict::new(py);
    options.set_item("chat_id", chat)?;
    options.set_item("provider_id", access.getattr("id")?)?;
    options.set_item("path", call.getattr("path")?)?;
    options.set_item("query", call.getattr("query")?)?;
    options.set_item("headers", headers)?;
    options.set_item(
        "allowed",
        access
            .getattr("headers")?
            .call_method1("union", (session,))?,
    )?;
    options.set_item("prefixes", proto.getattr("header_prefixes")?)?;
    options.set_item("protocol", proto.getattr("name")?)?;
    // A later tool definition can reveal a sensitive spelling in an earlier
    // block. On a leak, repeat once using the now-complete chat dictionary.
    for pass in 0..2 {
        let (replaced, checked, entries) =
            history.rewrite(&prepared, conv, &structural, service, proto, layers)?;
        let rebuilt = proto
            .call_method1("rebuild", (&body, replaced))?
            .cast_into::<PyDict>()?;
        let (wrapped, frozen, trusted) = history.envelope(&rebuilt, &instruction, trust)?;
        prepared.setattr("trusted", trusted)?;
        options.set_item("body", wrapped)?;
        options.set_item("checked", checked)?;
        options.set_item("frozen", PyTuple::new(py, frozen)?)?;
        let (out, leaks): (Obj<'_>, Obj<'_>) = match pipeline.call_method(
            "build_agent_outgoing",
            (&state, settings),
            Some(&options),
        ) {
            Ok(result) => result.extract()?,
            Err(err) if err.is_instance_of::<PyValueError>(py) => {
                return reject(
                    service,
                    call,
                    Some(chat),
                    400,
                    "query",
                    "неподдерживаемые параметры URL",
                );
            }
            Err(err) => return Err(err),
        };
        if !leaks.is_truthy()? {
            prepared.setattr("out", out)?;
            if client {
                prepared.setattr("sent", history.outline(&body, &instruction)?)?;
            }
            return Ok((prepared, entries));
        }
        if pass == 1 {
            let known = pipeline.call_method1("checked_leaks", (&structural, &state, settings))?;
            let reason = if known.is_truthy()? {
                "leak_structural"
            } else {
                "leak"
            };
            return leak(service, call, chat, reason, leaks.len()?);
        }
    }
    unreachable!()
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentPrepared>()?;
    export!(m, agent_snapshot, agent_prepare, agent_clean);
    Ok(())
}

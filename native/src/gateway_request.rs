//! Dispatch one request. Only the transport callbacks may resolve or open a
//! connection. A client-supplied target is never resolved before chat access
//! is checked, and remains pinned to the current thread until headers arrive.
use super::access::{error, reject, service_module};
use super::*;
use pyo3::exceptions::PyException;
use std::time::Instant;

// Only for Lock, RLock and the request-local DNS guard: none of these suppress
// exceptions or have a commit/rollback policy. Also release on Rust unwind.
pub(super) fn under<T>(guard: Obj<'_>, run: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    struct Release<'py>(Option<Obj<'py>>);
    impl Release<'_> {
        fn finish(&mut self) -> PyResult<()> {
            if let Some(guard) = self.0.take() {
                let py = guard.py();
                guard.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
            }
            Ok(())
        }
    }
    impl Drop for Release<'_> {
        fn drop(&mut self) {
            let _ = self.finish();
        }
    }
    guard.call_method0("__enter__")?;
    let mut release = Release(Some(guard));
    let result = run();
    release.finish()?;
    result
}

#[pyfunction]
pub(super) fn agent_prune(service: &Obj<'_>) -> PyResult<()> {
    let py = service.py();
    let module = service_module(py)?;
    let now = service.call_method0("_now")?;
    let interval = module.getattr("PRUNE_EVERY")?;
    let lock = service.getattr("_guard")?;
    let due = under(lock.clone(), || {
        let previous = service.getattr("_pruned")?;
        if service.getattr("_pruning")?.is_truthy()?
            || !previous.is_none() && now.sub(previous)?.lt(&interval)?
        {
            return Ok(false);
        }
        service.setattr("_pruning", true)?;
        Ok(true)
    })?;
    if !due {
        return Ok(());
    }

    let prune = || -> PyResult<_> {
        let age = module.call_method1("timedelta", (module.getattr("LEDGER_DAYS")?,))?;
        let options = PyDict::new(py);
        options.set_item("timespec", "seconds")?;
        let cutoff = now.sub(age)?.call_method("isoformat", (), Some(&options))?;
        match service
            .getattr("repo")?
            .call_method1("prune_agent", (cutoff,))
        {
            Ok(_) => Ok(now.clone()),
            Err(err) if err.is_instance(py, &module.getattr("CheckpointBusy")?) => {
                // A concurrent checkpoint postponed cleanup. Retry in five minutes.
                now.sub(interval)?
                    .add(module.call_method1("timedelta", (0, 300))?)
            }
            Err(err) => Err(err),
        }
    };
    let result = prune();
    under(lock, || {
        service.setattr("_pruning", false)?;
        service.setattr("_pruned", result?)
    })
}

pub(super) fn models<'py>(
    service: &Obj<'py>,
    url: &str,
    auth: &str,
    target: &Obj<'py>,
    limit: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let headers = PyDict::new(service.py());
    if !auth.is_empty() {
        headers.set_item("authorization", auth)?;
    }
    let options = PyDict::new(service.py());
    options.set_item("limit", limit)?;
    service.call_method(
        "get",
        (
            format!("{}/models", url.trim_end_matches('/')),
            headers,
            target,
        ),
        Some(&options),
    )
}

fn with_client<'py, T>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    access: &Obj<'py>,
    check_chat: bool,
    run: impl FnOnce(Obj<'py>, &str) -> PyResult<T>,
) -> PyResult<T> {
    let py = service.py();
    let module = service_module(py)?;
    let url = access.getattr("connection")?.getattr("base_url")?;
    let refused = || {
        reject(
            service,
            call,
            None,
            400,
            "upstream",
            "адрес провайдера должен быть публичным https-адресом",
        )
    };
    if let Err(err) = module
        .getattr("pinned")?
        .call_method1("upstream_address", (&url,))
    {
        if err.is_instance_of::<PyValueError>(py) {
            return refused();
        }
        return Err(err);
    }
    let mut chat = String::new();
    if check_chat {
        chat = call
            .getattr("headers")?
            .call_method1("get", ("x-cleaner-chat", ""))?
            .str()?
            .call_method0("strip")?
            .extract()?;
        session::agent_require_client(service, call, &chat)?;
    }
    under(service.call_method1("_client_scope", (&url,))?, || {
        let target = match service.call_method1("_target", (&url,)) {
            Ok(target) => target,
            Err(err) if err.is_instance_of::<PyValueError>(py) => return refused(),
            Err(err) => return Err(err),
        };
        let fields = PyDict::new(py);
        fields.set_item("target", target)?;
        run(
            module.call_method("replace", (access,), Some(&fields))?,
            &chat,
        )
    })
}

#[pyfunction]
pub(super) fn agent_client_models<'py>(service: &Obj<'py>, call: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = service.py();
    let module = service_module(py)?;
    let proto = module.getattr("PROTOCOLS")?.get_item("chat")?;
    let access = access::agent_access(service, call, &proto)?;
    let egress = module.getattr("egress")?;
    with_client(service, call, &access, false, |access, _| {
        let response = models(
            service,
            access
                .getattr("connection")?
                .getattr("base_url")?
                .extract()?,
            call.getattr("headers")?
                .get_item("authorization")?
                .extract()?,
            &access.getattr("target")?,
            &module.getattr("MODELS_BYTES")?,
        );
        match response {
            Ok(row) => module.getattr("AgentReply")?.call1(row.cast::<PyTuple>()?),
            Err(err) if err.is_instance(py, &egress.getattr("ProviderTimeout")?) => error(
                py,
                504,
                "api_error",
                "provider_timeout",
                "провайдер не ответил вовремя",
            ),
            Err(err) if err.is_instance(py, &egress.getattr("ProviderLimit")?) => error(
                py,
                502,
                "api_error",
                "models_limit",
                "список моделей провайдера больше предела",
            ),
            Err(err)
                if err.is_instance_of::<PyValueError>(py)
                    || err.is_instance(py, &module.getattr("ProviderError")?) =>
            {
                error(
                    py,
                    502,
                    "api_error",
                    "provider_unavailable",
                    "провайдер недоступен",
                )
            }
            Err(err) => Err(err),
        }
    })
}

#[pyfunction]
pub(super) fn agent_handle<'py>(service: &Obj<'py>, call: &Obj<'py>) -> PyResult<Obj<'py>> {
    let started = Instant::now();
    if !wire::agent_valid_lists(call.getattr("body")?.cast()?)? {
        return reject(service, call, None, 400, "body", "неверный список блоков");
    }
    agent_prune(service)?;
    let proto = service_module(service.py())?
        .getattr("PROTOCOLS")?
        .get_item(call.getattr("protocol")?)?;
    let access = access::agent_access(service, call, &proto)?;
    if call.getattr("key")?.getattr("upstream")?.eq("client")? {
        return with_client(service, call, &access, true, |pinned, chat| {
            dispatch(service, call, &proto, &pinned, started, Some(chat))
        });
    }
    dispatch(service, call, &proto, &access, started, None)
}

fn dispatch<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    proto: &Obj<'py>,
    access: &Obj<'py>,
    started: Instant,
    context: Option<&str>,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let module = service_module(py)?;
    let repo = service.getattr("repo")?;
    let (conv, session) = session::agent_conversation(service, call, proto, context)?;
    let layers = match check::agent_layers(&service.getattr("engines")?, &call.getattr("key")?) {
        Ok(Some(layers)) => layers,
        Ok(None) => module.getattr("pipeline")?.call_method0("Layers")?,
        Err(err) if err.is_instance(py, &module.getattr("DetectorError")?) => {
            return reject(
                service,
                call,
                None,
                503,
                "layer_down",
                "включённый для ключа слой очистки недоступен",
            );
        }
        Err(err) => return Err(err),
    };
    // Conversation renewal is atomic with selection. The much longer chat
    // preparation holds just the chat lock, never the transport operation.
    let lifetime = module.call_method1("timedelta", (module.getattr("AGENT_CHAT_DAYS")?,))?;
    let chat: String = under(repo.getattr("lock")?, || {
        session::agent_chat(service, call, &conv, &session, context, &lifetime)?.extract()
    })?;
    let settings = repo.call_method0("settings")?;
    let id: String = py
        .import("uuid")?
        .call_method0("uuid4")?
        .getattr("hex")?
        .extract()?;
    let prepared = under(service.call_method1("_lock", (&chat,))?, || {
        service.call_method1(
            "_prepare",
            (call, proto, &chat, &conv, access, settings, layers),
        )
    });
    let (prepared, result) = match prepared {
        Ok(prepared) => {
            let result = delivery::send(
                service, call, proto, &chat, &conv, access, &prepared, started, &id,
            );
            (Some(prepared), result)
        }
        Err(err) => (None, Err(err)),
    };
    let (reply, reason) = match &result {
        Ok(reply) => (reply.clone(), String::new()),
        Err(err) if err.is_instance(py, &module.getattr("AgentRefused")?) => {
            let refusal = err.value(py);
            let mut reason: String = refusal.getattr("reason")?.extract()?;
            if reason.is_empty() {
                reason = refusal.getattr("kind")?.extract()?;
            }
            (refusal.as_any().clone(), reason)
        }
        Err(_) => return result,
    };
    let headers = reply.getattr("headers")?;
    if context.is_some() {
        headers.set_item("x-cleaner-request", &id)?;
    }
    // A streaming reply is receipted by the one-shot closer, even if the client
    // disconnects before the first byte. All other outcomes are final already.
    if result.is_err() || reply.getattr("events")?.is_none() {
        let saved = receipts::agent_save_receipt(
            &repo,
            call,
            proto,
            &chat,
            &conv,
            access,
            prepared.as_ref(),
            started.elapsed().as_millis() as usize,
            reply.getattr("status")?.extract()?,
            reason,
            Some(&id),
        );
        if let Err(err) = saved {
            if !err.is_instance_of::<PyException>(py) {
                return Err(err);
            }
            if result.is_ok() {
                py.import("logging")?
                    .call_method1("getLogger", ("cleaner.agent_service",))?
                    .call_method1("error", ("Receipt storage failed",))?;
            }
            let state = match prepared {
                Some(p) => p.getattr("delivery")?,
                None => text(py, "not_sent"),
            };
            headers.set_item("x-cleaner-request", &id)?;
            headers.set_item("x-cleaner-receipt", "unavailable")?;
            headers.set_item("x-cleaner-delivery", state)?;
        }
    }
    result
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(m, agent_handle, agent_prune, agent_client_models);
    Ok(())
}

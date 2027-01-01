//! Request delivery and response accounting. The transport remains a Python
//! callback. Stream finalization drops the snapshot even if a client retains
//! a reference to the close callback.
use super::access::{error, reject, service_module};
use super::request::under;
use super::*;
use pyo3::exceptions::{PyAttributeError, PyException, PyKeyError, PyTypeError};
use pyo3::types::PyFrozenSet;
use std::sync::Mutex;
use std::time::Instant;

fn agent_touch(
    repo: &Obj<'_>,
    call: &Obj<'_>,
    chat: &str,
    conversation: &str,
    prepared: &Obj<'_>,
) -> PyResult<()> {
    for (direction, digests) in prepared.getattr("repeated")?.cast::<PyDict>()?.iter() {
        if digests.is_truthy()? {
            repo.call_method1("touch_ledger", (chat, conversation, direction, digests))?;
        }
    }
    let held = prepared.getattr("withheld")?;
    if held.is_truthy()? {
        let options = PyDict::new(repo.py());
        options.set_item("key", call.getattr("key")?.getattr("id")?)?;
        options.set_item("reasons", held.cast::<PyDict>()?.copy()?)?;
        repo.call_method(
            "audit",
            ("agent_withheld", call.getattr("user")?.getattr("id")?, chat),
            Some(&options),
        )?;
    }
    Ok(())
}

struct AgentDelivery {
    service: Py<PyAny>,
    call: Py<PyAny>,
    proto: Py<PyAny>,
    chat: String,
    conversation: String,
    access: Py<PyAny>,
    prepared: Py<PyAny>,
    audit: Py<PyDict>,
    started: Instant,
    request: String,
}

// The error message and traceback may contain a request, provider credentials
// or a model response. Only the stage and exception class can go to the log.
fn attempt<T>(py: Python<'_>, stage: &str, result: PyResult<T>) -> PyResult<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(err) if err.is_instance_of::<PyException>(py) => {
            py.import("logging")?
                .call_method1("getLogger", ("cleaner.agent_service",))?
                .call_method1(
                    "error",
                    (
                        "Agent finalization failed: stage=%s kind=%s",
                        stage,
                        err.get_type(py).name()?,
                    ),
                )?;
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

impl AgentDelivery {
    fn repo<'py>(&self, py: Python<'py>) -> PyResult<Obj<'py>> {
        self.service.bind(py).getattr("repo")
    }

    fn audit(&self, py: Python<'_>, event: &str, fields: &Dict<'_>) -> PyResult<()> {
        self.repo(py)?.call_method(
            "audit",
            (
                event,
                self.call.bind(py).getattr("user")?.getattr("id")?,
                &self.chat,
            ),
            Some(fields),
        )?;
        Ok(())
    }

    fn status(&self, py: Python<'_>, code: u16, reason: &str) -> PyResult<()> {
        let audit = self.audit.bind(py);
        audit.set_item("status", code)?;
        if !reason.is_empty() {
            audit.set_item("reason", reason)?;
        }
        self.audit(py, "agent_send", audit)
    }

    fn remember_sent(&self, py: Python<'_>) -> PyResult<()> {
        let prepared = self.prepared.bind(py);
        let pending = prepared.getattr("pending")?;
        if !pending.is_truthy()? {
            return Ok(());
        }
        let write = || -> PyResult<()> {
            let repo = self.repo(py)?;
            let ignored = repo.call_method1("add_ledger", (&self.chat, &pending))?;
            if ignored.is_truthy()? {
                let versions = history::agent_versions(
                    prepared.getattr("secret")?.extract()?,
                    &ignored,
                    &service_module(py)?.getattr("replace")?,
                )?;
                if !versions.is_empty() {
                    repo.call_method1(
                        "add_ledger",
                        (&self.chat, versions.call_method0("values")?),
                    )?;
                    history::agent_bind_versions(
                        &versions,
                        prepared.getattr("blocks")?.cast::<PyList>()?,
                    )?;
                }
            }
            pending.call_method0("clear")?;
            Ok(())
        };
        if !attempt(py, "request_ledger", write())? {
            prepared.setattr("journal_error", true)?;
            prepared.setattr("request_journal_error", true)?;
        }
        Ok(())
    }

    fn record(&self, py: Python<'_>, stream: &Obj<'_>) -> PyResult<()> {
        self.service.bind(py).call_method1(
            "_record",
            (
                self.proto.bind(py),
                &self.chat,
                &self.conversation,
                self.prepared.bind(py),
                stream,
            ),
        )?;
        Ok(())
    }

    fn restored(&self, py: Python<'_>, stream: &Obj<'_>) -> PyResult<()> {
        // Tool-only replies have no text counters. Interrupted streams do
        // contribute the portion already delivered to the agent.
        let counts = stream.getattr("budget")?.call_method0("counters")?;
        if !counts.is_none() {
            let fields = counts.cast::<PyDict>()?.copy()?;
            fields.set_item("provider", self.access.bind(py).getattr("id")?)?;
            fields.set_item("model", self.audit.bind(py).as_any().get_item("model")?)?;
            fields.set_item(
                "label_style",
                self.prepared
                    .bind(py)
                    .getattr("state")?
                    .getattr("label_style")?,
            )?;
            fields.set_item("source", "agent")?;
            self.audit(py, "restore", &fields)?;
        }
        Ok(())
    }

    fn limit<T>(&self, py: Python<'_>, message: &str) -> PyResult<T> {
        self.status(py, 502, "response_limit")?;
        reject(
            self.service.bind(py),
            self.call.bind(py),
            Some(&self.chat),
            502,
            "response_limit",
            message,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new<'py>(
        service: Obj<'py>,
        call: Obj<'py>,
        proto: Obj<'py>,
        chat: String,
        conversation: String,
        access: Obj<'py>,
        prepared: Obj<'py>,
        started: Instant,
        request: String,
        elapsed: usize,
    ) -> PyResult<Self> {
        let key = call.getattr("key")?.getattr("id")?.extract()?;
        let model = call
            .getattr("body")?
            .call_method1("get", ("model", ""))?
            .str()?
            .extract()?;
        let audit = wire::agent_send_audit(
            (key, access.getattr("id")?.extract()?, model),
            prepared.getattr("new")?.extract()?,
            prepared.getattr("repeated")?.cast()?,
            prepared.getattr("withheld")?.cast()?,
            prepared.getattr("replaced")?.cast()?,
            elapsed,
        )?;
        Ok(Self {
            service: service.unbind(),
            call: call.unbind(),
            proto: proto.unbind(),
            chat,
            conversation,
            access: access.unbind(),
            prepared: prepared.unbind(),
            audit: audit.cast_into::<PyDict>()?.unbind(),
            started,
            request,
        })
    }

    fn responded(&self, py: Python<'_>, status: u16, elapsed: usize) -> PyResult<(bool, bool)> {
        self.prepared.bind(py).setattr("delivery", "responded")?;
        self.remember_sent(py)?;
        self.audit.bind(py).set_item("ms_upstream", elapsed)?;
        let call = self.call.bind(py);
        let passthrough = status >= 300
            || call
                .getattr("path")?
                .extract::<&str>()?
                .ends_with("/count_tokens");
        let read = passthrough || !field(&call.getattr("body")?, "stream")?.is_truthy()?;
        Ok((passthrough, read))
    }

    fn failure(&self, py: Python<'_>, exc: &Obj<'_>, elapsed: usize) -> PyResult<()> {
        let module = service_module(py)?;
        let egress = module.getattr("egress")?;
        if exc.is_instance(&module.getattr("cloud")?.getattr("LeakDetected")?)? {
            return prepare::leak(
                self.service.bind(py),
                self.call.bind(py),
                &self.chat,
                "leak_egress",
                exc.getattr("count")?.extract()?,
            );
        }
        if exc.is_instance(&egress.getattr("ProviderLimit")?)? {
            return self.limit(py, "превышен предел размера ответа провайдера");
        }
        let prepared = self.prepared.bind(py);
        if exc.is_instance(&module.getattr("ProviderError")?)?
            && prepared.getattr("delivery")?.eq("not_sent")?
        {
            prepared.setattr("delivery", exc.getattr("delivery")?)?;
        }
        // Unknown delivery is not safe to retry as if the request never left.
        if !prepared.getattr("delivery")?.eq("not_sent")? {
            self.remember_sent(py)?;
        }
        self.audit.bind(py).set_item("ms_upstream", elapsed)?;
        if exc.is_instance(&egress.getattr("ProviderTimeout")?)? {
            self.status(py, 504, "")?;
            error(
                py,
                504,
                "api_error",
                "provider_timeout",
                "провайдер не ответил вовремя",
            )
        } else {
            self.status(py, 502, "")?;
            error(
                py,
                502,
                "api_error",
                "provider_unavailable",
                "провайдер недоступен",
            )
        }
    }

    fn passthrough<'py>(
        &self,
        py: Python<'py>,
        status: u16,
        headers: &Dict<'py>,
        raw: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        self.status(py, status, "")?;
        service_module(py)?
            .getattr("AgentReply")?
            .call1((status, headers.copy()?, raw))
    }

    fn stream<'py>(
        &self,
        py: Python<'py>,
        chat_type: &Obj<'py>,
        guard: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let prepared = self.prepared.bind(py);
        let stream = self.proto.bind(py).call_method1(
            "stream",
            (prepared.getattr("state")?, prepared.getattr("settings")?),
        )?;
        let call = self.call.bind(py);
        if stream.is_instance(chat_type)? {
            let (n, names) = wire::agent_chat_options(call.getattr("body")?.cast()?)?;
            stream.setattr("expected_choices", n)?;
            stream.setattr("tool_names", PyFrozenSet::new(py, names.iter())?)?;
        }
        let access = self.access.bind(py);
        let client = access.getattr("id")?.eq("client")?;
        if client {
            stream.setattr("hold", access.getattr("hold")?)?;
            stream.setattr("links", true)?;
        }
        if client || call.getattr("key")?.getattr("hold_secrets")?.is_truthy()? {
            let guard = guard.call1((prepared.getattr("trusted")?,))?;
            stream.getattr("budget")?.setattr("guard", &guard)?;
            prepared.setattr("guard", guard)?;
        }
        Ok(stream)
    }

    fn complete<'py>(
        &self,
        py: Python<'py>,
        stream: &Obj<'py>,
        status: u16,
        headers: &Dict<'py>,
        raw: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let module = service_module(py)?;
        let parse = || -> PyResult<_> {
            let reply = py.import("json")?.call_method1("loads", (raw,))?;
            let message = stream.call_method1("complete", (&reply,))?;
            Ok((reply, message))
        };
        let (reply, message) = match parse() {
            Ok(pair) => pair,
            Err(err) if err.is_instance(py, &module.getattr("RestoreLimit")?) => {
                return self.limit(py, "превышен предел размера восстановленного ответа");
            }
            Err(err)
                if err.is_instance_of::<PyValueError>(py)
                    || err.is_instance_of::<PyAttributeError>(py)
                    || err.is_instance_of::<PyTypeError>(py)
                    || err.is_instance_of::<PyKeyError>(py) =>
            {
                self.status(py, 502, "")?;
                return error(
                    py,
                    502,
                    "api_error",
                    "provider_response",
                    "провайдер прислал не JSON",
                );
            }
            Err(err) => return Err(err),
        };
        let usage = self.proto.bind(py).call_method1("usage", (reply,))?;
        let prepared = self.prepared.bind(py);
        prepared.setattr("usage", &usage)?;
        if !attempt(py, "ledger", self.record(py, stream))? {
            prepared.setattr("journal_error", true)?;
        }
        self.audit.bind(py).set_item("usage", usage)?;
        let audited = self
            .status(py, status, "")
            .and_then(|_| self.restored(py, stream));
        if !attempt(py, "audit", audited)? {
            prepared.setattr("journal_error", true)?;
        }
        let headers = wire::agent_reply_headers(
            headers,
            false,
            prepared.getattr("journal_error")?.is_truthy()?,
        )?;
        module
            .getattr("AgentReply")?
            .call1((status, headers, agent_json(&message)?))
    }

    fn finish(
        &self,
        py: Python<'_>,
        stream: &Obj<'_>,
        finished: bool,
        usage: &Dict<'_>,
    ) -> PyResult<()> {
        let prepared = self.prepared.bind(py);
        let recorded = attempt(py, "ledger", self.record(py, stream))?;
        let mut reason = if !recorded {
            prepared.setattr("journal_error", true)?;
            "stream_record_failed".to_owned()
        } else if finished {
            String::new()
        } else if stream.hasattr("failure_reason")? {
            stream.getattr("failure_reason")?.extract()?
        } else {
            "stream_interrupted".to_owned()
        };
        prepared.setattr("usage", usage)?;
        let audit = self.audit.bind(py);
        audit.set_item("usage", usage)?;
        audit.set_item("finished", reason.is_empty())?;
        let status = if reason.is_empty() { 200 } else { 502 };
        if !attempt(py, "audit", self.status(py, status, &reason))? {
            reason = "stream_record_failed".to_owned();
        }
        let status = if reason.is_empty() { 200 } else { 502 };
        let receipt = receipts::agent_save_receipt(
            &self.repo(py)?,
            self.call.bind(py),
            self.proto.bind(py),
            &self.chat,
            &self.conversation,
            self.access.bind(py),
            Some(prepared),
            self.started.elapsed().as_millis() as usize,
            status,
            reason,
            Some(&self.request),
        );
        attempt(py, "receipt", receipt)?;
        attempt(py, "restore", self.restored(py, stream))?;
        Ok(())
    }
}

struct Running {
    delivery: AgentDelivery,
    upstream: Py<PyAny>,
    stream: Py<PyAny>,
    active: Py<PyAny>,
}

// The generator and the HTTP cancellation path can race. Extract ownership
// before any callback, so concurrent end() calls never wait on network I/O.
#[pyclass(frozen, module = "_cleaner_core")]
struct End(Mutex<Option<Running>>);

#[pymethods]
impl End {
    fn __call__(&self, py: Python<'_>, finished: bool, usage: &Dict<'_>) -> PyResult<()> {
        let running = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(running) = running else {
            return Ok(());
        };
        let service = running.delivery.service.bind(py);
        let result = attempt(py, "close", running.upstream.bind(py).call_method0("close"))
            .and_then(|_| {
                running
                    .delivery
                    .finish(py, running.stream.bind(py), finished, usage)
            });
        under(service.getattr("_guard")?, || {
            service
                .getattr("_active_receipts")?
                .call_method1("discard", (running.active,))?;
            Ok(())
        })?;
        result
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send<'py>(
    service: &Obj<'py>,
    call: &Obj<'py>,
    proto: &Obj<'py>,
    chat: &str,
    conv: &str,
    access: &Obj<'py>,
    prepared: &Obj<'py>,
    started: Instant,
    request: &str,
) -> PyResult<Obj<'py>> {
    let py = service.py();
    let module = service_module(py)?;
    agent_touch(&service.getattr("repo")?, call, chat, conv, prepared)?;
    let delivery = AgentDelivery::new(
        service.clone(),
        call.clone(),
        proto.clone(),
        chat.to_owned(),
        conv.to_owned(),
        access.clone(),
        prepared.clone(),
        started,
        request.to_owned(),
        started.elapsed().as_millis() as usize,
    )?;
    let sent = Instant::now();
    let elapsed = || sent.elapsed().as_millis() as usize;
    let send = || -> PyResult<_> {
        let options = PyDict::new(py);
        let target = access.getattr("target")?;
        if !target.is_none() {
            options.set_item("target", target)?;
        }
        options.set_item("passed", proto.getattr("passed_back")?)?;
        let upstream = service.call_method(
            "forward",
            (
                prepared.getattr("out")?,
                access.getattr("connection")?,
                prepared.getattr("state")?,
                prepared.getattr("settings")?,
            ),
            Some(&options),
        )?;
        let read = || -> PyResult<_> {
            let status = upstream.getattr("status")?.extract::<u16>()?;
            let (passthrough, read) = delivery.responded(py, status, elapsed())?;
            let raw = if read {
                let options = PyDict::new(py);
                options.set_item("strict", status < 300)?;
                Some(upstream.call_method(
                    "read",
                    (module.getattr("_BODY_BYTES")?,),
                    Some(&options),
                )?)
            } else {
                None
            };
            Ok((status, passthrough, raw))
        };
        let result = read();
        if !matches!(result, Ok((_, _, None))) {
            upstream.call_method0("close")?;
        }
        let (status, passthrough, raw) = result?;
        Ok((upstream, status, passthrough, raw))
    };
    let (upstream, status, passthrough, raw) = match send() {
        Ok(values) => values,
        Err(err)
            if err.is_instance_of::<PyValueError>(py)
                || err.is_instance(py, &module.getattr("ProviderError")?)
                || err.is_instance(py, &module.getattr("cloud")?.getattr("LeakDetected")?) =>
        {
            delivery.failure(py, err.value(py), elapsed())?;
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let headers = upstream.getattr("headers")?.cast_into::<PyDict>()?;
    if let Some(raw) = &raw
        && passthrough
    {
        return delivery.passthrough(py, status, &headers, raw);
    }
    let stream = match delivery.stream(
        py,
        &module.getattr("chat")?.getattr("ChatStream")?,
        &module.getattr("SecretGuard")?,
    ) {
        Ok(stream) => stream,
        Err(err) => {
            if raw.is_none() {
                upstream.call_method0("close")?;
            }
            return Err(err);
        }
    };
    if let Some(raw) = raw {
        return delivery.complete(py, &stream, status, &headers, &raw);
    }
    let headers = wire::agent_reply_headers(
        &headers,
        true,
        prepared.getattr("journal_error")?.is_truthy()?,
    )?;
    let active = (chat, request, call.getattr("key")?.getattr("id")?)
        .into_pyobject(py)?
        .into_any();
    let end = Bound::new(
        py,
        End(Mutex::new(Some(Running {
            delivery,
            upstream: upstream.clone().unbind(),
            stream: stream.clone().unbind(),
            active: active.clone().unbind(),
        }))),
    )?;
    under(service.getattr("_guard")?, || {
        service
            .getattr("_active_receipts")?
            .call_method1("add", (active,))?;
        Ok(())
    })?;
    let reply = service.call_method1("_stream_reply", (proto, headers, upstream, stream, &end));
    if reply.is_err() {
        end.get().__call__(py, false, &PyDict::new(py))?;
    }
    reply
}

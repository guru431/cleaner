//! Bind the protocol once, including header allowlists and journal conventions.
//! Every operation on a block uses its original decoded node (including large
//! integers) and the same wire format as the request's final leak check.
use super::*;
use pyo3::types::PyFrozenSet;

#[pyfunction]
pub(super) fn agent_marker(reason: &str) -> String {
    format!("[Cleaner: блок не передан — {reason}]")
}

struct Headers {
    allowed: &'static [&'static str],
    subscription: &'static [&'static str],
    reply: &'static [&'static str],
    session: &'static str,
}

impl Protocol {
    fn headers(self) -> Headers {
        match self {
            Self::Anthropic => Headers {
                allowed: &[
                    "anthropic-version",
                    "anthropic-beta",
                    "content-type",
                    "accept",
                    "x-claude-code-session-id",
                    "x-claude-code-agent-id",
                    "x-claude-code-parent-agent-id",
                ],
                subscription: &["authorization", "user-agent", "x-app"],
                reply: &["content-type", "request-id", "retry-after"],
                session: "x-claude-code-session-id",
            },
            Self::Chat => Headers {
                allowed: &["content-type", "accept", "x-session-affinity"],
                subscription: &[],
                reply: &["content-type", "x-request-id", "retry-after"],
                session: "x-session-affinity",
            },
            // Never forward x-codex-* by prefix. In particular turn metadata
            // can contain the working directory. Code mode needs the lite flag.
            Self::Responses => Headers {
                allowed: &[
                    "session-id",
                    "thread-id",
                    "x-client-request-id",
                    "originator",
                    "x-openai-subagent",
                    "x-oai-attestation",
                    "openai-beta",
                    "accept",
                    "content-type",
                    "x-codex-beta-features",
                    "x-codex-window-id",
                    "x-codex-turn-state",
                    "x-openai-internal-codex-responses-lite",
                ],
                subscription: &[
                    "authorization",
                    "chatgpt-account-id",
                    "user-agent",
                    "x-openai-fedramp",
                ],
                reply: &[
                    "content-type",
                    "x-codex-turn-state",
                    "openai-model",
                    "x-reasoning-included",
                    "x-models-etag",
                    "x-request-id",
                    "retry-after",
                ],
                session: "session-id",
            },
        }
    }
}

#[pyclass(frozen, module = "_cleaner_core")]
struct AgentProtocol {
    proto: Protocol,
    #[pyo3(get)]
    name: String,
    #[pyo3(get)]
    stream: Py<PyAny>,
    unit: Py<PyAny>,
    media: Py<PyString>,
}

#[pymethods]
impl AgentProtocol {
    #[new]
    fn new(
        py: Python<'_>,
        name: String,
        unit: Py<PyAny>,
        stream: Py<PyAny>,
        media: &str,
    ) -> PyResult<Self> {
        Ok(Self {
            proto: Protocol::parse(&name)?,
            name,
            stream,
            unit,
            media: PyString::new(py, &agent_marker(media)).unbind(),
        })
    }

    #[getter]
    fn provider_protocol(&self) -> &str {
        if self.proto == Protocol::Chat {
            "openai"
        } else {
            &self.name
        }
    }

    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        PyFrozenSet::new(py, self.proto.headers().allowed)
    }

    #[getter]
    fn header_prefixes<'py>(&self, py: Python<'py>) -> Bound<'py, PyTuple> {
        PyTuple::empty(py)
    }

    #[getter]
    fn subscription_headers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyFrozenSet>> {
        PyFrozenSet::new(py, self.proto.headers().subscription)
    }

    #[getter]
    fn passed_back<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.proto.headers().reply)
    }

    #[getter]
    fn session_header(&self) -> &'static str {
        self.proto.headers().session
    }

    fn units<'py>(&self, body: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
        let py = body.py();
        let units = PyList::empty(py);
        for unit in walk::units(self.proto, body)? {
            units.append(self.unit.bind(py).call1((
                walk::path(py, &unit.path)?,
                unit.role,
                unit.kind,
                unit.node,
            ))?)?;
        }
        Ok(units)
    }

    fn first_user<'py>(&self, body: &Dict<'py>) -> PyResult<Option<Obj<'py>>> {
        walk::agent_first(body, self.proto == Protocol::Responses)
    }

    fn structural<'py>(&self, body: &Dict<'py>) -> PyResult<Bound<'py, PyList>> {
        coverage::agent_structural(&self.name, body)
    }

    fn sanitize_unit<'py>(&self, unit: &Obj<'py>, clean: &Obj<'py>) -> PyResult<Obj<'py>> {
        clean::agent_sanitize(
            &self.name,
            unit.getattr("kind")?.extract()?,
            &unit.getattr("node")?,
            clean,
            self.media.bind(unit.py()).as_any(),
        )
    }

    fn contains_media(&self, unit: &Obj<'_>) -> PyResult<bool> {
        clean::agent_contains_media(
            &self.name,
            unit.getattr("kind")?.extract()?,
            &unit.getattr("node")?,
        )
    }

    fn is_model_block(&self, unit: &Obj<'_>) -> PyResult<bool> {
        Ok(unit.getattr("role")?.eq("assistant")?
            && matches!(
                unit.getattr("kind")?.extract::<&str>()?,
                "text" | "tool_use" | "reasoning"
            ))
    }

    fn model_kind(&self, node: &Obj<'_>) -> PyResult<String> {
        history::agent_model_kind(&self.name, node)
    }

    #[pyo3(signature=(body,replaced,keep=None))]
    fn rebuild<'py>(
        &self,
        body: &Dict<'py>,
        replaced: &Dict<'py>,
        keep: Option<Vec<String>>,
    ) -> PyResult<Dict<'py>> {
        let responses = self.proto == Protocol::Responses;
        let keep = keep.unwrap_or_else(|| {
            if responses {
                vec!["id".into(), "status".into()]
            } else {
                vec!["cache_control".into()]
            }
        });
        walk::agent_rebuild(body, replaced, keep, responses)
    }

    fn add_instruction<'py>(&self, body: &Dict<'py>, text: &Obj<'py>) -> PyResult<Dict<'py>> {
        walk::agent_instruction(&self.name, body, text)
    }

    fn placeholder<'py>(&self, unit: &Obj<'py>, reason: &str) -> PyResult<Obj<'py>> {
        let path = unit.getattr("path")?;
        clean::agent_placeholder(
            &self.name,
            unit.getattr("kind")?.extract()?,
            &unit.getattr("node")?,
            &text(unit.py(), &agent_marker(reason)),
            unit.getattr("role")?.eq("params")?,
            path.len()? == 2 && path.get_item(0)?.eq("input")?,
        )
    }

    fn sse<'py>(&self, event: &Obj<'py>) -> PyResult<Bound<'py, PyBytes>> {
        agent_sse(event, self.proto != Protocol::Chat)
    }

    fn end<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(
            py,
            if self.proto == Protocol::Chat {
                b"data: [DONE]\n\n"
            } else {
                b""
            },
        )
    }

    fn error_event<'py>(&self, py: Python<'py>, message: &str) -> PyResult<Obj<'py>> {
        self.proto.error(py, message)
    }

    fn usage<'py>(&self, event: &Obj<'py>) -> PyResult<Dict<'py>> {
        self.proto.usage(event)
    }

    fn ledger_node<'py>(&self, role: &str, kind: &str, node: &Obj<'py>) -> PyResult<Obj<'py>> {
        if self.proto == Protocol::Responses {
            history::agent_ledger_node(role, kind, node)
        } else {
            Ok(node.clone())
        }
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentProtocol>()?;
    export!(m, agent_marker);
    Ok(())
}

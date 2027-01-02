//! Borrow the decoded JSON tree in place. Insertion order matters on the wire and
//! for detector callbacks, and tool arguments may contain integers larger than u64.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple},
};

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

// Other threads can be inside Python callbacks. Release the GIL while
// waiting for a shared service, DNS, client or response lock.
fn locked<'a, T>(
    py: Python<'_>,
    mutex: &'a std::sync::Mutex<T>,
) -> PyResult<std::sync::MutexGuard<'a, T>> {
    use pyo3::sync::MutexExt;
    mutex
        .lock_py_attached(py)
        .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("недоступно состояние шлюза"))
}

fn invalid(reason: &'static str) -> PyErr {
    PyValueError::new_err(reason)
}

// Request bodies are already limited to 64 levels. Embedded tool arguments
// and provider payloads can add further nesting without traversing that check.
fn bounded(depth: usize) -> PyResult<()> {
    if depth > 128 {
        return Err(invalid("nested JSON"));
    }
    Ok(())
}

fn member<'py>(obj: &Obj<'py>, key: &str) -> PyResult<Option<Obj<'py>>> {
    match obj.cast::<PyDict>() {
        Ok(d) => d.get_item(key),
        Err(_) => Ok(None),
    }
}

fn field<'py>(obj: &Obj<'py>, key: &str) -> PyResult<Obj<'py>> {
    Ok(member(obj, key)?.unwrap_or_else(|| obj.py().None().into_bound(obj.py())))
}

fn tag<'py>(obj: &Obj<'py>) -> PyResult<Obj<'py>> {
    field(obj, "type")
}

fn label<'a>(obj: &'a Obj<'_>) -> PyResult<&'a str> {
    if obj.is_instance_of::<PyString>() {
        obj.extract()
    } else {
        Ok("")
    }
}

fn rows<'py>(obj: &Obj<'py>) -> impl Iterator<Item = Obj<'py>> {
    obj.cast::<PyList>()
        .ok()
        .into_iter()
        .flat_map(|list| list.iter())
}

fn text<'py>(py: Python<'py>, value: &str) -> Obj<'py> {
    PyString::new(py, value).into_any()
}

macro_rules! record {
    ($py:expr, $($key:expr => $val:expr),+ $(,)?) => {{
        let d = PyDict::new($py);
        $(d.set_item($key, $val)?;)+
        d.into_any()
    }};
}

fn block<'py>(kind: &str, value: &Obj<'py>) -> PyResult<Obj<'py>> {
    Ok(record!(value.py(), "type" => kind, "text" => value))
}

fn without<'py>(value: &Obj<'py>, keys: &[&str]) -> PyResult<Obj<'py>> {
    let Ok(node) = value.cast::<PyDict>() else {
        return Ok(value.clone());
    };
    let out = node.copy()?;
    for &key in keys {
        if out.contains(key)? {
            out.del_item(key)?
        }
    }
    Ok(out.into_any())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Anthropic,
    Chat,
    Responses,
}

impl Protocol {
    fn parse(name: &str) -> PyResult<Self> {
        match name {
            "anthropic" => Ok(Self::Anthropic),
            "chat" => Ok(Self::Chat),
            "responses" => Ok(Self::Responses),
            _ => Err(invalid("protocol")),
        }
    }

    fn result_field(self) -> &'static str {
        if self == Self::Responses {
            "output"
        } else {
            "content"
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Ledger,
    Sorted,
    Sse,
    Arguments,
}

impl Format {
    fn encode(self, node: &Obj<'_>) -> PyResult<Vec<u8>> {
        let mut bytes = vec![];
        self.write(&mut bytes, node, 0)?;
        Ok(bytes)
    }

    fn write(self, buf: &mut Vec<u8>, node: &Obj<'_>, depth: usize) -> PyResult<()> {
        bounded(depth)?;
        let quoted = |bytes: &mut Vec<u8>, s: &str| {
            serde_json::to_writer(bytes, s).map_err(|_| invalid("string"))
        };
        let comma: &[u8] = if self == Self::Arguments { b", " } else { b"," };
        if let Ok(d) = node.cast::<PyDict>() {
            buf.push(b'{');
            let mut entries = Vec::with_capacity(d.len());
            for (key, value) in d.iter() {
                let key = key.extract::<String>()?;
                if depth == 0 && self == Self::Ledger && key == "cache_control" {
                    continue;
                }
                entries.push((key, value))
            }
            if matches!(self, Self::Ledger | Self::Sorted) {
                entries.sort_unstable_by(|a, b| a.0.cmp(&b.0))
            }
            for (i, (key, value)) in entries.iter().enumerate() {
                if i != 0 {
                    buf.extend(comma)
                }
                quoted(buf, key)?;
                buf.push(b':');
                if self == Self::Arguments {
                    buf.push(b' ')
                }
                self.write(buf, value, depth + 1)?;
            }
            buf.push(b'}');
        } else if node.is_instance_of::<PyList>() || node.is_instance_of::<PyTuple>() {
            buf.push(b'[');
            for (i, v) in node.try_iter()?.enumerate() {
                if i != 0 {
                    buf.extend(comma)
                }
                self.write(buf, &v?, depth + 1)?;
            }
            buf.push(b']');
        } else if node.is_instance_of::<PyString>() {
            quoted(buf, node.extract()?)?;
        } else if node.is_none() {
            buf.extend(b"null");
        } else if node.is_instance_of::<PyBool>() {
            if node.is_truthy()? {
                buf.extend(b"true")
            } else {
                buf.extend(b"false")
            }
        } else if node.is_instance_of::<PyInt>() || node.is_instance_of::<PyFloat>() {
            // Keep Python's exponent notation and arbitrary-precision integers so
            // that existing HMACs remain valid, including across mode switches.
            let repr = node.repr()?;
            let s = match repr.to_str()? {
                "nan" => "NaN",
                "inf" => "Infinity",
                "-inf" => "-Infinity",
                v => v,
            };
            buf.extend(s.as_bytes());
        } else {
            return Err(invalid("JSON type"));
        }
        Ok(())
    }
}

fn arguments<'py>(value: &Obj<'py>) -> PyResult<Obj<'py>> {
    let bytes = Format::Arguments.encode(value)?;
    Ok(text(
        value.py(),
        std::str::from_utf8(&bytes).map_err(|_| invalid("arguments"))?,
    ))
}

#[pyfunction]
fn agent_canonical<'py>(node: &Obj<'py>) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(node.py(), &Format::Ledger.encode(node)?))
}

pub(crate) fn encode_json(node: &Obj<'_>) -> PyResult<Vec<u8>> {
    Format::Sse.encode(node)
}

#[pyfunction]
fn agent_json<'py>(node: &Obj<'py>) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(node.py(), &encode_json(node)?))
}

fn event_name(event: &Obj<'_>) -> PyResult<String> {
    let name = member(event, "type")?;
    let name = match &name {
        Some(v) => v
            .extract::<&str>()
            .map_err(|_| invalid("invalid event name"))?,
        None => "message",
    };
    if name.contains(['\n', '\r']) {
        return Err(invalid("invalid event name"));
    }
    Ok(name.to_owned())
}

#[pyfunction]
fn agent_sse<'py>(event: &Obj<'py>, named: bool) -> PyResult<Bound<'py, PyBytes>> {
    let mut out = vec![];
    if named {
        let name = event_name(event)?;
        out.extend(b"event: ");
        out.extend(name.as_bytes());
        out.push(b'\n');
    }
    out.extend(b"data: ");
    Format::Sse.write(&mut out, event, 0)?;
    out.extend(b"\n\n");
    Ok(PyBytes::new(event.py(), &out))
}

#[pyfunction]
fn agent_usage<'py>(usage: &Obj<'py>, names: &Dict<'py>) -> PyResult<Dict<'py>> {
    let out = PyDict::new(usage.py());
    for (name, short) in names.iter() {
        let mut value = usage.clone();
        for step in name.extract::<&str>()?.split('.') {
            value = field(&value, step)?;
        }
        if value.is_exact_instance_of::<PyInt>() {
            out.set_item(short, value)?;
        }
    }
    Ok(out)
}

macro_rules! export {
    ($module:expr, $($func:ident),+ $(,)?) => {
        $($module.add_function(wrap_pyfunction!($func, $module)?)?;)+
    };
}

#[path = "gateway_access.rs"]
mod access;
#[path = "gateway_anthropic.rs"]
mod anthropic;
#[path = "gateway_body.rs"]
mod body;
#[path = "gateway_check.rs"]
mod check;
#[path = "gateway_clean.rs"]
mod clean;
#[path = "gateway_coverage.rs"]
mod coverage;
#[path = "gateway_delivery.rs"]
mod delivery;
#[path = "gateway_delta.rs"]
mod delta;
#[path = "gateway_egress.rs"]
mod egress;
#[path = "gateway_endpoints.rs"]
mod endpoints;
#[path = "gateway_frames.rs"]
mod frames;
#[path = "gateway_history.rs"]
mod history;
#[path = "gateway_local.rs"]
mod local;
#[path = "gateway_oidc.rs"]
mod oidc;
#[path = "gateway_openai.rs"]
mod openai;
#[path = "gateway_pool.rs"]
mod pool;
#[path = "gateway_prepare.rs"]
mod prepare;
#[path = "gateway_protocol.rs"]
mod protocol;
#[path = "gateway_receipts.rs"]
mod receipts;
#[path = "gateway_request.rs"]
mod request;
#[path = "gateway_restoration.rs"]
mod restoration;
#[path = "gateway_service.rs"]
mod service;
#[path = "gateway_session.rs"]
mod session;
#[path = "gateway_tools.rs"]
mod tools;
#[path = "gateway_transport.rs"]
mod transport;
#[path = "gateway_upstream.rs"]
mod upstream;
#[path = "gateway_walk.rs"]
mod walk;
#[path = "gateway_watch.rs"]
mod watch;
#[path = "gateway_wire.rs"]
mod wire;

pub(crate) use {access::agent_model_names, body::agent_call, receipts::agent_sent};

type Envelope<'py> = (
    String,
    Bound<'py, PyTuple>,
    Bound<'py, PyBytes>,
    Bound<'py, PyTuple>,
);

// Only the pipeline constructs the egress object. Return the exact wire
// representation together with the strings that must pass SEC-2.
#[pyfunction]
fn agent_envelope<'py>(
    path: &str,
    query: &str,
    headers: Vec<crate::exchange::Header>,
    filters: (std::collections::HashSet<String>, Vec<String>),
    body: &Dict<'py>,
    checked: &Obj<'py>,
    coverage: (&str, Vec<String>),
) -> PyResult<Envelope<'py>> {
    let py = body.py();
    let (allowed, prefixes) = filters;
    let headers = crate::exchange::kept(headers, &allowed, &prefixes);
    let (query, transport) = crate::exchange::transport(query, &headers, path)
        .ok_or_else(|| PyValueError::new_err("unsupported_query"))?;
    let raw = agent_json(body)?;
    let (protocol, frozen) = coverage;
    let fields = py
        .get_type::<PyList>()
        .call1((checked,))?
        .cast_into::<PyList>()?;
    if !protocol.is_empty() {
        let body_fields = coverage::agent_checked(body, protocol, frozen)?;
        fields.call_method1("extend", (body_fields,))?;
    }
    for field in transport {
        fields.append(field)?;
    }
    Ok((query, PyTuple::new(py, headers)?, raw, fields.to_tuple()))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(agent_envelope, m)?)?;
    export!(m, agent_canonical, agent_json, agent_sse, agent_usage);
    access::register(m)?;
    body::register(m)?;
    walk::register(m)?;
    wire::register(m)?;
    coverage::register(m)?;
    delta::register(m)?;
    clean::register(m)?;
    transport::register(m)?;
    upstream::register(m)?;
    egress::register(m)?;
    frames::register(m)?;
    history::register(m)?;
    local::register(m)?;
    session::register(m)?;
    check::register(m)?;
    prepare::register(m)?;
    protocol::register(m)?;
    receipts::register(m)?;
    request::register(m)?;
    restoration::register(m)?;
    service::register(m)?;
    m.add_class::<pool::AgentPool>()?;
    endpoints::register(m)?;
    watch::register(m)?;
    oidc::register(m)?;
    tools::register(m)?;
    anthropic::register(m)?;
    openai::register(m)?;
    Ok(())
}

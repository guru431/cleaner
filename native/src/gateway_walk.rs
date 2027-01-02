//! Split the three protocols into ledger units and apply replacements to a
//! copy of the input. Signed content is kept separate from editable summaries.
use super::*;
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Step {
    Key(String),
    Index(usize),
}
impl From<&str> for Step {
    fn from(s: &str) -> Self {
        Self::Key(s.to_owned())
    }
}
impl From<usize> for Step {
    fn from(i: usize) -> Self {
        Self::Index(i)
    }
}
pub(super) type Path = Vec<Step>;

// Public protocol adapters and the journal use the same immutable view.
// The node remains a reference to the original insertion-ordered JSON tree.
#[pyclass(frozen, get_all, name = "Unit", module = "cleaner.core.agent.walk")]
pub(super) struct AgentUnit {
    pub path: Py<PyTuple>,
    pub role: String,
    pub kind: String,
    pub node: Py<PyAny>,
}

#[pymethods]
impl AgentUnit {
    #[new]
    pub fn new(path: Py<PyTuple>, role: String, kind: String, node: Py<PyAny>) -> Self {
        Self {
            path,
            role,
            kind,
            node,
        }
    }

    #[getter]
    fn keyed(&self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.key(py)?.is_some())
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.role == other.role
            && self.kind == other.kind
            && self.path.bind(py).eq(other.path.bind(py))?
            && self.node.bind(py).eq(other.node.bind(py))?)
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        (&self.path, &self.role, &self.kind, &self.node)
            .into_pyobject(py)?
            .hash()
    }
}

impl AgentUnit {
    pub fn key<'py>(&self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        if self.kind != "other" {
            return Ok(None);
        }
        let last = self.path.bind(py).as_any().get_item(-1)?;
        Ok(last.is_instance_of::<PyString>().then_some(last))
    }
}

pub(super) fn path<'py>(py: Python<'py>, steps: &[Step]) -> PyResult<Bound<'py, PyTuple>> {
    let parts: Vec<_> = steps
        .iter()
        .map(|s| match s {
            Step::Key(k) => text(py, k),
            Step::Index(i) => i.into_pyobject(py).unwrap().into_any(),
        })
        .collect();
    PyTuple::new(py, parts)
}

pub(super) struct Unit<'py> {
    pub path: Path,
    pub role: String,
    pub kind: &'static str,
    pub node: Obj<'py>,
}

impl<'py> Unit<'py> {
    fn new(path: Path, role: &str, kind: &'static str, node: Obj<'py>) -> Self {
        Self {
            path,
            role: role.to_owned(),
            kind,
            node,
        }
    }
    pub fn keyed(&self) -> Option<&str> {
        if self.kind == "other"
            && let Some(Step::Key(key)) = self.path.last()
        {
            Some(key)
        } else {
            None
        }
    }
    pub fn group(&self) -> Option<&[Step]> {
        if self.role == "user"
            && self.kind == "text"
            && let [.., Step::Key(key), Step::Index(_)] = self.path.as_slice()
            && key == "content"
        {
            return Some(&self.path[..self.path.len() - 1]);
        }
        None
    }
}

impl Protocol {
    pub(super) fn parameter(self, key: &str) -> bool {
        match self {
            Self::Anthropic => matches!(
                key,
                "metadata"
                    | "tool_choice"
                    | "max_tokens"
                    | "stream"
                    | "temperature"
                    | "top_p"
                    | "top_k"
                    | "stop_sequences"
                    | "thinking"
                    | "context_management"
                    | "output_config"
                    | "service_tier"
                    | "container"
            ),
            Self::Chat => matches!(
                key,
                "model"
                    | "stream"
                    | "stream_options"
                    | "temperature"
                    | "top_p"
                    | "max_tokens"
                    | "max_completion_tokens"
                    | "tool_choice"
                    | "parallel_tool_calls"
                    | "response_format"
                    | "reasoning_effort"
                    | "metadata"
                    | "user"
                    | "seed"
                    | "stop"
                    | "n"
            ),
            Self::Responses => matches!(
                key,
                "model"
                    | "stream"
                    | "store"
                    | "include"
                    | "reasoning"
                    | "text"
                    | "tool_choice"
                    | "parallel_tool_calls"
                    | "prompt_cache_key"
                    | "service_tier"
                    | "stream_options"
                    | "max_output_tokens"
                    | "metadata"
                    | "previous_response_id"
                    | "truncation"
                    | "user"
            ),
        }
    }

    fn envelope(self, key: &str) -> bool {
        match self {
            Self::Anthropic => matches!(key, "model" | "system" | "messages" | "tools"),
            Self::Chat => matches!(key, "messages" | "tools"),
            Self::Responses => matches!(key, "instructions" | "input" | "tools"),
        }
    }

    pub(super) fn media(self, node: &Obj<'_>) -> PyResult<bool> {
        let t = tag(node)?;
        let kind = label(&t)?;
        Ok(match self {
            Self::Anthropic => {
                matches!(kind, "image" | "document" | "file")
                    || matches!(label(&tag(&field(node, "source")?)?)?, "base64" | "url")
            }
            Self::Chat => matches!(kind, "image_url" | "input_audio" | "file"),
            Self::Responses => matches!(kind, "input_image" | "input_file" | "input_audio"),
        })
    }

    pub(super) fn part(self, node: &Obj<'_>) -> PyResult<&'static str> {
        if self.media(node)? {
            return Ok("media");
        }
        let t = tag(node)?;
        let kind = label(&t)?;
        let is_text = if self == Self::Responses {
            matches!(kind, "input_text" | "output_text")
        } else {
            kind == "text"
        };
        if is_text && field(node, "text")?.is_instance_of::<PyString>() {
            return Ok("text");
        }
        Ok(if self == Self::Anthropic {
            match kind {
                "tool_use" => "tool_use",
                "tool_result" => "tool_result",
                "thinking" | "redacted_thinking" | "server_tool_use" | "web_search_tool_result" => {
                    "opaque"
                }
                _ => "other",
            }
        } else {
            "other"
        })
    }
}

pub(super) fn response_call(kind: &str) -> bool {
    matches!(
        kind,
        "function_call" | "custom_tool_call" | "local_shell_call"
    )
}
pub(super) fn opaque(kind: &str) -> bool {
    matches!(
        kind,
        "reasoning"
            | "compaction"
            | "context_compaction"
            | "web_search_call"
            | "image_generation_call"
    )
}

#[pyfunction(name = "agent_parsed")]
pub(super) fn parsed<'py>(raw: Obj<'py>) -> PyResult<Obj<'py>> {
    if !raw.is_instance_of::<PyString>() {
        return Ok(raw);
    }
    // Use the same decoder as the API for arbitrary-size JSON integers and
    // repeated keys. Invalid or scalar arguments are cleaned as literal text.
    match raw.py().import("json")?.call_method1("loads", (&raw,)) {
        Ok(v) if v.is_instance_of::<PyDict>() || v.is_instance_of::<PyList>() => Ok(v),
        Ok(_) => Ok(raw),
        Err(e) if e.is_instance_of::<PyValueError>(raw.py()) => Ok(raw),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn agent_part(node: &Obj<'_>) -> PyResult<&'static str> {
    Protocol::Anthropic.part(node)
}

#[pyfunction]
fn agent_bare<'py>(node: &Obj<'py>) -> PyResult<Obj<'py>> {
    without(node, &["cache_control"])
}

#[pyfunction]
fn agent_text_block<'py>(text: &Obj<'py>) -> PyResult<Obj<'py>> {
    block("text", text)
}

#[pyfunction]
fn agent_is_media(block: &Obj<'_>) -> PyResult<bool> {
    Ok(agent_part(block)? == "media")
}

#[pyfunction]
fn agent_call_node<'py>(call: Obj<'py>) -> PyResult<Obj<'py>> {
    let function = field(&call, "function")?;
    let Ok(data) = function.cast::<PyDict>() else {
        return Ok(call);
    };
    let node = call.cast::<PyDict>()?.copy()?;
    let parsed_function = data.copy()?;
    parsed_function.set_item("arguments", parsed(field(&function, "arguments")?)?)?;
    node.set_item("function", parsed_function)?;
    Ok(node.into_any())
}

#[pyfunction]
pub(super) fn agent_function_name<'py>(node: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
    Ok(member(&field(node, "function")?, "name")?.filter(|v| v.is_instance_of::<PyString>()))
}

fn extra<'py>(
    out: &mut Vec<Unit<'py>>,
    prefix: &[Step],
    role: &str,
    d: &Dict<'py>,
    skip: &[&str],
) -> PyResult<()> {
    for (key, value) in d.iter() {
        let key = key.extract::<&str>()?;
        if !skip.contains(&key) {
            let mut path = prefix.to_vec();
            path.push(key.into());
            out.push(Unit::new(path, role, "other", value));
        }
    }
    Ok(())
}

fn content<'py>(
    out: &mut Vec<Unit<'py>>,
    proto: Protocol,
    path: Path,
    role: &str,
    input: Obj<'py>,
    system: bool,
) -> PyResult<()> {
    if input.is_instance_of::<PyString>() {
        out.push(Unit::new(path, role, "text", block("text", &input)?));
    } else if let Ok(parts) = input.cast::<PyList>() {
        for (i, node) in parts.iter().enumerate() {
            let mut here = path.clone();
            here.push(i.into());
            let kind = if system
                && label(&field(&node, "text")?)?.starts_with("x-anthropic-billing-header:")
            {
                "opaque"
            } else {
                proto.part(&node)?
            };
            out.push(Unit::new(
                here,
                role,
                kind,
                without(&node, &["cache_control"])?,
            ));
        }
    } else if proto == Protocol::Anthropic || !input.is_none() {
        out.push(Unit::new(path, role, "other", input));
    }
    Ok(())
}

fn tools<'py>(
    out: &mut Vec<Unit<'py>>,
    proto: Protocol,
    prefix: &[Step],
    node: &Obj<'py>,
) -> PyResult<()> {
    for (i, tool) in rows(&field(node, "tools")?).enumerate() {
        let mut path = prefix.to_vec();
        path.extend(["tools".into(), i.into()]);
        let tool = if proto == Protocol::Anthropic {
            without(&tool, &["cache_control"])?
        } else {
            tool
        };
        out.push(Unit::new(path, "tools", "tool_def", tool));
    }
    Ok(())
}

fn item<'py>(
    out: &mut Vec<Unit<'py>>,
    proto: Protocol,
    path: Path,
    node: Obj<'py>,
) -> PyResult<()> {
    let Ok(d) = node.cast::<PyDict>() else {
        out.push(Unit::new(path, "user", "other", node));
        return Ok(());
    };
    if proto == Protocol::Responses {
        let t = tag(&node)?;
        let kind = label(&t)?;
        if kind != "message" && !(t.is_none() && d.contains("role")?) {
            if response_call(kind) {
                let call = without(&node, &["id", "status"])?;
                if let Some(raw) = d.get_item("arguments")? {
                    call.set_item("arguments", parsed(raw)?)?
                }
                out.push(Unit::new(path, "assistant", "tool_use", call));
            } else if matches!(
                kind,
                "function_call_output" | "custom_tool_call_output" | "local_shell_call_output"
            ) {
                out.push(Unit::new(
                    path,
                    "tool",
                    "tool_result",
                    without(&node, &["id", "status"])?,
                ));
            } else if opaque(kind) {
                let value = if field(&node, "content")?.is_none() {
                    without(&node, &["content"])?
                } else {
                    d.copy()?.into_any()
                };
                out.push(Unit::new(path.clone(), "assistant", "opaque", value));
                if kind == "reasoning"
                    && let Some(summary) = d.get_item("summary")?
                    && summary.is_truthy()?
                {
                    let mut sub = path;
                    sub.push("summary".into());
                    out.push(Unit::new(sub, "assistant", "reasoning", summary));
                }
            } else if kind == "additional_tools" {
                tools(out, proto, &path, &node)?;
                extra(out, &path, "tools", d, &["type", "id", "role", "tools"])?;
            } else {
                out.push(Unit::new(path, "user", "other", node));
            }
            return Ok(());
        }
    }
    let raw = d.get_item("role")?.map(|v| v.str()).transpose()?;
    let role = raw
        .as_ref()
        .map(PyStringMethods::to_str)
        .transpose()?
        .unwrap_or("");
    if proto == Protocol::Chat && role == "tool" {
        out.push(Unit::new(path, "tool", "tool_result", node));
        return Ok(());
    }
    let mut here = path.clone();
    here.push("content".into());
    content(out, proto, here, role, field(&node, "content")?, false)?;
    let skip: &[&str] = match proto {
        Protocol::Chat => {
            for (i, call) in rows(&field(&node, "tool_calls")?).enumerate() {
                let mut here = path.clone();
                here.extend(["tool_calls".into(), i.into()]);
                let value = agent_call_node(call)?;
                out.push(Unit::new(here, role, "tool_use", value));
            }
            if let Some(value) = d.get_item("reasoning_content")? {
                let mut here = path.clone();
                here.push("reasoning_content".into());
                out.push(Unit::new(here, role, "reasoning", value));
            }
            &["role", "content", "tool_calls", "reasoning_content"]
        }
        Protocol::Anthropic => &["role", "content"],
        Protocol::Responses => &["type", "id", "role", "content", "status"],
    };
    extra(out, &path, role, d, skip)
}

pub(super) fn units<'py>(proto: Protocol, body: &Dict<'py>) -> PyResult<Vec<Unit<'py>>> {
    let mut out = vec![];
    if proto == Protocol::Anthropic
        && let Some(system) = body.get_item("system")?
        && !system.is_none()
    {
        content(
            &mut out,
            proto,
            vec!["system".into()],
            "system",
            system,
            true,
        )?;
    }
    if proto == Protocol::Responses
        && let Some(instruction) = body.get_item("instructions")?
        && !instruction.is_none()
    {
        let (kind, value) = if instruction.is_instance_of::<PyString>() {
            ("text", block("text", &instruction)?)
        } else {
            ("other", instruction)
        };
        out.push(Unit::new(
            vec!["instructions".into()],
            "system",
            kind,
            value,
        ));
    }
    let key = if proto == Protocol::Responses {
        "input"
    } else {
        "messages"
    };
    let input = field(body, key)?;
    if proto == Protocol::Responses && input.is_instance_of::<PyString>() {
        out.push(Unit::new(
            vec![key.into()],
            "user",
            "text",
            block("text", &input)?,
        ));
    }
    for (i, v) in rows(&input).enumerate() {
        item(&mut out, proto, vec![key.into(), i.into()], v)?;
    }
    tools(&mut out, proto, &[], body)?;
    for (key, value) in body.iter() {
        let key = key.extract::<&str>()?;
        if !proto.parameter(key) && !proto.envelope(key) {
            out.push(Unit::new(vec![key.into()], "params", "other", value));
        }
    }
    Ok(out)
}

type Row<'py> = (Bound<'py, PyTuple>, String, &'static str, Obj<'py>);
#[pyfunction]
fn agent_units<'py>(protocol: &str, body: &Dict<'py>) -> PyResult<Vec<Row<'py>>> {
    units(Protocol::parse(protocol)?, body)?
        .into_iter()
        .map(|u| Ok((path(body.py(), &u.path)?, u.role, u.kind, u.node)))
        .collect()
}

#[pyfunction]
pub(super) fn agent_first<'py>(body: &Dict<'py>, responses: bool) -> PyResult<Option<Obj<'py>>> {
    let py = body.py();
    let input = field(body, if responses { "input" } else { "messages" })?;
    if responses && input.is_instance_of::<PyString>() {
        return Ok(Some(PyList::new(py, [block("text", &input)?])?.into_any()));
    }
    for msg in rows(&input) {
        if label(&field(&msg, "role")?)? != "user" {
            continue;
        }
        let value = field(&msg, "content")?;
        let parts = PyList::empty(py);
        if value.is_instance_of::<PyString>() {
            parts.append(block("text", &value)?)?;
        } else if value.is_instance_of::<PyList>() {
            for part in rows(&value) {
                parts.append(without(&part, &["cache_control"])?)?
            }
        } else {
            parts.append(without(&value, &["cache_control"])?)?
        }
        let id = field(&msg, "id")?;
        return Ok(Some(if responses && id.is_instance_of::<PyString>() {
            record!(py, "id"=>id, "content"=>parts)
        } else {
            parts.into_any()
        }));
    }
    Ok(None)
}

#[pyfunction]
pub(super) fn agent_instruction<'py>(
    protocol: &str,
    body: &Dict<'py>,
    instruction: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = body.py();
    let proto = Protocol::parse(protocol)?;
    if proto == Protocol::Anthropic {
        let system = field(body, "system")?;
        if system.is_instance_of::<PyList>() {
            let out = system.call_method0("copy")?;
            out.call_method1("append", (block("text", instruction)?,))?;
            body.set_item("system", out)?;
        } else if system.is_truthy()? {
            body.set_item("system", format!("{}\n\n{}", system, instruction))?;
        } else {
            body.set_item("system", instruction)?;
        }
        return Ok(body.clone());
    }
    let message = |role: &str, value: &Obj<'py>| -> PyResult<Obj<'py>> {
        Ok(
            record!(py, "type"=>"message","role"=>role,"content"=>PyList::new(py,[block("input_text",value)?])?),
        )
    };
    let (key, unit) = if proto == Protocol::Responses {
        ("input", message("developer", instruction)?)
    } else {
        (
            "messages",
            record!(py,"role"=>"system","content"=>instruction),
        )
    };
    let input = field(body, key)?;
    let out = PyList::empty(py);
    let mut added = false;
    for msg in rows(&input) {
        if !added && label(&field(&msg, "role")?)? == "user" {
            out.append(&unit)?;
            added = true;
        }
        out.append(msg)?;
    }
    if !added {
        out.append(unit)?
    }
    if proto == Protocol::Responses && input.is_instance_of::<PyString>() {
        out.append(message("user", &input)?)?;
    }
    body.set_item(key, out)?;
    Ok(body.clone())
}

#[pyfunction]
pub(super) fn agent_rebuild<'py>(
    body: &Dict<'py>,
    replaced: &Dict<'py>,
    keep: Vec<String>,
    responses: bool,
) -> PyResult<Dict<'py>> {
    let out = body.copy()?;
    let mut entries = Vec::with_capacity(replaced.len());
    for (key, value) in replaced.iter() {
        let steps = key.cast::<PyTuple>()?.iter().collect::<Vec<_>>();
        entries.push((steps, value));
    }
    // A replacement for reasoning.summary is applied after its signed parent.
    entries.sort_by_key(|(steps, _)| steps.len());
    let mut copied = HashSet::new();
    for (steps, mut node) in entries {
        let (last, route) = steps.split_last().ok_or_else(|| invalid("unit path"))?;
        let mut parent = out.clone().into_any();
        for step in route {
            let mut child = parent.get_item(step)?;
            if !copied.contains(&child.as_ptr()) {
                child = child.call_method0("copy")?;
                copied.insert(child.as_ptr());
                parent.set_item(step, &child)?;
            }
            parent = child;
        }
        let old = parent.get_item(last)?;
        if responses && label(last)? == "content" && label(&tag(&node)?)? == "output_text" {
            node = block("text", &node.get_item("text")?)?;
        }
        if old.is_instance_of::<PyString>() && label(&tag(&node)?)? == "text" {
            parent.set_item(last, node.get_item("text")?)?;
            continue;
        }
        if let Ok(d) = node.cast::<PyDict>() {
            let new = d.copy()?;
            if responses
                && route.len() == 1
                && label(&route[0])? == "input"
                && opaque(label(&tag(&node)?)?)
                && member(&old, "content")?.is_some_and(|v| v.is_none())
            {
                new.set_item("content", node.py().None())?;
            }
            for key in &keep {
                if let Some(v) = member(&old, key)? {
                    new.set_item(key, v)?
                }
            }
            node = new.into_any();
        }
        parent.set_item(last, node)?;
    }
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentUnit>()?;
    export!(
        m,
        agent_units,
        agent_call_node,
        agent_function_name,
        agent_part,
        agent_bare,
        agent_text_block,
        agent_is_media,
        parsed,
        agent_first,
        agent_instruction,
        agent_rebuild
    );
    Ok(())
}

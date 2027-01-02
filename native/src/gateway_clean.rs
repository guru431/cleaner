//! Request rewriting. The per-chat detector is supplied by the caller. It must
//! run in wire order because it allocates persistent labels in that order.
use super::super::{hold_string, numeric_text};
use super::*;
use std::collections::HashSet;

fn hold<'py>(
    node: &Obj<'py>,
    kind: &str,
    mark: &Obj<'py>,
    signed: bool,
    depth: usize,
) -> PyResult<Option<Obj<'py>>> {
    bounded(depth)?;
    if node.is_instance_of::<PyString>() {
        let s = node.extract::<&str>()?;
        let held = if s.len() > 4096 {
            node.py().detach(|| hold_string(s, signed))
        } else {
            hold_string(s, signed)
        };
        return Ok(held.then(|| mark.clone()));
    }
    if let Ok(d) = node.cast::<PyDict>() {
        if Protocol::Anthropic.media(node)?
            || matches!(
                label(&tag(node)?)?,
                "input_image" | "input_file" | "input_audio" | "image_url" | "computer_screenshot"
            )
        {
            return Ok(Some(block(kind, mark)?));
        }
        let mut copy = None;
        for (key, value) in d.iter() {
            let protected = matches!(key.extract::<&str>()?, "signature" | "encrypted_content");
            if let Some(new) = hold(&value, kind, mark, protected, depth + 1)? {
                if copy.is_none() {
                    copy = Some(d.copy()?)
                }
                if let Some(out) = &copy {
                    out.set_item(key, new)?
                }
            }
        }
        return Ok(copy.map(Bound::into_any));
    }
    if let Ok(list) = node.cast::<PyList>() {
        let mut copy = None;
        for (index, value) in list.iter().enumerate() {
            if let Some(new) = hold(&value, kind, mark, false, depth + 1)? {
                if copy.is_none() {
                    copy = Some(list.get_slice(0, list.len()))
                }
                if let Some(out) = &copy {
                    out.set_item(index, new)?
                }
            }
        }
        return Ok(copy.map(Bound::into_any));
    }
    Ok(None)
}

#[pyfunction]
pub(super) fn agent_hold_media<'py>(
    node: Obj<'py>,
    kind: &str,
    mark: &Obj<'py>,
) -> PyResult<(Obj<'py>, bool)> {
    Ok(match hold(&node, kind, mark, false, 0)? {
        Some(held) => (held, true),
        None => (node, false),
    })
}

#[pyfunction]
pub(super) fn agent_contains_media(protocol: &str, kind: &str, node: &Obj<'_>) -> PyResult<bool> {
    let proto = Protocol::parse(protocol)?;
    if kind == "tool_result" {
        for part in rows(&field(node, proto.result_field())?) {
            if proto.media(&part)? {
                return Ok(true);
            }
        }
    }
    Ok(kind == "media")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip<'a> {
    Other,
    Schema,
    Item,
    None,
    Restore,
    Custom(&'a HashSet<String>),
}

impl Skip<'_> {
    fn keep(self, key: &str) -> bool {
        match self {
            Self::Other => matches!(key, "type" | "id" | "cache_control"),
            Self::Schema => matches!(key, "type" | "format" | "$ref" | "required" | "$schema"),
            Self::Item => matches!(key, "type" | "id" | "call_id" | "status"),
            Self::None | Self::Restore => false,
            Self::Custom(skip) => skip.contains(key),
        }
    }
}

fn strings<'py>(
    value: &Obj<'py>,
    clean: &Obj<'py>,
    skip: Skip<'_>,
    key: &str,
    depth: usize,
) -> PyResult<Obj<'py>> {
    bounded(depth)?;
    if value.is_instance_of::<PyString>() {
        return clean.call1((value,));
    }
    if let Ok(d) = value.cast::<PyDict>() {
        let out = PyDict::new(value.py());
        for (field, item) in d.iter() {
            let name = field.extract::<&str>()?;
            if !item.is_instance_of::<PyDict>() && skip.keep(name) {
                out.set_item(field, item)?;
            } else {
                out.set_item(&field, strings(&item, clean, skip, name, depth + 1)?)?;
            }
        }
        return Ok(out.into_any());
    }
    if let Ok(items) = value.cast::<PyList>() {
        let out = PyList::empty(value.py());
        for item in items.iter() {
            out.append(strings(&item, clean, skip, key, depth + 1)?)?
        }
        return Ok(out.into_any());
    }
    let float = value.is_exact_instance_of::<PyFloat>();
    if skip != Skip::Restore
        && (float || value.is_exact_instance_of::<PyInt>())
        && value.abs()?.ge(100_000_000)?
    {
        let digits = if float && value.call_method0("is_integer")?.is_truthy()? {
            value.call_method0("__int__")?.str()?
        } else {
            value.str()?
        };
        let (prefix, request) = numeric_text(key, digits.to_str()?);
        let masked = clean.call1((&request,))?;
        let result = masked.extract::<&str>()?;
        if result != request {
            return Ok(text(
                value.py(),
                result.strip_prefix(prefix).unwrap_or(result),
            ));
        }
    }
    Ok(value.clone())
}

#[pyfunction]
pub(super) fn agent_map<'py>(value: &Obj<'py>, callback: &Obj<'py>) -> PyResult<Obj<'py>> {
    strings(value, callback, Skip::Restore, "", 0)
}

#[pyfunction]
#[pyo3(signature=(value, clean, skip, field=""))]
fn agent_clean_strings<'py>(
    value: &Obj<'py>,
    clean: &Obj<'py>,
    skip: HashSet<String>,
    field: &str,
) -> PyResult<Obj<'py>> {
    strings(value, clean, Skip::Custom(&skip), field, 0)
}

fn fields(proto: Protocol, kind: &str, node: &Obj<'_>) -> PyResult<&'static [&'static str]> {
    Ok(match (proto, kind) {
        (_, "text") => &["type", "text", "cache_control"],
        (Protocol::Chat, "tool_use") => &["type", "id", "function"],
        (Protocol::Responses, "tool_use") if member(node, "arguments")?.is_some() => {
            &["type", "id", "status", "call_id", "name", "arguments"]
        }
        (Protocol::Responses, "tool_use") => &["type", "id", "status", "call_id", "name", "input"],
        (Protocol::Anthropic, "tool_use") => &["type", "id", "name", "input"],
        (Protocol::Chat, "tool_result") => &["role", "tool_call_id", "content"],
        (Protocol::Responses, "tool_result") => &["type", "id", "call_id", "status", "output"],
        (Protocol::Anthropic, "tool_result") => &["type", "tool_use_id", "is_error", "content"],
        _ => &[],
    })
}

#[pyfunction]
fn agent_unit_fields<'py>(kind: &str, protocol: &str, node: &Obj<'py>) -> PyResult<Obj<'py>> {
    if !matches!(kind, "tool_use" | "tool_result") {
        let keys: &[&str] = match kind {
            "text" => fields(Protocol::Anthropic, kind, node)?,
            "reasoning" => &["type", "id", "status", "text", "summary", "content"],
            "media" => &["type", "text"],
            _ => return Err(pyo3::exceptions::PyKeyError::new_err(kind.to_owned())),
        };
        return Ok(pyo3::types::PyFrozenSet::new(node.py(), keys)?.into_any());
    }
    let keys = if protocol == "function" && kind == "tool_use" {
        &["name", "arguments"][..]
    } else {
        fields(
            Protocol::parse(protocol).unwrap_or(Protocol::Anthropic),
            kind,
            node,
        )?
    };
    Ok(pyo3::types::PySet::new(node.py(), keys)?.into_any())
}

fn extra<'py>(node: &Obj<'py>, keys: &[&str], clean: &Obj<'py>) -> PyResult<Dict<'py>> {
    let out = node.cast::<PyDict>()?.copy()?;
    for (key, value) in node.cast::<PyDict>()?.iter() {
        if !keys.contains(&key.extract::<&str>()?) {
            out.set_item(key, strings(&value, clean, Skip::None, "", 0)?)?;
        }
    }
    Ok(out)
}

#[pyfunction]
pub(super) fn agent_extra_paths<'py>(
    protocol: &str,
    kind: &str,
    node: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let out = PyList::empty(node.py());
    let proto = Protocol::parse(protocol)?;
    let Ok(d) = node.cast::<PyDict>() else {
        return Ok(out);
    };
    let keys = fields(proto, kind, node)?;
    if keys.is_empty() {
        return Ok(out);
    }
    for (k, _) in d.iter() {
        if !keys.contains(&k.extract::<&str>()?) {
            out.append((k,))?
        }
    }
    if proto == Protocol::Chat
        && kind == "tool_use"
        && let Ok(f) = field(node, "function")?.cast::<PyDict>()
    {
        for (k, _) in f.iter() {
            if !matches!(k.extract::<&str>()?, "name" | "arguments") {
                out.append(("function", k))?
            }
        }
    }
    if kind == "tool_result" {
        let key = proto.result_field();
        let value = field(node, key)?;
        if let Ok(parts) = value.cast::<PyList>() {
            for (i, p) in parts.iter().enumerate() {
                if matches!(label(&tag(&p)?)?, "text" | "input_text" | "output_text") {
                    for (k, _) in p.cast::<PyDict>()?.iter() {
                        if !matches!(k.extract::<&str>()?, "type" | "text" | "cache_control") {
                            out.append((key, i, k))?
                        }
                    }
                }
            }
        } else if !value.is_none() && !value.is_instance_of::<PyString>() {
            out.append((key,))?;
        }
    }
    Ok(out)
}

fn tool<'py>(
    proto: Protocol,
    node: &Obj<'py>,
    clean: &Obj<'py>,
    depth: usize,
) -> PyResult<Obj<'py>> {
    bounded(depth)?;
    let out = PyDict::new(node.py());
    for (key, value) in node.cast::<PyDict>()?.iter() {
        let k = key.extract::<&str>()?;
        let service = matches!(k, "type" | "name")
            || (proto != Protocol::Anthropic && k == "strict")
            || (proto == Protocol::Responses && k == "format");
        let v = if service {
            value
        } else if proto == Protocol::Chat && k == "function" && value.is_instance_of::<PyDict>() {
            tool(proto, &value, clean, depth + 1)?
        } else if proto == Protocol::Responses && k == "tools" && value.is_instance_of::<PyList>() {
            let tools = PyList::empty(node.py());
            for item in rows(&value) {
                tools.append(if item.is_instance_of::<PyDict>() {
                    tool(proto, &item, clean, depth + 1)?
                } else {
                    strings(&item, clean, Skip::Item, "", depth + 1)?
                })?;
            }
            tools.into_any()
        } else {
            let schema = if proto == Protocol::Anthropic {
                "input_schema"
            } else {
                "parameters"
            };
            strings(
                &value,
                clean,
                if k == schema {
                    Skip::Schema
                } else {
                    Skip::Other
                },
                "",
                depth + 1,
            )?
        };
        out.set_item(key, v)?;
    }
    Ok(out.into_any())
}

fn clean_text<'py>(proto: Protocol, node: &Obj<'py>, clean: &Obj<'py>) -> PyResult<Obj<'py>> {
    let out = extra(node, fields(proto, "text", node)?, clean)?;
    out.set_item("text", clean.call1((node.get_item("text")?,))?)?;
    Ok(out.into_any())
}

fn tool_result<'py>(
    proto: Protocol,
    node: &Obj<'py>,
    clean: &Obj<'py>,
    mark: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let key = proto.result_field();
    let value = field(node, key)?;
    if proto == Protocol::Responses
        && !value.is_instance_of::<PyList>()
        && !value.is_instance_of::<PyString>()
    {
        return strings(node, clean, Skip::Item, "", 0);
    }
    let out = extra(node, fields(proto, "tool_result", node)?, clean)?;
    if value.is_instance_of::<PyList>() {
        let result = PyList::empty(node.py());
        for item in rows(&value) {
            result.append(match proto.part(&item)? {
                "media" => block(
                    if proto == Protocol::Responses {
                        "input_text"
                    } else {
                        "text"
                    },
                    mark,
                )?,
                "text" => clean_text(proto, &item, clean)?,
                _ => strings(&item, clean, Skip::Other, "", 0)?,
            })?;
        }
        out.set_item(key, result)?;
    } else if out.contains(key)? {
        out.set_item(key, strings(&value, clean, Skip::Other, "", 0)?)?;
    }
    Ok(out.into_any())
}

fn clean_arguments<'py>(value: &Obj<'py>, clean: &Obj<'py>) -> PyResult<Obj<'py>> {
    let result = strings(value, clean, Skip::None, "", 0)?;
    if value.is_instance_of::<PyString>() {
        Ok(result)
    } else {
        arguments(&result)
    }
}

fn tool_use<'py>(proto: Protocol, node: &Obj<'py>, clean: &Obj<'py>) -> PyResult<Obj<'py>> {
    let keys = fields(proto, "tool_use", node)?;
    match proto {
        Protocol::Chat => {
            let function = field(node, "function")?;
            if !function.is_instance_of::<PyDict>() {
                return strings(node, clean, Skip::Other, "", 0);
            }
            let out = extra(node, keys, clean)?;
            let inner = extra(&function, &["name", "arguments"], clean)?;
            let args = field(&function, "arguments")?;
            inner.set_item(
                "arguments",
                if args.is_none() {
                    args
                } else {
                    clean_arguments(&args, clean)?
                },
            )?;
            out.set_item("function", inner)?;
            Ok(out.into_any())
        }
        Protocol::Responses => {
            if let Some(args) = member(node, "arguments")? {
                let cleaned = clean_arguments(&args, clean)?;
                let out = extra(node, keys, clean)?;
                out.set_item("arguments", cleaned)?;
                return Ok(out.into_any());
            }
            let input = field(node, "input")?;
            if !input.is_instance_of::<PyString>() {
                return strings(node, clean, Skip::Item, "", 0);
            }
            let out = extra(node, keys, clean)?;
            out.set_item("input", clean.call1((input,))?)?;
            Ok(out.into_any())
        }
        Protocol::Anthropic => {
            let out = extra(node, keys, clean)?;
            if let Some(input) = member(node, "input")? {
                out.set_item("input", strings(&input, clean, Skip::None, "", 0)?)?;
            }
            Ok(out.into_any())
        }
    }
}

#[pyfunction]
pub(super) fn agent_sanitize<'py>(
    protocol: &str,
    kind: &str,
    node: &Obj<'py>,
    clean: &Obj<'py>,
    media: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let proto = Protocol::parse(protocol)?;
    match kind {
        "text" => clean_text(proto, node, clean),
        "tool_result" => tool_result(proto, node, clean, media),
        "tool_use" => tool_use(proto, node, clean),
        "tool_def" if proto == Protocol::Anthropic || node.is_instance_of::<PyDict>() => {
            tool(proto, node, clean, 0)
        }
        "other" | "reasoning" if proto != Protocol::Anthropic || kind == "other" => strings(
            node,
            clean,
            if proto == Protocol::Responses {
                Skip::Item
            } else {
                Skip::Other
            },
            "",
            0,
        ),
        _ => node.py().import("copy")?.call_method1("deepcopy", (node,)),
    }
}

// A withheld placeholder may retain only the protocol's routing fields. Never
// merge the original dictionary wholesale: unknown keys may carry raw data.
fn known<'py>(node: &Obj<'py>, keys: &[&str]) -> PyResult<Dict<'py>> {
    let out = PyDict::new(node.py());
    if let Ok(d) = node.cast::<PyDict>() {
        for (key, value) in d.iter() {
            let name = key.extract::<&str>()?;
            if keys.contains(&name)
                && !matches!(
                    name,
                    "content" | "input" | "arguments" | "output" | "function"
                )
                && (value.is_instance_of::<PyString>() || value.is_instance_of::<PyBool>())
            {
                out.set_item(key, value)?;
            }
        }
    }
    Ok(out)
}

fn service<'py>(node: &Obj<'py>, proto: Protocol) -> PyResult<Dict<'py>> {
    let out = PyDict::new(node.py());
    if let Ok(d) = node.cast::<PyDict>() {
        for (key, value) in d.iter() {
            let name = key.extract::<&str>()?;
            if (matches!(name, "name" | "type") || (name == "strict" && proto == Protocol::Chat))
                && (proto != Protocol::Responses || value.is_instance_of::<PyString>())
            {
                out.set_item(key, value)?;
            }
        }
    }
    Ok(out)
}

#[pyfunction]
pub(super) fn agent_placeholder<'py>(
    protocol: &str,
    kind: &str,
    node: &Obj<'py>,
    mark: &Obj<'py>,
    params: bool,
    top: bool,
) -> PyResult<Obj<'py>> {
    let proto = Protocol::parse(protocol)?;
    let py = node.py();
    let head = known(node, fields(proto, kind, node)?)?;
    let function = field(node, "function")?;
    let args = || -> PyResult<_> { Ok(record!(py,"cleaner"=>mark)) };
    match kind {
        "reasoning" if proto == Protocol::Responses => {
            return Ok(PyList::new(py, [block("summary_text", mark)?])?.into_any());
        }
        "reasoning" if proto == Protocol::Chat => return Ok(mark.clone()),
        "tool_result" => {
            head.set_item(proto.result_field(), mark)?;
            return Ok(head.into_any());
        }
        "tool_use" => {
            match proto {
                Protocol::Anthropic => head.set_item("input",args()?)?,
                Protocol::Chat => {
                    if !function.is_instance_of::<PyDict>() {return block("text",mark)}
                    let inner = known(&function,&["name","arguments"])?;
                    inner.set_item("arguments",arguments(&args()?)?)?;
                    head.set_item("function",inner)?;
                }
                Protocol::Responses if member(node,"arguments")?.is_some() => head.set_item("arguments",arguments(&args()?)?)?,
                Protocol::Responses if member(node,"input")?.is_some() => head.set_item("input",mark)?,
                Protocol::Responses => head.set_item("action",record!(py,"type"=>"exec","command"=>PyList::new(py,[text(py,"echo"),mark.clone()])?))?,
            }
            return Ok(head.into_any());
        }
        "tool_def" => {
            let out = service(node, proto)?;
            let object = record!(py,"type"=>"object");
            if proto == Protocol::Chat {
                if !function.is_instance_of::<PyDict>() {
                    return block("text", mark);
                }
                let inner = service(&function, proto)?;
                inner.set_item("description", mark)?;
                inner.set_item("parameters", object)?;
                out.set_item("function", inner)?;
            } else {
                out.set_item("description", mark)?;
                if proto == Protocol::Anthropic {
                    out.set_item("input_schema", object)?
                } else {
                    if member(node, "parameters")?.is_some() {
                        out.set_item("parameters", object)?
                    }
                    if member(node, "tools")?.is_some() {
                        out.set_item("tools", PyList::empty(py))?
                    }
                }
            }
            return Ok(out.into_any());
        }
        _ => {}
    }
    if proto != Protocol::Responses || label(&tag(node)?)? == "text" {
        return block("text", mark);
    }
    if params {
        return Ok(mark.clone());
    }
    if top {
        return Ok(
            record!(py,"type"=>"message","role"=>"user","content"=>PyList::new(py,[block("input_text",mark)?])?),
        );
    }
    block(
        if label(&tag(node)?)? == "output_text" {
            "output_text"
        } else {
            "input_text"
        },
        mark,
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_sanitize,
        agent_map,
        agent_unit_fields,
        agent_clean_strings,
        agent_placeholder,
        agent_extra_paths,
        agent_hold_media,
        agent_contains_media
    );
    Ok(())
}

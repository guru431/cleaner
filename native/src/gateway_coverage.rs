//! SEC-2. Reconstruct the strings exposed by the outgoing request, independently
//! of the sanitizer. Only identities of exact frozen units are exempt.
use super::walk::{Path, Step, Unit, response_call, units};
use super::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub(super) fn identity(
    node: &Obj<'_>,
    role: &str,
    kind: &str,
    key: Option<&str>,
) -> PyResult<String> {
    let py = node.py();
    let mut field_name = None;
    let mut payload = None;
    let mut value = node.clone();
    if node.is_instance_of::<PyDict>() {
        for name in ["content", "output", "text"] {
            if let Some(data) = member(node, name)?
                && data.is_instance_of::<PyString>()
                && data.len()? >= 4096
            {
                field_name = Some(name);
                payload = Some(data);
                value = without(node, &[name])?;
                break;
            }
        }
    }
    let header = (role, kind, key, field_name, value).into_pyobject(py)?;
    let mut hash = Sha256::new();
    hash.update(Format::Sorted.encode(&header)?);
    if let Some(data) = payload {
        let bytes = data.extract::<&str>()?.as_bytes();
        py.detach(|| hash.update(bytes));
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[pyfunction]
fn agent_identity(py: Python<'_>, unit: &walk::AgentUnit) -> PyResult<String> {
    let key = unit.key(py)?;
    identity(
        unit.node.bind(py),
        &unit.role,
        &unit.kind,
        key.as_ref().map(|k| k.extract()).transpose()?,
    )
}

fn schema_root(path: &[&str]) -> bool {
    matches!(
        path,
        ["text" | "output_config", "format", "schema"]
            | ["response_format", "json_schema", "schema"]
    )
}

fn schema_map(key: &str) -> bool {
    matches!(
        key,
        "properties" | "patternProperties" | "definitions" | "$defs" | "dependentSchemas"
    )
}

fn tool_field(key: &str) -> bool {
    matches!(
        key,
        "name"
            | "type"
            | "description"
            | "input_schema"
            | "parameters"
            | "function"
            | "strict"
            | "format"
            | "cache_control"
    )
}

fn schema_field(key: &str) -> bool {
    matches!(
        key,
        "$id"
            | "$schema"
            | "$ref"
            | "$anchor"
            | "$comment"
            | "$defs"
            | "title"
            | "description"
            | "type"
            | "format"
            | "default"
            | "examples"
            | "enum"
            | "const"
            | "properties"
            | "patternProperties"
            | "definitions"
            | "dependentSchemas"
            | "required"
            | "additionalProperties"
            | "unevaluatedProperties"
            | "propertyNames"
            | "items"
            | "prefixItems"
            | "additionalItems"
            | "contains"
            | "minContains"
            | "maxContains"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "multipleOf"
            | "minLength"
            | "maxLength"
            | "pattern"
            | "minProperties"
            | "maxProperties"
            | "dependentRequired"
            | "allOf"
            | "anyOf"
            | "oneOf"
            | "not"
            | "if"
            | "then"
            | "else"
            | "readOnly"
            | "writeOnly"
    )
}

fn param_field(key: &str) -> bool {
    schema_field(key)
        || tool_field(key)
        || matches!(
            key,
            "schema"
                | "json_schema"
                | "metadata"
                | "effort"
                | "summary"
                | "verbosity"
                | "budget_tokens"
                | "display"
                | "enabled"
                | "disable_parallel_tool_use"
                | "include_usage"
                | "edits"
                | "trigger"
                | "clear_at_least"
                | "keep"
                | "clear_tool_inputs"
                | "exclude_tools"
                | "cache_creation"
                | "scope"
                | "ttl"
                | "value"
                | "container"
                | "skills"
                | "version"
                | "skill_id"
        )
}

fn unit_field(kind: &str, key: &str) -> bool {
    match kind {
        "text" => matches!(key, "type" | "text" | "cache_control"),
        "tool_use" => matches!(
            key,
            "type"
                | "id"
                | "call_id"
                | "status"
                | "name"
                | "input"
                | "function"
                | "arguments"
                | "action"
        ),
        "tool_result" => matches!(
            key,
            "type"
                | "id"
                | "call_id"
                | "tool_use_id"
                | "tool_call_id"
                | "status"
                | "role"
                | "content"
                | "output"
                | "is_error"
        ),
        "reasoning" => matches!(
            key,
            "type" | "id" | "status" | "text" | "summary" | "content"
        ),
        "media" => matches!(key, "type" | "text"),
        _ => false,
    }
}

fn schema_type(value: &Obj<'_>) -> PyResult<bool> {
    Ok(matches!(
        label(value)?,
        "string" | "number" | "integer" | "boolean" | "object" | "array" | "null"
    ))
}

fn validate(node: &Obj<'_>, path: &[&str], schema: bool, names: bool) -> PyResult<()> {
    bounded(path.len())?;
    if let Ok(d) = node.cast::<PyDict>() {
        for (k, v) in d.iter() {
            let key = k.extract::<&str>()?;
            if !names && key == "cache_control" {
                let allowed = if let Ok(hint) = v.cast::<PyDict>() {
                    hint.len() == 1 + usize::from(hint.contains("ttl")?)
                        && label(&tag(&v)?)? == "ephemeral"
                        && match hint.get_item("ttl")? {
                            None => true,
                            Some(ttl) => matches!(label(&ttl)?, "1h" | "5m"),
                        }
                } else {
                    false
                };
                if !allowed {
                    return Err(invalid("invalid_cache_control"));
                }
            }
            let mut here = path.to_vec();
            here.push(key);
            let tool = matches!(path, ["tools", _] | ["tools", _, "function"])
                && matches!(key, "input_schema" | "parameters");
            validate(
                &v,
                &here,
                schema || tool || schema_root(&here),
                schema && !names && schema_map(key),
            )?;
        }
    } else if node.is_instance_of::<PyList>() {
        let mut here = path.to_vec();
        here.push("");
        for item in rows(node) {
            validate(&item, &here, schema, false)?
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn agent_validate(body: &Obj<'_>) -> PyResult<()> {
    validate(body, &[], false, false)
}

// Array positions are represented by empty path steps in the recursive
// schema walker. A caller starting at a subtree must use the same encoding.
fn fragment_path(path: &[Obj<'_>]) -> PyResult<Vec<String>> {
    path.iter()
        .map(|step| Ok(label(step)?.to_owned()))
        .collect()
}

#[pyfunction]
#[pyo3(signature=(body, path=Vec::new(), *, schema=false, names=false))]
fn agent_validate_fragment(
    body: &Obj<'_>,
    path: Vec<Obj<'_>>,
    schema: bool,
    names: bool,
) -> PyResult<()> {
    let path = fragment_path(&path)?;
    validate(
        body,
        &path.iter().map(String::as_str).collect::<Vec<_>>(),
        schema,
        names,
    )
}

#[pyfunction]
fn agent_parameters<'py>(
    node: &Obj<'py>,
    path: Vec<Obj<'py>>,
    data: bool,
) -> PyResult<Strings<'py>> {
    let path = fragment_path(&path)?;
    let out = PyList::empty(node.py());
    parameters(
        &out,
        node,
        &path.iter().map(String::as_str).collect::<Vec<_>>(),
        data,
    )?;
    Ok(out)
}

#[pyfunction]
pub(super) fn agent_validate_opaque(node: &Obj<'_>, role: &str, first: bool) -> PyResult<()> {
    if role == "system" {
        if !first
            || !node.is_instance_of::<PyDict>()
            || node.len()? != 2
            || label(&tag(node)?)? != "text"
            || !super::super::attribution(label(&field(node, "text")?)?)
        {
            return Err(invalid("invalid_attribution"));
        }
    } else if role != "assistant" {
        return Err(invalid("invalid_opaque_role"));
    }
    Ok(())
}

type Strings<'py> = Bound<'py, PyList>;

fn strings(out: &Strings<'_>, node: &Obj<'_>, keys: bool, depth: usize) -> PyResult<()> {
    bounded(depth)?;
    if node.is_instance_of::<PyString>() {
        out.append(node)?
    } else if node.is_exact_instance_of::<PyFloat>() || node.is_exact_instance_of::<PyInt>() {
        out.append(node.str()?)?;
        if node.is_exact_instance_of::<PyFloat>() && node.call_method0("is_integer")?.is_truthy()? {
            out.append(node.call_method0("__int__")?.str()?)?;
        }
    } else if let Ok(d) = node.cast::<PyDict>() {
        for (k, v) in d.iter() {
            if keys {
                out.append(k)?
            }
            strings(out, &v, keys, depth + 1)?;
        }
    } else {
        for item in rows(node) {
            strings(out, &item, keys, depth + 1)?
        }
    }
    Ok(())
}

#[pyfunction]
fn agent_strings<'py>(node: &Obj<'py>, keys: bool) -> PyResult<Strings<'py>> {
    let out = PyList::empty(node.py());
    strings(&out, node, keys, 0)?;
    Ok(out)
}

pub(super) fn text_runs<'py>(parts: &Obj<'py>) -> PyResult<Vec<(usize, Strings<'py>)>> {
    let mut result = vec![];
    let mut run = PyList::empty(parts.py());
    let mut n = 0;
    for part in rows(parts) {
        let t = tag(&part)?;
        let value = field(&part, "text")?;
        if (t.is_none() || matches!(label(&t)?, "text" | "input_text" | "output_text"))
            && value.is_instance_of::<PyString>()
        {
            run.append(value)?;
        } else if !run.is_empty() {
            if run.len() > 1 {
                result.push((n - run.len(), run))
            }
            run = PyList::empty(parts.py());
        }
        n += 1;
    }
    if run.len() > 1 {
        result.push((n - run.len(), run))
    }
    Ok(result)
}

#[pyfunction]
fn agent_text_runs<'py>(parts: &Obj<'py>) -> PyResult<Vec<(usize, Strings<'py>)>> {
    text_runs(parts)
}

pub(super) fn checked_strings(
    out: &Strings<'_>,
    kind: &str,
    node: &Obj<'_>,
    schema: bool,
    names: bool,
    depth: usize,
) -> PyResult<()> {
    bounded(depth)?;
    if kind == "tool_def" && node.is_instance_of::<PyList>() {
        for item in rows(node) {
            checked_strings(out, kind, &item, schema, false, depth + 1)?
        }
        return Ok(());
    }
    let Ok(d) = node.cast::<PyDict>() else {
        return strings(out, node, true, depth);
    };
    for (k, item) in d.iter() {
        let key = k.extract::<&str>()?;
        if kind == "tool_def" {
            let known = if schema {
                schema_field(key)
            } else {
                tool_field(key)
            };
            if !names && !known {
                out.append(&k)?
            }
            if !names && key == "metadata" {
                strings(out, &item, true, depth + 1)?;
                continue;
            }
            if schema && !names {
                if key == "required"
                    && item.is_instance_of::<PyList>()
                    && rows(&item).all(|s| s.is_instance_of::<PyString>())
                {
                    continue;
                }
                if key == "type" {
                    if schema_type(&item)? {
                        continue;
                    }
                    if item.is_instance_of::<PyList>() {
                        let mut valid = true;
                        for v in rows(&item) {
                            valid &= schema_type(&v)?
                        }
                        if valid {
                            continue;
                        }
                    }
                }
            }
            checked_strings(
                out,
                kind,
                &item,
                schema || matches!(key, "input_schema" | "parameters"),
                schema && !names && schema_map(key),
                depth + 1,
            )?;
            continue;
        }
        if !unit_field(kind, key) {
            out.append(&k)?
        }
        if kind == "tool_use" && key == "function" {
            checked_strings(out, kind, &item, false, false, depth + 1)?;
        } else if kind == "tool_result"
            && matches!(key, "content" | "output")
            && item.is_instance_of::<PyList>()
        {
            for (_, texts) in text_runs(&item)? {
                out.append(text(node.py(), "").call_method1("join", (texts,))?)?
            }
            for part in rows(&item) {
                let nested =
                    if matches!(label(&tag(&part)?)?, "text" | "input_text" | "output_text") {
                        "text"
                    } else {
                        "other"
                    };
                checked_strings(out, nested, &part, false, false, depth + 1)?;
            }
        } else {
            strings(out, &item, true, depth + 1)?;
        }
    }
    Ok(())
}

#[pyfunction]
fn agent_checked_strings<'py>(
    kind: &str,
    node: &Obj<'py>,
    schema: bool,
    names: bool,
) -> PyResult<Strings<'py>> {
    let out = PyList::empty(node.py());
    checked_strings(&out, kind, node, schema, names, 0)?;
    Ok(out)
}

fn parameters(out: &Strings<'_>, node: &Obj<'_>, path: &[&str], data: bool) -> PyResult<()> {
    bounded(path.len())?;
    if schema_root(path) {
        return checked_strings(out, "tool_def", node, true, false, path.len());
    }
    if data {
        return strings(out, node, true, path.len());
    }
    if let Ok(d) = node.cast::<PyDict>() {
        for (key, v) in d.iter() {
            let name = key.extract::<&str>()?;
            if !param_field(name) {
                out.append(&key)?
            }
            let mut here = path.to_vec();
            here.push(name);
            parameters(out, &v, &here, name == "metadata")?;
        }
    } else if node.is_instance_of::<PyList>() {
        let mut here = path.to_vec();
        here.push("");
        for v in rows(node) {
            parameters(out, &v, &here, false)?
        }
    } else {
        strings(out, node, true, path.len())?
    }
    Ok(())
}

fn tool_names(out: &Strings<'_>, proto: Protocol, tools: &Obj<'_>, depth: usize) -> PyResult<()> {
    bounded(depth)?;
    for item in rows(tools) {
        let name = if proto == Protocol::Chat {
            field(&field(&item, "function")?, "name")?
        } else {
            field(&item, "name")?
        };
        if name.is_instance_of::<PyString>() && (proto != Protocol::Chat || name.is_truthy()?) {
            out.append(name)?
        }
        if proto == Protocol::Responses {
            tool_names(out, proto, &field(&item, "tools")?, depth + 1)?
        }
    }
    Ok(())
}

fn structural<'py>(proto: Protocol, body: &Dict<'py>) -> PyResult<Strings<'py>> {
    let out = PyList::empty(body.py());
    if proto == Protocol::Anthropic
        && let Some(model) = body.get_item("model")?
        && model.is_instance_of::<PyString>()
    {
        out.append(model)?;
    }
    tool_names(&out, proto, &field(body, "tools")?, 0)?;
    match proto {
        Protocol::Chat => {
            for message in rows(&field(body, "messages")?) {
                tool_names(&out, proto, &field(&message, "tool_calls")?, 0)?
            }
        }
        Protocol::Anthropic => {
            for message in rows(&field(body, "messages")?) {
                for part in rows(&field(&message, "content")?) {
                    if label(&tag(&part)?)? == "tool_use"
                        && let Some(name) = member(&part, "name")?
                        && name.is_instance_of::<PyString>()
                    {
                        out.append(name)?;
                    }
                }
            }
        }
        Protocol::Responses => {
            for item in rows(&field(body, "input")?) {
                let t = tag(&item)?;
                let kind = label(&t)?;
                if kind == "additional_tools" {
                    tool_names(&out, proto, &field(&item, "tools")?, 0)?;
                } else if response_call(kind)
                    && let Some(name) = member(&item, "name")?
                    && name.is_instance_of::<PyString>()
                {
                    out.append(name)?;
                }
            }
        }
    }
    for (key, v) in body.iter() {
        let key = key.extract::<&str>()?;
        if proto.parameter(key) {
            parameters(&out, &v, &[key], key == "metadata")?
        }
    }
    Ok(out)
}

#[pyfunction]
pub(super) fn agent_structural<'py>(protocol: &str, body: &Dict<'py>) -> PyResult<Strings<'py>> {
    structural(Protocol::parse(protocol)?, body)
}

fn envelope(
    out: &Strings<'_>,
    proto: Protocol,
    node: &Obj<'_>,
    path: &mut Path,
    skipped: &HashSet<&[Step]>,
) -> PyResult<()> {
    bounded(path.len())?;
    if skipped.contains(path.as_slice()) {
        return Ok(());
    }
    if let Ok(d) = node.cast::<PyDict>() {
        for (k, v) in d.iter() {
            let key = k.extract::<&str>()?;
            if path.is_empty() && proto.parameter(key) {
                continue;
            }
            path.push(key.into());
            if !skipped.contains(path.as_slice()) {
                if !matches!(
                    key,
                    "model"
                        | "system"
                        | "messages"
                        | "input"
                        | "instructions"
                        | "tools"
                        | "role"
                        | "content"
                        | "tool_calls"
                ) {
                    out.append(&k)?
                }
                if key != "role"
                    || !matches!(
                        label(&v)?,
                        "user" | "assistant" | "system" | "developer" | "tool"
                    )
                {
                    envelope(out, proto, &v, path, skipped)?;
                }
            }
            path.pop();
        }
    } else if node.is_instance_of::<PyList>() {
        for (i, v) in rows(node).enumerate() {
            path.push(i.into());
            envelope(out, proto, &v, path, skipped)?;
            path.pop();
        }
    } else {
        strings(out, node, true, path.len())?
    }
    Ok(())
}

fn raw_fields(out: &Strings<'_>, body: &Dict<'_>, u: &Unit<'_>) -> PyResult<()> {
    let mut raw = body.clone().into_any();
    for step in &u.path {
        raw = match step {
            Step::Key(k) => raw.get_item(k)?,
            Step::Index(i) => raw.get_item(*i)?,
        };
    }
    if let (Ok(d), Ok(node)) = (raw.cast::<PyDict>(), u.node.cast::<PyDict>()) {
        for (key, value) in d.iter() {
            if !node.contains(key)? {
                strings(out, &value, true, 0)?
            }
        }
    }
    Ok(())
}

#[pyfunction]
#[pyo3(signature=(body, protocol, frozen=Vec::new()))]
pub(super) fn agent_checked<'py>(
    body: &Dict<'py>,
    protocol: &str,
    frozen: Vec<String>,
) -> PyResult<Strings<'py>> {
    agent_validate(body)?;
    let proto = Protocol::parse(protocol)?;
    let units = units(proto, body)?;
    let ids: HashSet<_> = frozen.into_iter().collect();
    let mut known = Vec::with_capacity(units.len());
    for unit in &units {
        known.push(
            !ids.is_empty()
                && ids.contains(&identity(&unit.node, &unit.role, unit.kind, unit.keyed())?),
        );
    }
    let out = structural(proto, body)?;
    let mut i = 0;
    while i < units.len() {
        let Some(group) = units[i].group() else {
            i += 1;
            continue;
        };
        let start = i;
        i += 1;
        while i < units.len() && units[i].group() == Some(group) {
            i += 1
        }
        if i - start > 1 && known[start..i].contains(&false) {
            let mut joined = String::new();
            for u in &units[start..i] {
                joined.push_str(u.node.get_item("text")?.extract::<&str>()?)
            }
            out.append(joined)?;
        }
    }
    for (u, frozen) in units.iter().zip(known) {
        if u.kind == "opaque" {
            let first = matches!(u.path.as_slice(),[Step::Key(s),Step::Index(0)] if s=="system");
            agent_validate_opaque(&u.node, &u.role, first)?;
        }
        if !frozen {
            checked_strings(&out, u.kind, &u.node, false, false, 0)?;
            if let Some(key) = u.keyed() {
                out.append(key)?
            }
        }
        raw_fields(&out, body, u)?;
    }
    let skipped = units.iter().map(|u| u.path.as_slice()).collect();
    envelope(&out, proto, body, &mut vec![], &skipped)?;
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_identity,
        agent_validate,
        agent_validate_fragment,
        agent_parameters,
        agent_validate_opaque,
        agent_strings,
        agent_text_runs,
        agent_checked_strings,
        agent_structural,
        agent_checked
    );
    Ok(())
}

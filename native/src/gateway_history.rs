//! Exchange scoped to one conversation snapshot. The application supplies the
//! ledger lookup, sanitizer and final pipeline check. Only matched units are
//! replayed, and a fresh block always goes through the sanitizer again.
use super::walk::{Step, Unit, path, units};
use super::*;
use crate::{exchange, ledger};
use indexmap::IndexMap;
use pyo3::exceptions::PyException;
use std::collections::{BTreeSet, HashSet};
use std::ops::Range;

#[pyfunction(name = "block_digest")]
fn digest(
    secret: &[u8],
    protocol: &str,
    role: &str,
    kind: &str,
    node: &Obj<'_>,
) -> PyResult<String> {
    let canonical = Format::Ledger.encode(node)?;
    let compute = || ledger::block(secret, protocol, role, kind, &canonical);
    let bytes = if canonical.len() > 4096 {
        node.py().detach(compute)
    } else {
        compute()
    };
    Ok(ledger::hex(bytes))
}

fn json(node: &Obj<'_>) -> PyResult<String> {
    String::from_utf8(Format::Sse.encode(node)?).map_err(|_| invalid("invalid JSON"))
}

// Responses can replay the same assistant text as a string or a content part.
#[pyfunction]
pub(super) fn agent_ledger_node<'py>(
    role: &str,
    kind: &str,
    node: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    if role != "assistant"
        || kind != "text"
        || !matches!(label(&tag(node)?)?, "text" | "output_text")
    {
        return Ok(node.clone());
    }
    let out = PyDict::new(node.py());
    out.set_item("type", "output_text")?;
    for (key, value) in node.cast::<PyDict>()?.iter() {
        if !key.eq("type")?
            && !value.is_none()
            && !value.cast::<PyList>().is_ok_and(|v| v.is_empty())
        {
            out.set_item(key, value)?;
        }
    }
    Ok(out.into_any())
}

fn fingerprint(
    secret: &[u8],
    protocol: &str,
    unit: &Unit<'_>,
) -> PyResult<(String, Option<String>)> {
    let node = if protocol == "responses" {
        agent_ledger_node(&unit.role, unit.kind, &unit.node)?
    } else {
        unit.node.clone()
    };
    if let Some(key) = unit.keyed() {
        // A digest made before the field name was included is never a match.
        let pair = (key, &node).into_pyobject(node.py())?;
        return Ok((digest(secret, protocol, &unit.role, "field", &pair)?, None));
    }
    let current = digest(secret, protocol, &unit.role, unit.kind, &node)?;
    let legacy = (!node.is(&unit.node))
        .then(|| digest(secret, protocol, &unit.role, unit.kind, &unit.node))
        .transpose()?;
    Ok((current, legacy))
}

fn unfamiliar(protocol: &str, u: &Unit<'_>, out: &mut BTreeSet<String>) -> PyResult<()> {
    let extra = clean::agent_extra_paths(protocol, u.kind, &u.node)?;
    if u.kind != "other" && extra.is_empty() {
        return Ok(());
    }
    let mut steps: Vec<_> = u
        .path
        .iter()
        .map(|s| match s {
            Step::Key(k) => exchange::Step::Field(k.clone()),
            Step::Index(i) => exchange::Step::Index(*i),
        })
        .collect();
    let tag = tag(&u.node)?;
    let name = label(&tag)?;
    if u.kind == "other" {
        out.insert(exchange::shape(&steps, Some(name)));
    }
    for suffix in extra.iter() {
        steps.truncate(u.path.len());
        steps.extend(suffix.extract::<Vec<exchange::Step>>()?);
        out.insert(exchange::shape(&steps, Some(name)));
    }
    Ok(())
}

struct Part {
    unit: Py<PyAny>,
    direction: &'static str,
    digest: String,
    repeated: bool,
}

fn trusted_text(unit: &Unit<'_>, lines: &mut Vec<String>) -> PyResult<()> {
    if unit.kind == "text"
        && matches!(unit.role.as_str(), "user" | "system" | "developer")
        && let Some(t) = member(&unit.node, "text")?
        && t.is_instance_of::<PyString>()
    {
        lines.push(t.extract()?);
    }
    Ok(())
}

#[pyfunction]
fn agent_trusted_text(protocol: &str, body: &Dict<'_>) -> PyResult<String> {
    let mut lines = vec![];
    for unit in units(Protocol::parse(protocol)?, body)? {
        trusted_text(&unit, &mut lines)?;
    }
    Ok(lines.join("\n"))
}

#[pyclass]
pub(super) struct AgentHistory {
    protocol: String,
    parts: Vec<Part>,
    order: Vec<usize>,
    adjacent: Vec<Range<usize>>,
    repeated: Py<PyDict>,
    #[pyo3(get)]
    pub(super) fresh: usize,
}

type Pass<'py> = (Dict<'py>, Bound<'py, PyList>, Bound<'py, PyList>);

#[pymethods]
impl AgentHistory {
    #[new]
    pub(super) fn new<'py>(
        protocol: String,
        body: &Dict<'py>,
        prepared: &Obj<'py>,
        checks: Vec<String>,
        lookup: &Obj<'py>,
        unit_type: &Obj<'py>,
    ) -> PyResult<Self> {
        let py = body.py();
        let key = prepared.getattr("secret")?;
        let secret = key.extract::<&[u8]>()?;
        let units = units(Protocol::parse(&protocol)?, body)?;
        let mut shapes = BTreeSet::new();
        let mut parts = Vec::with_capacity(units.len());
        let mut legacy = vec![];
        for u in &units {
            if u.kind == "opaque" {
                let first = matches!(u.path.as_slice(), [Step::Key(name), Step::Index(0)] if name=="system");
                coverage::agent_validate_opaque(&u.node, &u.role, first)?;
            }
            unfamiliar(&protocol, u, &mut shapes)?;
            let (digest, old) = fingerprint(secret, &protocol, u)?;
            legacy.push(old);
            let model = u.role == "assistant"
                && matches!(u.kind, "text" | "tool_use" | "reasoning" | "opaque");
            parts.push(Part {
                unit: unit_type
                    .call1((path(py, &u.path)?, &u.role, u.kind, &u.node))?
                    .unbind(),
                direction: if model { "out" } else { "in" },
                digest,
                repeated: false,
            });
        }
        let mut adjacent = vec![];
        // Earlier individual checks cannot attest to the new neighbours or layers.
        let mut i = 0;
        while i < units.len() {
            let start = i;
            i += 1;
            let Some(group) = units[start].group() else {
                continue;
            };
            while i < units.len() && units[i].group() == Some(group) {
                i += 1;
            }
            if i - start < 2 {
                continue;
            }
            let values = PyList::new(py, &checks)?;
            for part in &parts[start..i] {
                values.append(&part.digest)?;
            }
            let context = digest(secret, &protocol, "user", "parts", &values)?;
            for (index, part) in parts[start..i].iter_mut().enumerate() {
                let pair = (&context, index).into_pyobject(py)?;
                part.digest = digest(secret, &protocol, "user", "part", &pair)?;
            }
            adjacent.push(start..i);
        }
        let loads = py.import("json")?.getattr("loads")?;
        let mut order = Vec::with_capacity(parts.len());
        let mut fresh = 0;
        let mut model_fresh = 0;
        let repeated = PyDict::new(py);
        let replayed = prepared.getattr("repeated")?;
        for direction in ["in", "out"] {
            let start = order.len();
            order.extend(
                parts
                    .iter()
                    .enumerate()
                    .filter_map(|(i, p)| (p.direction == direction).then_some(i)),
            );
            let group = &order[start..];
            let keys = PyList::new(py, group.iter().map(|&i| &parts[i].digest))?;
            for &i in group {
                if let Some(d) = &legacy[i] {
                    keys.append(d)?;
                }
            }
            let wires = lookup.call1((direction, keys))?.cast_into::<PyDict>()?;
            let found = replayed.get_item(direction)?.cast_into::<PyList>()?;
            for &i in group {
                let part = &mut parts[i];
                let mut wire = wires.get_item(&part.digest)?;
                if wire.is_none()
                    && let Some(old) = &legacy[i]
                    && let Some(value) = wires.get_item(old)?
                {
                    part.digest.clone_from(old);
                    wire = Some(value);
                }
                if let Some(value) = wire {
                    repeated.set_item(path(py, &units[i].path)?, loads.call1((value,))?)?;
                    found.append(&part.digest)?;
                    part.repeated = true;
                } else {
                    fresh += 1;
                    model_fresh += usize::from(direction == "out");
                }
            }
            if direction == "out" {
                prepared.setattr("model_blocks", group.len())?;
            }
        }
        adjacent.retain(|group| parts[group.clone()].iter().any(|part| !part.repeated));
        prepared.setattr("model_fresh", model_fresh)?;
        prepared.setattr("unfamiliar", PyList::new(py, shapes)?)?;
        Ok(Self {
            protocol,
            parts,
            order,
            adjacent,
            repeated: repeated.unbind(),
            fresh,
        })
    }

    // The Studio receipt stores only role and ledger positions, never the
    // original request. Receipt order groups directions, message order does not.
    pub(super) fn outline<'py>(
        &self,
        body: &Dict<'py>,
        instruction: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let py = body.py();
        let input = field(body, "messages")?;
        let n = input.cast::<PyList>().map_or(0, |v| v.len());
        let mut order = Vec::with_capacity(self.order.len());
        for &i in &self.order {
            let unit = self.parts[i].unit.bind(py);
            order.push((
                unit.getattr("path")?.extract()?,
                unit.getattr("kind")?.extract()?,
                unit.getattr("role")?.extract()?,
            ));
        }
        let positions =
            exchange::outline(n, &order).ok_or_else(|| invalid("invalid message path"))?;
        let messages = PyList::empty(py);
        for (msg, (blocks, calls, reasoning)) in rows(&input).zip(positions) {
            if !msg.is_instance_of::<PyDict>() {
                messages.append(py.None())?;
                continue;
            }
            let role = msg.call_method1("get", ("role", ""))?.str()?;
            let row = record!(py,"role"=>role,"blocks"=>blocks);
            if !calls.is_empty() {
                row.set_item("calls", calls)?;
            }
            if let Some(index) = reasoning {
                row.set_item("reasoning", index)?;
            }
            messages.append(row)?;
        }
        let outline = PyDict::new(py);
        outline.set_item("messages", messages)?;
        walk::agent_instruction(&self.protocol, &outline, instruction)?;
        let placed = PyList::empty(py);
        for msg in rows(&field(&outline, "messages")?) {
            if !msg.is_none() {
                placed.append(msg)?;
            }
        }
        let tools = field(body, "tools")?;
        let count = tools.cast::<PyList>().map_or(0, |v| v.len());
        Ok(record!(py,"messages"=>placed,"tools"=>count))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn rewrite<'py>(
        &self,
        prepared: &Obj<'py>,
        conv_id: &str,
        structural: &Bound<'py, PyList>,
        service: &Obj<'py>,
        proto: &Obj<'py>,
        layers: &Obj<'py>,
    ) -> PyResult<Pass<'py>> {
        let py = prepared.py();
        let module = access::service_module(py)?;
        let layer_down = module.getattr("_LayerDown")?;
        let entry = module.getattr("LedgerEntry")?;
        let state = prepared.getattr("state")?;
        let settings = prepared.getattr("settings")?;
        let entities = state.getattr("entities")?;
        let replaced = self.repeated.bind(py).copy()?;
        let checked = structural.get_slice(0, structural.len());
        let entries = PyList::empty(py);
        let mut totals = IndexMap::<String, usize>::new();
        let mut withheld = IndexMap::<String, usize>::new();
        let mut adjusted = std::collections::HashMap::new();
        let mut crossing = std::collections::HashMap::new();
        let mut failures = HashSet::new();
        for group in &self.adjacent {
            let texts = self.parts[group.clone()]
                .iter()
                .map(|part| {
                    part.unit
                        .bind(py)
                        .getattr("node")?
                        .get_item("text")?
                        .extract::<String>()
                })
                .collect::<PyResult<Vec<_>>>()?;
            let found = match module
                .getattr("pipeline")?
                .call_method1("sanitize", (&state, texts.concat(), &settings, layers))
            {
                Ok(found) => found,
                Err(err)
                    if err.is_instance_of::<PyException>(py)
                        && !err.is_instance(py, &layer_down) =>
                {
                    // Without a successful joint check each member must be withheld.
                    failures.extend(group.clone());
                    continue;
                }
                Err(err) => return Err(err),
            };
            let (texts, hits) = mask(texts, &found)?;
            for (offset, id) in hits {
                crossing.insert(group.start + offset, entity_type(&entities, &id)?);
            }
            for (i, s) in group.clone().zip(texts) {
                let unit = self.parts[i].unit.bind(py);
                let node = unit.getattr("node")?.cast_into::<PyDict>()?;
                if !node
                    .get_item("text")?
                    .is_some_and(|v| v.extract::<&str>().ok() == Some(&s))
                {
                    let copy = node.copy()?;
                    copy.set_item("text", s)?;
                    adjusted.insert(i, change_node(unit, &copy)?);
                }
            }
        }
        let mut held = HashSet::new();
        for &i in &self.order {
            let part = &self.parts[i];
            if part.repeated {
                continue;
            }
            let unit = part.unit.bind(py);
            let path = unit.getattr("path")?;
            let kind = unit.getattr("kind")?;
            let candidate = adjusted.get(&i).unwrap_or(unit);
            let (mut node, mut reason, mut counts): (Obj<'_>, String, Dict<'_>) = service
                .call_method1(
                    "_new",
                    (proto, candidate, part.direction, &state, &settings, layers),
                )?
                .extract()?;
            if failures.contains(&i) && reason.is_empty() {
                let failed = module
                    .getattr("ledger")?
                    .getattr("REASONS")?
                    .get_item("failed")?;
                node = proto.call_method1("placeholder", (unit, failed))?;
                reason = "failed".into();
                counts = PyDict::new(py);
            }
            if reason.is_empty()
                && let Some(key) = crossing.get(&i)
            {
                bump(&counts, key)?;
            }
            replaced.set_item(&path, &node)?;
            // Signed items are checked after their editable children are rebuilt.
            if !kind.eq("opaque")? {
                coverage::checked_strings(&checked, kind.extract()?, &node, false, false, 0)?;
            }
            if unit.getattr("keyed")?.is_truthy()? {
                checked.append(path.get_item(-1)?)?;
            }
            entries.append(entry.call1((
                conv_id,
                part.direction,
                &part.digest,
                json(&unit.getattr("node")?)?,
                json(&node)?,
                &reason,
                &counts,
            ))?)?;
            for (key, value) in counts.iter() {
                *totals.entry(key.extract()?).or_default() += value.extract::<usize>()?;
            }
            if !reason.is_empty() {
                held.insert(&part.digest);
                *withheld.entry(reason).or_default() += 1;
            }
        }
        for (field, values) in [("replaced", totals), ("withheld", withheld)] {
            let counter = prepared.getattr(field)?;
            counter.call_method0("clear")?;
            counter.call_method1("update", (values,))?;
        }
        for group in &self.adjacent {
            let mut joined = String::new();
            for part in &self.parts[group.clone()] {
                let path = part.unit.bind(py).getattr("path")?;
                joined.push_str(
                    replaced
                        .as_any()
                        .get_item(path)?
                        .get_item("text")?
                        .extract::<&str>()?,
                );
            }
            checked.append(joined)?;
        }
        prepared.setattr("new", entries.len())?;
        let blocks = PyList::empty(py);
        for &i in &self.order {
            let part = &self.parts[i];
            let status = if part.repeated {
                "повторён"
            } else if held.contains(&part.digest) {
                "удержан"
            } else {
                "новый"
            };
            blocks.append(record!(py,"direction"=>part.direction,"digest"=> &part.digest,"kind"=>part.unit.bind(py).getattr("kind")?,"status"=>status))?;
        }
        prepared.setattr("blocks", blocks)?;
        Ok((replaced, checked, entries))
    }

    // Before the instruction is inserted only the original role-bearing text
    // may contribute trusted hosts. The instruction is identified by identity.
    pub(super) fn envelope<'py>(
        &self,
        body: &Dict<'py>,
        instruction: &Obj<'py>,
        trust: bool,
    ) -> PyResult<(Dict<'py>, Vec<String>, String)> {
        let py = body.py();
        let proto = Protocol::parse(&self.protocol)?;
        let repeated = self.repeated.bind(py);
        let mut frozen = vec![];
        let mut trusted = vec![];
        for u in units(proto, body)? {
            if trust {
                trusted_text(&u, &mut trusted)?;
            }
            if repeated.contains(path(py, &u.path)?)? {
                frozen.push(coverage::identity(&u.node, &u.role, u.kind, u.keyed())?);
            }
        }
        let wrapped = proto == Protocol::Responses
            && repeated.contains(("input",))?
            && field(body, "input")?.is_instance_of::<PyString>();
        let body = walk::agent_instruction(&self.protocol, body, instruction)?;
        for u in units(proto, &body)? {
            let prompt = u.kind == "text"
                && matches!(u.role.as_str(), "system" | "developer")
                && u.node.is_instance_of::<PyDict>()
                && u.node.len()? == 2
                && matches!(label(&tag(&u.node)?)?, "text" | "input_text")
                && field(&u.node, "text")?.is(instruction);
            let system = proto == Protocol::Anthropic
                && matches!(u.path.as_slice(),[Step::Key(k)] if k=="system")
                && repeated.contains(("system",))?;
            let input = wrapped
                && matches!(u.path.as_slice(),[Step::Key(k),Step::Index(1),Step::Key(c),Step::Index(0)] if k=="input" && c=="content");
            if prompt || system || input {
                frozen.push(coverage::identity(&u.node, &u.role, u.kind, u.keyed())?);
            }
        }
        Ok((body, frozen, trusted.join("\n")))
    }
}

fn mask(texts: Vec<String>, found: &Obj<'_>) -> PyResult<(Vec<String>, exchange::Hits)> {
    let spans = found.getattr("spans")?;
    if !spans.is_truthy()? {
        return Ok((texts, vec![]));
    }
    let mut records = vec![];
    for span in spans.try_iter()? {
        let s = span?;
        records.push((
            s.getattr("start")?.extract()?,
            s.getattr("end")?.extract()?,
            s.getattr("surrogate")?.extract()?,
            s.getattr("entity_id")?.extract()?,
        ));
    }
    found
        .py()
        .detach(|| exchange::crossings(texts, records))
        .ok_or_else(|| invalid("invalid spans"))
}

fn entity_type(entities: &Obj<'_>, id: &str) -> PyResult<String> {
    entities
        .get_item(id)?
        .getattr("type")?
        .getattr("value")?
        .extract()
}

fn bump(counts: &Dict<'_>, key: &str) -> PyResult<()> {
    let n: usize = counts
        .get_item(key)?
        .map(|v| v.extract())
        .transpose()?
        .unwrap_or(0);
    counts.set_item(key, n + 1)
}

fn change_node<'py>(unit: &Obj<'py>, node: &Dict<'py>) -> PyResult<Obj<'py>> {
    unit.get_type().call1((
        unit.getattr("path")?,
        unit.getattr("role")?,
        unit.getattr("kind")?,
        node,
    ))
}

#[pyfunction]
pub(super) fn agent_model_kind(protocol: &str, local: &Obj<'_>) -> PyResult<String> {
    let tag = tag(local)?;
    let kind = match Protocol::parse(protocol)? {
        Protocol::Chat if local.contains("function")? => "tool_use",
        Protocol::Chat => "text",
        Protocol::Responses if walk::opaque(label(&tag)?) => "opaque",
        Protocol::Responses if tag.eq("output_text")? => "text",
        Protocol::Responses => "tool_use",
        Protocol::Anthropic => match tag.extract::<&str>()? {
            "thinking" | "redacted_thinking" | "server_tool_use" | "web_search_tool_result" => {
                "opaque"
            }
            other => other,
        },
    };
    Ok(kind.to_owned())
}

#[pyfunction]
pub(super) fn agent_record<'py>(
    repo: &Obj<'py>,
    proto: &Obj<'py>,
    chat: &str,
    pairs: &Bound<'py, PyList>,
    secret: &[u8],
    conv: &str,
    entry: &Obj<'py>,
) -> PyResult<()> {
    let protocol = proto.getattr("name")?;
    let protocol = protocol.extract::<&str>()?;
    let entries = PyList::empty(proto.py());
    for pair in pairs.iter() {
        let (local, wire): (Obj<'_>, Obj<'_>) = pair.extract()?;
        let kind = agent_model_kind(protocol, &local)?;
        let node = if protocol == "responses" {
            agent_ledger_node("assistant", &kind, &local)?
        } else {
            local.clone()
        };
        let id = digest(secret, protocol, "assistant", &kind, &node)?;
        entries.append(entry.call1((conv, "out", id, json(&local)?, json(&wire)?))?)?;
    }
    if !entries.is_empty() {
        repo.call_method1("add_ledger", (chat, entries))?;
    }
    Ok(())
}

// A single request unit can contain several cleaned strings. A single block
// policy or private address collision withholds the whole unit, including any
// fields already rewritten by the preceding callbacks.
#[pyclass]
struct Redactions {
    sanitize: Py<PyAny>,
    state: Py<PyAny>,
    settings: Py<PyAny>,
    layers: Py<PyAny>,
    model: Option<Py<PyDict>>,
    entities: Py<PyAny>,
    policies: Option<Py<PyAny>>,
    block: Py<PyAny>,
    counts: Py<PyDict>,
    blocked: Option<String>,
    collided: bool,
}

#[pymethods]
impl Redactions {
    fn __call__<'py>(&mut self, value: &Obj<'py>) -> PyResult<Obj<'py>> {
        let py = value.py();
        let sanitize = self.sanitize.bind(py);
        let state = self.state.bind(py);
        let settings = self.settings.bind(py);
        let found = match &self.model {
            Some(options) => sanitize.call((state, value, settings), Some(options.bind(py)))?,
            None => sanitize.call1((state, value, settings, self.layers.bind(py)))?,
        };
        if let Some(policies) = &self.policies {
            for notice in found.getattr("blocked_surrogates")?.try_iter()? {
                for kind in notice?.getattr("held")?.try_iter()? {
                    let kind = kind?;
                    if policies
                        .bind(py)
                        .call_method1("get", (&kind,))?
                        .is(self.block.bind(py))
                    {
                        self.blocked
                            .get_or_insert(kind.getattr("value")?.extract()?);
                    }
                }
            }
            for notice in found.getattr("notices")?.try_iter()? {
                if notice?.getattr("code")?.eq("surrogate_private_ip")? {
                    self.collided = true;
                    break;
                }
            }
        }
        let entities = self.entities.bind(py);
        for span in found.getattr("blocked")?.try_iter()? {
            let id = span?.getattr("entity_id")?;
            self.blocked
                .get_or_insert(entity_type(entities, id.extract()?)?);
        }
        for span in found.getattr("spans")?.try_iter()? {
            let id = span?.getattr("entity_id")?;
            bump(self.counts.bind(py), &entity_type(entities, id.extract()?)?)?;
        }
        found.getattr("sanitized")
    }
}

fn tool_parts<'py>(
    unit: &Obj<'py>,
    field_name: &str,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    sanitize: &Obj<'py>,
    counts: &Dict<'py>,
) -> PyResult<Obj<'py>> {
    let node = unit.getattr("node")?.cast_into::<PyDict>()?;
    let value = field(&node, field_name)?;
    let Ok(items) = value.cast::<PyList>() else {
        return Ok(unit.clone());
    };
    let parts = items.get_slice(0, items.len());
    for (start, strings) in coverage::text_runs(&parts)? {
        let texts = strings.extract::<Vec<String>>()?;
        let found = sanitize.call1((state, texts.concat(), settings, layers))?;
        let (texts, hits) = mask(texts, &found)?;
        for (_, id) in hits {
            bump(counts, &entity_type(&state.getattr("entities")?, &id)?)?;
        }
        for (i, s) in texts.into_iter().enumerate() {
            let old = parts.get_item(start + i)?;
            if !old.get_item("text")?.eq(&s)? {
                let part = old.cast::<PyDict>()?.copy()?;
                part.set_item("text", s)?;
                parts.set_item(start + i, part)?;
            }
        }
    }
    let changed = node.copy()?;
    changed.set_item(field_name, parts)?;
    change_node(unit, &changed)
}

pub(super) type NewUnit<'py> = (Obj<'py>, &'static str, Dict<'py>);

#[pyfunction]
#[allow(clippy::too_many_arguments)]
pub(super) fn agent_new<'py>(
    proto: &Obj<'py>,
    original: &Obj<'py>,
    direction: &str,
    state: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
) -> PyResult<NewUnit<'py>> {
    let py = proto.py();
    let module = access::service_module(py)?;
    let pipeline = module.getattr("pipeline")?;
    let reasons = module.getattr("ledger")?.getattr("REASONS")?;
    let layer_down = module.getattr("_LayerDown")?;
    let mut unit = original.clone();
    let kind = unit.getattr("kind")?;
    let kind = kind.extract::<&str>()?;
    let protocol = Protocol::parse(proto.getattr("name")?.extract()?)?;
    let withheld =
        |unit: &Obj<'py>, reason: &'static str, blocked: Option<&str>| -> PyResult<NewUnit<'py>> {
            let mut message = reasons.get_item(reason)?.extract::<String>()?;
            if let Some(t) = blocked {
                message = message.replace("{type}", t)
            }
            Ok((
                proto.call_method1("placeholder", (unit, message))?,
                reason,
                PyDict::new(py),
            ))
        };
    if kind == "media" {
        return withheld(&unit, "media", None);
    }
    let mut nested = false;
    if !matches!(kind, "opaque" | "reasoning") {
        let media = protocol::agent_marker(reasons.get_item("media")?.extract()?);
        let text_type = if protocol == Protocol::Responses {
            "input_text"
        } else {
            "text"
        };
        let (node, held) =
            clean::agent_hold_media(unit.getattr("node")?, text_type, &text(py, &media))?;
        if held {
            unit = unit.get_type().call1((
                unit.getattr("path")?,
                unit.getattr("role")?,
                kind,
                node,
            ))?;
            nested = true;
        }
    }
    // A model message missing from the journal may contain newly derived
    // originals. Run layers 1–3, except for untouched unsigned reasoning,
    // where the known spellings alone suffice. Never invoke remote layers.
    let model = if direction == "out" {
        let options = PyDict::new(py);
        if kind == "reasoning" {
            options.set_item("detectors", (module.getattr("dictionary")?,))?;
        } else {
            options.set_item("detectors", pipeline.getattr("DETECTORS")?)?;
        }
        Some(options.unbind())
    } else {
        None
    };
    let counts = PyDict::new(py);
    let sanitize = pipeline.getattr("sanitize")?;
    let clean = Bound::new(
        py,
        Redactions {
            sanitize: sanitize.clone().unbind(),
            state: state.clone().unbind(),
            settings: settings.clone().unbind(),
            layers: layers.clone().unbind(),
            model,
            entities: state.getattr("entities")?.unbind(),
            policies: if direction == "in" {
                Some(settings.getattr("policies")?.unbind())
            } else {
                None
            },
            block: module.getattr("Policy")?.getattr("BLOCK")?.unbind(),
            counts: counts.clone().unbind(),
            blocked: None,
            collided: false,
        },
    )?;
    let rewritten = (|| {
        if kind == "tool_result" {
            unit = tool_parts(
                &unit,
                protocol.result_field(),
                state,
                settings,
                layers,
                &sanitize,
                &counts,
            )?;
        }
        proto.call_method1("sanitize_unit", (&unit, &clean))
    })();
    let node = match rewritten {
        Ok(node) => node,
        Err(err) if err.is_instance_of::<PyException>(py) && !err.is_instance(py, &layer_down) => {
            return withheld(&unit, "failed", None);
        }
        Err(err) => return Err(err),
    };
    let result = clean.borrow();
    if let Some(t) = &result.blocked {
        return withheld(&unit, "blocked", Some(t));
    }
    if result.collided {
        return withheld(&unit, "address", None);
    }
    let held = nested
        || proto
            .call_method1("contains_media", (&unit,))?
            .is_truthy()?;
    Ok((node, if held { "media" } else { "" }, counts))
}

/// Concurrent requests can produce two wire variants for the same local
/// node. Retain the winning ledger row and bind this receipt to its own bytes.
#[pyfunction]
pub(super) fn agent_versions<'py>(
    secret: &[u8],
    ignored: &Obj<'py>,
    replace: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = ignored.py();
    let versions = PyDict::new(py);
    for row in ignored.try_iter()? {
        let row = row?;
        let direction = row.getattr("direction")?;
        let old = row.getattr("digest")?;
        let payload = (&old, row.getattr("wire")?).into_pyobject(py)?;
        let hash = digest(secret, "receipt", direction.extract()?, "wire", &payload)?;
        let kwargs = PyDict::new(py);
        kwargs.set_item("digest", hash)?;
        versions.set_item((direction, old), replace.call((row,), Some(&kwargs))?)?;
    }
    Ok(versions)
}

#[pyfunction]
pub(super) fn agent_bind_versions(versions: &Dict<'_>, blocks: &Bound<'_, PyList>) -> PyResult<()> {
    for block in blocks.iter() {
        if !block.get_item("status")?.eq("повторён")?
            && let Some(version) =
                versions.get_item((block.get_item("direction")?, block.get_item("digest")?))?
        {
            block.set_item("digest", version.getattr("digest")?)?;
        }
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentHistory>()?;
    export!(
        m,
        digest,
        agent_ledger_node,
        agent_trusted_text,
        agent_record,
        agent_model_kind,
        agent_new,
        agent_versions,
        agent_bind_versions
    );
    Ok(())
}

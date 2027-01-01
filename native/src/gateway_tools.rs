//! Buffered tool arguments. A fragment is never restored before its complete
//! call has been identified, checked against held names, and parsed.
use super::*;
use std::collections::{BTreeMap, HashSet};

pub(super) fn loads<'py>(py: Python<'py>, raw: &str) -> PyResult<Option<Obj<'py>>> {
    match py.import("json")?.call_method1("loads", (raw,)) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(None),
        Err(e) => Err(e),
    }
}

fn string(node: &Obj<'_>, key: &str) -> PyResult<Option<String>> {
    member(node, key)?
        .map(|v| {
            v.extract::<String>()
                .map_err(|_| invalid("tool name or id"))
        })
        .transpose()
}

struct Call {
    id: Option<String>,
    name: Option<String>,
    kind: Py<PyAny>,
    names: HashSet<String>,
    raw: String,
    order: usize,
}

impl Call {
    fn new(
        part: &Obj<'_>,
        order: usize,
        id: Option<String>,
        name: Option<String>,
    ) -> PyResult<Self> {
        let kind = member(part, "type")?
            .unwrap_or_else(|| text(part.py(), "function"))
            .unbind();
        Ok(Self {
            id,
            name,
            kind,
            names: HashSet::new(),
            raw: String::new(),
            order,
        })
    }
    fn held(&self, hold: &HashSet<String>, known: &HashSet<String>, complete: bool) -> bool {
        if hold.is_empty() {
            return false;
        }
        let Some(name) = self.name.as_ref().filter(|n| !n.is_empty()) else {
            return true;
        };
        if hold.contains(name) || !hold.is_disjoint(&self.names) {
            return true;
        }
        !complete
            && self
                .names
                .iter()
                .chain([name])
                .any(|part| !known.contains(part) && hold.iter().any(|tool| tool.starts_with(part)))
    }
}

#[pyclass(module = "_cleaner_core")]
#[derive(Default)]
pub(super) struct AgentCalls {
    calls: BTreeMap<usize, Call>,
    last: usize,
}

impl AgentCalls {
    fn index(&self, part: &Dict<'_>, id: Option<&str>) -> PyResult<usize> {
        if let Some(value) = part.get_item("index")? {
            if !value.is_exact_instance_of::<PyInt>() {
                return Err(invalid("tool index"));
            }
            return value.extract().map_err(|_| invalid("tool index"));
        }
        let Some(id) = id else { return Ok(self.last) };
        if let Some((i, _)) = self
            .calls
            .iter()
            .filter(|(_, call)| call.id.as_deref() == Some(id))
            .min_by_key(|(_, call)| call.order)
        {
            return Ok(*i);
        }
        self.calls.keys().next_back().map_or(Ok(0), |i| {
            i.checked_add(1).ok_or_else(|| invalid("tool index"))
        })
    }
}

fn delta<'py>(py: Python<'py>, index: usize, data: &Obj<'py>) -> PyResult<Obj<'py>> {
    Ok(record!(py,"index"=>index,"function"=>record!(py,"arguments"=>data)))
}

#[pymethods]
impl AgentCalls {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn part_index(&self, part: &Dict<'_>) -> PyResult<usize> {
        self.index(part, string(part, "id")?.as_deref())
    }

    pub(super) fn heads<'py>(
        &mut self,
        parts: &Obj<'py>,
        known: &Obj<'py>,
        hold: &Obj<'py>,
    ) -> PyResult<Bound<'py, PyList>> {
        let py = parts.py();
        let out = PyList::empty(py);
        for item in rows(parts) {
            let part = item.cast::<PyDict>().map_err(|_| invalid("tool call"))?;
            let function = field(part, "function")?;
            let ident = string(part, "id")?;
            let name = string(&function, "name")?;
            let index = self.index(part, ident.as_deref())?;
            self.last = index;
            let order = self.calls.len();
            let entry = self.calls.entry(index);
            let name_part = name.as_deref().unwrap_or("");
            let call = match entry {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    let head = part.copy()?;
                    let func = if let Ok(d) = function.cast::<PyDict>() {
                        d.copy()?
                    } else {
                        PyDict::new(py)
                    };
                    func.set_item("arguments", "")?;
                    head.set_item("index", index)?;
                    head.set_item("function", func)?;
                    out.append(head)?;
                    slot.insert(Call::new(part, order, ident, name.clone())?)
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    let call = slot.into_mut();
                    let identifier = ident.as_deref().unwrap_or("");
                    let new_id = !identifier.is_empty() && call.id.as_deref() != Some(identifier);
                    let new_name = !name_part.is_empty()
                        && !(call.name.as_deref() == Some(name_part)
                            && (known.contains(name_part)? || hold.contains(name_part)?));
                    if new_name || new_id {
                        let head = delta(py, index, &text(py, ""))?;
                        if new_name {
                            call.name.get_or_insert_default().push_str(name_part);
                            head.get_item("function")?.set_item("name", name_part)?;
                        }
                        if new_id {
                            call.id.get_or_insert_default().push_str(identifier);
                            head.set_item("id", identifier)?;
                        }
                        out.append(head)?;
                    }
                    call
                }
            };
            if !name_part.is_empty() {
                call.names.insert(name_part.into());
            }
            call.raw.push_str(label(&field(&function, "arguments")?)?);
        }
        Ok(out)
    }

    pub(super) fn complete(&mut self, parts: &Obj<'_>) -> PyResult<()> {
        for (index, part) in rows(parts).enumerate() {
            let function = field(&part, "function")?;
            if !function.is_instance_of::<PyDict>() {
                continue;
            }
            let mut call = Call::new(
                &part,
                index,
                string(&part, "id")?,
                string(&function, "name")?,
            )?;
            let data = field(&function, "arguments")?;
            if data.is_truthy()? {
                call.raw = data.extract::<String>().map_err(|_| invalid("arguments"))?
            }
            self.calls.insert(index, call);
        }
        Ok(())
    }

    pub(super) fn close<'py>(
        &mut self,
        restore: &Obj<'py>,
        hold: HashSet<String>,
        known: HashSet<String>,
        complete: bool,
        pairs: &Bound<'py, PyList>,
    ) -> PyResult<Bound<'py, PyList>> {
        let py = restore.py();
        let out = PyList::empty(py);
        for (&index, call) in &self.calls {
            let raw = if call.raw.is_empty() {
                "{}"
            } else {
                call.raw.as_str()
            };
            let Some(value) = loads(py, raw)? else {
                out.append(delta(py, index, &text(py, raw))?)?;
                continue;
            };
            let (restored, shown) = if call.held(&hold, &known, complete) {
                (value, text(py, raw))
            } else {
                let restored = restore.call1((value,))?;
                let shown = arguments(&restored)?;
                (restored, shown)
            };
            out.append(delta(py, index, &shown)?)?;
            let node = |args: Obj<'py>| -> PyResult<_> {
                let f = record!(py,"name"=>call.name.as_deref(),"arguments"=>args);
                Ok(record!(py,"id"=>call.id.as_deref(),"type"=>call.kind.bind(py),"function"=>f))
            };
            pairs.append((node(restored)?, node(text(py, raw))?))?;
        }
        self.calls.clear();
        Ok(out)
    }

    pub(super) fn cut<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for (i, call) in std::mem::take(&mut self.calls) {
            if !call.raw.is_empty() {
                out.append(delta(py, i, &text(py, &call.raw))?)?
            }
        }
        Ok(out)
    }
}

pub(super) fn agent_anthropic_input<'py>(
    start: &Dict<'py>,
    raw: &str,
    restore: &Obj<'py>,
    pairs: &Bound<'py, PyList>,
) -> PyResult<Option<Obj<'py>>> {
    let py = start.py();
    let value = if raw.is_empty() {
        let input = field(start, "input")?;
        if input.is_truthy()? {
            input
        } else {
            PyDict::new(py).into_any()
        }
    } else if let Some(value) = loads(py, raw)? {
        value
    } else {
        return Ok(Some(text(py, raw)));
    };
    let restored = restore.call1((&value,))?;
    let emit = !raw.is_empty() || value.is_truthy()?;
    let node = |v: &Obj<'py>| -> PyResult<_> {
        Ok(
            record!(py,"type"=>"tool_use","id"=>field(start,"id")?,"name"=>field(start,"name")?,"input"=>v),
        )
    };
    pairs.append((node(&restored)?, node(&value)?))?;
    if emit {
        arguments(&restored).map(Some)
    } else {
        Ok(None)
    }
}

#[pyfunction]
pub(super) fn agent_item_key<'py>(
    keys: &Dict<'py>,
    ids: &Dict<'py>,
    item: &Obj<'py>,
    index: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = keys.py();
    let by_id = (item, py.None()).into_pyobject(py)?;
    let by_index = (py.None(), index).into_pyobject(py)?;
    let first = if item.is_none() {
        None
    } else {
        keys.get_item(&by_id)?
    };
    let second = if index.is_none() {
        None
    } else {
        keys.get_item(&by_index)?
    };
    if let (Some(a), Some(b)) = (&first, &second)
        && !a.eq(b)?
    {
        return Err(invalid("conflicting output item"));
    }
    let key = first.or(second).unwrap_or_else(|| {
        if item.is_none() {
            by_index.clone().into_any()
        } else {
            by_id.clone().into_any()
        }
    });
    if !item.is_none() {
        if let Some(previous) = ids.get_item(&key)?
            && !previous.eq(item)?
        {
            return Err(invalid("conflicting output item id"));
        }
        ids.set_item(&key, item)?;
        keys.set_item(by_id, &key)?;
    }
    if !index.is_none() {
        keys.set_item(by_index, &key)?
    }
    Ok(key)
}

#[pyfunction]
pub(super) fn agent_tool_input<'py>(
    cache: &Dict<'py>,
    slot: &Obj<'py>,
    name: &str,
    raw: &str,
    restore: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = cache.py();
    if let Some(pair) = cache.get_item(slot)? {
        let previous = pair.get_item(0)?;
        let old = previous.extract::<&str>()?;
        if old != raw {
            if name != "arguments" {
                return Err(invalid("conflicting tool input"));
            }
            let (Some(a), Some(b)) = (loads(py, old)?, loads(py, raw)?) else {
                return Err(invalid("conflicting tool arguments"));
            };
            if Format::Sorted.encode(&a)? != Format::Sorted.encode(&b)? {
                return Err(invalid("conflicting tool arguments"));
            }
        }
        return pair.get_item(1);
    }
    let restored = if name == "arguments" {
        if let Some(value) = loads(py, raw)? {
            arguments(&restore.call1((value,))?)?
        } else {
            text(py, raw)
        }
    } else {
        restore.call1((raw,))?
    };
    cache.set_item(slot, (raw, &restored))?;
    Ok(restored)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentCalls>()?;
    export!(m, agent_tool_input, agent_item_key);
    Ok(())
}

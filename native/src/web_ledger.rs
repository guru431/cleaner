//! Page rows, demo material and Studio context totals. The separate Studio
//! path never loads message bodies, receipts or keys.
use super::{
    Dict, Obj,
    admin::http_error,
    history::{ledger_opened, ledger_view},
    html,
};
use crate::service::fields;
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyString},
};
use std::collections::{BTreeMap, HashMap, HashSet};

fn node<'py>(loads: &Obj<'py>, raw: &Obj<'py>, unreadable: &Dict<'py>) -> PyResult<Obj<'py>> {
    match loads.call1((raw,)) {
        Err(err) if err.is_instance_of::<PyValueError>(loads.py()) => {
            Ok(unreadable.clone().into_any())
        }
        result => result,
    }
}

fn block_name(node: &Obj<'_>, names: &Dict<'_>, tr: &Obj<'_>) -> PyResult<String> {
    if let Ok(block) = node.cast::<PyDict>() {
        if block.contains("input_schema")? {
            return tr.call1(("описание инструмента",))?.extract();
        }
        if let Some(kind) = block.get_item("type")?
            && kind.is_truthy()?
        {
            if let Some(name) = names.get_item(&kind)? {
                return tr.call1((name,))?.extract();
            }
            return Ok(kind.to_string());
        }
    }
    tr.call1(("блок",))?.extract()
}

fn label(code: &str, names: &Dict<'_>, tr: &Obj<'_>) -> PyResult<String> {
    if let Some(name) = names.get_item(code)? {
        tr.call1((name,))?.extract()
    } else {
        Ok(code.to_owned())
    }
}

#[pyfunction]
pub(super) fn ledger_page<'py>(
    repo: &Obj<'py>,
    chat: &Obj<'py>,
    query: &Obj<'py>,
    size: usize,
    tr: &Obj<'py>,
    labels: (Dict<'py>, Dict<'py>, Dict<'py>, Dict<'py>),
    checks: (Obj<'py>, Obj<'py>),
) -> PyResult<Dict<'py>> {
    let py = repo.py();
    let (types, names, reasons, unreadable) = labels;
    let (strings, check) = checks;
    let id = chat.getattr("id")?;
    let (page, entries) = ledger_view(repo, id.extract()?, query, size)?;
    let every = page.as_any().get_item("every")?.is_truthy()?;
    let mut conversations = HashMap::new();
    let mut key_ids = HashSet::new();
    for row in repo
        .call_method1("chat_conversations", (&id,))?
        .try_iter()?
    {
        let row = row?;
        key_ids.insert(row.getattr("key_id")?.extract::<String>()?);
        conversations.insert(
            row.getattr("id")?.extract::<String>()?,
            row.getattr("session")?,
        );
    }
    let mut keys = vec![];
    for key in repo
        .call_method1("api_keys", (chat.getattr("user_id")?,))?
        .try_iter()?
    {
        let key = key?;
        if key_ids.contains(key.getattr("id")?.extract::<&str>()?) {
            keys.push(key.getattr("name")?.extract::<String>()?);
        }
    }
    let state = repo.call_method1("load_state", (&id,))?.get_item(0)?;
    let json = py.import("json")?;
    let loads = json.getattr("loads")?;
    let options = fields!(py, "ensure_ascii" => false, "indent" => 1);
    let markup = py.import("markupsafe")?.getattr("Markup")?;
    let render = |data: &Obj<'py>| {
        let data = if data.is(&unreadable) {
            let replaced = unreadable.copy()?;
            replaced.set_item("text", tr.call1((unreadable.as_any().get_item("text")?,))?)?;
            replaced.into_any()
        } else {
            data.clone()
        };
        let text = json.call_method("dumps", (data,), Some(&options))?;
        markup.call1((html(py, text.extract()?, &[])?,))
    };
    let mut pairs = Vec::with_capacity(entries.len()?);
    let screen = PyList::empty(py);
    for pair in entries.try_iter()? {
        let pair = pair?;
        let entry = pair.get_item(0)?;
        let wire = node(&loads, &entry.getattr("wire")?, &unreadable)?;
        if entry.getattr("withheld")?.is_truthy()? {
            screen.append(PyDict::new(py))?;
        } else {
            screen.append(&wire)?;
        }
        pairs.push((entry, pair.get_item(1)?, wire));
    }
    let opened = ledger_opened(
        screen.as_any(),
        &state,
        &repo.call_method0("settings")?,
        &strings,
        &check,
    )?;
    page.set_item("opened", opened.iter().filter(|v| **v).count())?;
    let rows = PyList::empty(py);
    for ((entry, time, wire), open) in pairs.into_iter().zip(opened) {
        if every && !open {
            continue;
        }
        let raw = entry.getattr("local")?;
        let local = node(&loads, &raw, &unreadable)?;
        let cid = entry.getattr("conversation")?;
        let cid = cid.extract::<&str>()?;
        let direction = if entry.getattr("direction")?.eq("in")? {
            "агент → модель"
        } else {
            "модель → агент"
        };
        let counts = entry
            .getattr("counts")?
            .extract::<BTreeMap<String, usize>>()?;
        let mut totals = vec![];
        for (code, count) in counts {
            totals.push(format!("{}: {count}", label(&code, &types, tr)?));
        }
        let session = conversations
            .get(cid)
            .cloned()
            .unwrap_or_else(|| PyString::new(py, "").into_any());
        let withheld = entry.getattr("withheld")?;
        let reason = match reasons.get_item(&withheld)? {
            Some(name) => tr.call1((name,))?,
            None => withheld,
        };
        rows.append(fields!(py,
            "time" => time, "conversation" => cid.chars().take(8).collect::<String>(),
            "session" => session, "direction" => tr.call1((direction,))?,
            "kind" => block_name(&local, &names, tr)?, "size" => raw.len()?, "open" => open,
            "withheld" => reason, "counts" => totals.join(", "),
            "local" => render(&local)?, "wire" => render(&wire)?,
        ))?;
    }
    page.set_item("keys", keys.join(", "))?;
    page.set_item("rows", rows)?;
    page.set_item("conversations", conversations.len())?;
    Ok(page)
}

#[pyfunction]
pub(super) fn client_totals<'py>(
    repo: &Obj<'py>,
    chat: &str,
    query: &Obj<'py>,
    names: &Dict<'py>,
    tr: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    let py = repo.py();
    if query.contains("open")? || query.contains("request")? {
        return Err(http_error(py, 404, "Чат не найден")?);
    }
    let state = repo.call_method1("load_state", (chat,))?.get_item(0)?;
    let mut totals = BTreeMap::<String, usize>::new();
    for (_, entity) in state.getattr("entities")?.cast::<PyDict>()?.iter() {
        *totals
            .entry(entity.getattr("type")?.extract()?)
            .or_default() += 1;
    }
    let mut types = vec![];
    for (name, count) in totals {
        types.push((label(&name, names, tr)?, count));
    }
    let mut requests = 0u128;
    for c in repo
        .call_method1("chat_conversations", (chat,))?
        .try_iter()?
    {
        requests += c?.getattr("requests")?.extract::<u64>()? as u128;
    }
    Ok(fields!(py, "types" => types, "requests" => requests))
}

#[pyfunction]
fn demo_texts<'py>(
    state: &Obj<'py>,
    chat: &Obj<'py>,
    size: usize,
    unreadable: &Dict<'py>,
    strings: &Obj<'py>,
    check: &Obj<'py>,
) -> PyResult<Vec<Obj<'py>>> {
    let py = state.py();
    let id = chat.getattr("id")?;
    let mut texts = vec![];
    if !chat.getattr("kind")?.eq("agent")? {
        let view = state.getattr("service")?.call_method1("view", (&id,))?;
        for entry in view.getattr("items")?.try_iter()? {
            let entry = entry?;
            let item = entry.getattr("item")?;
            if item.getattr("kind")?.eq("input")? && entry.getattr("deliverable")?.is_truthy()? {
                texts.push(item.getattr("sanitized")?);
            }
        }
        return Ok(texts);
    }
    let repo = state.getattr("repo")?;
    let current = repo.call_method1("load_state", (&id,))?.get_item(0)?;
    let loads = py.import("json")?.getattr("loads")?;
    let nodes = PyList::empty(py);
    for pair in repo
        .call_method1("ledger_page", (id, 0, size))?
        .try_iter()?
    {
        let entry = pair?.get_item(0)?;
        if entry.getattr("direction")?.eq("in")? && !entry.getattr("withheld")?.is_truthy()? {
            nodes.append(node(&loads, &entry.getattr("wire")?, unreadable)?)?;
        }
    }
    let opened = ledger_opened(
        nodes.as_any(),
        &current,
        &repo.call_method0("settings")?,
        strings,
        check,
    )?;
    for (node, open) in nodes.iter().zip(opened) {
        if !open
            && let Ok(row) = node.cast::<PyDict>()
            && row.call_method1("get", ("type",))?.eq("text")?
            && let Some(text) = row.get_item("text")?
            && text.is_instance_of::<PyString>()
        {
            texts.push(text);
        }
    }
    Ok(texts)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ledger_page, m)?)?;
    m.add_function(wrap_pyfunction!(client_totals, m)?)?;
    m.add_function(wrap_pyfunction!(demo_texts, m)?)
}

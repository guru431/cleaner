//! Compare two tentative settings snapshots without committing chat state.
//! Only the owner's previews have a nonzero example budget.
use crate::service::{cached, fields, managed};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::{BTreeMap, HashSet};

#[path = "impact_settings.rs"]
mod settings;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;
type List<'py> = Bound<'py, PyList>;

#[derive(Default)]
struct Counts {
    pending: usize,
    snapshots: usize,
    answers: usize,
    items: usize,
    blocked: usize,
    replacements: i64,
    refusals: [BTreeMap<String, usize>; 2],
}

impl Counts {
    fn update(&self, results: &Dict<'_>) -> PyResult<()> {
        for (field, n) in [
            ("snapshots", self.snapshots as i64),
            ("answers", self.answers as i64),
            ("items", self.items as i64),
            ("blocked", self.blocked as i64),
            ("replacements", self.replacements),
            ("chats", i64::from(self.items + self.answers > 0)),
        ] {
            let previous = results.as_any().get_item(field)?.extract::<i64>()?;
            results.set_item(field, previous + n)?;
        }
        let unavailable = results.as_any().get_item("unavailable")?;
        for (i, reasons) in self.refusals.iter().enumerate() {
            if !reasons.is_empty() {
                let previous = unavailable.get_item(i)?.extract::<usize>()?;
                unavailable.set_item(i, previous + reasons.values().sum::<usize>())?;
                results
                    .as_any()
                    .get_item("reasons")?
                    .get_item(i)?
                    .call_method1("update", (reasons,))?;
            }
        }
        Ok(())
    }
}

type Trial<'py> = (Obj<'py>, String, Obj<'py>);

// Strict .env processing may allocate labels before rejecting a line.
// Each side has to keep its original state on refusal. Only stored model
// spans are replayed, never live requests to a model.
fn trial<'py>(
    original: &Obj<'py>,
    text: &Obj<'py>,
    settings: &Obj<'py>,
    input: Option<(&Obj<'py>, &Dict<'py>)>,
) -> PyResult<Trial<'py>> {
    let py = original.py();
    let module = py.import("cleaner.settings_impact")?;
    let lease = original.getattr("cache_lease")?;
    if !lease.is_none() && !lease.getattr("active")?.is_truthy()? {
        return Err(pyo3::exceptions::PyValueError::new_err("Чат удалён"));
    }
    let strict = match input {
        Some((item, _)) => item.getattr("strict_config")?.is_truthy()?,
        None => true,
    };
    let options = fields!(py, "strict_config" => strict);
    if let Some((item, enabled)) = input {
        options.set_item("item_id", item.getattr("id")?)?;
        options.set_item("layers", cached(item, enabled)?.0)?;
    }
    let state = if strict {
        py.import("copy")?.call_method1("deepcopy", (original,))?
    } else {
        original.clone()
    };
    let suffixes = py
        .import("cleaner.core.entities.hostmap")?
        .call_method1("using_suffixes", (settings.getattr("internal_suffixes")?,))?;
    managed(suffixes, |_| {
        match module.call_method("sanitize", (&state, text, settings), Some(&options)) {
            Ok(result) => Ok((result, String::new(), state)),
            Err(error) if error.matches(py, module.getattr("StrictConfigError")?)? => Ok((
                py.None().into_bound(py),
                error.value(py).str()?.extract()?,
                original.clone(),
            )),
            Err(error) => Err(error),
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn preview_chat<'py>(
    items: &List<'py>,
    mut old: Obj<'py>,
    mut new: Obj<'py>,
    before: &Obj<'py>,
    after: &Obj<'py>,
    enabled: &Dict<'py>,
    restore: &Obj<'py>,
    totals: &Dict<'py>,
    examples: Option<&List<'py>>,
) -> PyResult<(bool, usize)> {
    let py = items.py();
    let mut counts = Counts::default();
    for item in items {
        if !item.getattr("kind")?.eq("input")? {
            let source = item.getattr("source")?;
            if source.eq("studio_manual")?
                || item
                    .getattr("meta")?
                    .call_method1("get", ("restored_edited",))?
                    .is_truthy()?
            {
                counts.snapshots += 1;
            } else if !source.eq("local")? && item.getattr("original")?.is_truthy()? {
                let text = item.getattr("original")?;
                let a = restore.call1((&old, &text, before))?.getattr("text")?;
                let b = restore.call1((&new, &text, after))?.getattr("text")?;
                counts.answers += usize::from(a.ne(b)?);
            }
            continue;
        }
        if !item.getattr("status")?.eq("done")? {
            counts.pending += 1;
            continue;
        }
        let text = item.getattr("original")?;
        let (a, was, old_trial) = trial(&old, &text, before, Some((&item, enabled)))?;
        let (b, now, new_trial) = trial(&new, &text, after, Some((&item, enabled)))?;
        if !was.is_empty() || !now.is_empty() {
            counts.items += usize::from(was != now);
            for (bucket, reason) in counts.refusals.iter_mut().zip([was, now]) {
                if !reason.is_empty() {
                    *bucket.entry(reason).or_default() += 1;
                }
            }
            // Strict rows may allocate labels only if both trials succeeded.
            continue;
        }
        old = old_trial;
        new = new_trial;
        let flags = |result: &Obj<'_>| -> PyResult<(bool, bool)> {
            Ok((
                result.getattr("blocked")?.is_truthy()?,
                result.getattr("blocked_surrogates")?.is_truthy()?,
            ))
        };
        let (left, right) = (flags(&a)?, flags(&b)?);
        let (a_text, b_text) = (a.getattr("sanitized")?, b.getattr("sanitized")?);
        if left != right || a_text.ne(&b_text)? {
            counts.items += 1;
            counts.blocked += usize::from((right.0 || right.1) && !(left.0 || left.1));
            counts.replacements +=
                b.getattr("spans")?.len()? as i64 - a.getattr("spans")?.len()? as i64;
            if let Some(examples) = examples
                && examples.len() < 10
            {
                let row = PyDict::new(py);
                row.set_item("before", a_text)?;
                row.set_item("after", b_text)?;
                examples.append(row)?;
            }
        }
    }
    counts.update(totals)?;
    Ok((counts.items + counts.answers > 0, counts.pending))
}

#[pyfunction]
fn settings_events<'py>(changes: &Dict<'py>, imported: bool) -> PyResult<List<'py>> {
    let py = changes.py();
    let events = PyList::empty(py);
    for row in changes.as_any().get_item("policies")?.try_iter()? {
        let row = row?;
        let fields = PyDict::new(py);
        fields.set_item("type", row.get_item(0)?)?;
        fields.set_item("policy", row.get_item(2)?)?;
        events.append(("policy_changed", fields))?;
    }
    for list in ["always", "never"] {
        for (key, action) in [("edited", "edit"), ("removed", "delete"), ("added", "add")] {
            let mut n = 0usize;
            for row in changes.as_any().get_item(key)?.try_iter()? {
                let row = row?;
                let row = if action == "edit" {
                    row.get_item(0)?
                } else {
                    row
                };
                n += usize::from(row.get_item("list")?.eq(list)?);
            }
            if n == 0 {
                continue;
            }
            let fields = PyDict::new(py);
            fields.set_item("list", list)?;
            if action == "add" && imported {
                fields.set_item("count", n)?;
                events.append(("dictionary_import", fields))?;
            } else {
                fields.set_item("action", action)?;
                if n > 1 {
                    fields.set_item("count", n)?;
                }
                events.append(("dictionary_changed", fields))?;
            }
        }
    }
    Ok(events)
}

#[pyfunction]
fn conflict_changes<'py>(
    previous: &Dict<'py>,
    current: &Dict<'py>,
    mut limit: usize,
) -> PyResult<List<'py>> {
    let py = previous.py();
    let out = PyList::empty(py);
    for (title, rows, other, keep) in [
        ("Новые пересечения", current, previous, false),
        ("Устранённые пересечения", previous, current, false),
        ("Сохранившиеся пересечения", current, previous, true),
    ] {
        let shown = PyList::empty(py);
        let mut hidden = 0usize;
        for (id, row) in rows.iter() {
            if other.contains(id)? == keep {
                if limit > 0 {
                    shown.append(row)?;
                    limit -= 1;
                } else {
                    hidden += 1;
                }
            }
        }
        if hidden > 0 || !shown.is_empty() {
            out.append((title, shown, hidden))?;
        }
    }
    Ok(out)
}

fn totals(py: Python<'_>) -> PyResult<Dict<'_>> {
    let counter = py.import("collections")?.getattr("Counter")?;
    Ok(
        fields!(py, "chats" => 0, "items" => 0, "blocked" => 0, "replacements" => 0,
        "answers" => 0, "snapshots" => 0, "unavailable" => vec![0, 0],
        "reasons" => vec![counter.call0()?, counter.call0()?]),
    )
}

fn impact_chats<'py>(
    snap: &Obj<'py>,
    user_id: &str,
    before: &Obj<'py>,
    after: &Obj<'py>,
    restore: &Obj<'py>,
    min_owners: usize,
) -> PyResult<Dict<'py>> {
    let py = snap.py();
    let mine = totals(py)?;
    let others = totals(py)?;
    let own = PyList::empty(py);
    let mut owners = HashSet::new();
    let mut pending = 0;
    let mut frozen = 0;
    let copy = py.import("copy")?.getattr("deepcopy")?;
    for user in snap.call_method0("users")?.try_iter()? {
        let uid = user?.getattr("id")?.extract::<String>()?;
        let personal = uid == user_id;
        for chat in snap.call_method1("chats", (&uid,))?.try_iter()? {
            let chat = chat?;
            match chat.getattr("kind")?.extract::<&str>()? {
                "client" => continue,
                "agent" => {
                    frozen += 1;
                    continue;
                }
                _ => {}
            }
            let id = chat.getattr("id")?;
            let old = snap.call_method1("load_state", (&id,))?.get_item(0)?;
            let new = copy.call1((&old,))?;
            let enabled = snap
                .call_method0("layer_defaults")?
                .cast::<PyDict>()?
                .copy()?;
            enabled.call_method1("update", (snap.call_method1("chat_layers", (&id,))?,))?;
            let items = snap.call_method1("items", (id,))?.cast_into::<PyList>()?;
            let (touched, waiting) = preview_chat(
                &items,
                old,
                new,
                before,
                after,
                &enabled,
                restore,
                if personal { &mine } else { &others },
                personal.then_some(&own),
            )?;
            pending += waiting;
            if !personal && touched {
                owners.insert(uid.clone());
            }
        }
    }
    // Hide even zero counts when the group is small. A dictionary edit
    // must not let an administrator probe another person's text.
    let show = owners.len() >= min_owners;
    Ok(
        fields!(py, "mine" => mine, "own" => own, "pending" => pending, "frozen" => frozen,
        "min_owners" => min_owners, "owners" => show.then_some(owners.len()),
        "others" => show.then_some(others)),
    )
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    settings::register(m)?;
    m.add_function(wrap_pyfunction!(settings_events, m)?)?;
    m.add_function(wrap_pyfunction!(conflict_changes, m)?)?;
    Ok(())
}

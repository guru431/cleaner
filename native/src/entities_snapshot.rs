//! Take an isolated snapshot for one resolution pass. Exact-spelling turns
//! share untouched objects with the previous version, never mutating them.
use super::{Changes, Input, Map, Row, Set, Written, entity};
use crate::{
    restore::{TOLERANT, label_bounds},
    text::normalize,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySlice, PyTuple},
};
use std::collections::HashMap;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;
type List<'py> = Bound<'py, PyList>;
type Aliases = HashMap<(String, String), String>;

pub(super) fn entity_row(entity: &Obj<'_>) -> PyResult<Row> {
    let mut parts = vec![];
    for (name, value) in entity.getattr("parts")?.cast::<PyDict>()?.iter() {
        parts.push((name.extract()?, value.extract()?));
    }
    Ok((
        entity.getattr("id")?.extract()?,
        entity.getattr("type")?.extract()?,
        entity.getattr("number")?.extract()?,
        entity.getattr("key")?.extract()?,
        entity.getattr("restore_value")?.extract()?,
        entity.getattr("origin")?.extract()?,
        entity.getattr("forms")?.extract()?,
        parts,
        entity.getattr("words")?.extract()?,
        entity.getattr("restore_rank")?.extract()?,
    ))
}

fn name_type(kind: &str) -> bool {
    matches!(kind, "HOST" | "DOMAIN")
}

#[pyfunction]
pub(in crate::entities) fn name_rules(rules: &Obj<'_>) -> PyResult<Set> {
    let mut names = Set::new();
    for row in rules.try_iter()? {
        let row = row?;
        if row
            .get_item(1)?
            .extract::<Option<&str>>()?
            .is_some_and(name_type)
        {
            names.insert(entity::dotted(row.get_item(0)?.extract::<&str>()?).to_lowercase());
        }
    }
    Ok(names)
}

#[pyfunction]
pub(in crate::entities) fn name_parts(
    value: &str,
    precedes: bool,
    ruled: &Obj<'_>,
    tenant: &Obj<'_>,
    parts: &Obj<'_>,
) -> PyResult<(Vec<String>, String)> {
    if precedes || !value.contains('.') {
        return Ok((value.split('.').map(str::to_owned).collect(), String::new()));
    }
    let kept = tenant.call1((value,))?.extract::<usize>()?;
    if kept > 0 {
        let labels = value.split('.').collect::<Vec<_>>();
        let left = labels.len().saturating_sub(kept);
        let suffix = format!(".{}.", labels[left..].join(".").to_lowercase());
        for rule in ruled.try_iter()? {
            if suffix.contains(&format!(".{}.", rule?.extract::<&str>()?)) {
                return parts.call1((value,))?.extract();
            }
        }
        return Ok((
            labels[..left].iter().map(|&s| s.to_owned()).collect(),
            String::new(),
        ));
    }
    parts.call1((value,))?.extract()
}

fn lead(
    kind: &str,
    value: &str,
    generic: &Set,
    parts: &Obj<'_>,
) -> PyResult<Option<(String, String)>> {
    if !entity::valid_name(value) {
        return Ok(None);
    }
    if !value.contains('.') {
        return Ok(Some((kind.to_owned(), value.to_owned())));
    }
    let (left, domain) = parts.call1((value,))?.extract::<(Vec<String>, String)>()?;
    Ok(Some(
        match left
            .into_iter()
            .find(|word| !generic.contains(&word.to_lowercase()))
        {
            Some(first) => ("HOST".to_owned(), first),
            None => ("DOMAIN".to_owned(), domain),
        },
    ))
}

// A host alias shares its leading component. It does not merge unrelated domains.
fn aliases(always: &Obj<'_>, generic: &Set, parts: &Obj<'_>, mapped: bool) -> PyResult<Aliases> {
    let mut result = Aliases::new();
    for entry in always.try_iter()? {
        let entry = entry?;
        let kind = entry.getattr("type")?.extract::<String>()?;
        let mut forms = vec![entry.getattr("value")?.extract::<String>()?];
        forms.extend(entry.getattr("aliases")?.extract::<Vec<String>>()?);
        if forms.len() > 1 && !entity::valid_aliases(&kind, &forms) {
            continue;
        }
        let key = entity::entity_key(&kind, &forms[0], false, mapped);
        for form in &forms {
            result.insert(
                (kind.clone(), entity::entity_key(&kind, form, false, mapped)),
                key.clone(),
            );
        }
        if forms.len() > 1
            && name_type(&kind)
            && let Some((ty, value)) = lead(&kind, &forms[0], generic, parts)?
        {
            for alias in &forms[1..] {
                if let Some((other, form)) = lead(&kind, alias, generic, parts)?
                    && other == ty
                {
                    result.insert(
                        (ty.clone(), entity::entity_key(&ty, &form, false, mapped)),
                        entity::entity_key(&ty, &value, false, mapped),
                    );
                }
            }
        }
    }
    Ok(result)
}

fn inputs(text: &Obj<'_>, spans: &List<'_>, people: &Dict<'_>) -> PyResult<Vec<Input>> {
    let mut rows = Vec::with_capacity(spans.len());
    for span in spans {
        let start = span.getattr("start")?.extract::<isize>()?;
        let end = span.getattr("end")?.extract::<isize>()?;
        let raw = text.get_item(PySlice::new(text.py(), start, end, 1))?;
        let target = if people.is_empty() {
            None
        } else {
            people
                .get_item(format!("{start}:{end}"))?
                .map(|id| id.extract())
                .transpose()?
        };
        rows.push((
            span.getattr("type")?.extract()?,
            raw.extract()?,
            span.getattr("value")?.extract()?,
            span.getattr("sources")?.extract()?,
            span.getattr("searchable")?.extract()?,
            span.getattr("forms")?.extract()?,
            span.getattr("follows")?.extract()?,
            span.getattr("precedes")?.extract()?,
            target,
        ));
    }
    Ok(rows)
}

type Classes<'py> = (Obj<'py>, Obj<'py>, Obj<'py>, Obj<'py>);

fn publish<'py>(
    state: &Obj<'py>,
    spans: &List<'py>,
    written: bool,
    classes: Classes<'py>,
    changes: Changes,
) -> PyResult<List<'py>> {
    let (kind, entity, surrogate, resolved) = classes;
    let (output, rows, issued, replacements, counters, net6) = changes;
    let result = PyList::empty(state.py());
    for (span, (id, fake)) in spans.iter().zip(output) {
        result.append(resolved.call1((
            span.getattr("start")?,
            span.getattr("end")?,
            id,
            fake,
            span.getattr("sources")?,
            span.getattr("validated")?,
        ))?)?;
    }
    let table = state.getattr("entities")?.cast_into::<PyDict>()?;
    for (id, ty, number, key, value, origin, forms, parts, words, rank) in rows {
        let labels = PyDict::new(state.py());
        for (role, word) in parts {
            labels.set_item(role, word)?;
        }
        if !written && let Some(old) = table.get_item(&id)? {
            old.setattr("number", number)?;
            old.setattr("restore_value", value)?;
            old.setattr("restore_rank", rank)?;
            let all = PySlice::new(state.py(), 0, isize::MAX, 1);
            old.getattr("forms")?.set_item(&all, forms)?;
            old.getattr("words")?.set_item(&all, words)?;
            old.getattr("parts")?.call_method1("update", (labels,))?;
        } else {
            let record = entity.call1((
                &id,
                kind.call1((ty,))?,
                number,
                key,
                value,
                origin,
                forms,
                labels,
                words,
                rank,
            ))?;
            table.set_item(id, record)?;
        }
    }
    let slots = state.getattr("issued")?;
    for (slot, fake) in issued {
        slots.set_item(slot, fake)?;
    }
    let table = state.getattr("surrogates")?;
    for (fake, row) in replacements {
        table.set_item(fake, surrogate.call1(row)?)?;
    }
    state
        .getattr("counters")?
        .call_method1("update", (counters,))?;
    state.getattr("net6")?.call_method1("update", (net6,))?;
    Ok(result)
}

#[pyfunction]
pub(in crate::entities) fn resolve_entities<'py>(
    resources: &Obj<'py>,
    text: &Obj<'py>,
    spans: &List<'py>,
    people: &Dict<'py>,
    classes: Classes<'py>,
    limits: (bool, usize, usize, Obj<'py>, Obj<'py>),
    open: Set,
) -> PyResult<List<'py>> {
    let py = text.py();
    if spans.is_empty() {
        return Ok(PyList::empty(py));
    }
    let (mapped, name_words, max_name, strictness, parts) = limits;
    let state = resources.getattr("state")?;
    let settings = resources.getattr("settings")?;
    let source = resources.getattr("text")?;
    let source = source.extract::<&str>()?;
    let written = state.getattr("written")?.is_truthy()?;
    let generic = resources.getattr("generic")?.extract::<Set>()?;
    let entries = if written {
        Aliases::new()
    } else {
        aliases(&settings.getattr("always")?, &generic, &parts, mapped)?
    };
    let mut manual = Map::new();
    for rule in state.getattr("rules")?.try_iter()? {
        let rule = rule?;
        if rule.getattr("action")?.eq("mask")?
            && let Some(kind) = rule.getattr("type")?.extract::<Option<String>>()?
            && !name_type(&kind)
        {
            manual.insert(normalize(rule.getattr("value")?.extract::<&str>()?), kind);
        }
    }
    let mut strict = HashMap::new();
    for row in settings
        .getattr("policies")?
        .call_method0("items")?
        .try_iter()?
    {
        let row = row?;
        let pair = row.cast::<PyTuple>()?;
        strict.insert(
            pair.get_item(0)?.extract::<String>()?,
            strictness
                .call_method1("get", (pair.get_item(1)?, 0))?
                .extract::<u8>()?,
        );
    }
    let mut reserved = Set::new();
    if resources.getattr("reserve_text_labels")?.is_truthy()? && source.contains('_') {
        for caps in TOLERANT.captures_iter(source) {
            if label_bounds(source, &caps) {
                reserved.insert(entity::bare_label(&caps[2], &caps[3]));
            }
        }
    }
    let inputs = inputs(text, spans, people)?;
    let table = state.getattr("entities")?.cast_into::<PyDict>()?;
    let issued = state.getattr("issued")?.cast_into::<PyDict>()?;
    let surrogates = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    let merged = state.getattr("key_alias")?.extract::<Map>()?;
    let (rows, slots, values, original) = if written
        && people.is_empty()
        && merged.is_empty()
        && !inputs.iter().any(|row| row.0 == "MAC" || !row.5.is_empty())
    {
        let index = PyDict::new(py);
        for (_, e) in table.iter() {
            index.set_item((e.getattr("type")?, e.getattr("key")?), e)?;
        }
        (
            vec![],
            Map::new(),
            HashMap::new(),
            Some(Written {
                index,
                entities: table,
                issued,
                surrogates,
            }),
        )
    } else {
        let rows = table
            .iter()
            .map(|(_, e)| entity_row(&e))
            .collect::<PyResult<Vec<_>>>()?;
        (rows, issued.extract()?, surrogates.extract()?, None)
    };
    let snapshot = (
        rows,
        merged,
        slots,
        values,
        state.getattr("counters")?.extract()?,
        state.getattr("net6")?.extract()?,
        state.getattr("reserved_names")?.extract()?,
        state.getattr("foreign_labels")?.extract()?,
    );
    let options = (
        written,
        state.getattr("label_style")?.eq("square")?,
        mapped,
        name_words,
        max_name,
        entries,
        manual,
        generic,
        open,
        strict,
        reserved,
    );
    let changes = super::resolve_entities(
        source,
        state.getattr("net_key")?.extract::<&[u8]>()?,
        resources,
        snapshot,
        options,
        inputs,
        original,
    )?;
    publish(&state, spans, written, classes, changes)
}

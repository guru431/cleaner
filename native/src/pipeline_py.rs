use crate::{chat, policy, text};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PySet, PyTuple},
};
use std::collections::HashSet;

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;
type Dict<'py> = Bound<'py, PyDict>;

#[pyfunction]
fn protect_labels(
    state: &Obj<'_>,
    text: &str,
    strict: bool,
    answer: bool,
) -> PyResult<Vec<(usize, usize)>> {
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
    let labels = super::scan_labels(text, strict, answer, |s| table.contains(s))?;
    let reserved = state.getattr("reserved_names")?.cast_into::<PySet>()?;
    for label in labels.reserved {
        reserved.add(label)?;
    }
    let foreign = state.getattr("foreign_labels")?.cast_into::<PySet>()?;
    for label in labels.foreign {
        foreign.add(label)?;
    }
    Ok(labels.notices)
}

#[pyfunction]
fn split_detections<'py>(
    state: &Obj<'py>,
    people: &Dict<'py>,
    length: usize,
    span: &Obj<'py>,
) -> PyResult<List<'py>> {
    let entities = state.getattr("entities")?.cast_into::<PyDict>()?;
    let result = PyList::empty(state.py());
    for (key, id) in people.iter() {
        let Some(entity) = entities.get_item(id)? else {
            continue;
        };
        let invalid = || PyValueError::new_err("invalid split");
        let (start, end) = key.extract::<&str>()?.split_once(':').ok_or_else(invalid)?;
        let start = start.parse::<i64>().map_err(|_| invalid())?;
        let end = end.parse::<i64>().map_err(|_| invalid())?;
        if start >= 0 && start < end && end <= length as i64 {
            result.append(span.call1((start, end, entity.getattr("type")?, "manual", 1.0))?)?;
        }
    }
    Ok(result)
}

// A domain label can occur independently or at the end of a synthetic
// hostname. A bare account or a number cannot match a dotted domain.
#[pyfunction]
fn domain_labels<'py>(
    state: &Obj<'py>,
    suffixes: &Obj<'py>,
    domain: &Obj<'py>,
    shape: &Obj<'py>,
) -> PyResult<Bound<'py, PySet>> {
    let py = state.py();
    let labels = PySet::empty(py)?;
    let entities = state.getattr("entities")?;
    for (name, token) in state.getattr("surrogates")?.cast::<PyDict>()?.iter() {
        let token = token.cast::<PyTuple>()?;
        match token.get_item(2)?.extract::<&str>()? {
            "label" => {
                let value = entities
                    .get_item(token.get_item(0)?)?
                    .getattr(pyo3::intern!(py, "restore_value"))?;
                if value.extract::<&str>()?.contains('.')
                    && domain.call1((value, suffixes))?.is_truthy()?
                {
                    labels.add(name)?;
                }
            }
            "host" => {
                if let Some((_, tail)) = name.extract::<&str>()?.rsplit_once('.')
                    && (tail.starts_with('<') || tail.starts_with("[["))
                    && shape.call_method1("fullmatch", (tail,))?.is_truthy()?
                {
                    labels.add(tail)?;
                }
            }
            _ => {}
        }
    }
    Ok(labels)
}

type Issued<'py> = (Bound<'py, PyFrozenSet>, Bound<'py, PyFrozenSet>);
#[pyfunction]
fn issued_names<'py>(issued: &Dict<'py>, labels: &Bound<'py, PySet>) -> PyResult<Issued<'py>> {
    let py = issued.py();
    let mut domains = Vec::new();
    let mut names = Vec::new();
    for (slot, value) in issued.iter() {
        let key = slot.extract::<&str>()?;
        let target = if key.ends_with("|dns") {
            &mut domains
        } else if key.ends_with("|name") {
            &mut names
        } else {
            continue;
        };
        let s = value.extract::<&str>()?;
        if s.is_ascii() && !s.bytes().any(|b| b.is_ascii_uppercase()) {
            target.push(value);
        } else {
            target.push(value.call_method0(pyo3::intern!(py, "lower"))?);
        }
    }
    for name in labels {
        domains.push(name.call_method0(pyo3::intern!(py, "lower"))?);
    }
    Ok((PyFrozenSet::new(py, domains)?, PyFrozenSet::new(py, names)?))
}

fn changed(state: &Obj<'_>, before: &List<'_>) -> PyResult<bool> {
    // The detector context already owns a flattened copy. Avoid hashing
    // every spelling twice on unchanged turns, and skip this step entirely
    // when the resolver did not run.
    let py = state.py();
    let after = PyList::empty(py);
    for (_, entity) in state.getattr("entities")?.cast::<PyDict>()?.iter() {
        let forms = entity.getattr(pyo3::intern!(py, "forms"))?;
        for form in forms.cast::<PyList>()? {
            after.append(form)?;
        }
    }
    if after.as_any().eq(before)? {
        return Ok(false);
    }
    fn folded(values: &List<'_>) -> PyResult<HashSet<String>> {
        values
            .iter()
            .map(|s| Ok(s.extract::<&str>()?.to_lowercase()))
            .collect()
    }
    Ok(folded(&after)? != folded(before)?)
}

// Only the immutable detectors can be memoized. Rules additionally depend
// on issued domains. The other detectors must observe each new generation.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn detect_passes<'py>(
    state: &Obj<'py>,
    text: &Obj<'py>,
    detectors: Vec<Obj<'py>>,
    stable: Vec<Obj<'py>>,
    rules: &Obj<'py>,
    extra: &List<'py>,
    context: &Obj<'py>,
    resolve: &Obj<'py>,
    limit: usize,
) -> PyResult<(List<'py>, List<'py>)> {
    let py = state.py();
    let cache = PyDict::new(py);
    let mut resolved = PyList::empty(py);
    let mut found = PyList::empty(py);
    for pass in 0..limit {
        if pass > 0 {
            found = PyList::empty(py);
        }
        let ctx = context.call0()?;
        for detector in &detectors {
            let hits = if detector.is(rules) || stable.iter().any(|d| d.is(detector)) {
                let key = (
                    detector,
                    if detector.is(rules) {
                        Some(ctx.getattr("issued_domains")?)
                    } else {
                        None
                    },
                );
                if let Some(hits) = cache.get_item(&key)? {
                    hits
                } else {
                    let hits = detector.call_method1("detect", (text, &ctx))?;
                    cache.set_item(key, &hits)?;
                    hits
                }
            } else {
                detector.call_method1("detect", (text, &ctx))?
            };
            found.call_method1("extend", (hits,))?;
        }
        found.call_method1("extend", (extra,))?;
        resolved = resolve.call1((&found, &ctx))?.cast_into::<PyList>()?;
        if resolved.is_empty() || pass + 1 == limit {
            break;
        }
        let before = ctx
            .getattr("known")?
            .getattr("forms")?
            .cast_into::<PyList>()?;
        if !changed(state, &before)? {
            break;
        }
    }
    Ok((resolved, found))
}

fn bounds(row: &Obj<'_>) -> PyResult<(usize, usize)> {
    Ok((
        row.getattr("start")?.extract()?,
        row.getattr("end")?.extract()?,
    ))
}

fn blocked(kinds: &Obj<'_>, denied: &HashSet<String>) -> PyResult<bool> {
    for kind in kinds.try_iter()? {
        if denied.contains(kind?.extract::<&str>()?) {
            return Ok(true);
        }
    }
    Ok(false)
}

type Final<'py> = (String, List<'py>, List<'py>, List<'py>);

// Nested policies are attached to the resolved span itself and remembered
// by surrogate, including aliases. A legacy unknown history stays unknown.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn finalize_spans<'py>(
    state: &Obj<'py>,
    text: &str,
    spans: &List<'py>,
    found: &List<'py>,
    notices: &List<'py>,
    opened: HashSet<String>,
    denied: HashSet<String>,
    entity_type: &Obj<'py>,
    held_keys: &Obj<'py>,
) -> PyResult<Final<'py>> {
    let py = state.py();
    let invalid = || PyValueError::new_err("invalid span");
    let entities = state.getattr("entities")?;
    let positions = spans
        .iter()
        .map(|s| bounds(&s))
        .collect::<PyResult<Vec<_>>>()?;
    let groups = if spans.is_empty() {
        vec![]
    } else {
        let mut detections = Vec::with_capacity(found.len());
        for hit in found {
            let (start, end) = bounds(&hit)?;
            detections.push((
                hit.getattr("type")?.extract()?,
                start,
                end,
                hit.getattr("source")?.eq("manual")?,
            ));
        }
        py.detach(|| policy::held(text, &positions, detections, &opened))
            .ok_or_else(invalid)?
    };
    let resolved = PyList::empty(py);
    let refused = PyList::empty(py);
    let pasted = PyList::empty(py);
    let mut replacements = Vec::with_capacity(spans.len());
    for ((span, (start, end)), group) in spans.iter().zip(positions).zip(groups) {
        let id = span.getattr("entity_id")?;
        let own = entities.get_item(&id)?.getattr("type")?;
        let own = own.extract::<&str>()?;
        let surrogate = span.getattr("surrogate")?;
        let mut extra = vec![];
        for kind in group {
            if kind != own {
                extra.push(entity_type.call1((kind,))?);
            }
        }
        let span = if extra.is_empty() {
            span
        } else {
            span.get_type().call1((
                start,
                end,
                id,
                &surrogate,
                span.getattr("sources")?,
                span.getattr("validated")?,
                PyTuple::new(py, extra)?,
            ))?
        };
        let nested = span.getattr("held")?;
        if nested.is_truthy()? {
            let keys = held_keys.call1((&surrogate,))?;
            let history = state.getattr("surrogate_held")?.cast_into::<PyDict>()?;
            for key in keys.try_iter()? {
                let key = key?;
                let kinds = PyDict::new(py);
                if let Some(old) = history.get_item(&key)? {
                    if old.is_none() {
                        continue;
                    }
                    for kind in old.try_iter()? {
                        kinds.set_item(kind?, ())?;
                    }
                }
                for kind in nested.try_iter()? {
                    kinds.set_item(kind?, ())?;
                }
                history.set_item(key, kinds.keys().to_tuple())?;
            }
        }
        if denied.contains(own) || blocked(&nested, &denied)? {
            refused.append(&span)?;
        }
        resolved.append(span)?;
        replacements.push((start, end, surrogate.extract()?));
    }
    for notice in notices {
        if blocked(&notice.getattr("held")?, &denied)? {
            pasted.append(notice)?;
        }
    }
    let sanitized = py
        .detach(|| text::replace(text, &replacements))
        .ok_or_else(invalid)?;
    Ok((sanitized, resolved, refused, pasted))
}

type Outgoing<'py> = (Vec<chat::Message>, usize, Vec<usize>, Dict<'py>, Dict<'py>);

#[pyfunction]
fn outgoing_turns<'py>(
    turns: &List<'py>,
    prompt: String,
    clean: &Obj<'py>,
) -> PyResult<Option<Outgoing<'py>>> {
    let py = turns.py();
    let roles = turns
        .iter()
        .map(|t| t.getattr("role")?.extract())
        .collect::<PyResult<Vec<String>>>()?;
    let Some(skipped) = chat::skip_answers(&roles) else {
        return Ok(None);
    };
    let mut rows = vec![("system".to_string(), prompt)];
    let elements = PyDict::new(py);
    let counts = PyDict::new(py);
    let mut blocked = 0;
    let mut omit = skipped.iter().copied().peekable();
    for (i, (role, turn)) in roles.into_iter().zip(turns).enumerate() {
        if omit.next_if_eq(&i).is_some() {
            continue;
        }
        let answer = role == "assistant";
        let supplied = answer && turn.getattr("user_supplied")?.is_truthy()?;
        let result = clean.call1((turn, answer, supplied))?;
        if !answer || supplied {
            blocked += result.getattr("blocked_surrogates")?.len()?;
        }
        if !answer {
            counts.set_item(i, result.getattr("spans")?.len()?)?;
        }
        blocked += result.getattr("blocked")?.len()?;
        let sanitized = result.getattr("sanitized")?;
        elements.set_item(i, &sanitized)?;
        rows.push((role, sanitized.extract()?));
    }
    Ok(Some((
        chat::dialogue(rows),
        blocked,
        skipped,
        elements,
        counts,
    )))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(domain_labels, m)?)?;
    m.add_function(wrap_pyfunction!(issued_names, m)?)?;
    m.add_function(wrap_pyfunction!(protect_labels, m)?)?;
    m.add_function(wrap_pyfunction!(split_detections, m)?)?;
    m.add_function(wrap_pyfunction!(detect_passes, m)?)?;
    m.add_function(wrap_pyfunction!(finalize_spans, m)?)?;
    m.add_function(wrap_pyfunction!(outgoing_turns, m)?)?;
    Ok(())
}

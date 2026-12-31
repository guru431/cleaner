use crate::{chat, policy, text};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PySet, PyTuple},
};
use std::collections::HashSet;

#[path = "pipeline_index.rs"]
mod index;
#[path = "pipeline_notices.rs"]
mod notices;

type Obj<'py> = Bound<'py, PyAny>;
type List<'py> = Bound<'py, PyList>;
type Dict<'py> = Bound<'py, PyDict>;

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
#[allow(clippy::too_many_arguments)]
fn detect_passes<'py>(
    state: &Obj<'py>,
    text: &Obj<'py>,
    detectors: &[Obj<'py>],
    stable: &[Obj<'py>],
    rules: &Obj<'py>,
    extra: &List<'py>,
    context: &Obj<'py>,
    resolve: impl Fn(&List<'py>, &Obj<'py>) -> PyResult<List<'py>>,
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
        for detector in detectors {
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
        resolved = resolve(&found, &ctx)?;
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
    factory: &Obj<'py>,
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
    let mut finder = None;
    let table = state.getattr("surrogates")?.cast_into::<PyDict>()?;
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
            if finder.is_none() {
                state.setattr("surrogate_held", notices::held_types(state, factory)?)?;
                finder = Some(notices::finder(factory, state)?);
            }
            let keys = notices::held_keys(
                &table,
                surrogate.extract()?,
                finder.as_ref().unwrap().get(),
                true,
            )?;
            let history = state.getattr("surrogate_held")?.cast_into::<PyDict>()?;
            for key in keys {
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

#[pyfunction]
fn known_forms<'py>(state: &Obj<'py>) -> PyResult<(List<'py>, List<'py>)> {
    let py = state.py();
    let forms = PyList::empty(py);
    let types = PyList::empty(py);
    for (_, entity) in state.getattr("entities")?.cast::<PyDict>()?.iter() {
        let kind = entity.getattr(pyo3::intern!(py, "type"))?;
        for value in entity
            .getattr(pyo3::intern!(py, "forms"))?
            .cast::<PyList>()?
        {
            forms.append(value)?;
            types.append(&kind)?;
        }
    }
    Ok((forms, types))
}

#[derive(FromPyObject)]
struct Pipeline<'py> {
    stable: Vec<Obj<'py>>,
    rules: Obj<'py>,
    limit: usize,
    detect_config: Obj<'py>,
    span: Obj<'py>,
    notice: Obj<'py>,
    kind: Obj<'py>,
    strict_error: Obj<'py>,
    finder: Obj<'py>,
    context: Obj<'py>,
    visible: Obj<'py>,
    originals: Obj<'py>,
    resolve: Obj<'py>,
    opened: Obj<'py>,
    leaks: Obj<'py>,
    result: Obj<'py>,
}

// All model and detector errors propagate to the caller. A strict .env
// input must be fully covered before even a local second pass may see it.
#[pyfunction]
fn sanitize_chat<'py>(
    state: &Obj<'py>,
    text: &Obj<'py>,
    settings: &Obj<'py>,
    layers: &Obj<'py>,
    detectors: Vec<Obj<'py>>,
    mode: (bool, Obj<'py>, bool),
    api: Pipeline<'py>,
) -> PyResult<Obj<'py>> {
    let (strict, item, answer) = mode;
    let py = state.py();
    let raw = text.extract::<&str>()?;
    if strict
        && settings
            .getattr("policies")?
            .call_method1("get", ("SECRET",))?
            .eq("off")?
    {
        return Err(PyErr::from_value(
            api.strict_error
                .call1(("Для строгой очистки .env включите скрытие секретов",))?,
        ));
    }
    let people = state
        .getattr("person_splits")?
        .cast::<PyDict>()?
        .get_item(item)?
        .map(|x| x.cast_into::<PyDict>())
        .transpose()?
        .unwrap_or_else(|| PyDict::new(py));
    let splits = split_detections(state, &people, text.len()?, &api.span)?;
    let (hits, config) = if strict {
        let spans = api.detect_config.call1((text,))?;
        crate::model_passes::split_config(state, text, spans.cast::<PyList>()?)?
    } else {
        let matcher = notices::finder(&api.finder, state)?;
        let matcher = matcher.get();
        (py.detach(|| matcher.0.find(raw, true)), PyList::empty(py))
    };
    let mut protected = hits.iter().map(|(a, b, _)| (*a, *b)).collect::<Vec<_>>();
    let open = api
        .opened
        .call1((state, settings))?
        .extract::<HashSet<String>>()?;
    let blocked = notices::blocked_types(settings)?;
    let notices = notices::notices(
        state,
        &hits,
        &open,
        &blocked,
        (api.finder.clone(), api.kind.clone(), api.notice.clone()),
    )?;
    let names = crate::entities::reserved_names(&[raw.to_lowercase()], false);
    let reserved = state.getattr("reserved_names")?.cast_into::<PySet>()?;
    for name in names {
        reserved.add(name)?;
    }
    for (a, b) in protect_labels(state, raw, strict, answer)? {
        notices.append(api.notice.call1(("foreign_label", a, b))?)?;
        protected.push((a, b));
    }
    protected.sort_unstable();
    let ranges = PyList::new(py, protected)?;
    let (resolved, found, extra) = crate::model_passes::model_passes(
        text,
        state,
        layers,
        &config,
        &splits,
        (&api.context, &api.visible, &api.strict_error),
        |hits| {
            let originals = api.originals.call1((state, settings))?;
            detect_passes(
                state,
                text,
                &detectors,
                &api.stable,
                &api.rules,
                hits,
                &api.context,
                |found, ctx| {
                    Ok(api
                        .resolve
                        .call1((found, ctx, &ranges, &people, &originals))?
                        .cast_into::<PyList>()?)
                },
                api.limit,
            )
        },
    )?;
    let (cleaned, resolved, refused, pasted) = finalize_spans(
        state,
        raw,
        &resolved,
        &found,
        &notices,
        open,
        blocked.into_iter().collect(),
        &api.kind,
        &api.finder,
    )?;
    let cleaned = pyo3::types::PyString::new(py, &cleaned);
    let leaks = api.leaks.call1((&cleaned, state, settings))?;
    api.result
        .call1((cleaned, resolved, notices, leaks, refused, extra, pasted))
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
    notices::register(m)?;
    index::register(m)?;
    m.add_function(wrap_pyfunction!(sanitize_chat, m)?)?;
    m.add_function(wrap_pyfunction!(known_forms, m)?)?;
    m.add_function(wrap_pyfunction!(domain_labels, m)?)?;
    m.add_function(wrap_pyfunction!(issued_names, m)?)?;
    m.add_function(wrap_pyfunction!(outgoing_turns, m)?)?;
    Ok(())
}

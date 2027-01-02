use crate::{chat, entities::ResolvedSpan, policy, text};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PySet, PyTuple},
};
use std::collections::HashSet;

#[path = "pipeline_index.rs"]
mod index;
pub(crate) use index::clear_strings;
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
            result.append(crate::detectors::Span::new(
                start as usize,
                end as usize,
                entity.getattr("type")?.unbind(),
                "manual".into(),
                1.0,
                false,
                true,
            ))?;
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
    context: impl Fn() -> PyResult<Obj<'py>>,
    resolve: impl Fn(&List<'py>, &Obj<'py>) -> PyResult<Vec<ResolvedSpan>>,
    limit: usize,
) -> PyResult<(Vec<ResolvedSpan>, List<'py>)> {
    let py = state.py();
    let cache = PyDict::new(py);
    let mut resolved = Vec::new();
    let mut found = PyList::empty(py);
    for pass in 0..limit {
        if pass > 0 {
            found = PyList::empty(py);
        }
        let ctx = context()?;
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
    spans: Vec<ResolvedSpan>,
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
    let positions = spans.iter().map(|s| (s.start, s.end)).collect::<Vec<_>>();
    let groups = if spans.is_empty() {
        vec![]
    } else {
        let mut detections = Vec::with_capacity(found.len());
        for hit in found {
            let hit = hit.cast::<crate::detectors::Span>()?.get();
            detections.push((
                hit.r#type.bind(py).extract()?,
                hit.start,
                hit.end,
                hit.source == "manual",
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
    for (mut span, group) in spans.into_iter().zip(groups) {
        let own = entities.get_item(&span.entity_id)?.getattr("type")?;
        let own = own.extract::<&str>()?;
        span.held = group.into_iter().filter(|kind| kind != own).collect();
        if !span.held.is_empty() {
            let nested = span
                .held
                .iter()
                .map(|kind| entity_type.call1((kind,)))
                .collect::<PyResult<Vec<_>>>()?;
            if finder.is_none() {
                state.setattr("surrogate_held", notices::held_types(state, factory)?)?;
                finder = Some(notices::finder(factory, state)?);
            }
            let keys = notices::held_keys(
                &table,
                &span.surrogate,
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
                for kind in &nested {
                    kinds.set_item(kind, ())?;
                }
                history.set_item(key, kinds.keys().to_tuple())?;
            }
        }
        let blocked = denied.contains(own) || span.held.iter().any(|kind| denied.contains(kind));
        replacements.push((span.start, span.end, span.surrogate.clone()));
        let span = Bound::new(py, span)?;
        if blocked {
            refused.append(&span)?;
        }
        resolved.append(span)?;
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

#[pyclass(frozen, module = "_cleaner_core")]
struct KnownForms {
    #[pyo3(get)]
    forms: Py<PyList>,
    #[pyo3(get)]
    types: Py<PyList>,
}

#[pymethods]
impl KnownForms {
    fn __iter__<'py>(&self, py: Python<'py>) -> PyResult<Obj<'py>> {
        py.import("builtins")?
            .call_method1("zip", (&self.forms, &self.types))
    }
}

fn known_forms(state: &Obj<'_>) -> PyResult<KnownForms> {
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
    Ok(KnownForms {
        forms: forms.unbind(),
        types: types.unbind(),
    })
}

struct Pipeline<'py> {
    stable: Vec<Obj<'py>>,
    rules: Obj<'py>,
    detect_config: Obj<'py>,
    notice: Obj<'py>,
    kind: Obj<'py>,
    strict_error: Obj<'py>,
    finder: Obj<'py>,
    context: Obj<'py>,
    lease: Obj<'py>,
    domains: Obj<'py>,
    visible: Obj<'py>,
    originals: Obj<'py>,
    leaks: Obj<'py>,
    result: Obj<'py>,
}

impl<'py> Pipeline<'py> {
    fn new(py: Python<'py>) -> PyResult<Self> {
        let api = py.import("cleaner.core.pipeline")?;
        let secrets = api.getattr("secrets")?;
        Ok(Self {
            detect_config: secrets.getattr("detect_config")?,
            stable: vec![secrets, api.getattr("orgs")?, api.getattr("credentials")?],
            rules: api.getattr("rules")?,
            notice: api.getattr("Notice")?,
            kind: api.getattr("EntityType")?,
            strict_error: api.getattr("StrictConfigError")?,
            finder: api.getattr("surrogates")?.getattr("Finder")?,
            context: api.getattr("DetectContext")?,
            lease: py.import("cleaner.core.cache")?.getattr("lease_of")?,
            domains: api.getattr("labels")?.getattr("domain_labels")?,
            visible: api.getattr("ner")?.getattr("visible")?,
            originals: api.getattr("restore")?.getattr("originals")?,
            leaks: api.getattr("leakcheck")?.getattr("check")?,
            result: api.getattr("SanitizeResult")?,
        })
    }

    fn context(&self, state: &Obj<'py>, settings: &Obj<'py>) -> PyResult<Obj<'py>> {
        let py = state.py();
        let domains = self.domains.call1((state,))?;
        let (domains, names) = issued_names(
            state.getattr("issued")?.cast::<PyDict>()?,
            domains.cast::<PySet>()?,
        )?;
        let mut manual = vec![];
        for rule in state.getattr("rules")?.try_iter()? {
            let rule = rule?;
            if rule.getattr("action")?.eq("mask")? {
                let kind = rule.getattr("type")?;
                if !kind.is_none() {
                    manual.push((rule.getattr("value")?, kind, rule.getattr("bounds")?));
                }
            }
        }
        let options = PyDict::new(py);
        options.set_item("cache_lease", self.lease.call1((state,))?)?;
        self.context.call(
            (
                settings,
                known_forms(state)?,
                PyTuple::new(py, manual)?,
                PyFrozenSet::new(
                    py,
                    crate::entities::edits::bindings::unmasked(state.getattr("rules")?.cast()?)?,
                )?,
                domains,
                names,
            ),
            Some(&options),
        )
    }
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
) -> PyResult<Obj<'py>> {
    let (strict, item, answer) = mode;
    let py = state.py();
    let api = Pipeline::new(py)?;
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
    let splits = split_detections(state, &people, text.len()?)?;
    let (hits, config) = if strict {
        let spans = api.detect_config.call1((text,))?;
        crate::model_passes::split_config(state, text, spans.cast::<PyList>()?)?
    } else {
        let matcher = notices::finder(&api.finder, state)?;
        let matcher = matcher.get();
        (py.detach(|| matcher.0.find(raw, true)), PyList::empty(py))
    };
    let mut protected = hits.iter().map(|(a, b, _)| (*a, *b)).collect::<Vec<_>>();
    let open = crate::entities::edits::bindings::open_values(state, settings)?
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
    let context = || api.context(state, settings);
    let (resolved, found, extra) = crate::model_passes::model_passes(
        text,
        state,
        layers,
        &config,
        &splits,
        (context, &api.visible, &api.strict_error),
        |hits| {
            let originals = api.originals.call1((state, settings))?;
            detect_passes(
                state,
                text,
                &detectors,
                &api.stable,
                &api.rules,
                hits,
                context,
                |found, ctx| {
                    let merged = crate::detectors::merge_findings(raw, found, ctx)?;
                    let parts = if !protected.is_empty() || merged.iter().any(|span| span.parted) {
                        crate::detectors::composed::compose(
                            text, &merged, &protected, ctx, &originals,
                        )?
                    } else {
                        merged
                    };
                    if parts.is_empty() {
                        return Ok(Vec::new());
                    }
                    let labels = ctx.getattr("builtin")?.getattr("generic_labels")?;
                    crate::entities::resolve_pass(state, settings, text, &parts, &people, &labels)
                },
                // Retry to find new spellings, with one additional pass for stability.
                3,
            )
        },
    )?;
    let (cleaned, resolved, refused, pasted) = finalize_spans(
        state,
        raw,
        resolved,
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

type Outgoing<'py> = (
    String,
    Bound<'py, PyTuple>,
    List<'py>,
    usize,
    Vec<usize>,
    Dict<'py>,
    Dict<'py>,
);

// Whitespace normalization could join names from different protocol
// blocks into a single match. Separate blocks with an explicit NUL.
#[pyfunction]
fn checked_leaks<'py>(
    checked: &Obj<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = checked.py();
    if !checked.is_truthy()? {
        return Ok(PyList::empty(py).into_any());
    }
    let combined = pyo3::types::PyString::new(py, "\n\0\n").call_method1("join", (checked,))?;
    py.import("cleaner.core.leakcheck")?
        .call_method1("check", (combined, state, settings))
}

#[pyfunction]
fn local_context<'py>(chat_id: &str, model: &str, messages: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = messages.py();
    let api = py.import("cleaner.core.pipeline")?;
    let message = api.getattr("OutMessage")?;
    let rows = messages
        .try_iter()?
        .map(|row| {
            let row = row?;
            message.call1((row.get_item("role")?, row.get_item("content")?))
        })
        .collect::<PyResult<Vec<_>>>()?;
    api.call_method1("LocalContext", (chat_id, model, PyTuple::new(py, rows)?))
}

#[pyfunction]
fn outgoing_turns<'py>(
    turns: &List<'py>,
    state: &Obj<'py>,
    settings: &Obj<'py>,
) -> PyResult<Outgoing<'py>> {
    let py = turns.py();
    let api = py.import("cleaner.core.pipeline")?;
    let prompt = crate::entities::system_prompt(state.getattr("label_style")?.extract()?)?;
    let roles = turns
        .iter()
        .map(|t| t.getattr("role")?.extract())
        .collect::<PyResult<Vec<String>>>()?;
    let Some(skipped) = chat::skip_answers(&roles) else {
        return Err(PyErr::from_value(api.call_method1(
            "NotSendable",
            ("Последним в чате должен быть вопрос: вставьте текст и дождитесь очистки",),
        )?));
    };
    let sanitize = api.getattr("sanitize")?;
    let dictionary = api.getattr("dictionary")?;
    let layers = api.getattr("Layers")?;
    let message = api.getattr("OutMessage")?;
    let check = api.getattr("leakcheck")?.getattr("check")?;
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
        let text = turn.getattr("text")?;
        let options = PyDict::new(py);
        let result = if answer {
            if supplied {
                options.set_item("answer", true)?;
            } else {
                options.set_item("detectors", (&dictionary,))?;
            }
            sanitize.call((state, text, settings), Some(&options))?
        } else {
            let cached = PyDict::new(py);
            cached.set_item("cached", turn.getattr("cached")?)?;
            options.set_item("strict_config", turn.getattr("strict_config")?)?;
            options.set_item("item_id", turn.getattr("item_id")?)?;
            let active = layers.call((), Some(&cached))?;
            sanitize.call((state, text, settings, active), Some(&options))?
        };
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
    // Check exactly the final strings, including the system prompt and
    // boundaries between turns which the provider sees as a single message.
    let leaks = PyList::empty(py);
    let mut messages = vec![];
    let mut system = String::new();
    for (i, (role, text)) in chat::dialogue(rows).into_iter().enumerate() {
        let written = pyo3::types::PyString::new(py, &text);
        for leak in check.call1((&written, state, settings))?.try_iter()? {
            leaks.append((i as isize - 1, leak?))?;
        }
        if i == 0 {
            system = text;
        } else {
            messages.push(message.call1((role, written))?);
        }
    }
    Ok((
        system,
        PyTuple::new(py, messages)?,
        leaks,
        blocked,
        skipped,
        elements,
        counts,
    ))
}

const SECRET: &str = "Zx9!kLm2#Qp";
const CANARIES: &[&str] = &[
    "KONTORA",
    "sidorov",
    "p.sidorov@kontora-test.ru",
    "+7 (900) 555-01-02",
    "ws-0142.office.kontora-test.ru",
    "kontora-test.ru",
    "10.20.30.40",
    "10.20.30.1",
    "7707083893",
    SECRET,
];

fn selfcheck_input() -> String {
    format!(
        "Сотрудник KONTORA\\sidorov (p.sidorov@kontora-test.ru, +7 (900) 555-01-02) пишет с узла \
        ws-0142.office.kontora-test.ru, адрес 10.20.30.40, шлюз 10.20.30.1. \
        ИНН 7707083893. Password={SECRET}; профиль C:\\Users\\sidorov\\AppData."
    )
}

#[pyfunction]
fn cleaning_selfcheck(report: &Obj<'_>) -> PyResult<u8> {
    let py = report.py();
    let types = py.import("cleaner.core.types")?;
    let opts = PyDict::new(py);
    opts.set_item("chat_id", "selfcheck")?;
    opts.set_item("net_key", pyo3::types::PyBytes::new(py, &[0; 32]))?;
    let state = types.call_method("ChatState", (), Some(&opts))?;
    let settings = types.call_method0("Settings")?;
    let text = selfcheck_input();
    let result = py
        .import("cleaner.core.pipeline")?
        .call_method1("sanitize", (&state, &text, &settings))?;
    let sanitized = result.getattr("sanitized")?;
    let lower = sanitized.extract::<&str>()?.to_lowercase();
    let mut failures = vec![];
    for value in CANARIES {
        if lower.contains(&value.to_lowercase()) {
            failures.push(format!("не скрыто: {value}"));
        }
    }
    if !result.getattr("deliverable")?.is_truthy()? {
        failures.push("проверка утечек нашла оригинал в очищенном тексте".into());
    }
    let mut label = SECRET.to_owned();
    let entities = state.getattr("entities")?;
    for span in result.getattr("spans")?.try_iter()? {
        let span = span?;
        let entity = entities.get_item(span.getattr("entity_id")?)?;
        if entity.getattr("type")?.eq("SECRET")? {
            label = span.getattr("surrogate")?.extract()?;
            break;
        }
    }
    if !py
        .import("cleaner.core.restore")?
        .call_method1("restore", (state, sanitized, settings))?
        .getattr("text")?
        .eq(text.replace(SECRET, &label))?
    {
        failures.push("восстановленный текст отличается от исходного".into());
    }
    if failures.is_empty() {
        report.call1((format!(
            "OK: подложенные значения скрыты и восстановлены ({})",
            CANARIES.len()
        ),))?;
        return Ok(0);
    }
    for failure in failures {
        report.call1((format!("FAIL: {failure}"),))?;
    }
    Ok(1)
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    notices::register(m)?;
    index::register(m)?;
    m.add_function(wrap_pyfunction!(sanitize_chat, m)?)?;
    m.add_class::<KnownForms>()?;
    m.add_function(wrap_pyfunction!(domain_labels, m)?)?;
    m.add_function(wrap_pyfunction!(issued_names, m)?)?;
    m.add_function(wrap_pyfunction!(outgoing_turns, m)?)?;
    m.add_function(wrap_pyfunction!(checked_leaks, m)?)?;
    m.add_function(wrap_pyfunction!(local_context, m)?)?;
    m.add_function(wrap_pyfunction!(cleaning_selfcheck, m)?)?;
    m.add("SELFCHECK_TEXT", selfcheck_input())?;
    m.add("SELFCHECK_SECRET", SECRET)?;
    m.add("SELFCHECK_CANARIES", PyTuple::new(m.py(), CANARIES)?)?;
    Ok(())
}

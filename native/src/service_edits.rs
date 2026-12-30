//! Optimistic retry and replay of user edits. Validation stays inside
//! Repository.commit_chat; only its own stale-state exception permits retry.
use super::{Dict, List, Obj, flag, record_spans};
use crate::text::normalize;
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySlice},
};
use std::collections::HashMap;

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn apply_chat<'py>(
    repo: &Obj<'py>,
    chat: &str,
    work: &Obj<'py>,
    attempts: usize,
    stale: &Obj<'py>,
    changed: &Obj<'py>,
    expected: Option<&Obj<'py>>,
    after: Option<&Obj<'py>>,
    validate: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = repo.py();
    let options = PyDict::new(py);
    if let Some(validate) = validate {
        options.set_item("validate", validate)?;
    }
    for _ in 0..attempts {
        let (state, version) = repo
            .call_method1("load_state", (chat,))?
            .extract::<(Obj<'py>, i64)>()?;
        if let Some(expected) = expected
            && expected.ne(version)?
        {
            return Err(PyErr::from_value(changed.call0()?));
        }
        let (new, updated) = work
            .call1((
                &state,
                repo.call_method1("items", (chat,))?,
                repo.call_method0("settings")?,
            ))?
            .extract::<(Obj<'py>, Obj<'py>)>()?;
        if let Err(error) = repo.call_method(
            "commit_chat",
            (chat, state, version, &new, updated),
            Some(&options),
        ) {
            if error.value(py).is_instance(stale)? {
                continue;
            }
            return Err(error);
        }
        if let Some(after) = after {
            after.call1((version + 1,))?;
        }
        return Ok(new);
    }
    Err(PyErr::from_value(stale.call1((chat,))?))
}

struct RuleCheck<'a, 'py> {
    state: &'a Obj<'py>,
    ranks: HashMap<String, u8>,
    added: IndexMap<String, String>,
    name_parts: &'a Obj<'py>,
    labels: &'a Obj<'py>,
    applied: bool,
    held: Option<String>,
}

impl RuleCheck<'_, '_> {
    fn stronger(&self, own: &str, wanted: &str) -> bool {
        self.ranks.get(own).copied().unwrap_or(0) > self.ranks.get(wanted).copied().unwrap_or(0)
    }

    fn labelled(&self, span: &Obj<'_>, wanted: &str) -> PyResult<bool> {
        let labels = self
            .labels
            .call_method1("findall", (span.getattr("surrogate")?,))?;
        let table = self.state.getattr("surrogates")?.cast_into::<PyDict>()?;
        for entry in labels.try_iter()? {
            if let Some(owner) = table.get_item(entry?)?
                && self
                    .state
                    .getattr("entities")?
                    .get_item(owner.getattr("entity_id")?)?
                    .getattr("type")?
                    .eq(wanted)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn check(&mut self, text: &Obj<'_>, span: &Obj<'_>) -> PyResult<()> {
        let range = PySlice::new(
            text.py(),
            span.getattr("start")?.extract()?,
            span.getattr("end")?.extract()?,
            1,
        );
        let value = text.get_item(range)?;
        let normalized = normalize(value.extract()?);
        let wanted = if let Some(wanted) = self.added.get(&normalized) {
            wanted
        } else {
            // A whole DNS component can take the requested label without
            // changing the type of the whole name. Suffixes are host-specific.
            let parts = self
                .name_parts
                .call1((value,))?
                .extract::<Vec<(String, String, String)>>()?;
            if !parts.is_empty() {
                for (_, own, wanted) in parts {
                    if self.labelled(span, &wanted)? {
                        self.applied = true;
                    } else if self.stronger(&own, &wanted) {
                        self.held = Some(own);
                    }
                }
                return Ok(());
            }
            let Some((_, wanted)) = self
                .added
                .iter()
                .find(|(value, _)| normalized.contains(value.as_str()))
            else {
                return Ok(());
            };
            if self.labelled(span, wanted)? {
                self.applied = true;
                return Ok(());
            }
            wanted
        };
        let found = self
            .state
            .getattr("entities")?
            .get_item(span.getattr("entity_id")?)?
            .getattr("type")?
            .extract::<String>()?;
        if self.stronger(&found, wanted) {
            self.held = Some(found);
        } else {
            self.applied = true;
        }
        Ok(())
    }
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn replay_edit<'py>(
    state: &Obj<'py>,
    items: &List<'py>,
    added: IndexMap<String, String>,
    ranks: HashMap<String, u8>,
    name_parts: &Obj<'py>,
    labels: &Obj<'py>,
    patterns: &Dict<'py>,
    answer: &Obj<'py>,
    clean: &Obj<'py>,
    replace: &Obj<'py>,
) -> PyResult<(List<'py>, usize, Option<String>)> {
    let py = state.py();
    let mut rules = RuleCheck {
        state,
        ranks,
        added,
        name_parts,
        labels,
        applied: false,
        held: None,
    };
    let mut leaks = 0;
    let pairs = PyList::empty(py);
    for item in items {
        let kind = item.getattr("kind")?;
        let meta = item.getattr("meta")?.cast_into::<PyDict>()?;
        let status = item.getattr("status")?;
        if kind.eq("answer")? {
            let source = item.getattr("source")?;
            let edited = flag(&meta, "restored_edited")?;
            if !source.eq("local")?
                && matches!(status.extract::<&str>()?, "done" | "partial")
                && (edited
                    || matches!(source.extract::<&str>()?, "pasted_answer" | "studio_manual"))
            {
                let text = item.getattr(if edited { "sanitized" } else { "original" })?;
                answer.call1((text,))?;
            }
            continue;
        }
        if !kind.eq("input")? || !status.eq("done")? {
            continue;
        }
        let (result, ran) = clean.call1((&item,))?.extract::<(Obj<'py>, Obj<'py>)>()?;
        leaks += result.getattr("leaks")?.len()?;
        let spans = result.getattr("spans")?;
        if !rules.added.is_empty() {
            let text = item.getattr("original")?;
            for span in spans.try_iter()? {
                rules.check(&text, &span?)?;
            }
        }
        let updated = meta.copy()?;
        if updated.contains("pattern_digest")? {
            updated.del_item("pattern_digest")?;
        }
        updated.update(patterns.as_mapping())?;
        if updated.contains("layers")? {
            updated.set_item("layers", ran)?;
        }
        let markers = record_spans(&spans, false)?;
        let notices = record_spans(&result.getattr("notices")?, true)?;
        let sanitized = result.getattr("sanitized")?;
        // A metadata-only edit can change the effect of a later policy.
        if sanitized.ne(item.getattr("sanitized")?)?
            || updated.as_any().ne(&meta)?
            || markers.as_any().ne(item.getattr("spans")?)?
            || notices.as_any().ne(item.getattr("notices")?)?
        {
            let fields = PyDict::new(py);
            fields.set_item("sanitized", sanitized)?;
            fields.set_item("meta", updated)?;
            fields.set_item("spans", markers)?;
            fields.set_item("notices", notices)?;
            let fresh = replace.call((&item,), Some(&fields))?;
            pairs.append((item, fresh))?;
        }
    }
    Ok((pairs, leaks, if rules.applied { None } else { rules.held }))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(apply_chat, m)?)?;
    m.add_function(wrap_pyfunction!(replay_edit, m)?)?;
    Ok(())
}

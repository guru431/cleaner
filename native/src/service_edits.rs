//! Optimistic retry and replay of user edits. Validation stays inside
//! Repository.commit_chat; only its own stale-state exception permits retry.
use super::{Dict, List, Obj, flag, record_spans, reject, replace};
use crate::text::normalize;
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySlice},
};
use std::collections::HashMap;

fn parts(value: &Obj<'_>, ruled: &Obj<'_>) -> PyResult<Vec<(String, &'static str)>> {
    let name = crate::entities::dotted(value.extract()?);
    if !name.contains('.') || !crate::entities::valid_name(&name) {
        return Ok(vec![]);
    }
    let py = value.py();
    let limit = py
        .import("cleaner.core.entities.hostmap")?
        .getattr("MAX_NAME")?
        .extract::<usize>()?;
    if name.chars().count() > limit {
        return Ok(vec![]);
    }
    let (left, domain): (Vec<String>, String) = py
        .import("cleaner.core.entities.resolve")?
        .call_method1("name_parts", (name, false, ruled))?
        .extract()?;
    let mut parts: Vec<_> = left.into_iter().map(|part| (part, "HOST")).collect();
    if !domain.is_empty() {
        parts.push((domain, "DOMAIN"));
    }
    Ok(parts)
}

struct RuleCheck<'a, 'py> {
    state: &'a Obj<'py>,
    ranks: HashMap<String, u8>,
    added: IndexMap<String, String>,
    ruled: &'a Obj<'py>,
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
            let mut matched = false;
            for (part, own) in parts(&value, self.ruled)? {
                if let Some(wanted) = self.added.get(&normalize(&part)) {
                    matched = true;
                    if self.labelled(span, wanted)? {
                        self.applied = true;
                    } else if self.stronger(own, wanted) {
                        self.held = Some(own.to_owned());
                    }
                }
            }
            if matched {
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

pub(super) fn replay_edit<'py>(
    state: &Obj<'py>,
    items: &List<'py>,
    settings: &Obj<'py>,
    enabled: &Dict<'py>,
    added: IndexMap<String, String>,
    ranks: HashMap<String, u8>,
    ruled: &Obj<'py>,
) -> PyResult<(List<'py>, usize, Option<String>)> {
    let py = state.py();
    let service = py.import("cleaner.service")?;
    let sanitize = service.getattr("sanitize")?;
    let labels = py
        .import("cleaner.core.entities.labels")?
        .getattr("SHAPE")?;
    let patterns = super::patterns(settings)?;
    let mut rules = RuleCheck {
        state,
        ranks,
        added,
        ruled,
        labels: &labels,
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
                sanitize.call(
                    (
                        state,
                        text.extract::<Option<&str>>()?.unwrap_or_default(),
                        settings,
                    ),
                    Some(&fields!(py, "answer" => true)),
                )?;
            }
            continue;
        }
        if !kind.eq("input")? || !status.eq("done")? {
            continue;
        }
        let (layers, ran) = super::cached(&item, enabled)?;
        let result = match super::input::clean(state, &item, settings, &layers) {
            Err(err) if err.matches(py, service.getattr("DetectorError")?)? => {
                return reject(py, err.value(py).str()?.to_str()?);
            }
            other => other?,
        };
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
            let fresh = replace(&item, &fields)?;
            pairs.append((item, fresh))?;
        }
    }
    Ok((pairs, leaks, if rules.applied { None } else { rules.held }))
}

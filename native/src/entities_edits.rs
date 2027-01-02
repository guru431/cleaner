//! Manual chat changes. Earlier replacements are permanent: editing rules
//! affects future resolution, never the meaning of an already issued label.
use super::people::Parts;
use std::collections::{HashMap, HashSet};

/// Repeated mask operations remove older case variants and move each value
/// to the end. Compute that result in one pass over the existing rules.
pub fn rule_changes(
    previous: &[(String, String, String)],
    values: &[String],
    default_bounds: &str,
) -> (Vec<usize>, Parts) {
    let mut bounds = HashMap::new();
    for (action, value, limit) in previous {
        if action == "mask" {
            bounds.insert(value.to_lowercase(), limit.as_str());
        }
    }
    let mut replaced = HashSet::new();
    let mut additions = Vec::new();
    for value in values.iter().rev() {
        let lower = value.to_lowercase();
        if replaced.insert(lower.clone()) {
            additions.push((
                value.clone(),
                bounds
                    .get(&lower)
                    .copied()
                    .unwrap_or(default_bounds)
                    .to_owned(),
            ));
        }
    }
    additions.reverse();
    let keep = previous
        .iter()
        .enumerate()
        .filter(|(_, (_, value, _))| !replaced.contains(&value.to_lowercase()))
        .map(|(i, _)| i)
        .collect();
    (keep, additions)
}

/// Both spellings must remain searchable. Conflicting name roles are kept
/// as plain words so that a later mention of either name finds the group.
pub fn merge_parts(
    mut kept: Parts,
    mut words: Vec<String>,
    dropped: Parts,
    more: Vec<String>,
) -> (Parts, Vec<String>) {
    for (role, value) in &dropped {
        if !kept.iter().any(|(r, _)| r == role) {
            kept.push((role.clone(), value.clone()));
        }
    }
    let mut seen: HashSet<_> = words
        .iter()
        .cloned()
        .chain(kept.iter().map(|(_, v)| v.clone()))
        .collect();
    for word in dropped.into_iter().map(|(_, value)| value).chain(more) {
        if seen.insert(word.clone()) {
            words.push(word);
        }
    }
    (kept, words)
}

#[cfg(feature = "python")]
pub mod bindings {
    use super::*;
    use crate::entities::{entity_id, entity_key};
    use pyo3::{
        exceptions::PyValueError,
        prelude::*,
        types::{PyDict, PyList},
    };

    type Obj<'py> = Bound<'py, PyAny>;
    type Dict<'py> = Bound<'py, PyDict>;

    fn table<'py>(state: &Obj<'py>, name: &str) -> PyResult<Dict<'py>> {
        Ok(state.getattr(name)?.cast_into::<PyDict>()?)
    }

    fn text(obj: &Obj<'_>, name: &str) -> PyResult<String> {
        obj.getattr(name)?.extract()
    }

    fn invalid() -> PyErr {
        PyValueError::new_err("invalid entity edit")
    }

    #[pyfunction]
    pub fn unmasked(rules: &Bound<'_, PyList>) -> PyResult<HashSet<String>> {
        let mut values = HashSet::new();
        for r in rules {
            if text(&r, "action")? == "unmask" {
                values.insert(text(&r, "value")?.to_lowercase());
            }
        }
        Ok(values)
    }

    #[pyfunction]
    pub fn set_restore_value(
        state: &Obj<'_>,
        id: &str,
        value: &Obj<'_>,
        rank: usize,
    ) -> PyResult<()> {
        let entity = state.getattr("entities")?.get_item(id)?;
        entity.setattr("restore_value", value)?;
        entity.setattr("restore_rank", rank)
    }

    #[pyfunction]
    pub fn open_values<'py>(state: &Obj<'py>, settings: &Obj<'py>) -> PyResult<Obj<'py>> {
        let values = unmasked(state.getattr("rules")?.cast()?)?;
        settings.getattr("never")?.call_method1("union", (values,))
    }

    #[pyfunction]
    pub fn put_chat_rule(rules: &Bound<'_, PyList>, rule: &Obj<'_>) -> PyResult<()> {
        let value = text(rule, "value")?.to_lowercase();
        let updated = PyList::empty(rules.py());
        for existing in rules {
            if text(&existing, "value")?.to_lowercase() != value {
                updated.append(existing)?;
            }
        }
        updated.append(rule)?;
        rules.set_slice(0, rules.len(), &updated)
    }

    fn fixed(entity: &Obj<'_>, rank: usize) -> PyResult<bool> {
        Ok(entity.getattr("restore_rank")?.extract::<usize>()? == rank)
    }

    fn new_entity<'py>(
        state: &Obj<'py>,
        constructor: &Obj<'py>,
        kind: &Obj<'py>,
        key: Option<&str>,
        value: &str,
    ) -> PyResult<Obj<'py>> {
        let id = entity_id().ok_or_else(invalid)?;
        let entities = table(state, "entities")?;
        if entities.contains(&id)? {
            return Err(invalid());
        }
        let counters = table(state, "counters")?;
        let name = kind.extract::<String>()?;
        let last = counters
            .get_item(&name)?
            .map(|v| v.extract::<u64>())
            .transpose()?
            .unwrap_or(0);
        let number = last.checked_add(1).ok_or_else(invalid)?;
        let slot = key
            .map(str::to_owned)
            .unwrap_or_else(|| format!("occurrence:{id}"));
        let entity = constructor.call1((&id, kind, number, slot, value, "manual"))?;
        counters.set_item(name, number)?;
        entities.set_item(id, &entity)?;
        Ok(entity)
    }

    #[pyfunction]
    pub fn split_occurrences<'py>(
        state: &Obj<'py>,
        item: &str,
        occurrences: HashSet<String>,
        value: &str,
        kind: &Obj<'py>,
        constructor: &Obj<'py>,
        fixed_rank: usize,
    ) -> PyResult<()> {
        let entity = new_entity(state, constructor, kind, None, value)?;
        entity.setattr("restore_rank", fixed_rank)?;
        let id = entity.getattr("id")?;
        let assignments = table(state, "person_splits")?;
        let changed = match assignments.get_item(item)? {
            Some(mapping) => mapping.cast_into::<PyDict>()?,
            None => {
                let mapping = PyDict::new(state.py());
                assignments.set_item(item, &mapping)?;
                mapping
            }
        };
        for occurrence in occurrences {
            changed.set_item(occurrence, &id)?;
        }
        Ok(())
    }

    fn alias(entity: &Obj<'_>) -> PyResult<String> {
        Ok(format!(
            "{}:{}",
            text(entity, "type")?,
            text(entity, "key")?
        ))
    }

    // Follow historical merge chains with a finite bound even for a
    // malformed legacy table. The previous chat may still refer to any ID.
    fn final_entity<'py>(
        entities: &Dict<'py>,
        aliases: &Dict<'py>,
        mut entity: Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        for _ in 0..aliases.len() {
            let Some(id) = aliases.get_item(alias(&entity)?)? else {
                break;
            };
            let Some(target) = entities.get_item(id)? else {
                break;
            };
            if target.is(&entity) {
                break;
            }
            entity = target;
        }
        Ok(entity)
    }

    #[pyfunction(name = "entity_original")]
    pub fn original(state: &Obj<'_>, entity: &Obj<'_>) -> PyResult<String> {
        let prefix = format!("{}|", text(entity, "id")?);
        let surrogates = table(state, "surrogates")?;
        for (slot, fake) in table(state, "issued")? {
            if slot.extract::<&str>()?.starts_with(&prefix)
                && let Some(s) = surrogates.get_item(fake)?
                && let Some(value) = s
                    .getattr("original")?
                    .extract::<Option<String>>()?
                    .filter(|s| !s.is_empty())
            {
                return Ok(value);
            }
        }
        text(entity, "restore_value")
    }

    #[pyfunction]
    pub fn retype_entity<'py>(
        state: &Obj<'py>,
        id: &str,
        kind: &Obj<'py>,
        classes: (Obj<'py>, Obj<'py>),
        policy: (usize, HashSet<String>, bool),
    ) -> PyResult<()> {
        let (constructor, rule) = classes;
        let (fixed_rank, strict, mapped_dotted) = policy;
        let entities = table(state, "entities")?;
        let entity = entities.as_any().get_item(id)?;
        let old_type = text(&entity, "type")?;
        let next = kind.extract::<String>()?;
        if next == old_type {
            return Ok(());
        }

        let rules = state.getattr("rules")?.cast_into::<PyList>()?;
        let old = rules
            .iter()
            .map(|v| Ok((text(&v, "action")?, text(&v, "value")?, text(&v, "bounds")?)))
            .collect::<PyResult<Vec<_>>>()?;
        let forms = entity.getattr("forms")?.extract::<Vec<String>>()?;
        let values = if forms.is_empty() {
            vec![original(state, &entity)?]
        } else {
            forms.clone()
        };
        let default = if strict.contains(&old_type) {
            "strict"
        } else {
            "letters"
        };
        let (retained, added) = rule_changes(&old, &values, default);
        let updated = PyList::empty(state.py());
        for i in retained {
            updated.append(rules.get_item(i)?)?;
        }
        for (value, bounds) in added {
            updated.append(rule.call1(("mask", value, kind, bounds))?)?;
        }

        let aliases = table(state, "key_alias")?;
        let pinned = fixed(&entity, fixed_rank)?;
        if !forms.is_empty() && (pinned || aliases.values().contains(id)?) {
            let written = state.getattr("written")?.is_truthy()?;
            let keys = forms
                .iter()
                .map(|f| entity_key(&next, f, written, mapped_dotted))
                .collect::<Vec<_>>();
            let mut target = if let Some(prior) = aliases.get_item(format!("{next}:{}", keys[0]))? {
                entities.get_item(prior)?
            } else {
                None
            };
            if target.is_none() {
                for (_, other) in &entities {
                    if text(&other, "type")? == next && text(&other, "key")? == keys[0] {
                        target = Some(other);
                        break;
                    }
                }
            }
            let value = text(&entity, "restore_value")?;
            let target = match target {
                Some(e) => e,
                None => new_entity(state, &constructor, kind, Some(&keys[0]), &value)?,
            };
            let target = final_entity(&entities, &aliases, target)?;
            if pinned && !fixed(&target, fixed_rank)? {
                target.setattr("restore_value", value)?;
                target.setattr("restore_rank", fixed_rank)?;
            }
            let target_id = target.getattr("id")?;
            for key in keys {
                aliases.set_item(format!("{next}:{key}"), &target_id)?;
            }
        }
        rules.set_slice(0, rules.len(), &updated)?;
        entity.setattr("forms", PyList::empty(state.py()))
    }

    fn parts(entity: &Obj<'_>) -> PyResult<Parts> {
        table(entity, "parts")?.items().extract()
    }

    #[pyfunction]
    pub fn merge_entities(state: &Obj<'_>, keep_id: &str, drop_id: &str) -> PyResult<()> {
        let entities = table(state, "entities")?;
        let aliases = table(state, "key_alias")?;
        let keep = entities.as_any().get_item(keep_id)?;
        let drop = entities.as_any().get_item(drop_id)?;
        if text(&keep, "type")? != text(&drop, "type")? {
            return Err(PyValueError::new_err(
                "объединять можно только сущности одного типа",
            ));
        }
        let keep = final_entity(&entities, &aliases, keep)?;
        let drop = final_entity(&entities, &aliases, drop)?;
        if keep.is(&drop) {
            return Ok(());
        }
        let kept_forms = keep.getattr("forms")?.cast_into::<PyList>()?;
        let existing: HashSet<String> = kept_forms.extract::<Vec<String>>()?.into_iter().collect();
        let moved = drop.getattr("forms")?.extract::<Vec<String>>()?;
        let (merged, words) = merge_parts(
            parts(&keep)?,
            keep.getattr("words")?.extract()?,
            parts(&drop)?,
            drop.getattr("words")?.extract()?,
        );
        let keep_id = text(&keep, "id")?;
        let drop_id = text(&drop, "id")?;
        for form in moved {
            if !existing.contains(&form) {
                kept_forms.append(form)?;
            }
        }
        drop.setattr("forms", PyList::empty(state.py()))?;
        let target = table(&keep, "parts")?;
        for (k, v) in merged {
            target.set_item(k, v)?;
        }
        let current = keep.getattr("words")?.cast_into::<PyList>()?;
        current.set_slice(0, current.len(), PyList::new(state.py(), words)?.as_any())?;
        for (k, v) in &aliases {
            if v.extract::<&str>()? == drop_id {
                aliases.set_item(k, &keep_id)?;
            }
        }
        aliases.set_item(alias(&drop)?, keep_id)
    }

    #[pyfunction]
    pub fn revert_entities(
        state: &Obj<'_>,
        before: &Obj<'_>,
        held: &Dict<'_>,
        previous: &Dict<'_>,
    ) -> PyResult<()> {
        let py = state.py();
        // Entity records and per-item assignments are edited in place.
        let deepcopy = py.import("copy")?.getattr("deepcopy")?;
        let entities = deepcopy
            .call1((table(before, "entities")?,))?
            .cast_into::<PyDict>()?;
        let splits = deepcopy.call1((table(before, "person_splits")?,))?;
        let rules = before.getattr("rules")?.call_method0("copy")?;
        let aliases = table(before, "key_alias")?.copy()?;
        let mut hidden = vec![];
        for (id, e) in table(state, "entities")? {
            if !entities.contains(&id)? {
                entities.set_item(id, &e)?;
                hidden.push(e);
            }
        }
        let old = table(before, "surrogates")?;
        let restored = PyDict::new(py);
        for (key, types) in held {
            if !old.contains(&key)? {
                restored.set_item(key, types)?;
            }
        }
        for (key, types) in previous {
            restored.set_item(key, types)?;
        }

        // Old entries win on overlaps. Newly issued slots and subnets stay
        // live, and neither type counters nor address pools may roll back.
        let mut maps = vec![];
        for field in ["surrogates", "issued", "net6"] {
            let rows = table(state, field)?.copy()?;
            for (key, value) in table(before, field)? {
                rows.set_item(key, value)?;
            }
            maps.push((field, rows));
        }
        let mut counters: HashMap<String, u64> = state.getattr("counters")?.extract()?;
        for (kind, n) in table(before, "counters")? {
            let count = counters.entry(kind.extract()?).or_default();
            *count = (*count).max(n.extract()?);
        }
        let mut foreign: HashSet<String> = state.getattr("foreign_labels")?.extract()?;
        foreign.extend(
            before
                .getattr("foreign_labels")?
                .extract::<HashSet<String>>()?,
        );

        for entity in hidden {
            entity.setattr("forms", PyList::empty(py))?;
        }
        state.setattr("entities", entities)?;
        state.setattr("surrogate_held", restored)?;
        for (field, rows) in maps {
            state.setattr(field, rows)?;
        }
        state.setattr("rules", rules)?;
        state.setattr("person_splits", splits)?;
        state.setattr("key_alias", aliases)?;
        state.setattr("counters", counters)?;
        state.setattr("foreign_labels", foreign)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retyping_keeps_manual_bounds_and_last_case_variant() {
        let old = vec![
            ("mask".into(), "Узел".into(), "none".into()),
            ("unmask".into(), "other".into(), "none".into()),
        ];
        let (kept, new) = rule_changes(&old, &["узел".into(), "X".into(), "УЗЕЛ".into()], "strict");
        assert_eq!(kept, [1]);
        assert_eq!(
            new,
            [
                ("X".into(), "strict".into()),
                ("УЗЕЛ".into(), "none".into())
            ]
        );
    }
    #[test]
    fn both_people_remain_searchable() {
        let (parts, words) = merge_parts(
            vec![("first".into(), "иван".into())],
            vec![],
            vec![
                ("first".into(), "петр".into()),
                ("last".into(), "михайлов".into()),
            ],
            vec!["петр".into()],
        );
        assert_eq!(parts[1].1, "михайлов");
        assert_eq!(words, ["петр"]);
    }
}

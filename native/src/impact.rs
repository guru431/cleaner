//! Comparison of dictionary edits, including historical rows with no type.
//! References into the supplied snapshot keep values out of the audit log.
use crate::{matching::digit_keys, text::normalize};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};

pub type Row = (String, Vec<String>, String, bool);
type Policies = BTreeMap<String, String>;
type Changes = (
    Vec<usize>,
    Vec<usize>,
    Vec<(usize, usize)>,
    Vec<(String, Option<String>, String)>,
);

pub fn compare(old: &[Row], new: &[Row], before: &Policies, after: &Policies) -> Changes {
    let was: HashMap<_, _> = old.iter().enumerate().map(|(i, row)| (&row.0, i)).collect();
    let will: HashSet<_> = new.iter().map(|row| &row.0).collect();
    let removed = old
        .iter()
        .enumerate()
        .filter_map(|(i, r)| (!will.contains(&r.0)).then_some(i))
        .collect();
    let mut added = vec![];
    let mut edited = vec![];
    for (i, row) in new.iter().enumerate() {
        match was.get(&row.0) {
            Some(&j) if old[j] != *row => edited.push((j, i)),
            None => added.push(i),
            _ => {}
        }
    }
    let policies = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), before.get(k).cloned(), v.clone()))
        .collect();
    (removed, added, edited, policies)
}

type Signature = ((String, String), (String, String));
type Conflict = (Signature, usize, usize, &'static str, Vec<(String, String)>);
pub type Forms = (String, Option<String>, Vec<String>);

fn rank(policy: &str) -> u8 {
    match policy {
        "block" => 3,
        "hide" => 2,
        "mask" => 1,
        _ => 0,
    }
}

pub fn conflicts(rows: &[Forms], policies: &Policies) -> Vec<Conflict> {
    let mut index: HashMap<(&str, String), IndexMap<usize, &str>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut out = vec![];
    let policy = |i: usize| {
        rows[i]
            .1
            .as_ref()
            .map_or("off", |t| policies.get(t).map_or("mask", String::as_str))
    };
    for (i, (id, kind, values)) in rows.iter().enumerate() {
        for value in values {
            let keys = std::iter::once(("Написание", normalize(value))).chain(
                digit_keys(kind.as_deref().unwrap_or_default(), value)
                    .into_iter()
                    .map(|k| ("Цифровой ключ", k)),
            );
            for (reason, key) in keys {
                let matches = index.entry((reason, key)).or_default();
                for (&j, &original) in matches.iter() {
                    if i == j {
                        continue;
                    }
                    let first = &rows[j];
                    let left = (first.0.clone(), original.to_lowercase());
                    let right = (id.clone(), value.to_lowercase());
                    let same = left.1 == right.1;
                    let signature = if left <= right {
                        (left, right)
                    } else {
                        (right, left)
                    };
                    if !seen.insert(signature.clone()) {
                        continue;
                    }
                    let (a, b) = (policy(j), policy(i));
                    let decisions = if first.1.is_some() && kind.is_some() {
                        let strict = if rank(a) >= rank(b) { a } else { b };
                        vec![(original.to_owned(), strict.to_owned())]
                    } else if same || first.1.is_none() && kind.is_none() {
                        vec![(original.to_owned(), "off".to_owned())]
                    } else {
                        vec![
                            (original.to_owned(), a.to_owned()),
                            (value.clone(), b.to_owned()),
                        ]
                    };
                    out.push((signature, j, i, reason, decisions));
                }
                matches.insert(i, value);
            }
        }
    }
    out
}

pub type Entry = (String, String, String, String); // id, list, value, creation time

pub fn add_unique(rows: &[Entry], current: usize, import: bool) -> Option<Vec<usize>> {
    let mut seen = HashSet::new();
    let mut result = vec![];
    for (i, (_, list, value, _)) in rows.iter().enumerate() {
        if seen.insert((list, value.to_lowercase())) || i < current {
            result.push(i);
        } else if !import {
            return None;
        }
    }
    Some(result)
}

// The current snapshot is followed by removed rows, then by the old
// versions of edited rows. Return indices into that combined vector.
pub fn undo(
    rows: &[Entry],
    current: usize,
    removed: usize,
    added: &HashSet<String>,
) -> Option<Vec<usize>> {
    let end = current.checked_add(removed)?;
    if end > rows.len() {
        return None;
    }
    let mut chosen: Vec<_> = (0..current)
        .filter(|&i| !added.contains(&rows[i].0))
        .collect();
    let present: HashSet<_> = chosen
        .iter()
        .map(|&i| (&rows[i].1, rows[i].2.to_lowercase()))
        .collect();
    chosen.extend(
        (current..end).filter(|&i| !present.contains(&(&rows[i].1, rows[i].2.to_lowercase()))),
    );
    let old: HashMap<_, _> = (end..rows.len()).map(|i| (&rows[i].0, i)).collect();
    for i in &mut chosen {
        if let Some(&j) = old.get(&rows[*i].0) {
            *i = j;
        }
    }
    chosen.sort_by_key(|&i| (rows[i].3.is_empty(), &rows[i].3, &rows[i].0));
    Some(chosen)
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::prelude::*;
    #[pyfunction]
    fn settings_diff(
        py: Python<'_>,
        old: Vec<Row>,
        new: Vec<Row>,
        before: Policies,
        after: Policies,
    ) -> Changes {
        py.detach(|| compare(&old, &new, &before, &after))
    }
    #[pyfunction]
    fn settings_conflicts(py: Python<'_>, rows: Vec<Forms>, policies: Policies) -> Vec<Conflict> {
        py.detach(|| conflicts(&rows, &policies))
    }
    #[pyfunction]
    fn dictionary_add(
        py: Python<'_>,
        rows: Vec<Entry>,
        current: usize,
        import: bool,
    ) -> Option<Vec<usize>> {
        py.detach(|| add_unique(&rows, current, import))
    }
    #[pyfunction]
    fn dictionary_undo(
        py: Python<'_>,
        rows: Vec<Entry>,
        current: usize,
        removed: usize,
        added: HashSet<String>,
    ) -> PyResult<Vec<usize>> {
        py.detach(|| undo(&rows, current, removed, &added))
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid snapshot"))
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(settings_diff, m)?)?;
        m.add_function(wrap_pyfunction!(settings_conflicts, m)?)?;
        m.add_function(wrap_pyfunction!(dictionary_add, m)?)?;
        m.add_function(wrap_pyfunction!(dictionary_undo, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_collide_only_once() {
        let row =
            |id: &str, number: &str| (id.to_owned(), Some("PHONE".into()), vec![number.to_owned()]);
        let rows = [row("a", "+7 900 000 00 01"), row("b", "8 900 000 00 01")];
        let found = conflicts(&rows, &Policies::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].3, "Цифровой ключ");
    }
}

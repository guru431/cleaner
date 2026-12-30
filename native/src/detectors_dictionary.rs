//! One immutable index per dictionary cache entry. Matching the original
//! spelling and matching alternate digit groups share the same payload IDs.
use crate::matching::{Bounds, Digits, Forms, Hit, digit_keys};
use std::collections::{BTreeSet, HashMap, HashSet};

#[cfg_attr(feature = "python", pyo3::pyclass(frozen))]
pub struct Dictionary {
    written: Forms,
    labels: Vec<usize>,
    numbers: Digits,
    digit_labels: Vec<BTreeSet<usize>>,
}

impl Dictionary {
    pub fn build(
        values: &[String],
        modes: &[String],
        labels: Vec<usize>,
        numbers: &HashMap<usize, String>,
    ) -> Option<Self> {
        if values.len() != modes.len() || values.len() != labels.len() {
            return None;
        }
        let mut keys = HashMap::<String, BTreeSet<usize>>::new();
        let mut forms = Vec::with_capacity(values.len());
        for ((value, mode), label) in values.iter().zip(modes).zip(&labels) {
            let bounds = match mode.as_str() {
                "letters" => Bounds::Letters,
                "strict" => Bounds::Strict,
                "none" => Bounds::None,
                _ => return None,
            };
            forms.push((value.as_str(), bounds));
            if let Some(kind) = numbers.get(label) {
                for key in digit_keys(kind, value) {
                    keys.entry(key).or_default().insert(*label);
                }
            }
        }
        let (digits, digit_labels) = keys.into_iter().unzip();
        Some(Self {
            written: Forms::new(forms).ok()?,
            labels,
            numbers: Digits::new(digits),
            digit_labels,
        })
    }

    pub fn hits(&self, text: &str) -> Vec<Hit> {
        let mut found = self.written.find(text);
        for hit in &mut found {
            hit.2 = self.labels[hit.2];
        }
        if !self.digit_labels.is_empty() {
            let seen = found.iter().copied().collect::<HashSet<_>>();
            for (start, end, key) in self.numbers.find(text) {
                for &payload in &self.digit_labels[key] {
                    let hit = (start, end, payload);
                    if !seen.contains(&hit) {
                        found.push(hit);
                    }
                }
            }
        }
        found
    }
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
#[pymethods]
impl Dictionary {
    #[new]
    fn new(
        py: Python<'_>,
        values: Vec<String>,
        modes: Vec<String>,
        labels: Vec<usize>,
        numbers: HashMap<usize, String>,
    ) -> PyResult<Self> {
        py.detach(|| Self::build(&values, &modes, labels, &numbers))
            .ok_or_else(super::invalid)
    }

    fn find(&self, py: Python<'_>, text: &str) -> Vec<Hit> {
        py.detach(|| self.hits(text))
    }
}

// Each analysis is a nominative supplied by the offline morphology adapter:
// type of word, plural, given name/patronymic, surname, gender.
pub type Analysis = (Option<String>, bool, bool, bool, Option<String>);

fn cased(original: &str, word: &str) -> String {
    if !original.starts_with(char::is_uppercase) {
        return word.to_owned();
    }
    word.split('-')
        .map(|part| {
            let mut chars = part.chars();
            let mut value = chars
                .next()
                .map(|c| c.to_uppercase().collect::<String>())
                .unwrap_or_default();
            value.push_str(chars.as_str());
            value
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub fn inflected<E>(
    pieces: &[String],
    words: &[(usize, Vec<Analysis>)],
    person: bool,
    mut forms: impl FnMut(usize, usize) -> Result<Vec<Option<String>>, E>,
    invalid: impl Fn() -> E,
) -> Result<Vec<String>, E> {
    let gender = words.iter().find_map(|(_, parses)| {
        parses
            .iter()
            .find(|p| p.0.as_deref() == Some("NOUN") && (!person || p.2))?
            .4
            .as_deref()
    });
    let mut noun = None;
    let mut variants = vec![];
    for (i, parses) in words {
        let original = pieces.get(*i).ok_or_else(&invalid)?;
        let chosen = parses
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.1 && matches!(p.0.as_deref(), Some("NOUN" | "ADJF" | "PRTF")))
            .min_by_key(|(_, p)| (person && !(p.2 || p.3), p.4.as_deref() != gender));
        if let Some((index, p)) = chosen {
            if p.0.as_deref() == Some("NOUN") {
                noun.get_or_insert(*i);
            }
            let cases = forms(*i, index)?
                .into_iter()
                .map(|form| {
                    form.map(|value| cased(original, &value))
                        .unwrap_or_else(|| original.clone())
                })
                .collect::<Vec<_>>();
            variants.push((*i, cases));
        }
    }
    let base = pieces.concat().to_lowercase();
    let mut result = vec![];
    // Inflect all selected words first, then the phrase through its first
    // noun, except in personal names where all components change together.
    let n = variants.first().map_or(0, |(_, v)| v.len());
    for last in std::iter::once(usize::MAX).chain(noun.filter(|_| !person)) {
        for case in 0..n {
            let mut selected: Vec<&str> = pieces.iter().map(String::as_str).collect();
            for (i, cases) in &variants {
                if *i <= last {
                    selected[*i] = cases.get(case).ok_or_else(&invalid)?;
                }
            }
            let value = selected.concat();
            if value.to_lowercase() != base && !result.contains(&value) {
                result.push(value);
            }
        }
    }
    Ok(result)
}

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn dictionary_forms(
        pieces: Vec<String>,
        words: Vec<(usize, Vec<Analysis>)>,
        person: bool,
        forms: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<String>> {
        inflected(
            &pieces,
            &words,
            person,
            |i, j| forms.call1((i, j))?.extract(),
            super::invalid,
        )
    }
    m.add_class::<Dictionary>()?;
    m.add_function(wrap_pyfunction!(dictionary_forms, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multiple_types_keep_their_order_and_manual_matches_stay_exact() {
        let keys = HashMap::from([(0, "INN".into()), (2, "PHONE".into())]);
        let table = Dictionary::build(
            &vec!["7707083893".into(); 3],
            &vec!["letters".into(); 3],
            vec![2, 1, 0],
            &keys,
        )
        .unwrap();
        assert_eq!(table.hits("77 07 08 38 93"), [(0, 14, 0), (0, 14, 2)]);
        assert_eq!(
            table.hits("7707083893"),
            [(0, 10, 2), (0, 10, 1), (0, 10, 0)]
        );
    }
}

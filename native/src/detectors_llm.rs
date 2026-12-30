//! Parse responses from the configured local model. No transport here and
//! no response text in exceptions. Process one chunk at a time.
use super::{Words, space};
use serde_json::Value;
use std::collections::HashSet;

fn body(raw: &str) -> Option<Value> {
    let mut s = raw.trim_matches(space);
    while let Some(thought) = s.strip_prefix("<think>") {
        let (_, rest) = thought.split_once("</think>")?;
        s = rest.trim_start_matches(space);
    }
    if let Some(inner) = s.strip_prefix("```").and_then(|v| v.strip_suffix("```")) {
        s = inner
            .strip_prefix("json")
            .unwrap_or(inner)
            .trim_matches(space);
    }
    serde_json::from_str(s).ok()
}

pub type Item = (String, String);
pub fn items(raw: &str) -> Option<Vec<Item>> {
    body(raw)?
        .get("items")?
        .as_array()?
        .iter()
        .map(|item| {
            Some((
                item.get("text")?.as_str()?.to_owned(),
                item.get("type")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

pub fn select(chunk: &str, mut items: Vec<Item>, kinds: &Words, limit: usize) -> Vec<Item> {
    items.retain_mut(|(text, kind)| {
        let value = text.trim_matches(space);
        if !(2..=limit).contains(&value.chars().count())
            || !chunk.contains(value)
            || re!(r"(?i)(?:<[A-Zİı]+(?:_[A-Zİı]+)*_\d+>|\[\[[A-Zİı]+(?:_[A-Zİı]+)*_\d+\]\])")
                .is_match(value)
        {
            return false;
        }
        if !kinds.contains(kind) {
            *kind = "TERM".into();
        }
        if value.len() != text.len() {
            *text = value.to_owned();
        }
        true
    });
    items
}

type Guess = (String, String, String);
#[cfg_attr(feature = "python", pyo3::pyclass)]
pub struct RiskGuesses {
    kinds: Words,
    maximum: usize,
    seen: HashSet<(String, String)>,
    found: Vec<Guess>,
    partial: bool,
}

impl RiskGuesses {
    pub fn new(kinds: Words, maximum: usize) -> Self {
        Self {
            kinds,
            maximum,
            seen: HashSet::new(),
            found: vec![],
            partial: false,
        }
    }

    pub fn ingest(&mut self, chunk: &str, raw: &str) -> Option<()> {
        for row in body(raw)?.get("guesses")?.as_array()? {
            let field = |key| row.get(key).and_then(Value::as_str);
            let Some(((kind, guess), clue)) = field("kind").zip(field("guess")).zip(field("clue"))
            else {
                self.partial = true;
                continue;
            };
            let guess = guess.trim_matches(space);
            if !self.kinds.contains(kind) || guess.is_empty() {
                self.partial = true;
                continue;
            }
            if self.found.len() >= self.maximum {
                continue;
            }
            let guess = guess.chars().take(200).collect::<String>();
            if self.seen.insert((kind.to_owned(), guess.to_lowercase())) {
                let clue = clue.trim_matches(space);
                let evidence = if !clue.is_empty() && chunk.contains(clue) {
                    clue
                } else {
                    ""
                };
                self.found
                    .push((kind.to_owned(), guess, evidence.chars().take(300).collect()));
            }
        }
        Some(())
    }
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
#[pymethods]
impl RiskGuesses {
    #[new]
    fn create(kinds: Words, maximum: usize) -> Self {
        Self::new(kinds, maximum)
    }

    fn add(&mut self, py: Python<'_>, chunk: &str, raw: &str) -> PyResult<()> {
        py.detach(|| self.ingest(chunk, raw))
            .ok_or_else(super::invalid)
    }

    fn results(&self) -> (Vec<Guess>, bool) {
        (self.found.clone(), self.partial)
    }
}

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn model_items(py: Python<'_>, raw: &str) -> PyResult<Vec<Item>> {
        py.detach(|| items(raw)).ok_or_else(super::invalid)
    }
    #[pyfunction]
    fn select_items(
        py: Python<'_>,
        chunk: &str,
        pairs: Vec<Item>,
        kinds: Words,
        limit: usize,
    ) -> Vec<Item> {
        py.detach(|| select(chunk, pairs, &kinds, limit))
    }

    m.add_function(wrap_pyfunction!(model_items, m)?)?;
    m.add_function(wrap_pyfunction!(select_items, m)?)?;
    m.add_class::<RiskGuesses>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_skip_bad_items() {
        assert!(items(r#"{"items":[{"text":"x","type":"ORG"},null]}"#).is_none());
        let raw = r#"<think>before</think>```json
            {"items":[{"text":"<think>literal</think>","type":"ORG"}]}```"#;
        assert_eq!(items(raw).unwrap()[0].0, "<think>literal</think>");
    }
}

//! Parse responses from the configured local model. No transport here and
//! no response text in exceptions. Process one chunk at a time.
use super::{Words, space};
use crate::{
    matching::{Bounds, Forms},
    review::Detection,
    surrogates::Table,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};

#[cfg_attr(feature = "python", pyo3::pyfunction)]
pub fn model_payload(raw: &str) -> &str {
    let mut s = raw.trim_matches(space);
    while let Some(thought) = s.strip_prefix("<think>") {
        let Some((_, rest)) = thought.split_once("</think>") else {
            break;
        };
        s = rest.trim_start_matches(space);
    }
    if let Some(inner) = s.strip_prefix("```").and_then(|v| v.strip_suffix("```")) {
        s = inner
            .strip_prefix("json")
            .unwrap_or(inner)
            .trim_matches(space);
    }
    s
}

fn body(raw: &str) -> Option<Value> {
    serde_json::from_str(model_payload(raw)).ok()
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

// Retries always use the current sanitized chunk as their coordinate
// system. Only after filtering do we search the original text for matches.
pub fn second_pass<E>(
    original: &str,
    sanitized: &str,
    table: &Table,
    kinds: &Words,
    limits: (usize, usize, usize),
    mut ask: impl FnMut(&str, bool) -> Result<Option<String>, E>,
) -> Result<Option<Vec<Detection>>, E> {
    let (size, overlap, maximum) = limits;
    let offsets: Vec<_> = sanitized
        .char_indices()
        .map(|(i, _)| i)
        .chain([sanitized.len()])
        .collect();
    let Some(windows) = super::ner::chunks(offsets.len() - 1, size, overlap) else {
        return Ok(None);
    };
    let mut accepted = BTreeSet::new();
    for (a, b) in windows {
        let mut todo = vec![(a, b, true)];
        while let Some((start, end, retry)) = todo.pop() {
            let chunk = &sanitized[offsets[start]..offsets[end]];
            if let Some(rows) = ask(chunk, retry)?.as_deref().and_then(items) {
                for (value, kind) in select(chunk, rows, kinds, maximum) {
                    if table.find(&value, true).is_empty() {
                        accepted.insert((value, kind));
                    }
                }
            } else if retry {
                let half = (end - start).div_ceil(2) + overlap / 2;
                let Some(parts) = super::ner::chunks(end - start, half, overlap / 2) else {
                    return Ok(None);
                };
                todo.extend(
                    parts
                        .into_iter()
                        .rev()
                        .map(|(x, y)| (start + x, start + y, false)),
                );
            } else {
                return Ok(None);
            }
        }
    }
    let values: Vec<_> = accepted.into_iter().collect();
    let Ok(index) = Forms::new(
        values
            .iter()
            .map(|(value, _)| (value.as_str(), Bounds::Letters)),
    ) else {
        return Ok(None);
    };
    Ok(Some(
        index
            .find(original)
            .into_iter()
            .map(|(a, b, i)| (a, b, values[i].1.clone()))
            .collect(),
    ))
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
type Obj<'py> = Bound<'py, PyAny>;

#[cfg(feature = "python")]
struct Completion<'py> {
    client: Obj<'py>,
    system: Obj<'py>,
    options: Bound<'py, pyo3::types::PyDict>,
}

#[cfg(feature = "python")]
impl<'py> Completion<'py> {
    fn new(client: Obj<'py>, prompt: Obj<'py>, budget: usize, schema: Obj<'py>) -> PyResult<Self> {
        let py = client.py();
        let options = pyo3::types::PyDict::new(py);
        options.set_item("max_tokens", budget)?;
        options.set_item("json_schema", schema)?;
        Ok(Self {
            client,
            system: prompt,
            options,
        })
    }

    fn ask(&self, chunk: &str) -> PyResult<Obj<'py>> {
        let py = self.client.py();
        let system = pyo3::types::PyDict::new(py);
        system.set_item("role", "system")?;
        system.set_item("content", &self.system)?;
        let user = pyo3::types::PyDict::new(py);
        user.set_item("role", "user")?;
        user.set_item("content", chunk)?;
        let messages = pyo3::types::PyList::new(py, [system, user])?;
        self.client
            .call_method("complete", (messages,), Some(&self.options))
    }
}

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
#[pyfunction]
pub(crate) fn risk_record<'py>(guesses: &Obj<'py>) -> PyResult<Bound<'py, pyo3::types::PyDict>> {
    use crate::service::fields;
    use pyo3::types::{PyDict, PyList};
    let py = guesses.py();
    let rows = PyList::empty(py);
    for guess in guesses.try_iter()? {
        let guess = guess?;
        rows.append(fields!(py, "kind" => guess.getattr("kind")?, "guess" => guess.getattr("guess")?, "clue" => guess.getattr("clue")?))?;
    }
    let partial = guesses.hasattr("partial")? && guesses.getattr("partial")?.is_truthy()?;
    Ok(fields!(py, "guesses" => rows, "partial" => partial))
}

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn assess_risk<'py>(
        sanitized: &str,
        kinds: Words,
        limits: (usize, usize, usize),
        request: (Obj<'py>, Obj<'py>, usize, Obj<'py>),
        classes: (Obj<'py>, Obj<'py>, Obj<'py>, Obj<'py>),
    ) -> PyResult<Obj<'py>> {
        let (client, prompt, tokens, schema) = request;
        let ask = Completion::new(client, prompt, tokens, schema)?;
        let (guess, collection, error, unavailable) = classes;
        let py = error.py();
        let invalid = || -> PyResult<PyErr> {
            Ok(PyErr::from_value(error.call1((
                "Проверка остаточного риска: ответ локальной модели не разбирается",
            ))?))
        };
        let (size, overlap, maximum) = limits;
        let mut guesses = RiskGuesses::new(kinds, maximum);
        let offsets = sanitized
            .char_indices()
            .map(|(i, _)| i)
            .chain([sanitized.len()])
            .collect::<Vec<_>>();
        for (start, end) in
            super::ner::chunks(offsets.len() - 1, size, overlap).ok_or_else(super::invalid)?
        {
            let chunk = &sanitized[offsets[start]..offsets[end]];
            let response = match ask.ask(chunk) {
                Err(e) if e.is_instance(py, &unavailable) => {
                    return Err(PyErr::from_value(
                        error.call1((format!("Проверка остаточного риска: {}", e.value(py)),))?,
                    ));
                }
                Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => {
                    return Err(invalid()?);
                }
                other => other?,
            };
            let Ok(raw) = response.extract::<&str>() else {
                return Err(invalid()?);
            };
            if py.detach(|| guesses.ingest(chunk, raw)).is_none() {
                return Err(invalid()?);
            }
        }
        if guesses.partial && guesses.found.is_empty() {
            return Err(PyErr::from_value(error.call1((
                "Проверка остаточного риска: в ответе нет пригодных догадок",
            ))?));
        }
        let out = collection.call0()?;
        for row in guesses.found {
            out.call_method1("append", (guess.call1(row)?,))?;
        }
        out.setattr("partial", guesses.partial)?;
        Ok(out)
    }
    #[pyfunction]
    fn model_items(py: Python<'_>, raw: &str) -> PyResult<Vec<Item>> {
        py.detach(|| items(raw)).ok_or_else(super::invalid)
    }
    #[pyfunction]
    fn second_model<'py>(
        text: &str,
        sanitized: &str,
        table: &crate::python::Surrogates,
        kinds: Words,
        limits: (usize, usize, usize),
        request: (Obj<'py>, Obj<'py>, usize, Obj<'py>),
        classes: (Obj<'py>, Obj<'py>, Obj<'py>),
    ) -> PyResult<Bound<'py, pyo3::types::PyList>> {
        let (client, prompt, tokens, schema) = request;
        let py = client.py();
        let ask = Completion::new(client, prompt, tokens, schema)?;
        let (entity, unavailable, invalid) = classes;
        let result = second_pass(
            text,
            sanitized,
            &table.0,
            &kinds,
            limits,
            |chunk, retry| match ask.ask(chunk) {
                Ok(response) => response.extract(),
                Err(e) if e.is_instance(py, &unavailable) => {
                    if retry
                        && matches!(
                            e.value(py).getattr("code")?.extract::<&str>()?,
                            "length" | "empty"
                        )
                    {
                        return Ok(None);
                    }
                    Err(PyErr::from_value(
                        invalid.call1((format!("Слой 5: {}", e.value(py)),))?,
                    ))
                }
                Err(e) if e.is_instance_of::<pyo3::exceptions::PyValueError>(py) => Ok(None),
                Err(e) => Err(e),
            },
        )?;
        let Some(hits) = result else {
            return Err(PyErr::from_value(
                invalid.call1(("Слой 5: ответ локальной модели не разбирается",))?,
            ));
        };
        let rows = pyo3::types::PyList::empty(py);
        for (start, end, kind) in hits {
            rows.append(super::Span::new(
                start,
                end,
                entity.call1((kind,))?.unbind(),
                "llm".into(),
                1.0,
                false,
                true,
            ))?;
        }
        Ok(rows)
    }

    m.add_function(wrap_pyfunction!(model_payload, m)?)?;
    m.add_function(wrap_pyfunction!(assess_risk, m)?)?;
    m.add_function(wrap_pyfunction!(risk_record, m)?)?;
    m.add_function(wrap_pyfunction!(model_items, m)?)?;
    m.add_function(wrap_pyfunction!(second_model, m)?)?;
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

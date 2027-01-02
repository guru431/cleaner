//! Interpret the offline pymorphy3 analyses used by both person resolution
//! and dictionary inflection. Keep analyzer initialization lazy for Latin input.
use super::people::{self, Mention, Parts, Person, Word};
use crate::detectors::dictionary::{Analysis, inflected};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySet, PyTuple},
};
use std::collections::{HashMap, HashSet};

type Obj<'py> = Bound<'py, PyAny>;
const CASES: [&str; 5] = ["gent", "datv", "accs", "ablt", "loct"];

fn folded(text: &str) -> String {
    text.to_lowercase().replace('ё', "е")
}
fn cyrillic(text: &str) -> bool {
    text.chars().any(|c| matches!(c, 'А'..='я' | 'Ё' | 'ё'))
}

#[pyclass(
    frozen,
    eq,
    hash,
    module = "cleaner.core.entities.names",
    name = "Word"
)]
#[derive(PartialEq, Eq, Hash)]
struct NameWord(Word);

#[pymethods]
impl NameWord {
    #[new]
    #[pyo3(signature=(options=Vec::new(), initial="", nominative=true))]
    fn new(options: Parts, initial: &str, nominative: bool) -> Self {
        Self((options, initial.into(), nominative))
    }

    #[getter]
    fn options<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.0.0.iter().map(|(role, word)| (role, word)))
    }

    #[getter]
    fn initial(&self) -> &str {
        &self.0.1
    }

    #[getter]
    fn nominative(&self) -> bool {
        self.0.2
    }
}

#[pyfunction]
fn name_word(token: &str, morph: &Obj<'_>) -> PyResult<NameWord> {
    analyze(token, morph).map(NameWord)
}

fn analyze(token: &str, morph: &Obj<'_>) -> PyResult<Word> {
    if token.ends_with('.') {
        return Ok((
            vec![],
            folded(&token.chars().next().unwrap().to_string()),
            true,
        ));
    }
    if !cyrillic(token) {
        return Ok((vec![("word".into(), folded(token))], String::new(), true));
    }
    let mut options = Parts::new();
    let mut nominative = false;
    let parses = morph.call0()?.call_method1("parse", (token,))?;
    for parse in parses.try_iter()? {
        let parse = parse?;
        let tag = parse.getattr("tag")?;
        if tag.contains("plur")? {
            continue;
        }
        for (marker, role) in [("Surn", "last"), ("Name", "first"), ("Patr", "middle")] {
            if tag.contains(marker)? {
                let option = (
                    role.to_owned(),
                    folded(parse.getattr("normal_form")?.extract()?),
                );
                if !options.contains(&option) {
                    options.push(option);
                }
                nominative |= tag.contains("nomn")?;
            }
        }
    }
    if options.is_empty() {
        if parses.is_truthy()? {
            let first = parses.get_item(0)?;
            nominative = first.getattr("tag")?.contains("nomn")?;
            options.push((
                "word".into(),
                folded(first.getattr("normal_form")?.extract()?),
            ));
        }
        let raw = ("word".into(), folded(token));
        if !options.contains(&raw) {
            options.push(raw);
        }
    }
    Ok((options, String::new(), nominative))
}

#[pyfunction]
fn name_parse<'py>(value: &str, word: &Obj<'py>) -> PyResult<Bound<'py, PyTuple>> {
    let tokens = people::tokens(value)
        .into_iter()
        .map(|token| word.call1((token,)))
        .collect::<PyResult<Vec<_>>>()?;
    PyTuple::new(word.py(), tokens)
}

#[pyfunction]
fn name_analyses(mention: &Obj<'_>) -> PyResult<Mention> {
    mention
        .try_iter()?
        .map(|word| Ok(word?.cast::<NameWord>()?.get().0.clone()))
        .collect()
}

// Keep the cached token objects in the Python LRU (purged on deletion),
// while the resolver consumes native analyses without rebuilding tuples.
pub(super) fn parse_person(py: Python<'_>, value: &str) -> PyResult<Mention> {
    let word = py.import("cleaner.core.entities.names")?.getattr("_word")?;
    people::tokens(value)
        .into_iter()
        .map(|token| Ok(word.call1((token,))?.cast::<NameWord>()?.get().0.clone()))
        .collect()
}

#[pyfunction]
fn part_of_speech<'py>(word: &str, morph: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
    if !morph.call_method1("word_is_known", (word,))?.is_truthy()? {
        return Ok(None);
    }
    Ok(Some(
        morph
            .call_method1("parse", (word,))?
            .get_item(0)?
            .getattr("tag")?
            .getattr("POS")?,
    ))
}

fn write_person(entity: &Obj<'_>, person: &Person) -> PyResult<()> {
    let parts = entity.getattr("parts")?.cast_into::<PyDict>()?;
    for (role, value) in &person.parts {
        parts.set_item(role, value)?;
    }
    let words = entity.getattr("words")?.cast_into::<PyList>()?;
    words.set_slice(
        0,
        words.len(),
        PyList::new(entity.py(), &person.words)?.as_any(),
    )
}

// Before split names were stored, only the spellings were available. Enrich
// the same entity instance so old references to its parts/words stay valid.
fn stored_person(entity: &Obj<'_>, parse: &Obj<'_>) -> PyResult<Person> {
    let parts = entity
        .getattr("parts")?
        .cast_into::<PyDict>()?
        .items()
        .extract()?;
    let words = entity.getattr("words")?.extract()?;
    let mut person = Person { parts, words };
    if person.parts.is_empty() && person.words.is_empty() {
        for form in entity.getattr("forms")?.try_iter()? {
            let mention = name_analyses(&parse.call1((form?,))?)?;
            person.add(&mention);
        }
        write_person(entity, &person)?;
    }
    Ok(person)
}

#[pyfunction]
fn compatible_person(mention: &Obj<'_>, entity: &Obj<'_>, parse: &Obj<'_>) -> PyResult<bool> {
    let person = stored_person(entity, parse)?;
    let mut earlier = vec![];
    for form in entity.getattr("forms")?.try_iter()? {
        let form = form?;
        if form.contains(".")? {
            earlier.push(name_analyses(&parse.call1((form,))?)?);
        }
    }
    Ok(person.compatible(&name_analyses(mention)?, &earlier))
}

#[pyfunction]
fn absorb_person(
    entity: &Obj<'_>,
    mention: &Obj<'_>,
    value: &Obj<'_>,
    parse: &Obj<'_>,
    fixed_rank: usize,
) -> PyResult<()> {
    let mut person = stored_person(entity, parse)?;
    let mention = name_analyses(mention)?;
    person.add(&mention);
    write_person(entity, &person)?;
    let rank = people::rank(&mention);
    let previous = entity.getattr("restore_rank")?;
    if !previous.eq(fixed_rank)? && previous.lt(rank)? {
        entity.setattr("restore_value", value)?;
        entity.setattr("restore_rank", rank)?;
    }
    Ok(())
}

#[pyfunction]
fn noun_kind(word: &str, morph: &Obj<'_>) -> PyResult<&'static str> {
    let parses = morph.call_method1("parse", (word,))?;
    let pos = parses
        .get_item(0)?
        .getattr("tag")?
        .getattr("POS")?
        .extract::<Option<String>>()?;
    if matches!(pos.as_deref(), Some("PREP" | "CONJ" | "PRCL")) {
        return Ok("function");
    }
    if pos.as_deref() != Some("NOUN")
        || !morph.call_method1("word_is_known", (word,))?.is_truthy()?
    {
        return Ok("other");
    }
    for parse in parses.try_iter()? {
        let tag = parse?.getattr("tag")?;
        for gram in ["Name", "Surn", "Patr", "Geox", "Orgn", "Trad"] {
            if tag.contains(gram)? {
                return Ok("other");
            }
        }
    }
    Ok("noun")
}

#[pyfunction]
fn common_nouns(value: &str, kind: &Obj<'_>) -> PyResult<bool> {
    let mut noun = false;
    for word in value
        .split(|c| !crate::text::word(c) || crate::text::decimal(c) || c == '_')
        .filter(|s| !s.is_empty())
    {
        match kind.call1((word.to_lowercase(),))?.extract::<&str>()? {
            "noun" => noun = true,
            "other" => return Ok(false),
            _ => {}
        }
    }
    Ok(noun)
}

#[pyfunction]
fn animate_noun(word: &str, morph: &Obj<'_>) -> PyResult<bool> {
    for parse in morph.call_method1("parse", (word,))?.try_iter()? {
        let tag = parse?.getattr("tag")?;
        if tag.getattr("POS")?.eq("NOUN")? && tag.contains("anim")? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn person_keys(entity: &Obj<'_>) -> PyResult<HashSet<String>> {
    let parts = entity
        .getattr("parts")?
        .cast::<PyDict>()?
        .items()
        .extract()?;
    let words = entity.getattr("words")?.extract()?;
    Ok(Person { parts, words }.keys())
}

#[pyfunction]
fn person_word_keys(word: &NameWord) -> HashSet<String> {
    super::people::word_keys(&word.0)
}

#[pyfunction]
fn mention_rank(mention: &Obj<'_>) -> PyResult<usize> {
    Ok(people::rank(&name_analyses(mention)?))
}

// Keep the superlative, gender and number of the original adjective.
// Among equally suitable spellings, keep the first one from the analyzer.
fn forms(parsed: &Obj<'_>, original: &str) -> PyResult<Vec<Option<String>>> {
    let tag = parsed.getattr("tag")?;
    let mut forms = vec![None; CASES.len()];
    if tag.getattr("POS")?.eq("ADJF")? && tag.contains("Supr")? {
        let base = original.to_lowercase();
        let mut lengths = [0; CASES.len()];
        for form in parsed.getattr("lexeme")?.try_iter()? {
            let form = form?;
            let current = form.getattr("tag")?;
            let case = current.getattr("case")?;
            let Some(case) = case.extract::<Option<&str>>()? else {
                continue;
            };
            let Some(index) = CASES.iter().position(|&s| s == case) else {
                continue;
            };
            if current.getattr("gender")?.eq(tag.getattr("gender")?)?
                && current.getattr("number")?.eq(tag.getattr("number")?)?
                && current.contains("Supr")?
            {
                let word = form.getattr("word")?.extract::<String>()?;
                let prefix = base
                    .chars()
                    .zip(word.chars())
                    .take_while(|(a, b)| a == b)
                    .count();
                if forms[index].is_none() || prefix > lengths[index] {
                    forms[index] = Some(word);
                    lengths[index] = prefix;
                }
            }
        }
    } else {
        for (slot, case) in forms.iter_mut().zip(CASES) {
            let found = parsed.call_method1("inflect", (PySet::new(parsed.py(), [case])?,))?;
            if !found.is_none() {
                *slot = Some(found.getattr("word")?.extract()?);
            }
        }
    }
    Ok(forms)
}

const INFLECTED_TYPES: [&str; 4] = ["PERSON", "ORG", "ADDRESS", "TERM"];

/// Never initialize the morphological dictionary for an ineligible type.
#[pyfunction]
fn dictionary_forms<'py>(type_: &Obj<'py>, value: &str) -> PyResult<Bound<'py, PyTuple>> {
    let py = type_.py();
    let kind = type_.extract::<&str>()?;
    if !INFLECTED_TYPES.contains(&kind) {
        return Ok(PyTuple::empty(py));
    }
    let morph = py
        .import("cleaner.core.entities.names")?
        .getattr("_morph")?;
    PyTuple::new(py, dictionary_variants(value, kind == "PERSON", &morph)?)
}

fn dictionary_variants(value: &str, person: bool, morph: &Obj<'_>) -> PyResult<Vec<String>> {
    // Keep quoted names intact. Outside quotes only words (including
    // compound names) are inflected. Preserve every separator verbatim.
    static PIECE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?s)«[^»]*»|“[^”]*”|„[^“”]*[“”]|"[^"]*"|[^\W\d_]+(?:-[^\W\d_]+)*|."#)
            .unwrap()
    });
    let pieces: Vec<_> = PIECE
        .find_iter(value)
        .map(|part| part.as_str().to_owned())
        .collect();
    let mut analyses = HashMap::new();
    let mut tags = vec![];
    for (i, piece) in pieces.iter().enumerate() {
        if !cyrillic(piece)
            || piece.starts_with(['«', '“', '„', '"'])
            || !person
                && piece.chars().count() > 1
                && piece.chars().any(char::is_uppercase)
                && !piece.chars().any(char::is_lowercase)
        {
            continue;
        }
        let mut choices = vec![];
        let mut rows: Vec<Analysis> = vec![];
        for parse in morph.call0()?.call_method1("parse", (piece,))?.try_iter()? {
            let parse = parse?;
            let tag = parse.getattr("tag")?;
            if !tag.contains("nomn")? {
                continue;
            }
            rows.push((
                tag.getattr("POS")?.extract()?,
                tag.contains("plur")?,
                tag.contains("Name")? || tag.contains("Patr")?,
                tag.contains("Surn")?,
                tag.getattr("gender")?.extract()?,
            ));
            choices.push(parse);
        }
        tags.push((i, rows));
        analyses.insert(i, choices);
    }
    inflected(
        &pieces,
        &tags,
        person,
        |i, j| forms(&analyses[&i][j], &pieces[i]),
        || pyo3::exceptions::PyValueError::new_err("invalid dictionary forms"),
    )
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<NameWord>()?;
    m.add_function(wrap_pyfunction!(mention_rank, m)?)?;
    m.add_function(wrap_pyfunction!(name_parse, m)?)?;
    m.add_function(wrap_pyfunction!(name_analyses, m)?)?;
    m.add_function(wrap_pyfunction!(part_of_speech, m)?)?;
    m.add_function(wrap_pyfunction!(compatible_person, m)?)?;
    m.add_function(wrap_pyfunction!(absorb_person, m)?)?;
    m.add_function(wrap_pyfunction!(name_word, m)?)?;
    m.add_function(wrap_pyfunction!(noun_kind, m)?)?;
    m.add_function(wrap_pyfunction!(common_nouns, m)?)?;
    m.add_function(wrap_pyfunction!(animate_noun, m)?)?;
    m.add_function(wrap_pyfunction!(person_keys, m)?)?;
    m.add_function(wrap_pyfunction!(person_word_keys, m)?)?;
    m.add("INFLECTED_TYPES", PyTuple::new(m.py(), INFLECTED_TYPES)?)?;
    m.add_function(wrap_pyfunction!(dictionary_forms, m)?)?;
    Ok(())
}

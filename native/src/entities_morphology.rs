//! Interpret the offline pymorphy3 analyses used by both person resolution
//! and dictionary inflection. Keep analyzer initialization lazy for Latin input.
use super::people::{Parts, Person, Word};
use crate::detectors::dictionary::{Analysis, inflected};
use pyo3::{prelude::*, types::PySet};
use std::collections::{HashMap, HashSet};

type Obj<'py> = Bound<'py, PyAny>;
const CASES: [&str; 5] = ["gent", "datv", "accs", "ablt", "loct"];

fn folded(text: &str) -> String {
    text.to_lowercase().replace('ё', "е")
}
fn cyrillic(text: &str) -> bool {
    text.chars().any(|c| matches!(c, 'А'..='я' | 'Ё' | 'ё'))
}

#[pyfunction]
fn name_word(token: &str, morph: &Obj<'_>) -> PyResult<Word> {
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
fn person_keys(parts: Parts, words: Vec<String>) -> HashSet<String> {
    Person { parts, words }.keys()
}

#[pyfunction]
fn person_word_keys(word: Word) -> HashSet<String> {
    super::people::word_keys(&word)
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

#[pyfunction]
fn dictionary_variants(
    pieces: Vec<String>,
    person: bool,
    morph: &Obj<'_>,
) -> PyResult<Vec<String>> {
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
    m.add_function(wrap_pyfunction!(name_word, m)?)?;
    m.add_function(wrap_pyfunction!(noun_kind, m)?)?;
    m.add_function(wrap_pyfunction!(common_nouns, m)?)?;
    m.add_function(wrap_pyfunction!(animate_noun, m)?)?;
    m.add_function(wrap_pyfunction!(person_keys, m)?)?;
    m.add_function(wrap_pyfunction!(person_word_keys, m)?)?;
    m.add_function(wrap_pyfunction!(dictionary_variants, m)?)?;
    Ok(())
}

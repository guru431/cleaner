//! Build ordered candidates, apply offline morphology checks and then
//! collect nonoverlapping provider token matches from detect-secrets.
use super::{
    Input, Line, Range, TRAILING, candidates, detect, library, password_like, russian, space,
};
use crate::detectors::{
    Span,
    capture::{Obj, matches},
    invalid, keys,
    vocabulary::{BLOCKED, PROSE, SECRET_OBJECTS},
};
use indexmap::IndexMap;
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};
use std::collections::HashMap;

fn dictionary_word(
    input: &Input<'_>,
    value: Range,
    keyword: Range,
    part: &Obj<'_>,
) -> PyResult<bool> {
    let key = input.slice(keyword).ok_or_else(invalid)?;
    if key.split(space).filter(|s| !s.is_empty()).nth(1).is_none() {
        return Ok(false);
    }
    let word = input
        .slice(value)
        .ok_or_else(invalid)?
        .trim_end_matches(TRAILING);
    let lower = word.to_lowercase().replace('ё', "е");
    Ok(!password_like(word) && russian(&lower) && !part.call1((lower,))?.is_none())
}

type Library<'py> = (Vec<(Obj<'py>, bool)>, Obj<'py>, usize);
fn squeeze<'py>(text: &Obj<'py>) -> PyResult<Obj<'py>> {
    let raw = text.extract::<&str>()?;
    if !raw.contains("  ") {
        return Ok(text.clone());
    }
    let collapsed = re!(r" {2,}").replace_all(raw, " ");
    Ok(PyString::new(text.py(), &collapsed).into_any())
}

// Ungrouped plugin patterns may include whitespace, separators or a
// surrounding quote. Keep offsets in the collapsed line until library().
fn plugin_rows(
    source: &Obj<'_>,
    plugins: Vec<(Obj<'_>, bool)>,
    words: &Obj<'_>,
) -> PyResult<Vec<Line>> {
    let sample = squeeze(source)?;
    let worded = words.call_method1("search", (&sample,))?.is_truthy()?;
    let mut active = vec![];
    for (rule, needs_words) in plugins {
        if (worded || !needs_words) && rule.call_method1("search", (&sample,))?.is_truthy()? {
            let count = rule.getattr("groups")?.extract::<usize>()?;
            active.push((rule, count));
        }
    }
    let mut rows = vec![];
    if active.is_empty() {
        return Ok(rows);
    }
    let mut start = 0;
    for line in source
        .call_method1("splitlines", (true,))?
        .cast::<PyList>()?
    {
        let collapsed = squeeze(&line)?;
        let mut hits = IndexMap::<String, Vec<usize>>::new();
        for (regex, count) in &active {
            for m in matches(regex, &collapsed)? {
                let m = m?;
                for group in usize::from(*count > 0)..=*count {
                    let capture = m.get_item(group)?;
                    let Some(raw) = capture.extract::<Option<&str>>()? else {
                        continue;
                    };
                    let mut value = raw;
                    let mut skip = 0;
                    if group == 0 {
                        let stripped = raw
                            .trim_start_matches(space)
                            .trim_start_matches(['=', ':', '"']);
                        skip = raw[..raw.len() - stripped.len()].chars().count();
                        value = stripped.trim_end_matches(space).trim_end_matches('"');
                    }
                    if value.chars().nth(7).is_some() {
                        let at = m.call_method1("start", (group,))?.extract::<usize>()?;
                        hits.entry(value.to_owned()).or_default().push(at + skip);
                    }
                }
            }
        }
        let end = start + line.len()?;
        if !hits.is_empty() {
            rows.push(((start, end), hits.into_iter().collect()));
        }
        start = end;
    }
    Ok(rows)
}

#[pyfunction]
pub(super) fn detect_secrets<'py>(
    source: &Obj<'py>,
    part: &Obj<'py>,
    plugins: Library<'py>,
) -> PyResult<Bound<'py, PyList>> {
    let py = source.py();
    let text = source.extract::<&str>()?;
    let mut captures = py.detach(|| candidates(text));
    let mut input = None;
    for (name, (a, b, bare), key) in &mut captures {
        if name == "phrase" && *bare {
            let input = input.get_or_insert_with(|| Input::new(text));
            let key = key.ok_or_else(invalid)?;
            if input.slice((key.1, *a)).ok_or_else(invalid)?.contains(':')
                && dictionary_word(input, (*a, *b), key, part)?
            {
                *name = "dash".into();
            }
        }
    }
    let (mut own, found) = py.detach(|| {
        (
            keys::detect(text),
            detect(text, &captures, &BLOCKED, &PROSE, &SECRET_OBJECTS),
        )
    });
    let found = found.ok_or_else(invalid)?;
    let result = PyList::empty(py);
    let kind = py
        .import("cleaner.core.types")?
        .getattr("EntityType")?
        .getattr("SECRET")?;
    let span = |a, b, searchable, validated| {
        Span::new(
            a,
            b,
            kind.clone().unbind(),
            "secrets".into(),
            1.0,
            validated,
            searchable,
        )
    };
    for &(a, b) in &own {
        result.append(span(a, b, true, true))?;
    }
    // Multiple rules may report the same match. Keep their order, but
    // reuse the immutable Python record and the result of morphological analysis.
    let mut rows: HashMap<_, Option<Obj<'py>>> = HashMap::new();
    for hit @ (a, b, searchable, check) in found {
        let row = match rows.entry(hit) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let mut skip = false;
                if check {
                    let value = input
                        .get_or_insert_with(|| Input::new(text))
                        .slice((a, b))
                        .ok_or_else(invalid)?;
                    let word = value
                        .trim_end_matches(TRAILING)
                        .to_lowercase()
                        .replace('ё', "е");
                    let pos = part.call1((word,))?;
                    skip = !pos.is_none() && !pos.eq("NOUN")?;
                }
                e.insert(if skip {
                    None
                } else {
                    Some(Bound::new(py, span(a, b, searchable, false))?.into_any())
                })
            }
        };
        if let Some(record) = row {
            own.push((a, b));
            result.append(&*record)?;
        }
    }
    let (plugins, words, repeats) = plugins;
    let rows = plugin_rows(source, plugins, &words)?;
    if !rows.is_empty() {
        let hits = py
            .detach(|| library(text, &own, &rows, repeats))
            .ok_or_else(invalid)?;
        for (a, b) in hits {
            result.append(span(a, b, true, true))?;
        }
    }
    Ok(result)
}

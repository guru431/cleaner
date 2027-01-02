//! Keep the name boundaries used by the detector and reference-set converter
//! in sync. A long sequence of words is a list of people, not a single name.
use crate::{
    detectors::ner::address_gap,
    review::Detection,
    text::{decimal, space, word},
};
#[cfg(feature = "python")]
use std::collections::HashMap;

pub const NAME_WORDS: usize = 4;

fn gap(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}
fn alpha(c: char) -> bool {
    word(c) && !decimal(c) && c != '_'
}
fn initial(c: char) -> bool {
    matches!(c, 'A'..='Z' | 'А'..='Я' | 'Ё')
}
fn adjacent(text: &[char], first: usize, end: usize, start: usize) -> bool {
    let between = &text[end.min(start)..start];
    if between.iter().copied().all(gap) {
        return true;
    }
    let end = if end > 0 && text[end - 1] == '\n' {
        end - 1
    } else {
        end
    };
    between.first() == Some(&'.')
        && between[1..].iter().copied().all(gap)
        && end > first
        && alpha(text[end - 1])
        && (end < 2 || !alpha(text[end - 2]))
}

fn extend(
    text: &[char],
    mut start: usize,
    mut end: usize,
    floor: usize,
    ceiling: usize,
) -> (usize, usize) {
    let mut i = end;
    while i < ceiling && gap(text[i]) {
        i += 1;
    }
    if i > end && i + 1 < ceiling && initial(text[i]) && text[i + 1] == '.' {
        end = i + 2;
        i = end + usize::from(end < ceiling && gap(text[end]));
        if i + 1 < ceiling && initial(text[i]) && text[i + 1] == '.' {
            end = i + 2;
        }
    }
    i = start;
    if i > floor && text[i - 1] == '\n' {
        i -= 1;
    }
    while i > floor && gap(text[i - 1]) {
        i -= 1;
    }
    for _ in 0..2 {
        if i < floor + 2 || text[i - 1] != '.' || !initial(text[i - 2]) {
            break;
        }
        i -= 2;
        if i == 0 || !alpha(text[i - 1]) {
            start = i;
        }
        if i > floor && gap(text[i - 1]) {
            i -= 1;
        }
    }
    (start, end)
}

type Part = (usize, usize, bool);
type Group = (usize, usize, usize, usize);

fn names(
    text: &[char],
    spans: &mut [Part],
    max_words: usize,
    initials: bool,
) -> Option<Vec<Group>> {
    let mut out: Vec<Group> = vec![];
    let mut run = Vec::new();
    let mut listed = false;
    let mut words = 0;
    for index in 0..spans.len() {
        let (mut a, mut b, person) = spans[index];
        if b < a || b > text.len() {
            return None;
        }
        if person {
            if initials {
                let ceiling = spans
                    .get(index + 1)
                    .map_or(text.len(), |s| s.0.min(text.len()));
                (a, b) = extend(text, a, b, out.last().map_or(0, |t| t.3), ceiling);
                spans[index] = (a, b, true);
            }
            let count = text[a..b]
                .split(|&c| space(c))
                .filter(|s| !s.is_empty())
                .count()
                .max(1);
            let one = (index, index + 1, a, b);
            if let Some(last) = out.last_mut()
                && spans[last.0].2
                && adjacent(text, last.2, last.3, a)
            {
                words += count;
                if listed {
                    out.push(one);
                } else if words <= max_words {
                    run.push(one);
                    last.1 = index + 1;
                    last.3 = b.max(last.3);
                } else {
                    listed = true;
                    out.pop();
                    out.append(&mut run);
                    out.push(one);
                }
                continue;
            }
            run.clear();
            run.push(one);
            listed = false;
            words = count;
        }
        out.push((index, index + 1, a, b));
    }
    Some(out)
}

pub fn name_groups(text: &str, spans: &mut [Part], max_words: usize) -> Option<Vec<Group>> {
    names(&text.chars().collect::<Vec<_>>(), spans, max_words, true)
}

pub fn bio(offsets: &[(usize, usize)], tags: &[String]) -> Option<Vec<Detection>> {
    if offsets.len() != tags.len() {
        return None;
    }
    let mut spans: Vec<Detection> = vec![];
    let mut active = false;
    for (&(a, b), tag) in offsets.iter().zip(tags) {
        let Some((prefix, label)) = tag.split_once('-') else {
            active = false;
            continue;
        };
        if active
            && prefix == "I"
            && let Some(last) = spans.last_mut()
            && last.2 == label
        {
            last.1 = b;
        } else {
            spans.push((a, b, label.to_owned()));
        }
        active = true;
    }
    Some(spans)
}

pub fn convert(
    text: &str,
    mut mapped: Vec<Detection>,
    max_words: usize,
    gap_limit: usize,
) -> Option<Vec<Detection>> {
    let text: Vec<_> = text.chars().collect();
    mapped.sort();
    let mut people: Vec<Detection> = vec![];
    let mut items = vec![];
    for (a, b, kind) in mapped {
        if kind != "person" {
            items.push((a, b, kind));
        } else if let Some(last) = people.last_mut()
            && a < last.1
        {
            last.1 = last.1.max(b);
        } else {
            people.push((a, b, kind));
        }
    }
    items.extend(people);
    items.sort();
    let mut parts = items
        .iter()
        .map(|(a, b, k)| (*a, *b, k == "person"))
        .collect::<Vec<_>>();
    let groups = names(&text, &mut parts, max_words, false)?;
    let mut out: Vec<Detection> = vec![];
    for (index, _, a, b) in groups {
        let kind = items[index].2.as_str();
        let kind = match kind {
            "person" => "PERSON",
            "street" | "place" => {
                if let Some((_, end, prev)) = out.last_mut()
                    && matches!(prev.as_str(), "place" | "ADDRESS")
                    && a.saturating_sub(*end) <= gap_limit
                    && address_gap(&text[a.min(*end)..a].iter().collect::<String>())
                {
                    *end = (*end).max(b);
                    if kind == "street" {
                        *prev = "ADDRESS".into();
                    }
                    continue;
                }
                if kind == "street" { "ADDRESS" } else { "place" }
            }
            value => value,
        };
        out.push((a, b, kind.to_owned()));
    }
    out.retain(|(_, _, kind)| kind != "place");
    Some(out)
}

#[cfg(feature = "python")]
#[path = "annotations_snapshots.rs"]
pub(crate) mod snapshots;
#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::{
        exceptions::PyValueError,
        prelude::*,
        types::{PyDict, PyList, PyString},
    };
    fn invalid() -> PyErr {
        PyValueError::new_err("invalid annotation")
    }
    #[pyfunction]
    fn join_names(
        py: Python<'_>,
        text: &str,
        mut spans: Vec<Part>,
        limit: usize,
    ) -> PyResult<(Vec<Part>, Vec<Group>)> {
        let groups = py
            .detach(|| name_groups(text, &mut spans, limit))
            .ok_or_else(invalid)?;
        Ok((spans, groups))
    }
    #[pyfunction]
    fn bio_spans(offsets: Vec<(usize, usize)>, tags: Vec<String>) -> Option<Vec<Detection>> {
        bio(&offsets, &tags)
    }
    type Annotated = (String, Vec<Detection>);

    // Components are joined by the same name and address rules as NER.
    // URL and CVC have no corresponding measurement class.
    const LABELS: &[(&str, &str)] = &[
        ("FIRST_NAME", "person"),
        ("LAST_NAME", "person"),
        ("MIDDLE_NAME", "person"),
        ("PERSON", "person"),
        ("PER", "person"),
        ("NAME", "person"),
        ("ORG", "ORG"),
        ("ORGANIZATION", "ORG"),
        ("ADDRESS", "street"),
        ("STREET_ADDRESS", "street"),
        ("STREET", "street"),
        ("HOUSE", "street"),
        ("CITY", "place"),
        ("COUNTRY", "place"),
        ("REGION", "place"),
        ("DISTRICT", "place"),
        ("GPE", "place"),
        ("LOC", "place"),
        ("LOCATION", "place"),
        ("EMAIL", "EMAIL"),
        ("PHONE", "PHONE"),
        ("PHONE_NUMBER", "PHONE"),
        ("INN", "INN"),
        ("SNILS", "SNILS"),
        ("OMS", "OMS"),
        ("PASSPORT", "PASSPORT"),
        ("DRIVER_LICENSE", "PASSPORT"),
        ("MILITARY_ID", "PASSPORT"),
        ("BIRTH_CERTIFICATE", "PASSPORT"),
        ("PASSPORT_NUMBER", "PASSPORT"),
        ("KPP", "KPP"),
        ("OGRN", "OGRN"),
        ("OGRNIP", "OGRN"),
        ("CREDIT_CARD", "CARD"),
        ("CARD", "CARD"),
        ("BANK_CARD_NUMBER", "CARD"),
        ("IP_ADDRESS", "IP"),
        ("IP", "IP"),
        ("TOKEN", "SECRET"),
    ];

    #[pyfunction]
    #[pyo3(signature=(tokens, tags, text=None))]
    fn bio_tokens(
        py: Python<'_>,
        tokens: Vec<String>,
        tags: Vec<String>,
        text: Option<String>,
    ) -> PyResult<Option<Annotated>> {
        if tokens.len() != tags.len() {
            return Ok(None);
        }
        let mut offsets = Vec::with_capacity(tokens.len());
        let mut position = 0;
        let original = if let Some(original) = text {
            let chars: Vec<_> = original.chars().collect();
            let source = PyString::new(py, &original);
            let re = py.import("re")?;
            for token in &tokens {
                let mut start = position;
                if token.chars().next().is_some_and(|c| !space(c)) {
                    while start < chars.len() && space(chars[start]) {
                        start += 1;
                    }
                }
                let end = start + token.chars().count();
                if end <= chars.len() && chars[start..end].iter().copied().eq(token.chars()) {
                    offsets.push((start, end));
                    position = end;
                } else {
                    // Preserve CPython's Unicode IGNORECASE equivalences on
                    // non-literal matches, including dotted and dotless I.
                    let escaped = re.call_method1("escape", (token,))?;
                    let regex = re.call_method1("compile", (escaped, re.getattr("IGNORECASE")?))?;
                    let found = regex.call_method1("search", (&source, position))?;
                    if found.is_none() {
                        return Ok(None);
                    }
                    let span: (usize, usize) = found.call_method0("span")?.extract()?;
                    offsets.push(span);
                    position = span.1;
                }
            }
            original
        } else {
            for token in &tokens {
                let end = position + token.chars().count();
                offsets.push((position, end));
                position = end + 1;
            }
            tokens.join(" ")
        };
        Ok(bio(&offsets, &tags).map(|spans| (original, spans)))
    }

    #[pyfunction]
    fn dataset_record<'py>(
        py: Python<'py>,
        text: &str,
        spans: Vec<Detection>,
        unmapped: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        static MAP: std::sync::LazyLock<HashMap<&str, &str>> =
            std::sync::LazyLock::new(|| LABELS.iter().copied().collect());
        let mut unknown = vec![];
        let mut mapped = vec![];
        for (start, end, label) in spans {
            if let Some(&kind) = MAP.get(label.as_str()) {
                mapped.push((start, end, kind.to_owned()));
            } else {
                unknown.push(label);
            }
        }
        unmapped.call_method1("update", (unknown,))?;
        let record = PyDict::new(py);
        record.set_item("text", text)?;
        record.set_item(
            "spans",
            convert_dataset(
                py,
                text,
                mapped,
                NAME_WORDS,
                crate::detectors::ner::ADDRESS_GAP_MAX,
            )?,
        )?;
        Ok(record)
    }

    /// CSV columns of the pinned set contain JSON. The other two sources
    /// yield ordinary token arrays or explicit character offsets.
    #[pyfunction]
    fn dataset_rows<'py>(
        name: &str,
        rows: &Bound<'py, PyAny>,
        unmapped: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyList>, usize)> {
        let py = rows.py();
        let records = PyList::empty(py);
        let mut skipped = 0;
        for row in rows.try_iter()? {
            let row = row?;
            let parsed = match name {
                "hivetrace" => {
                    let mut spans = Vec::new();
                    for entry in row.get_item("entities")?.try_iter()? {
                        let entry = entry?;
                        spans.push((
                            entry.get_item("start")?.extract()?,
                            entry.get_item("end")?.extract()?,
                            entry.get_item("type")?.extract()?,
                        ));
                    }
                    Some((row.get_item("text")?.extract()?, spans))
                }
                "pii_benchmark" => {
                    let column = |key| -> PyResult<Vec<String>> {
                        let raw = row.get_item(key)?;
                        serde_json::from_str(raw.extract()?).map_err(|_| invalid())
                    };
                    bio_tokens(
                        py,
                        column("tokens")?,
                        column("ner_tags")?,
                        Some(row.get_item("text")?.extract()?),
                    )?
                }
                "jayguard" => bio_tokens(
                    py,
                    row.get_item("tokens")?.extract()?,
                    row.get_item("ner_tags")?.extract()?,
                    None,
                )?,
                _ => return Err(invalid()),
            };
            if let Some((text, spans)) = parsed {
                records.append(dataset_record(py, &text, spans, unmapped)?)?;
            } else {
                skipped += 1;
            }
        }
        Ok((records, skipped))
    }

    #[pyfunction]
    fn convert_dataset<'py>(
        py: Python<'py>,
        text: &str,
        spans: Vec<Detection>,
        limit: usize,
        gap: usize,
    ) -> PyResult<Bound<'py, PyList>> {
        let groups = py
            .detach(|| convert(text, spans, limit, gap))
            .ok_or_else(invalid)?;
        let chars: Vec<_> = text.chars().collect();
        let mut ids = HashMap::new();
        let out = PyList::empty(py);
        for (start, end, kind) in groups {
            let value = chars[start..end]
                .split(|&c| space(c))
                .filter(|s| !s.is_empty())
                .map(|s| s.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join(" ");
            let folded = PyString::new(py, &value)
                .call_method0("casefold")?
                .extract::<String>()?;
            let next = ids.len();
            let id = *ids.entry((kind.clone(), folded)).or_insert(next);
            let row = PyDict::new(py);
            row.set_item("start", start)?;
            row.set_item("end", end)?;
            row.set_item("type", kind)?;
            row.set_item("entity", id)?;
            out.append(row)?;
        }
        Ok(out)
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        snapshots::register(m)?;
        m.add("NAME_WORDS", NAME_WORDS)?;
        m.add(
            "DATASET_LABELS",
            LABELS.iter().copied().collect::<HashMap<_, _>>(),
        )?;
        m.add_function(wrap_pyfunction!(dataset_rows, m)?)?;
        m.add_function(wrap_pyfunction!(bio_tokens, m)?)?;
        m.add_function(wrap_pyfunction!(dataset_record, m)?)?;
        m.add_function(wrap_pyfunction!(join_names, m)?)?;
        m.add_function(wrap_pyfunction!(bio_spans, m)?)?;
        m.add_function(wrap_pyfunction!(convert_dataset, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adjacent_names_and_lists() {
        assert_eq!(
            name_groups("И. И. Север", &mut [(6, 11, true)], 4).unwrap(),
            [(0, 1, 0, 11)]
        );
        assert_eq!(
            name_groups("Север И. И.", &mut [(0, 5, true)], 4).unwrap(),
            [(0, 1, 0, 11)]
        );
        assert_eq!(
            name_groups("A B C", &mut [(0, 1, true), (2, 3, true), (4, 5, true)], 2)
                .unwrap()
                .len(),
            3
        );
    }
}

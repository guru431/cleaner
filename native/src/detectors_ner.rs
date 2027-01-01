//! Model output handling. Only taggers and the Russian morphology
//! dictionary need to live on the Python side.
use super::{Input, Range, Words, digit, space};
use crate::text::{decimal, letter, word};
use std::collections::HashMap;
use unicode_general_category::{GeneralCategory, get_general_category};

pub type Tagged = (i64, i64, String, f64);
pub type Prediction = (usize, usize, &'static str, f64);

pub fn chunks(count: usize, size: usize, overlap: usize) -> Option<Vec<Range>> {
    if size == 0 || overlap >= size {
        return None;
    }
    let mut out = vec![];
    let mut start = 0;
    while start < count {
        let end = start.saturating_add(size).min(count);
        out.push((start, end));
        if end == count {
            break;
        }
        start = end - overlap;
    }
    Some(out)
}

pub fn windows(
    text: &str,
    size: usize,
    overlap: usize,
    tokens: Option<Vec<Range>>,
) -> Option<Vec<Range>> {
    let words = tokens.unwrap_or_else(|| {
        let mut words = vec![];
        let mut current = None;
        for (i, c) in text.chars().chain([' ']).enumerate() {
            if space(c) {
                if let Some(start) = current.take() {
                    words.push((start, i));
                }
            } else {
                current.get_or_insert(i);
            }
        }
        words
    });
    let groups = chunks(words.len(), size, overlap)?;
    Some(
        groups
            .iter()
            .map(|&(a, b)| (words[a].0, words[b - 1].1))
            .collect(),
    )
}

pub fn passwords(text: &str, ranges: &[Range]) -> Option<Vec<bool>> {
    let input = Input::new(text);
    let mut out = vec![];
    for &(a, b) in ranges {
        input.slice((a, b))?;
        let left = input.before(a)?.trim_end_matches(word).len();
        let right = text.len() - input.after(b)?.trim_start_matches(word).len();
        out.push(re!(r"[a-zа-яё]{3}\d").is_match(&text[left..right]));
    }
    Some(out)
}

struct Hit<'a> {
    start: usize,
    end: usize,
    label: &'a str,
    category: &'a str,
    score: f64,
}

pub struct Rules {
    pub categories: HashMap<String, String>,
    pub threshold: f64,
    pub not_org: Words,
    pub headers: Words,
    pub months: Words,
    pub gap: usize,
}

fn joined<'a>(input: &Input<'_>, tags: &'a [Tagged], rules: &'a Rules) -> Vec<Hit<'a>> {
    let mut hits = tags
        .iter()
        .filter_map(|(a, b, label, score)| {
            let category = rules.categories.get(label)?;
            let (start, end) = (usize::try_from(*a).ok()?, usize::try_from(*b).ok()?);
            (*score >= rules.threshold && start < end && input.byte(end).is_some()).then_some(Hit {
                start,
                end,
                label,
                category,
                score: *score,
            })
        })
        .collect::<Vec<_>>();
    hits.sort_by_key(|h| (h.start, h.end));
    let mut out: Vec<Hit<'_>> = vec![];
    for hit in hits {
        if let Some(prev) = out.last_mut()
            && hit.category == prev.category
            && hit.start <= prev.end
        {
            prev.end = prev.end.max(hit.end);
            prev.score = prev.score.max(hit.score);
        } else {
            out.push(hit);
        }
    }
    out
}

fn table_case(value: &str) -> bool {
    let (mut lower, mut title, mut prev, mut cased) = (true, true, false, false);
    for c in value.chars() {
        if c.is_uppercase() || get_general_category(c) == GeneralCategory::TitlecaseLetter {
            lower = false;
            title &= !prev;
            prev = true;
        } else if c.is_lowercase() {
            title &= prev;
            prev = true;
        } else {
            prev = false;
        }
        cased |= prev;
    }
    cased && (lower || title)
}

fn table<E>(
    input: &Input<'_>,
    hit: &Hit<'_>,
    s: &str,
    rules: &Rules,
    noun: &impl Fn(&str, bool) -> Result<bool, E>,
) -> Result<bool, E> {
    if !matches!(hit.label, "name" | "organization") || !table_case(s) {
        return Ok(false);
    }
    let before = |len| {
        input
            .slice((hit.start.saturating_sub(len), hit.start))
            .unwrap()
    };
    let after = |len| {
        &input.text
            [input.byte(hit.end).unwrap()..input.byte(hit.end + len).unwrap_or(input.text.len())]
    };
    if !before(10).trim_end_matches(space).ends_with('|')
        || !after(10).trim_start_matches(space).starts_with('|')
    {
        return Ok(false);
    }
    let separator = re!(r"^[\s\x1c-\x1f]*\|?[\s\x1c-\x1f]*:?-{3,}:?[\s\x1c-\x1f]*\|");
    if let Some(end) = after(4096).find('\n')
        && separator.is_match(&input.after(hit.end).unwrap()[end + 1..])
    {
        return Ok(rules.headers.contains(&s.to_lowercase()));
    }
    let mut lines = before(4096).rsplit('\n');
    let column = lines.next().unwrap().matches('|').count();
    while let Some(line) = lines.next() {
        if separator.is_match(line) {
            let Some(label) = lines.next().and_then(|row| row.split('|').nth(column)) else {
                break;
            };
            return Ok(match label.trim_matches(space).to_lowercase().as_str() {
                "месяц" => rules.months.contains(&s.to_lowercase()),
                "товар" => hit.label == "organization" && noun(s, true)?,
                _ => false,
            });
        }
        if !line.contains('|') {
            break;
        }
    }
    Ok(false)
}

fn technical(input: &Input<'_>, hit: &Hit<'_>, value: &str) -> bool {
    let software =
        re!(r"(?i)^(?:Ubuntu|Excel|PostgreSQL|Microsoft Teams|Zoom)(?:\s+\d+(?:\.\d+)*)?$")
            .is_match(value);
    let column = re!(r"^(?:столб(?:ец|ц[аеуы])\s+)?([A-Z]{1,3})(?:\.\s*Даты)?$").captures(value);
    if !software
        && column.is_none()
        && !matches!(value.to_lowercase().as_str(), "найди" | "дд.мм.гггг")
    {
        return false;
    }
    let left = input.byte(hit.start.saturating_sub(120)).unwrap();
    let right = input.byte(hit.end + 120).unwrap_or(input.text.len());
    let nearby = input.text[left..right].to_lowercase();
    if software {
        let following = input
            .after(hit.end)
            .unwrap()
            .chars()
            .take(6)
            .collect::<String>();
        return re!(r"устан[ао]|сравн|формул|столб|таблиц|верси").is_match(&nearby)
            || value.chars().any(decimal)
            || re!(r"^\s+\d").is_match(&following);
    }
    if let Some(c) = column {
        if c[1].len() == 3 && (&c[1] > "XFD" || !re!(r"excel|ячейк|формул").is_match(&nearby))
        {
            return false;
        }
        if !value.starts_with("столб") {
            return re!(r"(?i)столб(?:ец|ц[аеуы])\s*$").is_match(
                input
                    .slice((hit.start.saturating_sub(16), hit.start))
                    .unwrap(),
            );
        }
    }
    ["excel", "столбц", "столбец", "ячейк", "формат дат"]
        .iter()
        .any(|key| nearby.contains(key))
}

fn sentence(before: &str) -> bool {
    let last = before.trim_end_matches(|c| space(c) || "\"'«„“([—–-•*".contains(c));
    if last.is_empty() || before[last.len()..].contains('\n') {
        return true;
    }
    if let Some(words) = last.strip_suffix('.') {
        return !(1..=4).contains(
            &words
                .chars()
                .rev()
                .take_while(|&c| letter(c))
                .take(5)
                .count(),
        );
    }
    last.ends_with(['!', '?', '…'])
}

fn street(value: &str, category: &str) -> bool {
    if category != "address" {
        return category == "street";
    }
    if !value.chars().any(digit) {
        return true;
    }
    let alphabetic = |c| word(c) && !decimal(c) && c != '_';
    for (i, c) in value.char_indices() {
        if decimal(c)
            && !value[..i].ends_with(alphabetic)
            && !value[i + c.len_utf8()..].starts_with(alphabetic)
        {
            return true;
        }
    }
    re!(concat!(r"(?i)\d{2}|\b(?:ул|улиц\w*|пр|просп|пр-т|проспект\w*|пер|переул\w*|ш|шоссе|наб|набережн\w*|б-р|бульвар\w*|пл|площад\w*",
        r"|проезд\w*|тупик\w*|алле[яиюе]|мкр|микрорайон\w*|street|st|avenue|ave|road|rd|lane|ln|boulevard|blvd|drive|dr)\b")).is_match(value)
}

pub(crate) fn address_gap(text: &str) -> bool {
    let allowed = re!(concat!(
        r"(?i)^(?:[\s\x1c-\x1f,.:№-]|\b(?:г|гор|город|ул|улица|пр|просп|проспект|пер|переулок|ш|шоссе|наб|набережная|б-р|бульвар|",
        r"пл|площадь|д|дом|корп|к|стр|строение|кв|квартира|оф|офис|обл|область|р-н|район|пос|пгт|с|дер|мкр)\b)*$"
    ));
    allowed.is_match(text)
}

fn addresses(input: &Input<'_>, mut parts: Vec<Hit<'_>>, gap: usize, out: &mut Vec<Prediction>) {
    parts.sort_by_key(|h| h.start);
    let mut group: Option<(Prediction, bool)> = None;
    for hit in parts {
        let is_street = street(input.slice((hit.start, hit.end)).unwrap(), hit.category);
        if let Some(((start, end, _, score), has_street)) = group {
            if hit.start.saturating_sub(end) <= gap
                && address_gap(input.slice((end.min(hit.start), hit.start)).unwrap())
            {
                group = Some((
                    (start, end.max(hit.end), "ADDRESS", score.max(hit.score)),
                    has_street || is_street,
                ));
                continue;
            }
            if has_street {
                out.push((start, end, "ADDRESS", score));
            }
        }
        group = Some(((hit.start, hit.end, "ADDRESS", hit.score), is_street));
    }
    if let Some((address, true)) = group {
        out.push(address);
    }
}

pub fn detect<E>(
    text: &str,
    models: &[Vec<Tagged>],
    rules: &Rules,
    noun: impl Fn(&str, bool) -> Result<bool, E>,
) -> Result<Vec<Prediction>, E> {
    let input = Input::new(text);
    let mut russian = vec![false; text.len()];
    let mut hits = vec![];
    for results in models {
        for hit in joined(&input, results, rules) {
            let s = input.slice((hit.start, hit.end)).unwrap();
            let value = s.trim_matches(|c| " \t\r\n.,;:!?\"'«»„“”()".contains(c));
            if table(&input, &hit, value, rules, &noun)? || technical(&input, &hit, value) {
                continue;
            }
            if hit.category == "org"
                && (rules.not_org.contains(&value.to_lowercase())
                    || (s == s.to_lowercase() && !s.chars().any(digit) && noun(s, false)?))
            {
                continue;
            }
            if matches!(hit.label, "FIRST_NAME" | "LAST_NAME" | "MIDDLE_NAME") {
                russian[hit.start..hit.end].fill(true);
            }
            hits.push(hit);
        }
    }
    let mut out = vec![];
    let mut places = vec![];
    for hit in hits {
        if hit.label == "name" && !russian[hit.start..hit.end].contains(&true) {
            let value = input.slice((hit.start, hit.end)).unwrap();
            if value.chars().all(|c| word(c) && c != '_' && !decimal(c))
                && sentence(input.before(hit.start).unwrap())
                && noun(value, true)?
            {
                continue;
            }
        }
        let kind = match hit.category {
            "person" => "PERSON",
            "org" => "ORG",
            "document" => "PASSPORT",
            _ => {
                places.push(hit);
                continue;
            }
        };
        out.push((hit.start, hit.end, kind, hit.score));
    }
    addresses(&input, places, rules.gap, &mut out);
    Ok(out)
}

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn model_chunks(count: usize, size: usize, overlap: usize) -> PyResult<Vec<Range>> {
        chunks(count, size, overlap).ok_or_else(super::invalid)
    }

    #[pyfunction]
    fn model_windows(
        py: Python<'_>,
        text: &str,
        size: usize,
        overlap: usize,
        tokens: Option<Vec<Range>>,
    ) -> PyResult<Vec<Range>> {
        py.detach(|| windows(text, size, overlap, tokens))
            .ok_or_else(super::invalid)
    }

    #[pyfunction]
    fn model_passwords(py: Python<'_>, text: &str, ranges: Vec<Range>) -> PyResult<Vec<bool>> {
        py.detach(|| passwords(text, &ranges))
            .ok_or_else(super::invalid)
    }

    #[pyfunction]
    fn visible_model_hits<'py>(
        text: &str,
        spans: &Bound<'py, pyo3::types::PyList>,
    ) -> PyResult<Bound<'py, pyo3::types::PyList>> {
        let mut positions = vec![];
        let mut ranges = vec![];
        for (i, s) in spans.iter().enumerate() {
            if matches!(s.getattr("type")?.extract::<&str>()?, "PERSON" | "ORG") {
                positions.push(i);
                ranges.push((s.getattr("start")?.extract()?, s.getattr("end")?.extract()?));
            }
        }
        if ranges.is_empty() {
            return Ok(spans.clone());
        }
        let flags = spans
            .py()
            .detach(|| passwords(text, &ranges))
            .ok_or_else(super::invalid)?;
        let filtered = pyo3::types::PyList::empty(spans.py());
        let mut skip = positions
            .into_iter()
            .zip(flags)
            .filter_map(|(i, hidden)| hidden.then_some(i))
            .peekable();
        for (i, span) in spans.iter().enumerate() {
            if skip.next_if_eq(&i).is_none() {
                filtered.append(span)?;
            }
        }
        Ok(filtered)
    }

    #[pyfunction]
    fn detect_ner<'py>(
        text: &str,
        models: (Bound<'py, PyAny>, Bound<'py, PyAny>),
        categories: HashMap<String, String>,
        threshold: f64,
        lists: (Words, Words, Words),
        gap: usize,
        adapters: (Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>),
    ) -> PyResult<Bound<'py, pyo3::types::PyList>> {
        let (taggers, progress) = models;
        let (noun, span, entity) = adapters;
        let py = taggers.py();
        let options = pyo3::types::PyDict::new(py);
        if progress.is_truthy()? {
            options.set_item("progress", progress)?;
        }
        let (not_org, headers, months) = lists;
        let rules = Rules {
            categories,
            threshold,
            not_org,
            headers,
            months,
            gap,
        };
        let mut tagged = vec![];
        for tagger in taggers.try_iter()? {
            let mut rows = vec![];
            let model = tagger?.call_method("tag", (text,), Some(&options))?;
            for item in model.try_iter()? {
                let item = item?;
                rows.push((
                    item.getattr("start")?.extract()?,
                    item.getattr("end")?.extract()?,
                    item.getattr("label")?.extract()?,
                    item.getattr("score")?.extract()?,
                ));
            }
            tagged.push(rows);
        }
        let hits = detect(text, &tagged, &rules, |s, inanimate| {
            noun.call1((s, inanimate))?.extract()
        })?;
        let out = pyo3::types::PyList::empty(py);
        for (start, end, kind, score) in hits {
            out.append(span.call1((start, end, entity.call1((kind,))?, "ner", score))?)?;
        }
        Ok(out)
    }
    m.add_function(wrap_pyfunction!(model_chunks, m)?)?;
    m.add_function(wrap_pyfunction!(model_windows, m)?)?;
    m.add_function(wrap_pyfunction!(model_passwords, m)?)?;
    m.add_function(wrap_pyfunction!(visible_model_hits, m)?)?;
    m.add_function(wrap_pyfunction!(detect_ner, m)?)?;
    Ok(())
}

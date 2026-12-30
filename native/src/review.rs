//! Render review marks and compare detected intervals with the reference set.
//! Offsets are Unicode scalars, even for an astral character on Windows.
use indexmap::IndexMap;
use std::collections::HashMap;
use std::fmt::Write;

pub type Range = (usize, usize);
pub type Mark = (usize, usize, IndexMap<String, String>);
pub type Detection = (usize, usize, String);

fn union(mut spans: Vec<Range>) -> Vec<Range> {
    spans.sort_unstable();
    let mut result: Vec<Range> = vec![];
    for (a, b) in spans {
        if let Some((_, end)) = result.last_mut().filter(|(_, end)| *end >= a) {
            *end = (*end).max(b);
        } else if a < b {
            result.push((a, b));
        }
    }
    result
}

fn overlap(ranges: &[Range], a: usize, b: usize) -> bool {
    ranges
        .get(ranges.partition_point(|&(_, end)| end <= a))
        .is_some_and(|&(start, _)| start < b)
}

pub fn uncovered(marks: Vec<Range>, hits: Vec<Range>) -> Vec<Range> {
    let taken = union(marks);
    hits.into_iter()
        .filter(|&(a, b)| !overlap(&taken, a, b))
        .collect()
}

fn escape(out: &mut String, text: impl Iterator<Item = char>) {
    for ch in text {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

pub fn render(text: &str, marks: &[Mark]) -> Option<String> {
    let leak = |i: usize| marks[i].2.get("class").is_some_and(|v| v == "leak");
    let mut priority: Vec<_> = marks
        .iter()
        .enumerate()
        .filter_map(|(i, &(a, b, _))| (leak(i) && a < b).then_some((a, b, i)))
        .collect();
    priority.sort_unstable();
    let mut leaks: Vec<(usize, usize, usize)> = vec![];
    for (a, b, i) in priority {
        if let Some((_, end, _)) = leaks.last_mut().filter(|(_, end, _)| *end >= a) {
            *end = (*end).max(b);
        } else {
            leaks.push((a, b, i));
        }
    }
    let mut parts = leaks.clone();
    for (i, &(mut a, b, _)) in marks.iter().enumerate() {
        if leak(i) {
            continue;
        }
        let first = leaks.partition_point(|&(_, end, _)| end <= a);
        for &(left, right, _) in &leaks[first..] {
            if left >= b {
                break;
            }
            if a < left {
                parts.push((a, left, i));
            }
            a = right;
        }
        if a < b {
            parts.push((a, b, i));
        }
    }
    parts.sort_by_key(|&(a, b, _)| (a, std::cmp::Reverse(b)));
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    let mut pos = 0;
    for (a, b, i) in parts {
        if a < pos {
            continue;
        }
        escape(&mut out, chars.by_ref().take(a - pos));
        out.push_str("<mark");
        for (attr, value) in &marks[i].2 {
            if !matches!(attr.as_str(), "class" | "title")
                && !(attr.starts_with("data-")
                    && attr
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')))
            {
                return None;
            }
            write!(out, " {attr}=\"").unwrap();
            escape(&mut out, value.chars());
            out.push('"');
        }
        out.push('>');
        escape(&mut out, chars.by_ref().take(b - a));
        out.push_str("</mark>");
        pos = b;
    }
    escape(&mut out, chars);
    Some(out)
}

type Position = (usize, usize, usize);
pub fn project(spans: Vec<Position>, notices: Vec<Range>) -> Option<(Vec<Position>, Vec<Range>)> {
    let mut ids: Vec<_> = (0..spans.len()).collect();
    ids.sort_by_key(|&i| spans[i].0);
    let mut moved = Vec::with_capacity(spans.len());
    let mut shift = 0i64;
    let mut ends = vec![];
    for i in ids {
        let (a, b, len) = spans[i];
        let start = usize::try_from((a as i64).checked_add(shift)?).ok()?;
        let end = start.checked_add(len)?;
        moved.push((i, start, end));
        shift = (end as i64).checked_sub(b as i64)?;
        ends.push((b, shift));
    }
    let mut blocked = Vec::with_capacity(notices.len());
    for (a, b) in notices {
        let i = ends.partition_point(|&(end, _)| end <= a);
        let shift = if i == 0 { 0 } else { ends[i - 1].1 };
        blocked.push((
            usize::try_from((a as i64).checked_add(shift)?).ok()?,
            usize::try_from((b as i64).checked_add(shift)?).ok()?,
        ));
    }
    Some((moved, blocked))
}

fn common(a: &[Range], b: &[Range]) -> usize {
    let (mut i, mut j, mut total) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        total += a[i].1.min(b[j].1).saturating_sub(a[i].0.max(b[j].0));
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    total
}

pub type Score = (
    Vec<bool>,
    Vec<(bool, bool)>,
    usize,
    usize,
    usize,
    usize,
    usize,
);
pub fn score(predicted: &[Detection], gold: &[Detection], candidates: &[Range]) -> Score {
    let ranges = |spans: &[Detection]| union(spans.iter().map(|&(a, b, _)| (a, b)).collect());
    let (masked, marked) = (ranges(predicted), ranges(gold));
    let mut types: HashMap<&str, Vec<Range>> = HashMap::new();
    for (a, b, t) in gold {
        types.entry(t).or_default().push((*a, *b));
    }
    for ranges in types.values_mut() {
        *ranges = union(std::mem::take(ranges));
    }
    let closed = gold
        .iter()
        .map(|&(a, b, _)| {
            let i = masked.partition_point(|&(start, _)| start <= a);
            a >= b || i > 0 && masked[i - 1].1 >= b
        })
        .collect();
    let correct = predicted
        .iter()
        .map(|(a, b, t)| {
            (
                overlap(&marked, *a, *b),
                types.get(t.as_str()).is_some_and(|r| overlap(r, *a, *b)),
            )
        })
        .collect();
    let length = |r: &[Range]| r.iter().map(|(a, b)| b - a).sum::<usize>();
    let (mut free, mut over) = (0, 0);
    for &(a, b) in candidates {
        if !overlap(&marked, a, b) {
            free += 1;
            over += usize::from(overlap(&masked, a, b));
        }
    }
    let n = length(&masked);
    (
        closed,
        correct,
        n,
        n - common(&masked, &marked),
        length(&marked),
        free,
        over,
    )
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::{exceptions::PyValueError, prelude::*};
    #[pyfunction]
    fn highlight(py: Python<'_>, text: &str, marks: Vec<Mark>) -> PyResult<String> {
        py.detach(|| render(text, &marks))
            .ok_or_else(|| PyValueError::new_err("invalid mark attribute"))
    }
    #[pyfunction]
    fn project_marks(
        py: Python<'_>,
        spans: Vec<Position>,
        notices: Vec<Range>,
    ) -> PyResult<(Vec<Position>, Vec<Range>)> {
        py.detach(|| project(spans, notices))
            .ok_or_else(|| PyValueError::new_err("invalid span"))
    }
    #[pyfunction]
    fn opened_marks(py: Python<'_>, marks: Vec<Range>, hits: Vec<Range>) -> Vec<Range> {
        py.detach(|| uncovered(marks, hits))
    }
    #[pyfunction]
    fn score_spans(
        py: Python<'_>,
        predicted: Vec<Detection>,
        gold: Vec<Detection>,
        candidates: Vec<Range>,
    ) -> Score {
        py.detach(|| score(&predicted, &gold, &candidates))
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(highlight, m)?)?;
        m.add_function(wrap_pyfunction!(project_marks, m)?)?;
        m.add_function(wrap_pyfunction!(opened_marks, m)?)?;
        m.add_function(wrap_pyfunction!(score_spans, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlapping_leak_escapes_text_and_attributes() {
        let attr = |v: &str| IndexMap::from([("class".to_owned(), v.to_owned())]);
        assert_eq!(
            render(
                "<Ю&😀>",
                &[
                    (0, 5, attr("'")),
                    (1, 2, attr("leak")),
                    (2, 4, attr("leak"))
                ]
            )
            .unwrap(),
            r#"<mark class="&#39;">&lt;</mark><mark class="leak">Ю&amp;😀</mark><mark class="&#39;">&gt;</mark>"#
        );
        assert!(
            render(
                "a",
                &[(0, 1, IndexMap::from([("onclick".into(), "x".into())]))]
            )
            .is_none()
        );
    }
    #[test]
    fn coverage_requires_all_characters() {
        let predicted = [(1, 3, "A".into()), (3, 5, "B".into())];
        let gold = [(1, 4, "A".into()), (4, 6, "B".into())];
        let (hidden, correct, len, outside, _, free, over) =
            score(&predicted, &gold, &[(7, 8), (3, 4)]);
        assert_eq!(hidden, [true, false]);
        assert_eq!(correct, [(true, true), (true, true)]);
        assert_eq!((len, outside, free, over), (4, 0, 1, 0));
    }
}

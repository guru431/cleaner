//! Document intake. The filename is reduced to its suffix before inspection.
use crate::text::{decimal, letter, space, word};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub fn kind(ext: &str, data: &[u8]) -> Result<String, &'static str> {
    if data.is_empty() {
        return Err("empty");
    }
    if matches!(ext, "doc" | "xls" | "ppt") {
        return Err("legacy");
    }
    let start = data
        .iter()
        .take_while(|&&b| b.is_ascii_whitespace() || b == 11)
        .count();
    if ext == "rtf" || data[start..].starts_with(br"{\rtf") {
        return Err("rtf");
    }
    let zip = data.starts_with(b"PK\x03\x04");
    let ole = data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1");
    let pdf = data[..data.len().min(1024)]
        .windows(5)
        .position(|s| s == b"%PDF-")
        .is_some_and(|at| {
            at == 0
                || ext == "pdf"
                || data[..at]
                    .iter()
                    .any(|&b| b < 32 && !matches!(b, 9..=13 | 27))
        });
    let image = data.starts_with(b"\x89PNG\r\n\x1a\n") || data.starts_with(b"\xff\xd8\xff");
    match ext {
        "docx" | "xlsx" | "pptx" if ole => {
            let tag = b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0";
            Err(if data.windows(tag.len()).any(|s| s == tag) {
                "locked"
            } else {
                "legacy"
            })
        }
        "docx" | "xlsx" | "pptx" => zip.then(|| ext.into()).ok_or("mismatch"),
        "msg" => ole.then(|| ext.into()).ok_or("mismatch"),
        _ if pdf => Ok("pdf".into()),
        "pdf" => Err("mismatch"),
        _ if image => Ok("image".into()),
        "png" | "jpeg" | "jpg" => Err("mismatch"),
        _ if zip || ole => Err("unknown"),
        "html" | "htm" => Ok("html".into()),
        "eml" => Ok("eml".into()),
        _ => Ok("text".into()),
    }
}

pub fn markdown(rows: &[Vec<String>]) -> String {
    fn line(values: &[String]) -> String {
        let cells = values
            .iter()
            .map(|s| {
                s.replace('|', r"\|")
                    .replace("\r\n", "\n")
                    .replace(['\r', '\n'], "<br>")
            })
            .collect::<Vec<_>>();
        format!("| {} |", cells.join(" | "))
    }
    let Some(header) = rows.first() else {
        return String::new();
    };
    let mut result = vec![line(header), line(&vec!["---".to_owned(); header.len()])];
    result.extend(rows[1..].iter().map(|r| line(r)));
    result.join("\n")
}

type Rect = (f64, f64, f64, f64);

pub fn classify(
    text: &str,
    page: Rect,
    boxes: &[Rect],
    found: bool,
    truncated: bool,
    share: f64,
) -> (usize, f64) {
    let count = text.chars().filter(|&ch| ch != '\0' && !space(ch)).count();
    // Negative area means OCR is mandatory, zero means no need to inspect
    // individual glyph boxes. Otherwise return the area that needs coverage.
    if truncated || count == 0 {
        return (count, if found || truncated { -1.0 } else { 0.0 });
    }
    let area = (page.2 - page.0) * (page.3 - page.1);
    let covered = boxes
        .iter()
        .map(|&(l, b, r, t)| (r - l) * (t - b))
        .sum::<f64>()
        .min(area.max(0.0));
    (
        count,
        if area <= 0.0 || covered < share * area {
            0.0
        } else {
            covered
        },
    )
}

pub fn plan(
    pages: &[(impl AsRef<str>, bool, usize)],
    all: bool,
) -> (Vec<usize>, Vec<usize>, usize) {
    let mut text = vec![];
    let mut ocr = vec![];
    let mut chars = 0;
    for (i, (kind, _, count)) in pages.iter().enumerate() {
        let kind = kind.as_ref();
        if all || kind != "text" {
            ocr.push(i + 1);
        }
        if kind != "scan" {
            text.push(i + 1);
            chars += count;
        }
    }
    (text, ocr, chars)
}

type Pages = (String, Vec<(usize, usize, usize)>);

pub fn assemble(pages: &[String]) -> Pages {
    let mut output = String::new();
    let mut bounds = vec![];
    let mut offset = 0;
    for (i, raw) in pages.iter().enumerate() {
        let text = raw
            .trim_matches(space)
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        if text.is_empty() {
            continue;
        }
        if !output.is_empty() {
            output.push_str("\n\n");
            offset += 2;
        }
        output.push_str(&text);
        let end = offset + text.chars().count();
        bounds.push((i + 1, offset, end));
        offset = end;
    }
    (output, bounds)
}

pub fn conflicts(windows: &[String], digital: &[String]) -> bool {
    static NUM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:[,.]\d+)*").unwrap());
    fn values(key: &str) -> (String, Vec<&str>) {
        (
            key.chars().filter(|&c| letter(c)).collect(),
            NUM.find_iter(key).map(|m| m.as_str()).collect(),
        )
    }
    let mut candidates: HashMap<String, HashSet<Vec<&str>>> = HashMap::new();
    for key in windows {
        let (words, numbers) = values(key);
        if !numbers.is_empty() && words.chars().nth(2).is_some() {
            candidates.entry(words).or_default().insert(numbers);
        }
    }
    digital.iter().any(|key| {
        let (words, numbers) = values(key);
        !numbers.is_empty()
            && candidates
                .get(&words)
                .is_some_and(|matches| !matches.contains(&numbers))
    })
}

pub type Line = (String, String);
fn plain(s: &str) -> String {
    s.chars().filter(|&ch| word(ch)).collect()
}

fn consume(counts: &mut HashMap<&str, usize>, key: &str) -> bool {
    if let Some(n) = counts.get_mut(key).filter(|n| **n > 0) {
        *n -= 1;
        true
    } else {
        false
    }
}

// Each recognized occurrence may satisfy only one digital line. Reserve
// exact matches before correcting numeric punctuation in the OCR result.
pub fn merge(ocr: &[Line], layer: &[Line]) -> String {
    let mut lines: Vec<_> = ocr.iter().map(|(line, _)| line.as_str()).collect();
    let mut remaining: Vec<_> = ocr.iter().map(|(_, key)| key.as_str()).collect();
    let mut digital = HashMap::new();
    let mut numeric = HashMap::new();
    let mut variants = HashMap::new();
    for (_, key) in layer {
        let n = digital.entry(key.as_str()).or_insert(0);
        *n += 1;
        if *n == 1 && key.chars().any(decimal) {
            let value = plain(key);
            *variants.entry(value.clone()).or_insert(0) += 1;
            numeric.insert(key, value);
        }
    }
    let mut available = HashMap::new();
    let mut matches: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, (_, key)) in ocr.iter().enumerate() {
        *available.entry(key.as_str()).or_insert(0) += 1;
        if consume(&mut digital, key) {
            remaining[i] = "\0";
        } else {
            matches.entry(plain(key)).or_default().push(i);
        }
    }
    matches.retain(|p, ids| {
        ids.reverse();
        variants.get(p) == Some(&1) && ids.iter().all(|&i| ocr[i].1 == ocr[ids[0]].1)
    });
    let mut unmatched = Vec::new();
    for (line, key) in layer {
        if !key.chars().any(word) || consume(&mut available, key) {
            continue;
        }
        if let Some(i) = numeric
            .get(key)
            .and_then(|p| matches.get_mut(p))
            .and_then(Vec::pop)
        {
            remaining[i] = "\0";
            lines[i] = line;
        } else {
            unmatched.push((line, key));
        }
    }
    let seen = remaining
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut used = vec![false; seen.len()];
    let mut cursors = HashMap::new();
    let mut extra = vec![];
    for (line, key) in unmatched {
        let cursor = cursors.entry(key).or_insert(0);
        let mut found = false;
        while let Some(at) = seen[*cursor..].find(key) {
            let start = *cursor + at;
            let end = start + key.len();
            if seen[..start].chars().next_back().is_some_and(word)
                || seen[end..].chars().next().is_some_and(word)
            {
                *cursor = start + seen[start..].chars().next().unwrap().len_utf8();
                continue;
            }
            *cursor = end;
            if !used[start..end].iter().any(|&b| b) {
                used[start..end].fill(true);
                found = true;
                break;
            }
        }
        if !found {
            *cursor = seen.len();
            extra.push(line.as_str());
        }
    }
    [lines.join("\n"), extra.join("\n")]
        .iter()
        .map(|s| s.trim_matches(space))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::prelude::*;
    #[pyfunction]
    fn document_kind(py: Python<'_>, ext: &str, data: &[u8]) -> PyResult<String> {
        py.detach(|| kind(ext, data))
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }
    #[pyfunction]
    fn markdown_table(rows: &Bound<'_, PyAny>) -> PyResult<String> {
        let values = rows
            .try_iter()?
            .map(|row| {
                row?.try_iter()?
                    .map(|cell| cell?.str()?.extract::<String>())
                    .collect::<PyResult<Vec<_>>>()
            })
            .collect::<PyResult<Vec<_>>>()?;
        Ok(rows.py().detach(|| markdown(&values)))
    }
    #[pyfunction]
    fn pdf_classify(
        text: &str,
        page: Rect,
        boxes: Vec<Rect>,
        found: bool,
        truncated: bool,
        share: f64,
    ) -> (usize, f64) {
        classify(text, page, &boxes, found, truncated, share)
    }
    #[pyfunction]
    fn pdf_plan(pages: Vec<(String, bool, usize)>, all: bool) -> (Vec<usize>, Vec<usize>, usize) {
        plan(&pages, all)
    }
    #[pyfunction]
    fn pdf_conflicts(py: Python<'_>, windows: Vec<String>, digital: Vec<String>) -> bool {
        py.detach(|| conflicts(&windows, &digital))
    }
    #[pyfunction]
    fn pdf_merge(py: Python<'_>, ocr: Vec<Line>, layer: Vec<Line>) -> String {
        py.detach(|| merge(&ocr, &layer))
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(document_kind, m)?)?;
        m.add_function(wrap_pyfunction!(markdown_table, m)?)?;
        m.add_function(wrap_pyfunction!(pdf_classify, m)?)?;
        m.add_function(wrap_pyfunction!(pdf_plan, m)?)?;
        m.add_function(wrap_pyfunction!(pdf_conflicts, m)?)?;
        m.add_function(wrap_pyfunction!(pdf_merge, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_occurrences_and_numeric_variants() {
        let row = |s: &str| (s.to_string(), s.to_lowercase());
        assert_eq!(
            merge(&[row("Цена 123")], &[row("Цена 12,3"), row("Цена 12,3")]),
            "Цена 12,3\n\nЦена 12,3"
        );
        assert!(conflicts(&["цена 123".into()], &["цена 12,3".into()]));
        assert_eq!(
            assemble(&["ф😀\r\n".into(), " ".into(), "ч".into()]).1,
            [(1, 0, 2), (3, 4, 5)]
        );
    }
}

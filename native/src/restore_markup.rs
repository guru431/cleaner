//! Build the markup grammar used by both complete answers and streamed
//! previews. Python's regex engine still handles atomic groups, look-around
//! and backreferences. Preserve its Unicode database for the linkify ranges.
use pyo3::{prelude::*, types::PyString};
use std::fmt::Write;

type Obj<'py> = Bound<'py, PyAny>;

#[pyfunction]
fn css_name(name: &str, prefix: bool) -> String {
    let mut matched = String::new();
    let mut partial = Vec::new();
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        let upper = ch.to_ascii_uppercase();
        let code = if upper == lower {
            format!("{:x}", lower as u32)
        } else {
            format!("{:x}|{:x}", upper as u32, lower as u32)
        };
        if prefix {
            partial.push(format!(
                r"{matched}\\0{{0,4}}(?:{code})(?:\r\n|[ \t\r\n\f])"
            ));
        }
        let literal = if ch == '-' {
            r"\-".to_owned()
        } else {
            ch.to_string()
        };
        let mut escaped =
            format!(r"\\(?:0000(?:{code})|0{{0,3}}(?:{code})(?![0-9a-f]))(?:\r\n|[ \t\r\n\f])?");
        if !lower.is_ascii_hexdigit() {
            write!(escaped, r"|\\{literal}").expect("write to string");
        }
        write!(matched, "(?:{literal}|{escaped})").expect("write to string");
    }
    if prefix {
        format!("(?:{})", partial.join("|"))
    } else {
        matched
    }
}

#[pyfunction]
fn nested_markup(item: &str, css: bool) -> String {
    let mut level = if css {
        format!("(?>{item})*+")
    } else {
        format!("{item}*+")
    };
    // These are hard bounds on the grammar size. A deeper or unfinished
    // target is treated as protected up to the end of the enclosing text.
    for _ in 0..if css { 4 } else { 32 } {
        level = if css {
            format!(r"(?>{item}|[(\[{{]{level}[)\]}}])*+")
        } else {
            format!(r"(?>{item}|\({level}\))*+")
        };
    }
    level
}

#[pyfunction]
fn fuzzy_ranges(category: &Obj<'_>) -> PyResult<String> {
    let mut ranges = String::new();
    let mut first = None;
    for code in 0x80..0x10000 {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        let class = category.call1((ch,))?;
        let name = class.extract::<&str>()?;
        if name.starts_with(['P', 'Z']) || name == "Cc" {
            first.get_or_insert(ch);
        } else if let Some(start) = first.take() {
            let stop = char::from_u32(code - 1)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid Unicode range"))?;
            write!(ranges, "{start}-{stop}").expect("write to string");
        }
    }
    Ok(ranges)
}

#[pyfunction]
fn outside_tags<'py>(
    text: &Obj<'py>,
    tolerant: &Obj<'py>,
    shape: &Obj<'py>,
) -> PyResult<Vec<(usize, usize)>> {
    let mut chars: Vec<_> = text.extract::<&str>()?.chars().collect();
    let mut masked = text.clone();
    for (i, pattern) in [tolerant, shape].iter().enumerate() {
        let mut changed = false;
        for hit in pattern.call_method1("finditer", (&masked,))?.try_iter()? {
            let (start, end): (usize, usize) = hit?.call_method0("span")?.extract()?;
            chars
                .get_mut(start..end)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid label"))?
                .fill('x');
            changed = true;
        }
        if i == 0 && changed {
            masked = PyString::new(text.py(), &chars.iter().collect::<String>()).into_any();
        }
    }
    let mut at = chars.iter().position(|&c| c == '<').unwrap_or(chars.len());
    let mut outside = vec![(0, at)];
    while at < chars.len() {
        if chars[at] != '<' {
            at += 1;
            continue;
        }
        at += 1;
        while at < chars.len() && !matches!(chars[at], '<' | '>' | '"' | '\'') {
            at += 1;
        }
        if chars.get(at) == Some(&'>') {
            at += 1;
            let start = at;
            while at < chars.len() && !matches!(chars[at], '<' | '"' | '\'') {
                at += 1;
            }
            outside.push((start, at));
        }
    }
    Ok(outside)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(css_name, m)?)?;
    m.add_function(wrap_pyfunction!(nested_markup, m)?)?;
    m.add_function(wrap_pyfunction!(fuzzy_ranges, m)?)?;
    m.add_function(wrap_pyfunction!(outside_tags, m)?)
}

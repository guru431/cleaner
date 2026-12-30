//! Offline parts of request preparation and receipts. No provider credentials
//! are passed into the receipt builder.
use crate::text::word;
use std::collections::HashSet;

pub type Crossing = (usize, usize, String, String);
pub type Hits = Vec<(usize, String)>;

pub fn crossings(texts: Vec<String>, spans: Vec<Crossing>) -> Option<(Vec<String>, Hits)> {
    let mut limit = 0;
    let mut parts: Vec<Vec<char>> = texts
        .into_iter()
        .map(|text| text.chars().collect())
        .collect();
    let ends: Vec<_> = parts
        .iter()
        .map(|t| {
            limit += t.len();
            limit
        })
        .collect();
    let mut hits = vec![];
    for (a, b, substitute, owner) in spans.into_iter().rev() {
        if a >= b || b > limit {
            return None;
        }
        limit = a;
        let first = ends.partition_point(|&n| n <= a);
        let last = ends.partition_point(|&n| n < b);
        if first == last {
            continue;
        }
        let offset = if first == 0 { 0 } else { ends[first - 1] };
        parts[first].truncate(a - offset);
        parts[first].extend(substitute.chars());
        for part in &mut parts[first + 1..last] {
            part.clear();
        }
        parts[last].drain(..b - ends[last - 1]);
        hits.push((first, owner));
    }
    Some((
        parts.into_iter().map(|s| s.into_iter().collect()).collect(),
        hits,
    ))
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "python", derive(pyo3::FromPyObject))]
pub enum Step {
    Field(String),
    Index(usize),
}

fn identifier(field: &str) -> bool {
    let mut chars = field.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '$'))
        && chars.clone().take(64).count() <= 63
        && chars.all(|c| word(c) || matches!(c, '.' | '$' | '-'))
}

pub fn shape(path: &[Step], tag: Option<&str>) -> String {
    let mut label = String::new();
    for (i, key) in path.iter().enumerate() {
        match key {
            Step::Index(_) => label.push_str("[]"),
            Step::Field(name) => {
                if i > 0 {
                    label.push('.');
                }
                label.push_str(if identifier(name) { name } else { "?" });
            }
        }
    }
    if let Some(tag) = tag.filter(|s| identifier(s)) {
        label.push_str(" type=");
        label.push_str(tag);
    }
    label
}

#[derive(Default)]
struct Message {
    blocks: Vec<(Option<usize>, usize)>,
    calls: Vec<(usize, usize)>,
    reasoning: Option<usize>,
}
type Unit = (Vec<Step>, String, String);
type Outline = (Vec<usize>, Vec<usize>, Option<usize>);

pub fn outline(size: usize, units: &[Unit]) -> Option<Vec<Outline>> {
    use Step::*;
    let mut messages: Vec<_> = (0..size).map(|_| Message::default()).collect();
    for (n, (path, kind, role)) in units.iter().enumerate() {
        let [Field(root), Index(index), tail @ ..] = path.as_slice() else {
            continue;
        };
        if root != "messages" {
            continue;
        }
        let entry = messages.get_mut(*index)?;
        match tail {
            [] if kind == "tool_result" => entry.blocks.push((None, n)),
            [Field(k)] if k == "content" && kind == "text" => entry.blocks.push((None, n)),
            [Field(k), Index(i)] if k == "content" => entry.blocks.push((Some(*i), n)),
            [Field(k), Index(i), ..]
                if role == "assistant" && kind == "tool_use" && k == "tool_calls" =>
            {
                entry.calls.push((*i, n))
            }
            _ if kind == "reasoning" => entry.reasoning = Some(n),
            _ => {}
        }
    }
    Some(
        messages
            .into_iter()
            .map(|mut msg| {
                msg.blocks.sort_unstable();
                msg.calls.sort_unstable();
                (
                    msg.blocks.into_iter().map(|(_, n)| n).collect(),
                    msg.calls.into_iter().map(|(_, n)| n).collect(),
                    msg.reasoning,
                )
            })
            .collect(),
    )
}

// We accept just one query field. Decode directly against the three fixed
// ASCII tokens, including percent-encoded letters, without parsing a URL.
fn equals(encoded: &str, expected: &[u8]) -> bool {
    let mut bytes = encoded.bytes();
    for &byte in expected {
        let actual = match bytes.next() {
            Some(b'%') => {
                let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
                let (Some(a), Some(b)) = (digit(), digit()) else {
                    return false;
                };
                (a * 16 + b) as u8
            }
            Some(b) => b,
            None => return false,
        };
        if actual != byte {
            return false;
        }
    }
    bytes.next().is_none()
}

pub type Header = (String, String);
pub fn transport(query: &str, headers: &[Header], path: &str) -> Option<(String, Vec<String>)> {
    let mut fields = Vec::new();
    let mut canonical = String::new();
    if !query.is_empty() {
        let (key, value) = query.split_once('=')?;
        if !path.starts_with("/v1/messages") || !equals(key, b"beta") {
            return None;
        }
        let flag = ["true", "false"]
            .into_iter()
            .find(|s| equals(value, s.as_bytes()))?;
        canonical = format!("beta={flag}");
        fields.extend(["beta".into(), flag.into()]);
    }
    for (key, value) in headers {
        if !key.eq_ignore_ascii_case("authorization") {
            fields.extend([key.clone(), value.clone()]);
        }
    }
    Some((canonical, fields))
}

pub fn kept(headers: Vec<Header>, allowed: &HashSet<String>, prefixes: &[String]) -> Vec<Header> {
    headers
        .into_iter()
        .filter_map(|(key, value)| {
            let key = key.to_lowercase();
            (value.is_ascii()
                && (allowed.contains(&key) || prefixes.iter().any(|p| key.starts_with(p))))
            .then_some((key, value))
        })
        .collect()
}

#[cfg(feature = "python")]
pub use python::register;
#[cfg(feature = "python")]
mod python {
    use super::*;
    use pyo3::{exceptions::PyValueError, prelude::*};
    #[pyfunction]
    fn mask_crossings(
        py: Python<'_>,
        texts: Vec<String>,
        spans: Vec<Crossing>,
    ) -> PyResult<(Vec<String>, Hits)> {
        py.detach(|| crossings(texts, spans))
            .ok_or_else(|| PyValueError::new_err("invalid spans"))
    }
    #[pyfunction]
    fn receipt_shape(path: Vec<Step>, tag: Option<&str>) -> String {
        shape(&path, tag)
    }
    #[pyfunction]
    fn receipt_outline(size: usize, units: Vec<Unit>) -> PyResult<Vec<Outline>> {
        outline(size, &units).ok_or_else(|| PyValueError::new_err("invalid message path"))
    }
    #[pyfunction]
    fn agent_transport(
        query: &str,
        headers: Vec<Header>,
        path: &str,
    ) -> PyResult<(String, Vec<String>)> {
        transport(query, &headers, path).ok_or_else(|| PyValueError::new_err("unsupported_query"))
    }
    #[pyfunction]
    fn agent_headers(
        headers: Vec<Header>,
        allowed: HashSet<String>,
        prefixes: Vec<String>,
    ) -> Vec<Header> {
        kept(headers, &allowed, &prefixes)
    }
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(mask_crossings, m)?)?;
        m.add_function(wrap_pyfunction!(receipt_shape, m)?)?;
        m.add_function(wrap_pyfunction!(receipt_outline, m)?)?;
        m.add_function(wrap_pyfunction!(agent_transport, m)?)?;
        m.add_function(wrap_pyfunction!(agent_headers, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_blocks_and_non_ascii_positions() {
        let parts = ["🌼X", "", "YZZ1", "23"].map(String::from).to_vec();
        let spans = vec![
            (1, 3, "C".into(), "a".into()),
            (5, 8, "D".into(), "b".into()),
        ];
        let (texts, hits) = crossings(parts, spans).unwrap();
        assert_eq!(texts, ["🌼C", "", "ZZD", ""]);
        assert_eq!(hits, [(2, "b".into()), (0, "a".into())]);
    }
    #[test]
    fn transport_is_strict_and_keeps_credentials_out_of_checks() {
        let h = [
            ("Authorization".into(), "sample".into()),
            ("beta".into(), "v1".into()),
        ];
        let endpoint = "/v1/messages";
        assert_eq!(
            transport("b%65ta=tru%65", &h, endpoint).unwrap().1,
            ["beta", "true", "beta", "v1"]
        );
        for q in [
            "beta=true&",
            "beta=true&beta=false",
            "beta=%ff",
            "be+ta=false",
            "beta=true%00",
        ] {
            assert!(transport(q, &h, endpoint).is_none());
        }
    }
}

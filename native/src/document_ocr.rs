//! Merge OCR Markdown and the digital layer. Preserve punctuation in the
//! original lines, but ignore simple Markdown markup in comparison keys.
use super::*;
use crate::{
    documents::{Line, conflicts, merge},
    text::word,
};
use pyo3::types::PyString;

fn inline(text: &str) -> String {
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[\s\x1c-\x1f]*(?:#{1,6}[\s\x1c-\x1f]+|>[\s\x1c-\x1f]*|[-+*][\s\x1c-\x1f]+)")
            .unwrap()
    });
    let text = PREFIX.find(text).map_or(text, |m| &text[m.end()..]);
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find(['*', '`']) {
        out.push_str(&rest[..index]);
        let at = text.len() - rest.len() + index;
        rest = &rest[index..];
        let marker = if rest.starts_with("**") {
            "**"
        } else {
            &rest[..1]
        };
        let body = &rest[marker.len()..];
        if !text[..at].chars().next_back().is_some_and(word)
            && !body.chars().next().is_some_and(space)
            && let Some(n) = body.find(['*', '`'])
            && n != 0
            && !body[..n].chars().next_back().is_some_and(space)
            && let Some(tail) = body[n..].strip_prefix(marker)
            && !tail.chars().next().is_some_and(word)
        {
            out.push_str(&body[..n]);
            rest = tail;
        } else {
            out.push_str(&rest[..1]);
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn key(py: Python<'_>, text: &str) -> PyResult<String> {
    let plain = inline(text);
    let folded = if plain.is_ascii() {
        plain.to_ascii_lowercase()
    } else {
        PyString::new(py, &plain)
            .call_method0("casefold")?
            .extract::<String>()?
    };
    Ok(folded
        .split(space)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" "))
}

fn lines(py: Python<'_>, raw: &str) -> PyResult<Vec<Line>> {
    let lines = PyString::new(py, raw).call_method0("splitlines")?;
    lines
        .try_iter()?
        .map(|line| {
            let line = line?.extract::<String>()?;
            let normalized = key(py, &line)?;
            Ok((line, normalized))
        })
        .collect()
}

#[pyfunction]
pub(super) fn pdf_reconcile(
    py: Python<'_>,
    recognized: &str,
    layer: &str,
) -> PyResult<(String, bool)> {
    if layer.trim_matches(space).is_empty() {
        return Ok((recognized.trim_matches(space).to_owned(), false));
    }
    let ocr = lines(py, recognized)?;
    let digital = lines(py, layer)?;
    // A numeric conflict can cross up to three consecutive nonempty OCR
    // lines. Skip the windows entirely when the layer has no digits.
    let mut windows = vec![];
    if layer.chars().any(crate::text::decimal) {
        let nonempty: Vec<_> = ocr
            .iter()
            .filter(|(s, _)| !s.trim_matches(space).is_empty())
            .collect();
        for (i, (line, value)) in nonempty.iter().enumerate() {
            windows.push(value.clone());
            let mut joined = line.clone();
            for (next, _) in nonempty.iter().skip(i + 1).take(2) {
                joined.push(' ');
                joined.push_str(next);
                windows.push(key(py, &joined)?);
            }
        }
    }
    py.detach(move || {
        let text = merge(&ocr, &digital);
        let conflict = !windows.is_empty()
            && conflicts(
                &windows,
                &digital.into_iter().map(|(_, key)| key).collect::<Vec<_>>(),
            );
        Ok((text, conflict))
    })
}

pub(super) enum Recognition {
    Text(String),
    Empty,
    Refused(String),
    Down(String),
}

// ocr-ru accepts up to 20 MiB per image.
const IMAGE_LIMIT: usize = 20 * 1024 * 1024;

pub(super) fn errors<'py>(module: &Bound<'py, PyModule>) -> PyResult<(Obj<'py>, Obj<'py>)> {
    Ok((
        module.getattr("DetectorError")?,
        module.getattr("CompletionError")?,
    ))
}

pub(super) fn recognize(
    ocr: &Obj<'_>,
    data: &Obj<'_>,
    mime: &str,
    errors: &(Obj<'_>, Obj<'_>),
) -> PyResult<Recognition> {
    let py = ocr.py();
    if data.len()? > IMAGE_LIMIT {
        return Ok(Recognition::Refused(
            "Изображение больше 20 МБ: распознавание его не примет".to_owned(),
        ));
    }
    match ocr.call1((data, mime)) {
        Ok(value) => {
            let text = value.extract::<String>()?;
            Ok(if text.trim_matches(space).is_empty() {
                Recognition::Empty
            } else {
                Recognition::Text(text)
            })
        }
        Err(err) if err.is_instance(py, &errors.0) => Ok(Recognition::Down(format!(
            "Распознавание текста не выполнено: {}",
            err.value(py)
        ))),
        Err(err) if err.is_instance(py, &errors.1) => {
            let code = err.value(py).getattr("code")?;
            let reason = || format!("Распознавание текста не выполнено: {}", err.value(py));
            Ok(match code.extract::<&str>()? {
                "ocr_empty" => Recognition::Empty,
                "unavailable" | "auth" => Recognition::Down(reason()),
                _ => Recognition::Refused(reason()),
            })
        }
        Err(err) => Err(err),
    }
}

pub(super) fn image_page<'py>(
    ocr: &Obj<'py>,
    data: &Obj<'py>,
    mime: &str,
    number: usize,
    module: &Bound<'py, PyModule>,
) -> PyResult<(String, Bound<'py, PyTuple>)> {
    let py = data.py();
    match recognize(ocr, data, mime, &errors(module)?)? {
        Recognition::Text(s) => Ok((s, PyTuple::empty(py))),
        Recognition::Empty => Ok((String::new(), PyTuple::new(py, [number])?)),
        Recognition::Refused(reason) => Err(PyErr::from_value(
            module.call_method1("_PageRefused", (reason,))?,
        )),
        Recognition::Down(reason) => Err(PyErr::from_value(
            module.call_method1("ExtractError", (reason,))?,
        )),
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(pdf_reconcile, m)?)?;
    Ok(())
}

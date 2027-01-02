//! Offline gold, JSONL input and the stable identifiers shared with
//! previous measurements. A rejected record never appears in diagnostics.
use crate::service::fields;
use hmac::{Hmac, Mac};
use pyo3::{
    exceptions::{PyKeyError, PyOverflowError, PyTypeError, PyValueError},
    prelude::*,
    types::{PyBool, PyDict, PyInt, PyList, PyString, PyTuple},
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::Zeroizing;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

#[pyfunction]
#[pyo3(signature=(text, spans, metadata=None))]
fn eval_example<'py>(
    text: &Obj<'py>,
    spans: &Obj<'py>,
    metadata: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let py = text.py();
    let metadata = metadata.cloned().unwrap_or_else(|| PyDict::new(py));
    let metrics = py.import("cleaner.eval.metrics")?;
    let kind = metrics.getattr("EntityType")?;
    let span = metrics.getattr("GoldSpan")?;
    let int = py.get_type::<PyInt>();
    let mut gold = vec![];
    for mark in spans.try_iter()? {
        let mark = mark?;
        gold.push(span.call1((
            int.call1((mark.get_item("start")?,))?,
            int.call1((mark.get_item("end")?,))?,
            kind.call1((mark.get_item("type")?,))?,
            int.call1((mark.get_item("entity")?,))?,
            mark.call_method1("get", ("origin", ""))?,
            mark.call_method1("get", ("secret_context", ""))?,
        ))?);
    }
    metrics.getattr("Example")?.call1((
        text,
        PyTuple::new(py, gold)?,
        metadata.call_method1("get", ("scenario", ""))?,
        metadata.call_method1("get", ("source", ""))?,
        metadata.call_method1("get", ("strict_config",))?,
    ))
}

fn numeric_id(id: &Obj<'_>) -> PyResult<bool> {
    if id.is_exact_instance_of::<PyInt>() {
        return Ok(true);
    }
    if !id.is_instance_of::<PyString>() {
        return Ok(false);
    }
    let raw = id.extract::<&str>()?;
    let digits = raw.strip_prefix(['+', '-']).unwrap_or(raw);
    Ok(!digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()))
}

fn valid_types(spans: &Obj<'_>) -> PyResult<bool> {
    let py = spans.py();
    let types = PyDict::new(py);
    let int = py.get_type::<PyInt>();
    for span in spans.try_iter()? {
        let span = span?;
        let id = span.call_method1("get", ("entity",))?;
        if !numeric_id(&id)? {
            return Ok(false);
        }
        let id = int.call1((id,))?;
        let kind = span.get_item("type")?;
        if let Some(previous) = types.get_item(&id)? {
            if previous.ne(&kind)? {
                return Ok(false);
            }
        } else {
            types.set_item(id, kind)?;
        }
    }
    Ok(true)
}

fn valid_positions(spans: &Obj<'_>, length: usize, strict: bool) -> PyResult<bool> {
    for span in spans.try_iter()? {
        let span = span?;
        let start = span.get_item("start")?;
        let end = span.get_item("end")?;
        if strict
            && (!start.is_exact_instance_of::<PyInt>() || !end.is_exact_instance_of::<PyInt>())
        {
            return Ok(false);
        }
        if start.lt(0)? || start.ge(&end)? || end.gt(length)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[pyfunction]
fn valid_annotation(row: &Obj<'_>) -> PyResult<bool> {
    let spans = row.getattr("spans")?;
    Ok(valid_types(&spans)? && valid_positions(&spans, row.getattr("text")?.len()?, false)?)
}

#[pyfunction]
#[pyo3(signature=(repo, purpose="", *, rows=None))]
pub(super) fn gold_examples<'py>(
    repo: &Obj<'py>,
    purpose: &str,
    rows: Option<Obj<'py>>,
) -> PyResult<Bound<'py, PyList>> {
    let py = repo.py();
    let rows = match rows {
        Some(rows) => rows,
        None => repo.call_method0("gold")?,
    };
    let mut assignments = HashMap::<String, String>::new();
    let mut selected = vec![];
    for row in rows.try_iter()? {
        let row = row?;
        if !valid_annotation(&row)? {
            return Err(PyValueError::new_err(
                "Разметка эталона требует сверки с исходным текстом",
            ));
        }
        let meta = row.getattr("metadata")?;
        let source = meta.call_method1("get", ("source",))?;
        let part = meta.call_method1("get", ("purpose",))?;
        if source.is_truthy()? && part.is_truthy()? {
            let previous = assignments
                .entry(source.extract()?)
                .or_insert(part.extract()?);
            if part.ne(previous.as_str())? {
                return Err(PyValueError::new_err(
                    "Примеры одного источника попали в разные части эталона",
                ));
            }
        }
        if purpose.is_empty() || part.eq(purpose)? {
            selected.push(row);
        }
    }
    let examples = PyList::empty(py);
    for row in selected {
        examples.append(eval_example(
            &row.getattr("text")?,
            &row.getattr("spans")?,
            Some(row.getattr("metadata")?.cast::<PyDict>()?),
        )?)?;
    }
    Ok(examples)
}

const RECORD: &str = "неверная запись или разметка";
const BOUNDS: &str = "недопустимые границы интервала разметки";
const TYPE: &str = "неверный тип или номер сущности";

fn json_line<'py>(decode: &Obj<'py>, line: &[u8], reason: &mut &'static str) -> PyResult<Obj<'py>> {
    let py = decode.py();
    let invalid = || PyValueError::new_err("invalid record");
    let input = std::str::from_utf8(line).map_err(|_| invalid())?;
    // Use the application's decoder to keep arbitrary-size integer IDs and
    // avoid accepting a UTF-16 BOM in an otherwise UTF-8 dataset.
    let record = decode.call1((input,))?;
    let text = record.get_item("text")?;
    let spans = record.get_item("spans")?;
    if !text.is_instance_of::<PyString>() || !spans.is_instance_of::<PyList>() {
        return Err(invalid());
    }
    text.extract::<&str>()?;
    if !valid_positions(&spans, text.len()?, true)? {
        *reason = BOUNDS;
        return Err(invalid());
    }
    *reason = TYPE;
    let mode = record.call_method1("get", ("strict_config",))?;
    if !valid_types(&spans)? || (!mode.is_none() && !mode.is_instance_of::<PyBool>()) {
        return Err(invalid());
    }
    eval_example(&text, &spans, Some(&fields!(py, "strict_config" => mode)))
}

#[pyfunction]
#[pyo3(signature=(path, *, data=None))]
fn jsonl_examples<'py>(
    py: Python<'py>,
    path: std::path::PathBuf,
    data: Option<&[u8]>,
) -> PyResult<Bound<'py, PyList>> {
    match data {
        Some(raw) => decode_examples(py, raw),
        None => decode_examples(py, &py.detach(|| std::fs::read(path))?),
    }
}

pub(super) fn decode_examples<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyList>> {
    let decode = py.import("json")?.getattr("loads")?;
    let examples = PyList::empty(py);
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        if line.iter().all(|c| c.is_ascii_whitespace() || *c == 0x0b) {
            continue;
        }
        let mut reason = RECORD;
        match json_line(&decode, line, &mut reason) {
            Ok(row) => examples.append(row)?,
            Err(error)
                if error.is_instance_of::<PyValueError>(py)
                    || error.is_instance_of::<PyTypeError>(py)
                    || error.is_instance_of::<PyKeyError>(py)
                    || error.is_instance_of::<PyOverflowError>(py) =>
            {
                return Err(PyValueError::new_err(format!(
                    "строка JSONL {}: {reason}",
                    i + 1
                )));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(examples)
}

fn sign(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(value);
    mac.finalize().into_bytes().into()
}

// Public measurements store identifiers keyed independently of the plaintext.
fn eval_keyed(key: &[u8], data: &[u8]) -> String {
    let derived = Zeroizing::new(sign(key, b"cleaner eval fingerprint"));
    let bytes = sign(&*derived, data);
    format!("{:x}", sha2::digest::Output::<Sha256>::from(bytes))
}

#[pyfunction]
fn eval_file_label(path: &Obj<'_>, key: &[u8]) -> PyResult<String> {
    let resolved = path.call_method0("resolve")?.str()?;
    let label = eval_keyed(key, resolved.extract::<&str>()?.as_bytes());
    Ok(format!("file-{}", &label[..24]))
}

fn encoded<'py>(value: &Obj<'py>, sorted: bool) -> PyResult<Obj<'py>> {
    let py = value.py();
    let args = fields!(py, "ensure_ascii" => false, "sort_keys" => sorted);
    py.import("json")?
        .call_method("dumps", (value,), Some(&args))
}

fn example_hash(example: &Obj<'_>) -> PyResult<String> {
    let py = example.py();
    let spans = PyList::empty(py);
    for span in example.getattr("spans")?.try_iter()? {
        let span = span?;
        spans.append((
            span.getattr("start")?,
            span.getattr("end")?,
            span.getattr("type")?.getattr("value")?,
            span.getattr("entity")?,
            span.getattr("origin")?,
            span.getattr("secret_context")?,
        ))?;
    }
    let input = (
        example.getattr("text")?,
        spans,
        example.getattr("scenario")?,
        example.getattr("source")?,
        example.getattr("strict_config")?,
    )
        .into_pyobject(py)?;
    let value = encoded(&input, false)?;
    Ok(format!(
        "{:x}",
        Sha256::digest(value.extract::<&str>()?.as_bytes())
    ))
}

#[pyfunction]
pub(super) fn eval_fingerprints(
    examples: &Obj<'_>,
    key: &[u8],
    identifiers: bool,
) -> PyResult<(String, Vec<String>)> {
    let mut values = vec![];
    let mut ids = vec![];
    for example in examples.try_iter()? {
        let value = example_hash(&example?)?;
        if identifiers {
            ids.push(eval_keyed(key, value.as_bytes()));
        }
        values.push(value);
    }
    values.sort_unstable();
    Ok((eval_keyed(key, values.join("\n").as_bytes()), ids))
}

#[pyfunction]
pub(super) fn eval_composition<'py>(
    rows: &Obj<'py>,
    key: &[u8],
    purpose: &str,
) -> PyResult<Dict<'py>> {
    let py = rows.py();
    let entries = PyDict::new(py);
    for row in rows.try_iter()? {
        let row = row?;
        let meta = row.getattr("metadata")?.cast_into::<PyDict>()?;
        let assignment = meta
            .call_method1("get", ("purpose",))?
            .extract::<Option<String>>()?
            .unwrap_or_default();
        if !purpose.is_empty() && assignment != purpose {
            continue;
        }
        let id = eval_keyed(key, format!("gold-row:{}", row.getattr("id")?).as_bytes());
        let example = eval_example(&row.getattr("text")?, &row.getattr("spans")?, Some(&meta))?;
        let digest = eval_keyed(key, example_hash(&example)?.as_bytes());
        entries.set_item(
            id,
            vec![assignment, example.getattr("scenario")?.extract()?, digest],
        )?;
    }
    Ok(entries)
}

#[pyfunction]
pub(super) fn eval_settings(settings: &Obj<'_>, key: &[u8]) -> PyResult<String> {
    let py = settings.py();
    let always = PyList::empty(py);
    for row in settings.getattr("always")?.try_iter()? {
        let row = row?;
        always.append((
            row.getattr("type")?.getattr("value")?,
            row.getattr("value")?,
            row.getattr("aliases")?,
        ))?;
    }
    let patterns = PyList::empty(py);
    for row in settings.getattr("patterns")?.try_iter()? {
        let row = row?;
        patterns.append((
            row.getattr("name")?,
            row.getattr("regex")?,
            row.getattr("type")?.getattr("value")?,
        ))?;
    }
    let policies = PyDict::new(py);
    for (kind, policy) in settings.getattr("policies")?.cast::<PyDict>()?.iter() {
        policies.set_item(kind.getattr("value")?, policy.getattr("value")?)?;
    }
    let never = py
        .import("builtins")?
        .getattr("sorted")?
        .call1((settings.getattr("never")?,))?;
    let canonical = fields!(py, "always" => always, "never" => never, "patterns" => patterns,
        "policies" => policies, "internal_suffixes" => settings.getattr("internal_suffixes")?);
    let value = encoded(&canonical, true)?;
    Ok(eval_keyed(key, value.extract::<&str>()?.as_bytes()))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(eval_example, m)?)?;
    m.add_function(wrap_pyfunction!(valid_annotation, m)?)?;
    m.add_function(wrap_pyfunction!(gold_examples, m)?)?;
    m.add_function(wrap_pyfunction!(jsonl_examples, m)?)?;
    m.add_function(wrap_pyfunction!(eval_file_label, m)?)?;
    m.add_function(wrap_pyfunction!(eval_fingerprints, m)?)?;
    m.add_function(wrap_pyfunction!(eval_composition, m)?)?;
    m.add_function(wrap_pyfunction!(eval_settings, m)?)?;
    Ok(())
}

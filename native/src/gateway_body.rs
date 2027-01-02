//! Agent request framing. Keep the standard-library codecs for concatenated
//! gzip members and arbitrary precision JSON numbers. Decode only on the agent
//! pool and never allocate the entire uncompressed body before checking limits.
use super::*;
use crate::text::space;
use pyo3::exceptions::{PyEOFError, PyOSError, PyRecursionError, PyUnicodeError};

fn refusal<'py>(py: Python<'py>, status: u16, message: &str) -> PyResult<Obj<'py>> {
    let kind = if status == 413 {
        "request_too_large"
    } else {
        "invalid_request_error"
    };
    let options = PyDict::new(py);
    options.set_item("reason", "body")?;
    access::service_module(py)?.call_method(
        "AgentRefused",
        (status, kind, format!("Cleaner: {message}")),
        Some(&options),
    )
}

fn refused<T>(py: Python<'_>, status: u16, message: &str) -> PyResult<T> {
    Err(PyErr::from_value(refusal(py, status, message)?))
}

#[pyfunction]
fn agent_body_limit(py: Python<'_>, limit: usize) -> PyResult<Obj<'_>> {
    refusal(
        py,
        413,
        &format!("тело запроса больше {} МиБ", limit / (1024 * 1024)),
    )
}

// Build a detached request for the gateway executor. The client /models
// request has no query or body and always uses the Chat Completions protocol.
#[pyfunction]
pub(crate) fn agent_call<'py>(
    request: &Obj<'py>,
    caller: &Obj<'py>,
    protocol: &str,
    path: &str,
    body: Option<&Dict<'py>>,
) -> PyResult<Obj<'py>> {
    let py = request.py();
    let headers = PyDict::new(py);
    headers.call_method1(
        "update",
        (request.getattr("headers")?.call_method0("items")?,),
    )?;
    let query = if body.is_some() {
        request.getattr("url")?.getattr("query")?
    } else {
        text(py, "")
    };
    access::service_module(py)?.call_method1(
        "AgentCall",
        (
            caller.getattr("key")?,
            caller.getattr("user")?,
            protocol,
            path,
            query,
            headers,
            body.cloned().unwrap_or_else(|| PyDict::new(py)),
        ),
    )
}

#[pyfunction]
fn agent_inflate<'py>(
    raw: &Bound<'py, PyBytes>,
    encoding: &str,
    limit: usize,
) -> PyResult<Obj<'py>> {
    let py = raw.py();
    let zlib = py.import("zlib")?;
    let codec_error = zlib.getattr("error")?;
    let bound = limit.checked_add(1).ok_or_else(|| invalid("body limit"))?;
    let oversized = || {
        refused(
            py,
            413,
            &format!(
                "тело запроса после распаковки больше {} МиБ",
                limit / (1024 * 1024)
            ),
        )
    };
    let damaged = || refused(py, 400, "тело запроса не распаковывается");
    if encoding == "gzip" {
        let options = PyDict::new(py);
        options.set_item("fileobj", py.import("io")?.call_method1("BytesIO", (raw,))?)?;
        let stream = py
            .import("gzip")?
            .call_method("GzipFile", (), Some(&options))?;
        let decoded = stream.call_method1("read", (bound,));
        stream.call_method0("close")?;
        return match decoded {
            Ok(out) if out.len()? > limit => oversized(),
            Err(err)
                if err.is_instance_of::<PyOSError>(py)
                    || err.is_instance_of::<PyEOFError>(py)
                    || err.is_instance(py, &codec_error) =>
            {
                damaged()
            }
            result => result,
        };
    }
    // Deflate arrives both with and without a zlib wrapper. Require a whole,
    // single stream: a valid prefix does not validate appended bytes.
    for bits in [15, -15] {
        let decoder = zlib.call_method1("decompressobj", (bits,))?;
        let out = match decoder.call_method1("decompress", (raw, bound)) {
            Ok(out) => out,
            Err(err) if err.is_instance(py, &codec_error) => continue,
            Err(err) => return Err(err),
        };
        if out.len()? > limit || decoder.getattr("unconsumed_tail")?.is_truthy()? {
            return oversized();
        }
        if decoder.getattr("eof")?.is_truthy()? && !decoder.getattr("unused_data")?.is_truthy()? {
            return Ok(out);
        }
    }
    damaged()
}

const INVALID_JSON: &str = "тело запроса — не JSON в UTF-8";

#[pyfunction]
fn agent_validate_json(value: &Obj<'_>, depth: usize) -> PyResult<()> {
    let py = value.py();
    match crate::api::valid_request_strings(value, depth) {
        Ok(true) => Ok(()),
        Ok(false) => refused(
            py,
            400,
            &format!("тело запроса вложено глубже {depth} уровней"),
        ),
        Err(err) if err.is_instance_of::<PyUnicodeError>(py) => refused(py, 400, INVALID_JSON),
        Err(err) => Err(err),
    }
}

#[pyfunction]
fn agent_decode_body<'py>(
    raw: &Bound<'py, PyBytes>,
    encoding: &str,
    limit: usize,
    depth: usize,
) -> PyResult<Obj<'py>> {
    let py = raw.py();
    let decoded = match encoding.trim_matches(space).to_ascii_lowercase().as_str() {
        "" | "identity" => raw.as_any().clone(),
        format @ ("gzip" | "deflate") => agent_inflate(raw, format, limit)?,
        _ => {
            return refused(
                py,
                415,
                "такое сжатие тела не поддерживается — выключите его в агенте или выберите gzip",
            );
        }
    };
    let body = match py.import("json")?.call_method1("loads", (decoded,)) {
        Ok(body) => body,
        Err(err)
            if err.is_instance_of::<PyValueError>(py)
                || err.is_instance_of::<PyRecursionError>(py) =>
        {
            return refused(py, 400, INVALID_JSON);
        }
        Err(err) => return Err(err),
    };
    agent_validate_json(&body, depth)?;
    if !body.is_instance_of::<PyDict>() {
        return refused(py, 400, "тело запроса — не объект JSON");
    }
    Ok(body)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_inflate,
        agent_validate_json,
        agent_decode_body,
        agent_body_limit,
        agent_call
    );
    Ok(())
}

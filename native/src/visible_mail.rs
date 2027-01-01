//! Only decoded Cc and Reply-To headers are added to the visible text.
//! Strip Bcc and attachments before the Docling adapter sees the message.
use super::*;
use pyo3::exceptions::PyLookupError;
use pyo3::types::PyBytes;

pub(super) fn empty(message: &Obj<'_>) -> PyResult<()> {
    for name in [
        "Content-Type",
        "Content-Disposition",
        "Content-Transfer-Encoding",
        "Content-ID",
    ] {
        message.del_item(name)?;
    }
    message.call_method1("set_payload", ("",))?;
    Ok(())
}

#[pyfunction]
pub(crate) fn extract_mail<'py>(
    raw: &Obj<'py>,
    parse: &Obj<'py>,
    convert: &Obj<'py>,
) -> PyResult<Option<(String, usize, bool)>> {
    let py = raw.py();
    let options = PyDict::new(py);
    options.set_item("policy", py.import("email.policy")?.getattr("default")?)?;
    let headers = parse.call((raw,), Some(&options))?;
    let mut lines = vec![];
    for name in ["Cc", "Reply-To"] {
        let values = headers.call_method1("get_all", (name, PyList::empty(py)))?;
        for value in values.try_iter()? {
            lines.push(format!("{name}: {}", value?.str()?.to_str()?));
        }
    }
    let bcc = headers.contains("Bcc")?;
    let mut data = if bcc {
        headers.del_item("Bcc")?;
        headers.call_method0("as_bytes")?
    } else {
        raw.clone()
    };
    let message = parse.call1((&data,))?;
    let Some((count, body, html)) = visible_mail(&message, true)? else {
        return Ok(None);
    };
    // A mixed body can contain both an ordinary text and a separate HTML
    // part. Convert the latter before Docling picks a single preferred type.
    if !html.is_empty() {
        let decode = PyDict::new(py);
        decode.set_item("decode", true)?;
        let charset = PyDict::new(py);
        charset.set_item("charset", "utf-8")?;
        for part in &html {
            let mut payload = part.call_method("get_payload", (), Some(&decode))?;
            if !payload.is_truthy()? {
                payload = PyBytes::new(py, b"").into_any();
            }
            let encoding = part
                .call_method0("get_content_charset")?
                .extract::<Option<String>>()?;
            let encoding = encoding
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("utf-8");
            let content = match payload.call_method1("decode", (encoding, "replace")) {
                Ok(content) => content,
                Err(err) if err.is_instance_of::<PyLookupError>(py) => {
                    payload.call_method1("decode", ("utf-8", "replace"))?
                }
                Err(err) => return Err(err),
            };
            let markdown = convert.call1((content.call_method1("encode", ("utf-8",))?, "html"))?;
            empty(&part)?;
            part.call_method1("set_type", ("text/plain",))?;
            part.call_method("set_payload", (markdown,), Some(&charset))?;
        }
        message.call_method1("set_payload", (body,))?;
        message.call_method1("set_type", ("multipart/mixed",))?;
    }
    if count > 0 || !html.is_empty() {
        data = message.call_method0("as_bytes")?;
    }
    lines.push(convert.call1((data, "eml"))?.extract()?);
    Ok(Some((lines.join("\n"), count, bcc)))
}

#[pyfunction]
fn msg_attachment_count(entries: &Obj<'_>) -> PyResult<usize> {
    let mut count = 0;
    for path in entries.try_iter()? {
        let path = path?;
        if path.len()? == 1
            && path
                .get_item(0)?
                .extract::<&str>()?
                .starts_with("__attach_version1.0_#")
        {
            count += 1;
        }
    }
    Ok(count)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(extract_mail, m)?)?;
    m.add_function(wrap_pyfunction!(msg_attachment_count, m)?)?;
    Ok(())
}

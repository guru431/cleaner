//! Select the extraction path and turn parser output into one upload result.
//! A document is never converted before the package limits have been checked.
use super::*;
use crate::{documents, ingest, tables, visible};
use pyo3::types::PyBytes;

const MISMATCH: &str = "Файл повреждён или его расширение не соответствует содержимому";
const LOCKED: &str = "Файл защищён паролем: снимите защиту и загрузите его снова";

#[pyfunction]
fn upload_kind(suffix: &str, data: &[u8], error: &Obj<'_>) -> PyResult<String> {
    let result = error
        .py()
        .detach(|| documents::kind(suffix.trim_start_matches('.'), data));
    let reason = match result {
        Ok(kind) => return Ok(kind),
        Err("empty") => "Файл пустой",
        Err("legacy") => {
            "Старые форматы Office (.doc, .xls, .ppt) не поддерживаются: сохраните файл как .docx, .xlsx или .pptx"
        }
        Err("locked") => LOCKED,
        Err("mismatch") => MISMATCH,
        Err("rtf") => "Формат файла не поддерживается: RTF сохраните как .docx или .txt",
        Err(_) => "Формат файла не поддерживается",
    };
    Err(PyErr::from_value(error.call1((reason,))?))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn extract_document<'py>(
    owner: &Obj<'py>,
    data: &Bound<'py, PyBytes>,
    suffix: &str,
    progress: &Obj<'py>,
    all: bool,
    encoding: &str,
    csv_raw: bool,
    check: &Obj<'py>,
    office: &Obj<'py>,
    parse_mail: &Obj<'py>,
    msg: &Obj<'py>,
    extracted: &Obj<'py>,
    error: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = owner.py();
    let fail = |reason: &str| Err(PyErr::from_value(error.call1((reason,))?));
    let limit = owner.getattr("max_file_mb")?.extract::<usize>()?;
    if data.as_bytes().len() > limit.saturating_mul(1 << 20) {
        return fail(&format!("Файл больше {limit} МБ"));
    }
    let detected = upload_kind(suffix, data.as_bytes(), error)?;
    let kind = detected.as_str();
    if !encoding.is_empty() && kind != "text" {
        return fail("Кодировку можно выбрать только для текстового файла");
    }
    let properties = PyDict::new(py);
    let result = match kind {
        "pdf" => owner.call_method1("_pdf", (data, progress, all))?,
        "image" => {
            progress.call1((0, 1))?;
            let mime = if data.as_bytes().starts_with(b"\x89PNG\r\n\x1a\n") {
                "image/png"
            } else {
                "image/jpeg"
            };
            let (text, unread): (Obj<'_>, Obj<'_>) =
                owner.call_method1("_page", (data, mime, 1))?.extract()?;
            progress.call1((1, 1))?;
            let pages = if unread.is_truthy()? {
                PyTuple::empty(py)
            } else {
                PyTuple::new(py, [1])?
            };
            extracted.call1((text, kind, 1, pages, unread))?
        }
        "text" => {
            let raw = data.as_bytes();
            let csv_limit = if !csv_raw && suffix == ".csv" {
                Some(
                    py.import("csv")?
                        .call_method0("field_size_limit")?
                        .extract::<usize>()?,
                )
            } else {
                None
            };
            let decoded = py.detach(|| {
                let (s, warning) = ingest::decode(raw, encoding)?;
                let text = csv_limit
                    .and_then(|limit| tables::csv(&s, limit))
                    .unwrap_or(s);
                Ok::<_, &'static str>((text, warning))
            });
            let (text, warning) = match decoded {
                Ok(pair) => pair,
                Err(reason) => return fail(&format!("Формат файла не поддерживается: {reason}")),
            };
            if let Some(flag) = warning {
                properties.set_item(flag, true)?;
            }
            extracted.call((text, kind), Some(&properties))?
        }
        "docx" | "xlsx" | "pptx" => {
            let limit = owner.getattr("max_chars")?;
            let stats = check.call1((data, kind, &limit))?;
            for (i, attr) in [
                "hidden_sheets",
                "images",
                "uncached_formulas",
                "formatted_columns",
            ]
            .iter()
            .enumerate()
            {
                properties.set_item(attr, stats.get_item(i)?)?;
            }
            let convert = owner.getattr("documents")?.getattr("convert")?;
            let (text, omissions): (Obj<'_>, Obj<'_>) =
                office.call1((data, kind, convert, limit))?.extract()?;
            if omissions.is_truthy()? {
                properties.set_item("omissions", omissions)?;
            }
            extracted.call((text, kind), Some(&properties))?
        }
        "eml" => {
            let convert = owner.getattr("documents")?.getattr("convert")?;
            let Some((text, count, bcc)) = visible::extract_mail(data, parse_mail, &convert)?
            else {
                return fail(MISMATCH);
            };
            properties.set_item("omitted_attachments", count)?;
            if bcc {
                let omissions = PyDict::new(py);
                omissions.set_item("bcc", 1)?;
                properties.set_item("omissions", omissions)?;
            }
            extracted.call((text, kind), Some(&properties))?
        }
        "html" | "msg" => {
            let text = owner
                .getattr("documents")?
                .call_method1("convert", (data, kind))?;
            if kind == "msg" {
                properties.set_item("omitted_attachments", msg.call1((data,))?)?;
            }
            extracted.call((text, kind), Some(&properties))?
        }
        _ => return fail("Формат файла не поддерживается"),
    };
    if result
        .getattr("text")?
        .extract::<&str>()?
        .trim_matches(space)
        .is_empty()
    {
        return fail(if result.getattr("uncached_formulas")?.is_truthy()? {
            "В книге нет извлекаемых значений. Пересчитайте формулы, сохраните книгу в Excel и загрузите снова."
        } else if result.getattr("hidden_sheets")?.is_truthy()? {
            "В файле не найден текст. Скрытые листы книги не извлекаются: покажите нужные листы в Excel и загрузите файл снова"
        } else {
            "В файле не найден текст"
        });
    }
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DOCUMENT_MISMATCH", MISMATCH)?;
    m.add("DOCUMENT_LOCKED", LOCKED)?;
    m.add_function(wrap_pyfunction!(upload_kind, m)?)?;
    m.add_function(wrap_pyfunction!(extract_document, m)?)
}

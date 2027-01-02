//! Select the extraction path and turn parser output into one upload result.
//! A document is never converted before the package limits have been checked.
use super::*;
use crate::service::managed;
use crate::{documents, ingest, tables, visible};
use pyo3::types::PyBytes;

pub(super) const MISMATCH: &str = "Файл повреждён или его расширение не соответствует содержимому";
const LOCKED: &str = "Файл защищён паролем: снимите защиту и загрузите его снова";

#[pyfunction]
fn detect_kind(filename: &Obj<'_>, data: &[u8]) -> PyResult<String> {
    let py = filename.py();
    let module = py.import("cleaner.ingest.extract")?;
    upload_kind(
        &extension(&module, filename)?,
        data,
        &module.getattr("ExtractError")?,
    )
}

fn extension(module: &Bound<'_, PyModule>, filename: &Obj<'_>) -> PyResult<String> {
    module
        .call_method1("PurePath", (filename,))?
        .getattr("suffix")?
        .call_method0("lower")?
        .extract()
}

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

#[pyclass(module = "cleaner.ingest.extract", get_all, set_all)]
pub(super) struct Extractor {
    pub(super) documents: Py<PyAny>,
    pub(super) ocr: Py<PyAny>,
    pub(super) max_chars: usize,
    max_file_mb: usize,
}

#[pymethods]
impl Extractor {
    #[new]
    #[pyo3(signature=(documents, ocr, max_chars=500_000, max_file_mb=None))]
    fn new(
        documents: Py<PyAny>,
        ocr: Py<PyAny>,
        max_chars: usize,
        max_file_mb: Option<usize>,
    ) -> Self {
        Self {
            documents,
            ocr,
            max_chars,
            max_file_mb: max_file_mb
                .unwrap_or_else(|| crate::settings::Settings::default().max_file_mb as usize),
        }
    }

    fn _page<'py>(
        &self,
        image: &Obj<'py>,
        mime: &str,
        number: usize,
    ) -> PyResult<(String, Bound<'py, PyTuple>)> {
        let py = image.py();
        let module = py.import("cleaner.ingest.extract")?;
        ocr::image_page(self.ocr.bind(py), image, mime, number, &module)
    }

    #[pyo3(signature=(filename, data, progress=None, ocr_all=false, *, encoding="", csv_raw=false))]
    fn extract<'py>(
        &self,
        filename: &Obj<'py>,
        data: &Bound<'py, PyBytes>,
        progress: Option<&Obj<'py>>,
        ocr_all: bool,
        encoding: &str,
        csv_raw: bool,
    ) -> PyResult<Obj<'py>> {
        let py = data.py();
        let module = py.import("cleaner.ingest.extract")?;
        let suffix = extension(&module, filename)?;
        let extracted = module.getattr("Extracted")?;
        let error = module.getattr("ExtractError")?;
        let documents = self.documents.bind(py);
        let fail = |reason: &str| Err(PyErr::from_value(error.call1((reason,))?));
        let limit = self.max_file_mb;
        if data.as_bytes().len() > limit.saturating_mul(1 << 20) {
            return fail(&format!("Файл больше {limit} МБ"));
        }
        let detected = upload_kind(&suffix, data.as_bytes(), &error)?;
        let kind = detected.as_str();
        if !encoding.is_empty() && kind != "text" {
            return fail("Кодировку можно выбрать только для текстового файла");
        }
        let properties = PyDict::new(py);
        let result = match kind {
            "pdf" => managed(module.call_method1("_open_pdf", (data,))?, |pdf| {
                extract_pdf(self, &module, &pdf, data, ocr_all, progress)
            })?,
            "image" => {
                report(progress, 0, 1)?;
                let mime = if data.as_bytes().starts_with(b"\x89PNG\r\n\x1a\n") {
                    "image/png"
                } else {
                    "image/jpeg"
                };
                let (text, unread) = self._page(data, mime, 1)?;
                report(progress, 1, 1)?;
                let pages = if !unread.is_empty() {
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
                    Err(reason) => {
                        return fail(&format!("Формат файла не поддерживается: {reason}"));
                    }
                };
                if let Some(flag) = warning {
                    properties.set_item(flag, true)?;
                }
                extracted.call((text, kind), Some(&properties))?
            }
            "docx" | "xlsx" | "pptx" => {
                let ((hidden, images, uncached, formatted), manifest) =
                    xml::inspect_package(data, kind, self.max_chars)?;
                properties.set_item("hidden_sheets", hidden)?;
                properties.set_item("images", images)?;
                properties.set_item("uncached_formulas", uncached)?;
                properties.set_item("formatted_columns", formatted)?;
                let convert = documents.getattr("convert")?;
                let (text, omissions) =
                    docling::checked_content(data, kind, &convert, self.max_chars, manifest)?;
                if omissions.is_truthy()? {
                    properties.set_item("omissions", omissions)?;
                }
                extracted.call((text, kind), Some(&properties))?
            }
            "eml" => {
                let convert = documents.getattr("convert")?;
                let parse_mail = module.getattr("message_from_bytes")?;
                let Some((text, count, bcc)) = visible::extract_mail(data, &parse_mail, &convert)?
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
                let text = documents.call_method1("convert", (data, kind))?;
                if kind == "msg" {
                    properties.set_item(
                        "omitted_attachments",
                        module.call_method1("_msg_attachment_count", (data,))?,
                    )?;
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
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DOCUMENT_MISMATCH", MISMATCH)?;
    m.add("DOCUMENT_LOCKED", LOCKED)?;
    m.add_function(wrap_pyfunction!(detect_kind, m)?)?;
    m.add_class::<Extractor>()
}

//! Docling is loaded on demand by the locked Python adapter. The converter
//! receives only a synthetic filename, and its diagnostic details never
//! become user-facing errors or service log entries.
use super::{Dict, Obj, pages::export_pages};
use crate::service::fields;
use pyo3::{
    exceptions::PyException,
    prelude::*,
    types::{PyDict, PySet},
};

const INVALID: &str = "Файл повреждён или его не удалось разобрать";

#[pyfunction]
fn docling_document<'py>(
    data: &Obj<'py>,
    kind: &str,
    converter: &Obj<'py>,
    stream: &Obj<'py>,
    log: &Obj<'py>,
    error: &Obj<'py>,
) -> PyResult<Obj<'py>> {
    let py = data.py();
    let buffer = py.import("io")?.call_method1("BytesIO", (data,))?;
    let input = stream.call(
        (),
        Some(&fields!(py, "name"=>format!("document.{kind}"), "stream"=>buffer)),
    )?;
    let result = match converter.call_method1("convert", (input,)) {
        Err(err) if err.is_instance_of::<PyException>(py) => {
            let name = err.get_type(py).getattr("__name__")?;
            log.call_method1("error", ("разбор документа %s: %s", kind, name))?;
            return Err(PyErr::from_value(error.call1((INVALID,))?));
        }
        result => result?,
    };
    let status = result.getattr("status")?;
    let status = if status.hasattr("value")? {
        status.getattr("value")?
    } else {
        status
    };
    if status.eq("partial_success")? {
        return Err(PyErr::from_value(error.call1((
            "Документ извлечён не полностью: загрузите исправленный файл или отдельные части",
        ))?));
    }
    if !status.eq("success")? {
        return Err(PyErr::from_value(error.call1((INVALID,))?));
    }
    result.getattr("document")
}

fn content_layers(py: Python<'_>) -> PyResult<Bound<'_, PySet>> {
    // Headers and footers in Office and PDF can land in either Docling
    // layer depending on the page renderer.
    let layer = py
        .import("docling_core.types.doc")?
        .getattr("ContentLayer")?;
    PySet::new(py, [layer.getattr("BODY")?, layer.getattr("FURNITURE")?])
}

fn markdown_options(py: Python<'_>) -> PyResult<Dict<'_>> {
    Ok(fields!(py,"escape_html"=>false,"escape_underscores"=>false,"image_placeholder"=>""))
}

#[pyfunction]
fn docling_markdown<'py>(document: &Obj<'py>, kind: &str) -> PyResult<Obj<'py>> {
    let options = markdown_options(document.py())?;
    if matches!(kind, "docx" | "pptx") {
        options.set_item("included_content_layers", content_layers(document.py())?)?;
    }
    document.call_method("export_to_markdown", (), Some(&options))
}

#[pyfunction]
fn docling_pages<'py>(
    document: &Obj<'py>,
    pages: Vec<usize>,
    ocr: Vec<usize>,
) -> PyResult<Dict<'py>> {
    let py = document.py();
    let options = fields!(py, "included_content_layers"=>content_layers(py)?);
    let items = document.call_method("iterate_items", (), Some(&options))?;
    options.update(markdown_options(py)?.as_mapping())?;
    let text = py.import("docling_core.types.doc")?.getattr("TextItem")?;
    export_pages(pages, ocr, &items, &text, |page| {
        options.set_item("page_no", page)?;
        document.call_method("export_to_markdown", (), Some(&options))
    })
}

// External readers only open in-memory objects. Always use the original
// package when there is nothing to hide, avoiding an extra conversion.
#[pyfunction]
#[pyo3(signature=(data, kind, convert, max_chars=500_000))]
fn office_content<'py>(
    data: &Obj<'py>,
    kind: &str,
    convert: &Obj<'py>,
    max_chars: usize,
) -> PyResult<(Obj<'py>, Dict<'py>)> {
    let manifest = crate::service::managed(super::xml::zip_file(data)?, |package| {
        super::xml::has_manifest(&package)
    })?;
    checked_content(data, kind, convert, max_chars, manifest)
}

pub(super) fn checked_content<'py>(
    data: &Obj<'py>,
    kind: &str,
    convert: &Obj<'py>,
    max_chars: usize,
    has_manifest: bool,
) -> PyResult<(Obj<'py>, Dict<'py>)> {
    let py = data.py();
    let omissions = PyDict::new(py);
    if !has_manifest {
        return Ok((convert.call1((data, kind))?, omissions));
    }
    let readers = py.import("cleaner.ingest.visible")?;
    let error = py
        .import("cleaner.ingest.extract")?
        .getattr("ExtractError")?;
    let prepare = || {
        let doc = match kind {
            "xlsx" => return readers.call_method1("_workbook", (data, &omissions, max_chars)),
            "docx" => readers.call_method1("_word", (data, &omissions))?,
            _ => readers.call_method1("_slides", (data, &omissions))?,
        };
        if omissions.is_empty() {
            return Ok(data.clone());
        }
        let stream = py.import("io")?.call_method0("BytesIO")?;
        doc.call_method1("save", (&stream,))?;
        stream.call_method0("getvalue")
    };
    let source = match prepare() {
        Err(err) if err.is_instance_of::<PyException>(py) && !err.is_instance(py, &error) => {
            return Err(PyErr::from_value(error.call1((INVALID,))?));
        }
        result => result?,
    };
    let text = if kind == "xlsx" {
        source
    } else {
        convert.call1((source, kind))?
    };
    Ok((text, omissions))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(docling_document, m)?)?;
    m.add_function(wrap_pyfunction!(docling_markdown, m)?)?;
    m.add_function(wrap_pyfunction!(docling_pages, m)?)?;
    m.add_function(wrap_pyfunction!(office_content, m)?)
}

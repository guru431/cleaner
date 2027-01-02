//! Streaming adapters over zipfile, Expat, openpyxl and the OCR client.
//! The client and file handles never leave the application.
use crate::{
    documents::{assemble, plan},
    tables,
    text::space,
};
use pyo3::{
    prelude::*,
    types::{PyDict, PyFloat, PyInt, PyList, PyTuple},
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

type Obj<'py> = Bound<'py, PyAny>;
type Dict<'py> = Bound<'py, PyDict>;

#[pyfunction]
fn csv_table(py: Python<'_>, text: &str, limit: usize) -> Option<String> {
    py.detach(|| tables::csv(text, limit))
}

fn hidden(dim: &Obj<'_>, key: &str) -> PyResult<bool> {
    let v = dim.call_method1("get", ("hidden",))?;
    Ok(v.eq("true")?
        || v.eq("1")?
        || dim
            .py()
            .get_type::<PyFloat>()
            .call1((dim.call_method1("get", (key, 1))?,))?
            .eq(0)?)
}

#[pyfunction]
fn visible_sheet(
    parser: &Obj<'_>,
    title: &str,
    limit: usize,
) -> PyResult<Option<(String, usize, usize)>> {
    let mut sheet = tables::Sheet::default();
    let int = parser.py().get_type::<PyInt>();
    for (i, row) in parser.call_method0("parse")?.try_iter()?.enumerate() {
        let (r, cells) = row?.extract::<(u64, Bound<'_, PyList>)>()?;
        if i == 0 {
            for dim in parser
                .getattr("column_dimensions")?
                .call_method0("values")?
                .try_iter()?
            {
                let dim = dim?;
                if hidden(&dim, "width")? {
                    let start = int.call1((dim.get_item("min")?,))?.extract::<i64>()?;
                    let end = int
                        .call1((dim.call_method1("get", ("max", start))?,))?
                        .extract::<i64>()?;
                    sheet.hide(start, end);
                }
            }
        }
        let dim = parser
            .getattr("row_dimensions")?
            .call_method1("get", (r.to_string(), PyDict::new(parser.py())))?;
        let zero = parser.hasattr("sheet_format")? && {
            let format = parser.getattr("sheet_format")?;
            format.hasattr("zeroHeight")? && format.getattr("zeroHeight")?.is_truthy()?
        };
        let custom = dim.call_method1("get", ("customHeight",))?;
        let skip = hidden(&dim, "ht")?
            || zero && !dim.contains("ht")? && !custom.eq("1")? && !custom.eq("true")?;
        for cell in cells {
            let value = cell.get_item("value")?;
            if !value.is_none() {
                let c = cell.get_item("column")?.extract()?;
                if sheet.visible(r, c, skip) && !sheet.add(r, c, value.str()?.extract()?, limit) {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(parser.py().detach(|| sheet.finish(title))))
}

// Both the size preflight and the Expat passes use bounded reads. Let
// zipfile check the CRC and always close the handle, even on early exit.
fn stream_part<'py>(
    package: &Obj<'py>,
    part: &Obj<'py>,
    mut consume: impl FnMut(&Obj<'py>) -> PyResult<bool>,
) -> PyResult<()> {
    let stream = package.call_method1("open", (part,))?;
    let result = (|| {
        loop {
            let chunk = stream.call_method1("read", (1 << 20,))?;
            if !chunk.is_truthy()? || !consume(&chunk)? {
                return Ok(());
            }
        }
    })();
    stream.call_method0("close")?;
    result
}

fn check_package(
    parts: &Bound<'_, PyList>,
    package: &Obj<'_>,
    path: &Obj<'_>,
    pictures: HashSet<String>,
    unpacked_limit: u64,
    markup_limit: u64,
) -> PyResult<(usize, HashSet<String>, &'static str)> {
    let mut markup = HashSet::new();
    let mut size = 0u64;
    let mut images = 0;
    for part in parts {
        size = size.saturating_add(part.getattr("file_size")?.extract::<u64>()?);
        if size > unpacked_limit {
            return Ok((0, markup, "size"));
        }
        let name = part.getattr("filename")?;
        let name = name.extract::<&str>()?;
        if (name.starts_with("media/") || name.contains("/media/"))
            && pictures.contains(
                &path
                    .call1((name,))?
                    .getattr("suffix")?
                    .extract::<&str>()?
                    .trim_start_matches('.')
                    .to_lowercase(),
            )
        {
            images += 1;
        }
    }
    let mut markup_size = 0u64;
    let copy = package.py().import("copy")?.getattr("copy")?;
    for part in parts {
        if !matches!(part.getattr("compress_type")?.extract::<u16>()?, 0 | 8) {
            return Ok((0, markup, "mismatch"));
        }
        let declared = part.getattr("file_size")?.extract::<u64>()?;
        let mut size = 0u64;
        let mut seen = false;
        // Permit one byte beyond the directory entry to expose an
        // understated length. Do not modify the original ZipInfo.
        let bounded = copy.call1((&part,))?;
        bounded.setattr("file_size", declared.saturating_add(1))?;
        stream_part(package, &bounded, |chunk| {
            let data = chunk.extract::<&[u8]>()?;
            if !seen
                && let Some(byte) = data.iter().find(|&&c| {
                    !matches!(
                        c,
                        0 | 0xef | 0xbb | 0xbf | 0xff | 0xfe | b' ' | b'\t' | b'\r' | b'\n'
                    )
                })
            {
                seen = true;
                if *byte == b'<' {
                    markup.insert(part.getattr("filename")?.extract::<String>()?);
                    markup_size = markup_size.saturating_add(declared);
                }
            }
            size = size.saturating_add(data.len() as u64);
            Ok(size <= declared && markup_size <= markup_limit)
        })?;
        if markup_size > markup_limit {
            return Ok((0, markup, "markup"));
        }
        if size != declared {
            return Ok((0, markup, "mismatch"));
        }
    }
    Ok((images, markup, ""))
}

#[pyfunction]
fn hidden_worksheets(
    rows: Vec<Dict<'_>>,
    rels: HashMap<String, String>,
) -> PyResult<HashSet<String>> {
    let mut visible = HashSet::new();
    let mut hidden = HashSet::new();
    for row in rows {
        for (attr, value) in row.iter() {
            if attr.extract::<&str>()?.ends_with(" id") {
                if let Some(target) = rels.get(value.extract::<&str>()?) {
                    if row
                        .call_method1("get", ("state", "visible"))?
                        .eq("visible")?
                    {
                        visible.insert(target);
                    } else {
                        hidden.insert(target);
                    }
                }
                break;
            }
        }
    }
    Ok(hidden.difference(&visible).map(|s| (*s).clone()).collect())
}

#[pyclass(module = "_cleaner_core")]
struct NumberStyles {
    formats: HashMap<String, String>,
    cells: Vec<String>,
    reading: bool,
}

#[pymethods]
impl NumberStyles {
    #[new]
    fn new(formats: HashMap<String, String>) -> Self {
        Self {
            formats,
            cells: vec![],
            reading: false,
        }
    }
    fn start(&mut self, name: &str, attrs: HashMap<String, String>) {
        match name.rsplit(':').next() {
            Some("numFmt") if attrs.contains_key("numFmtId") => {
                self.formats.insert(
                    attrs["numFmtId"].clone(),
                    attrs.get("formatCode").cloned().unwrap_or_default(),
                );
            }
            Some("cellXfs") => self.reading = true,
            Some("xf") if self.reading => self
                .cells
                .push(attrs.get("numFmtId").cloned().unwrap_or_else(|| "0".into())),
            _ => {}
        }
    }
    fn end(&mut self, name: &str) {
        if name.rsplit(':').next() == Some("cellXfs") {
            self.reading = false;
        }
    }
    fn changed(&self) -> HashSet<String> {
        static LITERALS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""[^"]*"|\\."#).unwrap());
        static ZEROS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|;|\])00").unwrap());
        let keys: HashSet<_> = self
            .formats
            .iter()
            .filter_map(|(id, code)| {
                let bare = LITERALS.replace_all(code, "");
                (bare.contains('%') || ZEROS.is_match(&bare)).then_some(id)
            })
            .collect();
        self.cells
            .iter()
            .enumerate()
            .filter(|(_, key)| keys.contains(key))
            .map(|(i, _)| i.to_string())
            .collect()
    }
}

fn page_len(raw: &str) -> usize {
    let trimmed = raw.trim_matches(space);
    trimmed.chars().count() - trimmed.matches("\r\n").count()
}

#[derive(Default)]
struct Pdf {
    pages: Vec<String>,
    length: usize,
    nonempty: usize,
    ocr: Vec<usize>,
    unread: Vec<usize>,
    doubtful: Vec<usize>,
    failed: Vec<usize>,
    conflicts: Vec<usize>,
}

impl Pdf {
    // Replace a page's contribution in constant time relative to the other
    // pages. No more rescanning every previous page after each OCR result.
    fn set(&mut self, number: usize, value: String, limit: usize) -> bool {
        let Some(slot) = number.checked_sub(1).and_then(|n| self.pages.get_mut(n)) else {
            return false;
        };
        let old = page_len(slot);
        let new = page_len(&value);
        self.length = self.length - old + new;
        self.nonempty = self.nonempty - usize::from(old > 0) + usize::from(new > 0);
        *slot = value;
        self.length + self.nonempty.saturating_sub(1) * 2 <= limit
    }
}

fn report(progress: Option<&Obj<'_>>, done: usize, total: usize) -> PyResult<()> {
    if let Some(callback) = progress {
        callback.call1((done, total))?;
    }
    Ok(())
}

fn extract_pdf<'py>(
    owner: &intake::Extractor,
    module: &Bound<'py, PyModule>,
    document: &Obj<'py>,
    data: &Obj<'py>,
    all: bool,
    progress: Option<&Obj<'py>>,
) -> PyResult<Obj<'py>> {
    let py = data.py();
    let max_chars = owner.max_chars;
    let found = pages::scan(document)?;
    let error = module.getattr("ExtractError")?;
    let errors = ocr::errors(module)?;
    let recognize = owner.ocr.bind(py);
    let (text_pages, ocr_pages, chars) = plan(&found, all);
    let oversize = || -> PyResult<Obj<'py>> {
        let reason = module
            .getattr("_PDF_TOO_LONG")?
            .call_method1("format", (max_chars,))?;
        Err(PyErr::from_value(error.call1((reason,))?))
    };
    if chars > max_chars {
        return oversize();
    }
    let mut pdf = Pdf {
        pages: vec![String::new(); found.len()],
        ..Default::default()
    };
    if !text_pages.is_empty() {
        let options = PyDict::new(py);
        options.set_item("ocr_pages", &ocr_pages)?;
        let values = owner
            .documents
            .bind(py)
            .call_method("pdf_pages", (data, text_pages), Some(&options))?
            .cast_into::<PyDict>()?;
        for (n, value) in values.iter() {
            if !pdf.set(n.extract()?, value.extract()?, max_chars) {
                return oversize();
            }
        }
    }
    let mut refused = None;
    let mut down = false;
    for (done, &number) in ocr_pages.iter().enumerate() {
        report(progress, done, ocr_pages.len())?;
        let (kind, image, _) = found[number - 1];
        let layer = &pdf.pages[number - 1];
        let scan = kind == "scan" && layer.trim_matches(space).is_empty();
        if down && !scan {
            pdf.doubtful.push(number);
            continue;
        }
        use ocr::Recognition;
        let result = ocr::recognize(
            recognize,
            &module.call_method1("_render", (document, number))?,
            "image/png",
            &errors,
        )?;
        let value = match result {
            Recognition::Text(s) if scan => s,
            Recognition::Text(s) => {
                let (text, conflict) = ocr::pdf_reconcile(py, &s, layer)?;
                if conflict {
                    pdf.conflicts.push(number);
                }
                text
            }
            Recognition::Empty => {
                if scan {
                    pdf.unread.push(number);
                } else if image {
                    pdf.doubtful.push(number);
                }
                continue;
            }
            Recognition::Refused(reason) if scan => {
                pdf.failed.push(number);
                refused.get_or_insert(reason);
                continue;
            }
            Recognition::Down(reason) if scan => {
                return Err(PyErr::from_value(error.call1((reason,))?));
            }
            Recognition::Refused(_) | Recognition::Down(_) => {
                down = matches!(result, Recognition::Down(_));
                pdf.doubtful.push(number);
                continue;
            }
        };
        if !pdf.set(number, value, max_chars) {
            return oversize();
        }
        pdf.ocr.push(number);
    }
    if !ocr_pages.is_empty() {
        report(progress, ocr_pages.len(), ocr_pages.len())?;
    }
    let (text, bounds) = py.detach(|| assemble(&pdf.pages));
    if text.is_empty()
        && let Some(reason) = refused
    {
        return Err(PyErr::from_value(error.call1((reason,))?));
    }
    let kwargs = PyDict::new(py);
    for (key, values) in [
        ("ocr_pages", pdf.ocr),
        ("unread_pages", pdf.unread),
        ("doubtful_pages", pdf.doubtful),
        ("failed_pages", pdf.failed),
        ("numeric_conflicts", pdf.conflicts),
    ] {
        kwargs.set_item(key, PyTuple::new(py, values)?)?;
    }
    kwargs.set_item("page_bounds", PyTuple::new(py, bounds)?)?;
    module.call_method("Extracted", (text, "pdf", found.len()), Some(&kwargs))
}

#[path = "document_docling.rs"]
mod docling;

#[path = "document_xml.rs"]
mod xml;

#[path = "document_pages.rs"]
mod pages;

#[path = "document_ocr.rs"]
mod ocr;

#[path = "document_office.rs"]
mod office;

#[path = "document_intake.rs"]
mod intake;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    docling::register(m)?;
    xml::register(m)?;
    intake::register(m)?;
    office::register(m)?;
    ocr::register(m)?;
    pages::register(m)?;
    m.add_function(wrap_pyfunction!(csv_table, m)?)?;
    m.add_function(wrap_pyfunction!(visible_sheet, m)?)?;
    m.add_function(wrap_pyfunction!(hidden_worksheets, m)?)?;
    m.add_class::<NumberStyles>()?;
    Ok(())
}

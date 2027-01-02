//! Page geometry, OCR selection and splitting Docling items by physical page.
//! The caller holds PDFium’s lock while Rust inspects and closes each page.
use super::*;
use crate::{documents::classify, service::fields};
use pyo3::types::PySlice;
use std::collections::BTreeSet;

type Rect = (f64, f64, f64, f64);
type PageKind = (&'static str, bool, usize);
const OCR_SIDE: usize = 12_000;
const PDF_FORM_DEPTH: usize = 8;
// Large scans can contain a digital header. Count only characters over
// the image itself. A full A4 page needs about 335 such characters.
const IMAGE_SHARE: f64 = 0.3;
const LAYER_AREA: f64 = 1500.0;

#[pyfunction]
fn pdf_scale(width: f64, height: f64, dpi: f64) -> f64 {
    (dpi / 72.0)
        .min(OCR_SIDE as f64 / width.max(height).max(1.0))
        .min((36_000_000.0 / (width * height).max(1.0)).sqrt())
}

// PDFium reports a nested image in form coordinates. Compose the parent
// matrices in order, then clip to the normalized page crop box.
fn image_bounds(image: &Obj<'_>, page: Rect, pdf_error: &Obj<'_>) -> PyResult<Option<Rect>> {
    let mut bounds: Rect = match image.call_method0("get_bounds") {
        Ok(bounds) => bounds.extract()?,
        Err(err) if err.is_instance(image.py(), pdf_error) => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut form = image.getattr("container")?;
    while !form.is_none() {
        bounds = form
            .call_method0("get_matrix")?
            .call_method1("on_rect", bounds)?
            .extract()?;
        form = form.getattr("container")?;
    }
    let clipped = (
        bounds.0.max(page.0),
        bounds.1.max(page.1),
        bounds.2.min(page.2),
        bounds.3.min(page.3),
    );
    Ok((clipped.2 > clipped.0 && clipped.3 > clipped.1).then_some(clipped))
}

#[pyfunction]
fn pdf_kinds(
    pdf: &Obj<'_>,
    binding: &Obj<'_>,
    pdf_error: &Obj<'_>,
    error: &Obj<'_>,
    depth: usize,
    limits: (f64, f64, f64),
) -> PyResult<Vec<PageKind>> {
    let py = pdf.py();
    let form_type = binding.getattr("FPDF_PAGEOBJ_FORM")?.extract::<i32>()?;
    let image_type = binding.getattr("FPDF_PAGEOBJ_IMAGE")?.extract::<i32>()?;
    let options = fields!(py, "filter"=>vec![image_type,form_type],"max_depth"=>depth);
    let mut pages = Vec::with_capacity(pdf.len()?);
    for n in 0..pdf.len()? {
        let page = pdf.get_item(n)?;
        let result = inspect(
            &page, binding, &options, form_type, pdf_error, error, limits,
        );
        page.call_method0("close")?;
        pages.push(result?);
    }
    Ok(pages)
}

fn inspect(
    page: &Obj<'_>,
    binding: &Obj<'_>,
    options: &Dict<'_>,
    form_type: i32,
    pdf_error: &Obj<'_>,
    error: &Obj<'_>,
    limits: (f64, f64, f64),
) -> PyResult<(&'static str, bool, usize)> {
    let textpage = page.call_method0("get_textpage")?;
    let result = (|| {
        let (side, share, layer_area) = limits;
        let depth = options.as_any().get_item("max_depth")?.extract::<usize>()?;
        let objects = page.call_method("get_objects", (), Some(options))?;
        let (width, height): (f64, f64) = page.call_method0("get_size")?.extract()?;
        if !(0.0 < width
            && width <= side / 2.0
            && 0.0 < height
            && height <= side / 2.0
            && width * height <= 25_000_000.0)
        {
            return Err(PyErr::from_value(
                error.call1(("Превышен размер страницы PDF",))?,
            ));
        }
        let text = textpage.call_method0("get_text_range")?;
        let (x1, y1, x2, y2): Rect = page.call_method0("get_bbox")?.extract()?;
        let crop = (x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2));
        let mut found = false;
        let mut truncated = false;
        let mut boxes = vec![];
        for image in objects.try_iter()? {
            let image = image?;
            if image.getattr("type")?.eq(form_type)? {
                truncated |= image.getattr("level")?.eq(depth.saturating_sub(1))?;
            } else {
                found = true;
                if let Some(bounds) = image_bounds(&image, crop, pdf_error)? {
                    boxes.push(bounds);
                }
            }
        }
        let (chars, area) = classify(text.extract()?, crop, &boxes, found, truncated, share);
        let kind = if area < 0.0 {
            if chars == 0 { "scan" } else { "mixed" }
        } else if area == 0.0 {
            "text"
        } else {
            let mut inside = 0usize;
            let py = page.py();
            let double = py.import("ctypes")?.getattr("c_double")?;
            let (left, right, bottom, top) = (
                double.call0()?,
                double.call0()?,
                double.call0()?,
                double.call0()?,
            );
            let unicode = binding.getattr("FPDFText_GetUnicode")?;
            let bounds = binding.getattr("FPDFText_GetCharBox")?;
            for i in 0..textpage.call_method0("count_chars")?.extract::<usize>()? {
                let code = unicode.call1((&textpage, i))?.extract::<u32>()?;
                if !(1..=0x10ffff).contains(&code) || char::from_u32(code).is_some_and(space) {
                    continue;
                }
                // PDFium expects left/right/bottom/top, unlike the page rectangles.
                if !bounds
                    .call1((&textpage, i, &left, &right, &bottom, &top))?
                    .is_truthy()?
                {
                    continue;
                }
                let coord = |p: &Obj<'_>| p.getattr("value")?.extract::<f64>();
                let (left, bottom, right, top) =
                    (coord(&left)?, coord(&bottom)?, coord(&right)?, coord(&top)?);
                let x = (left + right) / 2.0;
                let y = (bottom + top) / 2.0;
                if boxes
                    .iter()
                    .any(|&(l, b, r, t)| l <= x && x <= r && b <= y && y <= t)
                {
                    inside += 1;
                    if inside as f64 * layer_area >= area {
                        break;
                    }
                }
            }
            if inside as f64 * layer_area >= area {
                "text"
            } else {
                "mixed"
            }
        };
        Ok((kind, found || truncated, chars))
    })();
    textpage.call_method0("close")?;
    result
}

#[pyclass(frozen, eq, hash, get_all, module = "cleaner.ingest.extract")]
#[derive(PartialEq, Eq, Hash)]
struct PdfEstimate {
    pages: usize,
    ocr_pages: usize,
    layer_chars: usize,
}

#[pymethods]
impl PdfEstimate {
    #[new]
    fn new(pages: usize, ocr_pages: usize, layer_chars: usize) -> Self {
        Self {
            pages,
            ocr_pages,
            layer_chars,
        }
    }

    #[getter]
    fn minutes(&self) -> u128 {
        (self.ocr_pages as u128 * 72).div_ceil(60)
    }

    fn summary(&self) -> String {
        let mut text = format!("страниц {}", self.pages);
        if self.ocr_pages > 0 {
            text.push_str(&format!(
                ", из них сканов {}, ≈{} мин распознавания",
                self.ocr_pages,
                self.minutes()
            ));
        }
        text
    }

    fn check(&self, py: Python<'_>, max_chars: usize) -> PyResult<()> {
        if self.layer_chars > max_chars {
            let module = py.import("cleaner.ingest.extract")?;
            let reason = module
                .getattr("_PDF_TOO_LONG")?
                .call_method1("format", (max_chars,))?;
            return Err(PyErr::from_value(
                module.getattr("ExtractError")?.call1((reason,))?,
            ));
        }
        Ok(())
    }
}

pub(super) fn scan(pdf: &Obj<'_>) -> PyResult<Vec<PageKind>> {
    let py = pdf.py();
    // Same lock as Docling's PDFium backend. Never hold it while waiting
    // for the converter or a recognition response.
    let lock = py
        .import("docling.utils.locks")?
        .getattr("pypdfium2_lock")?;
    let binding = py.import("pypdfium2.raw")?;
    let failure = py.import("pypdfium2")?.getattr("PdfiumError")?;
    let error = py
        .import("cleaner.ingest.extract")?
        .getattr("ExtractError")?;
    crate::service::managed(lock, |_| {
        pdf_kinds(
            pdf,
            &binding,
            &failure,
            &error,
            PDF_FORM_DEPTH,
            (OCR_SIDE as f64, IMAGE_SHARE, LAYER_AREA),
        )
    })
}

#[pyfunction]
#[pyo3(signature=(data, pdf=None))]
fn page_kinds(data: &Obj<'_>, pdf: Option<&Obj<'_>>) -> PyResult<Vec<PageKind>> {
    if let Some(pdf) = pdf {
        return scan(pdf);
    }
    let opened = data
        .py()
        .import("cleaner.ingest.extract")?
        .call_method1("_open_pdf", (data,))?;
    crate::service::managed(opened, |doc| scan(&doc))
}

#[pyfunction]
#[pyo3(signature=(data, ocr_all=false))]
fn estimate_pdf(data: &Obj<'_>, ocr_all: bool) -> PyResult<PdfEstimate> {
    let found = page_kinds(data, None)?;
    let (_, ocr, chars) = plan(&found, ocr_all);
    Ok(PdfEstimate::new(found.len(), ocr.len(), chars))
}

struct Continuation<'py> {
    item: Obj<'py>,
    text: Obj<'py>,
    provenance: Bound<'py, PyList>,
}

impl<'py> Continuation<'py> {
    fn show(&self, page: usize) -> PyResult<()> {
        let py = self.item.py();
        let refs = PyList::empty(py);
        let mut parts = vec![];
        for entry in self.provenance.iter() {
            if entry.getattr("page_no")?.eq(page)? {
                let (start, end) = entry.getattr("charspan")?.extract::<(isize, isize)>()?;
                parts.push(
                    self.text
                        .get_item(PySlice::new(py, start, end, 1))?
                        .extract::<String>()?,
                );
                refs.append(entry)?;
            }
        }
        // An empty provenance list is not accepted by all Docling versions.
        if refs.is_empty() {
            refs.append(self.provenance.get_item(0)?)?;
        }
        self.item.setattr("prov", refs)?;
        self.item.setattr("text", parts.join(" "))
    }
}

#[pyfunction]
fn pdf_export<'py>(
    pages: Vec<usize>,
    ocr: Vec<usize>,
    items: &Obj<'py>,
    text_item: &Obj<'py>,
    export: &Obj<'py>,
) -> PyResult<Dict<'py>> {
    export_pages(pages, ocr, items, text_item, |page| export.call1((page,)))
}

pub(super) fn export_pages<'py>(
    pages: Vec<usize>,
    ocr: Vec<usize>,
    items: &Obj<'py>,
    text_item: &Obj<'py>,
    export: impl Fn(usize) -> PyResult<Obj<'py>>,
) -> PyResult<Dict<'py>> {
    let mut selected: BTreeSet<usize> = pages.into_iter().collect();
    let ocr: HashSet<_> = ocr.into_iter().collect();
    let mut splits = vec![];
    if !ocr.is_empty() {
        'items: for pair in items.try_iter()? {
            let item = pair?.get_item(0)?;
            if !item.is_instance(text_item)? || !item.getattr("prov")?.is_truthy()? {
                continue;
            }
            let provenance = item.getattr("prov")?.cast_into::<PyList>()?;
            let mut referenced = HashSet::new();
            for entry in provenance.iter() {
                referenced.insert(entry.getattr("page_no")?.extract::<usize>()?);
            }
            if referenced.len() < 2 || referenced.is_disjoint(&ocr) {
                continue;
            }
            let text = item.getattr("text")?;
            let len = text.len()?;
            for entry in provenance.iter() {
                let Ok((start, end)) = entry.getattr("charspan")?.extract::<(usize, usize)>()
                else {
                    continue 'items;
                };
                if start >= end || end > len {
                    continue 'items;
                }
            }
            splits.push(Continuation {
                item,
                text,
                provenance,
            });
            selected.extend(referenced);
        }
    }
    let out = PyDict::new(items.py());
    for page in selected {
        for split in &splits {
            split.show(page)?;
        }
        out.set_item(page, export(page)?)?;
    }
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PdfEstimate>()?;
    m.add_function(wrap_pyfunction!(pdf_kinds, m)?)?;
    m.add_function(wrap_pyfunction!(page_kinds, m)?)?;
    m.add_function(wrap_pyfunction!(estimate_pdf, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_scale, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_export, m)?)?;
    Ok(())
}

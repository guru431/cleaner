//! Page geometry, OCR selection and splitting Docling items by physical page.
//! The caller owns PDFium's lock, page lifetimes and the rendering backend.
use super::*;
use crate::documents::classify;
use pyo3::types::PySlice;
use std::collections::BTreeSet;

type Rect = (f64, f64, f64, f64);

#[pyfunction]
fn pdf_scale(width: f64, height: f64, dpi: f64, side: f64) -> f64 {
    (dpi / 72.0)
        .min(side / width.max(height).max(1.0))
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
#[allow(clippy::too_many_arguments)]
fn pdf_kind(
    page: &Obj<'_>,
    textpage: &Obj<'_>,
    objects: &Obj<'_>,
    glyphs: &Obj<'_>,
    form_type: i32,
    depth: usize,
    pdf_error: &Obj<'_>,
    error: &Obj<'_>,
    side: f64,
    share: f64,
    layer_area: f64,
) -> PyResult<(&'static str, bool, usize)> {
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
        for glyph in glyphs.try_iter()? {
            let (left, bottom, right, top): Rect = glyph?.extract()?;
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
    let out = PyDict::new(export.py());
    for page in selected {
        for split in &splits {
            split.show(page)?;
        }
        out.set_item(page, export.call1((page,))?)?;
    }
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(pdf_kind, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_scale, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_export, m)?)?;
    Ok(())
}

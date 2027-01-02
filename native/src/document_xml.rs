//! Expat callbacks and preflight limits for a single Office package. The
//! stream adapter owns opening and closing ZipExtFile and stops reading as
//! soon as the accumulated estimate rules out further processing.
use super::{
    Dict, NumberStyles, Obj, check_package,
    office::{office_hidden, office_parts},
    stream_part,
};
use crate::{office::OfficeScan, service::fields};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use std::collections::{HashMap, HashSet};

type Limits = (usize, u64, u64);

#[pyclass(module = "_cleaner_core")]
struct OfficeReader {
    #[pyo3(get)]
    scan: Py<OfficeScan>,
    buffer: bool,
    limits: Limits,
}

fn parser(py: Python<'_>, namespaces: bool) -> PyResult<Obj<'_>> {
    let expat = py.import("xml.parsers.expat")?;
    if namespaces {
        expat.call_method(
            "ParserCreate",
            (),
            Some(&fields!(py, "namespace_separator"=>" ")),
        )
    } else {
        expat.call_method0("ParserCreate")
    }
}

// This pass only estimates size and structure. An unrelated or unreadable
// part ends its own scan. ExtractError (e.g. invalid worksheet bounds) and
// unexpected failures must still abort the upload.
fn parse(
    package: &Obj<'_>,
    part: &Obj<'_>,
    xml: &Obj<'_>,
    full: impl Fn() -> bool,
) -> PyResult<()> {
    use pyo3::exceptions::{
        PyEOFError, PyNotImplementedError, PyOverflowError, PyRuntimeError, PyValueError,
    };

    if full() {
        return Ok(());
    }
    let py = package.py();
    let result = stream_part(package, part, |chunk| {
        xml.call_method1("Parse", (chunk, false))?;
        Ok(!full())
    });
    if let Err(err) = result {
        if err.is_instance_of::<PyValueError>(py)
            || err.is_instance_of::<PyOverflowError>(py)
            || err.is_instance_of::<PyEOFError>(py)
            || err.is_instance_of::<PyNotImplementedError>(py)
            || err.is_instance_of::<PyRuntimeError>(py)
        {
            return Ok(());
        }
        for (module, name) in [
            ("cleaner.ingest.extract", "_OtherPart"),
            ("xml.parsers.expat", "ExpatError"),
            ("zipfile", "BadZipFile"),
            ("zlib", "error"),
        ] {
            if err.is_instance(py, &py.import(module)?.getattr(name)?) {
                return Ok(());
            }
        }
        return Err(err);
    }
    Ok(())
}

#[pymethods]
impl OfficeReader {
    #[new]
    fn new(py: Python<'_>, kind: &str, limits: Limits) -> PyResult<Self> {
        Ok(Self {
            scan: Py::new(py, OfficeScan::new(kind.to_owned()))?,
            buffer: kind != "xlsx",
            limits,
        })
    }

    #[getter]
    fn chars(&self, py: Python<'_>) -> PyResult<usize> {
        self.scan.bind(py).getattr("chars")?.extract()
    }

    fn full(&self, py: Python<'_>) -> bool {
        let (chars, cells, area) = self.limits;
        self.scan
            .bind(py)
            .borrow()
            .exceeded(chars, cells, area)
            .is_some()
    }

    fn start(&self, py: Python<'_>, name: &str, attrs: HashMap<String, String>) -> PyResult<()> {
        let status = self.scan.bind(py).borrow_mut().start(name, &attrs);
        match status {
            Some(true) => Ok(()),
            Some(false) => Err(PyErr::from_value(
                py.import("cleaner.ingest.extract")?
                    .getattr("_OtherPart")?
                    .call0()?,
            )),
            None => {
                let module = py.import("cleaner.ingest.extract")?;
                Err(PyErr::from_value(
                    module
                        .getattr("ExtractError")?
                        .call1((module.getattr("_MISMATCH")?,))?,
                ))
            }
        }
    }

    #[pyo3(signature=(package, part, *, visible=true))]
    fn read(
        slf: &Bound<'_, Self>,
        package: &Obj<'_>,
        part: &Obj<'_>,
        visible: bool,
    ) -> PyResult<()> {
        let py = slf.py();
        let reader = slf.borrow();
        let scan = reader.scan.bind(py);
        scan.borrow_mut().reset(visible);
        let xml = parser(py, false)?;
        xml.setattr("buffer_text", reader.buffer)?;
        xml.setattr("StartElementHandler", slf.getattr("start")?)?;
        xml.setattr("EndElementHandler", scan.getattr("on_end")?)?;
        xml.setattr("CharacterDataHandler", scan.getattr("on_text")?)?;
        parse(package, part, &xml, || reader.full(py))
    }
}

#[pyclass]
struct Tags {
    name: String,
    rows: Py<PyList>,
}

#[pymethods]
impl Tags {
    fn start(&self, name: &str, attrs: &Dict<'_>) -> PyResult<()> {
        if name.rsplit(' ').next() == Some(&self.name) {
            self.rows.bind(attrs.py()).append(attrs)?;
        }
        Ok(())
    }
}

#[pyfunction]
fn read_tags<'py>(package: &Obj<'py>, file: &str, tag: String) -> PyResult<Bound<'py, PyList>> {
    let py = package.py();
    let rows = PyList::empty(py);
    if package.getattr("NameToInfo")?.contains(file)? {
        let tags = Bound::new(
            py,
            Tags {
                name: tag,
                rows: rows.clone().unbind(),
            },
        )?;
        let xml = parser(py, true)?;
        xml.setattr("StartElementHandler", tags.getattr("start")?)?;
        let part = package.call_method1("getinfo", (file,))?;
        parse(package, &part, &xml, || false)?;
    }
    Ok(rows)
}

fn worksheets(package: &Obj<'_>) -> PyResult<HashSet<String>> {
    let py = package.py();
    let constants = py.import("openpyxl.xml.constants")?;
    let types = ["XLTM", "XLTX", "XLSM", "XLSX"]
        .iter()
        .map(|&name| constants.getattr(name)?.extract())
        .collect::<PyResult<Vec<String>>>()?;
    let read = py
        .import("functools")?
        .call_method1("partial", (wrap_pyfunction!(read_tags, py)?, package))?;
    office_hidden(&read, types, constants.getattr("ARC_WORKBOOK")?.extract()?)
}

fn styles(package: &Obj<'_>) -> PyResult<HashSet<String>> {
    let py = package.py();
    let part = package
        .getattr("NameToInfo")?
        .call_method1("get", ("xl/styles.xml",))?;
    if part.is_none() {
        return Ok(HashSet::new());
    }
    let builtin = py
        .import("openpyxl.styles.numbers")?
        .getattr("BUILTIN_FORMATS")?
        .cast_into::<PyDict>()?;
    let mut formats = HashMap::new();
    for (number, format) in builtin.iter() {
        formats.insert(number.to_string(), format.extract()?);
    }
    let scan = Bound::new(py, NumberStyles::new(formats))?;
    let xml = parser(py, false)?;
    xml.setattr("StartElementHandler", scan.getattr("start")?)?;
    xml.setattr("EndElementHandler", scan.getattr("end")?)?;
    parse(package, &part, &xml, || false)?;
    Ok(scan.borrow().changed())
}

pub(super) type Stats<'py> = (usize, usize, usize, Bound<'py, PyTuple>);

pub(super) fn zip_file<'py>(data: &Obj<'py>) -> PyResult<Obj<'py>> {
    let py = data.py();
    let buffer = py.import("io")?.call_method1("BytesIO", (data,))?;
    py.import("zipfile")?.call_method1("ZipFile", (buffer,))
}

pub(super) fn has_manifest(package: &Obj<'_>) -> PyResult<bool> {
    package
        .getattr("NameToInfo")?
        .contains("[Content_Types].xml")
}

// Keep the manifest result from the checked ZIP. Reopening its directory
// to select the Office reader used to parse all filenames a second time.
pub(super) fn inspect_package<'py>(
    data: &Obj<'py>,
    kind: &str,
    max_chars: usize,
) -> PyResult<(Stats<'py>, bool)> {
    use pyo3::exceptions::{
        PyEOFError, PyNotImplementedError, PyOSError, PyRuntimeError, PyValueError,
    };
    let py = data.py();
    let api = py.import("cleaner.ingest.extract")?;
    let mismatch = || -> PyResult<_> {
        Err(PyErr::from_value(
            api.call_method1("ExtractError", (super::intake::MISMATCH,))?,
        ))
    };
    let bad_zip = py.import("zipfile")?.getattr("BadZipFile")?;
    let zip = match zip_file(data) {
        Err(err) if err.is_instance(py, &bad_zip) => return mismatch(),
        other => other?,
    };
    crate::service::managed(zip, |package| {
        let limits = (
            max_chars,
            api.getattr("_CELL_CHARS")?.extract()?,
            api.getattr("_SHEET_AREA")?.extract()?,
        );
        let sizes = (
            api.getattr("_UNPACKED")?.extract()?,
            api.getattr("_MARKUP")?.extract()?,
        );
        let path = api.getattr("PurePath")?;
        let pictures = api.getattr("_PICTURES")?.extract()?;
        match office_preflight(&package, kind, &path, pictures, sizes, limits) {
            Ok(stats) => Ok((stats, has_manifest(&package)?)),
            Err(err)
                if err.is_instance(py, &bad_zip)
                    || err.is_instance_of::<PyNotImplementedError>(py)
                    || err.is_instance_of::<PyRuntimeError>(py)
                    || err.is_instance_of::<PyOSError>(py)
                    || err.is_instance_of::<PyEOFError>(py)
                    || err.is_instance_of::<PyValueError>(py)
                    || err.is_instance(py, &py.import("zlib")?.getattr("error")?) =>
            {
                mismatch()
            }
            Err(err) => Err(err),
        }
    })
}

#[pyfunction]
fn office_stats<'py>(data: &Obj<'py>, kind: &str, max_chars: usize) -> PyResult<Stats<'py>> {
    inspect_package(data, kind, max_chars).map(|(stats, _)| stats)
}

fn office_preflight<'py>(
    package: &Obj<'py>,
    kind: &str,
    path: &Obj<'py>,
    pictures: HashSet<String>,
    sizes: (u64, u64),
    limits: Limits,
) -> PyResult<Stats<'py>> {
    let py = package.py();
    let module = py.import("cleaner.ingest.extract")?;
    let error = module.getattr("ExtractError")?;
    let parts = package.call_method0("infolist")?.cast_into::<PyList>()?;
    if parts.len() > 10_000 {
        return Err(PyErr::from_value(
            error.call1(("Документ содержит слишком много частей",))?,
        ));
    }
    let (size, xml) = sizes;
    let (images, markup, failure) = check_package(&parts, package, path, pictures, size, xml)?;
    if !failure.is_empty() {
        let reason = match failure {
            "size" => format!(
                "Документ слишком большой для разбора: без сжатия больше {} МБ",
                size / 1_048_576
            ),
            "markup" => format!(
                "Документ слишком большой для разбора: его разметка без сжатия больше {} МБ. Разделите его на части",
                xml / 1_048_576
            ),
            _ => module.getattr("_MISMATCH")?.extract()?,
        };
        return Err(PyErr::from_value(error.call1((reason,))?));
    }
    let reader = Bound::new(py, OfficeReader::new(py, kind, limits)?)?;
    let scan = reader.getattr("scan")?;
    let hidden = if kind == "xlsx" {
        let hidden = worksheets(package)?;
        scan.setattr("formatted_styles", styles(package)?)?;
        hidden
    } else {
        HashSet::new()
    };
    office_parts(
        reader.as_any(),
        package,
        &parts,
        markup,
        hidden,
        limits,
        &error,
    )?;
    // OfficeScan maintains the column numbers in a BTreeSet.
    let columns = scan.getattr("formatted_columns")?.extract::<Vec<u64>>()?;
    Ok((
        scan.getattr("hidden")?.extract()?,
        images,
        scan.getattr("uncached")?.extract()?,
        PyTuple::new(py, columns)?,
    ))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<OfficeReader>()?;
    m.add_function(wrap_pyfunction!(office_stats, m)?)
}

//! Adapter for the Python expressions provided by detect-secrets plugins.
use pyo3::{prelude::*, types::PyIterator};

pub(super) type Obj<'py> = Bound<'py, PyAny>;

pub(super) fn matches<'py>(
    pattern: &Obj<'py>,
    text: &Obj<'py>,
) -> PyResult<Bound<'py, PyIterator>> {
    pattern.call_method1("finditer", (text,))?.try_iter()
}

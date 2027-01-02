//! Immutable layer output, used unchanged by filters, merger and model cache.
//! Keep the Python enum singleton to preserve identity across those boundaries.
use pyo3::{prelude::*, types::PyTuple};

// Default disclosure policy and strict matching boundaries are defined
// once. Each Settings object still owns its mutable copy of the policy map.
#[pyfunction]
pub(super) fn policy_catalog<'py>(
    types: &Bound<'py, PyAny>,
    policies: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyTuple>> {
    use pyo3::types::{PyDict, PyFrozenSet};
    let py = types.py();
    let mask = policies.getattr("MASK")?;
    let hide = policies.getattr("HIDE")?;
    let defaults = PyDict::new(py);
    for kind in crate::restore::TYPES.split('|') {
        defaults.set_item(
            types.getattr(kind)?,
            if kind == "SECRET" { &hide } else { &mask },
        )?;
    }
    let strict = crate::policy::STRICT_TYPES
        .iter()
        .map(|&kind| types.getattr(kind))
        .collect::<PyResult<Vec<_>>>()?;
    let ranks = PyDict::new(py);
    ranks.set_item(policies.getattr("BLOCK")?, crate::policy::rank("block"))?;
    ranks.set_item(hide, crate::policy::rank("hide"))?;
    (PyFrozenSet::new(py, strict)?, ranks, defaults).into_pyobject(py)
}

#[pyclass(frozen, get_all, module = "cleaner.core.types")]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    pub r#type: Py<PyAny>,
    pub source: String,
    pub score: f64,
    pub validated: bool,
    pub searchable: bool,
}

#[pymethods]
impl Span {
    #[new]
    #[pyo3(signature=(start, end, r#type, source, score=1.0, validated=false, searchable=true))]
    pub(crate) fn new(
        start: usize,
        end: usize,
        r#type: Py<PyAny>,
        source: String,
        score: f64,
        validated: bool,
        searchable: bool,
    ) -> Self {
        Self {
            start,
            end,
            r#type,
            source,
            score,
            validated,
            searchable,
        }
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.start == other.start
            && self.end == other.end
            && self.source == other.source
            && self.score == other.score
            && self.validated == other.validated
            && self.searchable == other.searchable
            && self.r#type.bind(py).eq(other.r#type.bind(py))?)
    }

    fn __hash__(&self, py: Python<'_>) -> PyResult<isize> {
        self.args(py)?.hash()
    }

    fn __reduce__<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, pyo3::types::PyType>, Bound<'py, PyTuple>)> {
        Ok((py.get_type::<Self>(), self.args(py)?))
    }
}

impl Span {
    fn args<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        (
            self.start,
            self.end,
            &self.r#type,
            &self.source,
            self.score,
            self.validated,
            self.searchable,
        )
            .into_pyobject(py)
    }

    pub fn from_rows(
        py: Python<'_>,
        source: &str,
        rows: impl IntoIterator<Item = (usize, usize, &'static str, bool, bool)>,
    ) -> PyResult<Vec<Self>> {
        let rows = rows.into_iter();
        let mut result = Vec::with_capacity(rows.size_hint().0);
        if rows.size_hint().1 == Some(0) {
            return Ok(result);
        }
        let types = py.import("cleaner.core.types")?.getattr("EntityType")?;
        for (start, end, kind, validated, searchable) in rows {
            result.push(Self::new(
                start,
                end,
                types.getattr(kind)?.unbind(),
                source.into(),
                1.0,
                validated,
                searchable,
            ));
        }
        Ok(result)
    }
}

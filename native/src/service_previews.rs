//! Explicit delivery and edit previews. The two forms never share a
//! receipt: delivery identifies a request, editing pins the chat revision.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

#[pyclass(module = "cleaner.service", get_all, set_all)]
pub(super) struct Preview {
    outgoing: Py<PyAny>,
    provider: Py<PyAny>,
    skipped: Py<PyList>,
    candidates: Py<PyList>,
    excluded: Py<PyList>,
    refused: String,
    stale: bool,
    in_request: usize,
    manual_receipt: String,
    elements: Py<PyDict>,
}

#[pymethods]
impl Preview {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(outgoing, provider, skipped, candidates=None, excluded=None, refused=String::new(),
        stale=false, in_request=0, manual_receipt=String::new(), elements=None))]
    fn new(
        py: Python<'_>,
        outgoing: Py<PyAny>,
        provider: Py<PyAny>,
        skipped: Py<PyList>,
        candidates: Option<Py<PyList>>,
        excluded: Option<Py<PyList>>,
        refused: String,
        stale: bool,
        in_request: usize,
        manual_receipt: String,
        elements: Option<Py<PyDict>>,
    ) -> Self {
        Self {
            outgoing,
            provider,
            skipped,
            refused,
            stale,
            in_request,
            manual_receipt,
            candidates: candidates.unwrap_or_else(|| PyList::empty(py).unbind()),
            excluded: excluded.unwrap_or_else(|| PyList::empty(py).unbind()),
            elements: elements.unwrap_or_else(|| PyDict::new(py).unbind()),
        }
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.refused == other.refused
            && self.stale == other.stale
            && self.in_request == other.in_request
            && self.manual_receipt == other.manual_receipt
            && self.outgoing.bind(py).eq(other.outgoing.bind(py))?
            && self.provider.bind(py).eq(other.provider.bind(py))?
            && self.skipped.bind(py).eq(other.skipped.bind(py))?
            && self.candidates.bind(py).eq(other.candidates.bind(py))?
            && self.excluded.bind(py).eq(other.excluded.bind(py))?
            && self.elements.bind(py).eq(other.elements.bind(py))?)
    }
}

#[pyclass(module = "cleaner.service", get_all, set_all)]
pub(super) struct EditPreview {
    action: String,
    version: Py<PyAny>,
    texts: Py<PyList>,
    leaks: usize,
    answers: usize,
    snapshots: usize,
    examples: Py<PyList>,
}

#[pymethods]
impl EditPreview {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(action, version, texts, leaks, answers=0, snapshots=0, examples=None))]
    pub(super) fn new(
        py: Python<'_>,
        action: String,
        version: Py<PyAny>,
        texts: Py<PyList>,
        leaks: usize,
        answers: usize,
        snapshots: usize,
        examples: Option<Py<PyList>>,
    ) -> Self {
        Self {
            action,
            version,
            texts,
            leaks,
            answers,
            snapshots,
            examples: examples.unwrap_or_else(|| PyList::empty(py).unbind()),
        }
    }

    fn __eq__(&self, other: &Self, py: Python<'_>) -> PyResult<bool> {
        Ok(self.action == other.action
            && self.leaks == other.leaks
            && self.answers == other.answers
            && self.snapshots == other.snapshots
            && self.texts.bind(py).eq(other.texts.bind(py))?
            && self.version.bind(py).eq(other.version.bind(py))?
            && self.examples.bind(py).eq(other.examples.bind(py))?)
    }
}

impl EditPreview {
    pub(super) fn changed_answer(&mut self, py: Python<'_>, old: &str, text: &str) -> PyResult<()> {
        self.answers += 1;
        if self.answers <= 3 {
            self.examples.bind(py).append(crate::chat::example(
                old,
                text,
                crate::chat::EXAMPLE_CONTEXT,
                crate::chat::EXAMPLE_WIDTH,
            ))?;
        }
        Ok(())
    }
}

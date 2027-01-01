//! All choices of one response share two byte limits and lazy restoration
//! tables. Tool arguments use the exact table and never contribute to the
//! tolerant text counters. A fragment only borrows its owner during restoration,
//! so unfinished replies cannot form cycles with their chat snapshots.
use super::*;

fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.core.agent.stream")
}

#[pyclass(module = "_cleaner_core")]
struct RestorationBudget {
    #[pyo3(get)]
    remaining: usize,
    #[pyo3(get)]
    arguments: usize,
    #[pyo3(get, set)]
    guard: Option<Py<PyAny>>,
    text: Option<Py<PyAny>>,
}

#[pyclass(frozen, module = "_cleaner_core")]
struct Checked {
    budget: Py<RestorationBudget>,
    original: Py<PyAny>,
    exact: bool,
    limit: Py<PyAny>,
}

#[pymethods]
impl Checked {
    fn __call__<'py>(&self, value: &Obj<'py>) -> PyResult<Obj<'py>> {
        let py = value.py();
        let result = self.original.bind(py).call1((value,))?;
        let size = result.extract::<&str>()?.len();
        let mut budget = self.budget.borrow_mut(py);
        if size > budget.remaining || self.exact && size > budget.arguments {
            return Err(PyErr::from_value(
                self.limit.bind(py).call1(("response_expansion_limit",))?,
            ));
        }
        budget.remaining -= size;
        if self.exact {
            budget.arguments -= size;
        }
        Ok(result)
    }
}

#[pymethods]
impl RestorationBudget {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        let stream = module(py)?;
        Ok(Self {
            remaining: stream.getattr("RESTORED_BYTES")?.extract()?,
            arguments: stream.getattr("ARGUMENT_BYTES")?.extract()?,
            guard: None,
            text: None,
        })
    }

    #[pyo3(signature=(state,settings,*,exact=false,links=false,link_context=None))]
    fn original<'py>(
        slf: &Bound<'py, Self>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        exact: bool,
        links: bool,
        link_context: Option<&Obj<'py>>,
    ) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let stream = module(py)?;
        let options = PyDict::new(py);
        options.set_item("exact", exact)?;
        options.set_item(
            "max_bytes",
            stream.getattr(if exact {
                "ARGUMENT_BYTES"
            } else {
                "RESTORED_BYTES"
            })?,
        )?;
        if exact {
            options.set_item("guard", slf.borrow().guard.as_ref())?;
        }
        options.set_item("links", links && !exact)?;
        options.set_item("link_context", link_context)?;
        let original = stream.call_method("originals", (state, settings), Some(&options))?;
        if !exact {
            slf.borrow_mut().text = Some(original.clone().unbind());
        }
        Ok(Bound::new(
            py,
            Checked {
                budget: slf.clone().unbind(),
                original: original.unbind(),
                exact,
                limit: stream.getattr("RestoreLimit")?.unbind(),
            },
        )?
        .into_any())
    }

    fn counters<'py>(&self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        self.text
            .as_ref()
            .map(|restore| restore.bind(py).call_method0("counters"))
            .transpose()
    }
}

#[pyclass(subclass, module = "_cleaner_core")]
pub(super) struct AgentStream {
    #[pyo3(get)]
    state: Py<PyAny>,
    #[pyo3(get)]
    settings: Py<PyAny>,
    #[pyo3(get)]
    pairs: Py<PyList>,
    #[pyo3(get)]
    budget: Py<RestorationBudget>,
    #[pyo3(get, set)]
    links: bool,
    #[pyo3(get)]
    _link_context: Py<PyAny>,
    #[pyo3(get, set)]
    _exact: Option<Py<PyAny>>,
    #[pyo3(get, set)]
    failure_reason: String,
    text: Option<Py<PyAny>>,
}

impl AgentStream {
    fn lazy<'py>(&mut self, py: Python<'py>, exact: bool) -> PyResult<Obj<'py>> {
        let cache = if exact {
            &mut self._exact
        } else {
            &mut self.text
        };
        if let Some(active) = cache {
            return Ok(active.bind(py).clone());
        }
        let restore = RestorationBudget::original(
            self.budget.bind(py),
            self.state.bind(py),
            self.settings.bind(py),
            exact,
            self.links,
            Some(self._link_context.bind(py)),
        )?;
        *cache = Some(restore.clone().unbind());
        Ok(restore)
    }
}

#[pymethods]
impl AgentStream {
    #[new]
    pub(super) fn new(py: Python<'_>, state: Py<PyAny>, settings: Py<PyAny>) -> PyResult<Self> {
        Ok(Self {
            state,
            settings,
            pairs: PyList::empty(py).unbind(),
            budget: Py::new(py, RestorationBudget::new(py)?)?,
            links: false,
            _link_context: module(py)?.call_method0("LinkContext")?.unbind(),
            _exact: None,
            text: None,
            failure_reason: "stream_interrupted".to_owned(),
        })
    }

    fn _restore_text<'py>(&mut self, value: &Obj<'py>) -> PyResult<Obj<'py>> {
        self.lazy(value.py(), false)?.call1((value,))
    }

    fn _restore_exact<'py>(&mut self, value: &Obj<'py>) -> PyResult<Obj<'py>> {
        clean::agent_map(value, &self.lazy(value.py(), true)?)
    }
}

pub(super) struct TextPart {
    delta: delta::AgentDelta,
    pub(super) raw: String,
    pub(super) shown: String,
}

impl TextPart {
    pub(super) fn new(owner: &Obj<'_>) -> PyResult<Self> {
        let delta = delta::AgentDelta::for_stream(
            owner.py(),
            owner.getattr("links")?.is_truthy()?,
            &owner.getattr("_link_context")?,
        )?;
        Ok(Self {
            delta,
            raw: String::new(),
            shown: String::new(),
        })
    }

    pub(super) fn restore(&mut self, owner: &Obj<'_>, chunk: Option<&str>) -> PyResult<String> {
        if let Some(value) = chunk {
            self.raw.push_str(value);
        }
        let output = self.delta.restore(owner.py(), chunk, |value| {
            owner.call_method1("_restore_text", (value,))?.extract()
        })?;
        self.shown.push_str(&output);
        Ok(output)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RestorationBudget>()?;
    m.add_class::<AgentStream>()
}

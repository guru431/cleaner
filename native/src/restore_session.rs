//! Response-scoped state. A chat answer starts with fresh counters; streamed
//! argument and text fragments instead accumulate their counters until the
//! entire reply is recorded. Neither path passes a list of pieces back through
//! Python only to re-import it for the final join.
use super::{Counts, Engine, Obj, RestoreExtras, Set};
use crate::entities::{marks, post};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyFrozenSet, PyList, PySet, PyString},
};

fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("cleaner.core.restore")
}

fn counters(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let values = PyDict::new(py);
    for kind in [
        "restored",
        "altered",
        "derived",
        "unknown",
        "kept",
        "foreign_links",
    ] {
        values.set_item(kind, 0)?;
    }
    Ok(values)
}

pub(super) fn accumulate(restorer: &Obj<'_>, counts: Counts) -> PyResult<()> {
    let values = restorer.getattr("counters")?;
    for (kind, count) in counts {
        values.set_item(kind, values.get_item(kind)?.extract::<i64>()? + count)?;
    }
    Ok(())
}

#[pyfunction]
fn init_restorer(
    owner: &Obj<'_>,
    state: &Obj<'_>,
    settings: &Obj<'_>,
    allow_code_arguments: bool,
    max_bytes: Option<usize>,
) -> PyResult<()> {
    let py = owner.py();
    let api = module(py)?;
    owner.setattr("max_bytes", max_bytes)?;
    owner.setattr("state", state)?;
    owner.setattr("settings", settings)?;
    owner.setattr(
        "exact",
        api.getattr("surrogates")?
            .call_method1("Finder", (state,))?,
    )?;
    let issued = state.getattr("issued")?.call_method0("values")?;
    owner.setattr("issued", py.get_type::<PySet>().call1((issued,))?)?;
    owner.setattr(
        "generic",
        api.call_method0("load_builtin")?
            .getattr("generic_labels")?,
    )?;
    owner.setattr(
        "_suffixes",
        api.getattr("hostmap")?.call_method0("active_suffixes")?,
    )?;
    let mut ips = Vec::new();
    let mut macs = Vec::new();
    for (token, surrogate) in state.getattr("surrogates")?.cast::<PyDict>()?.iter() {
        match surrogate.getattr("kind")?.extract::<&str>()? {
            "ip" => ips.push(token.extract()?),
            "mac" => macs.push(token.extract()?),
            _ => {}
        }
    }
    let extras = if ips.is_empty() && macs.is_empty() {
        None
    } else {
        let opened = if ips.is_empty() {
            Set::new()
        } else {
            let open = api
                .getattr("ops")?
                .call_method1("open_values", (state, settings))?;
            api.getattr("netmap")?
                .call_method1("addresses", (open,))?
                .extract()?
        };
        let index = RestoreExtras::from_rows(&ips, macs, opened)
            .ok_or_else(|| PyValueError::new_err("invalid IP address"))?;
        Some(Bound::new(py, index)?)
    };
    owner.setattr("_native_extras", extras)?;
    owner.setattr("counters", counters(py)?)?;
    owner.setattr("base", false)?;
    owner.setattr("allow_code_arguments", allow_code_arguments)?;
    owner.setattr("hold", PyFrozenSet::empty(py)?)?;
    owner.setattr("held", 0)?;
    owner.setattr("guarded", api.getattr("_GUARDED")?)
}

#[pyfunction]
fn retained_segments<'py>(
    before: &str,
    after: &str,
    segments: &Bound<'py, PyList>,
    replace: &Obj<'py>,
) -> PyResult<Bound<'py, PyList>> {
    if segments.is_empty() || before == after {
        return Ok(segments.clone());
    }
    let py = segments.py();
    let spans = segments
        .iter()
        .map(|s| {
            Ok((
                s.getattr("start")?.extract::<usize>()?,
                s.getattr("end")?.extract::<usize>()?,
            ))
        })
        .collect::<PyResult<Vec<_>>>()?;
    let retained = py.detach(|| marks::retained(before, after, &spans));
    let out = PyList::empty(py);
    let options = PyDict::new(py);
    for (i, start, end) in retained {
        options.set_item("start", start)?;
        options.set_item("end", end)?;
        out.append(replace.call((segments.get_item(i)?,), Some(&options))?)?;
    }
    Ok(out)
}

#[pyclass(subclass, module = "_cleaner_core")]
struct SecretGuard {
    #[pyo3(get)]
    trusted: Py<PyString>,
    lower: Option<String>,
    #[pyo3(get, set)]
    held: i64,
    #[pyo3(get, set)]
    sets: Option<Py<PyAny>>,
}

#[pymethods]
impl SecretGuard {
    #[new]
    fn new(trusted: Py<PyString>) -> Self {
        Self {
            trusted,
            lower: None,
            held: 0,
            sets: None,
        }
    }

    fn known(&mut self, py: Python<'_>, host: &str) -> PyResult<bool> {
        if host.is_empty() {
            return Ok(false);
        }
        if self.lower.is_none() {
            self.lower = Some(self.trusted.bind(py).call_method0("lower")?.extract()?);
        }
        Ok(post::trusted_host(
            self.lower.as_deref().unwrap_or_default(),
            host,
        ))
    }
}

fn base(api: &Bound<'_, PyModule>, answer: &Obj<'_>) -> PyResult<bool> {
    Ok(!api
        .getattr("_BASE")?
        .call_method1("search", (answer,))?
        .is_none())
}

fn engine<'py>(restorer: &Obj<'py>, api: &Bound<'py, PyModule>) -> PyResult<Engine<'py>> {
    Engine::new(
        restorer,
        api.getattr("FIXED_RANK")?.extract()?,
        api.call_method0("_grammar")?.extract()?,
    )
}

#[pyfunction]
fn restore_result<'py>(
    restorer: &Obj<'py>,
    answer: &Obj<'py>,
    streaming: bool,
    raw_marks: bool,
) -> PyResult<Obj<'py>> {
    let py = restorer.py();
    let api = module(py)?;
    let counts = counters(py)?;
    restorer.setattr("counters", &counts)?;
    // A later <base> tag can redirect an earlier relative URL in a preview.
    restorer.setattr("base", streaming || base(&api, answer)?)?;
    let (pieces, delta) = engine(restorer, &api)?.run(answer.extract()?, true, true, None)?;
    accumulate(restorer, delta)?;
    let (text, segments, raw) = super::super::restored_text(
        pieces,
        answer,
        &restorer.getattr("state")?,
        &api.getattr("Segment")?,
        raw_marks,
    )?;
    api.call_method1("RestoreResult", (text, segments, counts, raw))
}

struct LazyTable {
    state: Py<PyAny>,
    settings: Py<PyAny>,
    built: Option<Py<PyAny>>,
}

impl LazyTable {
    fn get<'py>(
        &mut self,
        py: Python<'py>,
        arguments: bool,
        limit: Option<usize>,
    ) -> PyResult<Obj<'py>> {
        if let Some(built) = &self.built {
            return Ok(built.bind(py).clone());
        }
        let options = PyDict::new(py);
        options.set_item("allow_code_arguments", arguments)?;
        options.set_item("max_bytes", limit)?;
        let options = (!arguments || limit.is_some()).then_some(&options);
        let table = module(py)?.call_method(
            "_Restorer",
            (self.state.bind(py), self.settings.bind(py)),
            options,
        )?;
        self.built = Some(table.clone().unbind());
        Ok(table)
    }
}

#[pyclass(module = "_cleaner_core")]
struct ChatAnswers {
    table: LazyTable,
    raw_marks: bool,
}

#[pymethods]
impl ChatAnswers {
    #[new]
    fn new(state: Py<PyAny>, settings: Py<PyAny>, raw_marks: bool) -> Self {
        Self {
            table: LazyTable {
                state,
                settings,
                built: None,
            },
            raw_marks,
        }
    }

    #[pyo3(signature=(answer, streaming=false))]
    fn __call__<'py>(&mut self, answer: &Obj<'py>, streaming: bool) -> PyResult<Obj<'py>> {
        let restorer = self.table.get(answer.py(), true, None)?;
        restore_result(&restorer, answer, streaming, self.raw_marks)
    }
}

#[pyclass(module = "_cleaner_core")]
struct Originals {
    table: LazyTable,
    exact: bool,
    guard: Option<Py<PyAny>>,
    context: Option<Py<PyAny>>,
    limit: Option<usize>,
}

#[pymethods]
impl Originals {
    #[new]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        state: Py<PyAny>,
        settings: Obj<'_>,
        exact: bool,
        limit: Option<usize>,
        guard: Option<Py<PyAny>>,
        links: bool,
        context: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let api = module(py)?;
        let context = match (links, context) {
            (false, _) => None,
            (true, Some(context)) => Some(context),
            (true, None) => Some(api.call_method0("LinkContext")?.unbind()),
        };
        // Tool arguments can contain a hidden secret even though ordinary
        // text keeps its placeholder. Never mutate the caller's policy map.
        let settings = if exact {
            let policy = api.getattr("Policy")?;
            let hide = policy.getattr("HIDE")?;
            let mask = policy.getattr("MASK")?;
            let policies = PyDict::new(py);
            for row in settings
                .getattr("policies")?
                .call_method0("items")?
                .try_iter()?
            {
                let row = row?;
                let value = row.get_item(1)?;
                policies.set_item(
                    row.get_item(0)?,
                    if value.is(&hide) { &mask } else { &value },
                )?;
            }
            let options = PyDict::new(py);
            options.set_item("policies", policies)?;
            api.call_method("replace", (settings,), Some(&options))?
        } else {
            settings
        };
        Ok(Self {
            table: LazyTable {
                state,
                settings: settings.unbind(),
                built: None,
            },
            exact,
            guard,
            context,
            limit,
        })
    }

    fn __call__(&mut self, value: &Obj<'_>) -> PyResult<String> {
        let py = value.py();
        let api = module(py)?;
        let links = self.context.is_some();
        let restorer = self.table.get(py, !links, self.limit)?;
        if let Some(context) = &self.context {
            let context = context.bind(py);
            let active = context.getattr("base")?.is_truthy()? || base(&api, value)?;
            context.setattr("base", active)?;
            restorer.setattr("base", active)?;
        }
        let mut engine = engine(&restorer, &api)?;
        let (pieces, counts) = engine.run(
            value.extract()?,
            links,
            !self.exact,
            self.guard.as_ref().map(|g| g.bind(py)),
        )?;
        accumulate(&restorer, counts)?;
        engine.join(pieces)
    }

    fn counters<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.table
            .built
            .as_ref()
            .map(|r| r.bind(py).getattr("counters")?.cast::<PyDict>()?.copy())
            .transpose()
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SecretGuard>()?;
    m.add_class::<ChatAnswers>()?;
    m.add_class::<Originals>()?;
    m.add_function(wrap_pyfunction!(init_restorer, m)?)?;
    m.add_function(wrap_pyfunction!(retained_segments, m)?)?;
    m.add_function(wrap_pyfunction!(restore_result, m)?)
}

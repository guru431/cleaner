//! Shared state of an agent service. Calls into the repository, model or
//! provider may release the GIL, so take no Rust borrow across those calls.
//! The short service lock protects the live snapshots and the per-chat locks.
use super::access::service_module;
use super::request::under;
use super::session::AgentStateCache;
use super::*;
use pyo3::exceptions::PyException;
use pyo3::types::PySet;

#[pyclass(subclass, module = "_cleaner_core")]
struct AgentService {
    #[pyo3(get)]
    _guard: Py<PyAny>,
    #[pyo3(get)]
    _locks: Py<PyAny>,
    #[pyo3(get)]
    _states: Py<AgentStateCache>,
    #[pyo3(get)]
    _active_receipts: Py<PySet>,
    #[pyo3(get, set)]
    _pruned: Option<Py<PyAny>>,
    #[pyo3(get, set)]
    _pruning: bool,
}

#[pymethods]
impl AgentService {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(
        py: Python<'_>,
        _args: &Bound<'_, PyTuple>,
        _kwargs: Option<&Dict<'_>>,
    ) -> PyResult<Self> {
        Ok(Self {
            _guard: py.import("threading")?.call_method0("Lock")?.unbind(),
            _locks: py
                .import("weakref")?
                .call_method0("WeakValueDictionary")?
                .unbind(),
            _states: Py::new(py, AgentStateCache::default())?,
            _active_receipts: PySet::empty(py)?.unbind(),
            _pruned: None,
            _pruning: false,
        })
    }

    fn _lock<'py>(slf: &Bound<'py, Self>, name: &str) -> PyResult<Obj<'py>> {
        under(slf.getattr("_guard")?, || {
            let locks = slf.getattr("_locks")?;
            let active = locks.call_method1("get", (name,))?;
            if !active.is_none() {
                return Ok(active);
            }
            let lock = slf.py().import("threading")?.call_method0("Lock")?;
            locks.set_item(name, &lock)?;
            Ok(lock)
        })
    }

    fn receipt_pending(
        slf: &Bound<'_, Self>,
        chat_id: &str,
        request_id: &str,
        key_id: &str,
    ) -> PyResult<bool> {
        under(slf.getattr("_guard")?, || {
            slf.getattr("_active_receipts")?
                .contains((chat_id, request_id, key_id))
        })
    }

    fn _now<'py>(slf: &Bound<'py, Self>) -> PyResult<Obj<'py>> {
        slf.getattr("clock")?.call_method0("now")
    }

    fn _prune(slf: &Bound<'_, Self>) -> PyResult<()> {
        request::agent_prune(slf.as_any())
    }

    fn _load<'py>(slf: &Bound<'py, Self>, chat_id: &str) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let repo = slf.getattr("repo")?;
        let version = repo
            .call_method1("chat_version", (chat_id,))?
            .extract::<i64>()?;
        let cached = under(slf.getattr("_guard")?, || {
            Ok(slf
                .try_borrow()?
                ._states
                .try_borrow_mut(py)?
                .lookup(py, chat_id, version))
        })?;
        match cached {
            Some(state) => Ok((state, version).into_pyobject(py)?.into_any()),
            None => repo.call_method1("load_state", (chat_id,)),
        }
    }

    fn _remember(
        slf: &Bound<'_, Self>,
        chat_id: String,
        version: i64,
        state: Option<Obj<'_>>,
    ) -> PyResult<()> {
        let py = slf.py();
        let limit = service_module(py)?.getattr("STATE_CACHE")?.extract()?;
        under(slf.getattr("_guard")?, || {
            slf.try_borrow()?
                ._states
                .try_borrow_mut(py)?
                .remember(chat_id, version, state, limit)
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(key,user,family,*,model="",tls,login,upstream="",authorization=""))]
    fn check<'py>(
        slf: &Bound<'py, Self>,
        key: &Obj<'py>,
        user: &Obj<'py>,
        family: &str,
        model: &str,
        tls: bool,
        login: bool,
        upstream: &str,
        authorization: &str,
    ) -> PyResult<Obj<'py>> {
        check::agent_check(
            slf.as_any(),
            key,
            user,
            family,
            model,
            tls,
            login,
            upstream,
            authorization,
        )
    }

    fn client_models<'py>(slf: &Bound<'py, Self>, call: &Obj<'py>) -> PyResult<Obj<'py>> {
        request::agent_client_models(slf.as_any(), call)
    }

    fn handle<'py>(slf: &Bound<'py, Self>, call: &Obj<'py>) -> PyResult<Obj<'py>> {
        request::agent_handle(slf.as_any(), call)
    }

    // These callbacks remain overridable so tests can interleave competing
    // writes and exercise the independent leak check at the transport.
    #[allow(clippy::too_many_arguments)]
    fn _prepare<'py>(
        slf: &Bound<'py, Self>,
        call: &Obj<'py>,
        proto: &Obj<'py>,
        chat_id: &str,
        conv_id: &str,
        access: &Obj<'py>,
        settings: &Obj<'py>,
        layers: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let module = service_module(slf.py())?;
        prepare::agent_prepare(
            slf.as_any(),
            call,
            proto,
            chat_id,
            conv_id,
            access,
            settings,
            layers,
            module.getattr("ATTEMPTS")?.extract()?,
            module.getattr("AGENT_CHAT_ENTITIES")?.extract()?,
            &module.getattr("StaleState")?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn _clean<'py>(
        slf: &Bound<'py, Self>,
        call: &Obj<'py>,
        proto: &Obj<'py>,
        chat_id: &str,
        conv_id: &str,
        access: &Obj<'py>,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        layers: &Obj<'py>,
    ) -> PyResult<(Obj<'py>, Bound<'py, PyList>)> {
        prepare::agent_clean(
            slf.as_any(),
            call,
            proto,
            chat_id,
            conv_id,
            access,
            state,
            settings,
            layers,
        )
    }

    fn _new<'py>(
        _slf: &Bound<'py, Self>,
        proto: &Obj<'py>,
        unit: &Obj<'py>,
        direction: &str,
        state: &Obj<'py>,
        settings: &Obj<'py>,
        layers: &Obj<'py>,
    ) -> PyResult<history::NewUnit<'py>> {
        history::agent_new(proto, unit, direction, state, settings, layers)
    }

    fn _record<'py>(
        slf: &Bound<'py, Self>,
        proto: &Obj<'py>,
        chat_id: &str,
        conv_id: &str,
        prepared: &Obj<'py>,
        stream: &Obj<'py>,
    ) -> PyResult<()> {
        history::agent_record(
            &slf.getattr("repo")?,
            proto,
            chat_id,
            stream.getattr("pairs")?.cast()?,
            prepared.getattr("secret")?.extract()?,
            conv_id,
            &service_module(slf.py())?.getattr("LedgerEntry")?,
        )
    }

    fn _stream_reply<'py>(
        slf: &Bound<'py, Self>,
        proto: &Obj<'py>,
        headers: &Dict<'py>,
        upstream: &Obj<'py>,
        stream: &Obj<'py>,
        end: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let py = slf.py();
        let events = slf.call_method1("_events", (proto, upstream, stream, end))?;
        let close = Bound::new(
            py,
            CloseStream {
                events: events.clone().unbind(),
                end: end.clone().unbind(),
            },
        )?;
        let options = PyDict::new(py);
        options.set_item("events", events)?;
        options.set_item("stop", upstream.getattr("abort")?)?;
        options.set_item("close", close)?;
        service_module(py)?.call_method("AgentReply", (200, headers), Some(&options))
    }
}

#[pyclass(frozen)]
struct CloseStream {
    events: Py<PyAny>,
    end: Py<PyAny>,
}

#[pymethods]
impl CloseStream {
    fn __call__(&self, py: Python<'_>) -> PyResult<()> {
        // A generator closed before the first next() skips its finally block.
        // End claims the receipt exactly once, including this early close.
        self.events.bind(py).call_method0("close")?;
        self.end.bind(py).call1((false, PyDict::new(py)))?;
        Ok(())
    }
}

#[pyclass(frozen, module = "_cleaner_core")]
struct CheckedLayer {
    #[pyo3(get)]
    layer: Py<PyAny>,
}

#[pymethods]
impl CheckedLayer {
    #[new]
    fn new(layer: Py<PyAny>) -> Self {
        Self { layer }
    }

    fn find<'py>(
        &self,
        text: &Obj<'py>,
        sanitized: &Obj<'py>,
        state: &Obj<'py>,
    ) -> PyResult<Obj<'py>> {
        let py = text.py();
        match self
            .layer
            .bind(py)
            .call_method1("find", (text, sanitized, state))
        {
            Err(cause) if cause.is_instance_of::<PyException>(py) => {
                let error = PyErr::from_value(service_module(py)?.call_method0("_LayerDown")?);
                error.set_cause(py, Some(cause));
                Err(error)
            }
            result => result,
        }
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentService>()?;
    m.add_class::<CheckedLayer>()
}

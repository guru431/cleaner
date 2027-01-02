//! Commit completion only when the last frame for an upstream event is
//! delivered. Closing an iterator between two frames is an interrupted stream.
use super::transport::AgentReader;
use super::*;
use pyo3::exceptions::{PyAttributeError, PyIndexError, PyKeyError, PyTypeError};
use pyo3::types::PyIterator;

impl Protocol {
    pub(super) fn usage<'py>(self, event: &Obj<'py>) -> PyResult<Dict<'py>> {
        let mut usage = field(event, "usage")?;
        if self == Protocol::Anthropic && !usage.is_truthy()? {
            usage = field(&field(event, "message")?, "usage")?;
        } else if self == Protocol::Responses
            && let Some(nested) = member(event, "response")?
            && nested.is_instance_of::<PyDict>()
        {
            usage = field(&nested, "usage")?;
        }
        let counts = PyDict::new(event.py());
        let add = |obj: &Obj<'py>, field_name: &str, alias: &str| -> PyResult<()> {
            if let Some(value) = member(obj, field_name)?
                && value.is_exact_instance_of::<PyInt>()
            {
                counts.set_item(alias, value)?;
            }
            Ok(())
        };
        if self == Protocol::Chat {
            add(&usage, "prompt_tokens", "input")?;
            add(&usage, "completion_tokens", "output")?;
        } else {
            add(&usage, "input_tokens", "input")?;
            add(&usage, "output_tokens", "output")?;
        }
        match self {
            Protocol::Anthropic => {
                add(&usage, "cache_read_input_tokens", "cache_read")?;
                add(&usage, "cache_creation_input_tokens", "cache_write")?;
            }
            Protocol::Chat => {
                add(
                    &field(&usage, "prompt_tokens_details")?,
                    "cached_tokens",
                    "cache_read",
                )?;
                add(&usage, "prompt_cache_hit_tokens", "cache_read")?;
            }
            Protocol::Responses => add(
                &field(&usage, "input_tokens_details")?,
                "cached_tokens",
                "cache_read",
            )?,
        }
        Ok(counts)
    }

    pub(super) fn finished(self, stream: &Obj<'_>, event: &Obj<'_>) -> PyResult<bool> {
        match self {
            Protocol::Anthropic => tag(event)?.eq("message_stop"),
            Protocol::Responses => Ok(matches!(
                label(&tag(event)?)?,
                "response.completed" | "response.incomplete" | "response.failed"
            )),
            Protocol::Chat => Ok(stream
                .getattr("expected_choices")?
                .eq(stream.getattr("_finished_choices")?.len()?)?
                && all_choices(stream)?),
        }
    }

    pub(super) fn error<'py>(self, py: Python<'py>, message: &str) -> PyResult<Obj<'py>> {
        Ok(match self {
            Protocol::Anthropic => {
                record!(py,"type"=>"error","error"=>record!(py,"type"=>"api_error","message"=>message))
            }
            Protocol::Chat => {
                record!(py,"error"=>record!(py,"message"=>message,"type"=>"server_error","code"=>"server_error"))
            }
            Protocol::Responses => {
                record!(py,"type"=>"error","code"=>"server_error","message"=>message,"param"=>py.None())
            }
        })
    }
}

#[pyfunction(name = "agent_all_choices")]
pub(super) fn all_choices(stream: &Obj<'_>) -> PyResult<bool> {
    let choices = stream.getattr("choices")?.cast_into::<PyDict>()?;
    if !stream.getattr("expected_choices")?.eq(choices.len())? {
        return Ok(false);
    }
    for (index, _) in choices.iter() {
        if !index.lt(choices.len())? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[pyfunction]
fn agent_finished(protocol: &str, event: &Obj<'_>, stream: &Obj<'_>) -> PyResult<bool> {
    Protocol::parse(protocol)?.finished(stream, event)
}

#[pyfunction]
fn agent_error_event<'py>(py: Python<'py>, protocol: &str, message: &str) -> PyResult<Obj<'py>> {
    Protocol::parse(protocol)?.error(py, message)
}

#[pyfunction]
fn agent_event_usage<'py>(protocol: &str, event: &Obj<'py>) -> PyResult<Dict<'py>> {
    Protocol::parse(protocol)?.usage(event)
}

#[pyclass(module = "_cleaner_core")]
struct AgentFrames {
    proto: Protocol,
    stream: Py<PyAny>,
    #[pyo3(get)]
    usage: Py<PyDict>,
    event: Option<Py<PyAny>>,
    pending: Py<PyList>,
    next: usize,
    finished: bool,
    done: bool,
    failed: bool,
    sent_error: bool,
    limited: bool,
    #[pyo3(get)]
    stop: bool,
    source: Option<AgentReader>,
}

impl AgentFrames {
    fn next_frame<'py>(
        &mut self,
        py: Python<'py>,
        mut read: impl FnMut(&mut Option<AgentReader>) -> PyResult<Option<Obj<'py>>>,
    ) -> PyResult<Option<Obj<'py>>> {
        loop {
            if let Some(frame) = self.__next__(py)? {
                return Ok(Some(frame));
            }
            if self.stop {
                return Ok(None);
            }
            let Some(event) = read(&mut self.source)? else {
                return Ok(None);
            };
            self.feed(&event)?;
        }
    }
}

fn limit_error(py: Python<'_>, error: &PyErr) -> PyResult<bool> {
    let module = access::service_module(py)?;
    Ok(error.is_instance(py, &module.getattr("RestoreLimit")?)
        || error.is_instance(py, &module.getattr("ResponseLimit")?)
        || error.is_instance(py, &module.getattr("egress")?.getattr("ProviderLimit")?))
}

#[pymethods]
impl AgentFrames {
    #[new]
    fn new(py: Python<'_>, protocol: &str, stream: Py<PyAny>) -> PyResult<Self> {
        Ok(Self {
            proto: Protocol::parse(protocol)?,
            stream,
            usage: PyDict::new(py).unbind(),
            event: None,
            pending: PyList::empty(py).unbind(),
            next: 0,
            finished: false,
            done: false,
            failed: false,
            sent_error: false,
            limited: false,
            stop: false,
            source: None,
        })
    }

    // The generator finalizes the receipt before yielding the tail. A close
    // between frames must never advance to the next provider event.
    fn response<'py>(&mut self, upstream: &Obj<'py>) -> PyResult<Option<Obj<'py>>> {
        let py = upstream.py();
        let frame = self.next_frame(py, |source| {
            let source = match source {
                Some(active) => active,
                slot => slot.insert(AgentReader::upstream(upstream)?),
            };
            source.read(py, true)
        });
        match frame {
            Ok(Some(frame)) => return Ok(Some(frame)),
            Ok(None) => {}
            Err(error) if limit_error(py, &error)? => {
                self.limit(py)?;
                return Ok(None);
            }
            Err(error)
                if error.is_instance_of::<PyValueError>(py)
                    || error.is_instance_of::<PyAttributeError>(py)
                    || error.is_instance_of::<PyKeyError>(py)
                    || error.is_instance_of::<PyTypeError>(py)
                    || error.is_instance_of::<PyIndexError>(py)
                    || error.is_instance(
                        py,
                        &access::service_module(py)?.getattr("ProviderError")?,
                    ) =>
            {
                self.interrupt();
            }
            Err(error) => return Err(error),
        }
        match self.finish(py) {
            Err(error) if limit_error(py, &error)? => self.limit(py)?,
            other => other?,
        }
        Ok(None)
    }

    fn feed(&mut self, event: &Obj<'_>) -> PyResult<()> {
        let py = event.py();
        let stream = self.stream.bind(py);
        if event.is_none() {
            self.done = self.proto == Protocol::Chat && all_choices(stream)?;
            self.stop = true;
            return Ok(());
        }
        if matches!(label(&tag(event)?)?, "error" | "response.failed")
            || !field(event, "error")?.is_none()
        {
            self.failed = true;
            stream.setattr("failure_reason", "provider_stream_error")?;
        }
        let usage = self.proto.usage(event)?;
        self.usage.bind(py).update(usage.as_mapping())?;
        self.event = Some(event.clone().unbind());
        self.pending = stream
            .call_method1("feed", (event,))?
            .cast_into::<PyList>()?
            .unbind();
        self.next = 0;
        self.stop = self.failed || self.finished && self.proto != Protocol::Chat;
        Ok(())
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        let pending = self.pending.bind(py);
        if self.next == pending.len() {
            return Ok(None);
        }
        let output = pending.get_item(self.next)?;
        let frame = agent_sse(&output, self.proto != Protocol::Chat)?.into_any();
        self.next += 1;
        if self.next == pending.len()
            && let Some(event) = self.event.take()
        {
            self.finished = self.proto.finished(self.stream.bind(py), event.bind(py))?;
            self.sent_error = self.failed;
            self.stop = self.failed || (self.finished && self.proto != Protocol::Chat);
        }
        Ok(Some(frame))
    }

    fn interrupt(&mut self) {
        self.finished = false;
    }

    fn read_from<'py>(
        &mut self,
        events: &Bound<'py, PyIterator>,
        done: &Obj<'py>,
    ) -> PyResult<Option<Obj<'py>>> {
        let py = events.py();
        self.next_frame(py, |_| {
            Ok(events.clone().next().transpose()?.map(|event| {
                if event.is(done) {
                    py.None().into_bound(py)
                } else {
                    event
                }
            }))
        })
    }

    fn limit(&mut self, py: Python<'_>) -> PyResult<()> {
        self.limited = true;
        self.finished = false;
        self.done = false;
        self.stream
            .bind(py)
            .setattr("failure_reason", "response_limit")
    }

    #[getter]
    fn success(&self) -> bool {
        (self.done || self.finished) && !self.failed
    }

    // Save local/wire pairs before the caller records the response, even if
    // incomplete. Flush the pending text but never incomplete tool arguments.
    fn finish(&mut self, py: Python<'_>) -> PyResult<()> {
        let stream = self.stream.bind(py);
        let pending = if self.done && !self.failed && self.proto == Protocol::Chat {
            stream.call_method0("finish")?.cast_into::<PyList>()?
        } else if !self.finished && !self.sent_error {
            stream.call_method0("cut")?.cast_into::<PyList>()?
        } else {
            PyList::empty(py)
        };
        self.pending = pending.unbind();
        self.event = None;
        self.next = 0;
        Ok(())
    }

    fn tail<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let named = self.proto != Protocol::Chat;
        let frames = PyList::empty(py);
        let error = |message: &str| {
            let item = self.proto.error(py, message)?;
            frames.append(agent_sse(&item, named)?)
        };
        if self.limited {
            error("Cleaner: превышен предел размера ответа или аргументов инструмента")?;
        } else {
            for item in self.pending.bind(py).iter() {
                frames.append(agent_sse(&item, named)?)?;
            }
            if self.success() {
                if self.proto == Protocol::Chat {
                    frames.append(PyBytes::new(py, b"data: [DONE]\n\n"))?;
                }
            } else if !self.sent_error {
                error("Cleaner: поток ответа провайдера оборвался")?;
            }
        }
        Ok(frames)
    }
}

// A consumer can close the generator between any two frames. Complete the
// receipt exactly once, before emitting the synthetic error or [DONE] tail.
#[pyclass(module = "_cleaner_core")]
struct AgentResponse {
    frames: AgentFrames,
    active: Option<(Py<PyAny>, Py<PyAny>)>,
    tail: Option<Py<PyIterator>>,
}

#[pymethods]
impl AgentResponse {
    #[new]
    fn new(
        py: Python<'_>,
        protocol: &str,
        upstream: Py<PyAny>,
        stream: Py<PyAny>,
        end: Py<PyAny>,
    ) -> PyResult<Self> {
        Ok(Self {
            frames: AgentFrames::new(py, protocol, stream)?,
            active: Some((upstream, end)),
            tail: None,
        })
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Obj<'py>>> {
        if let Some((upstream, _)) = &self.active {
            let frame = self.frames.response(upstream.bind(py));
            if matches!(frame, Ok(Some(_))) {
                return frame;
            }
            self.close(py)?;
            frame?;
            self.tail = Some(self.frames.tail(py)?.try_iter()?.unbind());
        }
        match &self.tail {
            Some(tail) => tail.bind(py).clone().next().transpose(),
            None => Ok(None),
        }
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        self.tail = None;
        if let Some((_upstream, end)) = self.active.take() {
            end.call1(py, (self.frames.success(), self.frames.usage.bind(py)))?;
        }
        Ok(())
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    export!(
        m,
        agent_event_usage,
        agent_finished,
        agent_error_event,
        all_choices
    );
    m.add_class::<AgentResponse>()?;
    m.add_class::<AgentFrames>()
}

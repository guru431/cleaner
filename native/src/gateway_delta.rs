//! Buffering for incremental restoration. Byte limits bound the untrusted
//! provider stream. Parser offsets refer to characters, never UTF-8 bytes.
use super::super::stream::{delta_cut, raw_part};
use super::*;

const SPACES: [char; 4] = [' ', '\t', '\n', '\r'];
type Span = (usize, Option<usize>, String);
type Piece = (String, String);

fn byte(s: &str, at: usize) -> usize {
    s.char_indices().nth(at).map_or(s.len(), |(i, _)| i)
}

fn run_start(s: &str, at: usize) -> usize {
    let prefix = &s[..byte(s, at)];
    prefix
        .rfind(SPACES)
        .map_or(0, |i| prefix[..=i].chars().count())
}

#[pyclass(module = "_cleaner_core")]
pub(super) struct AgentDelta {
    links: bool,
    max_bytes: usize,
    openers: usize,
    factor: usize,
    held: String,
    parsed: usize,
    spent: usize,
    raw: Option<Vec<String>>,
}

impl AgentDelta {
    pub(super) fn for_stream(py: Python<'_>, links: bool, context: &Obj<'_>) -> PyResult<Self> {
        if links {
            // Until the last chunk the browser may still receive a <base> tag.
            context.setattr("base", true)?;
        }
        let module = py.import("cleaner.core.agent.stream")?;
        Ok(Self::new(
            links,
            module.getattr("LINK_BYTES")?.extract()?,
            module.getattr("LINK_OPENERS")?.extract()?,
            module.getattr("PARSE_FACTOR")?.extract()?,
        ))
    }

    pub(super) fn restore(
        &mut self,
        py: Python<'_>,
        chunk: Option<&str>,
        original: impl FnOnce(&str) -> PyResult<String>,
    ) -> PyResult<String> {
        let (mut output, piece) = match chunk {
            Some(value) if !self.links => (String::new(), self.plain(value)),
            Some(value) => {
                let module = py.import("cleaner.core.agent.stream")?;
                self.feed(
                    value,
                    &module.getattr("link_spans")?,
                    &module.getattr("open_ends")?,
                    &module.getattr("pending_opener")?,
                    &module.getattr("opener_tail")?,
                )?
            }
            None => (String::new(), self.finish()),
        };
        if !piece.is_empty() {
            output.push_str(&original(&piece)?);
        }
        Ok(output)
    }

    fn plain(&mut self, chunk: &str) -> String {
        self.held.push_str(chunk);
        self.take(delta_cut(&self.held, false))
    }
}

#[pymethods]
impl AgentDelta {
    #[new]
    fn new(links: bool, max_bytes: usize, openers: usize, factor: usize) -> Self {
        Self {
            links,
            max_bytes,
            openers,
            factor,
            held: String::new(),
            parsed: 0,
            spent: 0,
            raw: None,
        }
    }

    #[getter]
    fn text(&self) -> &str {
        &self.held[..self.parsed]
    }

    fn feed(
        &mut self,
        chunk: &str,
        links: &Obj<'_>,
        open_ends: &Obj<'_>,
        pending: &Obj<'_>,
        opener: &Obj<'_>,
    ) -> PyResult<Piece> {
        if !self.links {
            return Ok((String::new(), self.plain(chunk)));
        }
        let mut shown = String::new();
        let mut chunk = chunk;
        if let Some(raw) = self.raw.take() {
            let (at, rest) = raw_part(chunk, raw);
            self.raw = rest;
            let (prefix, tail) = chunk.split_at(byte(chunk, at));
            shown.push_str(prefix);
            if tail.is_empty() {
                return Ok((shown, String::new()));
            }
            chunk = tail;
        }
        self.held.push_str(chunk);
        if self.held.len() <= self.max_bytes {
            // Avoid rescanning long unbroken URLs for each incoming character.
            if !chunk.contains(SPACES) {
                return Ok((shown, String::new()));
            }
            self.parsed = self.held.len();
            if let Some(cut) = self.cut(links, opener)? {
                return Ok((shown, self.take(cut)));
            }
        }
        shown.push_str(&self.overflow(links, open_ends, pending, opener)?);
        Ok((shown, String::new()))
    }

    fn finish(&mut self) -> String {
        self.raw = None;
        self.parsed = 0;
        self.spent = 0;
        std::mem::take(&mut self.held)
    }
}

impl AgentDelta {
    fn take(&mut self, cut: usize) -> String {
        if cut == 0 {
            self.parsed = self.held.len();
            return String::new();
        }
        let mut piece = std::mem::take(&mut self.held);
        self.held = piece.split_off(byte(&piece, cut));
        self.parsed = self.held.len();
        self.spent = 0;
        piece
    }

    fn cut(&mut self, links: &Obj<'_>, opener: &Obj<'_>) -> PyResult<Option<usize>> {
        let s = &self.held;
        let n = s.chars().count();
        let budget = self.factor.saturating_mul(n).saturating_add(4096);
        self.spent = self.spent.saturating_add(n);
        if self.spent > budget {
            return Ok(None);
        }
        let mut cut = delta_cut(s, true);
        let value = text(links.py(), s);
        let Some(spans) = links
            .call1((&value, cut, self.openers))?
            .extract::<Option<Vec<Span>>>()?
        else {
            return Ok(None);
        };
        // Retreat to a fixed point: a new boundary can itself expose an
        // unfinished opener (e.g. src= followed by an unquoted value).
        for _ in 0..=self.openers {
            let before = cut;
            self.spent = self.spent.saturating_add(n);
            if let Some(start) = opener.call1((&value, cut))?.extract::<Option<usize>>()? {
                cut = run_start(s, start);
            }
            for (start, end, _) in &spans {
                if *start < cut && end.is_none_or(|i| i > cut) {
                    cut = run_start(s, *start);
                }
            }
            if self.spent > budget {
                return Ok(None);
            }
            if cut == before {
                return Ok(Some(cut));
            }
        }
        Ok(None)
    }

    fn overflow(
        &mut self,
        links: &Obj<'_>,
        open_ends: &Obj<'_>,
        pending: &Obj<'_>,
        opener: &Obj<'_>,
    ) -> PyResult<String> {
        let mut held = self.finish();
        let n = held.chars().count();
        let value = text(links.py(), &held);
        let spans = links.call1((&value, n, self.openers))?;
        let mut ends = open_ends
            .call1((&value, &spans))?
            .extract::<Vec<String>>()?;
        let tail = pending
            .call1((&value,))?
            .extract::<Option<(usize, String)>>()?;
        if ends.is_empty() && !spans.is_none() {
            let mut start = run_start(&held, tail.as_ref().map_or(n, |(i, _)| *i));
            if start > 0
                && let Some(i) = opener.call1((&value, start))?.extract::<Option<usize>>()?
            {
                start = run_start(&held, i);
            }
            if start > 0
                && n - start <= self.max_bytes
                && spans
                    .extract::<Vec<Span>>()?
                    .iter()
                    .all(|(_, end, _)| end.is_some_and(|i| i <= start))
            {
                let split = byte(&held, start);
                if held.len() - split <= self.max_bytes {
                    self.held = held.split_off(split);
                    self.parsed = self.held.len();
                    return Ok(held);
                }
            }
        }
        if let Some((_, end)) = tail {
            ends = vec![if ends.is_empty() { end } else { String::new() }];
        }
        self.raw = Some(ends);
        Ok(held)
    }
}

#[pyclass(module = "_cleaner_core")]
struct DeltaRestorer {
    delta: AgentDelta,
    #[pyo3(get)]
    original: Py<PyAny>,
    #[pyo3(get)]
    _link_context: Py<PyAny>,
}

impl DeltaRestorer {
    fn restore(&mut self, py: Python<'_>, chunk: Option<&str>) -> PyResult<String> {
        self.delta.restore(py, chunk, |value| {
            self.original.bind(py).call1((value,))?.extract()
        })
    }
}

#[pymethods]
impl DeltaRestorer {
    #[new]
    #[pyo3(signature=(state,settings,original=None,*,links=false,link_context=None))]
    fn new(
        state: &Obj<'_>,
        settings: &Obj<'_>,
        original: Option<Py<PyAny>>,
        links: bool,
        link_context: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        let py = state.py();
        let module = py.import("cleaner.core.agent.stream")?;
        let context = match link_context {
            Some(value) => value,
            None => module.call_method0("LinkContext")?.unbind(),
        };
        let delta = AgentDelta::for_stream(py, links, context.bind(py))?;
        let original = match original {
            Some(value) => value,
            None => {
                let options = PyDict::new(py);
                options.set_item("links", links)?;
                options.set_item("link_context", &context)?;
                module
                    .call_method("originals", (state, settings), Some(&options))?
                    .unbind()
            }
        };
        Ok(Self {
            delta,
            original,
            _link_context: context,
        })
    }

    #[getter]
    fn links(&self) -> bool {
        self.delta.links
    }

    #[getter]
    fn text(&self) -> &str {
        self.delta.text()
    }

    fn feed(&mut self, py: Python<'_>, chunk: &str) -> PyResult<String> {
        self.restore(py, Some(chunk))
    }

    fn finish(&mut self, py: Python<'_>) -> PyResult<String> {
        self.restore(py, None)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AgentDelta>()?;
    m.add_class::<DeltaRestorer>()
}

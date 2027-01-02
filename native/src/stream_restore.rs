//! Boundaries of partially received links. The application supplies the
//! exact same regex objects used to parse a complete Markdown/HTML answer.
use crate::{
    gateway::stream::safe_cut,
    restore_lookup::ChatAnswers,
    text::{space, word},
};
use pyo3::{
    prelude::*,
    types::{PySlice, PyString},
};
use std::collections::HashMap;

const LINE: &str = "\r\n";
type Obj<'py> = Bound<'py, PyAny>;
type Span = (usize, Option<usize>, String);

struct Ahead {
    chars: Vec<char>,
    cache: HashMap<char, (usize, Option<usize>)>,
}

impl Ahead {
    fn new(text: &str) -> Self {
        Self {
            chars: text.chars().collect(),
            cache: HashMap::new(),
        }
    }

    fn find(&mut self, what: char, from: usize) -> Option<usize> {
        if let Some(&(pos, result)) = self.cache.get(&what)
            && pos <= from
            && result.is_none_or(|i| i >= from)
        {
            return result;
        }
        let index = (from..self.chars.len()).find(|&i| {
            self.chars[i] == what
                || (what == '\n' && self.chars[i] == '\r' && i + 1 < self.chars.len())
        });
        self.cache.insert(what, (from, index));
        index
    }

    // Markdown definitions may put the target on the following line,
    // including continuation markers for a block quote.
    fn reference(&mut self, from: usize) -> Option<usize> {
        let spaces = |mut i: usize| {
            while matches!(self.chars.get(i), Some(' ' | '\t')) {
                i += 1;
            }
            i
        };
        let mut i = spaces(from);
        if self.chars.get(i) == Some(&'\r') {
            i += 1;
        }
        if self.chars.get(i) != Some(&'\n') {
            return self.find('\n', from);
        }
        i += 1;
        loop {
            let at = spaces(i);
            if self.chars.get(at) != Some(&'>') {
                break;
            }
            i = at + 1;
        }
        self.find('\n', i)
    }
}

fn end_if_match(
    pattern: &Obj<'_>,
    text: &Obj<'_>,
    start: usize,
    search: bool,
) -> PyResult<Option<usize>> {
    let found = pattern.call_method1(if search { "search" } else { "match" }, (text, start))?;
    if found.is_none() {
        Ok(None)
    } else {
        Ok(Some(found.call_method0("end")?.extract()?))
    }
}

// Merge the two ordered regex cursors lazily. Equal offsets must keep the
// link opener before the reference, matching the complete-answer grammar.
fn openers<'py>(
    text: &Obj<'py>,
    end: usize,
    link: &Obj<'py>,
    reference: &Obj<'py>,
) -> PyResult<impl Iterator<Item = PyResult<Obj<'py>>> + 'py> {
    let scan = |pattern: &Obj<'py>| -> PyResult<_> {
        Ok(pattern
            .call_method1("finditer", (text, 0, end))?
            .try_iter()?
            .peekable())
    };
    let mut left = scan(link)?;
    let mut right = scan(reference)?;
    let before = |a: &Obj<'py>, b: &Obj<'py>| -> PyResult<bool> {
        a.call_method0("start")?.le(b.call_method0("start")?)
    };
    Ok(std::iter::from_fn(move || {
        let take_left = match (left.peek(), right.peek()) {
            (None, _) => false,
            (_, None) | (Some(Err(_)), _) => true,
            (_, Some(Err(_))) => false,
            (Some(Ok(a)), Some(Ok(b))) => match before(a, b) {
                Ok(first) => first,
                Err(err) => return Some(Err(err)),
            },
        };
        if take_left { left.next() } else { right.next() }
    }))
}

#[pyfunction]
fn link_spans<'py>(
    text: &Obj<'py>,
    opener: &Obj<'py>,
    bounds: (usize, usize),
    reference: &Obj<'py>,
    stylesheet: &Obj<'_>,
    markdown: &Obj<'_>,
    link: &Obj<'_>,
) -> PyResult<Option<Vec<Span>>> {
    let mut spans = vec![];
    let mut covered = 0;
    let mut ahead = None;
    let (end, limit) = bounds;
    for (count, hit) in openers(text, end, opener, reference)?.enumerate() {
        let hit = hit?;
        if count >= limit {
            return Ok(None);
        }
        let start = hit.call_method0("start")?.extract::<usize>()?;
        if start < covered {
            continue;
        }
        let end = hit.call_method0("end")?.extract::<usize>()?;
        let source = text.extract::<&str>()?;
        let ahead = ahead.get_or_insert_with(|| Ahead::new(source));
        let (stop, by, real) = if hit.getattr("re")?.is(reference) {
            (ahead.reference(end), LINE.to_owned(), false)
        } else if hit.get_item("stylesheet")?.is_truthy()? {
            (
                end_if_match(stylesheet, text, end, true)?,
                String::new(),
                true,
            )
        } else if let Some(quote) = hit.get_item("quote")?.extract::<Option<char>>()? {
            let stop = ahead.find(quote, end).map(|pos| pos + 1);
            (stop, quote.to_string(), stop.is_some())
        } else {
            let token = hit.call_method0("group")?;
            let token = token.extract::<&str>()?;
            let import = hit.get_item("imp")?.is_truthy()?;
            if token.ends_with("](") {
                match end_if_match(markdown, text, start, false)? {
                    Some(i) => (Some(i), LINE.to_owned(), true),
                    None => (ahead.find('\n', end), LINE.to_owned(), false),
                }
            } else if token.ends_with('<') {
                (ahead.find('\n', end), LINE.to_owned(), false)
            } else if !import
                && start > 0
                && ahead
                    .chars
                    .get(start - 1)
                    .is_some_and(|&c| word(c) || c == '-')
            {
                (Some(end), String::new(), false)
            } else {
                let found = end_if_match(link, text, start, false)?;
                let stop = found.filter(|&pos| {
                    pos < ahead.chars.len()
                        && !(import
                            && pos + 1 == ahead.chars.len()
                            && source.ends_with(['/', '\\']))
                });
                (stop, String::new(), found.is_some())
            }
        };
        spans.push((start, stop, by));
        let Some(stop) = stop else {
            break;
        };
        if real {
            covered = stop;
        }
    }
    Ok(Some(spans))
}

#[pyfunction]
fn open_ends<'py>(
    text: &Obj<'py>,
    opener: &Obj<'py>,
    reference: &Obj<'py>,
    spans: Option<Vec<Span>>,
) -> PyResult<Vec<String>> {
    let pending = match spans {
        None => 0,
        Some(spans) => match spans.into_iter().find(|s| s.1.is_none()) {
            Some(s) => s.0,
            None => return Ok(vec![]),
        },
    };
    let whitespace = text
        .extract::<&str>()?
        .trim_end_matches([' ', '\t', '\r'])
        .chars()
        .count();
    let mut ends = vec![];
    for hit in openers(text, text.len()?, opener, reference)? {
        let hit = hit?;
        if hit.call_method0("start")?.extract::<usize>()? < pending {
            continue;
        }
        let by = if hit.getattr("re")?.is(reference) {
            if hit.call_method0("end")?.extract::<usize>()? >= whitespace {
                "reference"
            } else {
                LINE
            }
        } else if hit.get_item("quote")?.is_truthy()? {
            let quote = hit.get_item("quote")?.extract::<String>()?;
            if !ends.contains(&quote) {
                ends.push(quote);
            }
            continue;
        } else {
            let group = hit.call_method0("group")?;
            let value = group.extract::<&str>()?;
            if !value.ends_with("](") && !value.ends_with('<') {
                return Ok(vec![String::new()]);
            }
            LINE
        };
        if !ends.iter().any(|s| s == by) {
            ends.push(by.to_owned());
        }
    }
    Ok(ends)
}

#[pyfunction]
fn opener_tail(text: &Obj<'_>, end: usize, pattern: &Obj<'_>) -> PyResult<Option<usize>> {
    let hit = pattern.call_method1("search", (text, 0, end))?;
    if hit.is_none() {
        Ok(None)
    } else {
        Ok(Some(hit.call_method0("start")?.extract()?))
    }
}

#[pyfunction]
fn pending_opener(text: &Obj<'_>, pattern: &Obj<'_>) -> PyResult<Option<(usize, &'static str)>> {
    let tail = pattern.call_method1("search", (text,))?;
    if tail.is_none() {
        return Ok(None);
    }
    let kind = if tail.get_item("equal")?.is_truthy()? {
        "value"
    } else if tail.get_item("attr")?.is_truthy()?
        && text
            .extract::<&str>()?
            .chars()
            .next_back()
            .is_some_and(space)
    {
        "attribute"
    } else {
        ""
    };
    Ok(Some((tail.call_method0("start")?.extract()?, kind)))
}

// Return the protected cut and the extent of the unmodified suffix that
// may be shown. A parse overflow must never expose an unverified expansion.
#[pyfunction]
fn stream_prefix(
    text: &Obj<'_>,
    previous: usize,
    limit: usize,
    links: &Obj<'_>,
    tail: &Obj<'_>,
) -> PyResult<(usize, usize)> {
    let s = text.extract::<&str>()?;
    let prefix = s
        .rfind([' ', '\t', '\r', '\n'])
        .map_or(0, |i| s[..=i].chars().count());
    let Some(spans) = links
        .call1((text, prefix, limit))?
        .extract::<Option<Vec<Span>>>()?
    else {
        return Ok((previous, safe_cut(s)));
    };
    let mut cut = prefix;
    for _ in 0..=limit {
        let before = cut;
        let found = tail.call_method1("search", (text, 0, cut))?;
        if !found.is_none() {
            cut = found.call_method0("start")?.extract()?;
        }
        for &(start, end, _) in &spans {
            if start < cut && end.is_none_or(|stop| stop > cut) {
                cut = start;
            }
        }
        if cut == before {
            return Ok((cut, if cut == prefix { safe_cut(s) } else { cut }));
        }
    }
    Ok((previous, previous))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AnswerStream>()?;
    m.add_function(wrap_pyfunction!(link_spans, m)?)?;
    m.add_function(wrap_pyfunction!(open_ends, m)?)?;
    m.add_function(wrap_pyfunction!(opener_tail, m)?)?;
    m.add_function(wrap_pyfunction!(pending_opener, m)?)?;
    m.add_function(wrap_pyfunction!(stream_prefix, m)?)?;
    Ok(())
}

/// A chat preview shows the entire safe prefix, unlike an agent delta. Keep
/// the source until finish: a later base tag may affect an earlier relative URL.
#[pyclass(subclass, module = "_cleaner_core")]
struct AnswerStream {
    #[pyo3(get)]
    state: Py<PyAny>,
    #[pyo3(get)]
    settings: Py<PyAny>,
    answers: ChatAnswers,
    spans: Py<PyAny>,
    tail: Py<PyAny>,
    text: String,
    cut: usize,
    shown: String,
}

#[pymethods]
impl AnswerStream {
    #[new]
    fn new(state: Obj<'_>, settings: Obj<'_>) -> PyResult<Self> {
        let py = state.py();
        let api = py.import("cleaner.core.restore")?;
        let answers = ChatAnswers::new(state.clone().unbind(), settings.clone().unbind(), false);
        Ok(Self {
            state: state.unbind(),
            settings: settings.unbind(),
            answers,
            spans: api.getattr("link_spans")?.unbind(),
            tail: api.getattr("_GRAMMAR")?.getattr("tail")?.unbind(),
            text: String::new(),
            cut: 0,
            shown: String::new(),
        })
    }

    #[getter]
    fn text(&self) -> &str {
        &self.text
    }

    fn feed(&mut self, py: Python<'_>, chunk: &str) -> PyResult<String> {
        self.text.push_str(chunk);
        let source = PyString::new(py, &self.text);
        let (cut, end) = stream_prefix(
            source.as_any(),
            self.cut,
            256,
            self.spans.bind(py),
            self.tail.bind(py),
        )?;
        let take = |start: usize, stop: usize| {
            source.get_item(PySlice::new(py, start as isize, stop as isize, 1))
        };
        if cut != self.cut {
            self.shown = self
                .answers
                .__call__(&take(0, cut)?, true)?
                .getattr("text")?
                .extract()?;
            self.cut = cut;
        }
        let mut output = self.shown.clone();
        if cut < end {
            output.push_str(take(cut, end)?.extract::<&str>()?);
        }
        Ok(output)
    }

    fn finish<'py>(&mut self, py: Python<'py>) -> PyResult<Obj<'py>> {
        self.answers.__call__(&PyString::new(py, &self.text), false)
    }
}

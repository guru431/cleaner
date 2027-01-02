//! Recognition rules shared by the standalone core and Python match adapters.
//! The externally supplied ranges are scalar offsets, never UTF-8 bytes.
use crate::{entities::digit, numbers::Range, text::space};
use std::collections::HashSet;

type Words = HashSet<String>;

// Patterns are constant. Compile once per use site and share between requests.
macro_rules! re {
    ($pat:expr) => {{
        static REGEX: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($pat).unwrap());
        &*REGEX
    }};
}

struct Input<'a> {
    text: &'a str,
    bytes: Vec<usize>,
}

impl<'a> Input<'a> {
    fn new(text: &'a str) -> Self {
        let bytes = if text.is_ascii() {
            vec![]
        } else {
            text.char_indices()
                .map(|(i, _)| i)
                .chain([text.len()])
                .collect()
        };
        Self { text, bytes }
    }

    fn byte(&self, n: usize) -> Option<usize> {
        if self.bytes.is_empty() {
            (n <= self.text.len()).then_some(n)
        } else {
            self.bytes.get(n).copied()
        }
    }

    fn slice(&self, (start, end): Range) -> Option<&'a str> {
        self.text.get(self.byte(start)?..self.byte(end)?)
    }

    fn after(&self, end: usize) -> Option<&'a str> {
        self.text.get(self.byte(end)?..)
    }

    fn before(&self, start: usize) -> Option<&'a str> {
        self.text.get(..self.byte(start)?)
    }

    fn position(&self, byte: usize) -> usize {
        if self.bytes.is_empty() {
            byte
        } else {
            self.bytes.partition_point(|&b| b < byte)
        }
    }

    fn range(&self, m: regex::Match<'_>) -> Range {
        (self.position(m.start()), self.position(m.end()))
    }

    // Rust regex has no lookbehind. A rejected candidate must not consume
    // another valid start, while success resumes after the whole field.
    fn scan(
        &self,
        pattern: &regex::Regex,
        mut accept: impl FnMut(&regex::Captures<'_>) -> Option<usize>,
    ) {
        let mut from = 0;
        while let Some(caps) = pattern.captures_at(self.text, from) {
            let m = caps.get(0).unwrap();
            from = accept(&caps)
                .unwrap_or_else(|| m.start() + m.as_str().chars().next().unwrap().len_utf8());
        }
    }
}

#[cfg(feature = "python")]
#[path = "detectors_capture.rs"]
mod capture;
#[cfg(feature = "python")]
#[path = "detectors_span.rs"]
mod span;
#[cfg(feature = "python")]
pub(crate) use span::Span;
#[cfg(any(feature = "python", test))]
#[path = "detectors_merge.rs"]
mod combine;
#[cfg(feature = "python")]
pub(crate) use combine::{MergedSpan, merge_findings};
#[path = "detectors_commands.rs"]
mod commands;
#[path = "detectors_composed.rs"]
pub mod composed;
#[path = "detectors_credentials.rs"]
pub mod credentials;
#[path = "detectors_dictionary.rs"]
pub mod dictionary;
#[path = "detectors_hosts.rs"]
mod hosts;
#[path = "detectors_infra.rs"]
pub mod infra;
#[path = "detectors_keys.rs"]
pub mod keys;
#[path = "detectors_llm.rs"]
pub mod llm;
#[path = "detectors_ner.rs"]
pub mod ner;
#[path = "detectors_network.rs"]
pub mod network;
#[path = "detectors_orgs.rs"]
pub mod orgs;
#[path = "detectors_rules.rs"]
pub mod rules;
#[path = "detectors_secrets.rs"]
pub mod secrets;
#[path = "detectors_vocabulary.rs"]
mod vocabulary;

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
fn invalid() -> PyErr {
    pyo3::exceptions::PyValueError::new_err("invalid Cleaner detection data")
}

#[cfg(feature = "python")]
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    #[pyfunction]
    fn builtin_lists<'py>(
        base: std::path::PathBuf,
        factory: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let py = factory.py();
        let lists = pyo3::types::PyDict::new(py);
        for field in [
            "well_known_domains",
            "generic_labels",
            "builtin_accounts",
            "ambiguous_suffixes",
            "tenant_suffixes",
        ] {
            let contents = std::fs::read_to_string(base.join(format!("{field}.txt")))?;
            let entries = contents
                .lines()
                .map(|line| line.trim_matches(space))
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .map(str::to_lowercase)
                .collect::<Words>();
            lists.set_item(field, pyo3::types::PyFrozenSet::new(py, entries)?)?;
        }
        factory.call((), Some(&lists))
    }

    #[pyfunction]
    fn secret_plugins<'py>(
        plugins: &Bound<'py, PyAny>,
        skipped: Words,
        groups: Vec<String>,
    ) -> PyResult<Bound<'py, pyo3::types::PyTuple>> {
        let mut rules = vec![];
        for plugin in plugins.try_iter()? {
            let plugin = plugin?;
            if skipped.contains(plugin.getattr("__name__")?.extract::<&str>()?) {
                continue;
            }
            for pattern in plugin.call0()?.getattr("denylist")?.try_iter()? {
                let pattern = pattern?;
                let source = pattern.getattr("pattern")?;
                let text = source.extract::<&str>()?;
                let needs_words = groups.iter().any(|prefix| text.contains(prefix));
                rules.push((pattern, needs_words));
            }
        }
        pyo3::types::PyTuple::new(plugins.py(), rules)
    }
    m.add_function(wrap_pyfunction!(builtin_lists, m)?)?;
    m.add_class::<Span>()?;
    m.add_function(wrap_pyfunction!(span::policy_catalog, m)?)?;
    m.add_function(wrap_pyfunction!(secret_plugins, m)?)?;
    secrets::register(m)?;
    combine::register(m)?;
    composed::register(m)?;
    credentials::register(m)?;
    dictionary::register(m)?;
    infra::register(m)?;
    rules::register(m)?;
    ner::register(m)?;
    orgs::register(m)?;
    llm::register(m)?;
    Ok(())
}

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
}

#[cfg(feature = "python")]
#[path = "detectors_capture.rs"]
mod capture;
#[cfg(any(feature = "python", test))]
#[path = "detectors_merge.rs"]
mod combine;
#[path = "detectors_composed.rs"]
pub mod composed;
#[path = "detectors_credentials.rs"]
pub mod credentials;
#[path = "detectors_dictionary.rs"]
pub mod dictionary;
#[cfg(any(feature = "python", test))]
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

#[cfg(feature = "python")]
use pyo3::prelude::*;

#[cfg(feature = "python")]
fn invalid() -> PyErr {
    pyo3::exceptions::PyValueError::new_err("invalid Cleaner detection data")
}

#[cfg(feature = "python")]
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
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

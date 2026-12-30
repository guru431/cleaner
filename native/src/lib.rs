//! Offline processing for Cleaner. All public offsets count Unicode code points.
#![forbid(unsafe_code)]

pub mod address;
pub mod config;
pub mod contacts;
pub mod crypto;
pub mod identifiers;
pub mod ingest;
pub mod leak;
pub mod ledger;
pub mod matching;
pub mod merge;
pub mod models;
pub mod numbers;
pub mod restore;
pub mod settings;
pub mod surrogates;
pub mod text;

#[cfg(feature = "python")]
mod python;

//! Offline processing for Cleaner. All public offsets count Unicode code points.
#![forbid(unsafe_code)]

pub mod address;
pub mod admission;
pub mod chat;
pub mod codec;
pub mod config;
pub mod contacts;
pub mod crypto;
pub mod detectors;
pub mod documents;
pub mod entities;
pub mod exchange;
pub mod gateway;
pub mod identifiers;
pub mod impact;
pub mod ingest;
pub mod leak;
pub mod ledger;
pub mod matching;
pub mod merge;
pub mod models;
pub mod numbers;
pub mod office;
pub mod policy;
pub mod restore;
pub mod review;
pub mod settings;
pub mod surrogates;
pub mod text;

#[cfg(feature = "python")]
mod api;
#[cfg(feature = "python")]
mod python;
#[cfg(feature = "python")]
mod storage;

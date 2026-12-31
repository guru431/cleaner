//! Offline processing for Cleaner. All public offsets count Unicode code points.
#![forbid(unsafe_code)]

pub mod address;
pub mod admission;
pub mod annotations;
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
pub mod pipeline;
pub mod policy;
#[cfg(any(feature = "python", test))]
mod quality;
pub mod restore;
#[cfg(feature = "python")]
mod restore_lookup;
pub mod review;
pub mod settings;
pub mod surrogates;
pub mod tables;
pub mod text;

#[cfg(feature = "python")]
mod administration;
#[cfg(feature = "python")]
mod api;
#[cfg(feature = "python")]
mod document_io;
#[cfg(feature = "python")]
mod fingerprint;
#[cfg(feature = "python")]
mod impact_preview;
#[cfg(feature = "python")]
mod model_passes;
#[cfg(feature = "python")]
mod python;
#[cfg(feature = "python")]
mod service;
#[cfg(feature = "python")]
mod storage;
#[cfg(feature = "python")]
mod stream_restore;
#[cfg(feature = "python")]
mod visible;
#[cfg(feature = "python")]
mod web;

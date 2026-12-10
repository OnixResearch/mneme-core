//! Transport-neutral local agent memory API.
//!
//! Commands and results are versioned tagged JSON documents. The CLI and local
//! stdio MCP adapters call this crate; they do not own storage or inference.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(unknown_lints)] // Octet custom lint names are unknown to rustc

pub mod command;
pub mod error;
pub mod federation;
pub mod molten;
mod recall;
pub mod service;

pub use command::{
    ApiCommand, COMMAND_FORMAT, COMMAND_VERSION, LocalSession, RESULT_FORMAT, RESULT_VERSION,
    RULE_BUNDLE_SCHEMA_VERSION, ReasonQuery, ReviseAction, SessionConfig, StructuredQuery, decode,
    parse_bundle, parse_rule,
};
pub use error::{ApiError, ApiErrorCode, CallResult, FORGOTTEN_TARGET, UNAVAILABLE_RECORD};
pub use recall::{MAX_CHUNK_OVERLAP_BYTES, MAX_LANGUAGE_HINT_BYTES};
pub use service::{
    ApiService, CallResponse, FederatedReasonRequest, FederatedReasonSource,
    FederatedReasonWithSourcesRequest, error_document, error_document_for,
};

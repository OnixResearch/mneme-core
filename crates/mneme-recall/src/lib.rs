//! Authorized, bounded, attributed memory recall.
//!
//! Lexical, local token-vector, and opt-in semantic candidates come from one
//! pinned scoped snapshot. Optional structured candidates retain Datalog
//! coverage and derivations. Ranking is non-exhaustive by construction: no
//! recall response establishes factual absence.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(unknown_lints)] // Octet custom lint names are unknown to rustc

pub mod budget;
pub mod engine;
pub mod expansion;
pub mod failure;
pub mod inference;
pub mod lookup;
pub mod model;
pub mod ppr;
pub mod semantic;
pub mod temporal;

pub use budget::{
    DEFAULT_QUERY_BUDGET_BYTES, HARD_MAX_QUERY_BYTES, QUERY_BUDGET_PASS_THROUGH,
    QUERY_BUDGET_STRATEGY, QueryBudgetMetadata, SelectedQuery, select_query_budget,
};
pub use engine::{FUSION_POLICY_VERSION, Service, pre_rrf_normalized_score};
pub use failure::{QueryError, Result};
pub use lookup::{
    LEXICAL_INDEX_VERSION, LEXICAL_INDEX_VERSION_V2, VECTOR_INDEX_VERSION, lexical_terms,
    lexical_terms_with_language,
};
pub use model::{
    BudgetUse, CalibrationConfig, Candidate, ClaimStatus, ContentKind, Context, DataBoundary,
    Evidence, Execution, IndexCoverage, InvocationObservation, LexicalField, LexicalVersion,
    MediaCitation, Mode, ModeReport, ModeStatus, Omission, PlannedResponse, RecallDiagnostics,
    RecallOptions, Request, Response, SemanticObservation, StructuredRequest, TemporalMode,
};
pub use semantic::{
    DocumentAggregation, EmbeddingNormalization, EmbeddingPooling, EmbeddingSettings,
    SemanticModelIdentity, SemanticRequest, SimilarityMetric,
};
pub use temporal::{
    BitemporalIndex, DocumentTemporal, IntervalQueryResult, RelativeTemporalPolicy,
    TEMPORAL_INDEX_VERSION, TemporalAxis, TemporalConstraint, TemporalPlan, plan_temporal_query,
    temporal_proximity,
};

/// Recall contract/index schema version.
pub const INDEX_SCHEMA_VERSION: u32 = 1;

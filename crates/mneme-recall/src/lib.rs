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
pub mod catalytic;
pub mod engine;
pub mod expansion;
pub mod failure;
pub mod inference;
pub mod lexical_disk;
pub mod lookup;
pub mod model;
pub mod noble;
pub mod ppr;
pub mod rerank;
pub mod semantic;
pub mod shards;
pub mod temporal;
pub mod treenav;

pub use budget::{
    DEFAULT_QUERY_BUDGET_BYTES, HARD_MAX_QUERY_BYTES, MAX_SALIENT_TERMS, QUERY_BUDGET_PASS_THROUGH,
    QUERY_BUDGET_STRATEGY, QueryBudgetMetadata, SelectedQuery, select_query_budget,
};
pub use catalytic::{
    CATALYTIC_RERANKER_ADAPTER_ID, CATALYTIC_RERANKER_MODEL_ID, CATALYTIC_RERANKER_MODEL_REVISION,
    CATALYTIC_SCORE_SCALE, CatalyticConfig, CatalyticReranker, CatalyticScore,
    DEFAULT_BASE_WEIGHT_PPM, DEFAULT_BRIDGE_WEIGHT_PPM, DEFAULT_DIRECT_EDGE_THRESHOLD_PPM,
    DEFAULT_DUPLICATE_CLUSTER_THRESHOLD_PPM, DEFAULT_MAX_CLUSTERS, DEFAULT_MAX_CONCEPT_TERMS,
    DEFAULT_REDUNDANCY_PENALTY_WEIGHT_PPM, HARD_MAX_CLUSTERS, HARD_MAX_CONCEPT_TERMS,
};
pub use engine::{FUSION_POLICY_VERSION, Service, pre_rrf_normalized_score};
pub use failure::{QueryError, Result};
pub use lexical_disk::{
    ImmutableSegment, LEXICAL_DISK_INDEX_VERSION, LEXICAL_DISK_SCHEMA_VERSION,
    LEXICAL_DISK_STORAGE_ROLE, LexicalDiskError, LexicalDocInput, LexicalFence, LexicalLoadOutcome,
    LexicalMeta, LexicalSearchHit, MAX_SEGMENTS_BEFORE_COMPACTION, RECALL_INDEX_ROOT_DIR,
    SegmentManifest, SegmentedBm25fIndex, WAND_BLOCK_SIZE, WandQueryStats, lexical_projection_name,
    purge_stale_generation_indexes, scope_dir_hash, scope_index_dir,
    tombstone_and_unlink_scope_index,
};
pub use lookup::{
    LEXICAL_INDEX_VERSION, LEXICAL_INDEX_VERSION_V2, VECTOR_INDEX_VERSION, lexical_terms,
    lexical_terms_with_language,
};
pub use model::{
    BudgetUse, CalibrationConfig, Candidate, ClaimStatus, ContentKind, Context, DataBoundary,
    Evidence, Execution, FUSION_WEIGHT_SCALE_PPM, HybridFusionConfig, IndexCoverage,
    InvocationObservation, LexicalField, LexicalVersion, MediaCitation, Mode, ModeReport,
    ModeStatus, Omission, PlannedResponse, RecallDiagnostics, RecallOptions, Request, Response,
    SemanticObservation, StructuredRequest, TemporalMode,
};
pub use noble::{
    NOBLE_ADAPTER_ID, NOBLE_MIN_CASTORE_ENVELOPES, NOBLE_MIN_FN_CHAINS, NOBLE_MIN_FN_FUSIONS,
    NOBLE_MIN_FN_NODES, NobleCompletionProof, NobleDescriptorInputs, NobleHealthAttestation,
    canonical_sha256, derive_noble_model_descriptor, noble_artifact_sha256, noble_worker_command,
    normalize_noble_endpoint, parse_and_verify_noble_health, parse_http_response,
    parse_noble_completion_proof, prepare_deterministic_chat_request,
    verify_completion_matches_health, verify_noble_health,
};
pub use rerank::{
    BELOW_RERANKER_MIN_SCORE, RERANKER_CONTRACT_VERSION, RERANKER_UNSCORED_TAIL_OMISSION,
    RerankCandidate, RerankDiagnostics, RerankError, RerankScore, RerankStatus, Reranker,
    RerankerBinding, RerankerConfig, RerankerIdentity,
};
pub use semantic::{
    DocumentAggregation, EmbeddingNormalization, EmbeddingPooling, EmbeddingSettings,
    SemanticModelIdentity, SemanticRequest, SimilarityMetric,
};
pub use shards::{
    ChunkingConfig, DEFAULT_IVF_NPROBE, Float32Retention, HierarchicalChunk, IVF_MIN_CHUNKS,
    IvfCluster, IvfRoutingIndex, MAX_IVF_CLUSTERS, MAX_SHARD_CHUNKS, MAX_SHARD_DIMENSIONS,
    MAX_SHARD_FILE_BYTES, QuantizationMode, QuantizedChunk, QuantizedVector, ScopeVectorShard,
    ShardDiagnostics, ShardError, ShardFence, ShardHeader, ShardLoadOutcome, ShardSearchConfig,
    ShardSearchHit, ShardStatus, VECTOR_SHARD_INDEX_VERSION, VECTOR_SHARD_INVENTORY_LOCATOR,
    VECTOR_SHARD_SCHEMA_VERSION, VECTOR_SHARD_STORAGE_ROLE, VectorChunkInput,
    chunk_document_hierarchical, load_scope_shard, purge_scope_shard, quantize_vector_f32,
    quantize_vector_f64, save_scope_shard, scope_projection_name, scope_shard_hash,
    scope_shard_path,
};
pub use temporal::{
    BitemporalIndex, DocumentTemporal, IntervalQueryResult, RelativeTemporalPolicy,
    TEMPORAL_INDEX_VERSION, TemporalAxis, TemporalConstraint, TemporalPlan, plan_temporal_query,
    temporal_proximity,
};
pub use treenav::{
    ByteSpan, DEFAULT_BEAM_WIDTH, DEFAULT_MAX_DEPTH, DEFAULT_MAX_NODES_VISITED,
    DEFAULT_MAX_RESULTS, DEFAULT_SUMMARY_TERM_LIMIT, HARD_MAX_BEAM_WIDTH, HARD_MAX_DEPTH,
    HARD_MAX_NODES_VISITED, HARD_MAX_OUTLINE_SECTIONS, HARD_MAX_RESULTS, MAX_HEADING_DEPTH,
    OutlineFormat, OutlineNode, OutlineTree, PathStep, TREENAV_SCORE_SCALE, TermFrequency,
    TokenSummary, TreeNavConfig, TreeNavError, TreeNavHit, TreeNavResult, navigate_outline_tree,
};

/// Recall contract/index schema version.
pub const INDEX_SCHEMA_VERSION: u32 = 1;

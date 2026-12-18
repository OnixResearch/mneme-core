//! Mneme's durable workspace.
//!
//! The store owns the SQLite ledger, immutable content-addressed blobs, one
//! serialized commit coordinator, base-revision compare-and-swap, scoped
//! idempotency, publication intents, and startup recovery. It consumes
//! `mneme-core` records and never duplicates their schema or transport policy.

#![allow(unknown_lints, module_file_count, type_accumulation)] // intentional top-level store module layout and public re-exports
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod branch;
pub mod catalog;
pub mod coordinator;
pub mod dedup;
pub mod error;
pub mod injectors;
pub mod keytree;
pub mod lifecycle;
pub mod outboard;
pub mod payload;
pub mod portability;
pub mod requests;
pub mod timekeeper;
#[cfg(feature = "trace-spec")]
pub mod trace;
pub mod vault_derivation;

pub use branch::{
    BlastRadiusEntry, BranchCommitCommand, BranchCommitOutcome, BranchConflict, BranchDiff,
    BranchId, BranchMergeOutcome, BranchMetadata, BranchSnapshot, BranchState, ConflictChoice,
    ConflictReport, DisputedMergePair, MergeOutcome, MergePolicy, MergedBranch, RebaseOutcome,
    UpdatedRecord, valid_time_overlaps,
};
pub use catalog::{Manifest, ManifestMapRoots, ManifestProfile, ManifestRecord, ManifestV2};
pub use coordinator::verify::{
    IssueKind, OrphanBlob, OrphanReason, ScrubControl, ScrubOutcome, ScrubProgress, ScrubReport,
    VerifyIssue, VerifyMode, VerifyReport, verify_workspace,
};
pub use coordinator::{
    CommitOutcome, ConsistencyProof, CustodyGuard, CustodyState, DocumentMetadata, DocumentQuery,
    EntityMetadata, EntityQuery, FOLDER_WORKSPACE_DIRECTORY, HistoryLeaf, HistoryTreeDb,
    HistoryTreeHead, InclusionProof, JobClaim, LAYOUT_VERSION, LEDGER_FILE, MAX_METADATA_PAGE_SIZE,
    MergeDecisionPresence, MetadataPage, MixedScopeClassPolicy, MixedScopeConflict,
    ProjectionRegistration, ProjectionResolution, ProjectionState, PublicationOutcome,
    PublicationState, READER_VERSION, ReadTrace, RecordRevisionCommit, RecordRevisionCommitPage,
    RecoveryReport, RelationMetadata, RelationQuery, RevisionCommit, RevisionDelta, ScanBudget,
    SharedRecordCache, Snapshot, SnapshotHandle, WRITER_VERSION, Workspace, WorkspaceConfig,
    WorkspaceStatus, digest_to_kernel, hash_history_interior, hash_history_leaf,
    is_draft_session_artifact,
};
pub use dedup::{BlobChunking, FastCdcConfig};
pub use error::{Failure, Result};
pub use injectors::{FaultAt, FaultInjector, FaultPoint, NoFaults};
pub use keytree::{KeyPunctureBarrier, PuncturableTree, PunctureReport};
pub use lifecycle::{
    BlobPurgeOutcome, RetentionCommit, RetentionJobState, RetentionLocationPlan,
    RetentionLocationState, RetentionLocationStateRecord, RetentionOperation, RetentionParticipant,
    RetentionSelector, RetentionSuppression, SuppressionMode,
};
pub use outboard::verify_span_range;
pub use payload::BlobCompression;

/// Ensure a `bao-tree` outboard sidecar exists for a large BLAKE3 blob.
pub fn ensure_outboard(
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
) -> error::Result<bool> {
    outboard::ensure(root, digest)
}

/// Deterministically rebuild the `bao-tree` outboard sidecar from the canonical blob.
pub fn rebuild_outboard(
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
) -> error::Result<bool> {
    outboard::rebuild(root, digest)
}
pub use requests::{
    CommitCommand, ImportCandidateDraft, PublicationDraft, RecordDraft, SourceBlobDraft,
};
pub use timekeeper::{Clock, FixedClock, SystemClock};
pub use vault_derivation::{
    ARTIFACT_BELIEF_PROJECTION_TREE, ARTIFACT_BOUNDED_SUMMARIES,
    ARTIFACT_CANONICAL_FACTS_PRESERVES, ARTIFACT_HYPOTHESES_AND_CONFLICTS, BLAKE3_HEX_LENGTH,
    COMMIT_DERIVATION_DOMAIN_V1, COMMIT_DERIVATION_SCHEMA_V1, MAXIMUM_FOD_SAMPLER_PARAM_BYTES,
    MAXIMUM_FOD_SAMPLER_PARAMS, MAXIMUM_VAULT_DERIVATION_PARENTS, SNAPSHOT_TREE_DOMAIN_V1,
    TREE_DIGEST_DOMAIN_V1, VaultDerivationEnvelopeV1, VaultDerivationError, VaultDerivationKind,
    VaultDerivationStage, VaultFodProvenance, canonical_tree_digest, is_canonical_blake3_hex,
    snapshot_tree_id,
};

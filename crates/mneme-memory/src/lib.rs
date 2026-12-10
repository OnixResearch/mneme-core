//! Attributed evidence and belief semantics over the committed workspace.
//!
//! This crate consumes `mneme-core` records and `mneme-store` snapshots. It does
//! not define a second store or query engine: source spans, lifecycle decisions,
//! support eligibility, conflicts, ancestry, and explanations are derived from
//! the one committed revision. Recording, promotion, retraction, and correction
//! go through the workspace coordinator with the caller's base revision and
//! idempotency key.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![allow(unknown_lints)] // Octet custom lint names are unknown to rustc
#![allow(
    unexpected_cfgs,
    reason = "Dylint supplies the optional library selector"
)]
#![cfg_attr(dylint_lib = "octet", feature(register_tool), register_tool(octet))]

pub mod authorization;
pub mod beliefs;
pub mod exchange;
pub mod failure;
#[path = "authenticated/import.rs"]
mod inbound;
pub mod model;
pub mod oracle;
pub mod playbook;
#[path = "scopepolicy.rs"]
pub mod scope_policy;
pub mod service;

pub use authorization::Access;
pub use beliefs::antichain::{MAX_ANTICHAIN_SETS, absorb_support_sets};
pub use beliefs::aspic::{
    ArgumentationStatus, ArgumentationVerdict, DefeatKind, DefeatReason, EXPLICIT_DEFEAT_KEY,
    Opinion,
};
pub use beliefs::aumann::{
    DisagreementKind, DisagreementReport, decompose_disagreement,
    decompose_disagreement_with_regimes,
};
pub use beliefs::calculus::{
    FluentEvent, FluentTransitionKind, InertialFluent, clip_inertial_fluents,
};
pub use beliefs::calibration::{
    BRIER_SCALE, CalibratedEvidenceItem, CalibrationLedger, CalibrationOutcome, CalibrationSource,
    OutcomeTruth, POSITIVE_PREDICTION_THRESHOLD_PPM, PROBABILITY_SCALE, PROBABILITY_SCALE_U128,
    ProducerCalibration, discount_opinion, project_calibrated_opinion,
};
pub use beliefs::lineage::{
    CollapsedChain, EffectiveSampleSize, LineageEvidenceItem, LineageTraversal,
    MAX_LINEAGE_TRAVERSAL_NODES, READ_SET_ALT_FIELD, READ_SET_FIELD, ReadSetGraph, ReadSetLineage,
    ReadSetObservation, compute_effective_sample_size, project_assertion_lineage_opinion,
    project_lineage_adjusted_opinion,
};
pub use beliefs::traits::{
    DeadReason, FunctionalViolation, PREDICATE_TRAIT_PREDICATE, PredicateTrait, QueryLayer,
    SlotDiffEntry, SlotQuery, SlotStatus, parse_predicate_trait_value, predicate_trait_value,
};
pub use beliefs::voi::{
    AssumptionRole, CandidateExperiment, EpistemicDebtItem, RankedExperiment, compare_rationals,
    compute_epistemic_debt, plan_crucial_experiments,
};
pub use beliefs::warrant::{
    DerivedClaimCandidate, EpistemicPosture, PremiseWarrant, WarrantDecision, WarrantViolation,
    audit_epistemic_warrant, check_warrant_conservation,
};
pub use beliefs::{
    BeliefView, BitemporalChange, BitemporalChangeKind, BitemporalDiff, ConflictGroup,
    Corroboration, DerivationAlternative, EXPLICIT_AUTHORED_PREDICATE, EvidenceExplanation,
    Explanation, Policy, SlotDiffRequest, SourceExcerpt, SourceStatus, ValidatedEvidence, View,
    valid_time_to_kernel,
};
pub use failure::{EvidenceError, Result};
pub use inbound::{
    AdmissionError, AuthenticatedBundle, AuthenticationError, Bundle, ExternalAssertion,
    ImportCommitError, ImportCommitOutcome, ImportPlan, ImportPolicy, ImportPolicyConfig,
    ImportRequest, KeyState, LocalMapping, MAX_ASSERTION_BYTES, MAX_BUNDLE_BYTES, MAX_SOURCE_BYTES,
    MAX_VALIDITY_WINDOW_SECONDS, PolicyError, authenticate_json, commit_import, plan_import,
};
pub use mneme_core::Origin;
pub use model::{
    AssertionView, ClaimType, CommentView, DecisionKind, DecisionView, DerivationView, EpisodeType,
    EpisodeView, EvidenceView, OracleVerdictView, RecognitionRunView, RecognitionSegmentView,
    SourceAvailability, SourceView, Stance, SupportRelation,
};
pub use oracle::{OracleVerdictOptions, build_oracle_verdict, build_oracle_verdict_revision};
pub use playbook::{
    InvalidationReason, MAX_PLAYBOOK_DEPENDENCIES, MAX_PLAYBOOK_OUTCOMES,
    MAX_PLAYBOOK_PRECONDITION_BYTES, MAX_PLAYBOOK_PRECONDITIONS, MAX_PLAYBOOK_STEP_BYTES,
    MAX_PLAYBOOK_STEPS, MAX_PLAYBOOK_TITLE_BYTES, MAX_TAG_BYTES, MAX_TRIGGER_ENTITIES,
    MAX_TRIGGER_FILE_TAGS, MAX_TRIGGER_PREDICATES, PLAYBOOK_ENTITY_TYPE, PLAYBOOK_PROFILE_VERSION,
    PinnedDependency, PlaybookEligibility, PlaybookLifecycle, PlaybookOptions, PlaybookStep,
    PlaybookView, ProceduralPlaybook, ReverifyPlaybookOptions, TriggerPattern, build_playbook,
    build_retracted_playbook, build_reverified_playbook, build_superseded_playbook,
    evaluate_playbook_eligibility, is_playbook_record,
};
pub use scope_policy::{
    CrossTierPromotionRequest, DETERMINISTIC_EXTRACTOR_KEY, HumanPromotionDecision,
    POLICY_ADMITTED_KEY, POLICY_CRITERIA_KEY, POLICY_VERSION_KEY, PROMOTED_FROM_KEY,
    PolicyAdmissionProvenance, PolicyAdmissionReport, PolicyAdmissionRequest, PolicyCriterion,
    ScopeAdmissionRegistry, attach_deterministic_extractor, build_policy_decision, scope_tier_for,
    scope_tier_for_name,
};
pub use service::{
    Batch, CheckpointOptions, CommentOptions, DecisionOptions, DerivationOptions, Engine,
    EpisodeOptions, EvidenceOptions, PredicateTraitOptions, ProposedAssertionOptions,
    RecognitionRunOptions, RecognitionSegmentOptions, SourceOptions, SourceProvenance,
    UnavailableSourceOptions, UnavailableSourceWithDigestOptions, ViewContext,
    build_assertion_revision, build_captured_source, build_checkpoint, build_comment,
    build_corrected_source, build_decision, build_derivation, build_derived_source, build_episode,
    build_evidence, build_explicit_defeat, build_predicate_trait, build_proposed_assertion,
    build_recognition_run, build_recognition_segment, build_recognized_source, build_source,
    build_source_with_provenance, build_unavailable_source, build_unavailable_source_preserving,
    build_unavailable_source_with_digest, scoped_view_at_for_scope, scoped_view_for_scope,
    view_context,
};

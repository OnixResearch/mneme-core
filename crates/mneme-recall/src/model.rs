//! Recall request, context, candidate, and response contracts.
//!
//! The response keeps execution, corpus coverage, and result exhaustiveness
//! separate. A ranked candidate set is never evidence of absence.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// A candidate-generation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    Lexical,
    Structured,
    Vector,
    Semantic,
    GraphPpr,
}

impl Mode {
    /// Stable mode name used in reports.
    pub const fn name(self) -> &'static str {
        match self {
            Mode::Lexical => "lexical",
            Mode::Structured => "structured",
            Mode::Vector => "vector",
            Mode::Semantic => "semantic",
            Mode::GraphPpr => "graph-ppr",
        }
    }
}

/// How retained assertion status and valid time are selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TemporalMode {
    /// Accepted (or explicitly disputed) current claims at `at`, plus episodes
    /// and typed fields from the same scope.
    Current,
    /// Retained accepted, disputed, superseded, and retracted claims without
    /// substituting recorded time for valid time.
    Historical,
    /// Every retained claim visible to the caller, including proposed material
    /// and hypothetical claims in authorized hypothesis scopes.
    Inspection,
}

impl TemporalMode {
    /// Stable name.
    pub const fn name(self) -> &'static str {
        match self {
            TemporalMode::Current => "current",
            TemporalMode::Historical => "historical",
            TemporalMode::Inspection => "inspection",
        }
    }
}

/// Structured candidate expansion supplied by the caller.
#[derive(Clone, Debug)]
pub struct StructuredRequest {
    /// Versioned Datalog profile.
    pub bundle: mneme_datalog::RuleBundle,
    /// Query over one declared relation.
    pub query: mneme_datalog::Query,
    /// Evaluation bounds.
    pub limits: mneme_datalog::Limits,
    /// Explicitly incomplete inputs, such as a prior top-k candidate set.
    pub incomplete_extents: std::collections::BTreeSet<String>,
    /// When `true`, hydrate reached entities and assertions into ranked citable
    /// `Claim` and pinned `SourceExcerpt` candidates instead of emitting raw
    /// `StructuredRow` entries.
    pub hydrate_citable: bool,
}

/// Opt-in Conformal Risk Control threshold filtering over pre-RRF normalized scores.
///
/// Filtering candidates below `1.0 - lambda_hat` before packing is strictly
/// statistical abstention and never establishes factual absence.
#[derive(Clone, Debug, PartialEq)]
pub struct CalibrationConfig {
    /// Content-addressed digest of the offline `CalibrationProfile`.
    pub profile_digest: String,
    /// Calibrated CRC parameter `lambda_hat` in `[0.0, 1.0]`.
    pub lambda_hat: f64,
    /// Target risk level `alpha` in `(0.0, 1.0]` used during calibration.
    pub alpha: f64,
    /// Specific ranked mode whose pre-RRF normalized score is checked. When
    /// `None`, the maximum pre-RRF normalized score across contributing ranked
    /// modes is used.
    pub score_mode: Option<Mode>,
}

impl CalibrationConfig {
    /// Minimum pre-RRF normalized score `1.0 - lambda_hat` required to survive
    /// conformal filtering.
    pub const fn score_threshold(&self) -> f64 {
        let threshold = 1.0 - self.lambda_hat;
        if threshold < 0.0 {
            0.0
        } else if threshold > 1.0 {
            1.0
        } else {
            threshold
        }
    }
}

/// One recall operation.
#[derive(Clone, Debug)]
pub struct Request {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    /// The caller's scope authorization.
    ///
    /// The request scope is always readable; `include_hypothetical` widens the
    /// view only to hypothesis scopes listed here.
    pub access: mneme_memory::Access,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub query: String,
    /// Instant used by `TemporalMode::Current` for valid-time eligibility.
    pub at: mneme_core::Timestamp,
    pub temporal: TemporalMode,
    /// Explicit candidate modes. The lexical mode is independently usable.
    pub modes: std::collections::BTreeSet<Mode>,
    pub structured: Option<StructuredRequest>,
    /// Operator-configured semantic adapter. It is used only when `modes`
    /// explicitly contains [`Mode::Semantic`].
    pub semantic: Option<crate::semantic::SemanticRequest>,
    /// Opt-in Heterogeneous Personalized PageRank configuration. Used only when
    /// `modes` explicitly contains [`Mode::GraphPpr`]. When `None` and
    /// `Mode::GraphPpr` is requested, default parameters with automatic top-M
    /// BM25F seeding are used.
    pub graph_ppr: Option<crate::ppr::Config>,
    /// Opt-in Conformal Risk Control threshold filter applied to pre-RRF
    /// normalized scores before packing.
    pub calibration: Option<CalibrationConfig>,
    /// Permit an older served revision when explicitly requested.
    pub allow_stale: bool,
    /// Permit other explicitly requested modes to continue when one mode is
    /// unavailable or fails.
    pub allow_fallback: bool,
    /// Permit qualified positive candidates from successful modes when another
    /// requested mode times out or fails.
    pub allow_partial: bool,
    pub include_disputed: bool,
    pub include_hypothetical: bool,
    pub max_items: usize,
    /// Maximum context bytes: item text plus a fixed charge for each attached
    /// media citation (its encoded location and 160 bytes for identities);
    /// other structured attribution fields are not counted.
    pub max_context_bytes: usize,
    /// Maximum bytes for any one excerpt.
    pub max_quote_bytes: usize,
    /// Maximum elapsed time for candidate generation and packing.
    pub max_time_ms: u128,
    pub cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Request {
    /// A current-mode, lexical-only request with conservative budgets.
    ///
    /// The caller is authorized for exactly the requested scope; a session that
    /// may read further scopes must build the request with its own
    /// [`mneme_memory::Access`].
    pub fn lexical(
        actor: impl Into<String>,
        scope: mneme_core::ScopeId,
        revision: mneme_core::WorkspaceRevisionId,
        at: mneme_core::Timestamp,
        query: impl Into<String>,
    ) -> Self {
        Request {
            actor: actor.into(),
            access: mneme_memory::Access::scopes([scope.clone()]),
            scope,
            revision,
            query: query.into(),
            at,
            temporal: TemporalMode::Current,
            modes: std::collections::BTreeSet::from([Mode::Lexical]),
            structured: None,
            semantic: None,
            graph_ppr: None,
            calibration: None,
            allow_stale: false,
            allow_fallback: true,
            allow_partial: true,
            include_disputed: false,
            include_hypothetical: false,
            max_items: 8,
            max_context_bytes: 4096,
            max_quote_bytes: 1024,
            max_time_ms: 500,
            cancellation: None,
        }
    }

    /// Enable opt-in Heterogeneous Personalized PageRank with `config`.
    pub fn with_graph_ppr(mut self, config: crate::ppr::Config) -> Self {
        self.modes.insert(Mode::GraphPpr);
        self.graph_ppr = Some(config);
        self
    }

    /// Enable opt-in Conformal Risk Control threshold filtering.
    pub fn with_calibration(mut self, calibration: CalibrationConfig) -> Self {
        self.calibration = Some(calibration);
        self
    }

    /// The authorization a memory view is built with.
    ///
    /// A caller asking for a scope is reading it, so the request scope joins the
    /// explicit set; every other scope still needs `access`.
    pub(crate) fn view_access(&self) -> mneme_memory::Access {
        match &self.access {
            mneme_memory::Access::Operator => mneme_memory::Access::Operator,
            mneme_memory::Access::Scopes(scopes) => {
                let mut scopes = scopes.clone();
                scopes.insert(self.scope.clone());
                mneme_memory::Access::Scopes(scopes)
            }
        }
    }
}

/// Execution outcome of the recall operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Execution {
    Complete,
    Partial,
    Timeout,
    Cancelled,
    Failed,
}

impl Execution {
    pub const fn name(self) -> &'static str {
        match self {
            Execution::Complete => "complete",
            Execution::Partial => "partial",
            Execution::Timeout => "timeout",
            Execution::Cancelled => "cancelled",
            Execution::Failed => "failed",
        }
    }
}

/// Whether a requested mode contributed candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeStatus {
    Used,
    /// The mode ran and contributed candidates under declared incomplete
    /// coverage. This is not a failure of the mode.
    Partial,
    Unavailable,
    Omitted,
    TimedOut,
    Failed,
}

impl ModeStatus {
    pub const fn name(self) -> &'static str {
        match self {
            ModeStatus::Used => "used",
            ModeStatus::Partial => "partial",
            ModeStatus::Unavailable => "unavailable",
            ModeStatus::Omitted => "omitted",
            ModeStatus::TimedOut => "timed_out",
            ModeStatus::Failed => "failed",
        }
    }
}

/// Coverage of the eligible corpus by one index or relation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexCoverage {
    /// All eligible in-scope text was indexable. This is not result exhaustiveness.
    pub complete: bool,
    pub documents_indexed: usize,
    pub documents_skipped: usize,
    pub reason: Option<String>,
}

impl IndexCoverage {
    pub(crate) fn complete(indexed: usize) -> Self {
        IndexCoverage {
            complete: true,
            documents_indexed: indexed,
            documents_skipped: 0,
            reason: None,
        }
    }

    pub(crate) fn incomplete(indexed: usize, skipped: usize, reason: impl Into<String>) -> Self {
        IndexCoverage {
            complete: false,
            documents_indexed: indexed,
            documents_skipped: skipped,
            reason: Some(reason.into()),
        }
    }
}

/// One mode's contribution and limitations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeReport {
    pub mode: Mode,
    pub status: ModeStatus,
    pub index_version: Option<String>,
    pub revision: Option<mneme_core::WorkspaceRevisionId>,
    pub coverage: IndexCoverage,
    pub candidates: usize,
    /// A structured relationship result may be exhaustive independently; ranked
    /// recall overall remains non-exhaustive.
    pub relation_exhaustive: Option<bool>,
    pub reason: Option<String>,
    /// Content-free embedding invocation evidence, present only for semantic
    /// requests that reached adapter execution.
    pub semantic_observation: Option<SemanticObservation>,
    /// Datalog work units the structured build spent; its query charges none.
    /// Present only for a structured mode whose build ran.
    pub structured_work: Option<u64>,
}

/// Host-measured, content-free evidence for one or more model invocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationObservation {
    pub invocation_count: u64,
    /// Digests of the exact JSON inputs sent on stdin, never the source text.
    pub input_digests: Vec<String>,
    /// Host-measured monotonic elapsed time, in microseconds.
    pub elapsed_micros: u64,
    /// Missing endpoint telemetry stays unavailable rather than becoming zero.
    pub usage: crate::inference::UsageTelemetry,
}

/// Semantic-mode identity and cold/warm invocation measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticObservation {
    pub model_id: String,
    pub configuration_digest: String,
    pub cache_hit: bool,
    /// Present only when this request actually built the document vectors.
    pub document_build: Option<InvocationObservation>,
    /// Present only when this request actually embedded its query.
    pub query: Option<InvocationObservation>,
}

/// The exact context of one recall result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub schema_version: u32,
    pub scope: mneme_core::ScopeId,
    pub requested_revision: mneme_core::WorkspaceRevisionId,
    pub served_revision: mneme_core::WorkspaceRevisionId,
    /// The workspace head observed while serving.
    pub current_revision: mneme_core::WorkspaceRevisionId,
    /// The served revision is older than `current_revision`, which the caller
    /// explicitly permitted with `allow_stale`.
    pub stale: bool,
    pub eligibility_generation: u64,
    pub temporal: TemporalMode,
    /// The instant the request was evaluated at, copied from the request.
    ///
    /// Results depend on it: `Current` valid-time eligibility, and therefore
    /// every candidate and coverage decision drawn from this context, is
    /// decided at this instant rather than at delivery time.
    pub at: mneme_core::Timestamp,
    pub index_versions: std::collections::BTreeMap<String, String>,
    pub fusion_policy: String,
}

/// Where candidate text came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentKind {
    SourceExcerpt,
    Claim,
    EpisodeSummary,
    TypedField,
    StructuredRow,
}

impl ContentKind {
    pub const fn name(self) -> &'static str {
        match self {
            ContentKind::SourceExcerpt => "source-excerpt",
            ContentKind::Claim => "claim",
            ContentKind::EpisodeSummary => "episode-summary",
            ContentKind::TypedField => "typed-field",
            ContentKind::StructuredRow => "structured-row",
        }
    }
}

/// Assertion lifecycle and time fields retained with a claim candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimStatus {
    pub lifecycle: String,
    pub stance: String,
    pub valid_time: mneme_core::ValidTime,
    pub recorded: mneme_core::RecordedTime,
    pub superseded_by: Option<mneme_core::RecordId>,
    pub decision: Option<mneme_core::RecordId>,
    pub asserted_by: String,
}

impl ClaimStatus {
    pub(crate) fn from_assertion(assertion: &mneme_memory::AssertionView) -> Self {
        ClaimStatus {
            lifecycle: assertion.lifecycle.symbol().to_owned(),
            stance: match assertion.stance {
                mneme_memory::Stance::Affirm => "affirm",
                mneme_memory::Stance::Deny => "deny",
                mneme_memory::Stance::Hypothesis => "hypothesis",
            }
            .to_owned(),
            valid_time: assertion.valid_time,
            recorded: assertion.record.recorded,
            superseded_by: assertion.superseded_by,
            decision: assertion.decision,
            asserted_by: assertion.asserted_by.clone(),
        }
    }
}

/// Evidence attribution retained independently of whether a quote is available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub evidence: mneme_core::RecordId,
    pub source: mneme_core::RecordId,
    pub source_revision: Option<mneme_core::RevisionId>,
    pub span: Option<mneme_core::SourceSpan>,
    pub availability: mneme_memory::SourceAvailability,
    /// Whether the record supports or challenges the claim. A challenge is
    /// never counted as independent support.
    pub relation: mneme_memory::SupportRelation,
    /// A withdrawal suppression covers this record, so it no longer grounds
    /// the claim it belongs to.
    pub withdrawn: bool,
    /// The memory engine judges this citation eligible to contribute to current
    /// support: its declared ancestry resolved, nothing withdrew it, and every
    /// record it needs is readable. `false` is the fail-closed default, and the
    /// flag is only raised by the support walk over a ranked claim.
    pub eligible: bool,
    /// The resolved, readable roots the memory engine derives for this
    /// citation. A citation that declares ancestry roots at its ancestors'
    /// roots, so this is empty when that ancestry could not be resolved and it
    /// never falls back to the cited source.
    pub ancestry_roots: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
}

/// One bounded typed media location overlapping a text excerpt.
#[derive(Clone, Debug, PartialEq)]
pub struct MediaCitation {
    pub segment: mneme_core::RecordId,
    pub segment_revision: mneme_core::RevisionId,
    pub text_span: mneme_core::SourceSpan,
    pub media_source: mneme_core::SourcePin,
    pub media_digest: mneme_core::ContentDigest,
    pub availability: mneme_memory::SourceAvailability,
    pub location: mneme_core::MediaLocation,
}

/// One ranked item before or after context packing.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: String,
    pub content_kind: ContentKind,
    pub text: String,
    pub text_truncated: bool,
    pub source: Option<mneme_core::RecordId>,
    pub source_revision: Option<mneme_core::RevisionId>,
    pub span: Option<mneme_core::SourceSpan>,
    pub field_path: String,
    pub assertion: Option<mneme_core::RecordId>,
    pub episode: Option<mneme_core::RecordId>,
    pub entity: Option<mneme_core::RecordId>,
    pub claim_status: Option<ClaimStatus>,
    /// Exact attribution for a source excerpt; claims and summaries are not quotes.
    pub quote: bool,
    /// Exact media locations whose transcript spans overlap this quote.
    pub media_locations: Vec<MediaCitation>,
    pub evidence: Vec<Evidence>,
    pub derivations: Vec<mneme_datalog::Derivation>,
    pub ancestry_roots: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
    /// False when another selected candidate shares this candidate's ancestry.
    pub independent_support: bool,
    /// The support set is incomplete: a declared citation could not be resolved
    /// to a root (unresolved ancestry, a withdrawal, unreadable records) or the
    /// bounded support walk truncated. Such a candidate is never counted or
    /// labelled as independent support, because an empty root set cannot be
    /// read as "no ancestry declared".
    pub support_limited: bool,
    pub origins: std::collections::BTreeSet<Mode>,
    pub score: f64,
    pub score_components: std::collections::BTreeMap<String, f64>,
}

/// Why a candidate was not returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Omission {
    pub candidate: String,
    pub reason: String,
}

/// Explicit data-only boundary for retrieved material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataBoundary {
    pub kind: String,
    pub instructions_are_data: bool,
    pub may_change_scope: bool,
    pub may_execute_code: bool,
    pub may_register_rules: bool,
}

impl Default for DataBoundary {
    fn default() -> Self {
        DataBoundary {
            kind: "untrusted-retrieved-data".to_owned(),
            instructions_are_data: true,
            may_change_scope: false,
            may_execute_code: false,
            may_register_rules: false,
        }
    }
}

/// Used and allowed amounts of every limit one recall request carries.
///
/// A limit is reported as a pair: `*_allowed` is the limit that applied, and
/// `*_used` is what the response actually returned or spent, so a caller can
/// verify the amount by counting the response. A response whose status is
/// complete never reports a used amount above its allowed amount; a timeout,
/// cancellation or failure may, because the stop itself is what ended work that
/// was already in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetUse {
    /// Candidates returned, against the request's item limit.
    pub items_used: u64,
    pub items_allowed: u64,
    /// Context bytes of the returned candidates, against the request's context
    /// budget: text plus each attached media citation's charge, exactly as the
    /// limit counts them; other attribution fields are not counted.
    pub text_bytes_used: u64,
    pub text_bytes_allowed: u64,
    /// Bytes of the longest returned excerpt, against the per-excerpt limit.
    pub excerpt_bytes_used: u64,
    pub excerpt_bytes_allowed: u64,
    /// Whole milliseconds elapsed, against the request's time budget, as the
    /// last budget observation measured them.
    pub elapsed_ms_used: u64,
    pub elapsed_ms_allowed: u64,
    /// Work units charged, against the deterministic recall work limit, which
    /// is the crate's own bound rather than a request field.
    pub work_used: u64,
    pub work_allowed: u64,
}

/// One recall response.
#[derive(Clone, Debug)]
pub struct Response {
    pub context: Context,
    pub status: Execution,
    pub modes: Vec<ModeReport>,
    pub candidates: Vec<Candidate>,
    /// Whether this answer is complete, decided by
    /// [`mneme_kernel::completeness::answer_complete`]. A ranked result is
    /// never exhaustive; only an exhaustive structured relation can be.
    pub exhaustive: bool,
    /// Whether an empty answer establishes absence, decided by
    /// [`mneme_kernel::completeness::absence_established`].
    pub absence_established: bool,
    pub truncated: bool,
    /// What this answer returned and spent, against every limit the request
    /// carries.
    pub budget: BudgetUse,
    pub omissions: Vec<Omission>,
    pub reason: Option<String>,
    pub boundary: DataBoundary,
}

/// Versioned lexical analyzer/scorer selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LexicalVersion {
    /// Legacy flat single-field BM25 (`b = 0.75`, uniform field weight `1.0`).
    Bm25V2,
    /// Field-weighted BM25F with code-identifier splitting and script-aware
    /// tokenization across eight typed fields.
    #[default]
    Bm25fV3,
}

impl LexicalVersion {
    /// Stable version identifier reported in `ModeReport::index_version`.
    pub const fn index_version(self) -> &'static str {
        match self {
            LexicalVersion::Bm25V2 => crate::lookup::LEXICAL_INDEX_VERSION_V2,
            LexicalVersion::Bm25fV3 => crate::lookup::LEXICAL_INDEX_VERSION,
        }
    }
}

/// Fixed-point denominator for calibrated hybrid fusion weights (`1_000_000` = 1.0).
pub const FUSION_WEIGHT_SCALE_PPM: u32 = 1_000_000;

/// Calibrated deterministic hybrid fusion parameters combining persistent BM25F
/// lexical hits with persistent dense semantic hits (and separating learned
/// dense retrieval cleanly from legacy character-trigram noise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridFusionConfig {
    /// Weight for BM25F lexical RRF contribution in parts-per-million (`1_000_000` = 1.0).
    pub lexical_rrf_weight_ppm: u32,
    /// Weight for learned dense semantic RRF contribution in parts-per-million (`1_000_000` = 1.0).
    pub semantic_rrf_weight_ppm: u32,
    /// Optional score-normalized convex blend weight for BM25F lexical (`0` = pure RRF).
    pub lexical_convex_weight_ppm: u32,
    /// Optional score-normalized convex blend weight for learned dense semantic (`0` = pure RRF).
    pub semantic_convex_weight_ppm: u32,
    /// Suppress legacy character-trigram (`Mode::Vector`) weight to `0` whenever
    /// learned dense [`Mode::Semantic`] contributes ranked hits.
    pub suppress_trigram_with_semantic: bool,
}

impl Default for HybridFusionConfig {
    fn default() -> Self {
        HybridFusionConfig {
            lexical_rrf_weight_ppm: FUSION_WEIGHT_SCALE_PPM,
            semantic_rrf_weight_ppm: FUSION_WEIGHT_SCALE_PPM,
            lexical_convex_weight_ppm: 0,
            semantic_convex_weight_ppm: 0,
            suppress_trigram_with_semantic: true,
        }
    }
}

impl HybridFusionConfig {
    /// Calibrated hybrid profile combining weighted RRF (`1.0` BM25F + `1.15` dense)
    /// with a fixed-point convex BM25F + dense cosine blend (`0.40` lexical + `0.60` dense),
    /// suppressing legacy trigram noise.
    pub const fn calibrated_bm25f_dense() -> Self {
        HybridFusionConfig {
            lexical_rrf_weight_ppm: 1_000_000,
            semantic_rrf_weight_ppm: 1_150_000,
            lexical_convex_weight_ppm: 400_000,
            semantic_convex_weight_ppm: 600_000,
            suppress_trigram_with_semantic: true,
        }
    }
}

/// Optional planner, analyzer, and query-budget overrides for
/// [`crate::Service::recall_with_options`].
///
/// Kept separate from [`Request`] so existing callers constructing `Request`
/// literals remain 100% source-compatible while advanced callers can pass
/// explicit bitemporal constraints, language hints, and lexical versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecallOptions {
    /// Lexical scoring version (`Bm25fV3` by default; `Bm25V2` selectable).
    pub lexical_version: LexicalVersion,
    /// Optional BCP-47 language hint (e.g. `"en"`, `"de"`, `"ja"`). Non-English
    /// hints bypass English Snowball stemming deterministically.
    pub language_hint: Option<String>,
    /// Explicit bitemporal constraint pushed down to [`crate::temporal::BitemporalIndex`]
    /// before scoring.
    pub temporal_constraint: Option<crate::temporal::TemporalConstraint>,
    /// Whether natural-language relative temporal cues act as soft proximity
    /// anchors or hard pre-scoring valid-time filters.
    pub relative_temporal_policy: crate::temporal::RelativeTemporalPolicy,
    /// Override for the active query byte budget (defaults to
    /// [`crate::budget::DEFAULT_QUERY_BUDGET_BYTES`], clamped to
    /// `[1, crate::budget::HARD_MAX_QUERY_BYTES]`).
    pub query_budget_bytes: Option<u64>,
    /// Optional UTF-8 byte overlap for deterministic hierarchical semantic chunking.
    /// When `None`, defaults to `0` (non-overlapping chunks) for backwards compatibility.
    pub chunk_overlap_bytes: Option<u32>,
    /// Optional quantized vector shard scanning configuration (mode + f32 top-M rescore).
    pub shard_search: Option<crate::shards::ShardSearchConfig>,
    /// Optional bounded local cross-encoder / late-interaction reranker applied
    /// strictly after scope authorization, erasure fencing, and temporal pushdown.
    pub reranker: Option<crate::rerank::RerankerBinding>,
    /// Optional calibrated hybrid BM25F + dense vector fusion parameters.
    pub hybrid_fusion: Option<HybridFusionConfig>,
    /// Persist the scope-partitioned segmented BM25F index under
    /// `<workspace>/indexes/recall/<scope-blake3>/` across cold invocations
    /// (enabled by default; automatically registered with retention sweep).
    pub persist_lexical_index: bool,
}

impl Default for RecallOptions {
    fn default() -> Self {
        Self {
            lexical_version: LexicalVersion::default(),
            language_hint: None,
            temporal_constraint: None,
            relative_temporal_policy: crate::temporal::RelativeTemporalPolicy::default(),
            query_budget_bytes: None,
            chunk_overlap_bytes: None,
            shard_search: None,
            reranker: None,
            hybrid_fusion: None,
            persist_lexical_index: true,
        }
    }
}

impl RecallOptions {
    pub fn with_lexical_version(mut self, version: LexicalVersion) -> Self {
        self.lexical_version = version;
        self
    }

    pub fn with_language_hint(mut self, hint: impl Into<String>) -> Self {
        self.language_hint = Some(hint.into());
        self
    }

    pub fn with_temporal_constraint(
        mut self,
        constraint: crate::temporal::TemporalConstraint,
    ) -> Self {
        self.temporal_constraint = Some(constraint);
        self
    }

    pub const fn with_relative_temporal_policy(
        mut self,
        policy: crate::temporal::RelativeTemporalPolicy,
    ) -> Self {
        self.relative_temporal_policy = policy;
        self
    }

    pub const fn with_query_budget_bytes(mut self, bytes: u64) -> Self {
        self.query_budget_bytes = Some(bytes);
        self
    }

    pub const fn with_chunk_overlap_bytes(mut self, overlap_bytes: u32) -> Self {
        self.chunk_overlap_bytes = Some(overlap_bytes);
        self
    }

    pub const fn with_shard_search(mut self, config: crate::shards::ShardSearchConfig) -> Self {
        self.shard_search = Some(config);
        self
    }

    pub fn with_reranker(
        mut self,
        reranker: std::sync::Arc<dyn crate::rerank::Reranker>,
        config: crate::rerank::RerankerConfig,
    ) -> Self {
        self.reranker = Some(crate::rerank::RerankerBinding::new(reranker, config));
        self
    }

    pub const fn with_hybrid_fusion(mut self, config: HybridFusionConfig) -> Self {
        self.hybrid_fusion = Some(config);
        self
    }

    pub const fn with_persistent_lexical_index(mut self, enabled: bool) -> Self {
        self.persist_lexical_index = enabled;
        self
    }
}

/// Inspectable planner, analyzer, and query-budget diagnostics for one recall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecallDiagnostics {
    pub lexical_version: LexicalVersion,
    pub query_budget: crate::budget::QueryBudgetMetadata,
    pub temporal_plan: Option<crate::temporal::TemporalPlan>,
    pub temporal_nodes_visited: Option<u64>,
    pub temporal_filtered_docs: Option<u64>,
    pub shard: Option<crate::shards::ShardDiagnostics>,
    pub rerank: Option<crate::rerank::RerankDiagnostics>,
    pub lexical_wand: Option<crate::lexical_disk::WandQueryStats>,
}

/// Recall response paired with structured planner and query-budget diagnostics.
#[derive(Clone, Debug)]
pub struct PlannedResponse {
    pub response: Response,
    pub diagnostics: RecallDiagnostics,
}

/// Indexing levels stored with a cached index.
#[derive(Clone, Debug)]
pub(crate) struct CachedIndex {
    pub revision: mneme_core::WorkspaceRevisionId,
    pub coverage: IndexCoverage,
    pub(crate) documents: Vec<IndexedDocument>,
    /// Lexical weighting statistics over exactly `documents`.
    pub(crate) lexical: LexicalStatistics,
    /// Scope-isolated, erasure-fenced bitemporal interval index over `documents`.
    pub(crate) temporal_index: crate::temporal::BitemporalIndex,
    /// Persistent scope-partitioned segmented BM25F disk index with Block-Max WAND.
    pub(crate) disk_lexical: Option<crate::lexical_disk::SegmentedBm25fIndex>,
    /// One model/configuration's vectors, held only for this in-memory index.
    pub(crate) semantic: Option<crate::semantic::Index>,
    /// Document position by candidate identity, so a ranking result never
    /// copies the corpus it was computed from.
    positions: std::collections::BTreeMap<String, usize>,
}

impl CachedIndex {
    /// Build an index from its documents and the lexical statistics they
    /// determine.
    pub(crate) fn new(
        revision: mneme_core::WorkspaceRevisionId,
        coverage: IndexCoverage,
        documents: Vec<IndexedDocument>,
    ) -> Self {
        let positions = documents
            .iter()
            .enumerate()
            .map(|(position, document)| (document.id.clone(), position))
            .collect();
        let lexical = LexicalStatistics::of(&documents);
        let temporal_index = crate::temporal::BitemporalIndex::build(&documents);
        CachedIndex {
            revision,
            coverage,
            documents,
            lexical,
            temporal_index,
            disk_lexical: None,
            semantic: None,
            positions,
        }
    }

    /// The document with this candidate identity.
    pub(crate) fn document(&self, id: &str) -> Option<&IndexedDocument> {
        self.positions
            .get(id)
            .and_then(|position| self.documents.get(*position))
    }
}

/// Typed fields weighted independently before BM25F saturation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LexicalField {
    /// Document titles, H1s, frontmatter titles.
    Title = 0,
    /// Entity aliases and alternate names.
    Alias = 1,
    /// Entity canonical labels and claim subjects.
    EntityLabel = 2,
    /// Section headings (H2..H6) and claim predicates.
    Heading = 3,
    /// Frontmatter tags, inline `#tags`, and entity tags.
    Tag = 4,
    /// Source path hints, code symbol identifiers, module/file paths.
    IdentifierPath = 5,
    /// Source prose, claim values, episode summaries.
    Body = 6,
    /// Entity properties/types, claim authors, episode actors.
    Metadata = 7,
}

pub(crate) const LEXICAL_FIELD_COUNT: usize = 8;

const TITLE_FIELD_WEIGHT: f64 = 3.0;
const TITLE_FIELD_B: f64 = 0.4;
const ALIAS_FIELD_WEIGHT: f64 = 2.6;
const ALIAS_FIELD_B: f64 = 0.35;
const ENTITY_LABEL_FIELD_WEIGHT: f64 = 2.8;
const ENTITY_LABEL_FIELD_B: f64 = 0.35;
const HEADING_FIELD_WEIGHT: f64 = 2.0;
const HEADING_FIELD_B: f64 = 0.5;
const TAG_FIELD_WEIGHT: f64 = 2.2;
const TAG_FIELD_B: f64 = 0.3;
const IDENTIFIER_PATH_FIELD_WEIGHT: f64 = 2.4;
const IDENTIFIER_PATH_FIELD_B: f64 = 0.45;
const BODY_FIELD_WEIGHT: f64 = 1.0;
const BODY_FIELD_B: f64 = 0.75;
const METADATA_FIELD_WEIGHT: f64 = 0.4;
const METADATA_FIELD_B: f64 = 0.25;

const FIELD_WEIGHTS: [f64; LEXICAL_FIELD_COUNT] = [
    TITLE_FIELD_WEIGHT,
    ALIAS_FIELD_WEIGHT,
    ENTITY_LABEL_FIELD_WEIGHT,
    HEADING_FIELD_WEIGHT,
    TAG_FIELD_WEIGHT,
    IDENTIFIER_PATH_FIELD_WEIGHT,
    BODY_FIELD_WEIGHT,
    METADATA_FIELD_WEIGHT,
];
const FIELD_LENGTH_NORMS: [f64; LEXICAL_FIELD_COUNT] = [
    TITLE_FIELD_B,
    ALIAS_FIELD_B,
    ENTITY_LABEL_FIELD_B,
    HEADING_FIELD_B,
    TAG_FIELD_B,
    IDENTIFIER_PATH_FIELD_B,
    BODY_FIELD_B,
    METADATA_FIELD_B,
];

impl LexicalField {
    /// All fields in canonical index order.
    pub const ALL: [Self; LEXICAL_FIELD_COUNT] = [
        Self::Title,
        Self::Alias,
        Self::EntityLabel,
        Self::Heading,
        Self::Tag,
        Self::IdentifierPath,
        Self::Body,
        Self::Metadata,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    /// Pre-saturation BM25F field boost `w_f`.
    pub const fn weight(self) -> f64 {
        FIELD_WEIGHTS[self.index()]
    }

    /// Per-field BM25F length normalisation `b_f`.
    pub const fn length_norm(self) -> f64 {
        FIELD_LENGTH_NORMS[self.index()]
    }
}

/// Stem counts and total length for one typed field of an indexed document.
#[derive(Clone, Debug, Default)]
pub(crate) struct FieldTerms {
    /// Occurrences of each lexical stem in this field.
    pub counts: std::collections::BTreeMap<String, u32>,
    /// Number of lexical stems in this field, repeats included.
    pub total: usize,
}

/// The corpus statistics lexical ranking weights terms with.
///
/// They are computed from the documents of one index and nothing else. An index
/// holds only records the request may read and sources that are still
/// available, and it is cached under the request's revision, scope,
/// authorization and eligibility generation, so a document outside the
/// authorization or a forgotten source never changes a weight.
#[derive(Clone, Debug)]
pub(crate) struct LexicalStatistics {
    documents: usize,
    /// Number of documents that contain each stem in at least one field.
    frequencies: std::collections::BTreeMap<String, usize>,
    /// Mean number of stems per non-empty document for each typed field.
    average_field_lengths: [f64; LEXICAL_FIELD_COUNT],
    /// Mean total stems per non-empty document (for flat `mneme-lexical-bm25-v2`).
    average_total_length: f64,
}

impl LexicalStatistics {
    fn of(documents: &[IndexedDocument]) -> Self {
        // Count each stem at most once per document across all fields so
        // multi-field occurrences never inflate document frequency.
        let mut field_totals = [0_usize; LEXICAL_FIELD_COUNT];
        let mut field_non_empty = [0_usize; LEXICAL_FIELD_COUNT];
        let mut doc_total_terms = 0_usize;
        let mut doc_non_empty = 0_usize;
        for document in documents {
            let mut this_doc_total = 0_usize;
            for field in LexicalField::ALL {
                let idx = field.index();
                let terms = &document.fields[idx];
                if terms.total > 0 {
                    field_totals[idx] = field_totals[idx].saturating_add(terms.total);
                    field_non_empty[idx] = field_non_empty[idx].saturating_add(1);
                    this_doc_total = this_doc_total.saturating_add(terms.total);
                }
            }
            if this_doc_total > 0 {
                doc_total_terms = doc_total_terms.saturating_add(this_doc_total);
                doc_non_empty = doc_non_empty.saturating_add(1);
            }
        }
        let mut stems: Vec<&str> = documents
            .iter()
            .flat_map(|document| {
                let mut seen = std::collections::BTreeSet::new();
                for field in LexicalField::ALL {
                    for term in document.fields[field.index()].counts.keys() {
                        seen.insert(term.as_str());
                    }
                }
                seen
            })
            .collect();
        stems.sort_unstable();
        let frequencies = stems
            .chunk_by(|left, right| left == right)
            .filter_map(|run| run.first().map(|stem| ((*stem).to_owned(), run.len())))
            .collect();
        let average_field_lengths = std::array::from_fn(|idx| {
            if field_non_empty[idx] == 0 {
                0.0
            } else {
                count(field_totals[idx]) / count(field_non_empty[idx])
            }
        });
        let average_total_length = if doc_non_empty == 0 {
            0.0
        } else {
            count(doc_total_terms) / count(doc_non_empty)
        };
        LexicalStatistics {
            documents: documents.len(),
            frequencies,
            average_field_lengths,
            average_total_length,
        }
    }

    /// Inverse document frequency, `ln(1 + (N - n + 0.5) / (n + 0.5))`.
    ///
    /// It is positive for every term, so any shared term contributes, and it
    /// falls as more documents contain the term.
    pub(crate) fn idf(&self, term: &str) -> f64 {
        let containing = count(self.frequencies.get(term).copied().unwrap_or(0));
        ((count(self.documents) - containing + 0.5) / (containing + 0.5)).ln_1p()
    }

    /// A document's length in `field` relative to the mean across non-empty
    /// documents in that field.
    pub(crate) fn relative_field_length(
        &self,
        document: &IndexedDocument,
        field: LexicalField,
    ) -> f64 {
        let average = self.average_field_lengths[field.index()];
        if average > 0.0 {
            count(document.field_term_total(field)) / average
        } else {
            1.0
        }
    }

    /// A document's combined length across all fields relative to the mean
    /// across non-empty documents (used by flat `mneme-lexical-bm25-v2`).
    pub(crate) fn relative_total_length(&self, document: &IndexedDocument) -> f64 {
        if self.average_total_length > 0.0 {
            count(document.total_term_count_all()) / self.average_total_length
        } else {
            1.0
        }
    }
}

/// A count as a float. Counts of indexed documents and terms stay far below
/// 2^53, where every integer is exact.
fn count(value: usize) -> f64 {
    value as f64
}

/// A text document in the built lexical/vector index.
#[derive(Clone, Debug)]
pub(crate) struct IndexedDocument {
    pub id: String,
    pub scope: mneme_core::ScopeId,
    pub kind: ContentKind,
    pub text: String,
    pub normalized: String,
    /// Per-field lexical stems and counts, indexed by [`LexicalField::index`].
    pub fields: [FieldTerms; LEXICAL_FIELD_COUNT],
    pub trigrams: std::collections::BTreeMap<u64, u32>,
    pub trigram_norm: f64,
    pub field_path: String,
    pub source: Option<mneme_core::RecordId>,
    pub source_revision: Option<mneme_core::RevisionId>,
    pub span: Option<mneme_core::SourceSpan>,
    pub assertion: Option<mneme_core::RecordId>,
    pub episode: Option<mneme_core::RecordId>,
    pub entity: Option<mneme_core::RecordId>,
    pub claim_status: Option<ClaimStatus>,
    pub evidence: Vec<Evidence>,
    pub ancestry_roots: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
    pub media_locations: Vec<MediaCitation>,
    pub temporal: crate::temporal::DocumentTemporal,
}

impl IndexedDocument {
    pub(crate) fn field_term_count(&self, field: LexicalField, term: &str) -> u32 {
        self.fields[field.index()]
            .counts
            .get(term)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn field_term_total(&self, field: LexicalField) -> usize {
        self.fields[field.index()].total
    }

    pub(crate) fn total_term_count(&self, term: &str) -> u32 {
        LexicalField::ALL
            .iter()
            .map(|field| self.field_term_count(*field, term))
            .fold(0_u32, u32::saturating_add)
    }

    pub(crate) fn total_term_count_all(&self) -> usize {
        LexicalField::ALL
            .iter()
            .map(|field| self.field_term_total(*field))
            .fold(0_usize, usize::saturating_add)
    }
}

/// Constants exported for evaluation and cache identity.
pub const RECALL_CONTEXT_SCHEMA_VERSION: u32 = crate::INDEX_SCHEMA_VERSION;

#[cfg(test)]
mod idf_tests {
    fn corpus(documents: usize, frequencies: &[(&str, usize)]) -> super::LexicalStatistics {
        super::LexicalStatistics {
            documents,
            frequencies: frequencies
                .iter()
                .map(|(term, containing)| ((*term).to_owned(), *containing))
                .collect(),
            average_field_lengths: [4.0; super::LEXICAL_FIELD_COUNT],
            average_total_length: 8.0,
        }
    }

    #[test]
    fn rarer_terms_weigh_more_and_every_weight_is_positive() {
        let statistics = corpus(4, &[("everywhere", 4), ("common", 3), ("rare", 1)]);
        let everywhere = statistics.idf("everywhere");
        let common = statistics.idf("common");
        let rare = statistics.idf("rare");
        let absent = statistics.idf("absent");
        // A term every document contains still counts, or a match on it would
        // lower a score.
        assert!(everywhere > 0.0, "{everywhere}");
        assert!(common > everywhere);
        assert!(rare > common);
        assert!(absent > rare);
        assert!((rare - (3.5_f64 / 1.5).ln_1p()).abs() < 1e-12);
    }
}

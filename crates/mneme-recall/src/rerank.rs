//! Opt-in bounded local cross-encoder / late-interaction reranker seam.
//!
//! A reranker operates strictly as a post-fusion re-ordering stage over the
//! already scope-authorized, erasure-fenced, temporal-filtered candidate set.
//! It can NEVER inject new records, widen scope, resurrect forgotten material,
//! or corrupt scores: any unknown candidate ID, duplicate ID, missing candidate,
//! non-finite or out-of-range score, or backend error fails closed with explicit
//! transparent degradation recorded in [`RerankDiagnostics`] and response provenance.

/// Stable contract identifier reported in response provenance.
pub const RERANKER_CONTRACT_VERSION: &str = "mneme-reranker-seam-v1";

/// Omission reason recorded when a candidate scores below `RerankerConfig::min_score`.
pub const BELOW_RERANKER_MIN_SCORE: &str = "below-reranker-min-score";

/// Omission reason recorded for unscored tail candidates beyond `max_candidates`
/// when `RerankerConfig::min_score` is configured (unscored items must never
/// bypass the `min_score` gate).
pub const RERANKER_UNSCORED_TAIL_OMISSION: &str = "reranker-candidate-cap-unscored";

/// Default maximum candidates submitted to a reranker.
pub const DEFAULT_MAX_CANDIDATES: u32 = 32;

/// Hard upper bound on candidates submitted to a reranker.
pub const HARD_MAX_CANDIDATES: u32 = 256;

/// Default maximum UTF-8 query bytes sent to a reranker.
pub const DEFAULT_MAX_QUERY_BYTES: u32 = 2_048;

/// Hard upper bound on UTF-8 query bytes sent to a reranker.
pub const HARD_MAX_QUERY_BYTES: u32 = 16_384;

/// Default maximum UTF-8 bytes per candidate text sent to a reranker.
pub const DEFAULT_MAX_CANDIDATE_BYTES: u32 = 2_048;

/// Hard upper bound on UTF-8 bytes per candidate text sent to a reranker.
pub const HARD_MAX_CANDIDATE_BYTES: u32 = 16_384;

/// Default reranker execution timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 500;

/// Hard upper bound on reranker timeout in milliseconds.
pub const HARD_MAX_TIMEOUT_MS: u64 = 30_000;

const MIN_VALID_SCORE: f64 = 0.0;
const MAX_VALID_SCORE: f64 = 1.0;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Pinned model/adapter identity disclosed in diagnostics and response provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerankerIdentity {
    pub adapter_id: String,
    pub model_id: String,
    pub model_revision: String,
    pub artifact_digest: String,
}

impl RerankerIdentity {
    /// Reject incomplete or empty model identity declarations fail-closed.
    pub fn validate(&self) -> Result<(), RerankError> {
        if self.adapter_id.trim().is_empty() {
            return Err(RerankError::InvalidIdentity(
                "reranker adapter_id must not be empty".to_owned(),
            ));
        }
        if self.model_id.trim().is_empty() {
            return Err(RerankError::InvalidIdentity(
                "reranker model_id must not be empty".to_owned(),
            ));
        }
        if self.model_revision.trim().is_empty() {
            return Err(RerankError::InvalidIdentity(
                "reranker model_revision must not be empty".to_owned(),
            ));
        }
        if self.artifact_digest.trim().is_empty() {
            return Err(RerankError::InvalidIdentity(
                "reranker artifact_digest must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    /// Deterministic BLAKE3 digest binding all reranker identity fields.
    pub fn identity_digest(&self) -> String {
        let mut hasher =
            mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
        hasher.update(b"mneme-recall.reranker-identity.v1\0");
        for field in [
            self.adapter_id.as_bytes(),
            self.model_id.as_bytes(),
            self.model_revision.as_bytes(),
            self.artifact_digest.as_bytes(),
        ] {
            let len = crate::engine::reported_amount(field.len() as u128);
            hasher.update(&len.to_le_bytes());
            hasher.update(field);
        }
        format!("blake3:{}", hex_encode(&hasher.finish()))
    }
}

/// Finite operational bounds for one opt-in reranker pass.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RerankerConfig {
    /// Maximum top-ranked candidates passed to the reranker (`1..=256`).
    pub max_candidates: u32,
    /// Maximum UTF-8 bytes of the query passed to the reranker (`1..=16384`).
    pub max_query_bytes: u32,
    /// Maximum UTF-8 bytes of each candidate text passed to the reranker (`1..=16384`).
    pub max_candidate_bytes: u32,
    /// Maximum wall time in milliseconds allocated to the reranker (`1..=30000`).
    pub timeout_ms: u64,
    /// Optional minimum reranker score in `[0.0, 1.0]` required to survive reranking.
    pub min_score: Option<f64>,
}

impl Default for RerankerConfig {
    fn default() -> Self {
        RerankerConfig {
            max_candidates: DEFAULT_MAX_CANDIDATES,
            max_query_bytes: DEFAULT_MAX_QUERY_BYTES,
            max_candidate_bytes: DEFAULT_MAX_CANDIDATE_BYTES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            min_score: None,
        }
    }
}

impl RerankerConfig {
    /// Validate all finite bounds and optional `min_score` fail-closed.
    pub fn validate(&self) -> Result<(), RerankError> {
        if self.max_candidates == 0 || self.max_candidates > HARD_MAX_CANDIDATES {
            return Err(RerankError::InvalidConfig(format!(
                "max_candidates {} must be in 1..={HARD_MAX_CANDIDATES}",
                self.max_candidates
            )));
        }
        if self.max_query_bytes == 0 || self.max_query_bytes > HARD_MAX_QUERY_BYTES {
            return Err(RerankError::InvalidConfig(format!(
                "max_query_bytes {} must be in 1..={HARD_MAX_QUERY_BYTES}",
                self.max_query_bytes
            )));
        }
        if self.max_candidate_bytes == 0 || self.max_candidate_bytes > HARD_MAX_CANDIDATE_BYTES {
            return Err(RerankError::InvalidConfig(format!(
                "max_candidate_bytes {} must be in 1..={HARD_MAX_CANDIDATE_BYTES}",
                self.max_candidate_bytes
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > HARD_MAX_TIMEOUT_MS {
            return Err(RerankError::InvalidConfig(format!(
                "timeout_ms {} must be in 1..={HARD_MAX_TIMEOUT_MS}",
                self.timeout_ms
            )));
        }
        if let Some(min_score) = self.min_score
            && (!min_score.is_finite() || !(MIN_VALID_SCORE..=MAX_VALID_SCORE).contains(&min_score))
        {
            return Err(RerankError::InvalidConfig(
                "min_score must be finite and in [0.0, 1.0]".to_owned(),
            ));
        }
        Ok(())
    }

    pub const fn with_max_candidates(mut self, max_candidates: u32) -> Self {
        self.max_candidates = max_candidates;
        self
    }

    pub const fn with_max_query_bytes(mut self, max_query_bytes: u32) -> Self {
        self.max_query_bytes = max_query_bytes;
        self
    }

    pub const fn with_max_candidate_bytes(mut self, max_candidate_bytes: u32) -> Self {
        self.max_candidate_bytes = max_candidate_bytes;
        self
    }

    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub const fn with_min_score(mut self, min_score: f64) -> Self {
        self.min_score = Some(min_score);
        self
    }
}

/// One authorized, byte-bounded candidate submitted to a [`Reranker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerankCandidate {
    pub candidate_id: String,
    pub text: String,
    pub text_truncated: bool,
    pub original_rank: u32,
}

/// One relevance score returned by a [`Reranker`] for an authorized candidate.
///
/// Scores must be finite and within `[0.0, 1.0]`.
#[derive(Clone, Debug, PartialEq)]
pub struct RerankScore {
    pub candidate_id: String,
    pub score: f64,
}

/// Explicit fail-closed reranker errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RerankError {
    #[error("invalid reranker configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid reranker identity: {0}")]
    InvalidIdentity(String),
    #[error("reranker backend failed: {0}")]
    BackendFailed(String),
    #[error("reranker timed out")]
    TimedOut,
    #[error("reranker cancelled")]
    Cancelled,
    #[error("reranker attempted to inject unknown candidate `{candidate_id}`")]
    UnknownCandidate { candidate_id: String },
    #[error("reranker returned duplicate candidate `{candidate_id}`")]
    DuplicateCandidate { candidate_id: String },
    #[error("reranker omitted submitted candidate `{candidate_id}`")]
    MissingCandidate { candidate_id: String },
    #[error("reranker returned invalid score for `{candidate_id}`: {reason}")]
    InvalidScore {
        candidate_id: String,
        reason: String,
    },
}

/// Opt-in bounded local cross-encoder / late-interaction reranker interface.
pub trait Reranker: Send + Sync {
    /// Pinned model and artifact identity disclosed in provenance.
    fn identity(&self) -> RerankerIdentity;

    /// Score every submitted candidate against `query` within `timeout`.
    ///
    /// Implementations must return exactly one finite score in `[0.0, 1.0]` for
    /// each submitted `candidate_id` and must never invent unknown IDs.
    fn rerank(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
        timeout: std::time::Duration,
    ) -> Result<Vec<RerankScore>, RerankError>;
}

/// Reranker adapter paired with its operational bounds for [`crate::RecallOptions`].
#[derive(Clone)]
pub struct RerankerBinding {
    pub reranker: std::sync::Arc<dyn Reranker>,
    pub config: RerankerConfig,
}

impl RerankerBinding {
    pub fn new(reranker: std::sync::Arc<dyn Reranker>, config: RerankerConfig) -> Self {
        RerankerBinding { reranker, config }
    }
}

impl std::fmt::Debug for RerankerBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RerankerBinding")
            .field("identity", &self.reranker.identity())
            .field("config", &self.config)
            .finish()
    }
}

impl PartialEq for RerankerBinding {
    fn eq(&self, other: &Self) -> bool {
        self.reranker.identity() == other.reranker.identity()
            && self.config.max_candidates == other.config.max_candidates
            && self.config.max_query_bytes == other.config.max_query_bytes
            && self.config.max_candidate_bytes == other.config.max_candidate_bytes
            && self.config.timeout_ms == other.config.timeout_ms
            && self.config.min_score.map(f64::to_bits) == other.config.min_score.map(f64::to_bits)
    }
}

impl Eq for RerankerBinding {}

/// Execution status of the opt-in reranker stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RerankStatus {
    /// Reranker validated and re-ordered the submitted candidates.
    Applied,
    /// Reranker failed or returned invalid/injected output; failed closed to the
    /// safe pre-rerank authorized candidate order with explicit disclosure.
    Degraded,
    /// No candidates were available to rerank.
    Skipped,
}

impl RerankStatus {
    pub const fn name(self) -> &'static str {
        match self {
            RerankStatus::Applied => "applied",
            RerankStatus::Degraded => "degraded",
            RerankStatus::Skipped => "skipped",
        }
    }
}

/// Inspectable provenance for one opt-in reranker stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RerankDiagnostics {
    pub identity: RerankerIdentity,
    pub identity_digest: String,
    pub status: RerankStatus,
    pub candidates_submitted: u32,
    pub candidates_reranked: u32,
    pub candidates_filtered_min_score: u32,
    pub query_truncated: bool,
    pub reason: Option<String>,
}

/// Result of running the fail-closed reranker seam over an authorized candidate list.
pub(crate) struct RerankOutcome {
    pub candidates: Vec<crate::model::Candidate>,
    pub omissions: Vec<crate::model::Omission>,
    pub diagnostics: RerankDiagnostics,
}

/// Truncate UTF-8 text to at most `max_bytes` strictly on a UTF-8 char boundary.
pub fn truncate_utf8_bytes(text: &str, max_bytes: u32) -> (String, bool) {
    let limit = clamp_u32_to_usize(max_bytes, text.len());
    if text.len() <= limit {
        return (text.to_owned(), false);
    }
    let mut end = limit.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    (text[..end].to_owned(), true)
}

fn clamp_u32_to_usize(value: u32, ceiling: usize) -> usize {
    if u128::from(value) >= ceiling as u128 {
        ceiling
    } else {
        value as usize
    }
}

fn clamp_usize_to_u32(value: usize, ceiling: u32) -> u32 {
    if value as u128 >= u128::from(ceiling) {
        ceiling
    } else {
        value as u32
    }
}

/// Validate raw reranker scores strictly against the submitted candidate set.
///
/// Rejects unknown/injected IDs, duplicates, missing candidates, NaN/Inf, and
/// out-of-range scores fail-closed.
pub fn validate_rerank_scores(
    submitted: &[RerankCandidate],
    returned: &[RerankScore],
) -> Result<std::collections::BTreeMap<String, f64>, RerankError> {
    let allowed: std::collections::BTreeSet<&str> = submitted
        .iter()
        .map(|candidate| candidate.candidate_id.as_str())
        .collect();
    let mut validated = std::collections::BTreeMap::new();
    for entry in returned {
        if !allowed.contains(entry.candidate_id.as_str()) {
            return Err(RerankError::UnknownCandidate {
                candidate_id: entry.candidate_id.clone(),
            });
        }
        if !entry.score.is_finite() {
            return Err(RerankError::InvalidScore {
                candidate_id: entry.candidate_id.clone(),
                reason: "score is NaN or infinite".to_owned(),
            });
        }
        if !(MIN_VALID_SCORE..=MAX_VALID_SCORE).contains(&entry.score) {
            return Err(RerankError::InvalidScore {
                candidate_id: entry.candidate_id.clone(),
                reason: format!(
                    "score {} outside valid range [{MIN_VALID_SCORE}, {MAX_VALID_SCORE}]",
                    entry.score
                ),
            });
        }
        if validated
            .insert(entry.candidate_id.clone(), entry.score)
            .is_some()
        {
            return Err(RerankError::DuplicateCandidate {
                candidate_id: entry.candidate_id.clone(),
            });
        }
    }
    for candidate in submitted {
        if !validated.contains_key(&candidate.candidate_id) {
            return Err(RerankError::MissingCandidate {
                candidate_id: candidate.candidate_id.clone(),
            });
        }
    }
    Ok(validated)
}

/// Execute the opt-in reranker over an already authorized, erasure-fenced,
/// temporal-filtered candidate list, failing closed on any error or violation.
pub(crate) fn apply_reranker<F>(
    binding: &RerankerBinding,
    query: &str,
    candidates: Vec<crate::model::Candidate>,
    index: Option<&crate::model::CachedIndex>,
    budget: &mut crate::engine::WorkBudget,
    mut require_current_generation: F,
) -> crate::engine::AttemptResult<RerankOutcome>
where
    F: FnMut() -> crate::engine::AttemptResult<()>,
{
    let identity = binding.reranker.identity();
    let identity_digest = identity.identity_digest();

    if let Err(error) = identity.validate().and_then(|()| binding.config.validate()) {
        return Ok(degraded_outcome(
            candidates,
            identity,
            identity_digest,
            0,
            QueryTruncation::Intact,
            error.to_string(),
        ));
    }

    if candidates.is_empty() {
        return Ok(RerankOutcome {
            candidates,
            omissions: Vec::new(),
            diagnostics: RerankDiagnostics {
                identity,
                identity_digest,
                status: RerankStatus::Skipped,
                candidates_submitted: 0,
                candidates_reranked: 0,
                candidates_filtered_min_score: 0,
                query_truncated: false,
                reason: Some("no candidates available to rerank".to_owned()),
            },
        });
    }

    let remaining = budget.remaining_time()?;
    let configured_timeout = std::time::Duration::from_millis(binding.config.timeout_ms);
    let effective_timeout = configured_timeout.min(remaining);
    if effective_timeout.is_zero() {
        return Err(crate::engine::AttemptFailure::Stop(
            crate::engine::Stop::Timeout,
        ));
    }

    let (bounded_query, query_truncated) =
        truncate_utf8_bytes(query, binding.config.max_query_bytes);
    let query_truncation_flag = if query_truncated {
        QueryTruncation::Truncated
    } else {
        QueryTruncation::Intact
    };

    let cap = clamp_u32_to_usize(binding.config.max_candidates, candidates.len());
    let submitted_count = clamp_usize_to_u32(cap, binding.config.max_candidates);
    budget.charge(u64::from(submitted_count).max(1))?;

    let mut submitted = Vec::with_capacity(cap);
    for (rank, candidate) in candidates.iter().take(cap).enumerate() {
        let source_text = candidate_rerank_text(candidate, index);
        let (bounded_text, text_truncated) =
            truncate_utf8_bytes(source_text, binding.config.max_candidate_bytes);
        let original_rank = clamp_usize_to_u32(rank, u32::MAX);
        submitted.push(RerankCandidate {
            candidate_id: candidate.id.clone(),
            text: bounded_text,
            text_truncated,
            original_rank,
        });
    }

    require_current_generation()?;
    let raw_scores = match binding
        .reranker
        .rerank(&bounded_query, &submitted, effective_timeout)
    {
        Ok(scores) => scores,
        Err(RerankError::Cancelled) => {
            return Err(crate::engine::AttemptFailure::Stop(
                crate::engine::Stop::Cancelled,
            ));
        }
        Err(error) => {
            return Ok(degraded_outcome(
                candidates,
                identity,
                identity_digest,
                submitted_count,
                query_truncation_flag,
                error.to_string(),
            ));
        }
    };
    require_current_generation()?;
    budget.check()?;

    let validated_scores = match validate_rerank_scores(&submitted, &raw_scores) {
        Ok(scores) => scores,
        Err(error) => {
            return Ok(degraded_outcome(
                candidates,
                identity,
                identity_digest,
                submitted_count,
                query_truncation_flag,
                error.to_string(),
            ));
        }
    };

    let mut head = candidates;
    let tail = head.split_off(cap);

    let mut reranked_head = Vec::with_capacity(head.len());
    let mut omissions = Vec::new();
    let mut filtered_min_score = 0_u32;

    for mut candidate in head {
        let Some(&score) = validated_scores.get(&candidate.id) else {
            return Ok(degraded_outcome(
                {
                    let mut combined = reranked_head;
                    combined.push(candidate);
                    combined.extend(tail);
                    combined
                },
                identity,
                identity_digest,
                submitted_count,
                query_truncation_flag,
                "validated reranker score map unexpectedly missing candidate".to_owned(),
            ));
        };
        let pre_rerank_score = candidate.score;
        candidate
            .score_components
            .insert("pre-rerank".to_owned(), pre_rerank_score);
        candidate
            .score_components
            .insert("reranker".to_owned(), score);
        candidate.score = score;

        if let Some(min_score) = binding.config.min_score
            && score < min_score
        {
            filtered_min_score = filtered_min_score.saturating_add(1);
            omissions.push(crate::model::Omission {
                candidate: candidate.id,
                reason: BELOW_RERANKER_MIN_SCORE.to_owned(),
            });
            continue;
        }
        reranked_head.push(candidate);
    }

    reranked_head.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.id.cmp(&right.id))
    });
    let reranked_count = clamp_usize_to_u32(reranked_head.len(), submitted_count);
    if binding.config.min_score.is_some() {
        for candidate in tail {
            omissions.push(crate::model::Omission {
                candidate: candidate.id,
                reason: RERANKER_UNSCORED_TAIL_OMISSION.to_owned(),
            });
        }
    } else {
        reranked_head.extend(tail);
    }

    Ok(RerankOutcome {
        candidates: reranked_head,
        omissions,
        diagnostics: RerankDiagnostics {
            identity,
            identity_digest,
            status: RerankStatus::Applied,
            candidates_submitted: submitted_count,
            candidates_reranked: reranked_count,
            candidates_filtered_min_score: filtered_min_score,
            query_truncated,
            reason: None,
        },
    })
}

#[derive(Clone, Copy)]
enum QueryTruncation {
    Intact,
    Truncated,
}

fn degraded_outcome(
    candidates: Vec<crate::model::Candidate>,
    identity: RerankerIdentity,
    identity_digest: String,
    candidates_submitted: u32,
    truncation: QueryTruncation,
    reason: String,
) -> RerankOutcome {
    RerankOutcome {
        candidates,
        omissions: Vec::new(),
        diagnostics: RerankDiagnostics {
            identity,
            identity_digest,
            status: RerankStatus::Degraded,
            candidates_submitted,
            candidates_reranked: 0,
            candidates_filtered_min_score: 0,
            query_truncated: matches!(truncation, QueryTruncation::Truncated),
            reason: Some(reason),
        },
    }
}

fn candidate_rerank_text<'a>(
    candidate: &'a crate::model::Candidate,
    index: Option<&'a crate::model::CachedIndex>,
) -> &'a str {
    if candidate.quote
        && candidate.text.is_empty()
        && let Some(document) = index.and_then(|idx| idx.document(&candidate.id))
    {
        return document.text.as_str();
    }
    candidate.text.as_str()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_truncation_never_splits_multibyte_codepoints() {
        let text = "hello café world 🚀!";
        let (truncated, was_truncated) = truncate_utf8_bytes(text, 10);
        assert!(was_truncated);
        assert!(truncated.len() <= 10);
        assert!(text.starts_with(&truncated));
        assert_eq!(truncated, "hello caf");

        let (full, was_full_truncated) = truncate_utf8_bytes(text, 128);
        assert!(!was_full_truncated);
        assert_eq!(full, text);
    }

    #[test]
    fn validate_rerank_scores_rejects_injected_nan_duplicate_and_missing() {
        let submitted = vec![
            RerankCandidate {
                candidate_id: "a".to_owned(),
                text: "alpha".to_owned(),
                text_truncated: false,
                original_rank: 0,
            },
            RerankCandidate {
                candidate_id: "b".to_owned(),
                text: "beta".to_owned(),
                text_truncated: false,
                original_rank: 1,
            },
        ];

        assert!(matches!(
            validate_rerank_scores(
                &submitted,
                &[
                    RerankScore {
                        candidate_id: "a".to_owned(),
                        score: 0.9,
                    },
                    RerankScore {
                        candidate_id: "injected-secret".to_owned(),
                        score: 1.0,
                    },
                ],
            ),
            Err(RerankError::UnknownCandidate { .. })
        ));

        assert!(matches!(
            validate_rerank_scores(
                &submitted,
                &[
                    RerankScore {
                        candidate_id: "a".to_owned(),
                        score: f64::NAN,
                    },
                    RerankScore {
                        candidate_id: "b".to_owned(),
                        score: 0.5,
                    },
                ],
            ),
            Err(RerankError::InvalidScore { .. })
        ));

        assert!(matches!(
            validate_rerank_scores(
                &submitted,
                &[
                    RerankScore {
                        candidate_id: "a".to_owned(),
                        score: 1.5,
                    },
                    RerankScore {
                        candidate_id: "b".to_owned(),
                        score: 0.5,
                    },
                ],
            ),
            Err(RerankError::InvalidScore { .. })
        ));

        assert!(matches!(
            validate_rerank_scores(
                &submitted,
                &[RerankScore {
                    candidate_id: "a".to_owned(),
                    score: 0.9,
                }],
            ),
            Err(RerankError::MissingCandidate { .. })
        ));

        assert!(matches!(
            validate_rerank_scores(
                &submitted,
                &[
                    RerankScore {
                        candidate_id: "a".to_owned(),
                        score: 0.9,
                    },
                    RerankScore {
                        candidate_id: "a".to_owned(),
                        score: 0.8,
                    },
                ],
            ),
            Err(RerankError::DuplicateCandidate { .. })
        ));
    }
}

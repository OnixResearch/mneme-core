//! `#85` ScholarCatalyst deterministic catalytic-utility reranker.
//!
//! Operates strictly behind the opt-in, default-off [`crate::rerank::Reranker`]
//! seam over already scope-authorized, erasure-fenced, temporal-filtered
//! candidates. All relevance, cluster co-occurrence, catalytic bridge utility,
//! and duplicate-cluster redundancy calculations use exact fixed-point integer
//! arithmetic (`u128` / `i128`, scaled in parts-per-million `0..=1_000_000`)
//! with deterministic tie-breaking and zero floating-point scoring logic.

use std::collections::{BTreeMap, BTreeSet};

use crate::lookup::lexical_terms;
use crate::rerank::{
    RerankCandidate, RerankError, RerankScore, Reranker, RerankerBinding, RerankerConfig,
    RerankerIdentity,
};

/// Stable adapter identifier reported in [`RerankerIdentity`].
pub const CATALYTIC_RERANKER_ADAPTER_ID: &str = "mneme-scholar-catalyst-v1";
/// Stable model identifier reported in [`RerankerIdentity`].
pub const CATALYTIC_RERANKER_MODEL_ID: &str = "catalytic-bridge-fixedpoint-v1";
/// Stable model revision reported in [`RerankerIdentity`].
pub const CATALYTIC_RERANKER_MODEL_REVISION: &str = "2026-w17";

/// Fixed-point denominator representing `1.000000` (`1_000_000` ppm).
pub const CATALYTIC_SCORE_SCALE: u128 = 1_000_000;
const CATALYTIC_SCORE_SCALE_I128: i128 = 1_000_000;
const CATALYTIC_SCORE_SCALE_U32: u32 = 1_000_000;

/// Default weight on base lexical + rank relevance (`400_000` ppm = 0.40).
pub const DEFAULT_BASE_WEIGHT_PPM: u128 = 400_000;
/// Default weight on catalytic bridge utility (`450_000` ppm = 0.45).
pub const DEFAULT_BRIDGE_WEIGHT_PPM: u128 = 450_000;
/// Default weight on duplicate-cluster redundancy penalty (`250_000` ppm = 0.25).
pub const DEFAULT_REDUNDANCY_PENALTY_WEIGHT_PPM: u128 = 250_000;
/// Default Jaccard co-occurrence threshold above which two query clusters are
/// considered to already share a direct corpus edge (`350_000` ppm = 0.35).
pub const DEFAULT_DIRECT_EDGE_THRESHOLD_PPM: u128 = 350_000;
/// Default candidate-to-exemplar Jaccard similarity threshold triggering full
/// duplicate-cluster redundancy penalty (`700_000` ppm = 0.70).
pub const DEFAULT_DUPLICATE_CLUSTER_THRESHOLD_PPM: u128 = 700_000;
/// Default maximum distinct lexical concept terms retained per query/candidate.
pub const DEFAULT_MAX_CONCEPT_TERMS: u32 = 64;
/// Default maximum distinct query-relevant concept clusters tracked per pass.
pub const DEFAULT_MAX_CLUSTERS: u32 = 32;
/// Hard ceiling on concept terms per text to bound work deterministically.
pub const HARD_MAX_CONCEPT_TERMS: u32 = 256;
/// Hard ceiling on tracked query clusters to bound pair checks (`O(C^2)`).
pub const HARD_MAX_CLUSTERS: u32 = 64;

const QUERY_COVERAGE_SHARE_PPM: u128 = 750_000;
const RANK_PRIOR_SHARE_PPM: u128 = 250_000;
const EMPTY_QUERY_BASE_PPM: u128 = 500_000;
const CLUSTER_CROWDING_CAP_PPM: u128 = 400_000;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Deterministic fixed-point configuration for [`CatalyticReranker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalyticConfig {
    /// Weight applied to base lexical + rank relevance (`0..=1_000_000`).
    pub base_weight_ppm: u128,
    /// Weight applied to catalytic bridge utility (`0..=1_000_000`).
    pub bridge_weight_ppm: u128,
    /// Penalty weight subtracted for redundant duplicate clusters (`0..=1_000_000`).
    pub redundancy_penalty_weight_ppm: u128,
    /// Co-occurrence Jaccard threshold (`0..=1_000_000`) at or above which two
    /// clusters already possess a direct edge in the candidate pool.
    pub direct_edge_threshold_ppm: u128,
    /// Term Jaccard threshold (`0..=1_000_000`) at or above which a candidate
    /// sharing clusters with an earlier exemplar is treated as a duplicate.
    pub duplicate_cluster_threshold_ppm: u128,
    /// Maximum distinct concept terms kept from query or candidate text.
    pub max_concept_terms: u32,
    /// Maximum distinct query-relevant concept clusters considered.
    pub max_clusters: u32,
    /// Optional explicit mapping from normalized concept/entity term to cluster ID.
    pub explicit_clusters: BTreeMap<String, String>,
    /// Optional pre-existing direct edges `(cluster_a, cluster_b)` that should
    /// not count as missing-edge catalytic bridges.
    pub direct_cluster_edges: BTreeSet<(String, String)>,
}

impl Default for CatalyticConfig {
    fn default() -> Self {
        Self {
            base_weight_ppm: DEFAULT_BASE_WEIGHT_PPM,
            bridge_weight_ppm: DEFAULT_BRIDGE_WEIGHT_PPM,
            redundancy_penalty_weight_ppm: DEFAULT_REDUNDANCY_PENALTY_WEIGHT_PPM,
            direct_edge_threshold_ppm: DEFAULT_DIRECT_EDGE_THRESHOLD_PPM,
            duplicate_cluster_threshold_ppm: DEFAULT_DUPLICATE_CLUSTER_THRESHOLD_PPM,
            max_concept_terms: DEFAULT_MAX_CONCEPT_TERMS,
            max_clusters: DEFAULT_MAX_CLUSTERS,
            explicit_clusters: BTreeMap::new(),
            direct_cluster_edges: BTreeSet::new(),
        }
    }
}

impl CatalyticConfig {
    /// Validate all fixed-point weights, thresholds, and finite bounds fail-closed.
    pub fn validate(&self) -> Result<(), RerankError> {
        if self.base_weight_ppm > CATALYTIC_SCORE_SCALE
            || self.bridge_weight_ppm > CATALYTIC_SCORE_SCALE
            || self.redundancy_penalty_weight_ppm > CATALYTIC_SCORE_SCALE
        {
            return Err(RerankError::InvalidConfig(
                "catalytic weights must be in 0..=1_000_000 ppm".to_owned(),
            ));
        }
        if self.base_weight_ppm.saturating_add(self.bridge_weight_ppm) == 0 {
            return Err(RerankError::InvalidConfig(
                "base_weight_ppm + bridge_weight_ppm must be positive".to_owned(),
            ));
        }
        if self.direct_edge_threshold_ppm > CATALYTIC_SCORE_SCALE
            || self.duplicate_cluster_threshold_ppm > CATALYTIC_SCORE_SCALE
        {
            return Err(RerankError::InvalidConfig(
                "catalytic thresholds must be in 0..=1_000_000 ppm".to_owned(),
            ));
        }
        if self.max_concept_terms == 0 || self.max_concept_terms > HARD_MAX_CONCEPT_TERMS {
            return Err(RerankError::InvalidConfig(format!(
                "max_concept_terms {} must be in 1..={HARD_MAX_CONCEPT_TERMS}",
                self.max_concept_terms
            )));
        }
        if self.max_clusters == 0 || self.max_clusters > HARD_MAX_CLUSTERS {
            return Err(RerankError::InvalidConfig(format!(
                "max_clusters {} must be in 1..={HARD_MAX_CLUSTERS}",
                self.max_clusters
            )));
        }
        Ok(())
    }

    /// Add an explicit term-to-cluster assignment (normalized with lexical analysis).
    pub fn with_cluster_term(
        mut self,
        term: impl Into<String>,
        cluster_id: impl Into<String>,
    ) -> Self {
        let raw_term = term.into();
        let cluster = cluster_id.into();
        let analyzed = lexical_terms(&raw_term);
        if analyzed.is_empty() {
            self.explicit_clusters
                .insert(raw_term.to_ascii_lowercase(), cluster);
        } else {
            for token in analyzed {
                self.explicit_clusters.insert(token, cluster.clone());
            }
        }
        self
    }

    /// Record an undirected pre-existing direct edge between two concept clusters.
    pub fn with_direct_edge(
        mut self,
        cluster_a: impl Into<String>,
        cluster_b: impl Into<String>,
    ) -> Self {
        let pair = canonical_cluster_pair(cluster_a.into(), cluster_b.into());
        self.direct_cluster_edges.insert(pair);
        self
    }

    /// Deterministic BLAKE3 digest pinning every configuration parameter.
    fn config_digest(&self) -> String {
        let mut hasher =
            mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
        hasher.update(b"mneme-recall.catalytic-config.v1\0");
        for value in [
            self.base_weight_ppm,
            self.bridge_weight_ppm,
            self.redundancy_penalty_weight_ppm,
            self.direct_edge_threshold_ppm,
            self.duplicate_cluster_threshold_ppm,
            u128::from(self.max_concept_terms),
            u128::from(self.max_clusters),
        ] {
            hasher.update(&value.to_le_bytes());
        }
        let cluster_count = self.explicit_clusters.len() as u64;
        hasher.update(&cluster_count.to_le_bytes());
        for (term, cluster) in &self.explicit_clusters {
            hash_str(&mut hasher, term);
            hash_str(&mut hasher, cluster);
        }
        let edge_count = self.direct_cluster_edges.len() as u64;
        hasher.update(&edge_count.to_le_bytes());
        for (left, right) in &self.direct_cluster_edges {
            hash_str(&mut hasher, left);
            hash_str(&mut hasher, right);
        }
        format!("blake3:{}", hex_encode(&hasher.finish()))
    }
}

/// Exact fixed-point catalytic score breakdown for one reranked candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalyticScore {
    pub candidate_id: String,
    /// Final bounded catalytic score in `0..=1_000_000` ppm.
    pub total_score_ppm: u128,
    /// Base lexical + rank relevance in `0..=1_000_000` ppm.
    pub base_relevance_ppm: u128,
    /// Catalytic bridge utility over missing-edge cluster pairs (`0..=1_000_000` ppm).
    pub bridge_utility_ppm: u128,
    /// Redundant duplicate-cluster penalty (`0..=1_000_000` ppm).
    pub redundancy_penalty_ppm: u128,
    /// Distinct query-relevant clusters touched by this candidate.
    pub connected_clusters: Vec<String>,
    /// Unbridged query-relevant cluster pairs bridged by this candidate.
    pub bridged_cluster_pairs: Vec<(String, String)>,
}

/// Deterministic, default-off ScholarCatalyst catalytic-utility reranker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalyticReranker {
    config: CatalyticConfig,
}

impl CatalyticReranker {
    /// Construct a validated catalytic reranker from `config`.
    pub fn new(config: CatalyticConfig) -> Result<Self, RerankError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Construct a catalytic reranker with [`CatalyticConfig::default`].
    pub fn with_defaults() -> Self {
        Self {
            config: CatalyticConfig::default(),
        }
    }

    /// Inspect the active fixed-point catalytic configuration.
    pub fn config(&self) -> &CatalyticConfig {
        &self.config
    }

    /// Package this reranker into a [`RerankerBinding`] for [`crate::RecallOptions`].
    pub fn into_binding(self, reranker_config: RerankerConfig) -> RerankerBinding {
        RerankerBinding::new(std::sync::Arc::new(self), reranker_config)
    }

    /// Compute exact fixed-point catalytic-utility scores for `candidates`.
    ///
    /// Returns one [`CatalyticScore`] per input candidate sorted deterministically
    /// by `(total_score_ppm desc, bridge_utility_ppm desc, candidate_id asc)`.
    pub fn score_candidates(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<CatalyticScore>, RerankError> {
        self.config.validate()?;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        ensure_unique_candidates(candidates)?;

        let max_terms = bound_u32_to_usize(self.config.max_concept_terms);
        let max_clusters = bound_u32_to_usize(self.config.max_clusters);

        let query_terms = bounded_term_set(query, max_terms);
        let query_clusters = resolve_query_clusters(&query_terms, &self.config, max_clusters);

        let profiles = build_candidate_profiles(
            candidates,
            &query_terms,
            &query_clusters,
            &self.config,
            max_terms,
        );

        let missing_pairs = compute_missing_cluster_pairs(&profiles, &self.config);
        let total_missing = missing_pairs.len() as u128;

        let mut preliminary: Vec<PreliminaryCandidate> = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let bridged_pairs = candidate_bridged_pairs(&profile.clusters, &missing_pairs);
            let bridge_utility_ppm = if total_missing == 0 {
                0
            } else {
                scaled_ratio_ppm(bridged_pairs.len() as u128, total_missing)
            };
            preliminary.push(PreliminaryCandidate {
                profile,
                bridge_utility_ppm,
                bridged_pairs,
            });
        }

        // Order exemplars deterministically: true bridges first, then highest base
        // relevance, then lowest original rank, then candidate_id.
        preliminary.sort_by(|left, right| {
            right
                .bridge_utility_ppm
                .cmp(&left.bridge_utility_ppm)
                .then_with(|| {
                    right
                        .profile
                        .base_relevance_ppm
                        .cmp(&left.profile.base_relevance_ppm)
                })
                .then_with(|| left.profile.original_rank.cmp(&right.profile.original_rank))
                .then_with(|| left.profile.candidate_id.cmp(&right.profile.candidate_id))
        });

        let mut accepted: Vec<Exemplar> = Vec::with_capacity(preliminary.len());
        let mut results: Vec<CatalyticScore> = Vec::with_capacity(preliminary.len());

        for item in preliminary {
            let redundancy_penalty_ppm = compute_redundancy_penalty(
                &item,
                &accepted,
                self.config.duplicate_cluster_threshold_ppm,
            );
            let total_score_ppm = combine_catalytic_score_ppm(
                item.profile.base_relevance_ppm,
                item.bridge_utility_ppm,
                redundancy_penalty_ppm,
                &self.config,
            );

            accepted.push(Exemplar {
                terms: item.profile.terms,
                clusters: item.profile.clusters.clone(),
            });

            results.push(CatalyticScore {
                candidate_id: item.profile.candidate_id,
                total_score_ppm,
                base_relevance_ppm: item.profile.base_relevance_ppm,
                bridge_utility_ppm: item.bridge_utility_ppm,
                redundancy_penalty_ppm,
                connected_clusters: item.profile.clusters.into_iter().collect(),
                bridged_cluster_pairs: item.bridged_pairs,
            });
        }

        results.sort_by(|left, right| {
            right
                .total_score_ppm
                .cmp(&left.total_score_ppm)
                .then_with(|| right.bridge_utility_ppm.cmp(&left.bridge_utility_ppm))
                .then_with(|| left.candidate_id.cmp(&right.candidate_id))
        });

        Ok(results)
    }
}

impl Reranker for CatalyticReranker {
    fn identity(&self) -> RerankerIdentity {
        RerankerIdentity {
            adapter_id: CATALYTIC_RERANKER_ADAPTER_ID.to_owned(),
            model_id: CATALYTIC_RERANKER_MODEL_ID.to_owned(),
            model_revision: CATALYTIC_RERANKER_MODEL_REVISION.to_owned(),
            artifact_digest: self.config.config_digest(),
        }
    }

    fn rerank(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
        timeout: std::time::Duration,
    ) -> Result<Vec<RerankScore>, RerankError> {
        if timeout.is_zero() {
            return Err(RerankError::TimedOut);
        }
        let scored = self.score_candidates(query, candidates)?;
        Ok(scored
            .into_iter()
            .map(|entry| RerankScore {
                candidate_id: entry.candidate_id,
                score: ppm_to_unit_f64(entry.total_score_ppm),
            })
            .collect())
    }
}

struct CandidateProfile {
    candidate_id: String,
    original_rank: u32,
    terms: BTreeSet<String>,
    clusters: BTreeSet<String>,
    base_relevance_ppm: u128,
}

struct PreliminaryCandidate {
    profile: CandidateProfile,
    bridge_utility_ppm: u128,
    bridged_pairs: Vec<(String, String)>,
}

struct Exemplar {
    terms: BTreeSet<String>,
    clusters: BTreeSet<String>,
}

fn ensure_unique_candidates(candidates: &[RerankCandidate]) -> Result<(), RerankError> {
    let mut seen = BTreeSet::new();
    for candidate in candidates {
        if !seen.insert(candidate.candidate_id.as_str()) {
            return Err(RerankError::DuplicateCandidate {
                candidate_id: candidate.candidate_id.clone(),
            });
        }
    }
    Ok(())
}

fn bounded_term_set(text: &str, max_terms: usize) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for term in lexical_terms(text) {
        if out.len() >= max_terms {
            break;
        }
        out.insert(term);
    }
    out
}

fn resolve_query_clusters(
    query_terms: &BTreeSet<String>,
    config: &CatalyticConfig,
    max_clusters: usize,
) -> BTreeSet<String> {
    let mut clusters = BTreeSet::new();
    if !config.explicit_clusters.is_empty() {
        let known_clusters: BTreeSet<&str> = config
            .explicit_clusters
            .values()
            .map(String::as_str)
            .collect();
        for term in query_terms {
            if clusters.len() >= max_clusters {
                break;
            }
            if let Some(mapped) = config.explicit_clusters.get(term) {
                clusters.insert(mapped.clone());
            } else if known_clusters.contains(term.as_str()) {
                clusters.insert(term.clone());
            }
        }
    }
    if clusters.is_empty() {
        for term in query_terms {
            if clusters.len() >= max_clusters {
                break;
            }
            clusters.insert(term.clone());
        }
    }
    clusters
}

fn build_candidate_profiles(
    candidates: &[RerankCandidate],
    query_terms: &BTreeSet<String>,
    query_clusters: &BTreeSet<String>,
    config: &CatalyticConfig,
    max_terms: usize,
) -> Vec<CandidateProfile> {
    let mut rank_order: Vec<(u32, &str)> = candidates
        .iter()
        .map(|cand| (cand.original_rank, cand.candidate_id.as_str()))
        .collect();
    rank_order.sort();
    let total = candidates.len() as u128;
    let rank_positions: BTreeMap<&str, u128> = rank_order
        .into_iter()
        .enumerate()
        .map(|(pos, (_, id))| (id, pos as u128))
        .collect();

    let mut profiles = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let terms = bounded_term_set(&candidate.text, max_terms);
        let clusters = candidate_clusters(&terms, query_clusters, config);
        let query_coverage_ppm = if query_terms.is_empty() {
            EMPTY_QUERY_BASE_PPM
        } else {
            let matched = terms.intersection(query_terms).count() as u128;
            scaled_ratio_ppm(matched, query_terms.len() as u128)
        };
        let rank_pos = rank_positions
            .get(candidate.candidate_id.as_str())
            .copied()
            .unwrap_or(total.saturating_sub(1));
        let rank_prior_ppm = scaled_ratio_ppm(total.saturating_sub(rank_pos), total);
        let base_relevance_ppm = (query_coverage_ppm
            .saturating_mul(QUERY_COVERAGE_SHARE_PPM)
            .saturating_add(rank_prior_ppm.saturating_mul(RANK_PRIOR_SHARE_PPM)))
            / CATALYTIC_SCORE_SCALE;

        profiles.push(CandidateProfile {
            candidate_id: candidate.candidate_id.clone(),
            original_rank: candidate.original_rank,
            terms,
            clusters,
            base_relevance_ppm,
        });
    }
    profiles
}

fn candidate_clusters(
    candidate_terms: &BTreeSet<String>,
    query_clusters: &BTreeSet<String>,
    config: &CatalyticConfig,
) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    for term in candidate_terms {
        if let Some(cluster) = config.explicit_clusters.get(term)
            && query_clusters.contains(cluster)
        {
            matched.insert(cluster.clone());
        }
        if query_clusters.contains(term) {
            matched.insert(term.clone());
        }
    }
    matched
}

fn compute_missing_cluster_pairs(
    profiles: &[CandidateProfile],
    config: &CatalyticConfig,
) -> Vec<(String, String)> {
    let mut support: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (idx, profile) in profiles.iter().enumerate() {
        for cluster in &profile.clusters {
            support.entry(cluster.clone()).or_default().insert(idx);
        }
    }
    let active_clusters: Vec<&String> = support.keys().collect();
    let mut missing = Vec::new();
    for (left_idx, left_cluster) in active_clusters.iter().enumerate() {
        for right_cluster in active_clusters.iter().skip(left_idx.saturating_add(1)) {
            let pair = ((*left_cluster).clone(), (*right_cluster).clone());
            if config.direct_cluster_edges.contains(&pair) {
                continue;
            }
            let left_set = support.get(*left_cluster);
            let right_set = support.get(*right_cluster);
            let overlap_ppm = match (left_set, right_set) {
                (Some(a), Some(b)) => jaccard_ppm(a, b),
                _ => 0,
            };
            if overlap_ppm < config.direct_edge_threshold_ppm {
                missing.push(pair);
            }
        }
    }
    missing
}

fn candidate_bridged_pairs(
    clusters: &BTreeSet<String>,
    missing_pairs: &[(String, String)],
) -> Vec<(String, String)> {
    let mut bridged = Vec::new();
    for (left, right) in missing_pairs {
        if clusters.contains(left) && clusters.contains(right) {
            bridged.push((left.clone(), right.clone()));
        }
    }
    bridged
}

fn compute_redundancy_penalty(
    candidate: &PreliminaryCandidate,
    accepted: &[Exemplar],
    duplicate_threshold_ppm: u128,
) -> u128 {
    let mut max_duplicate_sim_ppm = 0_u128;
    let mut same_cluster_count = 0_u128;

    for exemplar in accepted {
        let same_or_covered_clusters = !candidate.profile.clusters.is_empty()
            && candidate.profile.clusters.is_subset(&exemplar.clusters);
        let sim_ppm = jaccard_ppm(&candidate.profile.terms, &exemplar.terms);

        if sim_ppm >= duplicate_threshold_ppm
            && (same_or_covered_clusters || candidate.profile.clusters.is_empty())
        {
            max_duplicate_sim_ppm = max_duplicate_sim_ppm.max(sim_ppm);
        }
        if same_or_covered_clusters && candidate.bridged_pairs.is_empty() {
            same_cluster_count = same_cluster_count.saturating_add(1);
        }
    }

    if max_duplicate_sim_ppm >= duplicate_threshold_ppm {
        return max_duplicate_sim_ppm.min(CATALYTIC_SCORE_SCALE);
    }

    if same_cluster_count > 0 {
        let crowding = CLUSTER_CROWDING_CAP_PPM.saturating_mul(same_cluster_count)
            / same_cluster_count.saturating_add(1);
        return crowding.min(CATALYTIC_SCORE_SCALE);
    }

    0
}

fn combine_catalytic_score_ppm(
    base_relevance_ppm: u128,
    bridge_utility_ppm: u128,
    redundancy_penalty_ppm: u128,
    config: &CatalyticConfig,
) -> u128 {
    let positive_num = base_relevance_ppm
        .saturating_mul(config.base_weight_ppm)
        .saturating_add(bridge_utility_ppm.saturating_mul(config.bridge_weight_ppm));
    let penalty_num = redundancy_penalty_ppm.saturating_mul(config.redundancy_penalty_weight_ppm);
    let denom = config
        .base_weight_ppm
        .saturating_add(config.bridge_weight_ppm);
    let denom_i128 = clamp_u128_to_i128(denom).max(1);
    let net_i128 = clamp_u128_to_i128(positive_num).saturating_sub(clamp_u128_to_i128(penalty_num));
    let scaled = (net_i128 / denom_i128).clamp(0, CATALYTIC_SCORE_SCALE_I128);
    if scaled <= 0 { 0 } else { scaled as u128 }
}

fn jaccard_ppm<T: Ord>(left: &BTreeSet<T>, right: &BTreeSet<T>) -> u128 {
    let intersection = left.intersection(right).count() as u128;
    let union = left
        .len()
        .saturating_add(right.len())
        .saturating_sub(intersection as usize) as u128;
    if union == 0 {
        return 0;
    }
    scaled_ratio_ppm(intersection, union)
}

fn scaled_ratio_ppm(numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    numerator
        .saturating_mul(CATALYTIC_SCORE_SCALE)
        .checked_div(denominator)
        .unwrap_or(0)
        .min(CATALYTIC_SCORE_SCALE)
}

fn canonical_cluster_pair(left: String, right: String) -> (String, String) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

fn bound_u32_to_usize(value: u32) -> usize {
    if u128::from(value) >= usize::MAX as u128 {
        usize::MAX
    } else {
        value as usize
    }
}

fn clamp_u128_to_i128(value: u128) -> i128 {
    if value >= i128::MAX as u128 {
        i128::MAX
    } else {
        value as i128
    }
}

/// Convert a bounded exact fixed-point ppm value (`0..=1_000_000`) to `f64`
/// strictly at the [`crate::rerank::Reranker`] trait boundary.
fn ppm_to_unit_f64(score_ppm: u128) -> f64 {
    let bounded = score_ppm.min(CATALYTIC_SCORE_SCALE) as u32;
    f64::from(bounded) / f64::from(CATALYTIC_SCORE_SCALE_U32)
}

fn hash_str(hasher: &mut mneme_core::hashing::StreamingHasher, text: &str) {
    let bytes = text.as_bytes();
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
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

    fn cand(id: &str, text: &str, rank: u32) -> RerankCandidate {
        RerankCandidate {
            candidate_id: id.to_owned(),
            text: text.to_owned(),
            text_truncated: false,
            original_rank: rank,
        }
    }

    #[test]
    fn catalytic_promotes_missing_edge_bridge_and_demotes_duplicate_cluster() {
        let reranker = CatalyticReranker::with_defaults();
        let query = "mitochondria autophagy";
        let candidates = vec![
            cand(
                "doc-mito-1",
                "mitochondria respiratory chain oxidative phosphorylation membrane potential",
                0,
            ),
            cand(
                "doc-mito-dup",
                "mitochondria respiratory chain oxidative phosphorylation membrane potential",
                1,
            ),
            cand(
                "doc-auto-1",
                "autophagy lysosome degradation pathway clearance mechanism",
                2,
            ),
            cand(
                "doc-bridge",
                "mitochondria quality control activates autophagy via pink1 parkin signaling",
                3,
            ),
        ];

        let scores = reranker.score_candidates(query, &candidates).unwrap();
        assert_eq!(scores.len(), 4);
        assert_eq!(scores[0].candidate_id, "doc-bridge");
        assert_eq!(scores[0].bridge_utility_ppm, CATALYTIC_SCORE_SCALE);
        assert_eq!(scores[0].bridged_cluster_pairs.len(), 1);
        assert_eq!(scores[0].redundancy_penalty_ppm, 0);

        let dup = scores
            .iter()
            .find(|item| item.candidate_id == "doc-mito-dup")
            .unwrap();
        let exemplar = scores
            .iter()
            .find(|item| item.candidate_id == "doc-mito-1")
            .unwrap();
        assert!(dup.redundancy_penalty_ppm >= DEFAULT_DUPLICATE_CLUSTER_THRESHOLD_PPM);
        assert!(dup.total_score_ppm < exemplar.total_score_ppm);
        assert_eq!(scores.last().unwrap().candidate_id, "doc-mito-dup");
    }

    #[test]
    fn direct_cluster_edge_suppresses_spurious_bridge_bonus() {
        let config = CatalyticConfig::default()
            .with_cluster_term("mitochondria", "bio-mito")
            .with_cluster_term("autophagy", "bio-auto")
            .with_direct_edge("bio-mito", "bio-auto");
        let reranker = CatalyticReranker::new(config).unwrap();
        let candidates = vec![
            cand("doc-a", "mitochondria bioenergetics", 0),
            cand("doc-b", "autophagy lysosomes", 1),
            cand("doc-ab", "mitochondria autophagy link", 2),
        ];

        let scores = reranker
            .score_candidates("mitochondria autophagy", &candidates)
            .unwrap();
        let bridge = scores
            .iter()
            .find(|item| item.candidate_id == "doc-ab")
            .unwrap();
        assert_eq!(bridge.bridge_utility_ppm, 0);
        assert!(bridge.bridged_cluster_pairs.is_empty());
    }

    #[test]
    fn reranker_trait_produces_valid_reproducible_scores_and_pinned_identity() {
        let reranker = CatalyticReranker::with_defaults();
        let id_a = reranker.identity();
        let id_b = reranker.identity();
        assert!(id_a.validate().is_ok());
        assert_eq!(id_a, id_b);
        assert_eq!(id_a.identity_digest(), id_b.identity_digest());

        let candidates = vec![
            cand("c1", "compiler optimization register allocation", 0),
            cand("c2", "compiler optimization register allocation", 1),
            cand("c3", "formal verification proof certificate", 2),
            cand("c4", "compiler formal verification proof carrying code", 3),
        ];
        let timeout = std::time::Duration::from_millis(50);
        let run1 = reranker
            .rerank("compiler formal verification", &candidates, timeout)
            .unwrap();
        let run2 = reranker
            .rerank("compiler formal verification", &candidates, timeout)
            .unwrap();
        assert_eq!(run1, run2);
        assert!(crate::rerank::validate_rerank_scores(&candidates, &run1).is_ok());
        assert_eq!(run1[0].candidate_id, "c4");

        let timed_out = reranker.rerank(
            "compiler formal verification",
            &candidates,
            std::time::Duration::ZERO,
        );
        assert_eq!(timed_out, Err(RerankError::TimedOut));
    }

    #[test]
    fn invalid_config_and_duplicate_candidates_fail_closed() {
        let bad_config = CatalyticConfig {
            base_weight_ppm: 0,
            bridge_weight_ppm: 0,
            ..CatalyticConfig::default()
        };
        assert!(matches!(
            CatalyticReranker::new(bad_config),
            Err(RerankError::InvalidConfig(_))
        ));

        let reranker = CatalyticReranker::with_defaults();
        let dup_candidates = vec![cand("same", "alpha", 0), cand("same", "beta", 1)];
        assert!(matches!(
            reranker.score_candidates("alpha", &dup_candidates),
            Err(RerankError::DuplicateCandidate { .. })
        ));
    }
}

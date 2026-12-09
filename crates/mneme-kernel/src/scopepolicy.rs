//! Policy-tiered scope admission rules for `working:`/`agent:` vs `human-gated` scopes.
//!
//! Canonical scopes (`ScopeTier::HumanGated`) ALWAYS require explicit human review
//! and can never be auto-admitted by policy, even if a caller misconfigures an
//! `AdmissionPolicy::PolicyAdmitted` rule on them. Opt-in `working:` and `agent:`
//! scopes (`ScopeTier::WorkingAgent`) may admit candidate claims automatically
//! only when policy-admitted mode is active with a positive matching policy
//! version, erasure barriers are clean, no conflict exists, and at least one
//! enabled admission criterion holds. Cross-tier promotion from `WorkingAgent`
//! into `HumanGated` strictly requires an explicit human decision and
//! erasure-clean ancestry.

/// Governance tier of a memory scope.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum ScopeTier {
    /// Canonical, project, workspace, user, task, hypothesis, or unknown scopes:
    /// always human-gated; automated policy admission is forbidden.
    HumanGated,
    /// Explicit `working:` or `agent:` scopes that may opt into policy admission.
    WorkingAgent,
}

/// Configured admission policy for a scope.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub enum AdmissionPolicy {
    /// Default fail-closed mode: every promotion requires explicit human review.
    HumanGatedOnly,
    /// Opt-in automated policy admission (permitted only on `ScopeTier::WorkingAgent`).
    PolicyAdmitted {
        /// Minimum count of independent root sources (`0` disables root-count admission).
        min_independent_roots: u32,
        /// Admit candidates produced by a verified deterministic extractor.
        allow_deterministic_extractor: bool,
        /// Admit candidates backed by a verified tool outcome episode.
        allow_verified_tool_outcome: bool,
        /// Positive (`> 0`) policy version bound to the attributed decision.
        policy_version: u32,
    },
}

/// Verified evidence facts gathered by the imperative shell for one candidate claim.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct AdmissionEvidence {
    /// Candidate was produced by a verified deterministic extractor (never an LLM).
    pub is_deterministic_extractor: bool,
    /// Candidate is backed by an observed, verified tool outcome episode.
    pub is_verified_tool_outcome: bool,
    /// Count of independent root sources corroborating the candidate.
    pub independent_root_count: u32,
    /// Candidate and all supporting evidence/sources are free of erasure or suppression.
    pub is_erasure_clean: bool,
    /// Candidate conflicts with an existing accepted/disputed belief or challenge evidence.
    pub is_conflicted: bool,
    /// Caller's expected policy version matches the scope's active policy version.
    pub policy_version_matches: bool,
}

/// Outcome of evaluating scope-tiered policy admission for a candidate claim.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum ScopeAdmissionOutcome {
    /// Leave the candidate proposed for explicit human review.
    RequireHumanReview,
    /// Automatically admit the candidate under the attributed `policy_version`.
    AdmitByPolicy {
        /// Active positive policy version governing the attributed acceptance decision.
        policy_version: u32,
    },
    /// Refuse the operation because policy invariants or erasure barriers were violated.
    RefusePolicyViolation,
}

/// Facts about promoting a claim across scope tiers.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct TierPromotionFacts {
    /// Tier of the scope currently holding the claim.
    pub source_tier: ScopeTier,
    /// Tier of the target scope receiving the claim.
    pub target_tier: ScopeTier,
    /// Whether an explicit non-automated human decision authorizes the promotion.
    pub has_explicit_human_decision: bool,
    /// Whether the source claim and all supporting ancestry are free of erasure/suppression.
    pub is_erasure_clean: bool,
}

/// Decide whether a candidate claim in `tier` under `policy` with `evidence`
/// may be admitted by policy, must await human review, or violates policy.
pub fn decide_scope_admission(
    tier: ScopeTier,
    policy: AdmissionPolicy,
    evidence: AdmissionEvidence,
) -> ScopeAdmissionOutcome {
    match tier {
        ScopeTier::HumanGated => match policy {
            AdmissionPolicy::HumanGatedOnly => ScopeAdmissionOutcome::RequireHumanReview,
            AdmissionPolicy::PolicyAdmitted { .. } => ScopeAdmissionOutcome::RefusePolicyViolation,
        },
        ScopeTier::WorkingAgent => match policy {
            AdmissionPolicy::HumanGatedOnly => ScopeAdmissionOutcome::RequireHumanReview,
            AdmissionPolicy::PolicyAdmitted {
                min_independent_roots,
                allow_deterministic_extractor,
                allow_verified_tool_outcome,
                policy_version,
            } => {
                if policy_version == 0
                    || !evidence.policy_version_matches
                    || !evidence.is_erasure_clean
                {
                    ScopeAdmissionOutcome::RefusePolicyViolation
                } else if evidence.is_conflicted {
                    ScopeAdmissionOutcome::RequireHumanReview
                } else {
                    let deterministic_ok =
                        allow_deterministic_extractor && evidence.is_deterministic_extractor;
                    let tool_ok = allow_verified_tool_outcome && evidence.is_verified_tool_outcome;
                    let roots_ok = min_independent_roots > 0
                        && evidence.independent_root_count >= min_independent_roots;
                    if deterministic_ok || tool_ok || roots_ok {
                        ScopeAdmissionOutcome::AdmitByPolicy { policy_version }
                    } else {
                        ScopeAdmissionOutcome::RequireHumanReview
                    }
                }
            }
        },
    }
}

/// Whether a claim may be promoted across scope tiers.
///
/// Promoting from `WorkingAgent` into `HumanGated` is strictly refused unless
/// an explicit human decision backs the promotion and erasure barriers are clean.
/// Any promotion over erasure-dirty ancestry is always refused.
pub fn can_promote_across_tiers(facts: &TierPromotionFacts) -> bool {
    if !facts.is_erasure_clean {
        false
    } else {
        match (facts.source_tier, facts.target_tier) {
            (ScopeTier::WorkingAgent, ScopeTier::HumanGated) => facts.has_explicit_human_decision,
            _ => true,
        }
    }
}

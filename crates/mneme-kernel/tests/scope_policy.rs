//! Unit tests for `mneme_kernel::scope_policy`.

use mneme_kernel::scope_policy::{
    AdmissionEvidence, AdmissionPolicy, ScopeAdmissionOutcome, ScopeTier, TierPromotionFacts,
    can_promote_across_tiers, decide_scope_admission,
};

fn clean_evidence() -> AdmissionEvidence {
    AdmissionEvidence {
        is_deterministic_extractor: false,
        is_verified_tool_outcome: false,
        independent_root_count: 0,
        is_erasure_clean: true,
        is_conflicted: false,
        policy_version_matches: true,
    }
}

#[test]
fn human_gated_never_admits_by_policy_even_when_misconfigured() {
    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 1,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: true,
        policy_version: 3,
    };
    let evidence = AdmissionEvidence {
        is_deterministic_extractor: true,
        is_verified_tool_outcome: true,
        independent_root_count: 5,
        is_erasure_clean: true,
        is_conflicted: false,
        policy_version_matches: true,
    };
    assert_eq!(
        decide_scope_admission(ScopeTier::HumanGated, policy, evidence),
        ScopeAdmissionOutcome::RefusePolicyViolation
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::HumanGated,
            AdmissionPolicy::HumanGatedOnly,
            evidence
        ),
        ScopeAdmissionOutcome::RequireHumanReview
    );
}

#[test]
fn working_agent_defaults_to_human_review_when_policy_is_human_gated_only() {
    let evidence = AdmissionEvidence {
        is_deterministic_extractor: true,
        ..clean_evidence()
    };
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            AdmissionPolicy::HumanGatedOnly,
            evidence
        ),
        ScopeAdmissionOutcome::RequireHumanReview
    );
}

#[test]
fn working_agent_admits_each_enabled_criterion_independently() {
    let deterministic_policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 0,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: false,
        policy_version: 1,
    };
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            deterministic_policy,
            AdmissionEvidence {
                is_deterministic_extractor: true,
                ..clean_evidence()
            }
        ),
        ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 1 }
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            deterministic_policy,
            AdmissionEvidence {
                is_verified_tool_outcome: true,
                independent_root_count: 10,
                ..clean_evidence()
            }
        ),
        ScopeAdmissionOutcome::RequireHumanReview
    );

    let tool_policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 0,
        allow_deterministic_extractor: false,
        allow_verified_tool_outcome: true,
        policy_version: 2,
    };
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            tool_policy,
            AdmissionEvidence {
                is_verified_tool_outcome: true,
                ..clean_evidence()
            }
        ),
        ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 2 }
    );

    let roots_policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 2,
        allow_deterministic_extractor: false,
        allow_verified_tool_outcome: false,
        policy_version: 4,
    };
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            roots_policy,
            AdmissionEvidence {
                independent_root_count: 1,
                ..clean_evidence()
            }
        ),
        ScopeAdmissionOutcome::RequireHumanReview
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            roots_policy,
            AdmissionEvidence {
                independent_root_count: 2,
                ..clean_evidence()
            }
        ),
        ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 4 }
    );
}

#[test]
fn erasure_conflict_and_version_barriers_block_policy_admission() {
    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 1,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: true,
        policy_version: 7,
    };
    let passing = AdmissionEvidence {
        is_deterministic_extractor: true,
        is_verified_tool_outcome: true,
        independent_root_count: 3,
        is_erasure_clean: true,
        is_conflicted: false,
        policy_version_matches: true,
    };
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            policy,
            AdmissionEvidence {
                is_erasure_clean: false,
                ..passing
            }
        ),
        ScopeAdmissionOutcome::RefusePolicyViolation
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            policy,
            AdmissionEvidence {
                is_conflicted: true,
                ..passing
            }
        ),
        ScopeAdmissionOutcome::RequireHumanReview
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            policy,
            AdmissionEvidence {
                policy_version_matches: false,
                ..passing
            }
        ),
        ScopeAdmissionOutcome::RefusePolicyViolation
    );
    assert_eq!(
        decide_scope_admission(
            ScopeTier::WorkingAgent,
            AdmissionPolicy::PolicyAdmitted {
                min_independent_roots: 1,
                allow_deterministic_extractor: true,
                allow_verified_tool_outcome: true,
                policy_version: 0,
            },
            passing
        ),
        ScopeAdmissionOutcome::RefusePolicyViolation
    );
}

#[test]
fn cross_tier_promotion_blocks_silent_escalation_and_dirty_erasure() {
    assert!(!can_promote_across_tiers(&TierPromotionFacts {
        source_tier: ScopeTier::WorkingAgent,
        target_tier: ScopeTier::HumanGated,
        has_explicit_human_decision: false,
        is_erasure_clean: true,
    }));
    assert!(!can_promote_across_tiers(&TierPromotionFacts {
        source_tier: ScopeTier::WorkingAgent,
        target_tier: ScopeTier::HumanGated,
        has_explicit_human_decision: true,
        is_erasure_clean: false,
    }));
    assert!(can_promote_across_tiers(&TierPromotionFacts {
        source_tier: ScopeTier::WorkingAgent,
        target_tier: ScopeTier::HumanGated,
        has_explicit_human_decision: true,
        is_erasure_clean: true,
    }));
    assert!(!can_promote_across_tiers(&TierPromotionFacts {
        source_tier: ScopeTier::HumanGated,
        target_tier: ScopeTier::HumanGated,
        has_explicit_human_decision: true,
        is_erasure_clean: false,
    }));
    assert!(can_promote_across_tiers(&TierPromotionFacts {
        source_tier: ScopeTier::WorkingAgent,
        target_tier: ScopeTier::WorkingAgent,
        has_explicit_human_decision: false,
        is_erasure_clean: true,
    }));
}

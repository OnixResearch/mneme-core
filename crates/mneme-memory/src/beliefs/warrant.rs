//! Conservation of Epistemic Warrant & Anti-Laundering Gate
//! (Wave 16 Epistemic Cairn #8).
//!
//! Enforces that a derived claim, summary, or synthesized memory cannot
//! launder epistemic status above its grounding premises:
//! - `candidate.claimed_posture <= min_premise_posture`
//! - `candidate.claimed_belief_ratio <= fused_premise_belief_upper_bound`
//! - Disputed or regime-drifted premises taint any unqualified `Accepted` conclusion
//! - Self-citation loops and ungrounded claims are refused.

/// Fallback denominator for rescaling rational belief bounds on `u128` overflow.
const FALLBACK_BOUND_DENOM: u128 = 1_000_000_000;

/// Unit rational denominator.
const UNIT_DENOM: u128 = 1;

/// Unit support count for retained un-suppressed source/evidence records.
const UNIT_SUPPORT: u64 = 1;

/// Ordered epistemic warrant lattice.
///
/// `Unknown < UnverifiedProposal < RegimeDrifted < Disputed < Accepted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EpistemicPosture {
    Unknown,
    UnverifiedProposal,
    RegimeDrifted,
    Disputed,
    Accepted,
}

impl EpistemicPosture {
    /// Stable lowercase wire label.
    pub const fn name(self) -> &'static str {
        match self {
            EpistemicPosture::Unknown => "unknown",
            EpistemicPosture::UnverifiedProposal => "unverified-proposal",
            EpistemicPosture::RegimeDrifted => "regime-drifted",
            EpistemicPosture::Disputed => "disputed",
            EpistemicPosture::Accepted => "accepted",
        }
    }
}

/// Epistemic status and Subjective Logic opinion of one grounding premise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PremiseWarrant {
    pub record_id: mneme_core::RecordId,
    pub posture: EpistemicPosture,
    pub opinion: crate::beliefs::aspic::Opinion,
    pub is_disputed: bool,
    pub is_regime_drifted: bool,
}

/// A candidate derived claim (e.g. LLM summary or synthesized assertion)
/// submitted to the warrant conservation gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedClaimCandidate {
    /// Optional record ID of the candidate itself (for self-citation checks).
    pub candidate_id: Option<mneme_core::RecordId>,
    /// Claimed epistemic posture of the derived conclusion.
    pub claimed_posture: EpistemicPosture,
    /// Exact rational claimed belief numerator (`claimed_belief = num / denom`).
    pub claimed_belief_num: u128,
    /// Exact rational claimed belief denominator (`> 0`).
    pub claimed_belief_denom: u128,
    /// Grounding read-set declared by the candidate.
    pub read_set: Vec<mneme_core::RecordId>,
}

/// Specific violation of the Conservation of Epistemic Warrant invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarrantViolation {
    /// Candidate claimed a higher epistemic posture than its weakest premise.
    PostureEscalation {
        claimed: EpistemicPosture,
        max_allowed: EpistemicPosture,
    },
    /// Candidate claimed a belief ratio exceeding the fused premise upper bound.
    BeliefExceedsPremiseBound {
        claimed_num: u128,
        claimed_denom: u128,
        bound_num: u128,
        bound_denom: u128,
    },
    /// Candidate claimed `Accepted` while grounded in a disputed premise.
    TaintedByDisputedPremise { premise: mneme_core::RecordId },
    /// Candidate claimed `Accepted` while grounded in a regime-drifted premise.
    TaintedByRegimeDrift { premise: mneme_core::RecordId },
    /// Candidate lacks grounding premises or read-set.
    MissingReadSetGrounding,
    /// Candidate cites itself directly or transitively in its read-set.
    SelfCitationLoop { record_id: mneme_core::RecordId },
}

/// Decision produced by the Conservation of Epistemic Warrant gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarrantDecision {
    /// Candidate satisfies all epistemic warrant conservation invariants.
    Admitted,
    /// Candidate escalated posture, inflated belief, or ignored taint and must
    /// be downgraded to `Proposed` (never silently `Accepted`).
    DowngradedToProposed { violations: Vec<WarrantViolation> },
    /// Candidate is structurally invalid (self-citation loop, missing grounding
    /// for an `Accepted` claim, or zero belief denominator) and is refused.
    Refused { violations: Vec<WarrantViolation> },
}

/// Pure total Conservation of Epistemic Warrant decision function.
///
/// Enforces:
/// 1. No self-citation (`candidate_id` must not appear in `read_set` or `premises`).
/// 2. Non-empty read-set and premise grounding for any positive claim.
/// 3. Posture conservation: `candidate.claimed_posture <= min_premise_posture`.
/// 4. Belief conservation: `claimed_belief_num / claimed_belief_denom <= fused_premise_belief_upper_bound`.
/// 5. Taint propagation: disputed or regime-drifted premises block unqualified `Accepted`.
pub fn check_warrant_conservation(
    premises: &[PremiseWarrant],
    candidate: &DerivedClaimCandidate,
) -> WarrantDecision {
    let mut violations = Vec::new();
    let mut hard_refuse = false;

    if let Some(cid) = candidate.candidate_id {
        let in_read_set = candidate.read_set.contains(&cid);
        let in_premises = premises.iter().any(|p| p.record_id == cid);
        if in_read_set || in_premises {
            violations.push(WarrantViolation::SelfCitationLoop { record_id: cid });
            hard_refuse = true;
        }
    }

    if candidate.claimed_belief_denom == 0 {
        violations.push(WarrantViolation::BeliefExceedsPremiseBound {
            claimed_num: candidate.claimed_belief_num,
            claimed_denom: candidate.claimed_belief_denom,
            bound_num: 0,
            bound_denom: UNIT_DENOM,
        });
        hard_refuse = true;
    }

    let missing_grounding = premises.is_empty() || candidate.read_set.is_empty();
    if missing_grounding {
        let needs_grounding = candidate.claimed_posture > EpistemicPosture::Unknown
            || candidate.claimed_belief_num > 0;
        if needs_grounding {
            violations.push(WarrantViolation::MissingReadSetGrounding);
            if candidate.claimed_posture == EpistemicPosture::Accepted {
                hard_refuse = true;
            }
        }
    }

    let min_posture = premises
        .iter()
        .map(|p| p.posture)
        .min()
        .unwrap_or(EpistemicPosture::Unknown);
    if candidate.claimed_posture > min_posture {
        violations.push(WarrantViolation::PostureEscalation {
            claimed: candidate.claimed_posture,
            max_allowed: min_posture,
        });
    }

    if candidate.claimed_posture == EpistemicPosture::Accepted {
        for premise in premises {
            if premise.is_disputed || premise.posture == EpistemicPosture::Disputed {
                violations.push(WarrantViolation::TaintedByDisputedPremise {
                    premise: premise.record_id,
                });
            }
            if premise.is_regime_drifted || premise.posture == EpistemicPosture::RegimeDrifted {
                violations.push(WarrantViolation::TaintedByRegimeDrift {
                    premise: premise.record_id,
                });
            }
        }
    }

    let (bound_num, bound_denom) = fused_premise_belief_upper_bound(premises);
    if candidate.claimed_belief_denom > 0
        && rational_gt(
            candidate.claimed_belief_num,
            candidate.claimed_belief_denom,
            bound_num,
            bound_denom,
        )
    {
        violations.push(WarrantViolation::BeliefExceedsPremiseBound {
            claimed_num: candidate.claimed_belief_num,
            claimed_denom: candidate.claimed_belief_denom,
            bound_num,
            bound_denom,
        });
    }

    if violations.is_empty() {
        WarrantDecision::Admitted
    } else if hard_refuse {
        WarrantDecision::Refused { violations }
    } else {
        WarrantDecision::DowngradedToProposed { violations }
    }
}

/// Audit a derived claim candidate against a pinned [`crate::beliefs::View`],
/// its grounding `read_set`, and a set of regime-drifted record IDs.
pub fn audit_epistemic_warrant(
    view: &crate::beliefs::View,
    read_set: &[mneme_core::RecordId],
    candidate: &DerivedClaimCandidate,
    drifted: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> WarrantDecision {
    let graph = crate::beliefs::lineage::ReadSetGraph::from_view(view);
    let mut effective_candidate = candidate.clone();
    if effective_candidate.read_set.is_empty() {
        effective_candidate.read_set = read_set.to_vec();
    }

    // Detect transitive self-citation cycles via ReadSetGraph before scoring.
    if let Some(cid) = effective_candidate.candidate_id {
        for &premise_id in read_set {
            let traversal = graph.ancestors(premise_id);
            if traversal.ancestors.contains(&cid) {
                return WarrantDecision::Refused {
                    violations: vec![WarrantViolation::SelfCitationLoop { record_id: cid }],
                };
            }
        }
    }

    let mut premises = Vec::with_capacity(read_set.len());
    for &record_id in read_set {
        let is_drifted = drifted.contains(&record_id);
        let warrant = resolve_premise_warrant(view, record_id, is_drifted);
        premises.push(warrant);
    }

    check_warrant_conservation(&premises, &effective_candidate)
}

fn resolve_premise_warrant(
    view: &crate::beliefs::View,
    record_id: mneme_core::RecordId,
    is_drifted: bool,
) -> PremiseWarrant {
    let Ok(envelope) = view.record(record_id) else {
        return PremiseWarrant {
            record_id,
            posture: EpistemicPosture::Unknown,
            opinion: crate::beliefs::aspic::Opinion::vacuous(),
            is_disputed: false,
            is_regime_drifted: is_drifted,
        };
    };

    if view.suppression_for(envelope).is_some() || view.is_withdrawn(record_id) {
        return PremiseWarrant {
            record_id,
            posture: EpistemicPosture::Unknown,
            opinion: crate::beliefs::aspic::Opinion::vacuous(),
            is_disputed: false,
            is_regime_drifted: is_drifted,
        };
    }

    if envelope.kind == mneme_core::RecordKind::Assertion
        && let Ok(assertion) = crate::model::AssertionView::parse(envelope.clone())
    {
        let opinion = crate::beliefs::aspic::compute_assertion_opinion(view, &assertion)
            .unwrap_or_else(|_| crate::beliefs::aspic::Opinion::vacuous());
        let is_disputed = matches!(assertion.lifecycle, mneme_core::Lifecycle::Disputed);
        let base_posture = match assertion.lifecycle {
            mneme_core::Lifecycle::Accepted => EpistemicPosture::Accepted,
            mneme_core::Lifecycle::Disputed => EpistemicPosture::Disputed,
            mneme_core::Lifecycle::Proposed => EpistemicPosture::UnverifiedProposal,
            mneme_core::Lifecycle::Retracted | mneme_core::Lifecycle::Superseded => {
                EpistemicPosture::Unknown
            }
        };
        let posture = if is_drifted && base_posture > EpistemicPosture::RegimeDrifted {
            EpistemicPosture::RegimeDrifted
        } else {
            base_posture
        };
        return PremiseWarrant {
            record_id,
            posture,
            opinion,
            is_disputed,
            is_regime_drifted: is_drifted,
        };
    }

    let unit_ev = mneme_kernel::opinion::averaging_cluster(
        UNIT_SUPPORT,
        0,
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    let posture = if is_drifted {
        EpistemicPosture::RegimeDrifted
    } else {
        EpistemicPosture::Accepted
    };
    PremiseWarrant {
        record_id,
        posture,
        opinion: crate::beliefs::aspic::Opinion::from_evidence(unit_ev),
        is_disputed: false,
        is_regime_drifted: is_drifted,
    }
}

/// Compute exact rational belief upper bound from `premises` via idempotent
/// averaging fusion across premise opinions (so duplicating a premise never
/// inflates the upper bound, and a single premise yields its exact `b / denom`).
fn fused_premise_belief_upper_bound(premises: &[PremiseWarrant]) -> (u128, u128) {
    if premises.is_empty() {
        return (0, UNIT_DENOM);
    }
    if premises.len() == 1 {
        let op = premises[0].opinion;
        if op.denom == 0 {
            return (0, UNIT_DENOM);
        }
        return reduce_ratio(op.b_num, op.denom);
    }

    let mut acc = mneme_kernel::opinion::vacuous(mneme_kernel::opinion::DEFAULT_BASE_RATE);
    let mut valid_count: u128 = 0;
    for premise in premises {
        let op = premise.opinion;
        if op.denom == 0 {
            continue;
        }
        let w = if op.u_num > 0 { op.u_num } else { UNIT_DENOM };
        let ev = crate::beliefs::lineage::reduce_kernel_evidence(mneme_kernel::opinion::Evidence {
            r: op.b_num,
            s: op.d_num,
            w,
            base_rate: op.base_rate,
        });
        acc = crate::beliefs::lineage::safe_cumulative_fuse(acc, ev);
        valid_count = valid_count.saturating_add(UNIT_DENOM);
    }

    if valid_count == 0 {
        return (0, UNIT_DENOM);
    }
    let averaged =
        crate::beliefs::lineage::reduce_kernel_evidence(mneme_kernel::opinion::Evidence {
            r: acc.r,
            s: acc.s,
            w: acc.w.saturating_mul(valid_count),
            base_rate: acc.base_rate,
        });
    let projected = crate::beliefs::aspic::Opinion::from_evidence(averaged);
    reduce_ratio(projected.b_num, projected.denom)
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let rem = match a.checked_rem(b) {
            Some(r) => r,
            None => 0,
        };
        a = b;
        b = rem;
    }
    a
}

fn reduce_ratio(num: u128, denom: u128) -> (u128, u128) {
    if denom == 0 {
        return (0, UNIT_DENOM);
    }
    let g = gcd_u128(num, denom);
    if g > UNIT_DENOM {
        (
            num.checked_div(g).unwrap_or(num),
            denom.checked_div(g).unwrap_or(denom),
        )
    } else {
        (num, denom)
    }
}

/// Exact overflow-safe rational comparison `a_num / a_denom > b_num / b_denom`.
fn rational_gt(a_num: u128, a_denom: u128, b_num: u128, b_denom: u128) -> bool {
    let (an, ad) = reduce_ratio(a_num, a_denom);
    let (bn, bd) = reduce_ratio(b_num, b_denom);
    match (an.checked_mul(bd), bn.checked_mul(ad)) {
        (Some(lhs), Some(rhs)) => lhs > rhs,
        _ => {
            let a_scaled = an
                .checked_div(
                    ad.checked_div(FALLBACK_BOUND_DENOM)
                        .unwrap_or(UNIT_DENOM)
                        .max(UNIT_DENOM),
                )
                .unwrap_or(0);
            let b_scaled = bn
                .checked_div(
                    bd.checked_div(FALLBACK_BOUND_DENOM)
                        .unwrap_or(UNIT_DENOM)
                        .max(UNIT_DENOM),
                )
                .unwrap_or(0);
            a_scaled > b_scaled
        }
    }
}

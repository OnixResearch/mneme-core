//! Epistemic Debt & Crucial-Experiment Value-of-Information (VOI) Planner.
//!
//! Read-only analysis over a pinned [`crate::beliefs::View`] that identifies
//! load-bearing assumptions (`HardCore`, `ProtectiveBelt`, `Leaf`), quantifies
//! exact fixed-point epistemic fragility, and ranks candidate experiments by
//! exact rational VOI (`u128` cross-multiplication, zero floating-point).

const MILLI_SCALE_U128: u128 = 1_000;
const MILLI_SCALE_U64: u64 = 1_000;
const MAX_GRAPH_NODES: usize = 1_000_000;
const BLAST_WEIGHT_BASE: u128 = 1;
const HARD_CORE_ROLE_BONUS: u128 = 500;
const PROTECTIVE_BELT_ROLE_BONUS: u128 = 150;
const SPOF_PENALTY: u128 = 400;
const DRIFT_PENALTY: u128 = 600;
const UNCERTAINTY_WEIGHT: u128 = 2;
const CONFLICT_WEIGHT: u128 = 3;
const IMPACT_UNIT_SCALE: u128 = 100;
const MIN_COST_UNITS: u64 = 1;

/// Structural role of an assertion in the workspace derivation/evidence DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssumptionRole {
    /// Load-bearing foundational premise with downstream dependents and no
    /// upstream derivation from other assertions.
    HardCore,
    /// Auxiliary or intermediate hypothesis derived from upstream premises
    /// that itself supports downstream claims.
    ProtectiveBelt,
    /// Terminal claim with no downstream dependents.
    Leaf,
}

impl AssumptionRole {
    /// Stable lowercase wire label.
    pub fn name(self) -> &'static str {
        match self {
            AssumptionRole::HardCore => "hard-core",
            AssumptionRole::ProtectiveBelt => "protective-belt",
            AssumptionRole::Leaf => "leaf",
        }
    }
}

/// Exact fixed-point epistemic debt record for one active assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpistemicDebtItem {
    pub record_id: mneme_core::RecordId,
    pub role: AssumptionRole,
    pub downstream_blast_radius: u64,
    pub independent_support_roots: u64,
    pub uncertainty_milli: u64,
    pub conflict_milli: u64,
    pub is_regime_drifted: bool,
    pub fragility_score: u128,
}

/// Candidate oracle/experiment targeting one or more assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateExperiment {
    pub experiment_id: String,
    pub target_records: Vec<mneme_core::RecordId>,
    pub oracle_kind: String,
    pub cost_units: u64,
    pub expected_uncertainty_reduction_milli: u64,
    pub expected_conflict_reduction_milli: u64,
}

/// Candidate experiment ranked by exact rational Value of Information (VOI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedExperiment {
    pub experiment_id: String,
    pub target_records: Vec<mneme_core::RecordId>,
    pub oracle_kind: String,
    pub cost_units: u64,
    pub impacted_downstream_count: u64,
    pub voi_num: u128,
    pub voi_denom: u128,
    pub resolves_hard_core: bool,
    pub rationale: String,
}

/// Convert an exact rational `num / denom` into integer permille (`0..=1000`).
pub(crate) fn ratio_milli(num: u128, denom: u128) -> u64 {
    if denom == 0 {
        return MILLI_SCALE_U64;
    }
    let scaled = num.saturating_mul(MILLI_SCALE_U128);
    let quotient = scaled.checked_div(denom).unwrap_or(0);
    let capped = quotient.min(MILLI_SCALE_U128);
    match u64::try_from(capped) {
        Ok(val) => val,
        Err(_) => MILLI_SCALE_U64,
    }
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

fn reduce_rational(num: u128, denom: u128) -> (u128, u128) {
    let safe_denom = denom.max(1);
    let divisor = gcd_u128(num, safe_denom);
    if divisor > 1 {
        (
            num.checked_div(divisor).unwrap_or(num),
            safe_denom.checked_div(divisor).unwrap_or(safe_denom),
        )
    } else {
        (num, safe_denom)
    }
}

/// Exact total ordering for non-negative `u128` rationals using cross-multiplication
/// with Euclidean quotient/remainder fallback on overflow (zero floats).
pub fn compare_rationals(
    left_num: u128,
    left_denom: u128,
    right_num: u128,
    right_denom: u128,
) -> std::cmp::Ordering {
    let ld = left_denom.max(1);
    let rd = right_denom.max(1);
    if let (Some(lhs), Some(rhs)) = (left_num.checked_mul(rd), right_num.checked_mul(ld)) {
        return lhs.cmp(&rhs);
    }
    let lq = left_num.checked_div(ld).unwrap_or(0);
    let rq = right_num.checked_div(rd).unwrap_or(0);
    match lq.cmp(&rq) {
        std::cmp::Ordering::Equal => {
            let lr = left_num.checked_rem(ld).unwrap_or(0);
            let rr = right_num.checked_rem(rd).unwrap_or(0);
            lr.saturating_mul(rd).cmp(&rr.saturating_mul(ld))
        }
        ordering => ordering,
    }
}

struct DependencyGraph {
    assertions: std::collections::BTreeMap<mneme_core::RecordId, crate::model::AssertionView>,
    dependents: std::collections::BTreeMap<mneme_core::RecordId, Vec<mneme_core::RecordId>>,
    has_upstream: std::collections::BTreeSet<mneme_core::RecordId>,
}

fn is_active_assertion(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> bool {
    let is_terminal = matches!(
        assertion.lifecycle,
        mneme_core::Lifecycle::Retracted | mneme_core::Lifecycle::Superseded
    );
    let is_suppressed = view.suppression_for(&assertion.record).is_some()
        || view.is_withdrawn(assertion.record.record_id);
    !is_terminal && !is_suppressed
}

fn is_valid_derivation(view: &crate::beliefs::View, deriv: &crate::model::DerivationView) -> bool {
    let is_suppressed =
        view.suppression_for(&deriv.record).is_some() || view.is_withdrawn(deriv.record.record_id);
    let is_complete = deriv.completeness == crate::model::COMPLETE_COMPLETENESS;
    let is_rev_ok = view.derivation_revision_matches(deriv);
    !is_suppressed && is_complete && !deriv.premises.is_empty() && is_rev_ok
}

fn build_dependency_graph(view: &crate::beliefs::View) -> DependencyGraph {
    let mut assertions: std::collections::BTreeMap<
        mneme_core::RecordId,
        crate::model::AssertionView,
    > = std::collections::BTreeMap::new();
    let mut derivations: Vec<crate::model::DerivationView> = Vec::new();

    for envelope in view.all_envelopes() {
        match envelope.kind {
            mneme_core::RecordKind::Assertion => {
                if assertions.len() < MAX_GRAPH_NODES
                    && let Ok(assertion) = crate::model::AssertionView::parse(envelope.clone())
                    && is_active_assertion(view, &assertion)
                {
                    assertions.insert(assertion.record.record_id, assertion);
                }
            }
            mneme_core::RecordKind::Derivation => {
                if derivations.len() < MAX_GRAPH_NODES
                    && let Ok(deriv) = crate::model::DerivationView::parse(envelope.clone())
                    && is_valid_derivation(view, &deriv)
                {
                    derivations.push(deriv);
                }
            }
            _ => {}
        }
    }

    let mut dependents: std::collections::BTreeMap<
        mneme_core::RecordId,
        Vec<mneme_core::RecordId>,
    > = std::collections::BTreeMap::new();
    let mut has_upstream: std::collections::BTreeSet<mneme_core::RecordId> =
        std::collections::BTreeSet::new();

    for deriv in &derivations {
        let Some(conclusion) = assertions.get(&deriv.conclusion) else {
            continue;
        };
        if !view.content_readable_in(&deriv.record.scope, &conclusion.record.scope) {
            continue;
        }
        let mut linked_any = false;
        for &premise_id in &deriv.premises {
            if let Some(premise) = assertions.get(&premise_id)
                && view.content_readable_in(&premise.record.scope, &conclusion.record.scope)
            {
                dependents
                    .entry(premise_id)
                    .or_default()
                    .push(deriv.conclusion);
                linked_any = true;
            }
        }
        if linked_any {
            has_upstream.insert(deriv.conclusion);
        }
    }

    for assertion in assertions.values() {
        for &ev_id in &assertion.evidence {
            let Ok(ev) = view.evidence(ev_id) else {
                continue;
            };
            if ev.assertion != assertion.record.record_id
                || !matches!(ev.relation, crate::model::SupportRelation::Supports)
                || view.suppression_for(&ev.record).is_some()
                || !view.content_readable_in(&ev.record.scope, &assertion.record.scope)
            {
                continue;
            }
            for &ancestor_id in &ev.ancestry {
                if ancestor_id != assertion.record.record_id
                    && assertions.contains_key(&ancestor_id)
                {
                    dependents
                        .entry(ancestor_id)
                        .or_default()
                        .push(assertion.record.record_id);
                    has_upstream.insert(assertion.record.record_id);
                }
            }
        }
    }

    for children in dependents.values_mut() {
        children.sort();
        children.dedup();
    }

    DependencyGraph {
        assertions,
        dependents,
        has_upstream,
    }
}

fn collect_downstream(
    graph: &DependencyGraph,
    seeds: &[mneme_core::RecordId],
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let seed_set: std::collections::BTreeSet<mneme_core::RecordId> =
        seeds.iter().copied().collect();
    let mut visited: std::collections::BTreeSet<mneme_core::RecordId> =
        std::collections::BTreeSet::new();
    let mut queue: std::collections::VecDeque<mneme_core::RecordId> =
        std::collections::VecDeque::new();

    for &seed in &seed_set {
        if let Some(children) = graph.dependents.get(&seed) {
            for &child in children {
                if !seed_set.contains(&child)
                    && visited.len() < MAX_GRAPH_NODES
                    && visited.insert(child)
                {
                    queue.push_back(child);
                }
            }
        }
    }

    while let Some(current) = queue.pop_front() {
        let Some(children) = graph.dependents.get(&current) else {
            continue;
        };
        for &child in children {
            if !seed_set.contains(&child)
                && visited.len() < MAX_GRAPH_NODES
                && visited.insert(child)
            {
                queue.push_back(child);
            }
        }
    }

    visited
}

enum UpstreamPresence {
    HasUpstream,
    RootPremise,
}

enum RegimeStatus {
    Stable,
    Drifted,
}

fn classify_role(downstream_blast_radius: u64, upstream: UpstreamPresence) -> AssumptionRole {
    if downstream_blast_radius == 0 {
        AssumptionRole::Leaf
    } else if matches!(upstream, UpstreamPresence::HasUpstream) {
        AssumptionRole::ProtectiveBelt
    } else {
        AssumptionRole::HardCore
    }
}

fn compute_fragility_score(
    role: AssumptionRole,
    downstream_blast_radius: u64,
    independent_support_roots: u64,
    uncertainty_milli: u64,
    conflict_milli: u64,
    regime: RegimeStatus,
) -> u128 {
    let blast_factor = u128::from(downstream_blast_radius).saturating_add(BLAST_WEIGHT_BASE);
    let role_bonus = match role {
        AssumptionRole::HardCore => HARD_CORE_ROLE_BONUS,
        AssumptionRole::ProtectiveBelt => PROTECTIVE_BELT_ROLE_BONUS,
        AssumptionRole::Leaf => 0,
    };
    let spof_penalty = if independent_support_roots <= 1 {
        SPOF_PENALTY
    } else {
        0
    };
    let drift_penalty = match regime {
        RegimeStatus::Drifted => DRIFT_PENALTY,
        RegimeStatus::Stable => 0,
    };
    let epistemic_risk = u128::from(uncertainty_milli)
        .saturating_mul(UNCERTAINTY_WEIGHT)
        .saturating_add(u128::from(conflict_milli).saturating_mul(CONFLICT_WEIGHT))
        .saturating_add(spof_penalty)
        .saturating_add(drift_penalty)
        .saturating_add(role_bonus)
        .saturating_add(IMPACT_UNIT_SCALE);
    epistemic_risk.saturating_mul(blast_factor)
}

fn count_independent_support_roots(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> (u64, crate::beliefs::aspic::Opinion) {
    let (clusters, opinion) =
        match crate::beliefs::aspic::assertion_opinion_clusters(view, assertion) {
            Ok((clusters, _)) => {
                let opinion = crate::beliefs::aspic::fuse_root_clusters(
                    &clusters,
                    mneme_kernel::opinion::DEFAULT_BASE_RATE,
                );
                (clusters, opinion)
            }
            Err(_) => (
                std::collections::BTreeMap::new(),
                crate::beliefs::aspic::Opinion::vacuous(),
            ),
        };
    let direct_roots = clusters
        .values()
        .filter(|&&(supports, _)| supports > 0)
        .count() as u64;
    let (antichain, _) = crate::beliefs::antichain::compute_minimal_supports(
        view,
        assertion,
        crate::beliefs::MAX_ANCESTRY_NODES,
        crate::beliefs::antichain::MAX_ANTICHAIN_SETS,
    );
    let antichain_paths = antichain.len() as u64;
    (direct_roots.max(antichain_paths), opinion)
}

fn compute_debt_with_graph(
    view: &crate::beliefs::View,
    graph: &DependencyGraph,
    drifted_records: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> Vec<EpistemicDebtItem> {
    let mut items = Vec::with_capacity(graph.assertions.len());
    for (&record_id, assertion) in &graph.assertions {
        let downstream = collect_downstream(graph, &[record_id]);
        let downstream_blast_radius = downstream.len() as u64;
        let upstream = if graph.has_upstream.contains(&record_id) {
            UpstreamPresence::HasUpstream
        } else {
            UpstreamPresence::RootPremise
        };
        let role = classify_role(downstream_blast_radius, upstream);
        let (independent_support_roots, opinion) = count_independent_support_roots(view, assertion);
        let uncertainty_milli = ratio_milli(opinion.u_num, opinion.denom);
        let conflict_milli = ratio_milli(opinion.conflict_num, opinion.denom);
        let is_regime_drifted = drifted_records.contains(&record_id);
        let regime = if is_regime_drifted {
            RegimeStatus::Drifted
        } else {
            RegimeStatus::Stable
        };
        let fragility_score = compute_fragility_score(
            role,
            downstream_blast_radius,
            independent_support_roots,
            uncertainty_milli,
            conflict_milli,
            regime,
        );
        items.push(EpistemicDebtItem {
            record_id,
            role,
            downstream_blast_radius,
            independent_support_roots,
            uncertainty_milli,
            conflict_milli,
            is_regime_drifted,
            fragility_score,
        });
    }
    items.sort_by(|left, right| {
        right
            .fragility_score
            .cmp(&left.fragility_score)
            .then_with(|| left.record_id.cmp(&right.record_id))
    });
    items
}

/// Compute epistemic debt across all active assertions in `view`, sorted
/// descending by `fragility_score` and tie-broken deterministically by `RecordId`.
pub fn compute_epistemic_debt(
    view: &crate::beliefs::View,
    drifted_records: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> Vec<EpistemicDebtItem> {
    let graph = build_dependency_graph(view);
    compute_debt_with_graph(view, &graph, drifted_records)
}

/// Rank candidate crucial experiments by exact rational Value of Information:
/// `total_expected_reduction * (impacted_downstream_count + 1) / max(cost_units, 1)`,
/// ordered using exact `u128` cross-multiplication with zero floats.
pub fn plan_crucial_experiments(
    view: &crate::beliefs::View,
    drifted_records: &std::collections::BTreeSet<mneme_core::RecordId>,
    candidates: &[CandidateExperiment],
) -> Vec<RankedExperiment> {
    let graph = build_dependency_graph(view);
    let debt_items = compute_debt_with_graph(view, &graph, drifted_records);
    let debt_by_id: std::collections::BTreeMap<mneme_core::RecordId, &EpistemicDebtItem> =
        debt_items
            .iter()
            .map(|item| (item.record_id, item))
            .collect();

    let mut ranked = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let downstream = collect_downstream(&graph, &candidate.target_records);
        let impacted_downstream_count = downstream.len() as u64;
        let resolves_hard_core = candidate.target_records.iter().any(|id| {
            debt_by_id
                .get(id)
                .is_some_and(|item| item.role == AssumptionRole::HardCore)
        });
        let targets_drifted = candidate
            .target_records
            .iter()
            .any(|id| drifted_records.contains(id));
        let total_expected_reduction = u128::from(candidate.expected_uncertainty_reduction_milli)
            .saturating_add(u128::from(candidate.expected_conflict_reduction_milli));
        let downstream_impact =
            u128::from(impacted_downstream_count).saturating_add(BLAST_WEIGHT_BASE);
        let raw_num = total_expected_reduction.saturating_mul(downstream_impact);
        let safe_cost = candidate.cost_units.max(MIN_COST_UNITS);
        let (voi_num, voi_denom) = reduce_rational(raw_num, u128::from(safe_cost));

        let role_tag = if resolves_hard_core {
            "hard-core"
        } else {
            "non-hard-core"
        };
        let drift_tag = if targets_drifted { ", drifted" } else { "" };
        let rationale = format!(
            "{} oracle targeting {} record(s) ({}{}, downstream={}): VOI={}/{}",
            candidate.oracle_kind,
            candidate.target_records.len(),
            role_tag,
            drift_tag,
            impacted_downstream_count,
            voi_num,
            voi_denom
        );

        ranked.push(RankedExperiment {
            experiment_id: candidate.experiment_id.clone(),
            target_records: candidate.target_records.clone(),
            oracle_kind: candidate.oracle_kind.clone(),
            cost_units: candidate.cost_units,
            impacted_downstream_count,
            voi_num,
            voi_denom,
            resolves_hard_core,
            rationale,
        });
    }

    ranked.sort_by(|left, right| {
        compare_rationals(right.voi_num, right.voi_denom, left.voi_num, left.voi_denom)
            .then_with(|| right.resolves_hard_core.cmp(&left.resolves_hard_core))
            .then_with(|| {
                right
                    .impacted_downstream_count
                    .cmp(&left.impacted_downstream_count)
            })
            .then_with(|| left.experiment_id.cmp(&right.experiment_id))
    });
    ranked
}

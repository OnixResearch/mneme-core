//! Bitemporal counterfactual retraction rebasing over `mneme-datalog` fixed-point derivations.
//!
//! Given a bitemporal vault event history and a counterfactual retraction injected at
//! checkpoint `t` (producing branch parent `V_retracted`), this module rebases the
//! downstream stratified Datalog fixed-point derivation chain onto `V_retracted` and
//! classifies resulting beliefs into `active_claims`, `retracted_transitive`, and
//! `retained_unaffected` (plus `retained_alternate_support` and `newly_derived`) with
//! zero stale belief leakage and per-partition BLAKE3 early-cutoff tracking.

use std::collections::{BTreeMap, BTreeSet};

/// Domain-separation tag for per-partition canonical base-fact-set BLAKE3 digests.
pub const PARTITION_FACTS_DOMAIN_V1: &str = "mneme.datalog.partition-facts.v1";

/// Domain-separation tag for vault bitemporal state root BLAKE3 digests.
pub const VAULT_STATE_DOMAIN_V1: &str = "mneme.datalog.vault-state.v1";

/// Default maximum fixed-point derivation rounds before failing closed.
pub const DEFAULT_MAX_REBASE_ROUNDS: u64 = 128;

/// Default maximum materialized facts per evaluation before failing closed.
pub const DEFAULT_MAX_REBASE_FACTS: usize = 65_536;

/// Bitemporal evaluation coordinates `(as_of_recorded_ns, at_valid_ns)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitemporalPoint {
    /// Transaction/recorded-time cutoff (events with `recorded_at_ns <= as_of_recorded_ns` apply).
    pub as_of_recorded_ns: i128,
    /// Valid-time instant at which claims must hold (`valid_from_ns <= at_valid_ns < valid_to_ns`).
    pub at_valid_ns: i128,
}

/// Kind of event recorded in a bitemporal vault history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultEventKind {
    /// Assert a base claim valid on the half-open interval `[valid_from_ns, valid_to_ns)`.
    AssertClaim {
        claim_id: String,
        predicate: String,
        terms: Vec<mneme_core::Value>,
        valid_from_ns: i128,
        valid_to_ns: i128,
        epistemic: crate::EpistemicStatus,
    },
    /// Retract `target_claim_id` over the half-open valid-time interval `[effective_from_ns, effective_to_ns)`.
    RetractClaim {
        target_claim_id: String,
        effective_from_ns: i128,
        effective_to_ns: i128,
        reason: String,
    },
    /// Supersede `target_claim_id` on `[valid_from_ns, valid_to_ns)` with `replacement_claim_id`.
    SupersedeClaim {
        target_claim_id: String,
        replacement_claim_id: String,
        predicate: String,
        terms: Vec<mneme_core::Value>,
        valid_from_ns: i128,
        valid_to_ns: i128,
        epistemic: crate::EpistemicStatus,
    },
}

/// One immutable bitemporal event in a vault history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHistoryEvent {
    pub event_id: String,
    pub recorded_at_ns: i128,
    pub partition_id: String,
    pub kind: VaultEventKind,
}

/// Counterfactual retraction injected at checkpoint `t` to construct branch parent `V_retracted`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterfactualRetraction {
    pub retraction_id: String,
    pub checkpoint_recorded_ns: i128,
    pub target_claim_id: String,
    pub valid_from_ns: i128,
    pub valid_to_ns: i128,
    pub reason: String,
}

/// Evaluation bounds for counterfactual rebasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebaseLimits {
    pub max_rounds: u64,
    pub max_facts: usize,
    pub negation: crate::NegationSemantics,
}

impl Default for RebaseLimits {
    fn default() -> Self {
        Self {
            max_rounds: DEFAULT_MAX_REBASE_ROUNDS,
            max_facts: DEFAULT_MAX_REBASE_FACTS,
            negation: crate::NegationSemantics::Strict,
        }
    }
}

/// One materialized belief in the base or rebased Datalog projection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RebasedBelief {
    pub predicate: String,
    pub terms: Vec<mneme_core::Value>,
    pub epistemic: crate::EpistemicStatus,
    pub supporting_partitions: BTreeSet<String>,
    pub is_base_fact: bool,
}

/// Deterministic report produced by rebasing a Datalog chain onto `V_retracted`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterfactualRebaseReport {
    /// BLAKE3 digest of the base vault state `V_base` at the query point.
    pub base_vault_digest: String,
    /// BLAKE3 digest of the counterfactual branch parent `V_retracted` at the query point.
    pub retracted_vault_digest: String,
    /// Per-partition canonical BLAKE3 fact-set digests in `V_base`.
    pub base_partition_digests: BTreeMap<String, String>,
    /// Per-partition canonical BLAKE3 fact-set digests in `V_retracted`.
    pub retracted_partition_digests: BTreeMap<String, String>,
    /// Partitions whose canonical fact-set digest did not change (early-cutoff hits).
    pub early_cutoff_partitions: BTreeSet<String>,
    /// Partitions whose canonical fact-set digest changed under the retraction.
    pub invalidated_partitions: BTreeSet<String>,
    /// All beliefs active in `V_retracted` after full fixed-point rebasing.
    pub active_claims: Vec<RebasedBelief>,
    /// All beliefs active in `V_base` that disappeared in `V_retracted` (direct + transitive).
    pub retracted_transitive: Vec<RebasedBelief>,
    /// Beliefs active in both `V_base` and `V_retracted` supported solely by early-cutoff partitions.
    pub retained_unaffected: Vec<RebasedBelief>,
    /// Beliefs active in both `V_base` and `V_retracted` that touched an invalidated partition
    /// (for example, surviving via an alternate un-retracted derivation).
    pub retained_alternate_support: Vec<RebasedBelief>,
    /// Beliefs newly derived in `V_retracted` (for example, via stratified negation).
    pub newly_derived: Vec<RebasedBelief>,
}

/// Fail-closed errors returned during counterfactual retraction rebasing.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CounterfactualRebaseError {
    #[error("invalid temporal interval [{start}, {stop}): start must be strictly less than stop")]
    InvalidTemporalInterval { start: i128, stop: i128 },
    #[error("rule bundle is not stratifiable due to negative cycle involving predicate {0}")]
    UnstratifiableProgram(String),
    #[error("unsupported rule literal in counterfactual rebase for rule {rule_id}: {reason}")]
    UnsupportedRuleLiteral {
        rule_id: String,
        reason: &'static str,
    },
    #[error("rule {rule_id} has unsafe head variable {variable}")]
    UnsafeRuleVariable { rule_id: String, variable: String },
    #[error("retraction target claim_id must be non-empty")]
    EmptyTargetClaimId,
    #[error("fixed-point rebase exceeded limit: {0}")]
    LimitExceeded(&'static str),
}

#[derive(Clone, Debug)]
struct ClaimRecord {
    predicate: String,
    terms: Vec<mneme_core::Value>,
    partition_id: String,
    epistemic: crate::EpistemicStatus,
    validity: crate::temporal::IntervalSet,
}

type FactKey = (String, Vec<mneme_core::Value>);
type FactTable = BTreeMap<FactKey, FactProvenance>;
type PartitionFactRow = (String, Vec<mneme_core::Value>, crate::EpistemicStatus);

#[derive(Clone, Debug)]
struct MaterializedVault {
    vault_digest: String,
    partition_digests: BTreeMap<String, String>,
    base_facts: FactTable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FactProvenance {
    epistemic: crate::EpistemicStatus,
    supporting_partitions: BTreeSet<String>,
    is_base_fact: bool,
}

/// Rebase a Datalog rule bundle onto branch parent `V_retracted` constructed by injecting
/// `retraction` at `retraction.checkpoint_recorded_ns` into `history`.
pub fn rebase_counterfactual_retraction(
    history: &[VaultHistoryEvent],
    retraction: &CounterfactualRetraction,
    point: BitemporalPoint,
    bundle: &crate::RuleBundle,
    limits: RebaseLimits,
) -> Result<CounterfactualRebaseReport, CounterfactualRebaseError> {
    if retraction.target_claim_id.is_empty() {
        return Err(CounterfactualRebaseError::EmptyTargetClaimId);
    }
    if retraction.valid_from_ns >= retraction.valid_to_ns {
        return Err(CounterfactualRebaseError::InvalidTemporalInterval {
            start: retraction.valid_from_ns,
            stop: retraction.valid_to_ns,
        });
    }

    let strata = stratify_rules(&bundle.rules)?;
    let base_vault = materialize_vault(history, point)?;

    // Determine the target claim's partition (if present in history) so the counterfactual
    // retraction event attaches cleanly to the same partition.
    let target_partition = history
        .iter()
        .find_map(|event| match &event.kind {
            VaultEventKind::AssertClaim { claim_id, .. }
                if claim_id == &retraction.target_claim_id =>
            {
                Some(event.partition_id.clone())
            }
            VaultEventKind::SupersedeClaim {
                replacement_claim_id,
                ..
            } if replacement_claim_id == &retraction.target_claim_id => {
                Some(event.partition_id.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| "counterfactual".to_owned());

    let mut retracted_history = history.to_vec();
    retracted_history.push(VaultHistoryEvent {
        event_id: retraction.retraction_id.clone(),
        recorded_at_ns: retraction.checkpoint_recorded_ns,
        partition_id: target_partition,
        kind: VaultEventKind::RetractClaim {
            target_claim_id: retraction.target_claim_id.clone(),
            effective_from_ns: retraction.valid_from_ns,
            effective_to_ns: retraction.valid_to_ns,
            reason: retraction.reason.clone(),
        },
    });
    let retracted_vault = materialize_vault(&retracted_history, point)?;

    let mut early_cutoff_partitions = BTreeSet::new();
    let mut invalidated_partitions = BTreeSet::new();
    let all_partitions: BTreeSet<&String> = base_vault
        .partition_digests
        .keys()
        .chain(retracted_vault.partition_digests.keys())
        .collect();
    for partition in all_partitions {
        if base_vault.partition_digests.get(partition)
            == retracted_vault.partition_digests.get(partition)
        {
            early_cutoff_partitions.insert(partition.clone());
        } else {
            invalidated_partitions.insert(partition.clone());
        }
    }

    let base_closure = evaluate_stratified(&base_vault.base_facts, &bundle.rules, &strata, limits)?;

    // Fast path: if every partition hit early cutoff, zero downstream recomputation is needed.
    let rebased_closure = if invalidated_partitions.is_empty() {
        base_closure.clone()
    } else {
        evaluate_stratified(&retracted_vault.base_facts, &bundle.rules, &strata, limits)?
    };

    let mut active_claims = Vec::new();
    let mut retracted_transitive = Vec::new();
    let mut retained_unaffected = Vec::new();
    let mut retained_alternate_support = Vec::new();
    let mut newly_derived = Vec::new();

    for (key, base_prov) in &base_closure {
        if !rebased_closure.contains_key(key) {
            retracted_transitive.push(to_rebased_belief(key, base_prov));
        }
    }

    for (key, rebased_prov) in &rebased_closure {
        let belief = to_rebased_belief(key, rebased_prov);
        active_claims.push(belief.clone());
        match base_closure.get(key) {
            None => newly_derived.push(belief),
            Some(base_prov) => {
                let touches_invalidated = base_prov
                    .supporting_partitions
                    .iter()
                    .chain(rebased_prov.supporting_partitions.iter())
                    .any(|partition| invalidated_partitions.contains(partition));
                if !touches_invalidated
                    && !rebased_prov.supporting_partitions.is_empty()
                    && rebased_prov
                        .supporting_partitions
                        .iter()
                        .all(|partition| early_cutoff_partitions.contains(partition))
                {
                    retained_unaffected.push(belief);
                } else {
                    retained_alternate_support.push(belief);
                }
            }
        }
    }

    Ok(CounterfactualRebaseReport {
        base_vault_digest: base_vault.vault_digest,
        retracted_vault_digest: retracted_vault.vault_digest,
        base_partition_digests: base_vault.partition_digests,
        retracted_partition_digests: retracted_vault.partition_digests,
        early_cutoff_partitions,
        invalidated_partitions,
        active_claims,
        retracted_transitive,
        retained_unaffected,
        retained_alternate_support,
        newly_derived,
    })
}

fn to_rebased_belief(key: &FactKey, prov: &FactProvenance) -> RebasedBelief {
    RebasedBelief {
        predicate: key.0.clone(),
        terms: key.1.clone(),
        epistemic: prov.epistemic,
        supporting_partitions: prov.supporting_partitions.clone(),
        is_base_fact: prov.is_base_fact,
    }
}

fn materialize_vault(
    history: &[VaultHistoryEvent],
    point: BitemporalPoint,
) -> Result<MaterializedVault, CounterfactualRebaseError> {
    let mut ordered: Vec<&VaultHistoryEvent> = history
        .iter()
        .filter(|event| event.recorded_at_ns <= point.as_of_recorded_ns)
        .collect();
    ordered.sort_by(|left, right| {
        left.recorded_at_ns
            .cmp(&right.recorded_at_ns)
            .then_with(|| left.event_id.cmp(&right.event_id))
    });

    let mut claims: BTreeMap<String, ClaimRecord> = BTreeMap::new();
    let mut known_partitions: BTreeSet<String> = BTreeSet::new();
    for event in history {
        known_partitions.insert(event.partition_id.clone());
    }

    for event in ordered {
        match &event.kind {
            VaultEventKind::AssertClaim {
                claim_id,
                predicate,
                terms,
                valid_from_ns,
                valid_to_ns,
                epistemic,
            } => {
                let period = make_period(*valid_from_ns, *valid_to_ns)?;
                claims.insert(
                    claim_id.clone(),
                    ClaimRecord {
                        predicate: predicate.clone(),
                        terms: terms.clone(),
                        partition_id: event.partition_id.clone(),
                        epistemic: *epistemic,
                        validity: crate::temporal::IntervalSet::singleton(period),
                    },
                );
            }
            VaultEventKind::RetractClaim {
                target_claim_id,
                effective_from_ns,
                effective_to_ns,
                ..
            } => {
                let cut = make_period(*effective_from_ns, *effective_to_ns)?;
                if let Some(record) = claims.get_mut(target_claim_id) {
                    record.validity = subtract_period(&record.validity, cut);
                }
            }
            VaultEventKind::SupersedeClaim {
                target_claim_id,
                replacement_claim_id,
                predicate,
                terms,
                valid_from_ns,
                valid_to_ns,
                epistemic,
            } => {
                let period = make_period(*valid_from_ns, *valid_to_ns)?;
                if let Some(record) = claims.get_mut(target_claim_id) {
                    record.validity = subtract_period(&record.validity, period);
                }
                claims.insert(
                    replacement_claim_id.clone(),
                    ClaimRecord {
                        predicate: predicate.clone(),
                        terms: terms.clone(),
                        partition_id: event.partition_id.clone(),
                        epistemic: *epistemic,
                        validity: crate::temporal::IntervalSet::singleton(period),
                    },
                );
            }
        }
    }

    let mut base_facts: FactTable = BTreeMap::new();
    let mut by_partition: BTreeMap<String, Vec<PartitionFactRow>> = BTreeMap::new();
    for partition in known_partitions {
        by_partition.entry(partition).or_default();
    }

    for record in claims.values() {
        if !record.epistemic.is_active() || !record.validity.contains(point.at_valid_ns) {
            continue;
        }
        by_partition
            .entry(record.partition_id.clone())
            .or_default()
            .push((
                record.predicate.clone(),
                record.terms.clone(),
                record.epistemic,
            ));

        let key = (record.predicate.clone(), record.terms.clone());
        match base_facts.get_mut(&key) {
            Some(existing) => {
                existing.epistemic = existing.epistemic.union(record.epistemic);
                existing
                    .supporting_partitions
                    .insert(record.partition_id.clone());
            }
            None => {
                let mut supporting_partitions = BTreeSet::new();
                supporting_partitions.insert(record.partition_id.clone());
                base_facts.insert(
                    key,
                    FactProvenance {
                        epistemic: record.epistemic,
                        supporting_partitions,
                        is_base_fact: true,
                    },
                );
            }
        }
    }

    let mut partition_digests = BTreeMap::new();
    for (partition, mut rows) in by_partition {
        rows.sort();
        rows.dedup();
        let digest = hash_partition_facts(&partition, &rows);
        partition_digests.insert(partition, digest);
    }

    let vault_digest = hash_vault_state(&partition_digests);
    Ok(MaterializedVault {
        vault_digest,
        partition_digests,
        base_facts,
    })
}

fn make_period(
    start: i128,
    stop: i128,
) -> Result<mneme_kernel::temporal::Period, CounterfactualRebaseError> {
    if start >= stop {
        return Err(CounterfactualRebaseError::InvalidTemporalInterval { start, stop });
    }
    Ok(mneme_kernel::temporal::Period { start, stop })
}

fn subtract_period(
    set: &crate::temporal::IntervalSet,
    cut: mneme_kernel::temporal::Period,
) -> crate::temporal::IntervalSet {
    let mut remaining = Vec::with_capacity(set.periods().len().saturating_add(1));
    for &period in set.periods() {
        if period.stop <= cut.start || period.start >= cut.stop {
            remaining.push(period);
            continue;
        }
        if period.start < cut.start {
            remaining.push(mneme_kernel::temporal::Period {
                start: period.start,
                stop: cut.start,
            });
        }
        if cut.stop < period.stop {
            remaining.push(mneme_kernel::temporal::Period {
                start: cut.stop,
                stop: period.stop,
            });
        }
    }
    crate::temporal::IntervalSet::from_periods(remaining)
}

fn stratify_rules(
    rules: &[crate::Rule],
) -> Result<BTreeMap<String, usize>, CounterfactualRebaseError> {
    let mut predicates: BTreeSet<String> = BTreeSet::new();
    for rule in rules {
        predicates.insert(rule.head.predicate.clone());
        for literal in &rule.body {
            match literal {
                crate::Literal::Positive(atom) | crate::Literal::Negative(atom) => {
                    predicates.insert(atom.predicate.clone());
                }
                crate::Literal::Compare { .. } => {}
                _ => {
                    return Err(CounterfactualRebaseError::UnsupportedRuleLiteral {
                        rule_id: rule.id.clone(),
                        reason: "only positive, negative, and comparison literals are supported",
                    });
                }
            }
        }
    }

    let mut strata: BTreeMap<String, usize> = predicates
        .iter()
        .map(|predicate| (predicate.clone(), 0_usize))
        .collect();
    let max_stratum = predicates.len().max(1);

    for _ in 0..=max_stratum {
        let mut changed = false;
        for rule in rules {
            let head_stratum = strata.get(&rule.head.predicate).copied().unwrap_or(0);
            let mut required = head_stratum;
            for literal in &rule.body {
                match literal {
                    crate::Literal::Positive(atom) => {
                        let body_stratum = strata.get(&atom.predicate).copied().unwrap_or(0);
                        required = required.max(body_stratum);
                    }
                    crate::Literal::Negative(atom) => {
                        let body_stratum = strata.get(&atom.predicate).copied().unwrap_or(0);
                        required = required.max(body_stratum.saturating_add(1));
                    }
                    crate::Literal::Compare { .. } => {}
                    _ => {}
                }
            }
            if required > head_stratum {
                if required > max_stratum {
                    return Err(CounterfactualRebaseError::UnstratifiableProgram(
                        rule.head.predicate.clone(),
                    ));
                }
                strata.insert(rule.head.predicate.clone(), required);
                changed = true;
            }
        }
        if !changed {
            return Ok(strata);
        }
    }

    Err(CounterfactualRebaseError::UnstratifiableProgram(
        rules
            .first()
            .map_or_else(String::new, |rule| rule.head.predicate.clone()),
    ))
}

fn evaluate_stratified(
    base_facts: &FactTable,
    rules: &[crate::Rule],
    strata: &BTreeMap<String, usize>,
    limits: RebaseLimits,
) -> Result<FactTable, CounterfactualRebaseError> {
    if base_facts.len() > limits.max_facts {
        return Err(CounterfactualRebaseError::LimitExceeded(
            "base facts exceed max_facts",
        ));
    }

    let mut facts = base_facts.clone();
    let max_stratum = strata.values().copied().max().unwrap_or(0);

    for stratum in 0..=max_stratum {
        let stratum_rules: Vec<&crate::Rule> = rules
            .iter()
            .filter(|rule| strata.get(&rule.head.predicate).copied().unwrap_or(0) == stratum)
            .collect();
        if stratum_rules.is_empty() {
            continue;
        }
        let mut rounds = 0_u64;
        loop {
            rounds = rounds.saturating_add(1);
            if rounds > limits.max_rounds {
                return Err(CounterfactualRebaseError::LimitExceeded(
                    "fixed-point rounds exceeded max_rounds",
                ));
            }
            let mut changed = false;
            let snapshot = facts.clone();
            for rule in &stratum_rules {
                let derived = fire_rule(rule, &snapshot, limits.negation)?;
                for (key, prov) in derived {
                    match facts.get_mut(&key) {
                        Some(existing) => {
                            let new_epistemic = existing.epistemic.union(prov.epistemic);
                            let before_len = existing.supporting_partitions.len();
                            existing
                                .supporting_partitions
                                .extend(prov.supporting_partitions);
                            if new_epistemic != existing.epistemic
                                || existing.supporting_partitions.len() != before_len
                            {
                                existing.epistemic = new_epistemic;
                                changed = true;
                            }
                        }
                        None => {
                            if facts.len() >= limits.max_facts {
                                return Err(CounterfactualRebaseError::LimitExceeded(
                                    "derived facts exceed max_facts",
                                ));
                            }
                            facts.insert(key, prov);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    Ok(facts)
}

#[derive(Clone, Debug)]
struct MatchEnv {
    bindings: BTreeMap<String, mneme_core::Value>,
    epistemic: crate::EpistemicStatus,
    supporting_partitions: BTreeSet<String>,
}

fn fire_rule(
    rule: &crate::Rule,
    facts: &FactTable,
    negation: crate::NegationSemantics,
) -> Result<Vec<(FactKey, FactProvenance)>, CounterfactualRebaseError> {
    let mut positive_atoms = Vec::new();
    let mut negative_atoms = Vec::new();
    let mut comparisons = Vec::new();

    for literal in &rule.body {
        match literal {
            crate::Literal::Positive(atom) => positive_atoms.push(atom),
            crate::Literal::Negative(atom) => negative_atoms.push(atom),
            crate::Literal::Compare { op, left, right } => comparisons.push((*op, left, right)),
            _ => {
                return Err(CounterfactualRebaseError::UnsupportedRuleLiteral {
                    rule_id: rule.id.clone(),
                    reason: "unsupported literal kind",
                });
            }
        }
    }

    let mut envs = vec![MatchEnv {
        bindings: BTreeMap::new(),
        epistemic: crate::EpistemicStatus::ONE,
        supporting_partitions: BTreeSet::new(),
    }];

    for atom in positive_atoms {
        let mut next_envs = Vec::new();
        for env in &envs {
            for ((pred, terms), prov) in facts {
                if pred != &atom.predicate
                    || terms.len() != atom.terms.len()
                    || !prov.epistemic.is_active()
                {
                    continue;
                }
                if let Some(updated_bindings) = unify_atom(&env.bindings, &atom.terms, terms) {
                    let combined_epistemic = env.epistemic.join(prov.epistemic);
                    if !combined_epistemic.is_active() {
                        continue;
                    }
                    let mut combined_partitions = env.supporting_partitions.clone();
                    combined_partitions.extend(prov.supporting_partitions.iter().cloned());
                    next_envs.push(MatchEnv {
                        bindings: updated_bindings,
                        epistemic: combined_epistemic,
                        supporting_partitions: combined_partitions,
                    });
                }
            }
        }
        envs = next_envs;
        if envs.is_empty() {
            return Ok(Vec::new());
        }
    }

    let mut outputs = Vec::new();
    for mut env in envs {
        let mut cmp_ok = true;
        for (op, left, right) in &comparisons {
            let lhs = resolve_term(&env.bindings, left, &rule.id)?;
            let rhs = resolve_term(&env.bindings, right, &rule.id)?;
            if !eval_compare(*op, &lhs, &rhs) {
                cmp_ok = false;
                break;
            }
        }
        if !cmp_ok {
            continue;
        }

        let mut neg_ok = true;
        for neg_atom in &negative_atoms {
            let mut ground_terms = Vec::with_capacity(neg_atom.terms.len());
            for term in &neg_atom.terms {
                ground_terms.push(resolve_term(&env.bindings, term, &rule.id)?);
            }
            if let Some(neg_prov) = facts.get(&(neg_atom.predicate.clone(), ground_terms)) {
                match negation {
                    crate::NegationSemantics::Strict => {
                        if neg_prov.epistemic.negation_blocks() {
                            neg_ok = false;
                            break;
                        }
                    }
                    crate::NegationSemantics::Kleene => {
                        let negated_status = neg_prov.epistemic.negate();
                        env.epistemic = env.epistemic.join(negated_status);
                        if !env.epistemic.is_active() {
                            neg_ok = false;
                            break;
                        }
                    }
                }
            }
        }
        if !neg_ok {
            continue;
        }

        let mut head_terms = Vec::with_capacity(rule.head.terms.len());
        for term in &rule.head.terms {
            head_terms.push(resolve_term(&env.bindings, term, &rule.id)?);
        }
        outputs.push((
            (rule.head.predicate.clone(), head_terms),
            FactProvenance {
                epistemic: env.epistemic,
                supporting_partitions: env.supporting_partitions,
                is_base_fact: false,
            },
        ));
    }
    Ok(outputs)
}

fn unify_atom(
    bindings: &BTreeMap<String, mneme_core::Value>,
    pattern: &[crate::Term],
    fact_terms: &[mneme_core::Value],
) -> Option<BTreeMap<String, mneme_core::Value>> {
    let mut updated = bindings.clone();
    for (term, value) in pattern.iter().zip(fact_terms.iter()) {
        match term {
            crate::Term::Constant(expected) => {
                if expected != value {
                    return None;
                }
            }
            crate::Term::Variable(name) => match updated.get(name) {
                Some(bound) if bound != value => return None,
                Some(_) => {}
                None => {
                    updated.insert(name.clone(), value.clone());
                }
            },
        }
    }
    Some(updated)
}

fn resolve_term(
    bindings: &BTreeMap<String, mneme_core::Value>,
    term: &crate::Term,
    rule_id: &str,
) -> Result<mneme_core::Value, CounterfactualRebaseError> {
    match term {
        crate::Term::Constant(value) => Ok(value.clone()),
        crate::Term::Variable(name) => bindings.get(name).cloned().ok_or_else(|| {
            CounterfactualRebaseError::UnsafeRuleVariable {
                rule_id: rule_id.to_owned(),
                variable: name.clone(),
            }
        }),
    }
}

fn eval_compare(op: crate::CompareOp, left: &mneme_core::Value, right: &mneme_core::Value) -> bool {
    match op {
        crate::CompareOp::Eq => left == right,
        crate::CompareOp::Ne => left != right,
        crate::CompareOp::Lt => left < right,
        crate::CompareOp::Le => left <= right,
        crate::CompareOp::Gt => left > right,
        crate::CompareOp::Ge => left >= right,
    }
}

fn encode_len_le(value: usize) -> [u8; 8] {
    const { assert!(usize::BITS <= u64::BITS) };
    let mut bytes = [0u8; 8];
    for (dst, src) in bytes.iter_mut().zip(value.to_le_bytes()) {
        *dst = src;
    }
    bytes
}

fn hash_partition_facts(
    partition: &str,
    rows: &[(String, Vec<mneme_core::Value>, crate::EpistemicStatus)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PARTITION_FACTS_DOMAIN_V1.as_bytes());
    hash_part(&mut hasher, partition.as_bytes());
    let count = encode_len_le(rows.len());
    hash_part(&mut hasher, &count);
    for (predicate, terms, epistemic) in rows {
        hash_part(&mut hasher, predicate.as_bytes());
        let encoded_terms = mneme_core::encode(&mneme_core::Value::sequence(terms.clone()));
        hash_part(&mut hasher, &encoded_terms);
        let status_tag: u8 = match epistemic {
            crate::EpistemicStatus::Rejected => 0,
            crate::EpistemicStatus::Proposed => 1,
            crate::EpistemicStatus::Accepted => 2,
        };
        hash_part(&mut hasher, &[status_tag]);
    }
    hasher.finalize().to_hex().as_str().to_owned()
}

fn hash_vault_state(partition_digests: &BTreeMap<String, String>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VAULT_STATE_DOMAIN_V1.as_bytes());
    let count = encode_len_le(partition_digests.len());
    hash_part(&mut hasher, &count);
    for (partition, digest) in partition_digests {
        hash_part(&mut hasher, partition.as_bytes());
        hash_part(&mut hasher, digest.as_bytes());
    }
    hasher.finalize().to_hex().as_str().to_owned()
}

fn hash_part(hasher: &mut blake3::Hasher, value: &[u8]) {
    let len = encode_len_le(value.len());
    hasher.update(&len);
    hasher.update(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(text: &str) -> mneme_core::Value {
        mneme_core::Value::string(text)
    }

    fn dependency_chain_bundle() -> crate::RuleBundle {
        // derived_belief(Y) :- claim(X), implies(X, Y)
        // derived_belief(Z) :- derived_belief(Y), implies(Y, Z)
        // fallback_hypothesis(X) :- hypothesis_candidate(X), not claim(X)
        let r1 = crate::Rule::new(
            "r_direct_imply",
            crate::Atom::new("derived_belief", vec![crate::Term::var("Y")]),
            vec![
                crate::Literal::Positive(crate::Atom::new("claim", vec![crate::Term::var("X")])),
                crate::Literal::Positive(crate::Atom::new(
                    "implies",
                    vec![crate::Term::var("X"), crate::Term::var("Y")],
                )),
            ],
        );
        let r2 = crate::Rule::new(
            "r_transitive_imply",
            crate::Atom::new("derived_belief", vec![crate::Term::var("Z")]),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    "derived_belief",
                    vec![crate::Term::var("Y")],
                )),
                crate::Literal::Positive(crate::Atom::new(
                    "implies",
                    vec![crate::Term::var("Y"), crate::Term::var("Z")],
                )),
            ],
        );
        let r3 = crate::Rule::new(
            "r_fallback_when_retracted",
            crate::Atom::new("fallback_hypothesis", vec![crate::Term::var("X")]),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    "hypothesis_candidate",
                    vec![crate::Term::var("X")],
                )),
                crate::Literal::Negative(crate::Atom::new("claim", vec![crate::Term::var("X")])),
            ],
        );
        let mut base_predicates = BTreeMap::new();
        base_predicates.insert("claim".to_owned(), 1);
        base_predicates.insert("implies".to_owned(), 2);
        base_predicates.insert("hypothesis_candidate".to_owned(), 1);
        let mut complete_predicates = BTreeSet::new();
        complete_predicates.insert("claim".to_owned());

        crate::RuleBundle::new(crate::RuleBundleOptions {
            id: "counterfactual-rebase-test".to_owned(),
            version: "1".to_owned(),
            schema_version: 1,
            base_predicates,
            complete_predicates,
            rules: vec![r1, r2, r3],
        })
    }

    fn sample_history() -> Vec<VaultHistoryEvent> {
        vec![
            // Partition A: claim("c1") -> implies("c1", "b1") -> implies("b1", "b2")
            VaultHistoryEvent {
                event_id: "e01".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-a".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "c1".to_owned(),
                    predicate: "claim".to_owned(),
                    terms: vec![val("c1")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
            VaultHistoryEvent {
                event_id: "e02".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-a".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "imp1".to_owned(),
                    predicate: "implies".to_owned(),
                    terms: vec![val("c1"), val("b1")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
            VaultHistoryEvent {
                event_id: "e03".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-a".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "imp2".to_owned(),
                    predicate: "implies".to_owned(),
                    terms: vec![val("b1"), val("b2")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
            VaultHistoryEvent {
                event_id: "e04".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-a".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "cand1".to_owned(),
                    predicate: "hypothesis_candidate".to_owned(),
                    terms: vec![val("c1")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
            // Partition B (completely independent): claim("c_ind") -> implies("c_ind", "b_ind")
            VaultHistoryEvent {
                event_id: "e05".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-b".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "c_ind".to_owned(),
                    predicate: "claim".to_owned(),
                    terms: vec![val("c_ind")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
            VaultHistoryEvent {
                event_id: "e06".to_owned(),
                recorded_at_ns: 100,
                partition_id: "partition-b".to_owned(),
                kind: VaultEventKind::AssertClaim {
                    claim_id: "imp_ind".to_owned(),
                    predicate: "implies".to_owned(),
                    terms: vec![val("c_ind"), val("b_ind")],
                    valid_from_ns: 0,
                    valid_to_ns: 1_000,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            },
        ]
    }

    #[test]
    fn transitive_retraction_propagates_with_zero_stale_leakage_and_independent_early_cutoff() {
        let history = sample_history();
        let bundle = dependency_chain_bundle();
        let retraction = CounterfactualRetraction {
            retraction_id: "cf-ret-1".to_owned(),
            checkpoint_recorded_ns: 200,
            target_claim_id: "c1".to_owned(),
            valid_from_ns: 0,
            valid_to_ns: 1_000,
            reason: "erratum-retraction".to_owned(),
        };
        let point = BitemporalPoint {
            as_of_recorded_ns: 250,
            at_valid_ns: 500,
        };

        let report = rebase_counterfactual_retraction(
            &history,
            &retraction,
            point,
            &bundle,
            RebaseLimits::default(),
        )
        .expect("counterfactual rebase should succeed");

        assert_ne!(report.base_vault_digest, report.retracted_vault_digest);
        assert!(report.invalidated_partitions.contains("partition-a"));
        assert!(!report.invalidated_partitions.contains("partition-b"));
        assert!(report.early_cutoff_partitions.contains("partition-b"));
        assert_eq!(
            report.base_partition_digests.get("partition-b"),
            report.retracted_partition_digests.get("partition-b")
        );

        // Retracted transitive set contains c1, derived b1, and transitive derived b2
        let retracted_keys: BTreeSet<(String, Vec<mneme_core::Value>)> = report
            .retracted_transitive
            .iter()
            .map(|b| (b.predicate.clone(), b.terms.clone()))
            .collect();
        assert!(retracted_keys.contains(&("claim".to_owned(), vec![val("c1")])));
        assert!(retracted_keys.contains(&("derived_belief".to_owned(), vec![val("b1")])));
        assert!(retracted_keys.contains(&("derived_belief".to_owned(), vec![val("b2")])));
        assert_eq!(retracted_keys.len(), 3);

        // Zero stale belief leakage: no retracted belief appears in active_claims
        let active_keys: BTreeSet<FactKey> = report
            .active_claims
            .iter()
            .map(|b| (b.predicate.clone(), b.terms.clone()))
            .collect();
        assert!(
            retracted_keys.is_disjoint(&active_keys),
            "stale belief leaked into active_claims"
        );

        // Independent partition B beliefs are retained_unaffected (early cutoff hit!)
        let unaffected_keys: BTreeSet<(String, Vec<mneme_core::Value>)> = report
            .retained_unaffected
            .iter()
            .map(|b| (b.predicate.clone(), b.terms.clone()))
            .collect();
        assert!(unaffected_keys.contains(&("claim".to_owned(), vec![val("c_ind")])));
        assert!(unaffected_keys.contains(&("derived_belief".to_owned(), vec![val("b_ind")])));
        assert!(
            unaffected_keys.contains(&("implies".to_owned(), vec![val("c_ind"), val("b_ind")]))
        );

        // Stratified negation newly derives fallback_hypothesis("c1") once claim("c1") is retracted
        let novel_keys: BTreeSet<(String, Vec<mneme_core::Value>)> = report
            .newly_derived
            .iter()
            .map(|b| (b.predicate.clone(), b.terms.clone()))
            .collect();
        assert!(novel_keys.contains(&("fallback_hypothesis".to_owned(), vec![val("c1")])));

        // Determinism check: repeating with shuffled history order yields identical report
        let mut reversed_history = history;
        reversed_history.reverse();
        let report_2 = rebase_counterfactual_retraction(
            &reversed_history,
            &retraction,
            point,
            &bundle,
            RebaseLimits::default(),
        )
        .expect("reordered history should produce identical report");
        assert_eq!(report, report_2);
    }

    #[test]
    fn bitemporal_window_outside_retraction_hits_full_early_cutoff() {
        let history = sample_history();
        let bundle = dependency_chain_bundle();
        let retraction = CounterfactualRetraction {
            retraction_id: "cf-ret-window".to_owned(),
            checkpoint_recorded_ns: 200,
            target_claim_id: "c1".to_owned(),
            valid_from_ns: 600,
            valid_to_ns: 1_000,
            reason: "valid-time-revision".to_owned(),
        };

        // Valid-time 400 is before retracted window [600, 1000) -> all partitions hit early cutoff!
        let before_window = rebase_counterfactual_retraction(
            &history,
            &retraction,
            BitemporalPoint {
                as_of_recorded_ns: 250,
                at_valid_ns: 400,
            },
            &bundle,
            RebaseLimits::default(),
        )
        .expect("before-window query");
        assert_eq!(
            before_window.base_vault_digest,
            before_window.retracted_vault_digest
        );
        assert!(before_window.invalidated_partitions.is_empty());
        assert!(before_window.retracted_transitive.is_empty());
        assert!(
            before_window
                .early_cutoff_partitions
                .contains("partition-a")
        );
        assert!(
            before_window
                .early_cutoff_partitions
                .contains("partition-b")
        );

        // Valid-time 700 is inside retracted window [600, 1000) -> transitive retraction fires!
        let inside_window = rebase_counterfactual_retraction(
            &history,
            &retraction,
            BitemporalPoint {
                as_of_recorded_ns: 250,
                at_valid_ns: 700,
            },
            &bundle,
            RebaseLimits::default(),
        )
        .expect("inside-window query");
        assert!(inside_window.invalidated_partitions.contains("partition-a"));
        assert_eq!(inside_window.retracted_transitive.len(), 3);
    }

    #[test]
    fn alternate_derivation_keeps_derived_belief_active_without_false_retraction() {
        let mut history = sample_history();
        // Add an alternate claim c2 in partition-a that ALSO implies b1
        history.push(VaultHistoryEvent {
            event_id: "e07".to_owned(),
            recorded_at_ns: 120,
            partition_id: "partition-a".to_owned(),
            kind: VaultEventKind::AssertClaim {
                claim_id: "c2".to_owned(),
                predicate: "claim".to_owned(),
                terms: vec![val("c2")],
                valid_from_ns: 0,
                valid_to_ns: 1_000,
                epistemic: crate::EpistemicStatus::Accepted,
            },
        });
        history.push(VaultHistoryEvent {
            event_id: "e08".to_owned(),
            recorded_at_ns: 120,
            partition_id: "partition-a".to_owned(),
            kind: VaultEventKind::AssertClaim {
                claim_id: "imp_alt".to_owned(),
                predicate: "implies".to_owned(),
                terms: vec![val("c2"), val("b1")],
                valid_from_ns: 0,
                valid_to_ns: 1_000,
                epistemic: crate::EpistemicStatus::Accepted,
            },
        });

        let bundle = dependency_chain_bundle();
        let retraction = CounterfactualRetraction {
            retraction_id: "cf-ret-alt".to_owned(),
            checkpoint_recorded_ns: 200,
            target_claim_id: "c1".to_owned(),
            valid_from_ns: 0,
            valid_to_ns: 1_000,
            reason: "retract-one-support".to_owned(),
        };

        let report = rebase_counterfactual_retraction(
            &history,
            &retraction,
            BitemporalPoint {
                as_of_recorded_ns: 250,
                at_valid_ns: 500,
            },
            &bundle,
            RebaseLimits::default(),
        )
        .expect("alternate support rebase");

        // Only claim("c1") is retracted; derived_belief("b1") and ("b2") survive via c2!
        assert_eq!(report.retracted_transitive.len(), 1);
        assert_eq!(report.retracted_transitive[0].predicate, "claim");
        assert_eq!(report.retracted_transitive[0].terms, vec![val("c1")]);

        let active_keys: BTreeSet<(String, Vec<mneme_core::Value>)> = report
            .active_claims
            .iter()
            .map(|b| (b.predicate.clone(), b.terms.clone()))
            .collect();
        assert!(active_keys.contains(&("derived_belief".to_owned(), vec![val("b1")])));
        assert!(active_keys.contains(&("derived_belief".to_owned(), vec![val("b2")])));
    }
}

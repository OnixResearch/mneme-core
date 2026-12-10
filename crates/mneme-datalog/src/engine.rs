//! Snapshot fact loading, bounded fixpoint evaluation, and coverage.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

mod derivation;
mod wfs;

pub(crate) type FactKey = Vec<mneme_core::Value>;
pub(crate) type Binding = std::collections::BTreeMap<String, mneme_core::Value>;
pub(crate) type AvailabilityMap =
    std::collections::BTreeMap<mneme_core::RecordId, mneme_memory::SourceAvailability>;

/// The instant one bounded build started, taken before any snapshot is read.
#[allow(unknown_lints, ambient_clock)] // one evaluation start time for the bounded build
pub(crate) fn evaluation_start() -> std::time::Instant {
    std::time::Instant::now()
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FactColumnIndex {
    buckets: std::collections::BTreeMap<Vec<mneme_core::Value>, Vec<FactKey>>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct FactStore {
    pub rows: std::collections::BTreeMap<FactKey, crate::FactData>,
    pub truncated: bool,
    pub(crate) indexes: std::collections::BTreeMap<(usize, Vec<usize>), FactColumnIndex>,
    pub(super) tries: std::collections::BTreeMap<(usize, Vec<usize>), crate::freejoin::FactTrie>,
}

impl FactStore {
    pub(crate) fn from_rows(rows: std::collections::BTreeMap<FactKey, crate::FactData>) -> Self {
        Self {
            rows,
            ..Self::default()
        }
    }
}

pub(crate) struct BuildFacts {
    pub facts: std::collections::BTreeMap<String, FactStore>,
    /// Uncanonicalized base facts preserved for non-destructive entity resolution
    /// and neighborhood lookups when e-graph rules are active.
    pub original_base_facts: crate::lineage::FactMap,
    /// Rows the `at` instant filtered out of `facts`, kept for provenance.
    pub hidden_facts: crate::lineage::FactMap,
    pub justifications: crate::JustificationGraph,
    pub negation_semantics: crate::NegationSemantics,
    pub eclasses: crate::egraph::EClassTable,
    pub coverage: Vec<crate::Coverage>,
    pub status: crate::ExecutionStatus,
    pub work: u64,
    pub support_truncated: bool,
    pub limit_reached: bool,
    pub declaration_valid: bool,
}

/// One materialized row before it is inserted or merged.
struct FactContents {
    terms: FactKey,
    support: crate::Derivation,
    sources: std::collections::BTreeSet<crate::SourceKey>,
    canonical: Option<mneme_core::RecordId>,
    canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    vaults: std::collections::BTreeSet<String>,
    validity: crate::FactValidity,
    epistemic: crate::EpistemicStatus,
}

/// The premises one binding instantiates.
struct PremiseSet {
    premises: Vec<crate::Premise>,
    vaults: std::collections::BTreeSet<String>,
    validity: crate::FactValidity,
    is_interval_truncated: bool,
}

/// Support accumulated over one instantiated rule body.
/// Work, row, time, and cancellation accounting for one evaluation.
///
/// Kept apart from the fact store so a join can charge while it holds a shared
/// borrow of the store: the two are disjoint fields of [`Evaluation`].
pub(crate) struct Budget<'a> {
    pub limits: &'a crate::Limits,
    pub work: u64,
    pub stored_rows: u64,
    pub start: std::time::Instant,
    pub cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub status: crate::ExecutionStatus,
    pub limit_reached: bool,
    pub support_truncated: bool,
    pub max_intervals_per_fact: u64,
}

impl<'a> Budget<'a> {
    pub(crate) fn is_active(&self) -> bool {
        self.status == crate::ExecutionStatus::Complete
    }

    pub(crate) fn remaining_steps(&self) -> u64 {
        self.limits.max_work.saturating_sub(self.work)
    }

    fn cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    pub(crate) fn stop(&mut self, status: crate::ExecutionStatus) {
        self.limit_reached = true;
        if self.status == crate::ExecutionStatus::Complete {
            self.status = status;
        }
    }

    /// Charge work before it is spent, and notice cancellation and the clock.
    #[allow(unknown_lints, ambient_clock)] // wall-clock budget is the evaluation shell
    pub(crate) fn charge(&mut self, amount: u64) -> bool {
        if self.cancelled() {
            self.stop(crate::ExecutionStatus::Cancelled);
            return false;
        }
        match mneme_kernel::budget::charge(self.work, amount, self.limits.max_work) {
            Some(work) => self.work = work,
            None => {
                self.stop(crate::ExecutionStatus::Timeout);
                return false;
            }
        }
        let Ok(max_time_ms) = u64::try_from(self.limits.max_time_ms) else {
            self.stop(crate::ExecutionStatus::Timeout);
            return false;
        };
        if self.start.elapsed() > std::time::Duration::from_millis(max_time_ms) {
            self.stop(crate::ExecutionStatus::Timeout);
            return false;
        }
        true
    }

    /// Charge one materialized row against the stored-row bound.
    pub(crate) fn charge_row(&mut self) -> bool {
        let Ok(limit) = u64::try_from(self.limits.max_result_rows) else {
            self.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        match mneme_kernel::budget::charge(self.stored_rows, 1, limit) {
            Some(rows) => {
                self.stored_rows = rows;
                true
            }
            None => {
                self.stop(crate::ExecutionStatus::Partial);
                false
            }
        }
    }
}

pub(crate) struct Evaluation<'a> {
    pub(crate) bundle: &'a crate::RuleBundle,
    context: &'a crate::BuildContext,
    pub(crate) budget: Budget<'a>,
    pub(crate) facts: std::collections::BTreeMap<String, FactStore>,
    pub(super) negation_oracle: Option<&'a std::collections::BTreeMap<String, FactStore>>,
    pub(super) negation_semantics: crate::NegationSemantics,
    pub(super) justifications: crate::JustificationGraph,
    pub(crate) eclasses: crate::egraph::EClassTable,
    pub(crate) egraph_config: crate::EGraphConfig,
    pub(super) round_deltas: Option<std::collections::BTreeMap<String, FactStore>>,
    coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    base_coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    coverage_reasons: std::collections::BTreeMap<String, String>,
    participating_vaults: std::collections::BTreeSet<String>,
    at: Option<mneme_core::Timestamp>,
    derivation_eligibility: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    record_contributions: std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
}

impl<'a> Evaluation<'a> {
    fn empty(
        bundle: &'a crate::RuleBundle,
        context: &'a crate::BuildContext,
        budget: Budget<'a>,
        at: Option<mneme_core::Timestamp>,
    ) -> Self {
        Self {
            bundle,
            context,
            budget,
            facts: std::collections::BTreeMap::new(),
            negation_oracle: None,
            negation_semantics: crate::NegationSemantics::default(),
            justifications: crate::JustificationGraph::default(),
            eclasses: crate::egraph::EClassTable::new(),
            egraph_config: crate::EGraphConfig::default(),
            round_deltas: None,
            coverage: std::collections::BTreeMap::new(),
            base_coverage: std::collections::BTreeMap::new(),
            coverage_reasons: std::collections::BTreeMap::new(),
            participating_vaults: std::collections::BTreeSet::from([
                crate::PRIMARY_VAULT_ALIAS.to_owned()
            ]),
            at,
            derivation_eligibility: std::collections::BTreeMap::new(),
            record_contributions: std::collections::BTreeMap::new(),
        }
    }

    pub(super) fn coverage_status(&self, predicate: &str) -> crate::CoverageStatus {
        self.coverage
            .get(predicate)
            .copied()
            .unwrap_or(crate::CoverageStatus::Unknown)
    }

    /// Record that one relation cannot be materialized completely.
    fn mark_incomplete(&mut self, predicate: &str, reason: &str) {
        self.coverage
            .insert(predicate.to_owned(), crate::CoverageStatus::Incomplete);
        self.coverage_reasons
            .insert(predicate.to_owned(), reason.to_owned());
        if self.budget.status == crate::ExecutionStatus::Complete {
            self.budget.status = crate::ExecutionStatus::Partial;
        }
    }
}

/// The canonical base extents every build may load.
pub(crate) fn canonical_extents() -> &'static [&'static str] {
    &[
        "entity",
        "relation",
        "assertion",
        "denial",
        "hypothesis",
        "evidence",
        "challenge",
        "document",
        "derivation",
        "source",
        "verdict",
        "playbook",
    ]
}

/// The wall-clock start and current byte availability a bounded build runs under.
pub(crate) struct BuildEnvironment<'a> {
    pub start: std::time::Instant,
    pub current_sources: &'a AvailabilityMap,
    pub config: crate::EvaluationConfig,
}

/// One participating vault's pinned view and byte availability.
pub(crate) struct VaultSource<'a> {
    pub alias: &'a str,
    pub served_revision: mneme_core::WorkspaceRevisionId,
    pub view: &'a mneme_memory::View,
    pub current_sources: &'a AvailabilityMap,
}

struct FederatedBuildParams<'a> {
    request: &'a crate::BuildRequest,
    context: &'a crate::BuildContext,
    program: &'a crate::RuleProgram,
    start: std::time::Instant,
    config: crate::EvaluationConfig,
}

pub(crate) fn build(
    view: &mneme_memory::View,
    request: &crate::BuildRequest,
    context: &crate::BuildContext,
    program: &crate::RuleProgram,
    environment: BuildEnvironment<'_>,
) -> BuildFacts {
    let sources = [VaultSource {
        alias: crate::PRIMARY_VAULT_ALIAS,
        served_revision: context.served_revision,
        view,
        current_sources: environment.current_sources,
    }];
    build_federated_with_config(
        &sources,
        FederatedBuildParams {
            request,
            context,
            program,
            start: environment.start,
            config: environment.config,
        },
    )
}

pub(crate) fn build_federated(
    sources: &[VaultSource<'_>],
    request: &crate::BuildRequest,
    context: &crate::BuildContext,
    program: &crate::RuleProgram,
    start: std::time::Instant,
) -> BuildFacts {
    build_federated_with_config(
        sources,
        FederatedBuildParams {
            request,
            context,
            program,
            start,
            config: crate::EvaluationConfig::default(),
        },
    )
}

fn build_federated_with_config(
    sources: &[VaultSource<'_>],
    params: FederatedBuildParams<'_>,
) -> BuildFacts {
    let FederatedBuildParams {
        request,
        context,
        program,
        start,
        config,
    } = params;
    assert!(!sources.is_empty());
    let participating_vaults = sources
        .iter()
        .map(|source| source.alias.to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!participating_vaults.is_empty());
    let mut evaluation = Evaluation::empty(
        &request.bundle,
        context,
        Budget {
            limits: &request.limits,
            work: 0,
            stored_rows: 0,
            start,
            cancellation: request.cancellation.clone(),
            status: crate::ExecutionStatus::Complete,
            limit_reached: false,
            support_truncated: false,
            max_intervals_per_fact: config.temporal.max_intervals_per_fact,
        },
        request.at,
    );
    evaluation.negation_semantics = config.negation;
    evaluation.egraph_config = config.egraph;
    evaluation.participating_vaults = participating_vaults;
    initialize_base_coverage(&mut evaluation, &request.incomplete_extents);
    load_base_facts(sources, &mut evaluation);
    let original_base_facts = if crate::egraph::bundle_has_rules(evaluation.bundle) {
        evaluation
            .facts
            .iter()
            .map(|(predicate, store)| (predicate.clone(), store.rows.clone()))
            .collect()
    } else {
        crate::lineage::FactMap::new()
    };
    if config.mode == crate::EvaluationMode::WellFounded {
        wfs::evaluate_well_founded(&mut evaluation);
    } else {
        evaluate_rules(&mut evaluation, &program.strata);
    }
    let at = evaluation
        .at
        .filter(|_| bundle_has_temporal_literals(evaluation.bundle));
    let hidden_facts = match at {
        Some(at) => filter_facts_at_timestamp(&mut evaluation.facts, at),
        None => crate::lineage::FactMap::new(),
    };
    BuildFacts {
        original_base_facts,
        hidden_facts,
        ..finalize_build_facts(evaluation)
    }
}

pub(crate) fn bundle_has_temporal_literals(bundle: &crate::RuleBundle) -> bool {
    bundle.rules.iter().any(rule_has_temporal_literals)
}

fn rule_has_temporal_literals(rule: &crate::Rule) -> bool {
    rule.body.iter().any(|literal| {
        matches!(
            literal,
            crate::Literal::DiamondMinus { .. }
                | crate::Literal::BoxMinus { .. }
                | crate::Literal::Since { .. }
                | crate::Literal::Allen { .. }
        )
    })
}

/// Drop every row not valid at `at` from `facts`, returning the dropped rows.
fn filter_facts_at_timestamp(
    facts: &mut std::collections::BTreeMap<String, FactStore>,
    at: mneme_core::Timestamp,
) -> crate::lineage::FactMap {
    facts
        .iter_mut()
        .filter_map(|(predicate, store)| {
            let (kept, dropped): (
                std::collections::BTreeMap<_, _>,
                std::collections::BTreeMap<_, _>,
            ) = std::mem::take(&mut store.rows)
                .into_iter()
                .partition(|(_, data)| data.validity.contains_timestamp(at));
            store.rows = kept;
            store.indexes.clear();
            store.tries.clear();
            (!dropped.is_empty()).then(|| (predicate.clone(), dropped))
        })
        .collect()
}

/// Cached canonical base extents and availability for one pinned REPL session.
#[derive(Clone)]
pub(crate) struct BaseSnapshot {
    pub revision: mneme_core::WorkspaceRevisionId,
    pub sequence: u64,
    pub scope: mneme_core::ScopeId,
    pub access: mneme_memory::Access,
    pub records: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    pub history: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
    pub revision_sequences: std::collections::BTreeMap<mneme_core::WorkspaceRevisionId, u64>,
    pub suppressions: Vec<mneme_store::RetentionSuppression>,
    pub facts: std::collections::BTreeMap<String, FactStore>,
    pub record_contributions:
        std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    pub key_contributors: std::collections::BTreeMap<
        (String, FactKey),
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    pub reverse_deps: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    pub derivation_ids: std::collections::BTreeSet<mneme_core::RecordId>,
    pub base_coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    pub coverage_reasons: std::collections::BTreeMap<String, String>,
    pub current_sources: AvailabilityMap,
    pub derivation_eligibility: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    pub coverage: Vec<crate::Coverage>,
    pub status: crate::ExecutionStatus,
    pub work: u64,
    pub support_truncated: bool,
    pub limit_reached: bool,
}

/// Parameters for loading canonical base extents once for a REPL session.
pub(crate) struct BaseLoadRequest<'a> {
    pub bundle: &'a crate::RuleBundle,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub incomplete_extents: &'a std::collections::BTreeSet<String>,
    pub current_sources: AvailabilityMap,
    pub history: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
    pub revision_sequences: std::collections::BTreeMap<mneme_core::WorkspaceRevisionId, u64>,
    pub suppressions: Vec<mneme_store::RetentionSuppression>,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

/// Load canonical base extents once for a session pinned to one revision.
pub(crate) fn load_base_snapshot(
    view: &mneme_memory::View,
    request: BaseLoadRequest<'_>,
) -> BaseSnapshot {
    assert!(request.limits.max_work > 0);
    assert!(request.history.len() <= 1_000_000);
    let mut evaluation = Evaluation::empty(
        request.bundle,
        request.context,
        new_budget(request.limits, request.start, false),
        request.at,
    );
    initialize_base_coverage(&mut evaluation, request.incomplete_extents);
    let sources = [VaultSource {
        alias: crate::PRIMARY_VAULT_ALIAS,
        served_revision: request.context.served_revision,
        view,
        current_sources: &request.current_sources,
    }];
    load_base_facts(&sources, &mut evaluation);
    let coverage = final_coverage(&evaluation);
    let status = overall_status(evaluation.budget.status, &coverage);
    let parts = LoadedBaseParts {
        facts: evaluation.facts,
        record_contributions: evaluation.record_contributions,
        base_coverage: evaluation.base_coverage,
        coverage_reasons: evaluation.coverage_reasons,
        derivation_eligibility: evaluation.derivation_eligibility,
        coverage,
        status,
        work: evaluation.budget.work,
        support_truncated: evaluation.budget.support_truncated,
        limit_reached: evaluation.budget.limit_reached,
    };
    finish_base_snapshot(view, request, parts)
}

struct LoadedBaseParts {
    facts: std::collections::BTreeMap<String, FactStore>,
    record_contributions: std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    base_coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    coverage_reasons: std::collections::BTreeMap<String, String>,
    derivation_eligibility: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    coverage: Vec<crate::Coverage>,
    status: crate::ExecutionStatus,
    work: u64,
    support_truncated: bool,
    limit_reached: bool,
}

fn new_budget<'a>(
    limits: &'a crate::Limits,
    start: std::time::Instant,
    support_truncated: bool,
) -> Budget<'a> {
    Budget {
        limits,
        work: 0,
        stored_rows: 0,
        start,
        cancellation: None,
        status: crate::ExecutionStatus::Complete,
        limit_reached: false,
        support_truncated,
        max_intervals_per_fact: crate::DEFAULT_MAX_INTERVALS_PER_FACT,
    }
}

fn finish_base_snapshot(
    view: &mneme_memory::View,
    request: BaseLoadRequest<'_>,
    parts: LoadedBaseParts,
) -> BaseSnapshot {
    assert!(request.limits.max_work > 0);
    assert!(request.history.len() <= 1_000_000);
    let snapshot = view.snapshot();
    let (records, key_contributors, reverse_deps, derivation_ids) =
        index_snapshot_records(&snapshot.records, &parts.record_contributions);
    BaseSnapshot {
        revision: snapshot.revision,
        sequence: snapshot.sequence,
        scope: request.context.scope.clone(),
        access: view.access().clone(),
        records,
        history: request.history,
        revision_sequences: request.revision_sequences,
        suppressions: request.suppressions,
        facts: parts.facts,
        record_contributions: parts.record_contributions,
        key_contributors,
        reverse_deps,
        derivation_ids,
        base_coverage: parts.base_coverage,
        coverage_reasons: parts.coverage_reasons,
        current_sources: request.current_sources,
        derivation_eligibility: parts.derivation_eligibility,
        coverage: parts.coverage,
        status: parts.status,
        work: parts.work,
        support_truncated: parts.support_truncated,
        limit_reached: parts.limit_reached,
    }
}

pub(crate) struct IncrementalEvalSetup<'a> {
    pub base: &'a BaseSnapshot,
    pub bundle: &'a crate::RuleBundle,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub facts: std::collections::BTreeMap<String, FactStore>,
    pub eclasses: crate::egraph::EClassTable,
    pub negation_semantics: crate::NegationSemantics,
    pub initial_work: u64,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

pub(crate) fn build_incremental_evaluation<'a>(setup: IncrementalEvalSetup<'a>) -> Evaluation<'a> {
    let stored_rows = setup.facts.values().fold(0_u64, |acc, store| {
        if let Ok(rows) = u64::try_from(store.rows.len()) {
            acc.saturating_add(rows)
        } else {
            acc
        }
    });
    let mut budget = new_budget(setup.limits, setup.start, setup.base.support_truncated);
    budget.work = setup.initial_work;
    budget.stored_rows = stored_rows;
    let mut eval = Evaluation::empty(setup.bundle, setup.context, budget, setup.at);
    eval.facts = setup.facts;
    eval.negation_semantics = setup.negation_semantics;
    eval.eclasses = setup.eclasses;
    eval.coverage = setup.base.base_coverage.clone();
    eval.base_coverage = setup.base.base_coverage.clone();
    eval.coverage_reasons = setup.base.coverage_reasons.clone();
    eval.derivation_eligibility = setup.base.derivation_eligibility.clone();
    eval
}

pub(crate) fn finalize_incremental_build_facts(evaluation: Evaluation<'_>) -> BuildFacts {
    // An incremental step starts from facts earlier steps derived but with an
    // empty graph, and a premise edge stores only the provenance it adds
    // itself, so the graph the step interned cannot resolve kept facts. The
    // stored supports already carry what canonicalization materialized for
    // re-keyed rows: interning every support of every active row bottom-up,
    // canonical leaves first and each derived support once all of its stored
    // premises are interned, one unit of work each, rebuilds the graph below
    // the node bound and keeps it premise-closed when the bound truncates it.
    // A scratch build keeps the graph it interned while evaluating, which
    // also holds the premises an instant filtered out, so it finalizes
    // without this step.
    finalize_build_facts(with_stored_supports_interned(
        evaluation,
        crate::JustificationGraph::default(),
    ))
}

/// An active stored row: its predicate, key, and data.
type ActiveRow<'f> = (&'f String, &'f FactKey, &'f crate::FactData);

/// One stored support of an active row, borrowed from the fact map.
type StoredSupport<'f> = (
    &'f String,
    &'f FactKey,
    &'f crate::FactData,
    &'f crate::Derivation,
);

/// A fact named by predicate and key, borrowed from the fact map.
type FactName<'f> = (&'f String, &'f FactKey);

/// The state a session graph rebuild threads through its interning passes:
/// the budget it charges, the graph it fills, and the facts that gained a node.
struct StoredInterning<'f, 's, 'a> {
    budget: &'s mut Budget<'a>,
    graph: crate::JustificationGraph,
    interned: std::collections::BTreeSet<FactName<'f>>,
}

impl StoredInterning<'_, '_, '_> {
    /// Charge `amount` units of interning work when the graph still has room
    /// and the budget is neither spent nor cancelled; whether it was charged.
    ///
    /// A partial stop, such as a row or recursion limit, leaves the work
    /// budget to justify the rows it kept.
    fn charge(&mut self, amount: u64) -> bool {
        let is_spendable = matches!(
            self.budget.status,
            crate::ExecutionStatus::Complete | crate::ExecutionStatus::Partial
        );
        !self.graph.is_truncated() && is_spendable && self.budget.charge(amount)
    }
}

/// `evaluation` with `graph`, after interning every support of every active
/// row into it bottom-up, one unit of work each, as its justifications.
fn with_stored_supports_interned(
    mut evaluation: Evaluation<'_>,
    graph: crate::JustificationGraph,
) -> Evaluation<'_> {
    evaluation.justifications =
        intern_stored_supports(&evaluation.facts, &mut evaluation.budget, graph);
    evaluation
}

/// `graph` after interning every support of every active row of `facts`
/// bottom-up, charging `budget` one unit of work per stored row scanned and
/// per support ordered or interned.
///
/// Canonical leaves go first. A derived support follows only once every
/// premise naming an active stored row is interned, so the order is the
/// premise-closed derivation order rather than the order predicates sort in:
/// a graph that reaches its node bound keeps only derived nodes whose stored
/// premises it also keeps. Supports no premise-closed order reaches, such as
/// rows grounded only through cycles, are interned last, and only when all
/// of them fit below the bound; otherwise the graph is marked truncated
/// without them. A spent or cancelled budget, or a graph already at its
/// bound, stops before the ordering pass scans the store.
fn intern_stored_supports(
    facts: &std::collections::BTreeMap<String, FactStore>,
    budget: &mut Budget<'_>,
    graph: crate::JustificationGraph,
) -> crate::JustificationGraph {
    let mut state = StoredInterning {
        budget,
        graph,
        interned: std::collections::BTreeSet::new(),
    };
    if !state.charge(0) {
        return state.graph;
    }
    let (state, rows) = active_rows(facts, state);
    let Some(rows) = rows else {
        return state.graph;
    };
    let state = intern_canonical_leaves(&rows, state);
    let derived: Vec<StoredSupport<'_>> = rows
        .iter()
        .filter(|(_, _, data)| data.origin == crate::NodeOrigin::Derived)
        .flat_map(|&(predicate, key, data)| {
            data.supports
                .iter()
                .map(move |support| (predicate, key, data, support))
        })
        .collect();
    let (state, interned_in_order) = intern_derived_bottom_up(facts, &derived, state);
    let Some(interned_in_order) = interned_in_order else {
        return state.graph;
    };
    let unreached: Vec<&StoredSupport<'_>> = derived
        .iter()
        .zip(interned_in_order)
        .filter_map(|(support, done)| (!done).then_some(support))
        .collect();
    intern_unreached_supports(&unreached, state).graph
}

/// `state` after charging one unit of work per stored row of `facts` it
/// scans, and every active row of `facts` in predicate and key order, or
/// `None` once the budget stops the scan.
fn active_rows<'f, 's, 'a>(
    facts: &'f std::collections::BTreeMap<String, FactStore>,
    mut state: StoredInterning<'f, 's, 'a>,
) -> (StoredInterning<'f, 's, 'a>, Option<Vec<ActiveRow<'f>>>) {
    let rows = facts
        .iter()
        .flat_map(|(predicate, store)| {
            store
                .rows
                .iter()
                .map(move |(key, data)| (predicate, key, data))
        })
        .map(|row| state.charge(1).then_some(row))
        .filter(|row| row.is_none_or(|(_, _, data)| data.is_active()))
        .collect();
    (state, rows)
}

/// `state` after interning every support of every canonical row of `rows`,
/// one unit of work each, until the budget or the node bound stops it.
fn intern_canonical_leaves<'f, 's, 'a>(
    rows: &[ActiveRow<'f>],
    mut state: StoredInterning<'f, 's, 'a>,
) -> StoredInterning<'f, 's, 'a> {
    let leaves = rows
        .iter()
        .filter(|(_, _, data)| data.origin == crate::NodeOrigin::Canonical)
        .flat_map(|&(predicate, key, data)| {
            data.supports
                .iter()
                .map(move |support| (predicate, key, data, support))
        });
    for (predicate, key, data, support) in leaves {
        if !state.charge(1) {
            break;
        }
        if state
            .graph
            .intern_fact_support((predicate.clone(), key.clone()), data, support)
            .is_some()
        {
            let _ = state.interned.insert((predicate, key));
        }
    }
    state
}

/// `state` after interning each support of `derived` once every premise
/// naming an active row of `facts` has a node, breadth-first from the facts
/// already interned, one unit of work to order and one to intern each, and
/// whether each support of `derived` was interned. Stops at the budget or
/// the node bound, so no support is interned ahead of a stored premise;
/// `None` when the budget stops the ordering pass.
fn intern_derived_bottom_up<'f, 's, 'a>(
    facts: &'f std::collections::BTreeMap<String, FactStore>,
    derived: &[StoredSupport<'f>],
    mut state: StoredInterning<'f, 's, 'a>,
) -> (StoredInterning<'f, 's, 'a>, Option<Vec<bool>>) {
    let is_stored = |(predicate, key): &FactName<'_>| {
        facts
            .get(*predicate)
            .and_then(|store| store.rows.get(*key))
            .is_some_and(crate::FactData::is_active)
    };
    let mut missing = Vec::with_capacity(derived.len());
    // Reverse edges as (premise, waiting support) pairs, so a support naming
    // one premise twice waits on it once.
    let mut waiting: std::collections::BTreeSet<(FactName<'f>, usize)> =
        std::collections::BTreeSet::new();
    let mut ready = std::collections::VecDeque::with_capacity(derived.len());
    for (index, &(_, _, _, support)) in derived.iter().enumerate() {
        if !state.charge(1) {
            return (state, None);
        }
        let premises = support
            .premises
            .iter()
            .filter(|premise| !premise.absent)
            .map(|premise| (&premise.predicate, &premise.terms))
            .filter(|premise| !state.interned.contains(premise) && is_stored(premise));
        let mut count = 0_usize;
        for premise in premises {
            if waiting.insert((premise, index)) {
                count = count.saturating_add(1);
            }
        }
        missing.push(count);
        if count == 0 {
            ready.push_back(index);
        }
    }
    let mut done = vec![false; derived.len()];
    while let Some(index) = ready.pop_front() {
        let Some(&(predicate, key, data, support)) = derived.get(index) else {
            continue;
        };
        if !state.charge(1) {
            break;
        }
        if state
            .graph
            .intern_fact_support((predicate.clone(), key.clone()), data, support)
            .is_none()
        {
            break;
        }
        if let Some(slot) = done.get_mut(index) {
            *slot = true;
        }
        if !state.interned.insert((predicate, key)) {
            continue;
        }
        let fact = (predicate, key);
        for &(_, dependent) in waiting.range((fact, 0)..=(fact, usize::MAX)) {
            if let Some(count) = missing.get_mut(dependent) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    ready.push_back(dependent);
                }
            }
        }
    }
    (state, Some(done))
}

/// `state` after interning the `unreached` supports no premise-closed order
/// reached, such as rows grounded only through cycles, one unit of work
/// each, charged up front. Runs only when every one of them fits below the
/// node bound, so the pass never stops partway through a cycle; when they do
/// not fit, the graph is marked truncated without them.
fn intern_unreached_supports<'f, 's, 'a>(
    unreached: &[&StoredSupport<'_>],
    mut state: StoredInterning<'f, 's, 'a>,
) -> StoredInterning<'f, 's, 'a> {
    if unreached.is_empty() || !state.charge(0) {
        return state;
    }
    let fits = u64::try_from(unreached.len())
        .ok()
        .filter(|&count| count <= state.graph.remaining_capacity());
    let Some(count) = fits else {
        state.graph = state.graph.into_truncated();
        return state;
    };
    if !state.charge(count) {
        return state;
    }
    for &&(predicate, key, data, support) in unreached {
        let _ = state
            .graph
            .intern_fact_support((predicate.clone(), key.clone()), data, support);
    }
    state
}

fn finalize_build_facts(evaluation: Evaluation<'_>) -> BuildFacts {
    let coverage = final_coverage(&evaluation);
    let status = overall_status(evaluation.budget.status, &coverage);
    BuildFacts {
        facts: evaluation.facts,
        original_base_facts: crate::lineage::FactMap::new(),
        hidden_facts: crate::lineage::FactMap::new(),
        justifications: evaluation.justifications,
        negation_semantics: evaluation.negation_semantics,
        eclasses: evaluation.eclasses,
        coverage,
        status,
        work: evaluation.budget.work,
        support_truncated: evaluation.budget.support_truncated,
        limit_reached: evaluation.budget.limit_reached,
        declaration_valid: declarations_match(evaluation.bundle),
    }
}

/// Parameters for incremental re-evaluation of affected predicates.
pub(crate) struct IncrementalRequest<'a> {
    pub bundle: &'a crate::RuleBundle,
    pub program: &'a crate::RuleProgram,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub kept_facts: std::collections::BTreeMap<String, FactStore>,
    pub affected_predicates: &'a std::collections::BTreeSet<String>,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

/// Re-evaluate only `affected_predicates` while preserving unaffected cached relations.
pub(crate) fn evaluate_incremental(
    base: &BaseSnapshot,
    request: IncrementalRequest<'_>,
) -> BuildFacts {
    let IncrementalRequest {
        bundle,
        program,
        context,
        limits,
        kept_facts,
        affected_predicates,
        at,
        start,
    } = request;
    let mut evaluation = build_incremental_evaluation(IncrementalEvalSetup {
        base,
        bundle,
        context,
        limits,
        facts: kept_facts,
        eclasses: crate::egraph::EClassTable::new(),
        negation_semantics: crate::NegationSemantics::default(),
        initial_work: 0,
        at,
        start,
    });
    let mut strata: std::collections::BTreeMap<usize, Vec<&crate::Rule>> =
        std::collections::BTreeMap::new();
    for rule in &bundle.rules {
        if affected_predicates.contains(&rule.head.predicate) {
            let stratum = program
                .strata
                .get(&rule.head.predicate)
                .copied()
                .unwrap_or(0);
            strata.entry(stratum).or_default().push(rule);
        }
    }
    update_derived_coverage(&mut evaluation);
    evaluate_strata(&mut evaluation, &strata);
    update_derived_coverage(&mut evaluation);
    finalize_incremental_build_facts(evaluation)
}

fn overall_status(
    budget_status: crate::ExecutionStatus,
    coverage: &[crate::Coverage],
) -> crate::ExecutionStatus {
    if budget_status != crate::ExecutionStatus::Complete {
        budget_status
    } else if coverage
        .iter()
        .any(|coverage| coverage.status != crate::CoverageStatus::Complete)
    {
        crate::ExecutionStatus::Partial
    } else {
        crate::ExecutionStatus::Complete
    }
}

/// Whether every declared base predicate matches its canonical extent shape.
///
/// Registration already refuses a mismatch; re-deriving it here keeps the
/// completeness answer of a build truthful even if a program were built by
/// another path.
pub(crate) fn declarations_match_crate(bundle: &crate::RuleBundle) -> bool {
    declarations_match(bundle)
}

fn declarations_match(bundle: &crate::RuleBundle) -> bool {
    bundle.base_predicates.iter().all(|(predicate, arity)| {
        super::rules::canonical_arity(predicate).is_none_or(|expected| expected == *arity)
    })
}

fn initialize_base_coverage(
    evaluation: &mut Evaluation<'_>,
    incomplete_extents: &std::collections::BTreeSet<String>,
) {
    for predicate in canonical_extents() {
        let status = if incomplete_extents.contains(*predicate) {
            crate::CoverageStatus::Incomplete
        } else {
            crate::CoverageStatus::Complete
        };
        evaluation.coverage.insert((*predicate).to_owned(), status);
        evaluation
            .base_coverage
            .insert((*predicate).to_owned(), status);
    }
    for predicate in evaluation.bundle.base_predicates.keys() {
        let status = if super::rules::canonical_schema(predicate).is_none() {
            crate::CoverageStatus::Unknown
        } else if incomplete_extents.contains(predicate) {
            crate::CoverageStatus::Incomplete
        } else {
            crate::CoverageStatus::Complete
        };
        evaluation.coverage.insert(predicate.clone(), status);
        evaluation.base_coverage.insert(predicate.clone(), status);
    }
}

/// Every base extent becomes incomplete when loading stops before its end.
fn stop_loading(evaluation: &mut Evaluation<'_>) {
    for status in evaluation.coverage.values_mut() {
        if *status != crate::CoverageStatus::Unknown {
            *status = crate::CoverageStatus::Incomplete;
        }
    }
    for status in evaluation.base_coverage.values_mut() {
        if *status != crate::CoverageStatus::Unknown {
            *status = crate::CoverageStatus::Incomplete;
        }
    }
}

struct LoadVaultContext<'a> {
    alias: &'a str,
    served_revision: mneme_core::WorkspaceRevisionId,
    view: &'a mneme_memory::View,
    current_sources: &'a AvailabilityMap,
    all_views: &'a [&'a mneme_memory::View],
}

impl LoadVaultContext<'_> {
    fn has_record(&self, id: mneme_core::RecordId) -> bool {
        self.all_views.iter().any(|view| view.record(id).is_ok())
    }

    fn has_live_record(&self, id: mneme_core::RecordId) -> bool {
        self.all_views.iter().any(|view| {
            view.record(id)
                .ok()
                .is_some_and(|record| !is_suppressed(view, record))
        })
    }

    fn has_live_entity(&self, id: mneme_core::RecordId, scope: &mneme_core::ScopeId) -> bool {
        self.all_views.iter().any(|view| {
            view.record(id).ok().is_some_and(|record| {
                record.scope == *scope
                    && record.kind == mneme_core::RecordKind::Entity
                    && !is_suppressed(view, record)
            })
        })
    }

    fn wants_vault_predicate(&self, evaluation: &Evaluation<'_>, predicate: &str) -> bool {
        evaluation.bundle.base_predicates.contains_key(predicate)
    }
}

fn same_entity_value_target(value: &mneme_core::Value) -> Option<mneme_core::RecordId> {
    let root = mneme_core::Path::root();
    if let Ok(record_id) = mneme_core::RecordId::from_value(value, &root) {
        return Some(record_id);
    }
    mneme_core::Reference::from_value(value, &root)
        .ok()
        .and_then(|reference| reference.target())
}

fn load_base_facts(sources: &[VaultSource<'_>], evaluation: &mut Evaluation<'_>) {
    assert!(!sources.is_empty());
    let all_views = sources.iter().map(|source| source.view).collect::<Vec<_>>();
    assert_eq!(all_views.len(), sources.len());
    for source in sources {
        evaluation.derivation_eligibility.clear();
        let vault_ctx = LoadVaultContext {
            alias: source.alias,
            served_revision: source.served_revision,
            view: source.view,
            current_sources: source.current_sources,
            all_views: &all_views,
        };
        for record in &source.view.snapshot().records {
            // The snapshot is already filtered to records this build may see; the
            // scope test is kept as a second fence so a wider snapshot can never
            // ground an in-scope fact.
            if record.scope != evaluation.context.scope {
                continue;
            }
            if !evaluation.budget.charge(1) {
                stop_loading(evaluation);
                return;
            }
            load_record_facts(&vault_ctx, record, evaluation);
            if !evaluation.budget.is_active() {
                stop_loading(evaluation);
                return;
            }
        }
    }
}

fn load_record_facts(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert!(!ctx.alias.is_empty());
    assert_eq!(record.scope, evaluation.context.scope);
    if ctx.wants_vault_predicate(evaluation, "vault_record") {
        add_canonical_fact(
            evaluation,
            "vault_record",
            vec![
                mneme_core::Value::string(ctx.alias.to_owned()),
                record.record_id.to_value(),
            ],
            plain_row(ctx, record),
        );
    }
    match record.kind {
        mneme_core::RecordKind::Entity => load_entity_fact(ctx, record, evaluation),
        mneme_core::RecordKind::Relation => load_relation_fact(ctx, record, evaluation),
        mneme_core::RecordKind::Assertion => load_assertion_fact(ctx, record, evaluation),
        mneme_core::RecordKind::Evidence => load_evidence_fact(ctx, record, evaluation),
        mneme_core::RecordKind::Document => load_document_fact(ctx, record, evaluation),
        mneme_core::RecordKind::SourceRevision => load_source_fact(ctx, record, evaluation),
        mneme_core::RecordKind::Derivation => load_derivation_facts(ctx, record, evaluation),
        mneme_core::RecordKind::Episode => {
            if !is_suppressed(ctx.view, record)
                && let Some(terms) = crate::verdict::extract_terms(record)
            {
                add_canonical_pair(
                    ctx,
                    evaluation,
                    PredicatePair {
                        base: "verdict",
                        vault: "vault_verdict",
                    },
                    terms,
                    plain_row(ctx, record),
                );
            }
        }
        mneme_core::RecordKind::OracleVerdict => {
            load_oracle_verdict_fact(ctx, record, evaluation);
        }
        mneme_core::RecordKind::Checkpoint
        | mneme_core::RecordKind::Proposal
        | mneme_core::RecordKind::Decision
        | mneme_core::RecordKind::RetentionDirective
        | mneme_core::RecordKind::DocumentBinding
        | mneme_core::RecordKind::DocumentAnchor
        | mneme_core::RecordKind::Comment
        | mneme_core::RecordKind::RecognitionRun
        | mneme_core::RecordKind::RecognitionSegment => {}
    }
}

fn load_oracle_verdict_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert_eq!(record.kind, mneme_core::RecordKind::OracleVerdict);
    if is_suppressed(ctx.view, record) {
        return;
    }
    let epistemic = crate::provenance::record_epistemic_status(record);
    if !epistemic.is_active() {
        return;
    }
    let Ok(payload) = mneme_core::OracleVerdictPayload::from_envelope(record) else {
        return;
    };
    let Some(hypothesis) = payload.hypothesis.target() else {
        return;
    };
    if !ctx.has_live_record(hypothesis) {
        return;
    }
    let mut sources = std::collections::BTreeSet::new();
    for source_ref in &payload.artifact_sources {
        let Some(source_id) = source_ref.target() else {
            return;
        };
        if !ctx.has_live_record(source_id) {
            return;
        }
        if let mneme_core::Reference::Pinned {
            target, revision, ..
        } = source_ref
        {
            let is_revision_suppressed = ctx
                .view
                .suppression_for_revision(*target, *revision)
                .is_some_and(|s| {
                    matches!(
                        s.mode,
                        mneme_store::SuppressionMode::Withdrawn
                            | mneme_store::SuppressionMode::Forgotten
                    )
                });
            if is_revision_suppressed {
                return;
            }
            sources.insert((*target, *revision));
        }
    }
    let Some(terms) = crate::verdict::extract_terms(record) else {
        return;
    };
    add_canonical_pair(
        ctx,
        evaluation,
        PredicatePair {
            base: "verdict",
            vault: "vault_verdict",
        },
        terms,
        CanonicalRow {
            record,
            sources,
            availability: None,
            validity: crate::FactValidity::always(),
            epistemic,
            vault_alias: ctx.alias,
            vault_revision: ctx.served_revision,
        },
    );
}

#[derive(Clone, Copy)]
struct PredicatePair {
    base: &'static str,
    vault: &'static str,
}

fn add_canonical_pair(
    ctx: &LoadVaultContext<'_>,
    evaluation: &mut Evaluation<'_>,
    predicates: PredicatePair,
    terms: Vec<mneme_core::Value>,
    row: CanonicalRow<'_>,
) {
    assert!(!ctx.alias.is_empty());
    assert!(predicates.vault.starts_with("vault_"));
    if ctx.wants_vault_predicate(evaluation, predicates.vault) {
        let mut vault_terms = Vec::with_capacity(terms.len().saturating_add(1));
        vault_terms.push(mneme_core::Value::string(ctx.alias.to_owned()));
        vault_terms.extend(terms.iter().cloned());
        add_canonical_fact(evaluation, predicates.vault, vault_terms, row.clone());
    }
    add_canonical_fact(evaluation, predicates.base, terms, row);
}

fn load_entity_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert_eq!(record.kind, mneme_core::RecordKind::Entity);
    if is_suppressed(ctx.view, record) {
        return;
    }
    let entity_type = record
        .payload
        .get("entity-type")
        .and_then(mneme_core::Value::as_symbol)
        .map(|symbol| mneme_core::Value::symbol(symbol.as_str().to_owned()))
        .unwrap_or_else(|| mneme_core::Value::symbol("unknown"));
    let label = record
        .payload
        .get("label")
        .and_then(mneme_core::Value::as_string)
        .map(|label| mneme_core::Value::string(label.to_owned()))
        .unwrap_or_else(|| mneme_core::Value::string(""));
    let terms = vec![record.record_id.to_value(), entity_type, label];
    assert_eq!(terms.len(), 3);
    add_canonical_pair(
        ctx,
        evaluation,
        PredicatePair {
            base: "entity",
            vault: "vault_entity",
        },
        terms,
        plain_row(ctx, record),
    );
    if mneme_memory::is_playbook_record(record)
        && let Ok(playbook) = mneme_memory::ProceduralPlaybook::parse(record.clone())
        && let Ok(version) = i64::try_from(playbook.version)
        && let Ok(eligibility) = ctx.view.evaluate_playbook_with_sources(
            &playbook,
            &record.scope,
            Some(ctx.current_sources),
        )
    {
        let playbook_terms = vec![
            playbook.playbook_id.to_value(),
            mneme_core::Value::integer(version),
            mneme_core::Value::symbol(eligibility.name()),
        ];
        add_canonical_pair(
            ctx,
            evaluation,
            PredicatePair {
                base: "playbook",
                vault: "vault_playbook",
            },
            playbook_terms,
            plain_row(ctx, record),
        );
    }
}

fn load_relation_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    if is_suppressed(ctx.view, record) {
        return;
    }
    let relation_type = record
        .payload
        .get("relation-type")
        .and_then(mneme_core::Value::as_symbol)
        .map(|symbol| mneme_core::Value::symbol(symbol.as_str().to_owned()))
        .unwrap_or_else(|| mneme_core::Value::symbol("unknown"));
    if let (Some(from), Some(to)) = (
        record.reference_target("from"),
        record.reference_target("to"),
    ) {
        // An endpoint outside every participating view is a foreign record
        // identity, so the edge cannot ground an in-scope fact.
        if !ctx.has_record(from) || !ctx.has_record(to) {
            return;
        }
        let is_entity_merge_relation = relation_type.as_symbol().is_some_and(|sym| {
            sym.as_str() == crate::SAME_ENTITY_PREDICATE || sym.as_str() == crate::ALIAS_OF_RELATION
        });
        if is_entity_merge_relation
            && (!ctx.has_live_entity(from, &evaluation.context.scope)
                || !ctx.has_live_entity(to, &evaluation.context.scope))
        {
            return;
        }
        assert!(ctx.has_record(from));
        assert!(ctx.has_record(to));
        let terms = vec![relation_type, from.to_value(), to.to_value()];
        add_canonical_pair(
            ctx,
            evaluation,
            PredicatePair {
                base: "relation",
                vault: "vault_relation",
            },
            terms,
            plain_row(ctx, record),
        );
    }
}

/// The extent an accepted assertion is loaded into, if it may be a fact.
///
/// A denial states the opposite of a claim, so it is never an affirmative
/// `assertion` row. A hypothesis is not operational knowledge, so it is loaded
/// only inside a hypothesis scope.
fn stance_extent(
    assertion: &mneme_memory::AssertionView,
    scope: &mneme_core::ScopeId,
) -> Option<&'static str> {
    match assertion.stance {
        mneme_memory::Stance::Affirm => Some("assertion"),
        mneme_memory::Stance::Deny => Some("denial"),
        mneme_memory::Stance::Hypothesis => {
            if scope.class() == mneme_core::ScopeClass::Hypothesis {
                Some("hypothesis")
            } else {
                None
            }
        }
    }
}

fn load_assertion_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert_eq!(record.kind, mneme_core::RecordKind::Assertion);
    let Ok(assertion) = mneme_memory::AssertionView::parse(record.clone()) else {
        return;
    };
    let admission = mneme_kernel::admission::AssertionAdmissionInput {
        has_accepted_decision: assertion.lifecycle == mneme_core::Lifecycle::Accepted
            && ctx.view.accepted_decision(&assertion).unwrap_or(false),
        has_current_basis: ctx.view.assertion_has_current_basis(&assertion),
        suppressed: is_suppressed(ctx.view, record),
        subject_live: ctx.has_record(assertion.subject),
    };
    if !mneme_kernel::admission::assertion_admissible(&admission) {
        return;
    }
    let Some(extent) = stance_extent(&assertion, &evaluation.context.scope) else {
        return;
    };
    if let Some(at) = evaluation.at
        && !bundle_has_temporal_literals(evaluation.bundle)
        && !valid_at(assertion.valid_time, at)
    {
        return;
    }
    let (sources, availability) = assertion_sources(ctx.view, &assertion, ctx.current_sources);
    let record_epistemic = crate::provenance::record_epistemic_status(record);
    let epistemic = if assertion.stance == mneme_memory::Stance::Hypothesis {
        record_epistemic.join(crate::EpistemicStatus::Proposed)
    } else {
        record_epistemic
    };
    let value = if assertion.predicate == crate::SAME_ENTITY_PREDICATE {
        let Some(target) = same_entity_value_target(&assertion.value) else {
            return;
        };
        if !ctx.has_live_entity(assertion.subject, &evaluation.context.scope)
            || !ctx.has_live_entity(target, &evaluation.context.scope)
        {
            return;
        }
        target.to_value()
    } else {
        assertion.value.clone()
    };
    let terms = vec![
        assertion.subject.to_value(),
        mneme_core::Value::symbol(assertion.predicate.clone()),
        value,
        assertion.record_id().to_value(),
    ];
    debug_assert_eq!(terms.len(), 4);
    let validity = crate::FactValidity::from_valid_time(assertion.valid_time);
    let predicates = match extent {
        "assertion" => PredicatePair {
            base: "assertion",
            vault: "vault_assertion",
        },
        "denial" => PredicatePair {
            base: "denial",
            vault: "vault_denial",
        },
        "hypothesis" => PredicatePair {
            base: "hypothesis",
            vault: "vault_hypothesis",
        },
        _ => return,
    };
    add_canonical_pair(
        ctx,
        evaluation,
        predicates,
        terms,
        CanonicalRow {
            record,
            sources,
            availability,
            validity,
            epistemic,
            vault_alias: ctx.alias,
            vault_revision: ctx.served_revision,
        },
    );
}

fn load_evidence_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    let Ok(evidence) = mneme_memory::EvidenceView::parse(record.clone()) else {
        return;
    };
    let pair = match evidence.relation {
        mneme_memory::SupportRelation::Supports => PredicatePair {
            base: "evidence",
            vault: "vault_evidence",
        },
        mneme_memory::SupportRelation::Challenges => PredicatePair {
            base: "challenge",
            vault: "vault_challenge",
        },
    };
    if is_suppressed(ctx.view, record)
        || !ctx.has_record(evidence.assertion)
        || !ctx.has_record(evidence.source)
    {
        return;
    }
    let sources = match evidence.source_reference {
        mneme_core::Reference::Pinned {
            target, revision, ..
        } => std::collections::BTreeSet::from([(target, revision)]),
        _ => std::collections::BTreeSet::new(),
    };
    // Availability is a property of the source record, not of the revision the
    // evidence pins: at head the record already carries the pruned/erased
    // outcome, and a build of an earlier revision gets it from the overlay.
    let current = ctx
        .view
        .record(evidence.source)
        .ok()
        .and_then(|record| mneme_memory::SourceView::parse(record.clone()).ok())
        .filter(|source| source.availability != mneme_memory::SourceAvailability::Retained)
        .map(|source| source.availability.name().to_owned());
    let availability = source_availability(ctx.current_sources, evidence.source, current);
    let terms = vec![evidence.assertion.to_value(), evidence.source.to_value()];
    assert!(ctx.has_record(evidence.assertion));
    assert!(ctx.has_record(evidence.source));
    add_canonical_pair(
        ctx,
        evaluation,
        pair,
        terms,
        CanonicalRow {
            record,
            sources,
            availability,
            validity: crate::FactValidity::always(),
            epistemic: crate::provenance::record_epistemic_status(record),
            vault_alias: ctx.alias,
            vault_revision: ctx.served_revision,
        },
    );
}

fn load_document_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert_eq!(record.kind, mneme_core::RecordKind::Document);
    let entity = match record.reference_target("entity") {
        // An entity outside every participating view is a foreign record identity,
        // so the document cannot contribute an in-scope fact.
        Some(entity) if !ctx.has_record(entity) => return,
        Some(entity) => entity.to_value(),
        None => mneme_core::Value::symbol("unbound"),
    };
    let path = record
        .payload
        .get("path")
        .and_then(mneme_core::Value::as_string)
        .map(|path| mneme_core::Value::string(path.to_owned()))
        .unwrap_or_else(|| mneme_core::Value::symbol("unpathed"));
    let terms = vec![record.record_id.to_value(), entity, path];
    assert_eq!(terms.len(), 3);
    add_canonical_pair(
        ctx,
        evaluation,
        PredicatePair {
            base: "document",
            vault: "vault_document",
        },
        terms,
        plain_row(ctx, record),
    );
}

fn load_source_fact(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    assert_eq!(record.kind, mneme_core::RecordKind::SourceRevision);
    let Ok(source) = mneme_memory::SourceView::parse(record.clone()) else {
        return;
    };
    // Availability comes from the retained source record and the current
    // workspace overlay, never from reading the bytes: a pruned source is not
    // corrupt, and reading every blob just to label it is unbounded work.
    let availability = source_availability(
        ctx.current_sources,
        record.record_id,
        Some(source.availability.name().to_owned()),
    );
    let sources = std::collections::BTreeSet::from([(record.record_id, record.revision_id)]);
    let availability_name = match availability {
        Some(name) => name,
        None => "retained".to_owned(),
    };
    let terms = vec![
        record.record_id.to_value(),
        record.revision_id.to_value(),
        mneme_core::Value::string(availability_name),
    ];
    assert_eq!(sources.len(), 1);
    add_canonical_pair(
        ctx,
        evaluation,
        PredicatePair {
            base: "source",
            vault: "vault_source",
        },
        terms,
        CanonicalRow {
            record,
            sources,
            availability: None,
            validity: crate::FactValidity::always(),
            epistemic: crate::provenance::record_epistemic_status(record),
            vault_alias: ctx.alias,
            vault_revision: ctx.served_revision,
        },
    );
}

fn load_derivation_facts(
    ctx: &LoadVaultContext<'_>,
    record: &mneme_core::RecordEnvelope,
    evaluation: &mut Evaluation<'_>,
) {
    let Ok(derivation) = mneme_memory::DerivationView::parse(record.clone()) else {
        return;
    };
    if is_suppressed(ctx.view, record)
        || !is_derivation_eligible(
            evaluation,
            ctx.view,
            derivation.conclusion,
            record.record_id,
        )
    {
        return;
    }
    for premise in &derivation.premises {
        let terms = vec![derivation.conclusion.to_value(), premise.to_value()];
        add_canonical_pair(
            ctx,
            evaluation,
            PredicatePair {
                base: "derivation",
                vault: "vault_derivation",
            },
            terms,
            plain_row(ctx, record),
        );
    }
}

/// Whether memory's eligibility rules accept one derivation for its conclusion.
fn is_derivation_eligible(
    evaluation: &mut Evaluation<'_>,
    view: &mneme_memory::View,
    conclusion: mneme_core::RecordId,
    derivation: mneme_core::RecordId,
) -> bool {
    let eligible = evaluation
        .derivation_eligibility
        .entry(conclusion)
        .or_insert_with(|| eligible_derivations(view, conclusion));
    eligible.contains(&derivation)
}

/// The derivation records memory currently admits for one conclusion.
fn eligible_derivations(
    view: &mneme_memory::View,
    conclusion: mneme_core::RecordId,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    match view.derivation_alternatives(conclusion) {
        Ok(alternatives) => alternatives
            .into_iter()
            .filter(|alternative| alternative.eligible)
            .map(|alternative| alternative.derivation)
            .collect(),
        // A conclusion whose derivations cannot be evaluated grounds nothing.
        Err(_) => std::collections::BTreeSet::new(),
    }
}

/// The availability of one source, overlaying the current workspace state.
///
/// A build of an earlier revision sees the revision's records but must still
/// observe current byte availability: pruning that happened after the pinned
/// revision marks the source unavailable, and never as corruption.
fn source_availability(
    current_sources: &AvailabilityMap,
    source: mneme_core::RecordId,
    pinned: Option<String>,
) -> Option<String> {
    match current_sources.get(&source) {
        Some(availability)
            if !matches!(availability, mneme_memory::SourceAvailability::Retained) =>
        {
            Some(availability.name().to_owned())
        }
        Some(_) | None => pinned,
    }
}

fn is_suppressed(view: &mneme_memory::View, record: &mneme_core::RecordEnvelope) -> bool {
    view.suppression_for(record).is_some_and(|suppression| {
        matches!(
            suppression.mode,
            mneme_store::SuppressionMode::Withdrawn | mneme_store::SuppressionMode::Forgotten
        )
    })
}

/// Whether a claim's valid time contains the evaluation instant under half-open
/// `[start, end)` semantics (with legacy `Instant(t) -> [t, t + 1ns)` compatibility).
///
/// Unknown validity is fail-closed bottom (`⊥`) and never matches any instant.
fn valid_at(valid_time: mneme_core::ValidTime, at: mneme_core::Timestamp) -> bool {
    mneme_kernel::temporal::validity_contains(
        mneme_memory::valid_time_to_kernel(valid_time),
        i128::from(at.nanos()),
    )
}

/// Root sources and availability for one assertion's supporting evidence.
fn assertion_sources(
    view: &mneme_memory::View,
    assertion: &mneme_memory::AssertionView,
    current_sources: &AvailabilityMap,
) -> (std::collections::BTreeSet<crate::SourceKey>, Option<String>) {
    let mut sources = std::collections::BTreeSet::new();
    let mut availability = None;
    for evidence_id in &assertion.evidence {
        let Ok(evidence) = view.evidence(*evidence_id) else {
            continue;
        };
        if evidence.relation != mneme_memory::SupportRelation::Supports
            || is_suppressed(view, &evidence.record)
        {
            continue;
        }
        if let Ok(roots) = view.evidence_roots(evidence.record.record_id) {
            sources.extend(roots);
        }
        let pinned = view
            .evidence_source(&evidence)
            .ok()
            .map(|source| source.availability.name().to_owned());
        if let Some(name) = source_availability(current_sources, evidence.source, pinned)
            && name != "retained"
        {
            availability.get_or_insert(name);
        }
    }
    (sources, availability)
}

/// Where one canonical base row comes from and how it is grounded.
#[derive(Clone)]
struct CanonicalRow<'a> {
    record: &'a mneme_core::RecordEnvelope,
    sources: std::collections::BTreeSet<crate::SourceKey>,
    availability: Option<String>,
    validity: crate::FactValidity,
    epistemic: crate::EpistemicStatus,
    vault_alias: &'a str,
    vault_revision: mneme_core::WorkspaceRevisionId,
}

/// A canonical row with no supporting sources and always-valid temporal scope.
fn plain_row<'a>(
    ctx: &LoadVaultContext<'a>,
    record: &'a mneme_core::RecordEnvelope,
) -> CanonicalRow<'a> {
    CanonicalRow {
        record,
        sources: std::collections::BTreeSet::new(),
        availability: None,
        validity: crate::FactValidity::always(),
        epistemic: crate::provenance::record_epistemic_status(record),
        vault_alias: ctx.alias,
        vault_revision: ctx.served_revision,
    }
}

fn add_canonical_fact(
    evaluation: &mut Evaluation<'_>,
    predicate: &str,
    terms: FactKey,
    row: CanonicalRow<'_>,
) {
    let support = canonical_support(&row, evaluation.context);
    let record_id = row.record.record_id;
    let vaults = std::collections::BTreeSet::from([row.vault_alias.to_owned()]);
    evaluation
        .record_contributions
        .entry(record_id)
        .or_default()
        .push((predicate.to_owned(), terms.clone()));
    add_fact(
        evaluation,
        predicate,
        FactContents {
            terms,
            support,
            sources: row.sources,
            canonical: Some(record_id),
            canonical_roots: std::collections::BTreeSet::from([record_id]),
            vaults,
            validity: row.validity,
            epistemic: row.epistemic,
        },
    );
}

fn canonical_support(row: &CanonicalRow<'_>, context: &crate::BuildContext) -> crate::Derivation {
    assert!(!row.vault_alias.is_empty());
    let vaults = std::collections::BTreeSet::from([row.vault_alias.to_owned()]);
    assert_eq!(vaults.len(), 1);
    crate::Derivation {
        rule_id: crate::lineage::CANONICAL_RULE_ID.to_owned(),
        rule_version: "1".to_owned(),
        premises: vec![crate::Premise {
            predicate: row.record.kind.symbol().to_owned(),
            terms: Vec::new(),
            canonical: Some(row.record.record_id),
            canonical_roots: std::collections::BTreeSet::from([row.record.record_id]),
            sources: row.sources.clone(),
            source_availability: row.availability.clone(),
            vault: Some(row.vault_alias.to_owned()),
            vaults: vaults.clone(),
            absent: false,
            coverage: None,
            epistemic: row.epistemic,
        }],
        sources: row.sources.clone(),
        vaults,
        temporal_parameters: row.validity.to_temporal_parameters(),
        revision: row.vault_revision,
        scope: context.scope.clone(),
        truncated: false,
        epistemic: row.epistemic,
    }
}

/// Insert one row or merge the support of an existing one.
///
/// Work is charged before the fact is materialized. A proof is identified by its
/// rule and instantiated premises only: a premise that gains sources in a later
/// round must update the recorded support instead of appending a duplicate.
fn add_fact(evaluation: &mut Evaluation<'_>, predicate: &str, contents: FactContents) -> bool {
    if !evaluation.budget.charge(1) {
        return false;
    }
    let is_new = evaluation
        .facts
        .get(predicate)
        .is_none_or(|store| !store.rows.contains_key(&contents.terms));
    if is_new && !evaluation.budget.charge_row() {
        return false;
    }
    if contents.epistemic.is_active() {
        let _ = evaluation.justifications.intern_support(
            (predicate.to_owned(), contents.terms.clone()),
            &contents.support,
            crate::NodeOrigin::of_record(contents.canonical),
            &contents.canonical_roots,
        );
    }
    let terms_for_delta = contents.terms.clone();
    let max_supports = evaluation.budget.limits.max_supports_per_fact;
    let store = evaluation.facts.entry(predicate.to_owned()).or_default();
    let is_changed = if store.rows.contains_key(&contents.terms) {
        merge_existing_fact(store, contents, max_supports, &mut evaluation.budget)
    } else {
        insert_new_fact(store, contents);
        true
    };
    if is_changed
        && let Some(round_deltas) = evaluation.round_deltas.as_mut()
        && let Some(updated) = evaluation
            .facts
            .get(predicate)
            .and_then(|s| s.rows.get(&terms_for_delta))
            .filter(|data| data.is_active())
    {
        round_deltas
            .entry(predicate.to_owned())
            .or_default()
            .rows
            .insert(terms_for_delta, updated.clone());
    }
    is_changed
}

/// Merge an additional derivation into an already-materialized fact.
///
/// Returns `true` only when the fact's downstream-observable state changed
/// (epistemic status upgraded, valid-time interval union expanded, or attached
/// vault set grew). Pure provenance growth (new alternate supports, sources, or
/// canonical roots) is recorded in-place and folded lazily by [`crate::lineage`]
/// on read without re-queueing the already-derived tuple into `round_deltas`.
fn merge_existing_fact(
    store: &mut FactStore,
    contents: FactContents,
    max_supports: usize,
    budget: &mut Budget<'_>,
) -> bool {
    let FactContents {
        terms,
        support,
        sources,
        canonical_roots,
        vaults,
        validity,
        epistemic,
        ..
    } = contents;
    assert!(!support.rule_id.is_empty());
    assert_eq!(support.epistemic, epistemic);
    let Some(data) = store.rows.get_mut(&terms) else {
        return false;
    };
    let prev_epistemic = data.epistemic;
    let was_active = data.is_active();
    data.epistemic = data.epistemic.union(epistemic);
    let is_now_active = data.is_active();
    let is_upgraded = data.epistemic > prev_epistemic;
    let Some((is_validity_changed, is_validity_truncated)) =
        merge_bounded_validity(data, &validity, budget)
    else {
        return false;
    };
    if is_validity_truncated {
        store.truncated = true;
    }
    let (is_vaults_grew, is_support_truncated) = merge_fact_support(
        data,
        FactSupportUpdate {
            support,
            sources,
            canonical_roots,
            vaults,
        },
        max_supports,
    );
    if is_support_truncated {
        store.truncated = true;
        budget.support_truncated = true;
    }
    if !was_active && is_now_active {
        index_active_terms(store, &terms);
    }
    is_upgraded || is_validity_changed || is_vaults_grew
}

fn merge_bounded_validity(
    data: &mut crate::FactData,
    validity: &crate::FactValidity,
    budget: &mut Budget<'_>,
) -> Option<(bool, bool)> {
    let max_intervals = budget.max_intervals_per_fact;
    let Some(bounded) =
        data.validity
            .union_bounded(validity, max_intervals, budget.remaining_steps())
    else {
        budget.stop(crate::ExecutionStatus::Timeout);
        return None;
    };
    if bounded.steps > 0 && !budget.charge(bounded.steps) {
        return None;
    }
    let is_validity_changed = bounded.validity != data.validity;
    data.validity = bounded.validity;
    if bounded.is_truncated {
        data.truncated = true;
        budget.support_truncated = true;
    }
    Some((is_validity_changed, bounded.is_truncated))
}

struct FactSupportUpdate {
    support: crate::Derivation,
    sources: std::collections::BTreeSet<crate::SourceKey>,
    canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    vaults: std::collections::BTreeSet<String>,
}

fn merge_fact_support(
    data: &mut crate::FactData,
    update: FactSupportUpdate,
    max_supports: usize,
) -> (bool, bool) {
    let FactSupportUpdate {
        support,
        sources,
        canonical_roots,
        vaults,
    } = update;
    let prev_vaults_len = data.vaults.len();
    if let Some(existing) = data
        .supports
        .iter_mut()
        .find(|existing| same_proof(existing, &support))
    {
        merge_premises(existing, &support);
        data.sources.extend(sources);
        data.canonical_roots.extend(canonical_roots);
        data.vaults.extend(vaults);
        let is_vaults_grew = data.vaults.len() != prev_vaults_len;
        return (is_vaults_grew, false);
    }
    if data.supports.len() >= max_supports {
        data.truncated = true;
        return (false, true);
    }
    data.supports.push(support);
    data.sources.extend(sources);
    data.canonical_roots.extend(canonical_roots);
    data.vaults.extend(vaults);
    let is_vaults_grew = data.vaults.len() != prev_vaults_len;
    (is_vaults_grew, false)
}

fn index_active_terms(store: &mut FactStore, terms: &FactKey) {
    debug_assert!(store.rows.len() < usize::MAX);
    debug_assert!(store.indexes.len() < usize::MAX);
    if !store.indexes.is_empty() {
        for ((arity, cols), index) in &mut store.indexes {
            if terms.len() == *arity {
                let key = project_key(terms, cols);
                let bucket = index.buckets.entry(key).or_default();
                if let Err(pos) = bucket.binary_search(terms) {
                    bucket.insert(pos, terms.clone());
                }
            }
        }
    }
    if !store.tries.is_empty() {
        for ((arity, cols), trie) in &mut store.tries {
            if terms.len() == *arity {
                trie.insert(terms, cols);
            }
        }
    }
}

fn insert_new_fact(store: &mut FactStore, contents: FactContents) {
    let FactContents {
        terms,
        support,
        sources,
        canonical,
        canonical_roots,
        vaults,
        validity,
        epistemic,
    } = contents;
    assert!(!support.rule_id.is_empty());
    assert_eq!(support.epistemic, epistemic);
    if epistemic.is_active() {
        index_active_terms(store, &terms);
    }
    store.rows.insert(
        terms,
        crate::FactData {
            supports: vec![support],
            sources,
            truncated: false,
            origin: crate::NodeOrigin::of_record(canonical),
            canonical,
            canonical_roots,
            vaults,
            validity,
            epistemic,
        },
    );
}

/// Whether two supports record the same proof.
fn same_proof(left: &crate::Derivation, right: &crate::Derivation) -> bool {
    left.rule_id == right.rule_id
        && left.vaults == right.vaults
        && left.premises.len() == right.premises.len()
        && left
            .premises
            .iter()
            .zip(&right.premises)
            .all(|(left, right)| {
                left.predicate == right.predicate
                    && left.terms == right.terms
                    && left.canonical == right.canonical
                    && left.vault == right.vault
                    && left.vaults == right.vaults
                    && left.absent == right.absent
            })
}

fn merge_premises(existing: &mut crate::Derivation, new: &crate::Derivation) {
    for premise in &new.premises {
        match existing.premises.iter_mut().find(|candidate| {
            candidate.predicate == premise.predicate
                && candidate.terms == premise.terms
                && candidate.canonical == premise.canonical
                && candidate.vault == premise.vault
                && candidate.vaults == premise.vaults
                && candidate.absent == premise.absent
        }) {
            Some(candidate) => {
                candidate.sources.extend(premise.sources.iter().copied());
                candidate
                    .canonical_roots
                    .extend(premise.canonical_roots.iter().copied());
                candidate.vaults.extend(premise.vaults.iter().cloned());
                if candidate.source_availability.is_none() {
                    candidate.source_availability = premise.source_availability.clone();
                }
                candidate.epistemic = candidate.epistemic.union(premise.epistemic);
            }
            None => existing.premises.push(premise.clone()),
        }
    }
    existing.sources.extend(new.sources.iter().copied());
    existing.vaults.extend(new.vaults.iter().cloned());
    merge_strings(
        &mut existing.temporal_parameters,
        new.temporal_parameters.clone(),
    );
    existing.truncated = existing.truncated || new.truncated;
    existing.epistemic = existing
        .premises
        .iter()
        .fold(crate::EpistemicStatus::ONE, |acc, premise| {
            acc.join(premise.epistemic)
        });
}

fn merge_strings(target: &mut Vec<String>, extra: Vec<String>) {
    if extra.is_empty() {
        return;
    }
    let mut merged = target
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    merged.extend(extra);
    target.clear();
    target.extend(merged);
}

fn evaluate_rules(
    evaluation: &mut Evaluation<'_>,
    rule_strata: &std::collections::BTreeMap<String, usize>,
) {
    let mut strata: std::collections::BTreeMap<usize, Vec<&crate::Rule>> =
        std::collections::BTreeMap::new();
    for rule in &evaluation.bundle.rules {
        let stratum = rule_strata.get(&rule.head.predicate).copied().unwrap_or(0);
        strata.entry(stratum).or_default().push(rule);
    }
    evaluate_strata(evaluation, &strata);
}

pub(crate) fn evaluate_strata(
    evaluation: &mut Evaluation<'_>,
    strata: &std::collections::BTreeMap<usize, Vec<&crate::Rule>>,
) {
    let _ = evaluate_strata_core(evaluation, strata, None, None);
}

pub(crate) fn evaluate_strata_incremental(
    evaluation: &mut Evaluation<'_>,
    strata: &std::collections::BTreeMap<usize, Vec<&crate::Rule>>,
    initial_delta: std::collections::BTreeMap<String, FactStore>,
    seed_rule_ids: Option<&std::collections::BTreeSet<String>>,
) -> std::collections::BTreeSet<String> {
    evaluate_strata_core(evaluation, strata, Some(initial_delta), seed_rule_ids)
}

fn evaluate_strata_core(
    evaluation: &mut Evaluation<'_>,
    strata: &std::collections::BTreeMap<usize, Vec<&crate::Rule>>,
    initial_delta: Option<std::collections::BTreeMap<String, FactStore>>,
    seed_rule_ids: Option<&std::collections::BTreeSet<String>>,
) -> std::collections::BTreeSet<String> {
    let is_egraph_enabled = crate::egraph::bundle_has_rules(evaluation.bundle);
    let lattice_specs = if is_egraph_enabled {
        crate::egraph::collect_lattice_specs(evaluation.bundle)
    } else {
        std::collections::BTreeMap::new()
    };
    let is_delta_mode = initial_delta.is_some();
    let mut cumulative_deltas = initial_delta.unwrap_or_default();
    let mut touched_predicates: std::collections::BTreeSet<String> =
        cumulative_deltas.keys().cloned().collect();
    for rules in strata.values() {
        let (mut rounds, mut rebuild_rounds) = (0_usize, 0_u64);
        let mut prev_delta = if is_delta_mode {
            cumulative_deltas.clone()
        } else {
            std::collections::BTreeMap::new()
        };
        while evaluation.budget.is_active() {
            evaluation.round_deltas = Some(std::collections::BTreeMap::new());
            let mut is_changed = false;
            for rule in rules {
                let is_full_round = rounds == 0
                    && (!is_delta_mode
                        || seed_rule_ids.is_some_and(|seeds| seeds.contains(&rule.id)));
                let outcome = if is_full_round {
                    evaluate_rule(evaluation, rule)
                } else {
                    evaluate_rule_semi_naive(evaluation, rule, &prev_delta)
                };
                if outcome == RuleOutcome::Changed {
                    is_changed = true;
                    touched_predicates.insert(rule.head.predicate.clone());
                }
                if !evaluation.budget.is_active() {
                    break;
                }
            }
            prev_delta = evaluation.round_deltas.take().unwrap_or_default();
            if is_egraph_enabled && evaluation.budget.is_active() {
                let r = crate::egraph::run_rebuild_round(
                    evaluation,
                    prev_delta,
                    &lattice_specs,
                    rebuild_rounds,
                );
                prev_delta = r.round_deltas;
                rebuild_rounds = r.stratum_rebuild_rounds;
                touched_predicates.extend(r.changed_predicates);
                is_changed |= r.is_changed;
            }
            if is_delta_mode {
                let (next_cum, next_touched) =
                    merge_delta_maps(&prev_delta, cumulative_deltas, touched_predicates);
                cumulative_deltas = next_cum;
                touched_predicates = next_touched;
            }
            rounds = rounds.saturating_add(1);
            if !is_changed || prev_delta.is_empty() || !evaluation.budget.is_active() {
                break;
            }
            if rounds > evaluation.budget.limits.max_recursion_depth {
                evaluation.budget.stop(crate::ExecutionStatus::Partial);
                break;
            }
        }
        evaluation.round_deltas = None;
        update_derived_coverage(evaluation);
    }
    touched_predicates
}

fn merge_delta_maps(
    prev_delta: &std::collections::BTreeMap<String, FactStore>,
    mut cumulative_deltas: std::collections::BTreeMap<String, FactStore>,
    mut touched_predicates: std::collections::BTreeSet<String>,
) -> (
    std::collections::BTreeMap<String, FactStore>,
    std::collections::BTreeSet<String>,
) {
    for (pred, delta_store) in prev_delta {
        if !delta_store.rows.is_empty() {
            touched_predicates.insert(pred.clone());
            let entry = cumulative_deltas.entry(pred.clone()).or_default();
            for (key, data) in &delta_store.rows {
                entry.rows.insert(key.clone(), data.clone());
            }
        }
    }
    (cumulative_deltas, touched_predicates)
}

fn evaluate_rule_semi_naive(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    prev_delta: &std::collections::BTreeMap<String, FactStore>,
) -> RuleOutcome {
    let has_aggregate = rule
        .body
        .iter()
        .any(|literal| matches!(literal, crate::Literal::Aggregate { .. }));
    if has_aggregate || rule_has_temporal_literals(rule) {
        return if rule_touches_delta(rule, prev_delta) {
            evaluate_rule(evaluation, rule)
        } else {
            RuleOutcome::Stable
        };
    }
    let delta_positions = positive_delta_positions(rule, prev_delta);
    if delta_positions.is_empty() {
        return RuleOutcome::Stable;
    }
    let Some(body_coverage) = rule_body_coverage(evaluation, rule) else {
        return RuleOutcome::Skipped;
    };
    let has_negative = rule
        .body
        .iter()
        .any(|literal| matches!(literal, crate::Literal::Negative(_)));
    if has_negative && !mneme_kernel::admission::non_monotonic_rule_admissible(body_coverage) {
        return RuleOutcome::Skipped;
    }
    let positive_count = rule
        .body
        .iter()
        .filter(|literal| matches!(literal, crate::Literal::Positive(_)))
        .count();
    let mut all_bindings: RuleBindings = Vec::new();
    for &delta_body_index in &delta_positions {
        let res = if positive_count >= 2 {
            crate::freejoin::evaluate_free_join_semi_naive(
                evaluation,
                rule,
                prev_delta,
                delta_body_index,
            )
        } else {
            evaluate_single_positive_semi_naive(evaluation, rule, prev_delta, delta_body_index)
        };
        match res {
            Ok(mut bindings) => all_bindings.append(&mut bindings),
            Err(RuleOutcome::Stable) => {}
            Err(outcome) => return outcome,
        }
    }
    if all_bindings.is_empty() {
        return RuleOutcome::Stable;
    }
    if delta_positions.len() > 1 && all_bindings.len() > 1 {
        sort_bindings_by_written_order(rule, &mut all_bindings);
        all_bindings.dedup();
    }
    evaluate_ordinary_rule(evaluation, rule, &all_bindings)
}

fn positive_delta_positions(
    rule: &crate::Rule,
    prev_delta: &std::collections::BTreeMap<String, FactStore>,
) -> Vec<usize> {
    rule.body
        .iter()
        .enumerate()
        .filter_map(|(idx, literal)| {
            if let crate::Literal::Positive(atom) = literal
                && prev_delta
                    .get(&atom.predicate)
                    .is_some_and(|store| !store.rows.is_empty())
            {
                Some(idx)
            } else {
                None
            }
        })
        .collect()
}

fn rule_touches_delta(
    rule: &crate::Rule,
    prev_delta: &std::collections::BTreeMap<String, FactStore>,
) -> bool {
    let has_rows = |pred: &str| prev_delta.get(pred).is_some_and(|s| !s.rows.is_empty());
    rule.body.iter().any(|literal| {
        if let crate::Literal::Positive(atom)
        | crate::Literal::DiamondMinus { atom, .. }
        | crate::Literal::BoxMinus { atom, .. } = literal
        {
            has_rows(&atom.predicate)
        } else if let crate::Literal::Since {
            maintained,
            trigger,
            ..
        } = literal
        {
            has_rows(&maintained.predicate) || has_rows(&trigger.predicate)
        } else if let crate::Literal::Allen { left, right, .. } = literal {
            has_rows(&left.predicate) || has_rows(&right.predicate)
        } else {
            false
        }
    })
}

fn evaluate_single_positive_semi_naive(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    prev_delta: &std::collections::BTreeMap<String, FactStore>,
    delta_body_index: usize,
) -> Result<RuleBindings, RuleOutcome> {
    let crate::Literal::Positive(atom) = &rule.body[delta_body_index] else {
        return Err(RuleOutcome::Stable);
    };
    let Some(delta_store) = prev_delta.get(&atom.predicate) else {
        return Err(RuleOutcome::Stable);
    };
    let binding_limit = evaluation.budget.limits.max_result_rows;
    let empty = Binding::new();
    let mut bindings = Vec::with_capacity(delta_store.rows.len().min(binding_limit));
    for (terms, data) in &delta_store.rows {
        if terms.len() != atom.terms.len() {
            continue;
        }
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if let Some(extended) = unify(atom, terms, &empty, data) {
            push_extended_binding(
                &mut bindings,
                extended,
                binding_limit,
                &mut evaluation.budget,
            )?;
        }
    }
    if bindings.is_empty() {
        return Err(RuleOutcome::Stable);
    }
    for literal in &rule.body {
        match literal {
            crate::Literal::Compare { op, left, right } => {
                bindings = filter_compare_bindings(evaluation, bindings, *op, left, right)?;
            }
            crate::Literal::Negative(neg_atom) => {
                bindings = filter_negative_bindings(evaluation, bindings, neg_atom)?;
            }
            _ => {}
        }
        if bindings.is_empty() {
            return Err(RuleOutcome::Stable);
        }
    }
    Ok(bindings)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RuleOutcome {
    Changed,
    Stable,
    Skipped,
}

struct AggregateSpec {
    function: crate::AggregateFunction,
    input: crate::Term,
    output: String,
}

fn kernel_coverage(status: crate::CoverageStatus) -> mneme_kernel::completeness::Coverage {
    if status == crate::CoverageStatus::Complete {
        mneme_kernel::completeness::Coverage::Complete
    } else if status == crate::CoverageStatus::Incomplete {
        mneme_kernel::completeness::Coverage::Incomplete
    } else {
        mneme_kernel::completeness::Coverage::Unknown
    }
}

fn evaluate_rule(evaluation: &mut Evaluation<'_>, rule: &crate::Rule) -> RuleOutcome {
    let Some(body_coverage) = rule_body_coverage(evaluation, rule) else {
        return RuleOutcome::Skipped;
    };
    let aggregate = rule.body.iter().find_map(|literal| {
        if let crate::Literal::Aggregate {
            function,
            input,
            output,
        } = literal
        {
            Some(AggregateSpec {
                function: *function,
                input: input.clone(),
                output: output.clone(),
            })
        } else {
            None
        }
    });
    let has_negative = rule
        .body
        .iter()
        .any(|literal| matches!(literal, crate::Literal::Negative(_)));
    if (aggregate.is_some() || has_negative)
        && !mneme_kernel::admission::non_monotonic_rule_admissible(body_coverage)
    {
        return RuleOutcome::Skipped;
    }
    let positive_count = rule
        .body
        .iter()
        .filter(|literal| matches!(literal, crate::Literal::Positive(_)))
        .count();
    let has_temporal = rule_has_temporal_literals(rule);
    let bindings = match if positive_count >= 2 && !has_temporal {
        crate::freejoin::evaluate_free_join_body(evaluation, rule)
    } else {
        evaluate_planned_body(evaluation, rule)
    } {
        Ok(bindings) => bindings,
        Err(outcome) => return outcome,
    };
    if let Some(aggregate) = aggregate {
        return evaluate_aggregate_rule(evaluation, rule, &aggregate, &bindings);
    }
    evaluate_ordinary_rule(evaluation, rule, &bindings)
}

fn evaluate_planned_body(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
) -> Result<RuleBindings, RuleOutcome> {
    let plan = plan_rule_body(rule, &evaluation.facts);
    let mut bindings = execute_plan(evaluation, rule, &plan)?;
    if plan.positive_reordered && bindings.len() > 1 {
        sort_bindings_by_written_order(rule, &mut bindings);
    }
    Ok(bindings)
}

pub(super) type RuleBindings = Vec<Binding>;

#[derive(Clone, Debug)]
enum PlanStep {
    Positive {
        body_index: usize,
        bound_cols: Vec<usize>,
    },
    Temporal {
        body_index: usize,
    },
    Negative {
        body_index: usize,
    },
    Compare {
        body_index: usize,
    },
}

struct RulePlan {
    steps: Vec<PlanStep>,
    positive_reordered: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IndexState {
    Ready,
    Empty,
}

fn rule_body_coverage(
    evaluation: &Evaluation<'_>,
    rule: &crate::Rule,
) -> Option<mneme_kernel::completeness::Coverage> {
    let mut combined = mneme_kernel::completeness::Coverage::Complete;
    for literal in &rule.body {
        match literal {
            crate::Literal::Positive(atom)
            | crate::Literal::Negative(atom)
            | crate::Literal::DiamondMinus { atom, .. }
            | crate::Literal::BoxMinus { atom, .. } => {
                combined = mneme_kernel::completeness::combine_coverage(
                    combined,
                    kernel_coverage(evaluation.coverage_status(&atom.predicate)),
                );
            }
            crate::Literal::Since {
                maintained,
                trigger,
                ..
            } => {
                combined = mneme_kernel::completeness::combine_coverage(
                    combined,
                    kernel_coverage(evaluation.coverage_status(&maintained.predicate)),
                );
                combined = mneme_kernel::completeness::combine_coverage(
                    combined,
                    kernel_coverage(evaluation.coverage_status(&trigger.predicate)),
                );
            }
            crate::Literal::Allen { left, right, .. } => {
                combined = mneme_kernel::completeness::combine_coverage(
                    combined,
                    kernel_coverage(evaluation.coverage_status(&left.predicate)),
                );
                combined = mneme_kernel::completeness::combine_coverage(
                    combined,
                    kernel_coverage(evaluation.coverage_status(&right.predicate)),
                );
            }
            crate::Literal::Aggregate { .. } | crate::Literal::Compare { .. } => {}
            crate::Literal::Forbidden(_) => return None,
        }
    }
    Some(combined)
}

fn extend_atom_vars(atom: &crate::Atom, bound_vars: &mut std::collections::BTreeSet<String>) {
    for term in &atom.terms {
        if let crate::Term::Variable(name) = term {
            bound_vars.insert(name.clone());
        }
    }
}

fn is_temporal_literal(literal: &crate::Literal) -> bool {
    matches!(
        literal,
        crate::Literal::DiamondMinus { .. }
            | crate::Literal::BoxMinus { .. }
            | crate::Literal::Since { .. }
            | crate::Literal::Allen { .. }
    )
}

/// Plan body execution greedily: run ready comparisons/negations as soon as
/// their variables are bound, and pick the most-bound, smallest-extent positive
/// atom next with written order as the stable tie-breaker.
fn plan_rule_body(
    rule: &crate::Rule,
    facts: &std::collections::BTreeMap<String, FactStore>,
) -> RulePlan {
    let written_positives = rule
        .body
        .iter()
        .enumerate()
        .filter_map(|(index, literal)| match literal {
            crate::Literal::Positive(_) => Some(index),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut remaining = rule
        .body
        .iter()
        .enumerate()
        .filter_map(|(index, literal)| match literal {
            crate::Literal::Aggregate { .. } | crate::Literal::Forbidden(_) => None,
            _ => Some(index),
        })
        .collect::<Vec<_>>();
    let mut bound_vars = std::collections::BTreeSet::new();
    let mut steps = Vec::with_capacity(remaining.len());
    let mut planned_positives = Vec::with_capacity(written_positives.len());

    while !remaining.is_empty() {
        if let Some(pos) = remaining.iter().position(|&idx| {
            matches!(rule.body[idx], crate::Literal::Compare { .. })
                && literal_all_vars_bound(&rule.body[idx], &bound_vars)
        }) {
            let body_index = remaining.remove(pos);
            steps.push(PlanStep::Compare { body_index });
            continue;
        }
        if let Some(pos) = remaining.iter().position(|&idx| {
            matches!(rule.body[idx], crate::Literal::Negative(_))
                && literal_all_vars_bound(&rule.body[idx], &bound_vars)
        }) {
            let body_index = remaining.remove(pos);
            steps.push(PlanStep::Negative { body_index });
            continue;
        }
        if let Some((pos, body_index, bound_cols)) =
            select_next_positive(&rule.body, &remaining, &bound_vars, facts)
        {
            remaining.remove(pos);
            if let crate::Literal::Positive(atom) = &rule.body[body_index] {
                extend_atom_vars(atom, &mut bound_vars);
            }
            planned_positives.push(body_index);
            steps.push(PlanStep::Positive {
                body_index,
                bound_cols,
            });
            continue;
        }
        if let Some(pos) = remaining
            .iter()
            .position(|&idx| is_temporal_literal(&rule.body[idx]))
        {
            let body_index = remaining.remove(pos);
            extend_temporal_literal_vars(&rule.body[body_index], &mut bound_vars);
            steps.push(PlanStep::Temporal { body_index });
            continue;
        }
        // Defensive tail: only reached if an unvalidated body has non-positive
        // literals whose variables were never positively bound.
        for body_index in remaining.drain(..) {
            match rule.body[body_index] {
                crate::Literal::Negative(_) => steps.push(PlanStep::Negative { body_index }),
                crate::Literal::Compare { .. } => steps.push(PlanStep::Compare { body_index }),
                _ => {}
            }
        }
    }

    RulePlan {
        steps,
        positive_reordered: planned_positives != written_positives,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PositiveScore {
    is_non_empty: bool,
    has_unbound_vars: bool,
    is_unconnected: bool,
    bound_positions: std::cmp::Reverse<usize>,
    unbound_distinct: usize,
    extent: usize,
    body_index: usize,
}

struct PositiveCandidate {
    score: PositiveScore,
    pos: usize,
    body_index: usize,
    bound_cols: Vec<usize>,
}

fn select_next_positive(
    body: &[crate::Literal],
    remaining: &[usize],
    bound_vars: &std::collections::BTreeSet<String>,
    facts: &std::collections::BTreeMap<String, FactStore>,
) -> Option<(usize, usize, Vec<usize>)> {
    let mut best: Option<PositiveCandidate> = None;
    for (pos, &body_index) in remaining.iter().enumerate() {
        let crate::Literal::Positive(atom) = &body[body_index] else {
            continue;
        };
        let extent = facts
            .get(&atom.predicate)
            .map_or(0, |store| store.rows.len());
        let bound_cols = bound_columns(atom, bound_vars);
        let bound_positions = bound_cols.len();
        let mut unbound_vars = std::collections::BTreeSet::new();
        let mut has_bound_var = false;
        for term in &atom.terms {
            if let crate::Term::Variable(name) = term {
                if bound_vars.contains(name) {
                    has_bound_var = true;
                } else {
                    unbound_vars.insert(name.as_str());
                }
            }
        }
        let unbound_distinct = unbound_vars.len();
        let score = PositiveScore {
            is_non_empty: extent > 0,
            has_unbound_vars: unbound_distinct > 0,
            is_unconnected: !bound_vars.is_empty() && !has_bound_var,
            bound_positions: std::cmp::Reverse(bound_positions),
            unbound_distinct,
            extent,
            body_index,
        };
        if best
            .as_ref()
            .is_none_or(|candidate| score < candidate.score)
        {
            best = Some(PositiveCandidate {
                score,
                pos,
                body_index,
                bound_cols,
            });
        }
    }
    best.map(|candidate| (candidate.pos, candidate.body_index, candidate.bound_cols))
}

fn extend_temporal_literal_vars(
    literal: &crate::Literal,
    bound_vars: &mut std::collections::BTreeSet<String>,
) {
    match literal {
        crate::Literal::DiamondMinus { atom, .. } | crate::Literal::BoxMinus { atom, .. } => {
            extend_atom_vars(atom, bound_vars);
        }
        crate::Literal::Since {
            maintained,
            trigger,
            ..
        } => {
            extend_atom_vars(trigger, bound_vars);
            extend_atom_vars(maintained, bound_vars);
        }
        crate::Literal::Allen { left, right, .. } => {
            extend_atom_vars(left, bound_vars);
            extend_atom_vars(right, bound_vars);
        }
        _ => {}
    }
}

fn bound_columns(
    atom: &crate::Atom,
    bound_vars: &std::collections::BTreeSet<String>,
) -> Vec<usize> {
    atom.terms
        .iter()
        .enumerate()
        .filter_map(|(index, term)| term_is_bound(term, bound_vars).then_some(index))
        .collect()
}

fn literal_all_vars_bound(
    literal: &crate::Literal,
    bound_vars: &std::collections::BTreeSet<String>,
) -> bool {
    match literal {
        crate::Literal::Positive(atom)
        | crate::Literal::Negative(atom)
        | crate::Literal::DiamondMinus { atom, .. }
        | crate::Literal::BoxMinus { atom, .. } => atom
            .terms
            .iter()
            .all(|term| term_is_bound(term, bound_vars)),
        crate::Literal::Since {
            maintained,
            trigger,
            ..
        } => {
            maintained
                .terms
                .iter()
                .all(|term| term_is_bound(term, bound_vars))
                && trigger
                    .terms
                    .iter()
                    .all(|term| term_is_bound(term, bound_vars))
        }
        crate::Literal::Allen { left, right, .. } => {
            left.terms
                .iter()
                .all(|term| term_is_bound(term, bound_vars))
                && right
                    .terms
                    .iter()
                    .all(|term| term_is_bound(term, bound_vars))
        }
        crate::Literal::Compare { left, right, .. } => {
            term_is_bound(left, bound_vars) && term_is_bound(right, bound_vars)
        }
        crate::Literal::Aggregate { .. } | crate::Literal::Forbidden(_) => false,
    }
}

fn term_is_bound(term: &crate::Term, bound_vars: &std::collections::BTreeSet<String>) -> bool {
    if let crate::Term::Variable(name) = term {
        bound_vars.contains(name)
    } else {
        true
    }
}

fn filter_negative_bindings(
    evaluation: &mut Evaluation<'_>,
    bindings: RuleBindings,
    atom: &crate::Atom,
) -> Result<RuleBindings, RuleOutcome> {
    if !mneme_kernel::admission::non_monotonic_rule_admissible(kernel_coverage(
        evaluation.coverage_status(&atom.predicate),
    )) {
        return Err(RuleOutcome::Skipped);
    }
    let mut kept = Vec::with_capacity(bindings.len());
    for binding in bindings {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if !matches_atom(evaluation, atom, &binding)? {
            kept.push(binding);
        }
    }
    Ok(kept)
}

fn filter_compare_bindings(
    evaluation: &mut Evaluation<'_>,
    bindings: RuleBindings,
    op: crate::CompareOp,
    left: &crate::Term,
    right: &crate::Term,
) -> Result<RuleBindings, RuleOutcome> {
    let mut kept = Vec::with_capacity(bindings.len());
    for binding in bindings {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        let is_kept = match (term_value(left, &binding), term_value(right, &binding)) {
            (Some(lhs), Some(rhs)) => compare_values(op, &lhs, &rhs),
            _ => false,
        };
        if is_kept {
            kept.push(binding);
        }
    }
    Ok(kept)
}

fn execute_plan(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    plan: &RulePlan,
) -> Result<RuleBindings, RuleOutcome> {
    let mut bindings = vec![Binding::new()];
    for step in &plan.steps {
        match step {
            PlanStep::Positive {
                body_index,
                bound_cols,
            } => {
                let crate::Literal::Positive(atom) = &rule.body[*body_index] else {
                    continue;
                };
                let Ok(cost) = u64::try_from(bindings.len()) else {
                    return Err(RuleOutcome::Skipped);
                };
                if !evaluation.budget.charge(cost) {
                    return Err(RuleOutcome::Skipped);
                }
                bindings = join_indexed(evaluation, &bindings, atom, bound_cols)?;
            }
            PlanStep::Temporal { body_index } => {
                let Ok(cost) = u64::try_from(bindings.len()) else {
                    return Err(RuleOutcome::Skipped);
                };
                if !evaluation.budget.charge(cost) {
                    return Err(RuleOutcome::Skipped);
                }
                bindings = execute_temporal_step(evaluation, &bindings, &rule.body[*body_index])?;
            }
            PlanStep::Negative { body_index } => {
                let crate::Literal::Negative(atom) = &rule.body[*body_index] else {
                    continue;
                };
                bindings = filter_negative_bindings(evaluation, bindings, atom)?;
            }
            PlanStep::Compare { body_index } => {
                let crate::Literal::Compare { op, left, right } = &rule.body[*body_index] else {
                    continue;
                };
                bindings = filter_compare_bindings(evaluation, bindings, *op, left, right)?;
            }
        }
        if bindings.is_empty() {
            return Err(RuleOutcome::Stable);
        }
    }
    Ok(bindings)
}

fn bound_columns_from_bindings(atom: &crate::Atom, bindings: &[Binding]) -> Vec<usize> {
    let Some(sample) = bindings.first() else {
        return Vec::new();
    };
    atom.terms
        .iter()
        .enumerate()
        .filter_map(|(index, term)| {
            let is_bound = if let crate::Term::Variable(name) = term {
                sample.contains_key(name)
            } else {
                true
            };
            is_bound.then_some(index)
        })
        .collect()
}

fn execute_temporal_step(
    evaluation: &mut Evaluation<'_>,
    bindings: &[Binding],
    literal: &crate::Literal,
) -> Result<RuleBindings, RuleOutcome> {
    match literal {
        crate::Literal::DiamondMinus { atom, .. } | crate::Literal::BoxMinus { atom, .. } => {
            let bound_cols = bound_columns_from_bindings(atom, bindings);
            join_indexed(evaluation, bindings, atom, &bound_cols)
        }
        crate::Literal::Since {
            maintained,
            trigger,
            lower_ns,
            ..
        } => {
            let trigger_cols = bound_columns_from_bindings(trigger, bindings);
            let after_trigger = join_indexed(evaluation, bindings, trigger, &trigger_cols)?;
            if after_trigger.is_empty() {
                return Ok(Vec::new());
            }
            let is_maintained_all_bound = after_trigger.first().is_some_and(|sample| {
                maintained.terms.iter().all(|term| {
                    if let crate::Term::Variable(name) = term {
                        sample.contains_key(name)
                    } else {
                        true
                    }
                })
            });
            if *lower_ns == 0 && is_maintained_all_bound {
                // When lower_ns == 0 and all variables of `maintained` are already
                // bound by `trigger`, `Empty S_[0, u] trigger = trigger` still holds.
                Ok(after_trigger)
            } else {
                let maintained_cols = bound_columns_from_bindings(maintained, &after_trigger);
                join_indexed(evaluation, &after_trigger, maintained, &maintained_cols)
            }
        }
        crate::Literal::Allen { left, right, .. } => {
            let left_cols = bound_columns_from_bindings(left, bindings);
            let after_left = join_indexed(evaluation, bindings, left, &left_cols)?;
            if after_left.is_empty() {
                return Ok(Vec::new());
            }
            let right_cols = bound_columns_from_bindings(right, &after_left);
            join_indexed(evaluation, &after_left, right, &right_cols)
        }
        _ => Ok(bindings.to_vec()),
    }
}

pub(super) fn sort_bindings_by_written_order(rule: &crate::Rule, bindings: &mut [Binding]) {
    let written_positives = rule
        .body
        .iter()
        .filter_map(|literal| match literal {
            crate::Literal::Positive(atom) => Some(atom),
            _ => None,
        })
        .collect::<Vec<_>>();
    bindings.sort_by(|left, right| compare_bindings_by_atoms(&written_positives, left, right));
}

fn compare_bindings_by_atoms(
    atoms: &[&crate::Atom],
    left: &Binding,
    right: &Binding,
) -> std::cmp::Ordering {
    for atom in atoms {
        for term in &atom.terms {
            let left_val = term_value_ref(term, left);
            let right_val = term_value_ref(term, right);
            let ord = left_val.cmp(&right_val);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
    }
    std::cmp::Ordering::Equal
}

fn evaluate_aggregate_rule(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    aggregate: &AggregateSpec,
    bindings: &RuleBindings,
) -> RuleOutcome {
    assert!(!rule.head.predicate.is_empty());
    debug_assert!(bindings.len() < usize::MAX);
    // Filter out bindings whose premises have an empty sequenced temporal
    // intersection before grouping, so disjoint intervals never enter COUNT/SUM.
    let mut valid_bindings = Vec::with_capacity(bindings.len());
    for binding in bindings {
        if !evaluation.budget.is_active() {
            return RuleOutcome::Skipped;
        }
        let support_ctx = derivation::SupportContext {
            context: evaluation.context,
            facts: &evaluation.facts,
            negation_oracle: evaluation.negation_oracle,
            negation_semantics: evaluation.negation_semantics,
            coverage: &evaluation.coverage,
            participating_vaults: &evaluation.participating_vaults,
        };
        if derivation::premises_for_binding(rule, &support_ctx, &mut evaluation.budget, binding)
            .is_some()
        {
            valid_bindings.push(binding.clone());
        }
    }
    if valid_bindings.is_empty() {
        return RuleOutcome::Stable;
    }
    let grouped = match aggregate_rows(&rule.head, aggregate, &valid_bindings) {
        Ok(grouped) => grouped,
        Err(reason) => return fail_relation(evaluation, &rule.head.predicate, reason),
    };
    let mut is_changed = false;
    for aggregate_row in grouped {
        if !evaluation.budget.is_active() {
            break;
        }
        let support_ctx = derivation::SupportContext {
            context: evaluation.context,
            facts: &evaluation.facts,
            negation_oracle: evaluation.negation_oracle,
            negation_semantics: evaluation.negation_semantics,
            coverage: &evaluation.coverage,
            participating_vaults: &evaluation.participating_vaults,
        };
        let Some(contents) = derivation::aggregate_support(
            rule,
            &support_ctx,
            &mut evaluation.budget,
            &valid_bindings,
            &aggregate_row,
        ) else {
            if !evaluation.budget.is_active() {
                break;
            }
            continue;
        };
        if !contents.epistemic.is_active() {
            continue;
        }
        if add_fact(evaluation, &rule.head.predicate, contents) {
            is_changed = true;
        }
    }
    if is_changed {
        RuleOutcome::Changed
    } else {
        RuleOutcome::Stable
    }
}

fn evaluate_ordinary_rule(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    bindings: &RuleBindings,
) -> RuleOutcome {
    assert!(!rule.head.predicate.is_empty());
    debug_assert!(bindings.len() < usize::MAX);
    let mut is_changed = false;
    for binding in bindings {
        if !evaluation.budget.is_active() {
            break;
        }
        let initial_terms = if rule.actions.is_empty() {
            let Some(terms) = head_terms(&rule.head, binding) else {
                return fail_relation(
                    evaluation,
                    &rule.head.predicate,
                    "rule head has an unbound variable",
                );
            };
            terms
        } else {
            vec![mneme_core::Value::Boolean(false); rule.head.terms.len()]
        };
        let support_ctx = derivation::SupportContext {
            context: evaluation.context,
            facts: &evaluation.facts,
            negation_oracle: evaluation.negation_oracle,
            negation_semantics: evaluation.negation_semantics,
            coverage: &evaluation.coverage,
            participating_vaults: &evaluation.participating_vaults,
        };
        let Some(contents) = derivation::instantiated_support(
            rule,
            &support_ctx,
            &mut evaluation.budget,
            binding,
            initial_terms,
        ) else {
            if !evaluation.budget.is_active() {
                break;
            }
            continue;
        };
        if !contents.epistemic.is_active() {
            continue;
        }
        if rule.actions.is_empty() {
            is_changed |=
                !rule.is_union_only() && add_fact(evaluation, &rule.head.predicate, contents);
        } else {
            let Some(action_changed) =
                apply_actions_and_materialize(evaluation, rule, binding, contents)
            else {
                return fail_relation(
                    evaluation,
                    &rule.head.predicate,
                    "rule head has an unbound variable",
                );
            };
            is_changed |= action_changed;
        }
    }
    if is_changed {
        RuleOutcome::Changed
    } else {
        RuleOutcome::Stable
    }
}

fn collect_action_evidence(
    facts: &std::collections::BTreeMap<String, FactStore>,
    context: &crate::BuildContext,
    rule: &crate::Rule,
    contents: &FactContents,
) -> crate::egraph::ActionEvidence {
    let mut canonical_roots = contents.canonical_roots.clone();
    let mut sources = contents.sources.clone();
    let mut vaults = contents.vaults.clone();
    let mut has_derived_premise = false;
    for premise in &contents.support.premises {
        if premise.absent {
            continue;
        }
        canonical_roots.extend(premise.canonical_roots.iter().copied());
        sources.extend(premise.sources.iter().copied());
        vaults.extend(premise.vaults.iter().cloned());
        if let Some(data) = facts
            .get(&premise.predicate)
            .and_then(|store| store.rows.get(&premise.terms))
        {
            canonical_roots.extend(data.canonical_roots.iter().copied());
            sources.extend(data.sources.iter().copied());
            vaults.extend(data.vaults.iter().cloned());
            if data.origin == crate::NodeOrigin::Derived {
                has_derived_premise = true;
            }
        }
    }
    if has_derived_premise {
        let unbounded = crate::Limits {
            max_work: u64::MAX,
            max_time_ms: u128::MAX,
            ..crate::Limits::default()
        };
        let mut meter = crate::lineage::ReadMeter::new(&unbounded, || false);
        if let Ok(closure) =
            crate::lineage::premises_closure(facts, &contents.support.premises, &mut meter)
        {
            canonical_roots.extend(closure.roots);
            sources.extend(closure.sources);
        }
    }
    crate::egraph::ActionEvidence {
        rule_id: rule.id.clone(),
        canonical_roots,
        sources,
        vaults,
        validity: contents.validity.clone(),
        scope: Some(context.scope.clone()),
    }
}

fn apply_actions_and_materialize(
    evaluation: &mut Evaluation<'_>,
    rule: &crate::Rule,
    binding: &Binding,
    mut contents: FactContents,
) -> Option<bool> {
    let evidence = collect_action_evidence(&evaluation.facts, evaluation.context, rule, &contents);
    let step = crate::egraph::apply_rule_actions_step(crate::egraph::ActionStepInput {
        eclasses: std::mem::take(&mut evaluation.eclasses),
        rule,
        binding,
        epistemic: contents.epistemic,
        evidence: Some(evidence),
        max_unions: evaluation.egraph_config.max_unions,
        remaining_steps: evaluation.budget.remaining_steps(),
    });
    evaluation.eclasses = step.eclasses;
    if step.steps > 0 && !evaluation.budget.charge(step.steps) {
        return Some(false);
    }
    if step.is_budget_exhausted {
        evaluation.budget.stop(crate::ExecutionStatus::Timeout);
        return Some(false);
    }
    if step.is_union_limit_hit {
        evaluation.budget.stop(crate::ExecutionStatus::Partial);
        return Some(false);
    }
    let mut is_changed = step.is_merged;
    if !rule.is_union_only() {
        let terms = head_terms(&rule.head, &step.binding)?;
        contents.terms = terms;
        contents.epistemic = step.head_epistemic;
        contents.support.epistemic = step.head_epistemic;
        is_changed |= add_fact(evaluation, &rule.head.predicate, contents);
    }
    Some(is_changed)
}

fn fail_relation(
    evaluation: &mut Evaluation<'_>,
    predicate: &str,
    reason: &'static str,
) -> RuleOutcome {
    evaluation.mark_incomplete(predicate, reason);
    RuleOutcome::Skipped
}

fn project_key(terms: &[mneme_core::Value], cols: &[usize]) -> Vec<mneme_core::Value> {
    let mut key = Vec::with_capacity(cols.len());
    for &col in cols {
        if let Some(value) = terms.get(col) {
            key.push(value.clone());
        }
    }
    key
}

fn fill_probe_key(
    atom: &crate::Atom,
    cols: &[usize],
    binding: &Binding,
    probe_key: &mut Vec<mneme_core::Value>,
) -> bool {
    probe_key.clear();
    for &col in cols {
        let Some(value) = atom
            .terms
            .get(col)
            .and_then(|term| term_value(term, binding))
        else {
            return false;
        };
        probe_key.push(value);
    }
    true
}

fn ensure_column_index(
    evaluation: &mut Evaluation<'_>,
    predicate: &str,
    arity: usize,
    bound_cols: &[usize],
) -> Result<IndexState, RuleOutcome> {
    assert!(!predicate.is_empty());
    assert!(!bound_cols.is_empty());
    let Some(store) = evaluation.facts.get(predicate) else {
        return Ok(IndexState::Empty);
    };
    if store.rows.is_empty() {
        return Ok(IndexState::Empty);
    }
    let index_key = (arity, bound_cols.to_vec());
    if store.indexes.contains_key(&index_key) {
        return Ok(IndexState::Ready);
    }
    let mut index = FactColumnIndex::default();
    for (terms, data) in &store.rows {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if terms.len() != arity || !data.is_active() {
            continue;
        }
        let key = project_key(terms, bound_cols);
        index.buckets.entry(key).or_default().push(terms.clone());
    }
    if let Some(store_mut) = evaluation.facts.get_mut(predicate) {
        store_mut.indexes.insert(index_key, index);
    }
    Ok(IndexState::Ready)
}

pub(super) fn push_extended_binding(
    output: &mut RuleBindings,
    extended: Binding,
    max_bindings: usize,
    budget: &mut Budget<'_>,
) -> Result<(), RuleOutcome> {
    if output.len() >= max_bindings {
        // Intermediate bindings are bounded like result rows so a
        // cross product cannot exhaust memory inside one join.
        budget.stop(crate::ExecutionStatus::Partial);
        return Err(RuleOutcome::Skipped);
    }
    output.push(extended);
    Ok(())
}

fn join_indexed(
    evaluation: &mut Evaluation<'_>,
    bindings: &[Binding],
    atom: &crate::Atom,
    bound_cols: &[usize],
) -> Result<RuleBindings, RuleOutcome> {
    let arity = atom.terms.len();
    let has_rows = evaluation
        .facts
        .get(&atom.predicate)
        .is_some_and(|store| !store.rows.is_empty());
    if !has_rows {
        return Ok(Vec::new());
    }
    if bound_cols.is_empty() {
        return join_full_scan(evaluation, bindings, atom);
    }
    if bound_cols.len() == arity {
        return join_all_bound(evaluation, bindings, atom);
    }
    join_by_column_index(evaluation, bindings, atom, bound_cols)
}

fn join_full_scan(
    evaluation: &mut Evaluation<'_>,
    bindings: &[Binding],
    atom: &crate::Atom,
) -> Result<RuleBindings, RuleOutcome> {
    let arity = atom.terms.len();
    let binding_limit = evaluation.budget.limits.max_result_rows;
    let mut output = Vec::with_capacity(bindings.len().min(binding_limit));
    let Some(store) = evaluation.facts.get(&atom.predicate) else {
        return Ok(Vec::new());
    };
    for binding in bindings {
        for (terms, data) in &store.rows {
            if terms.len() != arity {
                continue;
            }
            if !evaluation.budget.charge(1) {
                return Err(RuleOutcome::Skipped);
            }
            if let Some(extended) = unify(atom, terms, binding, data) {
                push_extended_binding(
                    &mut output,
                    extended,
                    binding_limit,
                    &mut evaluation.budget,
                )?;
            }
        }
    }
    Ok(output)
}

fn join_all_bound(
    evaluation: &mut Evaluation<'_>,
    bindings: &[Binding],
    atom: &crate::Atom,
) -> Result<RuleBindings, RuleOutcome> {
    assert!(!atom.predicate.is_empty());
    debug_assert!(bindings.len() < usize::MAX);
    let arity = atom.terms.len();
    let binding_limit = evaluation.budget.limits.max_result_rows;
    let mut output = Vec::with_capacity(bindings.len().min(binding_limit));
    let Some(store) = evaluation.facts.get(&atom.predicate) else {
        return Ok(Vec::new());
    };
    let mut probe_key = Vec::with_capacity(arity);
    for binding in bindings {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        probe_key.clear();
        let mut is_complete_key = true;
        for term in &atom.terms {
            match term_value(term, binding) {
                Some(value) => probe_key.push(value),
                None => {
                    is_complete_key = false;
                    break;
                }
            }
        }
        if !is_complete_key {
            continue;
        }
        if let Some(data) = store.rows.get(&probe_key)
            && data.is_active()
        {
            push_extended_binding(
                &mut output,
                binding.clone(),
                binding_limit,
                &mut evaluation.budget,
            )?;
        }
    }
    Ok(output)
}

fn join_by_column_index(
    evaluation: &mut Evaluation<'_>,
    bindings: &[Binding],
    atom: &crate::Atom,
    bound_cols: &[usize],
) -> Result<RuleBindings, RuleOutcome> {
    let arity = atom.terms.len();
    let binding_limit = evaluation.budget.limits.max_result_rows;
    let mut output = Vec::with_capacity(bindings.len().min(binding_limit));
    if ensure_column_index(evaluation, &atom.predicate, arity, bound_cols)? == IndexState::Empty {
        return Ok(Vec::new());
    }
    let index_key = (arity, bound_cols.to_vec());
    let Some(store) = evaluation.facts.get(&atom.predicate) else {
        return Ok(Vec::new());
    };
    let Some(index) = store.indexes.get(&index_key) else {
        return Ok(Vec::new());
    };
    let mut probe_key = Vec::with_capacity(bound_cols.len());
    for binding in bindings {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if !fill_probe_key(atom, bound_cols, binding, &mut probe_key) {
            continue;
        }
        let Some(matching_keys) = index.buckets.get(&probe_key) else {
            continue;
        };
        for terms in matching_keys {
            if !evaluation.budget.charge(1) {
                return Err(RuleOutcome::Skipped);
            }
            let Some(data) = store.rows.get(terms) else {
                continue;
            };
            if let Some(extended) = unify(atom, terms, binding, data) {
                push_extended_binding(
                    &mut output,
                    extended,
                    binding_limit,
                    &mut evaluation.budget,
                )?;
            }
        }
    }
    Ok(output)
}

pub(super) fn fact_blocks_negation(
    data: &crate::FactData,
    semantics: crate::NegationSemantics,
) -> bool {
    if !data.is_active() {
        return false;
    }
    if semantics == crate::NegationSemantics::Kleene {
        data.epistemic.kleene_negation_blocks()
    } else {
        data.epistemic.negation_blocks()
    }
}

pub(super) fn matches_atom(
    evaluation: &mut Evaluation<'_>,
    atom: &crate::Atom,
    binding: &Binding,
) -> Result<bool, RuleOutcome> {
    assert!(!atom.predicate.is_empty());
    debug_assert!(binding.len() < usize::MAX);
    let arity = atom.terms.len();
    let negation_semantics = evaluation.negation_semantics;
    let has_rows = evaluation
        .negation_oracle
        .unwrap_or(&evaluation.facts)
        .get(&atom.predicate)
        .is_some_and(|store| !store.rows.is_empty());
    if !has_rows {
        return Ok(false);
    }
    let mut ground_key = Vec::with_capacity(arity);
    let mut is_all_ground = true;
    for term in &atom.terms {
        match term_value(term, binding) {
            Some(value) => ground_key.push(value),
            None => {
                is_all_ground = false;
                break;
            }
        }
    }
    if is_all_ground {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        let is_matched = evaluation
            .negation_oracle
            .unwrap_or(&evaluation.facts)
            .get(&atom.predicate)
            .and_then(|store| store.rows.get(&ground_key))
            .is_some_and(|data| fact_blocks_negation(data, negation_semantics));
        return Ok(is_matched);
    }

    let bound_cols = atom
        .terms
        .iter()
        .enumerate()
        .filter_map(|(index, term)| term_value_ref(term, binding).map(|_| index))
        .collect::<Vec<_>>();
    if evaluation.negation_oracle.is_none() && !bound_cols.is_empty() {
        return matches_atom_indexed(evaluation, atom, binding, &bound_cols);
    }

    let Some(store) = evaluation
        .negation_oracle
        .unwrap_or(&evaluation.facts)
        .get(&atom.predicate)
    else {
        return Ok(false);
    };
    for (terms, data) in &store.rows {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if fact_blocks_negation(data, negation_semantics)
            && terms.len() == arity
            && atom_matches_row(atom, terms, binding)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_atom_indexed(
    evaluation: &mut Evaluation<'_>,
    atom: &crate::Atom,
    binding: &Binding,
    bound_cols: &[usize],
) -> Result<bool, RuleOutcome> {
    assert!(!atom.predicate.is_empty());
    assert!(!bound_cols.is_empty());
    let arity = atom.terms.len();
    let negation_semantics = evaluation.negation_semantics;
    if ensure_column_index(evaluation, &atom.predicate, arity, bound_cols)? == IndexState::Empty {
        return Ok(false);
    }
    let index_key = (arity, bound_cols.to_vec());
    let Some(store) = evaluation.facts.get(&atom.predicate) else {
        return Ok(false);
    };
    let Some(index) = store.indexes.get(&index_key) else {
        return Ok(false);
    };
    if !evaluation.budget.charge(1) {
        return Err(RuleOutcome::Skipped);
    }
    let mut probe_key = Vec::with_capacity(bound_cols.len());
    if !fill_probe_key(atom, bound_cols, binding, &mut probe_key) {
        return Ok(false);
    }
    let Some(matching_keys) = index.buckets.get(&probe_key) else {
        return Ok(false);
    };
    for terms in matching_keys {
        if !evaluation.budget.charge(1) {
            return Err(RuleOutcome::Skipped);
        }
        if store
            .rows
            .get(terms)
            .is_some_and(|data| fact_blocks_negation(data, negation_semantics))
            && atom_matches_row(atom, terms, binding)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn atom_matches_row(atom: &crate::Atom, terms: &[mneme_core::Value], binding: &Binding) -> bool {
    terms.len() == atom.terms.len()
        && atom.terms.iter().zip(terms).all(|(term, value)| {
            if let crate::Term::Constant(expected) = term {
                expected == value
            } else if let crate::Term::Variable(name) = term {
                binding.get(name).is_none_or(|bound| bound == value)
            } else {
                false
            }
        })
}

fn unify(
    atom: &crate::Atom,
    terms: &[mneme_core::Value],
    binding: &Binding,
    data: &crate::FactData,
) -> Option<Binding> {
    assert!(!atom.predicate.is_empty());
    debug_assert_eq!(atom.terms.len(), terms.len());
    if !data.is_active() {
        return None;
    }
    let mut extended = binding.clone();
    for (term, value) in atom.terms.iter().zip(terms) {
        if let crate::Term::Constant(expected) = term {
            if expected != value {
                return None;
            }
        } else if let crate::Term::Variable(name) = term {
            if let Some(existing) = extended.get(name) {
                if existing != value {
                    return None;
                }
            } else {
                extended.insert(name.clone(), value.clone());
            }
        }
    }
    Some(extended)
}

pub(super) fn term_value(term: &crate::Term, binding: &Binding) -> Option<mneme_core::Value> {
    if let crate::Term::Constant(value) = term {
        Some(value.clone())
    } else if let crate::Term::Variable(name) = term {
        binding.get(name).cloned()
    } else {
        None
    }
}

fn term_value_ref<'a>(
    term: &'a crate::Term,
    binding: &'a Binding,
) -> Option<&'a mneme_core::Value> {
    if let crate::Term::Constant(value) = term {
        Some(value)
    } else if let crate::Term::Variable(name) = term {
        binding.get(name)
    } else {
        None
    }
}

pub(crate) fn compare_fact_values(
    op: crate::CompareOp,
    left: &mneme_core::Value,
    right: &mneme_core::Value,
) -> bool {
    compare_values(op, left, right)
}

pub(crate) fn compute_aggregate_value(
    function: crate::AggregateFunction,
    values: Vec<mneme_core::Value>,
) -> Result<mneme_core::Value, &'static str> {
    aggregate_value(function, values)
}

pub(super) fn compare_values(
    op: crate::CompareOp,
    left: &mneme_core::Value,
    right: &mneme_core::Value,
) -> bool {
    if op == crate::CompareOp::Eq {
        left == right
    } else if op == crate::CompareOp::Ne {
        left != right
    } else if op == crate::CompareOp::Lt {
        order_values(left, right) == std::cmp::Ordering::Less
    } else if op == crate::CompareOp::Le {
        order_values(left, right) != std::cmp::Ordering::Greater
    } else if op == crate::CompareOp::Gt {
        order_values(left, right) == std::cmp::Ordering::Greater
    } else {
        order_values(left, right) != std::cmp::Ordering::Less
    }
}

/// Order two values, numerically when both are numbers.
///
/// Preserves' total order ranks kinds before values, so `SignedInteger(1)` sorts
/// after `Double(1.5)` and `1 < 1.5` would be false. Comparisons and min/max in
/// this profile are numeric, so integers and doubles compare by value; every
/// other pair keeps the total order that makes the result deterministic.
fn order_values(left: &mneme_core::Value, right: &mneme_core::Value) -> std::cmp::Ordering {
    match compare_numeric(left, right) {
        Some(ordering) => ordering,
        None => left.cmp(right),
    }
}

/// Compare two numbers by value, including the integer/double pair.
///
/// A double is `significand × 2^exponent`, so an exact comparison against an
/// arbitrary-precision integer scales both sides to integers instead of
/// rounding either one. The integer type stays inferred from
/// [`mneme_core::Value::as_integer`], which keeps this crate free of a direct
/// `num-bigint` dependency.
fn compare_numeric(
    left: &mneme_core::Value,
    right: &mneme_core::Value,
) -> Option<std::cmp::Ordering> {
    if let (mneme_core::Value::SignedInteger(left), mneme_core::Value::SignedInteger(right)) =
        (left, right)
    {
        return Some(left.as_bigint().cmp(right.as_bigint()));
    }
    if let (mneme_core::Value::Double(left), mneme_core::Value::Double(right)) = (left, right) {
        return Some(left.value().total_cmp(&right.value()));
    }
    let (integer, double, is_reversed) = match (left, right) {
        (mneme_core::Value::SignedInteger(integer), mneme_core::Value::Double(double)) => {
            (integer.as_bigint(), double.value(), false)
        }
        (mneme_core::Value::Double(double), mneme_core::Value::SignedInteger(integer)) => {
            (integer.as_bigint(), double.value(), true)
        }
        _ => return None,
    };
    if double.is_nan() {
        return None;
    }
    let ordering = if double.is_infinite() {
        if double.is_sign_positive() {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    } else {
        let bits = double.to_bits();
        let is_negative = (bits >> 63) != 0;
        let exponent_bits = (bits >> 52) & 0x7ff;
        let fraction = bits & 0x000f_ffff_ffff_ffff;
        let (significand_bits, exponent) = if exponent_bits == 0 {
            (fraction, -1074_i64)
        } else {
            let Ok(exponent_bits) = i64::try_from(exponent_bits) else {
                return None;
            };
            (fraction | 0x0010_0000_0000_0000, exponent_bits - 1075)
        };
        let significand_value = mneme_core::Value::integer(significand_bits);
        let significand_integer = significand_value.as_integer()?;
        compare_scaled(
            integer,
            significand_integer.as_bigint(),
            is_negative,
            exponent,
        )?
    };
    Some(if is_reversed {
        ordering.reverse()
    } else {
        ordering
    })
}

/// Exactly compare an arbitrary-precision integer with `significand × 2^exponent`.
///
/// Generic over the integer type so this crate needs no direct dependency on the
/// big-integer crate: both operands come from
/// [`mneme_core::Value::as_integer`], and every operation used here is one that
/// arbitrary-precision integer implements.
fn compare_scaled<T>(
    integer: &T,
    significand: &T,
    is_negative: bool,
    exponent: i64,
) -> Option<std::cmp::Ordering>
where
    T: Clone + Ord + std::ops::Neg<Output = T>,
    for<'a> &'a T: std::ops::Shl<u64, Output = T>,
{
    let mut scaled = significand.clone();
    if is_negative {
        scaled = -scaled;
    }
    if exponent >= 0 {
        let Ok(shift) = u64::try_from(exponent) else {
            return None;
        };
        Some(integer.cmp(&((&scaled) << shift)))
    } else {
        let Ok(shift) = u64::try_from(-exponent) else {
            return None;
        };
        Some((integer << shift).cmp(&scaled))
    }
}

fn head_terms(head: &crate::Atom, binding: &Binding) -> Option<Vec<mneme_core::Value>> {
    head.terms
        .iter()
        .map(|term| term_value(term, binding))
        .collect()
}

#[derive(Clone, Debug)]
struct AggregateRow {
    head_terms: Vec<mneme_core::Value>,
    binding_indices: Vec<usize>,
}

fn aggregate_rows(
    head: &crate::Atom,
    aggregate: &AggregateSpec,
    bindings: &[Binding],
) -> Result<Vec<AggregateRow>, &'static str> {
    let group_variables = aggregate_group_variables(head, &aggregate.output);
    let groups = collect_aggregate_groups(&group_variables, &aggregate.input, bindings)?;
    let mut output_rows = Vec::with_capacity(groups.len());
    for (indices, values) in groups.into_values() {
        let value = aggregate_value(aggregate.function, values)?;
        let Some(first) = indices.first().and_then(|index| bindings.get(*index)) else {
            continue;
        };
        output_rows.push(aggregate_head_row(
            head,
            &aggregate.output,
            first,
            value,
            indices,
        )?);
    }
    Ok(output_rows)
}

fn aggregate_group_variables(
    head: &crate::Atom,
    output: &str,
) -> std::collections::BTreeSet<String> {
    head.terms
        .iter()
        .filter_map(|term| {
            if let crate::Term::Variable(name) = term {
                if name != output {
                    Some(name.clone())
                } else {
                    None
                }
            } else {
                None
            }
        })
        .collect()
}

type AggregateGroups =
    std::collections::BTreeMap<Vec<mneme_core::Value>, (Vec<usize>, Vec<mneme_core::Value>)>;

fn collect_aggregate_groups(
    group_variables: &std::collections::BTreeSet<String>,
    input: &crate::Term,
    bindings: &[Binding],
) -> Result<AggregateGroups, &'static str> {
    let mut groups: AggregateGroups = std::collections::BTreeMap::new();
    for (index, binding) in bindings.iter().enumerate() {
        let key = group_variables
            .iter()
            .map(|name| {
                binding
                    .get(name)
                    .cloned()
                    .ok_or("aggregate group variable is unbound")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let value = term_value(input, binding).ok_or("aggregate input is unbound")?;
        let entry = groups.entry(key).or_default();
        entry.0.push(index);
        entry.1.push(value);
    }
    Ok(groups)
}

fn aggregate_value(
    function: crate::AggregateFunction,
    values: Vec<mneme_core::Value>,
) -> Result<mneme_core::Value, &'static str> {
    if function == crate::AggregateFunction::Count {
        let count = i64::try_from(values.len()).map_err(|_| "aggregate count exceeds i64")?;
        Ok(mneme_core::Value::integer(count))
    } else if function == crate::AggregateFunction::Sum {
        aggregate_sum(&values)
    } else if function == crate::AggregateFunction::Min {
        values
            .into_iter()
            .min_by(order_values)
            .ok_or("aggregate group is empty")
    } else {
        values
            .into_iter()
            .max_by(order_values)
            .ok_or("aggregate group is empty")
    }
}

/// Add values in an arbitrary-precision integer.
///
/// Summing in a `u64` with saturation silently replaced a correct total with
/// `u64::MAX`; a value of another kind is a type error for this group only.
fn aggregate_sum(values: &[mneme_core::Value]) -> Result<mneme_core::Value, &'static str> {
    let mut iterator = values.iter();
    let Some(first) = iterator.next() else {
        return Ok(mneme_core::Value::integer(0_i64));
    };
    let first_integer = first
        .as_integer()
        .ok_or("sum aggregate requires integer values")?;
    let mut total = first_integer.as_bigint().clone();
    for value in iterator {
        let integer = value
            .as_integer()
            .ok_or("sum aggregate requires integer values")?;
        total += integer.as_bigint();
    }
    Ok(mneme_core::Value::integer(total))
}

fn aggregate_head_row(
    head: &crate::Atom,
    output: &str,
    first: &Binding,
    value: mneme_core::Value,
    indices: Vec<usize>,
) -> Result<AggregateRow, &'static str> {
    let head_terms = head
        .terms
        .iter()
        .map(|term| {
            if let crate::Term::Constant(value) = term {
                Some(value.clone())
            } else if let crate::Term::Variable(name) = term {
                if name == output {
                    Some(value.clone())
                } else {
                    first.get(name).cloned()
                }
            } else {
                None
            }
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("aggregate head variable is unbound")?;
    Ok(AggregateRow {
        head_terms,
        binding_indices: indices,
    })
}

pub(crate) fn compute_derived_coverage(
    bundle: &crate::RuleBundle,
    base_coverage: &std::collections::BTreeMap<String, crate::CoverageStatus>,
    coverage_reasons: &std::collections::BTreeMap<String, String>,
    budget_status: crate::ExecutionStatus,
) -> std::collections::BTreeMap<String, crate::CoverageStatus> {
    let heads = bundle
        .rules
        .iter()
        .map(|rule| rule.head.predicate.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut current = base_coverage.clone();
    let passes = heads.len().saturating_add(2);
    debug_assert!(passes >= 2);
    debug_assert!(current.len() >= base_coverage.len());
    for _ in 0..passes {
        let mut next = base_coverage.clone();
        for head in &heads {
            next.insert(
                head.clone(),
                head_coverage_from(bundle, &current, budget_status, head),
            );
        }
        // A relation that failed with a type or binding error stays incomplete
        // even when its inputs happen to be complete.
        for predicate in coverage_reasons.keys() {
            next.insert(predicate.clone(), crate::CoverageStatus::Incomplete);
        }
        if next == current {
            return current;
        }
        current = next;
    }
    current
}

pub(crate) fn update_derived_coverage(evaluation: &mut Evaluation<'_>) {
    evaluation.coverage = compute_derived_coverage(
        evaluation.bundle,
        &evaluation.base_coverage,
        &evaluation.coverage_reasons,
        evaluation.budget.status,
    );
}

fn is_predicate_complete(
    coverage: &std::collections::BTreeMap<String, crate::CoverageStatus>,
    predicate: &str,
) -> bool {
    coverage
        .get(predicate)
        .copied()
        .unwrap_or(crate::CoverageStatus::Unknown)
        == crate::CoverageStatus::Complete
}

fn is_literal_coverage_complete(
    literal: &crate::Literal,
    coverage: &std::collections::BTreeMap<String, crate::CoverageStatus>,
    head: &str,
) -> bool {
    match literal {
        crate::Literal::Positive(atom) => {
            atom.predicate == head || is_predicate_complete(coverage, &atom.predicate)
        }
        crate::Literal::Negative(atom)
        | crate::Literal::DiamondMinus { atom, .. }
        | crate::Literal::BoxMinus { atom, .. } => is_predicate_complete(coverage, &atom.predicate),
        crate::Literal::Since {
            maintained,
            trigger,
            ..
        } => {
            is_predicate_complete(coverage, &maintained.predicate)
                && is_predicate_complete(coverage, &trigger.predicate)
        }
        crate::Literal::Allen { left, right, .. } => {
            is_predicate_complete(coverage, &left.predicate)
                && is_predicate_complete(coverage, &right.predicate)
        }
        crate::Literal::Compare { .. } | crate::Literal::Aggregate { .. } => true,
        crate::Literal::Forbidden(_) => false,
    }
}

/// The coverage a derived head may claim from its rules and their inputs.
pub(crate) fn head_coverage_from_crate(
    bundle: &crate::RuleBundle,
    coverage: &std::collections::BTreeMap<String, crate::CoverageStatus>,
    budget_status: crate::ExecutionStatus,
    predicate: &str,
) -> crate::CoverageStatus {
    head_coverage_from(bundle, coverage, budget_status, predicate)
}

fn head_coverage_from(
    bundle: &crate::RuleBundle,
    coverage: &std::collections::BTreeMap<String, crate::CoverageStatus>,
    budget_status: crate::ExecutionStatus,
    head: &str,
) -> crate::CoverageStatus {
    assert!(!head.is_empty());
    debug_assert!(bundle.rules.len() < usize::MAX);
    let mut is_all_complete = true;
    let mut is_any_incomplete = false;
    let mut has_seed = false;
    for rule in &bundle.rules {
        if rule.head.predicate != head {
            continue;
        }
        let has_self = rule.body.iter().any(
            |literal| matches!(literal, crate::Literal::Positive(atom) if atom.predicate == head),
        );
        has_seed = has_seed || !has_self;
        let is_body_complete = budget_status == crate::ExecutionStatus::Complete
            && rule
                .body
                .iter()
                .all(|literal| is_literal_coverage_complete(literal, coverage, head));
        if is_body_complete {
            continue;
        }
        is_all_complete = false;
        is_any_incomplete = true;
    }
    if is_all_complete && has_seed {
        crate::CoverageStatus::Complete
    } else if is_any_incomplete {
        crate::CoverageStatus::Incomplete
    } else {
        crate::CoverageStatus::Unknown
    }
}

fn final_coverage(evaluation: &Evaluation<'_>) -> Vec<crate::Coverage> {
    let mut predicates = std::collections::BTreeSet::new();
    predicates.extend(evaluation.facts.keys().cloned());
    predicates.extend(evaluation.coverage.keys().cloned());
    predicates
        .into_iter()
        .map(|predicate| {
            let status = evaluation.coverage_status(&predicate);
            let reason = if status == crate::CoverageStatus::Complete {
                None
            } else if status == crate::CoverageStatus::Incomplete {
                let reason = match evaluation.coverage_reasons.get(&predicate) {
                    Some(reason) => reason.clone(),
                    None => "declared extent or dependency is incomplete".to_owned(),
                };
                Some(reason)
            } else {
                Some("predicate coverage is unknown".to_owned())
            };
            crate::Coverage {
                predicate,
                status,
                reason,
            }
        })
        .collect()
}

pub(crate) fn compare_values_crate(
    op: crate::CompareOp,
    left: &mneme_core::Value,
    right: &mneme_core::Value,
) -> bool {
    compare_values(op, left, right)
}

pub(crate) fn aggregate_group_variables_crate(
    head: &crate::Atom,
    output: &str,
) -> std::collections::BTreeSet<String> {
    aggregate_group_variables(head, output)
}

pub(crate) fn term_value_crate(term: &crate::Term, binding: &Binding) -> Option<mneme_core::Value> {
    term_value(term, binding)
}

pub(crate) fn head_terms_crate(
    head: &crate::Atom,
    binding: &Binding,
) -> Option<Vec<mneme_core::Value>> {
    head_terms(head, binding)
}

pub(crate) fn record_dependencies(
    record: &mneme_core::RecordEnvelope,
) -> Vec<mneme_core::RecordId> {
    let mut deps = Vec::new();
    match record.kind {
        mneme_core::RecordKind::Relation => collect_relation_deps(record, &mut deps),
        mneme_core::RecordKind::Document => {
            if let Some(entity) = record.reference_target("entity") {
                deps.push(entity);
            }
        }
        mneme_core::RecordKind::Evidence => collect_evidence_deps(record, &mut deps),
        mneme_core::RecordKind::Assertion => collect_assertion_deps(record, &mut deps),
        mneme_core::RecordKind::Derivation => collect_derivation_deps(record, &mut deps),
        mneme_core::RecordKind::Entity => collect_playbook_deps(record, &mut deps),
        mneme_core::RecordKind::OracleVerdict => collect_oracle_verdict_deps(record, &mut deps),
        mneme_core::RecordKind::SourceRevision
        | mneme_core::RecordKind::Episode
        | mneme_core::RecordKind::Checkpoint
        | mneme_core::RecordKind::Proposal
        | mneme_core::RecordKind::Decision
        | mneme_core::RecordKind::RetentionDirective
        | mneme_core::RecordKind::DocumentBinding
        | mneme_core::RecordKind::DocumentAnchor
        | mneme_core::RecordKind::Comment
        | mneme_core::RecordKind::RecognitionRun
        | mneme_core::RecordKind::RecognitionSegment => {}
    }
    debug_assert!(deps.len() < usize::MAX);
    debug_assert!(record.schema_version > 0);
    deps
}

fn collect_oracle_verdict_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if let Ok(payload) = mneme_core::OracleVerdictPayload::from_envelope(record) {
        if let Some(hypothesis) = payload.hypothesis.target() {
            deps.push(hypothesis);
        }
        for source in &payload.artifact_sources {
            if let Some(target) = source.target() {
                deps.push(target);
            }
        }
    }
}

fn collect_relation_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if let Some(from) = record.reference_target("from") {
        deps.push(from);
    }
    if let Some(to) = record.reference_target("to") {
        deps.push(to);
    }
}

fn collect_evidence_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if let Ok(evidence) = mneme_memory::EvidenceView::parse(record.clone()) {
        deps.push(evidence.assertion);
        deps.push(evidence.source);
    }
}

fn collect_assertion_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if let Ok(assertion) = mneme_memory::AssertionView::parse(record.clone()) {
        deps.push(assertion.subject);
        if assertion.predicate == crate::SAME_ENTITY_PREDICATE
            && let Some(target) = same_entity_value_target(&assertion.value)
        {
            deps.push(target);
        }
        if let Some(decision) = assertion.decision {
            deps.push(decision);
        }
        deps.extend(assertion.evidence);
    }
}

fn collect_derivation_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if let Ok(derivation) = mneme_memory::DerivationView::parse(record.clone()) {
        deps.push(derivation.conclusion);
        deps.extend(derivation.premises);
    }
}

fn collect_playbook_deps(
    record: &mneme_core::RecordEnvelope,
    deps: &mut Vec<mneme_core::RecordId>,
) {
    if mneme_memory::is_playbook_record(record)
        && let Ok(playbook) = mneme_memory::ProceduralPlaybook::parse(record.clone())
    {
        for dep in &playbook.pinned_dependencies {
            deps.push(dep.record_id);
        }
        deps.extend(playbook.outcome_evidence.iter().copied());
        if let Some(superseded_by) = playbook.superseded_by {
            deps.push(superseded_by);
        }
    }
}

type SnapshotIndexTuple = (
    std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    std::collections::BTreeMap<(String, FactKey), std::collections::BTreeSet<mneme_core::RecordId>>,
    std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    std::collections::BTreeSet<mneme_core::RecordId>,
);

fn index_snapshot_records(
    snapshot_records: &[mneme_core::RecordEnvelope],
    record_contributions: &std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
) -> SnapshotIndexTuple {
    let records: std::collections::BTreeMap<_, _> = snapshot_records
        .iter()
        .map(|record| (record.record_id, record.clone()))
        .collect();
    let derivation_ids: std::collections::BTreeSet<_> = snapshot_records
        .iter()
        .filter(|record| record.kind == mneme_core::RecordKind::Derivation)
        .map(|record| record.record_id)
        .collect();
    let mut reverse_deps: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    > = std::collections::BTreeMap::new();
    for record in snapshot_records {
        add_reverse_dep_edges(record, &mut reverse_deps);
    }
    let key_contributors = build_key_contributors(record_contributions);
    debug_assert!(records.len() <= snapshot_records.len());
    debug_assert!(derivation_ids.len() <= records.len());
    (records, key_contributors, reverse_deps, derivation_ids)
}

fn build_key_contributors(
    record_contributions: &std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
) -> std::collections::BTreeMap<(String, FactKey), std::collections::BTreeSet<mneme_core::RecordId>>
{
    let mut key_contributors: std::collections::BTreeMap<
        (String, FactKey),
        std::collections::BTreeSet<mneme_core::RecordId>,
    > = std::collections::BTreeMap::new();
    for (record_id, entries) in record_contributions {
        for key in entries {
            key_contributors
                .entry(key.clone())
                .or_default()
                .insert(*record_id);
        }
    }
    key_contributors
}

fn add_reverse_dep_edges(
    record: &mneme_core::RecordEnvelope,
    reverse_deps: &mut std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
) {
    for dep in record_dependencies(record) {
        reverse_deps
            .entry(dep)
            .or_default()
            .insert(record.record_id);
    }
    if record.kind == mneme_core::RecordKind::Derivation
        && let Ok(derivation) = mneme_memory::DerivationView::parse(record.clone())
    {
        reverse_deps
            .entry(record.record_id)
            .or_default()
            .insert(derivation.conclusion);
    }
}

fn remove_reverse_dep_edges(
    record: &mneme_core::RecordEnvelope,
    reverse_deps: &mut std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
) {
    for dep in record_dependencies(record) {
        if let Some(set) = reverse_deps.get_mut(&dep) {
            set.remove(&record.record_id);
            if set.is_empty() {
                reverse_deps.remove(&dep);
            }
        }
    }
    if record.kind == mneme_core::RecordKind::Derivation
        && let Ok(derivation) = mneme_memory::DerivationView::parse(record.clone())
        && let Some(set) = reverse_deps.get_mut(&record.record_id)
    {
        set.remove(&derivation.conclusion);
        if set.is_empty() {
            reverse_deps.remove(&record.record_id);
        }
    }
}

pub(crate) struct BaseAdvanceRequest<'a> {
    pub workspace: &'a mneme_store::Workspace,
    pub target_revision: mneme_core::WorkspaceRevisionId,
    pub next_context: &'a crate::BuildContext,
    pub bundle: &'a crate::RuleBundle,
    pub limits: &'a crate::Limits,
    pub incomplete_extents: &'a std::collections::BTreeSet<String>,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

pub(crate) struct BaseAdvanceResult {
    pub next_base: BaseSnapshot,
    pub eligibility_generation: u64,
    pub base_deltas: std::collections::BTreeMap<String, crate::zset::EpistemicZSet<FactKey>>,
    pub dirty_provenance: std::collections::BTreeSet<(String, FactKey)>,
    pub work: u64,
    pub limit_reached: bool,
    pub status: crate::ExecutionStatus,
}

struct SnapshotDeltaState {
    records: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    history: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
    revision_sequences: std::collections::BTreeMap<mneme_core::WorkspaceRevisionId, u64>,
    reverse_deps: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    derivation_ids: std::collections::BTreeSet<mneme_core::RecordId>,
    seed_changed: std::collections::BTreeSet<mneme_core::RecordId>,
}

impl SnapshotDeltaState {
    fn from_base(base: &BaseSnapshot) -> Self {
        Self {
            records: base.records.clone(),
            history: base.history.clone(),
            revision_sequences: base.revision_sequences.clone(),
            reverse_deps: base.reverse_deps.clone(),
            derivation_ids: base.derivation_ids.clone(),
            seed_changed: std::collections::BTreeSet::new(),
        }
    }
}

pub(crate) fn advance_base_snapshot(
    base: &BaseSnapshot,
    request: BaseAdvanceRequest<'_>,
) -> Result<BaseAdvanceResult, crate::Error> {
    assert!(request.limits.max_work > 0);
    let delta = request
        .workspace
        .revision_delta(base.revision, request.target_revision, None)?;
    let suppressions = request.workspace.active_suppressions()?;
    let current_sources =
        crate::source_availability_overlay(request.workspace, request.target_revision)?;
    let mut state = SnapshotDeltaState::from_base(base);

    collect_removed_seeds(base, &delta, &mut state);
    let added_visible = filter_visible_records(&delta.added, &base.scope, &base.access);
    apply_added_records(request.workspace, &delta, &added_visible, &mut state)?;
    collect_overlay_changed_seeds(
        base,
        &suppressions,
        &current_sources,
        delta.to_sequence,
        &mut state,
    );

    let impacted =
        bfs_impacted_records(&state.seed_changed, &base.reverse_deps, &state.reverse_deps);
    let (old_rows, eval_ids, next_facts, next_contribs, next_key_contribs) =
        detach_impacted_contributions(base, &impacted, &state.records);
    let view = build_delta_view(base, request.workspace, &delta, &state, &suppressions);
    let mut reconciled = ReconciledFacts {
        next_facts,
        next_contribs,
        next_key_contribs,
    };
    let eval_parts = evaluate_delta_parts(
        DeltaEvalInput {
            base,
            request: &request,
            view: &view,
            records: &state.records,
            eval_ids: &eval_ids,
            current_sources: &current_sources,
            old_rows: &old_rows,
        },
        &mut reconciled,
    )?;
    debug_assert_eq!(delta.to_revision, request.target_revision);
    Ok(finish_base_advance(FinishBaseAdvance {
        base,
        delta: &delta,
        state,
        suppressions,
        current_sources,
        reconciled,
        eval_parts,
        max_work: request.limits.max_work,
    }))
}

struct DeltaEvalInput<'a> {
    base: &'a BaseSnapshot,
    request: &'a BaseAdvanceRequest<'a>,
    view: &'a mneme_memory::View,
    records: &'a std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    eval_ids: &'a std::collections::BTreeSet<mneme_core::RecordId>,
    current_sources: &'a AvailabilityMap,
    old_rows: &'a std::collections::BTreeMap<(String, FactKey), crate::FactData>,
}

fn evaluate_delta_parts(
    input: DeltaEvalInput<'_>,
    reconciled: &mut ReconciledFacts,
) -> Result<DeltaEvalParts, crate::Error> {
    let DeltaEvalInput {
        base,
        request,
        view,
        records,
        eval_ids,
        current_sources,
        old_rows,
    } = input;
    assert!(request.limits.max_work > 0);
    let mut evaluation = Evaluation::empty(
        request.bundle,
        request.next_context,
        new_budget(request.limits, request.start, base.support_truncated),
        request.at,
    );
    initialize_base_coverage(&mut evaluation, request.incomplete_extents);
    evaluate_impacted_records(view, records, current_sources, eval_ids, &mut evaluation);
    let (base_deltas, dirty_provenance) = reconcile_delta_facts(
        ReconcileDeltaInput {
            old_rows,
            temp_facts: &evaluation.facts,
            temp_contribs: &evaluation.record_contributions,
            target_revision: request.target_revision,
            max_supports: request.limits.max_supports_per_fact,
        },
        reconciled,
    )?;
    let coverage = final_coverage(&evaluation);
    let status = overall_status(evaluation.budget.status, &coverage);
    debug_assert!(
        evaluation.budget.work <= request.limits.max_work || evaluation.budget.limit_reached
    );
    Ok(DeltaEvalParts {
        coverage,
        status,
        work: evaluation.budget.work,
        is_support_truncated: evaluation.budget.support_truncated,
        is_limit_reached: evaluation.budget.limit_reached,
        base_coverage: evaluation.base_coverage,
        coverage_reasons: evaluation.coverage_reasons,
        derivation_eligibility: evaluation.derivation_eligibility,
        base_deltas,
        dirty_provenance,
    })
}

struct ReconciledFacts {
    next_facts: std::collections::BTreeMap<String, FactStore>,
    next_contribs: std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    next_key_contribs: std::collections::BTreeMap<
        (String, FactKey),
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
}

struct DeltaEvalParts {
    coverage: Vec<crate::Coverage>,
    status: crate::ExecutionStatus,
    work: u64,
    is_support_truncated: bool,
    is_limit_reached: bool,
    base_coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    coverage_reasons: std::collections::BTreeMap<String, String>,
    derivation_eligibility: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    base_deltas: std::collections::BTreeMap<String, crate::zset::EpistemicZSet<FactKey>>,
    dirty_provenance: std::collections::BTreeSet<(String, FactKey)>,
}

struct FinishBaseAdvance<'a> {
    base: &'a BaseSnapshot,
    delta: &'a mneme_store::RevisionDelta,
    state: SnapshotDeltaState,
    suppressions: Vec<mneme_store::RetentionSuppression>,
    current_sources: AvailabilityMap,
    reconciled: ReconciledFacts,
    eval_parts: DeltaEvalParts,
    max_work: u64,
}

fn finish_base_advance(args: FinishBaseAdvance<'_>) -> BaseAdvanceResult {
    let FinishBaseAdvance {
        base,
        delta,
        state,
        suppressions,
        current_sources,
        reconciled,
        eval_parts,
        max_work,
    } = args;
    assert!(max_work > 0);
    debug_assert!(eval_parts.work <= max_work || eval_parts.is_limit_reached);
    let next_base = BaseSnapshot {
        revision: delta.to_revision,
        sequence: delta.to_sequence,
        scope: base.scope.clone(),
        access: base.access.clone(),
        records: state.records,
        history: state.history,
        revision_sequences: state.revision_sequences,
        suppressions,
        facts: reconciled.next_facts,
        record_contributions: reconciled.next_contribs,
        key_contributors: reconciled.next_key_contribs,
        reverse_deps: state.reverse_deps,
        derivation_ids: state.derivation_ids,
        base_coverage: eval_parts.base_coverage,
        coverage_reasons: eval_parts.coverage_reasons,
        current_sources,
        derivation_eligibility: eval_parts.derivation_eligibility,
        coverage: eval_parts.coverage,
        status: eval_parts.status,
        work: eval_parts.work,
        support_truncated: eval_parts.is_support_truncated,
        limit_reached: eval_parts.is_limit_reached,
    };
    BaseAdvanceResult {
        next_base,
        eligibility_generation: delta.eligibility_generation,
        base_deltas: eval_parts.base_deltas,
        dirty_provenance: eval_parts.dirty_provenance,
        work: eval_parts.work,
        limit_reached: eval_parts.is_limit_reached,
        status: eval_parts.status,
    }
}

fn collect_removed_seeds(
    base: &BaseSnapshot,
    delta: &mneme_store::RevisionDelta,
    state: &mut SnapshotDeltaState,
) {
    assert_eq!(delta.from_revision, base.revision);
    let mut to_remove = std::collections::BTreeSet::new();
    for removed in &delta.removed {
        if state.records.contains_key(&removed.record_id) {
            to_remove.insert(removed.record_id);
        }
    }
    for (record_id, envelope) in &base.records {
        if delta.forgotten_identities.contains(record_id)
            || delta
                .forgotten_revisions
                .contains(&(*record_id, envelope.revision_id))
        {
            to_remove.insert(*record_id);
        }
    }
    debug_assert!(to_remove.len() <= base.records.len());
    for record_id in to_remove {
        state.seed_changed.insert(record_id);
        if let Some(old_record) = state.records.remove(&record_id) {
            remove_reverse_dep_edges(&old_record, &mut state.reverse_deps);
        }
        state.derivation_ids.remove(&record_id);
        state.history.retain(|(id, _), _| *id != record_id);
    }
}

fn filter_visible_records(
    added: &[mneme_core::RecordEnvelope],
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
) -> Vec<mneme_core::RecordEnvelope> {
    added
        .iter()
        .filter(|record| {
            mneme_kernel::isolation::record_visible(&mneme_kernel::isolation::VisibilityFacts {
                same_scope: record.scope == *scope,
                record_class: record.scope.class().to_kernel(),
                include_hypothetical: false,
                record_scope_authorized: access.allows(&record.scope),
            })
        })
        .cloned()
        .collect()
}

fn apply_added_records(
    workspace: &mneme_store::Workspace,
    delta: &mneme_store::RevisionDelta,
    added_visible: &[mneme_core::RecordEnvelope],
    state: &mut SnapshotDeltaState,
) -> Result<(), crate::Error> {
    assert!(added_visible.len() <= delta.added.len());
    let mut added_ids = std::collections::BTreeSet::new();
    for record in added_visible {
        state.seed_changed.insert(record.record_id);
        added_ids.insert(record.record_id);
        if let Some(previous) = state.records.insert(record.record_id, record.clone()) {
            remove_reverse_dep_edges(&previous, &mut state.reverse_deps);
        }
        add_reverse_dep_edges(record, &mut state.reverse_deps);
        if record.kind == mneme_core::RecordKind::Derivation {
            state.derivation_ids.insert(record.record_id);
        }
    }
    let mut wanted_revisions = std::collections::BTreeSet::from([delta.to_revision]);
    fetch_added_histories(
        workspace,
        delta,
        AddedHistoryInputs {
            visible: added_visible,
            ids: &added_ids,
        },
        state,
        &mut wanted_revisions,
    )?;
    for record in added_visible {
        collect_wanted_revisions(record, &mut wanted_revisions)?;
    }
    wanted_revisions.retain(|rev| !state.revision_sequences.contains_key(rev));
    if !wanted_revisions.is_empty() {
        let seqs = workspace.revision_sequences_for(&wanted_revisions)?;
        state.revision_sequences.extend(seqs);
    }
    debug_assert!(state.revision_sequences.contains_key(&delta.to_revision));
    Ok(())
}

struct AddedHistoryInputs<'a> {
    visible: &'a [mneme_core::RecordEnvelope],
    ids: &'a std::collections::BTreeSet<mneme_core::RecordId>,
}

fn fetch_added_histories(
    workspace: &mneme_store::Workspace,
    delta: &mneme_store::RevisionDelta,
    inputs: AddedHistoryInputs<'_>,
    state: &mut SnapshotDeltaState,
    wanted_revisions: &mut std::collections::BTreeSet<mneme_core::WorkspaceRevisionId>,
) -> Result<(), crate::Error> {
    if inputs.ids.is_empty() {
        return Ok(());
    }
    assert!(!inputs.visible.is_empty());
    let temp_snapshot = mneme_store::Snapshot {
        revision: delta.to_revision,
        sequence: delta.to_sequence,
        parent: delta.to_parent,
        manifest_digest: delta.to_manifest_digest,
        eligibility_generation: delta.eligibility_generation,
        records: inputs.visible.to_vec(),
        index: mneme_core::SnapshotIndex::new(),
    };
    let fetched = workspace.record_histories_of(&temp_snapshot, inputs.ids)?;
    for envelopes in fetched.into_values() {
        for envelope in envelopes {
            collect_wanted_revisions(&envelope, wanted_revisions)?;
            state
                .history
                .insert((envelope.record_id, envelope.revision_id), envelope);
        }
    }
    debug_assert!(state.history.len() >= inputs.ids.len());
    Ok(())
}

fn collect_wanted_revisions(
    record: &mneme_core::RecordEnvelope,
    wanted: &mut std::collections::BTreeSet<mneme_core::WorkspaceRevisionId>,
) -> Result<(), crate::Error> {
    if record.kind == mneme_core::RecordKind::Decision {
        let decision =
            mneme_memory::DecisionView::parse(record.clone()).map_err(crate::Error::Engine)?;
        wanted.insert(decision.input_revision);
    } else if record.kind == mneme_core::RecordKind::Derivation {
        let derivation =
            mneme_memory::DerivationView::parse(record.clone()).map_err(crate::Error::Engine)?;
        wanted.insert(derivation.evaluation_revision);
    }
    Ok(())
}

fn collect_overlay_changed_seeds(
    base: &BaseSnapshot,
    new_suppressions: &[mneme_store::RetentionSuppression],
    new_sources: &AvailabilityMap,
    new_sequence: u64,
    state: &mut SnapshotDeltaState,
) {
    assert!(new_sequence < u64::MAX);
    let old_sup = suppression_key_set(&base.suppressions);
    let new_sup = suppression_key_set(new_suppressions);
    for (target, _, _) in old_sup.symmetric_difference(&new_sup) {
        state.seed_changed.insert(*target);
    }
    for (source_id, avail) in &base.current_sources {
        if new_sources.get(source_id) != Some(avail) {
            state.seed_changed.insert(*source_id);
        }
    }
    for (source_id, avail) in new_sources {
        if base.current_sources.get(source_id) != Some(avail) {
            state.seed_changed.insert(*source_id);
        }
    }
    if new_sequence < base.sequence {
        state
            .seed_changed
            .extend(state.derivation_ids.iter().copied());
    }
    debug_assert!(new_sources.len() < usize::MAX);
}

fn suppression_key_set(
    suppressions: &[mneme_store::RetentionSuppression],
) -> std::collections::BTreeSet<(
    mneme_core::RecordId,
    Option<mneme_core::RevisionId>,
    &'static str,
)> {
    suppressions
        .iter()
        .map(|s| (s.target, s.revision, s.mode.as_str()))
        .collect()
}

fn bfs_impacted_records(
    seeds: &std::collections::BTreeSet<mneme_core::RecordId>,
    old_reverse: &std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    new_reverse: &std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let mut visited = std::collections::BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    for id in seeds {
        if visited.insert(*id) {
            queue.push_back(*id);
        }
    }
    while let Some(current) = queue.pop_front() {
        for map in [old_reverse, new_reverse] {
            if let Some(dependents) = map.get(&current) {
                for dependent in dependents {
                    if visited.insert(*dependent) {
                        queue.push_back(*dependent);
                    }
                }
            }
        }
    }
    debug_assert!(visited.len() >= seeds.len());
    debug_assert!(queue.is_empty());
    visited
}

type DetachedState = (
    std::collections::BTreeMap<(String, FactKey), crate::FactData>,
    std::collections::BTreeSet<mneme_core::RecordId>,
    std::collections::BTreeMap<String, FactStore>,
    std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    std::collections::BTreeMap<(String, FactKey), std::collections::BTreeSet<mneme_core::RecordId>>,
);

fn detach_impacted_contributions(
    base: &BaseSnapshot,
    impacted: &std::collections::BTreeSet<mneme_core::RecordId>,
    new_records: &std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
) -> DetachedState {
    assert!(impacted.len() < usize::MAX);
    let mut next_facts = base.facts.clone();
    let mut next_contribs = base.record_contributions.clone();
    let mut next_key_contribs = base.key_contributors.clone();
    let mut eval_ids = impacted.clone();
    let mut touched_keys = std::collections::BTreeSet::new();

    let old_rows = collect_detached_old_rows(
        impacted,
        &next_facts,
        &mut next_contribs,
        &mut next_key_contribs,
        &mut touched_keys,
    );
    for (pred, key) in &touched_keys {
        if let Some(remaining) = next_key_contribs.get(&(pred.clone(), key.clone())) {
            for other_id in remaining {
                if new_records.contains_key(other_id) {
                    eval_ids.insert(*other_id);
                }
            }
        }
        if let Some(store) = next_facts.get_mut(pred) {
            store.rows.remove(key);
        }
    }
    for id in &eval_ids {
        if !impacted.contains(id)
            && let Some(entries) = next_contribs.remove(id)
        {
            for (pred, key) in entries {
                if let Some(set) = next_key_contribs.get_mut(&(pred, key)) {
                    set.remove(id);
                }
            }
        }
    }
    next_key_contribs.retain(|_, set| !set.is_empty());
    debug_assert!(eval_ids.len() >= impacted.len());
    (
        old_rows,
        eval_ids,
        next_facts,
        next_contribs,
        next_key_contribs,
    )
}

fn collect_detached_old_rows(
    impacted: &std::collections::BTreeSet<mneme_core::RecordId>,
    next_facts: &std::collections::BTreeMap<String, FactStore>,
    next_contribs: &mut std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    next_key_contribs: &mut std::collections::BTreeMap<
        (String, FactKey),
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    touched_keys: &mut std::collections::BTreeSet<(String, FactKey)>,
) -> std::collections::BTreeMap<(String, FactKey), crate::FactData> {
    assert!(impacted.len() < usize::MAX);
    let mut old_row_entries = Vec::with_capacity(impacted.len());
    for id in impacted {
        if let Some(entries) = next_contribs.remove(id) {
            for (pred, key) in entries {
                if let Some(data) = next_facts.get(&pred).and_then(|s| s.rows.get(&key)) {
                    old_row_entries.push(((pred.clone(), key.clone()), data.clone()));
                }
                if let Some(set) = next_key_contribs.get_mut(&(pred.clone(), key.clone())) {
                    set.remove(id);
                }
                touched_keys.insert((pred, key));
            }
        }
    }
    let old_rows: std::collections::BTreeMap<_, _> = old_row_entries.into_iter().collect();
    debug_assert!(old_rows.len() <= touched_keys.len());
    old_rows
}

fn build_delta_view(
    base: &BaseSnapshot,
    workspace: &mneme_store::Workspace,
    delta: &mneme_store::RevisionDelta,
    state: &SnapshotDeltaState,
    suppressions: &[mneme_store::RetentionSuppression],
) -> mneme_memory::View {
    let snapshot = mneme_store::Snapshot {
        revision: delta.to_revision,
        sequence: delta.to_sequence,
        parent: delta.to_parent,
        manifest_digest: delta.to_manifest_digest,
        eligibility_generation: delta.eligibility_generation,
        records: state.records.values().cloned().collect(),
        index: mneme_core::SnapshotIndex::new(),
    };
    mneme_memory::View::with_retention(
        snapshot,
        workspace.root(),
        state.history.clone(),
        state.revision_sequences.clone(),
        suppressions.to_vec(),
    )
    .with_access(base.access.clone())
}

fn evaluate_impacted_records(
    view: &mneme_memory::View,
    records: &std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    current_sources: &AvailabilityMap,
    eval_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
    evaluation: &mut Evaluation<'_>,
) {
    assert!(evaluation.budget.limits.max_work > 0);
    let all_views = [view];
    let vault_ctx = LoadVaultContext {
        alias: crate::PRIMARY_VAULT_ALIAS,
        served_revision: evaluation.context.served_revision,
        view,
        current_sources,
        all_views: &all_views,
    };
    for id in eval_ids {
        let Some(record) = records.get(id) else {
            continue;
        };
        if record.scope != evaluation.context.scope {
            continue;
        }
        if !evaluation.budget.charge(1) {
            stop_loading(evaluation);
            return;
        }
        load_record_facts(&vault_ctx, record, evaluation);
        if !evaluation.budget.is_active() {
            stop_loading(evaluation);
            return;
        }
    }
    debug_assert!(evaluation.budget.is_active());
}

type ReconciledDeltaOutput = (
    std::collections::BTreeMap<String, crate::zset::EpistemicZSet<FactKey>>,
    std::collections::BTreeSet<(String, FactKey)>,
);

struct ReconcileDeltaInput<'a> {
    old_rows: &'a std::collections::BTreeMap<(String, FactKey), crate::FactData>,
    temp_facts: &'a std::collections::BTreeMap<String, FactStore>,
    temp_contribs: &'a std::collections::BTreeMap<mneme_core::RecordId, Vec<(String, FactKey)>>,
    target_revision: mneme_core::WorkspaceRevisionId,
    max_supports: usize,
}

struct ExistingRowTransition<'a> {
    pred: &'a str,
    key: &'a FactKey,
    old_data: &'a crate::FactData,
    new_data: Option<&'a crate::FactData>,
}

struct ReconcileAccum {
    base_deltas: std::collections::BTreeMap<String, crate::zset::EpistemicZSet<FactKey>>,
    dirty_provenance: std::collections::BTreeSet<(String, FactKey)>,
}

fn active_epistemic(data: &crate::FactData) -> crate::EpistemicStatus {
    if data.is_active() {
        data.epistemic
    } else {
        crate::EpistemicStatus::Rejected
    }
}

fn emit_epistemic_transition(
    base_deltas: &mut std::collections::BTreeMap<String, crate::zset::EpistemicZSet<FactKey>>,
    pred: &str,
    key: &FactKey,
    old_status: crate::EpistemicStatus,
    new_status: crate::EpistemicStatus,
) -> Result<(), crate::Error> {
    if old_status == new_status {
        return Ok(());
    }
    let delta = base_deltas.entry(pred.to_owned()).or_default();
    if old_status.is_active() {
        delta.insert_status(key.clone(), old_status, -1)?;
    }
    if new_status.is_active() {
        delta.insert_status(key.clone(), new_status, 1)?;
    }
    Ok(())
}

fn reconcile_existing_row(
    row: ExistingRowTransition<'_>,
    reconciled: &mut ReconciledFacts,
    accum: &mut ReconcileAccum,
) -> Result<(), crate::Error> {
    assert!(!row.pred.is_empty());
    let old_status = active_epistemic(row.old_data);
    if let Some(new_data) = row.new_data {
        let new_status = active_epistemic(new_data);
        if old_status != new_status {
            emit_epistemic_transition(
                &mut accum.base_deltas,
                row.pred,
                row.key,
                old_status,
                new_status,
            )?;
            if old_status.is_active() && new_status.is_active() {
                accum
                    .dirty_provenance
                    .insert((row.pred.to_owned(), row.key.clone()));
            }
        } else if old_status.is_active() && !same_semantic_fact_data(row.old_data, new_data) {
            accum
                .dirty_provenance
                .insert((row.pred.to_owned(), row.key.clone()));
        }
        reconciled
            .next_facts
            .entry(row.pred.to_owned())
            .or_default()
            .rows
            .insert(row.key.clone(), new_data.clone());
    } else if old_status.is_active() {
        emit_epistemic_transition(
            &mut accum.base_deltas,
            row.pred,
            row.key,
            old_status,
            crate::EpistemicStatus::Rejected,
        )?;
    }
    debug_assert!(accum.dirty_provenance.len() < usize::MAX);
    Ok(())
}

fn merged_fact_data(
    existing: &crate::FactData,
    incoming: &crate::FactData,
    max_supports: usize,
) -> (
    crate::FactData,
    Option<(crate::EpistemicStatus, crate::EpistemicStatus)>,
    bool,
) {
    let old_status = active_epistemic(existing);
    let mut merged = existing.clone();
    merged.epistemic = merged.epistemic.union(incoming.epistemic);
    for support in &incoming.supports {
        if let Some(found) = merged
            .supports
            .iter_mut()
            .find(|current| same_proof(current, support))
        {
            merge_premises(found, support);
        } else if merged.supports.len() >= max_supports {
            merged.truncated = true;
        } else {
            merged.supports.push(support.clone());
        }
    }
    merged.sources.extend(incoming.sources.iter().cloned());
    merged
        .canonical_roots
        .extend(incoming.canonical_roots.iter().copied());
    merged.vaults.extend(incoming.vaults.iter().cloned());
    if let Some(bounded) = merged.validity.union_bounded(
        &incoming.validity,
        crate::DEFAULT_MAX_INTERVALS_PER_FACT,
        u64::MAX,
    ) {
        merged.validity = bounded.validity;
        merged.truncated |= bounded.is_truncated;
    }
    merged.truncated |= incoming.truncated;
    merged.canonical = match (merged.canonical, incoming.canonical) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    };
    let new_status = active_epistemic(&merged);
    let transition = (old_status != new_status).then_some((old_status, new_status));
    let is_dirty = old_status.is_active()
        && new_status.is_active()
        && !same_semantic_fact_data(existing, &merged);
    (merged, transition, is_dirty)
}

fn reconcile_delta_facts(
    input: ReconcileDeltaInput<'_>,
    reconciled: &mut ReconciledFacts,
) -> Result<ReconciledDeltaOutput, crate::Error> {
    assert!(input.old_rows.len() < usize::MAX);
    let mut accum = ReconcileAccum {
        base_deltas: std::collections::BTreeMap::new(),
        dirty_provenance: std::collections::BTreeSet::new(),
    };

    for store in reconciled.next_facts.values_mut() {
        for data in store.rows.values_mut() {
            for support in &mut data.supports {
                support.revision = input.target_revision;
            }
        }
    }
    for ((pred, key), old_data) in input.old_rows {
        let new_data = input.temp_facts.get(pred).and_then(|s| s.rows.get(key));
        reconcile_existing_row(
            ExistingRowTransition {
                pred,
                key,
                old_data,
                new_data,
            },
            reconciled,
            &mut accum,
        )?;
    }
    let merged_existing_count = reconcile_new_temp_facts(&input, reconciled, &mut accum)?;
    for (record_id, entries) in input.temp_contribs {
        for (pred, key) in entries {
            reconciled
                .next_key_contribs
                .entry((pred.clone(), key.clone()))
                .or_default()
                .insert(*record_id);
        }
        reconciled.next_contribs.insert(*record_id, entries.clone());
    }
    debug_assert!(
        accum.dirty_provenance.len() <= input.old_rows.len().saturating_add(merged_existing_count)
    );
    Ok((accum.base_deltas, accum.dirty_provenance))
}

fn reconcile_new_temp_facts(
    input: &ReconcileDeltaInput<'_>,
    reconciled: &mut ReconciledFacts,
    accum: &mut ReconcileAccum,
) -> Result<usize, crate::Error> {
    let mut merged_existing_count: usize = 0;
    for (pred, store) in input.temp_facts {
        for (key, new_data) in &store.rows {
            if input.old_rows.contains_key(&(pred.clone(), key.clone())) {
                continue;
            }
            let target_rows = &mut reconciled.next_facts.entry(pred.clone()).or_default().rows;
            let (final_data, transition, is_dirty) = match target_rows.get(key) {
                Some(existing) => merged_fact_data(existing, new_data, input.max_supports),
                None => {
                    let status = active_epistemic(new_data);
                    let transition = status
                        .is_active()
                        .then_some((crate::EpistemicStatus::Rejected, status));
                    (new_data.clone(), transition, false)
                }
            };
            target_rows.insert(key.clone(), final_data);
            if let Some((old_status, new_status)) = transition {
                emit_epistemic_transition(
                    &mut accum.base_deltas,
                    pred,
                    key,
                    old_status,
                    new_status,
                )?;
            }
            if is_dirty {
                accum.dirty_provenance.insert((pred.clone(), key.clone()));
                merged_existing_count = merged_existing_count.saturating_add(1);
            }
        }
    }
    Ok(merged_existing_count)
}

fn same_semantic_fact_data(left: &crate::FactData, right: &crate::FactData) -> bool {
    left.sources == right.sources
        && left.canonical == right.canonical
        && left.canonical_roots == right.canonical_roots
        && left.vaults == right.vaults
        && left.validity == right.validity
        && left.epistemic == right.epistemic
        && left.truncated == right.truncated
        && left.supports.len() == right.supports.len()
        && left.supports.iter().zip(&right.supports).all(|(a, b)| {
            a.rule_id == b.rule_id
                && a.rule_version == b.rule_version
                && a.premises == b.premises
                && a.sources == b.sources
                && a.temporal_parameters == b.temporal_parameters
                && a.scope == b.scope
                && a.truncated == b.truncated
        })
}

pub(crate) struct FactDataBuildRequest<'a> {
    pub rule: &'a crate::Rule,
    pub context: &'a crate::BuildContext,
    pub facts: &'a std::collections::BTreeMap<String, FactStore>,
    pub coverage_map: &'a std::collections::BTreeMap<String, crate::CoverageStatus>,
    pub bindings: &'a [Binding],
    pub target_terms: &'a FactKey,
    pub negation_semantics: crate::NegationSemantics,
}

pub(crate) fn build_ordinary_fact_data_from_bindings(
    request: FactDataBuildRequest<'_>,
    budget: &mut Budget<'_>,
    target_store: &mut FactStore,
) -> bool {
    build_fact_data_with(
        &request,
        budget,
        target_store,
        |rule, support_ctx, budget, target_terms, temp| {
            for binding in request.bindings {
                if !budget.is_active() {
                    return;
                }
                let Some(contents) = derivation::instantiated_support(
                    rule,
                    support_ctx,
                    budget,
                    binding,
                    target_terms.clone(),
                ) else {
                    if !budget.is_active() {
                        return;
                    }
                    continue;
                };
                merge_fact_contents(temp, &rule.head.predicate, contents, budget);
            }
        },
    )
}

pub(crate) fn build_aggregate_fact_data_from_bindings(
    request: FactDataBuildRequest<'_>,
    budget: &mut Budget<'_>,
    target_store: &mut FactStore,
) -> bool {
    build_fact_data_with(
        &request,
        budget,
        target_store,
        |rule, support_ctx, budget, target_terms, temp| {
            if !budget.is_active() {
                return;
            }
            let binding_indices: Vec<usize> = (0..request.bindings.len()).collect();
            let row = AggregateRow {
                head_terms: target_terms.clone(),
                binding_indices,
            };
            let Some(contents) =
                derivation::aggregate_support(rule, support_ctx, budget, request.bindings, &row)
            else {
                return;
            };
            merge_fact_contents(temp, &rule.head.predicate, contents, budget);
        },
    )
}

fn build_fact_data_with<F>(
    request: &FactDataBuildRequest<'_>,
    budget: &mut Budget<'_>,
    target_store: &mut FactStore,
    build: F,
) -> bool
where
    F: FnOnce(
        &crate::Rule,
        &derivation::SupportContext<'_>,
        &mut Budget<'_>,
        &FactKey,
        &mut std::collections::BTreeMap<String, FactStore>,
    ),
{
    assert!(!request.rule.head.predicate.is_empty());
    if !budget.is_active() {
        return false;
    }
    let participating_vaults = if request.context.vaults.is_empty() {
        std::collections::BTreeSet::from([crate::PRIMARY_VAULT_ALIAS.to_owned()])
    } else {
        request
            .context
            .vaults
            .iter()
            .map(|vault| vault.alias.clone())
            .collect()
    };
    let support_ctx = derivation::SupportContext {
        context: request.context,
        facts: request.facts,
        coverage: request.coverage_map,
        participating_vaults: &participating_vaults,
        negation_oracle: None,
        negation_semantics: request.negation_semantics,
    };
    let mut temp = std::collections::BTreeMap::new();
    if let Some(existing) = target_store.rows.get(request.target_terms) {
        let mut s = FactStore::default();
        s.rows
            .insert(request.target_terms.clone(), existing.clone());
        temp.insert(request.rule.head.predicate.clone(), s);
    }
    build(
        request.rule,
        &support_ctx,
        budget,
        request.target_terms,
        &mut temp,
    );
    if !budget.is_active() {
        return false;
    }
    debug_assert!(budget.limits.max_supports_per_fact > 0);
    if let Some(updated) = temp
        .get(&request.rule.head.predicate)
        .and_then(|s| s.rows.get(request.target_terms))
    {
        let is_truncated = updated.truncated;
        target_store
            .rows
            .insert(request.target_terms.clone(), updated.clone());
        if is_truncated {
            target_store.truncated = true;
            budget.support_truncated = true;
        }
        return is_truncated;
    }
    false
}

fn merge_fact_contents(
    temp_facts: &mut std::collections::BTreeMap<String, FactStore>,
    predicate: &str,
    contents: FactContents,
    budget: &mut Budget<'_>,
) {
    assert!(!predicate.is_empty());
    let max_supports = budget.limits.max_supports_per_fact;
    assert!(max_supports > 0);
    if !budget.is_active() || !contents.epistemic.is_active() || !budget.charge(1) {
        return;
    }
    let store = temp_facts.entry(predicate.to_owned()).or_default();
    if store.rows.contains_key(&contents.terms) {
        let _ = merge_existing_fact(store, contents, max_supports, budget);
        return;
    }
    let FactContents {
        terms,
        support,
        sources,
        canonical,
        canonical_roots,
        vaults,
        validity,
        epistemic,
    } = contents;
    store.rows.insert(
        terms,
        crate::FactData {
            supports: vec![support],
            sources,
            truncated: false,
            origin: crate::NodeOrigin::of_record(canonical),
            canonical,
            canonical_roots,
            vaults,
            validity,
            epistemic,
        },
    );
}

pub(crate) struct CoverageCheckRequest<'a> {
    pub base: &'a BaseSnapshot,
    pub bundle: &'a crate::RuleBundle,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub fact_predicates: &'a std::collections::BTreeSet<String>,
    pub coverage_reasons: &'a std::collections::BTreeMap<String, String>,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

pub(crate) fn compute_coverage_for_facts(
    request: CoverageCheckRequest<'_>,
) -> (
    std::collections::BTreeMap<String, crate::CoverageStatus>,
    Vec<crate::Coverage>,
    crate::ExecutionStatus,
) {
    assert!(request.limits.max_work > 0);
    let stub_facts: std::collections::BTreeMap<_, _> = request
        .fact_predicates
        .iter()
        .map(|predicate| (predicate.clone(), FactStore::default()))
        .collect();
    debug_assert_eq!(stub_facts.len(), request.fact_predicates.len());
    let mut evaluation = Evaluation::empty(
        request.bundle,
        request.context,
        new_budget(request.limits, request.start, false),
        request.at,
    );
    evaluation.facts = stub_facts;
    evaluation.coverage = request.base.base_coverage.clone();
    evaluation.base_coverage = request.base.base_coverage.clone();
    evaluation.coverage_reasons = request.coverage_reasons.clone();
    evaluation.derivation_eligibility = request.base.derivation_eligibility.clone();
    let _ = request.base.current_sources;
    update_derived_coverage(&mut evaluation);
    let coverage = final_coverage(&evaluation);
    let status = overall_status(evaluation.budget.status, &coverage);
    (evaluation.coverage, coverage, status)
}

#[cfg(test)]
pub(crate) fn evaluate_from_facts_for_test(
    bundle: &crate::RuleBundle,
    program: &crate::RuleProgram,
    context: &crate::BuildContext,
    limits: &crate::Limits,
    base_facts: std::collections::BTreeMap<String, FactStore>,
    coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
) -> std::collections::BTreeMap<String, FactStore> {
    let mut evaluation = Evaluation::empty(
        bundle,
        context,
        new_budget(limits, evaluation_start(), false),
        None,
    );
    evaluation.facts = base_facts;
    evaluation.coverage = coverage.clone();
    evaluation.base_coverage = coverage;
    if !context.vaults.is_empty() {
        evaluation.participating_vaults = context
            .vaults
            .iter()
            .map(|vault| vault.alias.clone())
            .collect();
    }
    evaluate_rules(&mut evaluation, &program.strata);
    assert_eq!(evaluation.budget.status, crate::ExecutionStatus::Complete);
    evaluation.facts
}

#[cfg(test)]
#[path = "engine/harness.rs"]
mod tests;

#[cfg(test)]
#[path = "engine/tests.rs"]
mod extra_tests;

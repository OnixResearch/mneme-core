//! `#106` VADAOrchestra neuro-symbolic Datalog workflow orchestration.
//!
//! Combines `mneme-datalog` facts, [`crate::envelopes::ValidityEnvelope`] /
//! [`crate::envelopes::RegimeStatus`] checks, and deterministic priority /
//! Value-of-Information (VoI) resource guards into a strictly read-only,
//! proposed-only [`OrchestraPlan`] with exact provenance witness record IDs.
//!
//! Safety guarantees:
//! - **Read-only / proposed-only**: every emitted [`OrchestraPlan`] and
//!   [`PlannedStep`] carries `EpistemicStatus::Proposed` and never mutates
//!   workspace state or auto-promotes unaccepted claims.
//! - **Fail-closed**: rejects cyclic dependencies (`OrchestraError::CyclicDependency`),
//!   invalid specs/budgets, drifted or unverifiable validity envelopes
//!   (`StepDecision::BlockedByRegimeDrift`), unsatisfied fact/claim guards
//!   (`StepDecision::BlockedByUnsatisfiedGuard`), and budget exhaustion
//!   (`StepDecision::BudgetExhausted`).
//! - **Deterministic replay**: uses sorted `BTreeMap`/`BTreeSet` structures and
//!   total priority ordering (`priority desc`, `voi_ppm desc`, `cost_units asc`,
//!   `step_id asc`), producing identical plans regardless of input step or fact order.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::EpistemicStatus;
use crate::envelopes::{
    RegimeStatus, RegimeValue, ValidityEnvelope, evaluate_envelope,
    extract_world_state_with_sources, is_active_view_record,
};

/// Default maximum number of admitted steps in one orchestrated workflow plan.
pub const DEFAULT_MAX_ADMITTED_STEPS: u32 = 64;
/// Hard ceiling on admitted steps per workflow plan.
pub const HARD_MAX_ADMITTED_STEPS: u32 = 1_024;
/// Default maximum cumulative resource cost units per workflow plan.
pub const DEFAULT_MAX_TOTAL_COST_UNITS: u64 = 10_000;
/// Hard ceiling on cumulative resource cost units per workflow plan.
pub const HARD_MAX_TOTAL_COST_UNITS: u64 = 10_000_000;
/// Fixed-point denominator for Value-of-Information (`1_000_000` ppm = `1.0`).
pub const VOI_PPM_SCALE: u64 = 1_000_000;
/// Default minimum Value-of-Information threshold (`0` ppm).
pub const DEFAULT_MIN_VOI_PPM: u64 = 0;
/// Hard ceiling on total declared steps in a [`WorkflowSpec`].
pub const MAX_WORKFLOW_STEPS: u32 = 2_048;

const LINEAGE_RESOLVE_METER_STEPS: u64 = 250_000;
const EPISTEMIC_RANK_REJECTED: u8 = 0;
const EPISTEMIC_RANK_PROPOSED: u8 = 1;
const EPISTEMIC_RANK_ACCEPTED: u8 = 2;

/// Typed fail-closed error returned by workflow validation and planning.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OrchestraError {
    #[error("invalid workflow specification: {0}")]
    InvalidSpec(String),
    #[error("invalid orchestra budget: {0}")]
    InvalidBudget(String),
    #[error("cyclic step dependency detected: {cycle:?}")]
    CyclicDependency { cycle: Vec<String> },
}

/// One Datalog fact visible to workflow guards, carrying its epistemic status
/// and canonical provenance witness record IDs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OrchestraFact {
    pub predicate: String,
    pub terms: Vec<mneme_core::Value>,
    pub epistemic: EpistemicStatus,
    pub witness_records: Vec<mneme_core::RecordId>,
}

impl OrchestraFact {
    /// Construct a fact with sorted, deduplicated witness record IDs.
    pub fn new(
        predicate: impl Into<String>,
        terms: Vec<mneme_core::Value>,
        epistemic: EpistemicStatus,
        mut witness_records: Vec<mneme_core::RecordId>,
    ) -> Self {
        witness_records.sort();
        witness_records.dedup();
        Self {
            predicate: predicate.into(),
            terms,
            epistemic,
            witness_records,
        }
    }
}

/// Read-only epistemic and regime snapshot for one canonical claim record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimSnapshot {
    pub claim_id: mneme_core::RecordId,
    pub epistemic: EpistemicStatus,
    pub envelope: Option<ValidityEnvelope>,
    pub witness_records: Vec<mneme_core::RecordId>,
}

impl ClaimSnapshot {
    /// Construct a claim snapshot with sorted, deduplicated witness record IDs.
    pub fn new(
        claim_id: mneme_core::RecordId,
        epistemic: EpistemicStatus,
        envelope: Option<ValidityEnvelope>,
        mut witness_records: Vec<mneme_core::RecordId>,
    ) -> Self {
        witness_records.push(claim_id);
        witness_records.sort();
        witness_records.dedup();
        Self {
            claim_id,
            epistemic,
            envelope,
            witness_records,
        }
    }
}

/// Immutable, read-only evaluation context supplied to [`plan_workflow`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrchestraContext {
    pub facts: Vec<OrchestraFact>,
    pub claims: BTreeMap<mneme_core::RecordId, ClaimSnapshot>,
    pub world_state: BTreeMap<String, RegimeValue>,
    pub world_state_sources: BTreeMap<String, mneme_core::RecordId>,
}

struct StepMeter {
    remaining: u64,
}

impl crate::lineage::Meter for StepMeter {
    fn charge(&mut self, amount: u64) -> bool {
        if let Some(left) = self.remaining.checked_sub(amount) {
            self.remaining = left;
            true
        } else {
            self.remaining = 0;
            false
        }
    }
}

impl OrchestraContext {
    /// Create an empty orchestration context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one Datalog fact to this context.
    pub fn with_fact(mut self, fact: OrchestraFact) -> Self {
        self.facts.push(fact);
        self
    }

    /// Add one claim snapshot to this context.
    pub fn with_claim(mut self, claim: ClaimSnapshot) -> Self {
        self.claims.insert(claim.claim_id, claim);
        self
    }

    /// Insert one world-state fact for validity-envelope evaluation.
    pub fn with_world_fact(
        mut self,
        key: impl Into<String>,
        value: RegimeValue,
        source_record: Option<mneme_core::RecordId>,
    ) -> Self {
        let key_owned = key.into();
        self.world_state.insert(key_owned.clone(), value);
        if let Some(record_id) = source_record {
            self.world_state_sources.insert(key_owned, record_id);
        }
        self
    }

    /// Build a read-only context from a materialized [`crate::Build`] and explicit
    /// world-state snapshot.
    pub fn from_build_and_world_state(
        build: &crate::Build,
        world_state: BTreeMap<String, RegimeValue>,
    ) -> Self {
        let facts = extract_facts_from_build(build);
        Self {
            facts,
            claims: BTreeMap::new(),
            world_state,
            world_state_sources: BTreeMap::new(),
        }
    }

    /// Build a read-only context from a materialized [`crate::Build`] and committed
    /// [`mneme_memory::View`], extracting active facts, provenance roots, claims,
    /// validity envelopes, and world-state facts.
    pub fn from_build_and_view(build: &crate::Build, view: &mneme_memory::View) -> Self {
        let facts = extract_facts_from_build(build);
        let (world_state, world_state_sources) = extract_world_state_with_sources(view);
        let mut claims = BTreeMap::new();

        for record in &view.snapshot().records {
            if !is_active_view_record(view, record) {
                continue;
            }
            if record.kind == mneme_core::RecordKind::Assertion {
                let is_denial = record
                    .payload
                    .get("stance")
                    .or_else(|| record.payload.get("polarity"))
                    .and_then(mneme_core::Value::as_symbol)
                    .is_some_and(|sym| sym.as_str() == "deny");
                let epistemic = if is_denial {
                    EpistemicStatus::Rejected
                } else {
                    match record.assertion_lifecycle() {
                        Some(mneme_core::Lifecycle::Accepted) => EpistemicStatus::Accepted,
                        Some(mneme_core::Lifecycle::Proposed | mneme_core::Lifecycle::Disputed)
                        | None => EpistemicStatus::Proposed,
                        Some(
                            mneme_core::Lifecycle::Superseded | mneme_core::Lifecycle::Retracted,
                        ) => EpistemicStatus::Rejected,
                    }
                };
                let envelope = ValidityEnvelope::from_record(record);
                claims.insert(
                    record.record_id,
                    ClaimSnapshot::new(record.record_id, epistemic, envelope, Vec::new()),
                );
            }
        }

        Self {
            facts,
            claims,
            world_state,
            world_state_sources,
        }
    }
}

fn extract_facts_from_build(build: &crate::Build) -> Vec<OrchestraFact> {
    let mut meter = StepMeter {
        remaining: LINEAGE_RESOLVE_METER_STEPS,
    };
    let mut facts = Vec::new();

    if let Some(col) = &build.columnar {
        let mut resolver =
            crate::lineage::Resolver::new(crate::columnar_eval::ColumnarLineageGraph { db: col });
        let mut pred_names: Vec<(crate::interner::PredId, &str)> = col
            .interner
            .predicates_slice()
            .iter()
            .enumerate()
            .map(|(i, s)| (crate::interner::PredId(i as u16), s.as_str()))
            .collect();
        pred_names.sort_by_key(|&(_, name)| name);
        for (pred_id, predicate) in pred_names {
            let Some(rel) = col.relation(pred_id) else {
                continue;
            };
            for (arity, row) in col.canonical_sorted_rows(pred_id) {
                let Some(part) = rel.partition(arity) else {
                    continue;
                };
                if !part.is_active_row(row) {
                    continue;
                }
                let Some(terms) = col.interner.decode_tuple(part.tuples.get_slice(row)) else {
                    continue;
                };
                let mut roots = BTreeSet::new();
                if let Some(cid) = part.row_canonical(row)
                    && let Some(rec) = col.interner.get_record(cid)
                {
                    roots.insert(rec);
                }
                if let Ok(closure) = resolver.closure(&(pred_id, arity, row), &mut meter) {
                    roots.extend(closure.roots.iter().copied());
                }
                facts.push(OrchestraFact {
                    predicate: predicate.to_owned(),
                    terms,
                    epistemic: part.row_epistemic(row),
                    witness_records: roots.into_iter().collect(),
                });
            }
        }
        return facts;
    }

    let layered = build.lineage_facts();
    let mut resolver = crate::lineage::Resolver::over(&layered);
    for (predicate, rows) in &build.facts {
        for (terms, data) in rows {
            if !data.is_active() {
                continue;
            }
            let mut roots = BTreeSet::new();
            if let Some(canonical) = data.canonical {
                roots.insert(canonical);
            }
            roots.extend(data.canonical_roots.iter().copied());
            if let Ok(Some(closure)) = resolver.fact_closure(predicate, terms, &mut meter) {
                roots.extend(closure.roots.iter().copied());
            }
            facts.push(OrchestraFact {
                predicate: predicate.clone(),
                terms: terms.clone(),
                epistemic: data.epistemic,
                witness_records: roots.into_iter().collect(),
            });
        }
    }
    facts
}

/// One declarative guard attached to a [`WorkflowStep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepGuard {
    /// Requires at least one active Datalog fact matching `predicate`, optional
    /// positional `terms`, and epistemic status `>= min_epistemic`.
    RequiresPredicate {
        predicate: String,
        terms: Vec<Option<mneme_core::Value>>,
        min_epistemic: EpistemicStatus,
    },
    /// Forbids any active (`Proposed` or `Accepted`) Datalog fact matching
    /// `predicate` and optional positional `terms`.
    ForbidsPredicate {
        predicate: String,
        terms: Vec<Option<mneme_core::Value>>,
    },
    /// Requires `envelope` to evaluate to [`RegimeStatus::Current`] against
    /// the current world state (fails closed on `RegimeDrifted` or `Unverifiable`).
    RequiresCurrentRegime { envelope: ValidityEnvelope },
    /// Requires canonical claim `claim_id` to be present with
    /// `EpistemicStatus::Accepted` (never auto-promotes `Proposed` claims) and,
    /// if it carries a [`ValidityEnvelope`], to evaluate to [`RegimeStatus::Current`].
    RequiresAcceptedClaim { claim_id: mneme_core::RecordId },
    /// Declares a directed DAG dependency requiring `step_id` to be evaluated first
    /// and admitted before this step can be admitted.
    DependsOnStep { step_id: String },
}

/// One declarative workflow step in a [`WorkflowSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowStep {
    pub id: String,
    pub label: String,
    /// Scheduling priority (higher values are considered earlier among ready steps).
    pub priority: i64,
    /// Fixed-point Value-of-Information score in `0..=1_000_000` ppm.
    pub voi_ppm: u64,
    /// Resource cost units charged against [`OrchestraBudget::max_total_cost_units`].
    pub cost_units: u64,
    pub guards: Vec<StepGuard>,
}

impl WorkflowStep {
    /// Construct a workflow step with deterministic defaults.
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        priority: i64,
        voi_ppm: u64,
        cost_units: u64,
        guards: Vec<StepGuard>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            priority,
            voi_ppm,
            cost_units,
            guards,
        }
    }
}

/// Declarative workflow specification evaluated by VADAOrchestra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowSpec {
    pub id: String,
    pub version: String,
    pub steps: Vec<WorkflowStep>,
}

impl WorkflowSpec {
    /// Construct a workflow specification.
    pub fn new(
        id: impl Into<String>,
        version: impl Into<String>,
        steps: Vec<WorkflowStep>,
    ) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
            steps,
        }
    }
}

/// Bounded resource and VoI admission budget for workflow orchestration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrchestraBudget {
    /// Maximum number of steps admitted in one plan (`1..=HARD_MAX_ADMITTED_STEPS`).
    pub max_admitted_steps: u32,
    /// Maximum cumulative resource cost units (`0..=HARD_MAX_TOTAL_COST_UNITS`).
    pub max_total_cost_units: u64,
    /// Minimum required Value-of-Information in ppm (`0..=VOI_PPM_SCALE`).
    pub min_voi_ppm: u64,
}

impl Default for OrchestraBudget {
    fn default() -> Self {
        Self {
            max_admitted_steps: DEFAULT_MAX_ADMITTED_STEPS,
            max_total_cost_units: DEFAULT_MAX_TOTAL_COST_UNITS,
            min_voi_ppm: DEFAULT_MIN_VOI_PPM,
        }
    }
}

impl OrchestraBudget {
    /// Validate budget limits fail-closed.
    pub fn validate(&self) -> Result<(), OrchestraError> {
        if self.max_admitted_steps == 0 || self.max_admitted_steps > HARD_MAX_ADMITTED_STEPS {
            return Err(OrchestraError::InvalidBudget(format!(
                "max_admitted_steps {} must be in 1..={HARD_MAX_ADMITTED_STEPS}",
                self.max_admitted_steps
            )));
        }
        if self.max_total_cost_units > HARD_MAX_TOTAL_COST_UNITS {
            return Err(OrchestraError::InvalidBudget(format!(
                "max_total_cost_units {} exceeds hard ceiling {HARD_MAX_TOTAL_COST_UNITS}",
                self.max_total_cost_units
            )));
        }
        if self.min_voi_ppm > VOI_PPM_SCALE {
            return Err(OrchestraError::InvalidBudget(format!(
                "min_voi_ppm {} exceeds {VOI_PPM_SCALE}",
                self.min_voi_ppm
            )));
        }
        Ok(())
    }
}

/// Deterministic admission outcome for one [`WorkflowStep`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepDecision {
    Admitted,
    Deferred {
        reason: String,
    },
    BlockedByRegimeDrift {
        status: RegimeStatus,
    },
    BlockedByUnsatisfiedGuard {
        reasons: Vec<String>,
    },
    BudgetExhausted {
        required_cost_units: u64,
        remaining_cost_units: u64,
    },
}

/// Evaluated decision and provenance witnesses for one workflow step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedStep {
    pub step_id: String,
    pub label: String,
    pub priority: i64,
    pub voi_ppm: u64,
    pub cost_units: u64,
    pub decision: StepDecision,
    /// Strictly [`EpistemicStatus::Proposed`]; orchestration never auto-commits.
    pub epistemic: EpistemicStatus,
    pub witness_records: Vec<mneme_core::RecordId>,
}

/// Read-only, proposed-only deterministic execution plan emitted by [`plan_workflow`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrchestraPlan {
    pub workflow_id: String,
    pub workflow_version: String,
    /// Strictly [`EpistemicStatus::Proposed`]; orchestration never auto-commits.
    pub status: EpistemicStatus,
    /// Deterministic topological execution order of all [`StepDecision::Admitted`] steps.
    pub execution_order: Vec<String>,
    /// Evaluation record for every declared step in deterministic evaluation order.
    pub steps: Vec<PlannedStep>,
    /// Cumulative resource cost charged by all admitted steps.
    pub total_cost_units: u64,
    /// Total count of admitted steps.
    pub admitted_count: u32,
    /// Sorted, deduplicated provenance witness record IDs across all admitted steps.
    pub witness_records: Vec<mneme_core::RecordId>,
}

impl OrchestraPlan {
    /// Look up the planned outcome for `step_id`.
    pub fn step(&self, step_id: &str) -> Option<&PlannedStep> {
        self.steps.iter().find(|step| step.step_id == step_id)
    }
}

/// Evaluate `spec` against `context` under `budget` to produce a deterministic,
/// read-only, proposed-only [`OrchestraPlan`].
pub fn plan_workflow(
    spec: &WorkflowSpec,
    context: &OrchestraContext,
    budget: OrchestraBudget,
) -> Result<OrchestraPlan, OrchestraError> {
    budget.validate()?;
    validate_spec(spec)?;

    let step_map: BTreeMap<&str, &WorkflowStep> = spec
        .steps
        .iter()
        .map(|step| (step.id.as_str(), step))
        .collect();

    let (dependents, mut in_degree, deps_of) = build_dependency_graph(spec)?;
    let mut ready = BTreeSet::new();
    for step in &spec.steps {
        let deg = in_degree.get(step.id.as_str()).copied().unwrap_or(0);
        if deg == 0 {
            ready.insert(step_sort_key(step));
        }
    }

    let mut ordered_steps = Vec::with_capacity(spec.steps.len());
    while let Some(key) = ready.pop_first() {
        let step_id = key.3;
        let Some(&step) = step_map.get(step_id.as_str()) else {
            continue;
        };
        ordered_steps.push(step);
        if let Some(children) = dependents.get(step.id.as_str()) {
            for &child_id in children {
                if let Some(deg) = in_degree.get_mut(child_id) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0
                        && let Some(&child_step) = step_map.get(child_id)
                    {
                        ready.insert(step_sort_key(child_step));
                    }
                }
            }
        }
    }

    if ordered_steps.len() != spec.steps.len() {
        let cycle = find_deterministic_cycle(&deps_of, &in_degree);
        return Err(OrchestraError::CyclicDependency { cycle });
    }

    let mut admitted_ids = BTreeSet::new();
    let mut execution_order = Vec::new();
    let mut planned_steps = Vec::with_capacity(ordered_steps.len());
    let mut all_witnesses = BTreeSet::new();
    let mut total_cost_units = 0_u64;
    let mut admitted_count = 0_u32;

    for step in ordered_steps {
        let (decision, step_witnesses) = evaluate_step(
            step,
            context,
            &admitted_ids,
            &budget,
            admitted_count,
            total_cost_units,
        );
        if decision == StepDecision::Admitted {
            admitted_ids.insert(step.id.clone());
            execution_order.push(step.id.clone());
            admitted_count = admitted_count.saturating_add(1);
            total_cost_units = total_cost_units.saturating_add(step.cost_units);
            all_witnesses.extend(step_witnesses.iter().copied());
        }
        planned_steps.push(PlannedStep {
            step_id: step.id.clone(),
            label: step.label.clone(),
            priority: step.priority,
            voi_ppm: step.voi_ppm,
            cost_units: step.cost_units,
            decision,
            epistemic: EpistemicStatus::Proposed,
            witness_records: step_witnesses,
        });
    }

    Ok(OrchestraPlan {
        workflow_id: spec.id.clone(),
        workflow_version: spec.version.clone(),
        status: EpistemicStatus::Proposed,
        execution_order,
        steps: planned_steps,
        total_cost_units,
        admitted_count,
        witness_records: all_witnesses.into_iter().collect(),
    })
}

/// Convenience entry point building an [`OrchestraContext`] from `build` and `view`
/// and returning a strictly read-only, proposed-only [`OrchestraPlan`].
pub fn plan_workflow_in_build(
    spec: &WorkflowSpec,
    build: &crate::Build,
    view: &mneme_memory::View,
    budget: OrchestraBudget,
) -> Result<OrchestraPlan, OrchestraError> {
    let context = OrchestraContext::from_build_and_view(build, view);
    plan_workflow(spec, &context, budget)
}

type StepSortKey = (Reverse<i64>, Reverse<u64>, u64, String);

fn step_sort_key(step: &WorkflowStep) -> StepSortKey {
    (
        Reverse(step.priority),
        Reverse(step.voi_ppm),
        step.cost_units,
        step.id.clone(),
    )
}

fn validate_spec(spec: &WorkflowSpec) -> Result<(), OrchestraError> {
    if spec.id.trim().is_empty() {
        return Err(OrchestraError::InvalidSpec(
            "workflow id must be non-empty".to_owned(),
        ));
    }
    if spec.version.trim().is_empty() {
        return Err(OrchestraError::InvalidSpec(
            "workflow version must be non-empty".to_owned(),
        ));
    }
    let step_count = spec
        .steps
        .iter()
        .fold(0_u64, |acc, _| acc.saturating_add(1));
    if step_count > u64::from(MAX_WORKFLOW_STEPS) {
        return Err(OrchestraError::InvalidSpec(format!(
            "workflow declares {step_count} steps exceeding limit {MAX_WORKFLOW_STEPS}"
        )));
    }
    let mut seen = BTreeSet::new();
    for step in &spec.steps {
        if step.id.trim().is_empty() {
            return Err(OrchestraError::InvalidSpec(
                "workflow step id must be non-empty".to_owned(),
            ));
        }
        if !seen.insert(step.id.as_str()) {
            return Err(OrchestraError::InvalidSpec(format!(
                "duplicate workflow step id '{}'",
                step.id
            )));
        }
        if step.voi_ppm > VOI_PPM_SCALE {
            return Err(OrchestraError::InvalidSpec(format!(
                "step '{}' voi_ppm {} exceeds {VOI_PPM_SCALE}",
                step.id, step.voi_ppm
            )));
        }
    }
    Ok(())
}

type DepGraph<'a> = (
    BTreeMap<&'a str, BTreeSet<&'a str>>,
    BTreeMap<&'a str, u32>,
    BTreeMap<&'a str, BTreeSet<&'a str>>,
);

fn build_dependency_graph(spec: &WorkflowSpec) -> Result<DepGraph<'_>, OrchestraError> {
    let known: BTreeSet<&str> = spec.steps.iter().map(|step| step.id.as_str()).collect();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut in_degree: BTreeMap<&str, u32> = BTreeMap::new();
    let mut deps_of: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for step in &spec.steps {
        in_degree.entry(step.id.as_str()).or_insert(0);
        deps_of.entry(step.id.as_str()).or_default();
    }

    for step in &spec.steps {
        for guard in &step.guards {
            if let StepGuard::DependsOnStep { step_id } = guard {
                if !known.contains(step_id.as_str()) {
                    return Err(OrchestraError::InvalidSpec(format!(
                        "step '{}' depends on unknown step '{step_id}'",
                        step.id
                    )));
                }
                if step_id == &step.id {
                    return Err(OrchestraError::CyclicDependency {
                        cycle: vec![step.id.clone(), step.id.clone()],
                    });
                }
                let inserted = dependents
                    .entry(step_id.as_str())
                    .or_default()
                    .insert(step.id.as_str());
                if inserted {
                    deps_of
                        .entry(step.id.as_str())
                        .or_default()
                        .insert(step_id.as_str());
                    if let Some(deg) = in_degree.get_mut(step.id.as_str()) {
                        *deg = deg.saturating_add(1);
                    }
                }
            }
        }
    }

    Ok((dependents, in_degree, deps_of))
}

fn find_deterministic_cycle(
    deps_of: &BTreeMap<&str, BTreeSet<&str>>,
    in_degree: &BTreeMap<&str, u32>,
) -> Vec<String> {
    let remaining: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&node, &deg)| (deg > 0).then_some(node))
        .collect();
    let Some(&start) = remaining.first() else {
        return Vec::new();
    };
    let mut visited_index: BTreeMap<&str, usize> = BTreeMap::new();
    let mut path: Vec<&str> = Vec::new();
    let mut current = start;
    loop {
        if let Some(&pos) = visited_index.get(current) {
            let mut cycle: Vec<String> = path[pos..].iter().map(|&name| name.to_owned()).collect();
            cycle.push(current.to_owned());
            cycle.reverse();
            return cycle;
        }
        visited_index.insert(current, path.len());
        path.push(current);
        let next = deps_of
            .get(current)
            .and_then(|deps| deps.iter().find(|&&dep| remaining.contains(dep)).copied());
        match next {
            Some(dep) => current = dep,
            None => {
                return path.into_iter().map(str::to_owned).collect();
            }
        }
    }
}

fn evaluate_step(
    step: &WorkflowStep,
    context: &OrchestraContext,
    admitted_ids: &BTreeSet<String>,
    budget: &OrchestraBudget,
    admitted_count: u32,
    total_cost_units: u64,
) -> (StepDecision, Vec<mneme_core::RecordId>) {
    let mut witnesses = BTreeSet::new();
    let mut regime_failure: Option<RegimeStatus> = None;
    let mut guard_failures: Vec<String> = Vec::new();
    let mut unsatisfied_deps: Vec<String> = Vec::new();

    for guard in &step.guards {
        match guard {
            StepGuard::RequiresCurrentRegime { envelope } => {
                let status = evaluate_envelope(envelope, &context.world_state);
                if status == RegimeStatus::Current {
                    for pred in &envelope.predicates {
                        if let Some(&record_id) = context.world_state_sources.get(&pred.fact_key) {
                            witnesses.insert(record_id);
                        }
                    }
                } else if regime_failure.is_none() {
                    regime_failure = Some(status);
                }
            }
            StepGuard::RequiresAcceptedClaim { claim_id } => {
                let Some(claim) = context.claims.get(claim_id) else {
                    guard_failures.push(format!("required accepted claim {claim_id} is missing"));
                    continue;
                };
                if claim.epistemic != EpistemicStatus::Accepted {
                    guard_failures.push(format!(
                        "claim {claim_id} has epistemic status {:?}, not Accepted",
                        claim.epistemic
                    ));
                    continue;
                }
                if let Some(envelope) = &claim.envelope {
                    let status = evaluate_envelope(envelope, &context.world_state);
                    if status != RegimeStatus::Current {
                        if regime_failure.is_none() {
                            regime_failure = Some(status);
                        }
                        continue;
                    }
                    for pred in &envelope.predicates {
                        if let Some(&record_id) = context.world_state_sources.get(&pred.fact_key) {
                            witnesses.insert(record_id);
                        }
                    }
                }
                witnesses.insert(*claim_id);
                witnesses.extend(claim.witness_records.iter().copied());
            }
            StepGuard::RequiresPredicate {
                predicate,
                terms,
                min_epistemic,
            } => {
                let mut matched = false;
                for fact in &context.facts {
                    if fact_matches(fact, predicate, terms)
                        && epistemic_rank(fact.epistemic) >= epistemic_rank(*min_epistemic)
                    {
                        matched = true;
                        witnesses.extend(fact.witness_records.iter().copied());
                    }
                }
                if !matched {
                    guard_failures.push(format!(
                        "required predicate '{predicate}' (min {:?}) unsatisfied",
                        min_epistemic
                    ));
                }
            }
            StepGuard::ForbidsPredicate { predicate, terms } => {
                let forbidden_present = context.facts.iter().any(|fact| {
                    fact.epistemic != EpistemicStatus::Rejected
                        && fact_matches(fact, predicate, terms)
                });
                if forbidden_present {
                    guard_failures.push(format!("forbidden predicate '{predicate}' is active"));
                }
            }
            StepGuard::DependsOnStep { step_id } => {
                if !admitted_ids.contains(step_id) {
                    unsatisfied_deps.push(step_id.clone());
                }
            }
        }
    }

    let sorted_witnesses: Vec<mneme_core::RecordId> = witnesses.into_iter().collect();

    if let Some(status) = regime_failure {
        return (
            StepDecision::BlockedByRegimeDrift { status },
            sorted_witnesses,
        );
    }
    if !guard_failures.is_empty() {
        return (
            StepDecision::BlockedByUnsatisfiedGuard {
                reasons: guard_failures,
            },
            sorted_witnesses,
        );
    }
    if !unsatisfied_deps.is_empty() {
        unsatisfied_deps.sort();
        unsatisfied_deps.dedup();
        return (
            StepDecision::Deferred {
                reason: format!(
                    "upstream dependencies not admitted: {}",
                    unsatisfied_deps.join(", ")
                ),
            },
            sorted_witnesses,
        );
    }
    if step.voi_ppm < budget.min_voi_ppm {
        return (
            StepDecision::Deferred {
                reason: format!(
                    "voi_ppm {} below minimum threshold {}",
                    step.voi_ppm, budget.min_voi_ppm
                ),
            },
            sorted_witnesses,
        );
    }

    let remaining_cost = budget.max_total_cost_units.saturating_sub(total_cost_units);
    let exceeds_step_cap = admitted_count >= budget.max_admitted_steps;
    let exceeds_cost_cap = total_cost_units
        .checked_add(step.cost_units)
        .is_none_or(|next| next > budget.max_total_cost_units);
    if exceeds_step_cap || exceeds_cost_cap {
        return (
            StepDecision::BudgetExhausted {
                required_cost_units: step.cost_units,
                remaining_cost_units: remaining_cost,
            },
            sorted_witnesses,
        );
    }

    (StepDecision::Admitted, sorted_witnesses)
}

fn fact_matches(
    fact: &OrchestraFact,
    predicate: &str,
    pattern: &[Option<mneme_core::Value>],
) -> bool {
    if fact.predicate != predicate {
        return false;
    }
    if pattern.is_empty() {
        return true;
    }
    if fact.terms.len() != pattern.len() {
        return false;
    }
    fact.terms
        .iter()
        .zip(pattern.iter())
        .all(|(actual, expected)| match expected {
            Some(want) => actual == want,
            None => true,
        })
}

const fn epistemic_rank(status: EpistemicStatus) -> u8 {
    match status {
        EpistemicStatus::Rejected => EPISTEMIC_RANK_REJECTED,
        EpistemicStatus::Proposed => EPISTEMIC_RANK_PROPOSED,
        EpistemicStatus::Accepted => EPISTEMIC_RANK_ACCEPTED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelopes::{RegimeExpected, RegimeOp, RegimePredicate};

    fn rid(byte: u8) -> mneme_core::RecordId {
        mneme_core::RecordId::from_bytes([byte; 16])
    }

    #[test]
    fn rejects_cyclic_dependencies_fail_closed() {
        let spec = WorkflowSpec::new(
            "wf-cycle",
            "v1",
            vec![
                WorkflowStep::new(
                    "a",
                    "Step A",
                    10,
                    800_000,
                    10,
                    vec![StepGuard::DependsOnStep {
                        step_id: "b".to_owned(),
                    }],
                ),
                WorkflowStep::new(
                    "b",
                    "Step B",
                    10,
                    800_000,
                    10,
                    vec![StepGuard::DependsOnStep {
                        step_id: "a".to_owned(),
                    }],
                ),
            ],
        );
        let err = plan_workflow(&spec, &OrchestraContext::new(), OrchestraBudget::default())
            .expect_err("cycle must fail closed");
        assert!(matches!(err, OrchestraError::CyclicDependency { .. }));
        if let OrchestraError::CyclicDependency { cycle } = err {
            assert!(cycle.len() >= 2);
        }
    }

    #[test]
    fn proposed_claim_never_auto_promotes_for_accepted_guard() {
        let claim_id = rid(0x22);
        let ctx = OrchestraContext::new().with_claim(ClaimSnapshot::new(
            claim_id,
            EpistemicStatus::Proposed,
            None,
            Vec::new(),
        ));
        let spec = WorkflowSpec::new(
            "wf-claim",
            "v1",
            vec![WorkflowStep::new(
                "promote-guarded",
                "Guarded action",
                5,
                900_000,
                10,
                vec![StepGuard::RequiresAcceptedClaim { claim_id }],
            )],
        );
        let plan = plan_workflow(&spec, &ctx, OrchestraBudget::default()).expect("plan");
        assert_eq!(plan.status, EpistemicStatus::Proposed);
        assert!(plan.execution_order.is_empty());
        assert!(matches!(
            plan.step("promote-guarded").expect("step").decision,
            StepDecision::BlockedByUnsatisfiedGuard { .. }
        ));
    }

    #[test]
    fn regime_drift_blocks_step_and_defers_downstream_dependents() {
        let envelope = ValidityEnvelope::new(vec![RegimePredicate::new(
            "vault_size",
            RegimeOp::Lte,
            RegimeExpected::single(RegimeValue::integer(1_000)),
        )]);
        let ctx = OrchestraContext::new().with_world_fact(
            "vault_size",
            RegimeValue::integer(5_000),
            Some(rid(0x90)),
        );
        let spec = WorkflowSpec::new(
            "wf-regime",
            "v1",
            vec![
                WorkflowStep::new(
                    "verify",
                    "Verify under regime",
                    10,
                    900_000,
                    10,
                    vec![StepGuard::RequiresCurrentRegime { envelope }],
                ),
                WorkflowStep::new(
                    "publish",
                    "Publish",
                    5,
                    900_000,
                    10,
                    vec![StepGuard::DependsOnStep {
                        step_id: "verify".to_owned(),
                    }],
                ),
            ],
        );
        let plan = plan_workflow(&spec, &ctx, OrchestraBudget::default()).expect("plan");
        assert!(plan.execution_order.is_empty());
        assert!(matches!(
            plan.step("verify").expect("verify").decision,
            StepDecision::BlockedByRegimeDrift {
                status: RegimeStatus::RegimeDrifted { .. }
            }
        ));
        assert!(matches!(
            plan.step("publish").expect("publish").decision,
            StepDecision::Deferred { .. }
        ));
    }
}

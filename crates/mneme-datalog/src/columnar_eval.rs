//! Columnar interned Datalog evaluator over [`crate::relation::ColumnarDatabase`].
//!
//! Evaluates canonical base facts, stratified semi-naive fixpoints, CSR-accelerated
//! 2-way joins, Worst-Case Optimal Free Join over flat [`CompactTrie`]s, aggregates,
//! magic-sets demand programs, and Well-Founded Semantics directly on `ValueId(u32)`
//! and `RowId(u32)` handles with zero intermediate `BTreeMap<String, Value>` bindings.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

use crate::interner::{Interner, PredId, RecordIdIdx, RuleIdx, SourceKeyId, ValueId, VaultId};
use crate::provenance_arena::{
    ALWAYS_VALIDITY_ID, CompactPremise, PRIMARY_VAULT_SET_ID, PremiseExtra, RowExtras,
    SupportExtras, epistemic_to_u8,
};
use crate::relation::{
    ArityPartition, ColumnarDatabase, CompactTrie, ProjectedCsrKey, ROW_FLAG_ACTIVE,
    ROW_FLAG_HAS_EXTRAS, RowId,
};

/// Result of one columnar Datalog evaluation.
pub(crate) struct ColumnarBuildResult {
    pub db: ColumnarDatabase,
    pub coverage: Vec<crate::Coverage>,
    pub status: crate::ExecutionStatus,
    pub work: u64,
    pub support_truncated: bool,
    pub limit_reached: bool,
    pub declaration_valid: bool,
    pub negation_semantics: crate::NegationSemantics,
}

/// Whether `bundle` can run directly on the columnar interned engine.
///
/// E-graph rewrite actions and DatalogMTL / Allen temporal interval literals
/// continue to use the reference engine so every specialized feature keeps
/// exact semantics.
pub(crate) fn can_use_columnar(bundle: &crate::RuleBundle) -> bool {
    !crate::egraph::bundle_has_rules(bundle) && !crate::engine::bundle_has_temporal_literals(bundle)
}

/// Budget tracker with amortized wall-clock checking for tight integer loops.
pub(crate) struct ColumnarBudget<'a> {
    pub limits: &'a crate::Limits,
    pub work: u64,
    pub stored_rows: u64,
    pub start: std::time::Instant,
    pub cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub status: crate::ExecutionStatus,
    pub limit_reached: bool,
    pub support_truncated: bool,
    pub max_intervals_per_fact: u64,
    max_time_duration: Option<std::time::Duration>,
    clock_countdown: u32,
}

impl<'a> ColumnarBudget<'a> {
    pub(crate) fn new(
        limits: &'a crate::Limits,
        start: std::time::Instant,
        cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        max_intervals_per_fact: u64,
    ) -> Self {
        let max_time_duration = u64::try_from(limits.max_time_ms)
            .ok()
            .map(std::time::Duration::from_millis);
        Self {
            limits,
            work: 0,
            stored_rows: 0,
            start,
            cancellation,
            status: crate::ExecutionStatus::Complete,
            limit_reached: false,
            support_truncated: false,
            max_intervals_per_fact,
            max_time_duration,
            clock_countdown: 0,
        }
    }

    #[inline]
    pub(crate) fn is_active(&self) -> bool {
        self.status == crate::ExecutionStatus::Complete
    }

    #[inline]
    pub(crate) fn remaining_steps(&self) -> u64 {
        self.limits.max_work.saturating_sub(self.work)
    }

    #[inline]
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

    /// Charge `amount` work units, checking cancellation and wall-clock budget.
    #[inline]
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
        let Some(limit) = self.max_time_duration else {
            self.stop(crate::ExecutionStatus::Timeout);
            return false;
        };
        if self.clock_countdown == 0 || limit.is_zero() {
            self.clock_countdown = 256;
            if self.start.elapsed() > limit {
                self.stop(crate::ExecutionStatus::Timeout);
                return false;
            }
        } else {
            self.clock_countdown = self.clock_countdown.saturating_sub(1);
        }
        true
    }

    /// Force an exact wall-clock check (called at round/phase boundaries).
    #[allow(unknown_lints, ambient_clock)]
    pub(crate) fn check_clock_now(&mut self) -> bool {
        if self.cancelled() {
            self.stop(crate::ExecutionStatus::Cancelled);
            return false;
        }
        let Some(limit) = self.max_time_duration else {
            self.stop(crate::ExecutionStatus::Timeout);
            return false;
        };
        if self.start.elapsed() > limit {
            self.stop(crate::ExecutionStatus::Timeout);
            return false;
        }
        true
    }

    #[inline]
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

impl crate::lineage::Meter for ColumnarBudget<'_> {
    fn charge(&mut self, amount: u64) -> bool {
        ColumnarBudget::charge(self, amount)
    }
}

/// Evaluation state for one columnar build.
struct ColumnarEval<'a> {
    db: ColumnarDatabase,
    bundle: &'a crate::RuleBundle,
    context: &'a crate::BuildContext,
    budget: ColumnarBudget<'a>,
    negation_oracle: Option<&'a ColumnarDatabase>,
    negation_semantics: crate::NegationSemantics,
    coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    base_coverage: std::collections::BTreeMap<String, crate::CoverageStatus>,
    coverage_reasons: std::collections::BTreeMap<String, String>,
    participating_vaults: std::collections::BTreeSet<String>,
    at: Option<mneme_core::Timestamp>,
    magic_prefix: String,
    derivation_eligibility: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    /// Per-predicate delta rows emitted during the current semi-naive round.
    round_deltas: Vec<Vec<(usize, RowId)>>,
    is_recording_deltas: bool,
}

impl<'a> ColumnarEval<'a> {
    fn new(
        bundle: &'a crate::RuleBundle,
        context: &'a crate::BuildContext,
        budget: ColumnarBudget<'a>,
        at: Option<mneme_core::Timestamp>,
        negation_semantics: crate::NegationSemantics,
        participating_vaults: std::collections::BTreeSet<String>,
    ) -> Self {
        let db = ColumnarDatabase::new(
            context.served_revision,
            context.scope.clone(),
            context.rule_bundle_version.clone(),
        );
        Self {
            db,
            bundle,
            context,
            budget,
            negation_oracle: None,
            negation_semantics,
            coverage: std::collections::BTreeMap::new(),
            base_coverage: std::collections::BTreeMap::new(),
            coverage_reasons: std::collections::BTreeMap::new(),
            participating_vaults,
            at,
            magic_prefix: String::new(),
            derivation_eligibility: std::collections::BTreeMap::new(),
            round_deltas: Vec::new(),
            is_recording_deltas: false,
        }
    }

    #[inline]
    fn is_magic_pred_name(&self, name: &str) -> bool {
        !self.magic_prefix.is_empty() && name.starts_with(&self.magic_prefix)
    }

    fn coverage_status(&self, predicate: &str) -> crate::CoverageStatus {
        if self.is_magic_pred_name(predicate) {
            return crate::CoverageStatus::Complete;
        }
        self.coverage
            .get(predicate)
            .copied()
            .unwrap_or(crate::CoverageStatus::Unknown)
    }

    fn mark_incomplete(&mut self, predicate: &str, reason: &str) {
        self.coverage
            .insert(predicate.to_owned(), crate::CoverageStatus::Incomplete);
        self.coverage_reasons
            .insert(predicate.to_owned(), reason.to_owned());
        if self.budget.status == crate::ExecutionStatus::Complete {
            self.budget.status = crate::ExecutionStatus::Partial;
        }
    }

    fn initialize_base_coverage(
        &mut self,
        incomplete_extents: &std::collections::BTreeSet<String>,
    ) {
        for &predicate in crate::engine::canonical_extents() {
            let status = if incomplete_extents.contains(predicate) {
                crate::CoverageStatus::Incomplete
            } else {
                crate::CoverageStatus::Complete
            };
            self.base_coverage.insert(predicate.to_owned(), status);
            self.coverage.insert(predicate.to_owned(), status);
            if status == crate::CoverageStatus::Incomplete {
                self.coverage_reasons.insert(
                    predicate.to_owned(),
                    "base extent marked incomplete by caller".to_owned(),
                );
            }
        }
        for predicate in self.bundle.base_predicates.keys() {
            let status = if crate::rules::canonical_schema(predicate).is_none() {
                crate::CoverageStatus::Unknown
            } else if incomplete_extents.contains(predicate) {
                crate::CoverageStatus::Incomplete
            } else {
                crate::CoverageStatus::Complete
            };
            self.base_coverage.insert(predicate.clone(), status);
            self.coverage.insert(predicate.clone(), status);
            if status == crate::CoverageStatus::Incomplete {
                self.coverage_reasons.insert(
                    predicate.clone(),
                    "base extent marked incomplete by caller".to_owned(),
                );
            }
        }
    }

    fn stop_loading(&mut self) {
        let base_names: Vec<String> = self.base_coverage.keys().cloned().collect();
        for name in base_names {
            self.coverage
                .insert(name.clone(), crate::CoverageStatus::Incomplete);
            self.base_coverage
                .insert(name.clone(), crate::CoverageStatus::Incomplete);
            self.coverage_reasons.insert(
                name,
                "loading stopped before all base facts were read".to_owned(),
            );
        }
    }

    fn record_delta(&mut self, pred_id: PredId, arity: usize, row: RowId) {
        if !self.is_recording_deltas {
            return;
        }
        let idx = usize::from(pred_id.0);
        if self.round_deltas.len() <= idx {
            self.round_deltas.resize_with(idx + 1, Vec::new);
        }
        self.round_deltas[idx].push((arity, row));
    }

    fn take_round_deltas(&mut self) -> Vec<Vec<(usize, RowId)>> {
        let mut out = Vec::with_capacity(self.round_deltas.len());
        for bucket in &mut self.round_deltas {
            if bucket.len() > 1 {
                bucket.sort_unstable();
                bucket.dedup();
            }
            out.push(std::mem::take(bucket));
        }
        out
    }

    fn finalize(self) -> ColumnarBuildResult {
        let coverage = final_coverage_columnar(&self);
        let status = overall_status_columnar(self.budget.status, &coverage);
        let declaration_valid = crate::engine::declarations_match_crate(self.bundle);
        ColumnarBuildResult {
            db: self.db,
            coverage,
            status,
            work: self.budget.work,
            support_truncated: self.budget.support_truncated,
            limit_reached: self.budget.limit_reached,
            declaration_valid,
            negation_semantics: self.negation_semantics,
        }
    }
}

/// Parameters for building a columnar projection from vault sources.
pub(crate) struct ColumnarBuildParams<'a> {
    pub sources: &'a [crate::engine::VaultSource<'a>],
    pub request: &'a crate::BuildRequest,
    pub context: &'a crate::BuildContext,
    pub program: &'a crate::RuleProgram,
    pub start: std::time::Instant,
    pub config: crate::EvaluationConfig,
    pub demand: Option<&'a crate::magic::DemandQuery>,
}

/// Load canonical base extents and evaluate rules on the columnar interned engine.
pub(crate) fn build_columnar(params: ColumnarBuildParams<'_>) -> ColumnarBuildResult {
    let ColumnarBuildParams {
        sources,
        request,
        context,
        program,
        start,
        config,
        demand,
    } = params;
    let participating_vaults: std::collections::BTreeSet<String> =
        sources.iter().map(|s| s.alias.to_owned()).collect();
    let budget = ColumnarBudget::new(
        &request.limits,
        start,
        request.cancellation.clone(),
        config.temporal.max_intervals_per_fact,
    );
    let mut eval = ColumnarEval::new(
        &request.bundle,
        context,
        budget,
        request.at,
        config.negation,
        participating_vaults,
    );
    eval.initialize_base_coverage(&request.incomplete_extents);
    load_base_facts_columnar(sources, &mut eval);
    evaluate_program_on_eval(&mut eval, program, config.mode, demand);
    eval.finalize()
}

/// Load ONLY canonical base extents into a [`ColumnarDatabase`] (for standing-view base caching).
pub(crate) fn load_base_only_columnar(
    sources: &[crate::engine::VaultSource<'_>],
    request: &crate::BuildRequest,
    context: &crate::BuildContext,
    start: std::time::Instant,
    config: crate::EvaluationConfig,
) -> ColumnarBuildResult {
    let participating_vaults: std::collections::BTreeSet<String> =
        sources.iter().map(|s| s.alias.to_owned()).collect();
    let budget = ColumnarBudget::new(
        &request.limits,
        start,
        request.cancellation.clone(),
        config.temporal.max_intervals_per_fact,
    );
    let mut eval = ColumnarEval::new(
        &request.bundle,
        context,
        budget,
        request.at,
        config.negation,
        participating_vaults,
    );
    eval.initialize_base_coverage(&request.incomplete_extents);
    load_base_facts_columnar(sources, &mut eval);
    eval.finalize()
}

/// Evaluate rules (with optional demand rewriting) starting from a pre-loaded base [`ColumnarDatabase`].
pub(crate) fn evaluate_rules_on_base(
    base_db: ColumnarDatabase,
    request: &crate::BuildRequest,
    context: &crate::BuildContext,
    program: &crate::RuleProgram,
    start: std::time::Instant,
    config: crate::EvaluationConfig,
    demand: Option<&crate::magic::DemandQuery>,
) -> ColumnarBuildResult {
    let participating_vaults =
        std::collections::BTreeSet::from([crate::PRIMARY_VAULT_ALIAS.to_owned()]);
    // Standing-view base extents are already materialized on disk; `Limits::max_result_rows`
    // bounds the derived facts materialized by this query evaluation on top of the standing view.
    let budget = ColumnarBudget::new(
        &request.limits,
        start,
        request.cancellation.clone(),
        config.temporal.max_intervals_per_fact,
    );
    let mut eval = ColumnarEval::new(
        &request.bundle,
        context,
        budget,
        request.at,
        config.negation,
        participating_vaults,
    );
    eval.db = base_db;
    eval.db.provenance.default_revision = context.served_revision;
    eval.db.provenance.default_scope = context.scope.clone();
    eval.db.provenance.default_rule_version = context.rule_bundle_version.clone();
    eval.initialize_base_coverage(&request.incomplete_extents);
    evaluate_program_on_eval(&mut eval, program, config.mode, demand);
    eval.finalize()
}

fn evaluate_program_on_eval(
    eval: &mut ColumnarEval<'_>,
    program: &crate::RuleProgram,
    mode: crate::EvaluationMode,
    demand: Option<&crate::magic::DemandQuery>,
) {
    if !eval.budget.is_active() {
        update_derived_coverage_columnar(eval);
        return;
    }
    if mode == crate::EvaluationMode::WellFounded {
        evaluate_well_founded_columnar(eval);
        return;
    }
    if let Some(demand) = demand {
        let magic = crate::magic::rewrite_for_demand(eval.bundle, program, demand);
        eval.magic_prefix = magic.magic_prefix.clone();
        // Materialize magic demand seed facts before stratum evaluation.
        for (seed_pred, seed_values) in &magic.seeds {
            if !insert_magic_seed(eval, seed_pred, seed_values) {
                break;
            }
        }
        evaluate_rule_slice_columnar(eval, &magic.rules, &magic.strata);
        // Strip synthetic magic relations so they never inflate row counts or memory.
        if !eval.magic_prefix.is_empty() {
            let prefix = eval.magic_prefix.clone();
            for (idx, rel) in eval.db.relations.iter_mut().enumerate() {
                if eval
                    .db
                    .interner
                    .get_predicate(PredId(idx as u16))
                    .is_some_and(|name| name.starts_with(&prefix))
                {
                    *rel = crate::relation::CompactRelation::default();
                }
            }
        }
    } else {
        evaluate_rule_slice_columnar(eval, &eval.bundle.rules, &program.strata);
    }
}

fn insert_magic_seed(
    eval: &mut ColumnarEval<'_>,
    predicate: &str,
    values: &[mneme_core::Value],
) -> bool {
    let Ok(pred_id) = eval.db.ensure_predicate(predicate) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return false;
    };
    let mut ids = Vec::with_capacity(values.len());
    for v in values {
        let Ok(id) = eval.db.interner.symbols.intern_ref(v) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        ids.push(id);
    }
    let Some(sid) = eval.db.provenance.push_support(
        Interner::CANONICAL_RULE_IDX,
        crate::EpistemicStatus::Accepted,
        PRIMARY_VAULT_SET_ID,
        crate::provenance_arena::SupportCompleteness::Complete,
        &[],
        0,
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return false;
    };
    if let Some(rel) = eval.db.relation_mut(pred_id) {
        let part = rel.partition_mut(ids.len());
        if part.lookup(&ids).is_none() {
            let _ = part.insert_new(
                &ids,
                crate::EpistemicStatus::Accepted,
                crate::NodeOrigin::Derived,
                sid,
                None,
            );
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Direct columnar base-fact loading (zero intermediate FactKey / Derivation)
// ---------------------------------------------------------------------------

struct ColumnarLoadCtx<'a> {
    alias: &'a str,
    vault_id: VaultId,
    vault_set_id: u16,
    served_revision: mneme_core::WorkspaceRevisionId,
    view: &'a mneme_memory::View,
    current_sources: &'a crate::engine::AvailabilityMap,
    all_views: &'a [&'a mneme_memory::View],
}

impl ColumnarLoadCtx<'_> {
    #[inline]
    fn has_record(&self, id: mneme_core::RecordId) -> bool {
        self.all_views.iter().any(|view| view.record(id).is_ok())
    }

    #[inline]
    fn has_live_record(&self, id: mneme_core::RecordId) -> bool {
        self.all_views.iter().any(|view| {
            view.record(id)
                .ok()
                .is_some_and(|record| !is_suppressed_record(view, record))
        })
    }

    #[inline]
    fn has_live_entity(&self, id: mneme_core::RecordId, scope: &mneme_core::ScopeId) -> bool {
        self.all_views.iter().any(|view| {
            view.record(id).ok().is_some_and(|record| {
                record.scope == *scope
                    && record.kind == mneme_core::RecordKind::Entity
                    && !is_suppressed_record(view, record)
            })
        })
    }

    #[inline]
    fn wants_vault_predicate(&self, eval: &ColumnarEval<'_>, predicate: &str) -> bool {
        eval.bundle.base_predicates.contains_key(predicate)
    }
}

fn is_suppressed_record(view: &mneme_memory::View, record: &mneme_core::RecordEnvelope) -> bool {
    view.suppression_for(record).is_some_and(|suppression| {
        matches!(
            suppression.mode,
            mneme_store::SuppressionMode::Withdrawn | mneme_store::SuppressionMode::Forgotten
        )
    })
}

fn load_base_facts_columnar(
    sources: &[crate::engine::VaultSource<'_>],
    eval: &mut ColumnarEval<'_>,
) {
    let all_views: Vec<&mneme_memory::View> = sources.iter().map(|s| s.view).collect();
    // Pre-intern common canonical predicates so lookup is O(1).
    for &pred in crate::engine::canonical_extents() {
        let _ = eval.db.ensure_predicate(pred);
    }
    for source in sources {
        eval.derivation_eligibility.clear();
        let Ok(vault_id) = eval.db.interner.intern_vault(source.alias) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            eval.stop_loading();
            return;
        };
        let vault_set_id = eval.db.provenance.intern_vault_set(vec![vault_id]);
        let ctx = ColumnarLoadCtx {
            alias: source.alias,
            vault_id,
            vault_set_id,
            served_revision: source.served_revision,
            view: source.view,
            current_sources: source.current_sources,
            all_views: &all_views,
        };
        for record in &source.view.snapshot().records {
            if record.scope != eval.context.scope {
                continue;
            }
            if !eval.budget.charge(1) {
                eval.stop_loading();
                return;
            }
            load_record_columnar(&ctx, record, eval);
            if !eval.budget.is_active() {
                eval.stop_loading();
                return;
            }
        }
    }
}

struct CanonicalRowMeta<'a> {
    record: &'a mneme_core::RecordEnvelope,
    sources: Vec<crate::SourceKey>,
    availability: Option<String>,
    validity: crate::FactValidity,
    epistemic: crate::EpistemicStatus,
}

fn plain_row_meta(record: &mneme_core::RecordEnvelope) -> CanonicalRowMeta<'_> {
    CanonicalRowMeta {
        record,
        sources: Vec::new(),
        availability: None,
        validity: crate::FactValidity::always(),
        epistemic: crate::provenance::record_epistemic_status(record),
    }
}

fn load_record_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    if ctx.wants_vault_predicate(eval, "vault_record") {
        let Ok(v_alias) = eval
            .db
            .interner
            .symbols
            .intern(mneme_core::Value::string(ctx.alias.to_owned()))
        else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        let Ok(v_rec) = eval.db.interner.intern_record_value(record.record_id) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        insert_canonical_columnar(
            ctx,
            eval,
            "vault_record",
            &[v_alias, v_rec],
            &plain_row_meta(record),
        );
    }
    match record.kind {
        mneme_core::RecordKind::Entity => load_entity_columnar(ctx, record, eval),
        mneme_core::RecordKind::Relation => load_relation_columnar(ctx, record, eval),
        mneme_core::RecordKind::Assertion => load_assertion_columnar(ctx, record, eval),
        mneme_core::RecordKind::Evidence => load_evidence_columnar(ctx, record, eval),
        mneme_core::RecordKind::Document => load_document_columnar(ctx, record, eval),
        mneme_core::RecordKind::SourceRevision => load_source_columnar(ctx, record, eval),
        mneme_core::RecordKind::Derivation => load_derivation_columnar(ctx, record, eval),
        mneme_core::RecordKind::Episode => {
            if !is_suppressed_record(ctx.view, record)
                && let Some(terms) = crate::verdict::extract_terms(record)
            {
                let Some(ids) = intern_value_slice(eval, &terms) else {
                    return;
                };
                insert_canonical_pair_columnar(
                    ctx,
                    eval,
                    "verdict",
                    "vault_verdict",
                    &ids,
                    &plain_row_meta(record),
                );
            }
        }
        mneme_core::RecordKind::OracleVerdict => load_oracle_verdict_columnar(ctx, record, eval),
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

fn intern_value_slice(
    eval: &mut ColumnarEval<'_>,
    values: &[mneme_core::Value],
) -> Option<Vec<ValueId>> {
    let mut ids = Vec::with_capacity(values.len());
    for v in values {
        match eval.db.interner.symbols.intern_ref(v) {
            Ok(id) => ids.push(id),
            Err(_) => {
                eval.budget.stop(crate::ExecutionStatus::Partial);
                return None;
            }
        }
    }
    Some(ids)
}

fn insert_canonical_pair_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    eval: &mut ColumnarEval<'_>,
    base_pred: &str,
    vault_pred: &str,
    terms: &[ValueId],
    meta: &CanonicalRowMeta<'_>,
) {
    if ctx.wants_vault_predicate(eval, vault_pred) {
        let Ok(alias_id) = eval
            .db
            .interner
            .symbols
            .intern(mneme_core::Value::string(ctx.alias.to_owned()))
        else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        let mut vault_terms = Vec::with_capacity(terms.len().saturating_add(1));
        vault_terms.push(alias_id);
        vault_terms.extend_from_slice(terms);
        insert_canonical_columnar(ctx, eval, vault_pred, &vault_terms, meta);
    }
    insert_canonical_columnar(ctx, eval, base_pred, terms, meta);
}

fn insert_canonical_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    eval: &mut ColumnarEval<'_>,
    predicate: &str,
    terms: &[ValueId],
    meta: &CanonicalRowMeta<'_>,
) {
    if !eval.budget.charge(1) {
        return;
    }
    let Ok(pred_id) = eval.db.ensure_predicate(predicate) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let is_new = eval
        .db
        .relation(pred_id)
        .and_then(|rel| rel.partition(terms.len()))
        .is_none_or(|part| part.lookup(terms).is_none());
    if is_new && !eval.budget.charge_row() {
        return;
    }
    let Ok(record_idx) = eval.db.interner.intern_record(meta.record.record_id) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let Ok(kind_pred_id) = eval.db.interner.intern_predicate(meta.record.kind.symbol()) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let mut source_ids: Vec<SourceKeyId> = Vec::with_capacity(meta.sources.len());
    for &src in &meta.sources {
        let Ok(sid) = eval.db.interner.intern_source(src) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        source_ids.push(sid);
    }
    source_ids.sort_unstable();
    source_ids.dedup();

    let is_simple_canonical = source_ids.is_empty()
        && meta.availability.is_none()
        && ctx.vault_id == Interner::PRIMARY_VAULT_ID
        && ctx.vault_set_id == PRIMARY_VAULT_SET_ID;
    let premise = if is_simple_canonical {
        CompactPremise::canonical_leaf(kind_pred_id, record_idx, meta.epistemic)
    } else {
        let Some(extra_idx) = eval.db.provenance.push_premise_extra(PremiseExtra {
            terms: Vec::new(),
            canonical: Some(record_idx),
            canonical_roots: vec![record_idx],
            sources: source_ids.clone(),
            source_availability: meta.availability.clone(),
            vault: Some(ctx.vault_id),
            vault_set_id: ctx.vault_set_id,
            absent: false,
            coverage: None,
            positive_row: None,
        }) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        CompactPremise::extra(
            kind_pred_id,
            extra_idx,
            meta.epistemic,
            crate::provenance_arena::PremisePresence::Present,
            crate::NodeOrigin::Canonical,
        )
    };

    let validity_id = eval.db.provenance.intern_validity(meta.validity.clone());
    let temporal_params = meta.validity.to_temporal_parameters();
    let needs_support_extras = !source_ids.is_empty()
        || !temporal_params.is_empty()
        || ctx.served_revision != eval.db.provenance.default_revision;
    let extras_id = if needs_support_extras {
        let Some(eid) = eval.db.provenance.push_support_extras(SupportExtras {
            sources: source_ids.clone(),
            temporal_parameters: temporal_params,
            revision: (ctx.served_revision != eval.db.provenance.default_revision)
                .then_some(ctx.served_revision),
            rule_version: Some("1".to_owned()),
        }) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        eid
    } else {
        0
    };

    let max_supports = eval.budget.limits.max_supports_per_fact;
    if is_new {
        let Some(support_id) = eval.db.provenance.push_support(
            Interner::CANONICAL_RULE_IDX,
            meta.epistemic,
            ctx.vault_set_id,
            crate::provenance_arena::SupportCompleteness::Complete,
            &[premise],
            extras_id,
        ) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        let row_extras = RowExtras {
            canonical: Some(record_idx),
            validity_id,
            vault_set_id: ctx.vault_set_id,
            local_sources: source_ids,
            local_roots: vec![record_idx],
        };
        if let Some(rel) = eval.db.relation_mut(pred_id) {
            let part = rel.partition_mut(terms.len());
            let _ = part.insert_new(
                terms,
                meta.epistemic,
                crate::NodeOrigin::Canonical,
                support_id,
                Some(row_extras),
            );
        }
    } else {
        let _ = merge_existing_columnar(
            eval,
            pred_id,
            terms,
            MergeIncoming {
                rule_idx: Interner::CANONICAL_RULE_IDX,
                epistemic: meta.epistemic,
                vault_set_id: ctx.vault_set_id,
                validity: &meta.validity,
                premises: &[premise],
                support_truncated: false,
                support_extras_id: extras_id,
                local_sources: &source_ids,
                local_roots: &[record_idx],
                max_supports,
            },
        );
    }
}

fn load_entity_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    if is_suppressed_record(ctx.view, record) {
        return;
    }
    let entity_type = record
        .payload
        .get("entity-type")
        .and_then(mneme_core::Value::as_symbol)
        .map(|s| mneme_core::Value::symbol(s.as_str().to_owned()))
        .unwrap_or_else(|| mneme_core::Value::symbol("unknown"));
    let label = record
        .payload
        .get("label")
        .and_then(mneme_core::Value::as_string)
        .map(|s| mneme_core::Value::string(s.to_owned()))
        .unwrap_or_else(|| mneme_core::Value::string(""));
    let (Ok(v0), Ok(v1), Ok(v2)) = (
        eval.db.interner.intern_record_value(record.record_id),
        eval.db.interner.symbols.intern(entity_type),
        eval.db.interner.symbols.intern(label),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let meta = plain_row_meta(record);
    insert_canonical_pair_columnar(ctx, eval, "entity", "vault_entity", &[v0, v1, v2], &meta);

    if mneme_memory::is_playbook_record(record)
        && let Ok(playbook) = mneme_memory::ProceduralPlaybook::parse(record.clone())
        && let Ok(version) = i64::try_from(playbook.version)
        && let Ok(eligibility) = ctx.view.evaluate_playbook_with_sources(
            &playbook,
            &record.scope,
            Some(ctx.current_sources),
        )
    {
        let (Ok(p0), Ok(p1), Ok(p2)) = (
            eval.db.interner.intern_record_value(playbook.playbook_id),
            eval.db
                .interner
                .symbols
                .intern(mneme_core::Value::integer(version)),
            eval.db
                .interner
                .symbols
                .intern(mneme_core::Value::symbol(eligibility.name())),
        ) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        insert_canonical_pair_columnar(
            ctx,
            eval,
            "playbook",
            "vault_playbook",
            &[p0, p1, p2],
            &meta,
        );
    }
}

fn load_relation_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    if is_suppressed_record(ctx.view, record) {
        return;
    }
    let (Some(from), Some(to)) = (
        record.reference_target("from"),
        record.reference_target("to"),
    ) else {
        return;
    };
    if !ctx.has_record(from) || !ctx.has_record(to) {
        return;
    }
    let rel_sym_str = record
        .payload
        .get("relation-type")
        .and_then(mneme_core::Value::as_symbol)
        .map(mneme_core::Symbol::as_str)
        .unwrap_or("unknown");
    let is_entity_merge =
        rel_sym_str == crate::SAME_ENTITY_PREDICATE || rel_sym_str == crate::ALIAS_OF_RELATION;
    if is_entity_merge
        && (!ctx.has_live_entity(from, &eval.context.scope)
            || !ctx.has_live_entity(to, &eval.context.scope))
    {
        return;
    }
    let (Ok(v0), Ok(v1), Ok(v2)) = (
        eval.db
            .interner
            .symbols
            .intern(mneme_core::Value::symbol(rel_sym_str.to_owned())),
        eval.db.interner.intern_record_value(from),
        eval.db.interner.intern_record_value(to),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    insert_canonical_pair_columnar(
        ctx,
        eval,
        "relation",
        "vault_relation",
        &[v0, v1, v2],
        &plain_row_meta(record),
    );
}

fn load_assertion_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    let Ok(assertion) = mneme_memory::AssertionView::parse(record.clone()) else {
        return;
    };
    let admission = mneme_kernel::admission::AssertionAdmissionInput {
        has_accepted_decision: assertion.lifecycle == mneme_core::Lifecycle::Accepted
            && ctx.view.accepted_decision(&assertion).unwrap_or(false),
        has_current_basis: ctx.view.assertion_has_current_basis(&assertion),
        suppressed: is_suppressed_record(ctx.view, record),
        subject_live: ctx.has_record(assertion.subject),
    };
    if !mneme_kernel::admission::assertion_admissible(&admission) {
        return;
    }
    let (base_pred, vault_pred) = match assertion.stance {
        mneme_memory::Stance::Affirm => ("assertion", "vault_assertion"),
        mneme_memory::Stance::Deny => ("denial", "vault_denial"),
        mneme_memory::Stance::Hypothesis => {
            if eval.context.scope.class() == mneme_core::ScopeClass::Hypothesis {
                ("hypothesis", "vault_hypothesis")
            } else {
                return;
            }
        }
    };
    if let Some(at) = eval.at
        && !mneme_kernel::temporal::validity_contains(
            mneme_memory::valid_time_to_kernel(assertion.valid_time),
            i128::from(at.nanos()),
        )
    {
        return;
    }
    let mut sources = std::collections::BTreeSet::new();
    let mut availability = None;
    for evidence_id in &assertion.evidence {
        let Ok(evidence) = ctx.view.evidence(*evidence_id) else {
            continue;
        };
        if evidence.relation != mneme_memory::SupportRelation::Supports
            || is_suppressed_record(ctx.view, &evidence.record)
        {
            continue;
        }
        if let Ok(roots) = ctx.view.evidence_roots(evidence.record.record_id) {
            sources.extend(roots);
        }
        let pinned = ctx
            .view
            .evidence_source(&evidence)
            .ok()
            .map(|s| s.availability.name().to_owned());
        if let Some(name) = overlay_availability(ctx.current_sources, evidence.source, pinned)
            && name != "retained"
        {
            availability.get_or_insert(name);
        }
    }
    let record_epistemic = crate::provenance::record_epistemic_status(record);
    let epistemic = if assertion.stance == mneme_memory::Stance::Hypothesis {
        record_epistemic.join(crate::EpistemicStatus::Proposed)
    } else {
        record_epistemic
    };
    let value_id = if assertion.predicate == crate::SAME_ENTITY_PREDICATE {
        let root = mneme_core::Path::root();
        let target = mneme_core::RecordId::from_value(&assertion.value, &root)
            .ok()
            .or_else(|| {
                mneme_core::Reference::from_value(&assertion.value, &root)
                    .ok()
                    .and_then(|r| r.target())
            });
        let Some(target) = target else {
            return;
        };
        if !ctx.has_live_entity(assertion.subject, &eval.context.scope)
            || !ctx.has_live_entity(target, &eval.context.scope)
        {
            return;
        }
        let Ok(vid) = eval.db.interner.intern_record_value(target) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        vid
    } else {
        let Ok(vid) = eval.db.interner.symbols.intern_ref(&assertion.value) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        vid
    };
    let (Ok(v0), Ok(v1), Ok(v3)) = (
        eval.db.interner.intern_record_value(assertion.subject),
        eval.db
            .interner
            .symbols
            .intern(mneme_core::Value::symbol(assertion.predicate.clone())),
        eval.db.interner.intern_record_value(assertion.record_id()),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let meta = CanonicalRowMeta {
        record,
        sources: sources.into_iter().collect(),
        availability,
        validity: crate::FactValidity::from_valid_time(assertion.valid_time),
        epistemic,
    };
    insert_canonical_pair_columnar(
        ctx,
        eval,
        base_pred,
        vault_pred,
        &[v0, v1, value_id, v3],
        &meta,
    );
}

fn load_evidence_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    let Ok(evidence) = mneme_memory::EvidenceView::parse(record.clone()) else {
        return;
    };
    let (base_pred, vault_pred) = match evidence.relation {
        mneme_memory::SupportRelation::Supports => ("evidence", "vault_evidence"),
        mneme_memory::SupportRelation::Challenges => ("challenge", "vault_challenge"),
    };
    if is_suppressed_record(ctx.view, record)
        || !ctx.has_record(evidence.assertion)
        || !ctx.has_record(evidence.source)
    {
        return;
    }
    let sources = match evidence.source_reference {
        mneme_core::Reference::Pinned {
            target, revision, ..
        } => vec![(target, revision)],
        _ => Vec::new(),
    };
    let current = ctx
        .view
        .record(evidence.source)
        .ok()
        .and_then(|r| mneme_memory::SourceView::parse(r.clone()).ok())
        .filter(|s| s.availability != mneme_memory::SourceAvailability::Retained)
        .map(|s| s.availability.name().to_owned());
    let availability = overlay_availability(ctx.current_sources, evidence.source, current);
    let (Ok(v0), Ok(v1)) = (
        eval.db.interner.intern_record_value(evidence.assertion),
        eval.db.interner.intern_record_value(evidence.source),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let meta = CanonicalRowMeta {
        record,
        sources,
        availability,
        validity: crate::FactValidity::always(),
        epistemic: crate::provenance::record_epistemic_status(record),
    };
    insert_canonical_pair_columnar(ctx, eval, base_pred, vault_pred, &[v0, v1], &meta);
}

fn load_document_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    let v1 = match record.reference_target("entity") {
        Some(entity) if !ctx.has_record(entity) => return,
        Some(entity) => match eval.db.interner.intern_record_value(entity) {
            Ok(id) => id,
            Err(_) => {
                eval.budget.stop(crate::ExecutionStatus::Partial);
                return;
            }
        },
        None => match eval
            .db
            .interner
            .symbols
            .intern(mneme_core::Value::symbol("unbound"))
        {
            Ok(id) => id,
            Err(_) => {
                eval.budget.stop(crate::ExecutionStatus::Partial);
                return;
            }
        },
    };
    let path_val = record
        .payload
        .get("path")
        .and_then(mneme_core::Value::as_string)
        .map(|p| mneme_core::Value::string(p.to_owned()))
        .unwrap_or_else(|| mneme_core::Value::symbol("unpathed"));
    let (Ok(v0), Ok(v2)) = (
        eval.db.interner.intern_record_value(record.record_id),
        eval.db.interner.symbols.intern(path_val),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    insert_canonical_pair_columnar(
        ctx,
        eval,
        "document",
        "vault_document",
        &[v0, v1, v2],
        &plain_row_meta(record),
    );
}

fn load_source_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    let Ok(source) = mneme_memory::SourceView::parse(record.clone()) else {
        return;
    };
    let availability = overlay_availability(
        ctx.current_sources,
        record.record_id,
        Some(source.availability.name().to_owned()),
    );
    let availability_name = availability.unwrap_or_else(|| "retained".to_owned());
    let (Ok(v0), Ok(v1), Ok(v2)) = (
        eval.db.interner.intern_record_value(record.record_id),
        eval.db
            .interner
            .symbols
            .intern(record.revision_id.to_value()),
        eval.db
            .interner
            .symbols
            .intern(mneme_core::Value::string(availability_name)),
    ) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let meta = CanonicalRowMeta {
        record,
        sources: vec![(record.record_id, record.revision_id)],
        availability: None,
        validity: crate::FactValidity::always(),
        epistemic: crate::provenance::record_epistemic_status(record),
    };
    insert_canonical_pair_columnar(ctx, eval, "source", "vault_source", &[v0, v1, v2], &meta);
}

fn load_derivation_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    let Ok(derivation) = mneme_memory::DerivationView::parse(record.clone()) else {
        return;
    };
    if is_suppressed_record(ctx.view, record) {
        return;
    }
    let eligible = eval
        .derivation_eligibility
        .entry(derivation.conclusion)
        .or_insert_with(
            || match ctx.view.derivation_alternatives(derivation.conclusion) {
                Ok(alts) => alts
                    .into_iter()
                    .filter(|a| a.eligible)
                    .map(|a| a.derivation)
                    .collect(),
                Err(_) => std::collections::BTreeSet::new(),
            },
        );
    if !eligible.contains(&record.record_id) {
        return;
    }
    let Ok(v0) = eval.db.interner.intern_record_value(derivation.conclusion) else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return;
    };
    let meta = plain_row_meta(record);
    for premise in &derivation.premises {
        let Ok(v1) = eval.db.interner.intern_record_value(*premise) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        insert_canonical_pair_columnar(
            ctx,
            eval,
            "derivation",
            "vault_derivation",
            &[v0, v1],
            &meta,
        );
    }
}

fn load_oracle_verdict_columnar(
    ctx: &ColumnarLoadCtx<'_>,
    record: &mneme_core::RecordEnvelope,
    eval: &mut ColumnarEval<'_>,
) {
    if is_suppressed_record(ctx.view, record) {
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
    let mut sources = Vec::new();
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
            let is_sup = ctx
                .view
                .suppression_for_revision(*target, *revision)
                .is_some_and(|s| {
                    matches!(
                        s.mode,
                        mneme_store::SuppressionMode::Withdrawn
                            | mneme_store::SuppressionMode::Forgotten
                    )
                });
            if is_sup {
                return;
            }
            sources.push((*target, *revision));
        }
    }
    let Some(terms) = crate::verdict::extract_terms(record) else {
        return;
    };
    let Some(ids) = intern_value_slice(eval, &terms) else {
        return;
    };
    let meta = CanonicalRowMeta {
        record,
        sources,
        availability: None,
        validity: crate::FactValidity::always(),
        epistemic,
    };
    insert_canonical_pair_columnar(ctx, eval, "verdict", "vault_verdict", &ids, &meta);
}

fn overlay_availability(
    current_sources: &crate::engine::AvailabilityMap,
    source: mneme_core::RecordId,
    pinned: Option<String>,
) -> Option<String> {
    match current_sources.get(&source) {
        Some(avail) if !matches!(avail, mneme_memory::SourceAvailability::Retained) => {
            Some(avail.name().to_owned())
        }
        Some(_) | None => pinned,
    }
}

// ---------------------------------------------------------------------------
// Compiled rule representation over dense PredId / ValueId / VarSlot(u16)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompiledTerm {
    Var(u16),
    Const(ValueId),
}

impl CompiledTerm {
    #[inline]
    fn resolve(self, vars: &[ValueId]) -> ValueId {
        match self {
            CompiledTerm::Var(slot) => vars.get(usize::from(slot)).copied().unwrap_or(ValueId(0)),
            CompiledTerm::Const(id) => id,
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledAtom {
    pred_id: PredId,
    pred_name: String,
    terms: Vec<CompiledTerm>,
    is_magic_guard: bool,
}

#[derive(Clone, Copy, Debug)]
struct CompiledCompare {
    op: crate::CompareOp,
    left: CompiledTerm,
    right: CompiledTerm,
}

#[derive(Clone, Debug)]
struct CompiledAggregate {
    function: crate::AggregateFunction,
    input: CompiledTerm,
    output_var: u16,
    group_vars: Vec<u16>,
}

#[derive(Clone, Debug)]
struct CompiledRule {
    rule_idx: RuleIdx,
    head_pred: PredId,
    head_pred_name: String,
    head_terms: Vec<CompiledTerm>,
    head_is_magic: bool,
    var_count: usize,
    positives: Vec<CompiledAtom>,
    negatives: Vec<CompiledAtom>,
    compares: Vec<CompiledCompare>,
    aggregate: Option<CompiledAggregate>,
    has_forbidden: bool,
}

fn compile_rule(eval: &mut ColumnarEval<'_>, rule: &crate::Rule) -> Option<CompiledRule> {
    let head_pred = eval.db.ensure_predicate(&rule.head.predicate).ok()?;
    let rule_idx = eval.db.interner.intern_rule(&rule.id).ok()?;
    let mut var_slots: std::collections::BTreeMap<String, u16> = std::collections::BTreeMap::new();
    let mut intern_term = |term: &crate::Term, db: &mut ColumnarDatabase| -> Option<CompiledTerm> {
        match term {
            crate::Term::Variable(name) => {
                if let Some(&slot) = var_slots.get(name) {
                    Some(CompiledTerm::Var(slot))
                } else {
                    let next = u16::try_from(var_slots.len()).ok()?;
                    var_slots.insert(name.clone(), next);
                    Some(CompiledTerm::Var(next))
                }
            }
            crate::Term::Constant(value) => {
                let id = db.interner.symbols.intern_ref(value).ok()?;
                Some(CompiledTerm::Const(id))
            }
        }
    };

    let mut positives = Vec::new();
    let mut negatives = Vec::new();
    let mut compares = Vec::new();
    let mut agg_raw: Option<(crate::AggregateFunction, &crate::Term, &str)> = None;
    let mut has_forbidden = false;

    for lit in &rule.body {
        match lit {
            crate::Literal::Positive(atom) => {
                let pred_id = eval.db.ensure_predicate(&atom.predicate).ok()?;
                let mut terms = Vec::with_capacity(atom.terms.len());
                for t in &atom.terms {
                    terms.push(intern_term(t, &mut eval.db)?);
                }
                let is_magic_guard = eval.is_magic_pred_name(&atom.predicate);
                positives.push(CompiledAtom {
                    pred_id,
                    pred_name: atom.predicate.clone(),
                    terms,
                    is_magic_guard,
                });
            }
            crate::Literal::Negative(atom) => {
                let pred_id = eval.db.ensure_predicate(&atom.predicate).ok()?;
                let mut terms = Vec::with_capacity(atom.terms.len());
                for t in &atom.terms {
                    terms.push(intern_term(t, &mut eval.db)?);
                }
                negatives.push(CompiledAtom {
                    pred_id,
                    pred_name: atom.predicate.clone(),
                    terms,
                    is_magic_guard: false,
                });
            }
            crate::Literal::Compare { op, left, right } => {
                let l = intern_term(left, &mut eval.db)?;
                let r = intern_term(right, &mut eval.db)?;
                compares.push(CompiledCompare {
                    op: *op,
                    left: l,
                    right: r,
                });
            }
            crate::Literal::Aggregate {
                function,
                input,
                output,
            } => {
                agg_raw = Some((*function, input, output.as_str()));
            }
            crate::Literal::Forbidden(_) => {
                has_forbidden = true;
            }
            _ => {}
        }
    }

    let mut head_terms = Vec::with_capacity(rule.head.terms.len());
    for t in &rule.head.terms {
        head_terms.push(intern_term(t, &mut eval.db)?);
    }

    let aggregate = if let Some((function, input_term, output_name)) = agg_raw {
        let input = intern_term(input_term, &mut eval.db)?;
        let output_var = if let Some(&slot) = var_slots.get(output_name) {
            slot
        } else {
            let next = u16::try_from(var_slots.len()).ok()?;
            var_slots.insert(output_name.to_owned(), next);
            next
        };
        let mut group_vars = Vec::new();
        for &ht in &head_terms {
            if let CompiledTerm::Var(slot) = ht
                && slot != output_var
                && !group_vars.contains(&slot)
            {
                group_vars.push(slot);
            }
        }
        Some(CompiledAggregate {
            function,
            input,
            output_var,
            group_vars,
        })
    } else {
        None
    };

    Some(CompiledRule {
        rule_idx,
        head_pred,
        head_pred_name: rule.head.predicate.clone(),
        head_terms,
        head_is_magic: eval.is_magic_pred_name(&rule.head.predicate),
        var_count: var_slots.len(),
        positives,
        negatives,
        compares,
        aggregate,
        has_forbidden,
    })
}

// ---------------------------------------------------------------------------
// Stratified Semi-Naive Fixpoint Engine
// ---------------------------------------------------------------------------

fn evaluate_rule_slice_columnar(
    eval: &mut ColumnarEval<'_>,
    rules: &[crate::Rule],
    rule_strata: &std::collections::BTreeMap<String, usize>,
) {
    let mut strata: std::collections::BTreeMap<usize, Vec<CompiledRule>> =
        std::collections::BTreeMap::new();
    for rule in rules {
        let Some(compiled) = compile_rule(eval, rule) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        };
        let stratum = rule_strata.get(&rule.head.predicate).copied().unwrap_or(0);
        strata.entry(stratum).or_default().push(compiled);
    }

    for stratum_rules in strata.values() {
        let mut rounds = 0_usize;
        let mut prev_deltas: Vec<Vec<(usize, RowId)>> = Vec::new();
        while eval.budget.is_active() {
            if !eval.budget.check_clock_now() {
                break;
            }
            eval.is_recording_deltas = true;
            eval.round_deltas.clear();
            let mut is_changed = false;

            for rule in stratum_rules {
                let changed = if rounds == 0 {
                    evaluate_compiled_rule(eval, rule, None)
                } else {
                    evaluate_compiled_rule_semi_naive(eval, rule, &prev_deltas)
                };
                if changed {
                    is_changed = true;
                }
                if !eval.budget.is_active() {
                    break;
                }
            }

            eval.is_recording_deltas = false;
            prev_deltas = eval.take_round_deltas();
            rounds = rounds.saturating_add(1);
            let has_delta = prev_deltas.iter().any(|v| !v.is_empty());
            if !is_changed || !has_delta || !eval.budget.is_active() {
                break;
            }
            if rounds > eval.budget.limits.max_recursion_depth {
                eval.budget.stop(crate::ExecutionStatus::Partial);
                break;
            }
        }
        update_derived_coverage_columnar(eval);
    }
}

fn rule_body_coverage_columnar(
    eval: &ColumnarEval<'_>,
    rule: &CompiledRule,
) -> Option<mneme_kernel::completeness::Coverage> {
    if rule.has_forbidden {
        return None;
    }
    let mut combined = mneme_kernel::completeness::Coverage::Complete;
    for atom in rule.positives.iter().chain(&rule.negatives) {
        let status = eval.coverage_status(&atom.pred_name);
        combined = mneme_kernel::completeness::combine_coverage(combined, kernel_cov(status));
    }
    Some(combined)
}

#[inline]
fn kernel_cov(status: crate::CoverageStatus) -> mneme_kernel::completeness::Coverage {
    match status {
        crate::CoverageStatus::Complete => mneme_kernel::completeness::Coverage::Complete,
        crate::CoverageStatus::Incomplete => mneme_kernel::completeness::Coverage::Incomplete,
        crate::CoverageStatus::Unknown => mneme_kernel::completeness::Coverage::Unknown,
    }
}

fn evaluate_compiled_rule_semi_naive(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    prev_deltas: &[Vec<(usize, RowId)>],
) -> bool {
    if rule.aggregate.is_some() {
        let touches_delta = rule.positives.iter().any(|atom| {
            prev_deltas
                .get(usize::from(atom.pred_id.0))
                .is_some_and(|rows| rows.iter().any(|&(a, _)| a == atom.terms.len()))
        });
        return if touches_delta {
            evaluate_compiled_rule(eval, rule, None)
        } else {
            false
        };
    }

    let delta_positions: Vec<usize> = rule
        .positives
        .iter()
        .enumerate()
        .filter_map(|(pos, atom)| {
            let has_rows = prev_deltas
                .get(usize::from(atom.pred_id.0))
                .is_some_and(|rows| rows.iter().any(|&(a, _)| a == atom.terms.len()));
            has_rows.then_some(pos)
        })
        .collect();
    if delta_positions.is_empty() {
        return false;
    }
    let mut changed = false;
    for delta_pos in delta_positions {
        let atom = &rule.positives[delta_pos];
        let delta_rows: Vec<RowId> = prev_deltas
            .get(usize::from(atom.pred_id.0))
            .map(|rows| {
                rows.iter()
                    .filter_map(|&(a, r)| (a == atom.terms.len()).then_some(r))
                    .collect()
            })
            .unwrap_or_default();
        if delta_rows.is_empty() {
            continue;
        }
        if evaluate_compiled_rule(eval, rule, Some((delta_pos, &delta_rows))) {
            changed = true;
        }
        if !eval.budget.is_active() {
            break;
        }
    }
    changed
}

fn evaluate_compiled_rule(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    delta: Option<(usize, &[RowId])>,
) -> bool {
    let Some(body_coverage) = rule_body_coverage_columnar(eval, rule) else {
        return false;
    };
    if (rule.aggregate.is_some() || !rule.negatives.is_empty())
        && !mneme_kernel::admission::non_monotonic_rule_admissible(body_coverage)
    {
        return false;
    }
    for neg in &rule.negatives {
        if eval.coverage_status(&neg.pred_name) != crate::CoverageStatus::Complete {
            return false;
        }
    }

    // Check if any positive atom's relation is empty.
    for (idx, pos) in rule.positives.iter().enumerate() {
        let has_rows = if let Some((dpos, drows)) = delta
            && dpos == idx
        {
            !drows.is_empty()
        } else {
            eval.db
                .relation(pos.pred_id)
                .and_then(|rel| rel.partition(pos.terms.len()))
                .is_some_and(|part| !part.is_empty())
        };
        if !has_rows {
            return false;
        }
    }

    if let Some(agg) = &rule.aggregate {
        return evaluate_aggregate_rule_columnar(eval, rule, agg);
    }

    match rule.positives.len() {
        0 => evaluate_zero_positive_rule(eval, rule),
        1 => evaluate_single_positive_rule(eval, rule, delta),
        2 => {
            if let Some(res) = try_evaluate_two_atom_csr_fast(eval, rule, delta) {
                res
            } else {
                evaluate_multi_atom_free_join(eval, rule, delta)
            }
        }
        _ => evaluate_multi_atom_free_join(eval, rule, delta),
    }
}

fn evaluate_zero_positive_rule(eval: &mut ColumnarEval<'_>, rule: &CompiledRule) -> bool {
    let vars = vec![ValueId(0); rule.var_count];
    if !eval_compares_and_negatives(eval, rule, &vars) {
        return false;
    }
    materialize_binding(eval, rule, &vars, &[])
}

fn evaluate_single_positive_rule(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    delta: Option<(usize, &[RowId])>,
) -> bool {
    let atom = &rule.positives[0];
    let arity = atom.terms.len();
    let row_ids: Vec<RowId> = if let Some((0, drows)) = delta {
        drows.to_vec()
    } else {
        let Some(part) = eval
            .db
            .relation(atom.pred_id)
            .and_then(|r| r.partition(arity))
        else {
            return false;
        };
        (0..part.len()).map(|i| RowId(i as u32)).collect()
    };

    let mut vars = vec![ValueId(0); rule.var_count];
    let mut changed = false;
    for row in row_ids {
        if !eval.budget.charge(1) {
            return changed;
        }
        let matched = {
            let Some(part) = eval
                .db
                .relation(atom.pred_id)
                .and_then(|r| r.partition(arity))
            else {
                return changed;
            };
            if !part.is_active_row(row) {
                false
            } else {
                unify_atom_fresh(atom, part.tuples.get_slice(row), &mut vars)
            }
        };
        if !matched {
            continue;
        }
        if !eval_compares_and_negatives(eval, rule, &vars) {
            if !eval.budget.is_active() {
                return changed;
            }
            continue;
        }
        if materialize_binding(eval, rule, &vars, &[row]) {
            changed = true;
        }
        if !eval.budget.is_active() {
            return changed;
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// Fast Path: Specialized 2-Atom Projected CSR Join (O(1) L2-resident lookup)
// ---------------------------------------------------------------------------

/// Detect and execute the hot 2-atom linear/graph join pattern:
/// `H(...) :- Driver(...), Probe(...) [, Compare/Negative...]`
/// where `Probe` has 1 join variable with `Driver` and 1 free output variable
/// (plus any number of constant filters, e.g. `relation('calls, Outer, Mid)`).
fn try_evaluate_two_atom_csr_fast(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    delta: Option<(usize, &[RowId])>,
) -> Option<bool> {
    if rule.positives.len() != 2 {
        return None;
    }
    // Choose driver index: delta atom if in semi-naive mode, else smaller extent.
    let (driver_idx, probe_idx) = if let Some((dpos, _)) = delta {
        (dpos, 1 - dpos)
    } else {
        let len0 = eval
            .db
            .relation(rule.positives[0].pred_id)
            .and_then(|r| r.partition(rule.positives[0].terms.len()))
            .map_or(0, ArityPartition::len);
        let len1 = eval
            .db
            .relation(rule.positives[1].pred_id)
            .and_then(|r| r.partition(rule.positives[1].terms.len()))
            .map_or(0, ArityPartition::len);
        if len0 <= len1 { (0, 1) } else { (1, 0) }
    };

    let driver = &rule.positives[driver_idx];
    let probe = &rule.positives[probe_idx];

    // Collect variables bound by driver.
    let mut driver_vars = vec![false; rule.var_count];
    for &t in &driver.terms {
        if let CompiledTerm::Var(v) = t {
            driver_vars[usize::from(v)] = true;
        }
    }

    // Inspect probe atom: must have exactly 1 join var (bound by driver),
    // 1 distinct free var (not bound by driver), and remaining columns constants.
    let mut const_filters = Vec::new();
    let mut join_col: Option<(usize, u16)> = None;
    let mut out_col: Option<(usize, u16)> = None;
    for (col, &term) in probe.terms.iter().enumerate() {
        match term {
            CompiledTerm::Const(cid) => const_filters.push((col, cid)),
            CompiledTerm::Var(v) => {
                if driver_vars[usize::from(v)] {
                    if join_col.is_some() {
                        return None; // >1 join column -> use general FreeJoin
                    }
                    join_col = Some((col, v));
                } else {
                    if out_col.is_some() {
                        return None; // >1 free column -> use general FreeJoin
                    }
                    out_col = Some((col, v));
                }
            }
        }
    }
    let (key_col, join_var) = join_col?;
    let (val_col, out_var) = out_col?;
    let csr_key = ProjectedCsrKey {
        const_filters,
        key_col,
        val_col,
    };

    // Ensure the ProjectedBinaryCsr is built on `probe.pred_id`.
    let probe_arity = probe.terms.len();
    let csr = {
        let rel = eval.db.relation_mut(probe.pred_id)?;
        let part = rel.partition_mut(probe_arity);
        let built = part.ensure_projected_csr(&csr_key, None);
        if !built.is_usable() {
            return None;
        }
        built.clone()
    };

    // Snapshot driver row IDs (in semi-naive mode, just `delta_rows` — zero full scan!).
    let driver_arity = driver.terms.len();
    let driver_rows: Vec<RowId> = if let Some((_, drows)) = delta {
        drows.to_vec()
    } else {
        let part = eval.db.relation(driver.pred_id)?.partition(driver_arity)?;
        (0..part.len()).map(|i| RowId(i as u32)).collect()
    };

    // Check if we can take the ultra-fast 2-ary reachability specialization:
    // head arity 2, no compares/negatives, no magic guards, single-vault default, max_supports == 1.
    let is_ultra_fast_reachability = rule.head_terms.len() == 2
        && !rule.head_is_magic
        && rule.compares.is_empty()
        && rule.negatives.is_empty()
        && !driver.is_magic_guard
        && !probe.is_magic_guard
        && eval.participating_vaults.len() == 1
        && eval.budget.limits.max_supports_per_fact == 1
        && driver.pred_id == rule.head_pred
        && driver_arity == 2;

    if is_ultra_fast_reachability {
        return Some(run_ultra_fast_binary_reachability(
            eval,
            rule,
            driver_idx,
            probe_idx,
            join_var,
            out_var,
            &driver_rows,
            &csr,
        ));
    }

    let mut vars = vec![ValueId(0); rule.var_count];
    let mut changed = false;
    let mut premise_rows = [RowId(0); 2];

    for drow in driver_rows {
        let matched_driver = {
            let Some(part) = eval
                .db
                .relation(driver.pred_id)
                .and_then(|r| r.partition(driver_arity))
            else {
                return Some(changed);
            };
            if !part.is_active_row(drow) {
                false
            } else {
                unify_atom_fresh(driver, part.tuples.get_slice(drow), &mut vars)
            }
        };
        if !matched_driver {
            continue;
        }
        let join_val = vars[usize::from(join_var)];
        let (targets, prow_ids) = csr.lookup(join_val);
        if targets.is_empty() {
            continue;
        }
        premise_rows[driver_idx] = drow;
        for (&out_val, &prow) in targets.iter().zip(prow_ids) {
            if !eval.budget.charge(1) {
                return Some(changed);
            }
            vars[usize::from(out_var)] = out_val;
            if !eval_compares_and_negatives(eval, rule, &vars) {
                if !eval.budget.is_active() {
                    return Some(changed);
                }
                continue;
            }
            premise_rows[probe_idx] = prow;
            if materialize_binding(eval, rule, &vars, &premise_rows) {
                changed = true;
            }
            if !eval.budget.is_active() {
                return Some(changed);
            }
        }
    }
    Some(changed)
}

/// Ultra-fast specialized inner loop for recursive 2-ary reachability (`blast_radius`, `dep_reach`)
/// with `max_supports_per_fact == 1`: zero intermediate allocations, O(1) CSR probe + O(1) hash dedup!
#[allow(clippy::too_many_arguments)]
fn run_ultra_fast_binary_reachability(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    driver_idx: usize,
    probe_idx: usize,
    join_var: u16,
    out_var: u16,
    driver_rows: &[RowId],
    csr: &crate::relation::ProjectedBinaryCsr,
) -> bool {
    let head_pred = rule.head_pred;
    let driver = &rule.positives[driver_idx];
    let probe = &rule.positives[probe_idx];
    let probe_pred = probe.pred_id;
    let probe_arity = probe.terms.len();
    let rule_idx = rule.rule_idx;

    // Determine which column of `driver` (0 or 1) holds `join_var` vs the carried variable.
    let mut var_col_in_driver = [None::<usize>; 4];
    for (col, &term) in driver.terms.iter().enumerate() {
        if let CompiledTerm::Var(v) = term
            && usize::from(v) < 4
        {
            var_col_in_driver[usize::from(v)] = Some(col);
        }
    }
    let Some(driver_join_col) = var_col_in_driver
        .get(usize::from(join_var))
        .copied()
        .flatten()
    else {
        return false;
    };

    // Pre-resolve how head[0] and head[1] map to driver col / out_var / const.
    #[derive(Clone, Copy)]
    enum HeadSrc {
        DriverCol(usize),
        OutVar,
        Const(ValueId),
    }
    let map_head = |term: CompiledTerm| -> Option<HeadSrc> {
        match term {
            CompiledTerm::Const(c) => Some(HeadSrc::Const(c)),
            CompiledTerm::Var(v) if v == out_var => Some(HeadSrc::OutVar),
            CompiledTerm::Var(v) => var_col_in_driver
                .get(usize::from(v))
                .copied()
                .flatten()
                .map(HeadSrc::DriverCol),
        }
    };
    let (Some(h0_src), Some(h1_src)) = (map_head(rule.head_terms[0]), map_head(rule.head_terms[1]))
    else {
        return false;
    };

    let mut changed = false;
    for &drow in driver_rows {
        let (dpair, depistemic, dhas_extras) = {
            let Some(part) = eval.db.relation(head_pred).and_then(|r| r.partition(2)) else {
                return changed;
            };
            if !part.is_active_row(drow) {
                continue;
            }
            let Some(pair) = part.tuples.get_pair(drow) else {
                continue;
            };
            // Check driver constants if any.
            let mut ok = true;
            for (c, &t) in driver.terms.iter().enumerate() {
                if let CompiledTerm::Const(expected) = t
                    && pair[c] != expected
                {
                    ok = false;
                    break;
                }
            }
            if !ok {
                continue;
            }
            (pair, part.row_epistemic(drow), part.row_has_extras(drow))
        };

        let join_val = dpair[driver_join_col];
        let (targets, prow_ids) = csr.lookup(join_val);
        if targets.is_empty() {
            continue;
        }

        for (&out_val, &prow) in targets.iter().zip(prow_ids) {
            if !eval.budget.charge(1) {
                return changed;
            }
            let h0 = match h0_src {
                HeadSrc::DriverCol(c) => dpair[c],
                HeadSrc::OutVar => out_val,
                HeadSrc::Const(c) => c,
            };
            let h1 = match h1_src {
                HeadSrc::DriverCol(c) => dpair[c],
                HeadSrc::OutVar => out_val,
                HeadSrc::Const(c) => c,
            };
            let head_pair = [h0, h1];

            // Fast-path check: does `head_pair` already exist?
            let existing_row = eval
                .db
                .relation(head_pred)
                .and_then(|r| r.partition(2))
                .and_then(|part| part.lookup_pair(head_pair));

            if let Some(erow) = existing_row {
                // Match work accounting of `insert_or_merge_derived` so max_supports=1 and max_supports>1
                // charge identical work per candidate without re-queueing.
                if !eval.budget.charge(1) {
                    return changed;
                }
                // Check if already Accepted with default validity/vault and max_supports == 1.
                let (can_fast_skip, first_sid) = {
                    let Some(part) = eval.db.relation(head_pred).and_then(|r| r.partition(2))
                    else {
                        return changed;
                    };
                    if part.row_epistemic(erow) == crate::EpistemicStatus::Accepted
                        && !part.row_has_extras(erow)
                        && !dhas_extras
                    {
                        let fsid = part
                            .first_support
                            .get(erow.0 as usize)
                            .copied()
                            .unwrap_or(crate::provenance_arena::NO_SUPPORT);
                        (true, fsid)
                    } else {
                        (false, crate::provenance_arena::NO_SUPPORT)
                    }
                };
                if can_fast_skip {
                    // Check whether incoming proof is identical (2 u32 comparisons) vs a distinct
                    // alternate proof that triggers support truncation.
                    let is_same = eval
                        .db
                        .provenance
                        .supports
                        .get(first_sid as usize)
                        .is_some_and(|sup| {
                            if sup.rule_idx != rule_idx.0 {
                                return false;
                            }
                            let prems = eval.db.provenance.support_premises(*sup);
                            if prems.len() != 2 {
                                return false;
                            }
                            let (p0_pred, p0_row, p1_pred, p1_row) = if driver_idx == 0 {
                                (head_pred.0, drow.0, probe_pred.0, prow.0)
                            } else {
                                (probe_pred.0, prow.0, head_pred.0, drow.0)
                            };
                            prems[0].pred_id == p0_pred
                                && prems[0].target == p0_row
                                && prems[1].pred_id == p1_pred
                                && prems[1].target == p1_row
                        });
                    if !is_same {
                        if let Some(part) = eval
                            .db
                            .relation_mut(head_pred)
                            .and_then(|r| r.primary.as_mut())
                        {
                            part.mark_row_truncated(erow);
                        }
                        eval.budget.support_truncated = true;
                    }
                    continue;
                }
            }

            // Read probe row epistemic & extras.
            let (pepistemic, pvalidity_id, pvault_set_id) = {
                let Some(ppart) = eval
                    .db
                    .relation(probe_pred)
                    .and_then(|r| r.partition(probe_arity))
                else {
                    continue;
                };
                (
                    ppart.row_epistemic(prow),
                    ppart.row_validity_id(prow),
                    ppart.row_vault_set_id(prow),
                )
            };
            let combined_epistemic = depistemic.join(pepistemic);
            if !combined_epistemic.is_active() {
                continue;
            }

            let d_premise = CompactPremise::positive_row(head_pred, drow.0, depistemic);
            let p_premise = CompactPremise::positive_row(probe_pred, prow.0, pepistemic);
            let premises = if driver_idx == 0 {
                [d_premise, p_premise]
            } else {
                [p_premise, d_premise]
            };

            if existing_row.is_none() {
                if !eval.budget.charge(1) {
                    return changed;
                }
                if !eval.budget.charge_row() {
                    return changed;
                }
                let is_simple_new = !dhas_extras
                    && pvalidity_id == ALWAYS_VALIDITY_ID
                    && pvault_set_id == PRIMARY_VAULT_SET_ID;
                if is_simple_new {
                    let Some(sid) = eval.db.provenance.push_support(
                        rule_idx,
                        combined_epistemic,
                        PRIMARY_VAULT_SET_ID,
                        crate::provenance_arena::SupportCompleteness::Complete,
                        &premises,
                        0,
                    ) else {
                        eval.budget.stop(crate::ExecutionStatus::Partial);
                        return changed;
                    };
                    let Some(new_row) = eval.db.relation_mut(head_pred).and_then(|r| {
                        r.partition_mut(2).insert_new_derived_pair(
                            head_pair,
                            combined_epistemic,
                            sid,
                        )
                    }) else {
                        eval.budget.stop(crate::ExecutionStatus::Partial);
                        return changed;
                    };
                    eval.record_delta(head_pred, 2, new_row);
                    changed = true;
                    continue;
                }
            }

            // General fallback for non-default validity/vaults or epistemic upgrade on existing row.
            let mut vars = vec![ValueId(0); rule.var_count];
            for (c, &t) in driver.terms.iter().enumerate() {
                if let CompiledTerm::Var(v) = t {
                    vars[usize::from(v)] = dpair[c];
                }
            }
            vars[usize::from(out_var)] = out_val;
            let prem_rows = if driver_idx == 0 {
                [drow, prow]
            } else {
                [prow, drow]
            };
            if materialize_binding(eval, rule, &vars, &prem_rows) {
                changed = true;
            }
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// General Worst-Case Optimal Free Join over flat CompactTries
// ---------------------------------------------------------------------------

struct AtomPlan {
    pos_idx: usize,
    const_cols: Vec<(usize, ValueId)>,
    var_depths: Vec<(u16, Vec<usize>)>,
}

fn evaluate_multi_atom_free_join(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    delta: Option<(usize, &[RowId])>,
) -> bool {
    let mut ground_atoms: Vec<usize> = Vec::new();
    let mut var_atoms: Vec<usize> = Vec::new();
    for (idx, atom) in rule.positives.iter().enumerate() {
        let has_var = atom.terms.iter().any(|t| matches!(t, CompiledTerm::Var(_)));
        if has_var {
            var_atoms.push(idx);
        } else {
            ground_atoms.push(idx);
        }
    }

    // Verify ground positive atoms first.
    let mut prem_rows = vec![RowId(0); rule.positives.len()];
    for &gidx in &ground_atoms {
        if !eval.budget.charge(1) {
            return false;
        }
        let atom = &rule.positives[gidx];
        let key: Vec<ValueId> = atom
            .terms
            .iter()
            .map(|t| match t {
                CompiledTerm::Const(c) => *c,
                CompiledTerm::Var(_) => ValueId(0),
            })
            .collect();
        let Some(row) = eval
            .db
            .relation(atom.pred_id)
            .and_then(|r| r.partition(atom.terms.len()))
            .and_then(|p| p.lookup(&key).filter(|&row| p.is_active_row(row)))
        else {
            return false;
        };
        prem_rows[gidx] = row;
    }

    if var_atoms.is_empty() {
        let vars = vec![ValueId(0); rule.var_count];
        if !eval_compares_and_negatives(eval, rule, &vars) {
            return false;
        }
        return materialize_binding(eval, rule, &vars, &prem_rows);
    }

    // Select variable order (greedy WCOJ: join variables first, smallest extent tie-break).
    let var_order = select_free_join_var_order(eval, rule, &var_atoms, delta);
    if var_order.is_empty() {
        return false;
    }

    // Build per-atom column orders and flat CompactTries.
    let mut plans = Vec::with_capacity(var_atoms.len());
    let mut tries: Vec<CompactTrie> = Vec::with_capacity(var_atoms.len());
    for &pos_idx in &var_atoms {
        let atom = &rule.positives[pos_idx];
        let mut const_cols = Vec::new();
        let mut col_order = Vec::with_capacity(atom.terms.len());
        for (col, &term) in atom.terms.iter().enumerate() {
            if let CompiledTerm::Const(cid) = term {
                const_cols.push((col, cid));
                col_order.push(col);
            }
        }
        let mut var_depths = Vec::new();
        for &var in &var_order {
            let mut depths = Vec::new();
            for (col, &term) in atom.terms.iter().enumerate() {
                if term == CompiledTerm::Var(var) {
                    depths.push(col_order.len());
                    col_order.push(col);
                }
            }
            if !depths.is_empty() {
                var_depths.push((var, depths));
            }
        }
        let trie = if let Some((dpos, drows)) = delta
            && dpos == pos_idx
        {
            let Some(part) = eval
                .db
                .relation(atom.pred_id)
                .and_then(|r| r.partition(atom.terms.len()))
            else {
                return false;
            };
            CompactTrie::build_subset(part, col_order.clone(), drows)
        } else {
            let Some(rel) = eval.db.relation_mut(atom.pred_id) else {
                return false;
            };
            rel.partition_mut(atom.terms.len())
                .ensure_trie(&col_order)
                .clone()
        };
        if trie.is_empty() {
            return false;
        }
        plans.push(AtomPlan {
            pos_idx,
            const_cols,
            var_depths,
        });
        tries.push(trie);
    }

    // Descend constant prefixes in each trie.
    let mut initial_ranges = Vec::with_capacity(plans.len());
    for (i, plan) in plans.iter().enumerate() {
        let mut lo = 0_usize;
        let mut hi = tries[i].len();
        for (depth, &(_, expected)) in plan.const_cols.iter().enumerate() {
            let Some((next_lo, next_hi)) = tries[i].seek_range(lo, hi, depth, expected) else {
                return false;
            };
            lo = next_lo;
            hi = next_hi;
        }
        initial_ranges.push((lo, hi));
    }

    // Schedule compares and negatives at the earliest level where all their variables are bound.
    let mut var_level = vec![0_usize; rule.var_count];
    for (lvl, &v) in var_order.iter().enumerate() {
        var_level[usize::from(v)] = lvl;
    }
    let mut level_compares: Vec<Vec<CompiledCompare>> = vec![Vec::new(); var_order.len()];
    for &cmp in &rule.compares {
        let mut max_lvl = 0_usize;
        if let CompiledTerm::Var(v) = cmp.left {
            max_lvl = max_lvl.max(var_level[usize::from(v)]);
        }
        if let CompiledTerm::Var(v) = cmp.right {
            max_lvl = max_lvl.max(var_level[usize::from(v)]);
        }
        level_compares[max_lvl].push(cmp);
    }
    let mut level_negatives: Vec<Vec<usize>> = vec![Vec::new(); var_order.len()];
    for (nidx, neg) in rule.negatives.iter().enumerate() {
        let mut max_lvl = 0_usize;
        for &term in &neg.terms {
            if let CompiledTerm::Var(v) = term {
                max_lvl = max_lvl.max(var_level[usize::from(v)]);
            }
        }
        level_negatives[max_lvl].push(nidx);
    }

    // Build per-level participant list: `(atom_plan_idx, depths_at_this_var)`.
    let mut level_participants: Vec<Vec<(usize, Vec<usize>)>> = vec![Vec::new(); var_order.len()];
    for (lvl, &var) in var_order.iter().enumerate() {
        for (aidx, plan) in plans.iter().enumerate() {
            if let Some((_, depths)) = plan.var_depths.iter().find(|&&(v, _)| v == var) {
                level_participants[lvl].push((aidx, depths.clone()));
            }
        }
    }

    // Iterative / bounded recursive DFS over levels `0..var_order.len()`.
    let mut vars = vec![ValueId(0); rule.var_count];
    let mut ctx = FreeJoinDfsCtx {
        eval,
        rule,
        plans: &plans,
        tries: &tries,
        var_order: &var_order,
        level_participants: &level_participants,
        level_compares: &level_compares,
        level_negatives: &level_negatives,
        vars: &mut vars,
        prem_rows: &mut prem_rows,
        changed: false,
    };
    free_join_dfs(&mut ctx, 0, &initial_ranges);
    ctx.changed
}

struct FreeJoinDfsCtx<'a, 'b> {
    eval: &'a mut ColumnarEval<'b>,
    rule: &'a CompiledRule,
    plans: &'a [AtomPlan],
    tries: &'a [CompactTrie],
    var_order: &'a [u16],
    level_participants: &'a [Vec<(usize, Vec<usize>)>],
    level_compares: &'a [Vec<CompiledCompare>],
    level_negatives: &'a [Vec<usize>],
    vars: &'a mut [ValueId],
    prem_rows: &'a mut [RowId],
    changed: bool,
}

fn free_join_dfs(ctx: &mut FreeJoinDfsCtx<'_, '_>, level: usize, ranges: &[(usize, usize)]) {
    if !ctx.eval.budget.is_active() {
        return;
    }
    if level == ctx.var_order.len() {
        // Record premise RowIds from leaf ranges (each range has >=1 matching row; take first).
        for (aidx, plan) in ctx.plans.iter().enumerate() {
            let (lo, _hi) = ranges[aidx];
            if let Some(&rid) = ctx.tries[aidx].row_ids.get(lo) {
                ctx.prem_rows[plan.pos_idx] = rid;
            }
        }
        if materialize_binding(ctx.eval, ctx.rule, ctx.vars, ctx.prem_rows) {
            ctx.changed = true;
        }
        return;
    }

    let participants = &ctx.level_participants[level];
    if participants.is_empty() {
        free_join_dfs(ctx, level + 1, ranges);
        return;
    }

    // Choose driver participant with smallest current range `(hi - lo)` (WCOJ!).
    let mut driver_pos = 0_usize;
    let mut best_span = usize::MAX;
    for (pidx, &(aidx, _)) in participants.iter().enumerate() {
        let (lo, hi) = ranges[aidx];
        let span = hi.saturating_sub(lo);
        if span < best_span {
            best_span = span;
            driver_pos = pidx;
        }
    }

    let (driver_aidx, ref driver_depths) = participants[driver_pos];
    let (driver_lo, driver_hi) = ranges[driver_aidx];
    let first_depth = driver_depths[0];
    let var_slot = usize::from(ctx.var_order[level]);

    let mut next_ranges = ranges.to_vec();
    let mut pos = driver_lo;
    while pos < driver_hi {
        if !ctx.eval.budget.charge(1) {
            return;
        }
        let (val, run_end) = ctx.tries[driver_aidx].current_run(pos, driver_hi, first_depth);
        let mut sub_lo = pos;
        let mut sub_hi = run_end;
        pos = run_end;

        // Handle repeated occurrences of the same variable within the driver atom.
        let mut driver_ok = true;
        for &extra_depth in &driver_depths[1..] {
            if let Some((nlo, nhi)) =
                ctx.tries[driver_aidx].seek_range(sub_lo, sub_hi, extra_depth, val)
            {
                sub_lo = nlo;
                sub_hi = nhi;
            } else {
                driver_ok = false;
                break;
            }
        }
        if !driver_ok {
            continue;
        }

        // Intersect with every other participating trie at this level.
        let mut all_ok = true;
        next_ranges[driver_aidx] = (sub_lo, sub_hi);
        for (pidx, &(aidx, ref depths)) in participants.iter().enumerate() {
            if pidx == driver_pos {
                continue;
            }
            let (mut alo, mut ahi) = ranges[aidx];
            for &d in depths {
                if let Some((nlo, nhi)) = ctx.tries[aidx].seek_range(alo, ahi, d, val) {
                    alo = nlo;
                    ahi = nhi;
                } else {
                    all_ok = false;
                    break;
                }
            }
            if !all_ok {
                break;
            }
            next_ranges[aidx] = (alo, ahi);
        }
        if !all_ok {
            continue;
        }

        ctx.vars[var_slot] = val;

        // Evaluate comparisons ready at this level.
        let mut cmp_ok = true;
        for &cmp in &ctx.level_compares[level] {
            if !ctx.eval.budget.charge(1) {
                return;
            }
            if !eval_compiled_compare(&ctx.eval.db.interner, cmp, ctx.vars) {
                cmp_ok = false;
                break;
            }
        }
        if !cmp_ok {
            continue;
        }

        // Evaluate negatives ready at this level (before enumerating payload variables!).
        let mut neg_ok = true;
        for &nidx in &ctx.level_negatives[level] {
            if !ctx.eval.budget.charge(1) {
                return;
            }
            if matches_negated_atom(ctx.eval, &ctx.rule.negatives[nidx], ctx.vars) {
                neg_ok = false;
                break;
            }
            if !ctx.eval.budget.is_active() {
                return;
            }
        }
        if !neg_ok {
            continue;
        }

        free_join_dfs(ctx, level + 1, &next_ranges);
        if !ctx.eval.budget.is_active() {
            return;
        }
    }
}

fn select_free_join_var_order(
    eval: &ColumnarEval<'_>,
    rule: &CompiledRule,
    var_atoms: &[usize],
    delta: Option<(usize, &[RowId])>,
) -> Vec<u16> {
    let mut var_atoms_map: Vec<Vec<usize>> = vec![Vec::new(); rule.var_count];
    let mut atom_extents: Vec<usize> = Vec::with_capacity(var_atoms.len());
    let mut atom_remaining_vars: Vec<usize> = vec![0; var_atoms.len()];
    let mut has_filter_use = vec![false; rule.var_count];
    for &cmp in &rule.compares {
        if let CompiledTerm::Var(v) = cmp.left {
            has_filter_use[usize::from(v)] = true;
        }
        if let CompiledTerm::Var(v) = cmp.right {
            has_filter_use[usize::from(v)] = true;
        }
    }
    for neg in &rule.negatives {
        for &t in &neg.terms {
            if let CompiledTerm::Var(v) = t {
                has_filter_use[usize::from(v)] = true;
            }
        }
    }

    for (local_idx, &pos_idx) in var_atoms.iter().enumerate() {
        let atom = &rule.positives[pos_idx];
        let extent = if let Some((dpos, drows)) = delta
            && dpos == pos_idx
        {
            drows.len()
        } else {
            eval.db
                .relation(atom.pred_id)
                .and_then(|r| r.partition(atom.terms.len()))
                .map_or(0, ArityPartition::len)
        };
        atom_extents.push(extent);
        for &t in &atom.terms {
            if let CompiledTerm::Var(v) = t {
                let list = &mut var_atoms_map[usize::from(v)];
                if !list.contains(&local_idx) {
                    list.push(local_idx);
                    atom_remaining_vars[local_idx] =
                        atom_remaining_vars[local_idx].saturating_add(1);
                }
            }
        }
    }

    let mut remaining: Vec<u16> = (0..rule.var_count as u16)
        .filter(|&v| !var_atoms_map[usize::from(v)].is_empty())
        .collect();
    let mut chosen = Vec::with_capacity(remaining.len());
    let mut touched_atoms = vec![false; var_atoms.len()];

    while !remaining.is_empty() {
        let mut best_idx = 0_usize;
        let mut best_key = (
            true,
            true,
            std::cmp::Reverse(0_usize),
            std::cmp::Reverse(0_usize),
            std::cmp::Reverse(0_usize),
            usize::MAX,
            u16::MAX,
        );
        for (i, &var) in remaining.iter().enumerate() {
            let atoms = &var_atoms_map[usize::from(var)];
            let is_payload_only = atoms.len() <= 1 && !has_filter_use[usize::from(var)];
            let connected_atoms = atoms.iter().filter(|&&a| touched_atoms[a]).count();
            let is_unconnected = !chosen.is_empty() && connected_atoms == 0;
            let closes_atoms = atoms
                .iter()
                .filter(|&&a| atom_remaining_vars[a] == 1)
                .count();
            let min_extent = atoms
                .iter()
                .map(|&a| atom_extents[a])
                .min()
                .unwrap_or(usize::MAX);
            let key = (
                is_payload_only,
                is_unconnected,
                std::cmp::Reverse(closes_atoms),
                std::cmp::Reverse(connected_atoms),
                std::cmp::Reverse(atoms.len()),
                min_extent,
                var,
            );
            if key < best_key {
                best_key = key;
                best_idx = i;
            }
        }
        let var = remaining.remove(best_idx);
        for &a in &var_atoms_map[usize::from(var)] {
            touched_atoms[a] = true;
            atom_remaining_vars[a] = atom_remaining_vars[a].saturating_sub(1);
        }
        chosen.push(var);
    }
    chosen
}

// ---------------------------------------------------------------------------
// Aggregate Rules on ColumnarDatabase
// ---------------------------------------------------------------------------

fn evaluate_aggregate_rule_columnar(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    agg: &CompiledAggregate,
) -> bool {
    // Collect all body bindings `(vars, premise_rows)` using a temporary collector.
    let bindings = collect_body_bindings_for_aggregate(eval, rule);
    if !eval.budget.is_active() || bindings.is_empty() {
        return false;
    }

    // Group by `agg.group_vars`.
    let mut groups: std::collections::BTreeMap<Vec<ValueId>, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (bidx, (vars, _)) in bindings.iter().enumerate() {
        let key: Vec<ValueId> = agg
            .group_vars
            .iter()
            .map(|&v| vars.get(usize::from(v)).copied().unwrap_or(ValueId(0)))
            .collect();
        groups.entry(key).or_default().push(bidx);
    }

    let mut changed = false;
    for (_group_key, indices) in groups {
        if !eval.budget.charge(1) {
            return changed;
        }
        let mut input_vals = Vec::with_capacity(indices.len());
        for &bidx in &indices {
            let vid = agg.input.resolve(&bindings[bidx].0);
            if let Some(val) = eval.db.interner.symbols.get(vid) {
                input_vals.push(val.clone());
            }
        }
        let agg_val = match crate::engine::compute_aggregate_value(agg.function, input_vals) {
            Ok(v) => v,
            Err(reason) => {
                eval.mark_incomplete(&rule.head_pred_name, reason);
                return changed;
            }
        };
        let Ok(agg_vid) = eval.db.interner.symbols.intern(agg_val) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return changed;
        };
        let mut head_vars = bindings[indices[0]].0.clone();
        if let Some(slot) = head_vars.get_mut(usize::from(agg.output_var)) {
            *slot = agg_vid;
        }
        let head_terms: Vec<ValueId> = rule
            .head_terms
            .iter()
            .map(|t| t.resolve(&head_vars))
            .collect();

        // Combine premises, epistemic status, vaults, and validity across all rows in the group.
        let mut combined_epistemic = crate::EpistemicStatus::ONE;
        let mut combined_vault_set = PRIMARY_VAULT_SET_ID;
        let mut has_vault_set = false;
        let mut combined_validity: Option<crate::FactValidity> = None;
        let mut premises: Vec<CompactPremise> = Vec::new();
        let mut dropped_premises: Vec<CompactPremise> = Vec::new();
        let mut seen_prems: std::collections::BTreeSet<(u16, u8, u32)> =
            std::collections::BTreeSet::new();
        let mut is_truncated = false;

        for &bidx in &indices {
            let (ref bvars, ref prows) = bindings[bidx];
            let Some(built) = build_binding_premises(eval, rule, bvars, prows) else {
                if !eval.budget.is_active() {
                    return changed;
                }
                continue;
            };
            combined_epistemic = combined_epistemic.join(built.epistemic);
            if !has_vault_set {
                combined_vault_set = built.vault_set_id;
                has_vault_set = true;
            } else {
                combined_vault_set = eval
                    .db
                    .provenance
                    .union_vault_sets(combined_vault_set, built.vault_set_id);
            }
            is_truncated |= built.is_interval_truncated;
            combined_validity = match combined_validity {
                None => Some(built.validity),
                Some(cur) => {
                    let Some(u) = cur.union_bounded(
                        &built.validity,
                        eval.budget.max_intervals_per_fact,
                        eval.budget.remaining_steps(),
                    ) else {
                        eval.budget.stop(crate::ExecutionStatus::Timeout);
                        return changed;
                    };
                    if u.steps > 0 && !eval.budget.charge(u.steps) {
                        return changed;
                    }
                    is_truncated |= u.is_truncated;
                    Some(u.validity)
                }
            };
            for p in built.premises {
                let pkey = (p.pred_id, p.flags, p.target);
                if seen_prems.insert(pkey) {
                    if premises.len() < 64 {
                        premises.push(p);
                    } else {
                        is_truncated = true;
                        dropped_premises.push(p);
                    }
                }
            }
        }
        if !combined_epistemic.is_active() {
            continue;
        }
        // Fold transitive roots and sources of premises dropped past the 64-premise bound
        // so aggregate lineage stays complete on every projection.
        let mut folded_roots: Vec<RecordIdIdx> = Vec::new();
        let mut folded_sources: Vec<SourceKeyId> = Vec::new();
        if !dropped_premises.is_empty() {
            let mut closure = crate::lineage::Closure::default();
            {
                let mut resolver =
                    crate::lineage::Resolver::new(ColumnarLineageGraph { db: &eval.db });
                for &dp in &dropped_premises {
                    if dp.is_absent() {
                        continue;
                    }
                    let pred_id = PredId(dp.pred_id);
                    if dp.is_canonical_leaf() && !dp.has_extra() {
                        if let Some(rec) = eval.db.interner.get_record(RecordIdIdx(dp.target)) {
                            closure.roots.insert(rec);
                        }
                    } else if let Some(rel) = eval.db.relation(pred_id)
                        && let Some(part) = rel.primary.as_ref()
                        && let Ok(sub) = resolver.closure(
                            &(pred_id, part.tuples.arity(), RowId(dp.target)),
                            &mut eval.budget,
                        )
                    {
                        closure.roots.extend(sub.roots.iter().copied());
                        closure.sources.extend(sub.sources.iter().copied());
                    }
                }
            }
            for rec in closure.roots {
                if let Ok(ridx) = eval.db.interner.intern_record(rec) {
                    folded_roots.push(ridx);
                }
            }
            for src in closure.sources {
                if let Ok(sidx) = eval.db.interner.intern_source(src) {
                    folded_sources.push(sidx);
                }
            }
            folded_roots.sort_unstable();
            folded_roots.dedup();
            folded_sources.sort_unstable();
            folded_sources.dedup();
        }
        let validity = combined_validity.unwrap_or_else(crate::FactValidity::always);
        let temporal_params = validity.to_temporal_parameters();
        let extras_id = if !temporal_params.is_empty() || !folded_sources.is_empty() {
            eval.db
                .provenance
                .push_support_extras(SupportExtras {
                    sources: folded_sources.clone(),
                    temporal_parameters: temporal_params,
                    revision: None,
                    rule_version: None,
                })
                .unwrap_or(0)
        } else {
            0
        };
        if insert_or_merge_derived(
            eval,
            rule.head_pred,
            &head_terms,
            DerivedFactInput {
                rule_idx: rule.rule_idx,
                epistemic: combined_epistemic,
                vault_set_id: combined_vault_set,
                validity,
                premises: &premises,
                support_truncated: is_truncated,
                support_extras_id: extras_id,
                local_sources: &folded_sources,
                local_roots: &folded_roots,
            },
        ) {
            changed = true;
        }
    }
    changed
}

fn collect_body_bindings_for_aggregate(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
) -> Vec<(Vec<ValueId>, Vec<RowId>)> {
    let mut results = Vec::new();
    let max_rows = eval.budget.limits.max_result_rows;
    if rule.positives.is_empty() {
        let vars = vec![ValueId(0); rule.var_count];
        if eval_compares_and_negatives(eval, rule, &vars) {
            results.push((vars, Vec::new()));
        }
        return results;
    }
    let mut vars = vec![ValueId(0); rule.var_count];
    let mut bound = vec![false; rule.var_count];
    let mut prem_rows = vec![RowId(0); rule.positives.len()];
    collect_agg_dfs(
        eval,
        rule,
        0,
        &mut vars,
        &mut bound,
        &mut prem_rows,
        &mut results,
        max_rows,
    );
    results
}

#[allow(clippy::too_many_arguments)]
fn collect_agg_dfs(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    pos_idx: usize,
    vars: &mut [ValueId],
    bound: &mut [bool],
    prem_rows: &mut [RowId],
    out: &mut Vec<(Vec<ValueId>, Vec<RowId>)>,
    max_rows: usize,
) {
    if !eval.budget.is_active() {
        return;
    }
    if pos_idx == rule.positives.len() {
        if !eval_compares_and_negatives(eval, rule, vars) {
            return;
        }
        if out.len() >= max_rows {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return;
        }
        out.push((vars.to_vec(), prem_rows.to_vec()));
        return;
    }
    let atom = &rule.positives[pos_idx];
    let arity = atom.terms.len();
    let count = eval
        .db
        .relation(atom.pred_id)
        .and_then(|r| r.partition(arity))
        .map_or(0, ArityPartition::len);
    for idx in 0..count {
        if !eval.budget.charge(1) {
            return;
        }
        let row = RowId(idx as u32);
        let mut newly_bound = Vec::new();
        let ok = {
            let Some(part) = eval
                .db
                .relation(atom.pred_id)
                .and_then(|r| r.partition(arity))
            else {
                return;
            };
            if !part.is_active_row(row) {
                false
            } else {
                unify_atom_incremental(
                    atom,
                    part.tuples.get_slice(row),
                    vars,
                    bound,
                    &mut newly_bound,
                )
            }
        };
        if ok {
            prem_rows[pos_idx] = row;
            collect_agg_dfs(
                eval,
                rule,
                pos_idx + 1,
                vars,
                bound,
                prem_rows,
                out,
                max_rows,
            );
            for v in newly_bound {
                bound[usize::from(v)] = false;
            }
        }
        if !eval.budget.is_active() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Unification, Comparisons, Negation, and Fact Materialization
// ---------------------------------------------------------------------------

#[inline]
fn unify_atom_fresh(atom: &CompiledAtom, tuple: &[ValueId], vars: &mut [ValueId]) -> bool {
    if tuple.len() != atom.terms.len() {
        return false;
    }
    // Track repeated variables within this single atom using a tiny bitmask for <= 64 vars.
    let mut seen_mask: u64 = 0;
    for (col, &term) in atom.terms.iter().enumerate() {
        let val = tuple[col];
        match term {
            CompiledTerm::Const(expected) => {
                if val != expected {
                    return false;
                }
            }
            CompiledTerm::Var(slot) => {
                let s = usize::from(slot);
                if s < 64 {
                    let bit = 1_u64 << s;
                    if (seen_mask & bit) != 0 {
                        if vars[s] != val {
                            return false;
                        }
                    } else {
                        vars[s] = val;
                        seen_mask |= bit;
                    }
                } else {
                    // Fallback check for rules with > 64 variables.
                    let already = atom.terms[..col].contains(&CompiledTerm::Var(slot));
                    if already {
                        if vars[s] != val {
                            return false;
                        }
                    } else {
                        vars[s] = val;
                    }
                }
            }
        }
    }
    true
}

fn unify_atom_incremental(
    atom: &CompiledAtom,
    tuple: &[ValueId],
    vars: &mut [ValueId],
    bound: &mut [bool],
    newly_bound: &mut Vec<u16>,
) -> bool {
    if tuple.len() != atom.terms.len() {
        return false;
    }
    for (col, &term) in atom.terms.iter().enumerate() {
        let val = tuple[col];
        match term {
            CompiledTerm::Const(expected) => {
                if val != expected {
                    for v in newly_bound.drain(..) {
                        bound[usize::from(v)] = false;
                    }
                    return false;
                }
            }
            CompiledTerm::Var(slot) => {
                let s = usize::from(slot);
                if bound[s] {
                    if vars[s] != val {
                        for v in newly_bound.drain(..) {
                            bound[usize::from(v)] = false;
                        }
                        return false;
                    }
                } else {
                    vars[s] = val;
                    bound[s] = true;
                    newly_bound.push(slot);
                }
            }
        }
    }
    true
}

#[inline]
fn eval_compiled_compare(interner: &Interner, cmp: CompiledCompare, vars: &[ValueId]) -> bool {
    let lv = cmp.left.resolve(vars);
    let rv = cmp.right.resolve(vars);
    match cmp.op {
        crate::CompareOp::Eq => lv == rv,
        crate::CompareOp::Ne => lv != rv,
        _ => {
            let (Some(lval), Some(rval)) = (interner.symbols.get(lv), interner.symbols.get(rv))
            else {
                return false;
            };
            crate::engine::compare_fact_values(cmp.op, lval, rval)
        }
    }
}

fn eval_compares_and_negatives(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    vars: &[ValueId],
) -> bool {
    for &cmp in &rule.compares {
        if !eval.budget.charge(1) {
            return false;
        }
        if !eval_compiled_compare(&eval.db.interner, cmp, vars) {
            return false;
        }
    }
    for neg in &rule.negatives {
        if !eval.budget.charge(1) {
            return false;
        }
        if matches_negated_atom(eval, neg, vars) {
            return false;
        }
        if !eval.budget.is_active() {
            return false;
        }
    }
    true
}

#[inline]
fn fact_blocks_negation_epistemic(
    is_active: bool,
    epistemic: crate::EpistemicStatus,
    semantics: crate::NegationSemantics,
) -> bool {
    if !is_active {
        return false;
    }
    if semantics == crate::NegationSemantics::Kleene {
        epistemic.kleene_negation_blocks()
    } else {
        epistemic.negation_blocks()
    }
}

fn matches_negated_atom(eval: &ColumnarEval<'_>, neg: &CompiledAtom, vars: &[ValueId]) -> bool {
    let oracle = eval.negation_oracle.unwrap_or(&eval.db);
    let semantics = eval.negation_semantics;
    let arity = neg.terms.len();
    let Some(rel) = oracle.relation_by_name(&neg.pred_name).map(|(_, r)| r) else {
        return false;
    };
    let Some(part) = rel.partition(arity) else {
        return false;
    };
    if part.is_empty() {
        return false;
    }
    // Look up ground tuple in oracle (if oracle is a separate DB in WFS, translate via symbol table).
    let key: Vec<ValueId> = if eval.negation_oracle.is_some() {
        let mut mapped = Vec::with_capacity(arity);
        for &term in &neg.terms {
            let vid = term.resolve(vars);
            let Some(val) = eval.db.interner.symbols.get(vid) else {
                return false;
            };
            let Some(oid) = oracle.interner.symbols.lookup(val) else {
                return false;
            };
            mapped.push(oid);
        }
        mapped
    } else {
        neg.terms.iter().map(|t| t.resolve(vars)).collect()
    };
    let Some(row) = part.lookup(&key) else {
        return false;
    };
    fact_blocks_negation_epistemic(part.is_active_row(row), part.row_epistemic(row), semantics)
}

struct BuiltBindingPremises {
    premises: Vec<CompactPremise>,
    epistemic: crate::EpistemicStatus,
    vault_set_id: u16,
    validity: crate::FactValidity,
    is_interval_truncated: bool,
}

fn build_binding_premises(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    vars: &[ValueId],
    premise_rows: &[RowId],
) -> Option<BuiltBindingPremises> {
    let mut premises =
        Vec::with_capacity(rule.positives.len().saturating_add(rule.negatives.len()));
    let mut epistemic = crate::EpistemicStatus::ONE;
    let mut vault_set_id: Option<u16> = None;
    let mut validity = crate::FactValidity::always();
    let mut is_interval_truncated = false;

    for (idx, pos) in rule.positives.iter().enumerate() {
        // Magic demand guards restrict search only; omit from provenance premises!
        if pos.is_magic_guard {
            continue;
        }
        let &prow = premise_rows.get(idx)?;
        let (p_ep, p_vsid, p_valid, is_mixed) = {
            let rel = eval.db.relation(pos.pred_id)?;
            let part = rel.partition(pos.terms.len())?;
            if !part.is_active_row(prow) {
                return None;
            }
            let p_ep = part.row_epistemic(prow);
            let p_vsid = part.row_vault_set_id(prow);
            let p_vid = part.row_validity_id(prow);
            let p_valid = eval.db.provenance.get_validity(p_vid).clone();
            (p_ep, p_vsid, p_valid, rel.is_mixed_arity())
        };
        epistemic = epistemic.join(p_ep);
        vault_set_id = Some(match vault_set_id {
            None => p_vsid,
            Some(cur) => eval.db.provenance.union_vault_sets(cur, p_vsid),
        });
        if p_valid != crate::FactValidity::always() {
            let Some(bounded) = validity.intersect_bounded(
                &p_valid,
                eval.budget.max_intervals_per_fact,
                eval.budget.remaining_steps(),
            ) else {
                eval.budget.stop(crate::ExecutionStatus::Timeout);
                return None;
            };
            if bounded.set.is_empty() {
                return None;
            }
            if bounded.steps > 0 && !eval.budget.charge(bounded.steps) {
                return None;
            }
            is_interval_truncated |= bounded.is_truncated;
            validity = crate::FactValidity::Known(bounded.set);
        }
        if is_mixed {
            let terms: Vec<ValueId> = pos.terms.iter().map(|t| t.resolve(vars)).collect();
            let extra_idx = eval.db.provenance.push_premise_extra(PremiseExtra {
                terms,
                canonical: None,
                canonical_roots: Vec::new(),
                sources: Vec::new(),
                source_availability: None,
                vault: None,
                vault_set_id: p_vsid,
                absent: false,
                coverage: None,
                positive_row: Some(prow.0),
            })?;
            premises.push(CompactPremise::extra(
                pos.pred_id,
                extra_idx,
                p_ep,
                crate::provenance_arena::PremisePresence::Present,
                crate::NodeOrigin::Derived,
            ));
        } else {
            premises.push(CompactPremise::positive_row(pos.pred_id, prow.0, p_ep));
        }
    }

    for neg in &rule.negatives {
        let neg_terms: Vec<ValueId> = neg.terms.iter().map(|t| t.resolve(vars)).collect();
        let neg_ep = compute_negative_premise_epistemic(eval, neg, &neg_terms);
        epistemic = epistemic.join(neg_ep);
        let mut pv_ids = Vec::with_capacity(eval.participating_vaults.len());
        for alias in &eval.participating_vaults {
            if let Ok(vid) = eval.db.interner.intern_vault(alias) {
                pv_ids.push(vid);
            }
        }
        let neg_vsid = eval.db.provenance.intern_vault_set(pv_ids);
        vault_set_id = Some(match vault_set_id {
            None => neg_vsid,
            Some(cur) => eval.db.provenance.union_vault_sets(cur, neg_vsid),
        });
        let cov_name = eval.coverage_status(&neg.pred_name).name().to_owned();
        let single_vault = (eval.participating_vaults.len() == 1)
            .then(|| {
                eval.participating_vaults
                    .iter()
                    .next()
                    .and_then(|v| eval.db.interner.intern_vault(v).ok())
            })
            .flatten();
        let extra_idx = eval.db.provenance.push_premise_extra(PremiseExtra {
            terms: neg_terms,
            canonical: None,
            canonical_roots: Vec::new(),
            sources: Vec::new(),
            source_availability: None,
            vault: single_vault,
            vault_set_id: neg_vsid,
            absent: true,
            coverage: Some(cov_name),
            positive_row: None,
        })?;
        premises.push(CompactPremise::extra(
            neg.pred_id,
            extra_idx,
            neg_ep,
            crate::provenance_arena::PremisePresence::Absent,
            crate::NodeOrigin::Derived,
        ));
    }

    Some(BuiltBindingPremises {
        premises,
        epistemic,
        vault_set_id: vault_set_id.unwrap_or(PRIMARY_VAULT_SET_ID),
        validity,
        is_interval_truncated,
    })
}

fn compute_negative_premise_epistemic(
    eval: &ColumnarEval<'_>,
    neg: &CompiledAtom,
    neg_terms: &[ValueId],
) -> crate::EpistemicStatus {
    // Under Kleene negation, if a Proposed (non-Accepted) matching fact exists,
    // the negated premise yields `Proposed` (attenuated) rather than `Accepted`.
    if eval.negation_semantics != crate::NegationSemantics::Kleene {
        return crate::EpistemicStatus::Accepted;
    }
    let oracle = eval.negation_oracle.unwrap_or(&eval.db);
    let Some((_, rel)) = oracle.relation_by_name(&neg.pred_name) else {
        return crate::EpistemicStatus::Accepted;
    };
    let Some(part) = rel.partition(neg_terms.len()) else {
        return crate::EpistemicStatus::Accepted;
    };
    let lookup_ids: Vec<ValueId> = if eval.negation_oracle.is_some() {
        let mut mapped = Vec::with_capacity(neg_terms.len());
        for &vid in neg_terms {
            let Some(val) = eval.db.interner.symbols.get(vid) else {
                return crate::EpistemicStatus::Accepted;
            };
            let Some(oid) = oracle.interner.symbols.lookup(val) else {
                return crate::EpistemicStatus::Accepted;
            };
            mapped.push(oid);
        }
        mapped
    } else {
        neg_terms.to_vec()
    };
    if let Some(row) = part.lookup(&lookup_ids)
        && part.is_active_row(row)
        && part.row_epistemic(row) == crate::EpistemicStatus::Proposed
    {
        return crate::EpistemicStatus::Proposed;
    }
    crate::EpistemicStatus::Accepted
}

fn materialize_binding(
    eval: &mut ColumnarEval<'_>,
    rule: &CompiledRule,
    vars: &[ValueId],
    premise_rows: &[RowId],
) -> bool {
    let head_terms: Vec<ValueId> = rule.head_terms.iter().map(|t| t.resolve(vars)).collect();
    if rule.head_is_magic {
        // Magic demand tuples need no provenance premises and do not count against user row budget.
        let exists = eval
            .db
            .relation(rule.head_pred)
            .and_then(|r| r.partition(head_terms.len()))
            .is_some_and(|p| p.lookup(&head_terms).is_some());
        if exists {
            return false;
        }
        let Some(sid) = eval.db.provenance.push_support(
            rule.rule_idx,
            crate::EpistemicStatus::Accepted,
            PRIMARY_VAULT_SET_ID,
            crate::provenance_arena::SupportCompleteness::Complete,
            &[],
            0,
        ) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        let Some(new_row) = eval.db.relation_mut(rule.head_pred).and_then(|r| {
            r.partition_mut(head_terms.len()).insert_new(
                &head_terms,
                crate::EpistemicStatus::Accepted,
                crate::NodeOrigin::Derived,
                sid,
                None,
            )
        }) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        eval.record_delta(rule.head_pred, head_terms.len(), new_row);
        return true;
    }

    let Some(built) = build_binding_premises(eval, rule, vars, premise_rows) else {
        return false;
    };
    if !built.epistemic.is_active() {
        return false;
    }
    if built.is_interval_truncated {
        eval.budget.support_truncated = true;
    }
    let temporal_params = built.validity.to_temporal_parameters();
    let extras_id = if !temporal_params.is_empty() {
        eval.db
            .provenance
            .push_support_extras(SupportExtras {
                sources: Vec::new(),
                temporal_parameters: temporal_params,
                revision: None,
                rule_version: None,
            })
            .unwrap_or(0)
    } else {
        0
    };
    insert_or_merge_derived(
        eval,
        rule.head_pred,
        &head_terms,
        DerivedFactInput {
            rule_idx: rule.rule_idx,
            epistemic: built.epistemic,
            vault_set_id: built.vault_set_id,
            validity: built.validity,
            premises: &built.premises,
            support_truncated: built.is_interval_truncated,
            support_extras_id: extras_id,
            local_sources: &[],
            local_roots: &[],
        },
    )
}

struct DerivedFactInput<'a> {
    rule_idx: RuleIdx,
    epistemic: crate::EpistemicStatus,
    vault_set_id: u16,
    validity: crate::FactValidity,
    premises: &'a [CompactPremise],
    support_truncated: bool,
    support_extras_id: u32,
    local_sources: &'a [SourceKeyId],
    local_roots: &'a [RecordIdIdx],
}

fn insert_or_merge_derived(
    eval: &mut ColumnarEval<'_>,
    pred_id: PredId,
    terms: &[ValueId],
    input: DerivedFactInput<'_>,
) -> bool {
    if !eval.budget.charge(1) {
        return false;
    }
    let arity = terms.len();
    let existing = eval
        .db
        .relation(pred_id)
        .and_then(|r| r.partition(arity))
        .and_then(|p| p.lookup(terms));

    if existing.is_none() {
        if !eval.budget.charge_row() {
            return false;
        }
        let Some(sid) = eval.db.provenance.push_support(
            input.rule_idx,
            input.epistemic,
            input.vault_set_id,
            crate::provenance_arena::SupportCompleteness::of_truncation(input.support_truncated),
            input.premises,
            input.support_extras_id,
        ) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        let validity_id = eval.db.provenance.intern_validity(input.validity);
        let row_extras = (validity_id != ALWAYS_VALIDITY_ID
            || input.vault_set_id != PRIMARY_VAULT_SET_ID
            || !input.local_sources.is_empty()
            || !input.local_roots.is_empty())
        .then(|| RowExtras {
            canonical: None,
            validity_id,
            vault_set_id: input.vault_set_id,
            local_sources: input.local_sources.to_vec(),
            local_roots: input.local_roots.to_vec(),
        });
        let Some(new_row) = eval.db.relation_mut(pred_id).and_then(|r| {
            r.partition_mut(arity).insert_new(
                terms,
                input.epistemic,
                crate::NodeOrigin::Derived,
                sid,
                row_extras,
            )
        }) else {
            eval.budget.stop(crate::ExecutionStatus::Partial);
            return false;
        };
        if input.epistemic.is_active() {
            eval.record_delta(pred_id, arity, new_row);
        }
        return true;
    }

    let max_supports = eval.budget.limits.max_supports_per_fact;
    merge_existing_columnar(
        eval,
        pred_id,
        terms,
        MergeIncoming {
            rule_idx: input.rule_idx,
            epistemic: input.epistemic,
            vault_set_id: input.vault_set_id,
            validity: &input.validity,
            premises: input.premises,
            support_truncated: input.support_truncated,
            support_extras_id: input.support_extras_id,
            local_sources: input.local_sources,
            local_roots: input.local_roots,
            max_supports,
        },
    )
}

struct MergeIncoming<'a> {
    rule_idx: RuleIdx,
    epistemic: crate::EpistemicStatus,
    vault_set_id: u16,
    validity: &'a crate::FactValidity,
    premises: &'a [CompactPremise],
    support_truncated: bool,
    support_extras_id: u32,
    local_sources: &'a [SourceKeyId],
    local_roots: &'a [RecordIdIdx],
    max_supports: usize,
}

fn merge_existing_columnar(
    eval: &mut ColumnarEval<'_>,
    pred_id: PredId,
    terms: &[ValueId],
    incoming: MergeIncoming<'_>,
) -> bool {
    let arity = terms.len();
    let Some((row, prev_ep, prev_vsid, prev_vid, existing_sids)) = eval
        .db
        .relation(pred_id)
        .and_then(|r| r.partition(arity))
        .and_then(|part| {
            let row = part.lookup(terms)?;
            Some((
                row,
                part.row_epistemic(row),
                part.row_vault_set_id(row),
                part.row_validity_id(row),
                part.support_ids(row),
            ))
        })
    else {
        return false;
    };

    let next_ep = prev_ep.union(incoming.epistemic);
    let is_upgraded = next_ep > prev_ep;

    // Merge bounded validity.
    let prev_validity = eval.db.provenance.get_validity(prev_vid).clone();
    let (next_vid, is_validity_changed, is_validity_truncated) =
        if prev_validity == *incoming.validity {
            (prev_vid, false, false)
        } else {
            let Some(bounded) = prev_validity.union_bounded(
                incoming.validity,
                eval.budget.max_intervals_per_fact,
                eval.budget.remaining_steps(),
            ) else {
                eval.budget.stop(crate::ExecutionStatus::Timeout);
                return false;
            };
            if bounded.steps > 0 && !eval.budget.charge(bounded.steps) {
                return false;
            }
            let changed = bounded.validity != prev_validity;
            let nid = eval.db.provenance.intern_validity(bounded.validity);
            (nid, changed, bounded.is_truncated)
        };
    if is_validity_truncated {
        eval.budget.support_truncated = true;
    }

    // Check if an identical proof already exists.
    let same_sid = existing_sids.iter().copied().find(|&sid| {
        eval.db.provenance.same_proof(
            sid,
            incoming.rule_idx,
            incoming.vault_set_id,
            incoming.premises,
            &eval.db.interner,
        )
    });

    let mut is_support_truncated = false;
    let mut new_sid_to_push = None;
    let mut should_merge_vaults = false;
    if let Some(sid) = same_sid {
        eval.db.provenance.merge_same_proof(
            sid,
            incoming.premises,
            incoming.epistemic,
            crate::provenance_arena::SupportCompleteness::of_truncation(incoming.support_truncated),
        );
        should_merge_vaults = true;
    } else if existing_sids.len() >= incoming.max_supports {
        is_support_truncated = true;
        eval.budget.support_truncated = true;
    } else if let Some(new_sid) = eval.db.provenance.push_support(
        incoming.rule_idx,
        incoming.epistemic,
        incoming.vault_set_id,
        crate::provenance_arena::SupportCompleteness::of_truncation(incoming.support_truncated),
        incoming.premises,
        incoming.support_extras_id,
    ) {
        new_sid_to_push = Some(new_sid);
        should_merge_vaults = true;
    } else {
        eval.budget.stop(crate::ExecutionStatus::Partial);
        return false;
    }

    let next_vsid = if should_merge_vaults {
        eval.db
            .provenance
            .union_vault_sets(prev_vsid, incoming.vault_set_id)
    } else {
        prev_vsid
    };
    let is_vaults_grew = next_vsid != prev_vsid;

    if let Some(rel) = eval.db.relation_mut(pred_id) {
        let part = rel.partition_mut(arity);
        if let Some(slot) = part.epistemic.get_mut(row.0 as usize) {
            *slot = epistemic_to_u8(next_ep);
        }
        if next_ep.is_active()
            && let Some(flag) = part.flags.get_mut(row.0 as usize)
        {
            *flag |= ROW_FLAG_ACTIVE;
        }
        if is_support_truncated || is_validity_truncated {
            part.mark_row_truncated(row);
        }
        if let Some(new_sid) = new_sid_to_push {
            part.push_extra_support(row, new_sid);
        }
        if next_vid != ALWAYS_VALIDITY_ID
            || next_vsid != PRIMARY_VAULT_SET_ID
            || !incoming.local_sources.is_empty()
            || !incoming.local_roots.is_empty()
            || part.row_has_extras(row)
        {
            if let Some(flag) = part.flags.get_mut(row.0 as usize) {
                *flag |= ROW_FLAG_HAS_EXTRAS;
            }
            let entry = part.extras.entry(row.0).or_default();
            entry.validity_id = next_vid;
            entry.vault_set_id = next_vsid;
            if !incoming.local_sources.is_empty() {
                entry
                    .local_sources
                    .extend_from_slice(incoming.local_sources);
                entry.local_sources.sort_unstable();
                entry.local_sources.dedup();
            }
            if !incoming.local_roots.is_empty() {
                entry.local_roots.extend_from_slice(incoming.local_roots);
                entry.local_roots.sort_unstable();
                entry.local_roots.dedup();
            }
        }
    }

    // Only propagate downstream in semi-naive deltas when epistemic status upgraded,
    // validity expanded, or vault set grew (never on pure support growth).
    let is_changed = is_upgraded || is_validity_changed || is_vaults_grew;
    if is_changed && next_ep.is_active() {
        eval.record_delta(pred_id, arity, row);
    }
    is_changed
}

// ---------------------------------------------------------------------------
// Well-Founded Semantics (Alternating Fixpoint) on ColumnarDatabase
// ---------------------------------------------------------------------------

fn evaluate_well_founded_columnar(eval: &mut ColumnarEval<'_>) {
    if eval.bundle.rules.is_empty() {
        update_derived_coverage_columnar(eval);
        return;
    }
    let base_db = eval.db.clone();
    let mut strata_all = std::collections::BTreeMap::new();
    for rule in &eval.bundle.rules {
        strata_all.insert(rule.head.predicate.clone(), 0_usize);
    }
    let max_iters = eval.budget.limits.max_recursion_depth.max(1);

    let mut under_db = base_db.clone();
    let mut over_db = base_db.clone();
    let mut prev_under_sig = wfs_signature(&under_db);
    let mut prev_over_sig = std::collections::BTreeMap::new();
    let mut is_converged = false;

    for _ in 0..=max_iters {
        if !eval.budget.is_active() {
            break;
        }
        let Some(next_over) = run_wfs_pass(
            eval,
            &base_db,
            &under_db,
            &strata_all,
            crate::NegationSemantics::Kleene,
        ) else {
            break;
        };
        let Some(next_under) = run_wfs_pass(
            eval,
            &base_db,
            &next_over,
            &strata_all,
            crate::NegationSemantics::Strict,
        ) else {
            break;
        };
        let next_over_sig = wfs_signature(&next_over);
        let next_under_sig = wfs_signature(&next_under);
        over_db = next_over;
        under_db = next_under;
        if next_over_sig == prev_over_sig && next_under_sig == prev_under_sig {
            is_converged = true;
            break;
        }
        prev_over_sig = next_over_sig;
        prev_under_sig = next_under_sig;
    }
    if !is_converged && eval.budget.is_active() {
        eval.budget.stop(crate::ExecutionStatus::Partial);
    }

    // Assemble well-founded model: T* keeps its epistemic status; P* \ T* attenuated to Proposed.
    assemble_wfs_databases(&mut under_db, &over_db);
    eval.db = under_db;
    update_wfs_coverage_columnar(eval, is_converged);
}

fn run_wfs_pass(
    eval: &mut ColumnarEval<'_>,
    base_db: &ColumnarDatabase,
    oracle: &ColumnarDatabase,
    strata_all: &std::collections::BTreeMap<String, usize>,
    negation_semantics: crate::NegationSemantics,
) -> Option<ColumnarDatabase> {
    let mut pass_budget = ColumnarBudget::new(
        eval.budget.limits,
        eval.budget.start,
        eval.budget.cancellation.clone(),
        eval.budget.max_intervals_per_fact,
    );
    pass_budget.work = eval.budget.work;
    pass_budget.status = eval.budget.status;
    pass_budget.limit_reached = eval.budget.limit_reached;
    pass_budget.support_truncated = eval.budget.support_truncated;

    let mut pass = ColumnarEval::new(
        eval.bundle,
        eval.context,
        pass_budget,
        eval.at,
        negation_semantics,
        eval.participating_vaults.clone(),
    );
    pass.db = base_db.clone();
    pass.negation_oracle = Some(oracle);
    pass.coverage = eval.coverage.clone();
    pass.base_coverage = eval.base_coverage.clone();
    pass.coverage_reasons = eval.coverage_reasons.clone();
    for rule in &eval.bundle.rules {
        pass.coverage
            .entry(rule.head.predicate.clone())
            .or_insert(crate::CoverageStatus::Complete);
    }

    evaluate_rule_slice_columnar(&mut pass, &eval.bundle.rules, strata_all);

    eval.budget.work = pass.budget.work;
    eval.budget.status = pass.budget.status;
    eval.budget.limit_reached = pass.budget.limit_reached;
    eval.budget.support_truncated = eval.budget.support_truncated || pass.budget.support_truncated;
    if !eval.budget.is_active() {
        return None;
    }
    Some(pass.db)
}

fn wfs_signature(
    db: &ColumnarDatabase,
) -> std::collections::BTreeMap<(String, Vec<mneme_core::Value>), crate::EpistemicStatus> {
    let mut sig = std::collections::BTreeMap::new();
    for (idx, rel) in db.relations.iter().enumerate() {
        let Some(pred) = db.interner.get_predicate(PredId(idx as u16)) else {
            continue;
        };
        for (_, part) in rel.partitions() {
            for r in 0..part.len() {
                let row = RowId(r as u32);
                if part.is_active_row(row)
                    && let Some(terms) = db.interner.decode_tuple(part.tuples.get_slice(row))
                {
                    sig.insert((pred.to_owned(), terms), part.row_epistemic(row));
                }
            }
        }
    }
    sig
}

fn assemble_wfs_databases(under: &mut ColumnarDatabase, over: &ColumnarDatabase) {
    for (idx, over_rel) in over.relations.iter().enumerate() {
        let Some(pred_name) = over.interner.get_predicate(PredId(idx as u16)) else {
            continue;
        };
        let Ok(target_pred) = under.ensure_predicate(pred_name) else {
            continue;
        };
        for (arity, over_part) in over_rel.partitions() {
            for r in 0..over_part.len() {
                let row = RowId(r as u32);
                if !over_part.is_active_row(row) {
                    continue;
                }
                let Some(terms) = over.interner.decode_tuple(over_part.tuples.get_slice(row))
                else {
                    continue;
                };
                let mut mapped_ids = Vec::with_capacity(arity);
                let mut ok = true;
                for v in &terms {
                    if let Ok(id) = under.interner.symbols.intern_ref(v) {
                        mapped_ids.push(id);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    continue;
                }
                let already_active = under
                    .relation(target_pred)
                    .and_then(|rel| rel.partition(arity))
                    .and_then(|p| p.lookup(&mapped_ids).filter(|&er| p.is_active_row(er)))
                    .is_some();
                if already_active {
                    continue;
                }
                // Fact in P* \ T*: materialize as attenuated `Proposed` with decoded supports.
                let over_data = over.decode_fact_data(over_part, row);
                let attenuated_ep = over_data.epistemic.join(crate::EpistemicStatus::Proposed);
                let mut first_sid = None;
                let mut extra_sids = Vec::new();
                for sup in &over_data.supports {
                    let sup_ep = sup.epistemic.join(crate::EpistemicStatus::Proposed);
                    let Ok(rule_idx) = under.interner.intern_rule(&sup.rule_id) else {
                        continue;
                    };
                    let mut v_ids = Vec::new();
                    for v in &sup.vaults {
                        if let Ok(vid) = under.interner.intern_vault(v) {
                            v_ids.push(vid);
                        }
                    }
                    let vsid = under.provenance.intern_vault_set(v_ids);
                    let mut prems = Vec::with_capacity(sup.premises.len());
                    for p in &sup.premises {
                        let Ok(p_pred) = under.interner.intern_predicate(&p.predicate) else {
                            continue;
                        };
                        let mut p_terms = Vec::with_capacity(p.terms.len());
                        for tv in &p.terms {
                            if let Ok(tid) = under.interner.symbols.intern_ref(tv) {
                                p_terms.push(tid);
                            }
                        }
                        let mut p_vids = Vec::new();
                        for v in &p.vaults {
                            if let Ok(vid) = under.interner.intern_vault(v) {
                                p_vids.push(vid);
                            }
                        }
                        let p_vsid = under.provenance.intern_vault_set(p_vids);
                        let p_canon = p
                            .canonical
                            .and_then(|c| under.interner.intern_record(c).ok());
                        let p_roots = p
                            .canonical_roots
                            .iter()
                            .filter_map(|&c| under.interner.intern_record(c).ok())
                            .collect();
                        let p_srcs = p
                            .sources
                            .iter()
                            .filter_map(|&s| under.interner.intern_source(s).ok())
                            .collect();
                        let p_vault = p
                            .vault
                            .as_deref()
                            .and_then(|v| under.interner.intern_vault(v).ok());
                        if let Some(ex) = under.provenance.push_premise_extra(PremiseExtra {
                            terms: p_terms,
                            canonical: p_canon,
                            canonical_roots: p_roots,
                            sources: p_srcs,
                            source_availability: p.source_availability.clone(),
                            vault: p_vault,
                            vault_set_id: p_vsid,
                            absent: p.absent,
                            coverage: p.coverage.clone(),
                            positive_row: None,
                        }) {
                            prems.push(CompactPremise::extra(
                                p_pred,
                                ex,
                                p.epistemic,
                                if p.absent {
                                    crate::provenance_arena::PremisePresence::Absent
                                } else {
                                    crate::provenance_arena::PremisePresence::Present
                                },
                                if p.canonical.is_some() && p.terms.is_empty() {
                                    crate::NodeOrigin::Canonical
                                } else {
                                    crate::NodeOrigin::Derived
                                },
                            ));
                        }
                    }
                    if let Some(sid) = under.provenance.push_support(
                        rule_idx,
                        sup_ep,
                        vsid,
                        crate::provenance_arena::SupportCompleteness::of_truncation(sup.truncated),
                        &prems,
                        0,
                    ) {
                        if first_sid.is_none() {
                            first_sid = Some(sid);
                        } else {
                            extra_sids.push(sid);
                        }
                    }
                }
                if let Some(fsid) = first_sid {
                    let validity_id = under.provenance.intern_validity(over_data.validity);
                    let mut v_ids = Vec::new();
                    for v in &over_data.vaults {
                        if let Ok(vid) = under.interner.intern_vault(v) {
                            v_ids.push(vid);
                        }
                    }
                    let vsid = under.provenance.intern_vault_set(v_ids);
                    let row_extras = (validity_id != ALWAYS_VALIDITY_ID
                        || vsid != PRIMARY_VAULT_SET_ID)
                        .then(|| RowExtras {
                            canonical: None,
                            validity_id,
                            vault_set_id: vsid,
                            local_sources: Vec::new(),
                            local_roots: Vec::new(),
                        });
                    if let Some(rel) = under.relation_mut(target_pred) {
                        let part = rel.partition_mut(arity);
                        if let Some(new_row) = part.insert_new(
                            &mapped_ids,
                            attenuated_ep,
                            crate::NodeOrigin::Derived,
                            fsid,
                            row_extras,
                        ) {
                            for sid in extra_sids {
                                part.push_extra_support(new_row, sid);
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Coverage and Status Computation (identical semantics to engine.rs)
// ---------------------------------------------------------------------------

fn update_derived_coverage_columnar(eval: &mut ColumnarEval<'_>) {
    eval.coverage = crate::engine::compute_derived_coverage(
        eval.bundle,
        &eval.base_coverage,
        &eval.coverage_reasons,
        eval.budget.status,
    );
}

fn update_wfs_coverage_columnar(eval: &mut ColumnarEval<'_>, is_converged: bool) {
    let heads: std::collections::BTreeSet<String> = eval
        .bundle
        .rules
        .iter()
        .map(|rule| rule.head.predicate.clone())
        .collect();
    let mut current = eval.base_coverage.clone();
    let initial_status = if is_converged && eval.budget.status == crate::ExecutionStatus::Complete {
        crate::CoverageStatus::Complete
    } else {
        crate::CoverageStatus::Incomplete
    };
    current.extend(heads.iter().map(|head| (head.clone(), initial_status)));
    current.extend(
        eval.coverage_reasons
            .keys()
            .map(|pred| (pred.clone(), crate::CoverageStatus::Incomplete)),
    );
    let passes = heads.len().saturating_add(2);
    for _ in 0..passes {
        let mut next = current.clone();
        for head in &heads {
            let status = if eval.coverage_reasons.contains_key(head) {
                crate::CoverageStatus::Incomplete
            } else {
                crate::engine::head_coverage_from_crate(
                    eval.bundle,
                    &current,
                    eval.budget.status,
                    head,
                )
            };
            next.insert(head.clone(), status);
        }
        if next == current {
            break;
        }
        current = next;
    }
    eval.coverage = current;
}

fn final_coverage_columnar(eval: &ColumnarEval<'_>) -> Vec<crate::Coverage> {
    let mut predicates: std::collections::BTreeSet<String> =
        eval.coverage.keys().cloned().collect();
    for name in eval.db.interner.predicates_slice() {
        if !eval.is_magic_pred_name(name)
            && eval
                .db
                .relation_by_name(name)
                .is_some_and(|(_, rel)| !rel.is_empty())
        {
            predicates.insert(name.clone());
        }
    }
    predicates
        .into_iter()
        .filter(|name| !eval.is_magic_pred_name(name))
        .map(|predicate| {
            let status = eval
                .coverage
                .get(&predicate)
                .copied()
                .unwrap_or(crate::CoverageStatus::Unknown);
            let reason = eval.coverage_reasons.get(&predicate).cloned().or_else(|| {
                if status == crate::CoverageStatus::Unknown {
                    Some("predicate is not declared complete".to_owned())
                } else if status == crate::CoverageStatus::Incomplete {
                    Some(format!(
                        "evaluation ended with status {}",
                        eval.budget.status.name()
                    ))
                } else {
                    None
                }
            });
            crate::Coverage {
                predicate,
                status,
                reason,
            }
        })
        .collect()
}

fn overall_status_columnar(
    budget_status: crate::ExecutionStatus,
    coverage: &[crate::Coverage],
) -> crate::ExecutionStatus {
    if budget_status != crate::ExecutionStatus::Complete {
        return budget_status;
    }
    if coverage
        .iter()
        .any(|c| c.status == crate::CoverageStatus::Incomplete)
    {
        crate::ExecutionStatus::Partial
    } else {
        crate::ExecutionStatus::Complete
    }
}

// ---------------------------------------------------------------------------
// Zero-copy Lineage Graph over ColumnarDatabase
// ---------------------------------------------------------------------------

/// Compact [`crate::lineage::LineageGraph`] operating directly over `(PredId, arity, RowId)`.
pub(crate) struct ColumnarLineageGraph<'a> {
    pub db: &'a ColumnarDatabase,
}

impl crate::lineage::LineageGraph for ColumnarLineageGraph<'_> {
    type Slot = (PredId, usize, RowId);

    fn visit(&self, slot: &Self::Slot) -> (crate::lineage::Closure, Vec<Self::Slot>) {
        let &(pred_id, arity, row) = slot;
        let Some(part) = self
            .db
            .relation(pred_id)
            .and_then(|rel| rel.partition(arity))
        else {
            return (crate::lineage::Closure::default(), Vec::new());
        };
        let mut local = crate::lineage::Closure::default();
        if part.row_has_extras(row)
            && let Some(extras) = part.extras.get(&row.0)
        {
            for &rid in &extras.local_roots {
                if let Some(rec) = self.db.interner.get_record(rid) {
                    local.roots.insert(rec);
                }
            }
            if local.roots.is_empty()
                && part.row_origin(row) == crate::NodeOrigin::Canonical
                && let Some(cid) = extras.canonical
                && let Some(rec) = self.db.interner.get_record(cid)
            {
                local.roots.insert(rec);
            }
            for &sid in &extras.local_sources {
                if let Some(src) = self.db.interner.get_source(sid) {
                    local.sources.insert(src);
                }
            }
        }
        if part.row_origin(row) == crate::NodeOrigin::Canonical {
            return (local, Vec::new());
        }
        let mut successors = Vec::new();
        for sid in part.support_ids(row) {
            let Some(&sup) = self.db.provenance.supports.get(sid.0 as usize) else {
                continue;
            };
            for &prem in self.db.provenance.support_premises(sup) {
                if prem.is_absent() || prem.is_canonical_leaf() {
                    continue;
                }
                let p_pred = PredId(prem.pred_id);
                if prem.has_extra() {
                    if let Some(ex) = self.db.provenance.premise_extras.get(prem.target as usize) {
                        if let Some(prow) = ex.positive_row {
                            successors.push((p_pred, ex.terms.len(), RowId(prow)));
                        } else if let Some(rel) = self.db.relation(p_pred)
                            && let Some(pp) = rel.partition(ex.terms.len())
                            && let Some(prow) = pp.lookup(&ex.terms)
                        {
                            successors.push((p_pred, ex.terms.len(), prow));
                        }
                    }
                } else if let Some(rel) = self.db.relation(p_pred)
                    && let Some(pp) = rel.primary.as_ref()
                {
                    successors.push((p_pred, pp.tuples.arity(), RowId(prem.target)));
                }
            }
        }
        (local, successors)
    }
}

/// Resolve transitive `canonical_roots` and `sources` on decoded query rows
/// directly against a [`ColumnarDatabase`] under `meter`.
pub(crate) fn resolved_query_rows_columnar<M: crate::lineage::Meter>(
    db: &ColumnarDatabase,
    rows: Vec<crate::QueryRow>,
    meter: &mut M,
) -> Result<Vec<crate::QueryRow>, crate::lineage::Exhausted> {
    let mut resolver = crate::lineage::Resolver::new(ColumnarLineageGraph { db });
    let mut out = Vec::with_capacity(rows.len());
    for mut row in rows {
        if !meter.charge(1) {
            return Err(crate::lineage::Exhausted);
        }
        for support in &mut row.supports {
            for premise in &mut support.premises {
                if premise.absent || (premise.canonical.is_some() && premise.terms.is_empty()) {
                    continue;
                }
                if let Some((pid, rel)) = db.relation_by_name(&premise.predicate)
                    && let Some(part) = rel.partition(premise.terms.len())
                    && let Some(ids) = db.interner.lookup_tuple(&premise.terms)
                    && let Some(prow) = part.lookup(&ids)
                {
                    let closure = resolver.closure(&(pid, premise.terms.len(), prow), meter)?;
                    let cost = closure.cost()?;
                    if !meter.charge(cost) {
                        return Err(crate::lineage::Exhausted);
                    }
                    premise
                        .canonical_roots
                        .extend(closure.roots.iter().copied());
                    premise.sources.extend(closure.sources.iter().copied());
                    support.sources.extend(closure.sources.iter().copied());
                }
            }
        }
        out.push(row);
    }
    Ok(out)
}

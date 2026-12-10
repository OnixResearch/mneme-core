//! Session-scoped, read-only Dynamic Datalog REPL over one pinned revision.
//!
//! Base canonical extents are loaded once when the session opens. Adding or
//! retracting rules validates the resulting stratified program, reuses any
//! unaffected cached derived relations, and enforces per-step and total
//! session work/row/rule bounds without mutating the workspace.

/// Session-wide and per-step evaluation limits for a Dynamic Datalog REPL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplLimits {
    /// Bounds applied to each individual evaluation step and query.
    pub per_step: crate::Limits,
    /// Cumulative work budget across the entire REPL session (including open).
    pub max_total_work: u64,
    /// Maximum number of active rules allowed in the session at one time.
    pub max_rules: u32,
    /// Maximum number of materialized rows across all relations in the session.
    pub max_total_rows: u64,
}

impl Default for ReplLimits {
    fn default() -> Self {
        ReplLimits {
            per_step: crate::Limits::default(),
            max_total_work: 500_000,
            max_rules: 64,
            max_total_rows: 10_000,
        }
    }
}

/// Request to open one pinned, read-only Dynamic Datalog REPL session.
#[derive(Clone, Debug)]
pub struct ReplSessionRequest {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    /// Explicit revision to pin, or `None` to pin the current head at open time.
    pub revision: Option<mneme_core::WorkspaceRevisionId>,
    pub limits: ReplLimits,
    /// Base predicates whose extents are explicitly incomplete.
    pub incomplete_extents: std::collections::BTreeSet<String>,
    /// Predicates that may be used under negation or absence-sensitive
    /// aggregation. When empty, all canonical base predicates are marked complete.
    pub complete_predicates: std::collections::BTreeSet<String>,
    /// Caller's scope authorization.
    pub access: mneme_memory::Access,
    /// Optional valid-time instant for claims.
    pub at: Option<mneme_core::Timestamp>,
}

/// Exact added and removed active tuples for one predicate across an incremental step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelationTupleDelta {
    pub(crate) added: Vec<Vec<mneme_core::Value>>,
    pub(crate) removed: Vec<Vec<mneme_core::Value>>,
}

/// Summary returned after opening a session or applying a rule change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplStepSummary {
    pub context: crate::BuildContext,
    pub status: crate::ExecutionStatus,
    pub step_work: u64,
    pub total_work: u64,
    pub remaining_work: u64,
    pub total_rows: u64,
    pub rule_count: u32,
    pub limit_reached: bool,
    pub support_truncated: bool,
    pub affected_predicates: Vec<String>,
    pub reused_predicates: Vec<String>,
}

/// A bounded, read-only, revision-pinned Dynamic Datalog REPL session.
pub struct ReplSession {
    base: crate::engine::BaseSnapshot,
    ivm: crate::ivm::ViewState,
    build: crate::Build,
    program: crate::RuleProgram,
    repl_limits: ReplLimits,
    total_work: u64,
    incomplete_extents: std::collections::BTreeSet<String>,
    at: Option<mneme_core::Timestamp>,
}

struct PreparedAdvance {
    target_revision: mneme_core::WorkspaceRevisionId,
    step_limits: crate::Limits,
    next_context: crate::BuildContext,
}

struct IncrementalStepContext {
    step_limits: crate::Limits,
    start: std::time::Instant,
}

enum RuleChangeKind {
    Added(String),
    Retracted {
        is_egraph_rule: bool,
    },
    /// A whole program evaluated over a session that holds only base facts.
    Installed,
}

struct CommitEGraphRuleArgs {
    candidate_program: crate::RuleProgram,
    affected: std::collections::BTreeSet<String>,
    reused_predicates: Vec<String>,
    evaluated: crate::engine::BuildFacts,
    step_ctx: IncrementalStepContext,
    is_egraph: bool,
}

struct IndependentDerivedQuery<'a> {
    prev_program: &'a crate::RuleProgram,
    next_program: &'a crate::RuleProgram,
    base_facts: &'a std::collections::BTreeMap<String, crate::engine::FactStore>,
    current_facts: &'a std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
    >,
    old_eclasses: &'a crate::EClassTable,
    affected: &'a std::collections::BTreeSet<String>,
}

impl ReplSession {
    /// Open a new REPL session pinned to one workspace revision and scope.
    pub fn open(
        workspace: &mut mneme_store::Workspace,
        request: ReplSessionRequest,
    ) -> Result<Self, crate::Error> {
        let start = crate::engine::evaluation_start();
        let head_revision = workspace.current_revision()?;
        let revision = request.revision.unwrap_or(head_revision);
        let requested_was_head = request.revision.is_none();
        let generation = workspace.eligibility_generation()?;
        let bundle = initial_bundle(&request.complete_predicates);
        let program = bundle.validate().map_err(crate::Error::InvalidBundle)?;
        let context = build_session_context(
            revision,
            &request,
            generation,
            &program.bundle,
            requested_was_head,
        );
        let base = load_session_base(workspace, &request, &program, &context, start)?;
        Self::from_base(base, program, context, request)
    }

    /// Open a session at one revision that already evaluates every rule of
    /// `program` from scratch, so later revisions can advance it by deltas.
    pub(crate) fn open_program(
        workspace: &mut mneme_store::Workspace,
        request: ReplSessionRequest,
        program: crate::RuleProgram,
    ) -> Result<Self, crate::Error> {
        let start = crate::engine::evaluation_start();
        let head_revision = workspace.current_revision()?;
        let revision = request.revision.unwrap_or(head_revision);
        let generation = workspace.eligibility_generation()?;
        let context = build_session_context(
            revision,
            &request,
            generation,
            &program.bundle,
            revision == head_revision,
        );
        let base = load_session_base(workspace, &request, &program, &context, start)?;
        let base_program = base_only_bundle(&program.bundle)
            .validate()
            .map_err(crate::Error::InvalidBundle)?;
        let mut session = Self::from_base(base, base_program, context, request)?;
        let heads = program
            .bundle
            .rules
            .iter()
            .map(|rule| rule.head.predicate.clone())
            .collect();
        let _ = session.apply_incremental(program, heads, RuleChangeKind::Installed)?;
        Ok(session)
    }

    fn from_base(
        base: crate::engine::BaseSnapshot,
        program: crate::RuleProgram,
        context: crate::BuildContext,
        request: ReplSessionRequest,
    ) -> Result<Self, crate::Error> {
        let initial_rows = count_store_rows(&base.facts)?;
        if initial_rows > request.limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(
                "session row limit exceeded while loading base extents".to_owned(),
            ));
        }
        let negation_semantics = crate::NegationSemantics::default();
        let ivm = crate::ivm::ViewState::from_base_facts(&base.facts, negation_semantics)?;
        let build = crate::Build {
            context,
            status: base.status,
            coverage: base.coverage.clone(),
            limits: request.limits.per_step.clone(),
            work: base.work,
            support_truncated: base.support_truncated,
            limit_reached: base.limit_reached,
            declaration_valid: true,
            facts: unwrap_fact_stores(&base.facts),
            original_base_facts: crate::lineage::FactMap::new(),
            hidden_facts: crate::lineage::FactMap::new(),
            justifications: ivm.justifications.clone(),
            negation_semantics,
            eclasses: ivm.eclasses.clone(),
            arities: program.arities.clone(),
            bundle: program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };
        let total_work = base.work;
        debug_assert!(total_work <= request.limits.max_total_work);
        debug_assert!(initial_rows <= request.limits.max_total_rows);
        Ok(ReplSession {
            base,
            ivm,
            build,
            program,
            repl_limits: request.limits,
            total_work,
            incomplete_extents: request.incomplete_extents,
            at: request.at,
        })
    }

    /// Add one exploratory rule, incrementally maintaining affected derived relations.
    pub fn add_rule(&mut self, rule: crate::Rule) -> Result<ReplStepSummary, crate::Error> {
        if rule.id.trim().is_empty() {
            return Err(crate::Error::InvalidBundle(vec![crate::RuleDiagnostic {
                rule: None,
                code: "empty-rule-id",
                message: "rule id must not be empty".to_owned(),
            }]));
        }
        if crate::rules::is_reserved_rule_id(&rule.id) {
            return Err(crate::Error::InvalidBundle(vec![crate::RuleDiagnostic {
                rule: Some(rule.id),
                code: "reserved-rule-id",
                message: crate::rules::RESERVED_RULE_ID_MESSAGE.to_owned(),
            }]));
        }
        if self
            .build
            .bundle
            .rules
            .iter()
            .any(|existing| existing.id == rule.id)
        {
            return Err(crate::Error::InvalidBundle(vec![crate::RuleDiagnostic {
                rule: Some(rule.id),
                code: "duplicate-rule-id",
                message: "a rule with this id already exists in the session".to_owned(),
            }]));
        }
        let next_count = u32::try_from(self.build.bundle.rules.len().saturating_add(1))
            .map_err(|_| crate::Error::LimitExceeded("session rule count overflow".to_owned()))?;
        if next_count > self.repl_limits.max_rules {
            return Err(crate::Error::LimitExceeded(format!(
                "session rule limit ({}) exceeded",
                self.repl_limits.max_rules
            )));
        }

        let rule_id = rule.id.clone();
        let head_predicate = rule.head.predicate.clone();
        debug_assert!(!head_predicate.is_empty());
        debug_assert!(next_count <= self.repl_limits.max_rules);
        let mut candidate_bundle = self.build.bundle.clone();
        candidate_bundle.rules.push(rule);
        candidate_bundle
            .complete_predicates
            .insert(head_predicate.clone());
        let candidate_program = candidate_bundle
            .validate()
            .map_err(crate::Error::InvalidBundle)?;

        let affected = affected_predicates(&candidate_program.bundle, &head_predicate);
        self.apply_incremental(candidate_program, affected, RuleChangeKind::Added(rule_id))
    }

    /// Retract one exploratory rule by id, keeping unaffected derived relations cached.
    pub fn retract_rule(&mut self, rule_id: &str) -> Result<ReplStepSummary, crate::Error> {
        let Some(index) = self
            .build
            .bundle
            .rules
            .iter()
            .position(|rule| rule.id == rule_id)
        else {
            return Err(crate::Error::InvalidQuery(
                "rule id is not present in the REPL session",
            ));
        };
        let retracted_rule = &self.build.bundle.rules[index];
        let is_egraph_rule =
            !retracted_rule.actions.is_empty() || retracted_rule.lattice_merge.is_some();
        let head_predicate = retracted_rule.head.predicate.clone();
        debug_assert!(!head_predicate.is_empty());
        debug_assert!(index < self.build.bundle.rules.len());
        let affected = affected_predicates(&self.build.bundle, &head_predicate);

        let mut candidate_bundle = self.build.bundle.clone();
        candidate_bundle.rules.remove(index);
        let is_still_derived = candidate_bundle
            .rules
            .iter()
            .any(|rule| rule.head.predicate == head_predicate);
        if !is_still_derived
            && !candidate_bundle
                .base_predicates
                .contains_key(&head_predicate)
        {
            candidate_bundle.complete_predicates.remove(&head_predicate);
        }
        let candidate_program = candidate_bundle
            .validate()
            .map_err(crate::Error::InvalidBundle)?;

        self.apply_incremental(
            candidate_program,
            affected,
            RuleChangeKind::Retracted { is_egraph_rule },
        )
    }

    /// Query one relation (base or derived) from the current session state.
    pub fn query_relation(
        &self,
        workspace: Option<&mut mneme_store::Workspace>,
        mut query: crate::Query,
    ) -> Result<crate::QueryResult, crate::Error> {
        let requested_revision = if let Some(workspace) = workspace {
            self.verify_eligibility(workspace)?;
            let current_revision = workspace.current_revision()?;
            if self.build.context.requested_was_head {
                current_revision
            } else {
                self.build.context.requested_revision
            }
        } else {
            self.build.context.requested_revision
        };
        query.allow_stale = true;
        crate::validate_query_arity(&self.build, &query)?;
        let coverage = crate::dependency_coverage(&self.build, &query.predicate);
        let rows = crate::matching_query_rows(&self.build, &query);
        debug_assert!(!coverage.is_empty());
        debug_assert!(query.allow_stale);
        crate::query_result(&self.build, &query, coverage, rows, requested_revision)
    }

    /// Epistemic negation semantics configured for this session.
    pub const fn negation_semantics(&self) -> crate::NegationSemantics {
        self.ivm.negation_semantics
    }

    /// Configure epistemic negation semantics for subsequent rule evaluations in this session.
    pub fn set_negation_semantics(&mut self, semantics: crate::NegationSemantics) {
        self.ivm.negation_semantics = semantics;
        self.build.negation_semantics = semantics;
    }

    /// Bounded content-addressed justification hypergraph for the current session state.
    pub fn justifications(&self) -> &crate::JustificationGraph {
        &self.build.justifications
    }

    /// Projection-local, epistemic-stratified equivalence class table for the current session state.
    pub const fn eclasses(&self) -> &crate::EClassTable {
        &self.build.eclasses
    }

    /// Resolve one entity non-destructively against admitted `same_entity` equivalences
    /// in `stratum`, preserving every original `RecordId` and citing exact merge proofs.
    pub fn resolve_entity(
        &self,
        entity: mneme_core::RecordId,
        stratum: crate::EpistemicStatus,
    ) -> crate::EntityResolution {
        self.build.resolve_entity(entity, stratum)
    }

    /// Resolve one entity's complete equivalence-aware neighborhood within `stratum`.
    pub fn entity_neighborhood(
        &self,
        entity: mneme_core::RecordId,
        stratum: crate::EpistemicStatus,
    ) -> crate::EntityNeighborhood {
        self.build.entity_neighborhood(entity, stratum)
    }

    /// Extract the lowest-cost term representing a ground expression, charging
    /// work to the same per-step and cumulative budgets as rule evaluation.
    pub fn extract_expr(
        &mut self,
        target: &crate::TermExpr,
        stratum: crate::EpistemicStatus,
        cost_model: &dyn crate::CostModel,
    ) -> Result<Option<crate::ExtractedTerm>, crate::Error> {
        let remaining = self.remaining_total_work()?;
        let mut limits = self.repl_limits.per_step.clone();
        limits.max_work = limits.max_work.min(remaining);
        let mut budget = crate::engine::Budget {
            limits: &limits,
            work: 0,
            stored_rows: 0,
            start: crate::engine::evaluation_start(),
            cancellation: None,
            status: crate::ExecutionStatus::Complete,
            limit_reached: false,
            support_truncated: false,
            max_intervals_per_fact: 0,
        };
        let result =
            self.build
                .eclasses
                .extract_expr_with_work(target, stratum, cost_model, |amount| {
                    budget.is_active() && budget.charge(amount)
                });
        let is_completed_in_budget = budget.is_active() && budget.charge(0);
        self.total_work = self.total_work.saturating_add(budget.work);
        if !is_completed_in_budget {
            return Err(crate::Error::LimitExceeded(
                "extraction work or time budget exhausted".to_owned(),
            ));
        }
        Ok(result)
    }

    /// Pinned evaluation context for this session.
    pub fn context(&self) -> &crate::BuildContext {
        &self.build.context
    }

    /// The build this session currently serves.
    pub(crate) fn build(&self) -> &crate::Build {
        &self.build
    }

    /// Scopes of the canonical records this session's base extents rest on.
    pub(crate) fn record_scopes(&self) -> std::collections::BTreeSet<mneme_core::ScopeId> {
        self.base
            .records
            .values()
            .map(|record| record.scope.clone())
            .collect()
    }

    /// Reject cached state from before a retention barrier. Ordinary head
    /// movement is not an eligibility change for a pinned session.
    pub fn verify_eligibility(
        &self,
        workspace: &mneme_store::Workspace,
    ) -> Result<(), crate::Error> {
        let pinned = self.context().eligibility_generation;
        let current = workspace.eligibility_generation()?;
        if current != pinned {
            return Err(mneme_store::Failure::BarrierAdvanced { pinned, current }.into());
        }
        Ok(())
    }

    /// Active rules in this session.
    pub fn rules(&self) -> &[crate::Rule] {
        &self.build.bundle.rules
    }

    /// Session and per-step limits.
    pub fn limits(&self) -> &ReplLimits {
        &self.repl_limits
    }

    /// Cumulative work charged to this session so far.
    pub fn total_work(&self) -> u64 {
        self.total_work
    }

    /// Total materialized rows currently held in this session.
    pub fn total_rows(&self) -> Result<u64, crate::Error> {
        count_fact_rows(&self.build.facts)
    }

    /// Row counts per predicate currently held in this session.
    pub fn relation_row_counts(
        &self,
    ) -> Result<std::collections::BTreeMap<String, u64>, crate::Error> {
        let mut counts = std::collections::BTreeMap::new();
        for (predicate, rows) in &self.build.facts {
            let count = u64::try_from(rows.len()).map_err(|_| {
                crate::Error::LimitExceeded("relation row count overflow".to_owned())
            })?;
            counts.insert(predicate.clone(), count);
        }
        Ok(counts)
    }

    /// Current session status summary without mutating any rules.
    pub fn summary(&self) -> Result<ReplStepSummary, crate::Error> {
        let total_rows = self.total_rows()?;
        let rule_count = u32::try_from(self.build.bundle.rules.len())
            .map_err(|_| crate::Error::LimitExceeded("session rule count overflow".to_owned()))?;
        debug_assert!(self.total_work <= self.repl_limits.max_total_work);
        debug_assert!(total_rows <= self.repl_limits.max_total_rows);
        Ok(ReplStepSummary {
            context: self.build.context.clone(),
            status: self.build.status,
            step_work: 0,
            total_work: self.total_work,
            remaining_work: self
                .repl_limits
                .max_total_work
                .saturating_sub(self.total_work),
            total_rows,
            rule_count,
            limit_reached: self.build.limit_reached,
            support_truncated: self.build.support_truncated,
            affected_predicates: Vec::new(),
            reused_predicates: self.derived_predicates(),
        })
    }

    fn derived_predicates(&self) -> Vec<String> {
        self.program
            .arities
            .keys()
            .filter(|predicate| !self.build.bundle.base_predicates.contains_key(*predicate))
            .cloned()
            .collect()
    }

    fn apply_incremental(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: std::collections::BTreeSet<String>,
        change_kind: RuleChangeKind,
    ) -> Result<ReplStepSummary, crate::Error> {
        let remaining_work = self
            .repl_limits
            .max_total_work
            .saturating_sub(self.total_work);
        if remaining_work == 0 {
            return Err(crate::Error::LimitExceeded(
                "session total work budget exhausted".to_owned(),
            ));
        }

        let start = crate::engine::evaluation_start();
        let mut step_limits = self.repl_limits.per_step.clone();
        step_limits.max_work = step_limits.max_work.min(remaining_work);
        debug_assert!(step_limits.max_work > 0);
        debug_assert!(step_limits.max_work <= remaining_work);

        if has_temporal_rules(&candidate_program.bundle) {
            return self.apply_incremental_temporal_fallback(
                candidate_program,
                affected,
                IncrementalStepContext { step_limits, start },
            );
        }

        let was_egraph = crate::egraph::bundle_has_rules(&self.program.bundle);
        let is_egraph = crate::egraph::bundle_has_rules(&candidate_program.bundle);
        if was_egraph || is_egraph {
            return self.apply_incremental_egraph_rule_change(
                candidate_program,
                affected,
                change_kind,
                IncrementalStepContext { step_limits, start },
            );
        }

        let next_build_id = crate::rules::build_id(crate::rules::BuildIdContext {
            revision: self.build.context.requested_revision,
            scope: &self.build.context.scope,
            generation: self.build.context.eligibility_generation,
            bundle: &candidate_program.bundle,
            limits: &self.repl_limits.per_step,
            incomplete_extents: &self.incomplete_extents,
            at: self.at,
        });
        let mut next_context = self.build.context.clone();
        next_context.projection_build_id = next_build_id;

        let ivm_result = crate::ivm::apply_rule_change(
            &self.ivm,
            crate::ivm::ApplyRuleChangeRequest {
                program: &candidate_program,
                affected: &affected,
                base: &self.base,
                context: &next_context,
                current_facts: &self.build.facts,
                limits: &step_limits,
                at: self.at,
                start,
            },
        )?;
        self.commit_unified_rule_change(candidate_program, ivm_result, next_context)
    }

    fn apply_incremental_egraph_rule_change(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: std::collections::BTreeSet<String>,
        change_kind: RuleChangeKind,
        step_ctx: IncrementalStepContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        let is_egraph = crate::egraph::bundle_has_rules(&candidate_program.bundle);
        if let RuleChangeKind::Added(ref rule_id) = change_kind
            && is_monotone_rule_addition(&candidate_program.bundle, &affected)
            && self.build.eclasses.proposed_unions() == 0
        {
            let kept_facts = wrap_session_facts(&self.build.facts, &self.base.facts);
            let seed_rule_ids = std::collections::BTreeSet::from([rule_id.clone()]);
            let inc = crate::egraph::evaluate_incremental_rule_change(
                &self.base,
                crate::egraph::IncrementalEGraphRuleRequest {
                    bundle: &candidate_program.bundle,
                    program: &candidate_program,
                    context: &self.build.context,
                    limits: &step_ctx.step_limits,
                    kept_facts,
                    initial_eclasses: self.build.eclasses.clone(),
                    seed_rule_ids: &seed_rule_ids,
                    negation_semantics: self.ivm.negation_semantics,
                    at: self.at,
                    start: step_ctx.start,
                },
            );
            if !inc.is_proposed_upgraded || inc.build_facts.limit_reached {
                let reused = compute_reused_derived(
                    &self.program,
                    &candidate_program,
                    &inc.touched_predicates,
                );
                return self.commit_egraph_rule_change(CommitEGraphRuleArgs {
                    candidate_program,
                    affected: inc.touched_predicates,
                    reused_predicates: reused,
                    evaluated: inc.build_facts,
                    step_ctx,
                    is_egraph,
                });
            }
        }
        let is_retracted_egraph = matches!(
            change_kind,
            RuleChangeKind::Retracted {
                is_egraph_rule: true
            }
        );
        let is_egraph_untouched = !is_retracted_egraph && is_egraph;
        let is_feeding_egraph = affected_feeds_egraph_rule(&self.program.bundle, &affected)
            || affected_feeds_egraph_rule(&candidate_program.bundle, &affected);
        if is_egraph_untouched && !is_feeding_egraph {
            return self.recompute_non_egraph_affected_preserving_eclasses(
                candidate_program,
                affected,
                step_ctx,
            );
        }
        self.recompute_egraph_from_base(candidate_program, &affected, step_ctx, is_egraph)
    }

    fn recompute_non_egraph_affected_preserving_eclasses(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: std::collections::BTreeSet<String>,
        step_ctx: IncrementalStepContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        let kept_facts = self.kept_facts(&candidate_program, &affected);
        let reused_predicates: Vec<String> = kept_facts
            .keys()
            .filter(|predicate| {
                !candidate_program
                    .bundle
                    .base_predicates
                    .contains_key(*predicate)
                    && *predicate != crate::UNION_HEAD_PREDICATE
            })
            .cloned()
            .collect();
        let seed_rule_ids: std::collections::BTreeSet<String> = candidate_program
            .bundle
            .rules
            .iter()
            .filter(|rule| affected.contains(&rule.head.predicate))
            .map(|rule| rule.id.clone())
            .collect();
        let inc = crate::egraph::evaluate_incremental_rule_change(
            &self.base,
            crate::egraph::IncrementalEGraphRuleRequest {
                bundle: &candidate_program.bundle,
                program: &candidate_program,
                context: &self.build.context,
                limits: &step_ctx.step_limits,
                kept_facts,
                initial_eclasses: self.build.eclasses.clone(),
                seed_rule_ids: &seed_rule_ids,
                negation_semantics: self.ivm.negation_semantics,
                at: self.at,
                start: step_ctx.start,
            },
        );
        self.commit_egraph_rule_change(CommitEGraphRuleArgs {
            candidate_program,
            affected,
            reused_predicates,
            evaluated: inc.build_facts,
            step_ctx,
            is_egraph: true,
        })
    }

    fn recompute_egraph_from_base(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: &std::collections::BTreeSet<String>,
        step_ctx: IncrementalStepContext,
        is_egraph: bool,
    ) -> Result<ReplStepSummary, crate::Error> {
        let reusable = find_independent_derived_predicates(IndependentDerivedQuery {
            prev_program: &self.program,
            next_program: &candidate_program,
            base_facts: &self.base.facts,
            current_facts: &self.build.facts,
            old_eclasses: &self.build.eclasses,
            affected,
        });
        let mut kept_facts = self.base.facts.clone();
        for pred in &reusable {
            if let Some(rows) = self.build.facts.get(pred) {
                kept_facts.insert(
                    pred.clone(),
                    crate::engine::FactStore::from_rows(rows.clone()),
                );
            }
        }
        let recompute_predicates: std::collections::BTreeSet<String> = candidate_program
            .bundle
            .rules
            .iter()
            .map(|rule| rule.head.predicate.clone())
            .filter(|pred| !reusable.contains(pred))
            .collect();
        let evaluated = crate::egraph::evaluate_incremental_recompute(
            &self.base,
            crate::egraph::EGraphRecomputeRequest {
                bundle: &candidate_program.bundle,
                program: &candidate_program,
                context: &self.build.context,
                limits: &step_ctx.step_limits,
                kept_facts,
                recompute_predicates: &recompute_predicates,
                negation_semantics: self.ivm.negation_semantics,
                initial_work: 0,
                at: self.at,
                start: step_ctx.start,
            },
        );
        let reused_vec: Vec<String> = reusable.into_iter().collect();
        let mut affected_all = affected.clone();
        affected_all.extend(recompute_predicates);
        self.commit_egraph_rule_change(CommitEGraphRuleArgs {
            candidate_program,
            affected: affected_all,
            reused_predicates: reused_vec,
            evaluated,
            step_ctx,
            is_egraph,
        })
    }

    fn next_rule_change_context(&self, bundle: &crate::RuleBundle) -> crate::BuildContext {
        let next_build_id = crate::rules::build_id(crate::rules::BuildIdContext {
            revision: self.build.context.requested_revision,
            scope: &self.build.context.scope,
            generation: self.build.context.eligibility_generation,
            bundle,
            limits: &self.repl_limits.per_step,
            incomplete_extents: &self.incomplete_extents,
            at: self.at,
        });
        let mut next_context = self.build.context.clone();
        next_context.projection_build_id = next_build_id;
        next_context
    }

    fn commit_egraph_rule_change(
        &mut self,
        args: CommitEGraphRuleArgs,
    ) -> Result<ReplStepSummary, crate::Error> {
        let CommitEGraphRuleArgs {
            candidate_program,
            affected,
            reused_predicates,
            evaluated,
            step_ctx,
            is_egraph,
        } = args;
        self.total_work = self.total_work.saturating_add(evaluated.work);
        if evaluated.limit_reached {
            return Err(crate::Error::LimitExceeded(format!(
                "step limit reached ({})",
                evaluated.status.name()
            )));
        }
        let next_total_rows = count_store_rows(&evaluated.facts)?;
        if next_total_rows > self.repl_limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(format!(
                "session total row limit ({}) exceeded",
                self.repl_limits.max_total_rows
            )));
        }
        let next_context = self.next_rule_change_context(&candidate_program.bundle);
        let next_facts = unwrap_fact_stores(&evaluated.facts);
        let sync_work = if !is_egraph {
            self.sync_ivm_after_rule_change(
                &candidate_program,
                &next_facts,
                &evaluated,
                &affected,
                &step_ctx,
            )?
        } else {
            self.ivm.justifications = evaluated.justifications.clone();
            0
        };
        self.ivm.eclasses = evaluated.eclasses.clone();
        let step_work = evaluated.work.saturating_add(sync_work);
        let original_base_facts = if is_egraph {
            unwrap_fact_stores(&self.base.facts)
        } else {
            crate::lineage::FactMap::new()
        };
        self.build = crate::Build {
            context: next_context.clone(),
            status: evaluated.status,
            coverage: evaluated.coverage,
            limits: self.repl_limits.per_step.clone(),
            work: step_work,
            support_truncated: evaluated.support_truncated,
            limit_reached: evaluated.limit_reached,
            declaration_valid: evaluated.declaration_valid,
            facts: next_facts,
            original_base_facts,
            hidden_facts: crate::lineage::FactMap::new(),
            justifications: evaluated.justifications,
            negation_semantics: evaluated.negation_semantics,
            eclasses: evaluated.eclasses,
            arities: candidate_program.arities.clone(),
            bundle: candidate_program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };
        self.program = candidate_program;
        self.build_step_summary(
            next_context,
            step_work,
            next_total_rows,
            affected.into_iter().collect(),
            reused_predicates,
        )
    }

    fn commit_unified_rule_change(
        &mut self,
        candidate_program: crate::RuleProgram,
        ivm_result: crate::ivm::AdvanceViewResult,
        next_context: crate::BuildContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        self.total_work = self.total_work.saturating_add(ivm_result.work);
        if ivm_result.limit_reached {
            return Err(crate::Error::LimitExceeded(format!(
                "step limit reached ({})",
                ivm_result.status.name()
            )));
        }
        let next_total_rows = count_fact_rows(&ivm_result.next_facts)?;
        if next_total_rows > self.repl_limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(format!(
                "session total row limit ({}) exceeded",
                self.repl_limits.max_total_rows
            )));
        }
        let negation_semantics = ivm_result.next_view.negation_semantics;
        let justifications = ivm_result.next_view.justifications.clone();
        let eclasses = ivm_result.next_view.eclasses.clone();
        self.ivm = ivm_result.next_view;
        self.build = crate::Build {
            context: next_context.clone(),
            status: ivm_result.status,
            coverage: ivm_result.coverage,
            limits: self.repl_limits.per_step.clone(),
            work: ivm_result.work,
            support_truncated: ivm_result.support_truncated,
            limit_reached: false,
            declaration_valid: true,
            facts: ivm_result.next_facts,
            original_base_facts: crate::lineage::FactMap::new(),
            hidden_facts: crate::lineage::FactMap::new(),
            justifications,
            negation_semantics,
            eclasses,
            arities: candidate_program.arities.clone(),
            bundle: candidate_program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };
        self.program = candidate_program;

        let rule_count = u32::try_from(self.build.bundle.rules.len())
            .map_err(|_| crate::Error::LimitExceeded("session rule count overflow".to_owned()))?;
        Ok(ReplStepSummary {
            context: next_context,
            status: self.build.status,
            step_work: ivm_result.work,
            total_work: self.total_work,
            remaining_work: self
                .repl_limits
                .max_total_work
                .saturating_sub(self.total_work),
            total_rows: next_total_rows,
            rule_count,
            limit_reached: false,
            support_truncated: self.build.support_truncated,
            affected_predicates: ivm_result.affected_predicates,
            reused_predicates: ivm_result.reused_predicates,
        })
    }

    fn apply_incremental_temporal_fallback(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: std::collections::BTreeSet<String>,
        step_ctx: IncrementalStepContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        let kept_facts = self.kept_facts(&candidate_program, &affected);
        let reused_predicates: Vec<String> = kept_facts
            .keys()
            .filter(|predicate| {
                !candidate_program
                    .bundle
                    .base_predicates
                    .contains_key(*predicate)
            })
            .cloned()
            .collect();

        let evaluated = crate::engine::evaluate_incremental(
            &self.base,
            crate::engine::IncrementalRequest {
                bundle: &candidate_program.bundle,
                program: &candidate_program,
                context: &self.build.context,
                limits: &step_ctx.step_limits,
                kept_facts,
                affected_predicates: &affected,
                at: self.at,
                start: step_ctx.start,
            },
        );
        self.commit_incremental(
            candidate_program,
            affected,
            reused_predicates,
            evaluated,
            step_ctx,
        )
    }

    fn kept_facts(
        &self,
        candidate_program: &crate::RuleProgram,
        affected: &std::collections::BTreeSet<String>,
    ) -> std::collections::BTreeMap<String, crate::engine::FactStore> {
        let mut kept_facts = std::collections::BTreeMap::new();
        for (predicate, rows) in &self.build.facts {
            let is_base = candidate_program
                .bundle
                .base_predicates
                .contains_key(predicate);
            let is_still_defined = candidate_program.arities.contains_key(predicate);
            if is_base || (is_still_defined && !affected.contains(predicate)) {
                kept_facts.insert(
                    predicate.clone(),
                    crate::engine::FactStore::from_rows(rows.clone()),
                );
            }
        }
        for (predicate, store) in &self.base.facts {
            kept_facts
                .entry(predicate.clone())
                .or_insert_with(|| store.clone());
        }
        kept_facts
    }

    fn commit_incremental(
        &mut self,
        candidate_program: crate::RuleProgram,
        affected: std::collections::BTreeSet<String>,
        reused_predicates: Vec<String>,
        evaluated: crate::engine::BuildFacts,
        step_ctx: IncrementalStepContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        // Charge work even if the step hit a limit, so repeated failing steps
        // cannot bypass the cumulative session work budget.
        self.total_work = self.total_work.saturating_add(evaluated.work);

        if evaluated.limit_reached {
            return Err(crate::Error::LimitExceeded(format!(
                "step limit reached ({})",
                evaluated.status.name()
            )));
        }
        let next_total_rows = count_store_rows(&evaluated.facts)?;
        if next_total_rows > self.repl_limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(format!(
                "session total row limit ({}) exceeded",
                self.repl_limits.max_total_rows
            )));
        }

        let next_build_id = crate::rules::build_id(crate::rules::BuildIdContext {
            revision: self.build.context.requested_revision,
            scope: &self.build.context.scope,
            generation: self.build.context.eligibility_generation,
            bundle: &candidate_program.bundle,
            limits: &self.repl_limits.per_step,
            incomplete_extents: &self.incomplete_extents,
            at: self.at,
        });
        let mut next_context = self.build.context.clone();
        next_context.projection_build_id = next_build_id;

        let next_facts = unwrap_fact_stores(&evaluated.facts);
        let sync_work = self.sync_ivm_after_rule_change(
            &candidate_program,
            &next_facts,
            &evaluated,
            &affected,
            &step_ctx,
        )?;
        self.ivm.eclasses = evaluated.eclasses.clone();
        let step_work = evaluated.work.saturating_add(sync_work);

        let original_base_facts = if crate::egraph::bundle_has_rules(&candidate_program.bundle) {
            unwrap_fact_stores(&self.base.facts)
        } else {
            crate::lineage::FactMap::new()
        };
        self.build = crate::Build {
            context: next_context.clone(),
            status: evaluated.status,
            coverage: evaluated.coverage,
            limits: self.repl_limits.per_step.clone(),
            work: step_work,
            support_truncated: evaluated.support_truncated,
            limit_reached: evaluated.limit_reached,
            declaration_valid: evaluated.declaration_valid,
            facts: next_facts,
            original_base_facts,
            hidden_facts: crate::lineage::FactMap::new(),
            justifications: evaluated.justifications,
            negation_semantics: evaluated.negation_semantics,
            eclasses: evaluated.eclasses,
            arities: candidate_program.arities.clone(),
            bundle: candidate_program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };
        self.program = candidate_program;
        self.build_step_summary(
            next_context,
            step_work,
            next_total_rows,
            affected.into_iter().collect(),
            reused_predicates,
        )
    }

    fn build_step_summary(
        &self,
        context: crate::BuildContext,
        step_work: u64,
        total_rows: u64,
        affected_predicates: Vec<String>,
        reused_predicates: Vec<String>,
    ) -> Result<ReplStepSummary, crate::Error> {
        let rule_count = u32::try_from(self.build.bundle.rules.len())
            .map_err(|_| crate::Error::LimitExceeded("session rule count overflow".to_owned()))?;
        debug_assert!(self.total_work <= self.repl_limits.max_total_work);
        debug_assert!(total_rows <= self.repl_limits.max_total_rows);
        Ok(ReplStepSummary {
            context,
            status: self.build.status,
            step_work,
            total_work: self.total_work,
            remaining_work: self
                .repl_limits
                .max_total_work
                .saturating_sub(self.total_work),
            total_rows,
            rule_count,
            limit_reached: false,
            support_truncated: self.build.support_truncated,
            affected_predicates,
            reused_predicates,
        })
    }

    fn sync_ivm_after_rule_change(
        &mut self,
        candidate_program: &crate::RuleProgram,
        next_facts: &std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
        >,
        evaluated: &crate::engine::BuildFacts,
        affected: &std::collections::BTreeSet<String>,
        step_ctx: &IncrementalStepContext,
    ) -> Result<u64, crate::Error> {
        debug_assert!(step_ctx.step_limits.max_work > 0);
        let mut sync_work = 0_u64;
        let sync_result = self.ivm.sync_after_rule_change(
            crate::ivm::SyncRuleChangeRequest {
                program: candidate_program,
                build_facts: next_facts,
                justifications: &evaluated.justifications,
                affected,
                base_coverage: &self.base.base_coverage,
                coverage_reasons: &self.base.coverage_reasons,
                limits: &step_ctx.step_limits,
                initial_work: evaluated.work,
                start: step_ctx.start,
            },
            &mut sync_work,
        );
        self.total_work = self.total_work.saturating_add(sync_work);
        debug_assert!(self.total_work <= self.repl_limits.max_total_work);
        sync_result?;
        Ok(sync_work)
    }

    /// Step this session to `revision` (or current workspace head when `None`)
    /// using DBSP Z-set delta maintenance without reloading unchanged base facts.
    pub fn advance_to_revision(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<ReplStepSummary, crate::Error> {
        let (summary, _deltas) = self.advance_to_revision_with_deltas(workspace, revision)?;
        Ok(summary)
    }

    /// Return all currently active tuples for one predicate in this session.
    pub(crate) fn active_relation_tuples(&self, predicate: &str) -> Vec<Vec<mneme_core::Value>> {
        self.build
            .facts
            .get(predicate)
            .map(|rows| {
                rows.iter()
                    .filter(|(_, data)| data.is_active())
                    .map(|(terms, _)| terms.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Step this session to `revision` (or current workspace head when `None`)
    /// and return exact `O(Delta)` added/removed tuples per changed predicate.
    pub(crate) fn advance_to_revision_with_deltas(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<
        (
            ReplStepSummary,
            std::collections::BTreeMap<String, RelationTupleDelta>,
        ),
        crate::Error,
    > {
        let remaining_work = self.remaining_total_work()?;
        let start = crate::engine::evaluation_start();
        let mut prepared = self.prepare_advance(workspace, revision, remaining_work)?;
        let base_advance = crate::engine::advance_base_snapshot(
            &self.base,
            crate::engine::BaseAdvanceRequest {
                workspace,
                target_revision: prepared.target_revision,
                next_context: &prepared.next_context,
                bundle: &self.program.bundle,
                limits: &prepared.step_limits,
                incomplete_extents: &self.incomplete_extents,
                at: self.at,
                start,
            },
        )?;
        self.sync_advance_generation(
            &mut prepared.next_context,
            base_advance.eligibility_generation,
        );
        if base_advance.limit_reached {
            self.total_work = self.total_work.saturating_add(base_advance.work);
            return Err(crate::Error::LimitExceeded(format!(
                "advance base delta limit reached ({})",
                base_advance.status.name()
            )));
        }

        if crate::egraph::bundle_has_rules(&self.program.bundle)
            && !has_temporal_rules(&self.program.bundle)
        {
            let before_facts = self.build.facts.clone();
            let summary = self.advance_egraph_session(base_advance, prepared, start)?;
            let deltas = compute_touched_tuple_deltas(
                &before_facts,
                &self.build.facts,
                &summary.affected_predicates,
            );
            return Ok((summary, deltas));
        }

        let ivm_result = self.run_advance_ivm(&base_advance, &prepared, start)?;
        let deltas = compute_ivm_tuple_deltas(
            &self.build.facts,
            &ivm_result.next_facts,
            &ivm_result.relation_deltas,
        );
        let summary =
            self.commit_advance_state(base_advance.next_base, ivm_result, prepared.next_context)?;
        Ok((summary, deltas))
    }

    fn advance_egraph_session(
        &mut self,
        base_advance: crate::engine::BaseAdvanceResult,
        prepared: PreparedAdvance,
        start: std::time::Instant,
    ) -> Result<ReplStepSummary, crate::Error> {
        let is_monotone = is_monotone_egraph_advance(
            &base_advance.base_deltas,
            &base_advance.dirty_provenance,
            &self.program.bundle,
        );
        if is_monotone {
            let current_facts =
                wrap_session_facts(&self.build.facts, &base_advance.next_base.facts);
            let inc = crate::egraph::evaluate_incremental_advance(
                &base_advance.next_base,
                crate::egraph::IncrementalEGraphAdvanceRequest {
                    bundle: &self.program.bundle,
                    program: &self.program,
                    context: &prepared.next_context,
                    limits: &prepared.step_limits,
                    current_facts,
                    initial_eclasses: self.build.eclasses.clone(),
                    base_deltas: &base_advance.base_deltas,
                    negation_semantics: self.ivm.negation_semantics,
                    initial_work: base_advance.work,
                    at: self.at,
                    start,
                },
            );
            if !inc.is_proposed_upgraded || inc.build_facts.limit_reached {
                let reused =
                    compute_reused_derived(&self.program, &self.program, &inc.touched_predicates);
                return self.commit_egraph_advance_state(
                    base_advance.next_base,
                    inc.build_facts,
                    inc.touched_predicates.into_iter().collect(),
                    reused,
                    prepared.next_context,
                );
            }
        }
        self.recompute_egraph_advance(base_advance, prepared, start)
    }

    fn recompute_egraph_advance(
        &mut self,
        base_advance: crate::engine::BaseAdvanceResult,
        prepared: PreparedAdvance,
        start: std::time::Instant,
    ) -> Result<ReplStepSummary, crate::Error> {
        let dirty_bases = collect_dirty_base_predicates(
            &base_advance.base_deltas,
            &base_advance.dirty_provenance,
        );
        let mut affected = dirty_bases.clone();
        for base_pred in &dirty_bases {
            affected.extend(affected_predicates(&self.program.bundle, base_pred));
        }
        let reusable = find_independent_derived_predicates(IndependentDerivedQuery {
            prev_program: &self.program,
            next_program: &self.program,
            base_facts: &base_advance.next_base.facts,
            current_facts: &self.build.facts,
            old_eclasses: &self.build.eclasses,
            affected: &affected,
        });
        let mut kept_facts = base_advance.next_base.facts.clone();
        for pred in &reusable {
            if let Some(rows) = self.build.facts.get(pred) {
                kept_facts.insert(
                    pred.clone(),
                    crate::engine::FactStore::from_rows(rows.clone()),
                );
            }
        }
        let recompute_predicates: std::collections::BTreeSet<String> = self
            .program
            .bundle
            .rules
            .iter()
            .map(|rule| rule.head.predicate.clone())
            .filter(|pred| !reusable.contains(pred))
            .collect();
        let evaluated = crate::egraph::evaluate_incremental_recompute(
            &base_advance.next_base,
            crate::egraph::EGraphRecomputeRequest {
                bundle: &self.program.bundle,
                program: &self.program,
                context: &prepared.next_context,
                limits: &prepared.step_limits,
                kept_facts,
                recompute_predicates: &recompute_predicates,
                negation_semantics: self.ivm.negation_semantics,
                initial_work: base_advance.work,
                at: self.at,
                start,
            },
        );
        let reused_vec: Vec<String> = reusable.into_iter().collect();
        let mut affected_all = affected;
        affected_all.extend(recompute_predicates);
        self.commit_egraph_advance_state(
            base_advance.next_base,
            evaluated,
            affected_all.into_iter().collect(),
            reused_vec,
            prepared.next_context,
        )
    }

    fn commit_egraph_advance_state(
        &mut self,
        next_base: crate::engine::BaseSnapshot,
        evaluated: crate::engine::BuildFacts,
        affected_predicates: Vec<String>,
        reused_predicates: Vec<String>,
        next_context: crate::BuildContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        self.total_work = self.total_work.saturating_add(evaluated.work);
        if evaluated.limit_reached {
            return Err(crate::Error::LimitExceeded(format!(
                "advance incremental limit reached ({})",
                evaluated.status.name()
            )));
        }
        let next_total_rows = count_store_rows(&evaluated.facts)?;
        if next_total_rows > self.repl_limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(format!(
                "session total row limit ({}) exceeded",
                self.repl_limits.max_total_rows
            )));
        }
        let next_facts = stamped_derived_facts(
            unwrap_fact_stores(&evaluated.facts),
            &next_base,
            next_context.served_revision,
        );
        let original_base_facts = unwrap_fact_stores(&next_base.facts);
        self.base = next_base;
        self.ivm.eclasses = evaluated.eclasses.clone();
        self.ivm.justifications = evaluated.justifications.clone();
        self.build = crate::Build {
            context: next_context.clone(),
            status: evaluated.status,
            coverage: evaluated.coverage,
            limits: self.repl_limits.per_step.clone(),
            work: evaluated.work,
            support_truncated: evaluated.support_truncated,
            limit_reached: false,
            declaration_valid: evaluated.declaration_valid,
            facts: next_facts,
            original_base_facts,
            hidden_facts: crate::lineage::FactMap::new(),
            justifications: evaluated.justifications,
            negation_semantics: evaluated.negation_semantics,
            eclasses: evaluated.eclasses,
            arities: self.program.arities.clone(),
            bundle: self.program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };
        self.build_step_summary(
            next_context,
            evaluated.work,
            next_total_rows,
            affected_predicates,
            reused_predicates,
        )
    }

    fn remaining_total_work(&self) -> Result<u64, crate::Error> {
        let remaining_work = self
            .repl_limits
            .max_total_work
            .saturating_sub(self.total_work);
        if remaining_work == 0 {
            return Err(crate::Error::LimitExceeded(
                "session total work budget exhausted".to_owned(),
            ));
        }
        Ok(remaining_work)
    }

    fn prepare_advance(
        &self,
        workspace: &mneme_store::Workspace,
        revision: Option<mneme_core::WorkspaceRevisionId>,
        remaining_work: u64,
    ) -> Result<PreparedAdvance, crate::Error> {
        assert!(remaining_work > 0);
        assert!(self.repl_limits.max_total_rows > 0);
        let target_revision = match revision {
            Some(rev) => rev,
            None => workspace.current_revision()?,
        };
        // As for a build, a request names head when its target is head now.
        let was_head_requested =
            revision.is_none() || target_revision == workspace.current_revision()?;
        let generation = workspace.eligibility_generation()?;
        let mut step_limits = self.repl_limits.per_step.clone();
        step_limits.max_work = step_limits.max_work.min(remaining_work);
        let max_total_rows = usize::try_from(self.repl_limits.max_total_rows).map_err(|_| {
            crate::Error::LimitExceeded("max_total_rows exceeds platform range".to_owned())
        })?;
        step_limits.max_result_rows = max_total_rows.max(step_limits.max_result_rows);

        let mut next_context = self.build.context.clone();
        next_context.requested_revision = target_revision;
        next_context.served_revision = target_revision;
        next_context.eligibility_generation = generation;
        next_context.requested_was_head = was_head_requested;
        next_context.projection_build_id = self.advance_build_id(target_revision, generation);
        Ok(PreparedAdvance {
            target_revision,
            step_limits,
            next_context,
        })
    }

    fn advance_build_id(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> String {
        crate::rules::build_id(crate::rules::BuildIdContext {
            revision,
            scope: &self.build.context.scope,
            generation,
            bundle: &self.program.bundle,
            limits: &self.repl_limits.per_step,
            incomplete_extents: &self.incomplete_extents,
            at: self.at,
        })
    }

    fn sync_advance_generation(&self, next_context: &mut crate::BuildContext, generation: u64) {
        if next_context.eligibility_generation != generation {
            next_context.eligibility_generation = generation;
            next_context.projection_build_id =
                self.advance_build_id(next_context.served_revision, generation);
        }
    }

    fn run_advance_ivm(
        &mut self,
        base_advance: &crate::engine::BaseAdvanceResult,
        prepared: &PreparedAdvance,
        start: std::time::Instant,
    ) -> Result<crate::ivm::AdvanceViewResult, crate::Error> {
        assert!(prepared.step_limits.max_work > 0);
        let ivm_result = crate::ivm::advance_view(
            &self.ivm,
            crate::ivm::AdvanceViewRequest {
                program: &self.program,
                base_deltas: base_advance.base_deltas.clone(),
                dirty_provenance: base_advance.dirty_provenance.clone(),
                next_base: &base_advance.next_base,
                next_context: &prepared.next_context,
                limits: &prepared.step_limits,
                initial_work: base_advance.work,
                current_facts: &self.build.facts,
                at: self.at,
                start,
            },
        )?;
        self.total_work = self.total_work.saturating_add(ivm_result.work);
        debug_assert!(ivm_result.work >= base_advance.work);
        if ivm_result.limit_reached {
            return Err(crate::Error::LimitExceeded(format!(
                "advance incremental limit reached ({})",
                ivm_result.status.name()
            )));
        }
        Ok(ivm_result)
    }

    fn commit_advance_state(
        &mut self,
        next_base: crate::engine::BaseSnapshot,
        ivm_result: crate::ivm::AdvanceViewResult,
        next_context: crate::BuildContext,
    ) -> Result<ReplStepSummary, crate::Error> {
        let next_total_rows = count_fact_rows(&ivm_result.next_facts)?;
        if next_total_rows > self.repl_limits.max_total_rows {
            return Err(crate::Error::LimitExceeded(format!(
                "session total row limit ({}) exceeded",
                self.repl_limits.max_total_rows
            )));
        }

        let negation_semantics = ivm_result.next_view.negation_semantics;
        let justifications = ivm_result.next_view.justifications.clone();
        let eclasses = ivm_result.next_view.eclasses.clone();
        self.base = next_base;
        self.ivm = ivm_result.next_view;
        self.build = crate::Build {
            context: next_context.clone(),
            status: ivm_result.status,
            coverage: ivm_result.coverage,
            limits: self.repl_limits.per_step.clone(),
            work: ivm_result.work,
            support_truncated: ivm_result.support_truncated,
            limit_reached: false,
            declaration_valid: true,
            facts: ivm_result.next_facts,
            original_base_facts: crate::lineage::FactMap::new(),
            hidden_facts: crate::lineage::FactMap::new(),
            justifications,
            negation_semantics,
            eclasses,
            arities: self.program.arities.clone(),
            bundle: self.program.bundle.clone(),
            vault_barriers: Vec::new(),
            columnar: None,
            lazy_justifications: std::sync::Arc::new(std::sync::OnceLock::new()),
            demand: None,
        };

        let rule_count = u32::try_from(self.build.bundle.rules.len())
            .map_err(|_| crate::Error::LimitExceeded("session rule count overflow".to_owned()))?;
        debug_assert!(self.total_work <= self.repl_limits.max_total_work);
        debug_assert!(next_total_rows <= self.repl_limits.max_total_rows);
        Ok(ReplStepSummary {
            context: next_context,
            status: self.build.status,
            step_work: ivm_result.work,
            total_work: self.total_work,
            remaining_work: self
                .repl_limits
                .max_total_work
                .saturating_sub(self.total_work),
            total_rows: next_total_rows,
            rule_count,
            limit_reached: false,
            support_truncated: self.build.support_truncated,
            affected_predicates: ivm_result.affected_predicates,
            reused_predicates: ivm_result.reused_predicates,
        })
    }
}

/// Extract exact `O(Delta)` added and removed active tuples using only keys present in `relation_deltas`.
fn compute_ivm_tuple_deltas(
    before_facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    >,
    after_facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    >,
    relation_deltas: &std::collections::BTreeMap<
        String,
        crate::zset::EpistemicZSet<crate::engine::FactKey>,
    >,
) -> std::collections::BTreeMap<String, RelationTupleDelta> {
    let mut out = std::collections::BTreeMap::new();
    for (pred, zdelta) in relation_deltas {
        if zdelta.is_empty() {
            continue;
        }
        let before_rows = before_facts.get(pred);
        let after_rows = after_facts.get(pred);
        let mut tuple_delta = RelationTupleDelta::default();
        for (terms, weight) in zdelta.iter() {
            if weight.is_zero() {
                continue;
            }
            let was_active = before_rows
                .is_some_and(|rows| rows.get(terms).is_some_and(crate::FactData::is_active));
            let is_active = after_rows
                .is_some_and(|rows| rows.get(terms).is_some_and(crate::FactData::is_active));
            if !was_active && is_active {
                tuple_delta.added.push(terms.clone());
            } else if was_active && !is_active {
                tuple_delta.removed.push(terms.clone());
            }
        }
        if !tuple_delta.added.is_empty() || !tuple_delta.removed.is_empty() {
            out.insert(pred.clone(), tuple_delta);
        }
    }
    out
}

fn compute_touched_tuple_deltas(
    before_facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    >,
    after_facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    >,
    touched: &[String],
) -> std::collections::BTreeMap<String, RelationTupleDelta> {
    let mut out = std::collections::BTreeMap::new();
    for pred in touched {
        let before_rows = before_facts.get(pred);
        let after_rows = after_facts.get(pred);
        let mut tuple_delta = RelationTupleDelta::default();
        if let Some(after) = after_rows {
            for (terms, data) in after {
                if data.is_active()
                    && !before_rows
                        .is_some_and(|rows| rows.get(terms).is_some_and(crate::FactData::is_active))
                {
                    tuple_delta.added.push(terms.clone());
                }
            }
        }
        if let Some(before) = before_rows {
            for (terms, data) in before {
                if data.is_active()
                    && !after_rows
                        .is_some_and(|rows| rows.get(terms).is_some_and(crate::FactData::is_active))
                {
                    tuple_delta.removed.push(terms.clone());
                }
            }
        }
        if !tuple_delta.added.is_empty() || !tuple_delta.removed.is_empty() {
            out.insert(pred.clone(), tuple_delta);
        }
    }
    out
}

fn build_session_context(
    revision: mneme_core::WorkspaceRevisionId,
    request: &ReplSessionRequest,
    generation: u64,
    bundle: &crate::RuleBundle,
    requested_was_head: bool,
) -> crate::BuildContext {
    assert!(!bundle.id.is_empty());
    assert!(bundle.schema_version > 0);
    let build_id = crate::rules::build_id(crate::rules::BuildIdContext {
        revision,
        scope: &request.scope,
        generation,
        bundle,
        limits: &request.limits.per_step,
        incomplete_extents: &request.incomplete_extents,
        at: request.at,
    });
    crate::BuildContext {
        requested_revision: revision,
        served_revision: revision,
        scope: request.scope.clone(),
        schema_version: bundle.schema_version,
        rule_bundle_id: bundle.id.clone(),
        rule_bundle_version: bundle.version.clone(),
        projection_build_id: build_id,
        eligibility_generation: generation,
        requested_was_head,
        vaults: Vec::new(),
    }
}

fn load_session_base(
    workspace: &mut mneme_store::Workspace,
    request: &ReplSessionRequest,
    program: &crate::RuleProgram,
    context: &crate::BuildContext,
    start: std::time::Instant,
) -> Result<crate::engine::BaseSnapshot, crate::Error> {
    assert!(request.limits.max_total_work > 0);
    assert!(request.limits.max_total_rows > 0);
    let revision = context.served_revision;
    let snapshot = workspace.snapshot_at(revision, None)?;
    let snapshot = crate::visible_snapshot(snapshot, &request.scope, &request.access);
    let loaded =
        mneme_memory::view_context(workspace, &snapshot).map_err(crate::view_context_error)?;
    if loaded.history.len() > 1_000_000 {
        return Err(crate::Error::Failed(
            "workspace history exceeds the 1M revision bound".to_owned(),
        ));
    }
    let suppressions = workspace.active_suppressions()?;
    let current_sources = crate::source_availability_overlay(workspace, revision)?;
    let view = mneme_memory::View::with_retention(
        snapshot,
        workspace.root(),
        loaded.history.clone(),
        loaded.revision_sequences.clone(),
        suppressions.clone(),
    )
    .with_access(request.access.clone());

    let mut load_limits = request.limits.per_step.clone();
    load_limits.max_work = load_limits.max_work.min(request.limits.max_total_work);
    let max_total_rows = usize::try_from(request.limits.max_total_rows).map_err(|_| {
        crate::Error::LimitExceeded("max_total_rows exceeds platform range".to_owned())
    })?;
    load_limits.max_result_rows = max_total_rows.max(load_limits.max_result_rows);

    let base = crate::engine::load_base_snapshot(
        &view,
        crate::engine::BaseLoadRequest {
            bundle: &program.bundle,
            context,
            limits: &load_limits,
            incomplete_extents: &request.incomplete_extents,
            current_sources,
            history: loaded.history,
            revision_sequences: loaded.revision_sequences,
            suppressions,
            at: request.at,
            start,
        },
    );
    if base.limit_reached || base.work > request.limits.max_total_work {
        return Err(crate::Error::LimitExceeded(
            "session limit exceeded while loading base extents".to_owned(),
        ));
    }
    Ok(base)
}

fn initial_bundle(complete_predicates: &std::collections::BTreeSet<String>) -> crate::RuleBundle {
    let mut base_predicates = std::collections::BTreeMap::new();
    let mut default_complete = std::collections::BTreeSet::new();
    for predicate in crate::engine::canonical_extents() {
        if let Some(arity) = crate::rules::canonical_arity(predicate) {
            base_predicates.insert((*predicate).to_owned(), arity);
            default_complete.insert((*predicate).to_owned());
        }
    }
    let complete = if complete_predicates.is_empty() {
        default_complete
    } else {
        complete_predicates.clone()
    };
    debug_assert!(!base_predicates.is_empty());
    debug_assert!(!complete.is_empty());
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: "repl-session".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates: complete,
        rules: Vec::new(),
    })
}

/// `bundle` with its base declarations and none of its rules.
fn base_only_bundle(bundle: &crate::RuleBundle) -> crate::RuleBundle {
    let mut base_only = bundle.clone();
    base_only.rules.clear();
    base_only
        .complete_predicates
        .retain(|predicate| bundle.base_predicates.contains_key(predicate));
    base_only
}

/// Compute all derived predicates that depend (directly or transitively) on `seed`.
fn affected_predicates(
    bundle: &crate::RuleBundle,
    seed: &str,
) -> std::collections::BTreeSet<String> {
    let mut affected = std::collections::BTreeSet::from([seed.to_owned()]);
    debug_assert!(!seed.is_empty());
    loop {
        let mut is_added = false;
        for rule in &bundle.rules {
            if affected.contains(&rule.head.predicate) {
                continue;
            }
            let is_dependent = rule_body_predicates(rule)
                .into_iter()
                .any(|pred| affected.contains(pred));
            if is_dependent {
                affected.insert(rule.head.predicate.clone());
                is_added = true;
            }
        }
        if !is_added {
            break;
        }
    }
    debug_assert!(affected.contains(seed));
    affected
}

fn count_fact_rows(
    facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
    >,
) -> Result<u64, crate::Error> {
    let mut total = 0_u64;
    for rows in facts.values() {
        let count = u64::try_from(rows.len())
            .map_err(|_| crate::Error::LimitExceeded("session row count overflow".to_owned()))?;
        total = total.saturating_add(count);
    }
    Ok(total)
}

fn count_store_rows(
    facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
) -> Result<u64, crate::Error> {
    let mut total = 0_u64;
    for store in facts.values() {
        let count = u64::try_from(store.rows.len())
            .map_err(|_| crate::Error::LimitExceeded("session row count overflow".to_owned()))?;
        total = total.saturating_add(count);
    }
    Ok(total)
}

fn has_temporal_rules(bundle: &crate::RuleBundle) -> bool {
    bundle.rules.iter().any(|rule| {
        rule.body.iter().any(|literal| {
            matches!(
                literal,
                crate::Literal::DiamondMinus { .. }
                    | crate::Literal::BoxMinus { .. }
                    | crate::Literal::Since { .. }
                    | crate::Literal::Allen { .. }
            )
        })
    })
}

fn unwrap_fact_stores(
    facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
) -> std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
> {
    facts
        .iter()
        .map(|(predicate, store)| (predicate.clone(), store.rows.clone()))
        .collect()
}

/// `facts` with every derived support stamped with `revision`, the revision
/// an advance now serves, as the IVM advance path stamps it.
fn stamped_derived_facts(
    mut facts: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
    >,
    next_base: &crate::engine::BaseSnapshot,
    revision: mneme_core::WorkspaceRevisionId,
) -> std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
> {
    let derived = facts
        .iter_mut()
        .filter(|(predicate, _)| !next_base.facts.contains_key(*predicate))
        .flat_map(|(_, rows)| rows.values_mut());
    for support in derived.flat_map(|data| data.supports.iter_mut()) {
        support.revision = revision;
    }
    facts
}

fn wrap_session_facts(
    current_facts: &std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>,
    >,
    base_facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
) -> std::collections::BTreeMap<String, crate::engine::FactStore> {
    let mut stores: std::collections::BTreeMap<String, crate::engine::FactStore> = current_facts
        .iter()
        .map(|(pred, rows)| {
            (
                pred.clone(),
                crate::engine::FactStore::from_rows(rows.clone()),
            )
        })
        .collect();
    for pred in base_facts.keys() {
        stores.entry(pred.clone()).or_default();
    }
    stores
}

fn compute_reused_derived(
    prev_program: &crate::RuleProgram,
    next_program: &crate::RuleProgram,
    touched: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    next_program
        .arities
        .keys()
        .filter(|pred| {
            !next_program.bundle.base_predicates.contains_key(*pred)
                && *pred != crate::UNION_HEAD_PREDICATE
                && prev_program.arities.contains_key(*pred)
                && !touched.contains(*pred)
        })
        .cloned()
        .collect()
}

fn is_monotone_rule_addition(
    bundle: &crate::RuleBundle,
    affected: &std::collections::BTreeSet<String>,
) -> bool {
    !bundle.rules.iter().any(|rule| {
        rule.body.iter().any(|literal| {
            if let crate::Literal::Negative(atom) = literal {
                affected.contains(&atom.predicate)
            } else if matches!(literal, crate::Literal::Aggregate { .. }) {
                affected.contains(&rule.head.predicate)
            } else {
                false
            }
        })
    })
}

fn affected_feeds_egraph_rule(
    bundle: &crate::RuleBundle,
    affected: &std::collections::BTreeSet<String>,
) -> bool {
    bundle.rules.iter().any(|rule| {
        let is_egraph = !rule.actions.is_empty() || rule.lattice_merge.is_some();
        if !is_egraph {
            return false;
        }
        affected.contains(&rule.head.predicate)
            || rule_body_predicates(rule)
                .into_iter()
                .any(|pred| affected.contains(pred))
    })
}

fn is_monotone_egraph_advance(
    base_deltas: &std::collections::BTreeMap<
        String,
        crate::zset::EpistemicZSet<Vec<mneme_core::Value>>,
    >,
    dirty_provenance: &std::collections::BTreeSet<(String, Vec<mneme_core::Value>)>,
    bundle: &crate::RuleBundle,
) -> bool {
    if !dirty_provenance.is_empty() || bundle_has_non_monotonic_rules(bundle) {
        return false;
    }
    for delta in base_deltas.values() {
        for (_, weight) in delta.iter() {
            if weight.proposed < 0 || weight.accepted < 0 {
                return false;
            }
        }
    }
    true
}

fn bundle_has_non_monotonic_rules(bundle: &crate::RuleBundle) -> bool {
    bundle.rules.iter().any(|rule| {
        rule.body.iter().any(|literal| {
            matches!(
                literal,
                crate::Literal::Negative(_) | crate::Literal::Aggregate { .. }
            )
        })
    })
}

fn collect_dirty_base_predicates(
    base_deltas: &std::collections::BTreeMap<
        String,
        crate::zset::EpistemicZSet<Vec<mneme_core::Value>>,
    >,
    dirty_provenance: &std::collections::BTreeSet<(String, Vec<mneme_core::Value>)>,
) -> std::collections::BTreeSet<String> {
    let mut dirty = std::collections::BTreeSet::new();
    for (pred, delta) in base_deltas {
        if !delta.is_empty() {
            dirty.insert(pred.clone());
        }
    }
    for (pred, _) in dirty_provenance {
        dirty.insert(pred.clone());
    }
    dirty
}

fn find_independent_derived_predicates(
    query: IndependentDerivedQuery<'_>,
) -> std::collections::BTreeSet<String> {
    let IndependentDerivedQuery {
        prev_program,
        next_program,
        base_facts,
        current_facts,
        old_eclasses,
        affected,
    } = query;
    let tainted_bases = find_eclass_tainted_base_predicates(base_facts, old_eclasses);
    let mut tainted = affected.clone();
    tainted.extend(tainted_bases);
    if crate::egraph::bundle_has_merge_entity_rules(&next_program.bundle)
        && affected_feeds_egraph_rule(&next_program.bundle, affected)
    {
        for entity_base in [
            "entity",
            "relation",
            "assertion",
            "denial",
            "hypothesis",
            "document",
            "evidence",
            "challenge",
            "derivation",
        ] {
            tainted.insert(entity_base.to_owned());
        }
    }
    for rule in &next_program.bundle.rules {
        if !rule.actions.is_empty() || rule.lattice_merge.is_some() {
            tainted.insert(rule.head.predicate.clone());
        }
    }
    let max_rounds = next_program.bundle.rules.len().saturating_add(1);
    for _ in 0..max_rounds {
        let mut is_added = false;
        for rule in &next_program.bundle.rules {
            if tainted.contains(&rule.head.predicate) {
                continue;
            }
            let is_dependent = rule_body_predicates(rule)
                .into_iter()
                .any(|pred| tainted.contains(pred));
            if is_dependent {
                tainted.insert(rule.head.predicate.clone());
                is_added = true;
            }
        }
        if !is_added {
            break;
        }
    }
    let mut reusable = std::collections::BTreeSet::new();
    for pred in next_program.arities.keys() {
        let is_base_or_union = next_program.bundle.base_predicates.contains_key(pred)
            || pred == crate::UNION_HEAD_PREDICATE;
        let is_eligible = !is_base_or_union && !tainted.contains(pred);
        if !is_eligible || !prev_program.arities.contains_key(pred) {
            continue;
        }
        if !predicate_rules_equal(&prev_program.bundle, &next_program.bundle, pred) {
            continue;
        }
        let has_tainted_row = current_facts.get(pred).is_some_and(|rows| {
            rows.keys().any(|key| {
                key.iter().any(|val| {
                    old_eclasses.is_in_nontrivial_class(val) || crate::is_skolem_eclass_id(val)
                })
            })
        });
        if !has_tainted_row {
            reusable.insert(pred.clone());
        }
    }
    reusable
}

fn find_eclass_tainted_base_predicates(
    base_facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
    eclasses: &crate::EClassTable,
) -> std::collections::BTreeSet<String> {
    let mut tainted = std::collections::BTreeSet::new();
    if eclasses.is_empty() {
        return tainted;
    }
    for (pred, store) in base_facts {
        let is_tainted = store.rows.keys().any(|key| {
            key.iter()
                .any(|val| eclasses.is_in_nontrivial_class(val) || crate::is_skolem_eclass_id(val))
        });
        if is_tainted {
            tainted.insert(pred.clone());
        }
    }
    tainted
}

fn predicate_rules_equal(
    left: &crate::RuleBundle,
    right: &crate::RuleBundle,
    predicate: &str,
) -> bool {
    let left_rules: Vec<&crate::Rule> = left
        .rules
        .iter()
        .filter(|rule| rule.head.predicate == predicate)
        .collect();
    let right_rules: Vec<&crate::Rule> = right
        .rules
        .iter()
        .filter(|rule| rule.head.predicate == predicate)
        .collect();
    left_rules == right_rules
}

fn rule_body_predicates(rule: &crate::Rule) -> Vec<&str> {
    let mut preds = Vec::with_capacity(rule.body.len());
    for literal in &rule.body {
        if let crate::Literal::Positive(atom)
        | crate::Literal::Negative(atom)
        | crate::Literal::DiamondMinus { atom, .. }
        | crate::Literal::BoxMinus { atom, .. } = literal
        {
            preds.push(atom.predicate.as_str());
        } else if let crate::Literal::Since {
            maintained,
            trigger,
            ..
        } = literal
        {
            preds.push(maintained.predicate.as_str());
            preds.push(trigger.predicate.as_str());
        } else if let crate::Literal::Allen { left, right, .. } = literal {
            preds.push(left.predicate.as_str());
            preds.push(right.predicate.as_str());
        }
    }
    preds
}

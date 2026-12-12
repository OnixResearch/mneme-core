//! Bounded recall service over one mutable workspace handle.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

mod custody;
mod indexes;
mod publication;
mod reuse;

/// Most lexical and vector indexes one recall service keeps.
pub const INDEX_CAPACITY: u64 = 8;

/// Ranking/fusion policy version.
pub const FUSION_POLICY_VERSION: &str =
    "weighted-rrf-k60-lexical1-structured1-trigram0.25-semantic1-v3";
const RRF_K: f64 = 60.0;
const VECTOR_RRF_WEIGHT_WITH_LEXICAL: f64 = 0.25;
const SEMANTIC_RRF_WEIGHT: f64 = 1.0;
const TEMPORAL_PROXIMITY_RRF_WEIGHT: f64 = 0.5;
/// Smallest item text that can carry its attribution inside the context budget.
const MIN_ITEM_BYTES: usize = 32;
/// Default query byte budget before budgeted long-query selection activates.
const MAX_QUERY_BYTES: u64 = crate::budget::DEFAULT_QUERY_BUDGET_BYTES;
/// Deterministic work bound for one recall, in charged units.
const WORK_LIMIT: u64 = 20_000_000;
/// Units of work charged between two clock and cancellation observations.
const BUDGET_CHECK_INTERVAL: u64 = 256;
/// Attempts made when an eligibility barrier advances under a recall.
const RECALL_ATTEMPTS: u32 = 2;
/// Raced or unsettled snapshot loads one view build makes before it refuses.
/// A discovery pass, which only reveals a punctured scope nobody watched, is
/// not one of them: a build makes at most one, and the loads after it watch
/// every scope it revealed.
const VIEW_LOADS: u32 = 2;
/// Retained revision bound for the history one recall loads.
const MAX_HISTORY_REVISIONS: usize = 1_000_000;
/// Bounded support walk one ranked claim may pay for.
const EXPLANATION_NODES: usize = 4096;
/// Disclosure that a claim's support set is incomplete.
const SUPPORT_LIMITED: &str =
    "a claim citation is unresolved or ineligible, so its support is incomplete";
/// Disclosure that a claim's support walk could not finish.
const SUPPORT_UNRESOLVED: &str =
    "a claim's support ancestry could not be resolved, so its independence is not claimed";

/// A caller's explicit scope authorization; `None` is the operator.
pub(crate) type Authorization = Option<std::collections::BTreeSet<mneme_core::ScopeId>>;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IndexKey {
    revision: mneme_core::WorkspaceRevisionId,
    scope: mneme_core::ScopeId,
    /// The caller's authorization, because it decides which scopes are indexed.
    /// `None` is the operator.
    authorized: Authorization,
    generation: u64,
    temporal: crate::model::TemporalMode,
    at: mneme_core::Timestamp,
    include_disputed: bool,
    include_hypothetical: bool,
    language_hint: Option<String>,
}

/// The authorization part of a cache key.
pub(crate) fn access_key(request: &crate::model::Request) -> Authorization {
    match &request.access {
        mneme_memory::Access::Operator => None,
        mneme_memory::Access::Scopes(scopes) => Some(scopes.clone()),
    }
}

/// Why bounded work stopped before it finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The request's cancellation flag was observed.
    Cancelled,
    /// The request's time budget elapsed.
    Timeout,
    /// The request's work budget was exhausted.
    WorkLimit,
}

impl Stop {
    /// The execution outcome this stop reports.
    const fn outcome(self) -> crate::model::Execution {
        if matches!(self, Stop::Cancelled) {
            crate::model::Execution::Cancelled
        } else {
            crate::model::Execution::Timeout
        }
    }

    /// The response-level reason text.
    const fn reason(self) -> &'static str {
        if matches!(self, Stop::Cancelled) {
            "recall cancelled"
        } else if matches!(self, Stop::Timeout) {
            "recall exceeded its time budget"
        } else {
            "recall exceeded its work budget"
        }
    }

    /// The omission reason for the candidate that could not be finished.
    const fn omission(self) -> &'static str {
        if matches!(self, Stop::Cancelled) {
            "cancelled"
        } else if matches!(self, Stop::Timeout) {
            "time-budget"
        } else {
            "work-budget"
        }
    }

    /// How a requested mode is reported when this stop ended the attempt.
    const fn mode_status(self) -> crate::model::ModeStatus {
        if matches!(self, Stop::Cancelled) {
            crate::model::ModeStatus::Omitted
        } else {
            crate::model::ModeStatus::TimedOut
        }
    }
}

/// A recall attempt either fails or stops on its own budget.
pub(crate) enum AttemptFailure {
    /// Constructing a qualified response is impossible.
    Error(crate::failure::QueryError),
    /// Bounded work stopped; the caller reports the stop in the response.
    Stop(Stop),
}

impl From<crate::failure::QueryError> for AttemptFailure {
    fn from(error: crate::failure::QueryError) -> Self {
        AttemptFailure::Error(error)
    }
}

impl From<mneme_memory::EvidenceError> for AttemptFailure {
    fn from(error: mneme_memory::EvidenceError) -> Self {
        AttemptFailure::Error(error.into())
    }
}

impl From<mneme_datalog::Error> for AttemptFailure {
    fn from(error: mneme_datalog::Error) -> Self {
        AttemptFailure::Error(error.into())
    }
}

impl From<mneme_store::Failure> for AttemptFailure {
    fn from(error: mneme_store::Failure) -> Self {
        AttemptFailure::Error(error.into())
    }
}

impl From<Stop> for AttemptFailure {
    fn from(stop: Stop) -> Self {
        AttemptFailure::Stop(stop)
    }
}

/// One recall attempt's result.
pub(crate) type AttemptResult<T> = std::result::Result<T, AttemptFailure>;

/// The time and work budget one recall attempt runs under.
///
/// Every charged unit of work pays for itself before it happens, so a request
/// that is already out of budget stops at the first unit instead of after the
/// work has been done.
pub(crate) struct WorkBudget {
    started: std::time::Instant,
    max_time: std::time::Duration,
    cancellation: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    used: u64,
    limit: u64,
    next_check: u64,
    /// Whole milliseconds elapsed as the last budget check observed them.
    observed_ms: u64,
}

impl WorkBudget {
    /// A budget for one attempt.
    fn new(started: std::time::Instant, request: &crate::model::Request) -> Self {
        // A budget wider than u64 milliseconds is reported as the maximum
        // instead of rejected: the caller asked for effectively-unbounded time.
        let millis = reported_amount(request.max_time_ms);
        WorkBudget {
            started,
            max_time: std::time::Duration::from_millis(millis),
            cancellation: request.cancellation.clone(),
            used: 0,
            limit: WORK_LIMIT,
            next_check: 0,
            observed_ms: 0,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Charge `cost` units of work, observing the clock at bounded intervals.
    pub(crate) fn charge(&mut self, cost: u64) -> std::result::Result<(), Stop> {
        let used =
            mneme_kernel::budget::charge(self.used, cost, self.limit).ok_or(Stop::WorkLimit)?;
        self.used = used;
        if used >= self.next_check {
            self.next_check = used.saturating_add(BUDGET_CHECK_INTERVAL);
            self.check()
        } else {
            Ok(())
        }
    }

    /// Observe cancellation and the wall clock now.
    #[allow(unknown_lints, ambient_clock)] // the budget's only clock read, taken from the start instant `recall_once` captured
    pub(crate) fn check(&mut self) -> std::result::Result<(), Stop> {
        let elapsed = self.started.elapsed();
        self.observed_ms = reported_amount(elapsed.as_millis());
        if self.is_cancelled() {
            return Err(Stop::Cancelled);
        }
        // A zero budget is spent before any work: it must never look complete.
        if self.max_time.is_zero() || elapsed > self.max_time {
            return Err(Stop::Timeout);
        }
        Ok(())
    }

    /// Remaining wall time for a nested, independently bounded worker.
    #[allow(unknown_lints, ambient_clock)] // it is bounded by this request's captured start instant
    pub(crate) fn remaining_time(&mut self) -> std::result::Result<std::time::Duration, Stop> {
        self.check()?;
        Ok(self.max_time.saturating_sub(self.started.elapsed()))
    }

    /// Whole milliseconds this attempt has run, as the last budget check observed.
    fn elapsed_ms(&self) -> u64 {
        self.observed_ms
    }

    /// Work units charged so far.
    fn work_used(&self) -> u64 {
        self.used
    }
}

/// A request limit or a spent total as a reported `u64` amount.
///
/// The range comparison is explicit: a value that a `u64` cannot hold is
/// reported as `u64::MAX`, never wrapped or silently reduced to a smaller
/// number that would misstate the limit or the amount used.
#[allow(unknown_lints, unchecked_narrowing)] // the range comparison below proves the cast fits
pub(crate) fn reported_amount(value: u128) -> u64 {
    if value > u128::from(u64::MAX) {
        return u64::MAX;
    }
    value as u64
}

/// The amounts one response actually returned or spent.
///
/// The request supplies every allowed amount; these are the matching used
/// amounts, which a caller can verify against the response itself.
struct SpentAmounts<'a> {
    request: &'a crate::model::Request,
    returned: &'a [crate::model::Candidate],
    elapsed_ms: u64,
    work_used: u64,
}

/// Report the budget use of one response against the limits its request carries.
fn budget_use(spent: SpentAmounts<'_>) -> crate::model::BudgetUse {
    let mut text_bytes: u128 = 0;
    let mut excerpt_bytes: u128 = 0;
    for candidate in spent.returned {
        let bytes = candidate.text.len() as u128;
        // Context bytes include what each attached media citation is charged.
        let citations = candidate
            .media_locations
            .iter()
            .map(citation_bytes)
            .fold(0_usize, usize::saturating_add) as u128;
        text_bytes = text_bytes.saturating_add(bytes).saturating_add(citations);
        if candidate.quote {
            excerpt_bytes = excerpt_bytes.max(bytes);
        }
    }
    crate::model::BudgetUse {
        items_used: reported_amount(spent.returned.len() as u128),
        items_allowed: reported_amount(spent.request.max_items as u128),
        text_bytes_used: reported_amount(text_bytes),
        text_bytes_allowed: reported_amount(spent.request.max_context_bytes as u128),
        excerpt_bytes_used: reported_amount(excerpt_bytes),
        excerpt_bytes_allowed: reported_amount(spent.request.max_quote_bytes as u128),
        elapsed_ms_used: spent.elapsed_ms,
        elapsed_ms_allowed: reported_amount(spent.request.max_time_ms),
        work_used: spent.work_used,
        work_allowed: WORK_LIMIT,
    }
}

fn failure_execution(allow_partial: bool) -> crate::model::Execution {
    if allow_partial {
        crate::model::Execution::Partial
    } else {
        crate::model::Execution::Failed
    }
}

/// How strongly an execution outcome limits an answer.
fn severity(execution: crate::model::Execution) -> u8 {
    match execution {
        crate::model::Execution::Complete => 0,
        crate::model::Execution::Partial => 1,
        crate::model::Execution::Timeout => 2,
        crate::model::Execution::Failed => 3,
        crate::model::Execution::Cancelled => 4,
    }
}

/// Record a limiting outcome without weakening one already recorded: a failure
/// is never downgraded to a timeout, and a cancellation always wins.
fn note(
    execution: &mut crate::model::Execution,
    reasons: &mut Vec<String>,
    outcome: crate::model::Execution,
    reason: &str,
) {
    if severity(outcome) > severity(*execution) {
        *execution = outcome;
    }
    push_reason(reasons, reason);
}

/// Record one reason once.
fn push_reason(reasons: &mut Vec<String>, reason: &str) {
    if !reasons.iter().any(|existing| existing == reason) {
        reasons.push(reason.to_owned());
    }
}

/// Whether another attempt may follow a failed one.
///
/// Only an eligibility barrier that advanced under the attempt is retried, and
/// only within the attempt bound; every other failure is reported at once.
fn decide_retry(attempt: u32, error: &crate::failure::QueryError) -> bool {
    matches!(error, crate::failure::QueryError::BarrierAdvanced { .. })
        && attempt.saturating_add(1) < RECALL_ATTEMPTS
}

/// Recall service over a committed workspace revision.
pub struct Service<'w> {
    workspace: &'w mut mneme_store::Workspace,
    indexes: crate::engine::indexes::IndexCache,
    cached_generation: Option<u64>,
    views: crate::engine::reuse::ViewCache,
}

/// One pinned view and the retention state that governs it.
pub(crate) struct PinnedView {
    pub(crate) view: mneme_memory::View,
    pub(crate) sources: crate::lookup::SourceStates,
}

/// Pinned-view preparation counters for one recall service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinnedViewStats {
    /// Views loaded with a full snapshot and retained-history read.
    pub built: u64,
    /// Calls served by a cached view without a snapshot or history read.
    pub reused: u64,
    /// Views advanced from a cached view by revision deltas.
    pub advanced: u64,
    /// Cached views dropped because barrier, custody or revision state changed.
    pub invalidated: u64,
    /// Workspace snapshots read by view loads, including discovery passes.
    pub snapshot_loads: u64,
}

/// Everything one attempt resolved before any candidate mode ran.
struct AttemptSetup {
    served: crate::engine::reuse::Served,
    index: Option<crate::model::CachedIndex>,
    key: IndexKey,
    modes: Modes,
    is_structured_requested: bool,
}

/// The newest retained revision's availability for each source record.
///
/// Revisions are keyed rather than ordered, so the newest one is chosen by its
/// assigned revision order instead of by position.
fn newest_source_states(
    history: &crate::engine::reuse::RecordHistory,
) -> crate::lookup::SourceStates {
    let mut newest: std::collections::BTreeMap<
        mneme_core::RecordId,
        (u64, mneme_memory::SourceAvailability),
    > = std::collections::BTreeMap::new();
    for revision in history.values() {
        if revision.kind != mneme_core::RecordKind::SourceRevision {
            continue;
        }
        if let Ok(source) = mneme_memory::SourceView::parse(revision.clone()) {
            let order = revision.recorded.revision_order();
            let slot = newest
                .entry(revision.record_id)
                .or_insert_with(|| (order, source.availability.clone()));
            if order >= slot.0 {
                *slot = (order, source.availability);
            }
        }
    }
    newest
        .into_iter()
        .map(|(record, (_, availability))| (record, availability))
        .collect()
}

/// Charge one view's retained history exactly as loading it charges, and refuse
/// a history over the retained revision bound.
fn charge_history(budget: &mut WorkBudget, revisions: usize) -> AttemptResult<()> {
    let retained_revisions = reported_amount(revisions as u128);
    if retained_revisions > 0 {
        budget.charge(retained_revisions)?;
    }
    if revisions > MAX_HISTORY_REVISIONS {
        return Err(crate::failure::QueryError::InvalidRequest(
            "workspace history exceeds the retained revision bound".to_owned(),
        )
        .into());
    }
    Ok(())
}

/// The scopes a request names: its own scope and every authorized scope.
fn request_scopes(
    request: &crate::model::Request,
) -> std::collections::BTreeSet<mneme_core::ScopeId> {
    let mut scopes = std::collections::BTreeSet::from([request.scope.clone()]);
    if let mneme_memory::Access::Scopes(authorized) = &request.access {
        scopes.extend(authorized.iter().cloned());
    }
    scopes
}

/// The scopes whose custody and key punctures guard `request`'s view over
/// `snapshot`: the scopes it names and every scope present in the snapshot,
/// whatever the caller's access. The store addresses blobs by plaintext
/// digest, so a record a scoped caller is served can be backed by a blob an
/// encrypted scope it cannot see committed first, and a puncture there erases
/// that record's text; the snapshot is also verified whole when it is read.
fn view_scopes(
    snapshot: &mneme_store::Snapshot,
    request: &crate::model::Request,
) -> std::collections::BTreeSet<mneme_core::ScopeId> {
    let mut scopes = request_scopes(request);
    for record in &snapshot.records {
        if !scopes.contains(&record.scope) {
            scopes.insert(record.scope.clone());
        }
    }
    scopes
}

/// Whether the punctures read after a load are the punctures read before it.
///
/// A scope read before the load must be unchanged. A scope the load revealed
/// was not read before it, so only an unpunctured scope proves that no
/// puncture landed while its content was read; a scope the view no longer
/// holds no longer guards it.
fn punctures_held(
    before: &crate::engine::reuse::PunctureMark,
    after: &crate::engine::reuse::PunctureMark,
) -> bool {
    after
        .iter()
        .all(|(scope, barriers)| match before.get(scope) {
            Some(previous) => previous == barriers,
            None => barriers.is_empty(),
        })
}

/// What one view load produced.
enum Load {
    /// A settled load, ready to be pinned.
    Settled(Box<crate::engine::reuse::Loaded>),
    /// A snapshot holding a scope nobody watched before it was read and whose
    /// key punctures are already recorded; that scope is now watched, and no
    /// retained history was read or charged.
    Revealed,
    /// A load a custody or key change raced.
    Unsettled,
}

impl<'w> Service<'w> {
    /// Wrap one mutable workspace.
    pub fn new(workspace: &'w mut mneme_store::Workspace) -> Self {
        Service {
            workspace,
            indexes: crate::engine::indexes::IndexCache::default(),
            cached_generation: None,
            views: crate::engine::reuse::ViewCache::default(),
        }
    }

    /// How this service prepared its pinned views so far.
    pub fn pinned_view_stats(&self) -> PinnedViewStats {
        self.views.stats()
    }

    /// How many lexical and vector indexes this service keeps, at most
    /// [`INDEX_CAPACITY`].
    pub fn cached_index_count(&self) -> u64 {
        reported_amount(self.indexes.len() as u128)
    }

    /// Execute one recall request, retrying once if an erasure/authorization
    /// barrier advances during candidate generation or packing.
    pub fn recall(
        &mut self,
        request: crate::model::Request,
    ) -> crate::failure::Result<crate::model::Response> {
        self.recall_with_options(request, crate::model::RecallOptions::default())
            .map(|planned| planned.response)
    }

    /// Execute one recall request with explicit analyzer, temporal-planner, and
    /// query-budget options, returning both the response and inspectable
    /// planner/budget diagnostics.
    pub fn recall_with_options(
        &mut self,
        request: crate::model::Request,
        options: crate::model::RecallOptions,
    ) -> crate::failure::Result<crate::model::PlannedResponse> {
        validate(&request)?;
        let mut last = None;
        for attempt in 0..RECALL_ATTEMPTS {
            match self.recall_once(&request, &options) {
                Ok(response) => return Ok(response),
                Err(error) => {
                    if !decide_retry(attempt, &error) {
                        return Err(error);
                    }
                    last = Some(error);
                    self.indexes.clear();
                    self.views.clear();
                    self.cached_generation = None;
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            crate::failure::QueryError::InvalidRequest("recall made no attempt".to_owned())
        }))
    }

    #[allow(unknown_lints, ambient_clock)] // recall wall-clock budget is the request shell
    fn recall_once(
        &mut self,
        request: &crate::model::Request,
        options: &crate::model::RecallOptions,
    ) -> crate::failure::Result<crate::model::PlannedResponse> {
        let started = std::time::Instant::now();
        let mut budget = WorkBudget::new(started, request);
        let generation = self.workspace.eligibility_generation()?;
        if self.cached_generation != Some(generation) {
            self.indexes.clear();
            self.views.clear();
            let _ = crate::lexical_disk::purge_stale_generation_indexes(
                self.workspace.root(),
                generation,
            );
            self.cached_generation = Some(generation);
        }
        let current_revision = self.workspace.current_revision()?;
        match self.bounded_once(request, options, &mut budget, generation, current_revision) {
            Ok(planned) => Ok(planned),
            Err(AttemptFailure::Stop(stop)) => {
                let budget_bytes = effective_query_budget(options);
                let selected = crate::budget::select_query_budget_with_stats(
                    &request.query,
                    budget_bytes,
                    None,
                    options.language_hint.as_deref(),
                );
                Ok(crate::model::PlannedResponse {
                    response: stopped_response(
                        StoppedContext {
                            request,
                            budget: &budget,
                            generation,
                            current_revision,
                            served_revision: request.revision,
                        },
                        stop,
                    ),
                    diagnostics: crate::model::RecallDiagnostics {
                        lexical_version: options.lexical_version,
                        query_budget: selected.metadata,
                        temporal_plan: None,
                        temporal_nodes_visited: None,
                        temporal_filtered_docs: None,
                        shard: None,
                        rerank: None,
                        lexical_wand: None,
                    },
                })
            }
            Err(AttemptFailure::Error(error)) => Err(error),
        }
    }

    fn bounded_once(
        &mut self,
        request: &crate::model::Request,
        options: &crate::model::RecallOptions,
        budget: &mut WorkBudget,
        generation: u64,
        current_revision: mneme_core::WorkspaceRevisionId,
    ) -> AttemptResult<crate::model::PlannedResponse> {
        let AttemptSetup {
            served,
            mut index,
            key,
            modes,
            is_structured_requested,
        } = self.prepare_attempt(request, options, budget, generation, current_revision)?;
        let pinned = std::sync::Arc::clone(&served.pinned);
        let served_revision = pinned.view.revision();
        budget.check()?;
        self.require_generation(generation)?;

        let budget_bytes = effective_query_budget(options);
        let selected_query = crate::budget::select_query_budget_with_stats(
            &request.query,
            budget_bytes,
            index.as_ref().map(|built| &built.lexical),
            options.language_hint.as_deref(),
        );
        let temporal_plan = crate::temporal::plan_temporal_query(
            &selected_query.text,
            request.at,
            options.temporal_constraint,
            options.relative_temporal_policy,
        );
        let (allowed_docs, temporal_nodes_visited) =
            pushdown_temporal_filter(index.as_ref(), temporal_plan.constraint.as_ref(), budget)?;
        let temporal_filtered_docs = allowed_docs
            .as_ref()
            .map(|docs| reported_amount(docs.len() as u128));
        let temporal_nodes_visited =
            temporal_nodes_visited.map(|nodes| reported_amount(nodes as u128));

        let mut progress = Progress::default();
        if let Some(disclosure) = selected_query.metadata.disclosure_reason() {
            push_reason(&mut progress.reasons, &disclosure);
        }
        let query_plan = QueryPlanContext {
            effective_query: temporal_plan.cleaned_query.as_str(),
            query_budget: &selected_query.metadata,
            temporal_plan: &temporal_plan,
            allowed_docs: allowed_docs.as_deref(),
            lexical_version: options.lexical_version,
            language_hint: options.language_hint.as_deref(),
        };
        let custody_stamp = served.custody.custody_digest(&served.keys);
        self.run_modes(ModeRunContext {
            modes: &modes,
            is_structured_requested,
            pinned: &pinned,
            index: &mut index,
            request,
            options,
            query_plan: &query_plan,
            served_revision,
            generation,
            custody_stamp,
            budget,
            progress: &mut progress,
        })?;
        self.require_generation(generation)?;
        let fusion_config = options.hybrid_fusion.unwrap_or_default();
        let mut fused = fuse_with_config(
            progress.candidates.clone(),
            &progress.ranking,
            fusion_config,
        );
        filter_fused_by_allowed_docs(&mut fused, index.as_ref(), allowed_docs.as_deref());
        apply_temporal_proximity(&mut fused, index.as_ref(), &temporal_plan);
        enrich_claims(&mut fused, &pinned.view, budget, &mut progress.reasons)?;
        let (filtered, mut extra_omissions) =
            apply_conformal_filter(fused, request.calibration.as_ref());
        let (reranked_candidates, rerank_diagnostics) =
            if let Some(binding) = options.reranker.as_ref() {
                let outcome = crate::rerank::apply_reranker(
                    binding,
                    query_plan.effective_query,
                    filtered,
                    index.as_ref(),
                    budget,
                    || {
                        self.require_generation(generation)
                            .map_err(crate::engine::AttemptFailure::from)
                    },
                )?;
                if outcome.diagnostics.status == crate::rerank::RerankStatus::Degraded {
                    let detail = outcome
                        .diagnostics
                        .reason
                        .as_deref()
                        .unwrap_or("reranker failed closed");
                    progress.limit(
                        failure_execution(request.allow_partial),
                        &format!("reranker degraded (fail-closed): {detail}"),
                    );
                }
                if !outcome.omissions.is_empty() {
                    extra_omissions.extend(outcome.omissions);
                }
                (outcome.candidates, Some(outcome.diagnostics))
            } else {
                (filtered, None)
            };
        self.require_generation(generation)?;
        let mut packed = pack(PackInputs {
            candidates: reranked_candidates,
            index: index.as_ref(),
            request,
            excerpt_query: query_plan.effective_query,
            budget: &mut *budget,
            execution: &mut progress.execution,
            reasons: &mut progress.reasons,
        });
        if !extra_omissions.is_empty() {
            packed.omissions.extend(extra_omissions);
        }
        withhold_partial_results(request, &mut progress, &mut packed);
        let shard_diagnostics = progress.shard_diagnostics.clone();
        let lexical_wand = progress.lexical_wand;
        let response = finish_response(
            CompletionContext {
                request,
                budget,
                served_revision,
                current_revision,
                generation,
                query_budget: &selected_query.metadata,
                temporal_plan: &temporal_plan,
                shard: shard_diagnostics.as_ref(),
                rerank: rerank_diagnostics.as_ref(),
            },
            progress,
            packed,
        );
        self.confirm_publication(&served, &request.scope, generation, budget)?;
        // Only an index whose custody was just confirmed is kept.
        if let Some(index) = index.take() {
            self.indexes.insert(key, &pinned, index);
        }
        let diagnostics = crate::model::RecallDiagnostics {
            lexical_version: options.lexical_version,
            query_budget: selected_query.metadata,
            temporal_plan: temporal_plan.is_active().then_some(temporal_plan),
            temporal_nodes_visited,
            temporal_filtered_docs,
            shard: shard_diagnostics,
            rerank: rerank_diagnostics,
            lexical_wand,
        };
        Ok(crate::model::PlannedResponse {
            response,
            diagnostics,
        })
    }

    fn run_modes(&mut self, context: ModeRunContext<'_>) -> AttemptResult<()> {
        let ModeRunContext {
            modes,
            is_structured_requested,
            pinned,
            index,
            request,
            options,
            query_plan,
            served_revision,
            generation,
            custody_stamp,
            budget,
            progress,
        } = context;
        if modes.use_lexical {
            progress.add_lexical(
                index.as_ref(),
                request.max_items,
                query_plan,
                modes.fallback_lexical,
                budget,
            )?;
        }
        if modes.use_vector {
            progress.add_vector(index.as_ref(), query_plan, budget)?;
        }
        if modes.use_semantic {
            let needs_lexical_fallback = progress.add_semantic(SemanticModeContext {
                workspace: self.workspace,
                index: index.as_mut(),
                request,
                options,
                query_plan,
                served_revision,
                generation,
                custody_stamp,
                budget: &mut *budget,
            })?;
            if needs_lexical_fallback && request.allow_fallback && !modes.use_lexical {
                progress.add_lexical(
                    index.as_ref(),
                    request.max_items,
                    query_plan,
                    true,
                    budget,
                )?;
            }
        }
        if modes.use_graph_ppr {
            progress.add_graph_ppr(index.as_ref(), &pinned.view, request, query_plan, budget)?;
        }
        if is_structured_requested {
            self.add_structured_mode(StructuredModeContext {
                index: index.as_ref(),
                view: &pinned.view,
                request,
                query_plan,
                served_revision,
                budget,
                progress,
            })?;
        }
        Ok(())
    }

    /// Confirm, through a fresh handle read under the shared workspace lock,
    /// that the restore gate is open, the served revision still sits at its
    /// sequence, and the generation, the custody of every scope the served
    /// view holds and the key-tree identity are the ones the answer was read
    /// under. Waiting for the lock never outlasts the request's time budget.
    ///
    /// Any refusal drops every view and index, so nothing read under the old
    /// custody is served again; a custody change is retried as a barrier
    /// advance from a fresh load.
    fn confirm_publication(
        &mut self,
        served: &crate::engine::reuse::Served,
        scope: &mneme_core::ScopeId,
        generation: u64,
        budget: &mut WorkBudget,
    ) -> AttemptResult<()> {
        let root = self.workspace.root().to_path_buf();
        let outcome = crate::engine::publication::read_live(&root, generation, budget, |live| {
            crate::engine::custody::confirm_live(live, served, generation)
        });
        if outcome.is_err() {
            self.indexes.clear();
            self.views.clear();
            let _ = crate::lexical_disk::tombstone_and_unlink_scope_index(&root, scope);
        }
        outcome
    }

    /// Resolve the attempt's preconditions, pinned view, key and index.
    fn prepare_attempt(
        &mut self,
        request: &crate::model::Request,
        options: &crate::model::RecallOptions,
        budget: &mut WorkBudget,
        generation: u64,
        current_revision: mneme_core::WorkspaceRevisionId,
    ) -> AttemptResult<AttemptSetup> {
        budget.check()?;
        let is_structured_requested = request.modes.contains(&crate::model::Mode::Structured);
        if request.revision != current_revision && !request.allow_stale {
            let stale = crate::failure::QueryError::StaleRevision {
                requested: request.revision,
                current: current_revision,
            };
            return Err(stale.into());
        }
        if is_structured_requested && request.structured.is_none() && !request.allow_fallback {
            let unavailable = crate::failure::QueryError::ModeUnavailable {
                mode: crate::model::Mode::Structured.name().to_owned(),
                reason: "no structured request was supplied".to_owned(),
            };
            return Err(unavailable.into());
        }
        let modes = modes(request, is_structured_requested)?;
        let served = self.pinned_view(request, generation, current_revision, budget)?;
        let key = IndexKey {
            revision: request.revision,
            scope: request.scope.clone(),
            authorized: access_key(request),
            generation,
            temporal: request.temporal,
            at: request.at,
            include_disputed: request.include_disputed,
            include_hypothetical: request.include_hypothetical,
            language_hint: options.language_hint.clone(),
        };
        let index = if modes.needs_index() {
            Some(self.take_index(&key, &served, request, options, budget)?)
        } else {
            None
        };
        Ok(AttemptSetup {
            served,
            index,
            key,
            modes,
            is_structured_requested,
        })
    }

    /// Take the index cached for this request and built from this very view,
    /// or build one and mount/persist its custody-fenced segmented BM25F disk index.
    fn take_index(
        &mut self,
        key: &IndexKey,
        served: &crate::engine::reuse::Served,
        request: &crate::model::Request,
        options: &crate::model::RecallOptions,
        budget: &mut WorkBudget,
    ) -> AttemptResult<crate::model::CachedIndex> {
        let pinned = &served.pinned;
        if let Some(index) = self.indexes.take(key, pinned) {
            return Ok(index);
        }
        let mut built = crate::lookup::build_index(
            &pinned.view,
            request,
            &pinned.sources,
            options.language_hint.as_deref(),
            budget,
        )?;
        let fence = lexical_fence_for(key, served);
        let root = self.workspace.root();
        let disk_index =
            match crate::lexical_disk::SegmentedBm25fIndex::load_from_disk(root, &fence) {
                Ok(crate::lexical_disk::LexicalLoadOutcome::Hit(loaded))
                    if loaded.total_docs() as usize == built.documents.len() =>
                {
                    loaded
                }
                Ok(crate::lexical_disk::LexicalLoadOutcome::StaleRevision {
                    mut index, ..
                }) => {
                    let inputs: Vec<crate::lexical_disk::LexicalDocInput> = built
                        .documents
                        .iter()
                        .map(crate::lexical_disk::LexicalDocInput::from_indexed)
                        .collect();
                    let current_ids: std::collections::BTreeSet<String> =
                        inputs.iter().map(|d| d.doc_id.clone()).collect();
                    let updated = if inputs.len() <= 64 {
                        crate::lexical_disk::SegmentedBm25fIndex::build(&fence, &inputs)
                    } else if index.apply_delta(&fence, &current_ids, &inputs).is_ok() {
                        index
                    } else {
                        crate::lexical_disk::SegmentedBm25fIndex::build(&fence, &inputs)
                    };
                    if options.persist_lexical_index {
                        let _ = updated.save_to_workspace(self.workspace, &fence.scope);
                    }
                    updated
                }
                _ => {
                    let inputs: Vec<crate::lexical_disk::LexicalDocInput> = built
                        .documents
                        .iter()
                        .map(crate::lexical_disk::LexicalDocInput::from_indexed)
                        .collect();
                    let fresh = crate::lexical_disk::SegmentedBm25fIndex::build(&fence, &inputs);
                    if options.persist_lexical_index {
                        // Best-effort persistence: read-only workspaces operate cleanly in-memory.
                        let _ = fresh.save_to_workspace(self.workspace, &fence.scope);
                    }
                    fresh
                }
            };
        built.disk_lexical = Some(disk_index);
        Ok(built)
    }

    /// The pinned view for this request: a cached view when its pinned state is
    /// unchanged, else a cached view advanced by revision deltas, else a fresh
    /// load.
    fn pinned_view(
        &mut self,
        request: &crate::model::Request,
        generation: u64,
        head: mneme_core::WorkspaceRevisionId,
        budget: &mut WorkBudget,
    ) -> AttemptResult<crate::engine::reuse::Served> {
        let key = crate::engine::reuse::ViewKey::new(request, generation);
        if let Some(served) = self.reuse_view(&key, head, generation, budget)? {
            return Ok(served);
        }
        if let Some(served) = self.advance_view(&key, request, head, generation, budget)? {
            return Ok(served);
        }
        self.build_view(key, request, head, generation, budget)
    }

    /// Serve the view cached at `key` after confirming, without reading the
    /// snapshot, that the restore gate is open, the pinned revision still sits
    /// at its sequence, every required source blob keeps its verified identity,
    /// and no suppression or key puncture changed for any scope the view holds.
    /// Every check reads through a fresh handle under the shared workspace
    /// lock. A view that fails any check is dropped with every cached index,
    /// and a key tree that changed drops every cached view.
    fn reuse_view(
        &mut self,
        key: &crate::engine::reuse::ViewKey,
        head: mneme_core::WorkspaceRevisionId,
        generation: u64,
        budget: &mut WorkBudget,
    ) -> AttemptResult<Option<crate::engine::reuse::Served>> {
        let Some(probe) = self.views.probe(key, head) else {
            return Ok(None);
        };
        let root = self.workspace.root();
        let read = crate::engine::publication::read_live(root, generation, budget, |live| {
            let result = live.revision_at_sequence(probe.sequence);
            let observed = crate::engine::custody::live_barrier(live, result, generation)?;
            let custody = crate::engine::custody::mark_of(live, &probe.scopes, generation)?;
            let keys = crate::engine::reuse::integrity::key_tree_stamp(root, &probe.scopes)?;
            let is_confirmed = observed == Some(key.revision) && probe.seal.is_intact(root, &keys);
            Ok((custody, keys, is_confirmed))
        })?;
        let (custody, keys, is_confirmed) = read;
        if *probe.seal.keys() != keys {
            self.views.clear();
            self.indexes.clear();
            return Ok(None);
        }
        let Some((pinned, retained)) = self.views.reuse(key, is_confirmed, &custody) else {
            self.indexes.clear();
            return Ok(None);
        };
        charge_history(budget, retained)?;
        Ok(Some(crate::engine::reuse::Served {
            pinned,
            custody,
            keys,
        }))
    }

    /// Carry the same reader's view at an older head to the current head.
    ///
    /// Only a request pinned at the head advances, only from a view whose
    /// custody state and key-tree identity are unchanged before and after the
    /// advance, and only when every required source blob is verified; any
    /// refusal leaves a fresh load to answer.
    fn advance_view(
        &mut self,
        key: &crate::engine::reuse::ViewKey,
        request: &crate::model::Request,
        head: mneme_core::WorkspaceRevisionId,
        generation: u64,
        budget: &mut WorkBudget,
    ) -> AttemptResult<Option<crate::engine::reuse::Served>> {
        if key.revision != head {
            return Ok(None);
        }
        let Some(base) = self.views.take_base(key) else {
            return Ok(None);
        };
        let root = self.workspace.root().to_path_buf();
        let scopes = base.custody.scopes();
        let (custody, keys) = crate::engine::custody::observe(&root, &scopes, generation, budget)?;
        let is_keyed = keys == *base.seal.keys();
        if custody != base.custody || !is_keyed {
            self.views.note_invalidated();
            if !is_keyed {
                self.views.clear();
            }
            self.indexes.clear();
            return Ok(None);
        }
        let from = base.pinned.view.snapshot();
        let Some(advanced) =
            crate::engine::reuse::carry::advance(self.workspace, from, base.base, head, generation)
        else {
            return Ok(None);
        };
        let result = self.workspace.current_revision();
        if self.barrier_map(result, generation)? != head {
            return Ok(None);
        }
        let scopes = view_scopes(&advanced.snapshot, request);
        let (after, settled) = crate::engine::custody::observe(&root, &scopes, generation, budget)?;
        let is_held = punctures_held(&custody.punctures, &after.punctures);
        if !is_held || after.suppressions != custody.suppressions {
            return Ok(None);
        }
        let sources = newest_source_states(&advanced.history);
        let required = crate::engine::reuse::integrity::required(&advanced.snapshot, &sources);
        let Some(seal) = base.seal.carry(&root, required, settled) else {
            return Ok(None);
        };
        charge_history(budget, advanced.history.len())?;
        let loaded = crate::engine::reuse::Loaded {
            snapshot: advanced.snapshot,
            base: crate::engine::reuse::ViewBase {
                history: advanced.history,
                sequences: advanced.sequences,
            },
            sources,
            head,
            custody: after,
            seal,
        };
        let cached = self.pin_view(loaded, request);
        let served = cached.served();
        self.views.insert_advanced(key.clone(), cached);
        Ok(Some(served))
    }

    /// Construct the pinned view a load or a delta advance read.
    fn pin_view(
        &self,
        loaded: crate::engine::reuse::Loaded,
        request: &crate::model::Request,
    ) -> crate::engine::reuse::CachedView {
        let view = mneme_memory::View::with_retention(
            loaded.snapshot,
            self.workspace.root(),
            loaded.base.history.clone(),
            loaded.base.sequences.clone(),
            loaded.custody.suppressions.clone(),
        )
        .with_access(request.view_access());
        let pinned = PinnedView {
            view,
            sources: loaded.sources,
        };
        crate::engine::reuse::CachedView {
            pinned: std::sync::Arc::new(pinned),
            base: loaded.base,
            head: loaded.head,
            custody: loaded.custody,
            seal: loaded.seal,
        }
    }

    /// Load a view with a full snapshot and retained-history read and cache it.
    ///
    /// A load is served only once it is settled: no key puncture landed for
    /// any scope it holds and the key tree kept its identity while it ran.
    /// The first pass whose snapshot reveals a punctured scope nobody watched
    /// before it was read only discovers that scope: it loads and charges no
    /// history and spends none of the [`VIEW_LOADS`] loads, which are kept for
    /// loads a custody or key change raced. A load that stays unsettled
    /// refuses as a barrier advance, so the recall retries from a fresh load.
    fn build_view(
        &mut self,
        key: crate::engine::reuse::ViewKey,
        request: &crate::model::Request,
        head: mneme_core::WorkspaceRevisionId,
        generation: u64,
        budget: &mut WorkBudget,
    ) -> AttemptResult<crate::engine::reuse::Served> {
        let mut watched = request_scopes(request);
        watched.extend(self.views.scopes());
        let mut loads = 0_u32;
        let mut is_discovered = false;
        for _ in 0..VIEW_LOADS.saturating_add(1) {
            let load = self.load_view(request, head, generation, &mut watched, budget)?;
            let is_revealed = matches!(load, Load::Revealed);
            if let Load::Settled(loaded) = load {
                let cached = self.pin_view(*loaded, request);
                let served = cached.served();
                self.views.insert_built(key, cached);
                return Ok(served);
            }
            if is_revealed && !is_discovered {
                is_discovered = true;
                continue;
            }
            loads = loads.saturating_add(1);
            if loads >= VIEW_LOADS {
                break;
            }
        }
        let unsettled = crate::failure::QueryError::BarrierAdvanced {
            pinned: generation,
            current: generation,
        };
        Err(unsettled.into())
    }

    /// One snapshot and retained-history load between two live reads of the
    /// key punctures and the key-tree identity of every scope in `watched`.
    ///
    /// A snapshot holding a scope outside `watched` adds every scope it holds
    /// to `watched`. When any newly revealed scope already has a recorded key
    /// puncture, the load returns [`Load::Revealed`] before any history is
    /// read or charged: those punctures were not read before the snapshot, so
    /// the load could not prove they held while it ran. Otherwise the same
    /// pass continues: the census read before the snapshot stamped every key
    /// file, and the settle check requires each revealed scope's key file to
    /// be unchanged and its puncture list to be still empty.
    fn load_view(
        &mut self,
        request: &crate::model::Request,
        head: mneme_core::WorkspaceRevisionId,
        generation: u64,
        watched: &mut std::collections::BTreeSet<mneme_core::ScopeId>,
        budget: &mut WorkBudget,
    ) -> AttemptResult<Load> {
        let root = self.workspace.root();
        let (before, keys) =
            crate::engine::custody::observe_census(root, watched, generation, budget)?;
        let result = self
            .workspace
            .snapshot_at(request.revision, Some(generation));
        self.views.note_snapshot_load();
        let snapshot = self.barrier_map(result, generation)?;
        let scopes = view_scopes(&snapshot, request);
        let revealed: std::collections::BTreeSet<mneme_core::ScopeId> =
            scopes.difference(watched).cloned().collect();
        if !revealed.is_empty() {
            watched.extend(revealed.iter().cloned());
            let punctures =
                crate::engine::publication::read_live(root, generation, budget, |live| {
                    crate::engine::custody::punctures_of(live, &revealed, generation)
                })?;
            if punctures.values().any(|barriers| !barriers.is_empty()) {
                return Ok(Load::Revealed);
            }
        }
        let (context, sources) = self.load_context(&snapshot, generation, budget)?;
        let required = crate::engine::reuse::integrity::required(&snapshot, &sources);
        let sealed = crate::engine::reuse::integrity::SourceSeal::verified(
            root,
            required,
            snapshot.revision,
        );
        let seal = self.barrier_map(sealed, generation)?;
        let (custody, settled) =
            crate::engine::custody::observe(root, &scopes, generation, budget)?;
        let is_held = punctures_held(&before.punctures, &custody.punctures);
        let is_keyed = keys.is_held_by(&settled);
        let is_settled = is_held && before.suppressions == custody.suppressions && is_keyed;
        let Some(seal) = seal.filter(|_| is_settled) else {
            return Ok(Load::Unsettled);
        };
        Ok(Load::Settled(Box::new(crate::engine::reuse::Loaded {
            snapshot,
            base: crate::engine::reuse::ViewBase {
                history: context.history,
                sequences: context.revision_sequences,
            },
            sources,
            head,
            custody,
            seal: seal.under(settled),
        })))
    }

    /// Load the history, sequences and source states a view over `snapshot` needs.
    ///
    /// The history and the sequences arrive together from two set-based reads,
    /// so one charge pays for every retained revision the view receives. The
    /// newest source revision's availability is what governs every older
    /// revision of the same source, so it is derived from the loaded history.
    fn load_context(
        &self,
        snapshot: &mneme_store::Snapshot,
        generation: u64,
        budget: &mut WorkBudget,
    ) -> AttemptResult<(mneme_memory::ViewContext, crate::lookup::SourceStates)> {
        let context = match mneme_memory::view_context(self.workspace, snapshot) {
            Ok(context) => context,
            Err(error) => return Err(self.view_failure(error, generation)),
        };
        charge_history(budget, context.history.len())?;
        let sources = newest_source_states(&context.history);
        Ok((context, sources))
    }

    /// Translate a view-context refusal so a barrier advance is retried.
    ///
    /// A store refusal keeps the barrier mapping every other store read uses;
    /// any other refusal is a memory-layer failure with no retryable barrier.
    fn view_failure(&self, error: mneme_memory::EvidenceError, generation: u64) -> AttemptFailure {
        match error {
            mneme_memory::EvidenceError::Store(error) => {
                AttemptFailure::Error(self.barrier_or_store(error, generation))
            }
            error @ mneme_memory::EvidenceError::InvalidRecord { .. }
            | error @ mneme_memory::EvidenceError::Missing { .. }
            | error @ mneme_memory::EvidenceError::Policy(_)
            | error @ mneme_memory::EvidenceError::Validation(_)
            | error @ mneme_memory::EvidenceError::Invalid(_)
            | error @ mneme_memory::EvidenceError::Truncated => {
                AttemptFailure::Error(crate::failure::QueryError::Engine(error))
            }
        }
    }

    fn add_structured_mode(&mut self, context: StructuredModeContext<'_>) -> AttemptResult<()> {
        let StructuredModeContext {
            index,
            view,
            request,
            query_plan,
            served_revision,
            budget,
            progress,
        } = context;
        match request.structured.as_ref() {
            None => {
                progress.mode_reports.push(crate::model::ModeReport {
                    mode: crate::model::Mode::Structured,
                    status: crate::model::ModeStatus::Unavailable,
                    index_version: None,
                    revision: Some(served_revision),
                    coverage: crate::model::IndexCoverage::incomplete(
                        0,
                        0,
                        "no structured Datalog request was supplied",
                    ),
                    candidates: 0,
                    relation_exhaustive: None,
                    reason: Some("structured mode was not configured".to_owned()),
                    structured_work: None,
                    semantic_observation: None,
                });
                progress.limit(
                    crate::model::Execution::Partial,
                    "structured mode unavailable",
                );
                Ok(())
            }
            Some(structured) => {
                let build = mneme_datalog::Service::new(self.workspace).build(
                    mneme_datalog::BuildRequest {
                        actor: request.actor.clone(),
                        scope: request.scope.clone(),
                        revision: request.revision,
                        bundle: structured.bundle.clone(),
                        limits: structured.limits.clone(),
                        publish: false,
                        incomplete_extents: structured.incomplete_extents.clone(),
                        cancellation: request.cancellation.clone(),
                        access: request.view_access(),
                        // Only current-mode recall is an instant-bounded view;
                        // historical and inspection recall keeps every retained
                        // claim and records its validity instead.
                        at: matches!(request.temporal, crate::model::TemporalMode::Current)
                            .then_some(request.at),
                    },
                );
                match build {
                    Err(error) => {
                        progress.structured_build_failed(
                            request,
                            served_revision,
                            structured,
                            error,
                        );
                        Ok(())
                    }
                    Ok(build) => self.add_structured_query(
                        StructuredModeContext {
                            index,
                            view,
                            request,
                            query_plan,
                            served_revision,
                            budget,
                            progress,
                        },
                        structured,
                        &build,
                    ),
                }
            }
        }
    }

    fn add_structured_query(
        &mut self,
        context: StructuredModeContext<'_>,
        structured: &crate::model::StructuredRequest,
        build: &mneme_datalog::Build,
    ) -> AttemptResult<()> {
        let StructuredModeContext {
            index,
            view,
            request,
            query_plan,
            served_revision,
            budget,
            progress,
        } = context;
        let mut query = structured.query.clone();
        query.cancellation = request.cancellation.clone();
        let rows = mneme_datalog::Service::new(self.workspace).query_build(build, query);
        match rows {
            Err(error) => {
                progress.structured_query_failed(request, served_revision, build, error);
                Ok(())
            }
            Ok(rows) if structured.hydrate_citable => {
                let nearest_rows = if structured.bundle.id == crate::expansion::PROFILE_ID
                    && !rows.truncated
                    && build.row_count("nearest") > 0
                {
                    let mut nearest_query =
                        mneme_datalog::Query::all("nearest", structured.query.limit);
                    nearest_query.cancellation = request.cancellation.clone();
                    match mneme_datalog::Service::new(self.workspace)
                        .query_build(build, nearest_query)
                    {
                        Ok(nearest) => Some(nearest),
                        Err(error) => {
                            progress.structured_query_failed(
                                request,
                                served_revision,
                                build,
                                error,
                            );
                            return Ok(());
                        }
                    }
                } else {
                    None
                };
                progress.add_hydrated_structured_rows(HydratedStructuredContext {
                    index,
                    view,
                    request,
                    query_plan,
                    served_revision,
                    build,
                    rows,
                    nearest_rows,
                    budget,
                })
            }
            Ok(rows) => {
                progress.add_structured_rows(request, served_revision, build, rows);
                Ok(())
            }
        }
    }

    fn require_generation(&self, generation: u64) -> crate::failure::Result<()> {
        let current = self.workspace.eligibility_generation()?;
        if current != generation {
            return Err(crate::failure::QueryError::BarrierAdvanced {
                pinned: generation,
                current,
            });
        }
        Ok(())
    }

    /// Translate a store read so a barrier refusal joins the retried path.
    fn barrier_map<T>(&self, result: mneme_store::Result<T>, generation: u64) -> AttemptResult<T> {
        result.map_err(|error| AttemptFailure::Error(self.barrier_or_store(error, generation)))
    }

    /// Translate a store refusal that an eligibility barrier explains.
    fn barrier_or_store(
        &self,
        error: mneme_store::Failure,
        pinned: u64,
    ) -> crate::failure::QueryError {
        barrier_failure(self.workspace, error, pinned)
    }
}

/// Translate a store refusal that an eligibility barrier explains, reading the
/// current generation from `workspace`.
///
/// A suppression that appears between the snapshot and the history load is
/// a barrier change, not a missing record, so it is retried once like any
/// other barrier advance.
pub(crate) fn barrier_failure(
    workspace: &mneme_store::Workspace,
    error: mneme_store::Failure,
    pinned: u64,
) -> crate::failure::QueryError {
    match error {
        mneme_store::Failure::BarrierAdvanced {
            pinned: observed,
            current,
        } => crate::failure::QueryError::BarrierAdvanced {
            pinned: observed,
            current,
        },
        error @ mneme_store::Failure::RetentionSuppressed { .. } => {
            match workspace.eligibility_generation() {
                Ok(current) if current != pinned => {
                    crate::failure::QueryError::BarrierAdvanced { pinned, current }
                }
                _ => crate::failure::QueryError::Store(error),
            }
        }
        other => crate::failure::QueryError::Store(other),
    }
}

pub(crate) struct QueryPlanContext<'a> {
    pub(crate) effective_query: &'a str,
    pub(crate) query_budget: &'a crate::budget::QueryBudgetMetadata,
    pub(crate) temporal_plan: &'a crate::temporal::TemporalPlan,
    pub(crate) allowed_docs: Option<&'a [usize]>,
    pub(crate) lexical_version: crate::model::LexicalVersion,
    pub(crate) language_hint: Option<&'a str>,
}

fn filter_fused_by_allowed_docs(
    candidates: &mut Vec<crate::model::Candidate>,
    index: Option<&crate::model::CachedIndex>,
    allowed_docs: Option<&[usize]>,
) {
    let (Some(index), Some(allowed)) = (index, allowed_docs) else {
        return;
    };
    let allowed_ids: std::collections::BTreeSet<&str> = allowed
        .iter()
        .filter_map(|doc_idx| index.documents.get(*doc_idx).map(|doc| doc.id.as_str()))
        .collect();
    candidates.retain(|candidate| {
        if index.document(&candidate.id).is_some() {
            allowed_ids.contains(candidate.id.as_str())
        } else {
            true
        }
    });
}

fn effective_query_budget(options: &crate::model::RecallOptions) -> u64 {
    options
        .query_budget_bytes
        .unwrap_or(MAX_QUERY_BYTES)
        .clamp(1, crate::budget::HARD_MAX_QUERY_BYTES)
}

fn pushdown_temporal_filter(
    index: Option<&crate::model::CachedIndex>,
    constraint: Option<&crate::temporal::TemporalConstraint>,
    budget: &mut WorkBudget,
) -> AttemptResult<(Option<Vec<usize>>, Option<usize>)> {
    let (Some(index), Some(constraint)) = (index, constraint) else {
        return Ok((None, None));
    };
    let result = index.temporal_index.filter(constraint);
    let charge = reported_amount(result.nodes_visited.max(1) as u128);
    budget.charge(charge)?;
    Ok((Some(result.doc_indices), Some(result.nodes_visited)))
}

fn apply_temporal_proximity(
    candidates: &mut [crate::model::Candidate],
    index: Option<&crate::model::CachedIndex>,
    plan: &crate::temporal::TemporalPlan,
) {
    let (Some(index), Some((win_start, win_end))) = (index, plan.anchor_window) else {
        return;
    };
    for candidate in candidates.iter_mut() {
        let Some(document) = index.document(&candidate.id) else {
            continue;
        };
        let proximity =
            crate::temporal::temporal_proximity(&document.temporal, win_start, win_end, plan.axis);
        let boost = TEMPORAL_PROXIMITY_RRF_WEIGHT * proximity / (RRF_K + 1.0);
        candidate
            .score_components
            .insert("temporal-proximity".to_owned(), proximity);
        candidate
            .score_components
            .insert("rrf-temporal".to_owned(), boost);
        candidate.score += boost;
    }
    candidates.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.id.cmp(&right.id))
    });
}

struct ModeRunContext<'a> {
    modes: &'a Modes,
    is_structured_requested: bool,
    pinned: &'a PinnedView,
    index: &'a mut Option<crate::model::CachedIndex>,
    request: &'a crate::model::Request,
    options: &'a crate::model::RecallOptions,
    query_plan: &'a QueryPlanContext<'a>,
    served_revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    custody_stamp: [u8; 32],
    budget: &'a mut WorkBudget,
    progress: &'a mut Progress,
}

struct StructuredModeContext<'a> {
    index: Option<&'a crate::model::CachedIndex>,
    view: &'a mneme_memory::View,
    request: &'a crate::model::Request,
    query_plan: &'a QueryPlanContext<'a>,
    served_revision: mneme_core::WorkspaceRevisionId,
    budget: &'a mut WorkBudget,
    progress: &'a mut Progress,
}

struct HydratedStructuredContext<'a> {
    index: Option<&'a crate::model::CachedIndex>,
    view: &'a mneme_memory::View,
    request: &'a crate::model::Request,
    query_plan: &'a QueryPlanContext<'a>,
    served_revision: mneme_core::WorkspaceRevisionId,
    build: &'a mneme_datalog::Build,
    rows: mneme_datalog::QueryResult,
    nearest_rows: Option<mneme_datalog::QueryResult>,
    budget: &'a mut WorkBudget,
}

struct Modes {
    fallback_lexical: bool,
    use_lexical: bool,
    use_vector: bool,
    use_semantic: bool,
    use_graph_ppr: bool,
    use_hydrated_structured: bool,
}

impl Modes {
    const fn needs_index(&self) -> bool {
        let has_text_index = self.use_lexical || self.use_vector;
        let has_model_or_graph =
            self.use_semantic || self.use_graph_ppr || self.use_hydrated_structured;
        has_text_index || has_model_or_graph
    }
}

fn modes(
    request: &crate::model::Request,
    is_requested_structured: bool,
) -> crate::failure::Result<Modes> {
    let is_fallback_lexical = is_requested_structured
        && request.structured.is_none()
        && request.allow_fallback
        && !request.modes.contains(&crate::model::Mode::Lexical);
    let is_lexical_used =
        request.modes.contains(&crate::model::Mode::Lexical) || is_fallback_lexical;
    let is_vector_used = request.modes.contains(&crate::model::Mode::Vector);
    let is_semantic_used = request.modes.contains(&crate::model::Mode::Semantic);
    let is_graph_ppr_used = request.modes.contains(&crate::model::Mode::GraphPpr);
    let is_hydrated_structured = is_requested_structured
        && request
            .structured
            .as_ref()
            .is_some_and(|structured| structured.hydrate_citable);
    if is_semantic_used && request.semantic.is_none() && !request.allow_fallback {
        return Err(crate::failure::QueryError::ModeUnavailable {
            mode: crate::model::Mode::Semantic.name().to_owned(),
            reason: "no semantic embedding backend is configured".to_owned(),
        });
    }
    let built = Modes {
        fallback_lexical: is_fallback_lexical,
        use_lexical: is_lexical_used,
        use_vector: is_vector_used,
        use_semantic: is_semantic_used,
        use_graph_ppr: is_graph_ppr_used,
        use_hydrated_structured: is_hydrated_structured,
    };
    if !built.needs_index() && request.structured.is_none() {
        return Err(crate::failure::QueryError::ModeUnavailable {
            mode: "all requested modes".to_owned(),
            reason: "no candidate mode can execute".to_owned(),
        });
    }
    Ok(built)
}

struct Progress {
    mode_reports: Vec<crate::model::ModeReport>,
    ranking: Vec<(crate::model::Mode, Vec<(String, f64)>)>,
    candidates: std::collections::BTreeMap<String, crate::model::Candidate>,
    execution: crate::model::Execution,
    reasons: Vec<String>,
    shard_diagnostics: Option<crate::shards::ShardDiagnostics>,
    lexical_wand: Option<crate::lexical_disk::WandQueryStats>,
}

struct SemanticModeContext<'a> {
    workspace: &'a mut mneme_store::Workspace,
    index: Option<&'a mut crate::model::CachedIndex>,
    request: &'a crate::model::Request,
    options: &'a crate::model::RecallOptions,
    query_plan: &'a QueryPlanContext<'a>,
    served_revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    custody_stamp: [u8; 32],
    budget: &'a mut WorkBudget,
}

fn withhold_partial_results(
    request: &crate::model::Request,
    progress: &mut Progress,
    packed: &mut Packed,
) {
    if !request.allow_partial && progress.execution != crate::model::Execution::Complete {
        packed.returned.clear();
        packed.omissions.clear();
        push_reason(
            &mut progress.reasons,
            "partial results were withheld by the request",
        );
    }
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            mode_reports: Vec::new(),
            ranking: Vec::new(),
            candidates: std::collections::BTreeMap::new(),
            execution: crate::model::Execution::Complete,
            reasons: Vec::new(),
            shard_diagnostics: None,
            lexical_wand: None,
        }
    }
}

impl Progress {
    /// Record a limiting outcome and its reason.
    fn limit(&mut self, outcome: crate::model::Execution, reason: &str) {
        note(&mut self.execution, &mut self.reasons, outcome, reason);
    }

    fn add_lexical(
        &mut self,
        index: Option<&crate::model::CachedIndex>,
        max_items: usize,
        query_plan: &QueryPlanContext<'_>,
        is_fallback: bool,
        budget: &mut WorkBudget,
    ) -> AttemptResult<()> {
        let index = index.ok_or_else(|| {
            crate::failure::QueryError::InvalidRequest("lexical index was not built".to_owned())
        })?;
        let (entries, wand_stats) =
            lexical_rank_planned_with_stats(index, max_items, query_plan, budget)?;
        if let Some(stats) = wand_stats {
            self.lexical_wand = Some(stats);
        }
        for (id, score) in &entries {
            budget.charge(1)?;
            let Some(document) = index.document(id) else {
                continue;
            };
            add_candidate(
                &mut self.candidates,
                candidate_from_document(document),
                crate::model::Mode::Lexical,
                *score,
                id,
            );
        }
        self.ranking.push((
            crate::model::Mode::Lexical,
            entries
                .iter()
                .map(|(id, score)| (id.clone(), *score))
                .collect(),
        ));
        let mut mode_reasons = Vec::new();
        if is_fallback {
            mode_reasons.push("lexical fallback for an unavailable requested mode".to_owned());
        }
        if let Some(disclosure) = query_plan.query_budget.disclosure_reason() {
            mode_reasons.push(disclosure);
        }
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Lexical,
            status: crate::model::ModeStatus::Used,
            index_version: Some(query_plan.lexical_version.index_version().to_owned()),
            revision: Some(index.revision),
            coverage: index.coverage.clone(),
            candidates: entries.len(),
            relation_exhaustive: None,
            reason: (!mode_reasons.is_empty()).then(|| mode_reasons.join("; ")),
            structured_work: None,
            semantic_observation: None,
        });
        Ok(())
    }

    fn add_vector(
        &mut self,
        index: Option<&crate::model::CachedIndex>,
        query_plan: &QueryPlanContext<'_>,
        budget: &mut WorkBudget,
    ) -> AttemptResult<()> {
        let index = index.ok_or_else(|| {
            crate::failure::QueryError::InvalidRequest("vector index was not built".to_owned())
        })?;
        let entries = vector_rank_planned(index, query_plan, budget)?;
        for (id, score) in &entries {
            budget.charge(1)?;
            let Some(document) = index.document(id) else {
                continue;
            };
            add_candidate(
                &mut self.candidates,
                candidate_from_document(document),
                crate::model::Mode::Vector,
                *score,
                id,
            );
        }
        self.ranking.push((
            crate::model::Mode::Vector,
            entries
                .iter()
                .map(|(id, score)| (id.clone(), *score))
                .collect(),
        ));
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Vector,
            status: crate::model::ModeStatus::Used,
            index_version: Some(crate::lookup::VECTOR_INDEX_VERSION.to_owned()),
            revision: Some(index.revision),
            coverage: index.coverage.clone(),
            candidates: entries.len(),
            relation_exhaustive: None,
            reason: Some(
                "local character-trigram vector projection; not a learned semantic model"
                    .to_owned(),
            ),
            structured_work: None,
            semantic_observation: None,
        });
        Ok(())
    }

    fn add_semantic(&mut self, context: SemanticModeContext<'_>) -> AttemptResult<bool> {
        let SemanticModeContext {
            workspace,
            index,
            request,
            options,
            query_plan,
            served_revision,
            generation,
            custody_stamp,
            budget,
        } = context;
        let Some(semantic) = request.semantic.as_ref() else {
            self.record_semantic_failure(
                served_revision,
                crate::model::ModeStatus::Unavailable,
                "no semantic embedding backend is configured",
            );
            return Ok(true);
        };
        let Some(index) = index else {
            self.record_semantic_failure(
                served_revision,
                crate::model::ModeStatus::Failed,
                "semantic index was not built",
            );
            return Ok(true);
        };
        let run = crate::semantic::rank(crate::semantic::RankContext {
            workspace,
            index: &mut *index,
            request,
            served_revision,
            query_text: query_plan.effective_query,
            allowed_docs: query_plan.allowed_docs,
            semantic,
            chunk_overlap_bytes: options.chunk_overlap_bytes.unwrap_or(0),
            shard_search: options.shard_search.unwrap_or_default(),
            generation,
            custody_stamp,
            language_hint: query_plan.language_hint,
            budget: &mut *budget,
        })?;
        self.record_semantic_run(index, served_revision, budget, run)
    }

    fn record_semantic_run(
        &mut self,
        index: &crate::model::CachedIndex,
        served_revision: mneme_core::WorkspaceRevisionId,
        budget: &mut WorkBudget,
        run: crate::semantic::ModeRun,
    ) -> AttemptResult<bool> {
        self.shard_diagnostics = run.shard_diagnostics;
        let needs_lexical_fallback = matches!(
            run.status,
            crate::model::ModeStatus::Unavailable
                | crate::model::ModeStatus::TimedOut
                | crate::model::ModeStatus::Failed
        );
        let is_ranked = matches!(
            run.status,
            crate::model::ModeStatus::Used | crate::model::ModeStatus::Partial
        );
        let candidate_count = run.ranking.len();
        if is_ranked {
            for (id, score) in &run.ranking {
                budget.charge(1)?;
                let Some(document) = index.document(id) else {
                    continue;
                };
                add_candidate(
                    &mut self.candidates,
                    candidate_from_document(document),
                    crate::model::Mode::Semantic,
                    *score,
                    id,
                );
            }
            self.ranking
                .push((crate::model::Mode::Semantic, run.ranking));
        }
        if let Some(execution) = run.execution {
            self.limit(
                execution,
                run.reason
                    .as_deref()
                    .unwrap_or("semantic recall was partial"),
            );
        }
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Semantic,
            status: run.status,
            index_version: run.index_version,
            revision: Some(served_revision),
            coverage: run.coverage,
            candidates: candidate_count,
            relation_exhaustive: None,
            reason: run.reason,
            structured_work: None,
            semantic_observation: run.observation,
        });
        Ok(needs_lexical_fallback)
    }

    fn add_graph_ppr(
        &mut self,
        index: Option<&crate::model::CachedIndex>,
        view: &mneme_memory::View,
        request: &crate::model::Request,
        query_plan: &QueryPlanContext<'_>,
        budget: &mut WorkBudget,
    ) -> AttemptResult<()> {
        let index = index.ok_or_else(|| {
            crate::failure::QueryError::InvalidRequest("graph-ppr index was not built".to_owned())
        })?;
        let default_config = crate::ppr::Config::new();
        let config = request.graph_ppr.as_ref().unwrap_or(&default_config);
        let lexical_ranking = self
            .ranking
            .iter()
            .find(|(mode, _)| *mode == crate::model::Mode::Lexical)
            .map(|(_, entries)| entries.as_slice());
        let output = crate::ppr::rank(crate::ppr::RankInputs {
            index,
            view,
            request,
            query_plan,
            config,
            lexical_ranking,
            budget,
        })?;
        for (id, score) in &output.ranking {
            budget.charge(1)?;
            let Some(document) = index.document(id) else {
                continue;
            };
            add_candidate(
                &mut self.candidates,
                candidate_from_document(document),
                crate::model::Mode::GraphPpr,
                *score,
                id,
            );
        }
        let candidate_count = output.ranking.len();
        self.ranking
            .push((crate::model::Mode::GraphPpr, output.ranking));
        let (status, coverage, reason) = if output.truncated {
            let detail = "graph-ppr hit max_pushes bound before convergence";
            self.limit(crate::model::Execution::Partial, detail);
            (
                crate::model::ModeStatus::Partial,
                crate::model::IndexCoverage::incomplete(
                    index.coverage.documents_indexed,
                    index.coverage.documents_skipped,
                    detail,
                ),
                Some(detail.to_owned()),
            )
        } else {
            (crate::model::ModeStatus::Used, index.coverage.clone(), None)
        };
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::GraphPpr,
            status,
            index_version: Some(crate::ppr::GRAPH_INDEX_VERSION.to_owned()),
            revision: Some(index.revision),
            coverage,
            candidates: candidate_count,
            relation_exhaustive: None,
            reason,
            structured_work: Some(output.work),
            semantic_observation: None,
        });
        Ok(())
    }

    fn record_semantic_failure(
        &mut self,
        served_revision: mneme_core::WorkspaceRevisionId,
        status: crate::model::ModeStatus,
        reason: &str,
    ) {
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Semantic,
            status,
            index_version: None,
            revision: Some(served_revision),
            coverage: crate::model::IndexCoverage::incomplete(0, 0, reason.to_owned()),
            candidates: 0,
            relation_exhaustive: None,
            reason: Some(reason.to_owned()),
            structured_work: None,
            semantic_observation: None,
        });
        self.limit(crate::model::Execution::Partial, reason);
    }

    fn structured_build_failed(
        &mut self,
        request: &crate::model::Request,
        served_revision: mneme_core::WorkspaceRevisionId,
        structured: &crate::model::StructuredRequest,
        error: mneme_datalog::Error,
    ) {
        let reason = error.to_string();
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Structured,
            status: crate::model::ModeStatus::Failed,
            index_version: Some(bundle_version(&structured.bundle)),
            revision: Some(served_revision),
            coverage: crate::model::IndexCoverage::incomplete(0, 0, reason.clone()),
            candidates: 0,
            relation_exhaustive: None,
            reason: Some(reason),
            structured_work: None,
            semantic_observation: None,
        });
        self.limit(
            failure_execution(request.allow_partial),
            &format!("structured mode failed: {error}"),
        );
    }

    fn structured_query_failed(
        &mut self,
        request: &crate::model::Request,
        served_revision: mneme_core::WorkspaceRevisionId,
        build: &mneme_datalog::Build,
        error: mneme_datalog::Error,
    ) {
        let reason = error.to_string();
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Structured,
            status: crate::model::ModeStatus::Failed,
            index_version: Some(datalog_version(build)),
            revision: Some(served_revision),
            coverage: crate::model::IndexCoverage::incomplete(0, 0, reason.clone()),
            candidates: 0,
            relation_exhaustive: None,
            reason: Some(reason),
            structured_work: Some(build.work()),
            semantic_observation: None,
        });
        self.limit(
            failure_execution(request.allow_partial),
            &format!("structured query failed: {error}"),
        );
    }

    fn add_structured_rows(
        &mut self,
        request: &crate::model::Request,
        served_revision: mneme_core::WorkspaceRevisionId,
        build: &mneme_datalog::Build,
        rows: mneme_datalog::QueryResult,
    ) {
        let coverage = structured_coverage(build, &rows);
        let mut structured_ranking = Vec::with_capacity(rows.rows.len());
        for row in &rows.rows {
            let id = structured_id(&rows.relation, &row.values);
            let candidate = structured_candidate(&rows.relation, row, id.clone());
            add_candidate(
                &mut self.candidates,
                candidate,
                crate::model::Mode::Structured,
                1.0,
                &id,
            );
            structured_ranking.push((id, 1.0));
        }
        self.ranking
            .push((crate::model::Mode::Structured, structured_ranking));
        let status = structured_mode_status(rows.status);
        match status {
            crate::model::ModeStatus::Used => {}
            crate::model::ModeStatus::Partial => self.limit(
                crate::model::Execution::Partial,
                "structured mode reported incomplete declared coverage",
            ),
            crate::model::ModeStatus::TimedOut => self.limit(
                crate::model::Execution::Timeout,
                "structured mode timed out",
            ),
            crate::model::ModeStatus::Omitted => self.limit(
                crate::model::Execution::Cancelled,
                "structured mode was cancelled",
            ),
            crate::model::ModeStatus::Unavailable => self.limit(
                failure_execution(request.allow_partial),
                "structured mode was unavailable",
            ),
            crate::model::ModeStatus::Failed => self.limit(
                failure_execution(request.allow_partial),
                "structured mode failed",
            ),
        }
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Structured,
            status,
            index_version: Some(datalog_version(build)),
            revision: Some(served_revision),
            coverage,
            candidates: rows.rows.len(),
            relation_exhaustive: Some(rows.exhaustive),
            reason: rows.reason.clone(),
            structured_work: Some(build.work()),
            semantic_observation: None,
        });
    }

    fn add_hydrated_structured_rows(
        &mut self,
        context: HydratedStructuredContext<'_>,
    ) -> AttemptResult<()> {
        let HydratedStructuredContext {
            index,
            view,
            request,
            query_plan,
            served_revision,
            build,
            rows,
            nearest_rows,
            budget,
        } = context;
        let index = index.ok_or_else(|| {
            crate::failure::QueryError::InvalidRequest(
                "hydrated structured index was not built".to_owned(),
            )
        })?;
        let hydrated_ranking =
            crate::expansion::hydrate::hydrate_rows(crate::expansion::hydrate::HydrateInputs {
                index,
                view,
                request,
                query_plan,
                rows: &rows,
                nearest_rows: nearest_rows.as_ref(),
                budget,
            })?;
        for (id, score) in &hydrated_ranking {
            budget.charge(1)?;
            let Some(document) = index.document(id) else {
                continue;
            };
            add_candidate(
                &mut self.candidates,
                candidate_from_document(document),
                crate::model::Mode::Structured,
                *score,
                id,
            );
        }
        let candidate_count = hydrated_ranking.len();
        self.ranking
            .push((crate::model::Mode::Structured, hydrated_ranking));
        let dl_coverage = structured_coverage(build, &rows);
        let nearest_incomplete_reason = nearest_rows.as_ref().and_then(|nearest| {
            if nearest.truncated {
                Some("structured nearest expansion hit its row cap".to_owned())
            } else if nearest.status != mneme_datalog::ExecutionStatus::Complete {
                Some(format!(
                    "structured nearest expansion finished with {:?}",
                    nearest.status
                ))
            } else {
                None
            }
        });
        let mut status = structured_mode_status(rows.status);
        if let Some(nearest) = &nearest_rows {
            let nearest_status = structured_mode_status(nearest.status);
            if mode_status_severity(nearest_status) > mode_status_severity(status) {
                status = nearest_status;
            }
        }
        let is_datalog_incomplete =
            rows.truncated || nearest_incomplete_reason.is_some() || !dl_coverage.complete;
        if status == crate::model::ModeStatus::Used && is_datalog_incomplete {
            status = crate::model::ModeStatus::Partial;
        }
        let coverage = combine_hydrated_coverage(
            &dl_coverage,
            nearest_incomplete_reason.as_deref(),
            &index.coverage,
            candidate_count,
        );
        match status {
            crate::model::ModeStatus::Used => {}
            crate::model::ModeStatus::Partial => self.limit(
                crate::model::Execution::Partial,
                coverage
                    .reason
                    .as_deref()
                    .unwrap_or("structured mode reported incomplete declared coverage"),
            ),
            crate::model::ModeStatus::TimedOut => self.limit(
                crate::model::Execution::Timeout,
                "structured mode timed out",
            ),
            crate::model::ModeStatus::Omitted => self.limit(
                crate::model::Execution::Cancelled,
                "structured mode was cancelled",
            ),
            crate::model::ModeStatus::Unavailable => self.limit(
                failure_execution(request.allow_partial),
                "structured mode was unavailable",
            ),
            crate::model::ModeStatus::Failed => self.limit(
                failure_execution(request.allow_partial),
                "structured mode failed",
            ),
        }
        let reason = rows
            .reason
            .clone()
            .or_else(|| nearest_incomplete_reason.clone())
            .or_else(|| {
                (!dl_coverage.complete)
                    .then(|| dl_coverage.reason.clone())
                    .flatten()
            });
        self.mode_reports.push(crate::model::ModeReport {
            mode: crate::model::Mode::Structured,
            status,
            index_version: Some(datalog_version(build)),
            revision: Some(served_revision),
            coverage,
            candidates: candidate_count,
            relation_exhaustive: None,
            reason,
            structured_work: Some(build.work()),
            semantic_observation: None,
        });
        Ok(())
    }
}

const fn mode_status_severity(status: crate::model::ModeStatus) -> u8 {
    match status {
        crate::model::ModeStatus::Used => 0,
        crate::model::ModeStatus::Partial => 1,
        crate::model::ModeStatus::TimedOut => 2,
        crate::model::ModeStatus::Unavailable => 3,
        crate::model::ModeStatus::Failed => 4,
        crate::model::ModeStatus::Omitted => 5,
    }
}

fn combine_hydrated_coverage(
    datalog: &crate::model::IndexCoverage,
    nearest_reason: Option<&str>,
    index: &crate::model::IndexCoverage,
    candidates: usize,
) -> crate::model::IndexCoverage {
    if datalog.complete && nearest_reason.is_none() && index.complete {
        return crate::model::IndexCoverage::complete(candidates);
    }
    let mut reasons = Vec::new();
    if let Some(reason) = &datalog.reason {
        reasons.push(reason.clone());
    }
    if let Some(reason) = nearest_reason {
        reasons.push(reason.to_owned());
    }
    if let Some(reason) = &index.reason {
        reasons.push(reason.clone());
    }
    crate::model::IndexCoverage::incomplete(
        candidates,
        index.documents_skipped,
        if reasons.is_empty() {
            "hydrated structured coverage is incomplete".to_owned()
        } else {
            reasons.join("; ")
        },
    )
}

fn structured_candidate(
    predicate: &str,
    row: &mneme_datalog::QueryRow,
    id: String,
) -> crate::model::Candidate {
    let body = format!(
        "{} {}",
        predicate,
        row.values
            .iter()
            .map(mneme_core::text::render)
            .collect::<Vec<_>>()
            .join(" ")
    );
    let roots = row
        .supports
        .iter()
        .flat_map(|support| support.sources.iter().copied())
        .collect::<std::collections::BTreeSet<_>>();
    crate::model::Candidate {
        id,
        content_kind: crate::model::ContentKind::StructuredRow,
        text: body,
        text_truncated: false,
        source: None,
        source_revision: None,
        span: None,
        field_path: format!("structured.{predicate}"),
        assertion: None,
        episode: None,
        entity: None,
        claim_status: None,
        quote: false,
        media_locations: Vec::new(),
        evidence: Vec::new(),
        derivations: row.supports.clone(),
        ancestry_roots: roots,
        // A row whose support set was cut by the support bound rests on
        // unrecorded roots, so it never counts as independent support.
        independent_support: !row.support_truncated,
        support_limited: row.support_truncated,
        origins: std::collections::BTreeSet::new(),
        score: 0.0,
        score_components: std::collections::BTreeMap::new(),
    }
}

fn structured_mode_status(status: mneme_datalog::ExecutionStatus) -> crate::model::ModeStatus {
    match status {
        mneme_datalog::ExecutionStatus::Complete => crate::model::ModeStatus::Used,
        mneme_datalog::ExecutionStatus::Partial => crate::model::ModeStatus::Partial,
        mneme_datalog::ExecutionStatus::Timeout => crate::model::ModeStatus::TimedOut,
        mneme_datalog::ExecutionStatus::Cancelled => crate::model::ModeStatus::Omitted,
        mneme_datalog::ExecutionStatus::Failed => crate::model::ModeStatus::Failed,
    }
}

struct Packed {
    returned: Vec<crate::model::Candidate>,
    omissions: Vec<crate::model::Omission>,
    truncated: bool,
}

struct CompletionContext<'a> {
    request: &'a crate::model::Request,
    budget: &'a mut WorkBudget,
    served_revision: mneme_core::WorkspaceRevisionId,
    current_revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    query_budget: &'a crate::budget::QueryBudgetMetadata,
    temporal_plan: &'a crate::temporal::TemporalPlan,
    shard: Option<&'a crate::shards::ShardDiagnostics>,
    rerank: Option<&'a crate::rerank::RerankDiagnostics>,
}

fn finish_response(
    context: CompletionContext<'_>,
    progress: Progress,
    mut packed: Packed,
) -> crate::model::Response {
    let CompletionContext {
        request,
        budget,
        served_revision,
        current_revision,
        generation,
        query_budget,
        temporal_plan,
        shard,
        rerank,
    } = context;
    let mut execution = progress.execution;
    let Progress {
        mode_reports,
        mut reasons,
        ..
    } = progress;
    if let Err(stop) = budget.check() {
        note(&mut execution, &mut reasons, stop.outcome(), stop.reason());
        if stop.outcome() == crate::model::Execution::Cancelled {
            packed.returned.clear();
            packed.omissions.clear();
        }
    }
    let facts = answer_facts(request, &mode_reports, &packed, execution);
    let is_exhaustive = mneme_kernel::completeness::answer_complete(&facts);
    let is_absence_established = mneme_kernel::completeness::absence_established(&facts);
    let budget_report = budget_use(SpentAmounts {
        request,
        returned: &packed.returned,
        elapsed_ms: budget.elapsed_ms(),
        work_used: budget.work_used(),
    });
    let mut index_versions = mode_reports
        .iter()
        .filter_map(|report| match (&report.index_version, report.status) {
            (Some(version), crate::model::ModeStatus::Used | crate::model::ModeStatus::Partial) => {
                Some((report.mode.name().to_owned(), version.clone()))
            }
            _ => None,
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    if query_budget.truncated {
        index_versions.insert("query-budget".to_owned(), query_budget.diagnostic_value());
    }
    if temporal_plan.is_active() {
        index_versions.insert(
            "temporal-index".to_owned(),
            crate::temporal::TEMPORAL_INDEX_VERSION.to_owned(),
        );
        index_versions.insert(
            "temporal-planner".to_owned(),
            temporal_plan.explanation.clone(),
        );
    }
    if let Some(shard_diag) = shard {
        index_versions.insert(
            "vector-shard".to_owned(),
            format!(
                "{}:{}:rescore-{}",
                crate::shards::VECTOR_SHARD_INDEX_VERSION,
                shard_diag.quantization.name(),
                shard_diag.rescore_top_m
            ),
        );
    }
    if let Some(rerank_diag) = rerank {
        index_versions.insert(
            "reranker".to_owned(),
            format!(
                "{}:{}:{}:{}",
                crate::rerank::RERANKER_CONTRACT_VERSION,
                rerank_diag.identity.model_id,
                rerank_diag.identity_digest,
                rerank_diag.status.name()
            ),
        );
    }
    crate::model::Response {
        context: crate::model::Context {
            schema_version: crate::INDEX_SCHEMA_VERSION,
            scope: request.scope.clone(),
            requested_revision: request.revision,
            served_revision,
            current_revision,
            stale: served_revision != current_revision,
            eligibility_generation: generation,
            temporal: request.temporal,
            at: request.at,
            index_versions,
            fusion_policy: FUSION_POLICY_VERSION.to_owned(),
        },
        status: execution,
        modes: mode_reports,
        candidates: packed.returned,
        exhaustive: is_exhaustive,
        absence_established: is_absence_established,
        truncated: packed.truncated || !packed.omissions.is_empty(),
        budget: budget_report,
        omissions: packed.omissions,
        reason: if reasons.is_empty() {
            Some("ranked recall is non-exhaustive; omissions are not absence".to_owned())
        } else {
            Some(reasons.join("; "))
        },
        boundary: crate::model::DataBoundary::default(),
    }
}

/// The completeness facts of this answer, as the kernel sees them.
fn answer_facts(
    request: &crate::model::Request,
    mode_reports: &[crate::model::ModeReport],
    packed: &Packed,
    execution: crate::model::Execution,
) -> mneme_kernel::completeness::AnswerFacts {
    let mut coverage: Option<mneme_kernel::completeness::Coverage> = None;
    let mut is_ranked = request.calibration.is_some();
    let mut is_structured_exhaustive = false;
    for report in mode_reports {
        let level = if report.coverage.complete {
            mneme_kernel::completeness::Coverage::Complete
        } else {
            mneme_kernel::completeness::Coverage::Incomplete
        };
        coverage = Some(match coverage {
            None => level,
            Some(existing) => mneme_kernel::completeness::combine_coverage(existing, level),
        });
        let is_contributing = report.candidates > 0
            && matches!(
                report.status,
                crate::model::ModeStatus::Used | crate::model::ModeStatus::Partial
            );
        let is_ranked_mode = matches!(
            report.mode,
            crate::model::Mode::Lexical
                | crate::model::Mode::Vector
                | crate::model::Mode::Semantic
                | crate::model::Mode::GraphPpr
        );
        if is_contributing && is_ranked_mode {
            is_ranked = true;
        }
        if is_contributing
            && report.mode == crate::model::Mode::Structured
            && report.relation_exhaustive == Some(true)
        {
            is_structured_exhaustive = true;
        }
    }
    // A candidate vector cannot be longer than `usize::MAX`, which fits `u64` on
    // every supported target; the clamp only keeps the conversion total, and a
    // saturated count still reports the answer as non-empty.
    let (rows, is_row_count_exact) = match u64::try_from(packed.returned.len()) {
        Ok(rows) => (rows, true),
        Err(_) => (u64::MAX, false),
    };
    mneme_kernel::completeness::AnswerFacts {
        rows,
        // A ranked top-k answer scans a relevance ordering, never a whole
        // extent; only an exhaustive structured relation can be complete.
        exhaustive: is_structured_exhaustive && !is_ranked && is_row_count_exact,
        coverage: coverage.unwrap_or(mneme_kernel::completeness::Coverage::Unknown),
        limit_reached: packed.truncated
            || !packed.omissions.is_empty()
            || execution != crate::model::Execution::Complete,
        // An invalid declaration already makes the structured coverage
        // incomplete, so completeness has no second route to `true`.
        declaration_valid: true,
        // The barrier was rechecked immediately before this response.
        generation_current: true,
    }
}

fn validate(request: &crate::model::Request) -> crate::failure::Result<()> {
    if request.actor.trim().is_empty() {
        return Err(crate::failure::QueryError::InvalidRequest(
            "actor must not be empty".to_owned(),
        ));
    }
    if request.modes.is_empty() {
        return Err(crate::failure::QueryError::InvalidRequest(
            "at least one recall mode is required".to_owned(),
        ));
    }
    if request.structured.is_some() && !request.modes.contains(&crate::model::Mode::Structured) {
        return Err(crate::failure::QueryError::InvalidRequest(
            "a structured request requires the structured mode".to_owned(),
        ));
    }
    if let Some(structured) = &request.structured
        && structured.hydrate_citable
        && (structured.bundle.id != crate::expansion::PROFILE_ID
            || structured.query.predicate != crate::expansion::OUTPUT_PREDICATE)
    {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "hydrated structured recall requires expansion bundle {:?} querying {:?}",
            crate::expansion::PROFILE_ID,
            crate::expansion::OUTPUT_PREDICATE
        )));
    }
    if request.max_items == 0 {
        return Err(crate::failure::QueryError::InvalidRequest(
            "max_items must be greater than zero".to_owned(),
        ));
    }
    if request.max_context_bytes < MIN_ITEM_BYTES {
        return Err(crate::failure::QueryError::InvalidRequest(
            "max_context_bytes is too small for attribution".to_owned(),
        ));
    }
    if request.max_quote_bytes < MIN_ITEM_BYTES {
        return Err(crate::failure::QueryError::InvalidRequest(
            "max_quote_bytes is too small for an attributed excerpt".to_owned(),
        ));
    }
    if reported_amount(request.query.len() as u128) > crate::budget::HARD_MAX_QUERY_BYTES {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "query exceeds hard {}-byte ceiling",
            crate::budget::HARD_MAX_QUERY_BYTES
        )));
    }
    if let Some(config) = &request.graph_ppr {
        if !request.modes.contains(&crate::model::Mode::GraphPpr) {
            return Err(crate::failure::QueryError::InvalidRequest(
                "a graph-ppr configuration requires the graph-ppr mode".to_owned(),
            ));
        }
        crate::ppr::validate(config)?;
    }
    if let Some(calibration) = &request.calibration {
        validate_calibration(calibration)?;
    }
    Ok(())
}

fn validate_calibration(
    calibration: &crate::model::CalibrationConfig,
) -> crate::failure::Result<()> {
    if calibration.profile_digest.trim().is_empty() {
        return Err(crate::failure::QueryError::InvalidRequest(
            "calibration profile_digest must not be empty".to_owned(),
        ));
    }
    if !calibration.lambda_hat.is_finite()
        || calibration.lambda_hat < 0.0
        || calibration.lambda_hat > 1.0
    {
        return Err(crate::failure::QueryError::InvalidRequest(
            "calibration lambda_hat must be finite and in [0.0, 1.0]".to_owned(),
        ));
    }
    if !calibration.alpha.is_finite() || calibration.alpha <= 0.0 || calibration.alpha > 1.0 {
        return Err(crate::failure::QueryError::InvalidRequest(
            "calibration alpha must be finite and in (0.0, 1.0]".to_owned(),
        ));
    }
    Ok(())
}

/// Everything a stopped attempt reports about the request it served.
struct StoppedContext<'a> {
    request: &'a crate::model::Request,
    budget: &'a WorkBudget,
    generation: u64,
    current_revision: mneme_core::WorkspaceRevisionId,
    served_revision: mneme_core::WorkspaceRevisionId,
}

fn stopped_response(context: StoppedContext<'_>, stop: Stop) -> crate::model::Response {
    let StoppedContext {
        request,
        budget,
        generation,
        current_revision,
        served_revision,
    } = context;
    crate::model::Response {
        context: crate::model::Context {
            schema_version: crate::INDEX_SCHEMA_VERSION,
            scope: request.scope.clone(),
            requested_revision: request.revision,
            served_revision,
            current_revision,
            stale: served_revision != current_revision,
            eligibility_generation: generation,
            temporal: request.temporal,
            at: request.at,
            index_versions: std::collections::BTreeMap::new(),
            fusion_policy: FUSION_POLICY_VERSION.to_owned(),
        },
        status: stop.outcome(),
        modes: request
            .modes
            .iter()
            .map(|mode| stopped_mode(*mode, stop))
            .collect(),
        candidates: Vec::new(),
        exhaustive: false,
        absence_established: false,
        truncated: false,
        budget: budget_use(SpentAmounts {
            request,
            returned: &[],
            elapsed_ms: budget.elapsed_ms(),
            work_used: budget.work_used(),
        }),
        omissions: Vec::new(),
        reason: Some(stop.reason().to_owned()),
        boundary: crate::model::DataBoundary::default(),
    }
}

/// Report a requested mode that a stopped attempt could not finish.
///
/// A stopped attempt returns no candidates, so no mode contributed. Each
/// requested mode is still named with the stop that prevented it, so the
/// response never leaves a missing mode undisclosed.
fn stopped_mode(mode: crate::model::Mode, stop: Stop) -> crate::model::ModeReport {
    crate::model::ModeReport {
        mode,
        status: stop.mode_status(),
        index_version: None,
        revision: None,
        coverage: crate::model::IndexCoverage::incomplete(0, 0, stop.reason().to_owned()),
        candidates: 0,
        relation_exhaustive: None,
        reason: Some(stop.reason().to_owned()),
        structured_work: None,
        semantic_observation: None,
    }
}

fn lexical_fence_for(
    key: &IndexKey,
    served: &crate::engine::reuse::Served,
) -> crate::lexical_disk::LexicalFence {
    let temporal_mode = match key.temporal {
        crate::model::TemporalMode::Current => 0,
        crate::model::TemporalMode::Historical => 1,
        crate::model::TemporalMode::Inspection => 2,
    };
    crate::lexical_disk::LexicalFence {
        scope: key.scope.clone(),
        revision: key.revision,
        eligibility_generation: key.generation,
        key_tree_stamp: served.custody.custody_digest(&served.keys),
        analyzer_version: crate::lookup::LEXICAL_INDEX_VERSION.to_owned(),
        language_hint: key.language_hint.clone(),
        temporal_mode,
        at_nanos: i128::from(key.at.nanos()),
        include_disputed: key.include_disputed,
        include_hypothetical: key.include_hypothetical,
        access_digest: crate::lexical_disk::authorization_digest(&key.authorized),
    }
}

pub(crate) fn lexical_rank_planned(
    index: &crate::model::CachedIndex,
    query_plan: &QueryPlanContext<'_>,
    budget: &mut WorkBudget,
) -> AttemptResult<Vec<(String, f64)>> {
    lexical_rank_planned_with_stats(index, index.documents.len().max(64), query_plan, budget)
        .map(|(entries, _)| entries)
}

type LexicalRankOutput = (
    Vec<(String, f64)>,
    Option<crate::lexical_disk::WandQueryStats>,
);

fn lexical_rank_planned_with_stats(
    index: &crate::model::CachedIndex,
    max_items: usize,
    query_plan: &QueryPlanContext<'_>,
    budget: &mut WorkBudget,
) -> AttemptResult<LexicalRankOutput> {
    let query_terms_vec = crate::lookup::lexical_terms_with_language(
        query_plan.effective_query,
        query_plan.language_hint,
    );
    let query_terms: std::collections::BTreeSet<String> = query_terms_vec.into_iter().collect();
    if query_terms.is_empty() {
        return temporal_only_rank(index, query_plan, budget).map(|entries| (entries, None));
    }
    let query_lower = query_plan.effective_query.to_lowercase();

    // Fast path: Block-Max WAND over the mounted custody-fenced segmented BM25F disk index.
    if query_plan.lexical_version == crate::model::LexicalVersion::Bm25fV3
        && let Some(disk_idx) = index.disk_lexical.as_ref()
    {
        let allowed_ids: Option<std::collections::BTreeSet<&str>> =
            query_plan.allowed_docs.map(|allowed| {
                allowed
                    .iter()
                    .filter_map(|doc_idx| index.documents.get(*doc_idx).map(|doc| doc.id.as_str()))
                    .collect()
            });
        // Keep exact full-match cardinality on small corpora (<= 256 docs) and
        // engage Block-Max WAND top-K pruning on larger corpora.
        let top_k = if index.documents.len() <= 256 {
            index.documents.len()
        } else {
            max_items.saturating_mul(16).max(256)
        };
        let term_list: Vec<String> = query_terms.into_iter().collect();
        let (hits, stats) = disk_idx.search_bm25f_wand(&term_list, top_k, allowed_ids.as_ref());
        budget.charge(stats.docs_scored.max(1))?;
        let mut entries: Vec<(String, f64)> = hits
            .into_iter()
            .map(|hit| {
                let is_phrase = !query_lower.is_empty()
                    && index
                        .document(&hit.doc_id)
                        .is_some_and(|doc| doc.normalized.contains(&query_lower));
                let score = hit.score + if is_phrase { 1.0 } else { 0.0 };
                (hit.doc_id, score)
            })
            .collect();
        sort_rank(&mut entries);
        return Ok((entries, Some(stats)));
    }

    let weights: Vec<(&str, f64)> = query_terms
        .iter()
        .map(|term| (term.as_str(), index.lexical.idf(term)))
        .collect();
    // The largest sum this query can reach, as every term's frequency grows
    // without bound; dividing by it keeps the weighted part below 1.
    let ceiling: f64 = weights
        .iter()
        .map(|(_, idf)| idf * (LEXICAL_K1 + 1.0))
        .sum();
    let capacity = query_plan
        .allowed_docs
        .map_or(index.documents.len(), <[usize]>::len);
    let mut entries = Vec::with_capacity(capacity);
    if let Some(allowed) = query_plan.allowed_docs {
        for doc_idx in allowed {
            let Some(document) = index.documents.get(*doc_idx) else {
                continue;
            };
            score_lexical_document(
                index,
                document,
                &weights,
                ceiling,
                &query_lower,
                query_plan.lexical_version,
                budget,
                &mut entries,
            )?;
        }
    } else {
        for document in &index.documents {
            score_lexical_document(
                index,
                document,
                &weights,
                ceiling,
                &query_lower,
                query_plan.lexical_version,
                budget,
                &mut entries,
            )?;
        }
    }
    sort_rank(&mut entries);
    Ok((entries, None))
}

#[allow(clippy::too_many_arguments)]
fn score_lexical_document(
    index: &crate::model::CachedIndex,
    document: &crate::model::IndexedDocument,
    weights: &[(&str, f64)],
    ceiling: f64,
    query_lower: &str,
    version: crate::model::LexicalVersion,
    budget: &mut WorkBudget,
    entries: &mut Vec<(String, f64)>,
) -> AttemptResult<()> {
    budget.charge(1)?;
    let weighted = match version {
        crate::model::LexicalVersion::Bm25V2 => bm25_v2(&index.lexical, document, weights),
        crate::model::LexicalVersion::Bm25fV3 => bm25f(&index.lexical, document, weights),
    };
    let Some(weighted) = weighted else {
        return Ok(());
    };
    let is_phrase = !query_lower.is_empty() && document.normalized.contains(query_lower);
    // A full-query phrase scores above every weighted sum, which is below 1.
    let score = weighted / ceiling + if is_phrase { 1.0 } else { 0.0 };
    entries.push((document.id.clone(), score));
    Ok(())
}

fn temporal_only_rank(
    index: &crate::model::CachedIndex,
    query_plan: &QueryPlanContext<'_>,
    budget: &mut WorkBudget,
) -> AttemptResult<Vec<(String, f64)>> {
    let (Some(allowed), Some((win_start, win_end))) = (
        query_plan.allowed_docs,
        query_plan.temporal_plan.anchor_window,
    ) else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::with_capacity(allowed.len());
    for doc_idx in allowed {
        budget.charge(1)?;
        let Some(document) = index.documents.get(*doc_idx) else {
            continue;
        };
        let prox = crate::temporal::temporal_proximity(
            &document.temporal,
            win_start,
            win_end,
            query_plan.temporal_plan.axis,
        );
        entries.push((document.id.clone(), prox.max(0.01)));
    }
    sort_rank(&mut entries);
    Ok(entries)
}

/// BM25F term-frequency saturation for lexical ranking.
const LEXICAL_K1: f64 = 1.2;
/// Flat BM25 length normalisation for `mneme-lexical-bm25-v2`.
const BM25_V2_B: f64 = 0.75;

/// Legacy flat single-field BM25 (`mneme-lexical-bm25-v2`) treating all fields
/// uniformly with `b = 0.75`.
fn bm25_v2(
    statistics: &crate::model::LexicalStatistics,
    document: &crate::model::IndexedDocument,
    weights: &[(&str, f64)],
) -> Option<f64> {
    let denominator = 1.0 - BM25_V2_B + BM25_V2_B * statistics.relative_total_length(document);
    let norm_denom = if denominator > 0.0 { denominator } else { 1.0 };
    let mut sum = 0.0;
    let mut is_matched = false;
    for (term, idf) in weights {
        let count = document.total_term_count(term);
        if count > 0 {
            let tf = f64::from(count);
            sum += idf * tf * (LEXICAL_K1 + 1.0) / (tf + LEXICAL_K1 * norm_denom);
            is_matched = true;
        }
    }
    is_matched.then_some(sum)
}

/// Pre-saturation BM25F sum of the query terms a document contains, or nothing
/// when it contains none of them.
///
/// Each typed field contributes length-normalised, boost-weighted term
/// frequency before saturation, preserving Robertson/Zaragoza/Taylor BM25F
/// non-linear diminishing returns across fields and matching single-field BM25
/// (`b = 0.75`) on plain-body documents.
fn bm25f(
    statistics: &crate::model::LexicalStatistics,
    document: &crate::model::IndexedDocument,
    weights: &[(&str, f64)],
) -> Option<f64> {
    let field_factors: [f64; crate::model::LEXICAL_FIELD_COUNT] = std::array::from_fn(|index| {
        let field = crate::model::LexicalField::ALL[index];
        let b = field.length_norm();
        let denominator = 1.0 - b + b * statistics.relative_field_length(document, field);
        if denominator > 0.0 {
            field.weight() / denominator
        } else {
            field.weight()
        }
    });
    let mut sum = 0.0;
    let mut is_matched = false;
    for (term, idf) in weights {
        let mut pseudo_tf = 0.0;
        for field in crate::model::LexicalField::ALL {
            let count = document.field_term_count(field, term);
            if count > 0 {
                pseudo_tf += f64::from(count) * field_factors[field.index()];
            }
        }
        if pseudo_tf > 0.0 {
            sum += idf * pseudo_tf * (LEXICAL_K1 + 1.0) / (pseudo_tf + LEXICAL_K1);
            is_matched = true;
        }
    }
    is_matched.then_some(sum)
}

fn vector_rank_planned(
    index: &crate::model::CachedIndex,
    query_plan: &QueryPlanContext<'_>,
    budget: &mut WorkBudget,
) -> AttemptResult<Vec<(String, f64)>> {
    let query_vector = crate::lookup::trigram_counts(&query_plan.effective_query.to_lowercase());
    if query_vector.is_empty() {
        return Ok(Vec::new());
    }
    let query_norm = query_vector
        .values()
        .map(|count| f64::from(*count) * f64::from(*count))
        .sum::<f64>()
        .sqrt();
    if query_norm == 0.0 {
        return Ok(Vec::new());
    }
    let capacity = query_plan
        .allowed_docs
        .map_or(index.documents.len(), <[usize]>::len);
    let mut entries = Vec::with_capacity(capacity);
    if let Some(allowed) = query_plan.allowed_docs {
        for doc_idx in allowed {
            let Some(document) = index.documents.get(*doc_idx) else {
                continue;
            };
            score_vector_document(document, &query_vector, query_norm, budget, &mut entries)?;
        }
    } else {
        for document in &index.documents {
            score_vector_document(document, &query_vector, query_norm, budget, &mut entries)?;
        }
    }
    sort_rank(&mut entries);
    Ok(entries)
}

fn score_vector_document(
    document: &crate::model::IndexedDocument,
    query_vector: &std::collections::BTreeMap<u64, u32>,
    query_norm: f64,
    budget: &mut WorkBudget,
    entries: &mut Vec<(String, f64)>,
) -> AttemptResult<()> {
    budget.charge(1)?;
    if document.trigram_norm == 0.0 {
        return Ok(());
    }
    let dot = query_vector
        .iter()
        .filter_map(|(hash, count)| {
            document
                .trigrams
                .get(hash)
                .map(|document_count| f64::from(*count) * f64::from(*document_count))
        })
        .sum::<f64>();
    if dot == 0.0 {
        return Ok(());
    }
    let score = dot / (query_norm * document.trigram_norm);
    entries.push((document.id.clone(), score));
    Ok(())
}

fn sort_rank(entries: &mut [(String, f64)]) {
    entries.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.0.cmp(&right.0))
    });
}

/// One candidate before packing. A quote's text is extracted only when the
/// candidate is actually packed, so a ranked document that is dropped by an
/// earlier limit never pays for an excerpt search.
fn candidate_from_document(document: &crate::model::IndexedDocument) -> crate::model::Candidate {
    let is_quote = document.kind == crate::model::ContentKind::SourceExcerpt;
    crate::model::Candidate {
        id: document.id.clone(),
        content_kind: document.kind,
        text: if is_quote {
            String::new()
        } else {
            document.text.clone()
        },
        text_truncated: false,
        source: document.source,
        source_revision: document.source_revision,
        span: if is_quote { None } else { document.span },
        field_path: document.field_path.clone(),
        assertion: document.assertion,
        episode: document.episode,
        entity: document.entity,
        claim_status: document.claim_status.clone(),
        quote: is_quote,
        media_locations: Vec::new(),
        evidence: document.evidence.clone(),
        derivations: Vec::new(),
        ancestry_roots: document.ancestry_roots.clone(),
        independent_support: true,
        // Only the claim support walk raises this; an entity, episode, source
        // or path document rests on the record it came from.
        support_limited: false,
        origins: std::collections::BTreeSet::new(),
        score: 0.0,
        score_components: std::collections::BTreeMap::new(),
    }
}

fn add_candidate(
    candidates: &mut std::collections::BTreeMap<String, crate::model::Candidate>,
    candidate: crate::model::Candidate,
    mode: crate::model::Mode,
    score: f64,
    id: &str,
) {
    let entry = candidates
        .entry(id.to_owned())
        .or_insert_with(|| candidate.clone());
    entry.origins.insert(mode);
    entry.score_components.insert(mode.name().to_owned(), score);
    if entry.evidence.is_empty() {
        entry.evidence = candidate.evidence;
    }
    if entry.derivations.is_empty() {
        entry.derivations = candidate.derivations;
    }
    if entry.ancestry_roots.is_empty() {
        entry.ancestry_roots = candidate.ancestry_roots;
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn fuse(
    candidates: std::collections::BTreeMap<String, crate::model::Candidate>,
    rankings: &[(crate::model::Mode, Vec<(String, f64)>)],
) -> Vec<crate::model::Candidate> {
    fuse_with_config(
        candidates,
        rankings,
        crate::model::HybridFusionConfig::default(),
    )
}

fn fuse_with_config(
    candidates: std::collections::BTreeMap<String, crate::model::Candidate>,
    rankings: &[(crate::model::Mode, Vec<(String, f64)>)],
    config: crate::model::HybridFusionConfig,
) -> Vec<crate::model::Candidate> {
    let mut fused = candidates;
    let has_lexical_ranking = rankings
        .iter()
        .any(|(mode, ranking)| *mode == crate::model::Mode::Lexical && !ranking.is_empty());
    let has_semantic_ranking = rankings
        .iter()
        .any(|(mode, ranking)| *mode == crate::model::Mode::Semantic && !ranking.is_empty());
    let scale = f64::from(crate::model::FUSION_WEIGHT_SCALE_PPM);
    for (mode, ranking) in rankings {
        let weight = match mode {
            crate::model::Mode::Vector => {
                if has_semantic_ranking && config.suppress_trigram_with_semantic {
                    0.0
                } else if has_lexical_ranking {
                    VECTOR_RRF_WEIGHT_WITH_LEXICAL
                } else {
                    1.0
                }
            }
            crate::model::Mode::Semantic => {
                (f64::from(config.semantic_rrf_weight_ppm) / scale) * SEMANTIC_RRF_WEIGHT
            }
            crate::model::Mode::Lexical => f64::from(config.lexical_rrf_weight_ppm) / scale,
            crate::model::Mode::Structured | crate::model::Mode::GraphPpr => 1.0,
        };
        for (rank, (id, _raw)) in ranking.iter().enumerate() {
            if let Some(candidate) = fused.get_mut(id) {
                let contribution = weight / (RRF_K + rank as f64 + 1.0);
                candidate.score += contribution;
                candidate
                    .score_components
                    .insert(format!("rrf-{}", mode.name()), contribution);
            }
        }
    }
    if config.lexical_convex_weight_ppm > 0 || config.semantic_convex_weight_ppm > 0 {
        let w_lex = f64::from(config.lexical_convex_weight_ppm) / scale;
        let w_sem = f64::from(config.semantic_convex_weight_ppm) / scale;
        let rrf_unit = 1.0 / (RRF_K + 1.0);
        for candidate in fused.values_mut() {
            let lex_norm = pre_rrf_normalized_score(candidate, Some(crate::model::Mode::Lexical));
            let sem_norm = pre_rrf_normalized_score(candidate, Some(crate::model::Mode::Semantic));
            let blend = (w_lex * lex_norm + w_sem * sem_norm) * rrf_unit;
            if blend > 0.0 {
                candidate.score += blend;
                candidate
                    .score_components
                    .insert("convex-hybrid".to_owned(), blend);
            }
        }
    }
    let mut values = fused.into_values().collect::<Vec<_>>();
    values.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.id.cmp(&right.id))
    });
    values
}

/// Conformal omission reason recorded for candidates below `1.0 - lambda_hat`.
const BELOW_CONFORMAL_THRESHOLD: &str = "below-conformal-threshold";

/// Filter candidates whose pre-RRF normalized score falls strictly below
/// `1.0 - lambda_hat`, returning surviving candidates and recorded omissions.
fn apply_conformal_filter(
    candidates: Vec<crate::model::Candidate>,
    calibration: Option<&crate::model::CalibrationConfig>,
) -> (Vec<crate::model::Candidate>, Vec<crate::model::Omission>) {
    let Some(calibration) = calibration else {
        return (candidates, Vec::new());
    };
    let threshold = calibration.score_threshold();
    let mut kept = Vec::with_capacity(candidates.len());
    let mut omissions = Vec::new();
    for candidate in candidates {
        let score = pre_rrf_normalized_score(&candidate, calibration.score_mode);
        if score < threshold {
            push_conformal_omission(&mut omissions, candidate.id);
        } else {
            kept.push(candidate);
        }
    }
    (kept, omissions)
}

fn push_conformal_omission(omissions: &mut Vec<crate::model::Omission>, candidate: String) {
    omissions.push(crate::model::Omission {
        candidate,
        reason: BELOW_CONFORMAL_THRESHOLD.to_owned(),
    });
}

/// Extract a candidate's pre-RRF normalized score in `[0.0, 1.0]`.
///
/// Never reads post-RRF `rrf-*` rank reciprocals.
pub fn pre_rrf_normalized_score(
    candidate: &crate::model::Candidate,
    score_mode: Option<crate::model::Mode>,
) -> f64 {
    if let Some(mode) = score_mode {
        return candidate
            .score_components
            .get(mode.name())
            .copied()
            .map(clamp_unit_score)
            .unwrap_or(0.0);
    }
    const RANKED_MODES: [crate::model::Mode; 4] = [
        crate::model::Mode::Lexical,
        crate::model::Mode::Vector,
        crate::model::Mode::Semantic,
        crate::model::Mode::GraphPpr,
    ];
    let mut best = 0.0_f64;
    for mode in RANKED_MODES {
        if let Some(raw) = candidate.score_components.get(mode.name()).copied() {
            best = best.max(clamp_unit_score(raw));
        }
    }
    best
}

fn clamp_unit_score(raw: f64) -> f64 {
    if !raw.is_finite() || raw <= 0.0 {
        return 0.0;
    }
    raw.min(1.0)
}

/// Fill in the support ancestry and limitation of every ranked claim.
///
/// One bounded, memoized walk per claim replaces a traversal of the whole
/// index, and it only runs for claims the query actually matched. The walk is
/// the memory engine's, so a citation whose declared ancestry could not be
/// resolved is reported as ineligible and incomplete here; it is never read as
/// an independent observation and never falls back to the source it restates.
fn enrich_claims(
    candidates: &mut [crate::model::Candidate],
    view: &mneme_memory::View,
    budget: &mut WorkBudget,
    reasons: &mut Vec<String>,
) -> AttemptResult<()> {
    for candidate in candidates.iter_mut() {
        if candidate.content_kind != crate::model::ContentKind::Claim {
            continue;
        }
        let Some(assertion) = candidate.assertion else {
            continue;
        };
        budget.charge(1)?;
        let explained = view.explain(
            assertion,
            mneme_memory::Policy {
                max_explanation_nodes: EXPLANATION_NODES,
                max_excerpt_bytes: 0,
            },
        );
        let Ok(explanation) = explained else {
            candidate.ancestry_roots.clear();
            mark_support_limited(candidate, reasons, SUPPORT_UNRESOLVED);
            continue;
        };
        fill_evidence(candidate, &explanation.evidence);
        let is_limited = explanation.truncated || has_ineligible_support(candidate);
        candidate.ancestry_roots = explanation.corroboration.roots;
        if is_limited {
            mark_support_limited(candidate, reasons, SUPPORT_LIMITED);
        }
    }
    Ok(())
}

/// Copy the memory engine's per-citation facts onto the candidate.
///
/// An explanation entry that is inaccessible carries withheld identities, so it
/// matches nothing and its citation keeps the fail-closed index defaults.
fn fill_evidence(
    candidate: &mut crate::model::Candidate,
    explained: &[mneme_memory::EvidenceExplanation],
) {
    for item in explained {
        if item.inaccessible {
            continue;
        }
        let Some(entry) = candidate
            .evidence
            .iter_mut()
            .find(|entry| entry.evidence == item.evidence)
        else {
            continue;
        };
        entry.eligible = item.eligible;
        entry.withdrawn = item.withdrawn;
        entry.ancestry_roots = item.ancestry_roots.clone();
    }
}

/// Whether any supporting citation is ineligible for current support.
fn has_ineligible_support(candidate: &crate::model::Candidate) -> bool {
    candidate.evidence.iter().any(|entry| {
        matches!(entry.relation, mneme_memory::SupportRelation::Supports) && !entry.eligible
    })
}

/// Mark a candidate's support as incomplete, which forbids any independence
/// claim and discloses the limitation once in the response.
fn mark_support_limited(
    candidate: &mut crate::model::Candidate,
    reasons: &mut Vec<String>,
    reason: &str,
) {
    candidate.support_limited = true;
    candidate.independent_support = false;
    push_reason(reasons, reason);
}

/// The candidates one packing pass walks, and the state it charges and records.
struct PackInputs<'a> {
    candidates: Vec<crate::model::Candidate>,
    index: Option<&'a crate::model::CachedIndex>,
    request: &'a crate::model::Request,
    excerpt_query: &'a str,
    budget: &'a mut WorkBudget,
    execution: &'a mut crate::model::Execution,
    reasons: &'a mut Vec<String>,
}

fn pack(inputs: PackInputs<'_>) -> Packed {
    let PackInputs {
        candidates,
        index,
        request,
        excerpt_query,
        budget,
        execution,
        reasons,
    } = inputs;
    let ordered = order_by_independence(candidates);
    let mut packed = PackedCandidates {
        returned: Vec::with_capacity(ordered.len().min(request.max_items)),
        omissions: Vec::with_capacity(ordered.len()),
        is_truncated: false,
        remaining: request.max_context_bytes,
    };
    {
        let mut context = CandidatePackingContext {
            request,
            excerpt_query,
            index,
            budget,
            packed: &mut packed,
            execution,
            reasons,
        };
        for candidate in ordered {
            pack_candidate(candidate, &mut context);
        }
    }
    Packed {
        returned: packed.returned,
        omissions: packed.omissions,
        truncated: packed.is_truncated,
    }
}

struct PackedCandidates {
    returned: Vec<crate::model::Candidate>,
    omissions: Vec<crate::model::Omission>,
    is_truncated: bool,
    remaining: usize,
}

fn order_by_independence(values: Vec<crate::model::Candidate>) -> Vec<crate::model::Candidate> {
    let mut ordered = Vec::with_capacity(values.len());
    let mut duplicates = Vec::with_capacity(values.len());
    let mut seen_roots = std::collections::BTreeSet::new();
    for candidate in values {
        if candidate.ancestry_roots.is_empty() {
            // An empty root set is only an independent observation when the
            // support set is known to be complete: a citation whose declared
            // ancestry could not be resolved contributes no root, and reading
            // that absence as independence would count it as support.
            let mut candidate = candidate;
            if candidate.support_limited {
                candidate.independent_support = false;
            }
            ordered.push(candidate);
        } else if candidate
            .ancestry_roots
            .iter()
            .any(|root| seen_roots.contains(root))
        {
            let mut candidate = candidate;
            candidate.independent_support = false;
            duplicates.push(candidate);
        } else {
            seen_roots.extend(candidate.ancestry_roots.iter().copied());
            ordered.push(candidate);
        }
    }
    ordered.extend(duplicates);
    ordered
}

struct CandidatePackingContext<'a> {
    request: &'a crate::model::Request,
    excerpt_query: &'a str,
    index: Option<&'a crate::model::CachedIndex>,
    budget: &'a mut WorkBudget,
    packed: &'a mut PackedCandidates,
    execution: &'a mut crate::model::Execution,
    reasons: &'a mut Vec<String>,
}

fn pack_candidate(candidate: crate::model::Candidate, context: &mut CandidatePackingContext<'_>) {
    if let Err(stop) = context.budget.check() {
        note(
            context.execution,
            context.reasons,
            stop.outcome(),
            stop.reason(),
        );
        omit_candidate(candidate, stop.omission(), context.packed);
        return;
    }
    if context.packed.returned.len() >= context.request.max_items {
        omit_candidate(candidate, "item-limit", context.packed);
        return;
    }
    let cap = if candidate.quote {
        context
            .packed
            .remaining
            .min(context.request.max_quote_bytes)
    } else {
        context.packed.remaining
    };
    if cap < MIN_ITEM_BYTES {
        omit_candidate(candidate, "context-budget", context.packed);
        return;
    }
    let candidate = if candidate.quote {
        let Some(filled) = fill_quote(candidate, context, cap) else {
            return;
        };
        filled
    } else {
        candidate
    };
    let Some(candidate) = truncate_candidate(candidate, cap, context.packed) else {
        return;
    };
    if candidate.text.is_empty() {
        omit_candidate(candidate, "empty-item", context.packed);
        return;
    }
    let citations = candidate
        .media_locations
        .iter()
        .map(citation_bytes)
        .fold(0_usize, usize::saturating_add);
    context.packed.remaining = context
        .packed
        .remaining
        .saturating_sub(candidate.text.len().saturating_add(citations));
    context.packed.returned.push(candidate);
}

/// Replace a quote's text with its excerpt, or omit the candidate.
fn fill_quote(
    candidate: crate::model::Candidate,
    context: &mut CandidatePackingContext<'_>,
    cap: usize,
) -> Option<crate::model::Candidate> {
    let Some(document) = context
        .index
        .and_then(|index| index.document(&candidate.id))
    else {
        omit_candidate(candidate, "quote-unavailable", context.packed);
        return None;
    };
    // The excerpt search is the one unbounded step on attacker-sized text,
    // so its length is charged before the search starts.
    let cost = match u64::try_from(document.text.len() / 4096) {
        Ok(value) => value.saturating_add(1),
        Err(_) => 1,
    };
    if let Err(stop) = context.budget.charge(cost) {
        note(
            context.execution,
            context.reasons,
            stop.outcome(),
            stop.reason(),
        );
        omit_candidate(candidate, stop.omission(), context.packed);
        return None;
    }
    let Some(excerpt) = crate::lookup::source_excerpt(&document.text, context.excerpt_query, cap)
    else {
        omit_candidate(candidate, "quote-unavailable", context.packed);
        return None;
    };
    let mut filled = candidate;
    filled.text = excerpt.text;
    filled.span = Some(excerpt.span);
    filled.text_truncated = excerpt.truncated;
    // Citations are charged to the context bytes that remain after the
    // excerpt; the per-item cap bounds the excerpt alone.
    let mut citation_room = context.packed.remaining.saturating_sub(filled.text.len());
    for location in document.media_locations.iter().filter(|location| {
        location.text_span.start() <= excerpt.span.end()
            && excerpt.span.start() <= location.text_span.end()
    }) {
        let size = citation_bytes(location);
        if size > citation_room {
            context.packed.is_truncated = true;
            break;
        }
        citation_room -= size;
        filled.media_locations.push(location.clone());
    }
    if excerpt.truncated {
        context.packed.is_truncated = true;
    }
    Some(filled)
}

/// Context bytes one media citation costs: its encoded location plus a fixed
/// allowance for its identities, span and digest.
fn citation_bytes(citation: &crate::model::MediaCitation) -> usize {
    const IDENTITY_BYTES: usize = 160;
    IDENTITY_BYTES.saturating_add(mneme_core::encode(&citation.location.to_value()).len())
}

fn truncate_candidate(
    mut candidate: crate::model::Candidate,
    cap: usize,
    packed: &mut PackedCandidates,
) -> Option<crate::model::Candidate> {
    if candidate.text.len() > cap {
        let end = mneme_kernel::extent::floor_boundary(candidate.text.as_bytes(), cap);
        if end == 0 {
            omit_candidate(candidate, "context-budget", packed);
            return None;
        }
        candidate.text.truncate(end);
        candidate.text_truncated = true;
        packed.is_truncated = true;
    }
    Some(candidate)
}

fn omit_candidate(candidate: crate::model::Candidate, reason: &str, packed: &mut PackedCandidates) {
    packed.omissions.push(crate::model::Omission {
        candidate: candidate.id,
        reason: reason.to_owned(),
    });
}

fn datalog_version(build: &mneme_datalog::Build) -> String {
    let context = build.context();
    format!(
        "datalog:{}:{}:{}",
        context.rule_bundle_id, context.rule_bundle_version, context.projection_build_id
    )
}

/// The index version of a bundle that could not be built or queried.
fn bundle_version(bundle: &mneme_datalog::RuleBundle) -> String {
    format!("datalog:{}:{}", bundle.id, bundle.version)
}

fn structured_coverage(
    build: &mneme_datalog::Build,
    result: &mneme_datalog::QueryResult,
) -> crate::model::IndexCoverage {
    if !build.declaration_valid() {
        return crate::model::IndexCoverage::incomplete(
            result.rows.len(),
            0,
            "declared relation shapes do not match their canonical extents",
        );
    }
    if result.truncated {
        return crate::model::IndexCoverage::incomplete(
            result.rows.len(),
            0,
            "structured result hit its row cap",
        );
    }
    let coverage = build
        .coverage()
        .iter()
        .find(|coverage| coverage.predicate == result.relation)
        .map(|coverage| coverage.status)
        .unwrap_or(mneme_datalog::CoverageStatus::Unknown);
    if coverage == mneme_datalog::CoverageStatus::Complete && result.exhaustive {
        return crate::model::IndexCoverage::complete(result.rows.len());
    }
    let reason = if build.status() == mneme_datalog::ExecutionStatus::Complete {
        format!("declared relation coverage is {:?}", coverage)
    } else {
        format!("Datalog execution finished with {:?}", build.status())
    };
    crate::model::IndexCoverage::incomplete(result.rows.len(), 0, reason)
}

fn structured_id(predicate: &str, values: &[mneme_core::Value]) -> String {
    let payload = mneme_core::Value::sequence(values.to_vec());
    format!(
        "structured:{predicate}:{}",
        mneme_core::ContentDigest::of_payload(&payload).to_hex()
    )
}

#[cfg(test)]
mod tests {
    fn candidate(id: &str) -> crate::model::Candidate {
        crate::model::Candidate {
            id: id.to_owned(),
            content_kind: crate::model::ContentKind::SourceExcerpt,
            text: String::new(),
            text_truncated: false,
            source: None,
            source_revision: None,
            span: None,
            field_path: String::new(),
            assertion: None,
            episode: None,
            entity: None,
            claim_status: None,
            quote: false,
            media_locations: Vec::new(),
            evidence: Vec::new(),
            derivations: Vec::new(),
            ancestry_roots: std::collections::BTreeSet::new(),
            independent_support: true,
            support_limited: false,
            origins: std::collections::BTreeSet::new(),
            score: 0.0,
            score_components: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn vector_rrf_is_downweighted_only_when_lexical_has_candidates() {
        let mut candidates = std::collections::BTreeMap::new();
        let mut vector_candidate = candidate("vector");
        vector_candidate
            .score_components
            .insert("vector".to_owned(), 0.75);
        candidates.insert(vector_candidate.id.clone(), vector_candidate);
        let vector_only = super::fuse(
            candidates.clone(),
            &[(
                crate::model::Mode::Vector,
                vec![("vector".to_owned(), 0.75)],
            )],
        );
        assert_eq!(vector_only[0].score_components["rrf-vector"], 1.0 / 61.0);
        assert_eq!(vector_only[0].score_components["vector"], 0.75);

        let empty_lexical = super::fuse(
            candidates.clone(),
            &[
                (crate::model::Mode::Lexical, Vec::new()),
                (
                    crate::model::Mode::Vector,
                    vec![("vector".to_owned(), 0.75)],
                ),
            ],
        );
        assert_eq!(empty_lexical[0].score_components["rrf-vector"], 1.0 / 61.0);

        let mut mixed_candidates = candidates;
        let mut lexical_candidate = candidate("lexical");
        lexical_candidate
            .score_components
            .insert("lexical".to_owned(), 0.5);
        mixed_candidates.insert("lexical".to_owned(), lexical_candidate);
        mixed_candidates.insert("structured".to_owned(), candidate("structured"));
        let mixed = super::fuse(
            mixed_candidates,
            &[
                (
                    crate::model::Mode::Lexical,
                    vec![("lexical".to_owned(), 1.0)],
                ),
                (
                    crate::model::Mode::Structured,
                    vec![("structured".to_owned(), 1.0)],
                ),
                (
                    crate::model::Mode::Vector,
                    vec![("vector".to_owned(), 0.75)],
                ),
            ],
        );
        let lexical = mixed
            .iter()
            .find(|candidate| candidate.id == "lexical")
            .expect("lexical candidate survives fusion");
        let vector = mixed
            .iter()
            .find(|candidate| candidate.id == "vector")
            .expect("vector candidate survives fusion");
        let structured = mixed
            .iter()
            .find(|candidate| candidate.id == "structured")
            .expect("structured candidate survives fusion");
        assert_eq!(lexical.score_components["rrf-lexical"], 1.0 / 61.0);
        assert_eq!(lexical.score_components["lexical"], 0.5);
        assert_eq!(structured.score_components["rrf-structured"], 1.0 / 61.0);
        assert_eq!(vector.score_components["rrf-vector"], 0.25 / 61.0);
        assert_eq!(vector.score_components["vector"], 0.75);
    }

    #[test]
    fn semantic_rrf_uses_equal_deterministic_weight() {
        let mut candidates = std::collections::BTreeMap::new();
        candidates.insert("semantic".to_owned(), candidate("semantic"));
        let fused = super::fuse(
            candidates,
            &[(
                crate::model::Mode::Semantic,
                vec![("semantic".to_owned(), 0.9)],
            )],
        );
        assert_eq!(fused[0].score_components["rrf-semantic"], 1.0 / 61.0);
    }

    fn barrier() -> crate::failure::QueryError {
        crate::failure::QueryError::BarrierAdvanced {
            pinned: 1,
            current: 2,
        }
    }

    #[test]
    fn a_timeout_never_downgrades_a_failure() {
        let mut execution = crate::model::Execution::Failed;
        let mut reasons = Vec::new();
        super::note(
            &mut execution,
            &mut reasons,
            crate::model::Execution::Timeout,
            "recall exceeded its time budget",
        );
        assert_eq!(execution, crate::model::Execution::Failed);
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn a_cancellation_outranks_every_other_outcome() {
        let mut execution = crate::model::Execution::Failed;
        let mut reasons = Vec::new();
        super::note(
            &mut execution,
            &mut reasons,
            crate::model::Execution::Cancelled,
            "recall cancelled",
        );
        assert_eq!(execution, crate::model::Execution::Cancelled);
    }

    #[test]
    fn a_failure_still_escalates_a_partial_answer() {
        let mut execution = crate::model::Execution::Partial;
        let mut reasons = Vec::new();
        super::note(
            &mut execution,
            &mut reasons,
            crate::model::Execution::Failed,
            "structured mode failed",
        );
        assert_eq!(execution, crate::model::Execution::Failed);
    }

    #[test]
    fn a_reason_is_recorded_once() {
        let mut reasons = Vec::new();
        super::push_reason(&mut reasons, "recall exceeded its time budget");
        super::push_reason(&mut reasons, "recall exceeded its time budget");
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn the_barrier_retry_is_bounded() {
        assert!(super::decide_retry(0, &barrier()));
        // The second attempt is the last: an unchanged barrier is reported.
        assert!(!super::decide_retry(1, &barrier()));
        let other = crate::failure::QueryError::InvalidRequest("query is empty".to_owned());
        assert!(!super::decide_retry(0, &other));
    }
}

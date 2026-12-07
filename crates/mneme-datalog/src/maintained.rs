//! Standing Datalog views kept by long-lived processes (issue #61).
//!
//! A view is one rule bundle evaluated over one scope for one caller. It is
//! keyed by the bundle digest, scope, caller access, valid-time instant,
//! incomplete extents and limits, and it records the revision and eligibility
//! generation its facts were computed at:
//!
//! - the same revision and generation reuse the evaluated view;
//! - a later revision under the same generation and suppressions advances the
//!   view by the revision delta, doing work proportional to the delta;
//! - any eligibility-generation advance or suppression change drops the view
//!   and evaluates it again from scratch, so a forgotten or suppressed record
//!   never survives in a maintained view.
//!
//! From-scratch evaluation through [`crate::Service::build`] stays the reference.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Bounds of one standing-view cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingViewLimits {
    /// Most views kept at once; the least recently used is dropped first.
    pub max_views: u32,
    /// Most materialized rows kept across all views. The view a call refreshes
    /// is always kept; older views are dropped until the rest fit.
    pub max_total_rows: u64,
}

impl Default for StandingViewLimits {
    fn default() -> Self {
        StandingViewLimits {
            max_views: 16,
            max_total_rows: 1_000_000,
        }
    }
}

/// One standing view: a rule bundle evaluated over one scope for one caller.
#[derive(Clone, Debug)]
pub struct StandingViewRequest {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    /// Revision to serve, or `None` for the workspace head at refresh time.
    pub revision: Option<mneme_core::WorkspaceRevisionId>,
    pub bundle: crate::RuleBundle,
    /// Bounds of each evaluation step; `max_result_rows` also bounds the view.
    pub limits: crate::Limits,
    /// Base predicates whose extents are explicitly incomplete.
    pub incomplete_extents: std::collections::BTreeSet<String>,
    /// The caller's scope authorization.
    pub access: mneme_memory::Access,
    /// The instant claims must be valid at, as in [`crate::BuildRequest::at`].
    pub at: Option<mneme_core::Timestamp>,
}

/// How a refresh brought a standing view to the requested revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandingViewRefresh {
    /// The cached view already served this revision and eligibility generation.
    Reused,
    /// The cached view advanced from an earlier revision by the revision delta.
    Advanced,
    /// The view was evaluated from scratch: it was not cached, or a retention
    /// barrier invalidated the cached one.
    Rebuilt,
}

/// What one refresh did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingViewOutcome {
    pub refresh: StandingViewRefresh,
    /// Engine work this refresh charged; zero when the view was reused.
    pub work: u64,
    /// The evaluation context the view now serves.
    pub context: crate::BuildContext,
}

/// A refresh followed by one query against the refreshed view.
#[derive(Clone, Debug)]
pub struct StandingQuery {
    pub outcome: StandingViewOutcome,
    pub result: crate::QueryResult,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ViewKey {
    bundle_digest: String,
    scope: mneme_core::ScopeId,
    access: mneme_memory::Access,
    at: Option<mneme_core::Timestamp>,
    incomplete_extents: std::collections::BTreeSet<String>,
    limits: crate::Limits,
}

impl ViewKey {
    fn of(request: &StandingViewRequest) -> Self {
        ViewKey {
            bundle_digest: crate::rules::bundle_digest(&request.bundle),
            scope: request.scope.clone(),
            access: request.access.clone(),
            at: request.at,
            incomplete_extents: request.incomplete_extents.clone(),
            limits: request.limits.clone(),
        }
    }
}

/// The retention state a view's facts were computed under.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Barrier {
    generation: u64,
    suppressions: Vec<mneme_store::RetentionSuppression>,
}

impl Barrier {
    fn current(workspace: &mneme_store::Workspace) -> Result<Self, crate::Error> {
        Ok(Barrier {
            generation: workspace.eligibility_generation()?,
            suppressions: workspace.active_suppressions()?,
        })
    }
}

struct StandingView {
    key: ViewKey,
    barrier: Barrier,
    session: crate::ReplSession,
    rows: u64,
    last_used: u64,
}

/// A bounded cache of standing views shared across calls of one process.
pub struct StandingViews {
    limits: StandingViewLimits,
    views: Vec<StandingView>,
    clock: u64,
}

impl StandingViews {
    /// An empty cache bounded by `limits`.
    pub fn new(limits: StandingViewLimits) -> Self {
        StandingViews {
            limits,
            views: Vec::new(),
            clock: 0,
        }
    }

    /// Number of views currently kept.
    pub fn view_count(&self) -> u64 {
        self.views
            .iter()
            .fold(0_u64, |count, _| count.saturating_add(1))
    }

    /// Materialized rows currently kept across all views.
    pub fn total_rows(&self) -> u64 {
        self.views
            .iter()
            .fold(0_u64, |rows, view| rows.saturating_add(view.rows))
    }

    /// Bring the view `request` names to its revision, reusing, advancing or
    /// rebuilding it.
    pub fn refresh(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
    ) -> Result<StandingViewOutcome, crate::Error> {
        let (outcome, view) = self.take_refreshed(workspace, request)?;
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok(outcome)
    }

    /// Refresh the view `request` names, then answer `query` from it.
    pub fn query(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
        query: crate::Query,
    ) -> Result<StandingQuery, crate::Error> {
        let (outcome, view) = self.take_refreshed(workspace, request)?;
        let result = view.session.query_relation(None, query);
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok(StandingQuery {
            outcome,
            result: result?,
        })
    }

    /// Remove the matching view from the cache and bring it to the request.
    ///
    /// A view whose advance fails is put back unchanged: it still answers for
    /// the revision it serves.
    fn take_refreshed(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
    ) -> Result<(StandingViewOutcome, StandingView), crate::Error> {
        self.clock = self.clock.saturating_add(1);
        let key = ViewKey::of(request);
        let barrier = Barrier::current(workspace)?;
        let cached = self
            .views
            .iter()
            .position(|view| view.key == key)
            .map(|index| self.views.swap_remove(index))
            .filter(|view| view.barrier == barrier);
        let Some(mut view) = cached else {
            return rebuild(workspace, request, key, barrier, self.clock);
        };
        view.last_used = self.clock;
        let (view, brought) = brought_forward(view, workspace, request);
        match brought {
            Ok(outcome) => Ok((outcome, view)),
            Err(error) => {
                self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
                Err(error)
            }
        }
    }
}

/// `views` plus `view`, without the least recently used others that no longer
/// fit the view-count and row bounds.
fn kept(
    views: Vec<StandingView>,
    view: StandingView,
    limits: &StandingViewLimits,
) -> Vec<StandingView> {
    let mut newest_first = views;
    newest_first.sort_by_key(|other| std::cmp::Reverse(other.last_used));
    let mut free_slots = u64::from(limits.max_views.max(1)).saturating_sub(1);
    let mut free_rows = limits.max_total_rows.saturating_sub(view.rows);
    let mut retained: Vec<StandingView> = newest_first
        .into_iter()
        .take_while(|_| {
            let has_slot = free_slots > 0;
            free_slots = free_slots.saturating_sub(1);
            has_slot
        })
        .take_while(|other| {
            let is_within_budget = other.rows <= free_rows;
            free_rows = free_rows.saturating_sub(other.rows);
            is_within_budget
        })
        .collect();
    retained.push(view);
    retained
}

/// Advance a cached view to the requested revision, or reuse it as it is.
///
/// The view comes back either way: a failed advance leaves it unchanged.
fn brought_forward(
    view: StandingView,
    workspace: &mut mneme_store::Workspace,
    request: &StandingViewRequest,
) -> (StandingView, Result<StandingViewOutcome, crate::Error>) {
    let target = match request.revision {
        Some(revision) => Ok(revision),
        None => workspace.current_revision().map_err(crate::Error::from),
    };
    let target = match target {
        Ok(target) => target,
        Err(error) => return (view, Err(error)),
    };
    if view.session.context().served_revision == target {
        let outcome = StandingViewOutcome {
            refresh: StandingViewRefresh::Reused,
            work: 0,
            context: view.session.context().clone(),
        };
        return (view, Ok(outcome));
    }
    let StandingView {
        key,
        barrier,
        mut session,
        rows,
        last_used,
    } = view;
    let advanced = session.advance_to_revision(workspace, Some(target));
    let rows = advanced.as_ref().map_or(rows, |summary| summary.total_rows);
    let view = StandingView {
        key,
        barrier,
        session,
        rows,
        last_used,
    };
    let outcome = advanced.map(|summary| StandingViewOutcome {
        refresh: StandingViewRefresh::Advanced,
        work: summary.step_work,
        context: summary.context,
    });
    (view, outcome)
}

/// Evaluate the view from scratch at the requested revision.
fn rebuild(
    workspace: &mut mneme_store::Workspace,
    request: &StandingViewRequest,
    key: ViewKey,
    barrier: Barrier,
    clock: u64,
) -> Result<(StandingViewOutcome, StandingView), crate::Error> {
    let program = request
        .bundle
        .validate()
        .map_err(crate::Error::InvalidBundle)?;
    let max_total_rows = u64::try_from(request.limits.max_result_rows).map_err(|_| {
        crate::Error::LimitExceeded("max_result_rows exceeds the u64 range".to_owned())
    })?;
    let session_request = crate::ReplSessionRequest {
        actor: request.actor.clone(),
        scope: request.scope.clone(),
        revision: request.revision,
        limits: crate::ReplLimits {
            per_step: request.limits.clone(),
            max_total_work: u64::MAX,
            max_rules: u32::MAX,
            max_total_rows,
        },
        incomplete_extents: request.incomplete_extents.clone(),
        complete_predicates: std::collections::BTreeSet::new(),
        access: request.access.clone(),
        at: request.at,
    };
    let session = crate::ReplSession::open_program(workspace, session_request, program)?;
    let outcome = StandingViewOutcome {
        refresh: StandingViewRefresh::Rebuilt,
        work: session.total_work(),
        context: session.context().clone(),
    };
    let view = StandingView {
        key,
        barrier,
        rows: session.total_rows()?,
        session,
        last_used: clock,
    };
    Ok((outcome, view))
}

//! Standing Datalog views kept by long-lived processes (issue #61).
//!
//! A view is one rule bundle evaluated over one scope of one workspace for one
//! caller. It is keyed by the workspace's identity (genesis revision and
//! canonical root), the bundle digest, scope, caller access, valid-time
//! instant, incomplete extents and limits, and it records the retention
//! custody its facts were computed under: the eligibility generation, active
//! suppressions, key-puncture barriers of every scope its records come from,
//! and stamps of the workspace key tree.
//!
//! - The same revision under the same custody reuses the evaluated view.
//! - A later revision under the same custody advances the view by the revision
//!   delta, doing work proportional to the delta.
//! - Any custody change (a forget, a suppression, a punctured key slot) drops
//!   the view and evaluates it again from scratch, so an erased record never
//!   survives in a maintained view. So does a failed advance.
//! - A bundle with temporal literals, or a view at an explicit valid-time
//!   instant, is evaluated by [`crate::Service::build`] itself and rebuilt at
//!   every new revision: the delta path does not project valid time.
//!
//! Every refresh, a reuse included, first passes the store's restore gate and
//! proves the served revision belongs to the workspace it was given.
//! From-scratch evaluation through [`crate::Service::build`] stays the reference.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Bounds of one standing-view cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingViewLimits {
    /// Most views kept at once; the least recently used is dropped first.
    pub max_views: u32,
    /// Most materialized rows kept across all views. A view larger than this
    /// is served but never kept; otherwise older views are dropped until the
    /// rest fit.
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
    /// The cached view already served this revision under the same custody.
    Reused,
    /// The cached view advanced from an earlier revision by the revision delta.
    Advanced,
    /// The view was evaluated from scratch: it was not cached, a custody
    /// change invalidated the cached one, or its advance failed.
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

/// Which workspace a view was evaluated over.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WorkspaceIdentity {
    genesis: mneme_core::WorkspaceRevisionId,
    root: std::path::PathBuf,
    file: FileStamp,
}

impl WorkspaceIdentity {
    fn of(workspace: &mneme_store::Workspace) -> Result<Self, crate::Error> {
        let root = workspace.root().to_path_buf();
        let file = FileStamp::identity(&root)?;
        Ok(WorkspaceIdentity {
            genesis: workspace.genesis_revision()?,
            root,
            file,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ViewKey {
    workspace: WorkspaceIdentity,
    bundle_digest: String,
    scope: mneme_core::ScopeId,
    access: mneme_memory::Access,
    at: Option<mneme_core::Timestamp>,
    incomplete_extents: std::collections::BTreeSet<String>,
    limits: crate::Limits,
}

impl ViewKey {
    fn of(
        workspace: &mneme_store::Workspace,
        request: &StandingViewRequest,
    ) -> Result<Self, crate::Error> {
        Ok(ViewKey {
            workspace: WorkspaceIdentity::of(workspace)?,
            bundle_digest: crate::rules::bundle_digest(&request.bundle),
            scope: request.scope.clone(),
            access: request.access.clone(),
            at: request.at,
            incomplete_extents: request.incomplete_extents.clone(),
            limits: request.limits.clone(),
        })
    }
}

/// Identity and change stamp of one file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    modified_ns: i128,
    changed_ns: i128,
}

impl FileStamp {
    fn of(metadata: &std::fs::Metadata) -> Self {
        let (device, inode, modified_ns, changed_ns) = unix_identity(metadata);
        FileStamp {
            device,
            inode,
            length: metadata.len(),
            modified_ns,
            changed_ns,
        }
    }

    /// The stamp of `path`, which must exist.
    fn identity(path: &std::path::Path) -> Result<Self, crate::Error> {
        let metadata = std::fs::metadata(path)
            .map_err(|error| crate::Error::Store(mneme_store::Failure::io(path, error)))?;
        Ok(FileStamp::of(&metadata))
    }
}

#[cfg(unix)]
fn unix_identity(metadata: &std::fs::Metadata) -> (u64, u64, i128, i128) {
    use std::os::unix::fs::MetadataExt as _;
    let nanos = |seconds: i64, nanoseconds: i64| {
        i128::from(seconds)
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(nanoseconds))
    };
    (
        metadata.dev(),
        metadata.ino(),
        nanos(metadata.mtime(), metadata.mtime_nsec()),
        nanos(metadata.ctime(), metadata.ctime_nsec()),
    )
}

#[cfg(not(unix))]
fn unix_identity(_metadata: &std::fs::Metadata) -> (u64, u64, i128, i128) {
    (0, 0, -1, -1)
}

/// The stamp of `path`, or `None` when it does not exist.
fn optional_stamp(path: &std::path::Path) -> Result<Option<FileStamp>, crate::Error> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some(FileStamp::of(&metadata))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(crate::Error::Store(mneme_store::Failure::io(path, error))),
    }
}

/// The key custody of one scope: its key tree's database and write-ahead log
/// stamps and the slots the tree records as punctured.
///
/// An empty log is the state every reader leaves behind, so it stamps as
/// absent; a log with frames holds key writes not yet checkpointed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyCustody {
    database: Option<FileStamp>,
    log: Option<FileStamp>,
    punctured: Vec<(u32, u64)>,
    barriers: Vec<mneme_store::KeyPunctureBarrier>,
}

impl KeyCustody {
    fn read(
        custody: &mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
    ) -> Result<Self, crate::Error> {
        // Closing the tree may checkpoint its log, so the files are stamped
        // only after it is read and closed.
        let punctured = match mneme_store::PuncturableTree::open_existing(custody.root(), scope)? {
            Some(tree) => tree.punctured_slots()?,
            None => Vec::new(),
        };
        let database = mneme_store::keytree::db_path(custody.root(), scope);
        let mut log_path = database.clone().into_os_string();
        log_path.push("-wal");
        let log = optional_stamp(std::path::Path::new(&log_path))?.filter(|stamp| stamp.length > 0);
        let database_stamp = optional_stamp(&database)?;
        Ok(KeyCustody {
            database: database_stamp,
            log,
            punctured,
            barriers: custody.key_puncture_barriers(scope)?,
        })
    }
}

/// The retention custody a view's facts were computed under.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Barrier {
    generation: u64,
    suppressions: Vec<mneme_store::RetentionSuppression>,
    has_keytree: bool,
    keys: std::collections::BTreeMap<mneme_core::ScopeId, KeyCustody>,
}

impl Barrier {
    /// Read the custody of `scopes` from `custody`.
    fn read(
        custody: &mneme_store::Workspace,
        scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    ) -> Result<Self, crate::Error> {
        let has_keytree = custody
            .root()
            .join(mneme_store::keytree::KEYTREE_DIRECTORY)
            .is_dir();
        let mut barrier = Barrier {
            generation: custody.eligibility_generation()?,
            suppressions: custody.active_suppressions()?,
            has_keytree,
            keys: std::collections::BTreeMap::new(),
        };
        barrier.watch(custody, scopes)?;
        Ok(barrier)
    }

    /// Add the key custody of every scope in `scopes` not yet watched.
    fn watch(
        &mut self,
        custody: &mneme_store::Workspace,
        scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    ) -> Result<(), crate::Error> {
        for scope in scopes {
            if !self.keys.contains_key(scope) {
                let keys = KeyCustody::read(custody, scope)?;
                self.keys.insert(scope.clone(), keys);
            }
        }
        Ok(())
    }

    fn scopes(&self) -> std::collections::BTreeSet<mneme_core::ScopeId> {
        self.keys.keys().cloned().collect()
    }
}

/// The head-relative source availability a view served at a pinned revision
/// was evaluated with.
#[derive(Clone, Debug)]
struct SourceWatch {
    head: mneme_core::WorkspaceRevisionId,
    overlay: crate::engine::AvailabilityMap,
}

impl SourceWatch {
    fn read(
        workspace: &mneme_store::Workspace,
        served: mneme_core::WorkspaceRevisionId,
    ) -> Result<Self, crate::Error> {
        Ok(SourceWatch {
            head: workspace.current_revision()?,
            overlay: crate::source_availability_overlay(workspace, served)?,
        })
    }

    /// Whether availability at head still matches the view's, re-reading the
    /// overlay only when head moved since it was taken.
    fn is_current(
        &mut self,
        workspace: &mneme_store::Workspace,
        served: mneme_core::WorkspaceRevisionId,
    ) -> Result<bool, crate::Error> {
        let head = workspace.current_revision()?;
        if head == self.head {
            return Ok(true);
        }
        let overlay = crate::source_availability_overlay(workspace, served)?;
        if overlay != self.overlay {
            return Ok(false);
        }
        self.head = head;
        Ok(true)
    }
}

/// How a view's facts are kept.
enum Evaluated {
    /// A session advanced by revision deltas.
    Session(Box<crate::ReplSession>),
    /// A reference build, rebuilt at every new revision.
    Build(Box<crate::Build>),
}

impl Evaluated {
    /// The build the view serves, and the session that maintains it when the
    /// view advances by deltas.
    fn view(&self) -> (&crate::Build, Option<&crate::ReplSession>) {
        match self {
            Evaluated::Session(session) => (session.build(), Some(session)),
            Evaluated::Build(build) => (build, None),
        }
    }

    fn context(&self) -> &crate::BuildContext {
        self.view().0.context()
    }

    fn rows(&self) -> Result<u64, crate::Error> {
        self.view()
            .0
            .facts
            .values()
            .try_fold(0_u64, |rows, relation| {
                let count = u64::try_from(relation.len()).map_err(|_| {
                    crate::Error::LimitExceeded("relation row count overflow".to_owned())
                })?;
                Ok(rows.saturating_add(count))
            })
    }

    /// Work the evaluation charged from scratch.
    fn work(&self) -> u64 {
        let (build, session) = self.view();
        session.map_or(build.work(), crate::ReplSession::total_work)
    }
}

struct StandingView {
    key: ViewKey,
    barrier: Barrier,
    sources: SourceWatch,
    evaluated: Evaluated,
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
        let result = match view.evaluated.view() {
            (_, Some(session)) => session.query_relation(None, query),
            (build, None) => crate::Service::new(workspace).query_build(build, query),
        };
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok(StandingQuery {
            outcome,
            result: result?,
        })
    }

    /// Remove the matching view from the cache and bring it to the request.
    ///
    /// A view whose custody changed, whose advance fails or that a refusal
    /// stops is dropped; only a fresh evaluation is ever put back.
    fn take_refreshed(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
    ) -> Result<(StandingViewOutcome, StandingView), crate::Error> {
        self.clock = self.clock.saturating_add(1);
        let key = ViewKey::of(workspace, request)?;
        let live = live_custody(workspace)?;
        let cached = self
            .views
            .iter()
            .position(|view| view.key == key)
            .map(|index| self.views.swap_remove(index));
        if let Some(mut view) = cached {
            view.last_used = self.clock;
            if let Some(refreshed) = brought_forward(view, workspace, live.as_ref(), request)? {
                return Ok(refreshed);
            }
        }
        rebuild(workspace, live.as_ref(), request, key, self.clock)
    }
}

/// `views` plus `view`, without the least recently used others that no longer
/// fit the view-count and row bounds. A view larger than the row bound is not
/// kept at all.
fn kept(
    views: Vec<StandingView>,
    view: StandingView,
    limits: &StandingViewLimits,
) -> Vec<StandingView> {
    if view.rows > limits.max_total_rows {
        return views;
    }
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

/// A second, fresh read-only handle on `workspace`'s root when `workspace`
/// is itself read-only.
///
/// A read-only handle may read an immutable snapshot of the ledger and miss
/// later writes; custody is always read from a handle that sees them. The
/// given handle must still agree with it, or it would evaluate stale state.
fn live_custody(
    workspace: &mneme_store::Workspace,
) -> Result<Option<mneme_store::Workspace>, crate::Error> {
    if !workspace.is_read_only() {
        return Ok(None);
    }
    let live = mneme_store::Workspace::open_read_only(
        workspace.root(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::SystemClock),
            faults: Box::new(mneme_store::NoFaults),
        },
    )?;
    let is_current = workspace.eligibility_generation()? == live.eligibility_generation()?
        && workspace.current_revision()? == live.current_revision()?
        && workspace.active_suppressions()? == live.active_suppressions()?;
    if !is_current {
        return Err(crate::Error::Failed(
            "the read-only workspace handle no longer reflects the live ledger; reopen it"
                .to_owned(),
        ));
    }
    Ok(Some(live))
}

/// The revision `request` asks for.
fn target_revision(
    workspace: &mneme_store::Workspace,
    request: &StandingViewRequest,
) -> Result<mneme_core::WorkspaceRevisionId, crate::Error> {
    match request.revision {
        Some(revision) => Ok(revision),
        None => Ok(workspace.current_revision()?),
    }
}

/// Pass the store's restore gate at `revision` under `generation`.
///
/// The read refuses while a restored workspace has not applied its retention
/// ledger, when `revision` was never committed in this workspace, and when the
/// eligibility generation moved past `generation`.
fn gate(
    workspace: &mneme_store::Workspace,
    revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
) -> Result<(), crate::Error> {
    let _delta = workspace.revision_delta(revision, revision, Some(generation))?;
    Ok(())
}

/// Whether `request` must be evaluated by the reference build path.
fn is_temporal(request: &StandingViewRequest) -> bool {
    request.at.is_some() || crate::engine::bundle_has_temporal_literals(&request.bundle)
}

/// Scopes a view's records may come from, as far as `request` names them.
fn requested_scopes(
    request: &StandingViewRequest,
) -> std::collections::BTreeSet<mneme_core::ScopeId> {
    let mut scopes = std::collections::BTreeSet::from([request.scope.clone()]);
    if let mneme_memory::Access::Scopes(authorized) = &request.access {
        scopes.extend(authorized.iter().cloned());
    }
    scopes
}

/// Reuse or advance a cached view, or `None` when it must be rebuilt.
fn brought_forward(
    mut view: StandingView,
    workspace: &mut mneme_store::Workspace,
    live: Option<&mneme_store::Workspace>,
    request: &StandingViewRequest,
) -> Result<Option<(StandingViewOutcome, StandingView)>, crate::Error> {
    let barrier = Barrier::read(live.unwrap_or(workspace), &view.barrier.scopes())?;
    if barrier != view.barrier {
        return Ok(None);
    }
    let served = view.evaluated.context().served_revision;
    gate(workspace, served, barrier.generation)?;
    if !view.sources.is_current(workspace, served)? {
        return Ok(None);
    }
    let target = target_revision(workspace, request)?;
    if served == target {
        let outcome = StandingViewOutcome {
            refresh: StandingViewRefresh::Reused,
            work: 0,
            context: view.evaluated.context().clone(),
        };
        return Ok(Some((outcome, view)));
    }
    let Evaluated::Session(mut session) = view.evaluated else {
        return Ok(None);
    };
    // A failed advance may leave the session half-stepped: drop it.
    let Ok(summary) = session.advance_to_revision(workspace, Some(target)) else {
        return Ok(None);
    };
    view.barrier
        .watch(live.unwrap_or(workspace), &session.record_scopes())?;
    view.sources = SourceWatch::read(workspace, target)?;
    view.rows = summary.total_rows;
    view.evaluated = Evaluated::Session(session);
    let outcome = StandingViewOutcome {
        refresh: StandingViewRefresh::Advanced,
        work: summary.step_work,
        context: summary.context,
    };
    Ok(Some((outcome, view)))
}

/// Evaluate the view from scratch at the requested revision.
///
/// Custody is read before evaluation, so a barrier that lands while it runs
/// changes the custody the next refresh reads and forces another rebuild.
fn rebuild(
    workspace: &mut mneme_store::Workspace,
    live: Option<&mneme_store::Workspace>,
    request: &StandingViewRequest,
    key: ViewKey,
    clock: u64,
) -> Result<(StandingViewOutcome, StandingView), crate::Error> {
    let mut barrier = Barrier::read(live.unwrap_or(workspace), &requested_scopes(request))?;
    let target = target_revision(workspace, request)?;
    gate(workspace, target, barrier.generation)?;
    let sources = SourceWatch::read(workspace, target)?;
    let evaluated = if is_temporal(request) {
        Evaluated::Build(Box::new(reference_build(workspace, request, target)?))
    } else {
        Evaluated::Session(Box::new(open_session(workspace, request, target)?))
    };
    let scopes = record_scopes(workspace, request, &evaluated, target)?;
    barrier.watch(live.unwrap_or(workspace), &scopes)?;
    let outcome = StandingViewOutcome {
        refresh: StandingViewRefresh::Rebuilt,
        work: evaluated.work(),
        context: evaluated.context().clone(),
    };
    let view = StandingView {
        key,
        barrier,
        sources,
        rows: evaluated.rows()?,
        evaluated,
        last_used: clock,
    };
    Ok((outcome, view))
}

/// Scopes of the records a view rests on. A caller limited to explicit scopes
/// sees no others; an operator view reads them from its records.
fn record_scopes(
    workspace: &mneme_store::Workspace,
    request: &StandingViewRequest,
    evaluated: &Evaluated,
    target: mneme_core::WorkspaceRevisionId,
) -> Result<std::collections::BTreeSet<mneme_core::ScopeId>, crate::Error> {
    if matches!(request.access, mneme_memory::Access::Scopes(_)) {
        return Ok(std::collections::BTreeSet::new());
    }
    if let (_, Some(session)) = evaluated.view() {
        return Ok(session.record_scopes());
    }
    let snapshot = workspace.snapshot_at(target, None)?;
    let visible = crate::visible_snapshot(snapshot, &request.scope, &request.access);
    Ok(visible
        .records
        .iter()
        .map(|record| record.scope.clone())
        .collect())
}

/// The reference build of `request` at `target`.
fn reference_build(
    workspace: &mut mneme_store::Workspace,
    request: &StandingViewRequest,
    target: mneme_core::WorkspaceRevisionId,
) -> Result<crate::Build, crate::Error> {
    crate::Service::new(workspace).build(crate::BuildRequest {
        actor: request.actor.clone(),
        scope: request.scope.clone(),
        revision: target,
        bundle: request.bundle.clone(),
        limits: request.limits.clone(),
        publish: false,
        incomplete_extents: request.incomplete_extents.clone(),
        cancellation: None,
        access: request.access.clone(),
        at: request.at,
    })
}

/// A session evaluating every rule of `request` at `target`.
fn open_session(
    workspace: &mut mneme_store::Workspace,
    request: &StandingViewRequest,
    target: mneme_core::WorkspaceRevisionId,
) -> Result<crate::ReplSession, crate::Error> {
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
        revision: Some(target),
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
    crate::ReplSession::open_program(workspace, session_request, program)
}

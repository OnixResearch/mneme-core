//! Standing Datalog views kept by long-lived processes (issue #61).
//!
//! A view is one rule bundle evaluated over one scope of one workspace for one
//! caller. It is keyed by the workspace's identity (genesis revision, canonical
//! root and the root's device and inode), the bundle digest, scope, caller access, valid-time
//! instant, incomplete extents and limits, and it records the retention
//! custody its facts were computed under: the eligibility generation, active
//! suppressions, and for every scope its records come from the key-puncture
//! barriers, punctured key slots and the identity of its key tree file.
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

/// Delta or post-rebuild snapshot of one watched relation returned by a refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StandingRelationDelta {
    /// The standing view was reused at the same revision; no tuples changed.
    Empty,
    /// Exact `O(Delta)` added and removed tuples from an incremental DBSP advance.
    Incremental(crate::repl::RelationTupleDelta),
    /// Full post-rebuild active tuples after initial open or a custody/erasure rebuild.
    Snapshot {
        tuples: Vec<Vec<mneme_core::Value>>,
        custody_changed: bool,
    },
}

/// A refresh followed by one query against the refreshed view.
#[derive(Clone, Debug)]
pub struct StandingQuery {
    pub outcome: StandingViewOutcome,
    pub result: crate::QueryResult,
}

/// Which workspace a view was evaluated over: its genesis revision, canonical
/// root and the root directory's device and inode.
///
/// The root's length and change times are not part of it: opening and closing
/// a handle creates and removes lock and log files in the root, and a view
/// must survive a reopened handle.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WorkspaceIdentity {
    genesis: mneme_core::WorkspaceRevisionId,
    root: std::path::PathBuf,
    file: FileIdentity,
}

impl WorkspaceIdentity {
    fn of(workspace: &mneme_store::Workspace) -> Result<Self, crate::Error> {
        // Every handle canonicalizes its root when it opens.
        let root = workspace.root().to_path_buf();
        let metadata = std::fs::metadata(&root)
            .map_err(|error| crate::Error::Store(mneme_store::Failure::io(&root, error)))?;
        Ok(WorkspaceIdentity {
            genesis: workspace.genesis_revision()?,
            file: FileIdentity::of(&metadata),
            root,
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

/// Device and inode of one file or directory.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl FileIdentity {
    #[cfg(unix)]
    fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    #[cfg(not(unix))]
    fn of(_metadata: &std::fs::Metadata) -> Self {
        FileIdentity {
            device: 0,
            inode: 0,
        }
    }
}

/// The identity of the regular file at `path`, or `None` when nothing is
/// there. A symbolic link or any other kind of file is refused: a key tree is
/// only ever a regular file the store created.
fn regular_file_identity(path: &std::path::Path) -> Result<Option<FileIdentity>, crate::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(Some(FileIdentity::of(&metadata))),
        Ok(_) => Err(crate::Error::Failed(format!(
            "key tree {} is not a regular file",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(crate::Error::Store(mneme_store::Failure::io(path, error))),
    }
}

/// Domain separator of a key tree's root-seed fingerprint.
const KEY_CUSTODY_IDENTITY_DOMAIN: &[u8] = b"mneme.datalog.key-custody-identity.v1\0";

/// What a key tree's contents say about its custody: the slots it records as
/// punctured, how many subtree keys it holds, and a one-way fingerprint of
/// the key it derives for the last slot.
///
/// That key descends from the tree's random root seed, and allocating a slot
/// or puncturing another slot never changes it, so the fingerprint names the
/// seed without storing key material: it is the BLAKE3 hash of the domain
/// separator framing the key's own BLAKE3 hash, so no unzeroized buffer ever
/// holds the key. A tree overwritten in place with another vault's keeps its
/// inode but changes the fingerprint. The fingerprint is `None` once the last
/// slot is itself punctured, which `punctured` records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TreeCustody {
    punctured: Vec<(u32, u64)>,
    subtree_keys: u64,
    seed_fingerprint: Option<[u8; 32]>,
}

impl TreeCustody {
    fn read(tree: &mneme_store::PuncturableTree) -> Result<Self, crate::Error> {
        let seed_fingerprint = match tree.derive_dek(u32::MAX, "") {
            Ok(key) => {
                let blake3 = mneme_core::HashAlgorithm::Blake3;
                let mut framed = KEY_CUSTODY_IDENTITY_DOMAIN.to_vec();
                framed.extend_from_slice(&blake3.hash_bytes(key.as_slice()));
                Some(blake3.hash_bytes(&framed))
            }
            Err(mneme_store::Failure::CryptographicallyErased { .. }) => None,
            Err(error) => return Err(error.into()),
        };
        Ok(TreeCustody {
            punctured: tree.punctured_slots()?,
            subtree_keys: tree.subtree_key_count()?,
            seed_fingerprint,
        })
    }
}

/// The key custody of one scope: which key tree file holds its keys, what
/// that tree's contents say about them, and the puncture barriers the ledger
/// records.
///
/// The tree's length, change times and write-ahead log are not part of it:
/// every commit to an encrypted scope allocates a key slot and rewrites the
/// tree, and must still advance a view. Deleting or replacing the tree changes
/// its presence or inode, overwriting it in place changes its root seed, and
/// every puncture, checkpointed or still in the log, records its slot in the
/// tree, which is read through SQLite.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyCustody {
    database: Option<FileIdentity>,
    tree: TreeCustody,
    barriers: Vec<mneme_store::KeyPunctureBarrier>,
}

impl KeyCustody {
    fn read(
        custody: &mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
    ) -> Result<Self, crate::Error> {
        let path = mneme_store::keytree::db_path(custody.root(), scope);
        // The identity is taken before the tree is opened, so a symbolic link
        // is refused rather than followed.
        let database = regular_file_identity(&path)?;
        let tree = match database {
            Some(_) => {
                match mneme_store::PuncturableTree::open_existing_read_only(custody.root(), scope)?
                {
                    Some(tree) => TreeCustody::read(&tree)?,
                    None => TreeCustody::default(),
                }
            }
            None => TreeCustody::default(),
        };
        // A tree swapped while it was read changes identity under the reader.
        if regular_file_identity(&path)? != database {
            return Err(crate::Error::Failed(format!(
                "key tree {} changed while its custody was read",
                path.display()
            )));
        }
        Ok(KeyCustody {
            database,
            tree,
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

    /// Refresh the view `request` names and capture the `O(Delta)` tuple delta
    /// (or post-rebuild active snapshot) for `target_relation`.
    pub(crate) fn refresh_with_relation_delta(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
        target_relation: &str,
    ) -> Result<(StandingViewOutcome, StandingRelationDelta), crate::Error> {
        let (outcome, view, delta) =
            self.take_refreshed_with_delta(workspace, request, Some(target_relation))?;
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok((outcome, delta))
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

    /// Refresh the view `request` names, then resolve `entity` non-destructively
    /// modulo admitted `same_entity` equivalences within `stratum`.
    pub fn resolve_entity(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
        entity: mneme_core::RecordId,
        stratum: crate::EpistemicStatus,
    ) -> Result<(StandingViewOutcome, crate::EntityResolution), crate::Error> {
        let (outcome, view) = self.take_refreshed(workspace, request)?;
        let resolution = view.evaluated.view().0.resolve_entity(entity, stratum);
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok((outcome, resolution))
    }

    /// Refresh the view `request` names, then resolve `entity`'s equivalence-aware
    /// neighborhood within `stratum`.
    pub fn entity_neighborhood(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
        entity: mneme_core::RecordId,
        stratum: crate::EpistemicStatus,
    ) -> Result<(StandingViewOutcome, crate::EntityNeighborhood), crate::Error> {
        let (outcome, view) = self.take_refreshed(workspace, request)?;
        let neighborhood = view.evaluated.view().0.entity_neighborhood(entity, stratum);
        self.views = kept(std::mem::take(&mut self.views), view, &self.limits);
        Ok((outcome, neighborhood))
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
        let (outcome, view, _delta) = self.take_refreshed_with_delta(workspace, request, None)?;
        Ok((outcome, view))
    }

    fn take_refreshed_with_delta(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        request: &StandingViewRequest,
        target_relation: Option<&str>,
    ) -> Result<(StandingViewOutcome, StandingView, StandingRelationDelta), crate::Error> {
        self.clock = self.clock.saturating_add(1);
        let key = ViewKey::of(workspace, request)?;
        let live = live_custody(workspace)?;
        let cached = self
            .views
            .iter()
            .position(|view| view.key == key)
            .map(|index| self.views.swap_remove(index));
        let mut custody_changed = false;
        if let Some(mut view) = cached {
            view.last_used = self.clock;
            match brought_forward(view, workspace, live.as_ref(), request, target_relation)? {
                BringForwardResult::Current(current) => {
                    let (outcome, view, delta) = *current;
                    if target_relation.is_some() {
                        enforce_watch_view_bounds(&view, request)?;
                    }
                    return Ok((outcome, view, delta));
                }
                BringForwardResult::CustodyChanged => {
                    custody_changed = true;
                }
                BringForwardResult::Rebuild => {}
            }
        }
        let (outcome, view) = rebuild(workspace, live.as_ref(), request, key, self.clock)?;
        let delta = match target_relation {
            Some(predicate) => {
                enforce_watch_view_bounds(&view, request)?;
                StandingRelationDelta::Snapshot {
                    tuples: active_tuples_in(&view.evaluated, predicate),
                    custody_changed,
                }
            }
            None => StandingRelationDelta::Empty,
        };
        Ok((outcome, view, delta))
    }
}

fn enforce_watch_view_bounds(
    view: &StandingView,
    request: &StandingViewRequest,
) -> Result<(), crate::Error> {
    let build = view.evaluated.view().0;
    if build.limit_reached() {
        return Err(crate::Error::LimitExceeded(format!(
            "watch evaluation limit reached ({})",
            build.status().name()
        )));
    }
    let max_rows = u64::try_from(request.limits.max_result_rows)
        .map_err(|_| crate::Error::LimitExceeded("max_result_rows exceeds u64 range".to_owned()))?;
    if view.rows > max_rows {
        return Err(crate::Error::LimitExceeded(format!(
            "watch row limit ({max_rows}) exceeded"
        )));
    }
    Ok(())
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

enum BringForwardResult {
    Current(Box<(StandingViewOutcome, StandingView, StandingRelationDelta)>),
    CustodyChanged,
    Rebuild,
}

fn active_tuples_in(evaluated: &Evaluated, predicate: &str) -> Vec<Vec<mneme_core::Value>> {
    match evaluated {
        Evaluated::Session(session) => session.active_relation_tuples(predicate),
        Evaluated::Build(build) => build
            .facts
            .get(predicate)
            .map(|rows| {
                rows.iter()
                    .filter(|(_, data)| data.is_active())
                    .map(|(terms, _)| terms.clone())
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Reuse or advance a cached view, or signal that it must be rebuilt.
fn brought_forward(
    mut view: StandingView,
    workspace: &mut mneme_store::Workspace,
    live: Option<&mneme_store::Workspace>,
    request: &StandingViewRequest,
    target_relation: Option<&str>,
) -> Result<BringForwardResult, crate::Error> {
    let barrier = Barrier::read(live.unwrap_or(workspace), &view.barrier.scopes())?;
    if barrier != view.barrier {
        return Ok(BringForwardResult::CustodyChanged);
    }
    let served = view.evaluated.context().served_revision;
    gate(workspace, served, barrier.generation)?;
    let target = target_revision(workspace, request)?;
    if served == target {
        if !view.sources.is_current(workspace, served)? {
            return Ok(BringForwardResult::CustodyChanged);
        }
        let outcome = StandingViewOutcome {
            refresh: StandingViewRefresh::Reused,
            work: 0,
            context: view.evaluated.context().clone(),
        };
        return Ok(BringForwardResult::Current(Box::new((
            outcome,
            view,
            StandingRelationDelta::Empty,
        ))));
    }
    let Evaluated::Session(mut session) = view.evaluated else {
        return Ok(BringForwardResult::Rebuild);
    };
    // A failed advance may leave the session half-stepped: drop it.
    let (summary, delta) = match target_relation {
        Some(predicate) => match session.advance_to_revision_with_deltas(workspace, Some(target)) {
            Ok((summary, mut deltas)) => {
                let rel_delta = deltas.remove(predicate).unwrap_or_default();
                (summary, StandingRelationDelta::Incremental(rel_delta))
            }
            Err(error @ crate::Error::LimitExceeded(_)) => return Err(error),
            Err(_) => return Ok(BringForwardResult::Rebuild),
        },
        None => match session.advance_to_revision(workspace, Some(target)) {
            Ok(summary) => (summary, StandingRelationDelta::Empty),
            Err(_) => return Ok(BringForwardResult::Rebuild),
        },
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
    Ok(BringForwardResult::Current(Box::new((
        outcome, view, delta,
    ))))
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

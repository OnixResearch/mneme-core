//! Pinned memory views kept across recall calls and advanced by revision deltas.
//!
//! A view is reused only at the exact key it was built for, while the workspace
//! head, the eligibility generation, the custody state it was built under and
//! the on-disk identity of every required source blob and of the scope key
//! trees are all unchanged. Custody is read through a fresh handle under the
//! shared workspace lock. When the head moves under the same generation and
//! custody, a view pinned at the old head is advanced by
//! [`mneme_store::Workspace::revision_delta`] and yields the same snapshot,
//! history and revision sequences a fresh load would. Any refusal falls back
//! to a fresh load.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

pub(crate) mod carry;
pub(crate) mod integrity;

/// Most pinned views one service keeps.
const VIEW_CAPACITY: usize = 4;

/// Retained revisions a memory view resolves pinned citations against.
pub(crate) type RecordHistory = std::collections::BTreeMap<
    (mneme_core::RecordId, mneme_core::RevisionId),
    mneme_core::RecordEnvelope,
>;

/// Committed sequences of the workspace revisions a view looks up.
pub(crate) type RevisionSequences =
    std::collections::BTreeMap<mneme_core::WorkspaceRevisionId, u64>;

/// Key puncture barriers per scope whose content a view may hold.
pub(crate) type PunctureMark =
    std::collections::BTreeMap<mneme_core::ScopeId, Vec<mneme_store::KeyPunctureBarrier>>;

/// What one cached view is pinned to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ViewKey {
    pub(crate) revision: mneme_core::WorkspaceRevisionId,
    scope: mneme_core::ScopeId,
    authorized: crate::engine::Authorization,
    generation: u64,
}

impl ViewKey {
    /// The key a request's view is pinned to under `generation`.
    pub(crate) fn new(request: &crate::model::Request, generation: u64) -> Self {
        ViewKey {
            revision: request.revision,
            scope: request.scope.clone(),
            authorized: crate::engine::access_key(request),
            generation,
        }
    }

    /// Whether `other` differs from this key only in its pinned revision.
    fn same_reader(&self, other: &ViewKey) -> bool {
        let is_same_access = self.scope == other.scope && self.authorized == other.authorized;
        is_same_access && self.generation == other.generation
    }
}

/// Custody state one cached view was built under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CustodyMark {
    /// The suppressions the view itself was constructed with.
    pub(crate) suppressions: Vec<mneme_store::RetentionSuppression>,
    pub(crate) punctures: PunctureMark,
}

impl CustodyMark {
    /// The scopes whose puncture barriers guard this view.
    pub(crate) fn scopes(&self) -> std::collections::BTreeSet<mneme_core::ScopeId> {
        self.punctures.keys().cloned().collect()
    }

    /// Canonical 32-byte BLAKE3 digest combining `keys`, active suppressions,
    /// and every scope's key puncture barriers for fail-closed persistent index fencing.
    pub(crate) fn custody_digest(&self, keys: &integrity::KeyTreeStamp) -> [u8; 32] {
        let mut hasher =
            mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
        hasher.update(b"mneme.recall.custody-mark.v1\0");
        hasher.update(&keys.digest());
        hasher.update(&(self.suppressions.len() as u64).to_le_bytes());
        for suppression in &self.suppressions {
            let repr = format!("{suppression:?}");
            hasher.update(&(repr.len() as u64).to_le_bytes());
            hasher.update(repr.as_bytes());
        }
        hasher.update(&(self.punctures.len() as u64).to_le_bytes());
        for (scope, barriers) in &self.punctures {
            let scope_str = scope.to_string();
            hasher.update(&(scope_str.len() as u64).to_le_bytes());
            hasher.update(scope_str.as_bytes());
            hasher.update(&(barriers.len() as u64).to_le_bytes());
            for barrier in barriers {
                let repr = format!("{barrier:?}");
                hasher.update(&(repr.len() as u64).to_le_bytes());
                hasher.update(repr.as_bytes());
            }
        }
        hasher.finish()
    }
}

/// One pinned view served to a recall attempt, the custody state it was served
/// under, and the key-tree identity it was loaded under.
pub(crate) struct Served {
    pub(crate) pinned: std::sync::Arc<crate::engine::PinnedView>,
    pub(crate) custody: CustodyMark,
    pub(crate) keys: integrity::KeyTreeStamp,
}

/// The retained state behind a view that a delta advance continues from.
pub(crate) struct ViewBase {
    pub(crate) history: RecordHistory,
    pub(crate) sequences: RevisionSequences,
}

/// One cached view and the state that decides whether it may be served.
pub(crate) struct CachedView {
    pub(crate) pinned: std::sync::Arc<crate::engine::PinnedView>,
    pub(crate) base: ViewBase,
    /// The workspace head when the view's history was read.
    pub(crate) head: mneme_core::WorkspaceRevisionId,
    pub(crate) custody: CustodyMark,
    /// The required source blobs and the on-disk identity each was verified at.
    pub(crate) seal: integrity::SourceSeal,
}

impl CachedView {
    /// This view as served to one attempt.
    pub(crate) fn served(&self) -> Served {
        Served {
            pinned: std::sync::Arc::clone(&self.pinned),
            custody: self.custody.clone(),
            keys: self.seal.keys().clone(),
        }
    }
}

/// Everything a snapshot load or a delta advance read for one view.
pub(crate) struct Loaded {
    pub(crate) snapshot: mneme_store::Snapshot,
    pub(crate) base: ViewBase,
    pub(crate) sources: crate::lookup::SourceStates,
    pub(crate) head: mneme_core::WorkspaceRevisionId,
    pub(crate) custody: CustodyMark,
    pub(crate) seal: integrity::SourceSeal,
}

struct Slot {
    cached: CachedView,
    last_used: u64,
}

/// What a reuse check needs to read from the workspace for one cached view.
pub(crate) struct Probe<'a> {
    pub(crate) sequence: u64,
    pub(crate) scopes: std::collections::BTreeSet<mneme_core::ScopeId>,
    /// The on-disk identities the cached view was sealed with.
    pub(crate) seal: &'a integrity::SourceSeal,
}

/// A bounded least-recently-used cache of pinned views.
#[derive(Default)]
pub(crate) struct ViewCache {
    slots: std::collections::BTreeMap<ViewKey, Slot>,
    clock: u64,
    stats: crate::engine::PinnedViewStats,
}

impl ViewCache {
    /// Counters since the service was created.
    pub(crate) fn stats(&self) -> crate::engine::PinnedViewStats {
        self.stats
    }

    /// Drop every cached view.
    pub(crate) fn clear(&mut self) {
        let dropped = crate::engine::reported_amount(self.slots.len() as u128);
        self.stats.invalidated = self.stats.invalidated.saturating_add(dropped);
        self.slots.clear();
    }

    /// Every scope whose custody guards a cached view, at most the scopes of
    /// the views this cache keeps.
    pub(crate) fn scopes(&self) -> std::collections::BTreeSet<mneme_core::ScopeId> {
        self.slots
            .values()
            .flat_map(|slot| slot.cached.custody.punctures.keys().cloned())
            .collect()
    }

    /// The reads a reuse of `key` must confirm, when a view cached at `key`
    /// was read at the current workspace `head`.
    pub(crate) fn probe(
        &self,
        key: &ViewKey,
        head: mneme_core::WorkspaceRevisionId,
    ) -> Option<Probe<'_>> {
        let slot = self.slots.get(key)?;
        if slot.cached.head != head {
            return None;
        }
        Some(Probe {
            sequence: slot.cached.pinned.view.snapshot().sequence,
            scopes: slot.cached.custody.scopes(),
            seal: &slot.cached.seal,
        })
    }

    /// Serve the view cached at `key` when the workspace still pins its
    /// revision and its custody state is unchanged; otherwise drop it.
    ///
    /// Returns the view and its retained-history size, which the caller charges
    /// exactly as a fresh load would.
    pub(crate) fn reuse(
        &mut self,
        key: &ViewKey,
        is_revision_confirmed: bool,
        custody: &CustodyMark,
    ) -> Option<(std::sync::Arc<crate::engine::PinnedView>, usize)> {
        let is_current = self
            .slots
            .get(key)
            .is_some_and(|slot| slot.cached.custody == *custody);
        if !is_current || !is_revision_confirmed {
            if self.slots.remove(key).is_some() {
                self.stats.invalidated = self.stats.invalidated.saturating_add(1);
            }
            return None;
        }
        self.clock = self.clock.saturating_add(1);
        let clock = self.clock;
        let slot = self.slots.get_mut(key)?;
        slot.last_used = clock;
        self.stats.reused = self.stats.reused.saturating_add(1);
        Some((
            std::sync::Arc::clone(&slot.cached.pinned),
            slot.cached.base.history.len(),
        ))
    }

    /// Remove and return a view the same reader pinned at an older head, which
    /// a delta advance can carry to `key`'s revision.
    pub(crate) fn take_base(&mut self, key: &ViewKey) -> Option<CachedView> {
        let from = self
            .slots
            .iter()
            .find(|(cached_key, slot)| {
                let is_head_pinned = cached_key.revision == slot.cached.head;
                is_head_pinned && cached_key.same_reader(key) && cached_key.revision != key.revision
            })
            .map(|(cached_key, _)| cached_key.clone())?;
        self.slots.remove(&from).map(|slot| slot.cached)
    }

    /// Count one cached view dropped before it could be advanced.
    pub(crate) fn note_invalidated(&mut self) {
        self.stats.invalidated = self.stats.invalidated.saturating_add(1);
    }

    /// Count one workspace snapshot a view load read.
    pub(crate) fn note_snapshot_load(&mut self) {
        self.stats.snapshot_loads = self.stats.snapshot_loads.saturating_add(1);
    }

    /// Cache a freshly loaded view.
    pub(crate) fn insert_built(&mut self, key: ViewKey, cached: CachedView) {
        self.stats.built = self.stats.built.saturating_add(1);
        self.insert(key, cached);
    }

    /// Cache a view a delta advance produced.
    pub(crate) fn insert_advanced(&mut self, key: ViewKey, cached: CachedView) {
        self.stats.advanced = self.stats.advanced.saturating_add(1);
        self.insert(key, cached);
    }

    fn insert(&mut self, key: ViewKey, cached: CachedView) {
        if !self.slots.contains_key(&key) && self.slots.len() >= VIEW_CAPACITY {
            let oldest = self
                .slots
                .iter()
                .min_by_key(|(_, slot)| slot.last_used)
                .map(|(oldest, _)| oldest.clone());
            if let Some(oldest) = oldest {
                self.slots.remove(&oldest);
            }
        }
        self.clock = self.clock.saturating_add(1);
        let last_used = self.clock;
        self.slots.insert(key, Slot { cached, last_used });
    }
}

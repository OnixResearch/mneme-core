//! Strictly read-only reactive status streams for [`crate::SyncNode`] backed by `n0-watcher`.
//!
//! Only operational metadata (endpoint identity, allowlisted peer IDs, head sequences/revisions,
//! eligibility generations, and measured ping RTTs) is published through [`SyncNodeStatus`].
//! No record payloads, blob bytes, or cryptographic secrets ever enter this watch state.

const MAX_TRACKED_PEERS: usize = 1_024;
const MAX_TRACKED_HEADS: usize = 4_096;

/// Metadata snapshot of the latest observed head for one `(vault_id, scope)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncHeadState {
    pub sequence: u64,
    pub revision_id: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
}

/// Read-only operational metadata snapshot for a [`crate::SyncNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncNodeStatus {
    pub endpoint_id: iroh::EndpointId,
    pub connected_peers: std::collections::BTreeSet<iroh::EndpointId>,
    pub heads: std::collections::BTreeMap<(String, mneme_core::ScopeId), SyncHeadState>,
    pub eligibility_generations: std::collections::BTreeMap<(String, mneme_core::ScopeId), u64>,
    pub peer_rtt_ms: std::collections::BTreeMap<iroh::EndpointId, u64>,
}

impl SyncNodeStatus {
    /// Construct an empty initial status snapshot for `endpoint_id`.
    pub fn new(endpoint_id: iroh::EndpointId) -> Self {
        Self {
            endpoint_id,
            connected_peers: std::collections::BTreeSet::new(),
            heads: std::collections::BTreeMap::new(),
            eligibility_generations: std::collections::BTreeMap::new(),
            peer_rtt_ms: std::collections::BTreeMap::new(),
        }
    }
}

/// Race-free internal owner of the [`n0_watcher::Watchable`] backing [`crate::SyncNode::status_watcher`].
#[derive(Clone)]
pub(crate) struct SharedNodeStatus {
    state: std::sync::Arc<std::sync::Mutex<SyncNodeStatus>>,
    watchable: n0_watcher::Watchable<SyncNodeStatus>,
}

impl std::fmt::Debug for SharedNodeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedNodeStatus").finish_non_exhaustive()
    }
}

impl SharedNodeStatus {
    pub(crate) fn new(endpoint_id: iroh::EndpointId) -> Self {
        let initial = SyncNodeStatus::new(endpoint_id);
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(initial.clone())),
            watchable: n0_watcher::Watchable::new(initial),
        }
    }

    pub(crate) fn watch(&self) -> n0_watcher::Direct<SyncNodeStatus> {
        self.watchable.watch()
    }

    pub(crate) fn snapshot(&self) -> SyncNodeStatus {
        self.watchable.get()
    }

    pub(crate) fn record_head(
        &self,
        vault_id: &str,
        scope: mneme_core::ScopeId,
        head: SyncHeadState,
    ) {
        self.update(|status| {
            let key = (vault_id.to_owned(), scope);
            if status.heads.contains_key(&key) || status.heads.len() < MAX_TRACKED_HEADS {
                status
                    .eligibility_generations
                    .insert(key.clone(), head.eligibility_generation);
                status.heads.insert(key, head);
            }
        });
    }

    pub(crate) fn record_pull_head(
        &self,
        peer: iroh::EndpointId,
        vault_id: &str,
        scope: mneme_core::ScopeId,
        head: SyncHeadState,
    ) {
        self.update(|status| {
            insert_bounded_peer(&mut status.connected_peers, peer);
            let key = (vault_id.to_owned(), scope);
            if status.heads.contains_key(&key) || status.heads.len() < MAX_TRACKED_HEADS {
                status
                    .eligibility_generations
                    .insert(key.clone(), head.eligibility_generation);
                status.heads.insert(key, head);
            }
        });
    }

    pub(crate) fn record_gossip_head(
        &self,
        origin: iroh::EndpointId,
        vault_id: &str,
        scope: mneme_core::ScopeId,
        sequence: u64,
        revision_id: mneme_core::WorkspaceRevisionId,
    ) {
        self.update(|status| {
            insert_bounded_peer(&mut status.connected_peers, origin);
            let key = (vault_id.to_owned(), scope);
            if !status.heads.contains_key(&key) && status.heads.len() >= MAX_TRACKED_HEADS {
                return;
            }
            if let Some(existing) = status.heads.get(&key)
                && sequence < existing.sequence
            {
                return;
            }
            let eligibility_generation = status
                .eligibility_generations
                .get(&key)
                .copied()
                .unwrap_or(0);
            status.heads.insert(
                key,
                SyncHeadState {
                    sequence,
                    revision_id,
                    eligibility_generation,
                },
            );
        });
    }

    pub(crate) fn record_peer_connected(&self, peer: iroh::EndpointId) {
        self.update(|status| {
            insert_bounded_peer(&mut status.connected_peers, peer);
        });
    }

    pub(crate) fn record_peer_ping(&self, peer: iroh::EndpointId, rtt_ms: u64) {
        self.update(|status| {
            insert_bounded_peer(&mut status.connected_peers, peer);
            if status.peer_rtt_ms.contains_key(&peer)
                || status.peer_rtt_ms.len() < MAX_TRACKED_PEERS
            {
                status.peer_rtt_ms.insert(peer, rtt_ms);
            }
        });
    }

    fn update(&self, mutate: impl FnOnce(&mut SyncNodeStatus)) {
        if let Ok(mut guard) = self.state.lock() {
            mutate(&mut guard);
            let snapshot = guard.clone();
            if self.watchable.set(snapshot).is_err() {
                // Value did not change; no watcher notification needed.
            }
        }
    }
}

fn insert_bounded_peer(
    peers: &mut std::collections::BTreeSet<iroh::EndpointId>,
    peer: iroh::EndpointId,
) {
    if peers.len() < MAX_TRACKED_PEERS {
        peers.insert(peer);
    }
}

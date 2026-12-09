//! Strictly read-only reactive status streams for [`crate::SyncNode`] backed by `n0-watcher`.
//!
//! Only operational metadata (endpoint identity, allowlisted peer IDs, head sequences/revisions,
//! eligibility generations, and measured ping RTTs) is published through [`SyncNodeStatus`].
//! No record payloads, blob bytes, or cryptographic secrets ever enter this watch state.

const MAX_TRACKED_PEERS: usize = 1_024;
const MAX_LOCAL_HEADS: usize = 2_048;
const MAX_GOSSIP_ONLY_HEADS: usize = 2_048;

type HeadKey = (String, mneme_core::ScopeId);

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
    pub heads: std::collections::BTreeMap<HeadKey, SyncHeadState>,
    pub eligibility_generations: std::collections::BTreeMap<HeadKey, u64>,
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

struct NodeStatusInner {
    status: SyncNodeStatus,
    local_heads: std::collections::BTreeSet<HeadKey>,
    gossip_only_heads: std::collections::VecDeque<HeadKey>,
}

/// Race-free internal owner of the [`n0_watcher::Watchable`] backing [`crate::SyncNode::status_watcher`].
#[derive(Clone)]
pub(crate) struct SharedNodeStatus {
    inner: std::sync::Arc<std::sync::Mutex<NodeStatusInner>>,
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
            inner: std::sync::Arc::new(std::sync::Mutex::new(NodeStatusInner {
                status: initial.clone(),
                local_heads: std::collections::BTreeSet::new(),
                gossip_only_heads: std::collections::VecDeque::new(),
            })),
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
        self.update(|inner| {
            record_local_head_inner(inner, (vault_id.to_owned(), scope), head);
        });
    }

    pub(crate) fn record_pull_head(
        &self,
        peer: iroh::EndpointId,
        vault_id: &str,
        scope: mneme_core::ScopeId,
        head: SyncHeadState,
    ) {
        self.update(|inner| {
            insert_bounded_peer(&mut inner.status.connected_peers, peer);
            record_local_head_inner(inner, (vault_id.to_owned(), scope), head);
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
        self.update(|inner| {
            insert_bounded_peer(&mut inner.status.connected_peers, origin);
            let key = (vault_id.to_owned(), scope);
            if let Some(existing) = inner.status.heads.get(&key)
                && sequence < existing.sequence
            {
                return;
            }
            if !inner.local_heads.contains(&key) && !inner.status.heads.contains_key(&key) {
                while inner.gossip_only_heads.len() >= MAX_GOSSIP_ONLY_HEADS {
                    let Some(evicted) = inner.gossip_only_heads.pop_front() else {
                        break;
                    };
                    if !inner.local_heads.contains(&evicted) {
                        let _ = inner.status.heads.remove(&evicted);
                    }
                }
                inner.gossip_only_heads.push_back(key.clone());
            }
            let eligibility_generation = inner
                .status
                .eligibility_generations
                .get(&key)
                .copied()
                .unwrap_or(0);
            inner.status.heads.insert(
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
        self.update(|inner| {
            insert_bounded_peer(&mut inner.status.connected_peers, peer);
        });
    }

    pub(crate) fn record_peer_ping(&self, peer: iroh::EndpointId, rtt_ms: u64) {
        self.update(|inner| {
            insert_bounded_peer(&mut inner.status.connected_peers, peer);
            if inner.status.peer_rtt_ms.contains_key(&peer)
                || inner.status.peer_rtt_ms.len() < MAX_TRACKED_PEERS
            {
                inner.status.peer_rtt_ms.insert(peer, rtt_ms);
            }
        });
    }

    /// Prune a revoked or unauthorized peer from `connected_peers` and `peer_rtt_ms`.
    pub(crate) fn remove_peer(&self, peer: iroh::EndpointId) {
        self.update(|inner| {
            let _ = inner.status.connected_peers.remove(&peer);
            let _ = inner.status.peer_rtt_ms.remove(&peer);
        });
    }

    fn update(&self, mutate: impl FnOnce(&mut NodeStatusInner)) {
        if let Ok(mut guard) = self.inner.lock() {
            mutate(&mut guard);
            let snapshot = guard.status.clone();
            if self.watchable.set(snapshot).is_err() {
                // Value did not change; no watcher notification needed.
            }
        }
    }
}

fn record_local_head_inner(inner: &mut NodeStatusInner, key: HeadKey, head: SyncHeadState) {
    if !inner.local_heads.contains(&key) {
        if inner.local_heads.len() >= MAX_LOCAL_HEADS {
            return;
        }
        inner.gossip_only_heads.retain(|entry| entry != &key);
        inner.local_heads.insert(key.clone());
    }
    inner
        .status
        .eligibility_generations
        .insert(key.clone(), head.eligibility_generation);
    inner.status.heads.insert(key, head);
}

fn insert_bounded_peer(
    peers: &mut std::collections::BTreeSet<iroh::EndpointId>,
    peer: iroh::EndpointId,
) {
    if peers.len() < MAX_TRACKED_PEERS {
        peers.insert(peer);
    }
}

//! Async Iroh sync node combining allowlisted blobs, control, discovery, RBSR, and gossip.

#![allow(
    unknown_lints,
    assertion_density,
    path_segment_repetition,
    fragile_exhaustive_enum_match,
    unbounded_collection_growth,
    compound_condition,
    allocation_in_loop
)] // returns typed Result failures instead of panicking; SyncNode* matches module domain; exhaustive match on closed control enum; max_pulls and chunking bound allocations; compound checks verify receipt equivalence

use std::str::FromStr;

use n0_future::StreamExt;

/// Configuration for binding a [`SyncNode`].
#[derive(Clone)]
pub struct SyncNodeConfig {
    pub secret_key: iroh::SecretKey,
    pub allowlist: crate::trust::SharedAllowlist,
    pub revocations: crate::capability::SharedRevocationSet,
    pub trusted_roots: std::collections::BTreeSet<iroh::EndpointId>,
    pub clock: std::sync::Arc<dyn mneme_store::Clock>,
    pub discovery: crate::protocol::DiscoveryMode,
    pub relay: crate::protocol::RelayPreference,
    pub bind_addrs: Vec<std::net::SocketAddr>,
}

impl std::fmt::Debug for SyncNodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncNodeConfig")
            .field("node_id", &self.secret_key.public())
            .field("trusted_roots_count", &self.trusted_roots.len())
            .field("discovery", &self.discovery)
            .field("relay", &self.relay)
            .field("bind_addrs", &self.bind_addrs)
            .finish()
    }
}

/// Factory constructing a fresh [`mneme_store::WorkspaceConfig`] per store open/restore.
pub type WorkspaceConfigFactory =
    std::sync::Arc<dyn Fn() -> mneme_store::WorkspaceConfig + Send + Sync>;

/// Request parameters for pulling a scope from an allowlisted peer.
pub struct PullRequest {
    pub peer: iroh::EndpointId,
    pub scope: mneme_core::ScopeId,
    pub destination: std::path::PathBuf,
    pub state_dir: Option<std::path::PathBuf>,
    pub workspace_config: WorkspaceConfigFactory,
}

/// Telemetry describing RBSR control exchange and `iroh-blobs` transfers during one pull.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncTransferStats {
    pub rbsr_rounds: u64,
    pub control_bytes_sent: u64,
    pub control_bytes_received: u64,
    pub rbsr_remote_only_items: u64,
    pub rbsr_local_only_items: u64,
    pub blobs_fetched: u64,
    pub blob_bytes_fetched: u64,
}

/// Result of one verified pull from an allowlisted peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullOutcome {
    pub disposition: crate::bundle::PullDisposition,
    pub snapshot: crate::protocol::VaultSnapshotInfo,
    pub local_revision: mneme_core::WorkspaceRevisionId,
    pub local_sequence: u64,
    pub verify_report: mneme_store::VerifyReport,
    pub stats: SyncTransferStats,
}

/// Active `iroh-gossip` subscription scoped to one vault's private topic.
pub struct VaultGossipTopic {
    vault_id: String,
    secret_key: iroh::SecretKey,
    auth: crate::protocol::CapabilityAuthorizer,
    hlc: crate::protocol::SharedSyncHlc,
    tree_heads: crate::transparency::SharedTreeHeadTracker,
    status: crate::watch::SharedNodeStatus,
    high_water: std::collections::BTreeMap<(mneme_core::ScopeId, iroh::EndpointId), u64>,
    topic: iroh_gossip::GossipTopic,
}

impl VaultGossipTopic {
    /// Wait until at least one allowlisted neighbor is connected on the topic.
    pub async fn joined(&mut self) -> crate::error::Result<()> {
        self.topic
            .joined()
            .await
            .map_err(|error| crate::error::Failure::Protocol(format!("gossip join: {error}")))
    }

    /// Broadcast a signed lightweight `(vault_id, head_revision_digest, seq)` announcement.
    pub async fn broadcast_head(
        &mut self,
        info: &crate::protocol::VaultSnapshotInfo,
    ) -> crate::error::Result<()> {
        let mut announcement = info.to_announcement();
        announcement.hlc = Some(self.hlc.tick()?);
        let announcement = announcement.signed(&self.secret_key)?;
        let bytes = announcement.encode()?;
        self.topic
            .broadcast(bytes)
            .await
            .map_err(|error| crate::error::Failure::Protocol(format!("gossip broadcast: {error}")))
    }

    /// Broadcast a signed [`crate::capability::RevocationTombstone`] over the vault topic.
    pub async fn broadcast_revocation(
        &mut self,
        tombstone: &crate::capability::RevocationTombstone,
    ) -> crate::error::Result<()> {
        tombstone.verify_signature()?;
        let encoded = serde_json::to_vec(tombstone).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode revocation gossip: {error}"))
        })?;
        if encoded.len() > crate::protocol::MAX_GOSSIP_MESSAGE_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: encoded.len() as u64,
                limit_bytes: crate::protocol::MAX_GOSSIP_MESSAGE_BYTES as u64,
            });
        }
        self.topic
            .broadcast(bytes::Bytes::from(encoded))
            .await
            .map_err(|error| {
                crate::error::Failure::Protocol(format!("gossip revocation broadcast: {error}"))
            })
    }

    /// Broadcast a compact self-verifying [`crate::transparency::EquivocationProof`] over gossip.
    pub async fn broadcast_equivocation(
        &mut self,
        proof: &crate::transparency::EquivocationProof,
    ) -> crate::error::Result<()> {
        if !proof.verify()? {
            return Err(crate::error::Failure::Protocol(
                "refusing to gossip unverified equivocation proof".to_owned(),
            ));
        }
        let encoded = proof.encode()?;
        self.topic.broadcast(encoded).await.map_err(|error| {
            crate::error::Failure::Protocol(format!("gossip equivocation broadcast: {error}"))
        })
    }

    /// Receive the next authorized, Ed25519-signed, monotonic [`crate::protocol::HeadAnnouncement`].
    ///
    /// Signed revocation tombstones from authorized revokers received on the
    /// topic are verified and merged into [`crate::capability::SharedRevocationSet`].
    /// Unsigned announcements, untrusted revokers, unauthorized origins,
    /// mismatched `vault_id` payloads, and rollback sequences are ignored
    /// without mutating local state.
    pub async fn next_announcement(
        &mut self,
    ) -> crate::error::Result<Option<(iroh::EndpointId, crate::protocol::HeadAnnouncement)>> {
        while let Some(item) = self.topic.next().await {
            let event = item.map_err(|error| {
                crate::error::Failure::Protocol(format!("gossip stream: {error}"))
            })?;
            let iroh_gossip::Event::Received(message) = event else {
                continue;
            };
            if let Some(announcement) = self.accept_gossip(&message) {
                return Ok(Some(announcement));
            }
        }
        Ok(None)
    }

    /// Classify one gossip message, consuming equivocations and revocations first.
    fn accept_gossip(
        &mut self,
        message: &iroh_gossip::Message,
    ) -> Option<(iroh::EndpointId, crate::protocol::HeadAnnouncement)> {
        let peers = self.auth.policy_peers().ok()?;
        let required = crate::capability::CapabilityAuthority::SyncPull;
        if self.auth.durable_policy.is_some()
            && !self
                .auth
                .permits_connection_with_peers(&peers, message.delivered_from, required)
        {
            return None;
        }
        if self.consume_equivocation(&message.content) {
            return None;
        }
        if self.consume_revocation(&message.content, &peers) {
            return None;
        }
        self.accept_announcement(&message.content, &peers)
    }

    /// Record a verified equivocation proof for this vault; malformed or
    /// foreign proofs fall through to revocation and announcement handling.
    fn consume_equivocation(&mut self, content: &[u8]) -> bool {
        if content.len() > crate::protocol::MAX_GOSSIP_MESSAGE_BYTES {
            return false;
        }
        let Ok(proof) = crate::transparency::EquivocationProof::decode_verified(content) else {
            return false;
        };
        if proof.sth_first.vault_id != self.vault_id {
            return false;
        }
        if self.tree_heads.record_verified_equivocation(proof).is_err() {
            // Already validated by `decode_verified`; ignore duplicate/lock error.
        }
        true
    }

    /// Merge an authorized revocation tombstone for this vault.
    fn consume_revocation(
        &mut self,
        content: &[u8],
        peers: &crate::trust::SharedAllowlist,
    ) -> bool {
        if content.len() > crate::protocol::MAX_GOSSIP_MESSAGE_BYTES {
            return false;
        }
        let Ok(tombstone) =
            serde_json::from_slice::<crate::capability::RevocationTombstone>(content)
        else {
            return false;
        };
        if tombstone.vault_id != self.vault_id {
            return false;
        }
        let revokers = self.auth.effective_revokers(peers);
        if let Err(error) = self
            .auth
            .revocations
            .insert_authorized(tombstone, &revokers)
        {
            tracing::debug!(%error, "ignoring untrusted or conflicting gossip revocation");
        }
        true
    }

    /// Accept a signed, authorized, strictly monotonic announcement.
    fn accept_announcement(
        &mut self,
        content: &[u8],
        peers: &crate::trust::SharedAllowlist,
    ) -> Option<(iroh::EndpointId, crate::protocol::HeadAnnouncement)> {
        let Ok(announcement) = crate::protocol::HeadAnnouncement::decode(content) else {
            return None;
        };
        let Ok(origin) = announcement.verify_signature() else {
            return None;
        };
        if announcement.vault_id != self.vault_id {
            return None;
        }
        let Ok(scope) = crate::protocol::parse_scope_id(&announcement.scope) else {
            return None;
        };
        let required = crate::capability::CapabilityAuthority::SyncPull;
        if !peers.allows_scope(origin, &scope)
            && !self
                .auth
                .has_scoped_lease(origin, &self.vault_id, &scope, required)
        {
            return None;
        }
        if let Some(remote_hlc) = announcement.hlc
            && self.hlc.observe(remote_hlc).is_err()
        {
            return None;
        }
        let key = (scope.clone(), origin);
        if let Some(&prev_seq) = self.high_water.get(&key)
            && announcement.seq <= prev_seq
        {
            return None;
        }
        let Ok(revision_id) =
            mneme_core::WorkspaceRevisionId::from_hex(&announcement.head_revision)
        else {
            return None;
        };
        self.high_water.insert(key, announcement.seq);
        self.status.record_gossip_head(
            origin,
            &announcement.vault_id,
            scope,
            announcement.seq,
            revision_id,
        );
        Some((origin, announcement))
    }
}

/// Peer-to-peer Mneme sync node running over Iroh QUIC.
#[derive(Clone)]
pub struct SyncNode {
    secret_key: iroh::SecretKey,
    transport: crate::transport::IrohTransport,
    router: iroh::protocol::Router,
    memory_lookup: iroh::address_lookup::memory::MemoryLookup,
    discovery: crate::protocol::DiscoveryMode,
    relay: crate::protocol::RelayPreference,
    blinded_replay: crate::discovery::SharedBlindedReplayGuard,
    rendezvous_replay: crate::discovery::SharedRendezvousReplayGuard,
    private_relays: Option<crate::protocol::PrivateRelayAllowlist>,
    relays_disabled: bool,
    auth: crate::protocol::CapabilityAuthorizer,
    hlc: crate::protocol::SharedSyncHlc,
    tree_heads: crate::transparency::SharedTreeHeadTracker,
    scopes: crate::protocol::SharedScopeTable,
    status: crate::watch::SharedNodeStatus,
    ping_metrics: std::sync::Arc<iroh_ping::Metrics>,
}

impl std::fmt::Debug for SyncNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncNode")
            .field("node_id", &self.transport.node_id())
            .finish()
    }
}

impl SyncNode {
    /// Bind an Iroh endpoint and start capability-enforced blobs, gossip, and control protocols.
    pub async fn bind(config: SyncNodeConfig) -> crate::error::Result<Self> {
        Self::bind_inner(config, None, Vec::new()).await
    }

    /// Bind with a durable peer allowlist and revocation set rechecked at authorization boundaries.
    /// The on-disk list takes precedence over `config.allowlist`; tombstones join `config.revocations`.
    pub async fn bind_with_live_policy(
        config: SyncNodeConfig,
        paths: &crate::state::SyncPaths,
    ) -> crate::error::Result<Self> {
        let policy =
            crate::capability::policy::LiveAuthorization::open(paths, &config.revocations)?;
        Self::bind_inner(config, Some(std::sync::Arc::new(policy)), Vec::new()).await
    }

    /// Bind an Iroh endpoint with additional custom ALPN protocol handlers registered on the
    /// node's confined [`iroh::protocol::Router`].
    ///
    /// Reserved built-in ALPNs ([`crate::protocol::SYNC_CONTROL_ALPN`], `iroh_blobs::ALPN`,
    /// `iroh_gossip::ALPN`, `iroh_ping::ALPN`), empty or oversized ALPNs, and duplicate entries fail closed with
    /// [`crate::error::Failure::InvalidConfig`] before any socket is bound. The underlying
    /// `iroh::Endpoint` remains encapsulated, so `PrivateOnly` and `Disabled` relay policies
    /// apply identically to built-in and custom ALPNs.
    pub async fn bind_with_protocols<I, A, H>(
        config: SyncNodeConfig,
        extra_protocols: I,
    ) -> crate::error::Result<Self>
    where
        I: IntoIterator<Item = (A, H)>,
        A: AsRef<[u8]>,
        H: Into<Box<dyn iroh::protocol::DynProtocolHandler>>,
    {
        let validated = validate_extra_protocols(extra_protocols)?;
        Self::bind_inner(config, None, validated).await
    }

    /// Bind with a durable peer allowlist/revocation policy and additional custom ALPN handlers
    /// on the node's confined [`iroh::protocol::Router`].
    ///
    /// Applies the same ALPN validation and endpoint confinement guarantees as
    /// [`Self::bind_with_protocols`] and [`Self::bind_with_live_policy`].
    pub async fn bind_with_live_policy_and_protocols<I, A, H>(
        config: SyncNodeConfig,
        paths: &crate::state::SyncPaths,
        extra_protocols: I,
    ) -> crate::error::Result<Self>
    where
        I: IntoIterator<Item = (A, H)>,
        A: AsRef<[u8]>,
        H: Into<Box<dyn iroh::protocol::DynProtocolHandler>>,
    {
        let validated = validate_extra_protocols(extra_protocols)?;
        let policy =
            crate::capability::policy::LiveAuthorization::open(paths, &config.revocations)?;
        Self::bind_inner(config, Some(std::sync::Arc::new(policy)), validated).await
    }

    async fn bind_inner(
        config: SyncNodeConfig,
        durable_policy: Option<std::sync::Arc<crate::capability::policy::LiveAuthorization>>,
        extra_protocols: Vec<(Vec<u8>, Box<dyn iroh::protocol::DynProtocolHandler>)>,
    ) -> crate::error::Result<Self> {
        config.discovery.validate()?;
        validate_discovery_relay_compatibility(&config.discovery, &config.relay)?;
        let memory_lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let confined: LookupConfined =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut trusted_roots = config.trusted_roots.clone();
        trusted_roots.insert(config.secret_key.public());

        let scopes: crate::protocol::SharedScopeTable = std::sync::Arc::new(
            std::sync::RwLock::new(crate::protocol::SyncScopeTable::new()),
        );
        let auth = crate::protocol::CapabilityAuthorizer {
            durable_policy,
            allowlist: config.allowlist.clone(),
            leases: crate::capability::SharedCapabilityLeases::new(),
            trusted_roots,
            revocations: config.revocations.clone(),
            authorized_issuers: crate::capability::SharedAuthorizedIssuers::new(),
            scopes: scopes.clone(),
            clock: std::sync::Arc::clone(&config.clock),
        };
        let endpoint = bind_iroh_endpoint(&config, &memory_lookup, &auth, &confined).await?;
        let blobs = crate::blobstore::DiskBlobStore::new()?;
        let gossip = iroh_gossip::Gossip::builder().spawn(endpoint.clone());
        let private_relays = config.relay.private_allowlist().cloned();
        let relays_disabled = matches!(config.relay, crate::protocol::RelayPreference::Disabled);
        let should_confine_lookup = private_relays.is_some()
            || config.discovery.requires_strict_confinement()
            || (relays_disabled && config.discovery.is_confined_discovery());
        if should_confine_lookup {
            confine_address_lookup(&endpoint, &memory_lookup, &confined)?;
        }

        let status = crate::watch::SharedNodeStatus::new(endpoint.id());
        let ping_metrics = std::sync::Arc::new(iroh_ping::Metrics::default());

        let blobs_events = crate::protocol::spawn_scoped_blobs_events(auth.clone());
        let blobs_handler = crate::protocol::CapabilityProtocol::new(
            auth.clone(),
            crate::capability::CapabilityAuthority::SyncPull,
            crate::blobstore::DiskBlobsProtocol::new(blobs.clone(), blobs_events),
        )
        .with_status(status.clone());
        let gossip_handler = crate::protocol::CapabilityProtocol::new(
            auth.clone(),
            crate::capability::CapabilityAuthority::SyncPull,
            gossip.clone(),
        )
        .with_status(status.clone());
        let hlc = crate::protocol::SharedSyncHlc::new(std::sync::Arc::clone(&config.clock));
        let control_handler =
            crate::protocol::SyncControlHandler::new(auth.clone(), scopes.clone(), hlc.clone())
                .with_status(status.clone());
        let ping_handler = crate::ping::AllowlistedPingProtocol::new(
            auth.clone(),
            std::sync::Arc::clone(&ping_metrics),
            status.clone(),
        );

        let mut router_builder = iroh::protocol::Router::builder(endpoint.clone())
            .accept(iroh_blobs::ALPN, blobs_handler)
            .accept(iroh_gossip::ALPN, gossip_handler)
            .accept(crate::protocol::SYNC_CONTROL_ALPN, control_handler)
            .accept(iroh_ping::ALPN, ping_handler);
        for (alpn, handler) in extra_protocols {
            router_builder = router_builder.accept(alpn, handler);
        }
        let router = router_builder.spawn();

        let transport = crate::transport::IrohTransport::new(endpoint, blobs, gossip);

        Ok(Self {
            secret_key: config.secret_key,
            transport,
            router,
            memory_lookup,
            discovery: config.discovery,
            relay: config.relay,
            blinded_replay: crate::discovery::SharedBlindedReplayGuard::new(),
            rendezvous_replay: crate::discovery::SharedRendezvousReplayGuard::new(),
            private_relays,
            relays_disabled,
            auth,
            hlc,
            tree_heads: crate::transparency::SharedTreeHeadTracker::new(),
            scopes,
            status,
            ping_metrics,
        })
    }

    /// Access the live peer history-tree head tracker and verified equivocation proofs.
    pub const fn tree_heads(&self) -> &crate::transparency::SharedTreeHeadTracker {
        &self.tree_heads
    }

    /// Return this node's current Hybrid Logical Clock watermark.
    pub fn current_hlc(&self) -> mneme_kernel::hlc::HybridTimestamp {
        self.hlc.current()
    }

    /// Configure the maximum permitted HLC physical clock skew in nanoseconds.
    pub fn set_hlc_max_skew_ns(&self, max_skew_ns: i64) {
        self.hlc.set_max_skew_ns(max_skew_ns);
    }

    /// Return this node's Ed25519 identity.
    pub fn node_id(&self) -> iroh::EndpointId {
        self.transport.node_id()
    }

    /// Return this node's current socket/relay address information.
    pub fn addr(&self) -> iroh::EndpointAddr {
        self.transport.addr()
    }

    /// Register a peer's explicit address in local memory lookup without granting trust.
    ///
    /// Under [`crate::protocol::RelayPreference::PrivateOnly`], relay URLs are rewritten to
    /// the exact configured URL they canonically match, or stripped when they match none,
    /// before Iroh ever sees the address. Under [`crate::protocol::RelayPreference::Disabled`],
    /// all relay URLs are stripped so only direct addresses enter the node's lookup.
    pub fn add_peer_addr(&self, addr: iroh::EndpointAddr) {
        let admitted = if self.relays_disabled {
            strip_all_relay_addrs(addr)
        } else if let Some(allowlist) = &self.private_relays {
            allowlist.retain_permitted(addr)
        } else {
            addr
        };
        self.memory_lookup.add_endpoint_info(admitted);
    }

    /// Return the address registered for `peer` through [`Self::add_peer_addr`], as Iroh
    /// will resolve it (after any `PrivateOnly` relay rewriting).
    pub fn registered_peer_addr(&self, peer: iroh::EndpointId) -> Option<iroh::EndpointAddr> {
        self.memory_lookup
            .get_endpoint_info(peer)
            .map(iroh::EndpointAddr::from)
    }

    /// Open a QUIC connection to `addr` on `alpn` through the node's dial policy.
    ///
    /// Under [`crate::protocol::RelayPreference::PrivateOnly`], a target carrying any relay
    /// URL that is not exactly configured is rejected locally, and a bare peer identity
    /// resolves only through addresses registered with [`Self::add_peer_addr`].
    pub async fn connect(
        &self,
        addr: impl Into<iroh::EndpointAddr>,
        alpn: &[u8],
    ) -> Result<iroh::endpoint::Connection, iroh::endpoint::ConnectError> {
        self.transport.endpoint().connect(addr, alpn).await
    }

    /// Return the private relay allowlist enforced by this node, if any.
    pub const fn private_relays(&self) -> Option<&crate::protocol::PrivateRelayAllowlist> {
        self.private_relays.as_ref()
    }

    /// Return the active [`crate::protocol::DiscoveryMode`] configured for this node.
    pub const fn discovery_mode(&self) -> &crate::protocol::DiscoveryMode {
        &self.discovery
    }

    /// Build a canonical, secret-free [`crate::ticket::VaultPairingTicket`] advertising this node's
    /// sanitized endpoint address, `vault_id`, bounded `scopes`, secret-free discovery mode, and
    /// relay preference.
    pub fn pairing_ticket(
        &self,
        vault_id: impl Into<String>,
        scopes: Vec<mneme_core::ScopeId>,
        issued_at_unix_secs: u64,
    ) -> crate::error::Result<crate::ticket::VaultPairingTicket> {
        let mut discovery =
            crate::ticket::PairingDiscoveryMode::from_discovery_mode(&self.discovery)?;
        if let crate::ticket::PairingDiscoveryMode::PrivateRendezvous { servers, .. } =
            &mut discovery
        {
            for server in servers {
                if self.relays_disabled {
                    *server = strip_all_relay_addrs(server.clone());
                } else if let Some(allowlist) = &self.private_relays {
                    *server = allowlist.retain_permitted(server.clone());
                }
            }
        }
        crate::ticket::VaultPairingTicket::new(
            self.sanitized_local_addr(),
            vault_id,
            scopes,
            discovery,
            self.relay.clone(),
            issued_at_unix_secs,
        )
    }

    /// Return a strictly read-only [`n0_watcher::Direct`] watcher observing this node's metadata status.
    pub fn status_watcher(&self) -> n0_watcher::Direct<crate::watch::SyncNodeStatus> {
        self.status.watch()
    }

    /// Return the latest read-only [`crate::watch::SyncNodeStatus`] metadata snapshot for this node.
    pub fn status_snapshot(&self) -> crate::watch::SyncNodeStatus {
        self.status.snapshot()
    }

    /// Send a bounded `iroh/ping/0` probe to `target` within `timeout`, validating the exact `PONG`
    /// response without panicking and recording measured RTT and peer liveness in [`Self::status_watcher`].
    pub async fn ping_peer(
        &self,
        target: impl Into<iroh::EndpointAddr>,
        timeout: std::time::Duration,
    ) -> crate::error::Result<crate::ping::PeerPingReport> {
        crate::ping::execute_ping(
            self.transport.endpoint(),
            target.into(),
            timeout,
            &self.ping_metrics,
            &self.status,
        )
        .await
    }

    /// Return the shared `iroh-ping` metrics counters for valid pings sent and received by this node.
    pub const fn ping_metrics(&self) -> &std::sync::Arc<iroh_ping::Metrics> {
        &self.ping_metrics
    }

    /// Return the count of Iroh address-lookup services currently active on this node's endpoint.
    ///
    /// Under [`crate::protocol::DiscoveryMode::BlindedDht`] and
    /// [`crate::protocol::DiscoveryMode::PrivateRendezvous`], this is always `1` (the node's
    /// explicit filtered memory lookup, with zero mDNS, zero Mainline DHT, and zero ambient
    /// gossip lookup).
    pub fn address_lookup_service_count(&self) -> crate::error::Result<u64> {
        let services = self
            .transport
            .endpoint()
            .address_lookup()
            .map_err(|error| {
                crate::error::Failure::Transport(format!("endpoint address lookup: {error}"))
            })?;
        Ok(services.len() as u64)
    }

    fn sanitized_local_addr(&self) -> iroh::EndpointAddr {
        let addr = self.addr();
        if self.relays_disabled {
            strip_all_relay_addrs(addr)
        } else if let Some(allowlist) = &self.private_relays {
            allowlist.retain_permitted(addr)
        } else {
            addr
        }
    }

    /// Seal and publish this node's encrypted [`crate::discovery::BlindedAnnouncement`]
    /// into `store` under its current epoch's blinded slot key.
    ///
    /// Requires [`crate::protocol::DiscoveryMode::BlindedDht`].
    pub fn publish_blinded_announcement(
        &self,
        store: &dyn crate::discovery::BlindedDiscoveryStore,
    ) -> crate::error::Result<crate::discovery::BlindedAnnouncement> {
        let crate::protocol::DiscoveryMode::BlindedDht(config) = &self.discovery else {
            return Err(crate::error::Failure::InvalidConfig(
                "publish_blinded_announcement requires DiscoveryMode::BlindedDht".to_owned(),
            ));
        };
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.auth.clock.now())?;
        let local_addr = self.sanitized_local_addr();
        let announcement = crate::discovery::BlindedAnnouncement::seal(
            config,
            &self.secret_key,
            &local_addr,
            now_secs,
        )?;
        store.put(announcement.clone(), now_secs)?;
        Ok(announcement)
    }

    /// Verify, decrypt, replay-check, and admit one [`crate::discovery::BlindedAnnouncement`]
    /// for an allowlisted `expected_peer`, feeding its address into local memory lookup
    /// without granting trust.
    pub fn ingest_blinded_announcement(
        &self,
        announcement: &crate::discovery::BlindedAnnouncement,
        expected_peer: iroh::EndpointId,
    ) -> crate::error::Result<crate::discovery::VerifiedBlindedAnnouncement> {
        let crate::protocol::DiscoveryMode::BlindedDht(config) = &self.discovery else {
            return Err(crate::error::Failure::InvalidConfig(
                "ingest_blinded_announcement requires DiscoveryMode::BlindedDht".to_owned(),
            ));
        };
        let allowlist = self.auth.policy_peers()?.snapshot()?;
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.auth.clock.now())?;
        let verified = announcement.open(config, expected_peer, &allowlist, now_secs)?;
        self.blinded_replay.check_and_record(&verified)?;
        self.add_peer_addr(verified.addr.clone());
        Ok(verified)
    }

    /// Query `store` for epoch-rotated blinded slots belonging to peers in [`crate::trust::PeerAllowlist`],
    /// authenticate and decrypt each announcement fail-closed, and register verified peer addresses
    /// in local memory lookup.
    pub fn discover_blinded_peers(
        &self,
        store: &dyn crate::discovery::BlindedDiscoveryStore,
    ) -> crate::error::Result<Vec<crate::discovery::VerifiedBlindedAnnouncement>> {
        let crate::protocol::DiscoveryMode::BlindedDht(config) = &self.discovery else {
            return Err(crate::error::Failure::InvalidConfig(
                "discover_blinded_peers requires DiscoveryMode::BlindedDht".to_owned(),
            ));
        };
        config.validate()?;
        let allowlist = self.auth.policy_peers()?.snapshot()?;
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.auth.clock.now())?;
        let epochs = config.lookup_epochs(now_secs)?;
        let local_id = self.node_id();
        let max_peers = usize::try_from(config.max_peers_per_query).map_err(|_| {
            crate::error::Failure::InvalidConfig("blinded max_peers_per_query overflow".to_owned())
        })?;

        let mut discovered = Vec::new();
        for peer in allowlist
            .peers()
            .filter(|entry| entry.node_id != local_id)
            .take(max_peers)
        {
            for &epoch in &epochs {
                let slot_key = crate::discovery::derive_blinded_slot_key(
                    &config.namespace_key,
                    peer.node_id,
                    epoch,
                );
                let Some(envelope) = store.get(&slot_key, now_secs)? else {
                    continue;
                };
                let verified = match envelope.open(config, peer.node_id, &allowlist, now_secs) {
                    Ok(verified) => verified,
                    Err(error) => {
                        tracing::warn!(
                            peer = %peer.node_id,
                            epoch,
                            %error,
                            "ignoring invalid or expired blinded announcement slot"
                        );
                        continue;
                    }
                };
                if let Err(error) = self.blinded_replay.check_and_record_poll(&verified) {
                    tracing::warn!(
                        peer = %peer.node_id,
                        epoch,
                        %error,
                        "ignoring replayed or rolled-back blinded announcement slot"
                    );
                    continue;
                }
                self.add_peer_addr(verified.addr.clone());
                discovered.push(verified);
                break;
            }
        }
        Ok(discovered)
    }

    /// Discover allowlisted peers via [`Self::discover_blinded_peers`] and subscribe to
    /// `vault_id`'s gossip topic using the discovered peers as bootstrap neighbors.
    pub async fn subscribe_gossip_with_blinded_discovery(
        &self,
        vault_id: &str,
        store: &dyn crate::discovery::BlindedDiscoveryStore,
    ) -> crate::error::Result<(VaultGossipTopic, Vec<iroh::EndpointId>)> {
        let discovered = self.discover_blinded_peers(store)?;
        let peer_ids: Vec<iroh::EndpointId> =
            discovered.into_iter().map(|entry| entry.peer_id).collect();
        let topic = self.subscribe_gossip(vault_id, peer_ids.clone()).await?;
        Ok((topic, peer_ids))
    }

    /// Perform single-round-trip `AnnounceAndQuery` against the configured private
    /// rendezvous server(s), verify each returned peer against `topic_key` and
    /// [`crate::trust::PeerAllowlist`], and register verified addresses in local memory lookup.
    ///
    /// Fails closed if no configured rendezvous server responds; never falls back to public DHT
    /// or mDNS.
    pub async fn discover_rendezvous_peers(
        &self,
    ) -> crate::error::Result<Vec<crate::discovery::VerifiedRendezvousPeer>> {
        let crate::protocol::DiscoveryMode::PrivateRendezvous(config) = &self.discovery else {
            return Err(crate::error::Failure::InvalidConfig(
                "discover_rendezvous_peers requires DiscoveryMode::PrivateRendezvous".to_owned(),
            ));
        };
        config.validate()?;
        let allowlist = self.auth.policy_peers()?.snapshot()?;
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.auth.clock.now())?;
        let local_addr = self.sanitized_local_addr();
        let max_peers = usize::try_from(config.max_peers_per_query).map_err(|_| {
            crate::error::Failure::InvalidConfig(
                "rendezvous max_peers_per_query overflow".to_owned(),
            )
        })?;

        let mut merged = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut succeeded_servers: u64 = 0;
        let mut last_error: Option<crate::error::Failure> = None;

        for server in &config.servers {
            let announcement = crate::discovery::RendezvousAnnouncement::create(
                config,
                &self.secret_key,
                &local_addr,
                now_secs,
            )?;
            let target = if let Some(relay_allowlist) = &self.private_relays {
                relay_allowlist.retain_permitted(server.clone())
            } else {
                server.clone()
            };
            match crate::discovery::RendezvousClient::announce_and_query_with_replay_on_endpoint(
                self.transport.endpoint(),
                &target,
                config,
                announcement,
                &allowlist,
                Some(&self.rendezvous_replay),
                now_secs,
            )
            .await
            {
                Ok(peers) => {
                    succeeded_servers = succeeded_servers.saturating_add(1);
                    for peer in peers {
                        if merged.len() >= max_peers {
                            break;
                        }
                        if seen.insert(peer.peer_id) {
                            self.add_peer_addr(peer.addr.clone());
                            merged.push(peer);
                        }
                    }
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
        }
        if succeeded_servers == 0 {
            return Err(last_error.unwrap_or_else(|| {
                crate::error::Failure::Transport(
                    "no configured private rendezvous server responded".to_owned(),
                )
            }));
        }
        Ok(merged)
    }

    /// Discover allowlisted peers via [`Self::discover_rendezvous_peers`] and subscribe to
    /// `vault_id`'s gossip topic using the discovered peers as bootstrap neighbors.
    pub async fn subscribe_gossip_with_rendezvous(
        &self,
        vault_id: &str,
    ) -> crate::error::Result<(VaultGossipTopic, Vec<iroh::EndpointId>)> {
        let discovered = self.discover_rendezvous_peers().await?;
        let peer_ids: Vec<iroh::EndpointId> =
            discovered.into_iter().map(|entry| entry.peer_id).collect();
        let topic = self.subscribe_gossip(vault_id, peer_ids.clone()).await?;
        Ok((topic, peer_ids))
    }

    /// Send a raw [`crate::discovery::RendezvousRequest`] through this node's confined endpoint.
    pub async fn send_rendezvous_request(
        &self,
        server: &iroh::EndpointAddr,
        request: &crate::discovery::RendezvousRequest,
        timeout: std::time::Duration,
    ) -> crate::error::Result<crate::discovery::RendezvousResponse> {
        crate::discovery::RendezvousClient::send_raw_request_on_endpoint(
            self.transport.endpoint(),
            server,
            request,
            timeout,
        )
        .await
    }

    /// Access the in-memory allowlist (not used by nodes bound with durable policy).
    pub const fn allowlist(&self) -> &crate::trust::SharedAllowlist {
        &self.auth.allowlist
    }

    /// Access the live convergent revocation set.
    pub const fn revocations(&self) -> &crate::capability::SharedRevocationSet {
        &self.auth.revocations
    }

    /// Access the configured trusted root capability issuers.
    pub const fn trusted_roots(&self) -> &std::collections::BTreeSet<iroh::EndpointId> {
        &self.auth.trusted_roots
    }

    /// Access the underlying production [`crate::transport::IrohTransport`].
    pub const fn transport(&self) -> &crate::transport::IrohTransport {
        &self.transport
    }

    /// Access the disk-backed blob store backing `iroh-blobs` transfers.
    pub const fn blob_store(&self) -> &crate::blobstore::DiskBlobStore {
        self.transport.blob_store()
    }

    /// Return the most recent authorized `PushHead` announcement received for `scope`.
    pub fn last_pushed_head(
        &self,
        scope: &mneme_core::ScopeId,
    ) -> Option<crate::protocol::HeadAnnouncement> {
        self.scopes
            .read()
            .ok()
            .and_then(|guard| guard.received_pushes.get(scope).cloned())
    }

    /// Register a local `vault_id` that this node accepts capability leases and pushes for.
    pub fn register_vault_id(&self, vault_id: &str) -> crate::error::Result<()> {
        if vault_id.trim().is_empty() {
            return Err(crate::error::Failure::InvalidConfig(
                "vault_id must not be empty".to_owned(),
            ));
        }
        let mut guard = self.scopes.write().map_err(|_| {
            crate::error::Failure::InvalidConfig("published scopes lock poisoned".to_owned())
        })?;
        guard.configured_vaults.insert(vault_id.to_owned());
        Ok(())
    }

    /// Access the live capability lease table (for inspection or tests).
    pub const fn leases(&self) -> &crate::capability::SharedCapabilityLeases {
        &self.auth.leases
    }

    /// Export `scope` from `workspace` and publish its bundle, blobs, and RBSR index.
    pub async fn publish_workspace(
        &self,
        workspace: &mneme_store::Workspace,
        vault_id: &str,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<crate::protocol::VaultSnapshotInfo> {
        let mut exported = crate::bundle::export_scope_to_store(
            workspace,
            vault_id,
            scope,
            self.transport.blob_store(),
        )
        .await?;
        let tree_head = workspace.history_tree_head()?;
        let sth = crate::transparency::SignedTreeHead::sign(
            vault_id,
            &scope.to_string(),
            tree_head,
            &self.secret_key,
        )?;
        exported.info.signed_tree_head = Some(sth);
        let mut authorized_hashes = std::collections::BTreeSet::new();
        authorized_hashes.insert(exported.archive_hash);
        for blob_ref in &exported.info.blobs {
            let hash = iroh_blobs::Hash::from_str(&blob_ref.transport_hash).map_err(|error| {
                crate::error::Failure::Protocol(format!("invalid exported blob hash: {error}"))
            })?;
            authorized_hashes.insert(hash);
        }
        let head_revision_id = mneme_core::WorkspaceRevisionId::from_hex(
            &exported.info.head_revision,
        )
        .map_err(|reason| {
            crate::error::Failure::Protocol(format!("invalid exported head revision: {reason}"))
        })?;
        let entry = std::sync::Arc::new(crate::protocol::PublishedScopeEntry {
            info: exported.info.clone(),
            rbsr_set: exported.rbsr_set,
            revisions: exported.revisions,
            blobs_by_digest: exported.blobs_by_digest,
            retention: exported.retention,
            authorized_hashes,
            workspace_root: Some(workspace.root().to_path_buf()),
        });
        let mut guard = self.scopes.write().map_err(|_| {
            crate::error::Failure::InvalidConfig("published scopes lock poisoned".to_owned())
        })?;
        guard.configured_vaults.insert(vault_id.to_owned());
        guard.published.insert(scope.clone(), entry);
        drop(guard);
        self.status.record_head(
            vault_id,
            scope.clone(),
            crate::watch::SyncHeadState {
                sequence: exported.info.sequence,
                revision_id: head_revision_id,
                eligibility_generation: exported.info.eligibility_generation,
            },
        );
        Ok(exported.info)
    }

    /// Subscribe to the private `iroh-gossip` topic derived from `vault_id`.
    ///
    /// Every bootstrap peer MUST already be in [`crate::trust::PeerAllowlist`].
    pub async fn subscribe_gossip(
        &self,
        vault_id: &str,
        bootstrap: Vec<iroh::EndpointId>,
    ) -> crate::error::Result<VaultGossipTopic> {
        let peers = self.auth.policy_peers()?;
        for peer in &bootstrap {
            if !peers.is_allowed(*peer) {
                return Err(crate::error::Failure::UnauthorizedPeer(peer.to_string()));
            }
        }
        self.register_vault_id(vault_id)?;
        let topic_id = crate::state::topic_id_for_vault(vault_id);
        let topic = self
            .transport
            .gossip()
            .subscribe(topic_id, bootstrap)
            .await
            .map_err(|error| {
                crate::error::Failure::Protocol(format!("gossip subscribe: {error}"))
            })?;
        Ok(VaultGossipTopic {
            vault_id: vault_id.to_owned(),
            secret_key: self.secret_key.clone(),
            auth: self.auth.clone(),
            hlc: self.hlc.clone(),
            tree_heads: self.tree_heads.clone(),
            status: self.status.clone(),
            high_water: std::collections::BTreeMap::new(),
            topic,
        })
    }

    /// Query `peer` over [`crate::protocol::SYNC_CONTROL_ALPN`] for `scope`'s current head.
    pub async fn fetch_vault_head(
        &self,
        peer: iroh::EndpointId,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<crate::protocol::VaultSnapshotInfo> {
        self.require_peer_scope(peer, scope)?;
        let conn = self.connect_control(peer).await?;
        let (info, _sent, _recv) = fetch_vault_head_on_conn(
            &conn,
            HeadQueryContext {
                peer,
                scope,
                capability: None,
                hlc: &self.hlc,
                tree_heads: &self.tree_heads,
            },
        )
        .await?;
        conn.close(0_u32.into(), b"done");
        Ok(info)
    }

    /// Run bounded RBSR set reconciliation against `peer` over [`crate::protocol::SYNC_CONTROL_ALPN`].
    pub async fn reconcile_scope(
        &self,
        peer: iroh::EndpointId,
        scope: &mneme_core::ScopeId,
        snapshot_revision: &str,
        local_set: &crate::rbsr::RbsrSet,
    ) -> crate::error::Result<crate::rbsr::RbsrOutcome> {
        self.require_peer_scope(peer, scope)?;
        let conn = self.connect_control(peer).await?;
        let (outcome, _sent, _recv) = reconcile_on_conn(
            &conn,
            ReconcileConnQuery {
                peer,
                scope,
                snapshot_revision,
                local_set,
                capability: None,
                hlc: &self.hlc,
            },
        )
        .await?;
        conn.close(0_u32.into(), b"done");
        Ok(outcome)
    }

    /// Query `peer` for `scope`'s head using a signed, attenuated [`crate::capability::CapabilityToken`].
    pub async fn fetch_vault_head_with_capability(
        &self,
        peer: iroh::EndpointId,
        scope: &mneme_core::ScopeId,
        vault_id: &str,
        capability: &crate::capability::CapabilityToken,
    ) -> crate::error::Result<crate::protocol::VaultSnapshotInfo> {
        self.precheck_local_capability(
            capability,
            vault_id,
            scope,
            crate::capability::CapabilityAuthority::ReadOnly,
        )?;
        let known_tree_size = self.tree_heads.known_tree_size(peer, &scope.to_string());
        let response = self
            .send_control_request(
                peer,
                &crate::protocol::SyncControlRequest::GetVaultHead {
                    scope: scope.to_string(),
                    known_tree_size,
                    hlc: Some(self.hlc.tick()?),
                    capability: Some(capability.clone()),
                },
            )
            .await?;
        match response {
            crate::protocol::SyncControlResponse::VaultHead(info) => {
                if info.vault_id != vault_id {
                    return Err(crate::error::Failure::Protocol(format!(
                        "peer served vault '{}' instead of '{}'",
                        info.vault_id, vault_id
                    )));
                }
                verify_received_tree_head(&self.tree_heads, peer, scope, &info)?;
                Ok(*info)
            }
            other => Err(unexpected_control_response(peer, other)),
        }
    }

    /// Pull `request.scope` from `request.peer`, isolate delta via RBSR, and ingest/verify locally.
    pub async fn pull_scope(&self, request: PullRequest) -> crate::error::Result<PullOutcome> {
        self.require_peer_scope(request.peer, &request.scope)?;
        let conn = self.connect_control(request.peer).await?;
        let (snapshot, head_sent, head_recv) = fetch_vault_head_on_conn(
            &conn,
            HeadQueryContext {
                peer: request.peer,
                scope: &request.scope,
                capability: None,
                hlc: &self.hlc,
                tree_heads: &self.tree_heads,
            },
        )
        .await?;
        self.finish_pull_with_snapshot(
            conn,
            request,
            snapshot,
            SyncTransferStats {
                control_bytes_sent: head_sent,
                control_bytes_received: head_recv,
                ..SyncTransferStats::default()
            },
            None,
        )
        .await
    }

    /// Pull `request.scope` from `request.peer` using an offline-verifiable [`crate::capability::CapabilityToken`].
    pub async fn pull_scope_with_capability(
        &self,
        request: PullRequest,
        vault_id: &str,
        capability: &crate::capability::CapabilityToken,
    ) -> crate::error::Result<PullOutcome> {
        self.precheck_local_capability(
            capability,
            vault_id,
            &request.scope,
            crate::capability::CapabilityAuthority::SyncPull,
        )?;
        let conn = self.connect_control(request.peer).await?;
        let (snapshot, head_sent, head_recv) = fetch_vault_head_on_conn(
            &conn,
            HeadQueryContext {
                peer: request.peer,
                scope: &request.scope,
                capability: Some(capability),
                hlc: &self.hlc,
                tree_heads: &self.tree_heads,
            },
        )
        .await?;
        if snapshot.vault_id != vault_id {
            conn.close(0_u32.into(), b"wrong-vault");
            return Err(crate::error::Failure::Protocol(format!(
                "peer served vault '{}' instead of '{}'",
                snapshot.vault_id, vault_id
            )));
        }
        self.finish_pull_with_snapshot(
            conn,
            request,
            snapshot,
            SyncTransferStats {
                control_bytes_sent: head_sent,
                control_bytes_received: head_recv,
                ..SyncTransferStats::default()
            },
            Some(capability),
        )
        .await
    }

    /// Push a signed head announcement to `peer` using a `SyncPush` capability token.
    pub async fn push_head_with_capability(
        &self,
        peer: iroh::EndpointId,
        announcement: &crate::protocol::HeadAnnouncement,
        capability: &crate::capability::CapabilityToken,
    ) -> crate::error::Result<()> {
        let scope = crate::protocol::parse_scope_id(&announcement.scope)?;
        self.precheck_local_capability(
            capability,
            &announcement.vault_id,
            &scope,
            crate::capability::CapabilityAuthority::SyncPush,
        )?;
        let signed = if announcement.signature.is_some() {
            announcement.clone()
        } else {
            let mut with_hlc = announcement.clone();
            if with_hlc.hlc.is_none() {
                with_hlc.hlc = Some(self.hlc.tick()?);
            }
            with_hlc.signed(&self.secret_key)?
        };
        let response = self
            .send_control_request(
                peer,
                &crate::protocol::SyncControlRequest::PushHead {
                    announcement: Box::new(signed),
                    hlc: Some(self.hlc.tick()?),
                    capability: Some(capability.clone()),
                },
            )
            .await?;
        match response {
            crate::protocol::SyncControlResponse::HeadAccepted { .. } => Ok(()),
            other => Err(unexpected_control_response(peer, other)),
        }
    }

    /// Synchronize signed [`mneme_store::KeyPunctureBarrier`]s with `peer` for
    /// `scope` without transferring any record or source blobs, and apply every
    /// received barrier to `local_workspace_root`'s GGM key tree.
    pub async fn sync_key_punctures(
        &self,
        peer: iroh::EndpointId,
        scope: &mneme_core::ScopeId,
        local_workspace_root: &std::path::Path,
        capability: Option<&crate::capability::CapabilityToken>,
    ) -> crate::error::Result<Vec<mneme_store::KeyPunctureBarrier>> {
        if capability.is_none() {
            self.require_peer_scope(peer, scope)?;
        }
        let local_ws = mneme_store::Workspace::open_read_only(
            local_workspace_root,
            mneme_store::WorkspaceConfig::new(
                Box::new(mneme_store::SystemClock),
                Box::new(mneme_store::NoFaults),
            ),
        )?;
        let local_barriers = local_ws.key_puncture_barriers(scope)?;
        drop(local_ws);
        let mut outbound = Vec::with_capacity(local_barriers.len());
        for barrier in &local_barriers {
            let wire = crate::protocol::WireKeyPunctureBarrier::from_portable(barrier);
            outbound.push(wire.signed(&self.secret_key)?);
        }
        let response = self
            .send_control_request(
                peer,
                &crate::protocol::SyncControlRequest::SyncKeyPunctures {
                    scope: scope.to_string(),
                    punctures: outbound,
                    hlc: Some(self.hlc.tick()?),
                    capability: capability.cloned(),
                },
            )
            .await?;
        let remote_punctures = match response {
            crate::protocol::SyncControlResponse::KeyPunctures { punctures, .. } => punctures,
            other => return Err(unexpected_control_response(peer, other)),
        };
        let mut applied = Vec::with_capacity(remote_punctures.len());
        let mut local_rw = mneme_store::Workspace::open(
            local_workspace_root,
            mneme_store::WorkspaceConfig::new(
                Box::new(mneme_store::SystemClock),
                Box::new(mneme_store::NoFaults),
            ),
        )?;
        for wire in &remote_punctures {
            let barrier = wire.verify_and_to_portable()?;
            if barrier.scope != *scope {
                return Err(crate::error::Failure::Protocol(
                    "peer returned key puncture barrier for another scope".to_owned(),
                ));
            }
            let _ = local_rw.apply_key_puncture_barrier(&barrier)?;
            applied.push(barrier);
        }
        Ok(applied)
    }

    /// Exchange and deterministically merge CRDT revocation tombstones with `peer` using bounded pagination.
    pub async fn sync_revocations(
        &self,
        peer: iroh::EndpointId,
        capability: Option<&crate::capability::CapabilityToken>,
    ) -> crate::error::Result<u64> {
        let peers = self.auth.policy_peers()?;
        if !peers.is_allowed(peer) && capability.is_none() {
            return Err(crate::error::Failure::UnauthorizedPeer(peer.to_string()));
        }
        let local = self.auth.revocations.snapshot()?;
        let all_local: Vec<crate::capability::RevocationTombstone> =
            local.tombstones().cloned().collect();
        let authorized_revokers = self.revokers_for_sync(capability, &peers);
        let (mut merged_total, mut pull_cursor, mut has_more_pages) = self
            .push_revocation_chunks(peer, &all_local, capability, &authorized_revokers)
            .await?;

        let max_pages = (crate::capability::MAX_REVOCATION_TOMBSTONES
            / crate::capability::MAX_REVOCATIONS_PER_PAGE)
            .saturating_add(2);
        let mut pages_pulled: u64 = 0;
        while has_more_pages && pages_pulled < max_pages {
            pages_pulled = pages_pulled.saturating_add(1);
            let (page, has_more, next_cursor) = self
                .exchange_revocation_page(peer, Vec::new(), pull_cursor, capability)
                .await?;
            let merged = self
                .auth
                .revocations
                .merge_tombstones_authorized(&page, &authorized_revokers)?;
            merged_total = merged_total.saturating_add(merged);
            if page.is_empty() {
                break;
            }
            has_more_pages = has_more;
            pull_cursor = next_cursor.or_else(|| page.last().map(|t| t.tombstone_id));
        }
        Ok(merged_total)
    }

    fn revokers_for_sync(
        &self,
        capability: Option<&crate::capability::CapabilityToken>,
        peers: &crate::trust::SharedAllowlist,
    ) -> std::collections::BTreeSet<iroh::EndpointId> {
        let mut revokers = self.auth.effective_revokers(peers);
        if let Some(token) = capability {
            for link in &token.links {
                revokers.insert(link.issuer);
            }
        }
        revokers
    }

    async fn push_revocation_chunks(
        &self,
        peer: iroh::EndpointId,
        all_local: &[crate::capability::RevocationTombstone],
        capability: Option<&crate::capability::CapabilityToken>,
        authorized_revokers: &std::collections::BTreeSet<iroh::EndpointId>,
    ) -> crate::error::Result<(u64, Option<crate::capability::TombstoneId>, bool)> {
        let chunk_items = usize::try_from(crate::capability::MAX_REVOCATIONS_PER_PAGE)
            .map_err(|_| crate::error::Failure::Protocol("revocation page overflow".to_owned()))?;
        let push_chunks: Vec<&[crate::capability::RevocationTombstone]> = if all_local.is_empty() {
            vec![&[]]
        } else {
            all_local.chunks(chunk_items).collect()
        };
        let mut merged_total: u64 = 0;
        let mut pull_cursor: Option<crate::capability::TombstoneId> = None;
        let mut has_more_pages = false;
        for chunk in push_chunks {
            let (page, has_more, next_cursor) = self
                .exchange_revocation_page(peer, chunk.to_vec(), pull_cursor, capability)
                .await?;
            let merged = self
                .auth
                .revocations
                .merge_tombstones_authorized(&page, authorized_revokers)?;
            merged_total = merged_total.saturating_add(merged);
            has_more_pages = has_more;
            pull_cursor = next_cursor.or_else(|| page.last().map(|t| t.tombstone_id));
        }
        Ok((merged_total, pull_cursor, has_more_pages))
    }

    async fn exchange_revocation_page(
        &self,
        peer: iroh::EndpointId,
        revocations: Vec<crate::capability::RevocationTombstone>,
        after_id: Option<crate::capability::TombstoneId>,
        capability: Option<&crate::capability::CapabilityToken>,
    ) -> crate::error::Result<(
        Vec<crate::capability::RevocationTombstone>,
        bool,
        Option<crate::capability::TombstoneId>,
    )> {
        let response = self
            .send_control_request(
                peer,
                &crate::protocol::SyncControlRequest::SyncRevocations {
                    revocations,
                    after_id,
                    limit: Some(crate::capability::MAX_REVOCATIONS_PER_PAGE),
                    hlc: Some(self.hlc.tick()?),
                    capability: capability.cloned(),
                },
            )
            .await?;
        match response {
            crate::protocol::SyncControlResponse::Revocations {
                revocations,
                has_more,
                next_cursor,
                ..
            } => Ok((revocations, has_more, next_cursor)),
            other => Err(unexpected_control_response(peer, other)),
        }
    }

    async fn finish_pull_with_snapshot(
        &self,
        conn: iroh::endpoint::Connection,
        request: PullRequest,
        snapshot: crate::protocol::VaultSnapshotInfo,
        stats: SyncTransferStats,
        capability: Option<&crate::capability::CapabilityToken>,
    ) -> crate::error::Result<PullOutcome> {
        validate_snapshot_info(&snapshot, &request.scope)?;
        let peer = request.peer;
        let scope = request.scope.clone();

        let outcome =
            if let Some(outcome) = self.try_idempotent_fast_path(&request, &snapshot, stats)? {
                conn.close(0_u32.into(), b"done");
                outcome
            } else {
                let local_sequence = local_workspace_sequence(&request)?;
                if local_sequence.is_some_and(|seq| seq > 0) {
                    self.pull_delta_over_rbsr(conn, request, snapshot, stats, capability)
                        .await?
                } else {
                    conn.close(0_u32.into(), b"done");
                    self.pull_full_restore(request, snapshot, stats).await?
                }
            };

        self.status.record_pull_head(
            peer,
            &outcome.snapshot.vault_id,
            scope,
            crate::watch::SyncHeadState {
                sequence: outcome.local_sequence,
                revision_id: outcome.local_revision,
                eligibility_generation: outcome.snapshot.eligibility_generation,
            },
        );
        Ok(outcome)
    }

    async fn pull_delta_over_rbsr(
        &self,
        conn: iroh::endpoint::Connection,
        request: PullRequest,
        snapshot: crate::protocol::VaultSnapshotInfo,
        mut stats: SyncTransferStats,
        capability: Option<&crate::capability::CapabilityToken>,
    ) -> crate::error::Result<PullOutcome> {
        let (local_set, local_generation) = collect_local_rbsr_blocking(&request).await?;
        let (rbsr_outcome, rbsr_sent, rbsr_recv) = reconcile_on_conn(
            &conn,
            ReconcileConnQuery {
                peer: request.peer,
                scope: &request.scope,
                snapshot_revision: &snapshot.head_revision,
                local_set: &local_set,
                capability,
                hlc: &self.hlc,
            },
        )
        .await?;

        stats.rbsr_rounds = rbsr_outcome.rounds;
        stats.control_bytes_sent = stats.control_bytes_sent.saturating_add(rbsr_sent);
        stats.control_bytes_received = stats.control_bytes_received.saturating_add(rbsr_recv);
        stats.rbsr_remote_only_items = rbsr_outcome.remote_only.len() as u64;
        stats.rbsr_local_only_items = rbsr_outcome.local_only.len() as u64;

        let _extra_local = partition_keys(&rbsr_outcome.local_only)?;
        let missing = partition_keys(&rbsr_outcome.remote_only)?;
        let has_retention_update = snapshot.eligibility_generation > local_generation;

        if missing.revisions.is_empty() && missing.blobs.is_empty() && !has_retention_update {
            conn.close(0_u32.into(), b"done");
            return self.complete_empty_diff(request, snapshot, stats);
        }

        let query = DeltaMetadataQuery {
            peer: request.peer,
            scope: &request.scope,
            snapshot_revision: &snapshot.head_revision,
            missing_revs: &missing.revisions,
            missing_blobs: &missing.blobs,
            capability,
            hlc: &self.hlc,
        };
        let (delta_revisions, delta_blob_refs, delta_retention, meta_sent, meta_recv) =
            fetch_delta_metadata_on_conn(&conn, &query).await?;
        conn.close(0_u32.into(), b"done");

        stats.control_bytes_sent = stats.control_bytes_sent.saturating_add(meta_sent);
        stats.control_bytes_received = stats.control_bytes_received.saturating_add(meta_recv);

        let (fetched_blobs, blob_bytes_fetched) = self
            .download_delta_blobs(request.peer, &request.destination, &delta_blob_refs)
            .await?;
        stats.blobs_fetched = fetched_blobs.len() as u64;
        stats.blob_bytes_fetched = blob_bytes_fetched;

        let delta = build_portable_delta(
            &request.scope,
            &snapshot,
            delta_revisions,
            fetched_blobs,
            delta_retention,
        )?;
        let destination = request.destination.clone();
        let workspace_config = (request.workspace_config)();
        let ingested = tokio::task::spawn_blocking(move || {
            crate::bundle::ingest_delta_to_workspace(&delta, &destination, workspace_config)
        })
        .await
        .map_err(|error| crate::error::Failure::Io(format!("delta ingest task join: {error}")))??;

        if let Some(state_dir) = &request.state_dir {
            record_pull_receipt(state_dir, &request, &snapshot, ingested.local_sequence)?;
        }

        Ok(PullOutcome {
            disposition: ingested.disposition,
            snapshot,
            local_revision: ingested.local_revision,
            local_sequence: ingested.local_sequence,
            verify_report: ingested.verify_report,
            stats,
        })
    }

    async fn send_control_request(
        &self,
        peer: iroh::EndpointId,
        request: &crate::protocol::SyncControlRequest,
    ) -> crate::error::Result<crate::protocol::SyncControlResponse> {
        let encoded = serde_json::to_vec(request).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode control request: {error}"))
        })?;
        let response_bytes =
            crate::transport::SyncTransport::control_roundtrip(&self.transport, peer, &encoded)
                .await?;
        let response: crate::protocol::SyncControlResponse =
            serde_json::from_slice(&response_bytes).map_err(|error| {
                crate::error::Failure::Protocol(format!("decode control response: {error}"))
            })?;
        if let Some(remote_hlc) = response.sender_hlc() {
            let _ = self.hlc.observe(remote_hlc)?;
        }
        Ok(response)
    }

    fn precheck_local_capability(
        &self,
        capability: &crate::capability::CapabilityToken,
        vault_id: &str,
        scope: &mneme_core::ScopeId,
        required_authority: crate::capability::CapabilityAuthority,
    ) -> crate::error::Result<()> {
        let _peers = self.auth.policy_peers()?;
        let now_secs = crate::capability::timestamp_to_epoch_secs(self.auth.clock.now())?;
        let revocations = self.auth.revocations.snapshot()?;
        let _verified = crate::capability::verify_capability_with_policy(
            &crate::capability::VerificationRequest {
                token: capability,
                presenter: self.node_id(),
                vault_id,
                scope,
                required_authority,
                now_secs,
                trusted_roots: &self.auth.trusted_roots,
                revocations: &revocations,
            },
            crate::capability::RootTrustPolicy::AllowAnySignedRoot,
        )?;
        Ok(())
    }

    /// Listen on `topic` for newer head announcements and pull + verify from the announcing peer.
    ///
    /// Stops after `max_pulls` successful pulls when `max_pulls` is `Some`.
    pub async fn pull_on_gossip(
        &self,
        topic: &mut VaultGossipTopic,
        destination: &std::path::Path,
        state_dir: Option<&std::path::Path>,
        workspace_config: WorkspaceConfigFactory,
        max_pulls: Option<u64>,
    ) -> crate::error::Result<Vec<PullOutcome>> {
        let mut outcomes = Vec::new();
        while let Some((sender, announcement)) = topic.next_announcement().await? {
            let scope = crate::protocol::parse_scope_id(&announcement.scope)?;
            let outcome = self
                .pull_scope(PullRequest {
                    peer: sender,
                    scope,
                    destination: destination.to_path_buf(),
                    state_dir: state_dir.map(std::path::Path::to_path_buf),
                    workspace_config: std::sync::Arc::clone(&workspace_config),
                })
                .await?;
            outcomes.push(outcome);
            if let Some(limit) = max_pulls
                && (outcomes.len() as u64) >= limit
            {
                break;
            }
        }
        Ok(outcomes)
    }

    /// Gracefully shut down the router, gossip actor, blob store, and endpoint.
    pub async fn shutdown(self) -> crate::error::Result<()> {
        self.router
            .shutdown()
            .await
            .map_err(|error| crate::error::Failure::Transport(format!("router shutdown: {error}")))
    }

    async fn connect_control(
        &self,
        peer: iroh::EndpointId,
    ) -> crate::error::Result<iroh::endpoint::Connection> {
        self.transport.connect_control(peer).await
    }

    async fn pull_full_restore(
        &self,
        request: PullRequest,
        snapshot: crate::protocol::VaultSnapshotInfo,
        mut stats: SyncTransferStats,
    ) -> crate::error::Result<PullOutcome> {
        let bundle_hash = snapshot.parsed_bundle_hash()?;
        let max_bundle_bytes = snapshot
            .bundle_bytes
            .min(crate::protocol::MAX_SYNC_BUNDLE_BYTES);
        let staging_dir =
            create_pull_staging_dir(request.state_dir.as_deref(), &request.destination)?;
        let archive_path = staging_dir.path().join("pulled.mneme");
        let downloaded = self
            .download_bundle_to_path(request.peer, bundle_hash, max_bundle_bytes, &archive_path)
            .await?;
        if downloaded.byte_length != snapshot.bundle_bytes {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "downloaded bundle length {} differs from snapshot metadata {}",
                downloaded.byte_length, snapshot.bundle_bytes
            )));
        }
        stats.blobs_fetched = 1;
        stats.blob_bytes_fetched = downloaded.byte_length;

        let destination = request.destination.clone();
        let workspace_config = (request.workspace_config)();
        let archive_for_ingest = archive_path.clone();
        let ingested = tokio::task::spawn_blocking(move || {
            crate::bundle::ingest_downloaded_archive(
                &archive_for_ingest,
                &destination,
                workspace_config,
            )
        })
        .await
        .map_err(|error| crate::error::Failure::Io(format!("ingest task join: {error}")))??;
        drop(staging_dir);

        if let Some(state_dir) = &request.state_dir {
            record_pull_receipt(state_dir, &request, &snapshot, ingested.local_sequence)?;
        }

        Ok(PullOutcome {
            disposition: ingested.disposition,
            snapshot,
            local_revision: ingested.local_revision,
            local_sequence: ingested.local_sequence,
            verify_report: ingested.verify_report,
            stats,
        })
    }

    fn complete_empty_diff(
        &self,
        request: PullRequest,
        snapshot: crate::protocol::VaultSnapshotInfo,
        stats: SyncTransferStats,
    ) -> crate::error::Result<PullOutcome> {
        let verify_report =
            mneme_store::verify_workspace(&request.destination, mneme_store::VerifyMode::Full)?;
        if !verify_report.is_healthy() {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "{} integrity issues reported by verify_workspace",
                verify_report.issues.len()
            )));
        }
        let workspace =
            mneme_store::Workspace::open(&request.destination, (request.workspace_config)())?;
        let local_revision = workspace.current_revision()?;
        let local_sequence = workspace.current_sequence()?;
        if let Some(state_dir) = &request.state_dir {
            record_pull_receipt(state_dir, &request, &snapshot, local_sequence)?;
        }
        Ok(PullOutcome {
            disposition: crate::bundle::PullDisposition::AlreadyUpToDate,
            snapshot,
            local_revision,
            local_sequence,
            verify_report,
            stats,
        })
    }

    fn require_peer_scope(
        &self,
        peer: iroh::EndpointId,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<()> {
        let peers = self.auth.policy_peers()?;
        if !peers.is_allowed(peer) {
            return Err(crate::error::Failure::UnauthorizedPeer(peer.to_string()));
        }
        if !peers.allows_scope(peer, scope) {
            return Err(crate::error::Failure::ScopeDenied {
                peer: peer.to_string(),
                scope: scope.to_string(),
            });
        }
        Ok(())
    }

    fn try_idempotent_fast_path(
        &self,
        request: &PullRequest,
        snapshot: &crate::protocol::VaultSnapshotInfo,
        stats: SyncTransferStats,
    ) -> crate::error::Result<Option<PullOutcome>> {
        let Some(state_dir) = &request.state_dir else {
            return Ok(None);
        };
        if !request.destination.is_dir() {
            return Ok(None);
        }
        let paths = crate::state::SyncPaths::new(state_dir);
        let state = crate::state::SyncState::load(&paths.state_path())?;
        let Some(receipt) = state.receipt_for(&snapshot.vault_id, &request.scope, request.peer)
        else {
            return Ok(None);
        };
        if receipt.remote_revision != snapshot.head_revision
            || receipt.remote_revision_digest != snapshot.head_revision_digest.hex
            || receipt.remote_sequence != snapshot.sequence
            || receipt.bundle_hash != snapshot.bundle_hash
        {
            return Ok(None);
        }
        let verify_report =
            mneme_store::verify_workspace(&request.destination, mneme_store::VerifyMode::Full)?;
        if !verify_report.is_healthy() {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "{} integrity issues reported by verify_workspace",
                verify_report.issues.len()
            )));
        }
        let workspace =
            mneme_store::Workspace::open(&request.destination, (request.workspace_config)())?;
        Ok(Some(PullOutcome {
            disposition: crate::bundle::PullDisposition::AlreadyUpToDate,
            snapshot: snapshot.clone(),
            local_revision: workspace.current_revision()?,
            local_sequence: workspace.current_sequence()?,
            verify_report,
            stats,
        }))
    }

    async fn download_bundle_to_path(
        &self,
        peer: iroh::EndpointId,
        bundle_hash: iroh_blobs::Hash,
        max_bytes: u64,
        target_path: &std::path::Path,
    ) -> crate::error::Result<crate::blobstore::DownloadedBlob> {
        let fetch = crate::transport::BlobFetchRequest {
            peer,
            hash: bundle_hash,
            max_bytes,
            target_path,
            extra_algorithm: None,
        };
        crate::transport::SyncTransport::fetch_blob(&self.transport, &fetch).await
    }

    async fn download_delta_blobs(
        &self,
        peer: iroh::EndpointId,
        destination: &std::path::Path,
        blobs: &[crate::protocol::BlobDigestRef],
    ) -> crate::error::Result<(Vec<mneme_store::portability::PortableDeltaBlob>, u64)> {
        if blobs.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let staging_dir = create_pull_staging_dir(None, destination)?;
        let conn = self.transport.connect_blobs(peer).await?;
        let mut out = Vec::with_capacity(blobs.len());
        let mut bytes_fetched = 0_u64;
        for (idx, blob_ref) in blobs.iter().enumerate() {
            let expected_digest = blob_ref.content_digest.to_digest()?;
            let transport_hash =
                iroh_blobs::Hash::from_str(&blob_ref.transport_hash).map_err(|error| {
                    crate::error::Failure::Protocol(format!("invalid blob hash: {error}"))
                })?;
            if expected_digest.algorithm() == mneme_core::HashAlgorithm::Blake3
                && transport_hash.as_bytes() != expected_digest.as_bytes()
            {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "peer transport hash for BLAKE3 blob {} disagrees with content digest",
                    expected_digest.to_hex()
                )));
            }
            let remaining = crate::protocol::MAX_SYNC_BUNDLE_BYTES.saturating_sub(bytes_fetched);
            if blob_ref.byte_length > remaining {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: bytes_fetched.saturating_add(blob_ref.byte_length),
                    limit_bytes: crate::protocol::MAX_SYNC_BUNDLE_BYTES,
                });
            }
            let blob_cap = blob_ref.byte_length.min(remaining);
            let extra_alg = if expected_digest.algorithm() == mneme_core::HashAlgorithm::Blake3 {
                None
            } else {
                Some(expected_digest.algorithm())
            };
            let staged_path = staging_dir.path().join(format!("delta-blob-{idx}.part"));
            let downloaded = crate::blobstore::download_blob_to_file(
                &conn,
                transport_hash,
                blob_cap,
                &staged_path,
                extra_alg,
            )
            .await?;
            let extra_matches = match downloaded.extra_digest {
                Some(actual) => actual == *expected_digest.as_bytes(),
                None => expected_digest.algorithm() == mneme_core::HashAlgorithm::Blake3,
            };
            if downloaded.byte_length != blob_ref.byte_length || !extra_matches {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "downloaded blob {} failed Mneme digest verification",
                    expected_digest.to_hex()
                )));
            }
            let bytes = std::fs::read(&staged_path).map_err(|error| {
                crate::error::Failure::Io(format!("read verified staged delta blob: {error}"))
            })?;
            let _removed = std::fs::remove_file(&staged_path).is_ok();
            bytes_fetched = bytes_fetched.saturating_add(downloaded.byte_length);
            out.push(mneme_store::portability::PortableDeltaBlob {
                digest: expected_digest,
                bytes,
            });
        }
        Ok((out, bytes_fetched))
    }
}

fn create_pull_staging_dir(
    state_dir: Option<&std::path::Path>,
    destination: &std::path::Path,
) -> crate::error::Result<tempfile::TempDir> {
    let base = if destination.is_dir() {
        Some(destination.join(mneme_store::payload::STAGING_DIRECTORY))
    } else {
        state_dir.map(|dir| dir.join(mneme_store::payload::STAGING_DIRECTORY))
    };
    if let Some(staging_root) = base {
        std::fs::create_dir_all(&staging_root).map_err(|error| {
            crate::error::Failure::Io(format!(
                "create sync staging directory {}: {error}",
                staging_root.display()
            ))
        })?;
        return tempfile::tempdir_in(&staging_root).map_err(|error| {
            crate::error::Failure::Io(format!(
                "create staged sync tempdir in {}: {error}",
                staging_root.display()
            ))
        });
    }
    tempfile::tempdir()
        .map_err(|error| crate::error::Failure::Io(format!("create sync staging tempdir: {error}")))
}

async fn send_control_on_conn(
    conn: &iroh::endpoint::Connection,
    request: &crate::protocol::SyncControlRequest,
) -> crate::error::Result<(crate::protocol::SyncControlResponse, u64, u64)> {
    let encoded = serde_json::to_vec(request).map_err(|error| {
        crate::error::Failure::Protocol(format!("encode control request: {error}"))
    })?;
    let bytes_sent = encoded.len() as u64;
    if encoded.len() > crate::protocol::MAX_CONTROL_MESSAGE_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: bytes_sent,
            limit_bytes: crate::protocol::MAX_CONTROL_MESSAGE_BYTES as u64,
        });
    }
    let (mut send, mut recv) = conn.open_bi().await.map_err(|error| {
        crate::error::Failure::Transport(format!("open control stream: {error}"))
    })?;
    send.write_all(&encoded)
        .await
        .map_err(|error| crate::error::Failure::Transport(format!("write control: {error}")))?;
    send.finish().map_err(|error| {
        crate::error::Failure::Transport(format!("finish control write: {error}"))
    })?;
    let response_bytes = recv
        .read_to_end(crate::protocol::MAX_CONTROL_MESSAGE_BYTES)
        .await
        .map_err(|error| crate::error::Failure::Transport(format!("read control: {error}")))?;
    let bytes_received = response_bytes.len() as u64;
    let response: crate::protocol::SyncControlResponse = serde_json::from_slice(&response_bytes)
        .map_err(|error| {
            crate::error::Failure::Protocol(format!("decode control response: {error}"))
        })?;
    Ok((response, bytes_sent, bytes_received))
}

struct HeadQueryContext<'a> {
    peer: iroh::EndpointId,
    scope: &'a mneme_core::ScopeId,
    capability: Option<&'a crate::capability::CapabilityToken>,
    hlc: &'a crate::protocol::SharedSyncHlc,
    tree_heads: &'a crate::transparency::SharedTreeHeadTracker,
}

fn verify_received_tree_head(
    tracker: &crate::transparency::SharedTreeHeadTracker,
    peer: iroh::EndpointId,
    scope: &mneme_core::ScopeId,
    info: &crate::protocol::VaultSnapshotInfo,
) -> crate::error::Result<()> {
    let Some(sth) = info.signed_tree_head.as_ref() else {
        return Ok(());
    };
    if let Some(proof) = tracker.observe(peer, sth, info.consistency_proof.as_ref())? {
        return Err(crate::error::Failure::EquivocationDetected {
            peer: peer.to_string(),
            scope: scope.to_string(),
            proof: Box::new(proof),
        });
    }
    Ok(())
}

async fn fetch_vault_head_on_conn(
    conn: &iroh::endpoint::Connection,
    ctx: HeadQueryContext<'_>,
) -> crate::error::Result<(crate::protocol::VaultSnapshotInfo, u64, u64)> {
    let scope_text = ctx.scope.to_string();
    let known_tree_size = ctx.tree_heads.known_tree_size(ctx.peer, &scope_text);
    let req = crate::protocol::SyncControlRequest::GetVaultHead {
        scope: scope_text,
        known_tree_size,
        hlc: Some(ctx.hlc.tick()?),
        capability: ctx.capability.cloned(),
    };
    let (response, sent, recv) = send_control_on_conn(conn, &req).await?;
    if let Some(remote_hlc) = response.sender_hlc() {
        let _ = ctx.hlc.observe(remote_hlc)?;
    }
    match response {
        crate::protocol::SyncControlResponse::VaultHead(info) => {
            verify_received_tree_head(ctx.tree_heads, ctx.peer, ctx.scope, &info)?;
            Ok((*info, sent, recv))
        }
        other => Err(unexpected_control_response(ctx.peer, other)),
    }
}

struct ReconcileConnQuery<'a> {
    peer: iroh::EndpointId,
    scope: &'a mneme_core::ScopeId,
    snapshot_revision: &'a str,
    local_set: &'a crate::rbsr::RbsrSet,
    capability: Option<&'a crate::capability::CapabilityToken>,
    hlc: &'a crate::protocol::SharedSyncHlc,
}

async fn reconcile_on_conn(
    conn: &iroh::endpoint::Connection,
    query: ReconcileConnQuery<'_>,
) -> crate::error::Result<(crate::rbsr::RbsrOutcome, u64, u64)> {
    let mut session = crate::rbsr::RbsrSession::new(query.local_set.clone());
    let mut total_sent = 0_u64;
    let mut total_recv = 0_u64;
    let scope_text = query.scope.to_string();

    while let Some((request, in_flight)) = session.next_request()? {
        let control_req = crate::protocol::SyncControlRequest::RbsrReconcile {
            scope: scope_text.clone(),
            snapshot_revision: query.snapshot_revision.to_owned(),
            request,
            hlc: Some(query.hlc.tick()?),
            capability: query.capability.cloned(),
        };
        let (response, sent, recv) = send_control_on_conn(conn, &control_req).await?;
        if let Some(remote_hlc) = response.sender_hlc() {
            let _ = query.hlc.observe(remote_hlc)?;
        }
        total_sent = total_sent.saturating_add(sent);
        total_recv = total_recv.saturating_add(recv);
        match response {
            crate::protocol::SyncControlResponse::RbsrReply(reply) => {
                session.apply_response(&in_flight, reply)?;
            }
            other => return Err(unexpected_control_response(query.peer, other)),
        }
    }

    let outcome = session.finish()?;
    Ok((outcome, total_sent, total_recv))
}

struct DeltaMetadataQuery<'a> {
    peer: iroh::EndpointId,
    scope: &'a mneme_core::ScopeId,
    snapshot_revision: &'a str,
    missing_revs: &'a [(mneme_core::RecordId, mneme_core::RevisionId)],
    missing_blobs: &'a [[u8; 32]],
    capability: Option<&'a crate::capability::CapabilityToken>,
    hlc: &'a crate::protocol::SharedSyncHlc,
}

fn build_portable_delta(
    scope: &mneme_core::ScopeId,
    snapshot: &crate::protocol::VaultSnapshotInfo,
    revisions: Vec<mneme_store::portability::PortableRevision>,
    blobs: Vec<mneme_store::portability::PortableDeltaBlob>,
    retention: Option<mneme_store::portability::PortableRetentionState>,
) -> crate::error::Result<mneme_store::portability::PortableDelta> {
    let remote_revision = mneme_core::WorkspaceRevisionId::from_hex(&snapshot.head_revision)
        .map_err(|reason| {
            crate::error::Failure::Protocol(format!("invalid remote head revision: {reason}"))
        })?;
    Ok(mneme_store::portability::PortableDelta {
        scope: scope.clone(),
        remote_revision,
        remote_sequence: snapshot.sequence,
        revisions,
        blobs,
        retention,
    })
}

async fn fetch_delta_metadata_on_conn(
    conn: &iroh::endpoint::Connection,
    query: &DeltaMetadataQuery<'_>,
) -> crate::error::Result<(
    Vec<mneme_store::portability::PortableRevision>,
    Vec<crate::protocol::BlobDigestRef>,
    Option<mneme_store::portability::PortableRetentionState>,
    u64,
    u64,
)> {
    let items_per_chunk = usize::try_from(crate::protocol::MAX_DELTA_ITEMS_PER_REQUEST)
        .map_err(|_| crate::error::Failure::Protocol("delta chunk limit overflow".to_owned()))?;
    let rev_chunks: Vec<&[(mneme_core::RecordId, mneme_core::RevisionId)]> =
        if query.missing_revs.is_empty() {
            Vec::new()
        } else {
            query.missing_revs.chunks(items_per_chunk).collect()
        };
    let blob_chunks: Vec<&[[u8; 32]]> = if query.missing_blobs.is_empty() {
        Vec::new()
    } else {
        query.missing_blobs.chunks(items_per_chunk).collect()
    };
    let steps = rev_chunks.len().max(blob_chunks.len()).max(1);
    let mut out_revs = Vec::with_capacity(query.missing_revs.len());
    let mut out_blobs = Vec::with_capacity(query.missing_blobs.len());
    let mut out_retention = None;
    let mut total_sent = 0_u64;
    let mut total_recv = 0_u64;
    let scope_text = query.scope.to_string();

    for idx in 0..steps {
        let rev_slice = rev_chunks.get(idx).copied().unwrap_or(&[]);
        let blob_slice = blob_chunks.get(idx).copied().unwrap_or(&[]);
        let (chunk_revs, chunk_blobs, chunk_retention, sent, recv) =
            fetch_delta_chunk(conn, query, &scope_text, rev_slice, blob_slice).await?;
        total_sent = total_sent.saturating_add(sent);
        total_recv = total_recv.saturating_add(recv);
        out_revs.extend(chunk_revs);
        out_blobs.extend(chunk_blobs);
        if out_retention.is_none() {
            out_retention = chunk_retention;
        }
    }

    Ok((out_revs, out_blobs, out_retention, total_sent, total_recv))
}

async fn fetch_delta_chunk(
    conn: &iroh::endpoint::Connection,
    query: &DeltaMetadataQuery<'_>,
    scope_text: &str,
    rev_slice: &[(mneme_core::RecordId, mneme_core::RevisionId)],
    blob_slice: &[[u8; 32]],
) -> crate::error::Result<(
    Vec<mneme_store::portability::PortableRevision>,
    Vec<crate::protocol::BlobDigestRef>,
    Option<mneme_store::portability::PortableRetentionState>,
    u64,
    u64,
)> {
    let expected_revs: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)> =
        rev_slice.iter().copied().collect();
    let expected_blobs: std::collections::BTreeSet<[u8; 32]> = blob_slice.iter().copied().collect();

    let req = crate::protocol::SyncControlRequest::FetchDeltaMetadata {
        scope: scope_text.to_owned(),
        snapshot_revision: query.snapshot_revision.to_owned(),
        revisions: rev_slice
            .iter()
            .map(|(rec, rev)| crate::protocol::WireRevisionKey::from_pair(*rec, *rev))
            .collect(),
        blobs: blob_slice.iter().map(encode_hex_32).collect(),
        hlc: Some(query.hlc.tick()?),
        capability: query.capability.cloned(),
    };
    let (response, sent, recv) = send_control_on_conn(conn, &req).await?;
    if let Some(remote_hlc) = response.sender_hlc() {
        let _ = query.hlc.observe(remote_hlc)?;
    }
    match response {
        crate::protocol::SyncControlResponse::DeltaMetadata {
            revisions,
            blobs,
            retention,
            ..
        } => {
            let parsed_revs = parse_delta_revisions(query.scope, &expected_revs, revisions)?;
            let parsed_blobs = parse_delta_blobs(&expected_blobs, blobs)?;
            let parsed_retention = retention
                .as_deref()
                .map(crate::protocol::WirePortableRetentionState::to_portable)
                .transpose()?;
            Ok((parsed_revs, parsed_blobs, parsed_retention, sent, recv))
        }
        other => Err(unexpected_control_response(query.peer, other)),
    }
}

fn parse_delta_revisions(
    scope: &mneme_core::ScopeId,
    expected_revs: &std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
    revisions: Vec<crate::protocol::WireDeltaRevision>,
) -> crate::error::Result<Vec<mneme_store::portability::PortableRevision>> {
    if revisions.len() != expected_revs.len() {
        return Err(crate::error::Failure::Protocol(
            "delta revision count did not match request".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(revisions.len());
    let mut seen = std::collections::BTreeSet::new();
    for wire_rev in revisions {
        let portable = wire_rev.to_portable(scope)?;
        let pair = (portable.envelope.record_id, portable.envelope.revision_id);
        if !expected_revs.contains(&pair) || !seen.insert(pair) {
            return Err(crate::error::Failure::Protocol(
                "peer returned unrequested or duplicate delta revision".to_owned(),
            ));
        }
        out.push(portable);
    }
    Ok(out)
}

fn parse_delta_blobs(
    expected_blobs: &std::collections::BTreeSet<[u8; 32]>,
    blobs: Vec<crate::protocol::BlobDigestRef>,
) -> crate::error::Result<Vec<crate::protocol::BlobDigestRef>> {
    if blobs.len() != expected_blobs.len() {
        return Err(crate::error::Failure::Protocol(
            "delta blob count did not match request".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(blobs.len());
    let mut seen = std::collections::BTreeSet::new();
    for blob_ref in blobs {
        let digest = blob_ref.content_digest.to_digest()?;
        let key = *digest.as_bytes();
        if !expected_blobs.contains(&key) || !seen.insert(key) {
            return Err(crate::error::Failure::Protocol(
                "peer returned unrequested or duplicate delta blob".to_owned(),
            ));
        }
        out.push(blob_ref);
    }
    Ok(out)
}

struct PartitionedKeys {
    revisions: Vec<(mneme_core::RecordId, mneme_core::RevisionId)>,
    blobs: Vec<[u8; 32]>,
}

fn partition_keys(keys: &[crate::rbsr::RbsrKey]) -> crate::error::Result<PartitionedKeys> {
    let mut revisions = Vec::new();
    let mut blobs = Vec::new();
    for &key in keys {
        match key.kind() {
            crate::rbsr::RbsrItemKind::Revision => {
                let pair = key.as_revision().ok_or_else(|| {
                    crate::error::Failure::Protocol("malformed RBSR revision key".to_owned())
                })?;
                revisions.push(pair);
            }
            crate::rbsr::RbsrItemKind::Blob => {
                let digest = key.as_blob_bytes().ok_or_else(|| {
                    crate::error::Failure::Protocol("malformed RBSR blob key".to_owned())
                })?;
                blobs.push(digest);
            }
        }
    }
    Ok(PartitionedKeys { revisions, blobs })
}

fn local_workspace_sequence(request: &PullRequest) -> crate::error::Result<Option<u64>> {
    if !request.destination.is_dir() || !request.destination.join(mneme_store::LEDGER_FILE).exists()
    {
        return Ok(None);
    }
    let workspace =
        mneme_store::Workspace::open(&request.destination, (request.workspace_config)())?;
    Ok(Some(workspace.current_sequence()?))
}

async fn collect_local_rbsr_blocking(
    request: &PullRequest,
) -> crate::error::Result<(crate::rbsr::RbsrSet, u64)> {
    let destination = request.destination.clone();
    let scope = request.scope.clone();
    let config = (request.workspace_config)();
    tokio::task::spawn_blocking(move || {
        let workspace = mneme_store::Workspace::open(&destination, config)?;
        let generation = workspace.eligibility_generation()?;
        let rbsr = crate::bundle::collect_local_rbsr_set(&workspace, &scope)?;
        Ok((rbsr, generation))
    })
    .await
    .map_err(|error| crate::error::Failure::Io(format!("collect RBSR set join: {error}")))?
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn validate_snapshot_info(
    snapshot: &crate::protocol::VaultSnapshotInfo,
    expected_scope: &mneme_core::ScopeId,
) -> crate::error::Result<()> {
    if snapshot.parsed_scope()? != *expected_scope {
        return Err(crate::error::Failure::Protocol(format!(
            "peer served scope {} instead of {}",
            snapshot.scope, expected_scope
        )));
    }
    if snapshot.bundle_bytes > crate::protocol::MAX_SYNC_BUNDLE_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: snapshot.bundle_bytes,
            limit_bytes: crate::protocol::MAX_SYNC_BUNDLE_BYTES,
        });
    }
    let _ =
        mneme_core::WorkspaceRevisionId::from_hex(&snapshot.head_revision).map_err(|reason| {
            crate::error::Failure::Protocol(format!("invalid peer head revision: {reason}"))
        })?;
    let _ = snapshot.head_revision_digest.to_digest()?;
    let _ = snapshot.parsed_bundle_hash()?;
    Ok(())
}

fn record_pull_receipt(
    state_dir: &std::path::Path,
    request: &PullRequest,
    snapshot: &crate::protocol::VaultSnapshotInfo,
    local_sequence: u64,
) -> crate::error::Result<()> {
    let paths = crate::state::SyncPaths::new(state_dir);
    let mut state = crate::state::SyncState::load(&paths.state_path())?;
    state.record_receipt(crate::state::SyncReceipt {
        vault_id: snapshot.vault_id.clone(),
        scope: request.scope.to_string(),
        peer: request.peer.to_string(),
        remote_revision: snapshot.head_revision.clone(),
        remote_revision_digest: snapshot.head_revision_digest.hex.clone(),
        remote_sequence: snapshot.sequence,
        bundle_hash: snapshot.bundle_hash.clone(),
        local_sequence,
    });
    state.save(&paths.state_path())
}

fn unexpected_control_response(
    peer: iroh::EndpointId,
    response: crate::protocol::SyncControlResponse,
) -> crate::error::Failure {
    match response {
        crate::protocol::SyncControlResponse::CapabilityDenied { reason } => {
            crate::error::Failure::CapabilityDenied(reason)
        }
        crate::protocol::SyncControlResponse::CapabilityRevoked { token_id, reason } => {
            crate::error::Failure::CapabilityRevoked { token_id, reason }
        }
        crate::protocol::SyncControlResponse::Refused { reason } => {
            crate::error::Failure::Protocol(format!("peer {peer} refused sync request: {reason}"))
        }
        crate::protocol::SyncControlResponse::VaultHead(_)
        | crate::protocol::SyncControlResponse::RbsrReply(_)
        | crate::protocol::SyncControlResponse::DeltaMetadata { .. }
        | crate::protocol::SyncControlResponse::HeadAccepted { .. }
        | crate::protocol::SyncControlResponse::Revocations { .. }
        | crate::protocol::SyncControlResponse::KeyPunctures { .. } => {
            crate::error::Failure::Protocol(format!("unexpected sync control response from {peer}"))
        }
    }
}

struct GossipDialPolicy(crate::protocol::CapabilityAuthorizer);

impl std::fmt::Debug for GossipDialPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipDialPolicy").finish_non_exhaustive()
    }
}

impl iroh::endpoint::EndpointHooks for GossipDialPolicy {
    async fn before_connect(
        &self,
        remote: &iroh::EndpointAddr,
        alpn: &[u8],
    ) -> iroh::endpoint::BeforeConnectOutcome {
        if alpn == iroh_gossip::ALPN
            && !self
                .0
                .permits_connection(remote.id, crate::capability::CapabilityAuthority::SyncPull)
        {
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        iroh::endpoint::BeforeConnectOutcome::Accept
    }
}

/// Set once the endpoint's address-lookup registry holds only the node's filtered lookup.
type LookupConfined = std::sync::Arc<std::sync::atomic::AtomicBool>;

type ExtraProtocolEntry = (Vec<u8>, Box<dyn iroh::protocol::DynProtocolHandler>);

/// Validate custom ALPN registrations before binding any network socket.
fn validate_extra_protocols<I, A, H>(
    extra_protocols: I,
) -> crate::error::Result<Vec<ExtraProtocolEntry>>
where
    I: IntoIterator<Item = (A, H)>,
    A: AsRef<[u8]>,
    H: Into<Box<dyn iroh::protocol::DynProtocolHandler>>,
{
    const RESERVED_ALPNS: [&[u8]; 4] = [
        iroh_blobs::ALPN,
        iroh_gossip::ALPN,
        crate::protocol::SYNC_CONTROL_ALPN,
        iroh_ping::ALPN,
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut validated = Vec::new();
    for (alpn, handler) in extra_protocols {
        let alpn_bytes = alpn.as_ref().to_vec();
        if alpn_bytes.is_empty() || alpn_bytes.len() > usize::from(u8::MAX) {
            return Err(crate::error::Failure::InvalidConfig(
                "custom ALPN must be between 1 and 255 bytes".to_owned(),
            ));
        }
        if RESERVED_ALPNS.contains(&alpn_bytes.as_slice()) {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "custom ALPN {} conflicts with a reserved SyncNode protocol",
                String::from_utf8_lossy(&alpn_bytes)
            )));
        }
        if !seen.insert(alpn_bytes.clone()) {
            return Err(crate::error::Failure::InvalidConfig(format!(
                "duplicate custom ALPN {}",
                String::from_utf8_lossy(&alpn_bytes)
            )));
        }
        validated.push((alpn_bytes, handler.into()));
    }
    Ok(validated)
}

/// Remove every `TransportAddr::Relay` entry from `addr`, retaining only direct addresses.
fn strip_all_relay_addrs(addr: iroh::EndpointAddr) -> iroh::EndpointAddr {
    let direct_addrs = addr
        .addrs
        .into_iter()
        .filter(|transport| !matches!(transport, iroh::TransportAddr::Relay(_)));
    iroh::EndpointAddr::from_parts(addr.id, direct_addrs)
}

/// Fail-closed `Disabled` relay dial policy refusing any target carrying a relay URL
/// and (when lookup confinement is active) blocking connects until confinement finishes.
#[derive(Debug)]
struct NoRelayDialPolicy {
    confined: Option<LookupConfined>,
}

impl iroh::endpoint::EndpointHooks for NoRelayDialPolicy {
    async fn before_connect(
        &self,
        remote: &iroh::EndpointAddr,
        _alpn: &[u8],
    ) -> iroh::endpoint::BeforeConnectOutcome {
        if remote.relay_urls().next().is_some() {
            tracing::warn!(
                peer = %remote.id,
                "refused connect carrying a relay URL while relays are disabled"
            );
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        if let Some(confined) = &self.confined
            && !confined.load(std::sync::atomic::Ordering::Acquire)
        {
            tracing::warn!(
                peer = %remote.id,
                "refused connect before address lookup confinement"
            );
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        iroh::endpoint::BeforeConnectOutcome::Accept
    }
}

/// Fail-closed `PrivateOnly` dial policy.
///
/// Iroh 1.5 runs `before_connect` before it resolves the remote through the endpoint's
/// address-lookup registry and never reruns the hook on what the lookup returns. The
/// registry is therefore confined by construction instead of audited per dial: after
/// [`confine_address_lookup`] it holds only the node's memory lookup, which is fed solely
/// through [`SyncNode::add_peer_addr`]'s allowlist rewrite, and the endpoint never leaves
/// this crate, so no caller can register another lookup. The hook accepts a connect only
/// once that confinement has run and every relay URL on the target is exactly configured.
#[derive(Debug)]
struct PrivateRelayDialPolicy {
    allowlist: crate::protocol::PrivateRelayAllowlist,
    confined: LookupConfined,
}

impl iroh::endpoint::EndpointHooks for PrivateRelayDialPolicy {
    async fn before_connect(
        &self,
        remote: &iroh::EndpointAddr,
        _alpn: &[u8],
    ) -> iroh::endpoint::BeforeConnectOutcome {
        if !self.allowlist.permits_endpoint_addr(remote) {
            tracing::warn!(peer = %remote.id, "refused connect carrying an unallowlisted relay");
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        if !self.confined.load(std::sync::atomic::Ordering::Acquire) {
            tracing::warn!(peer = %remote.id, "refused connect before address lookup confinement");
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        iroh::endpoint::BeforeConnectOutcome::Accept
    }
}

/// Leave the explicit memory lookup as the only address source.
///
/// `iroh_gossip::Gossip::spawn` (0.103) unconditionally registers a gossip address lookup
/// fed by peer-advertised relay URLs, with no builder knob to opt out, so under
/// `PrivateOnly` the registry is reset to the filtered memory lookup after gossip spawns.
/// [`PrivateRelayDialPolicy`] refuses every connect until this has verified the registry
/// holds exactly that one lookup.
fn confine_address_lookup(
    endpoint: &iroh::Endpoint,
    memory_lookup: &iroh::address_lookup::memory::MemoryLookup,
    confined: &LookupConfined,
) -> crate::error::Result<()> {
    let services = endpoint.address_lookup().map_err(|error| {
        crate::error::Failure::Transport(format!("endpoint address lookup: {error}"))
    })?;
    services.clear();
    services.add(memory_lookup.clone());
    if services.len() != 1 {
        return Err(crate::error::Failure::Transport(format!(
            "private-only address lookup holds {} services, expected only the peer-address lookup",
            services.len()
        )));
    }
    confined.store(true, std::sync::atomic::Ordering::Release);
    Ok(())
}

/// System-only DNS resolver for `PrivateOnly` relay host names.
///
/// Iroh's default resolver keeps Cloudflare, Google, and Quad9 (UDP 53 and DoH 443) as a
/// deferred fallback tier queried whenever the system configuration is unreadable, empty,
/// or times out. Disabling that tier keeps relay-name lookups on the host's configured
/// nameservers, so a failed system lookup fails the relay rather than leaking the name.
fn private_dns_resolver() -> iroh::dns::DnsResolver {
    iroh::dns::DnsResolver::builder()
        .with_system_defaults()
        .disable_fallback()
        .build()
}

/// Fail-closed dial policy blocking connects until address-lookup confinement has removed
/// all ambient lookup services (used by `BlindedDht` and `PrivateRendezvous` under non-private relays).
#[derive(Debug)]
struct ConfinedLookupDialPolicy {
    confined: LookupConfined,
}

impl iroh::endpoint::EndpointHooks for ConfinedLookupDialPolicy {
    async fn before_connect(
        &self,
        remote: &iroh::EndpointAddr,
        _alpn: &[u8],
    ) -> iroh::endpoint::BeforeConnectOutcome {
        if !self.confined.load(std::sync::atomic::Ordering::Acquire) {
            tracing::warn!(
                peer = %remote.id,
                "refused connect before address lookup confinement"
            );
            return iroh::endpoint::BeforeConnectOutcome::Reject;
        }
        iroh::endpoint::BeforeConnectOutcome::Accept
    }
}

/// Validate that configured private rendezvous server addresses are compatible with `relay`.
fn validate_discovery_relay_compatibility(
    discovery: &crate::protocol::DiscoveryMode,
    relay: &crate::protocol::RelayPreference,
) -> crate::error::Result<()> {
    let crate::protocol::DiscoveryMode::PrivateRendezvous(rv) = discovery else {
        return Ok(());
    };
    match relay {
        crate::protocol::RelayPreference::Disabled => {
            for (index, server) in rv.servers.iter().enumerate() {
                if server.relay_urls().next().is_some() {
                    return Err(crate::error::Failure::InvalidConfig(format!(
                        "private rendezvous server #{index} carries a relay URL while relays are disabled"
                    )));
                }
            }
        }
        crate::protocol::RelayPreference::PrivateOnly(allowlist) => {
            for (index, server) in rv.servers.iter().enumerate() {
                if !server.relay_urls().all(|url| allowlist.permits(url)) {
                    return Err(crate::error::Failure::InvalidConfig(format!(
                        "private rendezvous server #{index} carries a relay URL outside PrivateOnly allowlist"
                    )));
                }
            }
        }
        crate::protocol::RelayPreference::Default | crate::protocol::RelayPreference::Custom(_) => {
        }
    }
    Ok(())
}

/// Apply the fail-closed private relay policy, refusing ambient discovery.
fn apply_private_relay_policy(
    builder: iroh::endpoint::Builder,
    discovery: &crate::protocol::DiscoveryMode,
    allowlist: &crate::protocol::PrivateRelayAllowlist,
    confined: &LookupConfined,
) -> crate::error::Result<iroh::endpoint::Builder> {
    if discovery.is_ambient_discovery() {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "private-only relays refuse ambient {discovery:?} discovery"
        )));
    }
    let mut net_report = iroh::NetReportConfig::minimal();
    net_report.https_probes = true;
    Ok(builder
        .net_report_config(net_report)
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
        .dns_resolver(private_dns_resolver())
        .hooks(PrivateRelayDialPolicy {
            allowlist: allowlist.clone(),
            confined: std::sync::Arc::clone(confined),
        }))
}

async fn bind_iroh_endpoint(
    config: &SyncNodeConfig,
    memory_lookup: &iroh::address_lookup::memory::MemoryLookup,
    auth: &crate::protocol::CapabilityAuthorizer,
    confined: &LookupConfined,
) -> crate::error::Result<iroh::Endpoint> {
    let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(config.secret_key.clone())
        .relay_mode(config.relay.clone().into_iroh())
        .address_lookup(memory_lookup.clone());
    if auth.durable_policy.is_some() {
        builder = builder.hooks(GossipDialPolicy(auth.clone()));
    }
    if matches!(config.relay, crate::protocol::RelayPreference::Disabled) {
        let confined_flag = if config.discovery.is_confined_discovery() {
            Some(std::sync::Arc::clone(confined))
        } else {
            None
        };
        builder = builder
            .net_report_config(iroh::NetReportConfig::minimal())
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .dns_resolver(private_dns_resolver())
            .hooks(NoRelayDialPolicy {
                confined: confined_flag,
            });
    } else if let Some(allowlist) = config.relay.private_allowlist() {
        builder = apply_private_relay_policy(builder, &config.discovery, allowlist, confined)?;
    } else if config.discovery.requires_strict_confinement() {
        builder = builder
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .hooks(ConfinedLookupDialPolicy {
                confined: std::sync::Arc::clone(confined),
            });
    }
    if matches!(
        config.discovery,
        crate::protocol::DiscoveryMode::MdnsOnly | crate::protocol::DiscoveryMode::MdnsAndDht
    ) {
        builder = builder.address_lookup(iroh_mdns_address_lookup::MdnsAddressLookup::builder());
    }
    if matches!(config.discovery, crate::protocol::DiscoveryMode::MdnsAndDht) {
        builder = builder.address_lookup(iroh_mainline_address_lookup::DhtAddressLookup::builder());
    }
    for addr in &config.bind_addrs {
        builder = builder.bind_addr(*addr).map_err(|error| {
            crate::error::Failure::InvalidConfig(format!("invalid bind addr: {error}"))
        })?;
    }
    builder
        .bind()
        .await
        .map_err(|error| crate::error::Failure::Transport(format!("endpoint bind: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIAL_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);
    const SETTLE_WINDOW: std::time::Duration = std::time::Duration::from_millis(1500);

    fn relay(text: &str) -> iroh::RelayUrl {
        text.parse().expect("relay url")
    }

    /// TCP listener counting every accepted connection; the acceptor thread outlives the test.
    fn counting_listener() -> (
        iroh::RelayUrl,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        (
            relay(&format!("http://127.0.0.1:{port}/private/")),
            accepted,
        )
    }

    async fn bind_node(seed: u8, relay: crate::protocol::RelayPreference) -> SyncNode {
        SyncNode::bind(SyncNodeConfig {
            secret_key: iroh::SecretKey::from_bytes(&[seed; 32]),
            allowlist: crate::trust::SharedAllowlist::new(crate::trust::PeerAllowlist::new()),
            revocations: crate::capability::SharedRevocationSet::new(
                crate::capability::RevocationSet::new(),
            ),
            trusted_roots: std::collections::BTreeSet::new(),
            clock: std::sync::Arc::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_700_000_000_000_000_000),
            )),
            discovery: crate::protocol::DiscoveryMode::OfflineLoopback,
            relay,
            bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        })
        .await
        .expect("bind node")
    }

    fn lookup_services(node: &SyncNode) -> iroh::address_lookup::AddressLookupServices {
        node.transport
            .endpoint()
            .address_lookup()
            .expect("endpoint address lookup")
            .clone()
    }

    #[tokio::test]
    async fn private_only_registry_holds_only_peer_addrs_and_refuses_unlisted_dials() {
        let allowed = relay("http://127.0.0.1:9/private/");
        let (unlisted, accepted) = counting_listener();
        let allowlist = crate::protocol::PrivateRelayAllowlist::new([allowed.clone()])
            .expect("private relay allowlist");
        let node = bind_node(60, crate::protocol::RelayPreference::PrivateOnly(allowlist)).await;

        let services = lookup_services(&node);
        assert_eq!(
            services.len(),
            1,
            "gossip's address lookup must be stripped"
        );
        let peer = iroh::SecretKey::from_bytes(&[61; 32]).public();
        node.add_peer_addr(iroh::EndpointAddr::new(peer).with_relay_url(allowed.clone()));
        let item = std::pin::pin!(services.resolve(peer))
            .next()
            .await
            .expect("registered peer address")
            .expect("address lookup")
            .expect("peer-address lookup item");
        assert_eq!(
            item.relay_urls().cloned().collect::<Vec<_>>(),
            vec![allowed],
            "the sole registered lookup must be the node's peer-address lookup"
        );

        let advertised = iroh::EndpointAddr::new(peer).with_relay_url(unlisted);
        let refusal = tokio::time::timeout(
            DIAL_WINDOW,
            node.connect(advertised, crate::protocol::SYNC_CONTROL_ALPN),
        )
        .await
        .expect("the dial hook refuses before the dial window closes")
        .expect_err("a dial carrying an unlisted relay must be refused");
        assert!(
            refusal.to_string().contains("rejected locally"),
            "unexpected dial failure: {refusal}"
        );
        tokio::time::sleep(SETTLE_WINDOW).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        node.shutdown().await.expect("shutdown private-only node");
    }

    #[tokio::test]
    async fn custom_relay_registry_keeps_the_gossip_lookup_private_only_strips() {
        let node = bind_node(
            62,
            crate::protocol::RelayPreference::Custom(relay("http://127.0.0.1:9/private/")),
        )
        .await;
        assert_eq!(
            lookup_services(&node).len(),
            2,
            "without confinement gossip registers its own address lookup"
        );
        node.shutdown().await.expect("shutdown custom-relay node");
    }

    /// Iroh's default public fallback nameservers (Cloudflare, Google, Quad9).
    const PUBLIC_FALLBACK_IPS: [&str; 6] = [
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
    ];

    fn public_fallback_ips_in(resolver: &iroh::dns::DnsResolver) -> Vec<&'static str> {
        let rendered = format!("{resolver:?}");
        PUBLIC_FALLBACK_IPS
            .into_iter()
            .filter(|ip| rendered.contains(ip))
            .collect()
    }

    #[tokio::test]
    async fn private_only_endpoint_resolver_carries_no_public_fallback_nameservers() {
        assert_eq!(
            public_fallback_ips_in(&private_dns_resolver()),
            Vec::<&str>::new()
        );

        let allowlist =
            crate::protocol::PrivateRelayAllowlist::new([relay("http://127.0.0.1:9/private/")])
                .expect("private relay allowlist");
        let private = bind_node(63, crate::protocol::RelayPreference::PrivateOnly(allowlist)).await;
        let custom = bind_node(
            64,
            crate::protocol::RelayPreference::Custom(relay("http://127.0.0.1:9/private/")),
        )
        .await;

        let private_resolver = private
            .transport
            .endpoint()
            .dns_resolver()
            .expect("private-only endpoint resolver");
        assert_eq!(
            public_fallback_ips_in(private_resolver),
            Vec::<&str>::new(),
            "private-only relay names must never escalate to public resolvers"
        );
        let custom_resolver = custom
            .transport
            .endpoint()
            .dns_resolver()
            .expect("custom-relay endpoint resolver");
        assert!(
            !public_fallback_ips_in(custom_resolver).is_empty(),
            "the default resolver keeps the public fallback tier this test must detect"
        );
        private
            .shutdown()
            .await
            .expect("shutdown private-only node");
        custom.shutdown().await.expect("shutdown custom-relay node");
    }

    #[tokio::test]
    async fn private_relay_dial_policy_refuses_allowlisted_targets_until_confined() {
        let allowed = relay("http://127.0.0.1:9/private/");
        let policy = PrivateRelayDialPolicy {
            allowlist: crate::protocol::PrivateRelayAllowlist::new([allowed.clone()])
                .expect("private relay allowlist"),
            confined: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let target = iroh::EndpointAddr::new(iroh::SecretKey::from_bytes(&[65; 32]).public())
            .with_relay_url(allowed);

        let before = iroh::endpoint::EndpointHooks::before_connect(
            &policy,
            &target,
            crate::protocol::SYNC_CONTROL_ALPN,
        )
        .await;
        assert!(
            matches!(before, iroh::endpoint::BeforeConnectOutcome::Reject),
            "an unconfined registry must refuse even allowlisted targets: {before:?}"
        );

        policy
            .confined
            .store(true, std::sync::atomic::Ordering::Release);
        let after = iroh::endpoint::EndpointHooks::before_connect(
            &policy,
            &target,
            crate::protocol::SYNC_CONTROL_ALPN,
        )
        .await;
        assert!(
            matches!(after, iroh::endpoint::BeforeConnectOutcome::Accept),
            "a confined registry must accept an exactly allowlisted target: {after:?}"
        );
    }

    const TEST_CUSTOM_ALPN: &[u8] = b"/mneme/test-custom/1";

    #[derive(Debug, Clone)]
    struct EchoCustomProtocol;

    impl iroh::protocol::ProtocolHandler for EchoCustomProtocol {
        async fn accept(
            &self,
            connection: iroh::endpoint::Connection,
        ) -> Result<(), iroh::protocol::AcceptError> {
            let (mut send, mut recv) = connection.accept_bi().await?;
            let payload = recv
                .read_to_end(1024)
                .await
                .map_err(iroh::protocol::AcceptError::from_err)?;
            send.write_all(&payload)
                .await
                .map_err(iroh::protocol::AcceptError::from_err)?;
            send.finish()?;
            connection.closed().await;
            Ok(())
        }
    }

    fn test_node_config(seed: u8, relay: crate::protocol::RelayPreference) -> SyncNodeConfig {
        SyncNodeConfig {
            secret_key: iroh::SecretKey::from_bytes(&[seed; 32]),
            allowlist: crate::trust::SharedAllowlist::new(crate::trust::PeerAllowlist::new()),
            revocations: crate::capability::SharedRevocationSet::new(
                crate::capability::RevocationSet::new(),
            ),
            trusted_roots: std::collections::BTreeSet::new(),
            clock: std::sync::Arc::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_700_000_000_000_000_000),
            )),
            discovery: crate::protocol::DiscoveryMode::OfflineLoopback,
            relay,
            bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        }
    }

    #[tokio::test]
    async fn bind_with_protocols_refuses_reserved_duplicate_and_empty_alpns() {
        for reserved in [
            crate::protocol::SYNC_CONTROL_ALPN,
            iroh_blobs::ALPN,
            iroh_gossip::ALPN,
        ] {
            let err = SyncNode::bind_with_protocols(
                test_node_config(70, crate::protocol::RelayPreference::Disabled),
                [(reserved, EchoCustomProtocol)],
            )
            .await
            .expect_err("reserved ALPN override must fail closed");
            assert!(
                matches!(err, crate::error::Failure::InvalidConfig(_)),
                "expected InvalidConfig for reserved ALPN, got {err:?}"
            );
        }

        let dup_err = SyncNode::bind_with_protocols(
            test_node_config(71, crate::protocol::RelayPreference::Disabled),
            [
                (TEST_CUSTOM_ALPN, EchoCustomProtocol),
                (TEST_CUSTOM_ALPN, EchoCustomProtocol),
            ],
        )
        .await
        .expect_err("duplicate custom ALPN must fail closed");
        assert!(matches!(dup_err, crate::error::Failure::InvalidConfig(_)));

        let empty_err = SyncNode::bind_with_protocols(
            test_node_config(72, crate::protocol::RelayPreference::Disabled),
            [(b"".as_slice(), EchoCustomProtocol)],
        )
        .await
        .expect_err("empty custom ALPN must fail closed");
        assert!(matches!(empty_err, crate::error::Failure::InvalidConfig(_)));
    }

    #[tokio::test]
    async fn bind_with_protocols_serves_custom_alpn_under_private_only_and_disabled_confinement() {
        let allowed = relay("http://127.0.0.1:9/private/");
        let (unlisted, accepted) = counting_listener();
        let allowlist = crate::protocol::PrivateRelayAllowlist::new([allowed.clone()])
            .expect("private relay allowlist");

        let server = SyncNode::bind_with_protocols(
            test_node_config(
                73,
                crate::protocol::RelayPreference::PrivateOnly(allowlist.clone()),
            ),
            [(TEST_CUSTOM_ALPN, EchoCustomProtocol)],
        )
        .await
        .expect("bind server with custom ALPN");
        let client = SyncNode::bind_with_protocols(
            test_node_config(74, crate::protocol::RelayPreference::PrivateOnly(allowlist)),
            std::iter::empty::<(&[u8], EchoCustomProtocol)>(),
        )
        .await
        .expect("bind private-only client");

        // Address lookup confinement holds on nodes bound with custom ALPNs.
        assert_eq!(lookup_services(&server).len(), 1);
        assert_eq!(lookup_services(&client).len(), 1);

        // Dial the custom ALPN over loopback and verify round-trip payload.
        let conn =
            tokio::time::timeout(DIAL_WINDOW, client.connect(server.addr(), TEST_CUSTOM_ALPN))
                .await
                .expect("custom ALPN connect within dial window")
                .expect("custom ALPN connect succeeds");
        let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
        send.write_all(b"hello-custom-alpn")
            .await
            .expect("write custom payload");
        send.finish().expect("finish send");
        let echoed = recv.read_to_end(1024).await.expect("read echoed payload");
        assert_eq!(echoed, b"hello-custom-alpn");
        conn.close(0_u32.into(), b"done");

        // PrivateOnly dial policy still rejects unlisted relay URLs on the custom ALPN.
        let unlisted_target =
            iroh::EndpointAddr::new(server.node_id()).with_relay_url(unlisted.clone());
        let refusal = tokio::time::timeout(
            DIAL_WINDOW,
            client.connect(unlisted_target, TEST_CUSTOM_ALPN),
        )
        .await
        .expect("dial hook refuses before dial window closes")
        .expect_err("unlisted relay on custom ALPN must be refused");
        assert!(
            refusal.to_string().contains("rejected locally"),
            "unexpected dial failure: {refusal}"
        );

        // Disabled relay policy also rejects targets carrying a relay URL on the custom ALPN.
        let disabled_client = SyncNode::bind_with_protocols(
            test_node_config(75, crate::protocol::RelayPreference::Disabled),
            std::iter::empty::<(&[u8], EchoCustomProtocol)>(),
        )
        .await
        .expect("bind disabled client");
        let disabled_refusal = tokio::time::timeout(
            DIAL_WINDOW,
            disabled_client.connect(
                iroh::EndpointAddr::new(server.node_id()).with_relay_url(unlisted),
                TEST_CUSTOM_ALPN,
            ),
        )
        .await
        .expect("disabled dial hook refuses before dial window closes")
        .expect_err("relay URL under Disabled must be refused");
        assert!(
            disabled_refusal.to_string().contains("rejected locally"),
            "unexpected disabled dial failure: {disabled_refusal}"
        );

        tokio::time::sleep(SETTLE_WINDOW).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);

        disabled_client
            .shutdown()
            .await
            .expect("shutdown disabled client");
        client.shutdown().await.expect("shutdown client");
        server.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn disabled_offline_node_strips_relays_confines_lookup_and_disables_public_dns_fallback()
    {
        let (unlisted, accepted) = counting_listener();
        let server = SyncNode::bind_with_protocols(
            test_node_config(76, crate::protocol::RelayPreference::Disabled),
            [(TEST_CUSTOM_ALPN, EchoCustomProtocol)],
        )
        .await
        .expect("bind disabled server");
        let client = SyncNode::bind_with_protocols(
            test_node_config(77, crate::protocol::RelayPreference::Disabled),
            std::iter::empty::<(&[u8], EchoCustomProtocol)>(),
        )
        .await
        .expect("bind disabled client");

        // Disabled + OfflineLoopback strips gossip's address lookup leaving only memory_lookup.
        assert_eq!(lookup_services(&server).len(), 1);
        assert_eq!(lookup_services(&client).len(), 1);

        // Disabled endpoint's DNS resolver must carry zero public fallback nameservers.
        let disabled_resolver = client
            .transport
            .endpoint()
            .dns_resolver()
            .expect("disabled endpoint resolver");
        assert_eq!(
            public_fallback_ips_in(disabled_resolver),
            Vec::<&str>::new(),
            "disabled-relay node must never retain public fallback DNS resolvers"
        );

        // Registering a peer address that carries a relay URL strips all relay URLs while
        // preserving direct addresses, so bare-ID dialing connects directly without hitting relays.
        let advertised = server.addr().with_relay_url(unlisted);
        client.add_peer_addr(advertised);
        let registered = client
            .registered_peer_addr(server.node_id())
            .expect("registered peer addr");
        assert!(
            registered.relay_urls().next().is_none(),
            "Disabled must strip all relay URLs from add_peer_addr"
        );
        assert!(
            registered.ip_addrs().next().is_some(),
            "Disabled must preserve direct socket addresses"
        );

        let conn = tokio::time::timeout(
            DIAL_WINDOW,
            client.connect(server.node_id(), TEST_CUSTOM_ALPN),
        )
        .await
        .expect("direct dial by bare peer ID within dial window")
        .expect("direct dial succeeds after relay stripping");
        let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
        send.write_all(b"direct-only")
            .await
            .expect("write direct payload");
        send.finish().expect("finish send");
        let echoed = recv.read_to_end(1024).await.expect("read echoed payload");
        assert_eq!(echoed, b"direct-only");
        conn.close(0_u32.into(), b"done");

        tokio::time::sleep(SETTLE_WINDOW).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);

        client.shutdown().await.expect("shutdown disabled client");
        server.shutdown().await.expect("shutdown disabled server");
    }
}

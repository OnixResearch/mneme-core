//! Integration tests for opt-in blinded DHT discovery and self-hosted private
//! topic rendezvous (`mneme-core#72`).
#![allow(unknown_lints, no_unwrap, assertion_density)] // test/fixture code fails by panic, not a production path
#![allow(clippy::unwrap_used, clippy::expect_used)] // test/fixture code fails by panic, not a production path

const BASE_TIME_SECS: u64 = 1_700_000_000;
const NANOS_PER_SEC: i64 = 1_000_000_000;
const TEST_NAMESPACE_KEY: [u8; 32] = [0x42; 32];
const ALT_NAMESPACE_KEY: [u8; 32] = [0x99; 32];
const TEST_TOPIC_KEY: [u8; 32] = [0x5a; 32];
const WRONG_TOPIC_KEY: [u8; 32] = [0xa5; 32];
const ZERO_KEY: [u8; 32] = [0x00; 32];
const TEST_EPOCH_SECS: u64 = 120;
const TEST_TTL_SECS: u64 = 60;
const TEST_SKEW_SECS: u64 = 10;
const SHORT_TIMEOUT_SECS: u64 = 1;
const GOSSIP_WAIT_SECS: u64 = 10;
const TEST_PORT: u16 = 4_433;
const SEED_PEER_A: u8 = 101;
const SEED_PEER_B: u8 = 102;
const SEED_PEER_C: u8 = 103;
const SEED_PEER_UNTRUSTED: u8 = 104;
const SEED_SERVER: u8 = 110;
const SEED_SERVER_MULTI: u8 = 111;
const SEED_SERVER_DEAD: u8 = 112;
const SEED_SIM_BASE: u64 = 7_200_072;
const EXPECTED_CONFINED_LOOKUP_COUNT: u64 = 1;

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

fn fixed_workspace_config() -> mneme_store::WorkspaceConfig {
    let base_ns = i64::try_from(BASE_TIME_SECS)
        .expect("base secs fit i64")
        .saturating_mul(NANOS_PER_SEC);
    mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(base_ns),
        )),
        Box::new(mneme_store::NoFaults),
    )
}

fn config_factory() -> mneme_sync::WorkspaceConfigFactory {
    std::sync::Arc::new(fixed_workspace_config)
}

fn deterministic_secret_key(seed: u8) -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[seed; 32])
}

#[derive(Clone)]
struct MutableTestClock {
    secs: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl MutableTestClock {
    fn new(initial_secs: u64) -> Self {
        Self {
            secs: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(initial_secs)),
        }
    }

    fn advance(&self, delta_secs: u64) {
        self.secs
            .fetch_add(delta_secs, std::sync::atomic::Ordering::SeqCst);
    }

    fn as_arc(&self) -> std::sync::Arc<dyn mneme_store::Clock> {
        std::sync::Arc::new(self.clone())
    }
}

impl mneme_store::Clock for MutableTestClock {
    fn now(&self) -> mneme_core::Timestamp {
        let secs = self.secs.load(std::sync::atomic::Ordering::SeqCst);
        let secs_i64 = i64::try_from(secs).expect("test clock fits i64");
        mneme_core::Timestamp::from_nanos(secs_i64.saturating_mul(NANOS_PER_SEC))
    }
}

fn create_fixture_workspace(root: &std::path::Path) -> (mneme_store::Workspace, String) {
    let mut workspace =
        mneme_store::Workspace::create(root, fixed_workspace_config()).expect("create workspace");
    let genesis = workspace.current_revision().expect("genesis");
    let records: Vec<mneme_store::RecordDraft> = mneme_core::fixtures::fixture_batch()
        .iter()
        .map(|record| mneme_store::RecordDraft {
            schema_version: record.schema_version,
            kind: record.kind,
            record_id: record.record_id,
            revision_id: record.revision_id,
            predecessor: record.predecessor,
            scope: record.scope.clone(),
            payload: record.payload.clone(),
        })
        .collect();
    let _outcome = workspace
        .commit(mneme_store::CommitCommand {
            base: genesis,
            actor: "fixture-author".to_owned(),
            scope: scope(),
            idempotency_key: "blinded-fixture-1".to_owned(),
            records,
            source_blobs: vec![mneme_store::SourceBlobDraft::inline(
                mneme_core::fixtures::SOURCE_TEXT.as_bytes().to_vec(),
                mneme_core::Symbol::from("text/asciidoc"),
            )],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit fixture");
    let vault_id = workspace.genesis_revision().expect("genesis").to_hex();
    (workspace, vault_id)
}

fn commit_follow_up_source(workspace: &mut mneme_store::Workspace) {
    let base = workspace.current_revision().expect("base");
    let updated_bytes = b"= Blinded Sync Notes\n\nFollow-up revision after private discovery.\n";
    let retained = mneme_core::RetainedSource::new(
        mneme_core::ContentDigest::of_source_bytes(updated_bytes),
        updated_bytes.len() as u64,
        "text/asciidoc",
    )
    .expect("retained");
    let draft = mneme_store::RecordDraft {
        schema_version: 2,
        kind: mneme_core::RecordKind::SourceRevision,
        record_id: mneme_core::RecordId::from_bytes([0xcc; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([0xdd; 16]),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("content"),
                mneme_core::SourceContent::Retained(retained).to_value(),
            ),
            (
                mneme_core::Symbol::from("acquisition"),
                mneme_core::Value::symbol("authored"),
            ),
            (
                mneme_core::Symbol::from("path-hint"),
                mneme_core::Value::string("notes/blinded-follow-up.adoc"),
            ),
        ]),
    };
    let _outcome = workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "fixture-author".to_owned(),
            scope: scope(),
            idempotency_key: "blinded-fixture-2".to_owned(),
            records: vec![draft],
            source_blobs: vec![mneme_store::SourceBlobDraft::inline(
                updated_bytes.to_vec(),
                mneme_core::Symbol::from("text/asciidoc"),
            )],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit follow-up");
}

async fn bind_node(
    seed: u8,
    allowlist: mneme_sync::SharedAllowlist,
    clock: std::sync::Arc<dyn mneme_store::Clock>,
    discovery: mneme_sync::DiscoveryMode,
    relay: mneme_sync::RelayPreference,
) -> mneme_sync::Result<mneme_sync::SyncNode> {
    mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: deterministic_secret_key(seed),
        allowlist,
        revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        trusted_roots: std::collections::BTreeSet::new(),
        clock,
        discovery,
        relay,
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
}

fn assert_workspaces_converged(source_root: &std::path::Path, dest_root: &std::path::Path) {
    let src_report =
        mneme_store::verify_workspace(source_root, mneme_store::VerifyMode::Full).expect("src");
    let dst_report =
        mneme_store::verify_workspace(dest_root, mneme_store::VerifyMode::Full).expect("dst");
    assert!(src_report.is_healthy());
    assert!(dst_report.is_healthy());
    assert_eq!(src_report.records_checked, dst_report.records_checked);
    assert_eq!(src_report.blobs_checked, dst_report.blobs_checked);

    let src_ws =
        mneme_store::Workspace::open(source_root, fixed_workspace_config()).expect("open src");
    let dst_ws =
        mneme_store::Workspace::open(dest_root, fixed_workspace_config()).expect("open dst");
    let mut src_records = src_ws.snapshot().expect("src snap").records;
    let mut dst_records = dst_ws.snapshot().expect("dst snap").records;
    src_records.sort_by_key(|rec| (rec.record_id, rec.revision_id));
    dst_records.sort_by_key(|rec| (rec.record_id, rec.revision_id));
    assert_eq!(src_records.len(), dst_records.len());
    for (left, right) in src_records.iter().zip(dst_records.iter()) {
        assert_eq!(left.record_id, right.record_id);
        assert_eq!(left.revision_id, right.revision_id);
        assert_eq!(left.kind, right.kind);
        assert_eq!(left.scope, right.scope);
    }
}

fn allow_pair(
    allow_a: &mneme_sync::SharedAllowlist,
    id_a: iroh::EndpointId,
    allow_b: &mneme_sync::SharedAllowlist,
    id_b: iroh::EndpointId,
) {
    allow_a
        .allow(mneme_sync::AllowedPeer {
            node_id: id_b,
            label: Some("peer-b".to_owned()),
            allowance: mneme_sync::ScopeAllowance::from_scopes([scope()]),
        })
        .expect("allow b");
    allow_b
        .allow(mneme_sync::AllowedPeer {
            node_id: id_a,
            label: Some("peer-a".to_owned()),
            allowance: mneme_sync::ScopeAllowance::from_scopes([scope()]),
        })
        .expect("allow a");
}

#[test]
fn blinded_slot_keys_rotate_deterministically_and_hide_plaintext_endpoints() {
    let secret_a = deterministic_secret_key(SEED_PEER_A);
    let peer_a = secret_a.public();
    let peer_b = deterministic_secret_key(SEED_PEER_B).public();

    let epoch_one = BASE_TIME_SECS / TEST_EPOCH_SECS;
    let epoch_two = epoch_one.saturating_add(1);

    let slot_a_e1_first =
        mneme_sync::derive_blinded_slot_key(&TEST_NAMESPACE_KEY, peer_a, epoch_one);
    let slot_a_e1_second =
        mneme_sync::derive_blinded_slot_key(&TEST_NAMESPACE_KEY, peer_a, epoch_one);
    let slot_a_e2 = mneme_sync::derive_blinded_slot_key(&TEST_NAMESPACE_KEY, peer_a, epoch_two);
    let slot_a_alt_ns = mneme_sync::derive_blinded_slot_key(&ALT_NAMESPACE_KEY, peer_a, epoch_one);
    let slot_b_e1 = mneme_sync::derive_blinded_slot_key(&TEST_NAMESPACE_KEY, peer_b, epoch_one);

    assert_eq!(slot_a_e1_first, slot_a_e1_second);
    assert_ne!(slot_a_e1_first, slot_a_e2);
    assert_ne!(slot_a_e1_first, slot_a_alt_ns);
    assert_ne!(slot_a_e1_first, slot_b_e1);

    let config = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY)
        .expect("config")
        .with_epoch_secs(TEST_EPOCH_SECS)
        .expect("epoch")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");
    let relay_url: iroh::RelayUrl = "https://relay.private.invalid/vault/".parse().expect("url");
    let addr = iroh::EndpointAddr::new(peer_a)
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)))
        .with_relay_url(relay_url);

    let envelope = mneme_sync::BlindedAnnouncement::seal(&config, &secret_a, &addr, BASE_TIME_SECS)
        .expect("seal blinded announcement");
    assert_eq!(envelope.slot_key, slot_a_e1_first.to_hex());

    let encoded_json = String::from_utf8(envelope.encode().expect("encode")).expect("utf8 json");
    assert!(
        !encoded_json.contains(&peer_a.to_string()),
        "blinded envelope must never expose stable EndpointId in plaintext"
    );
    assert!(
        !encoded_json.contains("127.0.0.1"),
        "blinded envelope must never expose socket IP in plaintext"
    );
    assert!(
        !encoded_json.contains(&TEST_PORT.to_string()),
        "blinded envelope must never expose socket port in plaintext"
    );
    assert!(
        !encoded_json.contains("relay.private.invalid"),
        "blinded envelope must never expose relay URL in plaintext"
    );
}

#[test]
fn blinded_announcement_rejects_tampered_expired_wrong_namespace_untrusted_and_replay() {
    let secret_a = deterministic_secret_key(SEED_PEER_A);
    let peer_a = secret_a.public();
    let config = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY)
        .expect("config")
        .with_epoch_secs(TEST_EPOCH_SECS)
        .expect("epoch")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");
    let wrong_ns_config = mneme_sync::BlindedDhtConfig::new(ALT_NAMESPACE_KEY)
        .expect("alt config")
        .with_epoch_secs(TEST_EPOCH_SECS)
        .expect("epoch")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");

    let addr = iroh::EndpointAddr::new(peer_a)
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let envelope = mneme_sync::BlindedAnnouncement::seal(&config, &secret_a, &addr, BASE_TIME_SECS)
        .expect("seal");

    let mut allowlist = mneme_sync::PeerAllowlist::new();
    let empty_err = envelope
        .open(&config, peer_a, &allowlist, BASE_TIME_SECS)
        .expect_err("untrusted peer must be rejected");
    assert!(matches!(
        empty_err,
        mneme_sync::SyncError::UnauthorizedPeer(_)
    ));

    allowlist.allow(mneme_sync::AllowedPeer {
        node_id: peer_a,
        label: Some("peer-a".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });

    // Wrong namespace key fails closed.
    let wrong_ns = envelope
        .open(&wrong_ns_config, peer_a, &allowlist, BASE_TIME_SECS)
        .expect_err("wrong namespace must fail closed");
    assert!(matches!(
        wrong_ns,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Tampered ciphertext fails AEAD authentication.
    let mut tampered_ct = envelope.clone();
    let flipped = if tampered_ct.ciphertext.starts_with('a') {
        'b'
    } else {
        'a'
    };
    tampered_ct
        .ciphertext
        .replace_range(0..1, &flipped.to_string());
    let tampered_err = tampered_ct
        .open(&config, peer_a, &allowlist, BASE_TIME_SECS)
        .expect_err("tampered ciphertext must fail");
    assert!(matches!(
        tampered_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Tampered auth tag fails AEAD authentication.
    let mut tampered_tag = envelope.clone();
    let flipped_tag = if tampered_tag.auth_tag.starts_with('0') {
        '1'
    } else {
        '0'
    };
    tampered_tag
        .auth_tag
        .replace_range(0..1, &flipped_tag.to_string());
    let tag_err = tampered_tag
        .open(&config, peer_a, &allowlist, BASE_TIME_SECS)
        .expect_err("tampered auth tag must fail");
    assert!(matches!(
        tag_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Expired announcement fails closed.
    let expired_now = BASE_TIME_SECS
        .saturating_add(TEST_TTL_SECS)
        .saturating_add(TEST_SKEW_SECS)
        .saturating_add(1);
    let expired_err = envelope
        .open(&config, peer_a, &allowlist, expired_now)
        .expect_err("expired announcement must fail");
    assert!(matches!(
        expired_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Future-skewed announcement fails closed.
    let past_now = BASE_TIME_SECS
        .saturating_sub(TEST_SKEW_SECS)
        .saturating_sub(1);
    let future_err = envelope
        .open(&config, peer_a, &allowlist, past_now)
        .expect_err("future announcement beyond clock skew must fail");
    assert!(matches!(
        future_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Replay guard accepts first delivery and rejects exact nonce replay and timestamp rollback.
    let mut replay_guard = mneme_sync::BlindedReplayGuard::new();
    let verified = envelope
        .open_checked(
            &config,
            peer_a,
            &allowlist,
            BASE_TIME_SECS,
            &mut replay_guard,
        )
        .expect("initial open succeeds");
    assert_eq!(verified.peer_id, peer_a);
    assert_eq!(verified.addr, addr);

    let replay_err = envelope
        .open_checked(
            &config,
            peer_a,
            &allowlist,
            BASE_TIME_SECS,
            &mut replay_guard,
        )
        .expect_err("replayed nonce must fail closed");
    assert!(matches!(
        replay_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    let newer_ts = BASE_TIME_SECS.saturating_add(5);
    let newer_env =
        mneme_sync::BlindedAnnouncement::seal(&config, &secret_a, &addr, newer_ts).expect("newer");
    let _ = newer_env
        .open_checked(&config, peer_a, &allowlist, newer_ts, &mut replay_guard)
        .expect("newer announcement accepted");

    let older_fresh_nonce =
        mneme_sync::BlindedAnnouncement::seal(&config, &secret_a, &addr, BASE_TIME_SECS)
            .expect("older");
    let rollback_err = older_fresh_nonce
        .open_checked(&config, peer_a, &allowlist, newer_ts, &mut replay_guard)
        .expect_err("timestamp rollback must fail closed");
    assert!(matches!(
        rollback_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // Store-level replay check rejects duplicate envelope insertion.
    let store = mneme_sync::InMemoryBlindedStore::new();
    mneme_sync::BlindedDiscoveryStore::put(&store, envelope.clone(), BASE_TIME_SECS)
        .expect("first store put");
    let dup_store_err = mneme_sync::BlindedDiscoveryStore::put(&store, envelope, BASE_TIME_SECS)
        .expect_err("duplicate envelope in store must fail closed");
    assert!(matches!(
        dup_store_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));
}

#[tokio::test]
async fn discovery_configs_validate_fail_closed_before_binding() {
    // BlindedDhtConfig invalid cases.
    assert!(matches!(
        mneme_sync::BlindedDhtConfig::new(ZERO_KEY),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    let valid_blinded = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY).expect("valid");
    assert!(matches!(
        valid_blinded.clone().with_epoch_secs(1),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_blinded
            .clone()
            .with_epoch_secs(mneme_sync::MAX_BLINDED_EPOCH_SECS.saturating_add(1)),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_blinded.clone().with_announcement_ttl_secs(1),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_blinded
            .clone()
            .with_max_clock_skew_secs(mneme_sync::MAX_BLINDED_CLOCK_SKEW_SECS.saturating_add(1)),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_blinded.with_max_peers_per_query(0),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));

    // PrivateRendezvousConfig invalid cases.
    let server_id = deterministic_secret_key(SEED_SERVER).public();
    let valid_server_addr = iroh::EndpointAddr::new(server_id)
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    assert!(matches!(
        mneme_sync::PrivateRendezvousConfig::new(ZERO_KEY, vec![valid_server_addr.clone()]),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, Vec::new()),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    let bare_server = iroh::EndpointAddr::new(server_id);
    assert!(matches!(
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![bare_server]),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    let valid_rv =
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![valid_server_addr])
            .expect("valid rv");
    assert!(matches!(
        valid_rv.clone().with_announcement_ttl_secs(1),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_rv.clone().with_max_peers_per_query(0),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    assert!(matches!(
        valid_rv.with_request_timeout_secs(0),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));

    // SyncNode::bind rejects manually constructed invalid configs fail-closed.
    let clock = MutableTestClock::new(BASE_TIME_SECS).as_arc();
    let zero_blinded = mneme_sync::BlindedDhtConfig {
        namespace_key: ZERO_KEY,
        epoch_secs: mneme_sync::DEFAULT_BLINDED_EPOCH_SECS,
        announcement_ttl_secs: mneme_sync::DEFAULT_BLINDED_TTL_SECS,
        max_clock_skew_secs: mneme_sync::DEFAULT_BLINDED_CLOCK_SKEW_SECS,
        max_peers_per_query: mneme_sync::DEFAULT_BLINDED_MAX_PEERS_PER_QUERY,
    };
    let bind_zero_blinded = bind_node(
        SEED_PEER_A,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        std::sync::Arc::clone(&clock),
        mneme_sync::DiscoveryMode::BlindedDht(zero_blinded),
        mneme_sync::RelayPreference::Disabled,
    )
    .await;
    assert!(matches!(
        bind_zero_blinded,
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));

    // Relay-disabled node rejects rendezvous server carrying a relay URL.
    let relay_url: iroh::RelayUrl = "https://relay.private.invalid/".parse().expect("relay");
    let relayed_server = iroh::EndpointAddr::new(server_id).with_relay_url(relay_url);
    let rv_with_relay =
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![relayed_server])
            .expect("valid rv with relay");
    let bind_mismatch = bind_node(
        SEED_PEER_B,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        clock,
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_with_relay),
        mneme_sync::RelayPreference::Disabled,
    )
    .await;
    assert!(matches!(
        bind_mismatch,
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn blinded_dht_two_peers_discover_rotate_epochs_and_converge_vault() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("peer-a");
    let dest_root = temp.path().join("peer-b");
    let dest_state = temp.path().join("peer-b-state");
    let (mut source_ws, vault_id) = create_fixture_workspace(&source_root);

    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let blinded_cfg = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY)
        .expect("blinded cfg")
        .with_epoch_secs(TEST_EPOCH_SECS)
        .expect("epoch")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");

    let allow_a = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let allow_b = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let node_a = bind_node(
        SEED_PEER_A,
        allow_a.clone(),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::BlindedDht(blinded_cfg.clone()),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind node a");
    let node_b = bind_node(
        SEED_PEER_B,
        allow_b.clone(),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::BlindedDht(blinded_cfg),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind node b");

    // Strictly confined: zero mDNS, zero Mainline DHT, zero ambient gossip lookup.
    assert_eq!(
        node_a
            .address_lookup_service_count()
            .expect("lookup count a"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );
    assert_eq!(
        node_b
            .address_lookup_service_count()
            .expect("lookup count b"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    allow_pair(&allow_a, node_a.node_id(), &allow_b, node_b.node_id());

    // Neither peer has manually added the other's address!
    assert!(node_b.registered_peer_addr(node_a.node_id()).is_none());

    let store = mneme_sync::InMemoryBlindedStore::new();
    let ann_e1 = node_a
        .publish_blinded_announcement(&store)
        .expect("publish blinded announcement");
    let discovered = node_b
        .discover_blinded_peers(&store)
        .expect("discover blinded peers");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].peer_id, node_a.node_id());
    assert!(node_b.registered_peer_addr(node_a.node_id()).is_some());

    // Pull full vault over Iroh using address resolved solely via blinded discovery.
    let _published = node_a
        .publish_workspace(&source_ws, &vault_id, &scope())
        .await
        .expect("publish workspace");
    let first_pull = node_b
        .pull_scope(mneme_sync::PullRequest {
            peer: node_a.node_id(),
            scope: scope(),
            destination: dest_root.clone(),
            state_dir: Some(dest_state.clone()),
            workspace_config: config_factory(),
        })
        .await
        .expect("pull after blinded discovery");
    assert_eq!(
        first_pull.disposition,
        mneme_sync::PullDisposition::Restored
    );
    assert!(first_pull.verify_report.is_healthy());

    // Advance past epoch boundary + TTL, rotate slot key, re-publish, and converge incremental delta.
    clock.advance(TEST_EPOCH_SECS.saturating_add(TEST_TTL_SECS));
    let ann_e2 = node_a
        .publish_blinded_announcement(&store)
        .expect("publish rotated epoch announcement");
    assert_ne!(
        ann_e1.slot_key, ann_e2.slot_key,
        "blinded slot key must rotate across epochs"
    );
    assert!(ann_e2.epoch > ann_e1.epoch);

    let rotated_discovered = node_b
        .discover_blinded_peers(&store)
        .expect("discover on rotated epoch");
    assert_eq!(rotated_discovered.len(), 1);
    assert_eq!(rotated_discovered[0].epoch, ann_e2.epoch);

    commit_follow_up_source(&mut source_ws);
    let _published_2 = node_a
        .publish_workspace(&source_ws, &vault_id, &scope())
        .await
        .expect("publish second revision");
    let second_pull = node_b
        .pull_scope(mneme_sync::PullRequest {
            peer: node_a.node_id(),
            scope: scope(),
            destination: dest_root.clone(),
            state_dir: Some(dest_state),
            workspace_config: config_factory(),
        })
        .await
        .expect("incremental pull after epoch rotation");
    assert_eq!(
        second_pull.disposition,
        mneme_sync::PullDisposition::Updated
    );
    assert!(second_pull.verify_report.is_healthy());
    assert!(second_pull.local_sequence > first_pull.local_sequence);
    assert_workspaces_converged(&source_root, &dest_root);

    node_a.shutdown().await.expect("shutdown a");
    node_b.shutdown().await.expect("shutdown b");
}

#[tokio::test]
async fn private_rendezvous_single_rtt_discovery_gossip_bootstrap_and_vault_convergence() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source_root = temp.path().join("peer-a");
    let dest_root = temp.path().join("peer-b");
    let dest_state = temp.path().join("peer-b-state");
    let (mut source_ws, vault_id) = create_fixture_workspace(&source_root);

    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let server_cfg = mneme_sync::RendezvousServerConfig::new(
        deterministic_secret_key(SEED_SERVER),
        clock.as_arc(),
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    )
    .with_allowed_topic_keys([TEST_TOPIC_KEY])
    .expect("allowed topic key");
    let server = mneme_sync::RendezvousServer::bind(server_cfg)
        .await
        .expect("bind rendezvous server");

    let rv_cfg = mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![server.addr()])
        .expect("rv config")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");

    let allow_a = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let allow_b = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let node_a = bind_node(
        SEED_PEER_A,
        allow_a.clone(),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_cfg.clone()),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind node a");
    let node_b = bind_node(
        SEED_PEER_B,
        allow_b.clone(),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_cfg),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind node b");

    // Strictly confined: zero ambient DHT/mDNS/gossip address lookups.
    assert_eq!(
        node_a.address_lookup_service_count().expect("lookup a"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );
    assert_eq!(
        node_b.address_lookup_service_count().expect("lookup b"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    allow_pair(&allow_a, node_a.node_id(), &allow_b, node_b.node_id());
    assert!(node_a.registered_peer_addr(node_b.node_id()).is_none());
    assert!(node_b.registered_peer_addr(node_a.node_id()).is_none());

    // Round trip 1 (Peer A announces first -> server records A, returns 0 other peers).
    let initial_a = node_a
        .discover_rendezvous_peers()
        .await
        .expect("peer a announce");
    assert!(initial_a.is_empty());
    assert_eq!(
        server
            .active_peer_count(&TEST_TOPIC_KEY)
            .expect("active count"),
        1
    );

    // Peer B performs single-round-trip AnnounceAndQuery + automatic gossip bootstrap!
    let (mut topic_b, discovered_by_b) = node_b
        .subscribe_gossip_with_rendezvous(&vault_id)
        .await
        .expect("peer b rendezvous + gossip subscribe");
    assert_eq!(discovered_by_b, vec![node_a.node_id()]);
    assert!(node_b.registered_peer_addr(node_a.node_id()).is_some());

    // Peer A performs single-round-trip AnnounceAndQuery + automatic gossip bootstrap!
    let (mut topic_a, discovered_by_a) = node_a
        .subscribe_gossip_with_rendezvous(&vault_id)
        .await
        .expect("peer a rendezvous + gossip subscribe");
    assert_eq!(discovered_by_a, vec![node_b.node_id()]);
    assert!(node_a.registered_peer_addr(node_b.node_id()).is_some());

    tokio::time::timeout(std::time::Duration::from_secs(GOSSIP_WAIT_SECS), async {
        let (res_a, res_b) = tokio::join!(topic_a.joined(), topic_b.joined());
        res_a.expect("topic a joined");
        res_b.expect("topic b joined");
    })
    .await
    .expect("gossip mesh joined via private rendezvous bootstrap");

    // Publish workspace on Peer A, broadcast head over gossip, pull + converge on Peer B.
    let published_1 = node_a
        .publish_workspace(&source_ws, &vault_id, &scope())
        .await
        .expect("publish 1");
    topic_a
        .broadcast_head(&published_1)
        .await
        .expect("broadcast head 1");

    let outcomes = tokio::time::timeout(
        std::time::Duration::from_secs(GOSSIP_WAIT_SECS),
        node_b.pull_on_gossip(
            &mut topic_b,
            &dest_root,
            Some(&dest_state),
            config_factory(),
            Some(1),
        ),
    )
    .await
    .expect("pull_on_gossip 1 timeout")
    .expect("pull_on_gossip 1");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0].disposition,
        mneme_sync::PullDisposition::Restored
    );
    assert!(outcomes[0].verify_report.is_healthy());

    // Commit second revision on Peer A and converge over gossip + RBSR delta pull.
    commit_follow_up_source(&mut source_ws);
    let published_2 = node_a
        .publish_workspace(&source_ws, &vault_id, &scope())
        .await
        .expect("publish 2");
    topic_a
        .broadcast_head(&published_2)
        .await
        .expect("broadcast head 2");

    let outcomes_2 = tokio::time::timeout(
        std::time::Duration::from_secs(GOSSIP_WAIT_SECS),
        node_b.pull_on_gossip(
            &mut topic_b,
            &dest_root,
            Some(&dest_state),
            config_factory(),
            Some(1),
        ),
    )
    .await
    .expect("pull_on_gossip 2 timeout")
    .expect("pull_on_gossip 2");
    assert_eq!(outcomes_2.len(), 1);
    assert_eq!(
        outcomes_2[0].disposition,
        mneme_sync::PullDisposition::Updated
    );
    assert!(outcomes_2[0].verify_report.is_healthy());
    assert!(outcomes_2[0].local_sequence > outcomes[0].local_sequence);
    assert_workspaces_converged(&source_root, &dest_root);

    drop(topic_a);
    drop(topic_b);
    node_a.shutdown().await.expect("shutdown a");
    node_b.shutdown().await.expect("shutdown b");
    server.shutdown().await.expect("shutdown server");
}

#[tokio::test]
async fn private_rendezvous_unreachable_server_fails_closed_without_public_dht_fallback() {
    let clock = MutableTestClock::new(BASE_TIME_SECS);
    // Bind and immediately shut down a server to obtain an unreachable loopback address.
    let dead_server = mneme_sync::RendezvousServer::bind(
        mneme_sync::RendezvousServerConfig::new(
            deterministic_secret_key(SEED_SERVER_DEAD),
            clock.as_arc(),
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        )
        .with_allowed_topic_keys([TEST_TOPIC_KEY])
        .expect("topic key"),
    )
    .await
    .expect("bind temporary server");
    let dead_addr = dead_server.addr();
    dead_server.shutdown().await.expect("shutdown dead server");

    let rv_cfg = mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![dead_addr])
        .expect("rv config")
        .with_request_timeout_secs(SHORT_TIMEOUT_SECS)
        .expect("timeout");

    let peer_b_id = deterministic_secret_key(SEED_PEER_B).public();
    let allow_a = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    allow_a
        .allow(mneme_sync::AllowedPeer {
            node_id: peer_b_id,
            label: Some("peer-b".to_owned()),
            allowance: mneme_sync::ScopeAllowance::Any,
        })
        .expect("allow b");
    let node_a = bind_node(
        SEED_PEER_A,
        allow_a,
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_cfg),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind node a");

    // Must have strictly 1 address lookup (no public DHT/mDNS fallback).
    assert_eq!(
        node_a.address_lookup_service_count().expect("lookup count"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    let err = node_a
        .discover_rendezvous_peers()
        .await
        .expect_err("unreachable rendezvous server must fail closed");
    assert!(matches!(err, mneme_sync::SyncError::Transport(_)));
    assert!(node_a.registered_peer_addr(peer_b_id).is_none());

    node_a.shutdown().await.expect("shutdown a");
}

#[tokio::test]
async fn private_rendezvous_rejects_wrong_topic_key_untrusted_peer_replay_and_expired() {
    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let strict_server = mneme_sync::RendezvousServer::bind(
        mneme_sync::RendezvousServerConfig::new(
            deterministic_secret_key(SEED_SERVER),
            clock.as_arc(),
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        )
        .with_allowed_topic_keys([TEST_TOPIC_KEY])
        .expect("allowed topic")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("server skew"),
    )
    .await
    .expect("bind strict server");

    let rv_good =
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![strict_server.addr()])
            .expect("good cfg")
            .with_announcement_ttl_secs(TEST_TTL_SECS)
            .expect("ttl")
            .with_max_clock_skew_secs(TEST_SKEW_SECS)
            .expect("skew");
    let rv_wrong =
        mneme_sync::PrivateRendezvousConfig::new(WRONG_TOPIC_KEY, vec![strict_server.addr()])
            .expect("wrong cfg")
            .with_announcement_ttl_secs(TEST_TTL_SECS)
            .expect("ttl")
            .with_max_clock_skew_secs(TEST_SKEW_SECS)
            .expect("skew");

    let allow_a = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let allow_c = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    let allow_untrusted = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());

    let node_a = bind_node(
        SEED_PEER_A,
        allow_a.clone(),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_good.clone()),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind a");
    let node_c = bind_node(
        SEED_PEER_C,
        allow_c,
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_wrong),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind c");
    let node_untrusted = bind_node(
        SEED_PEER_UNTRUSTED,
        allow_untrusted,
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_good.clone()),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind untrusted");

    // 1. Wrong topic_key is rejected by the private rendezvous server.
    let wrong_topic_err = node_c
        .discover_rendezvous_peers()
        .await
        .expect_err("wrong topic_key must be rejected");
    assert!(matches!(
        wrong_topic_err,
        mneme_sync::SyncError::VerificationFailed(_)
    ));

    // 2. Peer holding the SAME topic_key but NOT in PeerAllowlist is NEVER trusted or admitted!
    let _ = node_untrusted
        .discover_rendezvous_peers()
        .await
        .expect("untrusted peer registers on server");
    let discovered_by_a = node_a
        .discover_rendezvous_peers()
        .await
        .expect("peer a queries server");
    assert!(
        discovered_by_a.is_empty(),
        "discovery must never return peers absent from PeerAllowlist"
    );
    assert!(
        node_a
            .registered_peer_addr(node_untrusted.node_id())
            .is_none(),
        "discovery must never admit unallowlisted peers into memory lookup"
    );

    // 3. Replayed announcement (duplicate nonce) is rejected by the server.
    let secret_a = deterministic_secret_key(SEED_PEER_A);
    let fixed_nonce = [0x77_u8; 16];
    let replayed_ann = mneme_sync::RendezvousAnnouncement::create_with_nonce(
        &rv_good,
        &secret_a,
        &node_a.addr(),
        BASE_TIME_SECS,
        fixed_nonce,
    )
    .expect("create announcement");
    let req = mneme_sync::RendezvousRequest::AnnounceAndQuery {
        announcement: Box::new(replayed_ann),
        max_peers: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
    };
    let timeout = std::time::Duration::from_secs(mneme_sync::DEFAULT_RENDEZVOUS_TIMEOUT_SECS);
    let first_resp = node_a
        .send_rendezvous_request(&strict_server.addr(), &req, timeout)
        .await
        .expect("first request");
    assert!(matches!(
        first_resp,
        mneme_sync::RendezvousResponse::Peers { .. }
    ));

    let replay_resp = node_a
        .send_rendezvous_request(&strict_server.addr(), &req, timeout)
        .await
        .expect("replay request");
    assert!(
        matches!(
            &replay_resp,
            mneme_sync::RendezvousResponse::Rejected { reason } if reason.contains("replayed")
        ),
        "expected replay rejection, got {replay_resp:?}"
    );

    // 4. Expired announcement is rejected by the server.
    let expired_ts = BASE_TIME_SECS
        .saturating_sub(TEST_TTL_SECS)
        .saturating_sub(TEST_SKEW_SECS)
        .saturating_sub(5);
    let expired_ann =
        mneme_sync::RendezvousAnnouncement::create(&rv_good, &secret_a, &node_a.addr(), expired_ts)
            .expect("create expired announcement");
    let expired_req = mneme_sync::RendezvousRequest::AnnounceAndQuery {
        announcement: Box::new(expired_ann),
        max_peers: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
    };
    let expired_resp = node_a
        .send_rendezvous_request(&strict_server.addr(), &expired_req, timeout)
        .await
        .expect("expired request");
    assert!(
        matches!(
            &expired_resp,
            mneme_sync::RendezvousResponse::Rejected { reason } if reason.contains("expired")
        ),
        "expected expiry rejection, got {expired_resp:?}"
    );

    // 5. Multi-topic server (explicitly authenticated for two topics) isolates topics & verifies topic_proof client-side.
    let multi_server = mneme_sync::RendezvousServer::bind(
        mneme_sync::RendezvousServerConfig::new(
            deterministic_secret_key(SEED_SERVER_MULTI),
            clock.as_arc(),
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        )
        .with_allowed_topic_keys([TEST_TOPIC_KEY, WRONG_TOPIC_KEY])
        .expect("multi topic keys"),
    )
    .await
    .expect("bind multi server");
    let multi_rv_wrong =
        mneme_sync::PrivateRendezvousConfig::new(WRONG_TOPIC_KEY, vec![multi_server.addr()])
            .expect("multi wrong");
    let forged_ann = mneme_sync::RendezvousAnnouncement::create(
        &multi_rv_wrong,
        &secret_a,
        &node_a.addr(),
        BASE_TIME_SECS,
    )
    .expect("ann under wrong topic");
    let verify_wrong = forged_ann.verify_with_topic_key(
        &TEST_TOPIC_KEY,
        BASE_TIME_SECS,
        mneme_sync::MAX_RENDEZVOUS_TTL_SECS,
        TEST_SKEW_SECS,
    );
    assert!(matches!(
        verify_wrong,
        Err(mneme_sync::SyncError::VerificationFailed(_))
    ));

    node_a.shutdown().await.expect("shutdown a");
    node_c.shutdown().await.expect("shutdown c");
    node_untrusted.shutdown().await.expect("shutdown untrusted");
    strict_server.shutdown().await.expect("shutdown strict");
    multi_server.shutdown().await.expect("shutdown multi");
}

#[test]
fn deterministic_sim_rendezvous_handler_enforces_bounds_expiry_and_replay() {
    let mut prng = mneme_sync::sim::Prng::new(SEED_SIM_BASE);
    let global_ms = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
    let sim_clock = mneme_sync::sim::Clock::new(std::sync::Arc::clone(&global_ms), 0);
    let server_key = prng.next_secret_key();
    let peer_a_key = prng.next_secret_key();
    let peer_b_key = prng.next_secret_key();
    let peer_c_key = prng.next_secret_key();

    let server_cfg = mneme_sync::RendezvousServerConfig::new(
        server_key.clone(),
        std::sync::Arc::new(sim_clock.clone()),
        Vec::new(),
    )
    .with_allowed_topic_keys([TEST_TOPIC_KEY])
    .expect("topic")
    .with_max_peers_per_response(1)
    .expect("max peers 1");
    let handler = mneme_sync::RendezvousProtocolHandler::from_config(&server_cfg).expect("handler");

    let server_addr = iroh::EndpointAddr::new(server_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let rv_cfg = mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![server_addr])
        .expect("rv cfg")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl");

    let t0 = sim_clock.now_epoch_secs();
    let addr_a = iroh::EndpointAddr::new(peer_a_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 5_001)));
    let addr_b = iroh::EndpointAddr::new(peer_b_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 5_002)));
    let addr_c = iroh::EndpointAddr::new(peer_c_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 5_003)));

    let ann_a = mneme_sync::RendezvousAnnouncement::create_with_nonce(
        &rv_cfg,
        &peer_a_key,
        &addr_a,
        t0,
        prng.next_bytes_16(),
    )
    .expect("ann a");
    let ann_b = mneme_sync::RendezvousAnnouncement::create_with_nonce(
        &rv_cfg,
        &peer_b_key,
        &addr_b,
        t0,
        prng.next_bytes_16(),
    )
    .expect("ann b");
    let ann_c = mneme_sync::RendezvousAnnouncement::create_with_nonce(
        &rv_cfg,
        &peer_c_key,
        &addr_c,
        t0,
        prng.next_bytes_16(),
    )
    .expect("ann c");

    // Spoofed identity (peer_b sends peer_a's announcement) is rejected!
    let spoofed = handler.handle_request(
        peer_b_key.public(),
        &mneme_sync::RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(ann_a.clone()),
            max_peers: 16,
        },
    );
    assert!(matches!(
        spoofed,
        mneme_sync::RendezvousResponse::Rejected { .. }
    ));

    // Register A and B, then C requests 100 peers: server caps response at max_peers_per_response = 1!
    let _ = handler.handle_request(
        peer_a_key.public(),
        &mneme_sync::RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(ann_a),
            max_peers: 16,
        },
    );
    let _ = handler.handle_request(
        peer_b_key.public(),
        &mneme_sync::RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(ann_b),
            max_peers: 16,
        },
    );
    let resp_c = handler.handle_request(
        peer_c_key.public(),
        &mneme_sync::RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(ann_c),
            max_peers: 100,
        },
    );
    assert!(
        matches!(
            &resp_c,
            mneme_sync::RendezvousResponse::Peers { peers, .. } if peers.len() == 1
        ),
        "server must enforce max_peers_per_response amplification bound, got {resp_c:?}"
    );

    // Advance deterministic simulation clock past TTL + skew -> all active peers expire cleanly.
    let expire_ms = TEST_TTL_SECS
        .saturating_add(mneme_sync::DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS)
        .saturating_add(5)
        .saturating_mul(1_000);
    sim_clock.set_ms(expire_ms);
    assert_eq!(
        handler.active_peer_count(&TEST_TOPIC_KEY).expect("count"),
        0
    );
}

#[tokio::test]
async fn blinded_and_private_rendezvous_confine_lookup_under_private_only_and_default_relays() {
    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let private_relay: iroh::RelayUrl = "http://127.0.0.1:9/private/".parse().expect("relay");
    let relay_allowlist =
        mneme_sync::PrivateRelayAllowlist::new([private_relay.clone()]).expect("allowlist");

    let blinded_cfg = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY).expect("blinded cfg");
    let server_id = deterministic_secret_key(SEED_SERVER).public();
    let server_addr = iroh::EndpointAddr::new(server_id)
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)))
        .with_relay_url(private_relay);
    let rv_cfg =
        mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![server_addr]).expect("rv");

    // BlindedDht + PrivateOnly relay -> permitted and strictly confined (lookup count == 1).
    let blinded_private = bind_node(
        SEED_PEER_A,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::BlindedDht(blinded_cfg.clone()),
        mneme_sync::RelayPreference::PrivateOnly(relay_allowlist.clone()),
    )
    .await
    .expect("bind blinded private-only");
    assert_eq!(
        blinded_private
            .address_lookup_service_count()
            .expect("lookup count"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    // BlindedDht + Default relay -> STILL strictly confined (zero Mainline DHT, zero mDNS, zero gossip lookup).
    let blinded_default = bind_node(
        SEED_PEER_B,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::BlindedDht(blinded_cfg),
        mneme_sync::RelayPreference::Default,
    )
    .await
    .expect("bind blinded default relay");
    assert_eq!(
        blinded_default
            .address_lookup_service_count()
            .expect("lookup count"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    // PrivateRendezvous + PrivateOnly relay -> permitted and strictly confined.
    let rv_private = bind_node(
        SEED_PEER_C,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_cfg),
        mneme_sync::RelayPreference::PrivateOnly(relay_allowlist),
    )
    .await
    .expect("bind rv private-only");
    assert_eq!(
        rv_private
            .address_lookup_service_count()
            .expect("lookup count"),
        EXPECTED_CONFINED_LOOKUP_COUNT
    );

    blinded_private.shutdown().await.expect("shutdown 1");
    blinded_default.shutdown().await.expect("shutdown 2");
    rv_private.shutdown().await.expect("shutdown 3");
}

#[tokio::test]
async fn audit_m4_open_unauthenticated_rendezvous_server_fails_closed() {
    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let open_cfg = mneme_sync::RendezvousServerConfig::new(
        deterministic_secret_key(SEED_SERVER),
        clock.as_arc(),
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    );
    assert!(matches!(
        open_cfg.validate(),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
    let bind_res = mneme_sync::RendezvousServer::bind(open_cfg).await;
    assert!(matches!(
        bind_res,
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));
}

#[test]
fn audit_b3_replay_guard_bounds_peers_and_prevents_cross_peer_eviction() {
    const FLOOD_EXTRA_PEERS: u64 = 64;
    let mut prng = mneme_sync::sim::Prng::new(SEED_SIM_BASE.saturating_add(1));
    let mut guard = mneme_sync::RendezvousReplayGuard::new();

    let victim_id = prng.next_secret_key().public();
    let victim_nonce = prng.next_bytes_16();
    let victim_peer = mneme_sync::VerifiedRendezvousPeer {
        peer_id: victim_id,
        addr: iroh::EndpointAddr::new(victim_id)
            .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT))),
        published_at_secs: BASE_TIME_SECS,
        expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
        nonce: victim_nonce,
    };
    guard
        .check_and_record(&victim_peer)
        .expect("victim initial");

    // One peer flooding same-second nonces past MAX_REPLAY_NONCES_PER_PEER cannot evict
    // the victim AND triggers same-second replay rejection after saturating its own ring.
    let attacker_id = prng.next_secret_key().public();
    let attacker_addr = iroh::EndpointAddr::new(attacker_id)
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let mut attacker_first_nonce = [0_u8; 16];
    for step in 0..mneme_sync::MAX_REPLAY_NONCES_PER_PEER {
        let nonce = prng.next_bytes_16();
        if step == 0 {
            attacker_first_nonce = nonce;
        }
        let peer = mneme_sync::VerifiedRendezvousPeer {
            peer_id: attacker_id,
            addr: attacker_addr.clone(),
            published_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
            nonce,
        };
        guard.check_and_record(&peer).expect("within per-peer ring");
    }
    // One more same-second nonce saturates the ring and sets `evicted_at_latest`; subsequent
    // same-second announcements (including replaying `attacker_first_nonce`) MUST fail closed!
    let trigger_eviction = mneme_sync::VerifiedRendezvousPeer {
        peer_id: attacker_id,
        addr: attacker_addr.clone(),
        published_at_secs: BASE_TIME_SECS,
        expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
        nonce: prng.next_bytes_16(),
    };
    guard
        .check_and_record(&trigger_eviction)
        .expect("eviction trigger");
    let same_sec_replay = mneme_sync::VerifiedRendezvousPeer {
        peer_id: attacker_id,
        addr: attacker_addr.clone(),
        published_at_secs: BASE_TIME_SECS,
        expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
        nonce: attacker_first_nonce,
    };
    assert!(matches!(
        guard.check_and_record(&same_sec_replay),
        Err(mneme_sync::SyncError::VerificationFailed(_))
    ));
    // Advancing timestamp by 1 second resets same-second saturation cleanly.
    let next_sec = mneme_sync::VerifiedRendezvousPeer {
        peer_id: attacker_id,
        addr: attacker_addr,
        published_at_secs: BASE_TIME_SECS.saturating_add(1),
        expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
        nonce: prng.next_bytes_16(),
    };
    guard.check_and_record(&next_sec).expect("next sec ok");

    // Victim's replay protection is completely unaffected by attacker's nonce flood.
    assert!(matches!(
        guard.check_and_record(&victim_peer),
        Err(mneme_sync::SyncError::VerificationFailed(_))
    ));

    // Ephemeral identity flood is hard-bounded by MAX_RENDEZVOUS_REPLAY_NONCES peers (no OOM).
    let total_ephemeral =
        mneme_sync::MAX_RENDEZVOUS_REPLAY_NONCES.saturating_add(FLOOD_EXTRA_PEERS);
    for _ in 0..total_ephemeral {
        let ephemeral_id = prng.next_secret_key().public();
        let entry = mneme_sync::VerifiedRendezvousPeer {
            peer_id: ephemeral_id,
            addr: iroh::EndpointAddr::new(ephemeral_id)
                .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT))),
            published_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS.saturating_add(TEST_TTL_SECS),
            nonce: prng.next_bytes_16(),
        };
        guard.check_and_record(&entry).expect("ephemeral entry");
    }
    assert!(guard.peer_count_u64() <= mneme_sync::MAX_RENDEZVOUS_REPLAY_NONCES);
}

#[test]
fn audit_b4_oversized_rendezvous_announcement_rejected_fail_closed() {
    const LONG_PATH_LEN: usize = 2_400;
    let clock = MutableTestClock::new(BASE_TIME_SECS);
    let server_key = deterministic_secret_key(SEED_SERVER);
    let peer_key = deterministic_secret_key(SEED_PEER_A);
    let server_addr = iroh::EndpointAddr::new(server_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let rv_cfg = mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![server_addr])
        .expect("rv cfg");

    let long_path = "a".repeat(LONG_PATH_LEN);
    let bloated_relay: iroh::RelayUrl = format!("https://relay.private.invalid/{long_path}/")
        .parse()
        .expect("relay url");
    let bloated_addr =
        iroh::EndpointAddr::new(peer_key.public()).with_relay_url(bloated_relay.clone());

    // Local creation refuses oversized announcement fail-closed.
    assert!(matches!(
        mneme_sync::RendezvousAnnouncement::create(
            &rv_cfg,
            &peer_key,
            &bloated_addr,
            BASE_TIME_SECS
        ),
        Err(mneme_sync::SyncError::SizeLimitExceeded { .. })
    ));

    // Server handler also refuses a hand-crafted oversized announcement before storing it.
    let small_addr = iroh::EndpointAddr::new(peer_key.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let mut inflated =
        mneme_sync::RendezvousAnnouncement::create(&rv_cfg, &peer_key, &small_addr, BASE_TIME_SECS)
            .expect("small ann");
    inflated.relay_urls.push(bloated_relay);
    assert!(matches!(
        inflated.verify_structural(BASE_TIME_SECS, TEST_TTL_SECS, TEST_SKEW_SECS),
        Err(mneme_sync::SyncError::SizeLimitExceeded { .. })
    ));

    let server_cfg =
        mneme_sync::RendezvousServerConfig::new(server_key, clock.as_arc(), Vec::new())
            .with_allowed_topic_keys([TEST_TOPIC_KEY])
            .expect("server cfg");
    let handler = mneme_sync::RendezvousProtocolHandler::from_config(&server_cfg).expect("handler");
    let resp = handler.handle_request(
        peer_key.public(),
        &mneme_sync::RendezvousRequest::AnnounceAndQuery {
            announcement: Box::new(inflated),
            max_peers: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
        },
    );
    assert!(matches!(
        resp,
        mneme_sync::RendezvousResponse::Rejected { .. }
    ));
}

#[tokio::test]
async fn audit_m5_m7_m9_poisoned_slot_falls_back_hex_case_replay_and_ttl_ratio_bounded() {
    // m9: oversized ttl/epoch ratio fails closed.
    let base_cfg = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY).expect("base");
    assert!(matches!(
        base_cfg.with_epoch_and_ttl(
            mneme_sync::MIN_BLINDED_EPOCH_SECS,
            mneme_sync::MAX_BLINDED_TTL_SECS
        ),
        Err(mneme_sync::SyncError::InvalidConfig(_))
    ));

    // m7: store replay rejection normalizes hex casing and whitespace.
    let secret_a = deterministic_secret_key(SEED_PEER_A);
    let cfg = mneme_sync::BlindedDhtConfig::new(TEST_NAMESPACE_KEY)
        .expect("cfg")
        .with_epoch_and_ttl(TEST_EPOCH_SECS, TEST_EPOCH_SECS)
        .expect("epoch+ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");
    let addr_a = iroh::EndpointAddr::new(secret_a.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], TEST_PORT)));
    let ann_e1 = mneme_sync::BlindedAnnouncement::seal(&cfg, &secret_a, &addr_a, BASE_TIME_SECS)
        .expect("seal e1");
    let store = mneme_sync::InMemoryBlindedStore::new();
    mneme_sync::BlindedDiscoveryStore::put(&store, ann_e1.clone(), BASE_TIME_SECS)
        .expect("put initial");
    let mut re_cased = ann_e1.clone();
    re_cased.aead_nonce = format!("  {}  ", ann_e1.aead_nonce.to_ascii_uppercase());
    assert!(matches!(
        mneme_sync::BlindedDiscoveryStore::put(&store, re_cased, BASE_TIME_SECS),
        Err(mneme_sync::SyncError::VerificationFailed(_))
    ));

    // M5: poisoned current-epoch slot for Peer A does NOT abort discovery; falls back to
    // Peer A's valid unexpired `epoch - 1` slot AND still discovers healthy Peer C!
    let now_e2 = BASE_TIME_SECS.saturating_add(TEST_EPOCH_SECS);
    let clock = MutableTestClock::new(now_e2);
    let mut poisoned_e2 =
        mneme_sync::BlindedAnnouncement::seal(&cfg, &secret_a, &addr_a, now_e2).expect("seal e2");
    let flipped = if poisoned_e2.auth_tag.starts_with('0') {
        '1'
    } else {
        '0'
    };
    poisoned_e2
        .auth_tag
        .replace_range(0..1, &flipped.to_string());
    mneme_sync::BlindedDiscoveryStore::put(&store, poisoned_e2, now_e2).expect("put poisoned");

    let secret_c = deterministic_secret_key(SEED_PEER_C);
    let addr_c = iroh::EndpointAddr::new(secret_c.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 5_099)));
    let ann_c =
        mneme_sync::BlindedAnnouncement::seal(&cfg, &secret_c, &addr_c, now_e2).expect("seal c");
    mneme_sync::BlindedDiscoveryStore::put(&store, ann_c, now_e2).expect("put c");

    let allow_b = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    allow_b
        .allow(mneme_sync::AllowedPeer {
            node_id: secret_a.public(),
            label: Some("peer-a".to_owned()),
            allowance: mneme_sync::ScopeAllowance::Any,
        })
        .expect("allow a");
    allow_b
        .allow(mneme_sync::AllowedPeer {
            node_id: secret_c.public(),
            label: Some("peer-c".to_owned()),
            allowance: mneme_sync::ScopeAllowance::Any,
        })
        .expect("allow c");
    let node_b = bind_node(
        SEED_PEER_B,
        allow_b,
        clock.as_arc(),
        mneme_sync::DiscoveryMode::BlindedDht(cfg),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind b");

    let discovered = node_b
        .discover_blinded_peers(&store)
        .expect("sweep must survive poisoned slot");
    assert_eq!(discovered.len(), 2);
    assert!(
        discovered
            .iter()
            .any(|item| item.peer_id == secret_a.public() && item.epoch == ann_e1.epoch)
    );
    assert!(
        discovered
            .iter()
            .any(|item| item.peer_id == secret_c.public() && item.epoch == ann_e1.epoch + 1)
    );
    node_b.shutdown().await.expect("shutdown b");
}

#[derive(Clone, Debug)]
struct ScriptedRendezvousHandler {
    responses: std::sync::Arc<
        std::sync::Mutex<std::collections::VecDeque<mneme_sync::RendezvousResponse>>,
    >,
}

impl iroh::protocol::ProtocolHandler for ScriptedRendezvousHandler {
    async fn accept(
        &self,
        connection: iroh::endpoint::Connection,
    ) -> std::result::Result<(), iroh::protocol::AcceptError> {
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(iroh::protocol::AcceptError::from_err)?;
        let _ = recv
            .read_to_end(usize::try_from(mneme_sync::MAX_RENDEZVOUS_MESSAGE_BYTES).expect("fits"))
            .await
            .map_err(iroh::protocol::AcceptError::from_err)?;
        let response = self
            .responses
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| mneme_sync::RendezvousResponse::Peers {
                peers: Vec::new(),
                server_time_secs: BASE_TIME_SECS,
            });
        let encoded =
            serde_json::to_vec(&response).map_err(iroh::protocol::AcceptError::from_err)?;
        send.write_all(&encoded)
            .await
            .map_err(iroh::protocol::AcceptError::from_err)?;
        send.finish()
            .map_err(iroh::protocol::AcceptError::from_err)?;
        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), send.stopped()).await;
        Ok(())
    }
}

#[tokio::test]
async fn audit_m5_m6_rendezvous_client_skips_poisoned_peer_and_rejects_rollback() {
    const PORT_OLD: u16 = 5_101;
    const PORT_NEW: u16 = 5_102;
    const PORT_HEALTHY: u16 = 5_103;
    const NEWER_OFFSET_SECS: u64 = 15;

    let clock = MutableTestClock::new(BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS));
    let secret_a = deterministic_secret_key(SEED_PEER_A);
    let secret_c = deterministic_secret_key(SEED_PEER_C);
    let server_key = deterministic_secret_key(SEED_SERVER);

    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(server_key)
        .relay_mode(iroh::RelayMode::Disabled)
        .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind addr")
        .bind()
        .await
        .expect("bind scripted server");
    let server_addr = endpoint.addr();

    let rv_cfg = mneme_sync::PrivateRendezvousConfig::new(TEST_TOPIC_KEY, vec![server_addr])
        .expect("rv cfg")
        .with_announcement_ttl_secs(TEST_TTL_SECS)
        .expect("ttl")
        .with_max_clock_skew_secs(TEST_SKEW_SECS)
        .expect("skew");

    let addr_a_old = iroh::EndpointAddr::new(secret_a.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], PORT_OLD)));
    let addr_a_new = iroh::EndpointAddr::new(secret_a.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], PORT_NEW)));
    let addr_c = iroh::EndpointAddr::new(secret_c.public())
        .with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], PORT_HEALTHY)));

    let ann_a_old =
        mneme_sync::RendezvousAnnouncement::create(&rv_cfg, &secret_a, &addr_a_old, BASE_TIME_SECS)
            .expect("ann a old");
    let ann_a_new = mneme_sync::RendezvousAnnouncement::create(
        &rv_cfg,
        &secret_a,
        &addr_a_new,
        BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS),
    )
    .expect("ann a new");
    let ann_c_good = mneme_sync::RendezvousAnnouncement::create(
        &rv_cfg,
        &secret_c,
        &addr_c,
        BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS),
    )
    .expect("ann c good");
    let mut ann_a_tampered = ann_a_new.clone();
    let flip = if ann_a_tampered.topic_proof.starts_with('0') {
        '1'
    } else {
        '0'
    };
    ann_a_tampered
        .topic_proof
        .replace_range(0..1, &flip.to_string());

    // Response 1 (M5): tampered Peer A + healthy Peer C -> Peer C is still discovered!
    // Response 2 (M6 setup): valid newer Peer A (PORT_NEW at T+15).
    // Response 3 (M6 attack): rolled-back older unexpired Peer A (PORT_OLD at T) -> MUST be rejected!
    let scripted = ScriptedRendezvousHandler {
        responses: std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            mneme_sync::RendezvousResponse::Peers {
                peers: vec![ann_a_tampered, ann_c_good],
                server_time_secs: BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS),
            },
            mneme_sync::RendezvousResponse::Peers {
                peers: vec![ann_a_new],
                server_time_secs: BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS),
            },
            mneme_sync::RendezvousResponse::Peers {
                peers: vec![ann_a_old],
                server_time_secs: BASE_TIME_SECS.saturating_add(NEWER_OFFSET_SECS),
            },
        ]))),
    };
    let router = iroh::protocol::Router::builder(endpoint)
        .accept(mneme_sync::RENDEZVOUS_ALPN, scripted)
        .spawn();

    let allow_b = mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new());
    allow_b
        .allow(mneme_sync::AllowedPeer {
            node_id: secret_a.public(),
            label: Some("peer-a".to_owned()),
            allowance: mneme_sync::ScopeAllowance::Any,
        })
        .expect("allow a");
    allow_b
        .allow(mneme_sync::AllowedPeer {
            node_id: secret_c.public(),
            label: Some("peer-c".to_owned()),
            allowance: mneme_sync::ScopeAllowance::Any,
        })
        .expect("allow c");
    let node_b = bind_node(
        SEED_PEER_B,
        allow_b,
        clock.as_arc(),
        mneme_sync::DiscoveryMode::PrivateRendezvous(rv_cfg),
        mneme_sync::RelayPreference::Disabled,
    )
    .await
    .expect("bind b");

    // Step 1 (M5): tampered Peer A skipped, healthy Peer C admitted.
    let pass_1 = node_b
        .discover_rendezvous_peers()
        .await
        .expect("pass 1 succeeds despite poisoned peer");
    assert_eq!(pass_1.len(), 1);
    assert_eq!(pass_1[0].peer_id, secret_c.public());
    assert!(node_b.registered_peer_addr(secret_a.public()).is_none());

    // Step 2 (M6): newer Peer A (PORT_NEW) admitted.
    let pass_2 = node_b
        .discover_rendezvous_peers()
        .await
        .expect("pass 2 admits newer peer a");
    assert_eq!(pass_2.len(), 1);
    assert_eq!(pass_2[0].addr, addr_a_new);
    assert_eq!(
        node_b.registered_peer_addr(secret_a.public()),
        Some(addr_a_new.clone())
    );

    // Step 3 (M6): rolled-back older Peer A (PORT_OLD) rejected; PORT_NEW preserved!
    let pass_3 = node_b
        .discover_rendezvous_peers()
        .await
        .expect("pass 3 skips rolled-back peer");
    assert!(pass_3.is_empty());
    assert_eq!(
        node_b.registered_peer_addr(secret_a.public()),
        Some(addr_a_new)
    );

    node_b.shutdown().await.expect("shutdown b");
    router.shutdown().await.expect("shutdown scripted server");
}

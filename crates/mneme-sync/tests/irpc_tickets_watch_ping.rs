//! Integration tests for `iroh-tickets` pairing tickets, `n0-watcher` reactive status streams,
//! and hardened allowlisted `iroh-ping` interoperability.

#![allow(unknown_lints, no_unwrap, assertion_density, magic_number)] // test/fixture code fails by panic and uses literal test constants
#![allow(clippy::unwrap_used, clippy::expect_used)] // test/fixture code fails by panic rather than Result

use iroh_tickets::Ticket as _;
use n0_future::StreamExt as _;
use n0_watcher::Watcher as _;

const FIXED_TIME_NANOS: i64 = 1_700_000_000_000_000_000;
const FIXED_TIME_SECS: u64 = 1_700_000_000;
const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn scope_cedar() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("cedar scope")
}

fn scope_alpha() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "alpha").expect("alpha scope")
}

fn fixed_workspace_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(FIXED_TIME_NANOS),
        )),
        Box::new(mneme_store::NoFaults),
    )
}

fn config_factory() -> mneme_sync::WorkspaceConfigFactory {
    std::sync::Arc::new(fixed_workspace_config)
}

fn fixed_sync_clock() -> std::sync::Arc<dyn mneme_store::Clock> {
    std::sync::Arc::new(mneme_store::FixedClock::new(
        mneme_core::Timestamp::from_nanos(FIXED_TIME_NANOS),
    ))
}

fn deterministic_secret_key(seed: u8) -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[seed; 32])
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
            scope: scope_cedar(),
            idempotency_key: "fixture-1".to_owned(),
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

fn commit_follow_up(workspace: &mut mneme_store::Workspace, key: &str) {
    let base = workspace.current_revision().expect("base");
    let updated_bytes = format!("= Cedar Followup\n\nRevision {key}.\n").into_bytes();
    let retained = mneme_core::RetainedSource::new(
        mneme_core::ContentDigest::of_source_bytes(&updated_bytes),
        updated_bytes.len() as u64,
        "text/asciidoc",
    )
    .expect("retained");
    let draft = mneme_store::RecordDraft {
        schema_version: 2,
        kind: mneme_core::RecordKind::SourceRevision,
        record_id: mneme_core::RecordId::from_bytes([0xaa; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([0xbb; 16]),
        predecessor: None,
        scope: scope_cedar(),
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
                mneme_core::Value::string("notes/follow-up.adoc"),
            ),
        ]),
    };
    let _outcome = workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "fixture-author".to_owned(),
            scope: scope_cedar(),
            idempotency_key: key.to_owned(),
            records: vec![draft],
            source_blobs: vec![mneme_store::SourceBlobDraft::inline(
                updated_bytes,
                mneme_core::Symbol::from("text/asciidoc"),
            )],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit follow-up");
}

async fn bind_loopback_node(
    seed: u8,
    allowlist: mneme_sync::SharedAllowlist,
    revocations: mneme_sync::SharedRevocationSet,
    trusted_roots: std::collections::BTreeSet<iroh::EndpointId>,
) -> mneme_sync::SyncNode {
    mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: deterministic_secret_key(seed),
        allowlist,
        revocations,
        trusted_roots,
        clock: fixed_sync_clock(),
        discovery: mneme_sync::DiscoveryMode::OfflineLoopback,
        relay: mneme_sync::RelayPreference::Disabled,
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
    .expect("bind loopback node")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn relay_url(text: &str) -> iroh::RelayUrl {
    text.parse().expect("relay url")
}

#[tokio::test]
async fn vault_pairing_ticket_canonical_round_trip_and_zero_secrets() {
    let secret_key = deterministic_secret_key(0x41);
    let secret_key_bytes = secret_key.to_bytes();
    let topic_key = [0x7e_u8; 32];
    let namespace_key = [0x5c_u8; 32];
    let rv_server_key = deterministic_secret_key(0x42);
    let private_relay = relay_url("https://relay.internal.example/private/");
    let relay_allowlist = mneme_sync::PrivateRelayAllowlist::new([private_relay.clone()])
        .expect("private relay allowlist");

    let rv_server_addr = iroh::EndpointAddr::from_parts(
        rv_server_key.public(),
        [
            iroh::TransportAddr::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 4433))),
            iroh::TransportAddr::Relay(private_relay.clone()),
        ],
    );
    let rv_config = mneme_sync::PrivateRendezvousConfig::new(topic_key, vec![rv_server_addr])
        .expect("rv config");

    let node = mneme_sync::SyncNode::bind(mneme_sync::SyncNodeConfig {
        secret_key: secret_key.clone(),
        allowlist: mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        trusted_roots: std::collections::BTreeSet::new(),
        clock: fixed_sync_clock(),
        discovery: mneme_sync::DiscoveryMode::PrivateRendezvous(rv_config),
        relay: mneme_sync::RelayPreference::PrivateOnly(relay_allowlist),
        bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
    })
    .await
    .expect("bind private rendezvous node");

    // Unsorted duplicate scopes + padded vault_id canonicalize identically.
    let ticket_a = node
        .pairing_ticket(
            "  vault-zero-secrets  ",
            vec![scope_cedar(), scope_alpha(), scope_cedar()],
            FIXED_TIME_SECS,
        )
        .expect("create ticket A");
    let ticket_b = node
        .pairing_ticket(
            "vault-zero-secrets",
            vec![scope_alpha(), scope_cedar()],
            FIXED_TIME_SECS,
        )
        .expect("create ticket B");
    assert_eq!(ticket_a, ticket_b);
    assert_eq!(ticket_a.version, mneme_sync::PAIRING_TICKET_VERSION);
    assert_eq!(ticket_a.vault_id, "vault-zero-secrets");
    assert_eq!(ticket_a.scopes, vec![scope_alpha(), scope_cedar()]);

    let encoded_str = ticket_a.encode_checked().expect("encode checked");
    assert!(encoded_str.starts_with(mneme_sync::PAIRING_TICKET_KIND));
    assert_eq!(encoded_str, ticket_a.to_string());
    assert_eq!(encoded_str, ticket_b.encode_string());

    let encoded_bytes = ticket_a.encode_bytes();
    assert!(!contains_subslice(&encoded_bytes, &secret_key_bytes));
    assert!(!contains_subslice(&encoded_bytes, &topic_key));
    assert!(!contains_subslice(
        encoded_str.as_bytes(),
        &secret_key_bytes
    ));
    assert!(!contains_subslice(encoded_str.as_bytes(), &topic_key));

    let decoded = mneme_sync::decode_for_vault(&encoded_str, "vault-zero-secrets")
        .expect("decode for matching vault");
    assert_eq!(decoded, ticket_a);
    let parsed_via_from_str: mneme_sync::VaultPairingTicket =
        encoded_str.parse().expect("FromStr round-trip");
    assert_eq!(parsed_via_from_str, ticket_a);

    // Cross-vault mismatch fails closed.
    let cross_vault_err = mneme_sync::decode_for_vault(&encoded_str, "different-vault")
        .expect_err("cross-vault mismatch must fail closed");
    assert!(
        cross_vault_err.to_string().contains("does not match"),
        "unexpected error: {cross_vault_err}"
    );

    // BlindedDht strips namespace_key completely.
    let blinded_cfg = mneme_sync::BlindedDhtConfig::new(namespace_key).expect("blinded cfg");
    let blinded_mode = mneme_sync::PairingDiscoveryMode::from_discovery_mode(
        &mneme_sync::DiscoveryMode::BlindedDht(blinded_cfg),
    )
    .expect("pairing blinded mode");
    let blinded_ticket = mneme_sync::VaultPairingTicket::new(
        iroh::EndpointAddr::from_parts(
            secret_key.public(),
            [iroh::TransportAddr::Ip(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                9000,
            )))],
        ),
        "vault-blinded",
        vec![scope_cedar()],
        blinded_mode,
        mneme_sync::RelayPreference::Disabled,
        FIXED_TIME_SECS,
    )
    .expect("blinded ticket");
    let blinded_bytes = blinded_ticket.encode_bytes();
    assert!(!contains_subslice(&blinded_bytes, &namespace_key));
    let decoded_blinded =
        mneme_sync::VaultPairingTicket::decode_bytes(&blinded_bytes).expect("decode blinded bytes");
    assert_eq!(decoded_blinded, blinded_ticket);

    node.shutdown().await.expect("shutdown node");
}

#[test]
fn vault_pairing_ticket_rejects_malformed_trailing_version_size_and_unsafe_urls() {
    let key = deterministic_secret_key(0x51);
    let valid_endpoint = iroh::EndpointAddr::from_parts(
        key.public(),
        [iroh::TransportAddr::Ip(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            7777,
        )))],
    );
    let valid = mneme_sync::VaultPairingTicket::new(
        valid_endpoint.clone(),
        "vault-alpha",
        vec![scope_cedar()],
        mneme_sync::PairingDiscoveryMode::OfflineLoopback,
        mneme_sync::RelayPreference::Disabled,
        FIXED_TIME_SECS,
    )
    .expect("valid ticket");

    // 1. Empty payload & wrong kind prefix rejected.
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&[]).is_err());
    assert!(mneme_sync::decode_for_vault("wrongprefixabc", "vault-alpha").is_err());

    // 2. Unknown version byte rejected.
    let mut bad_version = valid.encode_bytes();
    bad_version[0] = 2;
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bad_version).is_err());
    bad_version[0] = 0;
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bad_version).is_err());

    // 3. Trailing bytes rejected.
    let mut with_trailing = valid.encode_bytes();
    with_trailing.push(0x00);
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&with_trailing).is_err());

    // 4. Oversized payload rejected (both binary and string).
    let mut oversized_bytes = valid.encode_bytes();
    oversized_bytes.resize((mneme_sync::MAX_PAIRING_TICKET_BYTES as usize) + 1, 0xaa);
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&oversized_bytes).is_err());
    let oversized_string = format!("{}{}", mneme_sync::PAIRING_TICKET_KIND, "a".repeat(40_000));
    assert!(mneme_sync::decode_for_vault(&oversized_string, "vault-alpha").is_err());

    // 5. Empty/control-char vault_id and empty/oversized scopes rejected.
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "   ",
            vec![scope_cedar()],
            mneme_sync::PairingDiscoveryMode::OfflineLoopback,
            mneme_sync::RelayPreference::Disabled,
            FIXED_TIME_SECS,
        )
        .is_err()
    );
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault\nbad",
            vec![scope_cedar()],
            mneme_sync::PairingDiscoveryMode::OfflineLoopback,
            mneme_sync::RelayPreference::Disabled,
            FIXED_TIME_SECS,
        )
        .is_err()
    );
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault-alpha",
            Vec::new(),
            mneme_sync::PairingDiscoveryMode::OfflineLoopback,
            mneme_sync::RelayPreference::Disabled,
            FIXED_TIME_SECS,
        )
        .is_err()
    );
    let too_many_scopes: Vec<mneme_core::ScopeId> = (0..=(mneme_sync::MAX_PAIRING_SCOPES as usize))
        .map(|idx| {
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, format!("s{idx}"))
                .expect("scope")
        })
        .collect();
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault-alpha",
            too_many_scopes,
            mneme_sync::PairingDiscoveryMode::OfflineLoopback,
            mneme_sync::RelayPreference::Disabled,
            FIXED_TIME_SECS,
        )
        .is_err()
    );

    // 6. Unsafe private rendezvous URLs (credentials, query, fragment) rejected fail-closed.
    let rv_peer = deterministic_secret_key(0x52).public();
    let unsafe_urls = [
        "https://user:pass@relay.example/",
        "https://relay.example/?token=secret",
        "https://relay.example/#fragment",
    ];
    for raw_url in unsafe_urls {
        let unsafe_server = iroh::EndpointAddr::from_parts(
            rv_peer,
            [iroh::TransportAddr::Relay(relay_url(raw_url))],
        );
        let unsafe_discovery = mneme_sync::PairingDiscoveryMode::PrivateRendezvous {
            topic_tag: [0x11; 32],
            servers: vec![unsafe_server],
            announcement_ttl_secs: mneme_sync::DEFAULT_RENDEZVOUS_TTL_SECS,
            max_clock_skew_secs: mneme_sync::DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
            max_peers_per_query: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
            request_timeout_secs: mneme_sync::DEFAULT_RENDEZVOUS_TIMEOUT_SECS,
        };
        assert!(
            mneme_sync::VaultPairingTicket::new(
                valid_endpoint.clone(),
                "vault-alpha",
                vec![scope_cedar()],
                unsafe_discovery,
                mneme_sync::RelayPreference::Default,
                FIXED_TIME_SECS,
            )
            .is_err(),
            "unsafe rendezvous relay URL {raw_url} must be rejected"
        );
    }

    // 7. Rendezvous server with relay URL rejected when relays are Disabled.
    let relay_server = iroh::EndpointAddr::from_parts(
        rv_peer,
        [iroh::TransportAddr::Relay(relay_url(
            "https://relay.example/",
        ))],
    );
    let rv_with_relay = mneme_sync::PairingDiscoveryMode::PrivateRendezvous {
        topic_tag: [0x22; 32],
        servers: vec![relay_server],
        announcement_ttl_secs: mneme_sync::DEFAULT_RENDEZVOUS_TTL_SECS,
        max_clock_skew_secs: mneme_sync::DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
        max_peers_per_query: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
        request_timeout_secs: mneme_sync::DEFAULT_RENDEZVOUS_TIMEOUT_SECS,
    };
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault-alpha",
            vec![scope_cedar()],
            rv_with_relay.clone(),
            mneme_sync::RelayPreference::Disabled,
            FIXED_TIME_SECS,
        )
        .is_err()
    );

    // 8. Rendezvous server with unlisted relay URL rejected under PrivateOnly.
    let allowed_only =
        mneme_sync::PrivateRelayAllowlist::new([relay_url("https://allowed.internal/")])
            .expect("allowlist");
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault-alpha",
            vec![scope_cedar()],
            rv_with_relay,
            mneme_sync::RelayPreference::PrivateOnly(allowed_only.clone()),
            FIXED_TIME_SECS,
        )
        .is_err()
    );

    // 9. Ambient discovery rejected under PrivateOnly, and unsafe Custom relay URLs rejected.
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint.clone(),
            "vault-alpha",
            vec![scope_cedar()],
            mneme_sync::PairingDiscoveryMode::MdnsAndDht,
            mneme_sync::RelayPreference::PrivateOnly(allowed_only),
            FIXED_TIME_SECS,
        )
        .is_err()
    );
    assert!(
        mneme_sync::VaultPairingTicket::new(
            valid_endpoint,
            "vault-alpha",
            vec![scope_cedar()],
            mneme_sync::PairingDiscoveryMode::OfflineLoopback,
            mneme_sync::RelayPreference::Custom(relay_url("https://user:pass@relay.example/")),
            FIXED_TIME_SECS,
        )
        .is_err()
    );
}

#[tokio::test]
async fn status_watcher_streams_publish_pull_gossip_generation_ping_and_rejects_unauth_pollution() {
    let key_a = deterministic_secret_key(0x61);
    let key_b = deterministic_secret_key(0x62);
    let key_unauth = deterministic_secret_key(0x63);

    let mut allow_a = mneme_sync::PeerAllowlist::new();
    allow_a.allow(mneme_sync::AllowedPeer {
        node_id: key_b.public(),
        label: Some("peer-b".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });
    let mut allow_b = mneme_sync::PeerAllowlist::new();
    allow_b.allow(mneme_sync::AllowedPeer {
        node_id: key_a.public(),
        label: Some("peer-a".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });

    let node_a = bind_loopback_node(
        0x61,
        mneme_sync::SharedAllowlist::new(allow_a),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        std::collections::BTreeSet::new(),
    )
    .await;
    let node_b = bind_loopback_node(
        0x62,
        mneme_sync::SharedAllowlist::new(allow_b),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        std::collections::BTreeSet::new(),
    )
    .await;
    let node_unauth = bind_loopback_node(
        0x63,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        std::collections::BTreeSet::new(),
    )
    .await;

    node_a.add_peer_addr(node_b.addr());
    node_b.add_peer_addr(node_a.addr());
    node_unauth.add_peer_addr(node_a.addr());

    assert_eq!(node_a.status_snapshot().endpoint_id, node_a.node_id());
    assert!(node_a.status_snapshot().connected_peers.is_empty());
    assert!(node_a.status_snapshot().heads.is_empty());

    let mut stream_a = node_a.status_watcher().stream_updates_only();
    let mut stream_b = node_b.status_watcher().stream_updates_only();

    // 1. Publish on node_a triggers reactive update on stream_a.
    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");
    let (mut ws_a, vault_id) = create_fixture_workspace(dir_a.path());
    let published = node_a
        .publish_workspace(&ws_a, &vault_id, &scope_cedar())
        .await
        .expect("publish initial");

    let update_a = tokio::time::timeout(TEST_TIMEOUT, stream_a.next())
        .await
        .expect("publish update timeout")
        .expect("publish update item");
    let key = (vault_id.clone(), scope_cedar());
    let head_a = update_a.heads.get(&key).expect("published head in watcher");
    assert_eq!(head_a.sequence, published.sequence);
    assert_eq!(head_a.revision_id.to_hex(), published.head_revision);
    assert_eq!(
        head_a.eligibility_generation,
        published.eligibility_generation
    );
    assert_eq!(
        update_a.eligibility_generations.get(&key).copied(),
        Some(published.eligibility_generation)
    );

    // Ensure zero note content or secret key leaks in status debug snapshot.
    let status_debug = format!("{update_a:?}");
    assert!(!status_debug.contains("Cedar"));
    assert!(!status_debug.contains(mneme_core::fixtures::SOURCE_TEXT));

    // 2. Pull on node_b triggers reactive update on stream_b with head, generation, and peer.
    let pull_outcome = node_b
        .pull_scope(mneme_sync::PullRequest {
            peer: node_a.node_id(),
            scope: scope_cedar(),
            destination: dir_b.path().join("peer-b"),
            state_dir: None,
            workspace_config: config_factory(),
        })
        .await
        .expect("pull scope");

    let update_b = tokio::time::timeout(TEST_TIMEOUT, stream_b.next())
        .await
        .expect("pull update timeout")
        .expect("pull update item");
    assert!(update_b.connected_peers.contains(&node_a.node_id()));
    let head_b = update_b.heads.get(&key).expect("pulled head in watcher");
    assert_eq!(head_b.sequence, pull_outcome.local_sequence);
    assert_eq!(head_b.revision_id, pull_outcome.local_revision);
    assert_eq!(
        update_b.eligibility_generations.get(&key).copied(),
        Some(pull_outcome.snapshot.eligibility_generation)
    );

    // 3. Ping from node_b -> node_a triggers peer_rtt_ms update on node_b.
    let ping_report = node_b
        .ping_peer(node_a.addr(), TEST_TIMEOUT)
        .await
        .expect("allowlisted ping");
    assert_eq!(ping_report.peer, node_a.node_id());
    let ping_update_b = tokio::time::timeout(TEST_TIMEOUT, stream_b.next())
        .await
        .expect("ping update timeout")
        .expect("ping update item");
    assert!(ping_update_b.peer_rtt_ms.contains_key(&node_a.node_id()));
    assert!(ping_update_b.connected_peers.contains(&node_a.node_id()));

    // 4. Advance eligibility generation via forget barrier on ws_a and republish.
    let target_record = mneme_core::RecordId::from_bytes([0xde; 16]);
    let base_a = ws_a.current_revision().expect("base_a");
    let next_gen = ws_a.eligibility_generation().expect("gen_a") + 1;
    let _forgotten = ws_a
        .commit(mneme_store::CommitCommand {
            base: base_a,
            actor: "retention-test".to_owned(),
            scope: scope_cedar(),
            idempotency_key: "forget-watch-test".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "op-forget-watch".to_owned(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "op-forget-watch".to_owned(),
                    target: target_record,
                    revision: None,
                    target_kind: "entity".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: None,
                    generation: next_gen,
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("commit forget barrier");
    let republished = node_a
        .publish_workspace(&ws_a, &vault_id, &scope_cedar())
        .await
        .expect("republish after forget");
    assert!(republished.eligibility_generation > published.eligibility_generation);
    let gen_update_a = tokio::time::timeout(TEST_TIMEOUT, stream_a.next())
        .await
        .expect("generation update timeout")
        .expect("generation update item");
    assert_eq!(
        gen_update_a.eligibility_generations.get(&key).copied(),
        Some(republished.eligibility_generation)
    );
    assert_eq!(
        gen_update_a
            .heads
            .get(&key)
            .map(|h| h.eligibility_generation),
        Some(republished.eligibility_generation)
    );

    // 5. Verified gossip head announcement updates node_b's watcher.
    let mut topic_a = node_a
        .subscribe_gossip(&vault_id, vec![node_b.node_id()])
        .await
        .expect("topic_a");
    let mut topic_b = node_b
        .subscribe_gossip(&vault_id, vec![node_a.node_id()])
        .await
        .expect("topic_b");
    let (join_a, join_b) = tokio::join!(
        tokio::time::timeout(TEST_TIMEOUT, topic_a.joined()),
        tokio::time::timeout(TEST_TIMEOUT, topic_b.joined())
    );
    join_a.expect("join_a timeout").expect("join_a");
    join_b.expect("join_b timeout").expect("join_b");

    commit_follow_up(&mut ws_a, "gossip-watch-2");
    let info_next = node_a
        .publish_workspace(&ws_a, &vault_id, &scope_cedar())
        .await
        .expect("publish follow-up");
    topic_a
        .broadcast_head(&info_next)
        .await
        .expect("broadcast head");
    let (origin, announced) = tokio::time::timeout(TEST_TIMEOUT, topic_b.next_announcement())
        .await
        .expect("gossip recv timeout")
        .expect("gossip recv ok")
        .expect("gossip announcement");
    assert_eq!(origin, node_a.node_id());
    assert_eq!(announced.seq, info_next.sequence);

    let gossip_update_b = tokio::time::timeout(TEST_TIMEOUT, stream_b.next())
        .await
        .expect("gossip stream update timeout")
        .expect("gossip stream update item");
    let gossip_head_b = gossip_update_b
        .heads
        .get(&key)
        .expect("gossip head recorded in watcher stream");
    assert_eq!(gossip_head_b.sequence, info_next.sequence);
    assert_eq!(gossip_head_b.revision_id.to_hex(), info_next.head_revision);

    // 6. Unauthorized peer must NOT pollute node_a's connected_peers.
    assert!(
        node_unauth
            .ping_peer(node_a.addr(), TEST_TIMEOUT)
            .await
            .is_err()
    );
    assert!(
        !node_a
            .status_snapshot()
            .connected_peers
            .contains(&key_unauth.public())
    );

    node_unauth.shutdown().await.expect("shutdown unauth");
    node_b.shutdown().await.expect("shutdown b");
    node_a.shutdown().await.expect("shutdown a");
}

#[tokio::test]
async fn ping_interop_allowlist_revocation_and_malformed_frames_fail_closed() {
    let key_server = deterministic_secret_key(0x71);
    let key_client = deterministic_secret_key(0x72);
    let key_upstream = deterministic_secret_key(0x73);
    let key_unauth = deterministic_secret_key(0x74);
    let key_leased = deterministic_secret_key(0x75);

    let mut allow_server = mneme_sync::PeerAllowlist::new();
    allow_server.allow(mneme_sync::AllowedPeer {
        node_id: key_client.public(),
        label: Some("client".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });
    allow_server.allow(mneme_sync::AllowedPeer {
        node_id: key_upstream.public(),
        label: Some("upstream".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });
    let shared_allow_server = mneme_sync::SharedAllowlist::new(allow_server);
    let shared_revocations = mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new());

    let mut roots = std::collections::BTreeSet::new();
    roots.insert(key_server.public());

    let server = bind_loopback_node(
        0x71,
        shared_allow_server.clone(),
        shared_revocations.clone(),
        roots.clone(),
    )
    .await;
    let client = bind_loopback_node(
        0x72,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        std::collections::BTreeSet::new(),
    )
    .await;
    let unauth = bind_loopback_node(
        0x74,
        mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        std::collections::BTreeSet::new(),
    )
    .await;
    let mut allow_leased = mneme_sync::PeerAllowlist::new();
    allow_leased.allow(mneme_sync::AllowedPeer {
        node_id: key_server.public(),
        label: Some("server".to_owned()),
        allowance: mneme_sync::ScopeAllowance::Any,
    });
    let leased = bind_loopback_node(
        0x75,
        mneme_sync::SharedAllowlist::new(allow_leased),
        mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
        roots,
    )
    .await;

    // 0. Zero ping timeout fails closed with InvalidConfig.
    let zero_timeout_err = client
        .ping_peer(server.addr(), std::time::Duration::ZERO)
        .await
        .expect_err("zero ping timeout must return InvalidConfig");
    assert!(
        matches!(zero_timeout_err, mneme_sync::Failure::InvalidConfig(_)),
        "expected InvalidConfig for zero timeout, got: {zero_timeout_err}"
    );

    // 1. Allowlisted SyncNode::ping_peer measures RTT and updates metrics.
    let report = client
        .ping_peer(server.addr(), TEST_TIMEOUT)
        .await
        .expect("allowlisted ping_peer");
    assert_eq!(report.peer, server.node_id());
    assert_eq!(client.ping_metrics().pings_sent.get(), 1);
    assert_eq!(server.ping_metrics().pings_recv.get(), 1);

    // 2. Live wire interoperability with upstream `iroh_ping::Ping::new().ping(...)`.
    let raw_upstream_ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(key_upstream.clone())
        .relay_mode(iroh::RelayMode::Disabled)
        .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind addr")
        .bind()
        .await
        .expect("bind upstream client");
    let upstream_ping = iroh_ping::Ping::new();
    let _upstream_rtt = tokio::time::timeout(
        TEST_TIMEOUT,
        upstream_ping.ping(&raw_upstream_ep, server.addr()),
    )
    .await
    .expect("upstream ping timeout")
    .expect("upstream iroh-ping wire interop must succeed");
    assert_eq!(upstream_ping.metrics().pings_sent.get(), 1);
    assert_eq!(server.ping_metrics().pings_recv.get(), 2);
    assert!(
        server
            .status_snapshot()
            .connected_peers
            .contains(&key_upstream.public())
    );
    raw_upstream_ep.close().await;

    // 3. Unauthorized peer is rejected before reading any bytes and maps to UnauthorizedPeer.
    let unauth_err = unauth
        .ping_peer(server.addr(), TEST_TIMEOUT)
        .await
        .expect_err("unauthorized peer must be rejected on ping ALPN");
    assert!(
        matches!(unauth_err, mneme_sync::Failure::UnauthorizedPeer(ref id) if id == &server.node_id().to_string()),
        "expected Failure::UnauthorizedPeer for unauthorized ping, got: {unauth_err}"
    );
    assert_eq!(server.ping_metrics().pings_recv.get(), 2);
    assert!(
        !server
            .status_snapshot()
            .connected_peers
            .contains(&key_unauth.public())
    );

    // 4. Capability-leased peer succeeds before revocation and is rejected after revocation.
    let ws_dir = tempfile::tempdir().expect("ws_dir");
    let (ws, vault_id) = create_fixture_workspace(ws_dir.path());
    let _published = server
        .publish_workspace(&ws, &vault_id, &scope_cedar())
        .await
        .expect("publish for lease");
    let token = mneme_sync::CapabilityToken::grant(
        &key_server,
        mneme_sync::GrantRequest {
            subject: key_leased.public(),
            vault_id: vault_id.clone(),
            scope: mneme_sync::CapabilityScope::from_scopes([scope_cedar()])
                .expect("capability scope"),
            authority: mneme_sync::CapabilityAuthority::ReadOnly,
            issued_at_secs: FIXED_TIME_SECS,
            expires_at_secs: FIXED_TIME_SECS + 3_600,
            max_delegation_depth: 1,
        },
    )
    .expect("issue capability");
    leased.add_peer_addr(server.addr());
    let _head = leased
        .fetch_vault_head_with_capability(server.node_id(), &scope_cedar(), &vault_id, &token)
        .await
        .expect("establish capability lease");
    let leased_report = leased
        .ping_peer(server.addr(), TEST_TIMEOUT)
        .await
        .expect("leased peer ping before revocation");
    assert_eq!(leased_report.peer, server.node_id());
    assert_eq!(server.ping_metrics().pings_recv.get(), 3);
    // Also measure RTT from server -> leased so server tracks leased in both connected_peers and peer_rtt_ms.
    let _server_to_leased = server
        .ping_peer(leased.addr(), TEST_TIMEOUT)
        .await
        .expect("server ping to leased before revocation");
    assert!(
        server
            .status_snapshot()
            .connected_peers
            .contains(&key_leased.public())
    );
    assert!(
        server
            .status_snapshot()
            .peer_rtt_ms
            .contains_key(&key_leased.public())
    );

    // Revoke the capability token -> subsequent ping MUST fail closed immediately and prune status.
    let tombstone = mneme_sync::RevocationTombstone::issue(
        &key_server,
        &vault_id,
        token.leaf().expect("leaf").token_id,
        FIXED_TIME_SECS + 10,
        Some("revoked in ping test"),
    )
    .expect("create tombstone");
    let _inserted = shared_revocations
        .insert(tombstone)
        .expect("insert revocation");
    let revoked_err = leased
        .ping_peer(server.addr(), TEST_TIMEOUT)
        .await
        .expect_err("revoked peer must be rejected on ping ALPN");
    assert!(
        matches!(revoked_err, mneme_sync::Failure::UnauthorizedPeer(ref id) if id == &server.node_id().to_string()),
        "expected Failure::UnauthorizedPeer for revoked ping, got: {revoked_err}"
    );
    assert_eq!(server.ping_metrics().pings_recv.get(), 3);
    assert!(
        !server
            .status_snapshot()
            .connected_peers
            .contains(&key_leased.public()),
        "revoked peer must be pruned from connected_peers on rejected reconnect"
    );
    assert!(
        !server
            .status_snapshot()
            .peer_rtt_ms
            .contains_key(&key_leased.public()),
        "revoked peer must be pruned from peer_rtt_ms on rejected reconnect"
    );

    // 5. Malformed frames (`b"NOPE"`, oversized `b"PING!"`, empty `b""`) fail cleanly without panic!
    for bad_frame in [b"NOPE".as_slice(), b"PING!".as_slice(), b"".as_slice()] {
        let conn = client
            .connect(server.addr(), iroh_ping::ALPN)
            .await
            .expect("connect ping alpn");
        let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
        send.write_all(bad_frame).await.expect("write bad frame");
        send.finish().expect("finish bad frame");
        let reply = recv.read_to_end(16).await;
        assert_ne!(
            reply.as_deref().ok(),
            Some(b"PONG".as_slice()),
            "server must never answer PONG to malformed frame {bad_frame:?}"
        );
        conn.close(0_u32.into(), b"done");
    }
    assert_eq!(server.ping_metrics().pings_recv.get(), 3);

    // Server remains healthy after malformed frames.
    let follow_up = client
        .ping_peer(server.addr(), TEST_TIMEOUT)
        .await
        .expect("server must survive malformed frames without panicking");
    assert_eq!(follow_up.peer, server.node_id());
    assert_eq!(server.ping_metrics().pings_recv.get(), 4);

    // 6. Client rejects malformed `b"NOPE"` pong from a rogue server without panicking.
    #[derive(Debug, Clone)]
    struct RoguePongProtocol;
    impl iroh::protocol::ProtocolHandler for RoguePongProtocol {
        async fn accept(
            &self,
            connection: iroh::endpoint::Connection,
        ) -> Result<(), iroh::protocol::AcceptError> {
            let (mut send, mut recv) = connection.accept_bi().await?;
            let _req = recv
                .read_to_end(16)
                .await
                .map_err(iroh::protocol::AcceptError::from_err)?;
            send.write_all(b"NOPE")
                .await
                .map_err(iroh::protocol::AcceptError::from_err)?;
            send.finish()?;
            let _closed =
                tokio::time::timeout(std::time::Duration::from_millis(500), connection.closed())
                    .await;
            Ok(())
        }
    }
    let rogue_ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(deterministic_secret_key(0x76))
        .relay_mode(iroh::RelayMode::Disabled)
        .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("rogue bind addr")
        .bind()
        .await
        .expect("rogue bind");
    let rogue_router = iroh::protocol::Router::builder(rogue_ep)
        .accept(iroh_ping::ALPN, RoguePongProtocol)
        .spawn();
    let rogue_err = client
        .ping_peer(rogue_router.endpoint().addr(), TEST_TIMEOUT)
        .await
        .expect_err("malformed pong must return clean error without panicking");
    assert!(
        rogue_err.to_string().contains("malformed pong"),
        "unexpected rogue pong error: {rogue_err}"
    );
    assert_eq!(client.ping_metrics().pings_sent.get(), 2);
    rogue_router.shutdown().await.expect("shutdown rogue");

    // 7. Reserved iroh_ping::ALPN cannot be shadowed via bind_with_protocols.
    let shadow_err = mneme_sync::SyncNode::bind_with_protocols(
        mneme_sync::SyncNodeConfig {
            secret_key: deterministic_secret_key(0x77),
            allowlist: mneme_sync::SharedAllowlist::new(mneme_sync::PeerAllowlist::new()),
            revocations: mneme_sync::SharedRevocationSet::new(mneme_sync::RevocationSet::new()),
            trusted_roots: std::collections::BTreeSet::new(),
            clock: fixed_sync_clock(),
            discovery: mneme_sync::DiscoveryMode::OfflineLoopback,
            relay: mneme_sync::RelayPreference::Disabled,
            bind_addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))],
        },
        [(iroh_ping::ALPN, RoguePongProtocol)],
    )
    .await
    .expect_err("shadowing reserved iroh_ping::ALPN must fail closed");
    assert!(
        shadow_err.to_string().contains("reserved"),
        "unexpected shadow error: {shadow_err}"
    );

    leased.shutdown().await.expect("shutdown leased");
    unauth.shutdown().await.expect("shutdown unauth");
    client.shutdown().await.expect("shutdown client");
    server.shutdown().await.expect("shutdown server");
}

#[derive(serde::Serialize)]
struct RawWireEndpointAddr {
    id: iroh::EndpointId,
    addrs: Vec<iroh::TransportAddr>,
}

#[derive(serde::Serialize)]
#[allow(dead_code)] // preserves exact postcard discriminant indices of WireRelayPreference
enum RawWireRelayPreference {
    Disabled,
    Default,
    Custom(iroh::RelayUrl),
    PrivateOnly(Vec<iroh::RelayUrl>),
}

#[derive(serde::Serialize)]
#[allow(dead_code)] // preserves exact postcard discriminant indices of WireDiscoveryMode
enum RawWireDiscoveryMode {
    OfflineLoopback,
    MdnsOnly,
    MdnsAndDht,
    BlindedDht {
        epoch_secs: u64,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
    },
    PrivateRendezvous {
        topic_tag: [u8; 32],
        servers: Vec<RawWireEndpointAddr>,
        announcement_ttl_secs: u64,
        max_clock_skew_secs: u64,
        max_peers_per_query: u64,
        request_timeout_secs: u64,
    },
}

#[derive(serde::Serialize)]
struct RawWirePairingTicket {
    version: u8,
    endpoint: RawWireEndpointAddr,
    vault_id: String,
    scopes: Vec<String>,
    discovery: RawWireDiscoveryMode,
    relay: RawWireRelayPreference,
    issued_at_unix_secs: u64,
}

#[test]
fn vault_pairing_ticket_rejects_non_canonical_wire_and_private_only_aliases() {
    let key = deterministic_secret_key(0x81);
    let ip_lo = iroh::TransportAddr::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 7001)));
    let ip_hi = iroh::TransportAddr::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 7002)));
    assert!(ip_lo < ip_hi);

    // Baseline raw wire ticket encodes canonically and decodes cleanly.
    let canonical_raw = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone(), ip_hi.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string(), scope_cedar().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let canonical_bytes = postcard::to_stdvec(&canonical_raw).expect("encode canonical raw");
    let decoded_canonical = mneme_sync::VaultPairingTicket::decode_bytes(&canonical_bytes)
        .expect("canonical wire bytes must decode");
    assert_eq!(decoded_canonical.encode_bytes(), canonical_bytes);

    // 1. Mixed-case and uppercase Base32 ticket strings rejected everywhere.
    let canonical_str = decoded_canonical.encode_string();
    let upper_suffix = format!(
        "{}{}",
        mneme_sync::PAIRING_TICKET_KIND,
        canonical_str
            .strip_prefix(mneme_sync::PAIRING_TICKET_KIND)
            .expect("prefix")
            .to_ascii_uppercase()
    );
    assert!(mneme_sync::VaultPairingTicket::decode_string(&upper_suffix).is_err());
    assert!(
        upper_suffix
            .parse::<mneme_sync::VaultPairingTicket>()
            .is_err()
    );
    assert!(mneme_sync::decode_for_vault(&upper_suffix, "vault-canon").is_err());

    let mut mixed_bytes = canonical_str.clone().into_bytes();
    let prefix_len = mneme_sync::PAIRING_TICKET_KIND.len();
    for slot in &mut mixed_bytes[prefix_len..] {
        if slot.is_ascii_lowercase() {
            *slot = slot.to_ascii_uppercase();
            break;
        }
    }
    let mixed_str = String::from_utf8(mixed_bytes).expect("utf8");
    assert_ne!(mixed_str, canonical_str);
    assert!(mneme_sync::VaultPairingTicket::decode_string(&mixed_str).is_err());
    assert!(mneme_sync::decode_for_vault(&mixed_str, "vault-canon").is_err());

    // 2. Unsorted endpoint.addrs rejected.
    let unsorted_addrs = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_hi.clone(), ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&unsorted_addrs).expect("encode unsorted addrs");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 3. Duplicate endpoint.addrs rejected.
    let duplicate_addrs = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone(), ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&duplicate_addrs).expect("encode duplicate addrs");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 4. Unsorted wire scopes rejected.
    let unsorted_scopes = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_cedar().to_string(), scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&unsorted_scopes).expect("encode unsorted scopes");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 5. Duplicate wire scopes rejected.
    let duplicate_scopes = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string(), scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&duplicate_scopes).expect("encode duplicate scopes");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 6. Untrimmed wire vault_id rejected.
    let untrimmed_vault = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone()],
        },
        vault_id: " vault-canon ".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::Disabled,
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&untrimmed_vault).expect("encode untrimmed vault");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 7. Non-canonical PrivateOnly relay lists (unsorted & duplicate) rejected.
    let relay_a = relay_url("https://a.internal/");
    let relay_b = relay_url("https://b.internal/");
    let unsorted_relays = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::PrivateOnly(vec![relay_b, relay_a.clone()]),
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&unsorted_relays).expect("encode unsorted relays");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    let duplicate_relays = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo.clone()],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::OfflineLoopback,
        relay: RawWireRelayPreference::PrivateOnly(vec![relay_a.clone(), relay_a.clone()]),
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&duplicate_relays).expect("encode duplicate relays");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());

    // 8. Trailing-dot alias on PrivateRendezvous server under PrivateOnly rejected fail-closed.
    let allowed = relay_url("https://allowed.internal/");
    let trailing_dot_alias = relay_url("https://allowed.internal./");
    let allowlist = mneme_sync::PrivateRelayAllowlist::new([allowed.clone()]).expect("allowlist");
    let rv_peer = deterministic_secret_key(0x82).public();
    let alias_server = iroh::EndpointAddr::from_parts(
        rv_peer,
        [iroh::TransportAddr::Relay(trailing_dot_alias.clone())],
    );
    let alias_discovery = mneme_sync::PairingDiscoveryMode::PrivateRendezvous {
        topic_tag: [0x33; 32],
        servers: vec![alias_server],
        announcement_ttl_secs: mneme_sync::DEFAULT_RENDEZVOUS_TTL_SECS,
        max_clock_skew_secs: mneme_sync::DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
        max_peers_per_query: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
        request_timeout_secs: mneme_sync::DEFAULT_RENDEZVOUS_TIMEOUT_SECS,
    };
    assert!(
        mneme_sync::VaultPairingTicket::new(
            iroh::EndpointAddr::from_parts(key.public(), [ip_lo.clone()]),
            "vault-canon",
            vec![scope_alpha()],
            alias_discovery,
            mneme_sync::RelayPreference::PrivateOnly(allowlist),
            FIXED_TIME_SECS,
        )
        .is_err()
    );

    let alias_wire = RawWirePairingTicket {
        version: mneme_sync::PAIRING_TICKET_VERSION,
        endpoint: RawWireEndpointAddr {
            id: key.public(),
            addrs: vec![ip_lo],
        },
        vault_id: "vault-canon".to_owned(),
        scopes: vec![scope_alpha().to_string()],
        discovery: RawWireDiscoveryMode::PrivateRendezvous {
            topic_tag: [0x33; 32],
            servers: vec![RawWireEndpointAddr {
                id: rv_peer,
                addrs: vec![iroh::TransportAddr::Relay(trailing_dot_alias)],
            }],
            announcement_ttl_secs: mneme_sync::DEFAULT_RENDEZVOUS_TTL_SECS,
            max_clock_skew_secs: mneme_sync::DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS,
            max_peers_per_query: mneme_sync::DEFAULT_RENDEZVOUS_MAX_PEERS,
            request_timeout_secs: mneme_sync::DEFAULT_RENDEZVOUS_TIMEOUT_SECS,
        },
        relay: RawWireRelayPreference::PrivateOnly(vec![allowed]),
        issued_at_unix_secs: FIXED_TIME_SECS,
    };
    let bytes = postcard::to_stdvec(&alias_wire).expect("encode alias wire");
    assert!(mneme_sync::VaultPairingTicket::decode_bytes(&bytes).is_err());
}

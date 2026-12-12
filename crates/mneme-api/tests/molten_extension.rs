//! Integration tests for `mneme-memory-ext` (`crates/mneme-api/src/molten/`).

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use mneme_api::molten::{
    AuthorityError, BasaltUcanGrant, CheckpointReceipt, DataspaceAssertion, DataspaceEvent,
    DescriptorError, ExtensionError, FenceError, MNEME_NATIVE_EXTENSION_PROFILE,
    MNEME_PORT_VERSION_V1, MnemeFabricPortRegistry, MnemeMemoryExtension, ObserveKind,
    PORT_DATALOG_V1, PORT_DOC_V1, PORT_EPISTEMIC_V1, PORT_RECALL_V1, PORT_RETENTION_V1,
    PortInvocationRequest, ProposalAssertion, RegimeDriftAssertion, SyncConflictAssertion,
    UcanCapabilityClass, canonical_mneme_port_descriptors,
};

fn scope(raw: &str) -> mneme_core::ScopeId {
    let (prefix, local) = raw.split_once(':').expect("scope must contain ':'");
    let class = match prefix {
        "project" => mneme_core::ScopeClass::Project,
        "agent" => mneme_core::ScopeClass::Agent,
        "user" => mneme_core::ScopeClass::User,
        "workspace" => mneme_core::ScopeClass::Workspace,
        "task" => mneme_core::ScopeClass::Task,
        "hypothesis" => mneme_core::ScopeClass::Hypothesis,
        _ => mneme_core::ScopeClass::Project,
    };
    mneme_core::ScopeId::new(class, local).expect("valid scope id")
}

fn grant_ref(seed: u8) -> String {
    format!("blake3:{}", hex_repeat(seed))
}

fn hex_repeat(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn sample_grant(
    port_id: &str,
    operations: &[&str],
    scopes: &[&str],
    capability_class: UcanCapabilityClass,
    bound_uid: Option<u32>,
) -> BasaltUcanGrant {
    BasaltUcanGrant {
        grant_ref: grant_ref(0xab),
        issuer: "did:key:z6MkLocalPersonalRoot".to_owned(),
        audience: "did:key:z6MkDesktopClient".to_owned(),
        bound_uid,
        port_id: port_id.to_owned(),
        port_version: MNEME_PORT_VERSION_V1.to_owned(),
        implementation_profile: MNEME_NATIVE_EXTENSION_PROFILE.to_owned(),
        operations: operations.iter().map(|s| (*s).to_owned()).collect(),
        scopes: scopes.iter().map(|s| scope(s)).collect(),
        capability_class,
        not_before_tick: 10,
        expires_at_tick: 100,
        scope_policy_overrides: BTreeMap::new(),
    }
}

fn sample_request(port_id: &str, operation: &str, scopes: &[&str]) -> PortInvocationRequest {
    PortInvocationRequest {
        port_id: port_id.to_owned(),
        port_version: MNEME_PORT_VERSION_V1.to_owned(),
        implementation_profile: MNEME_NATIVE_EXTENSION_PROFILE.to_owned(),
        operation: operation.to_owned(),
        requested_scopes: scopes.iter().map(|s| scope(s)).collect(),
        requests_direct_promotion: false,
    }
}

fn init_workspace(dir: &std::path::Path) -> mneme_store::Workspace {
    mneme_store::Workspace::create(dir, mneme_store::WorkspaceConfig::default())
        .expect("initialize workspace")
}

#[test]
fn canonical_descriptors_encode_all_five_ports_deterministically() {
    let descriptors = canonical_mneme_port_descriptors();
    assert_eq!(descriptors.len(), 5);

    let registry_a = MnemeFabricPortRegistry::mneme_v1().expect("registry a");
    let registry_b = MnemeFabricPortRegistry::mneme_v1().expect("registry b");
    assert_eq!(registry_a.registry_ref(), registry_b.registry_ref());
    assert!(registry_a.registry_ref().starts_with("blake3:"));
    assert_eq!(registry_a.registry_ref().len(), 7 + 64);

    let expected_ports = [
        (PORT_DATALOG_V1, "blast_radius"),
        (PORT_DOC_V1, "history_page"),
        (PORT_EPISTEMIC_V1, "audit_warrant"),
        (PORT_RECALL_V1, "compile_context"),
        (PORT_RETENTION_V1, "forget"),
    ];
    for (port_id, op) in expected_ports {
        let resolved = registry_a
            .resolve_operation(
                port_id,
                MNEME_PORT_VERSION_V1,
                MNEME_NATIVE_EXTENSION_PROFILE,
                op,
            )
            .expect("resolve canonical operation");
        assert!(resolved.descriptor_ref.starts_with("blake3:"));
        let decoded = mneme_core::binary::decode_canonical(&resolved.canonical_bytes)
            .expect("canonical preserves decode");
        assert_eq!(decoded, resolved.value);
        let record = decoded
            .as_record()
            .expect("descriptor is a Preserves record");
        assert_eq!(
            record.label().as_symbol().map(|sym| sym.as_str()),
            Some("fabric-port-descriptor-v1")
        );
    }

    // Fail-closed: wrong version or profile must never silently fall back.
    assert!(matches!(
        registry_a.resolve_operation(
            PORT_RECALL_V1,
            "2.0.0",
            MNEME_NATIVE_EXTENSION_PROFILE,
            "recall"
        ),
        Err(DescriptorError::VersionMismatch { .. })
    ));
    assert!(matches!(
        registry_a.resolve_operation(
            PORT_RECALL_V1,
            MNEME_PORT_VERSION_V1,
            "fallback-profile",
            "recall"
        ),
        Err(DescriptorError::ProfileMismatch { .. })
    ));
}

#[test]
fn ucan_authorization_fails_closed_before_store_access() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let _ws = init_workspace(tmp.path());
    let watched = BTreeSet::from([scope("project:alpha")]);

    let mut ext = MnemeMemoryExtension::new(tmp.path()).expect("new ext");
    let grant = sample_grant(
        PORT_RECALL_V1,
        &["recall", "explain"],
        &["project:alpha"],
        UcanCapabilityClass::ReadOnly,
        Some(1000),
    );
    let req = sample_request(PORT_RECALL_V1, "recall", &["project:alpha"]);

    // Unrecovered extension refuses all invocations.
    assert!(matches!(
        ext.authorize_and_fence(&grant, &req, 50, Some(1000)),
        Err(ExtensionError::NotReady)
    ));

    let recovery = ext.recover(None, &watched).expect("recover");
    assert!(recovery.ready);

    // Valid grant succeeds and produces scoped Access (never Operator).
    let (auth, fence) = ext
        .authorize_and_fence(&grant, &req, 50, Some(1000))
        .expect("admitted");
    assert!(auth.access.allows(&scope("project:alpha")));
    assert!(!auth.access.allows(&scope("project:beta")));
    ext.verify_fence(&fence, &watched)
        .expect("live fence matches");

    // Expired grant refused.
    assert!(matches!(
        ext.authorize_and_fence(&grant, &req, 100, Some(1000)),
        Err(ExtensionError::Authority(AuthorityError::Expired { .. }))
    ));

    // Not-yet-valid grant refused.
    assert!(matches!(
        ext.authorize_and_fence(&grant, &req, 9, Some(1000)),
        Err(ExtensionError::Authority(
            AuthorityError::NotYetValid { .. }
        ))
    ));

    // Wrong SO_PEERCRED UID refused.
    assert!(matches!(
        ext.authorize_and_fence(&grant, &req, 50, Some(1001)),
        Err(ExtensionError::Authority(
            AuthorityError::UidMismatch { .. }
        ))
    ));

    // Over-scoped request refused.
    let overscoped_req = sample_request(
        PORT_RECALL_V1,
        "recall",
        &["project:alpha", "project:secret"],
    );
    assert!(matches!(
        ext.authorize_and_fence(&grant, &overscoped_req, 50, Some(1000)),
        Err(ExtensionError::Authority(AuthorityError::OverScoped(_)))
    ));

    // Under-authorized capability class refused (ReadOnly cannot invoke accept/forget).
    let under_auth_grant = sample_grant(
        PORT_EPISTEMIC_V1,
        &["accept", "record"],
        &["project:alpha"],
        UcanCapabilityClass::Propose,
        None,
    );
    let accept_req = sample_request(PORT_EPISTEMIC_V1, "accept", &["project:alpha"]);
    assert!(matches!(
        ext.authorize_and_fence(&under_auth_grant, &accept_req, 50, None),
        Err(ExtensionError::Authority(
            AuthorityError::InsufficientCapability { .. }
        ))
    ));

    // Strict non-promotion: record with requests_direct_promotion = true is always refused.
    let mut promote_req = sample_request(PORT_EPISTEMIC_V1, "record", &["project:alpha"]);
    promote_req.requests_direct_promotion = true;
    assert!(matches!(
        ext.authorize_and_fence(&under_auth_grant, &promote_req, 50, None),
        Err(ExtensionError::Authority(
            AuthorityError::NonPromotionViolation
        ))
    ));

    // HumanGated scope policy bypass is refused fail-closed by mneme-kernel.
    let mut bypass_grant = sample_grant(
        PORT_EPISTEMIC_V1,
        &["record"],
        &["project:alpha"],
        UcanCapabilityClass::Propose,
        None,
    );
    bypass_grant.scope_policy_overrides.insert(
        scope("project:alpha"),
        mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted {
            policy_version: 1,
            allow_deterministic_extractor: true,
            allow_verified_tool_outcome: false,
            min_independent_roots: 0,
        },
    );
    let record_req = sample_request(PORT_EPISTEMIC_V1, "record", &["project:alpha"]);
    assert!(matches!(
        ext.authorize_and_fence(&bypass_grant, &record_req, 50, None),
        Err(ExtensionError::Authority(
            AuthorityError::ScopePolicyRejected { .. }
        ))
    ));

    // WorkingAgent scope policy IS accepted when properly configured.
    let mut working_grant = sample_grant(
        PORT_EPISTEMIC_V1,
        &["record"],
        &["agent:scratch"],
        UcanCapabilityClass::Propose,
        None,
    );
    let working_policy = mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted {
        policy_version: 1,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: true,
        min_independent_roots: 0,
    };
    working_grant
        .scope_policy_overrides
        .insert(scope("agent:scratch"), working_policy);
    let working_req = sample_request(PORT_EPISTEMIC_V1, "record", &["agent:scratch"]);
    let (working_auth, _) = ext
        .authorize_and_fence(&working_grant, &working_req, 50, None)
        .expect("working scope policy admitted");
    assert_eq!(
        working_auth
            .scope_policies
            .policy_for(&scope("agent:scratch")),
        working_policy
    );

    // Revoked grant refused.
    let _ = ext.revoke_grant(&grant.grant_ref);
    assert!(matches!(
        ext.authorize_and_fence(&grant, &req, 50, Some(1000)),
        Err(ExtensionError::Authority(AuthorityError::Revoked(_)))
    ));
}

#[test]
fn checkpoint_recover_and_keytree_puncture_fence_invalidation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let _ws = init_workspace(tmp.path());
    let watched = BTreeSet::from([scope("project:vault")]);

    let mut ext = MnemeMemoryExtension::new(tmp.path()).expect("new ext");
    ext.recover(None, &watched).expect("initial recover");
    let receipt = ext.checkpoint(&watched).expect("checkpoint");
    receipt.verify_integrity().expect("receipt integrity");

    // Clean recovery against matching checkpoint succeeds without stale invalidation.
    let mut recovered = MnemeMemoryExtension::new(tmp.path()).expect("reopen ext");
    let outcome = recovered
        .recover(Some(&receipt), &watched)
        .expect("clean recover");
    assert!(outcome.ready);
    assert!(!outcome.stale_artifacts_invalidated);
    assert_eq!(
        outcome.verified_checkpoint_ref.as_deref(),
        Some(receipt.receipt_ref.as_str())
    );

    // Tampered checkpoint receipt fails closed and leaves extension unready.
    let mut tampered = CheckpointReceipt {
        head_sequence: receipt.head_sequence + 1,
        ..receipt.clone()
    };
    tampered.receipt_ref = grant_ref(0x00);
    assert!(matches!(
        recovered.recover(Some(&tampered), &watched),
        Err(ExtensionError::TamperedCheckpoint(_))
    ));
    assert!(!recovered.is_ready());

    // Re-recover cleanly, capture a fence, then mutate keytree (simulating GGM key puncture).
    recovered
        .recover(Some(&receipt), &watched)
        .expect("re-recover");
    let grant = sample_grant(
        PORT_RECALL_V1,
        &["recall"],
        &["project:vault"],
        UcanCapabilityClass::ReadOnly,
        None,
    );
    let req = sample_request(PORT_RECALL_V1, "recall", &["project:vault"]);
    let (_, fence) = recovered
        .authorize_and_fence(&grant, &req, 20, None)
        .expect("fence captured");

    // Initialize + puncture keytree for project:vault.
    let mut tree = mneme_store::PuncturableTree::open_or_init(tmp.path(), &scope("project:vault"))
        .expect("init keytree");
    let slot = tree
        .allocate_slot(
            mneme_core::ContentDigest::of_source_bytes(b"secret-payload"),
            None,
            None,
        )
        .expect("allocate slot");
    let _ = tree.puncture_slot(slot, 1).expect("puncture slot");
    drop(tree);

    // Pinned fence MUST now fail closed with KeyTreeChanged!
    assert!(matches!(
        recovered.verify_fence(&fence, &watched),
        Err(ExtensionError::Fence(FenceError::KeyTreeChanged { .. }))
    ));

    // Re-running recover() against the pre-puncture checkpoint succeeds AND flags
    // stale_artifacts_invalidated = true so derived caches are dropped.
    let post_puncture = recovered
        .recover(Some(&receipt), &watched)
        .expect("recover post puncture");
    assert!(post_puncture.ready);
    assert!(post_puncture.stale_artifacts_invalidated);
}

#[test]
fn sam_dataspace_projections_are_ucan_scoped_and_retract_on_revocation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let _ws = init_workspace(tmp.path());
    let alpha = scope("project:alpha");
    let beta = scope("project:beta");
    let watched = BTreeSet::from([alpha.clone(), beta.clone()]);

    let mut ext = MnemeMemoryExtension::new(tmp.path()).expect("new ext");
    ext.recover(None, &watched).expect("recover");

    let grant = sample_grant(
        PORT_RECALL_V1,
        &["recall"],
        &["project:alpha"],
        UcanCapabilityClass::ReadOnly,
        None,
    );
    let req = sample_request(PORT_RECALL_V1, "recall", &["project:alpha"]);
    let kinds = BTreeSet::from([
        ObserveKind::Head,
        ObserveKind::Proposal,
        ObserveKind::RegimeDrift,
        ObserveKind::SyncConflict,
    ]);
    let initial = ext
        .observe("sub-alpha", &grant, &req, kinds, 25, None)
        .expect("observe alpha");
    // Only project:alpha head was delivered, NEVER project:beta.
    assert_eq!(initial.len(), 1);
    assert!(matches!(
        &initial[0],
        DataspaceEvent::Asserted {
            assertion: DataspaceAssertion::Head(head),
            ..
        } if head.scope == alpha
    ));

    // Project a proposal in alpha (delivered) and in beta (filtered out).
    let prop_alpha = ProposalAssertion {
        scope: alpha.clone(),
        record_id: "rec-1".to_owned(),
        kind: "assertion".to_owned(),
        actor: "agent:planner".to_owned(),
    };
    let prop_ref = DataspaceAssertion::Proposal(prop_alpha.clone()).assertion_ref();
    let deliveries_alpha = ext.project_proposal(prop_alpha);
    assert_eq!(deliveries_alpha.get("sub-alpha").map(Vec::len), Some(1));

    let deliveries_beta = ext.project_proposal(ProposalAssertion {
        scope: beta.clone(),
        record_id: "rec-secret".to_owned(),
        kind: "assertion".to_owned(),
        actor: "agent:other".to_owned(),
    });
    assert!(deliveries_beta.is_empty());

    // Project regime drift & sync conflict in alpha.
    let drift_events = ext.project_regime_drift(RegimeDriftAssertion {
        scope: alpha.clone(),
        assertion_id: "rec-1".to_owned(),
        violated_clause: "budget_limit".to_owned(),
    });
    assert_eq!(drift_events.get("sub-alpha").map(Vec::len), Some(1));

    let conflict_events = ext.project_sync_conflict(SyncConflictAssertion {
        scope: alpha.clone(),
        doc_id: "notes/plan.md".to_owned(),
        competing_heads: vec!["rev-b".to_owned(), "rev-a".to_owned()],
    });
    assert_eq!(conflict_events.get("sub-alpha").map(Vec::len), Some(1));

    // Retracting proposal emits Retracted to sub-alpha.
    let retract_events = ext.retract_assertion(&prop_ref);
    assert_eq!(retract_events.get("sub-alpha").map(Vec::len), Some(1));

    // Revoking the grant tears down sub-alpha and retracts remaining 3 assertions
    // (head + drift + conflict).
    let revoked_events = ext.revoke_grant(&grant.grant_ref);
    let sub_retractions = revoked_events.get("sub-alpha").expect("retractions");
    assert_eq!(sub_retractions.len(), 3);
    assert!(
        sub_retractions
            .iter()
            .all(|ev| matches!(ev, DataspaceEvent::Retracted { .. }))
    );
    assert_eq!(ext.dataspace().subscriber_count(), 0);
}

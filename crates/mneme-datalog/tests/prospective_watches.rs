//! Issue #68 (Part 2): prospective memory Datalog watch subscriptions on
//! standing DBSP/Z-set IVM views with O(Delta) notifications, strict cross-scope
//! isolation, erasure generation fencing, and hard resource bounds.
#![allow(unknown_lints, no_unwrap)] // test fixtures fail by panic, not a production path
#![allow(clippy::expect_used)] // test fixtures fail by panic, not a production path

fn scope_a() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "watch-scope-a").expect("scope a")
}

fn scope_b() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "watch-scope-b").expect("scope b")
}

fn tagged(tag: u8, index: u32) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[12..16].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn rid(tag: u8, index: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(tag, index))
}

fn rev(tag: u8, index: u32) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes(tagged(tag, index))
}

struct Vault {
    _temp: tempfile::TempDir,
    workspace: mneme_store::Workspace,
    seq: u32,
}

impl Vault {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = mneme_store::Workspace::create(
            temp.path(),
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(5_000),
                )),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("workspace");
        Self {
            _temp: temp,
            workspace,
            seq: 0,
        }
    }

    fn next_key(&mut self, prefix: &str) -> String {
        self.seq = self.seq.saturating_add(1);
        format!("{prefix}-{}", self.seq)
    }

    fn commit_memory(
        &mut self,
        scope: &mneme_core::ScopeId,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) {
        let key = self.next_key("mem");
        mneme_memory::Engine::new(&mut self.workspace, mneme_memory::Access::Operator)
            .commit(mneme_memory::Batch {
                actor: "watch-tester".to_owned(),
                scope: scope.clone(),
                idempotency_key: key,
                records,
                source_blobs,
                publications: Vec::new(),
            })
            .expect("memory commit");
    }

    fn forget_record(
        &mut self,
        scope: &mneme_core::ScopeId,
        target: mneme_core::RecordId,
        target_kind: &str,
    ) {
        let key = self.next_key("forget");
        let base = self.workspace.current_revision().expect("base");
        let generation = self
            .workspace
            .eligibility_generation()
            .expect("generation")
            .saturating_add(1);
        self.workspace
            .commit(mneme_store::CommitCommand {
                base,
                actor: "retention-tester".to_owned(),
                scope: scope.clone(),
                idempotency_key: key.clone(),
                records: Vec::new(),
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: Some(mneme_store::RetentionCommit {
                    operation_id: key.clone(),
                    operation_kind: "forget".to_owned(),
                    policy_version: "1".to_owned(),
                    selectors: Vec::new(),
                    suppressions: vec![mneme_store::RetentionSuppression {
                        operation_id: key,
                        target,
                        revision: None,
                        target_kind: target_kind.to_owned(),
                        mode: mneme_store::SuppressionMode::Forgotten,
                        content_digest: None,
                        generation,
                    }],
                    locations: Vec::new(),
                    retained_metadata: Vec::new(),
                }),
            })
            .expect("forget commit");
    }

    fn commit_accepted_assertion(
        &mut self,
        scope: &mneme_core::ScopeId,
        subject: mneme_core::RecordId,
        predicate: &str,
        value: &str,
        index: u32,
    ) -> mneme_core::RecordId {
        let src_id = rid(0x70, index);
        let src_rev = rev(0x71, index);
        let ev_id = rid(0x72, index);
        let ev_rev = rev(0x73, index);
        let asrt_id = rid(0x74, index);
        let asrt_rev = rev(0x75, index);
        let dec_id = rid(0x76, index);
        let dec_rev = rev(0x77, index);

        let text = format!("{predicate}={value}");
        let (src_draft, blob) = mneme_memory::build_source(
            src_id,
            src_rev,
            scope,
            mneme_memory::SourceOptions {
                bytes: text.as_bytes(),
                media_type: "text/plain",
                entity: Some(subject),
                path_hint: Some("obs.txt"),
            },
        )
        .expect("source");
        let evidence = mneme_memory::build_evidence(
            ev_id,
            ev_rev,
            scope,
            mneme_memory::EvidenceOptions {
                assertion: asrt_id,
                source: src_id,
                source_revision: src_rev,
                span: Some(
                    mneme_core::SourceSpan::new(0, text.len().saturating_sub(1) as u64)
                        .expect("span"),
                ),
                anchor: None,
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let ev_ref = mneme_core::Reference::local(ev_id, mneme_core::RecordKind::Evidence);
        let proposed = mneme_memory::build_proposed_assertion(
            asrt_id,
            asrt_rev,
            scope,
            mneme_memory::ProposedAssertionOptions {
                subject,
                predicate,
                value: mneme_core::Value::string(value),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "watch-tester",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[ev_ref],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit_memory(scope, vec![src_draft, evidence, proposed], vec![blob]);
        let current = self
            .workspace
            .record_revisions(asrt_id)
            .expect("assertion revisions")
            .into_iter()
            .last()
            .expect("current assertion");
        let base_rev = self.workspace.current_revision().expect("base rev");
        let decision = mneme_memory::build_decision(
            dec_id,
            dec_rev,
            scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: asrt_id,
                actor: "watch-tester",
                policy: "watch-policy/v1",
                input_revision: base_rev,
                outcome: "accepted",
                rationale: "verified observation",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(0x78, index),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(dec_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit_memory(scope, vec![decision, accepted], Vec::new());
        asrt_id
    }
}

fn entity_draft(
    scope: &mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    entity_type: &str,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id,
        revision_id,
        predecessor,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol(entity_type),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label.to_owned()),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

#[test]
fn entity_touch_watch_advances_in_o_delta_and_ignores_non_matching_commits() {
    let mut vault = Vault::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    // Seed background noise entities before registering the watch.
    let background: Vec<_> = (0..40)
        .map(|i| entity_draft(&scope, rid(0x10, i), rev(0x11, i), None, "noise", "bg"))
        .collect();
    vault.commit_memory(&scope, background, Vec::new());

    let mut registry =
        mneme_datalog::WatchRegistry::new(mneme_datalog::WatchRegistryLimits::default());
    let state = registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "watch-alerts".to_owned(),
                scope: scope.clone(),
                name: "Watch critical alerts".to_owned(),
                bundle: mneme_datalog::entity_touch_watch_bundle("alerts-bundle", "alert"),
                target_relation: "watched_entity".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register watch");
    assert_eq!(state.active_tuples, 0);

    // Non-matching commit: emits zero notifications and does not rebuild.
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            rid(0x10, 99),
            rev(0x11, 99),
            None,
            "noise",
            "still-noise",
        )],
        Vec::new(),
    );
    let non_matching = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll non-matching");
    assert!(non_matching.is_empty());

    // Matching commit: emits exact added tuple in O(Delta) (StandingViewRefresh::Advanced).
    let alert_id = rid(0x20, 1);
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            alert_id,
            rev(0x21, 1),
            None,
            "alert",
            "disk-full",
        )],
        Vec::new(),
    );
    let notifications = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll matching");
    assert_eq!(notifications.len(), 1);
    let n = &notifications[0];
    assert_eq!(n.subscription_id, "watch-alerts");
    assert_eq!(n.refresh, mneme_datalog::StandingViewRefresh::Advanced);
    assert!(!n.delta.erasure_fenced);
    assert_eq!(
        n.delta.added,
        vec![vec![
            alert_id.to_value(),
            mneme_core::Value::string("disk-full"),
        ]]
    );
    assert!(n.delta.removed.is_empty());

    // Re-polling same revision emits nothing.
    assert!(
        registry
            .poll_deltas(&mut vault.workspace, &access)
            .expect("poll reused")
            .is_empty()
    );

    // Updating the entity emits both removed old tuple and added new tuple in O(Delta).
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            alert_id,
            rev(0x21, 2),
            Some(rev(0x21, 1)),
            "alert",
            "disk-recovered",
        )],
        Vec::new(),
    );
    let updated = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll update");
    assert_eq!(updated.len(), 1);
    assert_eq!(
        updated[0].refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    assert_eq!(
        updated[0].delta.added,
        vec![vec![
            alert_id.to_value(),
            mneme_core::Value::string("disk-recovered"),
        ]]
    );
    assert_eq!(
        updated[0].delta.removed,
        vec![vec![
            alert_id.to_value(),
            mneme_core::Value::string("disk-full"),
        ]]
    );
}

#[test]
fn playbook_invalidation_and_conflict_watches_fire_in_o_delta() {
    let mut vault = Vault::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let dep_id = rid(0x30, 1);
    let pb_id = rid(0x31, 1);
    let subj_id = rid(0x32, 1);

    vault.commit_memory(
        &scope,
        vec![
            entity_draft(&scope, dep_id, rev(0x30, 1), None, "config", "cfg-v1"),
            entity_draft(&scope, subj_id, rev(0x32, 1), None, "service", "payments"),
        ],
        Vec::new(),
    );
    let pb_v1 = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0x31, 1),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Payments Failover".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern {
            entities: vec![subj_id],
            file_tags: vec!["payments.ncl".to_owned()],
            predicates: vec!["status".to_owned()],
        },
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Switch traffic to standby".to_owned(),
            verification: Some("latency < 50ms".to_owned()),
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep_id,
            expected_revision: Some(rev(0x30, 1)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("playbook v1");
    vault.commit_memory(&scope, vec![pb_v1], Vec::new());

    let mut registry =
        mneme_datalog::WatchRegistry::new(mneme_datalog::WatchRegistryLimits::default());
    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "watch-playbooks".to_owned(),
                scope: scope.clone(),
                name: "Playbook invalidation watch".to_owned(),
                bundle: mneme_datalog::playbook_invalidation_watch_bundle("pb-watch"),
                target_relation: "stale_playbook".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register playbook watch");
    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "watch-conflicts".to_owned(),
                scope: scope.clone(),
                name: "Epistemic conflict watch".to_owned(),
                bundle: mneme_datalog::conflict_watch_bundle("conflict-watch"),
                target_relation: "epistemic_conflict".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register conflict watch");

    // 1. Update pinned dependency -> playbook transitions to needs-reverification in O(Delta).
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            dep_id,
            rev(0x30, 2),
            Some(rev(0x30, 1)),
            "config",
            "cfg-v2",
        )],
        Vec::new(),
    );
    let pb_notifs = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll playbook invalidation");
    assert_eq!(pb_notifs.len(), 1);
    assert_eq!(pb_notifs[0].subscription_id, "watch-playbooks");
    assert_eq!(
        pb_notifs[0].refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    assert_eq!(
        pb_notifs[0].delta.added,
        vec![vec![pb_id.to_value(), mneme_core::Value::integer(1)]]
    );

    // 2. Re-verify playbook to v2 -> stale_playbook(pb_id, 1) cleanly removed in O(Delta).
    let live_pb = mneme_memory::Engine::new(&mut vault.workspace, access.clone())
        .playbook(&scope, pb_id)
        .expect("get pb")
        .expect("pb exists");
    let pb_v2 = mneme_memory::build_reverified_playbook(
        &live_pb.playbook,
        mneme_memory::ReverifyPlaybookOptions {
            revision_id: rev(0x31, 2),
            pinned_dependencies: vec![mneme_memory::PinnedDependency {
                record_id: dep_id,
                expected_revision: Some(rev(0x30, 2)),
                expected_digest: None,
            }],
            outcome_evidence: Vec::new(),
            title: None,
            trigger_pattern: None,
            preconditions: None,
            steps: None,
        },
    )
    .expect("reverify");
    vault.commit_memory(&scope, vec![pb_v2], Vec::new());
    let cleared = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll reverified");
    assert_eq!(cleared.len(), 1);
    assert_eq!(
        cleared[0].refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    assert!(cleared[0].delta.added.is_empty());
    assert_eq!(
        cleared[0].delta.removed,
        vec![vec![pb_id.to_value(), mneme_core::Value::integer(1)]]
    );

    // 3. Commit two conflicting accepted assertions -> epistemic conflict watch fires in O(Delta).
    vault.commit_accepted_assertion(&scope, subj_id, "status", "healthy", 1);
    assert!(
        registry
            .poll_deltas(&mut vault.workspace, &access)
            .expect("single assertion no conflict")
            .is_empty()
    );
    vault.commit_accepted_assertion(&scope, subj_id, "status", "degraded", 2);
    let conflict_notifs = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll conflict");
    assert_eq!(conflict_notifs.len(), 1);
    assert_eq!(conflict_notifs[0].subscription_id, "watch-conflicts");
    assert_eq!(
        conflict_notifs[0].refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    assert_eq!(conflict_notifs[0].delta.added.len(), 2);
}

#[test]
fn strict_cross_scope_isolation_holds_under_multi_scope_and_operator_access() {
    let mut vault = Vault::new();
    let sa = scope_a();
    let sb = scope_b();
    let multi_access = mneme_memory::Access::scopes([sa.clone(), sb.clone()]);
    let only_b = mneme_memory::Access::scopes([sb.clone()]);

    let mut registry =
        mneme_datalog::WatchRegistry::new(mneme_datalog::WatchRegistryLimits::default());

    // Unauthorized registration refused fail-closed.
    let unauth_reg = registry.register(
        &mut vault.workspace,
        &only_b,
        mneme_datalog::WatchSubscription {
            id: "watch-a".to_owned(),
            scope: sa.clone(),
            name: "Scope A watch".to_owned(),
            bundle: mneme_datalog::entity_touch_watch_bundle("scope-a-bundle", "alert"),
            target_relation: "watched_entity".to_owned(),
            max_rows: 1_000,
            max_fuel: 50_000,
            max_delta_tuples: 64,
        },
    );
    assert!(matches!(
        unauth_reg,
        Err(mneme_datalog::WatchError::UnauthorizedScope { .. })
    ));

    // Register Scope A watch under Operator access (multi-scope).
    registry
        .register(
            &mut vault.workspace,
            &mneme_memory::Access::Operator,
            mneme_datalog::WatchSubscription {
                id: "watch-a".to_owned(),
                scope: sa.clone(),
                name: "Scope A watch".to_owned(),
                bundle: mneme_datalog::entity_touch_watch_bundle("scope-a-bundle", "alert"),
                target_relation: "watched_entity".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register watch a");

    // Commit matching alert entity in Scope B.
    vault.commit_memory(
        &sb,
        vec![entity_draft(
            &sb,
            rid(0x40, 1),
            rev(0x41, 1),
            None,
            "alert",
            "scope-b-secret-alert",
        )],
        Vec::new(),
    );

    // Neither multi-scope access nor Operator access leaks Scope B into Scope A's watch.
    assert!(
        registry
            .poll_deltas(&mut vault.workspace, &multi_access)
            .expect("poll multi")
            .is_empty()
    );
    assert!(
        registry
            .poll_deltas(&mut vault.workspace, &mneme_memory::Access::Operator)
            .expect("poll operator")
            .is_empty()
    );

    // Scope B caller cannot explicitly advance Scope A's watch, and gets the exact
    // same UnknownSubscription error as for a non-existent watch ID (no oracle).
    let unauth_adv = registry
        .advance_subscription(&mut vault.workspace, &only_b, "watch-a", None)
        .expect_err("wrong-scope advance must fail");
    let missing_adv = registry
        .advance_subscription(&mut vault.workspace, &only_b, "watch-missing", None)
        .expect_err("missing advance must fail");
    assert!(matches!(
        unauth_adv,
        mneme_datalog::WatchError::UnknownSubscription { .. }
    ));
    assert!(matches!(
        missing_adv,
        mneme_datalog::WatchError::UnknownSubscription { .. }
    ));

    // Commit in Scope A DOES fire Scope A's watch.
    let a_alert = rid(0x40, 2);
    vault.commit_memory(
        &sa,
        vec![entity_draft(
            &sa,
            a_alert,
            rev(0x41, 2),
            None,
            "alert",
            "scope-a-alert",
        )],
        Vec::new(),
    );
    // Polling with Scope B access skips Scope A watch completely.
    assert!(
        registry
            .poll_deltas(&mut vault.workspace, &only_b)
            .expect("poll only b")
            .is_empty()
    );
    // Polling with multi-scope access delivers ONLY Scope A's tuple.
    let delivered = registry
        .poll_deltas(&mut vault.workspace, &multi_access)
        .expect("poll multi");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].scope, sa);
    assert_eq!(
        delivered[0].delta.added,
        vec![vec![
            a_alert.to_value(),
            mneme_core::Value::string("scope-a-alert"),
        ]]
    );
}

#[test]
fn erasure_generation_fencing_blocks_positive_triggers_and_leaks() {
    let mut vault = Vault::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let mut registry =
        mneme_datalog::WatchRegistry::new(mneme_datalog::WatchRegistryLimits::default());
    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "watch-secrets".to_owned(),
                scope: scope.clone(),
                name: "Watch sensitive notes".to_owned(),
                bundle: mneme_datalog::entity_touch_watch_bundle("secret-bundle", "secret_note"),
                target_relation: "watched_entity".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register");

    // Case 1: Record observed, then forgotten -> fenced retraction with ZERO value leakage.
    let secret_1 = rid(0x50, 1);
    let secret_1_label = "SUPER-SECRET-TOKEN-ALPHA";
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            secret_1,
            rev(0x51, 1),
            None,
            "secret_note",
            secret_1_label,
        )],
        Vec::new(),
    );
    let seen = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll before forget");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].delta.added.len(), 1);

    vault.forget_record(&scope, secret_1, "entity");
    let after_forget = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll after forget");
    assert_eq!(after_forget.len(), 1);
    let notif = &after_forget[0];
    assert_eq!(notif.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    assert!(notif.delta.erasure_fenced);
    assert_eq!(notif.delta.fenced_retractions, 1);
    assert!(notif.delta.added.is_empty());
    assert!(notif.delta.removed.is_empty());
    let debug_str = format!("{notif:?}");
    assert!(
        !debug_str.contains(secret_1_label),
        "forgotten secret leaked in watch notification: {debug_str}"
    );

    // Case 2: Record committed AND forgotten before watch polls -> NEVER fires positive trigger.
    let secret_2 = rid(0x50, 2);
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            secret_2,
            rev(0x51, 2),
            None,
            "secret_note",
            "SUPER-SECRET-TOKEN-BETA",
        )],
        Vec::new(),
    );
    vault.forget_record(&scope, secret_2, "entity");
    let skipped = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll forgotten before seen");
    assert!(
        skipped.is_empty(),
        "forgotten record must never fire positive watch trigger"
    );

    // Case 3: Forgetting a playbook's pinned dependency fires stale_playbook across
    // the erasure barrier without leaking the forgotten dependency's label.
    let secret_dep = rid(0x52, 1);
    let secret_dep_label = "FORGOTTEN-DEP-SECRET-LABEL";
    let pb_id = rid(0x53, 1);
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            secret_dep,
            rev(0x52, 1),
            None,
            "config",
            secret_dep_label,
        )],
        Vec::new(),
    );
    let pb = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0x53, 1),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Secret-Dependent Runbook".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: secret_dep,
            expected_revision: Some(rev(0x52, 1)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("playbook");
    vault.commit_memory(&scope, vec![pb], Vec::new());

    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "watch-pb-erasure".to_owned(),
                scope: scope.clone(),
                name: "Playbook erasure watch".to_owned(),
                bundle: mneme_datalog::playbook_invalidation_watch_bundle("pb-erasure"),
                target_relation: "stale_playbook".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register pb erasure watch");

    vault.forget_record(&scope, secret_dep, "entity");
    let pb_erasure = registry
        .advance_subscription(&mut vault.workspace, &access, "watch-pb-erasure", None)
        .expect("advance pb erasure watch")
        .expect("notification emitted");
    assert!(pb_erasure.delta.erasure_fenced);
    assert_eq!(
        pb_erasure.delta.added,
        vec![vec![pb_id.to_value(), mneme_core::Value::integer(1)]]
    );
    assert!(
        !format!("{pb_erasure:?}").contains(secret_dep_label),
        "forgotten dependency label leaked in playbook invalidation notification"
    );
}

#[test]
fn hard_resource_bounds_enforced_for_subscriptions_program_fuel_and_deltas() {
    let mut vault = Vault::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let limits = mneme_datalog::WatchRegistryLimits {
        max_subscriptions_per_scope: 1,
        max_total_subscriptions: 2,
        max_rules_per_watch: 1,
        max_predicates_per_watch: 4,
        max_fuel_per_step: 50_000,
        max_rows_per_watch: 500,
        max_delta_tuples_per_notification: 2,
    };
    let mut registry = mneme_datalog::WatchRegistry::new(limits);

    // Program exceeding max_rules_per_watch (conflict bundle has 2 rules) fails closed.
    let too_many_rules = registry.register(
        &mut vault.workspace,
        &access,
        mneme_datalog::WatchSubscription {
            id: "too-many-rules".to_owned(),
            scope: scope.clone(),
            name: "Two rules".to_owned(),
            bundle: mneme_datalog::conflict_watch_bundle("two-rules"),
            target_relation: "epistemic_conflict".to_owned(),
            max_rows: 100,
            max_fuel: 10_000,
            max_delta_tuples: 2,
        },
    );
    assert!(matches!(
        too_many_rules,
        Err(mneme_datalog::WatchError::ProgramLimitExceeded { .. })
    ));

    // Register 1 valid watch with max_delta_tuples = 2.
    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "bounded-watch".to_owned(),
                scope: scope.clone(),
                name: "Bounded watch".to_owned(),
                bundle: mneme_datalog::entity_touch_watch_bundle("bounded-bundle", "item"),
                target_relation: "watched_entity".to_owned(),
                max_rows: 500,
                max_fuel: 50_000,
                max_delta_tuples: 2,
            },
        )
        .expect("register first");

    // Second subscription in same scope exceeds max_subscriptions_per_scope.
    let second_in_scope = registry.register(
        &mut vault.workspace,
        &access,
        mneme_datalog::WatchSubscription {
            id: "second-watch".to_owned(),
            scope: scope.clone(),
            name: "Second watch".to_owned(),
            bundle: mneme_datalog::entity_touch_watch_bundle("second-bundle", "item"),
            target_relation: "watched_entity".to_owned(),
            max_rows: 500,
            max_fuel: 50_000,
            max_delta_tuples: 2,
        },
    );
    assert!(matches!(
        second_in_scope,
        Err(mneme_datalog::WatchError::SubscriptionLimitExceeded { .. })
    ));

    // Commit 5 matching entities -> notification truncated cleanly to 2 tuples with omitted_added = 3.
    let batch: Vec<_> = (0..5)
        .map(|i| entity_draft(&scope, rid(0x60, i), rev(0x61, i), None, "item", "x"))
        .collect();
    vault.commit_memory(&scope, batch, Vec::new());
    let truncated = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll truncated");
    assert_eq!(truncated.len(), 1);
    assert!(truncated[0].delta.truncated);
    assert_eq!(truncated[0].delta.added.len(), 2);
    assert_eq!(truncated[0].delta.omitted_added, 3);

    // Exhausting fuel limit fails closed with Datalog(LimitExceeded).
    let sb = scope_b();
    let access_b = mneme_memory::Access::scopes([sb.clone()]);
    let lots: Vec<_> = (0..25)
        .map(|i| entity_draft(&sb, rid(0x62, i), rev(0x63, i), None, "item", "y"))
        .collect();
    vault.commit_memory(&sb, lots, Vec::new());
    let low_fuel = registry.register(
        &mut vault.workspace,
        &access_b,
        mneme_datalog::WatchSubscription {
            id: "tiny-fuel".to_owned(),
            scope: sb,
            name: "Tiny fuel".to_owned(),
            bundle: mneme_datalog::entity_touch_watch_bundle("tiny-fuel-bundle", "item"),
            target_relation: "watched_entity".to_owned(),
            max_rows: 500,
            max_fuel: 1,
            max_delta_tuples: 2,
        },
    );
    assert!(matches!(
        low_fuel,
        Err(mneme_datalog::WatchError::Datalog(
            mneme_datalog::Error::LimitExceeded(_)
        ))
    ));
}

#[test]
fn temporal_watch_enforces_fuel_and_row_bounds_and_does_not_falsely_set_erasure_fenced() {
    let mut vault = Vault::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let entities: Vec<_> = (0..10)
        .map(|i| entity_draft(&scope, rid(0x80, i), rev(0x81, i), None, "event", "evt"))
        .collect();
    vault.commit_memory(&scope, entities, Vec::new());

    let temporal_bundle = |id: &str| {
        mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
            id: id.to_owned(),
            version: "1".to_owned(),
            schema_version: 3,
            base_predicates: std::collections::BTreeMap::from([("entity".to_owned(), 3)]),
            complete_predicates: std::collections::BTreeSet::from(["entity".to_owned()]),
            rules: vec![mneme_datalog::Rule::new(
                "recent_event",
                mneme_datalog::Atom::new(
                    "recent_event",
                    vec![mneme_datalog::Term::var("e"), mneme_datalog::Term::var("l")],
                ),
                vec![mneme_datalog::Literal::DiamondMinus {
                    atom: mneme_datalog::Atom::new(
                        "entity",
                        vec![
                            mneme_datalog::Term::var("e"),
                            mneme_datalog::Term::constant(mneme_core::Value::symbol("event")),
                            mneme_datalog::Term::var("l"),
                        ],
                    ),
                    lower_ns: 0,
                    upper_ns: 1_000_000,
                }],
            )],
        })
    };

    let mut registry =
        mneme_datalog::WatchRegistry::new(mneme_datalog::WatchRegistryLimits::default());

    // M2 (fuel): Temporal bundle exceeding max_fuel must fail closed with LimitExceeded.
    let fuel_err = registry.register(
        &mut vault.workspace,
        &access,
        mneme_datalog::WatchSubscription {
            id: "temp-low-fuel".to_owned(),
            scope: scope.clone(),
            name: "Temporal low fuel".to_owned(),
            bundle: temporal_bundle("temp-fuel"),
            target_relation: "recent_event".to_owned(),
            max_rows: 1_000,
            max_fuel: 1,
            max_delta_tuples: 64,
        },
    );
    assert!(matches!(
        fuel_err,
        Err(mneme_datalog::WatchError::Datalog(
            mneme_datalog::Error::LimitExceeded(_)
        ))
    ));

    // M2 (rows): Temporal bundle exceeding max_rows must fail closed with LimitExceeded.
    let rows_err = registry.register(
        &mut vault.workspace,
        &access,
        mneme_datalog::WatchSubscription {
            id: "temp-low-rows".to_owned(),
            scope: scope.clone(),
            name: "Temporal low rows".to_owned(),
            bundle: temporal_bundle("temp-rows"),
            target_relation: "recent_event".to_owned(),
            max_rows: 2,
            max_fuel: 50_000,
            max_delta_tuples: 64,
        },
    );
    assert!(matches!(
        rows_err,
        Err(mneme_datalog::WatchError::Datalog(
            mneme_datalog::Error::LimitExceeded(_)
        ))
    ));

    // m6: Routine temporal rebuild without erasure/custody change must keep erasure_fenced = false.
    registry
        .register(
            &mut vault.workspace,
            &access,
            mneme_datalog::WatchSubscription {
                id: "temp-ok".to_owned(),
                scope: scope.clone(),
                name: "Temporal ok".to_owned(),
                bundle: temporal_bundle("temp-ok"),
                target_relation: "recent_event".to_owned(),
                max_rows: 1_000,
                max_fuel: 50_000,
                max_delta_tuples: 64,
            },
        )
        .expect("register temporal watch");

    // Update one existing event's label so old digest disappears during routine non-custody rebuild.
    vault.commit_memory(
        &scope,
        vec![entity_draft(
            &scope,
            rid(0x80, 0),
            rev(0x82, 0),
            Some(rev(0x81, 0)),
            "event",
            "evt-updated",
        )],
        Vec::new(),
    );
    let notifs = registry
        .poll_deltas(&mut vault.workspace, &access)
        .expect("poll temporal advance");
    assert_eq!(notifs.len(), 1);
    assert_eq!(
        notifs[0].refresh,
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
    assert!(
        !notifs[0].delta.erasure_fenced,
        "routine non-custody temporal rebuild must not set erasure_fenced"
    );
    assert_eq!(notifs[0].delta.added.len(), 1);
    assert_eq!(notifs[0].delta.fenced_retractions, 1);
}

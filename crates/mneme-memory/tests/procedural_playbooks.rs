//! Issue #68 (Part 1): versioned procedural playbooks with deterministic
//! dependency invalidation, scope isolation, erasure barriers, and audit trails.
#![allow(unknown_lints, no_unwrap)] // test fixtures fail by panic, not a production path
#![allow(clippy::expect_used)] // test fixtures fail by panic, not a production path

fn scope_a() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "playbooks-a").expect("scope a")
}

fn scope_b() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "playbooks-b").expect("scope b")
}

fn rid(seed: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([seed; 16])
}

fn rev(seed: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([seed; 16])
}

struct Harness {
    _temp: tempfile::TempDir,
    workspace: mneme_store::Workspace,
    seq: u32,
}

impl Harness {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = mneme_store::Workspace::create(
            temp.path(),
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(10_000),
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

    fn commit_records(
        &mut self,
        scope: mneme_core::ScopeId,
        access: mneme_memory::Access,
        records: Vec<mneme_store::RecordDraft>,
    ) -> mneme_memory::Result<mneme_store::CommitOutcome> {
        let key = self.next_key("batch");
        mneme_memory::Engine::new(&mut self.workspace, access).commit(mneme_memory::Batch {
            actor: "playbook-tester".to_owned(),
            scope,
            idempotency_key: key,
            records,
            source_blobs: Vec::new(),
            publications: Vec::new(),
        })
    }

    fn commit_source(
        &mut self,
        scope: mneme_core::ScopeId,
        record_id: mneme_core::RecordId,
        revision_id: mneme_core::RevisionId,
        predecessor: Option<mneme_core::RevisionId>,
        bytes: &[u8],
    ) -> mneme_core::ContentDigest {
        let key = self.next_key("source");
        let (mut draft, blob) = mneme_memory::build_source(
            record_id,
            revision_id,
            &scope,
            mneme_memory::SourceOptions {
                bytes,
                media_type: "text/plain",
                entity: None,
                path_hint: Some("runbook.txt"),
            },
        )
        .expect("build source");
        draft.predecessor = predecessor;
        let digest = blob.digest();
        mneme_memory::Engine::new(&mut self.workspace, mneme_memory::Access::Operator)
            .commit(mneme_memory::Batch {
                actor: "playbook-tester".to_owned(),
                scope,
                idempotency_key: key,
                records: vec![draft],
                source_blobs: vec![blob],
                publications: Vec::new(),
            })
            .expect("commit source");
        digest
    }

    fn suppress_record(
        &mut self,
        scope: mneme_core::ScopeId,
        target: mneme_core::RecordId,
        target_kind: &str,
        mode: mneme_store::SuppressionMode,
    ) {
        self.suppress_record_revision(scope, target, None, target_kind, mode);
    }

    fn suppress_record_revision(
        &mut self,
        scope: mneme_core::ScopeId,
        target: mneme_core::RecordId,
        revision: Option<mneme_core::RevisionId>,
        target_kind: &str,
        mode: mneme_store::SuppressionMode,
    ) {
        let key = self.next_key(mode.as_str());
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
                scope,
                idempotency_key: key.clone(),
                records: Vec::new(),
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: Some(mneme_store::RetentionCommit {
                    operation_id: key.clone(),
                    operation_kind: mode.as_str().to_owned(),
                    policy_version: "1".to_owned(),
                    selectors: Vec::new(),
                    suppressions: vec![mneme_store::RetentionSuppression {
                        operation_id: key,
                        target,
                        revision,
                        target_kind: target_kind.to_owned(),
                        mode,
                        content_digest: None,
                        generation,
                    }],
                    locations: Vec::new(),
                    retained_metadata: Vec::new(),
                }),
            })
            .expect("retention commit");
    }
}

fn entity_draft(
    scope: mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id,
        revision_id,
        predecessor,
        scope,
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("component"),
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

fn episode_draft(
    scope: mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    summary: &str,
) -> mneme_store::RecordDraft {
    mneme_memory::build_episode(
        record_id,
        revision_id,
        &scope,
        mneme_memory::EpisodeOptions {
            actor: "operator",
            episode_type: "outcome",
            occurred: mneme_core::ValidTime::instant(mneme_core::Timestamp::from_nanos(10_000)),
            summary,
            source: None,
            related: &[],
        },
    )
}

#[test]
fn create_list_inspect_and_reverify_playbook_preserving_audit_trail() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let target_entity = rid(0x10);
    let dep_source = rid(0x20);
    let dep_entity = rid(0x21);
    let outcome_v1 = rid(0x30);
    let outcome_v2 = rid(0x31);
    let playbook_id = rid(0x40);

    let dep_entity_draft = entity_draft(scope.clone(), dep_entity, rev(0x21), None, "config-v1");
    let dep_entity_digest = dep_entity_draft
        .clone()
        .into_envelope(mneme_core::RecordedTime::new(
            mneme_core::Timestamp::from_nanos(10_000),
            0,
        ))
        .payload_digest();

    harness
        .commit_records(
            scope.clone(),
            mneme_memory::Access::Operator,
            vec![
                entity_draft(scope.clone(), target_entity, rev(0x10), None, "service-api"),
                dep_entity_draft,
                episode_draft(scope.clone(), outcome_v1, rev(0x30), "verified rollout v1"),
            ],
        )
        .expect("seed records");
    let src_digest_v1 = harness.commit_source(
        scope.clone(),
        dep_source,
        rev(0x20),
        None,
        b"deploy --canary --verify",
    );

    let playbook_v1 = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id,
        revision_id: rev(0x41),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Canary Deploy Procedure".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern {
            entities: vec![target_entity],
            file_tags: vec!["deploy/*.ncl".to_owned()],
            predicates: vec!["deploy-ready".to_owned()],
        },
        preconditions: vec!["all integration tests pass".to_owned()],
        steps: vec![
            mneme_memory::PlaybookStep {
                instruction: "Run canary rollout".to_owned(),
                verification: Some("error rate < 0.1%".to_owned()),
            },
            mneme_memory::PlaybookStep {
                instruction: "Promote to 100%".to_owned(),
                verification: None,
            },
        ],
        pinned_dependencies: vec![
            mneme_memory::PinnedDependency {
                record_id: dep_source,
                expected_revision: Some(rev(0x20)),
                expected_digest: Some(src_digest_v1),
            },
            mneme_memory::PinnedDependency {
                record_id: dep_entity,
                expected_revision: Some(rev(0x21)),
                expected_digest: Some(dep_entity_digest),
            },
        ],
        outcome_evidence: vec![outcome_v1],
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("build playbook v1");

    harness
        .commit_records(
            scope.clone(),
            mneme_memory::Access::scopes([scope.clone()]),
            vec![playbook_v1],
        )
        .expect("commit playbook v1");

    // List and inspect: Active.
    let access = mneme_memory::Access::scopes([scope.clone()]);
    let listed = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbooks(&scope)
        .expect("list playbooks");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].playbook.playbook_id, playbook_id);
    assert_eq!(listed[0].playbook.version, 1);
    assert_eq!(listed[0].playbook.steps.len(), 2);
    assert_eq!(
        listed[0].eligibility,
        mneme_memory::PlaybookEligibility::Active
    );

    // Update pinned dependency revision and digest -> NeedsReverification.
    let src_digest_v2 = harness.commit_source(
        scope.clone(),
        dep_source,
        rev(0x22),
        Some(rev(0x20)),
        b"deploy --canary --verify --strict",
    );
    let inspected = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, playbook_id)
        .expect("inspect playbook")
        .expect("playbook exists");
    assert_eq!(
        inspected.eligibility,
        mneme_memory::PlaybookEligibility::NeedsReverification {
            reasons: vec![
                mneme_memory::InvalidationReason::DependencyRevisionChanged {
                    record_id: dep_source,
                    expected_revision: Some(rev(0x20)),
                    actual_revision: rev(0x22),
                    expected_digest: Some(src_digest_v1),
                    actual_digest: Some(src_digest_v2),
                }
            ],
        }
    );

    // Also verify standalone snapshot evaluation matches View evaluation.
    let snapshot = harness.workspace.snapshot().expect("snapshot");
    let suppressions = harness
        .workspace
        .active_suppressions()
        .expect("suppressions");
    let direct_eval = mneme_memory::evaluate_playbook_eligibility(
        &inspected.playbook,
        &scope,
        &snapshot,
        &suppressions,
        &access,
    )
    .expect("direct eval");
    assert_eq!(direct_eval, inspected.eligibility);

    // Re-verify playbook -> version 2 restores Active while preserving version 1 in history.
    harness
        .commit_records(
            scope.clone(),
            access.clone(),
            vec![episode_draft(
                scope.clone(),
                outcome_v2,
                rev(0x31),
                "re-verified rollout v2",
            )],
        )
        .expect("commit outcome v2");

    let reverified = mneme_memory::build_reverified_playbook(
        &inspected.playbook,
        mneme_memory::ReverifyPlaybookOptions {
            revision_id: rev(0x42),
            pinned_dependencies: vec![
                mneme_memory::PinnedDependency {
                    record_id: dep_source,
                    expected_revision: Some(rev(0x22)),
                    expected_digest: Some(src_digest_v2),
                },
                mneme_memory::PinnedDependency {
                    record_id: dep_entity,
                    expected_revision: Some(rev(0x21)),
                    expected_digest: Some(dep_entity_digest),
                },
            ],
            outcome_evidence: vec![outcome_v1, outcome_v2],
            title: None,
            trigger_pattern: None,
            preconditions: None,
            steps: None,
        },
    )
    .expect("build reverified playbook");

    harness
        .commit_records(scope.clone(), access.clone(), vec![reverified])
        .expect("commit reverified playbook");

    let current = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, playbook_id)
        .expect("inspect reverified")
        .expect("playbook exists");
    assert_eq!(current.playbook.version, 2);
    assert_eq!(
        current.eligibility,
        mneme_memory::PlaybookEligibility::Active
    );

    let history = mneme_memory::Engine::new(&mut harness.workspace, access)
        .playbook_history(&scope, playbook_id)
        .expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].version, 1);
    assert_eq!(history[1].version, 2);
}

#[test]
fn outcome_retraction_and_dependency_forgetting_invalidate_without_leaking_forgotten_bytes() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let secret_dep = rid(0x50);
    let outcome = rid(0x51);
    let playbook_id = rid(0x52);
    let secret_title = "TOP-SECRET-API-KEY-DO-NOT-LEAK";

    harness
        .commit_records(
            scope.clone(),
            mneme_memory::Access::Operator,
            vec![
                entity_draft(scope.clone(), secret_dep, rev(0x50), None, secret_title),
                episode_draft(scope.clone(), outcome, rev(0x51), "initial verification"),
            ],
        )
        .expect("seed");

    let draft = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id,
        revision_id: rev(0x52),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Rotate Credentials".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern {
            entities: Vec::new(),
            file_tags: vec!["secrets.toml".to_owned()],
            predicates: Vec::new(),
        },
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Rotate vault key".to_owned(),
            verification: Some("verify signature".to_owned()),
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: secret_dep,
            expected_revision: Some(rev(0x50)),
            expected_digest: None,
        }],
        outcome_evidence: vec![outcome],
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("build playbook");

    let access = mneme_memory::Access::scopes([scope.clone()]);
    harness
        .commit_records(scope.clone(), access.clone(), vec![draft])
        .expect("commit playbook");

    // 1. Retract supporting outcome observation -> OutcomeEvidenceLost.
    harness.suppress_record(
        scope.clone(),
        outcome,
        "episode",
        mneme_store::SuppressionMode::Withdrawn,
    );
    let after_outcome_loss = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, playbook_id)
        .expect("inspect")
        .expect("playbook still retained");
    assert_eq!(
        after_outcome_loss.eligibility,
        mneme_memory::PlaybookEligibility::NeedsReverification {
            reasons: vec![mneme_memory::InvalidationReason::OutcomeEvidenceLost {
                record_id: outcome,
            }],
        }
    );

    // 2. Forget the pinned dependency -> DependencyErased + OutcomeEvidenceLost,
    //    and NO forgotten bytes/title appear in the diagnostic or eligibility output.
    harness.suppress_record(
        scope.clone(),
        secret_dep,
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );
    let after_forget = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, playbook_id)
        .expect("inspect after forget")
        .expect("playbook audit trail preserved");
    let rendered = format!("{:?}", after_forget.eligibility);
    assert!(
        !rendered.contains(secret_title),
        "forgotten dependency title leaked into eligibility: {rendered}"
    );
    assert_eq!(
        after_forget.eligibility,
        mneme_memory::PlaybookEligibility::NeedsReverification {
            reasons: vec![
                mneme_memory::InvalidationReason::DependencyErased {
                    record_id: secret_dep,
                },
                mneme_memory::InvalidationReason::OutcomeEvidenceLost { record_id: outcome },
            ],
        }
    );

    // 3. Forget the playbook itself -> never returned from list, inspect, or history.
    harness.suppress_record(
        scope.clone(),
        playbook_id,
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );
    let engine = mneme_memory::Engine::new(&mut harness.workspace, access);
    assert!(engine.playbooks(&scope).expect("list").is_empty());
    assert!(engine.playbook(&scope, playbook_id).expect("get").is_none());
    assert!(
        engine
            .playbook_history(&scope, playbook_id)
            .expect("history")
            .is_empty()
    );
}

#[test]
fn cross_scope_dependency_and_outcome_injection_refused_fail_closed() {
    let mut harness = Harness::new();
    let sa = scope_a();
    let sb = scope_b();
    let foreign_dep = rid(0x60);
    let foreign_outcome = rid(0x61);
    let local_dep = rid(0x62);
    let playbook_id = rid(0x63);

    harness
        .commit_records(
            sb.clone(),
            mneme_memory::Access::Operator,
            vec![
                entity_draft(sb.clone(), foreign_dep, rev(0x60), None, "foreign-dep"),
                episode_draft(sb.clone(), foreign_outcome, rev(0x61), "foreign-outcome"),
            ],
        )
        .expect("seed scope b");
    harness
        .commit_records(
            sa.clone(),
            mneme_memory::Access::Operator,
            vec![entity_draft(
                sa.clone(),
                local_dep,
                rev(0x62),
                None,
                "local-dep",
            )],
        )
        .expect("seed scope a");

    // Cross-scope dependency injection refused even for Operator access.
    let bad_dep_playbook = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id,
        revision_id: rev(0x63),
        predecessor: None,
        scope: sa.clone(),
        version: 1,
        title: "Cross-Scope Attack".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run step".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: foreign_dep,
            expected_revision: Some(rev(0x60)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("draft");
    let dep_err = harness
        .commit_records(
            sa.clone(),
            mneme_memory::Access::Operator,
            vec![bad_dep_playbook],
        )
        .expect_err("cross-scope dependency must fail closed");
    assert!(matches!(dep_err, mneme_memory::EvidenceError::Policy(_)));

    // Cross-scope outcome evidence injection also refused fail-closed.
    let bad_outcome_playbook = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id,
        revision_id: rev(0x64),
        predecessor: None,
        scope: sa.clone(),
        version: 1,
        title: "Cross-Scope Outcome Attack".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run step".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: local_dep,
            expected_revision: Some(rev(0x62)),
            expected_digest: None,
        }],
        outcome_evidence: vec![foreign_outcome],
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("draft");
    let outcome_err = harness
        .commit_records(
            sa.clone(),
            mneme_memory::Access::Operator,
            vec![bad_outcome_playbook],
        )
        .expect_err("cross-scope outcome must fail closed");
    assert!(matches!(
        outcome_err,
        mneme_memory::EvidenceError::Policy(_)
    ));

    // Scope B caller cannot read playbooks in Scope A.
    let unauthorized =
        mneme_memory::Engine::new(&mut harness.workspace, mneme_memory::Access::scopes([sb]))
            .playbooks(&sa);
    assert!(matches!(
        unauthorized,
        Err(mneme_memory::EvidenceError::Policy(_))
    ));
}

#[test]
fn retracted_and_superseded_playbooks_preserve_history_and_report_lifecycle() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let dep = rid(0x70);
    let pb_old = rid(0x71);
    let pb_new = rid(0x72);
    let pb_retract = rid(0x73);
    let access = mneme_memory::Access::scopes([scope.clone()]);

    harness
        .commit_records(
            scope.clone(),
            access.clone(),
            vec![entity_draft(scope.clone(), dep, rev(0x70), None, "dep")],
        )
        .expect("seed dep");

    let mk = |id, revision| {
        mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
            playbook_id: id,
            revision_id: revision,
            predecessor: None,
            scope: scope.clone(),
            version: 1,
            title: "Procedure".to_owned(),
            trigger_pattern: mneme_memory::TriggerPattern::default(),
            preconditions: Vec::new(),
            steps: vec![mneme_memory::PlaybookStep {
                instruction: "Do work".to_owned(),
                verification: None,
            }],
            pinned_dependencies: vec![mneme_memory::PinnedDependency {
                record_id: dep,
                expected_revision: Some(rev(0x70)),
                expected_digest: None,
            }],
            outcome_evidence: Vec::new(),
            lifecycle: mneme_memory::PlaybookLifecycle::Active,
            superseded_by: None,
        })
        .expect("draft")
    };
    harness
        .commit_records(
            scope.clone(),
            access.clone(),
            vec![
                mk(pb_old, rev(0x71)),
                mk(pb_new, rev(0x72)),
                mk(pb_retract, rev(0x73)),
            ],
        )
        .expect("commit playbooks");

    let old_view = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, pb_old)
        .expect("get old")
        .expect("exists");
    let ret_view = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, pb_retract)
        .expect("get retract")
        .expect("exists");

    let sup_draft = mneme_memory::build_superseded_playbook(&old_view.playbook, rev(0x74), pb_new)
        .expect("superseded draft");
    let ret_draft = mneme_memory::build_retracted_playbook(&ret_view.playbook, rev(0x75))
        .expect("retracted draft");
    harness
        .commit_records(scope.clone(), access.clone(), vec![sup_draft, ret_draft])
        .expect("commit lifecycle transitions");

    let engine = mneme_memory::Engine::new(&mut harness.workspace, access);
    assert_eq!(
        engine
            .playbook(&scope, pb_old)
            .expect("old")
            .expect("exists")
            .eligibility,
        mneme_memory::PlaybookEligibility::Superseded
    );
    assert_eq!(
        engine
            .playbook(&scope, pb_retract)
            .expect("ret")
            .expect("exists")
            .eligibility,
        mneme_memory::PlaybookEligibility::Retracted
    );
    assert_eq!(
        engine.playbook_history(&scope, pb_old).expect("hist").len(),
        2
    );
    assert_eq!(
        engine
            .playbook_history(&scope, pb_retract)
            .expect("hist")
            .len(),
        2
    );
}

#[test]
fn withdrawn_dependency_triggers_dependency_retracted_and_version_must_increase() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let dep = rid(0x80);
    let pb_id = rid(0x81);
    let access = mneme_memory::Access::scopes([scope.clone()]);

    harness
        .commit_records(
            scope.clone(),
            access.clone(),
            vec![entity_draft(scope.clone(), dep, rev(0x80), None, "dep-v1")],
        )
        .expect("seed dep");

    let draft_v1 = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0x81),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Pinned Runbook".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Execute step".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep,
            expected_revision: Some(rev(0x80)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("draft v1");
    harness
        .commit_records(scope.clone(), access.clone(), vec![draft_v1])
        .expect("commit v1");

    // Non-increasing version on predecessor is refused fail-closed.
    let bad_version = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0x82),
        predecessor: Some(rev(0x81)),
        scope: scope.clone(),
        version: 1,
        title: "Same Version".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Execute step".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep,
            expected_revision: Some(rev(0x80)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("bad version draft");
    let err = harness
        .commit_records(scope.clone(), access.clone(), vec![bad_version])
        .expect_err("non-monotonic version must fail");
    assert!(matches!(err, mneme_memory::EvidenceError::Policy(_)));

    // Withdrawing the dependency transitions eligibility to DependencyRetracted.
    harness.suppress_record(
        scope.clone(),
        dep,
        "entity",
        mneme_store::SuppressionMode::Withdrawn,
    );
    let view = mneme_memory::Engine::new(&mut harness.workspace, access)
        .playbook(&scope, pb_id)
        .expect("get playbook")
        .expect("playbook exists");
    assert_eq!(
        view.eligibility,
        mneme_memory::PlaybookEligibility::NeedsReverification {
            reasons: vec![mneme_memory::InvalidationReason::DependencyRetracted { record_id: dep }],
        }
    );
}

#[test]
fn cross_scope_and_absent_reference_errors_are_byte_identical() {
    let mut harness = Harness::new();
    let sa = scope_a();
    let sb = scope_b();
    let foreign_dep = rid(0x90);
    let absent_dep = rid(0x91);
    let forgotten_dep = rid(0x92);
    let access_a = mneme_memory::Access::scopes([sa.clone()]);

    harness
        .commit_records(
            sb.clone(),
            mneme_memory::Access::Operator,
            vec![entity_draft(sb, foreign_dep, rev(0x90), None, "foreign")],
        )
        .expect("seed foreign");
    harness
        .commit_records(
            sa.clone(),
            access_a.clone(),
            vec![entity_draft(
                sa.clone(),
                forgotten_dep,
                rev(0x92),
                None,
                "forgotten",
            )],
        )
        .expect("seed forgotten");
    harness.suppress_record(
        sa.clone(),
        forgotten_dep,
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );

    let make_draft = |pb_id, pb_rev, dep_id, dep_rev| {
        mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
            playbook_id: pb_id,
            revision_id: pb_rev,
            predecessor: None,
            scope: sa.clone(),
            version: 1,
            title: "Oracle Probe".to_owned(),
            trigger_pattern: mneme_memory::TriggerPattern::default(),
            preconditions: Vec::new(),
            steps: vec![mneme_memory::PlaybookStep {
                instruction: "Probe".to_owned(),
                verification: None,
            }],
            pinned_dependencies: vec![mneme_memory::PinnedDependency {
                record_id: dep_id,
                expected_revision: Some(dep_rev),
                expected_digest: None,
            }],
            outcome_evidence: Vec::new(),
            lifecycle: mneme_memory::PlaybookLifecycle::Active,
            superseded_by: None,
        })
        .expect("draft")
    };

    let err_absent = harness
        .commit_records(
            sa.clone(),
            access_a.clone(),
            vec![make_draft(rid(0x93), rev(0x93), absent_dep, rev(0x91))],
        )
        .expect_err("absent must fail");
    let err_foreign = harness
        .commit_records(
            sa.clone(),
            access_a.clone(),
            vec![make_draft(rid(0x94), rev(0x94), foreign_dep, rev(0x90))],
        )
        .expect_err("foreign must fail");
    let err_forgotten = harness
        .commit_records(
            sa.clone(),
            access_a,
            vec![make_draft(rid(0x95), rev(0x95), forgotten_dep, rev(0x92))],
        )
        .expect_err("forgotten must fail");

    assert_eq!(err_absent.to_string(), err_foreign.to_string());
    assert_eq!(err_absent.to_string(), err_forgotten.to_string());
}

#[test]
fn revision_scoped_suppression_keeps_live_successor_active_and_hides_foreign_withdrawal() {
    let mut harness = Harness::new();
    let sa = scope_a();
    let sb = scope_b();
    let access_a = mneme_memory::Access::scopes([sa.clone()]);

    // (a) dep rev1 -> rev2; suppress ONLY rev1. Playbook pinning rev2 must remain Active.
    let dep = rid(0xa0);
    let outcome = rid(0xa1);
    let pb_id = rid(0xa2);
    harness
        .commit_records(
            sa.clone(),
            access_a.clone(),
            vec![
                entity_draft(sa.clone(), dep, rev(0xa0), None, "dep-rev1"),
                episode_draft(sa.clone(), outcome, rev(0xa1), "outcome-rev1"),
            ],
        )
        .expect("seed rev1");
    let mut outcome_v2 = episode_draft(sa.clone(), outcome, rev(0xa4), "outcome-rev2");
    outcome_v2.predecessor = Some(rev(0xa1));
    harness
        .commit_records(
            sa.clone(),
            access_a.clone(),
            vec![
                entity_draft(sa.clone(), dep, rev(0xa3), Some(rev(0xa0)), "dep-rev2"),
                outcome_v2,
            ],
        )
        .expect("advance to rev2");

    harness.suppress_record_revision(
        sa.clone(),
        dep,
        Some(rev(0xa0)),
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );
    harness.suppress_record_revision(
        sa.clone(),
        outcome,
        Some(rev(0xa1)),
        "episode",
        mneme_store::SuppressionMode::Withdrawn,
    );

    let pb_draft = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0xa5),
        predecessor: None,
        scope: sa.clone(),
        version: 1,
        title: "Live Successor Pin".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run with rev2".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep,
            expected_revision: Some(rev(0xa3)),
            expected_digest: None,
        }],
        outcome_evidence: vec![outcome],
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("draft");
    harness
        .commit_records(sa.clone(), access_a.clone(), vec![pb_draft])
        .expect("commit rev2 playbook");
    let live = mneme_memory::Engine::new(&mut harness.workspace, access_a.clone())
        .playbook(&sa, pb_id)
        .expect("get playbook")
        .expect("exists");
    assert_eq!(live.eligibility, mneme_memory::PlaybookEligibility::Active);

    // (b) Foreign-scope withdrawn record must NOT leak DependencyRetracted to Scope A.
    let foreign_withdrawn = rid(0xa6);
    harness
        .commit_records(
            sb.clone(),
            mneme_memory::Access::Operator,
            vec![entity_draft(
                sb.clone(),
                foreign_withdrawn,
                rev(0xa6),
                None,
                "foreign-secret",
            )],
        )
        .expect("seed foreign");
    harness.suppress_record(
        sb,
        foreign_withdrawn,
        "entity",
        mneme_store::SuppressionMode::Withdrawn,
    );
    let uncommitted_foreign_draft = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: rid(0xa7),
        revision_id: rev(0xa7),
        predecessor: None,
        scope: sa.clone(),
        version: 1,
        title: "Probe Foreign Withdrawal".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Check".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: foreign_withdrawn,
            expected_revision: Some(rev(0xa6)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("probe draft");
    let probe_playbook =
        mneme_memory::ProceduralPlaybook::parse(uncommitted_foreign_draft.into_envelope(
            mneme_core::RecordedTime::new(mneme_core::Timestamp::from_nanos(10_000), 0),
        ))
        .expect("parse probe");
    let snapshot = harness.workspace.snapshot().expect("snapshot");
    let suppressions = harness
        .workspace
        .active_suppressions()
        .expect("suppressions");
    let eval = mneme_memory::evaluate_playbook_eligibility(
        &probe_playbook,
        &sa,
        &snapshot,
        &suppressions,
        &access_a,
    )
    .expect("evaluate");
    assert_eq!(
        eval,
        mneme_memory::PlaybookEligibility::NeedsReverification {
            reasons: vec![mneme_memory::InvalidationReason::DependencyErased {
                record_id: foreign_withdrawn,
            }],
        }
    );
}

#[test]
fn playbook_history_maps_cryptographic_erasure_to_empty_and_rejects_bad_superseded_by() {
    let mut harness = Harness::new();
    let confidential =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "confidential").expect("scope");
    let other_scope = scope_a();
    let dep = rid(0xb0);
    let pb_id = rid(0xb1);

    // m4: Active and Retracted playbooks must reject superseded_by: Some(...).
    for lifecycle in [
        mneme_memory::PlaybookLifecycle::Active,
        mneme_memory::PlaybookLifecycle::Retracted,
    ] {
        let bad = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
            playbook_id: pb_id,
            revision_id: rev(0xb1),
            predecessor: None,
            scope: confidential.clone(),
            version: 1,
            title: "Invalid SupersededBy".to_owned(),
            trigger_pattern: mneme_memory::TriggerPattern::default(),
            preconditions: Vec::new(),
            steps: vec![mneme_memory::PlaybookStep {
                instruction: "Step".to_owned(),
                verification: None,
            }],
            pinned_dependencies: Vec::new(),
            outcome_evidence: Vec::new(),
            lifecycle,
            superseded_by: Some(dep),
        });
        assert!(matches!(
            bad,
            Err(mneme_memory::EvidenceError::InvalidRecord { .. })
        ));
    }

    // M3: Cryptographic key-slot puncture maps to Ok(Vec::new()) in playbook_history
    // for both same-scope and foreign-scope callers (no error distinction leak).
    let access_conf = mneme_memory::Access::scopes([confidential.clone()]);
    harness
        .commit_records(
            confidential.clone(),
            access_conf.clone(),
            vec![entity_draft(
                confidential.clone(),
                dep,
                rev(0xb0),
                None,
                "secret-dep",
            )],
        )
        .expect("seed conf dep");
    let pb = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0xb1),
        predecessor: None,
        scope: confidential.clone(),
        version: 1,
        title: "Confidential Runbook".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern::default(),
        preconditions: Vec::new(),
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run securely".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep,
            expected_revision: Some(rev(0xb0)),
            expected_digest: None,
        }],
        outcome_evidence: Vec::new(),
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("build conf playbook");
    harness
        .commit_records(confidential.clone(), access_conf.clone(), vec![pb])
        .expect("commit conf playbook");

    let generation = harness
        .workspace
        .eligibility_generation()
        .expect("generation");
    let slots =
        mneme_store::PuncturableTree::open_existing(harness.workspace.root(), &confidential)
            .expect("open tree")
            .expect("encrypted scope has key tree")
            .slots_for_record(pb_id, None)
            .expect("slots");
    assert!(!slots.is_empty());
    for (key_slot, _) in slots {
        let _report = harness
            .workspace
            .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
                scope: confidential.clone(),
                key_slot,
                generation,
                digest: None,
                signer_key_id: None,
                signature_hex: None,
            })
            .expect("puncture");
    }

    let same_scope_hist = mneme_memory::Engine::new(&mut harness.workspace, access_conf)
        .playbook_history(&confidential, pb_id)
        .expect("cryptographically erased same-scope history must return empty");
    assert!(same_scope_hist.is_empty());

    let foreign_scope_hist = mneme_memory::Engine::new(
        &mut harness.workspace,
        mneme_memory::Access::scopes([other_scope.clone()]),
    )
    .playbook_history(&other_scope, pb_id)
    .expect("cryptographically erased foreign-scope history must return empty");
    assert!(foreign_scope_hist.is_empty());
}

#[test]
fn retracting_playbook_succeeds_after_pinned_dependency_trigger_and_outcome_are_forgotten() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let dep = rid(0xd1);
    let trigger_ent = rid(0xd2);
    let outcome = rid(0xd3);
    let pb_id = rid(0xd4);
    harness
        .commit_records(
            scope.clone(),
            access.clone(),
            vec![
                entity_draft(scope.clone(), dep, rev(0xd1), None, "Pinned Dep"),
                entity_draft(
                    scope.clone(),
                    trigger_ent,
                    rev(0xd2),
                    None,
                    "Trigger Entity",
                ),
                episode_draft(scope.clone(), outcome, rev(0xd3), "Verified outcome"),
            ],
        )
        .expect("commit refs");

    let pb = mneme_memory::build_playbook(mneme_memory::PlaybookOptions {
        playbook_id: pb_id,
        revision_id: rev(0xd4),
        predecessor: None,
        scope: scope.clone(),
        version: 1,
        title: "Retractable After Erasure".to_owned(),
        trigger_pattern: mneme_memory::TriggerPattern {
            entities: vec![trigger_ent],
            predicates: vec!["deploy".to_owned()],
            file_tags: vec!["ops".to_owned()],
        },
        preconditions: vec!["clean".to_owned()],
        steps: vec![mneme_memory::PlaybookStep {
            instruction: "Run check".to_owned(),
            verification: None,
        }],
        pinned_dependencies: vec![mneme_memory::PinnedDependency {
            record_id: dep,
            expected_revision: Some(rev(0xd1)),
            expected_digest: None,
        }],
        outcome_evidence: vec![outcome],
        lifecycle: mneme_memory::PlaybookLifecycle::Active,
        superseded_by: None,
    })
    .expect("build playbook");
    harness
        .commit_records(scope.clone(), access.clone(), vec![pb])
        .expect("commit playbook");

    // Forget the pinned dependency, trigger entity, and withdraw outcome evidence.
    harness.suppress_record(
        scope.clone(),
        dep,
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );
    harness.suppress_record(
        scope.clone(),
        trigger_ent,
        "entity",
        mneme_store::SuppressionMode::Forgotten,
    );
    harness.suppress_record(
        scope.clone(),
        outcome,
        "episode",
        mneme_store::SuppressionMode::Withdrawn,
    );

    let before_retract = mneme_memory::Engine::new(&mut harness.workspace, access.clone())
        .playbook(&scope, pb_id)
        .expect("inspect")
        .expect("exists");
    assert!(matches!(
        before_retract.eligibility,
        mneme_memory::PlaybookEligibility::NeedsReverification { .. }
    ));

    // Retracting via `build_retracted_playbook` MUST succeed cleanly without workarounds!
    let retracted = mneme_memory::build_retracted_playbook(&before_retract.playbook, rev(0xd5))
        .expect("build retracted");
    harness
        .commit_records(scope.clone(), access.clone(), vec![retracted])
        .expect("commit retracted playbook after dependency/trigger/outcome erasure");

    let engine = mneme_memory::Engine::new(&mut harness.workspace, access);
    let after_retract = engine
        .playbook(&scope, pb_id)
        .expect("inspect after retract")
        .expect("retained");
    assert_eq!(
        after_retract.eligibility,
        mneme_memory::PlaybookEligibility::Retracted
    );
    assert_eq!(after_retract.playbook.version, 2);
    assert!(after_retract.playbook.pinned_dependencies.is_empty());
    assert!(after_retract.playbook.outcome_evidence.is_empty());
    assert!(after_retract.playbook.trigger_pattern.entities.is_empty());
    assert_eq!(
        after_retract.playbook.trigger_pattern.predicates,
        vec!["deploy".to_owned()]
    );
    assert_eq!(
        engine
            .playbook_history(&scope, pb_id)
            .expect("history")
            .len(),
        2
    );
}

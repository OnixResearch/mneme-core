//! Integration tests for `#106` VADAOrchestra neuro-symbolic Datalog workflow
//! orchestration: dependency ordering, regime-drift blocking, cycle rejection,
//! budget enforcement, deterministic replay, and end-to-end build/view provenance.
#![allow(unknown_lints, no_unwrap, magic_number)] // integration test suite
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use mneme_datalog::{
    Atom, BuildRequest, ClaimSnapshot, EpistemicStatus, Limits, Literal, OrchestraBudget,
    OrchestraContext, OrchestraError, OrchestraFact, RegimeExpected, RegimeOp, RegimePredicate,
    RegimeStatus, RegimeValue, Rule, RuleBundle, RuleBundleOptions, Service, StepDecision,
    StepGuard, Term, ValidityEnvelope, WorkflowSpec, WorkflowStep, plan_workflow,
    plan_workflow_in_build,
};

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "vada-orchestra").expect("scope")
}

#[test]
fn dependency_ordering_respects_dag_priority_voi_and_cost_tiebreaks() {
    let witness_a = rid(0x01);
    let witness_b = rid(0x02);
    let claim_id = rid(0x03);
    let regime_source = rid(0x04);

    let ctx = OrchestraContext::new()
        .with_fact(OrchestraFact::new(
            "ready",
            vec![mneme_core::Value::string("corpus-a")],
            EpistemicStatus::Accepted,
            vec![witness_a],
        ))
        .with_fact(OrchestraFact::new(
            "indexed",
            vec![mneme_core::Value::string("corpus-a")],
            EpistemicStatus::Proposed,
            vec![witness_b],
        ))
        .with_claim(ClaimSnapshot::new(
            claim_id,
            EpistemicStatus::Accepted,
            None,
            vec![witness_a],
        ))
        .with_world_fact("env", RegimeValue::text("prod"), Some(regime_source));

    let envelope = ValidityEnvelope::new(vec![RegimePredicate::new(
        "env",
        RegimeOp::Eq,
        RegimeExpected::single(RegimeValue::text("prod")),
    )]);

    // Diamond DAG: ingest -> {enrich_high_voi, enrich_low_voi} -> synthesize
    let spec = WorkflowSpec::new(
        "vada-diamond",
        "1.0",
        vec![
            WorkflowStep::new(
                "synthesize",
                "Synthesize report",
                100,
                950_000,
                30,
                vec![
                    StepGuard::DependsOnStep {
                        step_id: "enrich_high_voi".to_owned(),
                    },
                    StepGuard::DependsOnStep {
                        step_id: "enrich_low_voi".to_owned(),
                    },
                    StepGuard::RequiresAcceptedClaim { claim_id },
                ],
            ),
            WorkflowStep::new(
                "enrich_low_voi",
                "Secondary enrichment",
                50,
                400_000,
                20,
                vec![
                    StepGuard::DependsOnStep {
                        step_id: "ingest".to_owned(),
                    },
                    StepGuard::RequiresPredicate {
                        predicate: "indexed".to_owned(),
                        terms: vec![Some(mneme_core::Value::string("corpus-a"))],
                        min_epistemic: EpistemicStatus::Proposed,
                    },
                ],
            ),
            WorkflowStep::new(
                "enrich_high_voi",
                "Primary enrichment",
                50,
                900_000,
                25,
                vec![
                    StepGuard::DependsOnStep {
                        step_id: "ingest".to_owned(),
                    },
                    StepGuard::ForbidsPredicate {
                        predicate: "quarantined".to_owned(),
                        terms: Vec::new(),
                    },
                ],
            ),
            WorkflowStep::new(
                "ingest",
                "Ingest corpus",
                10,
                800_000,
                15,
                vec![
                    StepGuard::RequiresPredicate {
                        predicate: "ready".to_owned(),
                        terms: vec![Some(mneme_core::Value::string("corpus-a"))],
                        min_epistemic: EpistemicStatus::Accepted,
                    },
                    StepGuard::RequiresCurrentRegime { envelope },
                ],
            ),
        ],
    );

    let plan = plan_workflow(&spec, &ctx, OrchestraBudget::default()).expect("valid DAG plan");
    assert_eq!(plan.status, EpistemicStatus::Proposed);
    assert_eq!(
        plan.execution_order,
        vec![
            "ingest".to_owned(),
            "enrich_high_voi".to_owned(),
            "enrich_low_voi".to_owned(),
            "synthesize".to_owned(),
        ]
    );
    assert_eq!(plan.admitted_count, 4);
    assert_eq!(plan.total_cost_units, 90);

    // Every step is strictly Proposed and provenance witnesses are aggregated canonically.
    for step in &plan.steps {
        assert_eq!(step.epistemic, EpistemicStatus::Proposed);
        assert_eq!(step.decision, StepDecision::Admitted);
    }
    assert_eq!(
        plan.witness_records,
        vec![witness_a, witness_b, claim_id, regime_source]
    );
}

#[test]
fn regime_drift_and_unverifiable_envelopes_fail_closed() {
    let claim_id = rid(0x10);
    let claim_env = ValidityEnvelope::new(vec![RegimePredicate::new(
        "toolchain_digest",
        RegimeOp::MatchesDigest,
        RegimeExpected::single(RegimeValue::digest("blake3:aaaa")),
    )]);
    let missing_env = ValidityEnvelope::new(vec![RegimePredicate::new(
        "missing_metric",
        RegimeOp::Lte,
        RegimeExpected::single(RegimeValue::integer(10)),
    )]);

    let ctx = OrchestraContext::new()
        .with_world_fact(
            "toolchain_digest",
            RegimeValue::digest("blake3:bbbb"),
            Some(rid(0x11)),
        )
        .with_claim(ClaimSnapshot::new(
            claim_id,
            EpistemicStatus::Accepted,
            Some(claim_env),
            Vec::new(),
        ));

    let spec = WorkflowSpec::new(
        "wf-drift",
        "1.0",
        vec![
            WorkflowStep::new(
                "claim_step",
                "Uses accepted claim with drifted envelope",
                20,
                900_000,
                10,
                vec![StepGuard::RequiresAcceptedClaim { claim_id }],
            ),
            WorkflowStep::new(
                "unverifiable_step",
                "Missing world-state fact fails closed",
                10,
                900_000,
                10,
                vec![StepGuard::RequiresCurrentRegime {
                    envelope: missing_env,
                }],
            ),
        ],
    );

    let plan = plan_workflow(&spec, &ctx, OrchestraBudget::default()).expect("plan evaluates");
    assert!(plan.execution_order.is_empty());
    assert_eq!(plan.admitted_count, 0);
    assert!(matches!(
        plan.step("claim_step").expect("claim_step").decision,
        StepDecision::BlockedByRegimeDrift {
            status: RegimeStatus::RegimeDrifted { .. }
        }
    ));
    assert!(matches!(
        plan.step("unverifiable_step")
            .expect("unverifiable_step")
            .decision,
        StepDecision::BlockedByRegimeDrift {
            status: RegimeStatus::Unverifiable { .. }
        }
    ));
}

#[test]
fn cycle_rejection_fails_closed_for_self_loop_and_three_cycle() {
    let self_loop = WorkflowSpec::new(
        "wf-self",
        "1.0",
        vec![WorkflowStep::new(
            "loop",
            "Self loop",
            1,
            500_000,
            1,
            vec![StepGuard::DependsOnStep {
                step_id: "loop".to_owned(),
            }],
        )],
    );
    assert!(matches!(
        plan_workflow(
            &self_loop,
            &OrchestraContext::new(),
            OrchestraBudget::default()
        ),
        Err(OrchestraError::CyclicDependency { .. })
    ));

    let three_cycle = WorkflowSpec::new(
        "wf-three-cycle",
        "1.0",
        vec![
            WorkflowStep::new(
                "s1",
                "Step 1",
                1,
                500_000,
                1,
                vec![StepGuard::DependsOnStep {
                    step_id: "s3".to_owned(),
                }],
            ),
            WorkflowStep::new(
                "s2",
                "Step 2",
                1,
                500_000,
                1,
                vec![StepGuard::DependsOnStep {
                    step_id: "s1".to_owned(),
                }],
            ),
            WorkflowStep::new(
                "s3",
                "Step 3",
                1,
                500_000,
                1,
                vec![StepGuard::DependsOnStep {
                    step_id: "s2".to_owned(),
                }],
            ),
        ],
    );
    let err = plan_workflow(
        &three_cycle,
        &OrchestraContext::new(),
        OrchestraBudget::default(),
    )
    .expect_err("3-cycle must fail closed");
    assert!(matches!(err, OrchestraError::CyclicDependency { .. }));
    if let OrchestraError::CyclicDependency { cycle } = err {
        assert_eq!(cycle.first(), cycle.last());
        assert!(cycle.len() >= 4);
    }
}

#[test]
fn budget_enforcement_respects_cost_step_cap_and_voi_threshold() {
    let spec = WorkflowSpec::new(
        "wf-budget",
        "1.0",
        vec![
            WorkflowStep::new("hi", "High priority", 30, 900_000, 60, Vec::new()),
            WorkflowStep::new("med", "Medium priority", 20, 800_000, 50, Vec::new()),
            WorkflowStep::new("cheap", "Cheap high VoI", 10, 700_000, 30, Vec::new()),
            WorkflowStep::new("low_voi", "Low VoI", 25, 200_000, 10, Vec::new()),
        ],
    );

    let budget = OrchestraBudget {
        max_admitted_steps: 3,
        max_total_cost_units: 100,
        min_voi_ppm: 500_000,
    };

    let plan = plan_workflow(&spec, &OrchestraContext::new(), budget).expect("budgeted plan");
    // `hi` (cost 60) admitted; `low_voi` deferred by VoI threshold;
    // `med` (cost 50, 60+50 > 100) budget-exhausted; `cheap` (cost 30, 60+30 <= 100) admitted!
    assert_eq!(
        plan.execution_order,
        vec!["hi".to_owned(), "cheap".to_owned()]
    );
    assert_eq!(plan.admitted_count, 2);
    assert_eq!(plan.total_cost_units, 90);
    assert!(matches!(
        plan.step("low_voi").expect("low_voi").decision,
        StepDecision::Deferred { .. }
    ));
    assert_eq!(
        plan.step("med").expect("med").decision,
        StepDecision::BudgetExhausted {
            required_cost_units: 50,
            remaining_cost_units: 40,
        }
    );

    // Invalid budget (0 max_admitted_steps) fails closed.
    let bad_budget = OrchestraBudget {
        max_admitted_steps: 0,
        ..OrchestraBudget::default()
    };
    assert!(matches!(
        plan_workflow(&spec, &OrchestraContext::new(), bad_budget),
        Err(OrchestraError::InvalidBudget(_))
    ));
}

#[test]
fn deterministic_replay_is_invariant_under_step_and_fact_permutations() {
    let steps = vec![
        WorkflowStep::new(
            "alpha",
            "Alpha",
            10,
            750_000,
            20,
            vec![StepGuard::RequiresPredicate {
                predicate: "tag".to_owned(),
                terms: vec![Some(mneme_core::Value::symbol("a"))],
                min_epistemic: EpistemicStatus::Proposed,
            }],
        ),
        WorkflowStep::new(
            "beta",
            "Beta",
            10,
            750_000,
            20,
            vec![StepGuard::DependsOnStep {
                step_id: "alpha".to_owned(),
            }],
        ),
        WorkflowStep::new(
            "gamma",
            "Gamma",
            10,
            750_000,
            15,
            vec![StepGuard::RequiresPredicate {
                predicate: "tag".to_owned(),
                terms: vec![Some(mneme_core::Value::symbol("g"))],
                min_epistemic: EpistemicStatus::Accepted,
            }],
        ),
    ];

    let facts_a = vec![
        OrchestraFact::new(
            "tag",
            vec![mneme_core::Value::symbol("a")],
            EpistemicStatus::Accepted,
            vec![rid(0x51), rid(0x52)],
        ),
        OrchestraFact::new(
            "tag",
            vec![mneme_core::Value::symbol("g")],
            EpistemicStatus::Accepted,
            vec![rid(0x53)],
        ),
    ];
    let mut facts_b = facts_a.clone();
    facts_b.reverse();

    let mut steps_rev = steps.clone();
    steps_rev.reverse();

    let ctx_a = OrchestraContext {
        facts: facts_a,
        ..OrchestraContext::default()
    };
    let ctx_b = OrchestraContext {
        facts: facts_b,
        ..OrchestraContext::default()
    };

    let plan_a = plan_workflow(
        &WorkflowSpec::new("wf-replay", "1.0", steps),
        &ctx_a,
        OrchestraBudget::default(),
    )
    .expect("plan A");
    let plan_b = plan_workflow(
        &WorkflowSpec::new("wf-replay", "1.0", steps_rev),
        &ctx_b,
        OrchestraBudget::default(),
    )
    .expect("plan B");

    assert_eq!(plan_a, plan_b);
    assert_eq!(
        plan_a.execution_order,
        vec!["gamma".to_owned(), "alpha".to_owned(), "beta".to_owned()]
    );
}

#[test]
fn end_to_end_workspace_build_and_view_orchestration_is_read_only_with_provenance() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(5_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("workspace");

    let source_id = rid(0x60);
    let source_rev = rev(0x60);
    let entity_a = rid(0x61);
    let entity_b = rid(0x62);
    let relation_id = rid(0x63);
    let accepted_claim_id = rid(0x64);
    let proposed_claim_id = rid(0x65);
    let ev_accepted_id = rid(0x66);
    let ev_proposed_id = rid(0x67);
    let decision_id = rid(0x68);

    let entity_draft = |id: mneme_core::RecordId, revision: mneme_core::RevisionId, label: &str| {
        mneme_store::RecordDraft {
            schema_version: 1,
            kind: mneme_core::RecordKind::Entity,
            record_id: id,
            revision_id: revision,
            predecessor: None,
            scope: scope(),
            payload: mneme_core::Payload::new([
                (
                    mneme_core::Symbol::from("entity-type"),
                    mneme_core::Value::symbol("concept"),
                ),
                (
                    mneme_core::Symbol::from("label"),
                    mneme_core::Value::string(label),
                ),
                (
                    mneme_core::Symbol::from("properties"),
                    mneme_core::Value::dictionary([]),
                ),
            ]),
        }
    };

    let (source_draft, source_blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"= Orchestra Fixture\n\nVault size is 250.\n",
            media_type: "text/asciidoc",
            entity: Some(entity_a),
            path_hint: Some("orchestra.adoc"),
        },
    )
    .expect("build source");

    let rel_draft = mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: relation_id,
        revision_id: rev(0x63),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol("supports"),
            ),
            (
                mneme_core::Symbol::from("from"),
                mneme_core::Reference::local(entity_a, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("to"),
                mneme_core::Reference::local(entity_b, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    };

    let span = mneme_core::SourceSpan::new(0, 16).expect("span");
    let ev_accepted = mneme_memory::build_evidence(
        ev_accepted_id,
        rev(0x66),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: accepted_claim_id,
            source: source_id,
            source_revision: source_rev,
            span: Some(span),
            anchor: Some("vault-size"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_proposed = mneme_memory::build_evidence(
        ev_proposed_id,
        rev(0x67),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: proposed_claim_id,
            source: source_id,
            source_revision: source_rev,
            span: Some(span),
            anchor: Some("candidate"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::ModelExtraction,
            ancestry: &[],
        },
    );

    let accepted_claim_proposed = mneme_memory::build_proposed_assertion(
        accepted_claim_id,
        rev(0x64),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: entity_a,
            predicate: "vault_size",
            value: mneme_core::Value::integer(250_i64),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "orchestra-test",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                ev_accepted_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );

    let proposed_claim_draft = mneme_memory::build_proposed_assertion(
        proposed_claim_id,
        rev(0x65),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: entity_b,
            predicate: "candidate_hint",
            value: mneme_core::Value::string("unreviewed"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::ModelExtraction,
            asserted_by: "orchestra-test",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                ev_proposed_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );

    let base = workspace.current_revision().expect("base");
    let proposed_ws_rev = workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "orchestra-test".to_owned(),
            scope: scope(),
            idempotency_key: "seed-orchestra".to_owned(),
            records: vec![
                entity_draft(entity_a, rev(0x61), "A"),
                entity_draft(entity_b, rev(0x62), "B"),
                source_draft,
                rel_draft,
                ev_accepted,
                ev_proposed,
                accepted_claim_proposed,
                proposed_claim_draft,
            ],
            source_blobs: vec![source_blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit")
        .revision;

    let current_claim = workspace
        .record_revisions(accepted_claim_id)
        .expect("revisions")
        .into_iter()
        .last()
        .expect("latest claim");
    let decision = mneme_memory::build_decision(
        decision_id,
        rev(0x68),
        &scope(),
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: accepted_claim_id,
            actor: "orchestra-test",
            policy: "orchestra-policy/v1",
            input_revision: proposed_ws_rev,
            outcome: "accepted",
            rationale: "direct support",
            evidence: &[],
            related: &[],
        },
    );
    let accepted_claim_rev = mneme_memory::build_assertion_revision(
        &current_claim,
        rev(0x69),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
        None,
    );
    workspace
        .commit(mneme_store::CommitCommand {
            base: proposed_ws_rev,
            actor: "orchestra-test".to_owned(),
            scope: scope(),
            idempotency_key: "accept-vault-size".to_owned(),
            records: vec![decision, accepted_claim_rev],
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("accept commit");

    let rev_before = workspace.current_revision().expect("rev before");
    let mut base_predicates = BTreeMap::new();
    base_predicates.insert("entity".to_owned(), 3);
    base_predicates.insert("relation".to_owned(), 3);
    let bundle = RuleBundle::new(RuleBundleOptions {
        id: "orchestra-e2e".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates: BTreeSet::new(),
        rules: vec![Rule::new(
            "supported-pair",
            Atom::new("supported", vec![Term::var("X"), Term::var("Y")]),
            vec![Literal::Positive(Atom::new(
                "relation",
                vec![
                    Term::constant(mneme_core::Value::symbol("supports")),
                    Term::var("X"),
                    Term::var("Y"),
                ],
            ))],
        )],
    });

    let build = Service::new(&mut workspace)
        .build(BuildRequest {
            actor: "orchestra-test".to_owned(),
            scope: scope(),
            revision: rev_before,
            bundle,
            limits: Limits::default(),
            publish: false,
            incomplete_extents: BTreeSet::new(),
            cancellation: None,
            access: mneme_memory::Access::scopes([scope()]),
            at: None,
        })
        .expect("datalog build");

    let snapshot = workspace.snapshot_at(rev_before, None).expect("snapshot");
    let view = mneme_memory::View::new(snapshot, workspace.root().to_path_buf())
        .with_access(mneme_memory::Access::scopes([scope()]));

    let regime = ValidityEnvelope::new(vec![RegimePredicate::new(
        "vault_size",
        RegimeOp::Lte,
        RegimeExpected::single(RegimeValue::integer(1_000)),
    )]);

    let spec = WorkflowSpec::new(
        "e2e-workflow",
        "1.0",
        vec![
            WorkflowStep::new(
                "run_supported",
                "Run supported workflow",
                20,
                900_000,
                10,
                vec![
                    StepGuard::RequiresPredicate {
                        predicate: "supported".to_owned(),
                        terms: Vec::new(),
                        min_epistemic: EpistemicStatus::Accepted,
                    },
                    StepGuard::RequiresCurrentRegime { envelope: regime },
                    StepGuard::RequiresAcceptedClaim {
                        claim_id: accepted_claim_id,
                    },
                ],
            ),
            WorkflowStep::new(
                "blocked_proposed_claim",
                "Must not auto-promote proposed claim",
                10,
                900_000,
                10,
                vec![StepGuard::RequiresAcceptedClaim {
                    claim_id: proposed_claim_id,
                }],
            ),
        ],
    );

    let plan =
        plan_workflow_in_build(&spec, &build, &view, OrchestraBudget::default()).expect("e2e plan");

    assert_eq!(plan.status, EpistemicStatus::Proposed);
    assert_eq!(plan.execution_order, vec!["run_supported".to_owned()]);
    assert!(plan.witness_records.contains(&relation_id));
    assert!(plan.witness_records.contains(&accepted_claim_id));
    assert!(matches!(
        plan.step("blocked_proposed_claim")
            .expect("blocked_proposed_claim")
            .decision,
        StepDecision::BlockedByUnsatisfiedGuard { .. }
    ));

    // Read-only guarantee: workspace revision is completely unchanged.
    assert_eq!(workspace.current_revision().expect("rev after"), rev_before);
}

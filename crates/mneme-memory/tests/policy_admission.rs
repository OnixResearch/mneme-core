//! End-to-end integration tests for policy-tiered scope admission (`mneme-core#69`).
#![allow(unknown_lints, no_unwrap, magic_number)] // integration test fixture ids and assertions
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

use mneme_kernel::scope_policy::{AdmissionPolicy, ScopeAdmissionOutcome, ScopeTier};

fn agent_scope(local: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Agent, local).expect("agent scope")
}

fn working_task_scope(local: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Task, format!("working:{local}"))
        .expect("working task scope")
}

fn working_workspace_scope(local: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(
        mneme_core::ScopeClass::Workspace,
        format!("working:{local}"),
    )
    .expect("working workspace scope")
}

fn commit_source_in(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    source_id: mneme_core::RecordId,
    source_rev: mneme_core::RevisionId,
    bytes: &[u8],
) {
    let (source, blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        scope,
        mneme_memory::SourceOptions {
            bytes,
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("working-source.txt"),
        },
    )
    .expect("source");
    let mut memory = common::engine(workspace);
    memory
        .commit(common::batch_in(scope, key, vec![source], vec![blob]))
        .expect("source commit");
}

fn suppress_target(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    target: mneme_core::RecordId,
    target_kind: &str,
    mode: mneme_store::SuppressionMode,
) {
    let base = workspace.current_revision().expect("base");
    let generation = workspace
        .eligibility_generation()
        .expect("generation")
        .saturating_add(1);
    workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "retention-operator".to_owned(),
            scope: scope.clone(),
            idempotency_key: key.to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: key.to_owned(),
                operation_kind: mode.as_str().to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: key.to_owned(),
                    target,
                    revision: None,
                    target_kind: target_kind.to_owned(),
                    mode,
                    content_digest: None,
                    generation,
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("retention suppression commit");
}

fn belief_view_for(scope: mneme_core::ScopeId) -> mneme_memory::BeliefView {
    mneme_memory::BeliefView {
        scope,
        at: mneme_core::Timestamp::parse("2026-11-10T00:00:00Z").expect("time"),
        include_hypothetical: false,
        include_disputed: false,
    }
}

#[test]
fn scope_tiers_and_canonical_human_gated_defaults_are_preserved() {
    assert_eq!(
        mneme_memory::scope_tier_for(&agent_scope("coder")),
        ScopeTier::WorkingAgent
    );
    assert_eq!(
        mneme_memory::scope_tier_for(&working_task_scope("scratch")),
        ScopeTier::WorkingAgent
    );
    assert_eq!(
        mneme_memory::scope_tier_for(&working_workspace_scope("session-1")),
        ScopeTier::WorkingAgent
    );
    assert_eq!(
        mneme_memory::scope_tier_for(&common::project_scope("cedar")),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for(&common::project_scope("working:tricky")),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for(
            &mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "working:alice").expect("user")
        ),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for(&common::hypothesis_scope("working:branch")),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for(
            &mneme_core::ScopeId::new(mneme_core::ScopeClass::Workspace, "default")
                .expect("workspace")
        ),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for(
            &mneme_core::ScopeId::new(mneme_core::ScopeClass::Task, "ordinary").expect("task")
        ),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for_name("working:scratch"),
        ScopeTier::WorkingAgent
    );
    assert_eq!(
        mneme_memory::scope_tier_for_name("agent:reviewer"),
        ScopeTier::WorkingAgent
    );
    assert_eq!(
        mneme_memory::scope_tier_for_name("working:"),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for_name("agent:"),
        ScopeTier::HumanGated
    );
    assert_eq!(
        mneme_memory::scope_tier_for_name("canonical:main"),
        ScopeTier::HumanGated
    );

    let mut registry = mneme_memory::ScopeAdmissionRegistry::new();
    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 1,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: true,
        policy_version: 1,
    };
    assert_eq!(
        registry.policy_for(&agent_scope("coder")),
        AdmissionPolicy::HumanGatedOnly
    );
    assert!(
        registry
            .set_policy(common::project_scope("cedar"), policy)
            .is_err()
    );
    assert!(
        registry
            .set_policy(common::project_scope("working:cedar"), policy)
            .is_err()
    );
    assert!(
        registry
            .set_policy(
                agent_scope("coder"),
                AdmissionPolicy::PolicyAdmitted {
                    min_independent_roots: 1,
                    allow_deterministic_extractor: true,
                    allow_verified_tool_outcome: true,
                    policy_version: 0,
                }
            )
            .is_err()
    );
    registry
        .set_policy(agent_scope("coder"), policy)
        .expect("opt-in agent scope succeeds");

    // Manual commit of a policy-admitted decision inside a HumanGated scope is refused.
    let (_temp, mut workspace) = common::setup();
    let assertion_id = common::propose(
        &mut workspace,
        "canon-proposal",
        &common::scope(),
        common::ProposalInput {
            evidence_id: common::rid(0x10),
            evidence_revision: common::rev(0x11),
            assertion_id: common::rid(0x20),
            assertion_revision: common::rev(0x21),
            predicate: "storage-engine",
            value: mneme_core::Value::string("SQLite"),
            stance: mneme_memory::Stance::Affirm,
            valid_time: mneme_core::ValidTime::always(),
            span: None,
            ancestry: &[],
            extraction: None,
        },
    );
    let base = workspace.current_revision().expect("base");
    let current = common::latest(&workspace, assertion_id);
    let forged_policy_decision = mneme_memory::build_policy_decision(
        common::rid(0x30),
        common::rev(0x31),
        &common::scope(),
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: assertion_id,
            actor: "test-author",
            policy: "scope-policy/v1",
            input_revision: base,
            outcome: "accepted",
            rationale: "forged policy admission in canonical scope",
            evidence: &[],
            related: &[],
        },
        1,
        &[mneme_memory::PolicyCriterion::DeterministicExtractor],
    );
    let accepted = mneme_memory::build_assertion_revision(
        &current,
        common::rev(0x22),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(common::rid(0x30), mneme_core::RecordKind::Decision),
        None,
    );
    let err = common::engine(&mut workspace)
        .commit(common::batch(
            "forged-policy-decision",
            vec![forged_policy_decision, accepted],
            Vec::new(),
        ))
        .expect_err("human-gated scope refuses policy-admitted decision");
    assert!(err.to_string().contains("human-gated"));
}

#[test]
fn deterministic_extractor_policy_admission_works_and_blocks_llm_extraction() {
    let (_temp, mut workspace) = common::setup();
    let scope = agent_scope("extractor");
    commit_source_in(
        &mut workspace,
        &scope,
        "agent-source",
        common::rid(0x40),
        common::rev(0x41),
        b"cargo test: 42 passed; 0 failed",
    );

    let evidence = mneme_memory::build_evidence(
        common::rid(0x42),
        common::rev(0x43),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x44),
            source: common::rid(0x40),
            source_revision: common::rev(0x41),
            span: Some(mneme_core::SourceSpan::new(0, 19).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut det_assertion = mneme_memory::build_proposed_assertion(
        common::rid(0x44),
        common::rev(0x45),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "tests-passed",
            value: mneme_core::Value::integer(42),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "cargo-parser",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x42),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut det_assertion, "cargo-test-parser/v1")
        .expect("attach deterministic extractor");

    // Default unconfigured agent scope stays HumanGatedOnly -> RequireHumanReview.
    {
        let mut memory = common::engine(&mut workspace);
        let (_proposal, report) = memory
            .commit_candidate_with_policy(
                common::batch_in(
                    &scope,
                    "det-proposal",
                    vec![evidence, det_assertion],
                    vec![],
                ),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0x44),
                    decision_id: common::rid(0x46),
                    decision_revision: common::rev(0x47),
                    assertion_revision: common::rev(0x48),
                    actor: "policy-agent".to_owned(),
                    idempotency_key: "det-admit-default".to_owned(),
                    expected_policy_version: 1,
                    rationale: None,
                },
            )
            .expect("default policy returns RequireHumanReview");
        assert_eq!(report.outcome, ScopeAdmissionOutcome::RequireHumanReview);
        assert!(report.commit.is_none());
        assert!(
            memory
                .beliefs(&belief_view_for(scope.clone()))
                .expect("beliefs")
                .is_empty()
        );
    }

    // Opt into policy admission for deterministic extractors.
    let mut memory = common::engine(&mut workspace);
    memory
        .set_scope_admission_policy(
            scope.clone(),
            AdmissionPolicy::PolicyAdmitted {
                min_independent_roots: 0,
                allow_deterministic_extractor: true,
                allow_verified_tool_outcome: false,
                policy_version: 2,
            },
        )
        .expect("set policy");
    let report = memory
        .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
            assertion: common::rid(0x44),
            decision_id: common::rid(0x46),
            decision_revision: common::rev(0x47),
            assertion_revision: common::rev(0x48),
            actor: "policy-agent".to_owned(),
            idempotency_key: "det-admit-v2".to_owned(),
            expected_policy_version: 2,
            rationale: Some("deterministic cargo parser output".to_owned()),
        })
        .expect("admitted by policy");
    assert_eq!(
        report.outcome,
        ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 2 }
    );
    assert_eq!(
        report.matched_criteria,
        vec![mneme_memory::PolicyCriterion::DeterministicExtractor]
    );
    assert!(report.commit.is_some());

    // Immediately visible in beliefs and inspectable via explain with policy provenance.
    let beliefs = memory
        .beliefs(&belief_view_for(scope.clone()))
        .expect("beliefs");
    assert_eq!(beliefs.len(), 1);
    assert_eq!(beliefs[0].record_id(), common::rid(0x44));
    let explanation = memory
        .explain(common::rid(0x44), mneme_memory::Policy::default())
        .expect("explain");
    assert_eq!(explanation.decisions.len(), 1);
    let decision = &explanation.decisions[0];
    assert!(decision.is_policy_admitted());
    assert_eq!(
        decision.policy_admission(),
        Some(mneme_memory::PolicyAdmissionProvenance {
            policy_version: 2,
            criteria: vec![mneme_memory::PolicyCriterion::DeterministicExtractor],
        })
    );

    // LLM ModelExtraction cannot masquerade as a deterministic extractor.
    let mut llm_draft = mneme_memory::build_proposed_assertion(
        common::rid(0x4a),
        common::rev(0x4b),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "llm-guess",
            value: mneme_core::Value::string("maybe"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::ModelExtraction,
            asserted_by: "llm-agent",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x49),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: Some(("model-x", "extract facts")),
            superseded_by: None,
        },
    );
    assert!(mneme_memory::attach_deterministic_extractor(&mut llm_draft, "fake").is_err());
    let llm_evidence = mneme_memory::build_evidence(
        common::rid(0x49),
        common::rev(0x4c),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x4a),
            source: common::rid(0x40),
            source_revision: common::rev(0x41),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::ModelExtraction,
            ancestry: &[],
        },
    );
    let (_prop, llm_report) = memory
        .commit_candidate_with_policy(
            common::batch_in(
                &scope,
                "llm-proposal",
                vec![llm_evidence, llm_draft],
                vec![],
            ),
            mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0x4a),
                decision_id: common::rid(0x4d),
                decision_revision: common::rev(0x4e),
                assertion_revision: common::rev(0x4f),
                actor: "policy-agent".to_owned(),
                idempotency_key: "llm-admit".to_owned(),
                expected_policy_version: 2,
                rationale: None,
            },
        )
        .expect("llm stays proposed");
    assert_eq!(
        llm_report.outcome,
        ScopeAdmissionOutcome::RequireHumanReview
    );
    assert!(llm_report.commit.is_none());
}

#[test]
fn verified_tool_outcome_and_multi_root_agreement_criteria_admit_in_working_scopes() {
    let (_temp, mut workspace) = common::setup();

    // 1. Verified tool outcome in `task:working:runner`.
    let tool_scope = working_task_scope("runner");
    commit_source_in(
        &mut workspace,
        &tool_scope,
        "tool-source",
        common::rid(0x50),
        common::rev(0x51),
        b"deploy exit_code=0",
    );
    let attempt = mneme_memory::build_episode(
        common::rid(0x52),
        common::rev(0x53),
        &tool_scope,
        mneme_memory::EpisodeOptions {
            actor: "runner",
            episode_type: "attempt",
            occurred: mneme_core::ValidTime::always(),
            summary: "run deploy command",
            source: Some(mneme_core::Reference::local(
                common::rid(0x50),
                mneme_core::RecordKind::SourceRevision,
            )),
            related: &[],
        },
    );
    let outcome_ep = mneme_memory::build_episode(
        common::rid(0x54),
        common::rev(0x55),
        &tool_scope,
        mneme_memory::EpisodeOptions {
            actor: "runner",
            episode_type: "outcome",
            occurred: mneme_core::ValidTime::always(),
            summary: "deploy succeeded with exit 0",
            source: Some(mneme_core::Reference::local(
                common::rid(0x50),
                mneme_core::RecordKind::SourceRevision,
            )),
            related: &[mneme_core::Reference::local(
                common::rid(0x52),
                mneme_core::RecordKind::Episode,
            )],
        },
    );
    let tool_ev = mneme_memory::build_evidence(
        common::rid(0x56),
        common::rev(0x57),
        &tool_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x58),
            source: common::rid(0x50),
            source_revision: common::rev(0x51),
            span: Some(mneme_core::SourceSpan::new(0, 17).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[mneme_core::Reference::local(
                common::rid(0x54),
                mneme_core::RecordKind::Episode,
            )],
        },
    );
    let tool_assertion = mneme_memory::build_proposed_assertion(
        common::rid(0x58),
        common::rev(0x59),
        &tool_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "deploy-status",
            value: mneme_core::Value::string("succeeded"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "runner",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x56),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(
                tool_scope.clone(),
                AdmissionPolicy::PolicyAdmitted {
                    min_independent_roots: 0,
                    allow_deterministic_extractor: false,
                    allow_verified_tool_outcome: true,
                    policy_version: 3,
                },
            )
            .expect("set tool policy");
        let (_prop, report) = memory
            .commit_candidate_with_policy(
                common::batch_in(
                    &tool_scope,
                    "tool-proposal",
                    vec![attempt, outcome_ep, tool_ev, tool_assertion],
                    vec![],
                ),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0x58),
                    decision_id: common::rid(0x5a),
                    decision_revision: common::rev(0x5b),
                    assertion_revision: common::rev(0x5c),
                    actor: "tool-policy".to_owned(),
                    idempotency_key: "tool-admit".to_owned(),
                    expected_policy_version: 3,
                    rationale: None,
                },
            )
            .expect("tool outcome admitted");
        assert_eq!(
            report.outcome,
            ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 3 }
        );
        assert_eq!(
            report.matched_criteria,
            vec![mneme_memory::PolicyCriterion::VerifiedToolOutcome]
        );
    }

    // 2. Multi-root agreement in `workspace:working:synthesis` (min_independent_roots = 2).
    let multi_scope = working_workspace_scope("synthesis");
    commit_source_in(
        &mut workspace,
        &multi_scope,
        "root-1",
        common::rid(0x60),
        common::rev(0x61),
        b"independent source alpha confirms version 9",
    );
    commit_source_in(
        &mut workspace,
        &multi_scope,
        "root-2",
        common::rid(0x62),
        common::rev(0x63),
        b"independent source beta also confirms version 9",
    );
    let ev_one_root = mneme_memory::build_evidence(
        common::rid(0x64),
        common::rev(0x65),
        &multi_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x66),
            source: common::rid(0x60),
            source_revision: common::rev(0x61),
            span: Some(mneme_core::SourceSpan::new(0, 20).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let one_root_assertion = mneme_memory::build_proposed_assertion(
        common::rid(0x66),
        common::rev(0x67),
        &multi_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "release-version",
            value: mneme_core::Value::integer(9),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "synth",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x64),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );

    let ev_multi_1 = mneme_memory::build_evidence(
        common::rid(0x68),
        common::rev(0x69),
        &multi_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x6c),
            source: common::rid(0x60),
            source_revision: common::rev(0x61),
            span: Some(mneme_core::SourceSpan::new(0, 20).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let ev_multi_2 = mneme_memory::build_evidence(
        common::rid(0x6a),
        common::rev(0x6b),
        &multi_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x6c),
            source: common::rid(0x62),
            source_revision: common::rev(0x63),
            span: Some(mneme_core::SourceSpan::new(0, 20).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let two_root_assertion = mneme_memory::build_proposed_assertion(
        common::rid(0x6c),
        common::rev(0x6d),
        &multi_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "release-version",
            value: mneme_core::Value::integer(9),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "synth",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[
                mneme_core::Reference::local(common::rid(0x68), mneme_core::RecordKind::Evidence),
                mneme_core::Reference::local(common::rid(0x6a), mneme_core::RecordKind::Evidence),
            ],
            extraction: None,
            superseded_by: None,
        },
    );

    let mut memory = common::engine(&mut workspace);
    memory
        .set_scope_admission_policy(
            multi_scope.clone(),
            AdmissionPolicy::PolicyAdmitted {
                min_independent_roots: 2,
                allow_deterministic_extractor: false,
                allow_verified_tool_outcome: false,
                policy_version: 5,
            },
        )
        .expect("set multi-root policy");

    let (_p1, r1) = memory
        .commit_candidate_with_policy(
            common::batch_in(
                &multi_scope,
                "one-root-prop",
                vec![ev_one_root, one_root_assertion],
                vec![],
            ),
            mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0x66),
                decision_id: common::rid(0x6e),
                decision_revision: common::rev(0x6f),
                assertion_revision: common::rev(0x70),
                actor: "synth-policy".to_owned(),
                idempotency_key: "one-root-admit".to_owned(),
                expected_policy_version: 5,
                rationale: None,
            },
        )
        .expect("single root returns RequireHumanReview");
    assert_eq!(r1.outcome, ScopeAdmissionOutcome::RequireHumanReview);
    assert_eq!(r1.evidence.independent_root_count, 1);

    let (_p2, r2) = memory
        .commit_candidate_with_policy(
            common::batch_in(
                &multi_scope,
                "two-root-prop",
                vec![ev_multi_1, ev_multi_2, two_root_assertion],
                vec![],
            ),
            mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0x6c),
                decision_id: common::rid(0x71),
                decision_revision: common::rev(0x72),
                assertion_revision: common::rev(0x73),
                actor: "synth-policy".to_owned(),
                idempotency_key: "two-root-admit".to_owned(),
                expected_policy_version: 5,
                rationale: None,
            },
        )
        .expect("two independent roots admitted");
    assert_eq!(
        r2.outcome,
        ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 5 }
    );
    assert_eq!(r2.evidence.independent_root_count, 2);
    assert_eq!(
        r2.matched_criteria,
        vec![mneme_memory::PolicyCriterion::IndependentRoots]
    );
}

#[test]
fn conflicts_erasure_and_wrong_policy_version_block_admission() {
    let (_temp, mut workspace) = common::setup();
    let scope = agent_scope("guarded");
    commit_source_in(
        &mut workspace,
        &scope,
        "guarded-source",
        common::rid(0x80),
        common::rev(0x81),
        b"status=green vs status=red",
    );
    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 1,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: true,
        policy_version: 4,
    };

    // Propose and policy-admit `status = green`.
    let ev1 = mneme_memory::build_evidence(
        common::rid(0x82),
        common::rev(0x83),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x84),
            source: common::rid(0x80),
            source_revision: common::rev(0x81),
            span: Some(mneme_core::SourceSpan::new(0, 11).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut a1 = mneme_memory::build_proposed_assertion(
        common::rid(0x84),
        common::rev(0x85),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "health-status",
            value: mneme_core::Value::string("green"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "monitor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x82),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut a1, "health-probe/v1").expect("attach");
    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(scope.clone(), policy)
            .expect("policy");
        memory
            .commit(common::batch_in(&scope, "a1-prop", vec![ev1, a1], vec![]))
            .expect("commit a1");

        // Wrong policy version is refused.
        let version_err = memory
            .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0x84),
                decision_id: common::rid(0x86),
                decision_revision: common::rev(0x87),
                assertion_revision: common::rev(0x88),
                actor: "policy-bot".to_owned(),
                idempotency_key: "wrong-version".to_owned(),
                expected_policy_version: 99,
                rationale: None,
            })
            .expect_err("wrong policy version must be refused");
        assert!(version_err.to_string().contains("refused"));

        // Matching version succeeds.
        let ok = memory
            .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0x84),
                decision_id: common::rid(0x86),
                decision_revision: common::rev(0x87),
                assertion_revision: common::rev(0x88),
                actor: "policy-bot".to_owned(),
                idempotency_key: "right-version".to_owned(),
                expected_policy_version: 4,
                rationale: None,
            })
            .expect("admitted");
        assert_eq!(
            ok.outcome,
            ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 4 }
        );
    }

    // Conflicting claim `status = red` must NOT be policy-admitted.
    let ev2 = mneme_memory::build_evidence(
        common::rid(0x89),
        common::rev(0x8a),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x8b),
            source: common::rid(0x80),
            source_revision: common::rev(0x81),
            span: Some(mneme_core::SourceSpan::new(16, 25).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut a2 = mneme_memory::build_proposed_assertion(
        common::rid(0x8b),
        common::rev(0x8c),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "health-status",
            value: mneme_core::Value::string("red"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "monitor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x89),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut a2, "health-probe/v1").expect("attach");
    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(scope.clone(), policy)
            .expect("policy");
        let (_prop, conflict_report) = memory
            .commit_candidate_with_policy(
                common::batch_in(&scope, "a2-prop", vec![ev2, a2], vec![]),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0x8b),
                    decision_id: common::rid(0x8d),
                    decision_revision: common::rev(0x8e),
                    assertion_revision: common::rev(0x8f),
                    actor: "policy-bot".to_owned(),
                    idempotency_key: "a2-admit".to_owned(),
                    expected_policy_version: 4,
                    rationale: None,
                },
            )
            .expect("conflict yields RequireHumanReview");
        assert!(conflict_report.evidence.is_conflicted);
        assert_eq!(
            conflict_report.outcome,
            ScopeAdmissionOutcome::RequireHumanReview
        );
        assert!(conflict_report.commit.is_none());
    }

    // Candidate whose source is forgotten hits the erasure barrier -> refused.
    commit_source_in(
        &mut workspace,
        &scope,
        "erased-source",
        common::rid(0x90),
        common::rev(0x91),
        b"ephemeral secret observation",
    );
    let ev3 = mneme_memory::build_evidence(
        common::rid(0x92),
        common::rev(0x93),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x94),
            source: common::rid(0x90),
            source_revision: common::rev(0x91),
            span: Some(mneme_core::SourceSpan::new(0, 15).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut a3 = mneme_memory::build_proposed_assertion(
        common::rid(0x94),
        common::rev(0x95),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "secret-flag",
            value: mneme_core::Value::string("set"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "monitor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x92),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut a3, "probe/v1").expect("attach");
    common::engine(&mut workspace)
        .commit(common::batch_in(&scope, "a3-prop", vec![ev3, a3], vec![]))
        .expect("a3 proposal");
    suppress_target(
        &mut workspace,
        &scope,
        "forget-source",
        common::rid(0x90),
        "source-revision",
        mneme_store::SuppressionMode::Forgotten,
    );
    let mut memory = common::engine(&mut workspace);
    memory
        .set_scope_admission_policy(scope, policy)
        .expect("policy");
    let erasure_err = memory
        .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
            assertion: common::rid(0x94),
            decision_id: common::rid(0x96),
            decision_revision: common::rev(0x97),
            assertion_revision: common::rev(0x98),
            actor: "policy-bot".to_owned(),
            idempotency_key: "a3-admit-erased".to_owned(),
            expected_policy_version: 4,
            rationale: None,
        })
        .expect_err("erased source must refuse policy admission");
    assert!(erasure_err.to_string().contains("refused"));
}

#[test]
fn cross_tier_promotion_blocks_silent_escalation_and_allows_explicit_human_promotion() {
    let (_temp, mut workspace) = common::setup();
    let work_scope = agent_scope("planner");
    let canon_scope = common::scope();
    commit_source_in(
        &mut workspace,
        &work_scope,
        "work-source",
        common::rid(0xa0),
        common::rev(0xa1),
        b"verified benchmark latency=12ms",
    );
    let ev = mneme_memory::build_evidence(
        common::rid(0xa2),
        common::rev(0xa3),
        &work_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xa4),
            source: common::rid(0xa0),
            source_revision: common::rev(0xa1),
            span: Some(mneme_core::SourceSpan::new(0, 29).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut claim = mneme_memory::build_proposed_assertion(
        common::rid(0xa4),
        common::rev(0xa5),
        &work_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "latency-ms",
            value: mneme_core::Value::integer(12),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "bench-extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0xa2),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut claim, "bench-parser/v1").expect("attach");
    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(
                work_scope.clone(),
                AdmissionPolicy::PolicyAdmitted {
                    min_independent_roots: 0,
                    allow_deterministic_extractor: true,
                    allow_verified_tool_outcome: false,
                    policy_version: 1,
                },
            )
            .expect("policy");
        let (_p, rep) = memory
            .commit_candidate_with_policy(
                common::batch_in(&work_scope, "work-prop", vec![ev, claim], vec![]),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0xa4),
                    decision_id: common::rid(0xa6),
                    decision_revision: common::rev(0xa7),
                    assertion_revision: common::rev(0xa8),
                    actor: "policy-bot".to_owned(),
                    idempotency_key: "work-admit".to_owned(),
                    expected_policy_version: 1,
                    rationale: None,
                },
            )
            .expect("work admission");
        assert_eq!(
            rep.outcome,
            ScopeAdmissionOutcome::AdmitByPolicy { policy_version: 1 }
        );

        // Silent escalation into canonical `HumanGated` scope WITHOUT human decision is refused.
        let silent_err = memory
            .promote_claim_across_tiers(mneme_memory::CrossTierPromotionRequest {
                source_assertion: common::rid(0xa4),
                target_scope: canon_scope.clone(),
                target_assertion_id: common::rid(0xa9),
                target_assertion_revision: common::rev(0xaa),
                actor: "policy-bot".to_owned(),
                idempotency_key: "silent-escalation".to_owned(),
                human_decision: None,
            })
            .expect_err("silent escalation must be refused");
        assert!(silent_err.to_string().contains("explicit human decision"));
        assert!(
            memory
                .beliefs(&belief_view_for(canon_scope.clone()))
                .expect("canon beliefs")
                .is_empty()
        );

        // Explicit human promotion succeeds and records a non-policy human acceptance decision.
        memory
            .promote_claim_across_tiers(mneme_memory::CrossTierPromotionRequest {
                source_assertion: common::rid(0xa4),
                target_scope: canon_scope.clone(),
                target_assertion_id: common::rid(0xab),
                target_assertion_revision: common::rev(0xac),
                actor: "human-reviewer".to_owned(),
                idempotency_key: "explicit-human-promo".to_owned(),
                human_decision: Some(mneme_memory::HumanPromotionDecision {
                    decision_id: common::rid(0xad),
                    decision_revision: common::rev(0xae),
                    accepted_revision: common::rev(0xaf),
                    policy: "human-review/v1".to_owned(),
                    rationale: "reviewed benchmark output and promoted to canonical scope"
                        .to_owned(),
                }),
            })
            .expect("explicit human promotion succeeds");
        let canon_beliefs = memory
            .beliefs(&belief_view_for(canon_scope))
            .expect("canon beliefs");
        assert_eq!(canon_beliefs.len(), 1);
        assert_eq!(canon_beliefs[0].record_id(), common::rid(0xab));
        let explanation = memory
            .explain(common::rid(0xab), mneme_memory::Policy::default())
            .expect("explain promoted");
        assert_eq!(explanation.decisions.len(), 1);
        assert!(!explanation.decisions[0].is_policy_admitted());
        assert_eq!(explanation.decisions[0].actor, "human-reviewer");
    }
}

#[test]
fn policy_admitted_claims_are_fully_retractable_and_forgettable() {
    let (_temp, mut workspace) = common::setup();
    let scope = agent_scope("lifecycle");
    commit_source_in(
        &mut workspace,
        &scope,
        "lc-source-1",
        common::rid(0xb0),
        common::rev(0xb1),
        b"fact one from deterministic extractor",
    );
    commit_source_in(
        &mut workspace,
        &scope,
        "lc-source-2",
        common::rid(0xc0),
        common::rev(0xc1),
        b"fact two from deterministic extractor",
    );

    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 0,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: false,
        policy_version: 1,
    };

    // Claim 1: will be retracted.
    let ev1 = mneme_memory::build_evidence(
        common::rid(0xb2),
        common::rev(0xb3),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xb4),
            source: common::rid(0xb0),
            source_revision: common::rev(0xb1),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut c1 = mneme_memory::build_proposed_assertion(
        common::rid(0xb4),
        common::rev(0xb5),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "retractable-fact",
            value: mneme_core::Value::string("one"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0xb2),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut c1, "ext/v1").expect("attach");

    // Claim 2: its evidence will be forgotten.
    let ev2 = mneme_memory::build_evidence(
        common::rid(0xc2),
        common::rev(0xc3),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xc4),
            source: common::rid(0xc0),
            source_revision: common::rev(0xc1),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut c2 = mneme_memory::build_proposed_assertion(
        common::rid(0xc4),
        common::rev(0xc5),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "forgettable-fact",
            value: mneme_core::Value::string("two"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0xc2),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut c2, "ext/v1").expect("attach");

    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(scope.clone(), policy)
            .expect("policy");
        memory
            .commit_candidate_with_policy(
                common::batch_in(&scope, "c1-prop", vec![ev1, c1], vec![]),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0xb4),
                    decision_id: common::rid(0xb6),
                    decision_revision: common::rev(0xb7),
                    assertion_revision: common::rev(0xb8),
                    actor: "policy-bot".to_owned(),
                    idempotency_key: "c1-admit".to_owned(),
                    expected_policy_version: 1,
                    rationale: None,
                },
            )
            .expect("c1 admitted");
        memory
            .commit_candidate_with_policy(
                common::batch_in(&scope, "c2-prop", vec![ev2, c2], vec![]),
                mneme_memory::PolicyAdmissionRequest {
                    assertion: common::rid(0xc4),
                    decision_id: common::rid(0xc6),
                    decision_revision: common::rev(0xc7),
                    assertion_revision: common::rev(0xc8),
                    actor: "policy-bot".to_owned(),
                    idempotency_key: "c2-admit".to_owned(),
                    expected_policy_version: 1,
                    rationale: None,
                },
            )
            .expect("c2 admitted");
        assert_eq!(
            memory
                .beliefs(&belief_view_for(scope.clone()))
                .expect("two beliefs")
                .len(),
            2
        );

        // Retract claim 1 via standard DecisionKind::Retraction.
        let base = memory.view().expect("view").revision();
        let current_c1 = memory
            .view()
            .expect("view")
            .assertion(common::rid(0xb4))
            .expect("c1")
            .record;
        let retract_dec = mneme_memory::build_decision(
            common::rid(0xb9),
            common::rev(0xba),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Retraction,
                target: common::rid(0xb4),
                actor: "human-operator",
                policy: "retraction/v1",
                input_revision: base,
                outcome: "retracted",
                rationale: "policy-admitted claim retracted by operator",
                evidence: &[],
                related: &[],
            },
        );
        let retracted_c1 = mneme_memory::build_assertion_revision(
            &current_c1,
            common::rev(0xbb),
            mneme_core::Lifecycle::Retracted,
            mneme_core::Reference::local(common::rid(0xb9), mneme_core::RecordKind::Decision),
            None,
        );
        memory
            .commit_at_base(
                mneme_memory::Batch {
                    actor: "human-operator".to_owned(),
                    scope: scope.clone(),
                    idempotency_key: "retract-c1".to_owned(),
                    records: vec![retract_dec, retracted_c1],
                    source_blobs: Vec::new(),
                    publications: Vec::new(),
                },
                base,
            )
            .expect("retract c1");
        let after_retract = memory
            .beliefs(&belief_view_for(scope.clone()))
            .expect("after retract");
        assert_eq!(after_retract.len(), 1);
        assert_eq!(after_retract[0].record_id(), common::rid(0xc4));
    }

    // Forget claim 2's supporting source -> drops out of current_beliefs AND cannot be promoted!
    suppress_target(
        &mut workspace,
        &scope,
        "forget-c2-source",
        common::rid(0xc0),
        "source-revision",
        mneme_store::SuppressionMode::Forgotten,
    );
    let mut memory = common::engine(&mut workspace);
    assert!(
        memory
            .beliefs(&belief_view_for(scope))
            .expect("after forget")
            .is_empty()
    );
    let promo_err = memory
        .promote_claim_across_tiers(mneme_memory::CrossTierPromotionRequest {
            source_assertion: common::rid(0xc4),
            target_scope: common::scope(),
            target_assertion_id: common::rid(0xc9),
            target_assertion_revision: common::rev(0xca),
            actor: "human-reviewer".to_owned(),
            idempotency_key: "promote-forgotten".to_owned(),
            human_decision: Some(mneme_memory::HumanPromotionDecision {
                decision_id: common::rid(0xcb),
                decision_revision: common::rev(0xcc),
                accepted_revision: common::rev(0xcd),
                policy: "human-review/v1".to_owned(),
                rationale: "attempted promotion of forgotten source claim".to_owned(),
            }),
        })
        .expect_err("forgotten ancestry must refuse cross-tier promotion even with human decision");
    assert!(promo_err.to_string().contains("clean erasure"));
}

#[test]
fn transitive_erased_ancestry_blocks_policy_admission_and_cross_tier_promotion() {
    let (_temp, mut workspace) = common::setup();
    let scope = agent_scope("transitive-erasure");
    let canon_scope = common::scope();

    // S_clean (retained) and S_erased (will be forgotten).
    commit_source_in(
        &mut workspace,
        &scope,
        "s-clean",
        common::rid(0xd0),
        common::rev(0xd1),
        b"clean independent observation",
    );
    commit_source_in(
        &mut workspace,
        &scope,
        "s-erased",
        common::rid(0xd2),
        common::rev(0xd3),
        b"sensitive ephemeral source to be forgotten",
    );

    // Ancestor evidence E_old citing S_erased on an earlier assertion A_old.
    let e_old = mneme_memory::build_evidence(
        common::rid(0xd4),
        common::rev(0xd5),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xd6),
            source: common::rid(0xd2),
            source_revision: common::rev(0xd3),
            span: Some(mneme_core::SourceSpan::new(0, 15).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let a_old = mneme_memory::build_proposed_assertion(
        common::rid(0xd6),
        common::rev(0xd7),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "intermediate",
            value: mneme_core::Value::string("raw"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0xd4),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );

    // Candidate assertion A cites BOTH E1 (clean) AND E2 (whose ancestry includes E_old -> S_erased).
    let e1 = mneme_memory::build_evidence(
        common::rid(0xd8),
        common::rev(0xd9),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xdc),
            source: common::rid(0xd0),
            source_revision: common::rev(0xd1),
            span: Some(mneme_core::SourceSpan::new(0, 15).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let e2 = mneme_memory::build_evidence(
        common::rid(0xda),
        common::rev(0xdb),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xdc),
            source: common::rid(0xd0),
            source_revision: common::rev(0xd1),
            span: Some(mneme_core::SourceSpan::new(0, 15).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[mneme_core::Reference::local(
                common::rid(0xd4),
                mneme_core::RecordKind::Evidence,
            )],
        },
    );
    let mut candidate = mneme_memory::build_proposed_assertion(
        common::rid(0xdc),
        common::rev(0xdd),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "combined-fact",
            value: mneme_core::Value::string("derived"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[
                mneme_core::Reference::local(common::rid(0xd8), mneme_core::RecordKind::Evidence),
                mneme_core::Reference::local(common::rid(0xda), mneme_core::RecordKind::Evidence),
            ],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut candidate, "det/v1").expect("attach");

    common::engine(&mut workspace)
        .commit(common::batch_in(
            &scope,
            "transitive-setup",
            vec![e_old, a_old, e1, e2, candidate],
            Vec::new(),
        ))
        .expect("commit transitive setup");

    // Forget S_erased ONLY (E_old and E2 remain unsuppressed directly).
    suppress_target(
        &mut workspace,
        &scope,
        "forget-s-erased",
        common::rid(0xd2),
        "source-revision",
        mneme_store::SuppressionMode::Forgotten,
    );

    let mut memory = common::engine(&mut workspace);
    memory
        .set_scope_admission_policy(
            scope,
            AdmissionPolicy::PolicyAdmitted {
                min_independent_roots: 1,
                allow_deterministic_extractor: true,
                allow_verified_tool_outcome: true,
                policy_version: 1,
            },
        )
        .expect("set policy");

    // Both `admit_by_policy` and `promote_claim_across_tiers` MUST refuse!
    let admit_err = memory
        .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
            assertion: common::rid(0xdc),
            decision_id: common::rid(0xde),
            decision_revision: common::rev(0xdf),
            assertion_revision: common::rev(0xe0),
            actor: "policy-bot".to_owned(),
            idempotency_key: "admit-transitive-erased".to_owned(),
            expected_policy_version: 1,
            rationale: None,
        })
        .expect_err("transitive erased ancestor must block policy admission");
    assert!(admit_err.to_string().contains("refused"));

    let promo_err = memory
        .promote_claim_across_tiers(mneme_memory::CrossTierPromotionRequest {
            source_assertion: common::rid(0xdc),
            target_scope: canon_scope,
            target_assertion_id: common::rid(0xe1),
            target_assertion_revision: common::rev(0xe2),
            actor: "human-reviewer".to_owned(),
            idempotency_key: "promo-transitive-erased".to_owned(),
            human_decision: Some(mneme_memory::HumanPromotionDecision {
                decision_id: common::rid(0xe3),
                decision_revision: common::rev(0xe4),
                accepted_revision: common::rev(0xe5),
                policy: "human-review/v1".to_owned(),
                rationale: "human tried to promote over erased transitive ancestor".to_owned(),
            }),
        })
        .expect_err("transitive erased ancestor must block cross-tier promotion");
    assert!(promo_err.to_string().contains("clean erasure"));
}

#[test]
fn raw_commit_cannot_forge_policy_admitted_decisions_in_working_agent_scopes() {
    let (_temp, mut workspace) = common::setup();
    let scope = agent_scope("raw-forgery");
    commit_source_in(
        &mut workspace,
        &scope,
        "forgery-source",
        common::rid(0xe6),
        common::rev(0xe7),
        b"status=ok vs status=bad",
    );

    let ev = mneme_memory::build_evidence(
        common::rid(0xe8),
        common::rev(0xe9),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0xea),
            source: common::rid(0xe6),
            source_revision: common::rev(0xe7),
            span: Some(mneme_core::SourceSpan::new(0, 9).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut claim = mneme_memory::build_proposed_assertion(
        common::rid(0xea),
        common::rev(0xeb),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "forgery-pred",
            value: mneme_core::Value::string("ok"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0xe8),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut claim, "det/v1").expect("attach");
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &scope,
            "forgery-prop",
            vec![ev, claim],
            vec![],
        ))
        .expect("propose claim");

    // 1. Default HumanGatedOnly agent scope: raw commit with `policy-admitted = true` MUST fail.
    let base = workspace.current_revision().expect("base");
    let current = common::latest(&workspace, common::rid(0xea));
    let forged_unconfigured = mneme_memory::build_policy_decision(
        common::rid(0xec),
        common::rev(0xed),
        &scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: common::rid(0xea),
            actor: "test-author",
            policy: "scope-policy/v1",
            input_revision: base,
            outcome: "accepted",
            rationale: "forged on default HumanGatedOnly scope",
            evidence: &[],
            related: &[],
        },
        1,
        &[mneme_memory::PolicyCriterion::DeterministicExtractor],
    );
    let accepted = mneme_memory::build_assertion_revision(
        &current,
        common::rev(0xee),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(common::rid(0xec), mneme_core::RecordKind::Decision),
        None,
    );
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &scope,
            "forged-default-agent",
            vec![forged_unconfigured, accepted.clone()],
            Vec::new(),
        ))
        .expect_err("forged policy-admitted decision on HumanGatedOnly agent scope must fail");

    // 2. Duplicate criteria in `policy-criteria` MUST be rejected (m2).
    let policy = AdmissionPolicy::PolicyAdmitted {
        min_independent_roots: 0,
        allow_deterministic_extractor: true,
        allow_verified_tool_outcome: false,
        policy_version: 2,
    };
    {
        let mut memory = common::engine(&mut workspace);
        memory
            .set_scope_admission_policy(scope.clone(), policy)
            .expect("policy");
        let dup_decision = mneme_memory::build_policy_decision(
            common::rid(0xec),
            common::rev(0xed),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: common::rid(0xea),
                actor: "test-author",
                policy: "scope-policy/v2",
                input_revision: base,
                outcome: "accepted",
                rationale: "duplicate criteria",
                evidence: &[],
                related: &[],
            },
            2,
            &[
                mneme_memory::PolicyCriterion::DeterministicExtractor,
                mneme_memory::PolicyCriterion::DeterministicExtractor,
            ],
        );
        memory
            .commit(common::batch_in(
                &scope,
                "forged-dup-criteria",
                vec![dup_decision, accepted.clone()],
                Vec::new(),
            ))
            .expect_err("duplicate policy-criteria must be rejected");

        // 3. Declaring an unmatched criterion (VerifiedToolOutcome) MUST fail.
        let wrong_crit = mneme_memory::build_policy_decision(
            common::rid(0xec),
            common::rev(0xed),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: common::rid(0xea),
                actor: "test-author",
                policy: "scope-policy/v2",
                input_revision: base,
                outcome: "accepted",
                rationale: "forged criterion",
                evidence: &[],
                related: &[],
            },
            2,
            &[mneme_memory::PolicyCriterion::VerifiedToolOutcome],
        );
        memory
            .commit(common::batch_in(
                &scope,
                "forged-wrong-criterion",
                vec![wrong_crit, accepted],
                Vec::new(),
            ))
            .expect_err("unmatched criterion must be rejected");

        // 4. Forging `policy-admitted = true` on a Retraction decision MUST fail.
        let forged_retract = mneme_memory::build_policy_decision(
            common::rid(0xef),
            common::rev(0xf0),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Retraction,
                target: common::rid(0xea),
                actor: "test-author",
                policy: "scope-policy/v2",
                input_revision: base,
                outcome: "retracted",
                rationale: "forged policy retraction",
                evidence: &[],
                related: &[],
            },
            2,
            &[mneme_memory::PolicyCriterion::DeterministicExtractor],
        );
        let retracted = mneme_memory::build_assertion_revision(
            &current,
            common::rev(0xf1),
            mneme_core::Lifecycle::Retracted,
            mneme_core::Reference::local(common::rid(0xef), mneme_core::RecordKind::Decision),
            None,
        );
        memory
            .commit(common::batch_in(
                &scope,
                "forged-retract-policy",
                vec![forged_retract, retracted],
                Vec::new(),
            ))
            .expect_err("policy-admitted on Retraction decision must fail");

        // 5. Legitimate policy admission succeeds, then a conflicting claim cannot forge via raw commit.
        memory
            .admit_by_policy(mneme_memory::PolicyAdmissionRequest {
                assertion: common::rid(0xea),
                decision_id: common::rid(0xec),
                decision_revision: common::rev(0xed),
                assertion_revision: common::rev(0xee),
                actor: "policy-bot".to_owned(),
                idempotency_key: "legit-admit".to_owned(),
                expected_policy_version: 2,
                rationale: None,
            })
            .expect("legit admit");

        let ev_rival = mneme_memory::build_evidence(
            common::rid(0xf2),
            common::rev(0xf3),
            &scope,
            mneme_memory::EvidenceOptions {
                assertion: common::rid(0xf4),
                source: common::rid(0xe6),
                source_revision: common::rev(0xe7),
                span: Some(mneme_core::SourceSpan::new(13, 22).expect("span")),
                anchor: None,
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::Observation,
                ancestry: &[],
            },
        );
        let mut rival = mneme_memory::build_proposed_assertion(
            common::rid(0xf4),
            common::rev(0xf5),
            &scope,
            mneme_memory::ProposedAssertionOptions {
                subject: mneme_core::fixtures::entity_id(),
                predicate: "forgery-pred",
                value: mneme_core::Value::string("bad"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::Observation,
                asserted_by: "extractor",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    common::rid(0xf2),
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        mneme_memory::attach_deterministic_extractor(&mut rival, "det/v1").expect("attach");
        memory
            .commit(common::batch_in(
                &scope,
                "rival-prop",
                vec![ev_rival, rival],
                Vec::new(),
            ))
            .expect("rival prop");

        let rival_base = memory.view().expect("view").revision();
        let rival_cur = memory
            .view()
            .expect("view")
            .assertion(common::rid(0xf4))
            .expect("rival")
            .record;
        let forged_conflicted = mneme_memory::build_policy_decision(
            common::rid(0xf6),
            common::rev(0xf7),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: common::rid(0xf4),
                actor: "test-author",
                policy: "scope-policy/v2",
                input_revision: rival_base,
                outcome: "accepted",
                rationale: "forged over conflict",
                evidence: &[],
                related: &[],
            },
            2,
            &[mneme_memory::PolicyCriterion::DeterministicExtractor],
        );
        let rival_accepted = mneme_memory::build_assertion_revision(
            &rival_cur,
            common::rev(0xf8),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(common::rid(0xf6), mneme_core::RecordKind::Decision),
            None,
        );
        memory
            .commit(common::batch_in(
                &scope,
                "forged-conflicted-raw",
                vec![forged_conflicted, rival_accepted],
                Vec::new(),
            ))
            .expect_err("forged policy-admitted decision on conflicted assertion must fail");
    }

    // 6. Erasure-dirty assertion cannot forge `policy-admitted = true` via raw commit.
    commit_source_in(
        &mut workspace,
        &scope,
        "dirty-raw-src",
        common::rid(0x03),
        common::rev(0x04),
        b"dirty raw observation",
    );
    let dirty_ev = mneme_memory::build_evidence(
        common::rid(0x05),
        common::rev(0x06),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x07),
            source: common::rid(0x03),
            source_revision: common::rev(0x04),
            span: Some(mneme_core::SourceSpan::new(0, 9).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let mut dirty_claim = mneme_memory::build_proposed_assertion(
        common::rid(0x07),
        common::rev(0x08),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "dirty-raw-pred",
            value: mneme_core::Value::string("x"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "extractor",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x05),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::attach_deterministic_extractor(&mut dirty_claim, "det/v1").expect("attach");
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &scope,
            "dirty-raw-prop",
            vec![dirty_ev, dirty_claim],
            Vec::new(),
        ))
        .expect("dirty prop");
    suppress_target(
        &mut workspace,
        &scope,
        "forget-dirty-raw-src",
        common::rid(0x03),
        "source-revision",
        mneme_store::SuppressionMode::Forgotten,
    );
    let dirty_base = workspace.current_revision().expect("dirty base");
    let dirty_cur = common::latest(&workspace, common::rid(0x07));
    let forged_dirty = mneme_memory::build_policy_decision(
        common::rid(0x09),
        common::rev(0x0a),
        &scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: common::rid(0x07),
            actor: "test-author",
            policy: "scope-policy/v2",
            input_revision: dirty_base,
            outcome: "accepted",
            rationale: "forged over erased source",
            evidence: &[],
            related: &[],
        },
        2,
        &[mneme_memory::PolicyCriterion::DeterministicExtractor],
    );
    let dirty_accepted = mneme_memory::build_assertion_revision(
        &dirty_cur,
        common::rev(0x0b),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(common::rid(0x09), mneme_core::RecordKind::Decision),
        None,
    );
    let mut memory = common::engine(&mut workspace);
    memory
        .set_scope_admission_policy(scope.clone(), policy)
        .expect("policy");
    memory
        .commit(common::batch_in(
            &scope,
            "forged-dirty-raw",
            vec![forged_dirty, dirty_accepted],
            Vec::new(),
        ))
        .expect_err("forged policy-admitted decision on erasure-dirty assertion must fail");
}

#[test]
fn in_place_cross_scope_move_refuses_assertion_with_erased_evidence_and_prevalidates_promotion() {
    let (_temp, mut workspace) = common::setup();
    let hyp_scope = common::hypothesis_scope("erased-move");
    let canon_scope = common::scope();

    // Create a hypothesis assertion citing a source in `hyp_scope`, then forget the source.
    commit_source_in(
        &mut workspace,
        &hyp_scope,
        "hyp-src",
        common::rid(0x12),
        common::rev(0x13),
        b"hypothesis source to be erased",
    );
    let hyp_ev = mneme_memory::build_evidence(
        common::rid(0x14),
        common::rev(0x15),
        &hyp_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x16),
            source: common::rid(0x12),
            source_revision: common::rev(0x13),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let hyp_assertion = mneme_memory::build_proposed_assertion(
        common::rid(0x16),
        common::rev(0x17),
        &hyp_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "hyp-pred",
            value: mneme_core::Value::string("val"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "planner",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x14),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &hyp_scope,
            "hyp-prop",
            vec![hyp_ev, hyp_assertion],
            Vec::new(),
        ))
        .expect("hyp prop");

    // Forget the hypothesis source ONLY (the assertion record itself is NOT directly suppressed).
    suppress_target(
        &mut workspace,
        &hyp_scope,
        "forget-hyp-src",
        common::rid(0x12),
        "source-revision",
        mneme_store::SuppressionMode::Forgotten,
    );

    // Attempting an in-place cross-scope move (`Hypothesis -> Project`) MUST be refused by M1!
    let base = workspace.current_revision().expect("base");
    let prior = common::latest(&workspace, common::rid(0x16));
    let decision = mneme_memory::build_decision(
        common::rid(0x18),
        common::rev(0x19),
        &canon_scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: common::rid(0x16),
            actor: "test-author",
            policy: "human-review/v1",
            input_revision: base,
            outcome: "accepted",
            rationale: "attempted in-place move over erased source",
            evidence: &[],
            related: &[],
        },
    );
    let mut moved = mneme_memory::build_assertion_revision(
        &prior,
        common::rev(0x1a),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(common::rid(0x18), mneme_core::RecordKind::Decision),
        None,
    );
    moved.scope = canon_scope.clone();
    let move_err = common::engine(&mut workspace)
        .commit(common::batch_in(
            &canon_scope,
            "erased-in-place-move",
            vec![decision, moved],
            Vec::new(),
        ))
        .expect_err("in-place cross-scope move over erased evidence must be refused");
    assert!(move_err.to_string().contains("clean erasure"));

    // m3: pre-validation in `promote_claim_across_tiers` prevents orphan `:propose` writes
    // when `human_decision` has colliding record id or empty actor.
    let work_scope = agent_scope("preval");
    commit_source_in(
        &mut workspace,
        &work_scope,
        "preval-src",
        common::rid(0x23),
        common::rev(0x24),
        b"clean working claim",
    );
    let pv_ev = mneme_memory::build_evidence(
        common::rid(0x25),
        common::rev(0x26),
        &work_scope,
        mneme_memory::EvidenceOptions {
            assertion: common::rid(0x27),
            source: common::rid(0x23),
            source_revision: common::rev(0x24),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::Observation,
            ancestry: &[],
        },
    );
    let pv_claim = mneme_memory::build_proposed_assertion(
        common::rid(0x27),
        common::rev(0x28),
        &work_scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "preval-pred",
            value: mneme_core::Value::string("ok"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::Observation,
            asserted_by: "agent",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                common::rid(0x25),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &work_scope,
            "preval-prop",
            vec![pv_ev, pv_claim],
            Vec::new(),
        ))
        .expect("preval prop");

    let before_rev = workspace.current_revision().expect("before rev");
    let mut memory = common::engine(&mut workspace);
    memory
        .promote_claim_across_tiers(mneme_memory::CrossTierPromotionRequest {
            source_assertion: common::rid(0x27),
            target_scope: canon_scope,
            target_assertion_id: common::rid(0x29),
            target_assertion_revision: common::rev(0x2a),
            actor: "human".to_owned(),
            idempotency_key: "colliding-decision-id".to_owned(),
            human_decision: Some(mneme_memory::HumanPromotionDecision {
                decision_id: common::rid(0x29), // collides with target_assertion_id!
                decision_revision: common::rev(0x2b),
                accepted_revision: common::rev(0x2c),
                policy: "human-review/v1".to_owned(),
                rationale: "should fail before writing proposal".to_owned(),
            }),
        })
        .expect_err("colliding decision_id must fail before committing :propose");
    assert_eq!(
        memory.view().expect("view").revision(),
        before_rev,
        "workspace revision must not advance on pre-validation failure"
    );
}

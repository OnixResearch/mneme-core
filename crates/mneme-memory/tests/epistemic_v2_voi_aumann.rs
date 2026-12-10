//! End-to-end tests for Wave 16 Epistemic Cairns #5 (VOI & Epistemic Debt)
//! and #7 (Executable Aumann Disagreement Decomposition).
#![allow(unknown_lints, no_unwrap)] // test assertions panic on failure
#![allow(clippy::unwrap_used, clippy::expect_used)] // test assertions panic on failure

const BASE_SOURCE_ID: mneme_core::RecordId = mneme_core::RecordId::from_bytes([0x02; 16]);
const BASE_SOURCE_REV: mneme_core::RevisionId = mneme_core::RevisionId::from_bytes([0x52; 16]);

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

fn engine(workspace: &mut mneme_store::Workspace) -> mneme_memory::Engine<'_> {
    mneme_memory::Engine::new(workspace, mneme_memory::Access::Operator)
}

fn batch(
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    sources: Vec<mneme_store::SourceBlobDraft>,
) -> mneme_memory::Batch {
    mneme_memory::Batch {
        actor: "test-author".to_owned(),
        scope: scope(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs: sources,
        publications: Vec::new(),
    }
}

fn setup() -> (tempfile::TempDir, mneme_store::Workspace) {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create");
    let ent = mneme_core::fixtures::entity();
    let ent_draft = mneme_store::RecordDraft {
        schema_version: ent.schema_version,
        kind: ent.kind,
        record_id: ent.record_id,
        revision_id: ent.revision_id,
        predecessor: ent.predecessor,
        scope: ent.scope,
        payload: ent.payload,
    };
    let (source, blob) = mneme_memory::build_source(
        BASE_SOURCE_ID,
        BASE_SOURCE_REV,
        &scope(),
        mneme_memory::SourceOptions {
            bytes: mneme_core::fixtures::SOURCE_TEXT.as_bytes(),
            media_type: "text/asciidoc",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("project.adoc"),
        },
    )
    .expect("source");
    {
        let mut memory = engine(&mut workspace);
        memory
            .commit(batch("init", vec![ent_draft, source], vec![blob]))
            .expect("init commit");
    }
    (temp, workspace)
}

fn latest(
    workspace: &mneme_store::Workspace,
    record: mneme_core::RecordId,
) -> mneme_core::RecordEnvelope {
    workspace
        .record_revisions(record)
        .expect("history")
        .last()
        .cloned()
        .expect("revision")
}

fn commit_source(
    workspace: &mut mneme_store::Workspace,
    key: &str,
    source_id: mneme_core::RecordId,
    source_rev: mneme_core::RevisionId,
    body: &[u8],
) {
    let (source, blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        &scope(),
        mneme_memory::SourceOptions {
            bytes: body,
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("note.txt"),
        },
    )
    .expect("build source");
    let mut memory = engine(workspace);
    memory
        .commit(batch(key, vec![source], vec![blob]))
        .expect("commit source");
}

fn accept(
    workspace: &mut mneme_store::Workspace,
    key: &str,
    assertion: mneme_core::RecordId,
    decision_id: mneme_core::RecordId,
    decision_rev: mneme_core::RevisionId,
    assertion_rev: mneme_core::RevisionId,
) {
    let base = workspace.current_revision().expect("base");
    let current = latest(workspace, assertion);
    let decision = mneme_memory::build_decision(
        decision_id,
        decision_rev,
        &scope(),
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: assertion,
            actor: "test-author",
            policy: "test-policy/v1",
            input_revision: base,
            outcome: "accepted",
            rationale: "test acceptance",
            evidence: &[],
            related: &[],
        },
    );
    let revision = mneme_memory::build_assertion_revision(
        &current,
        assertion_rev,
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
        None,
    );
    let mut memory = engine(workspace);
    memory
        .commit(batch(key, vec![decision, revision], Vec::new()))
        .expect("accept commit");
}

fn propose_assertion_with_sources(
    workspace: &mut mneme_store::Workspace,
    key: &str,
    assertion_id: mneme_core::RecordId,
    assertion_rev: mneme_core::RevisionId,
    predicate: &str,
    value: &str,
    sources: &[(
        mneme_core::RecordId,
        mneme_core::RevisionId,
        mneme_core::RecordId,
        mneme_core::RevisionId,
    )],
) {
    let mut records = Vec::new();
    let mut evidence_refs = Vec::new();
    for &(ev_id, ev_rev, src_id, src_rev) in sources {
        evidence_refs.push(mneme_core::Reference::local(
            ev_id,
            mneme_core::RecordKind::Evidence,
        ));
        records.push(mneme_memory::build_evidence(
            ev_id,
            ev_rev,
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: src_id,
                source_revision: src_rev,
                span: None,
                anchor: Some("claim"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        ));
    }
    let assertion = mneme_memory::build_proposed_assertion(
        assertion_id,
        assertion_rev,
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate,
            value: mneme_core::Value::String(value.to_owned()),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "test-author",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &evidence_refs,
            extraction: None,
            superseded_by: None,
        },
    );
    records.insert(0, assertion);
    let mut memory = engine(workspace);
    memory
        .commit(batch(key, records, Vec::new()))
        .expect("propose assertion");
}

fn add_derivation(
    workspace: &mut mneme_store::Workspace,
    key: &str,
    deriv_id: mneme_core::RecordId,
    deriv_rev: mneme_core::RevisionId,
    conclusion: mneme_core::RecordId,
    premises: &[mneme_core::RecordId],
) {
    let premise_refs: Vec<mneme_core::Reference> = premises
        .iter()
        .map(|&id| mneme_core::Reference::local(id, mneme_core::RecordKind::Assertion))
        .collect();
    let deriv = mneme_memory::build_derivation(
        deriv_id,
        deriv_rev,
        &scope(),
        mneme_memory::DerivationOptions {
            conclusion,
            premises: &premise_refs,
            rule_id: "entails/v1",
            rule_version: 1,
            completeness: "complete",
            evaluation_revision: workspace.current_revision().expect("rev"),
        },
    );
    let mut memory = engine(workspace);
    memory
        .commit(batch(key, vec![deriv], Vec::new()))
        .expect("derivation commit");
}

fn suppress_record(
    workspace: &mut mneme_store::Workspace,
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
            actor: "test-author".to_owned(),
            scope: scope(),
            idempotency_key: key.to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: key.to_owned(),
                operation_kind: "suppress".to_owned(),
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
        .expect("suppress commit");
}

#[test]
fn epistemic_debt_ranks_spof_hard_core_above_protective_belt_and_leaf() {
    let (_tmp, mut ws) = setup();

    // Independent sources for corroborating the protective belt and leaf.
    commit_source(&mut ws, "s1", rid(0x11), rev(0x11), b"source-one-alpha");
    commit_source(&mut ws, "s2", rid(0x12), rev(0x12), b"source-two-beta");
    commit_source(&mut ws, "s3", rid(0x13), rev(0x13), b"source-three-gamma");

    // HardCore assumption: single point of failure (1 source), supports Belt -> Leaf1 & Leaf2.
    let hard_core = rid(0x20);
    let belt = rid(0x21);
    let leaf_one = rid(0x22);
    let leaf_two = rid(0x23);

    propose_assertion_with_sources(
        &mut ws,
        "p-hc",
        hard_core,
        rev(0x20),
        "core-axiom",
        "holds",
        &[(rid(0x30), rev(0x30), BASE_SOURCE_ID, BASE_SOURCE_REV)],
    );
    accept(&mut ws, "a-hc", hard_core, rid(0x40), rev(0x40), rev(0x41));

    // ProtectiveBelt: derived from hard_core, well-corroborated by 3 independent sources,
    // and supports leaf_one and leaf_two.
    propose_assertion_with_sources(
        &mut ws,
        "p-belt",
        belt,
        rev(0x21),
        "aux-model",
        "calibrated",
        &[
            (rid(0x31), rev(0x31), rid(0x11), rev(0x11)),
            (rid(0x32), rev(0x32), rid(0x12), rev(0x12)),
            (rid(0x33), rev(0x33), rid(0x13), rev(0x13)),
        ],
    );
    accept(&mut ws, "a-belt", belt, rid(0x42), rev(0x42), rev(0x43));
    add_derivation(
        &mut ws,
        "d-hc-belt",
        rid(0x50),
        rev(0x50),
        belt,
        &[hard_core],
    );

    // Leaves derived from belt.
    propose_assertion_with_sources(
        &mut ws,
        "p-leaf1",
        leaf_one,
        rev(0x22),
        "prediction-1",
        "ok",
        &[(rid(0x34), rev(0x34), rid(0x11), rev(0x11))],
    );
    accept(
        &mut ws,
        "a-leaf1",
        leaf_one,
        rid(0x44),
        rev(0x44),
        rev(0x45),
    );
    add_derivation(
        &mut ws,
        "d-belt-l1",
        rid(0x51),
        rev(0x51),
        leaf_one,
        &[belt],
    );

    propose_assertion_with_sources(
        &mut ws,
        "p-leaf2",
        leaf_two,
        rev(0x23),
        "prediction-2",
        "ok",
        &[(rid(0x35), rev(0x35), rid(0x12), rev(0x12))],
    );
    accept(
        &mut ws,
        "a-leaf2",
        leaf_two,
        rid(0x46),
        rev(0x46),
        rev(0x47),
    );
    add_derivation(
        &mut ws,
        "d-belt-l2",
        rid(0x53),
        rev(0x53),
        leaf_two,
        &[belt],
    );

    let view = engine(&mut ws).view().expect("view");
    let no_drift = std::collections::BTreeSet::new();
    let debt = mneme_memory::compute_epistemic_debt(&view, &no_drift);

    assert_eq!(debt.len(), 4);
    assert_eq!(debt[0].record_id, hard_core);
    assert_eq!(debt[0].role, mneme_memory::AssumptionRole::HardCore);
    assert_eq!(debt[0].downstream_blast_radius, 3);
    assert_eq!(debt[0].independent_support_roots, 1);

    let belt_item = debt
        .iter()
        .find(|item| item.record_id == belt)
        .expect("belt");
    assert_eq!(belt_item.role, mneme_memory::AssumptionRole::ProtectiveBelt);
    assert_eq!(belt_item.downstream_blast_radius, 2);
    assert_eq!(belt_item.independent_support_roots, 3);
    assert!(debt[0].fragility_score > belt_item.fragility_score);

    let leaf_item = debt
        .iter()
        .find(|item| item.record_id == leaf_one)
        .expect("leaf");
    assert_eq!(leaf_item.role, mneme_memory::AssumptionRole::Leaf);
    assert_eq!(leaf_item.downstream_blast_radius, 0);
    assert!(belt_item.fragility_score > leaf_item.fragility_score);

    // Marking belt as drifted strictly increases its fragility_score.
    let drifted = std::collections::BTreeSet::from([belt]);
    let debt_drifted = mneme_memory::compute_epistemic_debt(&view, &drifted);
    let belt_drifted = debt_drifted
        .iter()
        .find(|item| item.record_id == belt)
        .expect("belt drifted");
    assert!(belt_drifted.is_regime_drifted);
    assert!(belt_drifted.fragility_score > belt_item.fragility_score);
}

#[test]
fn crucial_experiment_voi_ranks_cheap_hard_core_falsifier_above_expensive_leaf() {
    let (_tmp, mut ws) = setup();

    let hard_core = rid(0x60);
    let mid = rid(0x61);
    let leaf = rid(0x62);

    propose_assertion_with_sources(
        &mut ws,
        "p-hc",
        hard_core,
        rev(0x60),
        "axiom",
        "true",
        &[(rid(0x70), rev(0x70), BASE_SOURCE_ID, BASE_SOURCE_REV)],
    );
    accept(&mut ws, "a-hc", hard_core, rid(0x80), rev(0x80), rev(0x81));

    propose_assertion_with_sources(&mut ws, "p-mid", mid, rev(0x61), "lemma", "true", &[]);
    accept(&mut ws, "a-mid", mid, rid(0x82), rev(0x82), rev(0x83));
    add_derivation(&mut ws, "d1", rid(0x90), rev(0x90), mid, &[hard_core]);

    propose_assertion_with_sources(&mut ws, "p-leaf", leaf, rev(0x62), "corollary", "true", &[]);
    accept(&mut ws, "a-leaf", leaf, rid(0x84), rev(0x84), rev(0x85));
    add_derivation(&mut ws, "d2", rid(0x91), rev(0x91), leaf, &[mid]);

    let view = engine(&mut ws).view().expect("view");
    let no_drift = std::collections::BTreeSet::new();

    let candidates = vec![
        mneme_memory::CandidateExperiment {
            experiment_id: "exp-expensive-leaf".to_owned(),
            target_records: vec![leaf],
            oracle_kind: "bench".to_owned(),
            cost_units: 10,
            expected_uncertainty_reduction_milli: 500,
            expected_conflict_reduction_milli: 0,
        },
        mneme_memory::CandidateExperiment {
            experiment_id: "exp-cheap-hard-core".to_owned(),
            target_records: vec![hard_core],
            oracle_kind: "falsifier".to_owned(),
            cost_units: 2,
            expected_uncertainty_reduction_milli: 400,
            expected_conflict_reduction_milli: 200,
        },
        mneme_memory::CandidateExperiment {
            experiment_id: "exp-mid-lemma".to_owned(),
            target_records: vec![mid],
            oracle_kind: "probe".to_owned(),
            cost_units: 3,
            expected_uncertainty_reduction_milli: 300,
            expected_conflict_reduction_milli: 0,
        },
    ];

    let ranked = mneme_memory::plan_crucial_experiments(&view, &no_drift, &candidates);
    assert_eq!(ranked.len(), 3);

    // Hard-core falsifier: (400 + 200) * (2 + 1) / 2 = 1800 / 2 = 900/1.
    assert_eq!(ranked[0].experiment_id, "exp-cheap-hard-core");
    assert!(ranked[0].resolves_hard_core);
    assert_eq!(ranked[0].impacted_downstream_count, 2);
    assert_eq!(ranked[0].voi_num, 900);
    assert_eq!(ranked[0].voi_denom, 1);

    // Mid lemma: 300 * (1 + 1) / 3 = 600 / 3 = 200/1.
    assert_eq!(ranked[1].experiment_id, "exp-mid-lemma");
    assert!(!ranked[1].resolves_hard_core);
    assert_eq!(ranked[1].impacted_downstream_count, 1);
    assert_eq!(ranked[1].voi_num, 200);
    assert_eq!(ranked[1].voi_denom, 1);

    // Expensive leaf: 500 * (0 + 1) / 10 = 50/1.
    assert_eq!(ranked[2].experiment_id, "exp-expensive-leaf");
    assert!(!ranked[2].resolves_hard_core);
    assert_eq!(ranked[2].impacted_downstream_count, 0);
    assert_eq!(ranked[2].voi_num, 50);
    assert_eq!(ranked[2].voi_denom, 1);

    // Verify exact rational ordering helper (zero floats).
    assert_eq!(
        mneme_memory::compare_rationals(2, 3, 3, 4),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        mneme_memory::compare_rationals(2, 4, 1, 2),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        mneme_memory::compare_rationals(u128::MAX, 3, u128::MAX, 2),
        std::cmp::Ordering::Less
    );
}

#[test]
fn aumann_decomposition_informational_resolvable_supporting_and_falsifying() {
    let (_tmp_a, mut ws_a) = setup();
    let (_tmp_b, mut ws_b) = setup();

    let claim = rid(0xA0);
    // Peer A has the assertion with NO evidence (vacuous).
    propose_assertion_with_sources(&mut ws_a, "p-a", claim, rev(0xA0), "metric", "fast", &[]);

    // Peer B has the same assertion PLUS a supporting source.
    commit_source(&mut ws_b, "sb1", rid(0xA1), rev(0xA1), b"peer-b-evidence");
    let ev_b = rid(0xA2);
    propose_assertion_with_sources(
        &mut ws_b,
        "p-b",
        claim,
        rev(0xA0),
        "metric",
        "fast",
        &[(ev_b, rev(0xA2), rid(0xA1), rev(0xA1))],
    );

    let view_a = engine(&mut ws_a).view().expect("view a");
    let view_b = engine(&mut ws_b).view().expect("view b");

    let report = mneme_memory::decompose_disagreement(&view_a, &view_b, claim).expect("decompose");
    assert_eq!(report.assertion_id, claim);
    assert!(report.evidence_only_in_a.is_empty());
    assert_eq!(report.evidence_only_in_b, vec![ev_b]);
    assert!(report.shared_evidence.is_empty());

    assert!(matches!(
        report.classification,
        mneme_memory::DisagreementKind::InformationalResolvable { .. }
    ));
    if let mneme_memory::DisagreementKind::InformationalResolvable {
        missing_for_a,
        missing_for_b,
        pooled_stance,
        pooled_opinion,
    } = report.classification
    {
        assert_eq!(missing_for_a, vec![ev_b]);
        assert!(missing_for_b.is_empty());
        assert_eq!(pooled_stance, "supported");
        assert!(pooled_opinion.b_num > 0);
        assert_eq!(pooled_opinion.d_num, 0);
    }

    // Now test explicit ASPIC+ falsifying defeat in Peer B that Peer A lacks.
    let (_tmp_a2, mut ws_a2) = setup();
    let (_tmp_b2, mut ws_b2) = setup();

    let claim2 = rid(0xA5);
    let shared_ev = rid(0xA6);
    propose_assertion_with_sources(
        &mut ws_a2,
        "p-a2",
        claim2,
        rev(0xA5),
        "theorem",
        "valid",
        &[(shared_ev, rev(0xA6), BASE_SOURCE_ID, BASE_SOURCE_REV)],
    );
    propose_assertion_with_sources(
        &mut ws_b2,
        "p-b2",
        claim2,
        rev(0xA5),
        "theorem",
        "valid",
        &[(shared_ev, rev(0xA6), BASE_SOURCE_ID, BASE_SOURCE_REV)],
    );

    // Peer B adds an explicit falsifier (defeat).
    commit_source(&mut ws_b2, "sb-f", rid(0xA7), rev(0xA7), b"counterexample");
    let defeat_ev = rid(0xA8);
    let defeat_draft = mneme_memory::build_explicit_defeat(
        defeat_ev,
        rev(0xA8),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: claim2,
            source: rid(0xA7),
            source_revision: rev(0xA7),
            span: None,
            anchor: Some("counterexample"),
            relation: mneme_memory::SupportRelation::Challenges,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    engine(&mut ws_b2)
        .commit(batch("defeat-b", vec![defeat_draft], Vec::new()))
        .expect("commit defeat");

    let view_a2 = engine(&mut ws_a2).view().expect("view a2");
    let view_b2 = engine(&mut ws_b2).view().expect("view b2");
    let report2 =
        mneme_memory::decompose_disagreement(&view_a2, &view_b2, claim2).expect("decompose 2");
    assert!(matches!(
        report2.classification,
        mneme_memory::DisagreementKind::InformationalResolvable { .. }
    ));
    if let mneme_memory::DisagreementKind::InformationalResolvable {
        missing_for_a,
        missing_for_b,
        pooled_stance,
        ..
    } = report2.classification
    {
        assert_eq!(missing_for_a, vec![defeat_ev]);
        assert!(missing_for_b.is_empty());
        assert_eq!(pooled_stance, "defeated");
    }
}

#[test]
fn aumann_decomposition_axiomatic_irreducible_and_regime_divergent() {
    let (_tmp_a, mut ws_a) = setup();
    let (_tmp_b, mut ws_b) = setup();

    let claim = rid(0xB0);
    let sup_ev = rid(0xB1);
    let chal_src = rid(0xB2);
    let chal_ev = rid(0xB3);

    for (ws, prefix) in [(&mut ws_a, "a"), (&mut ws_b, "b")] {
        commit_source(ws, &format!("{prefix}-s"), chal_src, rev(0xB2), b"rebuttal");
        propose_assertion_with_sources(
            ws,
            &format!("{prefix}-p"),
            claim,
            rev(0xB0),
            "hypothesis",
            "x=1",
            &[(sup_ev, rev(0xB1), BASE_SOURCE_ID, BASE_SOURCE_REV)],
        );
        let challenge = mneme_memory::build_evidence(
            chal_ev,
            rev(0xB3),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion: claim,
                source: chal_src,
                source_revision: rev(0xB2),
                span: None,
                anchor: Some("rebuttal"),
                relation: mneme_memory::SupportRelation::Challenges,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        engine(ws)
            .commit(batch(&format!("{prefix}-c"), vec![challenge], Vec::new()))
            .expect("commit challenge");
    }

    let view_a = engine(&mut ws_a).view().expect("view a");
    let view_b = engine(&mut ws_b).view().expect("view b");

    // Identical pooled evidence with contradictory sources -> AxiomaticIrreducible.
    let report = mneme_memory::decompose_disagreement(&view_a, &view_b, claim).expect("decompose");
    assert!(report.evidence_only_in_a.is_empty());
    assert!(report.evidence_only_in_b.is_empty());
    assert_eq!(report.shared_evidence.len(), 2);
    assert!(matches!(
        report.classification,
        mneme_memory::DisagreementKind::AxiomaticIrreducible { .. }
    ));
    if let mneme_memory::DisagreementKind::AxiomaticIrreducible {
        shared_evidence_roots,
        pooled_conflict_milli,
        ..
    } = report.classification
    {
        assert!(!shared_evidence_roots.is_empty());
        assert!(pooled_conflict_milli > 0);
    }

    // Distinct regimes -> RegimeDivergent.
    let regime_report = mneme_memory::decompose_disagreement_with_regimes(
        &view_a,
        &view_b,
        claim,
        Some("regime-low-temp"),
        Some("regime-high-temp"),
    )
    .expect("decompose regimes");
    assert_eq!(
        regime_report.classification,
        mneme_memory::DisagreementKind::RegimeDivergent {
            regime_a: "regime-low-temp".to_owned(),
            regime_b: "regime-high-temp".to_owned(),
        }
    );
}

#[test]
fn aumann_decomposition_respects_erasure_and_suppression_barriers() {
    let (_tmp_a, mut ws_a) = setup();
    let (_tmp_b, mut ws_b) = setup();

    let claim = rid(0xC0);
    let secret_src = rid(0xC1);
    let secret_ev = rid(0xC2);

    // Both peers initially have secret_ev, then Peer A forgets/erases secret_ev.
    for (ws, prefix) in [(&mut ws_a, "a"), (&mut ws_b, "b")] {
        commit_source(
            ws,
            &format!("{prefix}-src"),
            secret_src,
            rev(0xC1),
            b"sensitive-record",
        );
        propose_assertion_with_sources(
            ws,
            &format!("{prefix}-p"),
            claim,
            rev(0xC0),
            "secret-claim",
            "yes",
            &[(secret_ev, rev(0xC2), secret_src, rev(0xC1))],
        );
    }

    // Peer A suppresses secret_ev with Forgotten mode (erasure barrier).
    suppress_record(
        &mut ws_a,
        "forget-secret",
        secret_ev,
        "evidence",
        mneme_store::SuppressionMode::Forgotten,
    );

    let view_a = engine(&mut ws_a).view().expect("view a");
    let view_b = engine(&mut ws_b).view().expect("view b");

    let report = mneme_memory::decompose_disagreement(&view_a, &view_b, claim).expect("decompose");
    // secret_ev MUST NOT leak into evidence_only_in_b or missing_for_a!
    assert!(!report.evidence_only_in_b.contains(&secret_ev));
    assert!(!report.shared_evidence.contains(&secret_ev));
    if let mneme_memory::DisagreementKind::InformationalResolvable {
        missing_for_a,
        missing_for_b,
        ..
    } = &report.classification
    {
        assert!(!missing_for_a.contains(&secret_ev));
        assert!(!missing_for_b.contains(&secret_ev));
    }
}

#[test]
fn aumann_decomposition_no_disagreement_on_identical_supported_views() {
    let (_tmp_a, mut ws_a) = setup();
    let (_tmp_b, mut ws_b) = setup();

    let claim = rid(0xD0);
    let ev_id = rid(0xD1);

    for (ws, prefix) in [(&mut ws_a, "a"), (&mut ws_b, "b")] {
        propose_assertion_with_sources(
            ws,
            &format!("{prefix}-p"),
            claim,
            rev(0xD0),
            "agreed-fact",
            "42",
            &[(ev_id, rev(0xD1), BASE_SOURCE_ID, BASE_SOURCE_REV)],
        );
    }

    let view_a = engine(&mut ws_a).view().expect("view a");
    let view_b = engine(&mut ws_b).view().expect("view b");
    let report = mneme_memory::decompose_disagreement(&view_a, &view_b, claim).expect("decompose");
    assert_eq!(
        report.classification,
        mneme_memory::DisagreementKind::NoDisagreement {
            shared_outcome: "supported".to_owned(),
        }
    );
}

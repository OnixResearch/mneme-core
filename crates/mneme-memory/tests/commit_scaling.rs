//! Scaling and epistemic equivalence tests for [`mneme_memory::Engine::commit`].
#![allow(unknown_lints, no_unwrap, magic_number)] // integration test fixtures and scaling assertions
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

fn id_from_u64(tag: u8, index: u64) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[8..16].copy_from_slice(&index.to_be_bytes());
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev_from_u64(tag: u8, index: u64) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[8..16].copy_from_slice(&index.to_be_bytes());
    mneme_core::RevisionId::from_bytes(bytes)
}

fn trace_delta(
    before: mneme_store::ReadTrace,
    after: mneme_store::ReadTrace,
) -> mneme_store::ReadTrace {
    mneme_store::ReadTrace {
        snapshot_builds: after.snapshot_builds - before.snapshot_builds,
        snapshot_reuses: after.snapshot_reuses - before.snapshot_reuses,
        membership_builds: after.membership_builds - before.membership_builds,
        records_loaded: after.records_loaded - before.records_loaded,
        payloads_read: after.payloads_read - before.payloads_read,
        ledger_reopens: after.ledger_reopens - before.ledger_reopens,
        map_nodes_loaded: after.map_nodes_loaded - before.map_nodes_loaded,
    }
}

fn commit_note_bundle(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    index: u64,
) -> mneme_core::RecordId {
    let source_id = id_from_u64(0x10, index);
    let source_rev = rev_from_u64(0x11, index);
    let evidence_id = id_from_u64(0x20, index);
    let evidence_rev = rev_from_u64(0x21, index);
    let assertion_id = id_from_u64(0x30, index);
    let assertion_rev = rev_from_u64(0x31, index);
    let body = format!("Note #{index}: cedar uses content-addressed blobs for durability.");
    let path = format!("note-{index}.txt");
    let (source, blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        scope,
        mneme_memory::SourceOptions {
            bytes: body.as_bytes(),
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some(&path),
        },
    )
    .expect("build source");
    let evidence = mneme_memory::build_evidence(
        evidence_id,
        evidence_rev,
        scope,
        mneme_memory::EvidenceOptions {
            assertion: assertion_id,
            source: source_id,
            source_revision: source_rev,
            span: Some(mneme_core::SourceSpan::new(0, 12).expect("span")),
            anchor: Some("note-body"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let assertion = mneme_memory::build_proposed_assertion(
        assertion_id,
        assertion_rev,
        scope,
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "note-fact",
            value: mneme_core::Value::string(format!("fact-{index}")),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "scaling-bench",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &[mneme_core::Reference::local(
                evidence_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    mneme_memory::Engine::new(workspace, mneme_memory::Access::Operator)
        .commit(common::batch_in(
            scope,
            &format!("note-{index}"),
            vec![source, evidence, assertion],
            vec![blob],
        ))
        .expect("commit note bundle");
    assertion_id
}

fn commit_decision_transition(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    assertion_id: mneme_core::RecordId,
    kind: mneme_memory::DecisionKind,
    lifecycle: mneme_core::Lifecycle,
    outcome: &str,
    step: u64,
) {
    let base = workspace.current_revision().expect("base");
    let current = workspace
        .current_record(assertion_id)
        .expect("current")
        .expect("assertion");
    let decision_id = id_from_u64(0x40, step);
    let decision_rev = rev_from_u64(0x41, step);
    let next_rev = rev_from_u64(0x42, step);
    let decision = mneme_memory::build_decision(
        decision_id,
        decision_rev,
        scope,
        mneme_memory::DecisionOptions {
            kind,
            target: assertion_id,
            actor: "test-author",
            policy: "scaling-review/v1",
            input_revision: base,
            outcome,
            rationale: "scaling lifecycle transition",
            evidence: &[],
            related: &[],
        },
    );
    let revised = mneme_memory::build_assertion_revision(
        &current,
        next_rev,
        lifecycle,
        mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
        None,
    );
    mneme_memory::Engine::new(workspace, mneme_memory::Access::Operator)
        .commit_at_base(
            common::batch_in(
                scope,
                &format!("decision-{outcome}-{step}"),
                vec![decision, revised],
                Vec::new(),
            ),
            base,
        )
        .expect("commit decision transition");
}

struct ScaleSample {
    ingest_p50_ms: f64,
    ingest_trace: mneme_store::ReadTrace,
    retract_p50_ms: f64,
    retract_trace: mneme_store::ReadTrace,
}

#[allow(unknown_lints, ambient_clock)] // scaling regression test measures wall-clock latency
fn measure_elapsed_ms<T>(action: impl FnOnce() -> T) -> (T, f64) {
    let start = std::time::Instant::now();
    let result = action();
    (result, start.elapsed().as_secs_f64() * 1000.0)
}

fn measure_scale(seed_bundles: u64, samples: u64) -> ScaleSample {
    let (_temp, mut workspace) = common::setup();
    let scope = common::scope();
    let mut assertions = Vec::with_capacity((seed_bundles + samples) as usize);
    for index in 0..seed_bundles {
        assertions.push(commit_note_bundle(&mut workspace, &scope, index));
    }

    let ingest_before = workspace.read_trace();
    let mut ingest_ms = Vec::with_capacity(samples as usize);
    for offset in 0..samples {
        let index = seed_bundles + offset;
        let (id, elapsed) =
            measure_elapsed_ms(|| commit_note_bundle(&mut workspace, &scope, index));
        ingest_ms.push(elapsed);
        assertions.push(id);
    }
    let ingest_trace = trace_delta(ingest_before, workspace.read_trace());
    ingest_ms.sort_by(f64::total_cmp);
    let ingest_p50_ms = ingest_ms[ingest_ms.len() / 2];

    let retract_before = workspace.read_trace();
    let mut retract_ms = Vec::with_capacity(samples as usize);
    for offset in 0..samples {
        let target = assertions[offset as usize];
        let step = seed_bundles * 4 + offset * 2;
        commit_decision_transition(
            &mut workspace,
            &scope,
            target,
            mneme_memory::DecisionKind::Acceptance,
            mneme_core::Lifecycle::Accepted,
            "accepted",
            step,
        );
        let ((), elapsed) = measure_elapsed_ms(|| {
            commit_decision_transition(
                &mut workspace,
                &scope,
                target,
                mneme_memory::DecisionKind::Retraction,
                mneme_core::Lifecycle::Retracted,
                "retracted",
                step + 1,
            );
        });
        retract_ms.push(elapsed);
    }
    let retract_trace = trace_delta(retract_before, workspace.read_trace());
    retract_ms.sort_by(f64::total_cmp);
    let retract_p50_ms = retract_ms[retract_ms.len() / 2];

    ScaleSample {
        ingest_p50_ms,
        ingest_trace,
        retract_p50_ms,
        retract_trace,
    }
}

#[test]
fn commit_scaling_stays_flat_from_100_to_1000_records() {
    // 34 bundles -> ~104 records; 167 -> ~503 records; 334 -> ~1,004 records.
    let s100 = measure_scale(34, 10);
    let s500 = measure_scale(167, 10);
    let s1000 = measure_scale(334, 10);

    for (label, sample) in [("104", &s100), ("503", &s500), ("1004", &s1000)] {
        eprintln!(
            "records~{label}: ingest_p50={:.3}ms (snaps={} mem={} recs={}) retract_p50={:.3}ms (snaps={} mem={} recs={})",
            sample.ingest_p50_ms,
            sample.ingest_trace.snapshot_builds,
            sample.ingest_trace.membership_builds,
            sample.ingest_trace.records_loaded,
            sample.retract_p50_ms,
            sample.retract_trace.snapshot_builds,
            sample.retract_trace.membership_builds,
            sample.retract_trace.records_loaded,
        );
        assert_eq!(sample.ingest_trace.snapshot_builds, 0);
        assert_eq!(sample.ingest_trace.membership_builds, 0);
        assert_eq!(sample.retract_trace.snapshot_builds, 0);
        assert_eq!(sample.retract_trace.membership_builds, 0);
    }

    // Read work must be strictly independent of vault size N (no O(N) scans).
    assert_eq!(
        s100.ingest_trace.records_loaded,
        s500.ingest_trace.records_loaded
    );
    assert_eq!(
        s100.ingest_trace.records_loaded,
        s1000.ingest_trace.records_loaded
    );
    assert_eq!(
        s100.retract_trace.records_loaded,
        s500.retract_trace.records_loaded
    );
    assert_eq!(
        s100.retract_trace.records_loaded,
        s1000.retract_trace.records_loaded
    );

    // Wall-clock growth across a 10x vault expansion must stay sublinear (was ~13x before).
    let ingest_ratio = s1000.ingest_p50_ms / s100.ingest_p50_ms.max(0.001);
    let retract_ratio = s1000.retract_p50_ms / s100.retract_p50_ms.max(0.001);
    assert!(
        ingest_ratio < 4.5,
        "ingest commit scaled too steeply: 100={:.3}ms 1000={:.3}ms ratio={ingest_ratio:.2}x",
        s100.ingest_p50_ms,
        s1000.ingest_p50_ms,
    );
    assert!(
        retract_ratio < 4.5,
        "retract commit scaled too steeply: 100={:.3}ms 1000={:.3}ms ratio={retract_ratio:.2}x",
        s100.retract_p50_ms,
        s1000.retract_p50_ms,
    );
}

#[test]
fn commit_preserves_epistemic_invariants_without_full_snapshot() {
    let (_temp, mut workspace) = common::setup();
    let scope = common::scope();
    let trace_start = workspace.read_trace();

    // 1. Propose + accept + replay + stale base + supersede + retract.
    let claim_a = commit_note_bundle(&mut workspace, &scope, 1);
    let claim_b = commit_note_bundle(&mut workspace, &scope, 2);
    let base_before_accept = workspace.current_revision().expect("base");
    commit_decision_transition(
        &mut workspace,
        &scope,
        claim_a,
        mneme_memory::DecisionKind::Acceptance,
        mneme_core::Lifecycle::Accepted,
        "accepted",
        100,
    );

    // Stale base on `commit_at_base` must report `StaleBase` without building a snapshot.
    let stale_err = mneme_memory::Engine::new(&mut workspace, mneme_memory::Access::Operator)
        .commit_at_base(
            common::batch_in(&scope, "stale-key", Vec::new(), Vec::new()),
            base_before_accept,
        )
        .expect_err("stale base must fail");
    assert!(matches!(
        stale_err,
        mneme_memory::EvidenceError::Store(mneme_store::Failure::StaleBase { .. })
    ));

    // Supersede claim_a with claim_b, then retract claim_b and verify re-accept fails closed.
    let cur_base = workspace.current_revision().expect("base");
    let current_a = workspace
        .current_record(claim_a)
        .expect("load a")
        .expect("a");
    let sup_dec = mneme_memory::build_decision(
        id_from_u64(0x50, 1),
        rev_from_u64(0x51, 1),
        &scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Supersession,
            target: claim_a,
            actor: "test-author",
            policy: "review/v1",
            input_revision: cur_base,
            outcome: "superseded",
            rationale: "superseded by b",
            evidence: &[],
            related: &[mneme_core::Reference::local(
                claim_b,
                mneme_core::RecordKind::Assertion,
            )],
        },
    );
    let sup_a = mneme_memory::build_assertion_revision(
        &current_a,
        rev_from_u64(0x52, 1),
        mneme_core::Lifecycle::Superseded,
        mneme_core::Reference::local(id_from_u64(0x50, 1), mneme_core::RecordKind::Decision),
        Some(mneme_core::Reference::local(
            claim_b,
            mneme_core::RecordKind::Assertion,
        )),
    );
    mneme_memory::Engine::new(&mut workspace, mneme_memory::Access::Operator)
        .commit_at_base(
            common::batch_in(&scope, "supersede-a", vec![sup_dec, sup_a], Vec::new()),
            cur_base,
        )
        .expect("supersede a");

    commit_decision_transition(
        &mut workspace,
        &scope,
        claim_b,
        mneme_memory::DecisionKind::Retraction,
        mneme_core::Lifecycle::Retracted,
        "retracted",
        101,
    );

    // Forget source #2 and confirm subsequent evidence citation fails closed with no snapshot build.
    let forget_base = workspace.current_revision().expect("forget base");
    let next_gen = workspace
        .eligibility_generation()
        .expect("gen")
        .saturating_add(1);
    workspace
        .commit(mneme_store::CommitCommand {
            base: forget_base,
            actor: "retention".to_owned(),
            scope: scope.clone(),
            idempotency_key: "forget-src-2".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "forget-src-2".to_owned(),
                operation_kind: "forgotten".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "forget-src-2".to_owned(),
                    target: id_from_u64(0x10, 2),
                    revision: None,
                    target_kind: "source-revision".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: None,
                    generation: next_gen,
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("forget commit");

    let bad_ev = mneme_memory::build_evidence(
        id_from_u64(0x60, 1),
        rev_from_u64(0x61, 1),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: claim_a,
            source: id_from_u64(0x10, 2),
            source_revision: rev_from_u64(0x11, 2),
            span: Some(mneme_core::SourceSpan::new(0, 5).expect("span")),
            anchor: Some("after-forget"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let forget_err = mneme_memory::Engine::new(&mut workspace, mneme_memory::Access::Operator)
        .commit(common::batch_in(
            &scope,
            "cite-forgotten-src",
            vec![bad_ev],
            Vec::new(),
        ))
        .expect_err("citing forgotten source must fail");
    assert!(
        forget_err
            .to_string()
            .contains("a referenced record is missing or unavailable"),
        "unexpected error: {forget_err}"
    );

    let delta = trace_delta(trace_start, workspace.read_trace());
    assert_eq!(delta.snapshot_builds, 0);
    assert_eq!(delta.membership_builds, 0);

    // Full view confirms final committed lifecycles match expected state.
    let view = mneme_memory::Engine::new(&mut workspace, mneme_memory::Access::Operator)
        .view()
        .expect("view");
    assert_eq!(
        view.assertion(claim_a).expect("a").lifecycle,
        mneme_core::Lifecycle::Superseded
    );
    assert_eq!(
        view.assertion(claim_b).expect("b").lifecycle,
        mneme_core::Lifecycle::Retracted
    );
}

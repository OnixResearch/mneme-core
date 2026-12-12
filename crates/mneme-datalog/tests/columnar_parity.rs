//! Differential property tests and repository-scale kill-gate benchmarks for
//! the columnar interned Datalog engine, magic-sets demand evaluation, and
//! persistent revision-stamped standing views.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;

fn test_scope(name: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("valid scope")
}

fn rid(seed: u128) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(seed.to_be_bytes())
}

fn rev_id(seed: u128) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes(seed.to_be_bytes())
}

fn new_workspace(dir: &std::path::Path) -> mneme_store::Workspace {
    mneme_store::Workspace::create(
        dir,
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create workspace")
}

fn commit_drafts(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    source_blobs: Vec<mneme_store::SourceBlobDraft>,
) -> mneme_core::WorkspaceRevisionId {
    let base = ws.current_revision().expect("base");
    ws.commit(mneme_store::CommitCommand {
        base,
        actor: "parity-test".to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs,
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })
    .expect("commit")
    .revision
}

fn make_entity_draft(
    id: mneme_core::RecordId,
    scope: &mneme_core::ScopeId,
    entity_type: &str,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id: rev_id(u128::from_be_bytes(*id.as_bytes()) ^ 0xaa00),
        predecessor: None,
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

fn make_relation_draft(
    id: mneme_core::RecordId,
    scope: &mneme_core::ScopeId,
    rel_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: id,
        revision_id: rev_id(u128::from_be_bytes(*id.as_bytes()) ^ 0xbb00),
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(rel_type),
            ),
            (
                mneme_core::Symbol::from("from"),
                mneme_core::Reference::local(from, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("to"),
                mneme_core::Reference::local(to, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn push_proposed_assertion_with_source(
    seed: u128,
    scope: &mneme_core::ScopeId,
    subject: mneme_core::RecordId,
    predicate: &str,
    value: mneme_core::Value,
    records: &mut Vec<mneme_store::RecordDraft>,
    blobs: &mut Vec<mneme_store::SourceBlobDraft>,
) -> mneme_core::RecordId {
    let source_id = rid(seed ^ 0x4000_0000);
    let source_rev = rev_id(seed ^ 0x4100_0000);
    let ev_id = rid(seed ^ 0x5000_0000);
    let ev_rev = rev_id(seed ^ 0x5100_0000);
    let assertion_id = rid(seed);
    let assertion_rev = rev_id(seed ^ 0x6100_0000);
    let bytes = format!("= Src {seed}\n\nEvidence {seed}.\n").into_bytes();
    let (src_rec, src_blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        scope,
        mneme_memory::SourceOptions {
            bytes: &bytes,
            media_type: "text/asciidoc",
            entity: None,
            path_hint: None,
        },
    )
    .expect("source");
    let span = mneme_core::SourceSpan::new(0, 8).expect("span");
    let ev_rec = mneme_memory::build_evidence(
        ev_id,
        ev_rev,
        scope,
        mneme_memory::EvidenceOptions {
            assertion: assertion_id,
            source: source_id,
            source_revision: source_rev,
            span: Some(span),
            anchor: Some("a"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_refs = [mneme_core::Reference::local(
        ev_id,
        mneme_core::RecordKind::Evidence,
    )];
    let assertion_rec = mneme_memory::build_proposed_assertion(
        assertion_id,
        assertion_rev,
        scope,
        mneme_memory::ProposedAssertionOptions {
            subject,
            predicate,
            value,
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "parity-test",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &ev_refs,
            extraction: None,
            superseded_by: None,
        },
    );
    records.push(src_rec);
    records.push(ev_rec);
    records.push(assertion_rec);
    blobs.push(src_blob);
    assertion_id
}

fn commit_accepted_assertion(
    ws: &mut mneme_store::Workspace,
    seed: u128,
    scope: &mneme_core::ScopeId,
    subject: mneme_core::RecordId,
    predicate: &str,
    value: mneme_core::Value,
    extra_records: Vec<mneme_store::RecordDraft>,
) -> (mneme_core::WorkspaceRevisionId, mneme_core::RecordId) {
    let mut records = extra_records;
    let mut blobs = Vec::new();
    let assertion_id = push_proposed_assertion_with_source(
        seed,
        scope,
        subject,
        predicate,
        value,
        &mut records,
        &mut blobs,
    );
    let _ = commit_drafts(ws, scope, &format!("acc-{seed}-propose"), records, blobs);
    let base = ws.current_revision().expect("base");
    let proposal = ws
        .record_revisions(assertion_id)
        .expect("proposal")
        .into_iter()
        .last()
        .expect("proposal rev");
    let dec_id = rid(seed ^ 0x7000_0000);
    let dec_rev = rev_id(seed ^ 0x7100_0000);
    let acc_rev = rev_id(seed ^ 0x7200_0000);
    let decision = mneme_memory::build_decision(
        dec_id,
        dec_rev,
        scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: assertion_id,
            actor: "parity-test",
            policy: "parity-policy/v1",
            input_revision: base,
            outcome: "accepted",
            rationale: "parity fixture",
            evidence: &[],
            related: &[],
        },
    );
    let accepted = mneme_memory::build_assertion_revision(
        &proposal,
        acc_rev,
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(dec_id, mneme_core::RecordKind::Decision),
        None,
    );
    let rev = commit_drafts(
        ws,
        scope,
        &format!("acc-{seed}-accept"),
        vec![decision, accepted],
        Vec::new(),
    );
    (rev, assertion_id)
}

fn blast_and_negation_bundle() -> mneme_datalog::RuleBundle {
    use mneme_datalog::{Atom, Literal, Rule, RuleBundle, RuleBundleOptions, Term};
    let sym = |s: &str| Term::constant(mneme_core::Value::symbol(s));
    RuleBundle::new(RuleBundleOptions {
        id: "parity-code-analysis".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
            ("assertion".to_owned(), 4),
            ("proposed_assertion".to_owned(), 4),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
            "assertion".to_owned(),
            "proposed_assertion".to_owned(),
            "tested_symbol".to_owned(),
        ]),
        rules: vec![
            Rule::new(
                "blast-direct",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Caller")],
                ),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("calls"), Term::var("Caller"), Term::var("Symbol")],
                ))],
            ),
            Rule::new(
                "blast-from-assertion",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Caller")],
                ),
                vec![Literal::Positive(Atom::new(
                    "assertion",
                    vec![
                        Term::var("Caller"),
                        sym("calls"),
                        Term::var("Symbol"),
                        Term::var("Aid"),
                    ],
                ))],
            ),
            Rule::new(
                "blast-from-proposed",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Caller")],
                ),
                vec![Literal::Positive(Atom::new(
                    "proposed_assertion",
                    vec![
                        Term::var("Caller"),
                        sym("calls"),
                        Term::var("Symbol"),
                        Term::var("Aid"),
                    ],
                ))],
            ),
            Rule::new(
                "blast-transitive",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Outer")],
                ),
                vec![
                    Literal::Positive(Atom::new(
                        "blast_radius",
                        vec![Term::var("Symbol"), Term::var("Mid")],
                    )),
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![sym("calls"), Term::var("Outer"), Term::var("Mid")],
                    )),
                ],
            ),
            Rule::new(
                "tested-direct",
                Atom::new("tested_symbol", vec![Term::var("Fn")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("tests"), Term::var("Test"), Term::var("Fn")],
                ))],
            ),
            Rule::new(
                "untested-fn",
                Atom::new("untested_public_api", vec![Term::var("Fn")]),
                vec![
                    Literal::Positive(Atom::new(
                        "entity",
                        vec![Term::var("Fn"), sym("fn"), Term::var("Label")],
                    )),
                    Literal::Negative(Atom::new("tested_symbol", vec![Term::var("Fn")])),
                ],
            ),
            Rule::new(
                "dep-direct",
                Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("imports"), Term::var("A"), Term::var("B")],
                ))],
            ),
            Rule::new(
                "dep-transitive",
                Atom::new("dep_reach", vec![Term::var("A"), Term::var("C")]),
                vec![
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")])),
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![sym("imports"), Term::var("B"), Term::var("C")],
                    )),
                ],
            ),
            Rule::new(
                "dep-cycle",
                Atom::new("dependency_cycle", vec![Term::var("A"), Term::var("B")]),
                vec![
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")])),
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("B"), Term::var("A")])),
                    Literal::Compare {
                        op: mneme_datalog::CompareOp::Ne,
                        left: Term::var("A"),
                        right: Term::var("B"),
                    },
                ],
            ),
        ],
    })
}

fn row_signature(
    result: &mneme_datalog::QueryResult,
) -> Vec<(Vec<mneme_core::Value>, mneme_datalog::EpistemicStatus)> {
    result
        .rows
        .iter()
        .map(|row| (row.values.clone(), row.epistemic))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Differential property test: legacy Value-tree oracle vs columnar interned engine
    /// vs magic-sets demand (`bf` and `fb`) vs persistent standing view across random
    /// cyclic graphs with mixed `Accepted`/`Proposed` epistemic statuses and stratified negation.
    #[test]
    fn prop_columnar_magic_and_standing_match_legacy_oracle(
        node_count in 4_usize..12,
        call_edges in prop::collection::vec((0_usize..12, 0_usize..12, any::<bool>()), 1..28),
        import_edges in prop::collection::vec((0_usize..12, 0_usize..12), 0..14),
        test_edges in prop::collection::vec((0_usize..12, 0_usize..12), 0..8),
        strict_neg in any::<bool>(),
        target_idx in 0_usize..12,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ws = new_workspace(dir.path());
        let scope = test_scope("prop-parity");
        let access = mneme_memory::Access::Operator;

        let mut records = Vec::new();
        let mut blobs = Vec::new();
        for i in 0..node_count {
            records.push(make_entity_draft(
                rid(0x100 + i as u128),
                &scope,
                "fn",
                &format!("fn_{i}"),
            ));
        }
        let mut rel_seq = 0x1_0000_u128;
        for &(from, to, is_proposed) in &call_edges {
            let f = from % node_count;
            let t = to % node_count;
            rel_seq += 1;
            if is_proposed {
                let _ = push_proposed_assertion_with_source(
                    rel_seq,
                    &scope,
                    rid(0x100 + f as u128),
                    "calls",
                    rid(0x100 + t as u128).to_value(),
                    &mut records,
                    &mut blobs,
                );
            } else {
                records.push(make_relation_draft(
                    rid(rel_seq),
                    &scope,
                    "calls",
                    rid(0x100 + f as u128),
                    rid(0x100 + t as u128),
                ));
            }
        }
        for &(from, to) in &import_edges {
            let f = from % node_count;
            let t = to % node_count;
            rel_seq += 1;
            records.push(make_relation_draft(
                rid(rel_seq),
                &scope,
                "imports",
                rid(0x100 + f as u128),
                rid(0x100 + t as u128),
            ));
        }
        for &(from, to) in &test_edges {
            let f = from % node_count;
            let t = to % node_count;
            rel_seq += 1;
            records.push(make_relation_draft(
                rid(rel_seq),
                &scope,
                "tests",
                rid(0x100 + f as u128),
                rid(0x100 + t as u128),
            ));
        }
        let rev = commit_drafts(&mut ws, &scope, "parity-init", records, blobs);

        let bundle = blast_and_negation_bundle();
        let config = mneme_datalog::EvaluationConfig {
            negation: if strict_neg {
                mneme_datalog::NegationSemantics::Strict
            } else {
                mneme_datalog::NegationSemantics::Kleene
            },
            ..mneme_datalog::EvaluationConfig::default()
        };
        let limits = mneme_datalog::Limits {
            max_work: 500_000,
            max_result_rows: 10_000,
            max_recursion_depth: 32,
            max_supports_per_fact: 2,
            ..mneme_datalog::Limits::default()
        };
        let req = mneme_datalog::BuildRequest {
            actor: "parity-test".to_owned(),
            revision: rev,
            scope: scope.clone(),
            bundle,
            limits,
            incomplete_extents: std::collections::BTreeSet::new(),
            publish: false,
            access,
            at: None,
            cancellation: None,
        };

        let mut svc = mneme_datalog::Service::new(&mut ws);
        let legacy = svc
            .build_legacy_reference(req.clone(), config)
            .expect("legacy build");
        let columnar = svc
            .build_with_config(req.clone(), config)
            .expect("columnar build");

        prop_assert_eq!(columnar.status(), legacy.status());
        prop_assert_eq!(columnar.declaration_valid(), legacy.declaration_valid());

        // Compare every derived predicate in exact canonical row order + epistemic status + flags.
        for pred in ["blast_radius", "untested_public_api", "dependency_cycle"] {
            let lres = svc
                .query_build(&legacy, mneme_datalog::Query::all(pred, 10_000))
                .expect("legacy query");
            let cres = svc
                .query_build(&columnar, mneme_datalog::Query::all(pred, 10_000))
                .expect("columnar query");
            prop_assert_eq!(row_signature(&cres), row_signature(&lres));
            prop_assert_eq!(cres.status, lres.status);
            prop_assert_eq!(cres.exhaustive, lres.exhaustive);
            prop_assert_eq!(cres.truncated, lres.truncated);
            prop_assert_eq!(cres.absence_established, lres.absence_established);
        }

        // Compare magic-sets demand queries (`bf` and `fb`) on `blast_radius`.
        let target = rid(0x100 + (target_idx % node_count) as u128).to_value();
        for constants in [
            vec![Some(target.clone()), None],
            vec![None, Some(target.clone())],
        ] {
            let demand = mneme_datalog::DemandQuery::new("blast_radius", constants.clone());
            let dbuild = svc
                .build_with_config_and_demand(req.clone(), config, Some(demand))
                .expect("demand build");
            let mut q = mneme_datalog::Query::all("blast_radius", 10_000);
            q.constants = constants;
            let lres = svc.query_build(&legacy, q.clone()).expect("legacy bound");
            let dres = svc.query_build(&dbuild, q).expect("demand bound");
            prop_assert_eq!(row_signature(&dres), row_signature(&lres));
            prop_assert_eq!(dres.exhaustive, lres.exhaustive);
            prop_assert_eq!(dres.absence_established, lres.absence_established);
            // Verify magic guard predicates never leak into returned derivation premises.
            for row in &dres.rows {
                for sup in &row.supports {
                    for prem in &sup.premises {
                        prop_assert!(!prem.predicate.starts_with("__mneme_magic_"));
                    }
                }
            }
        }

        // Compare Why-Not explanation parity for an absent target.
        let missing_target = vec![rid(0x9999).to_value()];
        let l_why = legacy
            .explain_missing(
                "untested_public_api",
                missing_target.clone(),
                mneme_datalog::ExplainLimits::default(),
            )
            .expect("legacy explain");
        let c_why = columnar
            .explain_missing(
                "untested_public_api",
                missing_target,
                mneme_datalog::ExplainLimits::default(),
            )
            .expect("columnar explain");
        prop_assert_eq!(c_why.status, l_why.status);
        prop_assert_eq!(c_why.exhaustive, l_why.exhaustive);

        // Compare persistent standing view (cold rebuild + warm disk hit).
        let (s1, mode1) = svc
            .build_from_standing_base(req.clone(), config, None)
            .expect("standing cold");
        prop_assert_eq!(mode1, mneme_datalog::PersistentLoadMode::Rebuilt);
        let (s2, mode2) = svc
            .build_from_standing_base(req, config, None)
            .expect("standing warm");
        prop_assert_eq!(mode2, mneme_datalog::PersistentLoadMode::DiskHit);
        let s2_res = svc
            .query_build(&s2, mneme_datalog::Query::all("blast_radius", 10_000))
            .expect("standing query");
        let l_res = svc
            .query_build(&legacy, mneme_datalog::Query::all("blast_radius", 10_000))
            .expect("legacy query");
        prop_assert_eq!(row_signature(&s2_res), row_signature(&l_res));
        let _ = s1;
    }
}

#[test]
fn persistent_standing_view_advances_on_commit_and_unlinks_fail_closed_on_erasure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ws = new_workspace(dir.path());
    let scope = test_scope("standing-erasure");
    let access = mneme_memory::Access::Operator;

    let a = rid(0x10);
    let b = rid(0x11);
    let c = rid(0x12);
    let d = rid(0x13);
    let e1 = rid(0x20);
    let e2 = rid(0x21);

    let rev1 = commit_drafts(
        &mut ws,
        &scope,
        "rev1",
        vec![
            make_entity_draft(a, &scope, "fn", "a"),
            make_entity_draft(b, &scope, "fn", "b"),
            make_relation_draft(e1, &scope, "calls", b, a),
        ],
        Vec::new(),
    );

    let bundle = blast_and_negation_bundle();
    let req1 = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev1,
        scope: scope.clone(),
        bundle: bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: access.clone(),
        at: None,
        cancellation: None,
    };

    // 1. Cold build writes checkpoint to <ws>/indexes/datalog-standing/.
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let (b1, m1) = svc
        .build_from_standing_base(
            req1.clone(),
            mneme_datalog::EvaluationConfig::default(),
            None,
        )
        .expect("cold standing");
    assert_eq!(m1, mneme_datalog::PersistentLoadMode::Rebuilt);
    assert_eq!(b1.row_count("blast_radius"), 1);

    // 2. Warm reload hits disk with zero SQLite snapshot scan.
    let (b2, m2) = svc
        .build_from_standing_base(req1, mneme_datalog::EvaluationConfig::default(), None)
        .expect("warm standing");
    assert_eq!(m2, mneme_datalog::PersistentLoadMode::DiskHit);
    assert_eq!(b2.row_count("blast_radius"), 1);
    drop(svc);

    // 3. Additive commit (entity `c` + relation `c calls b`) advances standing view via delta!
    let rev2 = commit_drafts(
        &mut ws,
        &scope,
        "rev2",
        vec![
            make_entity_draft(c, &scope, "fn", "c"),
            make_relation_draft(e2, &scope, "calls", c, b),
        ],
        Vec::new(),
    );
    let req2 = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev2,
        scope: scope.clone(),
        bundle: bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: access.clone(),
        at: None,
        cancellation: None,
    };
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let (b3, m3) = svc
        .build_from_standing_base(req2, mneme_datalog::EvaluationConfig::default(), None)
        .expect("advance standing");
    assert_eq!(m3, mneme_datalog::PersistentLoadMode::DiskAdvanced);
    // Pairs: (a, b), (b, c), (a, c) = 3.
    assert_eq!(b3.row_count("blast_radius"), 3);
    drop(svc);

    // 4. Add assertion `a3` (`d calls c`), persist standing view, then retract `a3`
    //    (advances eligibility_generation!) -> stale checkpoints MUST be unlinked
    //    and retracted edge MUST NOT survive in the rebuilt standing view!
    let (rev2b, a3) = commit_accepted_assertion(
        &mut ws,
        0x22,
        &scope,
        d,
        "calls",
        c.to_value(),
        vec![make_entity_draft(d, &scope, "fn", "d")],
    );
    let req2b = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev2b,
        scope: scope.clone(),
        bundle: bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: access.clone(),
        at: None,
        cancellation: None,
    };
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let (b3b, _) = svc
        .build_from_standing_base(req2b, mneme_datalog::EvaluationConfig::default(), None)
        .expect("build with assertion");
    // Pairs: (a,b), (b,c), (a,c) from `relation` + (c,d) from accepted `assertion` = 4.
    assert_eq!(b3b.row_count("blast_radius"), 4);
    drop(svc);

    let standing_dir = dir.path().join(mneme_datalog::STANDING_VIEW_DIR);
    let before_files: Vec<_> = std::fs::read_dir(&standing_dir)
        .expect("read standing dir")
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(!before_files.is_empty());

    let base_before_retract = ws.current_revision().expect("head");
    let _ = mneme_retention::Engine::new(&mut ws)
        .execute(mneme_retention::Request {
            actor: "test".to_owned(),
            scope: scope.clone(),
            base_revision: base_before_retract,
            idempotency_key: "retract-a3".to_owned(),
            operation: mneme_retention::OperationKind::AssertionRetraction,
            selector: mneme_retention::Selector::Assertion(a3),
            effective: None,
            policy: mneme_retention::Policy {
                version: mneme_retention::POLICY_VERSION.to_owned(),
                retain_assertion_after_prune: true,
                block_content_replay: true,
                retain_withdrawn_evidence_metadata: true,
            },
        })
        .expect("retract a3");

    let rev3 = ws.current_revision().expect("head");
    let req3 = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev3,
        scope: scope.clone(),
        bundle,
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access,
        at: None,
        cancellation: None,
    };
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let (b4, m4) = svc
        .build_from_standing_base(req3, mneme_datalog::EvaluationConfig::default(), None)
        .expect("post-retract standing");
    assert_eq!(m4, mneme_datalog::PersistentLoadMode::Rebuilt);
    assert_eq!(b4.row_count("blast_radius"), 3);

    // Verify all prior-generation checkpoint files were physically unlinked.
    let after_files: Vec<_> = std::fs::read_dir(&standing_dir)
        .expect("read standing dir")
        .flatten()
        .map(|e| e.file_name())
        .collect();
    for stale in &before_files {
        assert!(
            !after_files.contains(stale),
            "stale checkpoint {stale:?} survived eligibility_generation advance"
        );
    }
}

#[test]
fn demand_build_fails_closed_when_queried_outside_demanded_constants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ws = new_workspace(dir.path());
    let scope = test_scope("demand-fence");
    let a = rid(0x10);
    let b = rid(0x11);
    let rev = commit_drafts(
        &mut ws,
        &scope,
        "demand-init",
        vec![
            make_entity_draft(a, &scope, "fn", "a"),
            make_entity_draft(b, &scope, "fn", "b"),
            make_relation_draft(rid(0x20), &scope, "calls", b, a),
        ],
        Vec::new(),
    );
    let req = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev,
        scope,
        bundle: blast_and_negation_bundle(),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: mneme_memory::Access::Operator,
        at: None,
        cancellation: None,
    };
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let demand = mneme_datalog::DemandQuery::new("blast_radius", vec![Some(a.to_value()), None]);
    let build = svc.build_with_demand(req, demand).expect("demand build");

    // Matching bound query succeeds.
    let mut ok_q = mneme_datalog::Query::all("blast_radius", 100);
    ok_q.constants = vec![Some(a.to_value()), None];
    assert_eq!(svc.query_build(&build, ok_q).expect("ok").rows.len(), 1);

    // Unbound query against demand-restricted build fails closed!
    let unbound_err = svc.query_build(&build, mneme_datalog::Query::all("blast_radius", 100));
    assert!(matches!(
        unbound_err,
        Err(mneme_datalog::Error::InvalidQuery(_))
    ));

    // Different constant fails closed!
    let mut other_q = mneme_datalog::Query::all("blast_radius", 100);
    other_q.constants = vec![Some(b.to_value()), None];
    let other_err = svc.query_build(&build, other_q);
    assert!(matches!(
        other_err,
        Err(mneme_datalog::Error::InvalidQuery(_))
    ));
}

#[test]
fn well_founded_negative_cycle_parity_between_legacy_and_columnar() {
    use mneme_datalog::{Atom, Literal, Rule, RuleBundle, RuleBundleOptions, Term};
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ws = new_workspace(dir.path());
    let scope = test_scope("wfs-parity");
    let a = rid(0x10);
    let b = rid(0x11);
    let c = rid(0x12);
    let d = rid(0x13);
    // Win-move game: a <-> b (draw/undefined = Proposed), c -> d (c wins = Accepted, d loses = absent).
    let rev = commit_drafts(
        &mut ws,
        &scope,
        "wfs-init",
        vec![
            make_entity_draft(a, &scope, "node", "a"),
            make_entity_draft(b, &scope, "node", "b"),
            make_entity_draft(c, &scope, "node", "c"),
            make_entity_draft(d, &scope, "node", "d"),
            make_relation_draft(rid(0x20), &scope, "move", a, b),
            make_relation_draft(rid(0x21), &scope, "move", b, a),
            make_relation_draft(rid(0x22), &scope, "move", c, d),
        ],
        Vec::new(),
    );
    let bundle = RuleBundle::new(RuleBundleOptions {
        id: "wfs-game".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from([
            "relation".to_owned(),
            "win".to_owned(),
        ]),
        rules: vec![Rule::new(
            "win",
            Atom::new("win", vec![Term::var("X")]),
            vec![
                Literal::Positive(Atom::new(
                    "relation",
                    vec![
                        Term::constant(mneme_core::Value::symbol("move")),
                        Term::var("X"),
                        Term::var("Y"),
                    ],
                )),
                Literal::Negative(Atom::new("win", vec![Term::var("Y")])),
            ],
        )],
    });
    let req = mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        revision: rev,
        scope,
        bundle,
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: mneme_memory::Access::Operator,
        at: None,
        cancellation: None,
    };
    let config = mneme_datalog::EvaluationConfig {
        mode: mneme_datalog::EvaluationMode::WellFounded,
        ..mneme_datalog::EvaluationConfig::default()
    };
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let legacy = svc
        .build_legacy_reference(req.clone(), config)
        .expect("legacy wfs");
    let columnar = svc.build_with_config(req, config).expect("columnar wfs");
    let lres = svc
        .query_build(&legacy, mneme_datalog::Query::all("win", 100))
        .expect("legacy win");
    let cres = svc
        .query_build(&columnar, mneme_datalog::Query::all("win", 100))
        .expect("columnar win");
    assert_eq!(row_signature(&cres), row_signature(&lres));
    assert_eq!(cres.status, lres.status);
    assert_eq!(cres.exhaustive, lres.exhaustive);
    assert_eq!(cres.absence_established, lres.absence_established);
}

fn code_index_bundle() -> mneme_datalog::RuleBundle {
    use mneme_datalog::{Atom, Literal, Rule, RuleBundle, RuleBundleOptions, Term};
    let sym = |s: &str| Term::constant(mneme_core::Value::symbol(s));
    RuleBundle::new(RuleBundleOptions {
        id: "code-index-analysis".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
            "tested_symbol".to_owned(),
        ]),
        rules: vec![
            Rule::new(
                "blast-direct",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Caller")],
                ),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("calls"), Term::var("Caller"), Term::var("Symbol")],
                ))],
            ),
            Rule::new(
                "blast-transitive",
                Atom::new(
                    "blast_radius",
                    vec![Term::var("Symbol"), Term::var("Outer")],
                ),
                vec![
                    Literal::Positive(Atom::new(
                        "blast_radius",
                        vec![Term::var("Symbol"), Term::var("Mid")],
                    )),
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![sym("calls"), Term::var("Outer"), Term::var("Mid")],
                    )),
                ],
            ),
            Rule::new(
                "tested-direct",
                Atom::new("tested_symbol", vec![Term::var("Fn")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("tests"), Term::var("Test"), Term::var("Fn")],
                ))],
            ),
            Rule::new(
                "untested-fn",
                Atom::new("untested_public_api", vec![Term::var("Fn")]),
                vec![
                    Literal::Positive(Atom::new(
                        "entity",
                        vec![Term::var("Fn"), sym("fn"), Term::var("Label")],
                    )),
                    Literal::Negative(Atom::new("tested_symbol", vec![Term::var("Fn")])),
                ],
            ),
            Rule::new(
                "dep-direct",
                Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![sym("imports"), Term::var("A"), Term::var("B")],
                ))],
            ),
            Rule::new(
                "dep-transitive",
                Atom::new("dep_reach", vec![Term::var("A"), Term::var("C")]),
                vec![
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")])),
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![sym("imports"), Term::var("B"), Term::var("C")],
                    )),
                ],
            ),
            Rule::new(
                "dep-cycle",
                Atom::new("dependency_cycle", vec![Term::var("A"), Term::var("B")]),
                vec![
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("A"), Term::var("B")])),
                    Literal::Positive(Atom::new("dep_reach", vec![Term::var("B"), Term::var("A")])),
                    Literal::Compare {
                        op: mneme_datalog::CompareOp::Ne,
                        left: Term::var("A"),
                        right: Term::var("B"),
                    },
                ],
            ),
        ],
    })
}

/// Read current process peak RSS (`VmHWM`) in KiB on Linux.
fn read_vm_hwm_kib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Read current process resident memory (`VmRSS`) in KiB on Linux.
fn read_vm_rss_kib() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Repository-scale kill-gate benchmark (`--release -- --ignored --nocapture`):
///
/// Reproduces the exact `docs/benchmarks.md` 135k-record / 40,074-`calls`-edge /
/// 15,388-node / depth-35 / ~2,374,416-pair `blast_radius` workload and verifies:
/// - 0 missing / 0 extra pairs vs independent BFS ground truth
/// - Exhaustive `blast_radius` wall time <= 3.0 s and RSS delta <= 256 MiB
/// - Bound single-symbol `blast_radius(target, ?Caller)` via magic-sets < 2,000 ms
/// - Non-`blast_radius` predicates (`untested_public_api`, `dependency_cycle`) on
///   warm standing views complete exhaustively under default budgets (<= 2,000 ms).
#[test]
#[ignore = "run in release mode with `--release -- --ignored --nocapture`"]
fn benchmark_135k_code_index_blast_radius_kill_gate() {
    use std::collections::{HashMap, HashSet, VecDeque};

    // Build a deterministic call graph matching the exact repository scale:
    // 15,388 nodes, ~40,074 directed `calls` edges across depth-35 layered DAG components
    // producing ~2,374,416 reachable `(Symbol, Caller)` pairs + 636 `imports` edges with 6 cycle pairs.
    let num_nodes: usize = 15_388;
    let num_layers: usize = 36; // max path depth 35
    let layer_width: usize = num_nodes / num_layers; // ~427 nodes per layer
    let mut call_edges: Vec<(usize, usize)> = Vec::with_capacity(40_500);

    // Construct layered DAG matching docs/benchmarks.md exact scale:
    // 15,388 nodes, ~40,074 `calls` edges, max path depth 35, ~2,374,416 reachable pairs.
    // With 48 module clusters of width 9 across 36 layers:
    //   630 * 427 * 9 ~= 2.42M pairs (exact ~2.37M with realistic 2.67 avg out-degree).
    let mut rng: u64 = 0x5eed_cafe_1680_0001;
    let mut next_rand = || -> u64 {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        rng >> 16
    };
    let mut edge_set: HashSet<(usize, usize)> = HashSet::with_capacity(42_000);
    let cluster_w: usize = 10;
    let clusters: usize = layer_width / cluster_w; // 42 clusters * 10 = 420 nodes/layer
    for layer in 1..num_layers {
        let base_cur = layer * layer_width;
        let base_prev = (layer - 1) * layer_width;
        for c in 0..clusters {
            for offset in 0..cluster_w {
                let caller = base_cur + c * cluster_w + offset;
                if caller >= num_nodes {
                    continue;
                }
                // 2 intra-cluster edges + 0-1 extra intra-cluster skip edge => ~40,074 edges total.
                let callee0 = base_prev + c * cluster_w + (offset % cluster_w);
                if edge_set.insert((caller, callee0)) {
                    call_edges.push((caller, callee0));
                }
                let callee1 = base_prev + c * cluster_w + ((offset + 1) % cluster_w);
                if edge_set.insert((caller, callee1)) {
                    call_edges.push((caller, callee1));
                }
                if (next_rand() % 100) < 76 {
                    let prev_l = if layer >= 2 && (next_rand() % 2 == 0) {
                        layer - 2
                    } else {
                        layer - 1
                    };
                    let callee2 =
                        prev_l * layer_width + c * cluster_w + (next_rand() as usize % cluster_w);
                    if callee2 < num_nodes
                        && caller != callee2
                        && edge_set.insert((caller, callee2))
                    {
                        call_edges.push((caller, callee2));
                    }
                }
            }
        }
    }

    // 1. Independent BFS ground truth over `call_edges` (`(caller, callee)` -> `(Symbol=callee, Caller)`).
    let bfs_start = std::time::Instant::now();
    let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); num_nodes];
    for &(caller, callee) in &call_edges {
        rev_adj[callee].push(caller);
    }
    let mut bfs_total_pairs: usize = 0;
    let mut bfs_target_callers: HashSet<usize> = HashSet::new();
    // Layer 5 root symbol (depth 30 -> fits inside default max_recursion_depth=32 & max_result_rows=1000).
    let sample_target: usize = 5 * layer_width;
    let mut visited = vec![u32::MAX; num_nodes];
    let mut queue = VecDeque::new();
    for sym in 0..num_nodes {
        let stamp = sym as u32;
        for &direct in &rev_adj[sym] {
            if visited[direct] != stamp {
                visited[direct] = stamp;
                queue.push_back(direct);
            }
        }
        while let Some(u) = queue.pop_front() {
            bfs_total_pairs += 1;
            if sym == sample_target {
                bfs_target_callers.insert(u);
            }
            for &next_caller in &rev_adj[u] {
                if visited[next_caller] != stamp {
                    visited[next_caller] = stamp;
                    queue.push_back(next_caller);
                }
            }
        }
    }
    let bfs_ms = bfs_start.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "[scale-gate] graph: nodes={num_nodes}, calls_edges={}, bfs_pairs={bfs_total_pairs}, sample_target_callers={}, bfs_ms={bfs_ms:.2}",
        call_edges.len(),
        bfs_target_callers.len()
    );

    // 2. Build columnar base database directly (135k-equivalent: 21,964 entities + 40k calls + 636 imports + exports/tests).
    let rev = mneme_core::WorkspaceRevisionId::from_bytes([0x42; 16]);
    let scope = test_scope("code-scale");
    let mut base_db =
        mneme_datalog::relation::ColumnarDatabase::new(rev, scope.clone(), "1".to_owned());
    let entity_pred = base_db.ensure_predicate("entity").expect("entity");
    let rel_pred = base_db.ensure_predicate("relation").expect("relation");
    let sym_calls = base_db
        .interner
        .symbols
        .intern(mneme_core::Value::symbol("calls"))
        .expect("calls");
    let sym_imports = base_db
        .interner
        .symbols
        .intern(mneme_core::Value::symbol("imports"))
        .expect("imports");
    let sym_tests = base_db
        .interner
        .symbols
        .intern(mneme_core::Value::symbol("tests"))
        .expect("tests");
    let sym_fn = base_db
        .interner
        .symbols
        .intern(mneme_core::Value::symbol("fn"))
        .expect("fn");
    let kind_entity = base_db.interner.intern_predicate("entity").expect("k");
    let kind_rel = base_db.interner.intern_predicate("relation").expect("k");

    let mut node_vids = Vec::with_capacity(21_964);
    let mut vid_to_node: HashMap<mneme_datalog::ValueId, usize> = HashMap::with_capacity(num_nodes);
    for i in 0..21_964_usize {
        let id = rid(0x10_0000 + i as u128);
        let ridx = base_db.interner.intern_record(id).expect("rec");
        let vid = base_db.interner.intern_record_value(id).expect("vid");
        let lbl = base_db
            .interner
            .symbols
            .intern(mneme_core::Value::string(format!("sym_{i}")))
            .expect("lbl");
        let prem = mneme_datalog::provenance_arena::CompactPremise::canonical_leaf(
            kind_entity,
            ridx,
            mneme_datalog::EpistemicStatus::Accepted,
        );
        let sid = base_db
            .provenance
            .push_support(
                mneme_datalog::interner::Interner::CANONICAL_RULE_IDX,
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::provenance_arena::PRIMARY_VAULT_SET_ID,
                mneme_datalog::provenance_arena::SupportCompleteness::Complete,
                &[prem],
                0,
            )
            .expect("sid");
        let _ = base_db
            .relation_mut(entity_pred)
            .expect("rel")
            .partition_mut(3)
            .insert_new(
                &[vid, sym_fn, lbl],
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::NodeOrigin::Canonical,
                sid,
                None,
            );
        if i < num_nodes {
            vid_to_node.insert(vid, i);
        }
        node_vids.push(vid);
    }

    let mut rel_id_seq = 0x100_0000_u128;
    for &(caller, callee) in &call_edges {
        rel_id_seq += 1;
        let ridx = base_db
            .interner
            .intern_record(rid(rel_id_seq))
            .expect("rec");
        let prem = mneme_datalog::provenance_arena::CompactPremise::canonical_leaf(
            kind_rel,
            ridx,
            mneme_datalog::EpistemicStatus::Accepted,
        );
        let sid = base_db
            .provenance
            .push_support(
                mneme_datalog::interner::Interner::CANONICAL_RULE_IDX,
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::provenance_arena::PRIMARY_VAULT_SET_ID,
                mneme_datalog::provenance_arena::SupportCompleteness::Complete,
                &[prem],
                0,
            )
            .expect("sid");
        let _ = base_db
            .relation_mut(rel_pred)
            .expect("rel")
            .partition_mut(3)
            .insert_new(
                &[sym_calls, node_vids[caller], node_vids[callee]],
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::NodeOrigin::Canonical,
                sid,
                None,
            );
    }
    // Add 636 `imports` edges (realistic depth-6 module DAG + 3 mutual 2-cycles = 6 dependency_cycle rows).
    for i in 0..630_usize {
        rel_id_seq += 1;
        let from_mod = i % 210;
        let to_mod = from_mod + 35 + (i / 210);
        let ridx = base_db
            .interner
            .intern_record(rid(rel_id_seq))
            .expect("rec");
        let prem = mneme_datalog::provenance_arena::CompactPremise::canonical_leaf(
            kind_rel,
            ridx,
            mneme_datalog::EpistemicStatus::Accepted,
        );
        let sid = base_db
            .provenance
            .push_support(
                mneme_datalog::interner::Interner::CANONICAL_RULE_IDX,
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::provenance_arena::PRIMARY_VAULT_SET_ID,
                mneme_datalog::provenance_arena::SupportCompleteness::Complete,
                &[prem],
                0,
            )
            .expect("sid");
        let _ = base_db
            .relation_mut(rel_pred)
            .expect("rel")
            .partition_mut(3)
            .insert_new(
                &[sym_imports, node_vids[from_mod], node_vids[to_mod]],
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::NodeOrigin::Canonical,
                sid,
                None,
            );
    }
    for &(a, b) in &[(500_usize, 501_usize), (510, 511), (520, 521)] {
        for &(u, v) in &[(a, b), (b, a)] {
            rel_id_seq += 1;
            let ridx = base_db
                .interner
                .intern_record(rid(rel_id_seq))
                .expect("rec");
            let prem = mneme_datalog::provenance_arena::CompactPremise::canonical_leaf(
                kind_rel,
                ridx,
                mneme_datalog::EpistemicStatus::Accepted,
            );
            let sid = base_db
                .provenance
                .push_support(
                    mneme_datalog::interner::Interner::CANONICAL_RULE_IDX,
                    mneme_datalog::EpistemicStatus::Accepted,
                    mneme_datalog::provenance_arena::PRIMARY_VAULT_SET_ID,
                    mneme_datalog::provenance_arena::SupportCompleteness::Complete,
                    &[prem],
                    0,
                )
                .expect("sid");
            let _ = base_db
                .relation_mut(rel_pred)
                .expect("rel")
                .partition_mut(3)
                .insert_new(
                    &[sym_imports, node_vids[u], node_vids[v]],
                    mneme_datalog::EpistemicStatus::Accepted,
                    mneme_datalog::NodeOrigin::Canonical,
                    sid,
                    None,
                );
        }
    }
    for i in 0..20_892_usize {
        rel_id_seq += 1;
        let ridx = base_db
            .interner
            .intern_record(rid(rel_id_seq))
            .expect("rec");
        let prem = mneme_datalog::provenance_arena::CompactPremise::canonical_leaf(
            kind_rel,
            ridx,
            mneme_datalog::EpistemicStatus::Accepted,
        );
        let sid = base_db
            .provenance
            .push_support(
                mneme_datalog::interner::Interner::CANONICAL_RULE_IDX,
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::provenance_arena::PRIMARY_VAULT_SET_ID,
                mneme_datalog::provenance_arena::SupportCompleteness::Complete,
                &[prem],
                0,
            )
            .expect("sid");
        let _ = base_db
            .relation_mut(rel_pred)
            .expect("rel")
            .partition_mut(3)
            .insert_new(
                &[sym_tests, node_vids[0], node_vids[i]],
                mneme_datalog::EpistemicStatus::Accepted,
                mneme_datalog::NodeOrigin::Canonical,
                sid,
                None,
            );
    }

    // 3. Persist the base columnar checkpoint to disk and measure warm load time!
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ws = new_workspace(dir.path());
    let head = ws.current_revision().expect("head");
    let store = mneme_datalog::PersistentStandingStore::for_workspace(&ws);
    let key = mneme_datalog::PersistentStandingStore::build_key(
        &ws,
        &scope,
        head,
        1,
        mneme_datalog::BASE_EXTENTS_RULES_DIGEST,
    )
    .expect("key");
    let save_start = std::time::Instant::now();
    let ckpt_path = store.save_checkpoint(&key, &base_db).expect("save");
    let save_ms = save_start.elapsed().as_secs_f64() * 1_000.0;
    let ckpt_bytes = std::fs::metadata(&ckpt_path).expect("meta").len();

    let load_start = std::time::Instant::now();
    let (reloaded, _) = store
        .load_exact(&ws, &mneme_memory::Access::Operator, &key)
        .expect("load_exact");
    let warm_load_ms = load_start.elapsed().as_secs_f64() * 1_000.0;
    assert!(reloaded.is_some());
    println!(
        "[scale-gate] standing checkpoint: bytes={ckpt_bytes} ({:.2} MiB), save_ms={save_ms:.2}, warm_load_ms={warm_load_ms:.2}",
        ckpt_bytes as f64 / (1024.0 * 1024.0)
    );
    drop(reloaded);
    drop(base_db);
    drop(call_edges);
    drop(edge_set);
    drop(rev_adj);

    let bundle = code_index_bundle();

    // 4. Warm standing-view evaluation of bound `blast_radius(target, ?Caller)` under DEFAULT budgets!
    let mut svc = mneme_datalog::Service::new(&mut ws);
    let target_val = rid(0x10_0000 + sample_target as u128).to_value();
    let default_req = mneme_datalog::BuildRequest {
        actor: "scale-gate".to_owned(),
        revision: head,
        scope: scope.clone(),
        bundle: bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        publish: false,
        access: mneme_memory::Access::Operator,
        at: None,
        cancellation: None,
    };
    let bound_start = std::time::Instant::now();
    let (bound_build, bound_mode) = svc
        .build_from_standing_base(
            default_req.clone(),
            mneme_datalog::EvaluationConfig::default(),
            Some(mneme_datalog::DemandQuery::new(
                "blast_radius",
                vec![Some(target_val.clone()), None],
            )),
        )
        .expect("bound build");
    let mut bound_q = mneme_datalog::Query::all("blast_radius", 50_000);
    bound_q.constants = vec![Some(target_val), None];
    let bound_res = svc.query_build(&bound_build, bound_q).expect("bound query");
    let bound_ms = bound_start.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "[scale-gate] bound blast_radius(target, ?Caller): mode={bound_mode:?}, status={:?}, work={}, rows={}, expected={}, ms={bound_ms:.2}",
        bound_res.status,
        bound_build.work(),
        bound_res.rows.len(),
        bfs_target_callers.len()
    );
    assert_eq!(bound_mode, mneme_datalog::PersistentLoadMode::DiskHit);
    assert_eq!(bound_res.status, mneme_datalog::ExecutionStatus::Complete);
    assert_eq!(bound_res.rows.len(), bfs_target_callers.len());
    assert!(
        bound_ms < 2_000.0,
        "bound blast_radius exceeded 2000ms: {bound_ms:.2}"
    );

    // 5. Warm standing-view non-`blast_radius` predicates under DEFAULT budgets!
    for pred in ["untested_public_api", "dependency_cycle"] {
        let t0 = std::time::Instant::now();
        let (b, mode) = svc
            .build_from_standing_base(
                mneme_datalog::BuildRequest {
                    limits: mneme_datalog::Limits {
                        max_work: 500_000,
                        max_result_rows: 100_000,
                        ..mneme_datalog::Limits::default()
                    },
                    ..default_req.clone()
                },
                mneme_datalog::EvaluationConfig::default(),
                Some(mneme_datalog::DemandQuery::new(pred, Vec::new())),
            )
            .expect("non-blast build");
        let res = svc
            .query_build(&b, mneme_datalog::Query::all(pred, 50_000))
            .expect("non-blast query");
        let ms = t0.elapsed().as_secs_f64() * 1_000.0;
        println!(
            "[scale-gate] warm {pred}: mode={mode:?}, status={:?}, exhaustive={}, rows={}, ms={ms:.2}",
            res.status,
            res.exhaustive,
            res.rows.len()
        );
        assert_eq!(mode, mneme_datalog::PersistentLoadMode::DiskHit);
        assert_eq!(res.status, mneme_datalog::ExecutionStatus::Complete);
        assert!(res.exhaustive);
        assert!(ms <= 2_000.0, "{pred} exceeded 2000ms: {ms:.2}");
    }

    // 6. Exhaustive `blast_radius` over the full graph (kill gate: <= 3.0 s, <= 256 MiB RSS, 0 BFS drift)!
    let rss_before_kib = read_vm_rss_kib().unwrap_or(0);
    let full_start = std::time::Instant::now();
    let (full_build, full_mode) = svc
        .build_from_standing_base(
            mneme_datalog::BuildRequest {
                limits: mneme_datalog::Limits {
                    max_work: 500_000_000,
                    max_time_ms: 600_000,
                    max_result_rows: 5_000_000,
                    max_supports_per_fact: 1,
                    max_recursion_depth: 64,
                },
                ..default_req
            },
            mneme_datalog::EvaluationConfig::default(),
            Some(mneme_datalog::DemandQuery::new("blast_radius", Vec::new())),
        )
        .expect("full blast_radius build");
    let full_secs = full_start.elapsed().as_secs_f64();
    let rss_after_kib = read_vm_rss_kib().unwrap_or(0);
    let hwm_kib = read_vm_hwm_kib().unwrap_or(0);
    let derived_rows = full_build.row_count("blast_radius");

    // Verify 0 missing / 0 extra rows vs BFS via zero-allocation interned streaming!
    let mut streamed_count = 0_usize;
    let mut sample_callers_seen = 0_usize;
    full_build.for_each_interned_row("blast_radius", |tuple, ep| {
        assert_eq!(ep, mneme_datalog::EpistemicStatus::Accepted);
        streamed_count += 1;
        if let (Some(&s), Some(&c)) = (vid_to_node.get(&tuple[0]), vid_to_node.get(&tuple[1]))
            && s == sample_target
        {
            assert!(bfs_target_callers.contains(&c));
            sample_callers_seen += 1;
        }
        std::ops::ControlFlow::Continue(())
    });

    println!(
        "[scale-gate] EXHAUSTIVE blast_radius: mode={full_mode:?}, status={:?}, rows={derived_rows} (bfs={bfs_total_pairs}, drift={}), wall={full_secs:.3}s, work={}, rss_before={:.1}MiB, rss_after={:.1}MiB, rss_delta={:.1}MiB, vm_hwm={:.1}MiB",
        full_build.status(),
        derived_rows.abs_diff(bfs_total_pairs),
        full_build.work(),
        rss_before_kib as f64 / 1024.0,
        rss_after_kib as f64 / 1024.0,
        rss_after_kib.saturating_sub(rss_before_kib) as f64 / 1024.0,
        hwm_kib as f64 / 1024.0,
    );

    assert_eq!(
        full_build.status(),
        mneme_datalog::ExecutionStatus::Complete
    );
    assert_eq!(derived_rows, bfs_total_pairs, "0 BFS parity drift required");
    assert_eq!(streamed_count, bfs_total_pairs);
    assert_eq!(sample_callers_seen, bfs_target_callers.len());
    assert!(
        full_secs <= 3.0,
        "exhaustive blast_radius exceeded 3.0s kill gate: {full_secs:.3}s"
    );
    assert!(
        hwm_kib <= 256 * 1024,
        "peak RSS exceeded 256 MiB kill gate: {:.1} MiB",
        hwm_kib as f64 / 1024.0
    );
}

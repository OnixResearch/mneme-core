//! Integration tests for Datalog `verdict/6` base predicate projection and
//! staleness derivation (`stale_verdict`) on artifact or toolchain digest drift.

const FIXED_CLOCK_NANOS: i64 = 1_700_000_000_000_000_000;

fn scope() -> Result<mneme_core::ScopeId, Box<dyn std::error::Error>> {
    Ok(mneme_core::ScopeId::new(
        mneme_core::ScopeClass::Project,
        "lakatos",
    )?)
}

fn fixed_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(FIXED_CLOCK_NANOS),
        )),
        Box::new(mneme_store::NoFaults),
    )
}

fn make_entity_draft(
    id_byte: u8,
    kind: &str,
    label: &str,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([id_byte.wrapping_add(0x40); 16]),
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol(kind),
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
}

fn make_relation_draft(
    id_byte: u8,
    rel_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    let from_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![from.to_value(), mneme_core::Value::symbol("entity")],
    );
    let to_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![to.to_value(), mneme_core::Value::symbol("entity")],
    );
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([id_byte.wrapping_add(0x60); 16]),
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(rel_type),
            ),
            (mneme_core::Symbol::from("from"), from_ref),
            (mneme_core::Symbol::from("to"), to_ref),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn make_verdict_episode_draft(
    id_byte: u8,
    target_id: mneme_core::RecordId,
    verdict: &mneme_core::OracleVerdict,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    let occurred =
        mneme_core::ValidTime::instant(mneme_core::Timestamp::from_nanos(FIXED_CLOCK_NANOS))
            .to_value();
    let target_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![target_id.to_value(), mneme_core::Value::symbol("entity")],
    );
    mneme_store::RecordDraft {
        schema_version: 2,
        kind: mneme_core::RecordKind::Episode,
        record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([id_byte.wrapping_add(0x80); 16]),
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("actor"),
                mneme_core::Value::string(verdict.tool.clone()),
            ),
            (
                mneme_core::Symbol::from("episode-type"),
                mneme_core::Value::symbol("oracle_verdict"),
            ),
            (mneme_core::Symbol::from("occurred"), occurred),
            (
                mneme_core::Symbol::from("summary"),
                mneme_core::Value::string(format!("{}: {}", verdict.tool, verdict.outcome)),
            ),
            (
                mneme_core::Symbol::from("oracle-kind"),
                mneme_core::Value::symbol(verdict.tool.clone()),
            ),
            (
                mneme_core::Symbol::from("verdict"),
                mneme_core::Value::symbol(verdict.outcome.clone()),
            ),
            (mneme_core::Symbol::from("target-entity"), target_ref),
            (
                mneme_core::Symbol::from("oracle-verdict"),
                verdict.to_value(),
            ),
        ]),
    }
}

#[test]
fn datalog_projects_verdict_6_and_derives_stale_verdict() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = tempfile::tempdir()?;
    let sc = scope()?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;

    let target_id = mneme_core::RecordId::from_bytes([0x01; 16]);
    let head_digest_id = mneme_core::RecordId::from_bytes([0x03; 16]);
    let old_digest = "aa".repeat(32);
    let new_digest = "ff".repeat(32);
    let toolchain_digest = "bb".repeat(32);

    let verdict = mneme_core::OracleVerdict {
        tool: "just-proofs".to_owned(),
        target: "crates/mneme-kernel".to_owned(),
        outcome: "verified".to_owned(),
        artifact_digest: old_digest.clone(),
        toolchain_digest: toolchain_digest.clone(),
        eval_rev: "rev-1".to_owned(),
        receipt: Some(mneme_core::ReproducibilityReceipt {
            subject_digest: old_digest,
            git_rev: "rev-1".to_owned(),
            flake_lock_digest: toolchain_digest,
            command_spec_digest: "cc".repeat(32),
            seed_class: "deterministic".to_owned(),
            boundary_conditions: vec!["no-std".to_owned()],
            outcome: "verified".to_owned(),
            metrics_digest: "dd".repeat(32),
        }),
    };

    let base = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "verdict-seed".to_owned(),
        records: vec![
            make_entity_draft(0x01, "file", "crates/mneme-kernel/src/lib.rs", &sc),
            make_verdict_episode_draft(0x02, target_id, &verdict, &sc),
            make_entity_draft(0x03, "digest", &new_digest, &sc),
            make_relation_draft(
                0x04,
                "current_subject_digest",
                target_id,
                head_digest_id,
                &sc,
            ),
        ],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "verdict-staleness-test".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([
            ("verdict".to_owned(), 6),
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "verdict".to_owned(),
            "entity".to_owned(),
            "relation".to_owned(),
        ]),
        rules: vec![mneme_datalog::Rule::new(
            "stale-on-subject-drift",
            mneme_datalog::Atom::new(
                "stale_verdict",
                vec![
                    mneme_datalog::Term::var("V"),
                    mneme_datalog::Term::var("Target"),
                ],
            ),
            vec![
                mneme_datalog::Literal::Positive(mneme_datalog::Atom::new(
                    "verdict",
                    vec![
                        mneme_datalog::Term::var("V"),
                        mneme_datalog::Term::var("Target"),
                        mneme_datalog::Term::var("Outcome"),
                        mneme_datalog::Term::var("Digest"),
                        mneme_datalog::Term::var("Toolchain"),
                        mneme_datalog::Term::var("Rev"),
                    ],
                )),
                mneme_datalog::Literal::Positive(mneme_datalog::Atom::new(
                    "relation",
                    vec![
                        mneme_datalog::Term::constant(mneme_core::Value::symbol(
                            "current_subject_digest",
                        )),
                        mneme_datalog::Term::var("Target"),
                        mneme_datalog::Term::var("DigestEnt"),
                    ],
                )),
                mneme_datalog::Literal::Positive(mneme_datalog::Atom::new(
                    "entity",
                    vec![
                        mneme_datalog::Term::var("DigestEnt"),
                        mneme_datalog::Term::constant(mneme_core::Value::symbol("digest")),
                        mneme_datalog::Term::var("HeadDigest"),
                    ],
                )),
                mneme_datalog::Literal::Compare {
                    op: mneme_datalog::CompareOp::Ne,
                    left: mneme_datalog::Term::var("Digest"),
                    right: mneme_datalog::Term::var("HeadDigest"),
                },
            ],
        )],
    });

    let head_rev = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build = service.build(mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        scope: sc.clone(),
        revision: head_rev,
        bundle,
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access: mneme_memory::Access::scopes([sc]),
        at: None,
    })?;

    let verdicts = service.query_build(&build, mneme_datalog::Query::all("verdict", 16))?;
    assert_eq!(verdicts.rows.len(), 1);
    let stale = service.query_build(&build, mneme_datalog::Query::all("stale_verdict", 16))?;
    assert_eq!(stale.rows.len(), 1);
    assert_eq!(
        stale.rows[0].values[0],
        mneme_core::RecordId::from_bytes([0x02; 16]).to_value()
    );
    assert_eq!(stale.rows[0].values[1], target_id.to_value());
    Ok(())
}

#[test]
fn typed_oracle_verdict_v7_projects_to_verdict_6_and_respects_retraction_and_suppression()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let sc = scope()?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([sc.clone()]);

    let hypothesis_id = mneme_core::RecordId::from_bytes([0x21; 16]);
    let source_id = mneme_core::RecordId::from_bytes([0x22; 16]);
    let source_rev = mneme_core::RevisionId::from_bytes([0x23; 16]);
    let verdict_id = mneme_core::RecordId::from_bytes([0x24; 16]);
    let verdict_rev1 = mneme_core::RevisionId::from_bytes([0x25; 16]);
    let verdict_rev2 = mneme_core::RevisionId::from_bytes([0x26; 16]);
    let source_bytes = b"fn proof() -> bool { true }\n";

    let (source_draft, source_blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        &sc,
        mneme_memory::SourceOptions {
            media_type: "text/plain",
            bytes: source_bytes,
            entity: Some(hypothesis_id),
            path_hint: Some("src/proof.rs"),
        },
    )?;
    let artifact_digest = mneme_core::format_artifact_digest(
        mneme_core::ContentDigest::of_source_bytes(source_bytes),
    );
    let toolchain_digest = format!("blake3:{}", "bb".repeat(32));
    let verdict_draft = mneme_memory::build_oracle_verdict(mneme_memory::OracleVerdictOptions {
        record_id: verdict_id,
        revision_id: verdict_rev1,
        scope: &sc,
        oracle_kind: "just-proofs",
        artifact_digest: &artifact_digest,
        outcome: mneme_core::OracleVerdictOutcome::Verified,
        hypothesis: mneme_core::Reference::local(hypothesis_id, mneme_core::RecordKind::Entity),
        boundary_conditions: Some("no-std".to_owned()).as_deref(),
        artifact_sources: vec![mneme_core::Reference::pinned(
            source_id,
            source_rev,
            mneme_core::RecordKind::SourceRevision,
        )],
        receipt: Some(mneme_core::ReproducibilityReceipt {
            subject_digest: artifact_digest.clone(),
            git_rev: "rev-v7-1".to_owned(),
            flake_lock_digest: toolchain_digest.clone(),
            command_spec_digest: format!("blake3:{}", "cc".repeat(32)),
            seed_class: "deterministic".to_owned(),
            boundary_conditions: vec!["no-std".to_owned()],
            outcome: "verified".to_owned(),
            metrics_digest: format!("blake3:{}", "dd".repeat(32)),
        }),
        status: mneme_core::OracleVerdictStatus::Accepted,
    });

    let base = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "typed-verdict-seed".to_owned(),
        records: vec![
            make_entity_draft(0x21, "hypothesis", "kernel soundness", &sc),
            source_draft,
            verdict_draft,
        ],
        source_blobs: vec![source_blob],
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;

    let verdict_bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "typed-verdict-check".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([("verdict".to_owned(), 6)]),
        complete_predicates: std::collections::BTreeSet::from(["verdict".to_owned()]),
        rules: Vec::new(),
    });

    // 1. Accepted schema v7 OracleVerdict projects into verdict/6.
    let head_rev = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build = service.build(mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        scope: sc.clone(),
        revision: head_rev,
        bundle: verdict_bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access: access.clone(),
        at: None,
    })?;
    let rows = service.query_build(&build, mneme_datalog::Query::all("verdict", 16))?;
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(
        rows.rows[0].values,
        vec![
            verdict_id.to_value(),
            hypothesis_id.to_value(),
            mneme_core::Value::symbol("verified"),
            mneme_core::Value::string(artifact_digest.clone()),
            mneme_core::Value::string(toolchain_digest.clone()),
            mneme_core::Value::string("rev-v7-1"),
        ]
    );
    assert_eq!(
        rows.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );

    // 2. Retracting the verdict via replacement revision removes it from verdict/6.
    let snap = ws.snapshot()?;
    let prev_env = snap
        .records
        .iter()
        .find(|r| r.record_id == verdict_id)
        .ok_or("committed verdict missing")?
        .clone();
    let retracted_draft = mneme_memory::build_oracle_verdict_revision(
        &prev_env,
        verdict_rev2,
        mneme_core::OracleVerdictStatus::Retracted,
    )?;
    let base2 = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base: base2,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "typed-verdict-retract".to_owned(),
        records: vec![retracted_draft],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    let head2 = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build2 = service.build(mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        scope: sc.clone(),
        revision: head2,
        bundle: verdict_bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access: access.clone(),
        at: None,
    })?;
    let rows2 = service.query_build(&build2, mneme_datalog::Query::all("verdict", 16))?;
    assert!(
        rows2.rows.is_empty(),
        "retracted oracle-verdict must not project to verdict/6"
    );

    // 3. Forgetting a cited artifact-source suppresses dependent OracleVerdict from verdict/6.
    let verdict2_id = mneme_core::RecordId::from_bytes([0x27; 16]);
    let verdict2_rev = mneme_core::RevisionId::from_bytes([0x28; 16]);
    let verdict2_draft = mneme_memory::build_oracle_verdict(mneme_memory::OracleVerdictOptions {
        record_id: verdict2_id,
        revision_id: verdict2_rev,
        scope: &sc,
        oracle_kind: "just-proofs",
        artifact_digest: &artifact_digest,
        outcome: mneme_core::OracleVerdictOutcome::Verified,
        hypothesis: mneme_core::Reference::local(hypothesis_id, mneme_core::RecordKind::Entity),
        boundary_conditions: None,
        artifact_sources: vec![mneme_core::Reference::pinned(
            source_id,
            source_rev,
            mneme_core::RecordKind::SourceRevision,
        )],
        receipt: None,
        status: mneme_core::OracleVerdictStatus::Accepted,
    });
    let base3 = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base: base3,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "typed-verdict-2".to_owned(),
        records: vec![verdict2_draft],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    let head3 = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build3 = service.build(mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        scope: sc.clone(),
        revision: head3,
        bundle: verdict_bundle.clone(),
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access: access.clone(),
        at: None,
    })?;
    assert_eq!(
        service
            .query_build(&build3, mneme_datalog::Query::all("verdict", 16))?
            .rows
            .len(),
        1
    );

    let forget_base = ws.current_revision()?;
    let _ = mneme_retention::Engine::new(&mut ws).execute(mneme_retention::Request {
        actor: "test".to_owned(),
        scope: sc.clone(),
        base_revision: forget_base,
        idempotency_key: "forget-verdict-source".to_owned(),
        operation: mneme_retention::OperationKind::Forget,
        selector: mneme_retention::Selector::Source(source_id),
        effective: None,
        policy: mneme_retention::Policy {
            version: mneme_retention::POLICY_VERSION.to_owned(),
            retain_assertion_after_prune: true,
            block_content_replay: true,
            retain_withdrawn_evidence_metadata: true,
        },
    })?;
    let head4 = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build4 = service.build(mneme_datalog::BuildRequest {
        actor: "test".to_owned(),
        scope: sc.clone(),
        revision: head4,
        bundle: verdict_bundle,
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access,
        at: None,
    })?;
    let rows4 = service.query_build(&build4, mneme_datalog::Query::all("verdict", 16))?;
    assert!(
        rows4.rows.is_empty(),
        "forgetting cited artifact-source must suppress oracle-verdict from verdict/6"
    );
    Ok(())
}

#[test]
fn typed_oracle_verdict_v7_respects_dual_graph_epistemic_isolation_and_suppression()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let sc = scope()?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([sc.clone()]);

    let asset_id = mneme_core::RecordId::from_bytes([0x31; 16]);
    let verdict_id = mneme_core::RecordId::from_bytes([0x32; 16]);
    let rev1 = mneme_core::RevisionId::from_bytes([0x33; 16]);
    let rev2 = mneme_core::RevisionId::from_bytes([0x34; 16]);
    let rev3 = mneme_core::RevisionId::from_bytes([0x35; 16]);
    let artifact_digest = format!("blake3:{}", "ee".repeat(32));

    // 1. Proposed OracleVerdict MUST NOT promote on Dual-Graph Accepted plane.
    let proposed_verdict = mneme_memory::build_oracle_verdict(mneme_memory::OracleVerdictOptions {
        record_id: verdict_id,
        revision_id: rev1,
        scope: &sc,
        oracle_kind: "cargo-test",
        artifact_digest: &artifact_digest,
        outcome: mneme_core::OracleVerdictOutcome::Verified,
        hypothesis: mneme_core::Reference::local(asset_id, mneme_core::RecordKind::Entity),
        boundary_conditions: None,
        artifact_sources: Vec::new(),
        receipt: None,
        status: mneme_core::OracleVerdictStatus::Proposed,
    });
    let base1 = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base: base1,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "dg-proposed-verdict".to_owned(),
        records: vec![
            make_entity_draft(0x31, "module", "crates/mneme-core", &sc),
            proposed_verdict,
        ],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    let report_proposed = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &sc,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_proposed.is_complete);
    assert!(
        report_proposed.covered_assets.is_empty(),
        "proposed oracle-verdict must not cover asset on Accepted plane"
    );
    assert_eq!(report_proposed.uncovered_assets, vec![asset_id]);

    // 2. Accepting the OracleVerdict covers the asset on the Accepted plane.
    let snap1 = ws.snapshot()?;
    let prev_env = snap1
        .records
        .iter()
        .find(|r| r.record_id == verdict_id)
        .ok_or("verdict rev1 missing")?
        .clone();
    let accepted_verdict = mneme_memory::build_oracle_verdict_revision(
        &prev_env,
        rev2,
        mneme_core::OracleVerdictStatus::Accepted,
    )?;
    let base2 = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base: base2,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "dg-accept-verdict".to_owned(),
        records: vec![accepted_verdict],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    let report_accepted = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &sc,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_accepted.is_complete);
    assert_eq!(report_accepted.covered_assets, vec![asset_id]);
    assert!(report_accepted.uncovered_assets.is_empty());

    // 3. Retention suppression (Withdrawn) on the Accepted verdict uncovers the asset.
    let accepted_snap = ws.snapshot()?;
    let withdrawn_view = mneme_memory::View::with_retention(
        accepted_snap,
        ws.root(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        vec![mneme_store::RetentionSuppression {
            operation_id: "test-withdraw-op".to_owned(),
            target: verdict_id,
            target_kind: mneme_core::RecordKind::OracleVerdict.symbol().to_owned(),
            revision: Some(rev2),
            content_digest: None,
            mode: mneme_store::SuppressionMode::Withdrawn,
            generation: 1,
        }],
    )
    .with_access(access.clone());
    let report_withdrawn = mneme_datalog::evaluate_dual_graph_coverage_in_view(
        &withdrawn_view,
        &sc,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_withdrawn.is_complete);
    assert!(
        report_withdrawn.covered_assets.is_empty(),
        "withdrawn oracle-verdict must not cover asset"
    );
    assert_eq!(report_withdrawn.uncovered_assets, vec![asset_id]);

    // 4. Retracting the Accepted verdict uncovers the asset.
    let snap2 = ws.snapshot()?;
    let prev_env2 = snap2
        .records
        .iter()
        .find(|r| r.record_id == verdict_id)
        .ok_or("verdict rev2 missing")?
        .clone();
    let retracted_verdict = mneme_memory::build_oracle_verdict_revision(
        &prev_env2,
        rev3,
        mneme_core::OracleVerdictStatus::Retracted,
    )?;
    let base3 = ws.current_revision()?;
    let _ = ws.commit(mneme_store::CommitCommand {
        base: base3,
        actor: "test".to_owned(),
        scope: sc.clone(),
        idempotency_key: "dg-retract-verdict".to_owned(),
        records: vec![retracted_verdict],
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    let report_retracted = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &sc,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_retracted.is_complete);
    assert!(report_retracted.covered_assets.is_empty());
    assert_eq!(report_retracted.uncovered_assets, vec![asset_id]);
    Ok(())
}

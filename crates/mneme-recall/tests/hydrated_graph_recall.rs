//! Comprehensive integration and property tests for `OnixResearch/mneme-core#62`:
//! - Controlled multi-hop ablation (hydrated GraphPpr + hydrated entity-seeded
//!   expansion vs lexical-only and raw unhydrated structured expansion),
//! - Epistemic e-graph `same_entity` equivalence, `ExplicitOnly` gating, and
//!   immediate split on retraction or retention `Forget`,
//! - Cross-scope and erasure isolation (zero-ULP drift and zero degree leak),
//! - Independent corroboration-root anti-inflation against K=10 duplicate
//!   derivations of one root,
//! - Determinism and `WorkBudget` / tight-bound completeness accounting.
// Integration tests panic on fixture setup failure via `expect`.
#![allow(clippy::expect_used)]
// Octet structural exception: domain-qualified names and macro-only imports are intentional

const ACTOR: &str = "hydrated-recall-test";

type TestError = Box<dyn std::error::Error>;

fn rec(tag: u8, index: u8) -> mneme_core::RecordId {
    let mut bytes = [tag; 16];
    bytes[1] = index;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u8, index: u8) -> mneme_core::RevisionId {
    let mut bytes = [tag; 16];
    bytes[1] = index;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn new_workspace() -> Result<(tempfile::TempDir, mneme_store::Workspace), TestError> {
    let temp = tempfile::tempdir()?;
    let workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )?;
    Ok((temp, workspace))
}

fn commit(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    source_blobs: Vec<mneme_store::SourceBlobDraft>,
) -> Result<(), TestError> {
    let base = workspace.current_revision()?;
    workspace.commit(mneme_store::CommitCommand {
        base,
        actor: ACTOR.to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs,
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    Ok(())
}

fn draft(
    scope: &mneme_core::ScopeId,
    kind: mneme_core::RecordKind,
    ids: (mneme_core::RecordId, mneme_core::RevisionId),
    payload: mneme_core::Payload,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind,
        record_id: ids.0,
        revision_id: ids.1,
        predecessor: None,
        scope: scope.clone(),
        payload,
    }
}

fn entity_payload(label: &str) -> mneme_core::Payload {
    mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("entity-type"),
            mneme_core::Value::symbol("service"),
        ),
        (
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(label),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::dictionary([]),
        ),
    ])
}

fn relation_payload(
    relation_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
    status: Option<&str>,
) -> mneme_core::Payload {
    let props = match status {
        Some(value) => mneme_core::Value::dictionary([(
            mneme_core::Value::symbol("status"),
            mneme_core::Value::symbol(value),
        )]),
        None => mneme_core::Value::dictionary([]),
    };
    mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("relation-type"),
            mneme_core::Value::symbol(relation_type),
        ),
        (
            mneme_core::Symbol::from("from"),
            mneme_core::Reference::local(from, mneme_core::RecordKind::Entity).to_value(),
        ),
        (
            mneme_core::Symbol::from("to"),
            mneme_core::Reference::local(to, mneme_core::RecordKind::Entity).to_value(),
        ),
        (mneme_core::Symbol::from("properties"), props),
    ])
}

struct ClaimSpec<'a> {
    key: &'a str,
    subject: mneme_core::RecordId,
    predicate: &'a str,
    value: mneme_core::Value,
    source_text: &'a str,
    slot: u8,
    accept: bool,
}

fn add_claim_with_source(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    spec: &ClaimSpec<'_>,
) -> Result<
    (
        mneme_core::RecordId,
        mneme_core::RecordId,
        mneme_core::RevisionId,
    ),
    TestError,
> {
    let src_id = rec(14, spec.slot);
    let src_rev = rev(14, spec.slot);
    let ev_id = rec(15, spec.slot);
    let ev_rev = rev(15, spec.slot);
    let claim_id = rec(16, spec.slot);
    let claim_rev = rev(16, spec.slot);

    let (source, blob) = mneme_memory::build_source(
        src_id,
        src_rev,
        scope,
        mneme_memory::SourceOptions {
            bytes: spec.source_text.as_bytes(),
            media_type: "text/plain",
            entity: Some(spec.subject),
            path_hint: None,
        },
    )?;
    commit(
        workspace,
        scope,
        &format!("{}-src", spec.key),
        vec![source],
        vec![blob],
    )?;

    let end = u64::try_from(spec.source_text.len())?.saturating_sub(1);
    let evidence = mneme_memory::build_evidence(
        ev_id,
        ev_rev,
        scope,
        mneme_memory::EvidenceOptions {
            assertion: claim_id,
            source: src_id,
            source_revision: src_rev,
            span: Some(mneme_core::SourceSpan::new(0, end)?),
            anchor: Some(spec.predicate),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let assertion = mneme_memory::build_proposed_assertion(
        claim_id,
        claim_rev,
        scope,
        mneme_memory::ProposedAssertionOptions {
            subject: spec.subject,
            predicate: spec.predicate,
            value: spec.value.clone(),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                ev_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    commit(
        workspace,
        scope,
        &format!("{}-claim", spec.key),
        vec![evidence, assertion],
        Vec::new(),
    )?;

    if spec.accept {
        accept_assertion(workspace, scope, spec.key, claim_id, spec.slot)?;
    }
    Ok((claim_id, src_id, src_rev))
}

fn accept_assertion(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    claim_id: mneme_core::RecordId,
    slot: u8,
) -> Result<(), TestError> {
    let input_revision = workspace.current_revision()?;
    let current = workspace
        .record_revisions(claim_id)?
        .into_iter()
        .last()
        .ok_or("proposed claim missing revision")?;
    let decision = mneme_memory::build_decision(
        rec(17, slot),
        rev(17, slot),
        scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: claim_id,
            actor: ACTOR,
            policy: "hydrated-test/v1",
            input_revision,
            outcome: "accepted",
            rationale: "test acceptance",
            evidence: &[],
            related: &[],
        },
    );
    let accepted = mneme_memory::build_assertion_revision(
        &current,
        rev(18, slot),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(rec(17, slot), mneme_core::RecordKind::Decision),
        None,
    );
    commit(
        workspace,
        scope,
        &format!("{key}-accept"),
        vec![decision, accepted],
        Vec::new(),
    )
}

fn retract_assertion(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    claim_id: mneme_core::RecordId,
    slot: u8,
) -> Result<(), TestError> {
    let input_revision = workspace.current_revision()?;
    let current = workspace
        .record_revisions(claim_id)?
        .into_iter()
        .last()
        .ok_or("accepted claim missing revision")?;
    let decision = mneme_memory::build_decision(
        rec(19, slot),
        rev(19, slot),
        scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Retraction,
            target: claim_id,
            actor: ACTOR,
            policy: "hydrated-test/v1",
            input_revision,
            outcome: "retracted",
            rationale: "test retraction",
            evidence: &[],
            related: &[],
        },
    );
    let retracted = mneme_memory::build_assertion_revision(
        &current,
        rev(20, slot),
        mneme_core::Lifecycle::Retracted,
        mneme_core::Reference::local(rec(19, slot), mneme_core::RecordKind::Decision),
        None,
    );
    commit(
        workspace,
        scope,
        &format!("{key}-retract"),
        vec![decision, retracted],
        Vec::new(),
    )
}

fn forget_source(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    source_id: mneme_core::RecordId,
) -> Result<(), TestError> {
    let policy = mneme_retention::Policy {
        version: mneme_retention::POLICY_VERSION.to_owned(),
        retain_assertion_after_prune: false,
        block_content_replay: true,
        retain_withdrawn_evidence_metadata: true,
    };
    let base_revision = workspace.current_revision()?;
    mneme_retention::Engine::new(workspace).execute(mneme_retention::Request {
        actor: ACTOR.to_owned(),
        scope: scope.clone(),
        base_revision,
        idempotency_key: key.to_owned(),
        operation: mneme_retention::OperationKind::Forget,
        selector: mneme_retention::Selector::Source(source_id),
        effective: None,
        policy,
    })?;
    Ok(())
}

struct DerivedSourceSpec<'a> {
    key: &'a str,
    source_id: mneme_core::RecordId,
    source_rev: mneme_core::RevisionId,
    subject: mneme_core::RecordId,
    parent: mneme_core::SourcePin,
    text: &'a str,
}

fn add_derived_source(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    spec: &DerivedSourceSpec<'_>,
) -> Result<(), TestError> {
    let (mut source, blob) = mneme_memory::build_source(
        spec.source_id,
        spec.source_rev,
        scope,
        mneme_memory::SourceOptions {
            bytes: spec.text.as_bytes(),
            media_type: "text/plain",
            entity: Some(spec.subject),
            path_hint: None,
        },
    )?;
    source.payload.insert(
        mneme_core::Symbol::from("derived-from"),
        mneme_core::Reference::pinned(
            spec.parent.source(),
            spec.parent.revision(),
            mneme_core::RecordKind::SourceRevision,
        )
        .to_value(),
    );
    commit(workspace, scope, spec.key, vec![source], vec![blob])
}

fn candidate_has_pinned_span(candidate: &mneme_recall::Candidate) -> bool {
    match candidate.content_kind {
        mneme_recall::ContentKind::Claim => candidate
            .evidence
            .iter()
            .any(|ev| ev.source_revision.is_some() && ev.span.is_some()),
        mneme_recall::ContentKind::SourceExcerpt => {
            candidate.source_revision.is_some() && candidate.span.is_some()
        }
        _ => false,
    }
}

struct AblationMetrics {
    recall_at_10: f64,
    ndcg_at_10: f64,
    citable_span_coverage: f64,
    structured_rows: usize,
}

fn evaluate_ablation(
    candidates: &[mneme_recall::Candidate],
    gold_roots: &std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
) -> AblationMetrics {
    let mut hit_roots = std::collections::BTreeSet::new();
    let mut span_hit_roots = std::collections::BTreeSet::new();
    let mut dcg = 0.0_f64;
    let mut structured_rows = 0_usize;

    for (rank, candidate) in candidates.iter().take(10).enumerate() {
        if candidate.content_kind == mneme_recall::ContentKind::StructuredRow {
            structured_rows = structured_rows.saturating_add(1);
            continue;
        }
        let is_citable = matches!(
            candidate.content_kind,
            mneme_recall::ContentKind::Claim | mneme_recall::ContentKind::SourceExcerpt
        );
        if !is_citable {
            continue;
        }
        let mut newly_hit = false;
        for root in &candidate.ancestry_roots {
            if gold_roots.contains(root) {
                if hit_roots.insert(*root) {
                    newly_hit = true;
                }
                if candidate_has_pinned_span(candidate) {
                    span_hit_roots.insert(*root);
                }
            }
        }
        if newly_hit {
            dcg += 1.0 / ((rank as f64) + 2.0).log2();
        }
    }

    let ideal_count = gold_roots.len().min(10);
    let idcg: f64 = (0..ideal_count)
        .map(|rank| 1.0 / ((rank as f64) + 2.0).log2())
        .sum();
    let total_gold = gold_roots.len().max(1) as f64;
    AblationMetrics {
        recall_at_10: (hit_roots.len() as f64) / total_gold,
        ndcg_at_10: if idcg > 0.0 { dcg / idcg } else { 0.0 },
        citable_span_coverage: (span_hit_roots.len() as f64) / total_gold,
        structured_rows,
    }
}

#[test]
fn controlled_multihop_ablation_beats_lexical_and_unhydrated_structured() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "ablation").expect("scope");

    // Seed -> hop1_a -> hop2_a (plus alias_a == hop1_a via accepted same_entity assertion
    // and alias_b == hop2_a via accepted same_entity relation),
    // Seed -> hop1_b -> hop2_b.
    let e_seed = rec(1, 0);
    let e_hop1_a = rec(1, 1);
    let e_hop1_b = rec(1, 2);
    let e_hop2_a = rec(1, 3);
    let e_hop2_b = rec(1, 4);
    let e_alias_a = rec(1, 5);
    let e_alias_b = rec(1, 6);

    let mut base_records = vec![
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_seed, rev(1, 0)),
            entity_payload("apollo-gateway"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_hop1_a, rev(1, 1)),
            entity_payload("borealis-router"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_hop1_b, rev(1, 2)),
            entity_payload("cygnus-ledger"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_hop2_a, rev(1, 3)),
            entity_payload("draco-vault"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_hop2_b, rev(1, 4)),
            entity_payload("eridanus-spool"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_alias_a, rev(1, 5)),
            entity_payload("borealis-legacy-ingress"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (e_alias_b, rev(1, 6)),
            entity_payload("draco-cold-archive"),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, 1), rev(2, 1)),
            relation_payload("depends", e_seed, e_hop1_a, Some("accepted")),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, 2), rev(2, 2)),
            relation_payload("depends", e_seed, e_hop1_b, Some("accepted")),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, 3), rev(2, 3)),
            relation_payload("depends", e_hop1_a, e_hop2_a, Some("accepted")),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, 4), rev(2, 4)),
            relation_payload("depends", e_hop1_b, e_hop2_b, Some("accepted")),
        ),
        draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, 5), rev(2, 5)),
            relation_payload(
                mneme_datalog::SAME_ENTITY_PREDICATE,
                e_hop2_a,
                e_alias_b,
                Some("accepted"),
            ),
        ),
    ];

    // 12 lexical distractors that heavily match the query text without connecting to `e_seed`.
    for idx in 20_u8..32_u8 {
        base_records.push(draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (rec(1, idx), rev(1, idx)),
            entity_payload(&format!("distractor-apollo-{idx}")),
        ));
    }
    commit(
        &mut workspace,
        &scope,
        "ablation-graph",
        base_records,
        Vec::new(),
    )
    .expect("graph");

    // Accepted `same_entity` assertion bridging `e_hop1_a` <-> `e_alias_a`.
    add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "same-hop1a-alias",
            subject: e_hop1_a,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e_alias_a, mneme_core::RecordKind::Entity)
                .to_value(),
            source_text: "CMDB confirms borealis-router and borealis-legacy-ingress are identical.",
            slot: 1,
            accept: true,
        },
    )
    .expect("same_entity");

    let target_specs = [
        (
            2_u8,
            e_hop1_a,
            "Borealis ingress forwards TLS frames with ChaCha20 rotation.",
        ),
        (
            3_u8,
            e_hop1_b,
            "Cygnus ledger checkpoints double-entry shards on NVMe WAL.",
        ),
        (
            4_u8,
            e_hop2_a,
            "Draco vault seals snapshots using BLAKE3 merkle manifests.",
        ),
        (
            5_u8,
            e_hop2_b,
            "Eridanus spool compresses telemetry batches in Zstd frames.",
        ),
        (
            6_u8,
            e_alias_a,
            "Legacy ingress enforces strict mTLS certificate pinning.",
        ),
        (
            7_u8,
            e_alias_b,
            "Cold archive replicates immutable WORM bundles every hour.",
        ),
    ];

    let mut gold_roots = std::collections::BTreeSet::new();
    for (slot, entity, text) in target_specs {
        let (_claim_id, src_id, src_rev) = add_claim_with_source(
            &mut workspace,
            &scope,
            &ClaimSpec {
                key: &format!("gold-{slot}"),
                subject: entity,
                predicate: "storage-fact",
                value: mneme_core::Value::string(text),
                source_text: text,
                slot,
                accept: true,
            },
        )
        .expect("gold claim");
        gold_roots.insert((src_id, src_rev));
    }

    for idx in 20_u8..32_u8 {
        let text = format!(
            "Unrelated memo {idx} repeating apollo-gateway architecture dependencies review notes."
        );
        add_claim_with_source(
            &mut workspace,
            &scope,
            &ClaimSpec {
                key: &format!("distractor-{idx}"),
                subject: rec(1, idx),
                predicate: "memo",
                value: mneme_core::Value::string(text.clone()),
                source_text: &text,
                slot: idx,
                accept: true,
            },
        )
        .expect("distractor");
    }

    let revision = workspace.current_revision().expect("rev");
    let query = "apollo-gateway architecture dependencies";
    let at = mneme_core::Timestamp::from_nanos(2_000);
    let mut service = mneme_recall::Service::new(&mut workspace);

    // 1. Lexical-only baseline at matched budget (max_items = 10).
    let mut lex_req = mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, query);
    lex_req.max_items = 10;
    lex_req.max_context_bytes = 8_192;
    let lex_resp = service.recall(lex_req).expect("lexical recall");
    let lex_metrics = evaluate_ablation(&lex_resp.candidates, &gold_roots);

    // 2. Raw unhydrated entity-seeded structured expansion (emits StructuredRow entries).
    let profile = mneme_recall::expansion::Profile {
        seeds: std::collections::BTreeSet::from([e_seed]),
        relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
        hops: 2,
        is_undirected: false,
        output: mneme_recall::expansion::Output::Entities,
        order: mneme_recall::expansion::Order::Distance,
        max_rows: 32,
        limits: mneme_datalog::Limits::default(),
    };
    let mut raw_struct_req =
        mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, query);
    raw_struct_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    raw_struct_req.structured = Some(profile.structured_request().expect("raw structured"));
    raw_struct_req.max_items = 10;
    raw_struct_req.max_context_bytes = 8_192;
    let raw_struct_resp = service.recall(raw_struct_req).expect("raw structured");
    let raw_struct_metrics = evaluate_ablation(&raw_struct_resp.candidates, &gold_roots);
    assert!(raw_struct_metrics.structured_rows > 0);
    assert_eq!(raw_struct_metrics.citable_span_coverage, 0.0);

    // 3. Hydrated GraphPpr (seeded at `e_seed`, alias equivalences enabled).
    let mut ppr_cfg = mneme_recall::ppr::Config::new();
    ppr_cfg.seeds.insert(e_seed);
    ppr_cfg.relation_types.insert("depends".to_owned());
    ppr_cfg.push_tolerance = 1e-4;
    let mut ppr_req = mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, query)
        .with_graph_ppr(ppr_cfg);
    ppr_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    ppr_req.max_items = 10;
    ppr_req.max_context_bytes = 8_192;
    let ppr_resp = service.recall(ppr_req).expect("ppr recall");
    let ppr_metrics = evaluate_ablation(&ppr_resp.candidates, &gold_roots);

    // 4. Hydrated Entity-Seeded Expansion (both Output::Entities and Output::Claims,
    // both Order::Distance and Order::Record).
    for output in [
        mneme_recall::expansion::Output::Entities,
        mneme_recall::expansion::Output::Claims,
    ] {
        for order in [
            mneme_recall::expansion::Order::Distance,
            mneme_recall::expansion::Order::Record,
        ] {
            let mut variant = profile.clone();
            variant.output = output;
            variant.order = order;
            let mut hyd_req =
                mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, query);
            hyd_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
            hyd_req.structured = Some(variant.hydrated_structured_request().expect("hydrated"));
            hyd_req.max_items = 10;
            hyd_req.max_context_bytes = 8_192;
            let hyd_resp = service.recall(hyd_req).expect("hydrated structured");
            assert_eq!(hyd_resp.status, mneme_recall::Execution::Complete);
            assert!(!hyd_resp.exhaustive);
            assert!(!hyd_resp.absence_established);
            let hyd_metrics = evaluate_ablation(&hyd_resp.candidates, &gold_roots);
            assert_eq!(hyd_metrics.structured_rows, 0);
            assert!(
                hyd_metrics.recall_at_10 > lex_metrics.recall_at_10,
                "hydrated ({output:?}/{order:?}) recall@10 {:.3} must beat lexical {:.3}",
                hyd_metrics.recall_at_10,
                lex_metrics.recall_at_10
            );
            assert!(
                hyd_metrics.ndcg_at_10 > lex_metrics.ndcg_at_10,
                "hydrated ({output:?}/{order:?}) ndcg@10 {:.3} must beat lexical {:.3}",
                hyd_metrics.ndcg_at_10,
                lex_metrics.ndcg_at_10
            );
            assert!(
                hyd_metrics.citable_span_coverage > lex_metrics.citable_span_coverage,
                "hydrated ({output:?}/{order:?}) span coverage {:.3} must beat lexical {:.3}",
                hyd_metrics.citable_span_coverage,
                lex_metrics.citable_span_coverage
            );
            assert!(
                hyd_metrics.recall_at_10 > raw_struct_metrics.recall_at_10,
                "hydrated ({output:?}/{order:?}) recall@10 must beat unhydrated structured"
            );
            assert!(
                hyd_metrics.citable_span_coverage > raw_struct_metrics.citable_span_coverage,
                "hydrated ({output:?}/{order:?}) span coverage must beat unhydrated structured"
            );
            // Must reach all 6 gold roots (1-hop, 2-hop, and both same_entity aliases!).
            assert!(
                hyd_metrics.recall_at_10 >= 0.99,
                "hydrated ({output:?}/{order:?}) expected full 6/6 recall, got {:.3}",
                hyd_metrics.recall_at_10
            );
        }
    }

    assert_eq!(ppr_metrics.structured_rows, 0);
    assert!(ppr_metrics.recall_at_10 > lex_metrics.recall_at_10);
    assert!(ppr_metrics.ndcg_at_10 > lex_metrics.ndcg_at_10);
    assert!(ppr_metrics.citable_span_coverage > lex_metrics.citable_span_coverage);
    assert!(ppr_metrics.recall_at_10 > raw_struct_metrics.recall_at_10);
    assert!(ppr_metrics.citable_span_coverage > raw_struct_metrics.citable_span_coverage);
    assert!(
        ppr_metrics.recall_at_10 >= 0.99,
        "hydrated GraphPpr expected full 6/6 recall including aliases, got {:.3}",
        ppr_metrics.recall_at_10
    );

    // Hybrid fusion: Lexical + Hydrated Structured emits zero StructuredRows and beats lexical.
    let mut hybrid_req = mneme_recall::Request::lexical(ACTOR, scope, revision, at, query);
    hybrid_req.modes.insert(mneme_recall::Mode::Structured);
    hybrid_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
    hybrid_req.max_items = 10;
    hybrid_req.max_context_bytes = 8_192;
    let hybrid_resp = service.recall(hybrid_req).expect("hybrid recall");
    let hybrid_metrics = evaluate_ablation(&hybrid_resp.candidates, &gold_roots);
    assert_eq!(hybrid_metrics.structured_rows, 0);
    assert!(hybrid_metrics.recall_at_10 > lex_metrics.recall_at_10);
    assert!(hybrid_metrics.citable_span_coverage > lex_metrics.citable_span_coverage);
}

#[test]
fn epistemic_egraph_equivalence_gates_accepted_same_entity_and_splits_on_retraction_or_forget() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "egraph-gate").expect("scope");

    let e_seed = rec(1, 0);
    let e_acc_assert = rec(1, 1);
    let e_acc_rel = rec(1, 2);
    let e_prop_assert = rec(1, 3);
    let e_prop_rel = rec(1, 4);
    let e_alias_of_acc = rec(1, 5);
    let e_alias_of_prop = rec(1, 6);
    let e_forget_target = rec(1, 7);

    commit(
        &mut workspace,
        &scope,
        "entities-relations",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed-svc"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_acc_assert, rev(1, 1)),
                entity_payload("acc-assert-alias"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_acc_rel, rev(1, 2)),
                entity_payload("acc-rel-alias"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_prop_assert, rev(1, 3)),
                entity_payload("prop-assert-alias"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_prop_rel, rev(1, 4)),
                entity_payload("prop-rel-alias"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_alias_of_acc, rev(1, 5)),
                entity_payload("alias-of-acc"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_alias_of_prop, rev(1, 6)),
                entity_payload("alias-of-prop"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_forget_target, rev(1, 7)),
                entity_payload("forget-target-alias"),
            ),
            // Accepted `same_entity` relation -> MUST bridge.
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e_seed,
                    e_acc_rel,
                    Some("accepted"),
                ),
            ),
            // Proposed `same_entity` relation -> MUST NOT bridge.
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 2), rev(2, 2)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e_seed,
                    e_prop_rel,
                    Some("proposed"),
                ),
            ),
            // `alias_of` relation (even with status=accepted) -> MUST NOT bridge under ExplicitOnly.
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 3), rev(2, 3)),
                relation_payload(
                    mneme_datalog::ALIAS_OF_RELATION,
                    e_seed,
                    e_alias_of_acc,
                    Some("accepted"),
                ),
            ),
            // Proposed `alias_of` relation -> MUST NOT bridge.
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 4), rev(2, 4)),
                relation_payload(
                    mneme_datalog::ALIAS_OF_RELATION,
                    e_seed,
                    e_alias_of_prop,
                    Some("proposed"),
                ),
            ),
        ],
        Vec::new(),
    )
    .expect("commit");

    // Accepted `same_entity` assertion (will later be retracted).
    let (se_retract_id, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "se-acc",
            subject: e_seed,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e_acc_assert, mneme_core::RecordKind::Entity)
                .to_value(),
            source_text: "Confirmed alias merge via assertion.",
            slot: 1,
            accept: true,
        },
    )
    .expect("se-acc");

    // Proposed (unaccepted!) `same_entity` assertion -> MUST NOT bridge.
    add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "se-prop",
            subject: e_seed,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e_prop_assert, mneme_core::RecordKind::Entity)
                .to_value(),
            source_text: "Unreviewed proposed alias merge.",
            slot: 2,
            accept: false,
        },
    )
    .expect("se-prop");

    // Accepted `same_entity` assertion whose backing source will later be forgotten.
    let (_se_forget_id, se_forget_src, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "se-forget",
            subject: e_seed,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e_forget_target, mneme_core::RecordKind::Entity)
                .to_value(),
            source_text: "Temporary alias record subject to forget.",
            slot: 3,
            accept: true,
        },
    )
    .expect("se-forget");

    // Attach one distinct citable claim to each target entity.
    let (c_acc_assert, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-acc-assert",
            subject: e_acc_assert,
            predicate: "detail",
            value: mneme_core::Value::string("Accepted assertion alias fact."),
            source_text: "Accepted assertion alias fact.",
            slot: 11,
            accept: true,
        },
    )
    .expect("c_acc_assert");
    let (c_acc_rel, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-acc-rel",
            subject: e_acc_rel,
            predicate: "detail",
            value: mneme_core::Value::string("Accepted relation alias fact."),
            source_text: "Accepted relation alias fact.",
            slot: 12,
            accept: true,
        },
    )
    .expect("c_acc_rel");
    let (c_prop_assert, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-prop-assert",
            subject: e_prop_assert,
            predicate: "detail",
            value: mneme_core::Value::string("Proposed assertion alias secret."),
            source_text: "Proposed assertion alias secret.",
            slot: 13,
            accept: true,
        },
    )
    .expect("c_prop_assert");
    let (c_prop_rel, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-prop-rel",
            subject: e_prop_rel,
            predicate: "detail",
            value: mneme_core::Value::string("Proposed relation alias secret."),
            source_text: "Proposed relation alias secret.",
            slot: 14,
            accept: true,
        },
    )
    .expect("c_prop_rel");
    let (c_alias_of_acc, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-alias-of-acc",
            subject: e_alias_of_acc,
            predicate: "detail",
            value: mneme_core::Value::string("Alias-of accepted relation secret."),
            source_text: "Alias-of accepted relation secret.",
            slot: 15,
            accept: true,
        },
    )
    .expect("c_alias_of_acc");
    let (c_alias_of_prop, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-alias-of-prop",
            subject: e_alias_of_prop,
            predicate: "detail",
            value: mneme_core::Value::string("Alias-of proposed relation secret."),
            source_text: "Alias-of proposed relation secret.",
            slot: 16,
            accept: true,
        },
    )
    .expect("c_alias_of_prop");
    let (c_forget_target, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "claim-forget-target",
            subject: e_forget_target,
            predicate: "detail",
            value: mneme_core::Value::string("Forget-target alias fact."),
            source_text: "Forget-target alias fact.",
            slot: 17,
            accept: true,
        },
    )
    .expect("c_forget_target");

    let run_ppr = |ws: &mut mneme_store::Workspace,
                   include_alias: bool|
     -> std::collections::BTreeSet<String> {
        let revision = ws.current_revision().expect("rev");
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(e_seed);
        cfg.include_alias_equivalences = include_alias;
        let mut req = mneme_recall::Request::lexical(
            ACTOR,
            scope.clone(),
            revision,
            mneme_core::Timestamp::from_nanos(2_000),
            "alias check",
        )
        .with_graph_ppr(cfg);
        req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
        req.max_items = 32;
        req.max_context_bytes = 16_384;
        mneme_recall::Service::new(ws)
            .recall(req)
            .expect("ppr")
            .candidates
            .into_iter()
            .map(|c| c.id)
            .collect()
    };

    let run_hydrated = |ws: &mut mneme_store::Workspace| -> std::collections::BTreeSet<String> {
        let revision = ws.current_revision().expect("rev");
        let profile = mneme_recall::expansion::Profile {
            seeds: std::collections::BTreeSet::from([e_seed]),
            relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
            hops: 1,
            is_undirected: false,
            output: mneme_recall::expansion::Output::Entities,
            order: mneme_recall::expansion::Order::Distance,
            max_rows: 32,
            limits: mneme_datalog::Limits::default(),
        };
        let mut req = mneme_recall::Request::lexical(
            ACTOR,
            scope.clone(),
            revision,
            mneme_core::Timestamp::from_nanos(2_000),
            "alias check",
        );
        req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
        req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
        req.max_items = 32;
        req.max_context_bytes = 16_384;
        mneme_recall::Service::new(ws)
            .recall(req)
            .expect("hydrated")
            .candidates
            .into_iter()
            .map(|c| c.id)
            .collect()
    };

    // Initial state: accepted `same_entity` bridges; proposed / `alias_of` do NOT.
    for ids in [run_ppr(&mut workspace, true), run_hydrated(&mut workspace)] {
        assert!(ids.contains(&format!("assertion:{c_acc_assert}")));
        assert!(ids.contains(&format!("assertion:{c_acc_rel}")));
        assert!(ids.contains(&format!("assertion:{c_forget_target}")));
        assert!(!ids.contains(&format!("assertion:{c_prop_assert}")));
        assert!(!ids.contains(&format!("assertion:{c_prop_rel}")));
        assert!(!ids.contains(&format!("assertion:{c_alias_of_acc}")));
        assert!(!ids.contains(&format!("assertion:{c_alias_of_prop}")));
    }

    // Disabling `include_alias_equivalences` turns off `same_entity` PPR bridging.
    let disabled_ids = run_ppr(&mut workspace, false);
    assert!(!disabled_ids.contains(&format!("assertion:{c_acc_assert}")));
    assert!(!disabled_ids.contains(&format!("assertion:{c_acc_rel}")));
    assert!(!disabled_ids.contains(&format!("assertion:{c_forget_target}")));

    // Retracting `se_retract_id` immediately removes the bridge to `e_acc_assert`.
    retract_assertion(&mut workspace, &scope, "retract-se-acc", se_retract_id, 1).expect("retract");
    for ids in [run_ppr(&mut workspace, true), run_hydrated(&mut workspace)] {
        assert!(!ids.contains(&format!("assertion:{c_acc_assert}")));
        assert!(ids.contains(&format!("assertion:{c_acc_rel}")));
        assert!(ids.contains(&format!("assertion:{c_forget_target}")));
    }

    // Forgetting `se_forget_src` immediately removes the bridge to `e_forget_target`.
    forget_source(&mut workspace, &scope, "forget-se-src", se_forget_src).expect("forget");
    for ids in [run_ppr(&mut workspace, true), run_hydrated(&mut workspace)] {
        assert!(!ids.contains(&format!("assertion:{c_forget_target}")));
        assert!(ids.contains(&format!("assertion:{c_acc_rel}")));
    }
}

#[test]
fn cross_scope_and_erasure_isolation_zero_ulp_drift_in_ppr_and_hydrated_expansion() {
    let scope_a =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "iso-alpha").expect("scope_a");
    let scope_b =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "iso-beta").expect("scope_b");

    let e0 = rec(1, 0);
    let e1 = rec(1, 1);
    let e1_alias = rec(1, 2);
    let e2 = rec(1, 3);
    let e_foreign = rec(1, 40);

    let seed_base = |ws: &mut mneme_store::Workspace| {
        commit(
            ws,
            &scope_a,
            "base-graph",
            vec![
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Entity,
                    (e0, rev(1, 0)),
                    entity_payload("root"),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Entity,
                    (e1, rev(1, 1)),
                    entity_payload("mid"),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Entity,
                    (e1_alias, rev(1, 2)),
                    entity_payload("mid-alias"),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Entity,
                    (e2, rev(1, 3)),
                    entity_payload("leaf"),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Relation,
                    (rec(2, 1), rev(2, 1)),
                    relation_payload("depends", e0, e1, Some("accepted")),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Relation,
                    (rec(2, 2), rev(2, 2)),
                    relation_payload("depends", e1, e2, Some("accepted")),
                ),
                draft(
                    &scope_a,
                    mneme_core::RecordKind::Relation,
                    (rec(2, 3), rev(2, 3)),
                    relation_payload(
                        mneme_datalog::SAME_ENTITY_PREDICATE,
                        e1,
                        e1_alias,
                        Some("accepted"),
                    ),
                ),
            ],
            Vec::new(),
        )
        .expect("base-graph");
        for (slot, subject, text) in [
            (1_u8, e1, "Mid service persists checkpoints in Postgres."),
            (2_u8, e1_alias, "Mid alias exposes Prometheus metrics."),
            (3_u8, e2, "Leaf service ships audit logs to Kafka."),
        ] {
            add_claim_with_source(
                ws,
                &scope_a,
                &ClaimSpec {
                    key: &format!("base-{slot}"),
                    subject,
                    predicate: "fact",
                    value: mneme_core::Value::string(text),
                    source_text: text,
                    slot,
                    accept: true,
                },
            )
            .expect("base claim");
        }
    };

    let (_t1, mut clean) = new_workspace().expect("clean");
    seed_base(&mut clean);

    let (_t2, mut polluted) = new_workspace().expect("polluted");
    seed_base(&mut polluted);

    // Add cross-scope entities, cross-scope relations, cross-scope same_entity bridges,
    // dangling same_entity to foreign entity, alias_of, proposed same_entity, and forgotten records.
    commit(
        &mut polluted,
        &scope_b,
        "foreign-records",
        vec![
            draft(
                &scope_b,
                mneme_core::RecordKind::Entity,
                (e_foreign, rev(1, 40)),
                entity_payload("foreign-secret"),
            ),
            draft(
                &scope_b,
                mneme_core::RecordKind::Relation,
                (rec(2, 40), rev(2, 40)),
                relation_payload("depends", e0, e_foreign, Some("accepted")),
            ),
            draft(
                &scope_b,
                mneme_core::RecordKind::Relation,
                (rec(2, 41), rev(2, 41)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e0,
                    e2,
                    Some("accepted"),
                ),
            ),
        ],
        Vec::new(),
    )
    .expect("foreign");
    add_claim_with_source(
        &mut polluted,
        &scope_b,
        &ClaimSpec {
            key: "foreign-claim",
            subject: e_foreign,
            predicate: "secret",
            value: mneme_core::Value::string("Top-secret foreign scope data."),
            source_text: "Top-secret foreign scope data.",
            slot: 40,
            accept: true,
        },
    )
    .expect("foreign claim");
    add_claim_with_source(
        &mut polluted,
        &scope_b,
        &ClaimSpec {
            key: "foreign-se-assert",
            subject: e0,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e2, mneme_core::RecordKind::Entity).to_value(),
            source_text: "Cross-scope same_entity bridge attempt.",
            slot: 41,
            accept: true,
        },
    )
    .expect("foreign se assert");

    // In Scope A: dangling relations/bridges to `e_foreign`, `alias_of`, and proposed `same_entity`.
    commit(
        &mut polluted,
        &scope_a,
        "scope-a-pollution-rels",
        vec![
            draft(
                &scope_a,
                mneme_core::RecordKind::Relation,
                (rec(2, 42), rev(2, 42)),
                relation_payload("depends", e0, e_foreign, Some("accepted")),
            ),
            draft(
                &scope_a,
                mneme_core::RecordKind::Relation,
                (rec(2, 43), rev(2, 43)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e0,
                    e_foreign,
                    Some("accepted"),
                ),
            ),
            draft(
                &scope_a,
                mneme_core::RecordKind::Relation,
                (rec(2, 44), rev(2, 44)),
                relation_payload(mneme_datalog::ALIAS_OF_RELATION, e0, e2, Some("accepted")),
            ),
            draft(
                &scope_a,
                mneme_core::RecordKind::Relation,
                (rec(2, 45), rev(2, 45)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e0,
                    e2,
                    Some("proposed"),
                ),
            ),
        ],
        Vec::new(),
    )
    .expect("scope-a pollution");

    // Forgotten claim on `e1` and forgotten `same_entity` bridge `e0 <-> e2`.
    let (_, forgotten_claim_src, _) = add_claim_with_source(
        &mut polluted,
        &scope_a,
        &ClaimSpec {
            key: "forgotten-claim",
            subject: e1,
            predicate: "fact",
            value: mneme_core::Value::string("Erased claim on mid entity."),
            source_text: "Erased claim on mid entity.",
            slot: 50,
            accept: true,
        },
    )
    .expect("forgotten claim");
    let (_, forgotten_se_src, _) = add_claim_with_source(
        &mut polluted,
        &scope_a,
        &ClaimSpec {
            key: "forgotten-se",
            subject: e0,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e2, mneme_core::RecordKind::Entity).to_value(),
            source_text: "Erased same_entity shortcut between root and leaf.",
            slot: 51,
            accept: true,
        },
    )
    .expect("forgotten se");
    forget_source(
        &mut polluted,
        &scope_a,
        "forget-claim-50",
        forgotten_claim_src,
    )
    .expect("forget 50");
    forget_source(&mut polluted, &scope_a, "forget-se-51", forgotten_se_src).expect("forget 51");

    // Compare bit-for-bit scores across AclPush, PowerIteration, and Hydrated Expansion.
    for solver in [
        mneme_recall::ppr::Solver::AclPush,
        mneme_recall::ppr::Solver::PowerIteration,
    ] {
        let run = |ws: &mut mneme_store::Workspace| -> Vec<(String, u64, u64)> {
            let rev_id = ws.current_revision().expect("rev");
            let mut cfg = mneme_recall::ppr::Config::new();
            cfg.seeds.insert(e0);
            cfg.solver = solver;
            cfg.push_tolerance = 1e-6;
            let mut req = mneme_recall::Request::lexical(
                ACTOR,
                scope_a.clone(),
                rev_id,
                mneme_core::Timestamp::from_nanos(2_000),
                "isolation check",
            )
            .with_graph_ppr(cfg);
            req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
            req.max_items = 32;
            req.max_context_bytes = 16_384;
            mneme_recall::Service::new(ws)
                .recall(req)
                .expect("ppr")
                .candidates
                .into_iter()
                .map(|c| {
                    let raw = c.score_components.get("graph-ppr").copied().unwrap_or(0.0);
                    (c.id, c.score.to_bits(), raw.to_bits())
                })
                .collect()
        };
        let clean_out = run(&mut clean);
        let polluted_out = run(&mut polluted);
        assert!(!clean_out.is_empty());
        assert_eq!(
            clean_out, polluted_out,
            "zero-ULP drift violated for solver {solver:?}"
        );
    }

    for output in [
        mneme_recall::expansion::Output::Entities,
        mneme_recall::expansion::Output::Claims,
    ] {
        let run = |ws: &mut mneme_store::Workspace| -> Vec<(String, u64, u64)> {
            let rev_id = ws.current_revision().expect("rev");
            let profile = mneme_recall::expansion::Profile {
                seeds: std::collections::BTreeSet::from([e0]),
                relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
                hops: 2,
                is_undirected: false,
                output,
                order: mneme_recall::expansion::Order::Distance,
                max_rows: 32,
                limits: mneme_datalog::Limits::default(),
            };
            let mut req = mneme_recall::Request::lexical(
                ACTOR,
                scope_a.clone(),
                rev_id,
                mneme_core::Timestamp::from_nanos(2_000),
                "isolation check",
            );
            req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
            req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
            req.max_items = 32;
            req.max_context_bytes = 16_384;
            mneme_recall::Service::new(ws)
                .recall(req)
                .expect("hydrated")
                .candidates
                .into_iter()
                .map(|c| {
                    let raw = c.score_components.get("structured").copied().unwrap_or(0.0);
                    (c.id, c.score.to_bits(), raw.to_bits())
                })
                .collect()
        };
        let clean_out = run(&mut clean);
        let polluted_out = run(&mut polluted);
        assert!(!clean_out.is_empty());
        assert_eq!(
            clean_out, polluted_out,
            "zero-ULP drift violated for hydrated structured {output:?}"
        );
    }
}

#[test]
fn corroboration_root_anti_inflation_blocks_duplicate_derivations() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "anti-inflation").expect("scope");

    let e_seed = rec(1, 0);
    let e_target = rec(1, 1);
    commit(
        &mut workspace,
        &scope,
        "entities",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_target, rev(1, 1)),
                entity_payload("target"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload("depends", e_seed, e_target, Some("accepted")),
            ),
        ],
        Vec::new(),
    )
    .expect("entities");

    // 1. Independently corroborated claim `c_indep` resting on TWO distinct source roots.
    let r_indep_1 = rec(30, 1);
    let rv_indep_1 = rev(30, 1);
    let r_indep_2 = rec(30, 2);
    let rv_indep_2 = rev(30, 2);
    let text_1 = "Primary audit log confirms target uses Ed25519 keys.";
    let text_2 = "Independent security review verifies target Ed25519 signatures.";
    let (s1, b1) = mneme_memory::build_source(
        r_indep_1,
        rv_indep_1,
        &scope,
        mneme_memory::SourceOptions {
            bytes: text_1.as_bytes(),
            media_type: "text/plain",
            entity: Some(e_target),
            path_hint: None,
        },
    )
    .expect("s1");
    let (s2, b2) = mneme_memory::build_source(
        r_indep_2,
        rv_indep_2,
        &scope,
        mneme_memory::SourceOptions {
            bytes: text_2.as_bytes(),
            media_type: "text/plain",
            entity: Some(e_target),
            path_hint: None,
        },
    )
    .expect("s2");
    commit(
        &mut workspace,
        &scope,
        "indep-sources",
        vec![s1, s2],
        vec![b1, b2],
    )
    .expect("indep src");

    // Pick a high RecordId tag (0xfe) for `c_indep` so lexicographic ID tie-breaking
    // would favor duplicate claims if corroboration anti-inflation were broken!
    let c_indep = rec(0xfe, 1);
    let ev_indep_1 = mneme_memory::build_evidence(
        rec(31, 1),
        rev(31, 1),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: c_indep,
            source: r_indep_1,
            source_revision: rv_indep_1,
            span: Some(
                mneme_core::SourceSpan::new(0, (text_1.len() as u64).saturating_sub(1))
                    .expect("span1"),
            ),
            anchor: Some("crypto"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_indep_2 = mneme_memory::build_evidence(
        rec(31, 2),
        rev(31, 2),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: c_indep,
            source: r_indep_2,
            source_revision: rv_indep_2,
            span: Some(
                mneme_core::SourceSpan::new(0, (text_2.len() as u64).saturating_sub(1))
                    .expect("span2"),
            ),
            anchor: Some("crypto"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let indep_assertion = mneme_memory::build_proposed_assertion(
        c_indep,
        rev(0xfe, 1),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: e_target,
            predicate: "crypto",
            value: mneme_core::Value::string("Target verifies Ed25519 signatures."),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[
                mneme_core::Reference::local(rec(31, 1), mneme_core::RecordKind::Evidence),
                mneme_core::Reference::local(rec(31, 2), mneme_core::RecordKind::Evidence),
            ],
            extraction: None,
            superseded_by: None,
        },
    );
    commit(
        &mut workspace,
        &scope,
        "indep-claim",
        vec![ev_indep_1, ev_indep_2, indep_assertion],
        Vec::new(),
    )
    .expect("indep claim");
    accept_assertion(&mut workspace, &scope, "indep-claim", c_indep, 90).expect("accept indep");

    // 2. One single root source `r_single` + 10 derived sources `d_0..d_9` + 10 duplicate claims
    // all resting on `r_single` (with lexicographically smaller RecordIds!).
    let r_single = rec(10, 0);
    let rv_single = rev(10, 0);
    let single_text = "Single unverified blog post claiming target uses MD5.";
    let (s_root, b_root) = mneme_memory::build_source(
        r_single,
        rv_single,
        &scope,
        mneme_memory::SourceOptions {
            bytes: single_text.as_bytes(),
            media_type: "text/plain",
            entity: Some(e_target),
            path_hint: None,
        },
    )
    .expect("s_root");
    commit(
        &mut workspace,
        &scope,
        "single-root",
        vec![s_root],
        vec![b_root],
    )
    .expect("single root");

    let parent_pin = mneme_core::SourcePin::new(r_single, rv_single);
    let mut dup_claim_ids = Vec::new();
    for idx in 1_u8..=10_u8 {
        let d_id = rec(11, idx);
        let d_rev = rev(11, idx);
        let d_text = format!("Re-quoted copy #{idx} of the single blog post about target.");
        add_derived_source(
            &mut workspace,
            &scope,
            &DerivedSourceSpec {
                key: &format!("dup-src-{idx}"),
                source_id: d_id,
                source_rev: d_rev,
                subject: e_target,
                parent: parent_pin,
                text: &d_text,
            },
        )
        .expect("derived source");
        let dup_claim = rec(12, idx);
        let ev_id = rec(13, idx);
        let ev = mneme_memory::build_evidence(
            ev_id,
            rev(13, idx),
            &scope,
            mneme_memory::EvidenceOptions {
                assertion: dup_claim,
                source: d_id,
                source_revision: d_rev,
                span: Some(
                    mneme_core::SourceSpan::new(0, (d_text.len() as u64).saturating_sub(1))
                        .expect("dup span"),
                ),
                anchor: Some("copy"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let claim = mneme_memory::build_proposed_assertion(
            dup_claim,
            rev(12, idx),
            &scope,
            mneme_memory::ProposedAssertionOptions {
                subject: e_target,
                predicate: "copy",
                value: mneme_core::Value::string(d_text),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: ACTOR,
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    ev_id,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        commit(
            &mut workspace,
            &scope,
            &format!("dup-claim-{idx}"),
            vec![ev, claim],
            Vec::new(),
        )
        .expect("dup claim");
        accept_assertion(
            &mut workspace,
            &scope,
            &format!("dup-claim-{idx}"),
            dup_claim,
            100 + idx,
        )
        .expect("accept dup");
        dup_claim_ids.push(format!("assertion:{dup_claim}"));
    }

    let revision = workspace.current_revision().expect("rev");
    let indep_id = format!("assertion:{c_indep}");
    let single_src_id = format!("source:{r_single}:{rv_single}");

    // Verify under both GraphPpr solvers (AclPush & PowerIteration).
    for solver in [
        mneme_recall::ppr::Solver::AclPush,
        mneme_recall::ppr::Solver::PowerIteration,
    ] {
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(e_seed);
        cfg.solver = solver;
        cfg.push_tolerance = 1e-6;
        let mut req = mneme_recall::Request::lexical(
            ACTOR,
            scope.clone(),
            revision,
            mneme_core::Timestamp::from_nanos(2_000),
            "target keys",
        )
        .with_graph_ppr(cfg);
        req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
        req.max_items = 32;
        req.max_context_bytes = 32_768;
        let resp = mneme_recall::Service::new(&mut workspace)
            .recall(req)
            .expect("ppr");

        let indep_pos = resp
            .candidates
            .iter()
            .position(|c| c.id == indep_id)
            .expect("c_indep present");
        let indep_cand = &resp.candidates[indep_pos];
        assert!(candidate_has_pinned_span(indep_cand));
        assert_eq!(indep_cand.ancestry_roots.len(), 2);

        // `c_indep` MUST rank strictly above the single-root source and every duplicate derivation!
        if let Some(root_pos) = resp.candidates.iter().position(|c| c.id == single_src_id) {
            assert!(
                indep_pos < root_pos,
                "{solver:?}: c_indep (pos {indep_pos}) must beat single root source (pos {root_pos})"
            );
        }
        for dup_id in &dup_claim_ids {
            if let Some(dup_pos) = resp.candidates.iter().position(|c| &c.id == dup_id) {
                assert!(
                    indep_pos < dup_pos,
                    "{solver:?}: c_indep (pos {indep_pos}) must beat duplicate {dup_id} (pos {dup_pos})"
                );
            }
        }
        // Duplicate derivations resting on the same root must strictly attenuate.
        let mut dup_raw_scores: Vec<f64> = resp
            .candidates
            .iter()
            .filter(|c| dup_claim_ids.contains(&c.id))
            .filter_map(|c| c.score_components.get("graph-ppr").copied())
            .collect();
        dup_raw_scores.sort_by(|a, b| b.total_cmp(a));
        assert!(dup_raw_scores.len() >= 2);
        assert!(
            dup_raw_scores[0] > dup_raw_scores[1],
            "{solver:?}: duplicate derivations in same root cluster must strictly attenuate"
        );
    }

    // Verify under Hydrated Entity-Seeded Expansion as well.
    let profile = mneme_recall::expansion::Profile {
        seeds: std::collections::BTreeSet::from([e_seed]),
        relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
        hops: 1,
        is_undirected: false,
        output: mneme_recall::expansion::Output::Entities,
        order: mneme_recall::expansion::Order::Distance,
        max_rows: 32,
        limits: mneme_datalog::Limits::default(),
    };
    let mut hyd_req = mneme_recall::Request::lexical(
        ACTOR,
        scope,
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "target keys",
    );
    hyd_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    hyd_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
    hyd_req.max_items = 32;
    hyd_req.max_context_bytes = 32_768;
    let hyd_resp = mneme_recall::Service::new(&mut workspace)
        .recall(hyd_req)
        .expect("hydrated");
    let indep_pos = hyd_resp
        .candidates
        .iter()
        .position(|c| c.id == indep_id)
        .expect("c_indep present in hydrated");
    assert_eq!(
        indep_pos, 0,
        "2-root corroborated claim must rank #1 above all 10 single-root duplicates"
    );
    for dup_id in &dup_claim_ids {
        if let Some(dup_pos) = hyd_resp.candidates.iter().position(|c| &c.id == dup_id) {
            assert!(indep_pos < dup_pos);
        }
    }
}

#[test]
fn determinism_and_work_budget_accounting() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "determinism").expect("scope");

    let mut records = Vec::new();
    for idx in 0_u8..6_u8 {
        records.push(draft(
            &scope,
            mneme_core::RecordKind::Entity,
            (rec(1, idx), rev(1, idx)),
            entity_payload(&format!("node-{idx}")),
        ));
    }
    for idx in 0_u8..5_u8 {
        records.push(draft(
            &scope,
            mneme_core::RecordKind::Relation,
            (rec(2, idx), rev(2, idx)),
            relation_payload("depends", rec(1, idx), rec(1, idx + 1), Some("accepted")),
        ));
    }
    commit(&mut workspace, &scope, "chain", records, Vec::new()).expect("chain");
    for idx in 0_u8..6_u8 {
        let text = format!("Node {idx} stores ledger partition {idx} in SQLite.");
        add_claim_with_source(
            &mut workspace,
            &scope,
            &ClaimSpec {
                key: &format!("c-{idx}"),
                subject: rec(1, idx),
                predicate: "store",
                value: mneme_core::Value::string(text.clone()),
                source_text: &text,
                slot: idx,
                accept: true,
            },
        )
        .expect("claim");
    }

    let revision = workspace.current_revision().expect("rev");
    let at = mneme_core::Timestamp::from_nanos(2_000);
    let profile = mneme_recall::expansion::Profile {
        seeds: std::collections::BTreeSet::from([rec(1, 0)]),
        relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
        hops: 4,
        is_undirected: false,
        output: mneme_recall::expansion::Output::Entities,
        order: mneme_recall::expansion::Order::Distance,
        max_rows: 32,
        limits: mneme_datalog::Limits::default(),
    };

    // 1. Repeated hybrid (Lexical + GraphPpr + Hydrated Structured) runs are bit-identical.
    let mut baseline: Option<Vec<(String, u64)>> = None;
    for _ in 0..5 {
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(rec(1, 0));
        let mut req = mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "ledger")
            .with_graph_ppr(cfg);
        req.modes.insert(mneme_recall::Mode::Structured);
        req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
        req.max_items = 16;
        req.max_context_bytes = 16_384;
        let resp = mneme_recall::Service::new(&mut workspace)
            .recall(req)
            .expect("hybrid recall");
        assert_eq!(resp.status, mneme_recall::Execution::Complete);
        assert!(resp.budget.work_used > 0);
        assert!(resp.budget.work_used <= resp.budget.work_allowed);
        let ppr_report = resp
            .modes
            .iter()
            .find(|m| m.mode == mneme_recall::Mode::GraphPpr)
            .expect("ppr mode report");
        assert!(ppr_report.structured_work.unwrap_or(0) > 0);
        let struct_report = resp
            .modes
            .iter()
            .find(|m| m.mode == mneme_recall::Mode::Structured)
            .expect("structured mode report");
        assert!(struct_report.structured_work.unwrap_or(0) > 0);
        assert_eq!(struct_report.relation_exhaustive, None);

        let snapshot: Vec<(String, u64)> = resp
            .candidates
            .iter()
            .map(|c| (c.id.clone(), c.score.to_bits()))
            .collect();
        assert!(!snapshot.is_empty());
        if let Some(expected) = &baseline {
            assert_eq!(expected, &snapshot);
        } else {
            baseline = Some(snapshot);
        }
    }

    // 2. Tight GraphPpr `max_pushes = 1` truncates cleanly & deterministically.
    let run_tight_ppr = |ws: &mut mneme_store::Workspace| -> mneme_recall::Response {
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(rec(1, 0));
        cfg.max_pushes = 1;
        cfg.push_tolerance = 1e-6;
        let mut req = mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "ledger")
            .with_graph_ppr(cfg);
        req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
        mneme_recall::Service::new(ws)
            .recall(req)
            .expect("tight ppr")
    };
    let tight_a = run_tight_ppr(&mut workspace);
    let tight_b = run_tight_ppr(&mut workspace);
    assert_eq!(tight_a.status, mneme_recall::Execution::Partial);
    assert!(!tight_a.exhaustive);
    assert!(!tight_a.absence_established);
    let tight_mode = tight_a
        .modes
        .iter()
        .find(|m| m.mode == mneme_recall::Mode::GraphPpr)
        .expect("ppr report");
    assert_eq!(tight_mode.status, mneme_recall::ModeStatus::Partial);
    assert!(!tight_mode.coverage.complete);
    let ids_a: Vec<String> = tight_a.candidates.iter().map(|c| c.id.clone()).collect();
    let ids_b: Vec<String> = tight_b.candidates.iter().map(|c| c.id.clone()).collect();
    assert_eq!(ids_a, ids_b);

    // 3. Zero time budget (`max_time_ms = 0`) stops cleanly with Timeout and deterministic empty output.
    let mut timeout_req =
        mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "ledger");
    timeout_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    timeout_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
    timeout_req.max_time_ms = 0;
    let timeout_resp = mneme_recall::Service::new(&mut workspace)
        .recall(timeout_req)
        .expect("timeout");
    assert_eq!(timeout_resp.status, mneme_recall::Execution::Timeout);
    assert!(timeout_resp.candidates.is_empty());
    assert!(!timeout_resp.exhaustive);
    assert!(!timeout_resp.absence_established);

    // 4. Tight Datalog `max_work = 1` on hydrated structured expansion fails/truncates cleanly.
    let mut tight_profile = profile;
    tight_profile.limits.max_work = 1;
    let mut tight_struct_req = mneme_recall::Request::lexical(ACTOR, scope, revision, at, "ledger");
    tight_struct_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    tight_struct_req.structured = Some(
        tight_profile
            .hydrated_structured_request()
            .expect("tight hydrated"),
    );
    let tight_struct_resp = mneme_recall::Service::new(&mut workspace)
        .recall(tight_struct_req)
        .expect("tight structured");
    assert_ne!(tight_struct_resp.status, mneme_recall::Execution::Complete);
    assert!(!tight_struct_resp.exhaustive);
    assert!(!tight_struct_resp.absence_established);
    let tight_struct_mode = tight_struct_resp
        .modes
        .iter()
        .find(|m| m.mode == mneme_recall::Mode::Structured)
        .expect("structured mode");
    assert!(!tight_struct_mode.coverage.complete);
}

#[test]
fn same_entity_valid_time_bounds_respected_in_ppr_and_hydrated_expansion() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "valid-time-se").expect("scope");
    let e_seed = rec(1, 0);
    let e_alias = rec(1, 1);
    commit(
        &mut workspace,
        &scope,
        "entities",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_alias, rev(1, 1)),
                entity_payload("alias"),
            ),
        ],
        Vec::new(),
    )
    .expect("entities");

    let (c_alias, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "alias-fact",
            subject: e_alias,
            predicate: "role",
            value: mneme_core::Value::string("Temporary alias fact."),
            source_text: "Temporary alias fact.",
            slot: 2,
            accept: true,
        },
    )
    .expect("alias fact");

    // Create a time-bounded accepted `same_entity` assertion valid only on [1_000, 2_000).
    let src_id = rec(14, 1);
    let src_rev = rev(14, 1);
    let ev_id = rec(15, 1);
    let se_id = rec(16, 1);
    let text = "Bounded merge valid from 1000 to 2000.";
    let (source, blob) = mneme_memory::build_source(
        src_id,
        src_rev,
        &scope,
        mneme_memory::SourceOptions {
            bytes: text.as_bytes(),
            media_type: "text/plain",
            entity: Some(e_seed),
            path_hint: None,
        },
    )
    .expect("src");
    commit(
        &mut workspace,
        &scope,
        "se-vt-src",
        vec![source],
        vec![blob],
    )
    .expect("commit src");
    let ev = mneme_memory::build_evidence(
        ev_id,
        rev(15, 1),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: se_id,
            source: src_id,
            source_revision: src_rev,
            span: Some(
                mneme_core::SourceSpan::new(0, (text.len() as u64).saturating_sub(1))
                    .expect("span"),
            ),
            anchor: Some("same_entity"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let assertion = mneme_memory::build_proposed_assertion(
        se_id,
        rev(16, 1),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: e_seed,
            predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
            value: mneme_core::Reference::local(e_alias, mneme_core::RecordKind::Entity).to_value(),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::Bounded {
                start: Some(mneme_core::Timestamp::from_nanos(1_000)),
                end: Some(mneme_core::Timestamp::from_nanos(2_000)),
            },
            evidence: &[mneme_core::Reference::local(
                ev_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    commit(
        &mut workspace,
        &scope,
        "se-vt-claim",
        vec![ev, assertion],
        Vec::new(),
    )
    .expect("commit claim");
    accept_assertion(&mut workspace, &scope, "se-vt", se_id, 1).expect("accept se");

    let revision = workspace.current_revision().expect("rev");
    let target_id = format!("assertion:{c_alias}");

    for (nanos, expected_bridged) in [(1_500_i64, true), (2_500_i64, false)] {
        let at = mneme_core::Timestamp::from_nanos(nanos);
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(e_seed);
        let mut ppr_req =
            mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "role")
                .with_graph_ppr(cfg);
        ppr_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
        let ppr_resp = mneme_recall::Service::new(&mut workspace)
            .recall(ppr_req)
            .expect("ppr");
        let ppr_hit = ppr_resp.candidates.iter().any(|c| c.id == target_id);
        assert_eq!(ppr_hit, expected_bridged, "GraphPpr at {nanos}");

        let profile = mneme_recall::expansion::Profile {
            seeds: std::collections::BTreeSet::from([e_seed]),
            relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
            hops: 1,
            is_undirected: false,
            output: mneme_recall::expansion::Output::Entities,
            order: mneme_recall::expansion::Order::Distance,
            max_rows: 32,
            limits: mneme_datalog::Limits::default(),
        };
        let mut hyd_req =
            mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "role");
        hyd_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
        hyd_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
        let hyd_resp = mneme_recall::Service::new(&mut workspace)
            .recall(hyd_req)
            .expect("hydrated");
        let hyd_hit = hyd_resp.candidates.iter().any(|c| c.id == target_id);
        assert_eq!(hyd_hit, expected_bridged, "Hydrated expansion at {nanos}");
    }
}

#[test]
fn single_claim_with_ten_derived_evidences_deduplicated_by_corroboration_root() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "single-claim-dedup")
        .expect("scope");

    let e_seed = rec(1, 0);
    let e_indep = rec(1, 1);
    let e_deriv = rec(1, 2);
    commit(
        &mut workspace,
        &scope,
        "entities",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_indep, rev(1, 1)),
                entity_payload("indep"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_deriv, rev(1, 2)),
                entity_payload("deriv"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload("depends", e_seed, e_indep, Some("accepted")),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 2), rev(2, 2)),
                relation_payload("depends", e_seed, e_deriv, Some("accepted")),
            ),
        ],
        Vec::new(),
    )
    .expect("entities");

    // Claim `c_indep` on `e_indep` backed by 2 distinct roots.
    let (s_a, b_a) = mneme_memory::build_source(
        rec(30, 1),
        rev(30, 1),
        &scope,
        mneme_memory::SourceOptions {
            bytes: b"Root A corroborates indep.",
            media_type: "text/plain",
            entity: Some(e_indep),
            path_hint: None,
        },
    )
    .expect("s_a");
    let (s_b, b_b) = mneme_memory::build_source(
        rec(30, 2),
        rev(30, 2),
        &scope,
        mneme_memory::SourceOptions {
            bytes: b"Root B corroborates indep.",
            media_type: "text/plain",
            entity: Some(e_indep),
            path_hint: None,
        },
    )
    .expect("s_b");
    commit(
        &mut workspace,
        &scope,
        "indep-src",
        vec![s_a, s_b],
        vec![b_a, b_b],
    )
    .expect("commit");
    let c_indep = rec(0xfd, 1);
    let ev_a = mneme_memory::build_evidence(
        rec(31, 1),
        rev(31, 1),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: c_indep,
            source: rec(30, 1),
            source_revision: rev(30, 1),
            span: Some(mneme_core::SourceSpan::new(0, 25).expect("span")),
            anchor: Some("a"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_b = mneme_memory::build_evidence(
        rec(31, 2),
        rev(31, 2),
        &scope,
        mneme_memory::EvidenceOptions {
            assertion: c_indep,
            source: rec(30, 2),
            source_revision: rev(30, 2),
            span: Some(mneme_core::SourceSpan::new(0, 25).expect("span")),
            anchor: Some("b"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let a_indep = mneme_memory::build_proposed_assertion(
        c_indep,
        rev(0xfd, 1),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: e_indep,
            predicate: "verified",
            value: mneme_core::Value::string("Two independent roots confirm indep."),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[
                mneme_core::Reference::local(rec(31, 1), mneme_core::RecordKind::Evidence),
                mneme_core::Reference::local(rec(31, 2), mneme_core::RecordKind::Evidence),
            ],
            extraction: None,
            superseded_by: None,
        },
    );
    commit(
        &mut workspace,
        &scope,
        "c-indep",
        vec![ev_a, ev_b, a_indep],
        Vec::new(),
    )
    .expect("c-indep");
    accept_assertion(&mut workspace, &scope, "c-indep", c_indep, 91).expect("accept");

    // Claim `c_deriv` on `e_deriv` citing 10 derived sources all resting on ONE single root.
    let r_single = rec(40, 0);
    let rv_single = rev(40, 0);
    let (s_single, b_single) = mneme_memory::build_source(
        r_single,
        rv_single,
        &scope,
        mneme_memory::SourceOptions {
            bytes: b"One root source replicated ten times.",
            media_type: "text/plain",
            entity: Some(e_deriv),
            path_hint: None,
        },
    )
    .expect("s_single");
    commit(
        &mut workspace,
        &scope,
        "single-src",
        vec![s_single],
        vec![b_single],
    )
    .expect("commit");
    let parent_pin = mneme_core::SourcePin::new(r_single, rv_single);
    let c_deriv = rec(10, 1);
    let mut ev_drafts = Vec::new();
    let mut ev_refs = Vec::new();
    for idx in 1_u8..=10_u8 {
        let d_id = rec(41, idx);
        let d_rev = rev(41, idx);
        let text = format!("Derived copy {idx} of single root.");
        add_derived_source(
            &mut workspace,
            &scope,
            &DerivedSourceSpec {
                key: &format!("d-src-{idx}"),
                source_id: d_id,
                source_rev: d_rev,
                subject: e_deriv,
                parent: parent_pin,
                text: &text,
            },
        )
        .expect("d_src");
        let ev_id = rec(42, idx);
        ev_drafts.push(mneme_memory::build_evidence(
            ev_id,
            rev(42, idx),
            &scope,
            mneme_memory::EvidenceOptions {
                assertion: c_deriv,
                source: d_id,
                source_revision: d_rev,
                span: Some(
                    mneme_core::SourceSpan::new(0, (text.len() as u64).saturating_sub(1))
                        .expect("span"),
                ),
                anchor: Some("copy"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        ));
        ev_refs.push(mneme_core::Reference::local(
            ev_id,
            mneme_core::RecordKind::Evidence,
        ));
    }
    let a_deriv = mneme_memory::build_proposed_assertion(
        c_deriv,
        rev(10, 1),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: e_deriv,
            predicate: "verified",
            value: mneme_core::Value::string("Ten derived copies of one root."),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::always(),
            evidence: &ev_refs,
            extraction: None,
            superseded_by: None,
        },
    );
    ev_drafts.push(a_deriv);
    commit(&mut workspace, &scope, "c-deriv", ev_drafts, Vec::new()).expect("c-deriv");
    accept_assertion(&mut workspace, &scope, "c-deriv", c_deriv, 92).expect("accept");

    let revision = workspace.current_revision().expect("rev");
    let mut cfg = mneme_recall::ppr::Config::new();
    cfg.seeds.insert(e_seed);
    cfg.solver = mneme_recall::ppr::Solver::PowerIteration;
    cfg.push_tolerance = 1e-6;
    let mut req = mneme_recall::Request::lexical(
        ACTOR,
        scope,
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "verified",
    )
    .with_graph_ppr(cfg);
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    req.max_items = 16;
    req.max_context_bytes = 16_384;
    let resp = mneme_recall::Service::new(&mut workspace)
        .recall(req)
        .expect("ppr");

    let indep_id = format!("assertion:{c_indep}");
    let deriv_id = format!("assertion:{c_deriv}");
    let indep_score = resp
        .candidates
        .iter()
        .find(|c| c.id == indep_id)
        .and_then(|c| c.score_components.get("graph-ppr"))
        .copied()
        .expect("indep score");
    let deriv_score = resp
        .candidates
        .iter()
        .find(|c| c.id == deriv_id)
        .and_then(|c| c.score_components.get("graph-ppr"))
        .copied()
        .expect("deriv score");
    assert!(
        indep_score > deriv_score,
        "2-root claim ({indep_score}) must strictly beat 10-derived-copy single-root claim ({deriv_score})"
    );
}

#[test]
fn audit_b1_forgotten_ancestor_source_fails_closed_without_fabricating_roots() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "b1-forgotten-root")
        .expect("scope");
    let e_seed = rec(1, 0);
    let e_indep = rec(1, 1);
    let e_broken = rec(1, 2);
    commit(
        &mut workspace,
        &scope,
        "entities",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_indep, rev(1, 1)),
                entity_payload("indep"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_broken, rev(1, 2)),
                entity_payload("broken"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload("depends", e_seed, e_indep, Some("accepted")),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 2), rev(2, 2)),
                relation_payload("depends", e_seed, e_broken, Some("accepted")),
            ),
        ],
        Vec::new(),
    )
    .expect("entities");

    // 1-root intact claim on `e_indep`.
    let (c_intact, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "intact",
            subject: e_indep,
            predicate: "state",
            value: mneme_core::Value::string("Intact single-root claim."),
            source_text: "Intact single-root claim.",
            slot: 1,
            accept: true,
        },
    )
    .expect("intact");

    // Claim `c_broken` on `e_broken` backed by 5 derived copies of `r_ancestor`,
    // then `r_ancestor` is FORGOTTEN (retaining assertion metadata so Historical
    // mode still sees `c_broken` in the index). Failing closed MUST prevent those
    // 5 derived copies from fabricating `root_count = 5` and lifting `c_broken`
    // above `c_intact`!
    let r_ancestor = rec(50, 0);
    let rv_ancestor = rev(50, 0);
    let (s_anc, b_anc) = mneme_memory::build_source(
        r_ancestor,
        rv_ancestor,
        &scope,
        mneme_memory::SourceOptions {
            bytes: b"Original root slated to be forgotten.",
            media_type: "text/plain",
            entity: Some(e_broken),
            path_hint: None,
        },
    )
    .expect("anc");
    commit(&mut workspace, &scope, "anc-src", vec![s_anc], vec![b_anc]).expect("anc commit");
    let parent_pin = mneme_core::SourcePin::new(r_ancestor, rv_ancestor);
    let c_broken = rec(10, 2);
    let mut drafts = Vec::new();
    let mut ev_refs = Vec::new();
    for idx in 1_u8..=5_u8 {
        let d_id = rec(51, idx);
        let d_rev = rev(51, idx);
        let text = format!("Derived copy {idx} of forgotten ancestor.");
        add_derived_source(
            &mut workspace,
            &scope,
            &DerivedSourceSpec {
                key: &format!("b1-d-{idx}"),
                source_id: d_id,
                source_rev: d_rev,
                subject: e_broken,
                parent: parent_pin,
                text: &text,
            },
        )
        .expect("d");
        let ev_id = rec(52, idx);
        drafts.push(mneme_memory::build_evidence(
            ev_id,
            rev(52, idx),
            &scope,
            mneme_memory::EvidenceOptions {
                assertion: c_broken,
                source: d_id,
                source_revision: d_rev,
                span: Some(
                    mneme_core::SourceSpan::new(0, (text.len() as u64).saturating_sub(1))
                        .expect("span"),
                ),
                anchor: Some("state"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        ));
        ev_refs.push(mneme_core::Reference::local(
            ev_id,
            mneme_core::RecordKind::Evidence,
        ));
    }
    drafts.push(mneme_memory::build_proposed_assertion(
        c_broken,
        rev(10, 2),
        &scope,
        mneme_memory::ProposedAssertionOptions {
            subject: e_broken,
            predicate: "state",
            value: mneme_core::Value::string("Claim resting on forgotten ancestor."),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: ACTOR,
            valid_time: mneme_core::ValidTime::always(),
            evidence: &ev_refs,
            extraction: None,
            superseded_by: None,
        },
    ));
    commit(&mut workspace, &scope, "c-broken", drafts, Vec::new()).expect("c-broken");
    accept_assertion(&mut workspace, &scope, "c-broken", c_broken, 93).expect("accept broken");

    // Forget `r_ancestor` with `retain_assertion_after_prune: true` so `c_broken`
    // remains retained in Historical mode while its ancestry fails `source_roots`.
    let base_revision = workspace.current_revision().expect("base rev");
    mneme_retention::Engine::new(&mut workspace)
        .execute(mneme_retention::Request {
            actor: ACTOR.to_owned(),
            scope: scope.clone(),
            base_revision,
            idempotency_key: "forget-ancestor".to_owned(),
            operation: mneme_retention::OperationKind::Forget,
            selector: mneme_retention::Selector::Source(r_ancestor),
            effective: None,
            policy: mneme_retention::Policy {
                version: mneme_retention::POLICY_VERSION.to_owned(),
                retain_assertion_after_prune: true,
                block_content_replay: true,
                retain_withdrawn_evidence_metadata: true,
            },
        })
        .expect("forget ancestor");

    let revision = workspace.current_revision().expect("rev");
    let mut cfg = mneme_recall::ppr::Config::new();
    cfg.seeds.insert(e_seed);
    cfg.solver = mneme_recall::ppr::Solver::PowerIteration;
    cfg.push_tolerance = 1e-6;
    let mut req = mneme_recall::Request::lexical(
        ACTOR,
        scope,
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "state",
    )
    .with_graph_ppr(cfg);
    req.temporal = mneme_recall::TemporalMode::Historical;
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    let resp = mneme_recall::Service::new(&mut workspace)
        .recall(req)
        .expect("ppr");

    let intact_id = format!("assertion:{c_intact}");
    let broken_id = format!("assertion:{c_broken}");
    let intact_pos = resp
        .candidates
        .iter()
        .position(|c| c.id == intact_id)
        .expect("intact present");
    if let Some(broken_pos) = resp.candidates.iter().position(|c| c.id == broken_id) {
        let intact_raw = resp.candidates[intact_pos]
            .score_components
            .get("graph-ppr")
            .copied()
            .unwrap_or(0.0);
        let broken_raw = resp.candidates[broken_pos]
            .score_components
            .get("graph-ppr")
            .copied()
            .unwrap_or(0.0);
        assert!(
            intact_raw >= broken_raw,
            "forgotten-ancestor claim ({broken_raw}) must never be lifted above intact claim ({intact_raw})"
        );
        assert!(resp.candidates[broken_pos].ancestry_roots.is_empty());
        assert!(resp.candidates[broken_pos].support_limited);
    }
    // None of the derived sources whose ancestor was forgotten may appear.
    for idx in 1_u8..=5_u8 {
        let derived_doc = format!("source:{}:{}", rec(51, idx), rev(51, idx));
        assert!(
            !resp.candidates.iter().any(|c| c.id == derived_doc),
            "derived source {derived_doc} with forgotten ancestor must not appear"
        );
    }
}

#[test]
fn audit_b3_explicit_relation_types_and_disputed_same_entity_never_bypass_explicit_only() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "b3-explicit-only")
        .expect("scope");
    let e_seed = rec(1, 0);
    let e_alias_of = rec(1, 1);
    let e_same_accepted = rec(1, 2);
    let e_same_disputed = rec(1, 3);
    let e_same_unknown = rec(1, 4);
    commit(
        &mut workspace,
        &scope,
        "b3-graph",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_seed, rev(1, 0)),
                entity_payload("seed"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_alias_of, rev(1, 1)),
                entity_payload("alias-of-target"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_same_accepted, rev(1, 2)),
                entity_payload("same-accepted-target"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_same_disputed, rev(1, 3)),
                entity_payload("same-disputed-target"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e_same_unknown, rev(1, 4)),
                entity_payload("same-unknown-target"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload(
                    mneme_datalog::ALIAS_OF_RELATION,
                    e_seed,
                    e_alias_of,
                    Some("accepted"),
                ),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 2), rev(2, 2)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e_seed,
                    e_same_accepted,
                    Some("accepted"),
                ),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 3), rev(2, 3)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e_seed,
                    e_same_disputed,
                    Some("disputed"),
                ),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 4), rev(2, 4)),
                relation_payload(
                    mneme_datalog::SAME_ENTITY_PREDICATE,
                    e_seed,
                    e_same_unknown,
                    Some("unaccepted"),
                ),
            ),
        ],
        Vec::new(),
    )
    .expect("graph");

    let (c_alias_of, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "c-alias-of",
            subject: e_alias_of,
            predicate: "info",
            value: mneme_core::Value::string("Alias-of target fact."),
            source_text: "Alias-of target fact.",
            slot: 1,
            accept: true,
        },
    )
    .expect("c_alias_of");
    let (c_same_acc, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "c-same-acc",
            subject: e_same_accepted,
            predicate: "info",
            value: mneme_core::Value::string("Same-entity accepted target fact."),
            source_text: "Same-entity accepted target fact.",
            slot: 2,
            accept: true,
        },
    )
    .expect("c_same_acc");
    let (c_same_disp, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "c-same-disp",
            subject: e_same_disputed,
            predicate: "info",
            value: mneme_core::Value::string("Disputed same-entity target secret."),
            source_text: "Disputed same-entity target secret.",
            slot: 3,
            accept: true,
        },
    )
    .expect("c_same_disp");
    let (c_same_unk, _, _) = add_claim_with_source(
        &mut workspace,
        &scope,
        &ClaimSpec {
            key: "c-same-unk",
            subject: e_same_unknown,
            predicate: "info",
            value: mneme_core::Value::string("Unaccepted same-entity target secret."),
            source_text: "Unaccepted same-entity target secret.",
            slot: 4,
            accept: true,
        },
    )
    .expect("c_same_unk");

    let revision = workspace.current_revision().expect("rev");
    let at = mneme_core::Timestamp::from_nanos(2_000);

    // 1. Explicitly listing `"alias_of"` and `"same_entity"` in `relation_types`
    // with `include_alias_equivalences = false` MUST NOT bridge ANY of them!
    let mut cfg_disabled = mneme_recall::ppr::Config::new();
    cfg_disabled.seeds.insert(e_seed);
    cfg_disabled.include_alias_equivalences = false;
    cfg_disabled
        .relation_types
        .insert(mneme_datalog::ALIAS_OF_RELATION.to_owned());
    cfg_disabled
        .relation_types
        .insert(mneme_datalog::SAME_ENTITY_PREDICATE.to_owned());
    let mut req_disabled =
        mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "info")
            .with_graph_ppr(cfg_disabled);
    req_disabled.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    let resp_disabled = mneme_recall::Service::new(&mut workspace)
        .recall(req_disabled)
        .expect("ppr disabled");
    let disabled_ids: std::collections::BTreeSet<String> =
        resp_disabled.candidates.into_iter().map(|c| c.id).collect();
    assert!(!disabled_ids.contains(&format!("assertion:{c_alias_of}")));
    assert!(!disabled_ids.contains(&format!("assertion:{c_same_acc}")));
    assert!(!disabled_ids.contains(&format!("assertion:{c_same_disp}")));
    assert!(!disabled_ids.contains(&format!("assertion:{c_same_unk}")));

    // 2. With `include_alias_equivalences = true` (even with `"alias_of"` in `relation_types`),
    // ONLY the accepted `same_entity` relation bridges; `alias_of`, `"disputed"`, and
    // `"unaccepted"` NEVER bridge!
    let mut cfg_enabled = mneme_recall::ppr::Config::new();
    cfg_enabled.seeds.insert(e_seed);
    cfg_enabled.include_alias_equivalences = true;
    cfg_enabled
        .relation_types
        .insert(mneme_datalog::ALIAS_OF_RELATION.to_owned());
    let mut req_enabled = mneme_recall::Request::lexical(ACTOR, scope, revision, at, "info")
        .with_graph_ppr(cfg_enabled);
    req_enabled.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    let resp_enabled = mneme_recall::Service::new(&mut workspace)
        .recall(req_enabled)
        .expect("ppr enabled");
    let enabled_ids: std::collections::BTreeSet<String> =
        resp_enabled.candidates.into_iter().map(|c| c.id).collect();
    assert!(enabled_ids.contains(&format!("assertion:{c_same_acc}")));
    assert!(!enabled_ids.contains(&format!("assertion:{c_alias_of}")));
    assert!(!enabled_ids.contains(&format!("assertion:{c_same_disp}")));
    assert!(!enabled_ids.contains(&format!("assertion:{c_same_unk}")));
}

#[test]
fn audit_m1_non_expansion_hydrated_structured_request_fails_closed() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "m1-validate").expect("scope");
    let revision = workspace.current_revision().expect("rev");

    let custom_bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "custom-arbitrary-bundle".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([("entity".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::new(),
        rules: Vec::new(),
    });
    let mut req = mneme_recall::Request::lexical(
        ACTOR,
        scope,
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "test",
    );
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    req.structured = Some(mneme_recall::StructuredRequest {
        bundle: custom_bundle,
        query: mneme_datalog::Query::all("custom_rel", 16),
        limits: mneme_datalog::Limits::default(),
        incomplete_extents: std::collections::BTreeSet::new(),
        hydrate_citable: true,
    });
    let err = mneme_recall::Service::new(&mut workspace)
        .recall(req)
        .expect_err("non-expansion hydrated request must fail closed");
    assert!(
        matches!(err, mneme_recall::QueryError::InvalidRequest(_)),
        "expected InvalidRequest, got {err:?}"
    );
}

#[test]
fn audit_b2_truncated_hydrated_expansion_degrades_to_partial_and_respects_allow_partial() {
    let (_temp, mut workspace) = new_workspace().expect("workspace");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "b2-truncated").expect("scope");
    let e0 = rec(1, 0);
    let e1 = rec(1, 1);
    let e2 = rec(1, 2);
    commit(
        &mut workspace,
        &scope,
        "b2-chain",
        vec![
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e0, rev(1, 0)),
                entity_payload("n0"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e1, rev(1, 1)),
                entity_payload("n1"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Entity,
                (e2, rev(1, 2)),
                entity_payload("n2"),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 1), rev(2, 1)),
                relation_payload("depends", e0, e1, Some("accepted")),
            ),
            draft(
                &scope,
                mneme_core::RecordKind::Relation,
                (rec(2, 2), rev(2, 2)),
                relation_payload("depends", e1, e2, Some("accepted")),
            ),
        ],
        Vec::new(),
    )
    .expect("chain");
    for (slot, subject, text) in [
        (1_u8, e0, "Node zero ledger."),
        (2_u8, e1, "Node one ledger."),
        (3_u8, e2, "Node two ledger."),
    ] {
        add_claim_with_source(
            &mut workspace,
            &scope,
            &ClaimSpec {
                key: &format!("b2-c-{slot}"),
                subject,
                predicate: "ledger",
                value: mneme_core::Value::string(text),
                source_text: text,
                slot,
                accept: true,
            },
        )
        .expect("claim");
    }

    let revision = workspace.current_revision().expect("rev");
    let at = mneme_core::Timestamp::from_nanos(2_000);
    // 3 entities are reachable within 2 hops, so `max_rows = 1` truncates `rows`!
    let profile = mneme_recall::expansion::Profile {
        seeds: std::collections::BTreeSet::from([e0]),
        relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
        hops: 2,
        is_undirected: false,
        output: mneme_recall::expansion::Output::Entities,
        order: mneme_recall::expansion::Order::Distance,
        max_rows: 1,
        limits: mneme_datalog::Limits::default(),
    };

    // With `allow_partial = true`: degrades to `ModeStatus::Partial` + `Execution::Partial`.
    let mut partial_req =
        mneme_recall::Request::lexical(ACTOR, scope.clone(), revision, at, "ledger");
    partial_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    partial_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
    partial_req.allow_partial = true;
    let partial_resp = mneme_recall::Service::new(&mut workspace)
        .recall(partial_req)
        .expect("partial recall");
    assert_eq!(partial_resp.status, mneme_recall::Execution::Partial);
    assert!(!partial_resp.exhaustive);
    assert!(!partial_resp.absence_established);
    let mode = partial_resp
        .modes
        .iter()
        .find(|m| m.mode == mneme_recall::Mode::Structured)
        .expect("structured mode");
    assert_eq!(mode.status, mneme_recall::ModeStatus::Partial);
    assert!(!mode.coverage.complete);

    // With `allow_partial = false`: partial results MUST be withheld!
    let mut strict_req = mneme_recall::Request::lexical(ACTOR, scope, revision, at, "ledger");
    strict_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    strict_req.structured = Some(profile.hydrated_structured_request().expect("hydrated"));
    strict_req.allow_partial = false;
    let strict_resp = mneme_recall::Service::new(&mut workspace)
        .recall(strict_req)
        .expect("strict recall");
    assert_eq!(strict_resp.status, mneme_recall::Execution::Partial);
    assert!(
        strict_resp.candidates.is_empty(),
        "truncated hydrated expansion must withhold candidates when allow_partial == false"
    );
}

#[test]
fn audit_m2_multi_seed_total_degree_invariant_under_duplicate_single_root_claims() {
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "m2-degree-inv").expect("scope");
    let e_a = rec(1, 0);
    let e_b = rec(1, 1);
    let e_a_target = rec(1, 2);

    let build_world = |dup_count: u8| -> (
        tempfile::TempDir,
        mneme_store::Workspace,
        mneme_core::RecordId,
    ) {
        let (temp, mut ws) = new_workspace().expect("ws");
        commit(
            &mut ws,
            &scope,
            "graph",
            vec![
                draft(
                    &scope,
                    mneme_core::RecordKind::Entity,
                    (e_a, rev(1, 0)),
                    entity_payload("seed-a"),
                ),
                draft(
                    &scope,
                    mneme_core::RecordKind::Entity,
                    (e_b, rev(1, 1)),
                    entity_payload("seed-b"),
                ),
                draft(
                    &scope,
                    mneme_core::RecordKind::Entity,
                    (e_a_target, rev(1, 2)),
                    entity_payload("target-a"),
                ),
                draft(
                    &scope,
                    mneme_core::RecordKind::Relation,
                    (rec(2, 1), rev(2, 1)),
                    relation_payload("depends", e_a, e_a_target, Some("accepted")),
                ),
            ],
            Vec::new(),
        )
        .expect("graph");
        let (c_a, _, _) = add_claim_with_source(
            &mut ws,
            &scope,
            &ClaimSpec {
                key: "target-a-claim",
                subject: e_a_target,
                predicate: "fact",
                value: mneme_core::Value::string("Seed A target claim."),
                source_text: "Seed A target claim.",
                slot: 1,
                accept: true,
            },
        )
        .expect("c_a");

        // Attach `dup_count` claims on `e_b` ALL resting on ONE single root `r_single`.
        let r_single = rec(60, 0);
        let rv_single = rev(60, 0);
        let (s_root, b_root) = mneme_memory::build_source(
            r_single,
            rv_single,
            &scope,
            mneme_memory::SourceOptions {
                bytes: b"Single root attached to seed B.",
                media_type: "text/plain",
                entity: Some(e_b),
                path_hint: None,
            },
        )
        .expect("s_root");
        commit(&mut ws, &scope, "single-root", vec![s_root], vec![b_root]).expect("root");
        let parent_pin = mneme_core::SourcePin::new(r_single, rv_single);
        for idx in 1_u8..=dup_count {
            let d_id = rec(61, idx);
            let d_rev = rev(61, idx);
            let text = format!("Derived duplicate #{idx} on seed B.");
            add_derived_source(
                &mut ws,
                &scope,
                &DerivedSourceSpec {
                    key: &format!("m2-d-{idx}"),
                    source_id: d_id,
                    source_rev: d_rev,
                    subject: e_b,
                    parent: parent_pin,
                    text: &text,
                },
            )
            .expect("d");
            let claim_id = rec(62, idx);
            let ev_id = rec(63, idx);
            let ev = mneme_memory::build_evidence(
                ev_id,
                rev(63, idx),
                &scope,
                mneme_memory::EvidenceOptions {
                    assertion: claim_id,
                    source: d_id,
                    source_revision: d_rev,
                    span: Some(
                        mneme_core::SourceSpan::new(0, (text.len() as u64).saturating_sub(1))
                            .expect("span"),
                    ),
                    anchor: Some("dup"),
                    relation: mneme_memory::SupportRelation::Supports,
                    origin: mneme_core::Origin::AuthoredStatement,
                    ancestry: &[],
                },
            );
            let claim = mneme_memory::build_proposed_assertion(
                claim_id,
                rev(62, idx),
                &scope,
                mneme_memory::ProposedAssertionOptions {
                    subject: e_b,
                    predicate: "dup",
                    value: mneme_core::Value::string(text),
                    stance: mneme_memory::Stance::Affirm,
                    origin: mneme_core::Origin::AuthoredStatement,
                    asserted_by: ACTOR,
                    valid_time: mneme_core::ValidTime::always(),
                    evidence: &[mneme_core::Reference::local(
                        ev_id,
                        mneme_core::RecordKind::Evidence,
                    )],
                    extraction: None,
                    superseded_by: None,
                },
            );
            commit(
                &mut ws,
                &scope,
                &format!("m2-claim-{idx}"),
                vec![ev, claim],
                Vec::new(),
            )
            .expect("dup claim");
            accept_assertion(
                &mut ws,
                &scope,
                &format!("m2-claim-{idx}"),
                claim_id,
                140 + idx,
            )
            .expect("accept dup");
        }
        (temp, ws, c_a)
    };

    let (_t1, mut ws_one, c_a_one) = build_world(1);
    let (_t10, mut ws_ten, c_a_ten) = build_world(10);
    assert_eq!(c_a_one, c_a_ten);

    let run = |ws: &mut mneme_store::Workspace| -> f64 {
        let rev_id = ws.current_revision().expect("rev");
        let mut cfg = mneme_recall::ppr::Config::new();
        cfg.seeds.insert(e_a);
        cfg.seeds.insert(e_b);
        cfg.solver = mneme_recall::ppr::Solver::PowerIteration;
        cfg.push_tolerance = 1e-6;
        let mut req = mneme_recall::Request::lexical(
            ACTOR,
            scope.clone(),
            rev_id,
            mneme_core::Timestamp::from_nanos(2_000),
            "fact",
        )
        .with_graph_ppr(cfg);
        req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
        let resp = mneme_recall::Service::new(ws).recall(req).expect("ppr");
        resp.candidates
            .iter()
            .find(|c| c.id == format!("assertion:{c_a_one}"))
            .and_then(|c| c.score_components.get("graph-ppr"))
            .copied()
            .expect("c_a ranked")
    };

    let score_k1 = run(&mut ws_one);
    let score_k10 = run(&mut ws_ten);
    assert!(
        (score_k1 - score_k10).abs() <= 1e-12,
        "multi-seed score on unrelated component must be invariant to K=1 ({score_k1}) vs K=10 ({score_k10}) duplicate single-root claims"
    );
}

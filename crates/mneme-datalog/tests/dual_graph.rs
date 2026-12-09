//! Integration tests for Dual-Graph conventions, deterministic asset keying,
//! standing coverage Datalog rules, retraction/forgetting soundness, cross-scope
//! isolation, and strict limit/truncation propagation (`OnixResearch/mneme#139`).

const FIXED_CLOCK_NANOS: i64 = 1_700_000_000_000_000_000;
const ASSET_KEY_HEX_LEN: usize = 32;
const EXPECTED_ASSET_KIND_COUNT: usize = 7;
const EXPECTED_EXPLORATION_KIND_COUNT: usize = 4;

fn project_scope(name: &str) -> Result<mneme_core::ScopeId, Box<dyn std::error::Error>> {
    Ok(mneme_core::ScopeId::new(
        mneme_core::ScopeClass::Project,
        name,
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

fn rid(tag: u8, slot: u8) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[15] = slot;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u8, slot: u8, version: u8) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[1] = version;
    bytes[15] = slot;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn make_entity_draft(
    id: mneme_core::RecordId,
    rev_id: mneme_core::RevisionId,
    kind: &str,
    label: &str,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id: rev_id,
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
    id: mneme_core::RecordId,
    rev_id: mneme_core::RevisionId,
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
        record_id: id,
        revision_id: rev_id,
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
    id: mneme_core::RecordId,
    rev_id: mneme_core::RevisionId,
    target_id: mneme_core::RecordId,
    outcome: &str,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    let occurred =
        mneme_core::ValidTime::instant(mneme_core::Timestamp::from_nanos(FIXED_CLOCK_NANOS))
            .to_value();
    let target_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![target_id.to_value(), mneme_core::Value::symbol("entity")],
    );
    let verdict = mneme_core::OracleVerdict {
        tool: "cargo-test".to_owned(),
        target: target_id.to_hex(),
        outcome: outcome.to_owned(),
        artifact_digest: "aa".repeat(32),
        toolchain_digest: "bb".repeat(32),
        eval_rev: "rev-dual-graph".to_owned(),
        receipt: None,
    };
    mneme_store::RecordDraft {
        schema_version: 2,
        kind: mneme_core::RecordKind::Episode,
        record_id: id,
        revision_id: rev_id,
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

fn commit_records(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    source_blobs: Vec<mneme_store::SourceBlobDraft>,
) -> Result<mneme_core::WorkspaceRevisionId, Box<dyn std::error::Error>> {
    let base = ws.current_revision()?;
    let receipt = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "dual-graph-test".to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs,
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    Ok(receipt.revision)
}

fn forget_record(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    target: mneme_core::RecordId,
    target_kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let base = ws.current_revision()?;
    let next_generation = ws.eligibility_generation()?.saturating_add(1);
    let _ = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "dual-graph-test".to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records: Vec::new(),
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: Some(mneme_store::RetentionCommit {
            operation_id: format!("op-{key}"),
            operation_kind: "forget".to_owned(),
            policy_version: "mneme-retention-policy/v1".to_owned(),
            selectors: vec![mneme_store::RetentionSelector {
                ordinal: 0,
                kind: target_kind.to_owned(),
                target: Some(target),
                revision: None,
                digest: None,
            }],
            suppressions: vec![mneme_store::RetentionSuppression {
                operation_id: format!("op-{key}"),
                target,
                revision: None,
                target_kind: target_kind.to_owned(),
                mode: mneme_store::SuppressionMode::Forgotten,
                content_digest: None,
                generation: next_generation,
            }],
            locations: Vec::new(),
            retained_metadata: Vec::new(),
        }),
    })?;
    Ok(())
}

fn commit_accepted_superseded_by_assertion(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    slot: u8,
    subject: mneme_core::RecordId,
    replacement: mneme_core::RecordId,
) -> Result<mneme_core::RecordId, Box<dyn std::error::Error>> {
    let source_id = rid(0x70, slot);
    let source_rev = rev(0x70, slot, 1);
    let (source_draft, blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        scope,
        mneme_memory::SourceOptions {
            media_type: "text/plain",
            bytes: b"asset superseded by newer revision",
            entity: Some(subject),
            path_hint: Some("supersession.txt"),
        },
    )?;
    let _ = commit_records(
        ws,
        scope,
        &format!("source-{slot}"),
        vec![source_draft],
        vec![blob],
    )?;

    let assertion_id = rid(0x71, slot);
    let evidence_id = rid(0x72, slot);
    let decision_id = rid(0x73, slot);
    let span = mneme_core::SourceSpan::new(0, 16)?;
    let evidence = mneme_memory::build_evidence(
        evidence_id,
        rev(0x72, slot, 1),
        scope,
        mneme_memory::EvidenceOptions {
            assertion: assertion_id,
            source: source_id,
            source_revision: source_rev,
            span: Some(span),
            anchor: Some("supersession"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let proposed = mneme_memory::build_proposed_assertion(
        assertion_id,
        rev(0x71, slot, 1),
        scope,
        mneme_memory::ProposedAssertionOptions {
            subject,
            predicate: mneme_datalog::SUPERSEDED_BY_PREDICATE,
            value: replacement.to_value(),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "dual-graph-test",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                evidence_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    let proposed_rev = commit_records(
        ws,
        scope,
        &format!("propose-superseded-{slot}"),
        vec![evidence, proposed],
        Vec::new(),
    )?;

    let current = ws
        .record_revisions(assertion_id)?
        .into_iter()
        .last()
        .ok_or("missing proposed assertion revision")?;
    let decision = mneme_memory::build_decision(
        decision_id,
        rev(0x73, slot, 1),
        scope,
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Acceptance,
            target: assertion_id,
            actor: "dual-graph-test",
            policy: "dual-graph-policy/v1",
            input_revision: proposed_rev,
            outcome: "accepted",
            rationale: "evidence-backed supersession",
            evidence: &[],
            related: &[],
        },
    );
    let accepted = mneme_memory::build_assertion_revision(
        &current,
        rev(0x71, slot, 2),
        mneme_core::Lifecycle::Accepted,
        mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
        None,
    );
    let _ = commit_records(
        ws,
        scope,
        &format!("accept-superseded-{slot}"),
        vec![decision, accepted],
        Vec::new(),
    )?;
    Ok(assertion_id)
}

#[test]
fn canonical_asset_key_is_deterministic_domain_separated_and_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        mneme_datalog::ASSET_ENTITY_TYPES.len(),
        EXPECTED_ASSET_KIND_COUNT
    );
    assert_eq!(
        mneme_datalog::EXPLORATION_ENTITY_TYPES.len(),
        EXPECTED_EXPLORATION_KIND_COUNT
    );

    let all_asset_kinds = [
        mneme_datalog::AssetKind::Repo,
        mneme_datalog::AssetKind::Module,
        mneme_datalog::AssetKind::Symbol,
        mneme_datalog::AssetKind::Paper,
        mneme_datalog::AssetKind::Document,
        mneme_datalog::AssetKind::Host,
        mneme_datalog::AssetKind::Service,
    ];
    for kind in all_asset_kinds {
        assert_eq!(mneme_datalog::AssetKind::parse(kind.as_str()), Some(kind));
        assert!(mneme_datalog::ASSET_ENTITY_TYPES.contains(&kind.as_str()));
        assert_eq!(kind.to_string(), kind.as_str());
    }
    assert_eq!(mneme_datalog::AssetKind::parse("Repo"), None);
    assert_eq!(mneme_datalog::AssetKind::parse("unknown"), None);

    let all_exploration_kinds = [
        mneme_datalog::ExplorationKind::Goal,
        mneme_datalog::ExplorationKind::Intent,
        mneme_datalog::ExplorationKind::Fact,
        mneme_datalog::ExplorationKind::Finding,
    ];
    for kind in all_exploration_kinds {
        assert_eq!(
            mneme_datalog::ExplorationKind::parse(kind.as_str()),
            Some(kind)
        );
        assert!(mneme_datalog::EXPLORATION_ENTITY_TYPES.contains(&kind.as_str()));
        assert_eq!(kind.to_string(), kind.as_str());
    }
    assert_eq!(mneme_datalog::ExplorationKind::parse("Goal"), None);

    // Determinism & domain separation across all 7 AssetKinds for identical locator.
    let locator = "github.com/OnixResearch/mneme#crates/mneme-datalog";
    let mut keys = std::collections::BTreeSet::new();
    let mut hashes = std::collections::BTreeSet::new();
    for kind in all_asset_kinds {
        let first = mneme_datalog::canonical_asset_key(kind, locator)?;
        let second = mneme_datalog::canonical_asset_key(kind, locator)?;
        assert_eq!(first, second);
        let expected_prefix = format!("asset:{}:", kind.as_str());
        let suffix = first
            .strip_prefix(&expected_prefix)
            .ok_or("missing expected asset:<kind>: prefix")?;
        assert_eq!(suffix.len(), ASSET_KEY_HEX_LEN);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let suffix_owned = suffix.to_owned();
        keys.insert(first);
        hashes.insert(suffix_owned);
    }
    assert_eq!(keys.len(), EXPECTED_ASSET_KIND_COUNT);
    assert_eq!(hashes.len(), EXPECTED_ASSET_KIND_COUNT);

    // Distinct locators under the same kind never collide.
    let key_a = mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Symbol, "a::foo")?;
    let key_b = mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Symbol, "a::bar")?;
    assert_ne!(key_a, key_b);

    // Fail-closed rejections: empty, whitespace-only, untrimmed, control chars, oversized.
    assert_eq!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Repo, ""),
        Err(mneme_datalog::DualGraphError::EmptyLocator)
    );
    assert_eq!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Repo, "   \t\n  "),
        Err(mneme_datalog::DualGraphError::EmptyLocator)
    );
    assert_eq!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Repo, " leading"),
        Err(mneme_datalog::DualGraphError::UntrimmedLocator)
    );
    assert_eq!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Repo, "trailing "),
        Err(mneme_datalog::DualGraphError::UntrimmedLocator)
    );
    for bad in [
        "nul\0byte",
        "line\nbreak",
        "cr\rchar",
        "tab\tchar",
        "del\x7fchar",
    ] {
        assert_eq!(
            mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Document, bad),
            Err(mneme_datalog::DualGraphError::ControlCharInLocator)
        );
    }

    let max_locator = "a".repeat(mneme_datalog::MAX_ASSET_LOCATOR_BYTES as usize);
    assert!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Host, &max_locator).is_ok()
    );
    let oversized = "a".repeat((mneme_datalog::MAX_ASSET_LOCATOR_BYTES as usize).saturating_add(1));
    assert_eq!(
        mneme_datalog::canonical_asset_key(mneme_datalog::AssetKind::Host, &oversized),
        Err(mneme_datalog::DualGraphError::LocatorTooLong {
            max_bytes: mneme_datalog::MAX_ASSET_LOCATOR_BYTES,
        })
    );
    Ok(())
}

#[test]
fn dual_graph_bundle_validates_and_stratifies_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = mneme_datalog::dual_graph_coverage_bundle();
    assert_eq!(bundle.id, mneme_datalog::DUAL_GRAPH_BUNDLE_ID);
    assert_eq!(bundle.version, mneme_datalog::DUAL_GRAPH_BUNDLE_VERSION);
    assert_eq!(
        bundle.schema_version,
        mneme_datalog::DUAL_GRAPH_SCHEMA_VERSION
    );

    let program = bundle
        .validate()
        .map_err(|diags| format!("bundle validation failed: {diags:?}"))?;
    let covered_stratum = *program
        .strata
        .get(mneme_datalog::COVERED_ASSET_PREDICATE)
        .ok_or("missing covered_asset stratum")?;
    let uncovered_stratum = *program
        .strata
        .get(mneme_datalog::UNCOVERED_ASSET_PREDICATE)
        .ok_or("missing uncovered_asset stratum")?;
    let proven_stratum = *program
        .strata
        .get(mneme_datalog::PROVEN_GOAL_PREDICATE)
        .ok_or("missing proven_goal stratum")?;
    let unproven_stratum = *program
        .strata
        .get(mneme_datalog::UNPROVEN_GOAL_PREDICATE)
        .ok_or("missing unproven_goal stratum")?;
    assert!(uncovered_stratum > covered_stratum);
    assert!(unproven_stratum > proven_stratum);
    Ok(())
}

#[test]
fn dual_graph_full_lineage_coverage_and_oracle_verdicts() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = tempfile::tempdir()?;
    let scope = project_scope("dual-graph-lineage")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;

    // Assets across all 7 AssetKinds.
    let asset_repo = rid(0x10, 1);
    let asset_mod = rid(0x10, 2);
    let asset_sym = rid(0x10, 3);
    let asset_svc = rid(0x10, 4);
    let asset_doc = rid(0x10, 5);
    let asset_host = rid(0x10, 6);
    let asset_paper = rid(0x10, 7);

    // Exploration nodes:
    // goal1 -> spawns -> intent1 -> yields -> fact1 -> derived_from -> intent2 -> proves -> finding1
    // goal2 -> spawns -> intent3 -> yields -> fact2 (no proves -> unproven)
    // goal3 -> spawns -> intent4 -> spawns -> intent5 -> proves -> finding2 (chained spawns -> proven)
    let goal1 = rid(0x20, 1);
    let goal2 = rid(0x20, 2);
    let goal3 = rid(0x20, 3);
    let intent1 = rid(0x21, 1);
    let intent2 = rid(0x21, 2);
    let intent3 = rid(0x21, 3);
    let intent4 = rid(0x21, 4);
    let intent5 = rid(0x21, 5);
    let fact1 = rid(0x22, 1);
    let fact2 = rid(0x22, 2);
    let finding1 = rid(0x23, 1);
    let finding2 = rid(0x23, 2);

    // Non-dual-graph entity to ensure unrelated entity types are excluded.
    let unrelated = rid(0x2f, 1);

    let records = vec![
        make_entity_draft(asset_repo, rev(0x10, 1, 1), "repo", "mneme-core", &scope),
        make_entity_draft(
            asset_mod,
            rev(0x10, 2, 1),
            "module",
            "mneme-datalog",
            &scope,
        ),
        make_entity_draft(
            asset_sym,
            rev(0x10, 3, 1),
            "symbol",
            "Service::build",
            &scope,
        ),
        make_entity_draft(asset_svc, rev(0x10, 4, 1), "service", "sync-daemon", &scope),
        make_entity_draft(
            asset_doc,
            rev(0x10, 5, 1),
            "document",
            "design-spec",
            &scope,
        ),
        make_entity_draft(asset_host, rev(0x10, 6, 1), "host", "aspen3", &scope),
        make_entity_draft(asset_paper, rev(0x10, 7, 1), "paper", "dbsp-2023", &scope),
        make_entity_draft(goal1, rev(0x20, 1, 1), "goal", "verify coverage", &scope),
        make_entity_draft(goal2, rev(0x20, 2, 1), "goal", "explore host", &scope),
        make_entity_draft(goal3, rev(0x20, 3, 1), "goal", "sub-intent goal", &scope),
        make_entity_draft(intent1, rev(0x21, 1, 1), "intent", "inspect repo", &scope),
        make_entity_draft(intent2, rev(0x21, 2, 1), "intent", "prove module", &scope),
        make_entity_draft(intent3, rev(0x21, 3, 1), "intent", "draft query", &scope),
        make_entity_draft(intent4, rev(0x21, 4, 1), "intent", "parent intent", &scope),
        make_entity_draft(intent5, rev(0x21, 5, 1), "intent", "child intent", &scope),
        make_entity_draft(fact1, rev(0x22, 1, 1), "fact", "module uses btree", &scope),
        make_entity_draft(fact2, rev(0x22, 2, 1), "fact", "host online", &scope),
        make_entity_draft(
            finding1,
            rev(0x23, 1, 1),
            "finding",
            "stratified ok",
            &scope,
        ),
        make_entity_draft(
            finding2,
            rev(0x23, 2, 1),
            "finding",
            "sub-intent ok",
            &scope,
        ),
        make_entity_draft(unrelated, rev(0x2f, 1, 1), "person", "alice", &scope),
        // Lineage edges
        make_relation_draft(
            rid(0x30, 1),
            rev(0x30, 1, 1),
            mneme_datalog::SPAWNS_RELATION,
            goal1,
            intent1,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 2),
            rev(0x30, 2, 1),
            mneme_datalog::YIELDS_RELATION,
            intent1,
            fact1,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 3),
            rev(0x30, 3, 1),
            mneme_datalog::DERIVED_FROM_RELATION,
            fact1,
            intent2,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 4),
            rev(0x30, 4, 1),
            mneme_datalog::PROVES_RELATION,
            intent2,
            finding1,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 5),
            rev(0x30, 5, 1),
            mneme_datalog::SPAWNS_RELATION,
            goal2,
            intent3,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 6),
            rev(0x30, 6, 1),
            mneme_datalog::YIELDS_RELATION,
            intent3,
            fact2,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 7),
            rev(0x30, 7, 1),
            mneme_datalog::SPAWNS_RELATION,
            goal3,
            intent4,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 8),
            rev(0x30, 8, 1),
            mneme_datalog::SPAWNS_RELATION,
            intent4,
            intent5,
            &scope,
        ),
        make_relation_draft(
            rid(0x30, 9),
            rev(0x30, 9, 1),
            mneme_datalog::PROVES_RELATION,
            intent5,
            finding2,
            &scope,
        ),
        // Anchor edges: intent1 -> asset_repo (covered), finding1 -> asset_mod (covered via proves)
        make_relation_draft(
            rid(0x31, 1),
            rev(0x31, 1, 1),
            mneme_datalog::ANCHORED_TO_RELATION,
            intent1,
            asset_repo,
            &scope,
        ),
        make_relation_draft(
            rid(0x31, 2),
            rev(0x31, 2, 1),
            mneme_datalog::ANCHORED_TO_RELATION,
            finding1,
            asset_mod,
            &scope,
        ),
        // Oracle verdicts: verified (covers asset_sym), passed (covers asset_svc), failed (does NOT cover asset_doc)
        make_verdict_episode_draft(rid(0x40, 1), rev(0x40, 1, 1), asset_sym, "verified", &scope),
        make_verdict_episode_draft(rid(0x40, 2), rev(0x40, 2, 1), asset_svc, "passed", &scope),
        make_verdict_episode_draft(rid(0x40, 3), rev(0x40, 3, 1), asset_doc, "failed", &scope),
    ];
    let head_rev = commit_records(&mut ws, &scope, "seed-full-lineage", records, Vec::new())?;
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let report = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;

    assert_eq!(report.revision, head_rev);
    assert_eq!(report.scope, scope);
    assert_eq!(report.status, mneme_datalog::ExecutionStatus::Complete);
    assert!(report.is_complete);
    assert!(report.work > 0);

    let mut expected_assets = vec![
        asset_repo,
        asset_mod,
        asset_sym,
        asset_svc,
        asset_doc,
        asset_host,
        asset_paper,
    ];
    expected_assets.sort();
    assert_eq!(report.assets, expected_assets);

    let mut expected_exploration = vec![
        goal1, goal2, goal3, intent1, intent2, intent3, intent4, intent5, fact1, fact2, finding1,
        finding2,
    ];
    expected_exploration.sort();
    assert_eq!(report.exploration_nodes, expected_exploration);
    assert!(!report.exploration_nodes.contains(&unrelated));
    assert!(!report.assets.contains(&unrelated));

    let mut expected_anchors = vec![(intent1, asset_repo), (finding1, asset_mod)];
    expected_anchors.sort();
    assert_eq!(report.anchors, expected_anchors);

    let mut expected_covered = vec![asset_repo, asset_mod, asset_sym, asset_svc];
    expected_covered.sort();
    assert_eq!(report.covered_assets, expected_covered);

    let mut expected_uncovered = vec![asset_doc, asset_host, asset_paper];
    expected_uncovered.sort();
    assert_eq!(report.uncovered_assets, expected_uncovered);

    assert!(report.stale_findings.is_empty());

    let mut expected_proven = vec![goal1, goal3];
    expected_proven.sort();
    assert_eq!(report.proven_goals, expected_proven);
    assert_eq!(report.unproven_goals, vec![goal2]);

    // Evaluating directly against a filtered mneme_memory::View produces the exact same report.
    let snapshot = mneme_datalog::filter_visible_snapshot(ws.snapshot()?, &scope, &access);
    let view = mneme_memory::View::new(snapshot, ws.root()).with_access(access.clone());
    let view_report = mneme_datalog::evaluate_dual_graph_coverage_in_view(
        &view,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert_eq!(view_report, report);
    Ok(())
}

#[test]
fn forgetting_and_supersession_soundness() -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let scope = project_scope("dual-graph-retraction")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let asset_a = rid(0x11, 1);
    let asset_b = rid(0x11, 2);
    let asset_b_v2 = rid(0x11, 3);
    let asset_c = rid(0x11, 4);
    let asset_c_v2 = rid(0x11, 5);
    let asset_d = rid(0x11, 6);
    let asset_d_v2 = rid(0x11, 7);

    let goal = rid(0x24, 1);
    let intent = rid(0x25, 1);
    let finding_b = rid(0x26, 1);
    let finding_c = rid(0x26, 2);
    let finding_d = rid(0x26, 3);
    let anchor_intent_a = rid(0x32, 1);

    let _ = commit_records(
        &mut ws,
        &scope,
        "seed-retraction",
        vec![
            make_entity_draft(asset_a, rev(0x11, 1, 1), "module", "mod-a", &scope),
            make_entity_draft(asset_b, rev(0x11, 2, 1), "module", "mod-b-v1", &scope),
            make_entity_draft(asset_b_v2, rev(0x11, 3, 1), "module", "mod-b-v2", &scope),
            make_entity_draft(asset_c, rev(0x11, 4, 1), "document", "doc-c-v1", &scope),
            make_entity_draft(asset_c_v2, rev(0x11, 5, 1), "document", "doc-c-v2", &scope),
            make_entity_draft(asset_d, rev(0x11, 6, 1), "service", "svc-d-v1", &scope),
            make_entity_draft(asset_d_v2, rev(0x11, 7, 1), "service", "svc-d-v2", &scope),
            make_entity_draft(goal, rev(0x24, 1, 1), "goal", "audit modules", &scope),
            make_entity_draft(intent, rev(0x25, 1, 1), "intent", "audit intent", &scope),
            make_entity_draft(finding_b, rev(0x26, 1, 1), "finding", "finding b", &scope),
            make_entity_draft(finding_c, rev(0x26, 2, 1), "finding", "finding c", &scope),
            make_entity_draft(finding_d, rev(0x26, 3, 1), "finding", "finding d", &scope),
            make_relation_draft(
                rid(0x32, 0),
                rev(0x32, 0, 1),
                mneme_datalog::SPAWNS_RELATION,
                goal,
                intent,
                &scope,
            ),
            make_relation_draft(
                anchor_intent_a,
                rev(0x32, 1, 1),
                mneme_datalog::ANCHORED_TO_RELATION,
                intent,
                asset_a,
                &scope,
            ),
            make_relation_draft(
                rid(0x32, 2),
                rev(0x32, 2, 1),
                mneme_datalog::PROVES_RELATION,
                intent,
                finding_b,
                &scope,
            ),
            make_relation_draft(
                rid(0x32, 3),
                rev(0x32, 3, 1),
                mneme_datalog::ANCHORED_TO_RELATION,
                finding_b,
                asset_b,
                &scope,
            ),
            make_relation_draft(
                rid(0x32, 4),
                rev(0x32, 4, 1),
                mneme_datalog::ANCHORED_TO_RELATION,
                finding_c,
                asset_c,
                &scope,
            ),
            make_relation_draft(
                rid(0x32, 5),
                rev(0x32, 5, 1),
                mneme_datalog::ANCHORED_TO_RELATION,
                finding_d,
                asset_d,
                &scope,
            ),
        ],
        Vec::new(),
    )?;

    let rev_before_supersede = ws.current_revision()?;
    let before = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(before.is_complete);
    assert!(before.covered_assets.contains(&asset_a));
    assert!(before.covered_assets.contains(&asset_b));
    assert_eq!(before.proven_goals, vec![goal]);
    assert!(before.unproven_goals.is_empty());
    assert!(before.stale_findings.is_empty());

    // Supersede assets via all three supported mechanisms:
    // 1. `supersedes_asset` relation (`asset_b_v2 -> asset_b`)
    // 2. generic `supersedes` relation (`asset_c_v2 -> asset_c`)
    // 3. accepted `superseded_by` assertion on `asset_d`
    let _ = commit_records(
        &mut ws,
        &scope,
        "supersede-relations",
        vec![
            make_relation_draft(
                rid(0x33, 1),
                rev(0x33, 1, 1),
                mneme_datalog::SUPERSEDES_ASSET_RELATION,
                asset_b_v2,
                asset_b,
                &scope,
            ),
            make_relation_draft(
                rid(0x33, 2),
                rev(0x33, 2, 1),
                mneme_datalog::SUPERSEDES_RELATION,
                asset_c_v2,
                asset_c,
                &scope,
            ),
        ],
        Vec::new(),
    )?;
    let superseded_assertion_id =
        commit_accepted_superseded_by_assertion(&mut ws, &scope, 1, asset_d, asset_d_v2)?;

    let after_supersede = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(after_supersede.is_complete);
    let mut expected_stale = vec![
        (finding_b, asset_b),
        (finding_c, asset_c),
        (finding_d, asset_d),
    ];
    expected_stale.sort();
    assert_eq!(after_supersede.stale_findings, expected_stale);

    // Historical evaluation at `rev_before_supersede` still sees zero stale findings.
    let historical = mneme_datalog::evaluate_dual_graph_coverage_at(
        &mut ws,
        rev_before_supersede,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(historical.is_complete);
    assert_eq!(historical.revision, rev_before_supersede);
    assert!(historical.stale_findings.is_empty());

    // Retracting the `superseded_by` assertion via mneme-retention clears `(finding_d, asset_d)`.
    let retract_base = ws.current_revision()?;
    let _ = mneme_retention::Engine::new(&mut ws).execute(mneme_retention::Request {
        actor: "dual-graph-test".to_owned(),
        scope: scope.clone(),
        base_revision: retract_base,
        idempotency_key: "retract-superseded-assertion".to_owned(),
        operation: mneme_retention::OperationKind::AssertionRetraction,
        selector: mneme_retention::Selector::Assertion(superseded_assertion_id),
        effective: None,
        policy: mneme_retention::Policy {
            version: mneme_retention::POLICY_VERSION.to_owned(),
            retain_assertion_after_prune: true,
            block_content_replay: false,
            retain_withdrawn_evidence_metadata: true,
        },
    })?;
    let after_retract = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(after_retract.is_complete);
    assert!(!after_retract.stale_findings.contains(&(finding_d, asset_d)));
    assert!(after_retract.stale_findings.contains(&(finding_b, asset_b)));
    assert!(after_retract.stale_findings.contains(&(finding_c, asset_c)));

    // Forget the `anchored_to` relation between `intent` and `asset_a`.
    forget_record(
        &mut ws,
        &scope,
        "forget-anchor",
        anchor_intent_a,
        "relation",
    )?;
    let after_anchor_forget = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(after_anchor_forget.is_complete);
    assert!(!after_anchor_forget.covered_assets.contains(&asset_a));
    assert!(after_anchor_forget.uncovered_assets.contains(&asset_a));
    assert!(!after_anchor_forget.anchors.contains(&(intent, asset_a)));
    // Goal is still proven through `intent -> proves -> finding_b`.
    assert_eq!(after_anchor_forget.proven_goals, vec![goal]);

    // Forget the `intent` entity itself: goal reverts to unproven and asset_b becomes uncovered.
    forget_record(&mut ws, &scope, "forget-intent", intent, "entity")?;
    let after_intent_forget = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(after_intent_forget.is_complete);
    assert!(after_intent_forget.proven_goals.is_empty());
    assert_eq!(after_intent_forget.unproven_goals, vec![goal]);
    assert!(!after_intent_forget.covered_assets.contains(&asset_b));
    assert!(after_intent_forget.uncovered_assets.contains(&asset_b));
    Ok(())
}

#[test]
fn cross_scope_isolation_blocks_foreign_intent_and_verdict_coverage()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let scope_a = project_scope("scope-alpha")?;
    let scope_b = project_scope("scope-beta")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;

    let asset_a = rid(0x12, 1);
    let intent_b = rid(0x27, 1);

    let _ = commit_records(
        &mut ws,
        &scope_a,
        "seed-scope-a",
        vec![make_entity_draft(
            asset_a,
            rev(0x12, 1, 1),
            "repo",
            "alpha-repo",
            &scope_a,
        )],
        Vec::new(),
    )?;
    let _ = commit_records(
        &mut ws,
        &scope_b,
        "seed-scope-b",
        vec![
            make_entity_draft(intent_b, rev(0x27, 1, 1), "intent", "beta-intent", &scope_b),
            make_relation_draft(
                rid(0x34, 1),
                rev(0x34, 1, 1),
                mneme_datalog::ANCHORED_TO_RELATION,
                intent_b,
                asset_a,
                &scope_b,
            ),
            make_verdict_episode_draft(
                rid(0x41, 1),
                rev(0x41, 1, 1),
                asset_a,
                "verified",
                &scope_b,
            ),
        ],
        Vec::new(),
    )?;

    // Even when the caller holds multi-scope access, scope B never covers scope A's asset.
    let multi_access = mneme_memory::Access::scopes([scope_a.clone(), scope_b.clone()]);
    let report_a = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope_a,
        &multi_access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_a.is_complete);
    assert_eq!(report_a.assets, vec![asset_a]);
    assert!(report_a.exploration_nodes.is_empty());
    assert!(report_a.anchors.is_empty());
    assert!(report_a.covered_assets.is_empty());
    assert_eq!(report_a.uncovered_assets, vec![asset_a]);

    let report_b = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope_b,
        &multi_access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report_b.is_complete);
    assert!(report_b.assets.is_empty());
    assert_eq!(report_b.exploration_nodes, vec![intent_b]);
    assert!(report_b.anchors.is_empty());
    assert!(report_b.covered_assets.is_empty());

    // Direct view evaluator rejects an unfiltered multi-scope snapshot fail-closed.
    let unfiltered_view =
        mneme_memory::View::new(ws.snapshot()?, ws.root()).with_access(multi_access.clone());
    let err = mneme_datalog::evaluate_dual_graph_coverage_in_view(
        &unfiltered_view,
        &scope_a,
        &multi_access,
        mneme_datalog::Limits::default(),
    );
    assert!(matches!(err, Err(mneme_datalog::Error::InvalidQuery(_))));
    Ok(())
}

#[test]
fn tight_limits_propagate_incomplete_and_truncated_status() -> Result<(), Box<dyn std::error::Error>>
{
    let temp = tempfile::tempdir()?;
    let scope = project_scope("dual-graph-limits")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let mut records = Vec::new();
    for slot in 1_u8..=8_u8 {
        records.push(make_entity_draft(
            rid(0x15, slot),
            rev(0x15, slot, 1),
            "module",
            &format!("mod-{slot}"),
            &scope,
        ));
    }
    let _ = commit_records(&mut ws, &scope, "seed-limits", records, Vec::new())?;

    // Tight row limit triggers Partial status and `is_complete == false`.
    let row_limited = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits {
            max_result_rows: 2,
            ..mneme_datalog::Limits::default()
        },
    )?;
    assert!(!row_limited.is_complete);
    assert_eq!(row_limited.status, mneme_datalog::ExecutionStatus::Partial);

    // Tight work limit during loading triggers Timeout status and `is_complete == false`.
    let work_limited = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits {
            max_work: 3,
            ..mneme_datalog::Limits::default()
        },
    )?;
    assert!(!work_limited.is_complete);
    assert_eq!(work_limited.status, mneme_datalog::ExecutionStatus::Timeout);

    // Tight work limit mid-evaluation never falsely reports complete.
    let mid_work_limited = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits {
            max_work: 12,
            ..mneme_datalog::Limits::default()
        },
    )?;
    assert!(!mid_work_limited.is_complete);
    assert_ne!(
        mid_work_limited.status,
        mneme_datalog::ExecutionStatus::Complete
    );
    Ok(())
}

#[test]
fn incomplete_extents_fail_closed_without_false_uncovered_or_unproven()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let scope = project_scope("dual-graph-incomplete-extent")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let asset = rid(0x16, 1);
    let goal = rid(0x28, 1);
    let _ = commit_records(
        &mut ws,
        &scope,
        "seed-incomplete",
        vec![
            make_entity_draft(asset, rev(0x16, 1, 1), "repo", "partial-repo", &scope),
            make_entity_draft(goal, rev(0x28, 1, 1), "goal", "partial-goal", &scope),
        ],
        Vec::new(),
    )?;

    let head = ws.current_revision()?;
    let mut service = mneme_datalog::Service::new(&mut ws);
    let build = service.build(mneme_datalog::BuildRequest {
        actor: "dual-graph-test".to_owned(),
        scope: scope.clone(),
        revision: head,
        bundle: mneme_datalog::dual_graph_coverage_bundle(),
        limits: mneme_datalog::Limits::default(),
        publish: false,
        incomplete_extents: std::collections::BTreeSet::from(["relation".to_owned()]),
        cancellation: None,
        access,
        at: None,
    })?;
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Partial);

    let uncovered = service.query_build(
        &build,
        mneme_datalog::Query::all(mneme_datalog::UNCOVERED_ASSET_PREDICATE, 16),
    )?;
    assert!(!uncovered.exhaustive);
    assert!(!uncovered.absence_established);
    assert!(uncovered.rows.is_empty());

    let unproven = service.query_build(
        &build,
        mneme_datalog::Query::all(mneme_datalog::UNPROVEN_GOAL_PREDICATE, 16),
    )?;
    assert!(!unproven.exhaustive);
    assert!(!unproven.absence_established);
    assert!(unproven.rows.is_empty());
    Ok(())
}

#[test]
fn passing_outcome_pass_and_non_passing_outcomes_and_inverse_derived_from()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let scope = project_scope("dual-graph-outcomes")?;
    let mut ws = mneme_store::Workspace::create(temp.path(), fixed_config())?;
    let access = mneme_memory::Access::scopes([scope.clone()]);

    let asset_pass = rid(0x17, 1);
    let asset_skipped = rid(0x17, 2);
    let asset_unverified = rid(0x17, 3);
    let goal = rid(0x29, 1);
    let intent_a = rid(0x2a, 1);
    let fact = rid(0x2b, 1);
    let intent_b = rid(0x2a, 2);
    let finding = rid(0x2c, 1);

    let _ = commit_records(
        &mut ws,
        &scope,
        "seed-outcomes",
        vec![
            make_entity_draft(asset_pass, rev(0x17, 1, 1), "host", "host-pass", &scope),
            make_entity_draft(
                asset_skipped,
                rev(0x17, 2, 1),
                "host",
                "host-skipped",
                &scope,
            ),
            make_entity_draft(
                asset_unverified,
                rev(0x17, 3, 1),
                "host",
                "host-unverified",
                &scope,
            ),
            make_entity_draft(goal, rev(0x29, 1, 1), "goal", "inverse goal", &scope),
            make_entity_draft(intent_a, rev(0x2a, 1, 1), "intent", "intent a", &scope),
            make_entity_draft(fact, rev(0x2b, 1, 1), "fact", "fact a", &scope),
            make_entity_draft(intent_b, rev(0x2a, 2, 1), "intent", "intent b", &scope),
            make_entity_draft(finding, rev(0x2c, 1, 1), "finding", "finding b", &scope),
            make_verdict_episode_draft(rid(0x42, 1), rev(0x42, 1, 1), asset_pass, "pass", &scope),
            make_verdict_episode_draft(
                rid(0x42, 2),
                rev(0x42, 2, 1),
                asset_skipped,
                "skipped",
                &scope,
            ),
            make_verdict_episode_draft(
                rid(0x42, 3),
                rev(0x42, 3, 1),
                asset_unverified,
                "unverified-claim",
                &scope,
            ),
            make_relation_draft(
                rid(0x35, 1),
                rev(0x35, 1, 1),
                mneme_datalog::SPAWNS_RELATION,
                goal,
                intent_a,
                &scope,
            ),
            make_relation_draft(
                rid(0x35, 2),
                rev(0x35, 2, 1),
                mneme_datalog::YIELDS_RELATION,
                intent_a,
                fact,
                &scope,
            ),
            // Inverse derived_from orientation: intent_b -> derived_from -> fact
            make_relation_draft(
                rid(0x35, 3),
                rev(0x35, 3, 1),
                mneme_datalog::DERIVED_FROM_RELATION,
                intent_b,
                fact,
                &scope,
            ),
            make_relation_draft(
                rid(0x35, 4),
                rev(0x35, 4, 1),
                mneme_datalog::PROVES_RELATION,
                intent_b,
                finding,
                &scope,
            ),
        ],
        Vec::new(),
    )?;

    let report = mneme_datalog::evaluate_dual_graph_coverage(
        &mut ws,
        &scope,
        &access,
        mneme_datalog::Limits::default(),
    )?;
    assert!(report.is_complete);
    assert_eq!(report.covered_assets, vec![asset_pass]);
    let mut expected_uncovered = vec![asset_skipped, asset_unverified];
    expected_uncovered.sort();
    assert_eq!(report.uncovered_assets, expected_uncovered);
    assert_eq!(report.proven_goals, vec![goal]);
    assert!(report.unproven_goals.is_empty());

    // View evaluator rejects mismatched caller access fail-closed.
    let snapshot = mneme_datalog::filter_visible_snapshot(ws.snapshot()?, &scope, &access);
    let view = mneme_memory::View::new(snapshot, ws.root()).with_access(access);
    let other_scope = project_scope("other-scope")?;
    let wrong_access = mneme_memory::Access::scopes([other_scope]);
    let mismatch = mneme_datalog::evaluate_dual_graph_coverage_in_view(
        &view,
        &scope,
        &wrong_access,
        mneme_datalog::Limits::default(),
    );
    assert!(matches!(
        mismatch,
        Err(mneme_datalog::Error::InvalidQuery(_))
    ));
    Ok(())
}

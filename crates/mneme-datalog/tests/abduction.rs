//! Integration tests for `#80` NeurOWL ontology bridge-axiom abduction
//! over a real committed `mneme_store::Workspace` / `mneme_memory::View`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const REV_1: u16 = 1;
const REV_2: u16 = 2;
const REV_3: u16 = 3;
const REV_4: u16 = 4;
const REV_5: u16 = 5;
const REV_6: u16 = 6;
const REV_7: u16 = 7;

struct FixedClock(mneme_core::Timestamp);

impl mneme_store::Clock for FixedClock {
    fn now(&self) -> mneme_core::Timestamp {
        self.0
    }
}

fn ts(rfc3339: &str) -> mneme_core::Timestamp {
    mneme_core::Timestamp::parse(rfc3339).expect("valid timestamp")
}

fn scope(name: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("valid scope")
}

fn rid(seed: u16) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x80;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(seed: u16) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x81;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn entity_record(
    scope_id: &mneme_core::ScopeId,
    id: mneme_core::RecordId,
    revision: mneme_core::RevisionId,
    label: &str,
    entity_type: &str,
) -> mneme_store::RecordDraft {
    let payload = mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(label),
        ),
        (
            mneme_core::Symbol::from("entity-type"),
            mneme_core::Value::symbol(entity_type),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::dictionary([]),
        ),
    ]);
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id: revision,
        predecessor: None,
        scope: scope_id.clone(),
        payload,
    }
}

fn relation_record(
    scope_id: &mneme_core::ScopeId,
    id: mneme_core::RecordId,
    revision: mneme_core::RevisionId,
    rel_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
) -> mneme_store::RecordDraft {
    let from_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![from.to_value(), mneme_core::Value::symbol("entity")],
    );
    let to_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![to.to_value(), mneme_core::Value::symbol("entity")],
    );
    let payload = mneme_core::Payload::new([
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
    ]);
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: id,
        revision_id: revision,
        predecessor: None,
        scope: scope_id.clone(),
        payload,
    }
}

#[test]
fn extracts_ontology_facts_from_view_and_abduces_domain_and_range_bridges() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("workspace");
    let now = ts("2025-09-01T00:00:00Z");
    let mut workspace = mneme_store::Workspace::create(
        &root,
        mneme_store::WorkspaceConfig {
            clock: Box::new(FixedClock(now)),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create workspace");
    let sc = scope("ontology-lab");

    let eng1 = rid(REV_1);
    let eng2 = rid(REV_2);
    let svc1 = rid(REV_3);
    let svc2 = rid(REV_4);
    let r1 = rid(REV_5);
    let r2 = rid(REV_6);
    let r3 = rid(REV_7);

    let base = workspace.current_revision().expect("head");
    workspace
        .commit(mneme_store::CommitCommand {
            base,
            idempotency_key: "seed-ontology".to_owned(),
            scope: sc.clone(),
            actor: "w17-abduction-test".to_owned(),
            records: vec![
                entity_record(&sc, eng1, rev(REV_1), "Alice", "engineer"),
                entity_record(&sc, eng2, rev(REV_2), "Bob", "engineer"),
                entity_record(&sc, svc1, rev(REV_3), "AuthSvc", "service"),
                entity_record(&sc, svc2, rev(REV_4), "BillingSvc", "service"),
                relation_record(&sc, r1, rev(REV_5), "deploys", eng1, svc1),
                relation_record(&sc, r2, rev(REV_6), "deploys", eng2, svc2),
                relation_record(&sc, r3, rev(REV_7), "operates", eng1, svc1),
            ],
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit");

    let view = mneme_memory::View::with_retention(
        workspace.snapshot().expect("snapshot"),
        workspace.root(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        workspace.active_suppressions().expect("suppressions"),
    );

    let facts = mneme_datalog::extract_ontology_facts_from_view(&view);
    assert!(!facts.is_empty());

    let proposals =
        mneme_datalog::abduce_bridge_axioms(&facts, &[], mneme_datalog::AbductionBudget::default());
    assert!(!proposals.is_empty());
    for proposal in &proposals {
        assert_eq!(proposal.status, mneme_datalog::EpistemicStatus::Proposed);
        assert!(proposal.counterexample_checked);
    }

    let axioms: std::collections::BTreeSet<mneme_datalog::BridgeAxiomKind> =
        proposals.into_iter().map(|p| p.axiom).collect();
    assert!(axioms.contains(&mneme_datalog::BridgeAxiomKind::Domain {
        property: "deploys".to_owned(),
        class: "engineer".to_owned(),
    }));
    assert!(axioms.contains(&mneme_datalog::BridgeAxiomKind::Range {
        property: "deploys".to_owned(),
        class: "service".to_owned(),
    }));

    // With DisjointClasses(engineer, service) and an existing Domain(deploys, service),
    // counterexample check blocks Domain(deploys, engineer).
    let blocked = mneme_datalog::abduce_bridge_axioms(
        &facts,
        &[
            mneme_datalog::OntologyAxiom::DisjointClasses {
                left: "engineer".to_owned(),
                right: "service".to_owned(),
            },
            mneme_datalog::OntologyAxiom::Domain {
                property: "deploys".to_owned(),
                class: "service".to_owned(),
            },
        ],
        mneme_datalog::AbductionBudget::default(),
    );
    assert!(!blocked.iter().any(|p| {
        p.axiom
            == mneme_datalog::BridgeAxiomKind::Domain {
                property: "deploys".to_owned(),
                class: "engineer".to_owned(),
            }
    }));
}

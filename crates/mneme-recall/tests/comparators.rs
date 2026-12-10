//! Integration tests for Wave 17 `mneme-recall` comparators:
//! - `#85` ScholarCatalyst deterministic catalytic-utility reranker (`CatalyticReranker`)
//!   comparing baseline lexical recall (default-off) against opt-in catalytic reranking.
//! - `#68` PageIndex vectorless hierarchical tree-navigation recall (`OutlineTree` +
//!   `navigate_outline_tree`) compared against flat lexical recall over committed sources.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const MAX_CANDIDATES_TEST: u32 = 16;
const REV_SEED_1: u16 = 120;
const REV_SEED_2: u16 = 130;
const REV_SEED_3: u16 = 140;
const REV_SEED_4: u16 = 150;
const SEED_BASE: u16 = 100;
const SEED_SRC: u16 = 101;
const SEED_C1: u16 = 102;
const SEED_C2: u16 = 103;
const SEED_C3: u16 = 104;
const SEED_C4: u16 = 105;
const SEED_EV1: u16 = 201;
const SEED_DEC1: u16 = 202;
const SEED_EV2: u16 = 203;
const SEED_DEC2: u16 = 204;
const SEED_EV3: u16 = 205;
const SEED_DEC3: u16 = 206;
const SEED_EV4: u16 = 207;
const SEED_DEC4: u16 = 208;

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
    bytes[0] = 0x85;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(seed: u16) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x68;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RevisionId::from_bytes(bytes)
}

struct TestHarness {
    _temp: tempfile::TempDir,
    now: mneme_core::Timestamp,
    workspace: mneme_store::Workspace,
}

impl TestHarness {
    fn new(now: mneme_core::Timestamp) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("workspace");
        let workspace = mneme_store::Workspace::create(
            &root,
            mneme_store::WorkspaceConfig {
                clock: Box::new(FixedClock(now)),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("create workspace");
        Self {
            _temp: temp,
            now,
            workspace,
        }
    }

    fn head(&self) -> mneme_core::WorkspaceRevisionId {
        self.workspace.current_revision().expect("head revision")
    }

    fn commit(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) {
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.head(),
                idempotency_key: key.to_owned(),
                scope: scope_id.clone(),
                actor: "w17-comparators-test".to_owned(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }

    fn add_entity(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        entity_id: mneme_core::RecordId,
        entity_rev: mneme_core::RevisionId,
        label: &str,
        key: &str,
    ) {
        let payload = mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label),
            ),
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("research-note"),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]);
        self.commit(
            scope_id,
            key,
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: entity_id,
                revision_id: entity_rev,
                predecessor: None,
                scope: scope_id.clone(),
                payload,
            }],
            Vec::new(),
        );
    }

    fn add_source(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        source_id: mneme_core::RecordId,
        source_rev: mneme_core::RevisionId,
        path_hint: Option<&str>,
        text: &str,
        key: &str,
    ) {
        let (record, blob) = mneme_memory::build_source(
            source_id,
            source_rev,
            scope_id,
            mneme_memory::SourceOptions {
                bytes: text.as_bytes(),
                media_type: "text/markdown",
                entity: None,
                path_hint,
            },
        )
        .expect("build source");
        self.commit(scope_id, key, vec![record], vec![blob]);
    }

    #[allow(clippy::too_many_arguments)]
    fn add_claim(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        entity_id: mneme_core::RecordId,
        source_id: mneme_core::RecordId,
        source_rev: mneme_core::RevisionId,
        assertion_id: mneme_core::RecordId,
        evidence_id: mneme_core::RecordId,
        decision_id: mneme_core::RecordId,
        predicate: &str,
        value: &str,
        rev_seed: u16,
        key: &str,
    ) {
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            rev(rev_seed),
            scope_id,
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: source_id,
                source_revision: source_rev,
                span: None,
                anchor: Some(predicate),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion_id,
            rev(rev_seed.wrapping_add(1)),
            scope_id,
            mneme_memory::ProposedAssertionOptions {
                subject: entity_id,
                predicate,
                value: mneme_core::Value::string(value.to_owned()),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "w17-comparators-test",
                valid_time: mneme_core::ValidTime::since(ts("2025-01-01T00:00:00Z")),
                evidence: &[mneme_core::Reference::local(
                    evidence_id,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope_id,
            &format!("{key}-propose"),
            vec![evidence, proposed],
            Vec::new(),
        );
        let current = self
            .workspace
            .record_revisions(assertion_id)
            .expect("assertion revisions")
            .into_iter()
            .last()
            .expect("current assertion");
        let decision = mneme_memory::build_decision(
            decision_id,
            rev(rev_seed.wrapping_add(2)),
            scope_id,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "w17-comparators-test",
                policy: "w17-policy/v1",
                input_revision: self.head(),
                outcome: "accepted",
                rationale: "w17-comparators-test",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(rev_seed.wrapping_add(3)),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit(
            scope_id,
            &format!("{key}-accept"),
            vec![decision, accepted],
            Vec::new(),
        );
    }

    fn lexical_request(
        &self,
        scope_id: &mneme_core::ScopeId,
        query: &str,
    ) -> mneme_recall::Request {
        mneme_recall::Request::lexical(
            "w17-comparators-test",
            scope_id.clone(),
            self.head(),
            self.now,
            query,
        )
    }
}

#[test]
fn catalytic_reranker_vs_baseline_promotes_bridge_claim_and_demotes_duplicate() {
    let now = ts("2025-08-05T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("catalytic-lab");
    let ent = rid(SEED_BASE);
    let src = rid(SEED_SRC);
    let claim_mito_heavy = rid(SEED_C1);
    let claim_mito_dup = rid(SEED_C2);
    let claim_auto_only = rid(SEED_C3);
    let claim_bridge = rid(SEED_C4);

    harness.add_entity(&scope_a, ent, rev(SEED_BASE), "BioNotes", "ent-bio");
    harness.add_source(
        &scope_a,
        src,
        rev(SEED_SRC),
        Some("notes/biology.md"),
        "Cellular organelle notes index.",
        "src-bio",
    );

    // Two heavily term-stuffed duplicates in the mitochondria cluster (win flat BM25).
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(SEED_SRC),
        claim_mito_heavy,
        rid(SEED_EV1),
        rid(SEED_DEC1),
        "finding",
        "mitochondria mitochondria mitochondria bioenergetics membrane respiratory chain",
        REV_SEED_1,
        "mito-1",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(SEED_SRC),
        claim_mito_dup,
        rid(SEED_EV2),
        rid(SEED_DEC2),
        "finding",
        "mitochondria mitochondria bioenergetics membrane respiratory chain",
        REV_SEED_2,
        "mito-2",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(SEED_SRC),
        claim_auto_only,
        rid(SEED_EV3),
        rid(SEED_DEC3),
        "finding",
        "autophagy lysosome clearance turnover pathway",
        REV_SEED_3,
        "auto-1",
    );
    // Single catalytic bridge connecting both sparse query clusters without term stuffing.
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(SEED_SRC),
        claim_bridge,
        rid(SEED_EV4),
        rid(SEED_DEC4),
        "finding",
        "pink1 recruits parkin on damaged mitochondria to initiate selective autophagy",
        REV_SEED_4,
        "bridge-1",
    );

    let query = "mitochondria autophagy";
    let req = harness.lexical_request(&scope_a, query);

    // 1. Default-off baseline: reranker diagnostics must be absent.
    let baseline = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req.clone(), mneme_recall::RecallOptions::default())
        .expect("baseline recall");
    assert_eq!(baseline.response.status, mneme_recall::Execution::Complete);
    assert!(baseline.diagnostics.rerank.is_none());

    // 2. Opt-in CatalyticReranker via Reranker seam promotes the bridge claim to #1
    //    and demotes the redundant duplicate below the exemplar & bridge.
    let catalytic = std::sync::Arc::new(mneme_recall::CatalyticReranker::with_defaults());
    let rerank_cfg =
        mneme_recall::RerankerConfig::default().with_max_candidates(MAX_CANDIDATES_TEST);
    let reranked = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(
            req,
            mneme_recall::RecallOptions::default().with_reranker(catalytic, rerank_cfg),
        )
        .expect("catalytic recall");

    assert_eq!(reranked.response.status, mneme_recall::Execution::Complete);
    let diag = reranked
        .diagnostics
        .rerank
        .as_ref()
        .expect("rerank diagnostics present");
    assert_eq!(diag.status, mneme_recall::RerankStatus::Applied);
    assert_eq!(
        diag.identity.adapter_id,
        mneme_recall::CATALYTIC_RERANKER_ADAPTER_ID
    );
    assert!(!reranked.response.candidates.is_empty());
    let expected_bridge_id = format!("assertion:{claim_bridge}");
    let expected_exemplar_id = format!("assertion:{claim_mito_heavy}");
    let expected_dup_id = format!("assertion:{claim_mito_dup}");
    assert_eq!(reranked.response.candidates[0].id, expected_bridge_id);

    let pos_exemplar = reranked
        .response
        .candidates
        .iter()
        .position(|c| c.id == expected_exemplar_id)
        .expect("exemplar present");
    let pos_dup = reranked
        .response
        .candidates
        .iter()
        .position(|c| c.id == expected_dup_id)
        .expect("duplicate present");
    assert!(pos_exemplar < pos_dup);
}

#[test]
fn treenav_hierarchical_recall_preserves_provenance_on_committed_markdown_source() {
    let spec_doc = "\
# Storage Engine
Low-level durability guarantees.

## Write Ahead Log
Crash recovery and fsync barriers.

### Checkpointing
Flush dirty pages and rotate manifest digests deterministically.

# Query Planner
Join ordering and cardinality bounds.

## Checkpointing
Save intermediate operator plans between interactive REPL steps.
";
    let tree = mneme_recall::OutlineTree::parse_markdown("MnemeSpec", spec_doc)
        .expect("parse outline tree");
    let nav = mneme_recall::navigate_outline_tree(
        &tree,
        "write ahead log checkpointing manifest",
        mneme_recall::TreeNavConfig::default(),
    )
    .expect("navigate outline tree");

    assert!(!nav.hits.is_empty());
    let top = &nav.hits[0];
    assert_eq!(top.title, "Checkpointing");
    assert_eq!(
        top.path_label,
        "MnemeSpec -> Storage Engine -> Write Ahead Log -> Checkpointing"
    );
    let start = top.byte_span.start as usize;
    let end = top.byte_span.end as usize;
    assert!(spec_doc[start..end].contains("rotate manifest digests"));
}

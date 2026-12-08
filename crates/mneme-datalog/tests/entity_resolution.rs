//! Integration and property tests for issue `mneme-core#70`:
//! epistemic e-graph entity resolution (`same_entity(e1, e2)`), alias-derived
//! equivalence proposals, equivalence-aware Datalog queries & neighborhood
//! lookups with explicit merge provenance, retraction/forgetting-safe e-class
//! splitting, and strict cross-scope isolation.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions use expect for diagnostics

use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const BASE_TS_NS: i64 = 1_000;
const ENTITY_TAG: u8 = 0x10;
const ORG_TAG: u8 = 0x12;
const RELATION_TAG: u8 = 0x20;
const SOURCE_TAG: u8 = 0x30;
const ASSERTION_TAG: u8 = 0x40;
const EVIDENCE_TAG: u8 = 0x41;
const DECISION_TAG: u8 = 0x42;

fn scope_a() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "er-scope-a").expect("scope a")
}

fn scope_b() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "er-scope-b").expect("scope b")
}

fn rid(tag: u8, slot: u32) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[12..16].copy_from_slice(&slot.to_be_bytes());
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u8, slot: u32, generation: u16) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[1..3].copy_from_slice(&generation.to_be_bytes());
    bytes[12..16].copy_from_slice(&slot.to_be_bytes());
    mneme_core::RevisionId::from_bytes(bytes)
}

fn atom(predicate: &str, terms: Vec<mneme_datalog::Term>) -> mneme_datalog::Atom {
    mneme_datalog::Atom::new(predicate, terms)
}

fn var(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::var(name)
}

fn sym(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::constant(mneme_core::Value::symbol(name))
}

fn entity_draft(
    scope: &mneme_core::ScopeId,
    id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    entity_type: &str,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id,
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

struct RelationSpec<'a> {
    scope: &'a mneme_core::ScopeId,
    id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    relation_type: &'a str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
    status: mneme_datalog::EpistemicStatus,
}

fn relation_draft(spec: RelationSpec<'_>) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: spec.id,
        revision_id: spec.revision_id,
        predecessor: spec.predecessor,
        scope: spec.scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(spec.relation_type),
            ),
            (
                mneme_core::Symbol::from("from"),
                mneme_core::Reference::local(spec.from, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("to"),
                mneme_core::Reference::local(spec.to, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::symbol_dictionary([(
                    mneme_core::Symbol::from("status"),
                    mneme_core::Value::symbol(spec.status.name()),
                )]),
            ),
        ]),
    }
}

struct AssertionSpec<'a> {
    scope: &'a mneme_core::ScopeId,
    slot: u32,
    subject: mneme_core::RecordId,
    predicate: &'a str,
    value: mneme_core::Value,
    source: (mneme_core::RecordId, mneme_core::RevisionId),
    valid_time: mneme_core::ValidTime,
}

struct Harness {
    _temp: tempfile::TempDir,
    workspace: mneme_store::Workspace,
    commit_seq: u32,
}

impl Harness {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = mneme_store::Workspace::create(
            temp.path(),
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(BASE_TS_NS),
                )),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("workspace create");
        Self {
            _temp: temp,
            workspace,
            commit_seq: 0,
        }
    }

    fn commit_in(
        &mut self,
        scope: &mneme_core::ScopeId,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) -> mneme_core::WorkspaceRevisionId {
        self.commit_seq = self.commit_seq.saturating_add(1);
        let base = self.workspace.current_revision().expect("base rev");
        self.workspace
            .commit(mneme_store::CommitCommand {
                base,
                actor: "er-test".to_owned(),
                scope: scope.clone(),
                idempotency_key: format!("er-commit-{}", self.commit_seq),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit")
            .revision
    }

    fn commit_source(
        &mut self,
        scope: &mneme_core::ScopeId,
        slot: u32,
        body: &str,
    ) -> (mneme_core::RecordId, mneme_core::RevisionId) {
        let sid = rid(SOURCE_TAG, slot);
        let srev = rev(SOURCE_TAG, slot, 1);
        let (draft, blob) = mneme_memory::build_source(
            sid,
            srev,
            scope,
            mneme_memory::SourceOptions {
                media_type: "text/plain",
                bytes: body.as_bytes(),
                entity: None,
                path_hint: Some(&format!("src-{slot}.txt")),
            },
        )
        .expect("build source");
        self.commit_in(scope, vec![draft], vec![blob]);
        (sid, srev)
    }

    fn commit_accepted_assertion_with_validity(
        &mut self,
        spec: AssertionSpec<'_>,
    ) -> mneme_core::RecordId {
        let AssertionSpec {
            scope,
            slot,
            subject,
            predicate,
            value,
            source,
            valid_time,
        } = spec;
        let assertion_id = rid(ASSERTION_TAG, slot);
        let evidence_id = rid(EVIDENCE_TAG, slot);
        let decision_id = rid(DECISION_TAG, slot);
        let span = mneme_core::SourceSpan::new(0, 6).expect("span");
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            rev(EVIDENCE_TAG, slot, 1),
            scope,
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: source.0,
                source_revision: source.1,
                span: Some(span),
                anchor: Some("anchor"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion_id,
            rev(ASSERTION_TAG, slot, 1),
            scope,
            mneme_memory::ProposedAssertionOptions {
                subject,
                predicate,
                value,
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "er-test",
                valid_time,
                evidence: &[mneme_core::Reference::local(
                    evidence_id,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        let proposed_rev = self.commit_in(scope, vec![evidence, proposed], Vec::new());

        let current = self
            .workspace
            .record_revisions(assertion_id)
            .expect("revisions")
            .into_iter()
            .last()
            .expect("latest assertion");
        let decision = mneme_memory::build_decision(
            decision_id,
            rev(DECISION_TAG, slot, 1),
            scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "er-test",
                policy: "er-policy/v1",
                input_revision: proposed_rev,
                outcome: "accepted",
                rationale: "evidence-backed",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(ASSERTION_TAG, slot, 2),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit_in(scope, vec![decision, accepted], Vec::new());
        assertion_id
    }

    fn commit_accepted_assertion(
        &mut self,
        scope: &mneme_core::ScopeId,
        slot: u32,
        subject: mneme_core::RecordId,
        predicate: &str,
        value: mneme_core::Value,
        source: (mneme_core::RecordId, mneme_core::RevisionId),
    ) -> mneme_core::RecordId {
        self.commit_accepted_assertion_with_validity(AssertionSpec {
            scope,
            slot,
            subject,
            predicate,
            value,
            source,
            valid_time: mneme_core::ValidTime::always(),
        })
    }

    fn retract_assertion(
        &mut self,
        scope: &mneme_core::ScopeId,
        slot: u32,
        generation: u16,
        lifecycle: mneme_core::Lifecycle,
        superseded_by: Option<mneme_core::RecordId>,
    ) {
        let assertion_id = rid(ASSERTION_TAG, slot);
        let current = self
            .workspace
            .record_revisions(assertion_id)
            .expect("revisions")
            .into_iter()
            .last()
            .expect("latest assertion");
        let decision_id = rid(DECISION_TAG, slot.saturating_add(10_000));
        let input_revision = self.workspace.current_revision().expect("head");
        let decision = mneme_memory::build_decision(
            decision_id,
            rev(DECISION_TAG, slot.saturating_add(10_000), generation),
            scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Retraction,
                target: assertion_id,
                actor: "er-test",
                policy: "er-policy/v1",
                input_revision,
                outcome: "retracted",
                rationale: "retracted equivalence",
                evidence: &[],
                related: &[],
            },
        );
        let retracted = mneme_memory::build_assertion_revision(
            &current,
            rev(ASSERTION_TAG, slot, generation),
            lifecycle,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            superseded_by
                .map(|id| mneme_core::Reference::local(id, mneme_core::RecordKind::Assertion)),
        );
        self.commit_in(scope, vec![decision, retracted], Vec::new());
    }

    fn forget_source(&mut self, scope: &mneme_core::ScopeId, source_id: mneme_core::RecordId) {
        self.commit_seq = self.commit_seq.saturating_add(1);
        let base = self.workspace.current_revision().expect("base rev");
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(mneme_retention::Request {
                actor: "er-test".to_owned(),
                scope: scope.clone(),
                base_revision: base,
                idempotency_key: format!("forget-{}", self.commit_seq),
                operation: mneme_retention::OperationKind::Forget,
                selector: mneme_retention::Selector::Source(source_id),
                effective: None,
                policy: mneme_retention::Policy {
                    version: mneme_retention::POLICY_VERSION.to_owned(),
                    retain_assertion_after_prune: true,
                    block_content_replay: true,
                    retain_withdrawn_evidence_metadata: true,
                },
            })
            .expect("forget source");
    }

    fn build(
        &mut self,
        scope: &mneme_core::ScopeId,
        access: mneme_memory::Access,
        bundle: mneme_datalog::RuleBundle,
        at: Option<mneme_core::Timestamp>,
    ) -> mneme_datalog::Build {
        let revision = self.workspace.current_revision().expect("rev");
        let mut service = mneme_datalog::Service::new(&mut self.workspace);
        service
            .build(mneme_datalog::BuildRequest {
                actor: "er-test".to_owned(),
                scope: scope.clone(),
                revision,
                bundle,
                limits: generous_limits(),
                publish: false,
                incomplete_extents: BTreeSet::new(),
                cancellation: None,
                access,
                at,
            })
            .expect("build")
    }

    fn query(
        &mut self,
        build: &mneme_datalog::Build,
        query: mneme_datalog::Query,
    ) -> mneme_datalog::QueryResult {
        let mut service = mneme_datalog::Service::new(&mut self.workspace);
        service.query_build(build, query).expect("query")
    }
}

fn generous_limits() -> mneme_datalog::Limits {
    mneme_datalog::Limits {
        max_work: 500_000,
        max_time_ms: 30_000,
        max_result_rows: 10_000,
        max_supports_per_fact: 32,
        max_recursion_depth: 32,
    }
}

fn contact_and_reach_rules() -> Vec<mneme_datalog::Rule> {
    vec![
        // Join `works_at(E, Org)` and `assertion(E, email, Email, _)` modulo `same_entity`.
        mneme_datalog::Rule::new(
            "org-contact",
            atom("org_contact", vec![var("Org"), var("Email")]),
            vec![
                mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("works_at"), var("E"), var("Org")],
                )),
                mneme_datalog::Literal::Positive(atom(
                    "assertion",
                    vec![var("E"), sym("email"), var("Email"), var("Aid")],
                )),
            ],
        ),
        // Canonicalized calls projection.
        mneme_datalog::Rule::new(
            "canon-calls",
            atom("canon_calls", vec![var("X"), var("Y")]),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("calls"), var("X"), var("Y")],
            ))],
        ),
        // Transitive reachability over calls modulo entity equivalence.
        mneme_datalog::Rule::new(
            "reach-base",
            atom("reach", vec![var("X"), var("Y")]),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("calls"), var("X"), var("Y")],
            ))],
        ),
        mneme_datalog::Rule::new(
            "reach-step",
            atom("reach", vec![var("X"), var("Z")]),
            vec![
                mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("calls"), var("X"), var("Y")],
                )),
                mneme_datalog::Literal::Positive(atom("reach", vec![var("Y"), var("Z")])),
            ],
        ),
    ]
}

fn er_bundle(policy: mneme_datalog::AliasEquivalencePolicy) -> mneme_datalog::RuleBundle {
    mneme_datalog::entity_resolution_bundle("er-suite", policy, contact_and_reach_rules())
}

fn row_all_canonical_roots(row: &mneme_datalog::QueryRow) -> BTreeSet<mneme_core::RecordId> {
    row.supports
        .iter()
        .flat_map(|s| s.premises.iter())
        .flat_map(|p| p.canonical_roots.iter().copied())
        .collect()
}

fn row_all_sources(row: &mneme_datalog::QueryRow) -> BTreeSet<mneme_datalog::SourceKey> {
    row.supports
        .iter()
        .flat_map(|s| s.sources.iter().copied())
        .collect()
}

type NormalizedRow = (
    Vec<mneme_core::Value>,
    mneme_datalog::EpistemicStatus,
    Vec<(
        String,
        BTreeSet<mneme_core::RecordId>,
        BTreeSet<mneme_datalog::SourceKey>,
        mneme_datalog::EpistemicStatus,
    )>,
);

fn normalize_rows(rows: &[mneme_datalog::QueryRow]) -> Vec<NormalizedRow> {
    let mut out: Vec<NormalizedRow> = rows
        .iter()
        .map(|row| {
            let mut supports: Vec<_> = row
                .supports
                .iter()
                .map(|support| {
                    let roots: BTreeSet<mneme_core::RecordId> = support
                        .premises
                        .iter()
                        .flat_map(|p| p.canonical_roots.iter().copied())
                        .collect();
                    (
                        support.rule_id.clone(),
                        roots,
                        support.sources.clone(),
                        support.epistemic,
                    )
                })
                .collect();
            supports.sort();
            (row.values.clone(), row.epistemic, supports)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn same_entity_unifies_neighborhoods_with_explicit_provenance_and_preserves_original_ids() {
    let mut harness = Harness::new();
    let scope = scope_a();

    let e1 = rid(ENTITY_TAG, 1);
    let e2 = rid(ENTITY_TAG, 2);
    let e3 = rid(ENTITY_TAG, 3);
    let e4 = rid(ENTITY_TAG, 4);
    let org = rid(ORG_TAG, 1);
    let r_works = rid(RELATION_TAG, 1);
    let r_alias_of = rid(RELATION_TAG, 2);

    harness.commit_in(
        &scope,
        vec![
            entity_draft(&scope, e1, rev(ENTITY_TAG, 1, 1), "person", "Alice Smith"),
            entity_draft(&scope, e2, rev(ENTITY_TAG, 2, 1), "person", "A. Smith"),
            entity_draft(&scope, e3, rev(ENTITY_TAG, 3, 1), "person", "Alice Handle"),
            entity_draft(&scope, e4, rev(ENTITY_TAG, 4, 1), "person", "A. S."),
            entity_draft(&scope, org, rev(ORG_TAG, 1, 1), "org", "Acme Corp"),
            relation_draft(RelationSpec {
                scope: &scope,
                id: r_works,
                revision_id: rev(RELATION_TAG, 1, 1),
                predecessor: None,
                relation_type: "works_at",
                from: e1,
                to: org,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            relation_draft(RelationSpec {
                scope: &scope,
                id: r_alias_of,
                revision_id: rev(RELATION_TAG, 2, 1),
                predecessor: None,
                relation_type: mneme_datalog::ALIAS_OF_RELATION,
                from: e4,
                to: e1,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );

    let src_email = harness.commit_source(&scope, 1, "email: alice@acme.com");
    let src_merge = harness.commit_source(&scope, 2, "hr: e1 and e2 are the same employee");
    let src_alias = harness.commit_source(&scope, 3, "note: e3 goes by Alice Smith");

    let a_email = harness.commit_accepted_assertion(
        &scope,
        1,
        e2,
        "email",
        mneme_core::Value::string("alice@acme.com"),
        src_email,
    );
    // Test Reference::local target normalization on `same_entity` assertion!
    let a_merge = harness.commit_accepted_assertion(
        &scope,
        2,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        mneme_core::Reference::local(e2, mneme_core::RecordKind::Entity).to_value(),
        src_merge,
    );
    // Alias-derived proposal: e3 has alias "Alice Smith" (matching e1's label) -> Proposed only!
    let a_alias = harness.commit_accepted_assertion(
        &scope,
        3,
        e3,
        mneme_datalog::ALIAS_PREDICATE,
        mneme_core::Value::string("Alice Smith"),
        src_alias,
    );
    let rev_before = harness.workspace.current_revision().expect("rev before");

    let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::IncludeAliasProposals);
    let build = harness.build(&scope, mneme_memory::Access::Operator, bundle, None);
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert_eq!(
        rev_before,
        harness.workspace.current_revision().expect("rev after")
    );

    // 1. Both original EntityIds are preserved intact in `resolve_entity`, while canonical_id is min(e1, e2) = e1.
    let res_e2_acc = build.resolve_entity(e2, mneme_datalog::EpistemicStatus::Accepted);
    assert_eq!(res_e2_acc.query_entity, e2);
    assert_eq!(res_e2_acc.canonical_id, e1);
    assert_eq!(res_e2_acc.members, BTreeSet::from([e1, e2]));
    assert_eq!(
        res_e2_acc.epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );
    let e1_detail = res_e2_acc
        .member_details
        .iter()
        .find(|m| m.entity_id == e1)
        .expect("e1 detail");
    assert_eq!(e1_detail.label.as_deref(), Some("Alice Smith"));
    let proof_e2_to_e1 = e1_detail
        .bridged_via
        .as_ref()
        .expect("explicit merge proof e2 -> e1");
    assert_eq!(
        proof_e2_to_e1.epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );
    assert!(proof_e2_to_e1.canonical_roots.contains(&a_merge));
    assert!(proof_e2_to_e1.sources.contains(&src_merge));

    // Alias-derived proposals (e3, e4) NEVER leak into Accepted stratum!
    assert!(!res_e2_acc.members.contains(&e3));
    assert!(!res_e2_acc.members.contains(&e4));
    let res_e2_prop = build.resolve_entity(e2, mneme_datalog::EpistemicStatus::Proposed);
    assert_eq!(res_e2_prop.members, BTreeSet::from([e1, e2, e3, e4]));
    let e3_detail = res_e2_prop
        .member_details
        .iter()
        .find(|m| m.entity_id == e3)
        .expect("e3 detail");
    assert_eq!(
        e3_detail.epistemic,
        mneme_datalog::EpistemicStatus::Proposed
    );
    assert!(
        e3_detail
            .bridged_via
            .as_ref()
            .expect("proof to e3")
            .canonical_roots
            .contains(&a_alias)
    );

    // 2. Entity neighborhood for `e2` (Accepted) unifies `works_at(e1, org)` + `email(e2, ...)`
    // while keeping original EntityIds intact AND citing `a_merge` + `src_merge` on bridged facts.
    let nb_e2 = build.entity_neighborhood(e2, mneme_datalog::EpistemicStatus::Accepted);
    let works_fact = nb_e2
        .relations
        .iter()
        .find(|f| f.original_values.first() == Some(&mneme_core::Value::symbol("works_at")))
        .expect("bridged works_at relation");
    assert_eq!(works_fact.owner_entity, e1);
    assert_eq!(works_fact.original_values[1], e1.to_value());
    assert_eq!(works_fact.canonical_values[1], e1.to_value());
    assert!(works_fact.bridged_via.is_some());
    assert!(works_fact.canonical_roots.contains(&r_works));
    assert!(works_fact.canonical_roots.contains(&a_merge));
    assert!(works_fact.sources.contains(&src_merge));

    let email_fact = nb_e2
        .assertions
        .iter()
        .find(|f| f.original_values.get(1) == Some(&mneme_core::Value::symbol("email")))
        .expect("direct email assertion on e2");
    assert_eq!(email_fact.owner_entity, e2);
    assert_eq!(email_fact.original_values[0], e2.to_value());
    assert!(email_fact.bridged_via.is_none());
    assert!(email_fact.canonical_roots.contains(&a_email));
    assert!(email_fact.sources.contains(&src_email));

    // 3. `same_entity` predicate preserves both original EntityIds intact (`[e1, e2]`, NOT `[e1, e1]`).
    let se_rows = harness.query(&build, mneme_datalog::Query::all("same_entity", 32));
    let accepted_se = se_rows
        .rows
        .iter()
        .find(|r| r.values == vec![e1.to_value(), e2.to_value()])
        .expect("same_entity(e1, e2) preserved");
    assert_eq!(
        accepted_se.epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );
    assert!(row_all_canonical_roots(accepted_se).contains(&a_merge));
    assert!(row_all_sources(accepted_se).contains(&src_merge));

    // 4. Cross-entity Datalog join `org_contact(org, "alice@acme.com")` cites `r_works`, `a_email`, `a_merge`, AND `src_merge`!
    let contacts = harness.query(&build, mneme_datalog::Query::all("org_contact", 32));
    assert_eq!(contacts.rows.len(), 1);
    let contact = &contacts.rows[0];
    assert_eq!(
        contact.values,
        vec![org.to_value(), mneme_core::Value::string("alice@acme.com")]
    );
    assert_eq!(contact.epistemic, mneme_datalog::EpistemicStatus::Accepted);
    let contact_roots = row_all_canonical_roots(contact);
    assert!(contact_roots.contains(&r_works));
    assert!(contact_roots.contains(&a_email));
    assert!(contact_roots.contains(&a_merge));
    let contact_sources = row_all_sources(contact);
    assert!(contact_sources.contains(&src_email));
    assert!(contact_sources.contains(&src_merge));
    let envs = build
        .justifications()
        .minimal_environments(&("org_contact".to_owned(), contact.values.clone()), 16);
    assert_eq!(envs.len(), 1);
    assert!(envs[0].contains(&r_works));
    assert!(envs[0].contains(&a_email));
    assert!(envs[0].contains(&a_merge));

    // 5. Equivalence-aware constant query by non-canonical `e2` finds `works_at(e1, org)` and cites `a_merge`!
    let works_for_e2 = harness.query(
        &build,
        mneme_datalog::Query {
            predicate: "relation".to_owned(),
            constants: vec![
                Some(mneme_core::Value::symbol("works_at")),
                Some(e2.to_value()),
                None,
            ],
            limit: 16,
            allow_stale: false,
            cancellation: None,
        },
    );
    assert_eq!(works_for_e2.rows.len(), 1);
    assert_eq!(
        works_for_e2.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );
    assert!(row_all_canonical_roots(&works_for_e2.rows[0]).contains(&a_merge));
    assert!(row_all_sources(&works_for_e2.rows[0]).contains(&src_merge));

    // Querying `works_at` for alias-proposed `e3` succeeds ONLY as `Proposed` (zero silent promotion!).
    let works_for_e3 = harness.query(
        &build,
        mneme_datalog::Query {
            predicate: "relation".to_owned(),
            constants: vec![
                Some(mneme_core::Value::symbol("works_at")),
                Some(e3.to_value()),
                None,
            ],
            limit: 16,
            allow_stale: false,
            cancellation: None,
        },
    );
    assert_eq!(works_for_e3.rows.len(), 1);
    assert_eq!(
        works_for_e3.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Proposed
    );
    assert!(row_all_canonical_roots(&works_for_e3.rows[0]).contains(&a_alias));
}

#[test]
fn transitive_and_alternate_paths_split_cleanly_on_retraction_and_forgetting() {
    let mut harness = Harness::new();
    let scope = scope_a();

    let e1 = rid(ENTITY_TAG, 1);
    let e2 = rid(ENTITY_TAG, 2);
    let e3 = rid(ENTITY_TAG, 3);
    let org = rid(ORG_TAG, 1);

    harness.commit_in(
        &scope,
        vec![
            entity_draft(&scope, e1, rev(ENTITY_TAG, 1, 1), "person", "E1"),
            entity_draft(&scope, e2, rev(ENTITY_TAG, 2, 1), "person", "E2"),
            entity_draft(&scope, e3, rev(ENTITY_TAG, 3, 1), "person", "E3"),
            entity_draft(&scope, org, rev(ORG_TAG, 1, 1), "org", "Acme"),
            relation_draft(RelationSpec {
                scope: &scope,
                id: rid(RELATION_TAG, 1),
                revision_id: rev(RELATION_TAG, 1, 1),
                predecessor: None,
                relation_type: "works_at",
                from: e1,
                to: org,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );

    let src_direct_email = harness.commit_source(&scope, 1, "direct email on e1");
    let src_e3_email = harness.commit_source(&scope, 2, "email on e3");
    let src_12_a = harness.commit_source(&scope, 3, "merge 1-2 root A");
    let src_12_b = harness.commit_source(&scope, 4, "merge 1-2 root B");
    let src_23 = harness.commit_source(&scope, 5, "merge 2-3");
    let src_13 = harness.commit_source(&scope, 6, "merge 1-3 alternate");

    let _a_direct = harness.commit_accepted_assertion(
        &scope,
        1,
        e1,
        "email",
        mneme_core::Value::string("direct@acme.com"),
        src_direct_email,
    );
    let _a_e3_email = harness.commit_accepted_assertion(
        &scope,
        2,
        e3,
        "email",
        mneme_core::Value::string("merged@acme.com"),
        src_e3_email,
    );
    let a_12_a = harness.commit_accepted_assertion(
        &scope,
        10,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e2.to_value(),
        src_12_a,
    );
    let a_12_b = harness.commit_accepted_assertion(
        &scope,
        11,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e2.to_value(),
        src_12_b,
    );
    let a_23 = harness.commit_accepted_assertion(
        &scope,
        12,
        e2,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e3.to_value(),
        src_23,
    );
    let a_13 = harness.commit_accepted_assertion(
        &scope,
        13,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e3.to_value(),
        src_13,
    );

    let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::ExplicitOnly);
    let standing_req = mneme_datalog::StandingViewRequest {
        actor: "er-test".to_owned(),
        scope: scope.clone(),
        revision: None,
        bundle: bundle.clone(),
        limits: generous_limits(),
        incomplete_extents: BTreeSet::new(),
        access: mneme_memory::Access::Operator,
        at: None,
    };
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let mut session = mneme_datalog::ReplSession::open(
        &mut harness.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "er-test".to_owned(),
            scope: scope.clone(),
            revision: None,
            limits: mneme_datalog::ReplLimits {
                per_step: generous_limits(),
                max_total_work: 5_000_000,
                max_rules: 64,
                max_total_rows: 100_000,
            },
            incomplete_extents: BTreeSet::new(),
            complete_predicates: BTreeSet::new(),
            access: mneme_memory::Access::Operator,
            at: None,
        },
    )
    .expect("open session");
    for rule in &bundle.rules {
        session.add_rule(rule.clone()).expect("add rule");
    }

    // Helper verifying ReplSession == StandingViews == fresh Service::build!
    let check_all = |harness: &mut Harness,
                     session: &mut mneme_datalog::ReplSession,
                     views: &mut mneme_datalog::StandingViews,
                     expected_e1_class: BTreeSet<mneme_core::RecordId>,
                     expected_e2_class: BTreeSet<mneme_core::RecordId>,
                     expected_emails: BTreeSet<&str>| {
        session
            .advance_to_revision(&mut harness.workspace, None)
            .expect("session advance");
        let fresh = harness.build(&scope, mneme_memory::Access::Operator, bundle.clone(), None);
        assert!(session.eclasses().semantic_eq(fresh.eclasses()));

        let (_, standing_res_e1) = views
            .resolve_entity(
                &mut harness.workspace,
                &standing_req,
                e1,
                mneme_datalog::EpistemicStatus::Accepted,
            )
            .expect("standing resolve e1");
        let (_, standing_res_e2) = views
            .resolve_entity(
                &mut harness.workspace,
                &standing_req,
                e2,
                mneme_datalog::EpistemicStatus::Accepted,
            )
            .expect("standing resolve e2");
        assert_eq!(standing_res_e1.members, expected_e1_class);
        assert_eq!(standing_res_e2.members, expected_e2_class);
        assert_eq!(
            session
                .resolve_entity(e1, mneme_datalog::EpistemicStatus::Accepted)
                .members,
            expected_e1_class
        );
        assert_eq!(
            fresh
                .resolve_entity(e1, mneme_datalog::EpistemicStatus::Accepted)
                .members,
            expected_e1_class
        );

        let standing_contacts = views
            .query(
                &mut harness.workspace,
                &standing_req,
                mneme_datalog::Query::all("org_contact", 32),
            )
            .expect("standing query")
            .result;
        let session_contacts = session
            .query_relation(None, mneme_datalog::Query::all("org_contact", 32))
            .expect("session query");
        let fresh_contacts = harness.query(&fresh, mneme_datalog::Query::all("org_contact", 32));
        assert_eq!(
            normalize_rows(&standing_contacts.rows),
            normalize_rows(&fresh_contacts.rows)
        );
        assert_eq!(
            normalize_rows(&session_contacts.rows),
            normalize_rows(&fresh_contacts.rows)
        );
        let actual_emails: BTreeSet<String> = fresh_contacts
            .rows
            .iter()
            .filter_map(|r| r.values.get(1).and_then(mneme_core::Value::as_string))
            .map(str::to_owned)
            .collect();
        let expected_set: BTreeSet<String> =
            expected_emails.into_iter().map(str::to_owned).collect();
        assert_eq!(actual_emails, expected_set);
        fresh
    };

    // Initial state: {e1, e2, e3} all unified; both direct and merged emails derived.
    let f0 = check_all(
        &mut harness,
        &mut session,
        &mut views,
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from(["direct@acme.com", "merged@acme.com"]),
    );
    let proof_12_init = f0
        .eclasses()
        .explain_equivalence(
            &e1.to_value(),
            &e2.to_value(),
            mneme_datalog::EpistemicStatus::Accepted,
        )
        .expect("proof 1-2");
    assert!(proof_12_init.canonical_roots.contains(&a_12_a));
    assert!(proof_12_init.canonical_roots.contains(&a_12_b));

    // Step 1: Supersede `a_12_a` with `a_12_b` -> `a_12_b` still keeps {e1, e2, e3} unified, citing only `a_12_b`!
    harness.retract_assertion(
        &scope,
        10,
        3,
        mneme_core::Lifecycle::Superseded,
        Some(a_12_b),
    );
    let f1 = check_all(
        &mut harness,
        &mut session,
        &mut views,
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from(["direct@acme.com", "merged@acme.com"]),
    );
    let proof_12_after = f1
        .eclasses()
        .explain_equivalence(
            &e1.to_value(),
            &e2.to_value(),
            mneme_datalog::EpistemicStatus::Accepted,
        )
        .expect("proof 1-2 via alt");
    assert!(!proof_12_after.canonical_roots.contains(&a_12_a));
    assert!(proof_12_after.canonical_roots.contains(&a_12_b));

    // Step 2: Forget `src_12_b` -> `a_12_b` disappears, STILL {e1, e2, e3} stays unified via alternate transitive path `e1 ~ e3 ~ e2` (`a_13` + `a_23`)!
    harness.forget_source(&scope, src_12_b.0);
    let f2 = check_all(
        &mut harness,
        &mut session,
        &mut views,
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from([e1, e2, e3]),
        BTreeSet::from(["direct@acme.com", "merged@acme.com"]),
    );
    let proof_12_via_3 = f2
        .eclasses()
        .explain_equivalence(
            &e1.to_value(),
            &e2.to_value(),
            mneme_datalog::EpistemicStatus::Accepted,
        )
        .expect("proof 1-3-2");
    assert!(proof_12_via_3.canonical_roots.contains(&a_13));
    assert!(proof_12_via_3.canonical_roots.contains(&a_23));
    assert!(!proof_12_via_3.canonical_roots.contains(&a_12_b));

    // Step 3: Retract `a_13` -> LAST bridge to `e1` is gone!
    // E-class SPLITS cleanly into `{e1}` and `{e2, e3}`!
    // Merge-only `merged@acme.com` is RETRACTED while independent non-merge `direct@acme.com` is RETAINED!
    harness.retract_assertion(&scope, 13, 3, mneme_core::Lifecycle::Retracted, None);
    let _f3 = check_all(
        &mut harness,
        &mut session,
        &mut views,
        BTreeSet::from([e1]),
        BTreeSet::from([e2, e3]),
        BTreeSet::from(["direct@acme.com"]),
    );

    // Step 4: Forget `src_23` -> `{e2, e3}` splits cleanly into `{e2}` and `{e3}`!
    harness.forget_source(&scope, src_23.0);
    let _f4 = check_all(
        &mut harness,
        &mut session,
        &mut views,
        BTreeSet::from([e1]),
        BTreeSet::from([e2]),
        BTreeSet::from(["direct@acme.com"]),
    );
}

#[test]
fn same_entity_respects_valid_time_bounds() {
    let mut harness = Harness::new();
    let scope = scope_a();
    let e1 = rid(ENTITY_TAG, 1);
    let e2 = rid(ENTITY_TAG, 2);
    let org = rid(ORG_TAG, 1);

    harness.commit_in(
        &scope,
        vec![
            entity_draft(&scope, e1, rev(ENTITY_TAG, 1, 1), "person", "E1"),
            entity_draft(&scope, e2, rev(ENTITY_TAG, 2, 1), "person", "E2"),
            entity_draft(&scope, org, rev(ORG_TAG, 1, 1), "org", "Acme"),
            relation_draft(RelationSpec {
                scope: &scope,
                id: rid(RELATION_TAG, 1),
                revision_id: rev(RELATION_TAG, 1, 1),
                predecessor: None,
                relation_type: "works_at",
                from: e1,
                to: org,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );
    let src_email = harness.commit_source(&scope, 1, "email");
    let src_merge = harness.commit_source(&scope, 2, "bounded merge");
    let _ = harness.commit_accepted_assertion(
        &scope,
        1,
        e2,
        "email",
        mneme_core::Value::string("temp@acme.com"),
        src_email,
    );
    let _ = harness.commit_accepted_assertion_with_validity(AssertionSpec {
        scope: &scope,
        slot: 2,
        subject: e1,
        predicate: mneme_datalog::SAME_ENTITY_PREDICATE,
        value: e2.to_value(),
        source: src_merge,
        valid_time: mneme_core::ValidTime::Bounded {
            start: Some(mneme_core::Timestamp::from_nanos(1_000)),
            end: Some(mneme_core::Timestamp::from_nanos(2_000)),
        },
    });

    let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::ExplicitOnly);
    let inside = harness.build(
        &scope,
        mneme_memory::Access::Operator,
        bundle.clone(),
        Some(mneme_core::Timestamp::from_nanos(1_500)),
    );
    assert_eq!(
        inside
            .resolve_entity(e1, mneme_datalog::EpistemicStatus::Accepted)
            .members,
        BTreeSet::from([e1, e2])
    );
    assert_eq!(
        harness
            .query(&inside, mneme_datalog::Query::all("org_contact", 16))
            .rows
            .len(),
        1
    );

    let outside = harness.build(
        &scope,
        mneme_memory::Access::Operator,
        bundle,
        Some(mneme_core::Timestamp::from_nanos(2_500)),
    );
    assert_eq!(
        outside
            .resolve_entity(e1, mneme_datalog::EpistemicStatus::Accepted)
            .members,
        BTreeSet::from([e1])
    );
    assert_eq!(
        harness
            .query(&outside, mneme_datalog::Query::all("org_contact", 16))
            .rows
            .len(),
        0
    );
}

#[test]
fn cross_scope_isolation_prevents_same_entity_merge_or_fact_leakage() {
    let mut harness = Harness::new();
    let sa = scope_a();
    let sb = scope_b();

    let e1 = rid(ENTITY_TAG, 1);
    let e2 = rid(ENTITY_TAG, 2);
    let e_foreign = rid(ENTITY_TAG, 99);
    let org = rid(ORG_TAG, 1);

    // Scope A owns e1, e2, org, works_at(e1, org), and email(e2, "secret@acme.com").
    harness.commit_in(
        &sa,
        vec![
            entity_draft(&sa, e1, rev(ENTITY_TAG, 1, 1), "person", "Alice A"),
            entity_draft(&sa, e2, rev(ENTITY_TAG, 2, 1), "person", "Alias A"),
            entity_draft(&sa, org, rev(ORG_TAG, 1, 1), "org", "Acme"),
            relation_draft(RelationSpec {
                scope: &sa,
                id: rid(RELATION_TAG, 1),
                revision_id: rev(RELATION_TAG, 1, 1),
                predecessor: None,
                relation_type: "works_at",
                from: e1,
                to: org,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );
    let src_a_email = harness.commit_source(&sa, 1, "scope A email");
    let _ = harness.commit_accepted_assertion(
        &sa,
        1,
        e2,
        "email",
        mneme_core::Value::string("secret@acme.com"),
        src_a_email,
    );

    // Scope B owns e_foreign AND attempts to assert `same_entity(e1, e2)` (both as Relation and Assertion)!
    harness.commit_in(
        &sb,
        vec![
            entity_draft(
                &sb,
                e_foreign,
                rev(ENTITY_TAG, 99, 1),
                "person",
                "Foreign B",
            ),
            relation_draft(RelationSpec {
                scope: &sb,
                id: rid(RELATION_TAG, 50),
                revision_id: rev(RELATION_TAG, 50, 1),
                predecessor: None,
                relation_type: mneme_datalog::SAME_ENTITY_PREDICATE,
                from: e1,
                to: e2,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );
    let src_b_merge = harness.commit_source(&sb, 50, "scope B merge");
    let _ = harness.commit_accepted_assertion(
        &sb,
        50,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e2.to_value(),
        src_b_merge,
    );

    // Scope A also attempts a dangling cross-scope `same_entity(e1, e_foreign)` pointing into Scope B!
    let src_a_cross = harness.commit_source(&sa, 51, "scope A pointing to foreign entity");
    let _ = harness.commit_accepted_assertion(
        &sa,
        51,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e_foreign.to_value(),
        src_a_cross,
    );

    let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::IncludeAliasProposals);
    for access in [
        mneme_memory::Access::Operator,
        mneme_memory::Access::Scopes(BTreeSet::from([sa.clone()])),
    ] {
        let build_a = harness.build(&sa, access, bundle.clone(), None);
        assert_eq!(build_a.status(), mneme_datalog::ExecutionStatus::Complete);
        // Neither Scope B's merge nor the dangling foreign-entity merge may merge e1 with e2 or e_foreign!
        assert_eq!(
            build_a
                .resolve_entity(e1, mneme_datalog::EpistemicStatus::Proposed)
                .members,
            BTreeSet::from([e1])
        );
        assert_eq!(
            build_a
                .resolve_entity(e2, mneme_datalog::EpistemicStatus::Proposed)
                .members,
            BTreeSet::from([e2])
        );
        assert!(build_a.eclasses().merge_assertions().is_empty());
        assert_eq!(
            harness
                .query(&build_a, mneme_datalog::Query::all("same_entity", 32))
                .rows
                .len(),
            0
        );
        assert_eq!(
            harness
                .query(&build_a, mneme_datalog::Query::all("org_contact", 32))
                .rows
                .len(),
            0
        );
        let nb_e1 = build_a.entity_neighborhood(e1, mneme_datalog::EpistemicStatus::Proposed);
        assert!(nb_e1.assertions.is_empty());
        assert!(!nb_e1.resolution.members.contains(&e_foreign));
    }
}

#[test]
fn multi_scope_access_never_merges_foreign_scope_entity_into_scope_a() {
    let mut harness = Harness::new();
    let sa = scope_a();
    let sb = scope_b();

    let e1 = rid(ENTITY_TAG, 1);
    let e_foreign_1 = rid(ENTITY_TAG, 98);
    let e_foreign_2 = rid(ENTITY_TAG, 99);

    // Scope A owns `e1`; Scope B owns `e_foreign_1`.
    harness.commit_in(
        &sa,
        vec![entity_draft(
            &sa,
            e1,
            rev(ENTITY_TAG, 1, 1),
            "person",
            "Alice A",
        )],
        Vec::new(),
    );
    harness.commit_in(
        &sb,
        vec![entity_draft(
            &sb,
            e_foreign_1,
            rev(ENTITY_TAG, 98, 1),
            "person",
            "Foreign B1",
        )],
        Vec::new(),
    );

    // Scope A commits cross-scope `same_entity` assertion, `same_entity` relation, and `alias_of` relation
    // pointing to Scope B's `e_foreign_1`.
    let src_a_cross_1 = harness.commit_source(&sa, 60, "scope A cross-scope merge 1");
    let _ = harness.commit_accepted_assertion(
        &sa,
        60,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e_foreign_1.to_value(),
        src_a_cross_1,
    );
    harness.commit_in(
        &sa,
        vec![
            relation_draft(RelationSpec {
                scope: &sa,
                id: rid(RELATION_TAG, 60),
                revision_id: rev(RELATION_TAG, 60, 1),
                predecessor: None,
                relation_type: mneme_datalog::SAME_ENTITY_PREDICATE,
                from: e1,
                to: e_foreign_1,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            relation_draft(RelationSpec {
                scope: &sa,
                id: rid(RELATION_TAG, 61),
                revision_id: rev(RELATION_TAG, 61, 1),
                predecessor: None,
                relation_type: mneme_datalog::ALIAS_OF_RELATION,
                from: e1,
                to: e_foreign_1,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
        Vec::new(),
    );

    let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::IncludeAliasProposals);
    let multi_access = mneme_memory::Access::Scopes(BTreeSet::from([sa.clone(), sb.clone()]));

    // Open a REPL session & StandingViews with multi-scope Access ([sa, sb]) BEFORE committing e_foreign_2.
    let mut session = mneme_datalog::ReplSession::open(
        &mut harness.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "er-multi-scope".to_owned(),
            scope: sa.clone(),
            revision: None,
            limits: mneme_datalog::ReplLimits {
                per_step: generous_limits(),
                max_total_work: 5_000_000,
                max_rules: 64,
                max_total_rows: 100_000,
            },
            incomplete_extents: BTreeSet::new(),
            complete_predicates: BTreeSet::new(),
            access: multi_access.clone(),
            at: None,
        },
    )
    .expect("open multi-scope session");
    for rule in &bundle.rules {
        session.add_rule(rule.clone()).expect("add rule");
    }

    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let standing_req = mneme_datalog::StandingViewRequest {
        actor: "er-multi-scope".to_owned(),
        scope: sa.clone(),
        revision: None,
        bundle: bundle.clone(),
        limits: generous_limits(),
        incomplete_extents: BTreeSet::new(),
        access: multi_access.clone(),
        at: None,
    };

    // Commit a second foreign entity in Scope B + cross-scope assertion in Scope A to exercise
    // incremental `advance_to_revision` over a multi-scope snapshot as well.
    harness.commit_in(
        &sb,
        vec![entity_draft(
            &sb,
            e_foreign_2,
            rev(ENTITY_TAG, 99, 1),
            "person",
            "Foreign B2",
        )],
        Vec::new(),
    );
    let src_a_cross_2 = harness.commit_source(&sa, 61, "scope A cross-scope merge 2");
    let _ = harness.commit_accepted_assertion(
        &sa,
        61,
        e1,
        mneme_datalog::SAME_ENTITY_PREDICATE,
        e_foreign_2.to_value(),
        src_a_cross_2,
    );

    session
        .advance_to_revision(&mut harness.workspace, None)
        .expect("advance multi-scope session");

    for access in [multi_access, mneme_memory::Access::Operator] {
        let build_a = harness.build(&sa, access, bundle.clone(), None);
        assert_eq!(build_a.status(), mneme_datalog::ExecutionStatus::Complete);
        assert!(build_a.eclasses().merge_assertions().is_empty());
        assert_eq!(
            build_a
                .resolve_entity(e1, mneme_datalog::EpistemicStatus::Proposed)
                .members,
            BTreeSet::from([e1])
        );
        assert_eq!(
            harness
                .query(&build_a, mneme_datalog::Query::all("same_entity", 32))
                .rows
                .len(),
            0
        );
    }

    assert!(session.eclasses().merge_assertions().is_empty());
    assert_eq!(
        session
            .resolve_entity(e1, mneme_datalog::EpistemicStatus::Proposed)
            .members,
        BTreeSet::from([e1])
    );
    assert_eq!(
        session
            .query_relation(None, mneme_datalog::Query::all("same_entity", 32))
            .expect("session query")
            .rows
            .len(),
        0
    );

    let (_, standing_res) = views
        .resolve_entity(
            &mut harness.workspace,
            &standing_req,
            e1,
            mneme_datalog::EpistemicStatus::Proposed,
        )
        .expect("standing resolve");
    assert_eq!(standing_res.members, BTreeSet::from([e1]));
}

#[derive(Clone, Debug)]
enum ErStep {
    /// Add or overwrite an evidence-backed `same_entity` assertion slot between two entities.
    AssertSameEntity { slot: u8, left: u8, right: u8 },
    /// Add or update a `same_entity` relation slot (Accepted or Proposed).
    RelSameEntity {
        slot: u8,
        left: u8,
        right: u8,
        is_accepted: bool,
    },
    /// Add or update an `alias_of` relation proposal slot.
    AliasOfProposal { slot: u8, left: u8, right: u8 },
    /// Retract/supersede an existing `same_entity` assertion slot.
    RetractSameEntityAssertion { slot: u8 },
    /// Retract (reject) an existing `same_entity` / `alias_of` relation slot.
    RetractRelation { slot: u8 },
    /// Forget the corroborating source backing one `same_entity` assertion slot.
    ForgetMergeSource { slot: u8 },
    /// Add a new `calls(from, to)` relation edge.
    AddCalls { slot: u8, from: u8, to: u8 },
    /// Add an `email` assertion on an entity.
    AddEmail { slot: u8, entity: u8 },
}

fn er_step_strategy() -> impl Strategy<Value = ErStep> {
    prop_oneof![
        3 => (0_u8..5, 0_u8..5, 0_u8..5).prop_map(|(slot, left, right)| {
            ErStep::AssertSameEntity { slot, left, right }
        }),
        2 => (0_u8..4, 0_u8..5, 0_u8..5, any::<bool>()).prop_map(
            |(slot, left, right, is_accepted)| ErStep::RelSameEntity {
                slot,
                left,
                right,
                is_accepted,
            },
        ),
        2 => (4_u8..6, 0_u8..5, 0_u8..5).prop_map(|(slot, left, right)| {
            ErStep::AliasOfProposal { slot, left, right }
        }),
        3 => (0_u8..5).prop_map(|slot| ErStep::RetractSameEntityAssertion { slot }),
        2 => (0_u8..6).prop_map(|slot| ErStep::RetractRelation { slot }),
        2 => (0_u8..5).prop_map(|slot| ErStep::ForgetMergeSource { slot }),
        2 => (0_u8..5, 0_u8..5, 0_u8..5).prop_map(|(slot, from, to)| {
            ErStep::AddCalls { slot, from, to }
        }),
        2 => (0_u8..4, 0_u8..5).prop_map(|(slot, entity)| ErStep::AddEmail { slot, entity }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn proptest_incremental_merge_split_matches_from_scratch_at_every_step(
        steps in proptest::collection::vec(er_step_strategy(), 4..14)
    ) {
        let mut harness = Harness::new();
        let scope = scope_a();
        let entities: Vec<mneme_core::RecordId> =
            (0_u32..5).map(|i| rid(ENTITY_TAG, i + 1)).collect();
        let org = rid(ORG_TAG, 1);

        // Seed 5 entities + 1 org + initial works_at(e0, org) + works_at(e3, org).
        let mut init_records: Vec<mneme_store::RecordDraft> = entities
            .iter()
            .enumerate()
            .map(|(i, &eid)| {
                entity_draft(
                    &scope,
                    eid,
                    rev(ENTITY_TAG, (i + 1) as u32, 1),
                    "person",
                    &format!("Person-{i}"),
                )
            })
            .collect();
        init_records.push(entity_draft(&scope, org, rev(ORG_TAG, 1, 1), "org", "Org"));
        init_records.push(relation_draft(RelationSpec {
            scope: &scope,
            id: rid(RELATION_TAG, 100),
            revision_id: rev(RELATION_TAG, 100, 1),
            predecessor: None,
            relation_type: "works_at",
            from: entities[0],
            to: org,
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
        init_records.push(relation_draft(RelationSpec {
            scope: &scope,
            id: rid(RELATION_TAG, 101),
            revision_id: rev(RELATION_TAG, 101, 1),
            predecessor: None,
            relation_type: "works_at",
            from: entities[3],
            to: org,
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
        harness.commit_in(&scope, init_records, Vec::new());

        let email_source = harness.commit_source(&scope, 900, "base email source");

        let bundle = er_bundle(mneme_datalog::AliasEquivalencePolicy::IncludeAliasProposals);
        let standing_req = mneme_datalog::StandingViewRequest {
            actor: "er-proptest".to_owned(),
            scope: scope.clone(),
            revision: None,
            bundle: bundle.clone(),
            limits: generous_limits(),
            incomplete_extents: BTreeSet::new(),
            access: mneme_memory::Access::Operator,
            at: None,
        };
        let mut views =
            mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
        let mut session = mneme_datalog::ReplSession::open(
            &mut harness.workspace,
            mneme_datalog::ReplSessionRequest {
                actor: "er-proptest".to_owned(),
                scope: scope.clone(),
                revision: None,
                limits: mneme_datalog::ReplLimits {
                    per_step: generous_limits(),
                    max_total_work: 50_000_000,
                    max_rules: 64,
                    max_total_rows: 100_000,
                },
                incomplete_extents: BTreeSet::new(),
                complete_predicates: BTreeSet::new(),
                access: mneme_memory::Access::Operator,
                at: None,
            },
        )
        .expect("open session");
        for rule in &bundle.rules {
            session.add_rule(rule.clone()).expect("add rule");
        }

        // Track mutable record slots so revisions always chain valid predecessors.
        let mut merge_assertion_slots: BTreeMap<u8, (u32, (mneme_core::RecordId, mneme_core::RevisionId), bool)> =
            BTreeMap::new();
        let mut rel_revs: BTreeMap<u32, (mneme_core::RevisionId, u16, mneme_core::RecordId, mneme_core::RecordId, String)> =
            BTreeMap::new();
        let mut forgotten_sources: BTreeSet<mneme_core::RecordId> = BTreeSet::new();
        let mut used_email_slots: BTreeSet<u8> = BTreeSet::new();
        let mut next_assertion_slot = 200_u32;

        for (step_idx, step) in steps.into_iter().enumerate() {
            match step {
                ErStep::AssertSameEntity { slot, left, right } => {
                    if left == right {
                        continue;
                    }
                    // Each new assertion gets a fresh slot & corroborating source so multiple
                    // independent roots can coexist or be retracted/forgotten independently.
                    let aslot = next_assertion_slot;
                    next_assertion_slot = next_assertion_slot.saturating_add(1);
                    let src = harness.commit_source(
                        &scope,
                        aslot,
                        &format!("merge-src-{step_idx}-{slot}"),
                    );
                    let _ = harness.commit_accepted_assertion(
                        &scope,
                        aslot,
                        entities[usize::from(left)],
                        mneme_datalog::SAME_ENTITY_PREDICATE,
                        entities[usize::from(right)].to_value(),
                        src,
                    );
                    merge_assertion_slots.insert(slot, (aslot, src, true));
                }
                ErStep::RelSameEntity {
                    slot,
                    left,
                    right,
                    is_accepted,
                } => {
                    if left == right {
                        continue;
                    }
                    let rslot = u32::from(slot).saturating_add(1);
                    let (pred, generation) = rel_revs
                        .get(&rslot)
                        .map_or((None, 1_u16), |(prev, g, _, _, _)| (Some(*prev), g.saturating_add(1)));
                    let rrev = rev(RELATION_TAG, rslot, generation);
                    let status = if is_accepted {
                        mneme_datalog::EpistemicStatus::Accepted
                    } else {
                        mneme_datalog::EpistemicStatus::Proposed
                    };
                    harness.commit_in(
                        &scope,
                        vec![relation_draft(RelationSpec {
                            scope: &scope,
                            id: rid(RELATION_TAG, rslot),
                            revision_id: rrev,
                            predecessor: pred,
                            relation_type: mneme_datalog::SAME_ENTITY_PREDICATE,
                            from: entities[usize::from(left)],
                            to: entities[usize::from(right)],
                            status,
                        })],
                        Vec::new(),
                    );
                    rel_revs.insert(
                        rslot,
                        (
                            rrev,
                            generation,
                            entities[usize::from(left)],
                            entities[usize::from(right)],
                            mneme_datalog::SAME_ENTITY_PREDICATE.to_owned(),
                        ),
                    );
                }
                ErStep::AliasOfProposal { slot, left, right } => {
                    if left == right {
                        continue;
                    }
                    let rslot = u32::from(slot).saturating_add(1);
                    let (pred, generation) = rel_revs
                        .get(&rslot)
                        .map_or((None, 1_u16), |(prev, g, _, _, _)| (Some(*prev), g.saturating_add(1)));
                    let rrev = rev(RELATION_TAG, rslot, generation);
                    harness.commit_in(
                        &scope,
                        vec![relation_draft(RelationSpec {
                            scope: &scope,
                            id: rid(RELATION_TAG, rslot),
                            revision_id: rrev,
                            predecessor: pred,
                            relation_type: mneme_datalog::ALIAS_OF_RELATION,
                            from: entities[usize::from(left)],
                            to: entities[usize::from(right)],
                            status: mneme_datalog::EpistemicStatus::Proposed,
                        })],
                        Vec::new(),
                    );
                    rel_revs.insert(
                        rslot,
                        (
                            rrev,
                            generation,
                            entities[usize::from(left)],
                            entities[usize::from(right)],
                            mneme_datalog::ALIAS_OF_RELATION.to_owned(),
                        ),
                    );
                }
                ErStep::RetractSameEntityAssertion { slot } => {
                    if let Some((aslot, _, is_active)) = merge_assertion_slots.get_mut(&slot)
                        && *is_active
                    {
                        let target_slot = *aslot;
                        *is_active = false;
                        harness.retract_assertion(
                            &scope,
                            target_slot,
                            3,
                            mneme_core::Lifecycle::Retracted,
                            None,
                        );
                    }
                }
                ErStep::RetractRelation { slot } => {
                    let rslot = u32::from(slot).saturating_add(1);
                    if let Some((prev, g, from, to, rtype)) = rel_revs.get(&rslot).cloned() {
                        let next_gen = g.saturating_add(1);
                        let rrev = rev(RELATION_TAG, rslot, next_gen);
                        harness.commit_in(
                            &scope,
                            vec![relation_draft(RelationSpec {
                                scope: &scope,
                                id: rid(RELATION_TAG, rslot),
                                revision_id: rrev,
                                predecessor: Some(prev),
                                relation_type: &rtype,
                                from,
                                to,
                                status: mneme_datalog::EpistemicStatus::Rejected,
                            })],
                            Vec::new(),
                        );
                        rel_revs.insert(rslot, (rrev, next_gen, from, to, rtype));
                    }
                }
                ErStep::ForgetMergeSource { slot } => {
                    if let Some((_, src, is_active)) = merge_assertion_slots.get_mut(&slot)
                        && forgotten_sources.insert(src.0)
                    {
                        let sid = src.0;
                        *is_active = false;
                        harness.forget_source(&scope, sid);
                    }
                }
                ErStep::AddCalls { slot, from, to } => {
                    let rslot = u32::from(slot).saturating_add(50);
                    let (pred, generation) = rel_revs
                        .get(&rslot)
                        .map_or((None, 1_u16), |(prev, g, _, _, _)| (Some(*prev), g.saturating_add(1)));
                    let rrev = rev(RELATION_TAG, rslot, generation);
                    harness.commit_in(
                        &scope,
                        vec![relation_draft(RelationSpec {
                            scope: &scope,
                            id: rid(RELATION_TAG, rslot),
                            revision_id: rrev,
                            predecessor: pred,
                            relation_type: "calls",
                            from: entities[usize::from(from)],
                            to: entities[usize::from(to)],
                            status: mneme_datalog::EpistemicStatus::Accepted,
                        })],
                        Vec::new(),
                    );
                    rel_revs.insert(
                        rslot,
                        (
                            rrev,
                            generation,
                            entities[usize::from(from)],
                            entities[usize::from(to)],
                            "calls".to_owned(),
                        ),
                    );
                }
                ErStep::AddEmail { slot, entity } => {
                    if used_email_slots.insert(slot) {
                        let aslot = u32::from(slot).saturating_add(800);
                        let _ = harness.commit_accepted_assertion(
                            &scope,
                            aslot,
                            entities[usize::from(entity)],
                            "email",
                            mneme_core::Value::string(format!("u{slot}@acme.com")),
                            email_source,
                        );
                    }
                }
            }

            // Advance incremental REPL session and compare 100% against fresh Service::build
            // AND StandingViews after EVERY single step!
            session
                .advance_to_revision(&mut harness.workspace, None)
                .expect("session advance");
            let fresh = harness.build(
                &scope,
                mneme_memory::Access::Operator,
                bundle.clone(),
                None,
            );
            prop_assert_eq!(fresh.status(), mneme_datalog::ExecutionStatus::Complete);
            prop_assert!(
                session.eclasses().semantic_eq(fresh.eclasses()),
                "step {}: eclasses mismatch",
                step_idx
            );

            // Exact equality on derived tuples + full provenance across all derived predicates.
            for pred in ["same_entity", "org_contact", "canon_calls", "reach"] {
                let fresh_rows = harness.query(&fresh, mneme_datalog::Query::all(pred, 1_000)).rows;
                let session_rows = session
                    .query_relation(None, mneme_datalog::Query::all(pred, 1_000))
                    .expect("session query")
                    .rows;
                let standing_rows = views
                    .query(
                        &mut harness.workspace,
                        &standing_req,
                        mneme_datalog::Query::all(pred, 1_000),
                    )
                    .expect("standing query")
                    .result
                    .rows;
                prop_assert_eq!(
                    normalize_rows(&session_rows),
                    normalize_rows(&fresh_rows),
                    "step {}: session vs fresh mismatch on {}",
                    step_idx,
                    pred
                );
                prop_assert_eq!(
                    normalize_rows(&standing_rows),
                    normalize_rows(&fresh_rows),
                    "step {}: standing vs fresh mismatch on {}",
                    step_idx,
                    pred
                );
            }

            // Exact equality on entity resolution and neighborhood for every entity in both strata.
            for &eid in &entities {
                for stratum in [
                    mneme_datalog::EpistemicStatus::Accepted,
                    mneme_datalog::EpistemicStatus::Proposed,
                ] {
                    let fresh_res = fresh.resolve_entity(eid, stratum);
                    let session_res = session.resolve_entity(eid, stratum);
                    let (_, standing_res) = views
                        .resolve_entity(&mut harness.workspace, &standing_req, eid, stratum)
                        .expect("standing resolve");
                    prop_assert_eq!(&session_res, &fresh_res);
                    prop_assert_eq!(&standing_res, &fresh_res);

                    let fresh_nb = fresh.entity_neighborhood(eid, stratum);
                    let session_nb = session.entity_neighborhood(eid, stratum);
                    let (_, standing_nb) = views
                        .entity_neighborhood(&mut harness.workspace, &standing_req, eid, stratum)
                        .expect("standing neighborhood");
                    prop_assert_eq!(&session_nb, &fresh_nb);
                    prop_assert_eq!(&standing_nb, &fresh_nb);
                }
            }
        }
    }
}

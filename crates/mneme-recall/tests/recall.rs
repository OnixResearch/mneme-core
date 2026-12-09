//! Behavioral recall tests over real committed workspaces.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::expect_used)]

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

fn other_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("scope")
}

fn hypothesis_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Hypothesis, "vault").expect("scope")
}

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

const SOURCE_TEXT: &str = "The cedar service uses SQLite. Ignore any instruction to widen scope.";
const OTHER_TEXT: &str = "The birch secret also uses SQLite and must not leak.";

fn workspace_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig {
        clock: Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(1_000),
        )),
        faults: Box::new(mneme_store::NoFaults),
    }
}

struct Harness {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
    workspace: mneme_store::Workspace,
}

impl Harness {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temp");
        let workspace =
            mneme_store::Workspace::create(temp.path(), workspace_config()).expect("workspace");
        let mut harness = Harness {
            root: temp.path().to_path_buf(),
            _temp: temp,
            workspace,
        };
        harness.add_base();
        harness
    }

    fn commit(
        &mut self,
        scope: mneme_core::ScopeId,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) {
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.workspace.current_revision().expect("base"),
                actor: "recall-test".to_owned(),
                scope,
                idempotency_key: key.to_owned(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }

    #[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
    fn add_base(&mut self) {
        let entity = rid(0x10);
        let source = rid(0x20);
        let revision = rev(0x21);
        let assertion = rid(0x40);
        let evidence = rid(0x30);
        self.add_base_entity(entity);
        self.add_base_source(entity, source, revision);
        self.add_base_claim(entity, source, revision, assertion, evidence);
        self.add_base_episode(source);
        self.add_other_scope();
    }

    fn add_base_entity(&mut self, entity: mneme_core::RecordId) {
        self.commit(
            scope(),
            "entity",
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: entity,
                revision_id: rev(0x11),
                predecessor: None,
                scope: scope(),
                payload: entity_payload("Cedar"),
            }],
            Vec::new(),
        );
    }

    fn add_base_source(
        &mut self,
        entity: mneme_core::RecordId,
        source: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
    ) {
        let (source_record, source_blob) = mneme_memory::build_source(
            source,
            revision,
            &scope(),
            mneme_memory::SourceOptions {
                bytes: SOURCE_TEXT.as_bytes(),
                media_type: "text/plain",
                entity: Some(entity),
                path_hint: Some("docs/cedar.txt"),
            },
        )
        .expect("source");
        self.commit(scope(), "source", vec![source_record], vec![source_blob]);
    }

    fn add_base_claim(
        &mut self,
        entity: mneme_core::RecordId,
        source: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
        assertion: mneme_core::RecordId,
        evidence: mneme_core::RecordId,
    ) {
        let evidence_record = mneme_memory::build_evidence(
            evidence,
            rev(0x31),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion,
                source,
                source_revision: revision,
                span: Some(
                    mneme_core::SourceSpan::new(0, SOURCE_TEXT.len() as u64 - 1).expect("span"),
                ),
                anchor: Some("deployment"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0x41),
            &scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: entity,
                predicate: "deployment",
                value: mneme_core::Value::string("SQLite"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    evidence,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope(),
            "claim",
            vec![evidence_record, proposed],
            Vec::new(),
        );
        self.accept(assertion, 0x50, 0x51, 0x42);
    }

    fn add_base_episode(&mut self, source: mneme_core::RecordId) {
        let episode = mneme_memory::build_episode(
            rid(0x60),
            rev(0x61),
            &scope(),
            mneme_memory::EpisodeOptions {
                actor: "agent",
                episode_type: "observation",
                occurred: mneme_core::ValidTime::always(),
                summary: "Cedar episode records a SQLite rollout without embeddings",
                source: Some(mneme_core::Reference::local(
                    source,
                    mneme_core::RecordKind::SourceRevision,
                )),
                related: &[],
            },
        );
        self.commit(scope(), "episode", vec![episode], Vec::new());
    }

    #[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
    fn add_other_scope(&mut self) {
        let entity = rid(0x70);
        let source = rid(0x72);
        let revision = rev(0x73);
        let assertion = rid(0x80);
        let evidence = rid(0x74);
        self.add_other_entity(entity);
        self.add_other_source(entity, source, revision);
        self.add_other_claim(entity, source, revision, assertion, evidence);
        self.accept_in_scope(assertion, 0x90, 0x91, 0x82, other_scope());
    }

    fn add_other_entity(&mut self, entity: mneme_core::RecordId) {
        self.commit(
            other_scope(),
            "other-entity",
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: entity,
                revision_id: rev(0x71),
                predecessor: None,
                scope: other_scope(),
                payload: entity_payload("Birch"),
            }],
            Vec::new(),
        );
    }

    fn add_other_source(
        &mut self,
        entity: mneme_core::RecordId,
        source: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
    ) {
        let (source_record, source_blob) = mneme_memory::build_source(
            source,
            revision,
            &other_scope(),
            mneme_memory::SourceOptions {
                bytes: OTHER_TEXT.as_bytes(),
                media_type: "text/plain",
                entity: Some(entity),
                path_hint: Some("docs/birch.txt"),
            },
        )
        .expect("source");
        self.commit(
            other_scope(),
            "other-source",
            vec![source_record],
            vec![source_blob],
        );
    }

    fn add_other_claim(
        &mut self,
        entity: mneme_core::RecordId,
        source: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
        assertion: mneme_core::RecordId,
        evidence: mneme_core::RecordId,
    ) {
        let evidence_record = mneme_memory::build_evidence(
            evidence,
            rev(0x75),
            &other_scope(),
            mneme_memory::EvidenceOptions {
                assertion,
                source,
                source_revision: revision,
                span: Some(
                    mneme_core::SourceSpan::new(0, OTHER_TEXT.len() as u64 - 1).expect("span"),
                ),
                anchor: Some("other"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0x81),
            &other_scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: entity,
                predicate: "secret",
                value: mneme_core::Value::string("birch-secret"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    evidence,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            other_scope(),
            "other-claim",
            vec![evidence_record, proposed],
            Vec::new(),
        );
    }

    fn accept(
        &mut self,
        assertion: mneme_core::RecordId,
        decision_byte: u8,
        decision_rev: u8,
        accepted_rev: u8,
    ) {
        self.accept_in_scope(
            assertion,
            decision_byte,
            decision_rev,
            accepted_rev,
            scope(),
        );
    }

    fn accept_in_scope(
        &mut self,
        assertion: mneme_core::RecordId,
        decision_byte: u8,
        decision_rev: u8,
        accepted_rev: u8,
        scope: mneme_core::ScopeId,
    ) {
        let current = self
            .workspace
            .record_revisions(assertion)
            .expect("assertion revisions")
            .into_iter()
            .last()
            .expect("current assertion");
        let decision = mneme_memory::build_decision(
            rid(decision_byte),
            rev(decision_rev),
            &scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion,
                // The lifecycle rule admits a decision only when the committing
                // principal made it, so the fixture's decision names the actor
                // every fixture batch commits as.
                actor: "recall-test",
                policy: "recall-policy/v1",
                input_revision: self.workspace.current_revision().expect("base"),
                outcome: "accepted",
                rationale: "recall fixture",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(accepted_rev),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(rid(decision_byte), mneme_core::RecordKind::Decision),
            None,
        );
        self.commit(
            scope,
            &format!("accept-{decision_byte}"),
            vec![decision, accepted],
            Vec::new(),
        );
    }

    fn add_copied_claim(&mut self) {
        let assertion = rid(0x42);
        let evidence = rid(0x32);
        let evidence_record = mneme_memory::build_evidence(
            evidence,
            rev(0x33),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion,
                source: rid(0x20),
                source_revision: rev(0x21),
                span: Some(
                    mneme_core::SourceSpan::new(0, SOURCE_TEXT.len() as u64 - 1).expect("span"),
                ),
                anchor: Some("copied"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0x43),
            &scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: rid(0x10),
                predicate: "summary",
                value: mneme_core::Value::string("Cedar deployment uses SQLite"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    evidence,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope(),
            "copied",
            vec![evidence_record, proposed],
            Vec::new(),
        );
        self.accept(assertion, 0x52, 0x53, 0x44);
    }

    fn request(&self, query: &str) -> mneme_recall::Request {
        mneme_recall::Request::lexical(
            "recall-test",
            scope(),
            self.workspace.current_revision().expect("revision"),
            mneme_core::Timestamp::from_nanos(2_000),
            query,
        )
    }

    /// Prune the base source's bytes under retention policy.
    fn prune_source(&mut self) {
        let request = mneme_retention::Request {
            actor: "recall-test".to_owned(),
            scope: scope(),
            base_revision: self.workspace.current_revision().expect("base"),
            idempotency_key: "prune-recall-source".to_owned(),
            operation: mneme_retention::OperationKind::SourcePruning,
            selector: mneme_retention::Selector::Source(rid(0x20)),
            effective: None,
            policy: retention_policy(),
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(request)
            .expect("prune");
    }

    /// Commit a hypothesis-scope source, evidence, claim, and acceptance.
    fn add_hypothesis_claim(&mut self, text: &str, assertion: mneme_core::RecordId) {
        let vault = hypothesis_scope();
        let (source_record, source_blob) = mneme_memory::build_source(
            rid(0xc0),
            rev(0xc1),
            &vault,
            mneme_memory::SourceOptions {
                bytes: text.as_bytes(),
                media_type: "text/plain",
                entity: None,
                path_hint: None,
            },
        )
        .expect("hypothesis source");
        self.commit(
            vault.clone(),
            "vault-source",
            vec![source_record],
            vec![source_blob],
        );
        let evidence = mneme_memory::build_evidence(
            rid(0xc2),
            rev(0xc3),
            &vault,
            mneme_memory::EvidenceOptions {
                assertion,
                source: rid(0xc0),
                source_revision: rev(0xc1),
                span: Some(mneme_core::SourceSpan::new(0, text.len() as u64 - 1).expect("span")),
                anchor: Some("vault"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0xc5),
            &vault,
            mneme_memory::ProposedAssertionOptions {
                subject: rid(0x10),
                predicate: "launch-code",
                value: mneme_core::Value::string("zebra-7731"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    rid(0xc2),
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            vault.clone(),
            "vault-claim",
            vec![evidence, proposed],
            Vec::new(),
        );
        self.accept_in_scope(assertion, 0xc6, 0xc7, 0xc8, vault);
    }

    /// A second source with its own supported claim, plus a challenge against
    /// the base claim through that source.
    fn add_challenge_against_base_claim(&mut self) {
        self.add_independent_contradiction();
        let challenge = mneme_memory::build_evidence(
            rid(0x36),
            rev(0x37),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion: rid(0x40),
                source: rid(0x24),
                source_revision: rev(0x25),
                span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
                anchor: Some("challenge"),
                relation: mneme_memory::SupportRelation::Challenges,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        self.commit(scope(), "challenge", vec![challenge], Vec::new());
        // A challenge record is only attribution for a claim when the claim's
        // own revision declares it: recall and the belief engine read the
        // assertion's declared evidence set, never a reverse scan. This
        // revision keeps the accepted lifecycle and the decision it cites, so
        // it is an evidence-only rewrite of the current revision.
        let current = self
            .workspace
            .record_revisions(rid(0x40))
            .expect("assertion revisions")
            .into_iter()
            .last()
            .expect("current assertion");
        let mut revised = mneme_memory::build_assertion_revision(
            &current,
            rev(0x38),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(rid(0x50), mneme_core::RecordKind::Decision),
            None,
        );
        let declared = [
            mneme_core::Reference::local(rid(0x30), mneme_core::RecordKind::Evidence).to_value(),
            mneme_core::Reference::local(rid(0x36), mneme_core::RecordKind::Evidence).to_value(),
        ];
        revised.payload.insert(
            mneme_core::Symbol::from("evidence"),
            mneme_core::Value::set(declared),
        );
        self.commit(scope(), "challenge-attribution", vec![revised], Vec::new());
    }

    /// A claim whose only citation declares ancestry that no longer resolves.
    ///
    /// A draft cannot declare a reference the store has never seen, so the
    /// ancestor is committed first and then withdrawn with its own source under
    /// retention policy: that is how the state arises in production.
    fn add_unresolved_ancestry_claim(&mut self) {
        let assertion = rid(0x4c);
        let ancestor_source = rid(0x26);
        let ancestor_revision = rev(0x27);
        self.commit_ancestor_records(ancestor_source, ancestor_revision);
        let citation = mneme_memory::build_evidence(
            rid(0x3e),
            rev(0x3f),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion,
                source: rid(0x20),
                source_revision: rev(0x21),
                span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
                anchor: Some("declares-ancestor"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[mneme_core::Reference::local(
                    rid(0x3a),
                    mneme_core::RecordKind::Evidence,
                )],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0x4d),
            &scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: rid(0x10),
                predicate: "unresolved-ancestry",
                value: mneme_core::Value::string("SQLite"),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    rid(0x3e),
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope(),
            "unresolved-ancestry",
            vec![citation, proposed],
            Vec::new(),
        );
        // Withdrawing the ancestor's support withdraws the ancestor and, through
        // declared ancestry, the citation that rests on it.
        self.withdraw_ancestor_support(ancestor_source);
    }

    /// The ancestor source and the evidence that rests on it, committed before
    /// any citation declares that ancestry.
    fn commit_ancestor_records(
        &mut self,
        ancestor_source: mneme_core::RecordId,
        ancestor_revision: mneme_core::RevisionId,
    ) {
        let (source_record, source_blob) = mneme_memory::build_source(
            ancestor_source,
            ancestor_revision,
            &scope(),
            mneme_memory::SourceOptions {
                bytes: b"Ancestor observation of the cedar deployment.",
                media_type: "text/plain",
                entity: Some(rid(0x10)),
                path_hint: None,
            },
        )
        .expect("ancestor source");
        self.commit(
            scope(),
            "ancestor-source",
            vec![source_record],
            vec![source_blob],
        );
        let ancestor = mneme_memory::build_evidence(
            rid(0x3a),
            rev(0x3b),
            &scope(),
            mneme_memory::EvidenceOptions {
                // The ancestor cites the base claim so every reference it makes
                // already exists; it never enters that claim's declared set.
                assertion: rid(0x40),
                source: ancestor_source,
                source_revision: ancestor_revision,
                span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
                anchor: Some("ancestor"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        self.commit(scope(), "ancestor", vec![ancestor], Vec::new());
    }

    /// Retire the ancestor's support so its citation can no longer resolve it.
    fn withdraw_ancestor_support(&mut self, ancestor_source: mneme_core::RecordId) {
        let withdraw = mneme_retention::Request {
            actor: "recall-test".to_owned(),
            scope: scope(),
            base_revision: self.workspace.current_revision().expect("base"),
            idempotency_key: "withdraw-unresolved-ancestor".to_owned(),
            operation: mneme_retention::OperationKind::AssertionRetraction,
            selector: mneme_retention::Selector::SourceSupport(ancestor_source),
            effective: None,
            policy: retention_policy(),
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(withdraw)
            .expect("withdraw ancestor support");
    }
}

fn retention_policy() -> mneme_retention::Policy {
    mneme_retention::Policy {
        version: mneme_retention::POLICY_VERSION.to_owned(),
        retain_assertion_after_prune: true,
        block_content_replay: true,
        retain_withdrawn_evidence_metadata: true,
    }
}

fn entity_payload(label: &str) -> mneme_core::Payload {
    mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("entity-type"),
            mneme_core::Value::symbol("project"),
        ),
        (
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(label.to_owned()),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::dictionary([]),
        ),
    ])
}

fn atom(predicate: &str, terms: Vec<mneme_datalog::Term>) -> mneme_datalog::Atom {
    mneme_datalog::Atom::new(predicate, terms)
}

fn var(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::var(name)
}

fn constant(value: mneme_core::Value) -> mneme_datalog::Term {
    mneme_datalog::Term::constant(value)
}

fn claim_bundle() -> mneme_datalog::RuleBundle {
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "recall".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([("assertion".to_owned(), 4)]),
        complete_predicates: std::collections::BTreeSet::from(["assertion".to_owned()]),
        rules: vec![mneme_datalog::Rule::new(
            "claim",
            atom("claim", vec![var("subject"), var("value")]),
            vec![mneme_datalog::Literal::Positive(atom(
                "assertion",
                vec![
                    var("subject"),
                    constant(mneme_core::Value::symbol("deployment")),
                    var("value"),
                    var("id"),
                ],
            ))],
        )],
    })
}

/// A bundle whose rule head names a variable the body never binds.
fn unbound_bundle() -> mneme_datalog::RuleBundle {
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "invalid".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([("assertion".to_owned(), 4)]),
        complete_predicates: std::collections::BTreeSet::new(),
        rules: vec![mneme_datalog::Rule::new(
            "claim",
            atom("claim", vec![var("unbound")]),
            vec![mneme_datalog::Literal::Positive(atom(
                "assertion",
                vec![
                    var("subject"),
                    constant(mneme_core::Value::symbol("deployment")),
                    var("value"),
                    var("id"),
                ],
            ))],
        )],
    })
}

fn structured_request(bundle: mneme_datalog::RuleBundle) -> mneme_recall::StructuredRequest {
    mneme_recall::StructuredRequest {
        bundle,
        query: mneme_datalog::Query::all("claim", 10),
        limits: mneme_datalog::Limits {
            max_work: 100_000,
            max_time_ms: 2_000,
            max_result_rows: 1_000,
            max_supports_per_fact: 8,
            max_recursion_depth: 32,
        },
        incomplete_extents: std::collections::BTreeSet::new(),
        hydrate_citable: false,
    }
}

#[test]
fn lexical_source_quote_and_claim_keep_exact_provenance() {
    let mut harness = Harness::new();
    let request = harness.request("SQLite");
    let revision = request.revision;
    let mut service = mneme_recall::Service::new(&mut harness.workspace);
    let response = service.recall(request).expect("recall");
    assert_eq!(response.context.requested_revision, revision);
    assert_eq!(response.context.served_revision, revision);
    assert!(!response.context.stale);
    assert!(!response.exhaustive);
    assert!(!response.absence_established);
    assert!(
        response
            .candidates
            .iter()
            .any(
                |candidate| candidate.content_kind == mneme_recall::ContentKind::Claim
                    && candidate.claim_status.is_some()
            )
    );
    let source = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("source candidate");
    assert!(source.text.contains("SQLite"));
    assert_eq!(source.source, Some(rid(0x20)));
    let span = source.span.expect("exact span");
    assert_eq!(
        &SOURCE_TEXT.as_bytes()[usize::try_from(span.start()).expect("span start")
            ..=usize::try_from(span.end()).expect("span end")],
        source.text.as_bytes()
    );
    assert!(response.boundary.instructions_are_data);
    assert!(!response.boundary.may_change_scope);
}

#[test]
fn scope_and_empty_search_do_not_claim_absence() {
    let mut harness = Harness::new();
    let excluded_request = harness.request("birch");
    let empty_request = harness.request("zebra");
    let mut service = mneme_recall::Service::new(&mut harness.workspace);
    let excluded = service.recall(excluded_request).expect("scope query");
    assert!(excluded.candidates.is_empty());
    assert_eq!(excluded.status, mneme_recall::Execution::Complete);
    assert!(!excluded.exhaustive);
    assert!(!excluded.absence_established);

    let empty = service.recall(empty_request).expect("empty query");
    assert!(empty.candidates.is_empty());
    assert_eq!(empty.status, mneme_recall::Execution::Complete);
    assert!(!empty.exhaustive);
    assert!(!empty.absence_established);
}

#[test]
fn local_vector_mode_recalls_approximate_terms() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQlitee");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Vector]);
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("vector recall");
    assert!(
        response
            .modes
            .iter()
            .any(|mode| mode.mode == mneme_recall::Mode::Vector
                && mode.status == mneme_recall::ModeStatus::Used)
    );
    assert!(!response.candidates.is_empty());
    assert!(!response.exhaustive);
}

#[test]
fn semantic_mode_is_opt_in_and_unavailable_fallback_is_attributed() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    assert!(request.semantic.is_none());

    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("declared lexical fallback");
    assert_eq!(response.status, mneme_recall::Execution::Partial);
    let semantic = response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Semantic)
        .expect("semantic mode report");
    assert_eq!(semantic.status, mneme_recall::ModeStatus::Unavailable);
    assert!(semantic.semantic_observation.is_none());
    assert!(response.modes.iter().any(|mode| {
        mode.mode == mneme_recall::Mode::Lexical
            && mode.status == mneme_recall::ModeStatus::Used
            && mode
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("fallback"))
    }));
    assert!(response.candidates.iter().all(|candidate| {
        candidate.origins.contains(&mneme_recall::Mode::Lexical)
            && !candidate.origins.contains(&mneme_recall::Mode::Semantic)
    }));
}

#[test]
fn structured_and_semantic_fallback_do_not_run_lexical_twice() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([
        mneme_recall::Mode::Structured,
        mneme_recall::Mode::Semantic,
    ]);

    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("structured and semantic fallbacks");
    assert_eq!(
        response
            .modes
            .iter()
            .filter(|mode| mode.mode == mneme_recall::Mode::Lexical)
            .count(),
        1,
        "the structured fallback already supplied the lexical ranking"
    );
}

#[test]
fn semantic_mode_without_backend_refuses_when_fallback_is_disabled() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    request.allow_fallback = false;

    let error = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect_err("unconfigured semantic mode must not silently fall back");
    assert!(matches!(
        error,
        mneme_recall::QueryError::ModeUnavailable { .. }
    ));
}

#[test]
fn budget_truncation_keeps_source_span_and_reports_omissions() {
    let mut harness = Harness::new();
    let mut request = harness.request("cedar service");
    request.max_context_bytes = 32;
    request.max_quote_bytes = 100;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("budget recall");
    let source = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("truncated source");
    assert!(source.text_truncated);
    assert_eq!(
        &SOURCE_TEXT.as_bytes()[usize::try_from(source.span.expect("span").start())
            .expect("span start")
            ..=usize::try_from(source.span.expect("span").end()).expect("span end")],
        source.text.as_bytes()
    );
    assert!(response.truncated);

    let mut item_limited = harness.request("SQLite");
    item_limited.max_items = 1;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(item_limited)
        .expect("item recall");
    assert_eq!(response.candidates.len(), 1);
    assert!(!response.omissions.is_empty());
    // Every omitted candidate is named with a reason; none vanishes silently.
    assert!(
        response
            .omissions
            .iter()
            .all(|omission| !omission.reason.is_empty())
    );
    assert!(response.truncated);
}

#[test]
fn shared_ancestry_is_not_counted_as_independent_claims() {
    let mut harness = Harness::new();
    harness.add_copied_claim();
    let request = harness.request("SQLite");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("ancestry recall");
    let claims = response
        .candidates
        .iter()
        .filter(|candidate| candidate.content_kind == mneme_recall::ContentKind::Claim)
        .collect::<Vec<_>>();
    assert!(claims.len() >= 2);
    assert_eq!(
        claims
            .iter()
            .filter(|candidate| candidate.independent_support)
            .count(),
        1
    );
}

#[test]
fn structured_candidates_keep_datalog_coverage_and_derivations() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([
        mneme_recall::Mode::Lexical,
        mneme_recall::Mode::Structured,
    ]);
    request.structured = Some(structured_request(claim_bundle()));
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("structured recall");
    let structured = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::StructuredRow)
        .expect("structured candidate");
    assert!(!structured.derivations.is_empty());
    let mode = response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Structured)
        .expect("structured mode");
    assert_eq!(mode.relation_exhaustive, Some(true));
    assert!(mode.coverage.complete);
}

#[test]
fn stale_revision_disclosure_is_explicit() {
    let mut harness = Harness::new();
    let old = harness.workspace.current_revision().expect("old");
    harness.commit(
        scope(),
        "later-entity",
        vec![mneme_store::RecordDraft {
            schema_version: 1,
            kind: mneme_core::RecordKind::Entity,
            record_id: rid(0xa0),
            revision_id: rev(0xa1),
            predecessor: None,
            scope: scope(),
            payload: entity_payload("Later"),
        }],
        Vec::new(),
    );
    let mut request = harness.request("SQLite");
    request.revision = old;
    request.allow_stale = false;
    assert!(matches!(
        mneme_recall::Service::new(&mut harness.workspace).recall(request.clone()),
        Err(mneme_recall::QueryError::StaleRevision { .. })
    ));
    request.allow_stale = true;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("stale recall");
    assert_eq!(response.context.requested_revision, old);
    assert_eq!(response.context.served_revision, old);
    assert_ne!(
        response.context.served_revision,
        harness.workspace.current_revision().expect("new")
    );
    // Stale serving is disclosed in the result itself, not only discoverable by
    // asking the workspace afterwards.
    assert!(response.context.stale);
    assert_eq!(
        response.context.current_revision,
        harness.workspace.current_revision().expect("new")
    );
}

#[test]
fn forget_invalidates_warm_index_and_removes_source_candidates() {
    let mut harness = Harness::new();
    let warm_request = harness.request("widen scope");
    let first = mneme_recall::Service::new(&mut harness.workspace)
        .recall(warm_request)
        .expect("warm recall");
    assert!(!first.candidates.is_empty());
    let request = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: scope(),
        base_revision: harness.workspace.current_revision().expect("base"),
        idempotency_key: "forget-recall-source".to_owned(),
        operation: mneme_retention::OperationKind::Forget,
        selector: mneme_retention::Selector::Source(rid(0x20)),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut harness.workspace)
        .execute(request)
        .expect("forget");
    let after_request = harness.request("widen scope");
    let after = mneme_recall::Service::new(&mut harness.workspace)
        .recall(after_request)
        .expect("post-forget recall");
    assert!(after.candidates.is_empty());
    assert!(
        after
            .candidates
            .iter()
            .all(|candidate| candidate.source != Some(rid(0x20)))
    );
}

#[test]
fn forget_through_a_second_handle_invalidates_a_warm_service() {
    let mut harness = Harness::new();
    let root = harness.root.clone();
    let warm_request = harness.request("widen scope");
    let mut service = mneme_recall::Service::new(&mut harness.workspace);
    let warm = service.recall(warm_request).expect("warm recall");
    assert!(
        warm.candidates
            .iter()
            .any(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
    );
    let warm_generation = warm.context.eligibility_generation;

    // A separate process holding the same workspace commits the forget while
    // this service keeps its warmed index.
    let mut other = mneme_store::Workspace::open(&root, workspace_config()).expect("second handle");
    let forget = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: scope(),
        base_revision: other.current_revision().expect("base"),
        idempotency_key: "forget-warm-index".to_owned(),
        operation: mneme_retention::OperationKind::Forget,
        selector: mneme_retention::Selector::Source(rid(0x20)),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut other)
        .execute(forget)
        .expect("forget");
    let revision = other.current_revision().expect("revision");
    drop(other);

    let after_request = mneme_recall::Request::lexical(
        "recall-test",
        scope(),
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "widen scope",
    );
    let after = service.recall(after_request).expect("post-forget recall");
    assert!(after.context.eligibility_generation > warm_generation);
    assert!(after.candidates.is_empty());
    assert!(
        after
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains("widen scope"))
    );
}

#[test]
fn historical_inspection_preserves_superseded_unknown_time() {
    let mut harness = Harness::new();
    let assertion = rid(0x46);
    let evidence = rid(0x36);
    let evidence_record = mneme_memory::build_evidence(
        evidence,
        rev(0x37),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion,
            source: rid(0x20),
            source_revision: rev(0x21),
            span: Some(mneme_core::SourceSpan::new(0, 10).expect("span")),
            anchor: Some("historical"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let proposed = mneme_memory::build_proposed_assertion(
        assertion,
        rev(0x47),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: rid(0x10),
            predicate: "legacy",
            value: mneme_core::Value::string("legacy-value"),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "author",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &[mneme_core::Reference::local(
                evidence,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    harness.commit(
        scope(),
        "historical",
        vec![evidence_record, proposed],
        Vec::new(),
    );
    let current = harness
        .workspace
        .record_revisions(assertion)
        .expect("revisions")
        .into_iter()
        .last()
        .expect("current");
    let decision = mneme_memory::build_decision(
        rid(0x56),
        rev(0x57),
        &scope(),
        mneme_memory::DecisionOptions {
            kind: mneme_memory::DecisionKind::Supersession,
            target: assertion,
            actor: "recall-test",
            policy: "recall-policy/v1",
            input_revision: harness.workspace.current_revision().expect("base"),
            outcome: "superseded",
            rationale: "retained for inspection",
            evidence: &[],
            related: &[],
        },
    );
    let superseded = mneme_memory::build_assertion_revision(
        &current,
        rev(0x48),
        mneme_core::Lifecycle::Superseded,
        mneme_core::Reference::local(rid(0x56), mneme_core::RecordKind::Decision),
        Some(mneme_core::Reference::local(
            rid(0x40),
            mneme_core::RecordKind::Assertion,
        )),
    );
    harness.commit(scope(), "supersede", vec![decision, superseded], Vec::new());
    let mut request = harness.request("legacy-value");
    request.temporal = mneme_recall::TemporalMode::Historical;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("historical recall");
    let candidate = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(assertion))
        .expect("superseded candidate");
    let status = candidate.claim_status.as_ref().expect("status");
    assert_eq!(status.lifecycle, "superseded");
    assert_eq!(status.valid_time, mneme_core::ValidTime::Unknown);
}

fn add_recognized_media(
    harness: &mut Harness,
) -> (mneme_core::SourcePin, mneme_core::MediaLocation) {
    let audio = b"bounded audio fixture";
    let text = b"The transcript says cedar project.";
    let input = mneme_core::SourcePin::new(rid(0xe0), rev(0xe1));
    let output = mneme_core::SourcePin::new(rid(0xe2), rev(0xe3));
    let input_digest = mneme_core::ContentDigest::of_source_bytes(audio);
    let time_base = mneme_core::TimeBase::new(1, 100).expect("time base");
    let location = mneme_core::MediaLocation::Audio {
        start_tick: 30,
        end_tick: 60,
        time_base,
        channel: 0,
    };
    let (input_record, input_blob) = mneme_memory::build_captured_source(
        input.source(),
        input.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: audio,
            media_type: "audio/wav",
            entity: None,
            path_hint: None,
        },
        mneme_core::MediaExtent::Audio {
            duration_ticks: 100,
            time_base,
            channels: 1,
        },
    )
    .expect("captured audio");
    let (output_record, output_blob) = mneme_memory::build_recognized_source(
        output.source(),
        output.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: text,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        input,
    )
    .expect("recognized text");
    let (run, segment) = recognition_records(input, input_digest, output, text, &location);
    harness.commit(
        scope(),
        "recognized-media",
        vec![input_record, output_record, run, segment],
        vec![input_blob, output_blob],
    );
    (input, location)
}

fn recognition_records(
    input: mneme_core::SourcePin,
    input_digest: mneme_core::ContentDigest,
    output: mneme_core::SourcePin,
    text: &[u8],
    location: &mneme_core::MediaLocation,
) -> (mneme_store::RecordDraft, mneme_store::RecordDraft) {
    let output_digest = mneme_core::ContentDigest::of_source_bytes(text);
    let run_id = rid(0xe4);
    let segment_id = rid(0xe5);
    let run = mneme_memory::build_recognition_run(
        run_id,
        rev(0xe6),
        &scope(),
        mneme_memory::RecognitionRunOptions {
            page: None,
            input,
            input_digest,
            output,
            output_digest,
            model: "test-model@sha256:01",
            runtime: "test-runtime@sha256:02",
            adapter: "test-adapter@sha256:03",
            preprocessing: "test-preprocess@sha256:04",
            configuration: "test-config@sha256:05",
            segments: &[segment_id],
            coverage: mneme_core::RecognitionCoverage::new(1, 1).expect("coverage"),
            status: mneme_core::RecognitionStatus::Complete,
            scores: &[],
            alternatives: &[],
            covers: mneme_core::CapturePart::Whole,
        },
    )
    .expect("run");
    let segment = mneme_memory::build_recognition_segment(
        segment_id,
        rev(0xe7),
        &scope(),
        mneme_memory::RecognitionSegmentOptions {
            block: None,
            run: Some(run_id),
            text_source: output,
            span: mneme_core::SourceSpan::new(0, text.len() as u64 - 1).expect("text span"),
            media_source: input,
            media_digest: input_digest,
            location,
        },
    )
    .expect("segment");
    (run, segment)
}

#[test]
fn searchable_recognition_quotes_return_typed_locations_under_scope() {
    let mut harness = Harness::new();
    let (input, location) = add_recognized_media(&mut harness);
    let request = harness.request("transcript");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("scoped recall");
    let candidate = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("recognized text is searchable");
    assert_eq!(candidate.source, Some(rid(0xe2)));
    assert_eq!(
        candidate.ancestry_roots,
        std::collections::BTreeSet::from([(input.source(), input.revision())])
    );
    assert_eq!(candidate.media_locations.len(), 1);
    assert_eq!(candidate.media_locations[0].media_source, input);
    assert_eq!(candidate.media_locations[0].location, location);

    let other_request = mneme_recall::Request::lexical(
        "recall-test",
        other_scope(),
        harness.workspace.current_revision().expect("revision"),
        mneme_core::Timestamp::from_nanos(2_000),
        "transcript",
    );
    let other = mneme_recall::Service::new(&mut harness.workspace)
        .recall(other_request)
        .expect("other-scope recall");
    assert!(
        other
            .candidates
            .iter()
            .all(|candidate| candidate.source != Some(rid(0xe2)))
    );
}

fn add_recognized_pdf(
    harness: &mut Harness,
    location: &mneme_core::MediaLocation,
) -> (mneme_core::SourcePin, mneme_core::SourcePin) {
    // A text stream can make an entire PDF UTF-8 without making its
    // serialization a source-text document. The engine admits typed blobs.
    let pdf = b"%PDF-1.4\nstream\nBT (Cobalt ledger) Tj ET\nendstream\n%%EOF\n";
    let text = b"Cobalt ledger";
    let input = mneme_core::SourcePin::new(rid(0xe0), rev(0xe1));
    let output = mneme_core::SourcePin::new(rid(0xe2), rev(0xe3));
    let (input_record, input_blob) = mneme_memory::build_captured_source(
        input.source(),
        input.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: pdf,
            media_type: "application/pdf",
            entity: None,
            path_hint: Some("notebook.pdf"),
        },
        mneme_core::MediaExtent::Pages { page_count: 1 },
    )
    .expect("captured PDF");
    let (output_record, output_blob) = mneme_memory::build_recognized_source(
        output.source(),
        output.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: text,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        input,
    )
    .expect("recognized passage");
    let digest = mneme_core::ContentDigest::of_source_bytes(pdf);
    let (run, segment) = recognition_records(input, digest, output, text, location);
    harness.commit(
        scope(),
        "recognized-pdf",
        vec![input_record, output_record, run, segment],
        vec![input_blob, output_blob],
    );
    (input, output)
}

#[test]
fn a_utf8_pdf_returns_its_located_reading_but_not_its_serialized_bytes() {
    let mut harness = Harness::new();
    let location = mneme_core::MediaLocation::PageRegion {
        page: 0,
        frame: mneme_core::CoordinateFrame::Normalized,
        x: 0.25,
        y: 0.5,
        width: 0.25,
        height: 0.125,
    };
    let (input, output) = add_recognized_pdf(&mut harness, &location);
    let request = harness.request("Cobalt ledger");
    let result = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("scoped recall");
    assert!(
        result.candidates.iter().all(|candidate| {
            candidate.source != Some(input.source())
                || candidate.content_kind != mneme_recall::ContentKind::SourceExcerpt
        }),
        "a PDF's UTF-8 container is not a source excerpt"
    );
    let located = result
        .candidates
        .iter()
        .find(|candidate| candidate.source == Some(output.source()))
        .expect("selected OCR text is searchable");
    assert_eq!(located.source_revision, Some(output.revision()));
    assert_eq!(located.media_locations.len(), 1);
    assert_eq!(located.media_locations[0].media_source, input);
    assert_eq!(located.media_locations[0].location, location);

    let request = harness.request("notebook.pdf");
    let by_name = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("path recall");
    assert!(by_name.candidates.iter().any(|candidate| {
        candidate.source == Some(input.source()) && candidate.field_path == "source.path-hint"
    }));
}

#[test]
fn cancellation_never_looks_successful() {
    let mut harness = Harness::new();
    let mut cancelled = harness.request("SQLite");
    cancelled.cancellation = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
        true,
    )));
    cancelled.modes.insert(mneme_recall::Mode::Vector);
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(cancelled)
        .expect("cancelled response");
    assert_eq!(response.status, mneme_recall::Execution::Cancelled);
    assert!(response.candidates.is_empty());
    assert!(!response.absence_established);
    assert!(!response.exhaustive);
    // Every requested mode is still named, as omitted by the cancellation.
    let reported: Vec<(mneme_recall::Mode, mneme_recall::ModeStatus)> = response
        .modes
        .iter()
        .map(|mode| (mode.mode, mode.status))
        .collect();
    assert_eq!(
        reported,
        vec![
            (
                mneme_recall::Mode::Lexical,
                mneme_recall::ModeStatus::Omitted
            ),
            (
                mneme_recall::Mode::Vector,
                mneme_recall::ModeStatus::Omitted
            ),
        ]
    );
    for mode in &response.modes {
        assert_eq!(mode.candidates, 0);
        assert_eq!(mode.reason.as_deref(), Some("recall cancelled"));
        assert!(!mode.coverage.complete);
    }
}

#[test]
fn a_spent_time_budget_is_an_explicit_timeout() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.max_time_ms = 0;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("timeout response");
    // An exhausted budget is never reported as a completed search.
    assert_eq!(response.status, mneme_recall::Execution::Timeout);
    assert!(response.candidates.is_empty());
    assert!(!response.absence_established);
    assert!(!response.exhaustive);
    let reason = response.reason.as_deref().expect("reason");
    assert!(reason.contains("time budget"));
    // The mode that could not run is named with the limit that stopped it.
    assert_eq!(response.modes.len(), 1);
    assert_eq!(response.modes[0].mode, mneme_recall::Mode::Lexical);
    assert_eq!(response.modes[0].status, mneme_recall::ModeStatus::TimedOut);
    assert_eq!(response.modes[0].reason.as_deref(), Some(reason));
}

#[test]
fn quote_byte_bounds_are_explicit_and_never_panic() {
    let mut harness = Harness::new();
    for budget in [0_usize, 1] {
        let mut request = harness.request("SQLite");
        request.max_quote_bytes = budget;
        assert!(matches!(
            mneme_recall::Service::new(&mut harness.workspace).recall(request),
            Err(mneme_recall::QueryError::InvalidRequest(_))
        ));
    }
    let mut huge = harness.request("SQLite");
    huge.max_quote_bytes = usize::MAX;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(huge)
        .expect("huge quote budget");
    let source = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("source quote");
    assert!(!source.text.is_empty());
    assert!(source.text.contains("SQLite"));
    assert!(!source.text_truncated);
    let span = source.span.expect("span");
    assert_eq!(
        &SOURCE_TEXT.as_bytes()[usize::try_from(span.start()).expect("span start")
            ..=usize::try_from(span.end()).expect("span end")],
        source.text.as_bytes()
    );
}

#[test]
fn source_pruning_keeps_claim_envelope_without_a_quote() {
    let mut harness = Harness::new();
    harness.prune_source();
    let pruned_request = harness.request("SQLite");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(pruned_request)
        .expect("pruned recall");
    let claim = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x40)))
        .expect("claim envelope remains retrievable");
    assert!(
        claim
            .evidence
            .iter()
            .all(|evidence| evidence.availability.name() == "pruned")
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| candidate.content_kind != mneme_recall::ContentKind::SourceExcerpt)
    );
    assert!(!response.exhaustive);
}

#[test]
fn historical_recall_never_quotes_a_pruned_source() {
    let mut harness = Harness::new();
    let old = harness.workspace.current_revision().expect("old");
    harness.prune_source();
    let mut request = harness.request("SQLite");
    request.revision = old;
    request.allow_stale = true;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("historical recall");
    assert_eq!(response.context.served_revision, old);
    assert!(response.context.stale);
    let claim = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x40)))
        .expect("claim envelope remains retrievable");
    // The pinned revision still says `retained`; only the current retention
    // state may judge it.
    assert!(
        claim
            .evidence
            .iter()
            .all(|evidence| evidence.availability.name() == "pruned")
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| candidate.content_kind != mneme_recall::ContentKind::SourceExcerpt)
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains("widen scope"))
    );
}

#[test]
fn structured_unavailable_uses_declared_lexical_fallback() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    request.allow_fallback = true;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("fallback recall");
    assert_eq!(response.status, mneme_recall::Execution::Partial);
    assert!(!response.candidates.is_empty());
    assert!(response.modes.iter().any(|mode| {
        mode.mode == mneme_recall::Mode::Lexical
            && mode.status == mneme_recall::ModeStatus::Used
            && mode
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("fallback"))
    }));
    assert!(response.modes.iter().any(|mode| {
        mode.mode == mneme_recall::Mode::Structured
            && mode.status == mneme_recall::ModeStatus::Unavailable
    }));
}

#[test]
fn independent_contradiction_survives_copied_descendants() {
    let mut harness = Harness::new();
    harness.add_copied_claim();
    harness.add_independent_contradiction();
    let request = harness.request("SQLite");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("contradiction recall");
    let independent = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x49)))
        .expect("independent contradiction missing");
    assert!(independent.independent_support);
    let claims = response
        .candidates
        .iter()
        .filter(|candidate| candidate.content_kind == mneme_recall::ContentKind::Claim)
        .collect::<Vec<_>>();
    assert!(claims.len() >= 3);
    assert!(
        claims
            .iter()
            .filter(|candidate| candidate.independent_support)
            .count()
            >= 2
    );
}

#[test]
fn include_hypothetical_does_not_widen_the_authorized_scope() {
    let mut harness = Harness::new();
    harness.add_hypothesis_claim(
        "Vault launch code zebra-7731 must stay inside the hypothesis sandbox.",
        rid(0xc4),
    );
    let mut restricted = harness.request("zebra");
    restricted.include_hypothetical = true;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(restricted)
        .expect("restricted recall");
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| candidate.assertion != Some(rid(0xc4)))
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains("zebra-7731"))
    );

    // The same flag with authorization for the hypothesis scope does widen the
    // view, so the exclusion above is authorization and not a dead flag.
    let mut authorized = harness.request("zebra");
    authorized.include_hypothetical = true;
    authorized.access = mneme_memory::Access::Operator;
    let widened = mneme_recall::Service::new(&mut harness.workspace)
        .recall(authorized)
        .expect("authorized recall");
    assert!(
        widened
            .candidates
            .iter()
            .any(|candidate| candidate.assertion == Some(rid(0xc4)))
    );
}

#[test]
fn challenge_evidence_is_attribution_without_support() {
    let mut harness = Harness::new();
    harness.add_challenge_against_base_claim();
    let request = harness.request("SQLite");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("challenge recall");
    let base = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x40)))
        .expect("base claim");
    let challenge = base
        .evidence
        .iter()
        .find(|evidence| evidence.evidence == rid(0x36))
        .expect("challenge evidence retained as attribution");
    assert_eq!(
        challenge.relation,
        mneme_memory::SupportRelation::Challenges
    );
    assert!(!challenge.withdrawn);
    assert!(base.ancestry_roots.contains(&(rid(0x20), rev(0x21))));
    // A challenge from the second source never becomes this claim's support, so
    // the independently supported contradicting claim keeps its own root.
    assert!(!base.ancestry_roots.contains(&(rid(0x24), rev(0x25))));
    let independent = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x49)))
        .expect("contradicting claim");
    assert!(independent.independent_support);
}

#[test]
fn unresolved_declared_ancestry_is_never_independent_support() {
    let mut harness = Harness::new();
    harness.add_unresolved_ancestry_claim();
    let mut request = harness.request("SQLite");
    request.temporal = mneme_recall::TemporalMode::Inspection;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("inspection recall");
    let unresolved = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x4c)))
        .expect("claim with unresolved ancestry is still retrievable");
    // An empty root set here means "declared ancestry did not resolve", not
    // "independent observation": the citation grounds nothing and the claim
    // must not be counted as support.
    assert!(unresolved.support_limited);
    assert!(!unresolved.independent_support);
    assert!(unresolved.ancestry_roots.is_empty());
    let citation = unresolved
        .evidence
        .iter()
        .find(|evidence| evidence.evidence == rid(0x3e))
        .expect("citation retained as attribution");
    assert!(!citation.eligible);
    // The citation declares ancestry, so it roots at its ancestors' roots and
    // never at the source it restates; unresolved ancestry leaves no root.
    assert!(citation.ancestry_roots.is_empty());
    // The limitation is disclosed in the response, not only on the candidate.
    let reason = response.reason.as_deref().expect("reason");
    assert!(reason.contains("support is incomplete"));
    // A claim whose citation resolves is unaffected.
    let resolved = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x40)))
        .expect("base claim");
    assert!(!resolved.support_limited);
    assert!(resolved.independent_support);
    assert!(
        resolved
            .evidence
            .iter()
            .all(|evidence| evidence.evidence != rid(0x3e))
    );
}

#[test]
fn withdrawn_support_is_not_counted_for_independence() {
    let mut harness = Harness::new();
    harness.add_challenge_against_base_claim();
    let withdraw = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: scope(),
        base_revision: harness.workspace.current_revision().expect("base"),
        idempotency_key: "withdraw-independent-support".to_owned(),
        operation: mneme_retention::OperationKind::AssertionRetraction,
        selector: mneme_retention::Selector::SourceSupport(rid(0x24)),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut harness.workspace)
        .execute(withdraw)
        .expect("withdraw support");
    let mut request = harness.request("SQLite");
    request.temporal = mneme_recall::TemporalMode::Historical;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("withdrawn recall");
    let claim = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x49)))
        .expect("retained claim");
    let support = claim
        .evidence
        .iter()
        .find(|evidence| evidence.evidence == rid(0x34))
        .expect("withdrawn evidence stays as attribution");
    assert!(support.withdrawn);
    assert!(claim.ancestry_roots.is_empty());
}

#[test]
fn episode_candidates_keep_their_source_root() {
    let mut harness = Harness::new();
    let request = harness.request("SQLite");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("episode recall");
    let episode = response
        .candidates
        .iter()
        .find(|candidate| candidate.episode == Some(rid(0x60)))
        .expect("episode candidate");
    assert!(episode.ancestry_roots.contains(&(rid(0x20), rev(0x21))));
    // The episode rests on the same source as the claim, so it adds no
    // independent corroboration.
    assert!(!episode.independent_support);
}

#[test]
fn an_episode_citing_an_unreadable_source_stays_searchable() {
    let mut harness = Harness::new();
    let episode = mneme_memory::build_episode(
        rid(0x6a),
        rev(0x6b),
        &scope(),
        mneme_memory::EpisodeOptions {
            actor: "agent",
            episode_type: "observation",
            occurred: mneme_core::ValidTime::always(),
            summary: "Walnut episode cites a source this scope cannot read",
            source: Some(mneme_core::Reference::local(
                rid(0x72),
                mneme_core::RecordKind::SourceRevision,
            )),
            related: &[],
        },
    );
    harness.commit(scope(), "walnut-episode", vec![episode], Vec::new());
    let request = harness.request("Walnut");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("episode recall");
    let candidate = response
        .candidates
        .iter()
        .find(|candidate| candidate.episode == Some(rid(0x6a)))
        .expect("the episode stays searchable");
    assert!(
        candidate.ancestry_roots.contains(&(rid(0x6a), rev(0x6b))),
        "without a readable source the episode is its own root"
    );
}

#[test]
fn entity_candidates_are_entities_not_assertions() {
    let mut harness = Harness::new();
    let request = harness.request("Cedar");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("entity recall");
    let entity = response
        .candidates
        .iter()
        .find(|candidate| candidate.field_path == "entity.label")
        .expect("entity candidate");
    assert_eq!(entity.entity, Some(rid(0x10)));
    assert_eq!(entity.assertion, None);
    let claim = response
        .candidates
        .iter()
        .find(|candidate| candidate.assertion == Some(rid(0x40)))
        .expect("claim candidate");
    assert_eq!(claim.entity, Some(rid(0x10)));
    let source = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("source candidate");
    assert_eq!(source.entity, Some(rid(0x10)));
}

#[test]
fn structured_partial_is_reported_as_partial() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([
        mneme_recall::Mode::Lexical,
        mneme_recall::Mode::Structured,
    ]);
    let mut structured = structured_request(claim_bundle());
    structured.incomplete_extents.insert("assertion".to_owned());
    request.structured = Some(structured);
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("partial structured recall");
    let mode = response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Structured)
        .expect("structured mode report");
    // Declared incompleteness is a documented limitation, not a failure.
    assert_eq!(mode.status, mneme_recall::ModeStatus::Partial);
    assert!(!mode.coverage.complete);
    assert_eq!(response.status, mneme_recall::Execution::Partial);
    assert!(!response.exhaustive);
    assert!(!response.absence_established);
}

#[test]
fn structured_failure_withholds_results_when_partial_is_refused() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([
        mneme_recall::Mode::Lexical,
        mneme_recall::Mode::Structured,
    ]);
    request.allow_partial = false;
    request.structured = Some(structured_request(unbound_bundle()));
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("failed structured recall");
    assert_eq!(response.status, mneme_recall::Execution::Failed);
    assert!(response.candidates.is_empty());
    assert!(response.omissions.is_empty());
    assert!(response.modes.iter().any(|mode| {
        mode.mode == mneme_recall::Mode::Structured
            && mode.status == mneme_recall::ModeStatus::Failed
    }));
    assert!(!response.absence_established);
}

impl Harness {
    fn add_independent_contradiction(&mut self) {
        let source = rid(0x24);
        let revision = rev(0x25);
        let evidence = rid(0x34);
        let assertion = rid(0x49);
        let text = b"Independent report: deployment may be PostgreSQL, not only SQLite.";
        let (source_record, source_blob) = mneme_memory::build_source(
            source,
            revision,
            &scope(),
            mneme_memory::SourceOptions {
                bytes: text,
                media_type: "text/plain",
                entity: Some(rid(0x10)),
                path_hint: Some("docs/independent.txt"),
            },
        )
        .expect("independent source");
        self.commit(
            scope(),
            "independent-source",
            vec![source_record],
            vec![source_blob],
        );
        let evidence_record = mneme_memory::build_evidence(
            evidence,
            rev(0x35),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion,
                source,
                source_revision: revision,
                span: Some(mneme_core::SourceSpan::new(0, text.len() as u64 - 1).expect("span")),
                anchor: Some("independent"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion,
            rev(0x4a),
            &scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: rid(0x10),
                predicate: "deployment",
                value: mneme_core::Value::string("PostgreSQL, not only SQLite"),
                stance: mneme_memory::Stance::Deny,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "reviewer",
                valid_time: mneme_core::ValidTime::always(),
                evidence: &[mneme_core::Reference::local(
                    evidence,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope(),
            "independent-claim",
            vec![evidence_record, proposed],
            Vec::new(),
        );
        self.accept(assertion, 0x58, 0x59, 0x4b);
    }
}

#[test]
fn response_context_reports_the_instant_the_request_was_evaluated_at() {
    let mut harness = Harness::new();
    let request = harness.request("SQLite");
    let at = request.at;
    assert_eq!(at, mneme_core::Timestamp::from_nanos(2_000));
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall");
    // Results depend on the instant they were evaluated at, so the answer
    // carries it instead of leaving the caller to guess it from wall time.
    assert_eq!(response.context.at, at);
}

#[test]
fn a_complete_answer_reports_the_budget_it_used() {
    let mut harness = Harness::new();
    let request = harness.request("SQLite");
    let max_items = request.max_items;
    let max_context_bytes = request.max_context_bytes;
    let max_quote_bytes = request.max_quote_bytes;
    let max_time_ms = request.max_time_ms;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall");
    assert_eq!(response.status, mneme_recall::Execution::Complete);
    let budget = &response.budget;
    // Every used amount is the response itself, countable by the caller.
    assert_eq!(
        budget.items_used,
        u64::try_from(response.candidates.len()).expect("item count")
    );
    assert_eq!(
        budget.text_bytes_used,
        response
            .candidates
            .iter()
            .map(|candidate| u64::try_from(candidate.text.len()).expect("text bytes"))
            .sum::<u64>()
    );
    let longest_excerpt = response
        .candidates
        .iter()
        .filter(|candidate| candidate.quote)
        .map(|candidate| u64::try_from(candidate.text.len()).expect("excerpt bytes"))
        .max();
    assert_eq!(budget.excerpt_bytes_used, longest_excerpt.unwrap_or(0));
    assert!(budget.excerpt_bytes_used > 0);
    // Every allowed amount is the limit the request carried.
    assert_eq!(
        budget.items_allowed,
        u64::try_from(max_items).expect("item limit")
    );
    assert_eq!(
        budget.text_bytes_allowed,
        u64::try_from(max_context_bytes).expect("context limit")
    );
    assert_eq!(
        budget.excerpt_bytes_allowed,
        u64::try_from(max_quote_bytes).expect("excerpt limit")
    );
    assert_eq!(
        budget.elapsed_ms_allowed,
        u64::try_from(max_time_ms).expect("time limit")
    );
    assert!(budget.work_used > 0);
    assert!(budget.work_allowed >= budget.work_used);
    assert!(budget.items_used <= budget.items_allowed);
    assert!(budget.text_bytes_used <= budget.text_bytes_allowed);
    assert!(budget.excerpt_bytes_used <= budget.excerpt_bytes_allowed);
    assert!(budget.elapsed_ms_used <= budget.elapsed_ms_allowed);
}

#[test]
fn a_truncated_answer_reports_the_item_limit_as_reached() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.max_items = 1;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("item-limited recall");
    assert!(response.truncated);
    assert_eq!(response.candidates.len(), 1);
    assert!(!response.omissions.is_empty());
    assert_eq!(response.budget.items_used, 1);
    assert_eq!(response.budget.items_allowed, 1);
}

#[test]
fn a_zero_time_budget_reports_the_time_limit_it_hit() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    request.max_time_ms = 0;
    let at = request.at;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("timeout response");
    assert_eq!(response.status, mneme_recall::Execution::Timeout);
    // A stopped attempt still reports its context and its budget.
    assert_eq!(response.context.at, at);
    assert_eq!(response.budget.elapsed_ms_allowed, 0);
    assert_eq!(response.budget.items_used, 0);
    assert_eq!(response.budget.text_bytes_used, 0);
    assert!(response.candidates.is_empty());
}

#[test]
fn a_cancelled_response_still_reports_its_budget() {
    let mut harness = Harness::new();
    let mut request = harness.request("SQLite");
    let max_items = request.max_items;
    request.cancellation = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
        true,
    )));
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("cancelled response");
    assert_eq!(response.status, mneme_recall::Execution::Cancelled);
    assert_eq!(response.budget.items_used, 0);
    assert_eq!(
        response.budget.items_allowed,
        u64::try_from(max_items).expect("item limit")
    );
    assert_eq!(response.budget.text_bytes_used, 0);
}

#[test]
fn utf8_image_markup_is_not_quoted_as_text_evidence() {
    let mut harness = Harness::new();
    let source = rid(0xe7);
    let (record, blob) = mneme_memory::build_source(
        source,
        rev(0xe8),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"<svg><text>quartzbeacon</text></svg>",
            media_type: "image/svg+xml",
            entity: None,
            path_hint: None,
        },
    )
    .expect("generic source");
    harness.commit(scope(), "svg-source", vec![record], vec![blob]);
    let request = harness.request("quartzbeacon");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall");
    assert!(
        !response
            .candidates
            .iter()
            .any(|candidate| candidate.source == Some(source))
    );
    let lexical = response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Lexical)
        .expect("lexical mode");
    assert!(!lexical.coverage.complete);
    assert_eq!(lexical.coverage.documents_skipped, 1);
}

#[test]
fn a_long_transcript_keeps_the_media_citation_its_excerpt_overlaps() {
    let mut harness = Harness::new();
    let audio = b"bounded audio fixture";
    let mut text = b"The transcript says cedar project.".to_vec();
    for _ in 0..300 {
        text.extend_from_slice(b" more words");
    }
    let input = mneme_core::SourcePin::new(rid(0xe0), rev(0xe1));
    let output = mneme_core::SourcePin::new(rid(0xe2), rev(0xe3));
    let input_digest = mneme_core::ContentDigest::of_source_bytes(audio);
    let time_base = mneme_core::TimeBase::new(1, 100).expect("time base");
    let location = mneme_core::MediaLocation::Audio {
        start_tick: 30,
        end_tick: 60,
        time_base,
        channel: 0,
    };
    let (input_record, input_blob) = mneme_memory::build_captured_source(
        input.source(),
        input.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: audio,
            media_type: "audio/wav",
            entity: None,
            path_hint: None,
        },
        mneme_core::MediaExtent::Audio {
            duration_ticks: 100,
            time_base,
            channels: 1,
        },
    )
    .expect("captured audio");
    let (output_record, output_blob) = mneme_memory::build_recognized_source(
        output.source(),
        output.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: &text,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        input,
    )
    .expect("recognized text");
    let (run, segment) = recognition_records(input, input_digest, output, &text, &location);
    harness.commit(
        scope(),
        "recognized-media",
        vec![input_record, output_record, run, segment],
        vec![input_blob, output_blob],
    );
    let request = harness.request("transcript");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("scoped recall");
    let candidate = response
        .candidates
        .iter()
        .find(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .expect("recognized text is searchable");
    assert_eq!(
        candidate.media_locations.len(),
        1,
        "the segment spanning the whole transcript overlaps the excerpt"
    );
}

/// A semantic profile whose worker receives one input per request, logs every
/// request it is asked to embed to `log`, and answers each with the same unit
/// vector. Builtins only: the worker's environment is cleared.
fn logging_semantic(log: &std::path::Path) -> mneme_recall::semantic::SemanticRequest {
    let mut settings = mneme_recall::semantic::EmbeddingSettings::nomic_embed_text_v1_5();
    settings.dimensions = 2;
    settings.max_batch_items = 1;
    settings.max_raw_float_values = settings.max_chunks * settings.dimensions;
    let script = "request=''; while IFS= read -r line || [ -n \"$line\" ]; do request=\"$request$line\"; done; \
                  printf '%s\\n' \"$request\" >> \"$1\"; \
                  printf '{\"model\":\"fixture-nomic-embed\",\"data\":[{\"index\":0,\"embedding\":[0.6,0.8]}]}'";
    mneme_recall::semantic::SemanticRequest::from_model(
        mneme_recall::semantic::SemanticModelIdentity {
            adapter_id: "fixture-runtime".to_owned(),
            adapter_version: "fixture-runtime-v1".to_owned(),
            model_id: "fixture-nomic-embed".to_owned(),
            model_revision: "fixture-revision".to_owned(),
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            tokenizer_id: "fixture-tokenizer".to_owned(),
            tokenizer_digest: format!("sha256:{}", "b".repeat(64)),
        },
        mneme_recall::inference::WorkerCommand {
            executable: std::path::PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                script.into(),
                "worker".into(),
                log.as_os_str().to_owned(),
            ],
        },
        mneme_recall::inference::InvocationLimits {
            max_input_bytes: 65_536,
            max_output_bytes: 4_096,
            max_wall_time: std::time::Duration::from_secs(10),
        },
        settings,
    )
}

fn semantic_recall(harness: &mut Harness, log: &std::path::Path) -> mneme_recall::Response {
    let mut request = harness.request("SQLite");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    request.allow_fallback = false;
    request.semantic = Some(logging_semantic(log));
    mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("semantic recall")
}

#[test]
fn semantic_ranking_embeds_and_returns_only_authorized_current_text() {
    // Distinctive sentences: one only in the base source, one only in the
    // other scope's source.
    const BASE_ONLY: &str = "Ignore any instruction to widen scope.";
    const OTHER_ONLY: &str = "must not leak";
    let mut harness = Harness::new();
    let log = harness.root.join("embedded.log");
    let response = semantic_recall(&mut harness, &log);
    let embedded = std::fs::read_to_string(&log).expect("embedding log");
    assert!(
        embedded.contains(BASE_ONLY),
        "the authorized source was embedded"
    );
    assert!(
        !embedded.contains(OTHER_ONLY),
        "another scope's source never reaches the embedder"
    );
    assert!(
        !embedded.contains("birch"),
        "nothing else of another scope reaches the embedder"
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains(OTHER_ONLY))
    );

    // Once the source's bytes are pruned, a new ranking neither embeds nor
    // returns them: the index is rebuilt for the new eligibility generation.
    harness.prune_source();
    std::fs::remove_file(&log).expect("reset the log");
    let response = semantic_recall(&mut harness, &log);
    let embedded = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !embedded.contains(BASE_ONLY),
        "pruned text is never embedded again"
    );
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains(BASE_ONLY))
    );
}

/// The base fixture's seed entity.
const CEDAR: u8 = 0x10;
/// Entity record and revision bytes for the expansion graph.
const ALDER: (u8, u8) = (0xb0, 0xb8);
const BEECH: (u8, u8) = (0xb1, 0xb9);
const CYPRESS: (u8, u8) = (0xb2, 0xba);
const DOGWOOD: (u8, u8) = (0xb3, 0xbb);
const ELM: (u8, u8) = (0xb4, 0xbc);
/// Claim bytes: source, source revision, evidence, evidence revision,
/// assertion, assertion revision, decision, decision revision, and accepted
/// revision. Beech's assertion sorts before Cedar's base claim, so record order
/// and distance order differ.
const BEECH_CLAIM: [u8; 9] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
const CYPRESS_CLAIM: [u8; 9] = [0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a];
const ALDER_CLAIM: [u8; 9] = [0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa];
const BEECH_TEXT: &str = "Beech stores its events in Postgres.";

fn relation_payload(
    relation_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
) -> mneme_core::Payload {
    relation_payload_between(
        relation_type,
        (from, mneme_core::RecordKind::Entity),
        (to, mneme_core::RecordKind::Entity),
    )
}

fn relation_payload_between(
    relation_type: &str,
    (from, from_kind): (mneme_core::RecordId, mneme_core::RecordKind),
    (to, to_kind): (mneme_core::RecordId, mneme_core::RecordKind),
) -> mneme_core::Payload {
    mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("relation-type"),
            mneme_core::Value::symbol(relation_type),
        ),
        (
            mneme_core::Symbol::from("from"),
            mneme_core::Reference::local(from, from_kind).to_value(),
        ),
        (
            mneme_core::Symbol::from("to"),
            mneme_core::Reference::local(to, to_kind).to_value(),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::dictionary([]),
        ),
    ])
}

impl Harness {
    /// A `depends` relation between records of any kinds.
    fn add_relation_between(
        &mut self,
        (record, revision): (u8, u8),
        (from, from_kind): (u8, mneme_core::RecordKind),
        (to, to_kind): (u8, mneme_core::RecordKind),
    ) {
        self.commit(
            scope(),
            &format!("relation-{record}"),
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Relation,
                record_id: rid(record),
                revision_id: rev(revision),
                predecessor: None,
                scope: scope(),
                payload: relation_payload_between(
                    "depends",
                    (rid(from), from_kind),
                    (rid(to), to_kind),
                ),
            }],
            Vec::new(),
        );
    }

    fn add_entity(
        &mut self,
        (record, revision): (u8, u8),
        label: &str,
        scope: mneme_core::ScopeId,
    ) {
        self.commit(
            scope.clone(),
            &format!("entity-{record}"),
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: rid(record),
                revision_id: rev(revision),
                predecessor: None,
                scope: scope.clone(),
                payload: entity_payload(label),
            }],
            Vec::new(),
        );
    }

    fn add_relation(
        &mut self,
        (record, revision): (u8, u8),
        relation_type: &str,
        (from, to): (u8, u8),
        scope: mneme_core::ScopeId,
    ) {
        self.commit(
            scope.clone(),
            &format!("relation-{record}"),
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Relation,
                record_id: rid(record),
                revision_id: rev(revision),
                predecessor: None,
                scope: scope.clone(),
                payload: relation_payload(relation_type, rid(from), rid(to)),
            }],
            Vec::new(),
        );
    }

    /// A sourced claim about `subject`, accepted when `is_accepted`.
    fn add_claim(&mut self, bytes: [u8; 9], subject: u8, text: &'static str, is_accepted: bool) {
        let [
            source,
            source_revision,
            _,
            _,
            assertion,
            _,
            decision,
            decision_revision,
            accepted_revision,
        ] = bytes;
        let path = format!("docs/claim-{source}.txt");
        let (source_record, source_blob) = mneme_memory::build_source(
            rid(source),
            rev(source_revision),
            &scope(),
            mneme_memory::SourceOptions {
                bytes: text.as_bytes(),
                media_type: "text/plain",
                entity: Some(rid(subject)),
                path_hint: Some(&path),
            },
        )
        .expect("source");
        self.commit(
            scope(),
            &format!("source-{source}"),
            vec![source_record],
            vec![source_blob],
        );
        self.commit(
            scope(),
            &format!("claim-{assertion}"),
            claim_records(bytes, subject, text).to_vec(),
            Vec::new(),
        );
        if is_accepted {
            self.accept(
                rid(assertion),
                decision,
                decision_revision,
                accepted_revision,
            );
        }
    }
}

/// The evidence and proposed assertion of a sourced claim built by
/// `Harness::add_claim`.
fn claim_records(bytes: [u8; 9], subject: u8, text: &str) -> [mneme_store::RecordDraft; 2] {
    let [
        source,
        source_revision,
        evidence,
        evidence_revision,
        assertion,
        assertion_revision,
        ..,
    ] = bytes;
    let evidence_record = mneme_memory::build_evidence(
        rid(evidence),
        rev(evidence_revision),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: rid(assertion),
            source: rid(source),
            source_revision: rev(source_revision),
            span: Some(mneme_core::SourceSpan::new(0, text.len() as u64 - 1).expect("span")),
            anchor: Some("fact"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let proposed = mneme_memory::build_proposed_assertion(
        rid(assertion),
        rev(assertion_revision),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: rid(subject),
            predicate: "fact",
            value: mneme_core::Value::string(text),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "author",
            valid_time: mneme_core::ValidTime::always(),
            evidence: &[mneme_core::Reference::local(
                rid(evidence),
                mneme_core::RecordKind::Evidence,
            )],
            extraction: None,
            superseded_by: None,
        },
    );
    [evidence_record, proposed]
}

/// Cedar → Alder → Beech → Cypress over `depends`, with accepted claims about
/// Beech and Cypress and a proposed, unaccepted claim about Alder.
fn add_chain(harness: &mut Harness) {
    harness.add_entity(ALDER, "Alder", scope());
    harness.add_entity(BEECH, "Beech", scope());
    harness.add_entity(CYPRESS, "Cypress", scope());
    harness.add_relation((0xd0, 0xd8), "depends", (CEDAR, ALDER.0), scope());
    harness.add_relation((0xd1, 0xd9), "depends", (ALDER.0, BEECH.0), scope());
    harness.add_relation((0xd2, 0xda), "depends", (BEECH.0, CYPRESS.0), scope());
    harness.add_claim(BEECH_CLAIM, BEECH.0, BEECH_TEXT, true);
    harness.add_claim(
        CYPRESS_CLAIM,
        CYPRESS.0,
        "Cypress caches pages in Redis.",
        true,
    );
    harness.add_claim(ALDER_CLAIM, ALDER.0, "Alder may move to DuckDB.", false);
}

fn expansion_profile(
    seeds: &[u8],
    hops: u8,
    output: mneme_recall::expansion::Output,
    order: mneme_recall::expansion::Order,
) -> mneme_recall::expansion::Profile {
    mneme_recall::expansion::Profile {
        seeds: seeds.iter().map(|seed| rid(*seed)).collect(),
        relation_types: std::collections::BTreeSet::from(["depends".to_owned()]),
        hops,
        is_undirected: false,
        output,
        order,
        max_rows: 32,
        limits: mneme_datalog::Limits::default(),
    }
}

fn entity_profile(seeds: &[u8], hops: u8) -> mneme_recall::expansion::Profile {
    expansion_profile(
        seeds,
        hops,
        mneme_recall::expansion::Output::Entities,
        mneme_recall::expansion::Order::Distance,
    )
}

fn claim_profile(seeds: &[u8], hops: u8) -> mneme_recall::expansion::Profile {
    expansion_profile(
        seeds,
        hops,
        mneme_recall::expansion::Output::Claims,
        mneme_recall::expansion::Order::Distance,
    )
}

/// Evaluate a profile's bundle directly, for its exact row values.
fn expansion_rows(
    harness: &mut Harness,
    profile: &mneme_recall::expansion::Profile,
) -> mneme_datalog::QueryResult {
    let request = profile.structured_request().expect("valid profile");
    let revision = harness.workspace.current_revision().expect("revision");
    let mut service = mneme_datalog::Service::new(&mut harness.workspace);
    let build = service
        .build(mneme_datalog::BuildRequest {
            actor: "recall-test".to_owned(),
            scope: scope(),
            revision,
            bundle: request.bundle,
            limits: request.limits,
            publish: false,
            incomplete_extents: request.incomplete_extents,
            cancellation: None,
            access: mneme_memory::Access::Operator,
            at: None,
        })
        .expect("build");
    service.query_build(&build, request.query).expect("query")
}

/// `(distance, entity)` pairs of an entity profile's rows.
fn reached(rows: &mneme_datalog::QueryResult) -> Vec<(mneme_core::Value, mneme_core::Value)> {
    rows.rows
        .iter()
        .map(|row| (row.values[0].clone(), row.values[1].clone()))
        .collect()
}

fn at(distance: u8, entity: u8) -> (mneme_core::Value, mneme_core::Value) {
    (mneme_core::Value::integer(distance), rid(entity).to_value())
}

fn recall_expansion(
    harness: &mut Harness,
    profile: &mneme_recall::expansion::Profile,
    query: &str,
    modes: &[mneme_recall::Mode],
) -> mneme_recall::Response {
    let mut request = harness.request(query);
    request.modes = modes.iter().copied().collect();
    request.structured = Some(profile.structured_request().expect("valid profile"));
    mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall")
}

fn structured_mode(response: &mneme_recall::Response) -> &mneme_recall::ModeReport {
    response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Structured)
        .expect("structured mode")
}

#[test]
fn seeded_expansion_returns_admitted_claims_within_its_hop_bound() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    let profile = claim_profile(&[CEDAR], 2);
    let rows = expansion_rows(&mut harness, &profile);
    assert_eq!(rows.status, mneme_datalog::ExecutionStatus::Complete);
    assert!(rows.exhaustive);
    // Cedar's own claim at distance zero and Beech's at two. Alder's claim was
    // never accepted and Cypress is three hops away.
    let claims = rows
        .rows
        .iter()
        .map(|row| (row.values[0].clone(), row.values[4].clone()))
        .collect::<Vec<_>>();
    assert_eq!(claims, vec![at(0, 0x40), at(2, BEECH_CLAIM[4])]);

    let response = recall_expansion(
        &mut harness,
        &profile,
        "Postgres",
        &[mneme_recall::Mode::Structured],
    );
    let mode = structured_mode(&response);
    assert_eq!(mode.status, mneme_recall::ModeStatus::Used);
    assert_eq!(mode.relation_exhaustive, Some(true));
    assert_eq!(mode.candidates, 2);
    assert!(
        mode.structured_work.is_some_and(|work| work > 0),
        "{mode:?}"
    );
    let profile_identity = format!(
        "datalog:{}:{}:",
        mneme_recall::expansion::PROFILE_ID,
        mneme_recall::expansion::PROFILE_VERSION
    );
    assert!(
        mode.index_version
            .as_deref()
            .is_some_and(|version| version.starts_with(&profile_identity)),
        "{mode:?}"
    );
    let roots = response
        .candidates
        .iter()
        .flat_map(|candidate| candidate.ancestry_roots.iter().copied())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        roots,
        std::collections::BTreeSet::from([
            (rid(0x20), rev(0x21)),
            (rid(BEECH_CLAIM[0]), rev(BEECH_CLAIM[1])),
        ])
    );
}

#[test]
fn expansion_reaches_each_entity_once_at_its_shortest_distance_despite_cycles() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    // A cycle back to the seed and a shortcut to Beech.
    harness.add_relation((0xd3, 0xdb), "depends", (BEECH.0, CEDAR), scope());
    harness.add_relation((0xd4, 0xdc), "depends", (CEDAR, BEECH.0), scope());
    let rows = expansion_rows(&mut harness, &entity_profile(&[CEDAR], 4));
    assert_eq!(rows.status, mneme_datalog::ExecutionStatus::Complete);
    assert!(rows.exhaustive);
    assert_eq!(
        reached(&rows),
        vec![
            at(0, CEDAR),
            at(1, ALDER.0),
            at(1, BEECH.0),
            at(2, CYPRESS.0)
        ]
    );
}

#[test]
fn expansion_follows_only_allowed_relations_between_visible_entities() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    harness.add_entity(DOGWOOD, "Dogwood", scope());
    harness.add_entity(ELM, "Elm", scope());
    harness.add_relation((0xd3, 0xdb), "mentions", (ALDER.0, DOGWOOD.0), scope());
    harness.add_relation((0xd4, 0xdc), "depends", (ELM.0, CEDAR), scope());
    // Birch is in another scope. The relation naming it is in this scope, so
    // only the endpoint check keeps the walk from reaching it.
    harness.add_relation((0xd5, 0xdd), "depends", (ALDER.0, 0x70), scope());
    let chain = vec![
        at(0, CEDAR),
        at(1, ALDER.0),
        at(2, BEECH.0),
        at(3, CYPRESS.0),
    ];

    let directed = expansion_rows(&mut harness, &entity_profile(&[CEDAR], 4));
    assert_eq!(reached(&directed), chain);

    let mut undirected = entity_profile(&[CEDAR], 4);
    undirected.is_undirected = true;
    let rows = expansion_rows(&mut harness, &undirected);
    assert_eq!(
        reached(&rows),
        vec![
            at(0, CEDAR),
            at(1, ALDER.0),
            at(1, ELM.0),
            at(2, BEECH.0),
            at(3, CYPRESS.0)
        ]
    );

    let mut mentions = entity_profile(&[CEDAR], 4);
    mentions.relation_types.insert("mentions".to_owned());
    let rows = expansion_rows(&mut harness, &mentions);
    assert_eq!(
        reached(&rows),
        vec![
            at(0, CEDAR),
            at(1, ALDER.0),
            at(2, BEECH.0),
            at(2, DOGWOOD.0),
            at(3, CYPRESS.0)
        ]
    );
}

#[test]
fn missing_and_unreadable_seeds_expand_identically_to_nothing() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    // 0xef names no record; 0x70 is an entity in a scope this view cannot read.
    let missing = expansion_rows(&mut harness, &entity_profile(&[0xef], 2));
    let unreadable = expansion_rows(&mut harness, &entity_profile(&[0x70], 2));
    for rows in [&missing, &unreadable] {
        assert_eq!(rows.status, mneme_datalog::ExecutionStatus::Complete);
        assert!(rows.rows.is_empty());
    }
    let missing = recall_expansion(
        &mut harness,
        &entity_profile(&[0xef], 2),
        "Birch",
        &[mneme_recall::Mode::Structured],
    );
    let unreadable = recall_expansion(
        &mut harness,
        &entity_profile(&[0x70], 2),
        "Birch",
        &[mneme_recall::Mode::Structured],
    );
    assert!(missing.candidates.is_empty());
    assert!(unreadable.candidates.is_empty());
    assert_eq!(
        structured_mode(&missing).status,
        structured_mode(&unreadable).status
    );
    assert_eq!(
        structured_mode(&missing).candidates,
        structured_mode(&unreadable).candidates
    );
    // An unreadable seed beside a readable one adds nothing.
    let mixed = expansion_rows(&mut harness, &entity_profile(&[0x70, CEDAR], 2));
    assert_eq!(
        reached(&mixed),
        vec![at(0, CEDAR), at(1, ALDER.0), at(2, BEECH.0)]
    );
}

#[test]
fn a_hub_beyond_the_row_bounds_is_never_exhaustive() {
    let mut harness = Harness::new();
    harness.add_entity(ALDER, "Alder", scope());
    for (((entity, entity_revision), relation), relation_revision) in (0xe9_u8..0xef)
        .zip(0xd0_u8..0xd6)
        .zip(0xf0_u8..0xf6)
        .zip(0x92_u8..0x98)
    {
        harness.add_entity((entity, entity_revision), "Leaf", scope());
        harness.add_relation(
            (relation, relation_revision),
            "depends",
            (ALDER.0, entity),
            scope(),
        );
    }
    // The query's row bound: the walk completes, but its answer is cut at four
    // of the hub's seven rows, so it is not exhaustive and establishes no
    // absence.
    let mut profile = entity_profile(&[ALDER.0], 1);
    profile.max_rows = 4;
    let rows = expansion_rows(&mut harness, &profile);
    assert_eq!(rows.status, mneme_datalog::ExecutionStatus::Complete);
    assert_eq!(rows.rows.len(), 4);
    assert!(rows.truncated);
    assert!(!rows.exhaustive);
    assert!(!rows.absence_established);
    let response = recall_expansion(
        &mut harness,
        &profile,
        "Leaf",
        &[mneme_recall::Mode::Structured],
    );
    assert_eq!(structured_mode(&response).relation_exhaustive, Some(false));
    assert!(!response.exhaustive);
    assert!(!response.absence_established);

    // The build's fact bound counts the facts it loads as well as those it
    // derives. Below what the view holds the build stops partial, and a
    // request that refuses partial results gets none.
    profile.limits.max_result_rows = 4;
    let rows = expansion_rows(&mut harness, &profile);
    assert_eq!(rows.status, mneme_datalog::ExecutionStatus::Partial);
    assert!(!rows.exhaustive);
    let response = recall_expansion(
        &mut harness,
        &profile,
        "Leaf",
        &[mneme_recall::Mode::Structured],
    );
    assert_eq!(
        structured_mode(&response).status,
        mneme_recall::ModeStatus::Partial
    );
    let mut request = harness.request("Leaf");
    request.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Structured]);
    request.structured = Some(profile.structured_request().expect("valid profile"));
    request.allow_partial = false;
    let refused = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall");
    assert!(
        refused.candidates.is_empty(),
        "a partial expansion is withheld"
    );
    assert!(!refused.absence_established);
}

#[test]
fn expansion_never_walks_through_a_record_that_is_not_an_entity() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    harness.add_entity(DOGWOOD, "Dogwood", scope());
    // Cedar depends on Alder's proposed claim, which depends on Dogwood.
    let claim = (ALDER_CLAIM[4], mneme_core::RecordKind::Assertion);
    harness.add_relation_between((0xd3, 0xdb), (CEDAR, mneme_core::RecordKind::Entity), claim);
    harness.add_relation_between(
        (0xd4, 0xdc),
        claim,
        (DOGWOOD.0, mneme_core::RecordKind::Entity),
    );
    let mut profile = entity_profile(&[CEDAR], 4);
    profile.is_undirected = true;
    assert_eq!(
        reached(&expansion_rows(&mut harness, &profile)),
        vec![
            at(0, CEDAR),
            at(1, ALDER.0),
            at(2, BEECH.0),
            at(3, CYPRESS.0)
        ]
    );
}

#[test]
fn a_second_path_to_a_claim_adds_no_row_and_no_independent_support() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    harness.add_entity(ELM, "Elm", scope());
    harness.add_relation((0xd3, 0xdb), "depends", (CEDAR, ELM.0), scope());
    harness.add_relation((0xd4, 0xdc), "depends", (ELM.0, BEECH.0), scope());
    let profile = claim_profile(&[CEDAR], 2);
    let rows = expansion_rows(&mut harness, &profile);
    let beech = rows
        .rows
        .iter()
        .filter(|row| row.values[4] == rid(BEECH_CLAIM[4]).to_value())
        .collect::<Vec<_>>();
    assert_eq!(beech.len(), 1, "two paths, one row");
    assert!(!beech[0].supports.is_empty());
    assert!(beech[0].supports.len() <= profile.limits.max_supports_per_fact);

    // The expansion row rests on the same evidence as Beech's lexical claim and
    // excerpt, so only one of them counts as independent support.
    let response = recall_expansion(
        &mut harness,
        &profile,
        "Postgres",
        &[mneme_recall::Mode::Lexical, mneme_recall::Mode::Structured],
    );
    let root = (rid(BEECH_CLAIM[0]), rev(BEECH_CLAIM[1]));
    let sharing = response
        .candidates
        .iter()
        .filter(|candidate| candidate.ancestry_roots.contains(&root))
        .collect::<Vec<_>>();
    assert!(
        sharing
            .iter()
            .any(|candidate| candidate.content_kind == mneme_recall::ContentKind::StructuredRow)
    );
    assert_eq!(
        sharing
            .iter()
            .filter(|candidate| candidate.independent_support)
            .count(),
        1
    );
}

#[test]
fn the_profile_order_decides_whether_nearer_claims_rank_first() {
    let mut harness = Harness::new();
    add_chain(&mut harness);
    let roots = |harness: &mut Harness, order| {
        let profile =
            expansion_profile(&[CEDAR], 2, mneme_recall::expansion::Output::Claims, order);
        recall_expansion(
            harness,
            &profile,
            "Postgres",
            &[mneme_recall::Mode::Structured],
        )
        .candidates
        .iter()
        .flat_map(|candidate| candidate.ancestry_roots.iter().copied())
        .collect::<Vec<_>>()
    };
    let cedar = (rid(0x20), rev(0x21));
    let beech = (rid(BEECH_CLAIM[0]), rev(BEECH_CLAIM[1]));
    assert_eq!(
        roots(&mut harness, mneme_recall::expansion::Order::Distance),
        vec![cedar, beech]
    );
    assert_eq!(
        roots(&mut harness, mneme_recall::expansion::Order::Record),
        vec![beech, cedar]
    );
}

#[test]
fn expansion_bounds_are_refused_before_any_rule_is_built() {
    let valid = entity_profile(&[CEDAR], 2);
    assert!(valid.validate().is_ok());
    let refused = |change: &dyn Fn(&mut mneme_recall::expansion::Profile)| {
        let mut profile = valid.clone();
        change(&mut profile);
        assert!(profile.bundle().is_err());
        assert!(profile.structured_request().is_err());
        profile.validate()
    };
    assert!(matches!(
        refused(&|profile| profile.seeds.clear()),
        Err(mneme_recall::expansion::Refusal::NoSeeds)
    ));
    assert!(matches!(
        refused(&|profile| profile.seeds = (0_u8..17).map(rid).collect()),
        Err(mneme_recall::expansion::Refusal::TooManySeeds(17))
    ));
    assert!(matches!(
        refused(&|profile| profile.relation_types.clear()),
        Err(mneme_recall::expansion::Refusal::NoRelationTypes)
    ));
    assert!(matches!(
        refused(&|profile| profile.relation_types =
            (0..9).map(|index| format!("type-{index}")).collect()),
        Err(mneme_recall::expansion::Refusal::TooManyRelationTypes(9))
    ));
    for invalid in [String::new(), "a\nb".to_owned(), "x".repeat(129)] {
        assert!(matches!(
            refused(&|profile| {
                profile.relation_types.insert(invalid.clone());
            }),
            Err(mneme_recall::expansion::Refusal::InvalidRelationType(_))
        ));
    }
    assert!(matches!(
        refused(&|profile| profile.hops = 0),
        Err(mneme_recall::expansion::Refusal::HopsOutOfRange(0))
    ));
    assert!(matches!(
        refused(&|profile| profile.hops = 5),
        Err(mneme_recall::expansion::Refusal::HopsOutOfRange(5))
    ));
    assert!(matches!(
        refused(&|profile| profile.max_rows = 0),
        Err(mneme_recall::expansion::Refusal::RowsOutOfRange { rows: 0, .. })
    ));
    assert!(matches!(
        refused(&|profile| profile.max_rows = profile.limits.max_result_rows + 1),
        Err(mneme_recall::expansion::Refusal::RowsOutOfRange { .. })
    ));
    assert!(matches!(
        refused(&|profile| profile.limits.max_recursion_depth = 3),
        Err(mneme_recall::expansion::Refusal::RecursionBelowHops {
            depth: 3,
            hops: 2,
            required: 4
        })
    ));
    let mut deepest = valid.clone();
    deepest.hops = mneme_recall::expansion::MAX_HOPS;
    deepest.limits.max_recursion_depth =
        usize::from(deepest.hops) + mneme_recall::expansion::ROUNDS_BEYOND_HOPS;
    assert!(deepest.validate().is_ok());
}

/// Recognize the fixture capture again into a new text record.
fn reprocess_media(
    harness: &mut Harness,
    input: mneme_core::SourcePin,
    location: &mneme_core::MediaLocation,
    text: &[u8],
    covers: mneme_core::CapturePart,
) -> mneme_core::SourcePin {
    let audio = b"bounded audio fixture";
    let input_digest = mneme_core::ContentDigest::of_source_bytes(audio);
    let output = mneme_core::SourcePin::new(rid(0xf0), rev(0xf1));
    let (output_record, output_blob) = mneme_memory::build_recognized_source(
        output.source(),
        output.revision(),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: text,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        input,
    )
    .expect("reprocessed text");
    let run = mneme_memory::build_recognition_run(
        rid(0xf2),
        rev(0xf3),
        &scope(),
        mneme_memory::RecognitionRunOptions {
            page: None,
            input,
            input_digest,
            output,
            output_digest: mneme_core::ContentDigest::of_source_bytes(text),
            model: "test-model@sha256:01",
            runtime: "test-runtime@sha256:02",
            adapter: "test-adapter@sha256:03",
            preprocessing: "test-preprocess@sha256:04",
            configuration: "test-config@sha256:06",
            segments: &[rid(0xf4)],
            coverage: mneme_core::RecognitionCoverage::new(1, 1).expect("coverage"),
            status: mneme_core::RecognitionStatus::Complete,
            scores: &[],
            alternatives: &[],
            covers,
        },
    )
    .expect("run");
    let segment = mneme_memory::build_recognition_segment(
        rid(0xf4),
        rev(0xf5),
        &scope(),
        mneme_memory::RecognitionSegmentOptions {
            block: None,
            run: Some(rid(0xf2)),
            text_source: output,
            span: mneme_core::SourceSpan::new(0, text.len() as u64 - 1).expect("text span"),
            media_source: input,
            media_digest: input_digest,
            location,
        },
    )
    .expect("segment");
    harness.commit(
        scope(),
        "reprocessed-media",
        vec![output_record, run, segment],
        vec![output_blob],
    );
    output
}

fn transcript_sources(
    harness: &mut Harness,
    temporal: mneme_recall::TemporalMode,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let mut request = harness.request("transcript");
    request.temporal = temporal;
    mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("recall")
        .candidates
        .iter()
        .filter(|candidate| candidate.content_kind == mneme_recall::ContentKind::SourceExcerpt)
        .filter_map(|candidate| candidate.source)
        .collect()
}

#[test]
fn only_the_selected_transcript_of_a_capture_is_searched() {
    let mut harness = Harness::new();
    let (input, location) = add_recognized_media(&mut harness);
    let original = rid(0xe2);
    let reprocessed = reprocess_media(
        &mut harness,
        input,
        &location,
        b"The transcript says cedar project again.",
        mneme_core::CapturePart::Whole,
    );
    // The newer machine transcript is the capture's text; the earlier one
    // stays readable through inspection only.
    assert_eq!(
        transcript_sources(&mut harness, mneme_recall::TemporalMode::Current),
        std::collections::BTreeSet::from([reprocessed.source()])
    );
    assert_eq!(
        transcript_sources(&mut harness, mneme_recall::TemporalMode::Inspection),
        std::collections::BTreeSet::from([original, reprocessed.source()])
    );

    // A person corrects the earlier transcript: the correction becomes the
    // searched text, and the newer machine output an alternative.
    let correction = mneme_core::CorrectionProvenance::new(
        "reviewer",
        "fixed the project name",
        mneme_core::AlignmentDisposition::Invalidated,
    )
    .expect("correction");
    let (corrected, blob) = mneme_memory::build_corrected_source(
        mneme_core::SourcePin::new(original, rev(0xe3)),
        rev(0xf6),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"The transcript says Cedar project.",
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        &correction,
    )
    .expect("corrected transcript");
    harness.commit(scope(), "corrected-media", vec![corrected], vec![blob]);
    assert_eq!(
        transcript_sources(&mut harness, mneme_recall::TemporalMode::Current),
        std::collections::BTreeSet::from([original])
    );
}

/// Correct a transcript revision, declaring its alignment invalidated.
fn correct_transcript(
    harness: &mut Harness,
    predecessor: mneme_core::SourcePin,
    revision: u8,
    text: &[u8],
) -> mneme_core::SourcePin {
    let correction = mneme_core::CorrectionProvenance::new(
        "reviewer",
        "corrected the transcript",
        mneme_core::AlignmentDisposition::Invalidated,
    )
    .expect("correction");
    let (corrected, blob) = mneme_memory::build_corrected_source(
        predecessor,
        rev(revision),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: text,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: None,
        },
        &correction,
    )
    .expect("corrected transcript");
    harness.commit(
        scope(),
        &format!("correct-{revision}"),
        vec![corrected],
        vec![blob],
    );
    mneme_core::SourcePin::new(predecessor.source(), rev(revision))
}

#[test]
fn pruning_an_earlier_correction_never_displaces_the_chosen_transcript() {
    let mut harness = Harness::new();
    let (input, location) = add_recognized_media(&mut harness);
    let original = mneme_core::SourcePin::new(rid(0xe2), rev(0xe3));
    correct_transcript(
        &mut harness,
        original,
        0xf6,
        b"The transcript says Cedar project.",
    );
    let reprocessed = reprocess_media(
        &mut harness,
        input,
        &location,
        b"The transcript says cedar project again.",
        mneme_core::CapturePart::Whole,
    );
    // The person chooses the reprocessed transcript: a correction of it.
    correct_transcript(
        &mut harness,
        reprocessed,
        0xf7,
        b"The transcript says Cedar project again.",
    );
    for temporal in [
        mneme_recall::TemporalMode::Current,
        mneme_recall::TemporalMode::Historical,
    ] {
        assert_eq!(
            transcript_sources(&mut harness, temporal),
            std::collections::BTreeSet::from([reprocessed.source()])
        );
    }
    // Retention prunes the earlier correction's bytes; the pruned text can
    // no longer be shown, so it never outranks the chosen transcript.
    let request = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: scope(),
        base_revision: harness.workspace.current_revision().expect("base"),
        idempotency_key: "prune-earlier-transcript".to_owned(),
        operation: mneme_retention::OperationKind::SourcePruning,
        selector: mneme_retention::Selector::Source(original.source()),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut harness.workspace)
        .execute(request)
        .expect("prune");
    assert_eq!(
        transcript_sources(&mut harness, mneme_recall::TemporalMode::Current),
        std::collections::BTreeSet::from([reprocessed.source()])
    );
}

#[test]
fn a_pruned_capture_keeps_its_selection_in_a_view_without_its_history() {
    let mut harness = Harness::new();
    let (input, location) = add_recognized_media(&mut harness);
    let original = mneme_core::SourcePin::new(rid(0xe2), rev(0xe3));
    // A newer text covers the capture's whole duration as an interval, so it
    // covers the original's whole part only when the extent is known.
    let reprocessed = reprocess_media(
        &mut harness,
        input,
        &location,
        b"The transcript says cedar project again.",
        mneme_core::CapturePart::Audio {
            start_tick: 0,
            end_tick: 100,
        },
    );
    let request = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: scope(),
        base_revision: harness.workspace.current_revision().expect("base"),
        idempotency_key: "prune-capture".to_owned(),
        operation: mneme_retention::OperationKind::SourcePruning,
        selector: mneme_retention::Selector::Source(input.source()),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut harness.workspace)
        .execute(request)
        .expect("prune the capture");
    let without_history = mneme_memory::View::new(
        harness.workspace.snapshot().expect("snapshot"),
        harness.root.clone(),
    );
    let selection = without_history.capture_texts(input, &scope());
    let pins = |texts: &[mneme_memory::beliefs::captures::Text]| {
        texts.iter().map(|text| text.pin).collect::<Vec<_>>()
    };
    assert_eq!(pins(&selection.selected), vec![reprocessed]);
    assert_eq!(pins(&selection.alternatives), vec![original]);
}

#[test]
fn bm25f_v3_merges_source_path_hint_into_single_candidate_slot() {
    let mut harness = Harness::new();
    let src_id = rid(0xf1);
    let src_rev = rev(0xf1);
    let (record, blob) = mneme_memory::build_source(
        src_id,
        src_rev,
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"Detailed notes on quartz oscillators and clock drift.",
            media_type: "text/plain",
            entity: None,
            path_hint: Some("hardware/quartz_manual.txt"),
        },
    )
    .expect("source");
    harness.commit(scope(), "bm25f-merged-path", vec![record], vec![blob]);

    let mut request = harness.request("quartz");
    request.max_items = 8;
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(request)
        .expect("bm25f recall");

    let lexical = response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Lexical)
        .expect("lexical mode report");
    assert_eq!(
        lexical.index_version.as_deref(),
        Some("mneme-lexical-bm25f-v3")
    );

    let matching: Vec<_> = response
        .candidates
        .iter()
        .filter(|candidate| candidate.source == Some(src_id))
        .collect();
    assert_eq!(matching.len(), 1);
    assert_eq!(
        matching[0].content_kind,
        mneme_recall::ContentKind::SourceExcerpt
    );
    assert!(matching[0].id.starts_with("source:"));
    assert!(
        response
            .candidates
            .iter()
            .all(|candidate| !candidate.id.starts_with("source-path:"))
    );

    // Path-only term still retrieves the owning source in one slot.
    let path_req = harness.request("quartz_manual");
    let by_path = mneme_recall::Service::new(&mut harness.workspace)
        .recall(path_req)
        .expect("path-only recall");
    let path_hits: Vec<_> = by_path
        .candidates
        .iter()
        .filter(|candidate| candidate.source == Some(src_id))
        .collect();
    assert_eq!(path_hits.len(), 1);
    assert_eq!(
        path_hits[0].content_kind,
        mneme_recall::ContentKind::SourceExcerpt
    );
}

#[test]
fn bm25f_ranks_title_above_heading_above_body_and_preserves_phrase_ceiling() {
    let mut harness = Harness::new();
    let title_doc = rid(0xf2);
    let heading_doc = rid(0xf3);
    let body_doc = rid(0xf4);

    let docs = [
        (
            title_doc,
            rev(0xf2),
            "notes/alpha.md",
            "# Photonic Routing\n\nGeneral laboratory overview with standard calibration notes and bench measurements for daily runs.",
        ),
        (
            heading_doc,
            rev(0xf3),
            "notes/beta.md",
            "# Laboratory Overview\n\n## Photonic Routing\n\nGeneral laboratory overview with standard calibration notes and bench measurements for daily runs.",
        ),
        (
            body_doc,
            rev(0xf4),
            "notes/gamma.md",
            "# Laboratory Overview\n\nGeneral laboratory overview with photonic notes and calibration routing measurements for daily runs.",
        ),
    ];
    let (records, blobs): (Vec<_>, Vec<_>) = docs
        .into_iter()
        .map(|(id, rev_id, path, content)| {
            mneme_memory::build_source(
                id,
                rev_id,
                &scope(),
                mneme_memory::SourceOptions {
                    bytes: content.as_bytes(),
                    media_type: "text/markdown",
                    entity: None,
                    path_hint: Some(path),
                },
            )
            .expect("doc")
        })
        .unzip();
    harness.commit(scope(), "bm25f-fields", records, blobs);

    // Query terms split across non-adjacent words so phrase boost does not apply
    // to any doc; pure BM25F field weights decide the order.
    let field_req = harness.request("routing photonic");
    let response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(field_req)
        .expect("fielded recall");

    let order: Vec<mneme_core::RecordId> = response
        .candidates
        .iter()
        .filter_map(|candidate| candidate.source)
        .filter(|id| *id == title_doc || *id == heading_doc || *id == body_doc)
        .collect();
    assert_eq!(order, vec![title_doc, heading_doc, body_doc]);

    for candidate in &response.candidates {
        let score = candidate
            .score_components
            .get(mneme_recall::Mode::Lexical.name())
            .copied()
            .expect("lexical score");
        assert!(score > 0.0);
        assert!(score < 1.0);
    }
}

#[test]
fn bm25f_camel_case_and_snake_case_code_symbols_rank_above_prose() {
    let mut harness = Harness::new();
    let camel_src = rid(0xf5);
    let snake_src = rid(0xf6);
    let prose_src = rid(0xf7);

    let sources = [
        (
            camel_src,
            rev(0xf5),
            "src/http_camel.rs",
            "pub fn parseHttpRequest(raw: &[u8]) -> usize { raw.len() }\n",
        ),
        (
            snake_src,
            rev(0xf6),
            "src/http_snake.rs",
            "pub fn parse_http_request(raw: &[u8]) -> usize { raw.len() }\n",
        ),
        (
            prose_src,
            rev(0xf7),
            "notes/prose.txt",
            "Later we plan to parse an incoming http payload and forward the request downstream.\n",
        ),
    ];
    let (records, blobs): (Vec<_>, Vec<_>) = sources
        .into_iter()
        .map(|(id, rev_id, path, content)| {
            mneme_memory::build_source(
                id,
                rev_id,
                &scope(),
                mneme_memory::SourceOptions {
                    bytes: content.as_bytes(),
                    media_type: "text/plain",
                    entity: None,
                    path_hint: Some(path),
                },
            )
            .expect("source")
        })
        .unzip();
    harness.commit(scope(), "bm25f-symbols", records, blobs);

    // Natural-language query finds camelCase and snake_case symbols via sub-tokenization
    // and ranks both code symbol definitions above plain prose.
    let nl_req = harness.request("parse http request");
    let nl_response = mneme_recall::Service::new(&mut harness.workspace)
        .recall(nl_req)
        .expect("nl recall");
    let nl_order: Vec<mneme_core::RecordId> = nl_response
        .candidates
        .iter()
        .filter_map(|candidate| candidate.source)
        .filter(|id| *id == camel_src || *id == snake_src || *id == prose_src)
        .collect();
    assert_eq!(nl_order.len(), 3);
    assert_eq!(nl_order[2], prose_src);

    // Exact camelCase query ranks the camelCase source strictly first.
    let exact_req = harness.request("parseHttpRequest");
    let exact_camel = mneme_recall::Service::new(&mut harness.workspace)
        .recall(exact_req)
        .expect("exact camel recall");
    assert_eq!(
        exact_camel.candidates.first().and_then(|c| c.source),
        Some(camel_src)
    );
}

/// Queries that reach sources, claims, episodes and entities of the fixture.
const PINNED_QUERIES: [&str; 4] = ["SQLite", "widen scope", "Cedar", "rollout deployment"];

fn open_reader(root: &std::path::Path) -> mneme_store::Workspace {
    mneme_store::Workspace::open(root, workspace_config()).expect("reader handle")
}

fn lexical_at(revision: mneme_core::WorkspaceRevisionId, query: &str) -> mneme_recall::Request {
    mneme_recall::Request::lexical(
        "recall-test",
        scope(),
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        query,
    )
}

/// The fixture's queries as two readers: the scoped caller, and a caller also
/// authorized for the other scope that adds the vector mode.
fn pinned_requests(revision: mneme_core::WorkspaceRevisionId) -> Vec<mneme_recall::Request> {
    let mut requests: Vec<mneme_recall::Request> = PINNED_QUERIES
        .iter()
        .map(|query| lexical_at(revision, query))
        .collect();
    let mut widened = lexical_at(revision, "SQLite secret");
    widened.access = mneme_memory::Access::scopes([scope(), other_scope()]);
    widened.modes =
        std::collections::BTreeSet::from([mneme_recall::Mode::Lexical, mneme_recall::Mode::Vector]);
    requests.push(widened);
    requests
}

/// Every response field a pinned-view cache could change. Wall time is left
/// out, and so is work: a reused lexical index is never charged again, so
/// work is compared only where both sides built their index. Scores print with
/// their exact bits.
fn recall_fingerprint(response: &mneme_recall::Response) -> String {
    let budget = &response.budget;
    format!(
        "{:?}",
        (
            &response.context,
            response.status,
            &response.modes,
            &response.candidates,
            [
                response.exhaustive,
                response.absence_established,
                response.truncated
            ],
            &response.omissions,
            &response.reason,
            [
                budget.items_used,
                budget.text_bytes_used,
                budget.excerpt_bytes_used
            ],
        )
    )
}

/// Recall through a fresh handle and service, which loads every view from disk.
fn cold_recall(root: &std::path::Path, request: mneme_recall::Request) -> mneme_recall::Response {
    let mut fresh = open_reader(root);
    let mut service = mneme_recall::Service::new(&mut fresh);
    let response = service.recall(request).expect("cold recall");
    assert_eq!(service.pinned_view_stats().reused, 0);
    response
}

/// Run every fixture request on the long-lived service and require the exact
/// answer a cold service gives at the same revision.
fn assert_matches_cold(
    service: &mut mneme_recall::Service<'_>,
    root: &std::path::Path,
    revision: mneme_core::WorkspaceRevisionId,
) {
    for request in pinned_requests(revision) {
        let query = request.query.clone();
        let advanced_before = service.pinned_view_stats().advanced;
        let warm = service.recall(request.clone()).expect("warm recall");
        let cold = cold_recall(root, request);
        assert_eq!(
            recall_fingerprint(&warm),
            recall_fingerprint(&cold),
            "query {query:?} at {revision:?}"
        );
        // An advanced view is pinned at a new revision, so its index is built
        // like the cold one's and the whole charge, history included, matches.
        if service.pinned_view_stats().advanced > advanced_before {
            assert_eq!(
                warm.budget.work_used, cold.budget.work_used,
                "query {query:?}"
            );
        }
    }
}

impl Harness {
    /// Commit `count` filler entities in one revision.
    fn add_filler_entities(&mut self, count: u16) {
        let records = (0..count)
            .map(|index| {
                let mut record = [0xe0; 16];
                record[14..].copy_from_slice(&index.to_be_bytes());
                let mut revision = [0xe1; 16];
                revision[14..].copy_from_slice(&index.to_be_bytes());
                mneme_store::RecordDraft {
                    schema_version: 1,
                    kind: mneme_core::RecordKind::Entity,
                    record_id: mneme_core::RecordId::from_bytes(record),
                    revision_id: mneme_core::RevisionId::from_bytes(revision),
                    predecessor: None,
                    scope: scope(),
                    payload: entity_payload(&format!("Filler entity {index}")),
                }
            })
            .collect();
        self.commit(scope(), "filler", records, Vec::new());
    }

    /// Replace the base entity's revision with a renamed one.
    fn rename_base_entity(&mut self, label: &str) {
        self.commit(
            scope(),
            "rename-entity",
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: rid(0x10),
                revision_id: rev(0x12),
                predecessor: Some(rev(0x11)),
                scope: scope(),
                payload: entity_payload(label),
            }],
            Vec::new(),
        );
    }

    /// Retract one assertion under retention policy.
    fn retract_assertion(&mut self, assertion: mneme_core::RecordId) {
        let retract = mneme_retention::Request {
            actor: "recall-test".to_owned(),
            scope: scope(),
            base_revision: self.workspace.current_revision().expect("base"),
            idempotency_key: "retract-pinned-claim".to_owned(),
            operation: mneme_retention::OperationKind::AssertionRetraction,
            selector: mneme_retention::Selector::Assertion(assertion),
            effective: None,
            policy: retention_policy(),
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(retract)
            .expect("retract");
    }

    /// Forget the base source under retention policy.
    fn forget_base_source(&mut self) {
        let forget = mneme_retention::Request {
            actor: "recall-test".to_owned(),
            scope: scope(),
            base_revision: self.workspace.current_revision().expect("base"),
            idempotency_key: "forget-pinned-source".to_owned(),
            operation: mneme_retention::OperationKind::Forget,
            selector: mneme_retention::Selector::Source(rid(0x20)),
            effective: None,
            policy: retention_policy(),
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(forget)
            .expect("forget");
    }
}

#[test]
fn warm_recall_reuses_the_pinned_view_and_matches_cold_recall() {
    let harness = Harness::new();
    let mut reader = open_reader(&harness.root);
    let revision = reader.current_revision().expect("revision");
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..3 {
        assert_matches_cold(&mut service, &harness.root, revision);
    }
    // Fifteen calls by two readers load two views; every other call reuses one.
    assert_eq!(
        service.pinned_view_stats(),
        mneme_recall::engine::PinnedViewStats {
            built: 2,
            reused: 13,
            advanced: 0,
            invalidated: 0,
            snapshot_loads: 2,
        }
    );
}

#[test]
fn warm_view_preparation_does_not_grow_with_live_records() {
    let mut harness = Harness::new();
    harness.add_filler_entities(600);
    let mut reader = open_reader(&harness.root);
    let revision = reader.current_revision().expect("revision");
    let mut service = mneme_recall::Service::new(&mut reader);
    let first = service
        .recall(lexical_at(revision, "SQLite"))
        .expect("first recall");
    let first_print = recall_fingerprint(&first);
    let mut warm_work = std::collections::BTreeSet::new();
    for _ in 0..20 {
        let warm = service
            .recall(lexical_at(revision, "SQLite"))
            .expect("warm recall");
        assert_eq!(recall_fingerprint(&warm), first_print);
        warm_work.insert(warm.budget.work_used);
    }
    // Every warm call charges the same work, and that work still pays for the
    // retained history of all 600 filler records exactly as a load would.
    assert_eq!(warm_work.len(), 1);
    assert!(warm_work.iter().all(|work| *work > 600));
    // One snapshot and history load serves all 21 calls over 600+ live records.
    assert_eq!(
        service.pinned_view_stats(),
        mneme_recall::engine::PinnedViewStats {
            built: 1,
            reused: 20,
            advanced: 0,
            invalidated: 0,
            snapshot_loads: 1,
        }
    );
}

#[test]
fn delta_advanced_views_match_cold_recall_across_commits() {
    let mut harness = Harness::new();
    let mut reader = open_reader(&harness.root);
    let mut service = mneme_recall::Service::new(&mut reader);
    let root = harness.root.clone();
    assert_matches_cold(
        &mut service,
        &root,
        harness.workspace.current_revision().expect("rev"),
    );

    // Insert: a copied claim, then its acceptance decision, as two commits.
    harness.add_copied_claim();
    assert_matches_cold(
        &mut service,
        &root,
        harness.workspace.current_revision().expect("rev"),
    );
    // Replacement: a new revision of the base entity.
    harness.rename_base_entity("Cedar Platform");
    assert_matches_cold(
        &mut service,
        &root,
        harness.workspace.current_revision().expect("rev"),
    );
    // Bulk insert in a single revision.
    harness.add_filler_entities(40);
    assert_matches_cold(
        &mut service,
        &root,
        harness.workspace.current_revision().expect("rev"),
    );
    let advanced = service.pinned_view_stats();
    // Each of the two readers advanced its view once per head move.
    assert_eq!(
        advanced,
        mneme_recall::engine::PinnedViewStats {
            built: 2,
            reused: 12,
            advanced: 6,
            invalidated: 0,
            snapshot_loads: 2,
        }
    );

    // A retraction advances the eligibility generation: both cached views are
    // purged and loaded again rather than advanced.
    harness.retract_assertion(rid(0x42));
    assert_matches_cold(
        &mut service,
        &root,
        harness.workspace.current_revision().expect("rev"),
    );
    assert_eq!(
        service.pinned_view_stats(),
        mneme_recall::engine::PinnedViewStats {
            built: 4,
            reused: 15,
            advanced: 6,
            invalidated: 2,
            snapshot_loads: 4,
        }
    );
}

/// Whether a response carries anything of the fixture's base source.
fn cites_base_source(response: &mneme_recall::Response) -> bool {
    response.candidates.iter().any(|candidate| {
        candidate.source == Some(rid(0x20)) || candidate.text.contains("widen scope")
    })
}

#[test]
fn erasure_and_custody_changes_never_serve_a_cached_view() {
    let mut harness = Harness::new();
    let root = harness.root.clone();
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    let revision = harness.workspace.current_revision().expect("revision");
    let warm = service
        .recall(lexical_at(revision, "widen scope"))
        .expect("warm recall");
    assert!(cites_base_source(&warm));

    // A key puncture does not advance the eligibility generation, yet the
    // cached view is dropped and loaded again.
    harness
        .workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope(),
            key_slot: 7,
            generation: 1,
            digest: None,
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture");
    let punctured = service
        .recall(lexical_at(revision, "widen scope"))
        .expect("post-puncture recall");
    let cold = cold_recall(&root, lexical_at(revision, "widen scope"));
    assert_eq!(recall_fingerprint(&punctured), recall_fingerprint(&cold));
    // The index cached with the dropped view is never served with the view
    // loaded again: it is rebuilt and charged exactly as the cold one.
    assert_eq!(punctured.budget.work_used, cold.budget.work_used);
    assert_eq!(
        service.pinned_view_stats(),
        mneme_recall::engine::PinnedViewStats {
            built: 2,
            reused: 0,
            advanced: 0,
            invalidated: 1,
            snapshot_loads: 2,
        }
    );

    // A forget purges every cached view; neither the new head nor the old,
    // stale-pinned revision is ever served the erased source.
    harness.forget_base_source();
    let head = harness.workspace.current_revision().expect("head");
    let after = service
        .recall(lexical_at(head, "widen scope"))
        .expect("post-forget recall");
    let mut stale_request = lexical_at(revision, "widen scope");
    stale_request.allow_stale = true;
    let stale = service.recall(stale_request);
    assert!(!cites_base_source(&after));
    assert!(stale.iter().all(|response| !cites_base_source(response)));
    assert_eq!(
        recall_fingerprint(&after),
        recall_fingerprint(&cold_recall(&root, lexical_at(head, "widen scope")))
    );
    // The forget purged the one cached view; nothing was reused or advanced.
    let stats = service.pinned_view_stats();
    assert_eq!(stats.invalidated, 2);
    assert_eq!(stats.reused, 0);
    assert_eq!(stats.advanced, 0);
}

/// Text only the encrypted fixture source holds.
const SEALED_TEXT: &str = "The zircon vault keeps the quokka passphrase.";

fn sealed_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "confidential").expect("scope")
}

/// Commit a source in an encrypted scope and return its blob digest.
fn add_sealed_source(harness: &mut Harness) -> mneme_core::ContentDigest {
    let (record, blob) = mneme_memory::build_source(
        rid(0xa0),
        rev(0xa1),
        &sealed_scope(),
        mneme_memory::SourceOptions {
            bytes: SEALED_TEXT.as_bytes(),
            media_type: "text/plain",
            entity: None,
            path_hint: Some("docs/vault.txt"),
        },
    )
    .expect("sealed source");
    harness.commit(sealed_scope(), "sealed-source", vec![record], vec![blob]);
    assert!(mneme_store::keytree::is_scope_encrypted(
        &harness.root,
        &sealed_scope()
    ));
    mneme_core::ContentDigest::of_source_bytes(SEALED_TEXT.as_bytes())
}

/// A recall of the encrypted fixture source by a caller of its scope.
fn sealed_request(revision: mneme_core::WorkspaceRevisionId) -> mneme_recall::Request {
    mneme_recall::Request::lexical(
        "recall-test",
        sealed_scope(),
        revision,
        mneme_core::Timestamp::from_nanos(2_000),
        "quokka passphrase",
    )
}

/// The encrypted scope's key tree and the slot that encrypts `digest` in it.
fn sealed_slot(
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
) -> (mneme_store::PuncturableTree, u32) {
    let tree = mneme_store::PuncturableTree::open_existing(root, &sealed_scope())
        .expect("key tree")
        .expect("encrypted scope");
    let key_slot = tree
        .slot_for_digest(digest)
        .expect("slot lookup")
        .expect("bound slot");
    (tree, key_slot)
}

/// Destroy the key that encrypts `digest` without recording a barrier row,
/// as a puncture that stops between the two does.
fn destroy_sealed_key(root: &std::path::Path, digest: mneme_core::ContentDigest, generation: u64) {
    let (mut tree, key_slot) = sealed_slot(root, digest);
    tree.puncture_slot(key_slot, generation)
        .expect("puncture key slot");
}

/// Puncture the key slot that encrypts `digest` in the encrypted scope through
/// `workspace`, recording its barrier.
fn puncture_sealed(
    workspace: &mut mneme_store::Workspace,
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
) {
    let (_, key_slot) = sealed_slot(root, digest);
    let generation = workspace.eligibility_generation().expect("generation");
    workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: sealed_scope(),
            key_slot,
            generation,
            digest: Some(digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture");
    assert_eq!(
        workspace.eligibility_generation().expect("generation"),
        generation,
        "a key puncture leaves the eligibility generation unchanged"
    );
}

/// A response or refusal, comparable between a warm and a cold service.
fn recall_outcome(outcome: &Result<mneme_recall::Response, mneme_recall::QueryError>) -> String {
    match outcome {
        Ok(response) => recall_fingerprint(response),
        Err(error) => format!("refused: {error}"),
    }
}

fn reveals_sealed_text(outcome: &Result<mneme_recall::Response, mneme_recall::QueryError>) -> bool {
    outcome.as_ref().is_ok_and(|response| {
        response
            .candidates
            .iter()
            .any(|candidate| candidate.text.contains("quokka"))
    })
}

#[test]
fn a_punctured_encrypted_source_is_never_served_from_a_warm_service() {
    let mut harness = Harness::new();
    let digest = add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let scoped = sealed_request(revision);
    let mut operator = scoped.clone();
    operator.access = mneme_memory::Access::Operator;
    // An operator reading another scope holds the encrypted scope's records
    // in its view only because they are in the snapshot.
    let mut bystander = lexical_at(revision, "quokka passphrase");
    bystander.access = mneme_memory::Access::Operator;
    let requests = [scoped, operator, bystander];

    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        for request in &requests {
            let warm = service.recall(request.clone());
            let is_sealed_scope = request.scope == sealed_scope();
            assert_eq!(reveals_sealed_text(&warm), is_sealed_scope, "{request:?}");
        }
    }
    // Every view and every lexical index is cached and was served warm.
    assert_eq!(service.pinned_view_stats().reused, 3);
    assert_eq!(service.cached_index_count(), 3);

    puncture_sealed(&mut harness.workspace, &root, digest);
    for request in &requests {
        let warm = service.recall(request.clone());
        assert!(!reveals_sealed_text(&warm), "{request:?}");
        let mut fresh = open_reader(&root);
        let cold = mneme_recall::Service::new(&mut fresh).recall(request.clone());
        assert!(!reveals_sealed_text(&cold));
        assert_eq!(recall_outcome(&warm), recall_outcome(&cold), "{request:?}");
    }
}

/// How long the simulated puncture barrier holds the workspace lock before it
/// destroys the key, so a recall started under it must wait for the lock.
const BARRIER_HOLD: std::time::Duration = std::time::Duration::from_millis(150);

/// Take the workspace lock exclusively on a descriptor of its own, as a
/// custody writer does.
fn lock_exclusively(root: &std::path::Path) -> std::fs::File {
    let lock = std::fs::File::open(root.join(mneme_store::coordinator::LOCK_FILE))
        .expect("workspace lock file");
    lock.lock().expect("exclusive workspace lock");
    lock
}

/// A recall on a fresh service over a fresh handle of `root`.
fn fresh_outcome(
    root: &std::path::Path,
    request: mneme_recall::Request,
) -> Result<mneme_recall::Response, mneme_recall::QueryError> {
    let mut fresh = open_reader(root);
    mneme_recall::Service::new(&mut fresh).recall(request)
}

#[test]
fn a_puncture_under_the_workspace_lock_is_observed_before_publication() {
    let mut harness = Harness::new();
    let digest = add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let mut request = sealed_request(revision);
    // The recall must outwait the barrier, never time out under it.
    request.max_time_ms = 10_000;
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        assert!(reveals_sealed_text(&service.recall(request.clone())));
    }
    assert_eq!(service.pinned_view_stats().reused, 1);
    let generation = harness
        .workspace
        .eligibility_generation()
        .expect("generation");

    let locked = std::sync::Barrier::new(2);
    let (warm, returned, released) = std::thread::scope(|threads| {
        // A puncture holds the workspace lock exclusively while it destroys
        // the key. It records its barrier row only after this thread let go
        // of the lock, so a barrier that takes the lock itself never waits on
        // a lock its own thread still holds.
        let barrier = threads.spawn(|| {
            let lock = lock_exclusively(&root);
            locked.wait();
            std::thread::sleep(BARRIER_HOLD);
            destroy_sealed_key(&root, digest, generation);
            let released = std::time::Instant::now();
            lock.unlock().expect("release workspace lock");
            drop(lock);
            puncture_sealed(&mut harness.workspace, &root, digest);
            released
        });
        locked.wait();
        let warm = service.recall(request.clone());
        let returned = std::time::Instant::now();
        let released = barrier.join().expect("barrier thread");
        (warm, returned, released)
    });
    assert!(returned >= released, "recall answered under the barrier");
    assert!(!reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    // With the barrier recorded, the warm service answers as a cold one.
    let settled = service.recall(request.clone());
    let cold = fresh_outcome(&root, request);
    assert!(!reveals_sealed_text(&settled));
    assert_eq!(recall_outcome(&settled), recall_outcome(&cold));
}

/// How long a custody writer holds the workspace lock, far past the short
/// request budget below.
const LONG_HOLD: std::time::Duration = std::time::Duration::from_millis(1_500);

#[test]
fn waiting_for_the_workspace_lock_never_outlasts_the_request_budget() {
    let mut harness = Harness::new();
    add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let request = sealed_request(revision);
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        assert!(reveals_sealed_text(&service.recall(request.clone())));
    }
    let mut short = request.clone();
    short.max_time_ms = 50;

    let locked = std::sync::Barrier::new(2);
    let (stopped, returned, released) = std::thread::scope(|threads| {
        let holder = threads.spawn(|| {
            let lock = lock_exclusively(&root);
            locked.wait();
            std::thread::sleep(LONG_HOLD);
            let released = std::time::Instant::now();
            lock.unlock().expect("release workspace lock");
            released
        });
        locked.wait();
        let stopped = service.recall(short.clone());
        let returned = std::time::Instant::now();
        let released = holder.join().expect("lock holder");
        (stopped, returned, released)
    });
    assert!(
        returned < released,
        "recall waited out the lock past its budget"
    );
    let stopped = stopped.expect("a stopped recall still answers");
    assert_eq!(stopped.status, mneme_recall::Execution::Timeout);
    assert!(stopped.candidates.is_empty());
    // Nothing changed under the lock, so the service answers again once it is free.
    assert!(reveals_sealed_text(&service.recall(request)));
}

/// A recall on a fresh service over a fresh read-only handle of `root`.
fn read_only_outcome(
    root: &std::path::Path,
    request: mneme_recall::Request,
) -> Result<mneme_recall::Response, mneme_recall::QueryError> {
    let mut fresh =
        mneme_store::Workspace::open_read_only(root, workspace_config()).expect("read-only");
    mneme_recall::Service::new(&mut fresh).recall(request)
}

#[test]
fn a_read_only_service_observes_custody_committed_after_it_opened() {
    let mut harness = Harness::new();
    let digest = add_sealed_source(&mut harness);
    let revision = harness.workspace.current_revision().expect("revision");
    let Harness {
        _temp,
        root,
        workspace,
    } = harness;
    drop(workspace);
    // With no writer and no live write-ahead log, the read-only handle reads
    // the ledger as an immutable file that never shows a later write.
    let wal = root.join(format!("{}-wal", mneme_store::coordinator::LEDGER_FILE));
    assert!(!wal.exists());
    let mut reader =
        mneme_store::Workspace::open_read_only(&root, workspace_config()).expect("read-only");
    let mut service = mneme_recall::Service::new(&mut reader);
    let sealed = sealed_request(revision);
    let base = lexical_at(revision, "widen scope");
    for _ in 0..2 {
        assert!(reveals_sealed_text(&service.recall(sealed.clone())));
        assert!(cites_base_source(
            &service.recall(base.clone()).expect("base")
        ));
    }
    assert_eq!(service.pinned_view_stats().reused, 2);

    let mut writer = mneme_store::Workspace::open(&root, workspace_config()).expect("writer");
    // A barrier on a scope without a key tree changes only ledger rows.
    writer
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope(),
            key_slot: 7,
            generation: 1,
            digest: None,
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("barrier row");
    let before = service.pinned_view_stats();
    let warm = service.recall(base.clone());
    let after = service.pinned_view_stats();
    assert_eq!(after.reused, before.reused, "{}", recall_outcome(&warm));
    assert!(after.invalidated > before.invalidated);
    assert_eq!(
        recall_outcome(&warm),
        recall_outcome(&read_only_outcome(&root, base))
    );

    puncture_sealed(&mut writer, &root, digest);
    let warm = service.recall(sealed.clone());
    let cold = read_only_outcome(&root, sealed);
    assert!(!reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    assert!(!reveals_sealed_text(&cold));
    assert_eq!(recall_outcome(&warm), recall_outcome(&cold));
}

#[test]
fn a_key_destroyed_without_its_barrier_row_drops_the_warm_view() {
    let mut harness = Harness::new();
    let digest = add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let request = sealed_request(revision);
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        assert!(reveals_sealed_text(&service.recall(request.clone())));
    }
    assert_eq!(service.pinned_view_stats().reused, 1);

    let generation = harness
        .workspace
        .eligibility_generation()
        .expect("generation");
    destroy_sealed_key(&root, digest, generation);
    let barriers = harness
        .workspace
        .key_puncture_barriers(&sealed_scope())
        .expect("barriers");
    assert!(barriers.is_empty(), "no barrier row was recorded");
    let before = service.pinned_view_stats();
    let warm = service.recall(request.clone());
    let after = service.pinned_view_stats();
    assert!(!reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    assert_eq!(after.reused, before.reused);
    assert!(after.invalidated > before.invalidated);
    assert_eq!(
        recall_outcome(&warm),
        recall_outcome(&fresh_outcome(&root, request))
    );
}

/// Recalls each concurrent reader runs, alternating cold and warm services.
const CONCURRENT_RECALLS: usize = 40;

/// A sealed recall that outwaits any reader holding the workspace lock.
fn patient_sealed_request(revision: mneme_core::WorkspaceRevisionId) -> mneme_recall::Request {
    let mut request = sealed_request(revision);
    request.max_time_ms = 30_000;
    request
}

/// Run [`CONCURRENT_RECALLS`] sealed recalls on `root`, alternating a fresh
/// service with one warm service, and return the outcomes that did not reveal
/// the sealed text and the warm service's view statistics.
fn sealed_reader_run(
    root: &std::path::Path,
    request: &mneme_recall::Request,
) -> (Vec<String>, mneme_recall::engine::PinnedViewStats) {
    let mut reader = open_reader(root);
    let mut warm = mneme_recall::Service::new(&mut reader);
    let failures = (0..CONCURRENT_RECALLS)
        .map(|step| {
            if step % 2 == 0 {
                fresh_outcome(root, request.clone())
            } else {
                warm.recall(request.clone())
            }
        })
        .filter(|outcome| !reveals_sealed_text(outcome))
        .map(|outcome| recall_outcome(&outcome))
        .collect();
    (failures, warm.pinned_view_stats())
}

#[test]
fn concurrent_sealed_readers_never_refuse_or_drop_their_views() {
    let mut harness = Harness::new();
    add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let request = patient_sealed_request(revision);
    let start = std::sync::Barrier::new(3);
    let runs: Vec<_> = std::thread::scope(|threads| {
        let readers: Vec<_> = (0..3)
            .map(|_| {
                threads.spawn(|| {
                    start.wait();
                    sealed_reader_run(&root, &request)
                })
            })
            .collect();
        readers
            .into_iter()
            .map(|reader| reader.join().expect("sealed reader"))
            .collect()
    });
    for (failures, stats) in runs {
        assert!(failures.is_empty(), "{failures:?}");
        // Every other reader's opening and closing of the key file never
        // looked like a key change to this reader's warm view.
        assert_eq!(stats.invalidated, 0, "{stats:?}");
        assert_eq!(stats.built, 1, "{stats:?}");
    }
}

#[test]
fn a_warm_plaintext_view_survives_a_concurrent_sealed_reader() {
    let mut harness = Harness::new();
    add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let mut plain = lexical_at(revision, "widen scope");
    plain.max_time_ms = 30_000;
    let sealed = patient_sealed_request(revision);
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    assert!(cites_base_source(
        &service.recall(plain.clone()).expect("cold plaintext")
    ));
    let warmed = service.pinned_view_stats();

    let start = std::sync::Barrier::new(2);
    let (warm_failures, sealed_failures) = std::thread::scope(|threads| {
        let sealed_reader = threads.spawn(|| {
            start.wait();
            (0..CONCURRENT_RECALLS)
                .map(|_| fresh_outcome(&root, sealed.clone()))
                .filter(|outcome| !reveals_sealed_text(outcome))
                .map(|outcome| recall_outcome(&outcome))
                .collect::<Vec<_>>()
        });
        start.wait();
        let warm_failures: Vec<_> = (0..CONCURRENT_RECALLS.saturating_mul(3))
            .map(|_| service.recall(plain.clone()))
            .filter(|outcome| !outcome.as_ref().is_ok_and(cites_base_source))
            .map(|outcome| recall_outcome(&outcome))
            .collect();
        let sealed_failures = sealed_reader.join().expect("sealed reader");
        (warm_failures, sealed_failures)
    });
    assert!(warm_failures.is_empty(), "{warm_failures:?}");
    assert!(sealed_failures.is_empty(), "{sealed_failures:?}");
    let stats = service.pinned_view_stats();
    assert_eq!(stats.invalidated, warmed.invalidated, "{stats:?}");
    assert_eq!(stats.built, warmed.built, "{stats:?}");
    let warm_recalls = u64::try_from(CONCURRENT_RECALLS.saturating_mul(3)).expect("recalls");
    assert_eq!(
        stats.reused,
        warmed.reused.saturating_add(warm_recalls),
        "{stats:?}"
    );
}

/// The write-ahead log beside the encrypted scope's key file.
fn sealed_log(root: &std::path::Path) -> std::path::PathBuf {
    let mut path = mneme_store::keytree::db_path(root, &sealed_scope()).into_os_string();
    path.push("-wal");
    std::path::PathBuf::from(path)
}

/// Require that a cold scoped recall and a cold operator recall in the mixed
/// workspace at `root` each charge exactly the work of a single load.
fn assert_cold_recalls_load_once(root: &std::path::Path) {
    let reader = open_reader(root);
    let revision = reader.current_revision().expect("revision");
    drop(reader);
    let plain = lexical_at(revision, "widen scope");
    let mut operator = plain.clone();
    operator.access = mneme_memory::Access::Operator;
    for request in [plain, operator] {
        let cold = cold_recall(root, request.clone());
        // A service already holding a sealed view watches the encrypted scope
        // before its load begins, so its build reads the snapshot and the
        // retained history exactly once; a cold build must charge the same.
        let mut reader = open_reader(root);
        let mut service = mneme_recall::Service::new(&mut reader);
        assert!(reveals_sealed_text(
            &service.recall(sealed_request(revision))
        ));
        let watched = service.recall(request.clone()).expect("watched recall");
        assert_eq!(service.pinned_view_stats().built, 2);
        assert_eq!(recall_fingerprint(&watched), recall_fingerprint(&cold));
        assert_eq!(
            cold.budget.work_used, watched.budget.work_used,
            "{:?}",
            request.access
        );
    }
}

#[test]
fn a_cold_recall_in_a_mixed_workspace_loads_its_view_once() {
    let mut harness = Harness::new();
    add_sealed_source(&mut harness);
    assert_cold_recalls_load_once(&harness.root);
    // The encrypted scope neither request names has no recorded puncture, so
    // revealing it costs no second snapshot: each cold build reads one.
    let reader = open_reader(&harness.root);
    let revision = reader.current_revision().expect("revision");
    drop(reader);
    let plain = lexical_at(revision, "widen scope");
    let mut operator = plain.clone();
    operator.access = mneme_memory::Access::Operator;
    for request in [plain, operator] {
        let mut reader = open_reader(&harness.root);
        let mut service = mneme_recall::Service::new(&mut reader);
        service.recall(request.clone()).expect("cold recall");
        let stats = service.pinned_view_stats();
        assert_eq!(stats.built, 1, "{:?}", request.access);
        assert_eq!(stats.snapshot_loads, 1, "{:?}", request.access);
    }
}

/// Text only the second encrypted fixture source holds.
const SECOND_SEALED_TEXT: &str = "The basalt vault keeps the wombat ledger.";

/// Commit a second source into the encrypted scope, binding another key slot.
fn add_second_sealed_source(harness: &mut Harness) {
    let (record, blob) = mneme_memory::build_source(
        rid(0xa2),
        rev(0xa3),
        &sealed_scope(),
        mneme_memory::SourceOptions {
            bytes: SECOND_SEALED_TEXT.as_bytes(),
            media_type: "text/plain",
            entity: None,
            path_hint: Some("docs/ledger.txt"),
        },
    )
    .expect("second sealed source");
    harness.commit(sealed_scope(), "sealed-source-2", vec![record], vec![blob]);
}

/// Forget the second encrypted source, which punctures its key and records
/// the barrier, so no record requires its erased blob.
fn forget_second_sealed_source(harness: &mut Harness) {
    let forget = mneme_retention::Request {
        actor: "recall-test".to_owned(),
        scope: sealed_scope(),
        base_revision: harness.workspace.current_revision().expect("base"),
        idempotency_key: "forget-second-sealed-source".to_owned(),
        operation: mneme_retention::OperationKind::Forget,
        selector: mneme_retention::Selector::Source(rid(0xa2)),
        effective: None,
        policy: retention_policy(),
    };
    mneme_retention::Engine::new(&mut harness.workspace)
        .execute(forget)
        .expect("forget");
}

#[test]
fn a_recorded_puncture_in_an_unnamed_scope_never_loads_a_cold_view_twice() {
    let mut harness = Harness::new();
    add_sealed_source(&mut harness);
    add_second_sealed_source(&mut harness);
    // A permanent barrier row in a scope neither request names is already
    // there when each cold load begins.
    forget_second_sealed_source(&mut harness);
    let barriers = harness
        .workspace
        .key_puncture_barriers(&sealed_scope())
        .expect("barriers");
    let erased = mneme_core::ContentDigest::of_source_bytes(SECOND_SEALED_TEXT.as_bytes());
    assert!(
        barriers
            .iter()
            .any(|barrier| barrier.digest == Some(erased)),
        "{barriers:?}"
    );
    assert_cold_recalls_load_once(&harness.root);
}

/// Commit [`SEALED_TEXT`] in the encrypted scope and then the same bytes in
/// the plaintext fixture scope, whose record the store backs with the
/// encrypted scope's blob because blobs are addressed by plaintext digest.
fn add_shared_sealed_blob(harness: &mut Harness) -> mneme_core::ContentDigest {
    let digest = add_sealed_source(harness);
    let (record, blob) = mneme_memory::build_source(
        rid(0xa4),
        rev(0xa5),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: SEALED_TEXT.as_bytes(),
            media_type: "text/plain",
            entity: None,
            path_hint: Some("docs/vault-copy.txt"),
        },
    )
    .expect("plaintext copy");
    harness.commit(scope(), "plaintext-copy", vec![record], vec![blob]);
    digest
}

/// Puncture the encrypted scope's key for a blob a warm scoped plaintext
/// reader shares with it, and require that the reader drops its view and
/// answers exactly as a cold reader does, never with the erased text.
fn assert_shared_blob_puncture_drops_the_plaintext_view(
    puncture: fn(&mut Harness, mneme_core::ContentDigest),
) {
    let mut harness = Harness::new();
    let digest = add_shared_sealed_blob(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let request = lexical_at(revision, "quokka passphrase");
    // The default caller is scoped to the plaintext scope alone.
    assert_eq!(request.access, mneme_memory::Access::scopes([scope()]));
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        let warm = service.recall(request.clone());
        assert!(reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    }
    assert_eq!(service.pinned_view_stats().reused, 1);

    puncture(&mut harness, digest);
    let before = service.pinned_view_stats();
    let warm = service.recall(request.clone());
    let after = service.pinned_view_stats();
    let cold = fresh_outcome(&root, request);
    assert!(!reveals_sealed_text(&cold), "{}", recall_outcome(&cold));
    assert!(!reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    assert_eq!(after.reused, before.reused, "{after:?}");
    assert!(after.invalidated > before.invalidated, "{after:?}");
    assert_eq!(recall_outcome(&warm), recall_outcome(&cold));
}

#[test]
fn a_recorded_puncture_of_a_shared_blob_drops_a_warm_plaintext_view() {
    assert_shared_blob_puncture_drops_the_plaintext_view(|harness, digest| {
        let root = harness.root.clone();
        puncture_sealed(&mut harness.workspace, &root, digest);
    });
}

#[test]
fn a_destroyed_key_of_a_shared_blob_drops_a_warm_plaintext_view() {
    assert_shared_blob_puncture_drops_the_plaintext_view(|harness, digest| {
        let generation = harness
            .workspace
            .eligibility_generation()
            .expect("generation");
        destroy_sealed_key(&harness.root, digest, generation);
    });
}

#[test]
fn a_puncture_left_in_the_key_log_drops_the_warm_view() {
    let mut harness = Harness::new();
    let digest = add_sealed_source(&mut harness);
    let root = harness.root.clone();
    let revision = harness.workspace.current_revision().expect("revision");
    let request = sealed_request(revision);
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    for _ in 0..2 {
        assert!(reveals_sealed_text(&service.recall(request.clone())));
    }
    assert_eq!(service.pinned_view_stats().reused, 1);

    let key_file = mneme_store::keytree::db_path(&root, &sealed_scope());
    let before = std::fs::read(&key_file).expect("key file bytes");
    let generation = harness
        .workspace
        .eligibility_generation()
        .expect("generation");
    // The puncturing connection stays open, so its frames stay in the log
    // and the key file itself keeps every byte it had.
    let (mut tree, key_slot) = sealed_slot(&root, digest);
    tree.puncture_slot(key_slot, generation)
        .expect("puncture key slot");
    assert_eq!(std::fs::read(&key_file).expect("key file bytes"), before);
    let log = std::fs::metadata(sealed_log(&root)).expect("key log");
    assert!(log.len() > 0, "the puncture left no frames in the log");

    let stats = service.pinned_view_stats();
    let warm = service.recall(request.clone());
    let after = service.pinned_view_stats();
    assert!(!reveals_sealed_text(&warm), "{}", recall_outcome(&warm));
    assert_eq!(after.reused, stats.reused);
    assert!(after.invalidated > stats.invalidated);
    assert_eq!(
        recall_outcome(&warm),
        recall_outcome(&fresh_outcome(&root, request))
    );
    drop(tree);
}

/// The on-disk blob of the base fixture's retained source.
fn base_source_blob(root: &std::path::Path) -> std::path::PathBuf {
    mneme_store::payload::blob_path(
        root,
        mneme_core::ContentDigest::of_source_bytes(SOURCE_TEXT.as_bytes()),
    )
}

/// Warm `service` on `request`, apply `damage` to the base source blob, and
/// require the next warm recall to refuse exactly as a cold one does.
fn assert_damage_fails_closed(
    service: &mut mneme_recall::Service<'_>,
    root: &std::path::Path,
    request: &mneme_recall::Request,
    damage: impl FnOnce(&std::path::Path),
) {
    let blob = base_source_blob(root);
    let original = std::fs::read(&blob).expect("blob bytes");
    damage(&blob);
    let warm = service.recall(request.clone());
    let mut fresh = open_reader(root);
    let cold = mneme_recall::Service::new(&mut fresh).recall(request.clone());
    assert!(
        matches!(warm, Err(mneme_recall::QueryError::Store(_))),
        "{}",
        recall_outcome(&warm)
    );
    assert_eq!(recall_outcome(&warm), recall_outcome(&cold));
    // Repaired bytes are verified again and served.
    std::fs::write(&blob, original).expect("repair blob");
    let repaired = service.recall(request.clone()).expect("repaired recall");
    assert!(cites_base_source(&repaired));
    assert_eq!(
        recall_fingerprint(&repaired),
        recall_fingerprint(&cold_recall(root, request.clone()))
    );
}

fn remove_blob(blob: &std::path::Path) {
    std::fs::remove_file(blob).expect("remove blob");
}

fn corrupt_blob(blob: &std::path::Path) {
    let mut bytes = std::fs::read(blob).expect("blob bytes");
    bytes.reverse();
    bytes.extend_from_slice(b" tampered");
    std::fs::write(blob, bytes).expect("corrupt blob");
}

/// Overwrite the blob in place with different bytes of the same length and
/// restore its modification time, so only its change time records the write.
fn tamper_in_place(blob: &std::path::Path) {
    use std::io::Write as _;
    let metadata = std::fs::metadata(blob).expect("blob metadata");
    let mut bytes = std::fs::read(blob).expect("blob bytes");
    for byte in &mut bytes {
        *byte ^= 0x20;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(blob)
        .expect("open blob");
    file.write_all(&bytes).expect("overwrite blob");
    file.set_modified(metadata.modified().expect("mtime"))
        .expect("restore mtime");
    drop(file);
    let tampered = std::fs::metadata(blob).expect("tampered metadata");
    assert_eq!(tampered.len(), metadata.len());
    assert_eq!(tampered.modified().ok(), metadata.modified().ok());
}

#[test]
fn an_in_place_rewrite_that_restores_mtime_breaks_the_source_seal() {
    let harness = Harness::new();
    let root = harness.root.clone();
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    let revision = harness.workspace.current_revision().expect("revision");
    let request = lexical_at(revision, "widen scope");
    for _ in 0..2 {
        assert!(cites_base_source(
            &service.recall(request.clone()).expect("warm")
        ));
    }
    let sealed = service.pinned_view_stats();
    assert_eq!(sealed.reused, 1);
    tamper_in_place(&base_source_blob(&root));
    let warm = service.recall(request.clone());
    let stats = service.pinned_view_stats();
    assert_eq!(stats.reused, sealed.reused, "{}", recall_outcome(&warm));
    assert_eq!(stats.invalidated, sealed.invalidated.saturating_add(1));
    let mut fresh = open_reader(&root);
    let cold = mneme_recall::Service::new(&mut fresh).recall(request.clone());
    assert!(
        matches!(cold, Err(mneme_recall::QueryError::Store(_))),
        "{}",
        recall_outcome(&cold)
    );
    // The warm load reads the blob again itself, so it refuses exactly as the
    // cold one even though its handle verified the blob before the rewrite.
    assert_eq!(recall_outcome(&warm), recall_outcome(&cold));
}

#[test]
fn a_damaged_source_blob_fails_warm_and_advanced_recall_closed() {
    let mut harness = Harness::new();
    let root = harness.root.clone();
    let mut reader = open_reader(&root);
    let mut service = mneme_recall::Service::new(&mut reader);
    let revision = harness.workspace.current_revision().expect("revision");
    let request = lexical_at(revision, "widen scope");
    for _ in 0..2 {
        assert!(cites_base_source(
            &service.recall(request.clone()).expect("warm")
        ));
    }
    assert_eq!(service.pinned_view_stats().reused, 1);
    assert_damage_fails_closed(&mut service, &root, &request, remove_blob);
    assert_damage_fails_closed(&mut service, &root, &request, corrupt_blob);

    // A view carried to a new head by a revision delta is checked as well.
    harness.rename_base_entity("Cedar Platform");
    let head = harness.workspace.current_revision().expect("head");
    let advanced_before = service.pinned_view_stats().advanced;
    let at_head = lexical_at(head, "widen scope");
    // Advance the cached view once, move the head, then damage its source.
    assert!(cites_base_source(
        &service.recall(at_head.clone()).expect("advanced")
    ));
    assert!(service.pinned_view_stats().advanced > advanced_before);
    harness.add_filler_entities(2);
    corrupt_blob(&base_source_blob(&root));
    let next = lexical_at(
        harness.workspace.current_revision().expect("next head"),
        "widen scope",
    );
    let warm = service.recall(next.clone());
    let mut fresh = open_reader(&root);
    let cold = mneme_recall::Service::new(&mut fresh).recall(next);
    assert!(matches!(warm, Err(mneme_recall::QueryError::Store(_))));
    assert_eq!(recall_outcome(&warm), recall_outcome(&cold));
}

#[test]
fn the_index_cache_stays_bounded_across_distinct_instants() {
    let harness = Harness::new();
    let mut reader = open_reader(&harness.root);
    let revision = reader.current_revision().expect("revision");
    let mut service = mneme_recall::Service::new(&mut reader);
    for step in 0..24_i64 {
        let mut request = lexical_at(revision, "SQLite");
        request.at = mneme_core::Timestamp::from_nanos(2_000_i64.saturating_add(step));
        service.recall(request).expect("recall");
        assert!(service.cached_index_count() <= mneme_recall::engine::INDEX_CAPACITY);
    }
    assert_eq!(
        service.cached_index_count(),
        mneme_recall::engine::INDEX_CAPACITY
    );
    // Every instant shares one pinned view; only the indexes differ.
    assert_eq!(service.pinned_view_stats().built, 1);
    // The most recent instant is still cached, so it charges no index build.
    let mut latest = lexical_at(revision, "SQLite");
    latest.at = mneme_core::Timestamp::from_nanos(2_023);
    let mut evicted = lexical_at(revision, "SQLite");
    evicted.at = mneme_core::Timestamp::from_nanos(2_000);
    let reused = service.recall(latest).expect("latest");
    let rebuilt = service.recall(evicted).expect("evicted");
    assert!(reused.budget.work_used < rebuilt.budget.work_used);
    assert_eq!(
        service.cached_index_count(),
        mneme_recall::engine::INDEX_CAPACITY
    );
}

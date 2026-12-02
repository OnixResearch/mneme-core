//! Integration and scale regression tests for epistemic-stratified e-graphs
//! (`Action::Union`, two-tier `EClassTable`, lattice congruence closure, and Free Join
//! `FactTrie` recanonicalization).
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::expect_used)] // test assertions use expect for failure diagnostics

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "egglog").expect("scope")
}

fn tagged_rid(prefix: u8, tag: u32) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = prefix;
    let [b0, b1, b2, b3] = tag.to_be_bytes();
    bytes[12] = b0;
    bytes[13] = b1;
    bytes[14] = b2;
    bytes[15] = b3;
    mneme_core::RecordId::from_bytes(bytes)
}

fn tagged_rev(prefix: u8, tag: u32) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = prefix;
    let [b0, b1, b2, b3] = tag.to_be_bytes();
    bytes[12] = b0;
    bytes[13] = b1;
    bytes[14] = b2;
    bytes[15] = b3;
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
    id: mneme_core::RecordId,
    rev: mneme_core::RevisionId,
    label: &str,
    status: mneme_datalog::EpistemicStatus,
) -> mneme_store::RecordDraft {
    let payload = mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("entity-type"),
            mneme_core::Value::symbol("symbol"),
        ),
        (
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(label.to_owned()),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::symbol_dictionary([(
                mneme_core::Symbol::from("status"),
                mneme_core::Value::symbol(status.name()),
            )]),
        ),
    ]);
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id: rev,
        predecessor: None,
        scope: scope(),
        payload,
    }
}

struct RelationDraftSpec<'a> {
    id: mneme_core::RecordId,
    rev: mneme_core::RevisionId,
    relation_type: &'a str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
    status: mneme_datalog::EpistemicStatus,
}

fn relation_draft(spec: RelationDraftSpec<'_>) -> mneme_store::RecordDraft {
    let payload = mneme_core::Payload::new([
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
    ]);
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: spec.id,
        revision_id: spec.rev,
        predecessor: None,
        scope: scope(),
        payload,
    }
}

struct Harness {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
    workspace: mneme_store::Workspace,
}

impl Harness {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().to_path_buf();
        let workspace = mneme_store::Workspace::create(
            &root,
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(1_000),
                )),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("workspace create");
        Self {
            _temp: temp,
            root,
            workspace,
        }
    }

    fn commit_with_blobs(
        &mut self,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) {
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.workspace.current_revision().expect("base rev"),
                actor: "egraph-test".to_owned(),
                scope: scope(),
                idempotency_key: key.to_owned(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }

    fn commit(&mut self, key: &str, records: Vec<mneme_store::RecordDraft>) {
        self.commit_with_blobs(key, records, Vec::new());
    }

    fn build_with(
        &mut self,
        bundle: mneme_datalog::RuleBundle,
        limits: mneme_datalog::Limits,
        egraph_config: mneme_datalog::EGraphConfig,
    ) -> mneme_datalog::Build {
        let revision = self.workspace.current_revision().expect("rev");
        let mut service = mneme_datalog::Service::new(&mut self.workspace);
        service
            .build_with_egraph_config(
                mneme_datalog::BuildRequest {
                    actor: "egraph-test".to_owned(),
                    scope: scope(),
                    revision,
                    bundle,
                    limits,
                    publish: false,
                    incomplete_extents: std::collections::BTreeSet::new(),
                    cancellation: None,
                    access: mneme_memory::Access::Operator,
                    at: None,
                },
                egraph_config,
            )
            .expect("build")
    }

    fn query_all(
        &mut self,
        build: &mneme_datalog::Build,
        predicate: &str,
        limit: usize,
    ) -> mneme_datalog::QueryResult {
        let mut service = mneme_datalog::Service::new(&mut self.workspace);
        service
            .query_build(build, mneme_datalog::Query::all(predicate, limit))
            .expect("query")
    }
}

fn seed_1000_entity_50_cluster_graph(harness: &mut Harness) -> Vec<[mneme_core::RecordId; 20]> {
    const CLUSTERS: usize = 50;
    const CLUSTER_SIZE: usize = 20;
    let mut records = Vec::with_capacity(3_000);
    let mut clusters = Vec::with_capacity(CLUSTERS);
    let mut rel_seq = 1_u32;

    for cluster in 0..CLUSTERS {
        let mut members = [mneme_core::RecordId::from_bytes([0_u8; 16]); CLUSTER_SIZE];
        for (offset, slot) in members.iter_mut().enumerate() {
            let entity_idx = u32::try_from(
                cluster
                    .saturating_mul(CLUSTER_SIZE)
                    .saturating_add(offset)
                    .saturating_add(1),
            )
            .expect("entity idx");
            let eid = tagged_rid(0x10, entity_idx);
            let erev = tagged_rev(0x11, entity_idx);
            records.push(entity_draft(
                eid,
                erev,
                &format!("cluster-{cluster}-member-{offset}"),
                mneme_datalog::EpistemicStatus::Accepted,
            ));
            *slot = eid;
        }
        // Within each cluster of 20:
        // - Members 1..10 linked to anchor member 0 by Accepted `alias_of` (verified external-id).
        // - Members 10..20 linked to anchor member 0 by Proposed `ast_clone_of` (structural clone).
        for (idx, &member) in members.iter().enumerate().skip(1) {
            let (rel_type, status) = if idx < 10 {
                ("alias_of", mneme_datalog::EpistemicStatus::Accepted)
            } else {
                ("ast_clone_of", mneme_datalog::EpistemicStatus::Proposed)
            };
            records.push(relation_draft(RelationDraftSpec {
                id: tagged_rid(0x20, rel_seq),
                rev: tagged_rev(0x21, rel_seq),
                relation_type: rel_type,
                from: members[0],
                to: member,
                status,
            }));
            rel_seq = rel_seq.saturating_add(1);
        }
        clusters.push(members);
    }

    // Add 50 cross-cluster `calls` edges (one per cluster, referencing a non-rep member
    // in each cluster to test canonical rewriting of downstream relations).
    for cluster in 0..CLUSTERS {
        let next_cluster = cluster
            .saturating_add(1)
            .checked_rem(CLUSTERS)
            .expect("non-zero cluster count");
        records.push(relation_draft(RelationDraftSpec {
            id: tagged_rid(0x20, rel_seq),
            rev: tagged_rev(0x21, rel_seq),
            relation_type: "calls",
            from: clusters[cluster][5],
            to: clusters[next_cluster][15],
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
        rel_seq = rel_seq.saturating_add(1);
    }

    harness.commit("seed-1000-entities-50-clusters", records);
    clusters
}

#[test]
fn scale_1000_entities_50_clusters_achieves_at_least_20x_work_and_row_reduction() {
    let mut harness = Harness::new();
    let clusters = seed_1000_entity_50_cluster_graph(&mut harness);

    let scale_limits = mneme_datalog::Limits {
        max_work: 500_000,
        max_time_ms: 300_000,
        max_result_rows: 100_000,
        max_supports_per_fact: 1,
        max_recursion_depth: 32,
    };

    // Baseline: transitive-symmetric `same_as` Datalog closure over the exact same
    // 1,000-entity / 50-cluster `alias_of` + `ast_clone_of` graph.
    let baseline_bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "baseline-same-as".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::new(
                "same-as-alias",
                atom("same_as", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::new(
                "same-as-clone",
                atom("same_as", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("ast_clone_of"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::new(
                "same-as-sym",
                atom("same_as", vec![var("Y"), var("X")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "same_as",
                    vec![var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::new(
                "same-as-trans",
                atom("same_as", vec![var("X"), var("Z")]),
                vec![
                    mneme_datalog::Literal::Positive(atom("same_as", vec![var("X"), var("Y")])),
                    mneme_datalog::Literal::Positive(atom("same_as", vec![var("Y"), var("Z")])),
                ],
            ),
        ],
    });

    // Egglog: Action::Union + epistemic congruence closure.
    let egglog_bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "egglog-union".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::union(
                "union-alias",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::union(
                "union-clone",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("ast_clone_of"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::new(
                "egglog-calls",
                atom("canonical_calls", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("calls"), var("X"), var("Y")],
                ))],
            ),
        ],
    });

    let egglog_build = harness.build_with(
        egglog_bundle,
        scale_limits.clone(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(
        egglog_build.status(),
        mneme_datalog::ExecutionStatus::Complete
    );

    let baseline_build = harness.build_with(
        baseline_bundle,
        scale_limits,
        mneme_datalog::EGraphConfig::default(),
    );

    // Convergence in <= 3 rebuild rounds.
    let rebuild_rounds = egglog_build.eclasses().rebuild_rounds();
    assert!(rebuild_rounds >= 1);
    assert!(rebuild_rounds <= 3);

    // Materialized derived rows comparison:
    // Baseline materializes O(|C|^2) `same_as` rows (up to 20,000);
    // Egglog materializes 0 `same_as` rows + 50 canonical `canonical_calls` rows!
    let baseline_derived_rows = baseline_build.row_count("same_as");
    let egglog_derived_rows = egglog_build.row_count("canonical_calls");
    let baseline_work = baseline_build.work();
    let egglog_work = egglog_build.work();
    assert_eq!(egglog_build.row_count("same_as"), 0);
    assert_eq!(egglog_derived_rows, 50);
    assert!(
        baseline_derived_rows >= egglog_derived_rows * 20,
        "expected >= 20x row reduction: baseline={baseline_derived_rows}, egglog={egglog_derived_rows}"
    );

    // Work-unit reduction >= 20x.
    assert!(egglog_work > 0);
    assert!(
        baseline_work >= egglog_work * 20,
        "expected >= 20x work reduction: baseline={baseline_work}, egglog={egglog_work}, ratio={:.2}x",
        baseline_work as f64 / egglog_work as f64
    );

    // Verify exact canonical representatives and strict Accepted vs Proposed separation.
    let eclasses = egglog_build.eclasses();
    for members in &clusters {
        let rep = members[0].to_value();
        for member in members {
            assert_eq!(eclasses.find_proposed(&member.to_value()), &rep);
        }
        // First 10 members are equivalent in Accepted tier.
        for member in &members[0..10] {
            assert!(eclasses.are_equivalent_accepted(&rep, &member.to_value()));
        }
        // Members 10..20 were only connected via Proposed `ast_clone_of`: NEVER in Accepted tier!
        for member in &members[10..20] {
            assert!(!eclasses.are_equivalent_accepted(&rep, &member.to_value()));
        }
    }

    // Every `canonical_calls` row referenced member[15] (Proposed-merged to rep), so
    // epistemic status MUST be Proposed (zero silent promotion!).
    let calls_result = harness.query_all(&egglog_build, "canonical_calls", 100);
    assert_eq!(calls_result.rows.len(), 50);
    for row in &calls_result.rows {
        assert_eq!(row.epistemic, mneme_datalog::EpistemicStatus::Proposed);
    }
}

#[test]
fn insertion_order_permutation_invariance() {
    let entity_ids: Vec<mneme_core::RecordId> =
        (1_u32..=30).map(|idx| tagged_rid(0x30, idx)).collect();
    let mut base_records = Vec::with_capacity(64);
    for (idx, &eid) in entity_ids.iter().enumerate() {
        let rev_tag = u32::try_from(idx.saturating_add(1)).expect("rev tag");
        base_records.push(entity_draft(
            eid,
            tagged_rev(0x31, rev_tag),
            &format!("e-{idx}"),
            mneme_datalog::EpistemicStatus::Accepted,
        ));
    }
    // 3 clusters of 10 entities each, mixing Accepted alias_of and Proposed ast_clone_of.
    let mut rel_seq = 1_u32;
    for cluster in 0..3_usize {
        let start = cluster.saturating_mul(10);
        for offset in 0..9_usize {
            let (rel_type, status) = if offset < 5 {
                ("alias_of", mneme_datalog::EpistemicStatus::Accepted)
            } else {
                ("ast_clone_of", mneme_datalog::EpistemicStatus::Proposed)
            };
            base_records.push(relation_draft(RelationDraftSpec {
                id: tagged_rid(0x32, rel_seq),
                rev: tagged_rev(0x33, rel_seq),
                relation_type: rel_type,
                from: entity_ids[start.saturating_add(offset)],
                to: entity_ids[start.saturating_add(offset).saturating_add(1)],
                status,
            }));
            rel_seq = rel_seq.saturating_add(1);
        }
        let next_cluster = cluster.saturating_add(1).checked_rem(3).expect("rem 3");
        base_records.push(relation_draft(RelationDraftSpec {
            id: tagged_rid(0x32, rel_seq),
            rev: tagged_rev(0x33, rel_seq),
            relation_type: "calls",
            from: entity_ids[start.saturating_add(3)],
            to: entity_ids[next_cluster.saturating_mul(10).saturating_add(7)],
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
        rel_seq = rel_seq.saturating_add(1);
    }

    let make_bundle = || {
        mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
            id: "perm-invariance".to_owned(),
            version: "1".to_owned(),
            schema_version: 1,
            base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
            complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
            rules: vec![
                mneme_datalog::Rule::union(
                    "union-alias",
                    var("X"),
                    var("Y"),
                    vec![mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("alias_of"), var("X"), var("Y")],
                    ))],
                ),
                mneme_datalog::Rule::union(
                    "union-clone",
                    var("X"),
                    var("Y"),
                    vec![mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("ast_clone_of"), var("X"), var("Y")],
                    ))],
                ),
                mneme_datalog::Rule::new(
                    "canon-calls",
                    atom("canon_calls", vec![var("X"), var("Y")]),
                    vec![mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("calls"), var("X"), var("Y")],
                    ))],
                ),
            ],
        })
    };

    // Permutation 1: forward order.
    let forward = base_records.clone();
    // Permutation 2: reverse order (entities first so refs stay valid, relations reversed).
    let mut reversed = base_records[..30].to_vec();
    let mut rev_rels = base_records[30..].to_vec();
    rev_rels.reverse();
    reversed.extend(rev_rels);
    // Permutation 3: deterministic stride-7 permutation of entities and relations.
    let mut shuffled = Vec::with_capacity(base_records.len());
    for i in 0..30_usize {
        let pos = i.saturating_mul(7).checked_rem(30).expect("rem 30");
        shuffled.push(base_records[pos].clone());
    }
    let rel_count = base_records.len().saturating_sub(30);
    assert!(rel_count > 0);
    for i in 0..rel_count {
        let offset = i
            .saturating_mul(7)
            .checked_rem(rel_count)
            .expect("rem rel_count");
        shuffled.push(base_records[30_usize.saturating_add(offset)].clone());
    }

    let mut snapshots = Vec::with_capacity(3);
    for (idx, perm) in [forward, reversed, shuffled].into_iter().enumerate() {
        let mut harness = Harness::new();
        harness.commit(&format!("perm-{idx}"), perm);
        let build = harness.build_with(
            make_bundle(),
            mneme_datalog::Limits::default(),
            mneme_datalog::EGraphConfig::default(),
        );
        assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
        let rows: Vec<(Vec<mneme_core::Value>, mneme_datalog::EpistemicStatus)> = harness
            .query_all(&build, "canon_calls", 100)
            .rows
            .into_iter()
            .map(|row| (row.values, row.epistemic))
            .collect();
        snapshots.push((
            build.eclasses().accepted_classes(),
            build.eclasses().proposed_classes(),
            rows,
        ));
    }

    assert_eq!(snapshots[0], snapshots[1]);
    assert_eq!(snapshots[0], snapshots[2]);
}

#[test]
fn accepted_times_proposed_non_promotion_and_zero_canonical_mutation() {
    // Test BOTH ID orderings: (A < A') AND (A' < A).
    for (a_tag, a_prime_tag) in [(1_u32, 2_u32), (2_u32, 1_u32)] {
        let mut harness = Harness::new();
        let a = tagged_rid(0x40, a_tag);
        let a_prime = tagged_rid(0x40, a_prime_tag);
        let b = tagged_rid(0x40, 10);
        let target = tagged_rid(0x40, 20);
        let canonical_rep = a.min(a_prime);

        harness.commit(
            "seed",
            vec![
                entity_draft(
                    a,
                    tagged_rev(0x41, 1),
                    "A",
                    mneme_datalog::EpistemicStatus::Accepted,
                ),
                entity_draft(
                    a_prime,
                    tagged_rev(0x41, 2),
                    "A-prime",
                    mneme_datalog::EpistemicStatus::Accepted,
                ),
                entity_draft(
                    b,
                    tagged_rev(0x41, 3),
                    "B",
                    mneme_datalog::EpistemicStatus::Accepted,
                ),
                entity_draft(
                    target,
                    tagged_rev(0x41, 4),
                    "Target",
                    mneme_datalog::EpistemicStatus::Accepted,
                ),
                // Accepted calls(A, B)
                relation_draft(RelationDraftSpec {
                    id: tagged_rid(0x42, 1),
                    rev: tagged_rev(0x43, 1),
                    relation_type: "calls",
                    from: a,
                    to: b,
                    status: mneme_datalog::EpistemicStatus::Accepted,
                }),
                // Accepted tagged(A', Target)
                relation_draft(RelationDraftSpec {
                    id: tagged_rid(0x42, 2),
                    rev: tagged_rev(0x43, 2),
                    relation_type: "tagged",
                    from: a_prime,
                    to: target,
                    status: mneme_datalog::EpistemicStatus::Accepted,
                }),
                // Proposed ast_clone_of(A, A')
                relation_draft(RelationDraftSpec {
                    id: tagged_rid(0x42, 3),
                    rev: tagged_rev(0x43, 3),
                    relation_type: "ast_clone_of",
                    from: a,
                    to: a_prime,
                    status: mneme_datalog::EpistemicStatus::Proposed,
                }),
            ],
        );
        let rev_before = harness.workspace.current_revision().expect("rev before");

        let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
            id: "non-promotion".to_owned(),
            version: "1".to_owned(),
            schema_version: 1,
            base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
            complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
            rules: vec![
                mneme_datalog::Rule::union(
                    "union-clone",
                    var("X"),
                    var("Y"),
                    vec![mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("ast_clone_of"), var("X"), var("Y")],
                    ))],
                ),
                mneme_datalog::Rule::new(
                    "joined-call-tag",
                    atom("tagged_call", vec![var("X"), var("B"), var("T")]),
                    vec![
                        mneme_datalog::Literal::Positive(atom(
                            "relation",
                            vec![sym("calls"), var("X"), var("B")],
                        )),
                        mneme_datalog::Literal::Positive(atom(
                            "relation",
                            vec![sym("tagged"), var("X"), var("T")],
                        )),
                    ],
                ),
            ],
        });

        let build = harness.build_with(
            bundle,
            mneme_datalog::Limits::default(),
            mneme_datalog::EGraphConfig::default(),
        );
        assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);

        // Zero canonical workspace mutation!
        let rev_after = harness.workspace.current_revision().expect("rev after");
        assert_eq!(rev_before, rev_after);

        // Strict separation of Accepted vs Proposed tiers.
        assert!(
            !build
                .eclasses()
                .are_equivalent_accepted(&a.to_value(), &a_prime.to_value())
        );
        assert!(
            build
                .eclasses()
                .are_equivalent_proposed(&a.to_value(), &a_prime.to_value())
        );
        assert_eq!(build.eclasses().find_accepted(&a.to_value()), &a.to_value());
        assert_eq!(
            build.eclasses().find_accepted(&a_prime.to_value()),
            &a_prime.to_value()
        );
        assert_eq!(
            build.eclasses().find_proposed(&a.to_value()),
            &canonical_rep.to_value()
        );

        // Joining Accepted `calls(A, B)` with Accepted `tagged(A', Target)` via Proposed
        // `union(A, A')` MUST yield EpistemicStatus::Proposed (zero silent promotion).
        let joined = harness.query_all(&build, "tagged_call", 16);
        assert_eq!(joined.rows.len(), 1);
        assert_eq!(
            joined.rows[0].values,
            vec![canonical_rep.to_value(), b.to_value(), target.to_value()]
        );
        assert_eq!(
            joined.rows[0].epistemic,
            mneme_datalog::EpistemicStatus::Proposed
        );
    }
}

#[test]
fn congruence_closure_cascade_over_free_join_tries() {
    let mut harness = Harness::new();
    let a1 = tagged_rid(0x50, 1);
    let a2 = tagged_rid(0x50, 2);
    let b1 = tagged_rid(0x50, 3);
    let b2 = tagged_rid(0x50, 4);

    harness.commit(
        "congruence-seed",
        vec![
            entity_draft(
                a1,
                tagged_rev(0x51, 1),
                "a1",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                a2,
                tagged_rev(0x51, 2),
                "a2",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                b1,
                tagged_rev(0x51, 3),
                "b1",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                b2,
                tagged_rev(0x51, 4),
                "b2",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            // a1 == a2 (Accepted)
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x52, 1),
                rev: tagged_rev(0x53, 1),
                relation_type: "alias_of",
                from: a1,
                to: a2,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            // parent(a1, b1) and parent(a2, b2) -> congruence implies b1 == b2!
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x52, 2),
                rev: tagged_rev(0x53, 2),
                relation_type: "unique_child",
                from: a1,
                to: b1,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x52, 3),
                rev: tagged_rev(0x53, 3),
                relation_type: "unique_child",
                from: a2,
                to: b2,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
    );

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "congruence-cascade".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::union(
                "union-alias",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            ),
            // 2-atom Free Join congruence rule: once a1 == a2 collapses tries, b1 == b2 fires!
            mneme_datalog::Rule::union(
                "congruent-child",
                var("Y1"),
                var("Y2"),
                vec![
                    mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("unique_child"), var("X"), var("Y1")],
                    )),
                    mneme_datalog::Literal::Positive(atom(
                        "relation",
                        vec![sym("unique_child"), var("X"), var("Y2")],
                    )),
                    mneme_datalog::Literal::Compare {
                        op: mneme_datalog::CompareOp::Ne,
                        left: var("Y1"),
                        right: var("Y2"),
                    },
                ],
            ),
        ],
    });

    let build = harness.build_with(
        bundle,
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(
        build
            .eclasses()
            .are_equivalent_accepted(&a1.to_value(), &a2.to_value())
    );
    assert!(
        build
            .eclasses()
            .are_equivalent_accepted(&b1.to_value(), &b2.to_value())
    );
    assert_eq!(
        build.eclasses().find_accepted(&b2.to_value()),
        &b1.to_value()
    );
    assert!(build.eclasses().rebuild_rounds() >= 2);
    assert!(build.eclasses().rebuild_rounds() <= 3);
}

#[test]
fn lattice_merge_functional_head_with_epistemic_non_promotion() {
    let mut harness = Harness::new();
    let e1 = tagged_rid(0x60, 1);
    let e2 = tagged_rid(0x60, 2);

    harness.commit(
        "lattice-seed",
        vec![
            entity_draft(
                e1,
                tagged_rev(0x61, 1),
                "alpha",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                e2,
                tagged_rev(0x61, 2),
                "zeta",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            // Proposed union e1 == e2 (e1 < e2, so e1 is canonical rep).
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x62, 1),
                rev: tagged_rev(0x63, 1),
                relation_type: "ast_clone_of",
                from: e1,
                to: e2,
                status: mneme_datalog::EpistemicStatus::Proposed,
            }),
        ],
    );

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "lattice-merge".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
        ]),
        rules: vec![
            mneme_datalog::Rule::union(
                "union-clone",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("ast_clone_of"), var("X"), var("Y")],
                ))],
            ),
            // Max over labels: "zeta" (from e2, Proposed-rewritten to e1) > "alpha" (from e1, Accepted)
            // -> winning value "zeta" MUST carry EpistemicStatus::Proposed!
            mneme_datalog::Rule::new(
                "max-label",
                atom("cluster_max_label", vec![var("E"), var("L")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("E"), var("K"), var("L")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 1,
                op: mneme_datalog::LatticeOp::Max,
            }),
            // Min over labels: "alpha" (from e1, Accepted) < "zeta" -> stays EpistemicStatus::Accepted!
            mneme_datalog::Rule::new(
                "min-label",
                atom("cluster_min_label", vec![var("E"), var("L")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("E"), var("K"), var("L")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 1,
                op: mneme_datalog::LatticeOp::Min,
            }),
            // SetUnion over labels: {"alpha", "zeta"} depends on both -> EpistemicStatus::Proposed!
            mneme_datalog::Rule::new(
                "all-labels",
                atom("cluster_label_set", vec![var("E"), var("L")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("E"), var("K"), var("L")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 1,
                op: mneme_datalog::LatticeOp::SetUnion,
            }),
        ],
    });

    let build = harness.build_with(
        bundle,
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);

    let max_res = harness.query_all(&build, "cluster_max_label", 16);
    assert_eq!(max_res.rows.len(), 1);
    assert_eq!(
        max_res.rows[0].values,
        vec![e1.to_value(), mneme_core::Value::string("zeta")]
    );
    assert_eq!(
        max_res.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Proposed
    );

    let min_res = harness.query_all(&build, "cluster_min_label", 16);
    assert_eq!(min_res.rows.len(), 1);
    assert_eq!(
        min_res.rows[0].values,
        vec![e1.to_value(), mneme_core::Value::string("alpha")]
    );
    assert_eq!(
        min_res.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );

    let set_res = harness.query_all(&build, "cluster_label_set", 16);
    assert_eq!(set_res.rows.len(), 1);
    assert_eq!(
        set_res.rows[0].values,
        vec![
            e1.to_value(),
            mneme_core::Value::set([
                mneme_core::Value::string("alpha"),
                mneme_core::Value::string("zeta"),
            ]),
        ]
    );
    assert_eq!(
        set_res.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Proposed
    );
}

#[test]
fn budget_and_egraph_bounds_fail_closed() {
    let mut harness = Harness::new();
    let mut records = Vec::with_capacity(40);
    for i in 1_u32..=20 {
        records.push(entity_draft(
            tagged_rid(0x70, i),
            tagged_rev(0x71, i),
            &format!("n-{i}"),
            mneme_datalog::EpistemicStatus::Accepted,
        ));
    }
    for i in 1_u32..20 {
        records.push(relation_draft(RelationDraftSpec {
            id: tagged_rid(0x72, i),
            rev: tagged_rev(0x73, i),
            relation_type: "alias_of",
            from: tagged_rid(0x70, i),
            to: tagged_rid(0x70, i.saturating_add(1)),
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
    }
    harness.commit("budget-seed", records);

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "budget-egraph".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("relation".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![mneme_datalog::Rule::union(
            "union-alias",
            var("X"),
            var("Y"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        )],
    });

    // 1. Tight union cap fails closed as Partial.
    let union_capped = harness.build_with(
        bundle.clone(),
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig {
            max_rebuild_rounds: 32,
            max_unions: 3,
        },
    );
    assert_eq!(
        union_capped.status(),
        mneme_datalog::ExecutionStatus::Partial
    );
    assert!(union_capped.limit_reached());
    assert_eq!(union_capped.eclasses().total_unions(), 3);

    // 2. Zero rebuild round cap fails closed as Partial.
    let round_capped = harness.build_with(
        bundle.clone(),
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig {
            max_rebuild_rounds: 0,
            max_unions: 1_000,
        },
    );
    assert_eq!(
        round_capped.status(),
        mneme_datalog::ExecutionStatus::Partial
    );
    assert!(round_capped.limit_reached());
    assert_eq!(round_capped.eclasses().rebuild_rounds(), 0);

    // 3. Tight work budget fails closed as Timeout.
    let work_capped = harness.build_with(
        bundle,
        mneme_datalog::Limits {
            max_work: 5,
            ..mneme_datalog::Limits::default()
        },
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(
        work_capped.status(),
        mneme_datalog::ExecutionStatus::Timeout
    );
    assert!(work_capped.limit_reached());
}

#[test]
fn rule_validation_rejects_invalid_egraph_actions_and_lattice_heads() {
    let base_predicates = std::collections::BTreeMap::from([("relation".to_owned(), 3)]);
    let complete_predicates = std::collections::BTreeSet::from(["relation".to_owned()]);

    // 1. Unbound variable in Action::Union.
    let unsafe_union = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "bad-union".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![mneme_datalog::Rule::union(
            "r1",
            var("X"),
            var("UNBOUND"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        )],
    });
    let diags = unsafe_union
        .validate()
        .expect_err("must reject unbound action var");
    assert!(diags.iter().any(|d| d.code == "unsafe-action-variable"));

    // 2. Out-of-bounds lattice merge column.
    let bad_col = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "bad-col".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![
            mneme_datalog::Rule::new(
                "r1",
                atom("scores", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 2,
                op: mneme_datalog::LatticeOp::Max,
            }),
        ],
    });
    let diags = bad_col
        .validate()
        .expect_err("must reject out-of-bounds lattice col");
    assert!(
        diags
            .iter()
            .any(|d| d.code == "lattice-column-out-of-bounds")
    );

    // 3. Conflicting lattice merges on the same head predicate.
    let conflicting = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "conflict".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![
            mneme_datalog::Rule::new(
                "r1",
                atom("scores", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 1,
                op: mneme_datalog::LatticeOp::Max,
            }),
            mneme_datalog::Rule::new(
                "r2",
                atom("scores", vec![var("X"), var("Y")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            )
            .with_lattice_merge(mneme_datalog::LatticeMerge {
                column: 1,
                op: mneme_datalog::LatticeOp::Min,
            }),
        ],
    });
    let diags = conflicting
        .validate()
        .expect_err("must reject conflicting lattice specs");
    assert!(diags.iter().any(|d| d.code == "conflicting-lattice-merge"));

    // 4. Reserved union head predicate referenced in body.
    let reserved_body = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "reserved".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates,
        rules: vec![mneme_datalog::Rule::new(
            "r1",
            atom("leak", vec![var("X"), var("Y")]),
            vec![mneme_datalog::Literal::Positive(atom(
                mneme_datalog::UNION_HEAD_PREDICATE,
                vec![var("X"), var("Y")],
            ))],
        )],
    });
    let diags = reserved_body
        .validate()
        .expect_err("must reject reserved predicate in body");
    assert!(diags.iter().any(|d| d.code == "reserved-predicate"));
}

#[test]
fn federated_vaults_merge_shared_label_entities_via_egraph_union() {
    let mut primary = Harness::new();
    let mut secondary = Harness::new();

    let p_id = tagged_rid(0x80, 1);
    let s_id = tagged_rid(0x80, 2);
    let target_id = tagged_rid(0x80, 3);

    primary.commit(
        "primary-seed",
        vec![
            entity_draft(
                p_id,
                tagged_rev(0x81, 1),
                "ext:shared-service",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                target_id,
                tagged_rev(0x81, 2),
                "db:main",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x82, 1),
                rev: tagged_rev(0x83, 1),
                relation_type: "calls",
                from: p_id,
                to: target_id,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
    );
    secondary.commit(
        "secondary-seed",
        vec![entity_draft(
            s_id,
            tagged_rev(0x81, 3),
            "ext:shared-service",
            mneme_datalog::EpistemicStatus::Accepted,
        )],
    );

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "federated-egraph".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("vault_entity".to_owned(), 4),
            ("vault_relation".to_owned(), 4),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "vault_entity".to_owned(),
            "vault_relation".to_owned(),
        ]),
        rules: vec![
            mneme_datalog::Rule::union(
                "federated-shared-label",
                var("IdA"),
                var("IdB"),
                vec![
                    mneme_datalog::Literal::Positive(atom(
                        "vault_entity",
                        vec![var("VA"), var("IdA"), var("Kind"), var("Label")],
                    )),
                    mneme_datalog::Literal::Positive(atom(
                        "vault_entity",
                        vec![var("VB"), var("IdB"), var("Kind"), var("Label")],
                    )),
                    mneme_datalog::Literal::Compare {
                        op: mneme_datalog::CompareOp::Ne,
                        left: var("IdA"),
                        right: var("IdB"),
                    },
                ],
            ),
            mneme_datalog::Rule::new(
                "unified-calls",
                atom("unified_calls", vec![var("From"), var("To")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "vault_relation",
                    vec![var("V"), sym("calls"), var("From"), var("To")],
                ))],
            ),
        ],
    });

    let rev = primary.workspace.current_revision().expect("primary rev");
    let mut service = mneme_datalog::Service::new(&mut primary.workspace);
    let build = service
        .build_federated(mneme_datalog::FederatedBuildRequest {
            request: mneme_datalog::BuildRequest {
                actor: "egraph-test".to_owned(),
                scope: scope(),
                revision: rev,
                bundle,
                limits: mneme_datalog::Limits::default(),
                publish: false,
                incomplete_extents: std::collections::BTreeSet::new(),
                cancellation: None,
                access: mneme_memory::Access::Operator,
                at: None,
            },
            attachments: vec![mneme_datalog::VaultAttachment {
                alias: "secondary".to_owned(),
                root: secondary.root.clone(),
                revision: None,
            }],
        })
        .expect("federated build");

    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(
        build
            .eclasses()
            .are_equivalent_accepted(&p_id.to_value(), &s_id.to_value())
    );
    assert_eq!(
        build.eclasses().find_accepted(&s_id.to_value()),
        &p_id.to_value()
    );
    let calls = service
        .query_build(&build, mneme_datalog::Query::all("unified_calls", 16))
        .expect("query");
    assert_eq!(calls.rows.len(), 1);
    assert_eq!(
        calls.rows[0].values,
        vec![p_id.to_value(), target_id.to_value()]
    );
    assert_eq!(
        calls.rows[0].epistemic,
        mneme_datalog::EpistemicStatus::Accepted
    );
}

fn source_draft(
    id: mneme_core::RecordId,
    rev: mneme_core::RevisionId,
    body: &str,
) -> (mneme_store::RecordDraft, mneme_store::SourceBlobDraft) {
    mneme_memory::build_source(
        id,
        rev,
        &scope(),
        mneme_memory::SourceOptions {
            media_type: "text/plain",
            bytes: body.as_bytes(),
            entity: None,
            path_hint: None,
        },
    )
    .expect("build source")
}

fn revised_relation_draft(
    spec: RelationDraftSpec<'_>,
    predecessor: mneme_core::RevisionId,
) -> mneme_store::RecordDraft {
    let mut draft = relation_draft(spec);
    draft.predecessor = Some(predecessor);
    draft
}

#[test]
fn algebraic_rewrite_saturation_and_cost_based_extraction() {
    let mut harness = Harness::new();
    let x = tagged_rid(0x90, 1);
    let y = tagged_rid(0x90, 2);
    harness.commit(
        "alg-seed",
        vec![
            entity_draft(
                x,
                tagged_rev(0x91, 1),
                "x",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                y,
                tagged_rev(0x91, 2),
                "y",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x92, 1),
                rev: tagged_rev(0x93, 1),
                relation_type: "pair",
                from: x,
                to: y,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
    );

    let zero = mneme_core::Value::integer(0);
    let one = mneme_core::Value::integer(1);
    let two = mneme_core::Value::integer(2);

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "algebraic-rewrites".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
        ]),
        rules: vec![
            // Materialize `add(X, 0)` and bind its Skolem e-class ID into `add_zero_node(X, E)`.
            mneme_datalog::Rule::make(
                "mk-add-zero",
                atom("add_zero_node", vec![var("X"), var("E")]),
                "add",
                vec![
                    mneme_datalog::TermExpr::var("X"),
                    mneme_datalog::TermExpr::constant(zero.clone()),
                ],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            // Identity rewrite: `add(X, 0) = X`.
            mneme_datalog::Rule::union_expr(
                "rewrite-add-zero",
                mneme_datalog::TermExpr::apply(
                    "add",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::constant(zero.clone()),
                    ],
                ),
                mneme_datalog::TermExpr::var("X"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            // Strength reduction: `mul(X, 2) = shl(X, 1)`.
            mneme_datalog::Rule::make(
                "mk-mul-two",
                atom("mul_two_node", vec![var("X"), var("E")]),
                "mul",
                vec![
                    mneme_datalog::TermExpr::var("X"),
                    mneme_datalog::TermExpr::constant(two.clone()),
                ],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            mneme_datalog::Rule::union_expr(
                "rewrite-mul-to-shl",
                mneme_datalog::TermExpr::apply(
                    "mul",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::constant(two.clone()),
                    ],
                ),
                mneme_datalog::TermExpr::apply(
                    "shl",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::constant(one.clone()),
                    ],
                ),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            // Commutativity (cyclic e-class!): `add(X, Y) = add(Y, X)`.
            mneme_datalog::Rule::make(
                "mk-add-pair",
                atom("add_pair_node", vec![var("X"), var("Y"), var("E")]),
                "add",
                vec![
                    mneme_datalog::TermExpr::var("X"),
                    mneme_datalog::TermExpr::var("Y"),
                ],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("pair"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::union_expr(
                "rewrite-add-comm",
                mneme_datalog::TermExpr::apply(
                    "add",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::var("Y"),
                    ],
                ),
                mneme_datalog::TermExpr::apply(
                    "add",
                    vec![
                        mneme_datalog::TermExpr::var("Y"),
                        mneme_datalog::TermExpr::var("X"),
                    ],
                ),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("pair"), var("X"), var("Y")],
                ))],
            ),
        ],
    });

    let build = harness.build_with(
        bundle,
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(build.eclasses().enode_count() >= 6);

    // 1. `add(x, 0) = x`: AST-size extraction picks leaf `x` (cost 1).
    let add_zero_id = mneme_datalog::skolem_eclass_id("add", &[x.to_value(), zero]);
    assert!(
        build
            .eclasses()
            .are_equivalent_accepted(&add_zero_id, &x.to_value())
    );
    let extracted_add_zero = build
        .extract_term(
            &add_zero_id,
            mneme_datalog::EpistemicStatus::Accepted,
            &mneme_datalog::AstSizeCost,
        )
        .expect("extract add(x, 0)");
    assert_eq!(
        extracted_add_zero.term,
        mneme_datalog::TermExpr::constant(x.to_value())
    );
    assert_eq!(extracted_add_zero.cost, 1);
    assert_eq!(
        extracted_add_zero.status,
        mneme_datalog::EpistemicStatus::Accepted
    );

    // 2. `mul(x, 2) = shl(x, 1)`: WeightedCost prefers cheaper `shl` over expensive `mul`.
    let mul_id = mneme_datalog::skolem_eclass_id("mul", &[x.to_value(), two]);
    let shl_id = mneme_datalog::skolem_eclass_id("shl", &[x.to_value(), one.clone()]);
    assert!(build.eclasses().are_equivalent_accepted(&mul_id, &shl_id));
    let weighted = mneme_datalog::WeightedCost {
        constructor_weights: std::collections::BTreeMap::from([
            ("mul".to_owned(), 10),
            ("shl".to_owned(), 1),
        ]),
        default_node_weight: 2,
        leaf_weight: 1,
    };
    let extracted_shl = build
        .extract_term(&mul_id, mneme_datalog::EpistemicStatus::Accepted, &weighted)
        .expect("extract mul(x, 2) -> shl(x, 1)");
    assert_eq!(
        extracted_shl.term,
        mneme_datalog::TermExpr::apply(
            "shl",
            vec![
                mneme_datalog::TermExpr::constant(x.to_value()),
                mneme_datalog::TermExpr::constant(one),
            ],
        )
    );
    assert_eq!(extracted_shl.cost, 3);
    assert!(extracted_shl.display_sexp().starts_with("(shl "));
    assert!(extracted_shl.display_call().starts_with("shl("));

    // 3. Cyclic commutativity `add(x, y) = add(y, x)` terminates deterministically,
    // breaking ties by lexicographically smaller canonical S-expression (`add(x, y)` since x < y).
    let add_xy_id = mneme_datalog::skolem_eclass_id("add", &[x.to_value(), y.to_value()]);
    let add_yx_id = mneme_datalog::skolem_eclass_id("add", &[y.to_value(), x.to_value()]);
    assert!(
        build
            .eclasses()
            .are_equivalent_accepted(&add_xy_id, &add_yx_id)
    );
    let enodes_in_class = build
        .eclasses()
        .enodes_for_class(&add_xy_id, mneme_datalog::EpistemicStatus::Accepted);
    assert_eq!(enodes_in_class.len(), 2);
    let extracted_comm = build
        .extract_term(
            &add_yx_id,
            mneme_datalog::EpistemicStatus::Accepted,
            &mneme_datalog::AstSizeCost,
        )
        .expect("extract cyclic add(x, y)");
    assert_eq!(
        extracted_comm.term,
        mneme_datalog::TermExpr::apply(
            "add",
            vec![
                mneme_datalog::TermExpr::constant(x.to_value()),
                mneme_datalog::TermExpr::constant(y.to_value()),
            ],
        )
    );
    assert_eq!(extracted_comm.cost, 3);

    // 4. Direct self-cycle safety: `a = f(a)` extracts leaf `a`, and pure Skolem cycle `e = f(e)` returns None.
    let mut table = mneme_datalog::EClassTable::new();
    let a = mneme_core::Value::symbol("a");
    let (fa, _) = table
        .intern_enode(
            "f",
            vec![a.clone()],
            mneme_datalog::EpistemicStatus::Accepted,
            100,
        )
        .expect("intern f(a)");
    table.union(&a, &fa, mneme_datalog::EpistemicStatus::Accepted);
    let ext_a = table
        .extract(
            &fa,
            mneme_datalog::EpistemicStatus::Accepted,
            &mneme_datalog::AstSizeCost,
        )
        .expect("extract a = f(a)");
    assert_eq!(ext_a.term, mneme_datalog::TermExpr::constant(a));
    assert_eq!(ext_a.cost, 1);

    let pure_skolem = mneme_datalog::skolem_eclass_id("loop", &[]);
    let (self_loop, _) = table
        .intern_enode(
            "loop_step",
            vec![pure_skolem.clone()],
            mneme_datalog::EpistemicStatus::Accepted,
            100,
        )
        .expect("intern loop_step");
    table.union(
        &pure_skolem,
        &self_loop,
        mneme_datalog::EpistemicStatus::Accepted,
    );
    assert!(
        table
            .extract(
                &pure_skolem,
                mneme_datalog::EpistemicStatus::Accepted,
                &mneme_datalog::AstSizeCost,
            )
            .is_none()
    );
}

#[test]
fn algebraic_epistemic_stratification_and_extraction_non_promotion() {
    let mut harness = Harness::new();
    let a = tagged_rid(0x94, 1);
    let b = tagged_rid(0x94, 2);
    harness.commit(
        "epi-alg-seed",
        vec![
            entity_draft(
                a,
                tagged_rev(0x95, 1),
                "a",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                b,
                tagged_rev(0x95, 2),
                "b",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            // Accepted `op(a, b)` + Proposed `approx_shortcut(a, b)` + Proposed `clone(a, b)`.
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x96, 1),
                rev: tagged_rev(0x97, 1),
                relation_type: "exact_op",
                from: a,
                to: b,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x96, 2),
                rev: tagged_rev(0x97, 2),
                relation_type: "approx_shortcut",
                from: a,
                to: b,
                status: mneme_datalog::EpistemicStatus::Proposed,
            }),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x96, 3),
                rev: tagged_rev(0x97, 3),
                relation_type: "clone_of",
                from: a,
                to: b,
                status: mneme_datalog::EpistemicStatus::Proposed,
            }),
        ],
    );

    let one = mneme_core::Value::integer(1);
    let two = mneme_core::Value::integer(2);
    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "epi-alg".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
        ]),
        rules: vec![
            // Accepted: build `mul(A, 2)` and `wrap(A)`, `wrap(B)`.
            mneme_datalog::Rule::make(
                "mk-mul",
                atom("mul_expr", vec![var("X"), var("E")]),
                "mul",
                vec![
                    mneme_datalog::TermExpr::var("X"),
                    mneme_datalog::TermExpr::constant(two.clone()),
                ],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("exact_op"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::make(
                "mk-wrap",
                atom("wrap_expr", vec![var("X"), var("E")]),
                "wrap",
                vec![mneme_datalog::TermExpr::var("X")],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            // Proposed shortcut: `mul(X, 2) = fast(X, 1)`.
            mneme_datalog::Rule::union_expr(
                "proposed-shortcut",
                mneme_datalog::TermExpr::apply(
                    "mul",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::constant(two.clone()),
                    ],
                ),
                mneme_datalog::TermExpr::apply(
                    "fast",
                    vec![
                        mneme_datalog::TermExpr::var("X"),
                        mneme_datalog::TermExpr::constant(one.clone()),
                    ],
                ),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("approx_shortcut"), var("X"), var("Y")],
                ))],
            ),
            // Proposed union: `a == b`.
            mneme_datalog::Rule::union(
                "proposed-clone-union",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("clone_of"), var("X"), var("Y")],
                ))],
            ),
        ],
    });

    let build = harness.build_with(
        bundle,
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);

    let weighted = mneme_datalog::WeightedCost {
        constructor_weights: std::collections::BTreeMap::from([
            ("mul".to_owned(), 20),
            ("fast".to_owned(), 1),
        ]),
        default_node_weight: 2,
        leaf_weight: 1,
    };
    let mul_id = mneme_datalog::skolem_eclass_id("mul", &[a.to_value(), two.clone()]);

    // Accepted extraction MUST ignore Proposed `fast(a, 1)` shortcut!
    let acc_ext = build
        .extract_term(&mul_id, mneme_datalog::EpistemicStatus::Accepted, &weighted)
        .expect("accepted extraction");
    assert_eq!(
        acc_ext.term,
        mneme_datalog::TermExpr::apply(
            "mul",
            vec![
                mneme_datalog::TermExpr::constant(a.to_value()),
                mneme_datalog::TermExpr::constant(two),
            ],
        )
    );
    assert_eq!(acc_ext.status, mneme_datalog::EpistemicStatus::Accepted);

    // Proposed extraction picks cheaper `fast(a, 1)` and MUST mark status == Proposed!
    let prop_ext = build
        .extract_term(&mul_id, mneme_datalog::EpistemicStatus::Proposed, &weighted)
        .expect("proposed extraction");
    assert_eq!(
        prop_ext.term,
        mneme_datalog::TermExpr::apply(
            "fast",
            vec![
                mneme_datalog::TermExpr::constant(a.to_value()),
                mneme_datalog::TermExpr::constant(one),
            ],
        )
    );
    assert_eq!(prop_ext.status, mneme_datalog::EpistemicStatus::Proposed);

    // Accepted congruence closure MUST NOT merge `wrap(a)` and `wrap(b)` through Proposed `a == b`!
    let wrap_a = mneme_datalog::skolem_eclass_id("wrap", &[a.to_value()]);
    let wrap_b = mneme_datalog::skolem_eclass_id("wrap", &[b.to_value()]);
    assert!(!build.eclasses().are_equivalent_accepted(&wrap_a, &wrap_b));
    assert!(build.eclasses().are_equivalent_proposed(&wrap_a, &wrap_b));

    // Accepted extraction of `wrap(b)` returns `wrap(b)` (`Accepted`), NEVER `wrap(a)`.
    let wrap_b_acc = build
        .extract_term(
            &wrap_b,
            mneme_datalog::EpistemicStatus::Accepted,
            &mneme_datalog::AstSizeCost,
        )
        .expect("wrap(b) accepted");
    assert_eq!(
        wrap_b_acc.term,
        mneme_datalog::TermExpr::apply(
            "wrap",
            vec![mneme_datalog::TermExpr::constant(b.to_value())]
        )
    );
    assert_eq!(wrap_b_acc.status, mneme_datalog::EpistemicStatus::Accepted);

    // Proposed extraction of `wrap(b)` picks lex-smaller `wrap(a)` and marks it `Proposed`!
    let wrap_b_prop = build
        .extract_term(
            &wrap_b,
            mneme_datalog::EpistemicStatus::Proposed,
            &mneme_datalog::AstSizeCost,
        )
        .expect("wrap(b) proposed");
    assert_eq!(
        wrap_b_prop.term,
        mneme_datalog::TermExpr::apply(
            "wrap",
            vec![mneme_datalog::TermExpr::constant(a.to_value())]
        )
    );
    assert_eq!(wrap_b_prop.status, mneme_datalog::EpistemicStatus::Proposed);
}

#[test]
fn nested_make_congruence_closure_propagates_bottom_up() {
    let mut harness = Harness::new();
    let a = tagged_rid(0x98, 1);
    let b = tagged_rid(0x98, 2);
    let c = tagged_rid(0x98, 3);
    let d = tagged_rid(0x98, 4);
    harness.commit(
        "nested-make-seed",
        vec![
            entity_draft(
                a,
                tagged_rev(0x99, 1),
                "a",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                b,
                tagged_rev(0x99, 2),
                "b",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                c,
                tagged_rev(0x99, 3),
                "c",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                d,
                tagged_rev(0x99, 4),
                "d",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            // Accepted `a == b`
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x9a, 1),
                rev: tagged_rev(0x9b, 1),
                relation_type: "alias_of",
                from: a,
                to: b,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
            // Proposed `c == d`
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0x9a, 2),
                rev: tagged_rev(0x9b, 2),
                relation_type: "maybe_alias",
                from: c,
                to: d,
                status: mneme_datalog::EpistemicStatus::Proposed,
            }),
        ],
    );

    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "nested-make".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "entity".to_owned(),
            "relation".to_owned(),
        ]),
        rules: vec![
            // Materialize nested `f(g(X))` via Action::Make bound into `fg_node(X, E)`.
            mneme_datalog::Rule::make(
                "mk-fg",
                atom("fg_node", vec![var("X"), var("E")]),
                "f",
                vec![mneme_datalog::TermExpr::apply(
                    "g",
                    vec![mneme_datalog::TermExpr::var("X")],
                )],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "entity",
                    vec![var("X"), sym("symbol"), var("L")],
                ))],
            ),
            mneme_datalog::Rule::union(
                "union-accepted",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            ),
            mneme_datalog::Rule::union(
                "union-proposed",
                var("X"),
                var("Y"),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("maybe_alias"), var("X"), var("Y")],
                ))],
            ),
        ],
    });

    let build = harness.build_with(
        bundle,
        mneme_datalog::Limits::default(),
        mneme_datalog::EGraphConfig::default(),
    );
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);

    // `f(g(a))` and `f(g(b))` MUST be equivalent in Accepted tier via bottom-up congruence!
    let ga = mneme_datalog::skolem_eclass_id("g", &[a.to_value()]);
    let gb = mneme_datalog::skolem_eclass_id("g", &[b.to_value()]);
    let fga = mneme_datalog::skolem_eclass_id("f", std::slice::from_ref(&ga));
    let fgb = mneme_datalog::skolem_eclass_id("f", std::slice::from_ref(&gb));
    assert!(build.eclasses().are_equivalent_accepted(&ga, &gb));
    assert!(build.eclasses().are_equivalent_accepted(&fga, &fgb));

    // `f(g(c))` and `f(g(d))` MUST be equivalent ONLY in Proposed tier, NEVER Accepted!
    let gc = mneme_datalog::skolem_eclass_id("g", &[c.to_value()]);
    let gd = mneme_datalog::skolem_eclass_id("g", &[d.to_value()]);
    let fgc = mneme_datalog::skolem_eclass_id("f", std::slice::from_ref(&gc));
    let fgd = mneme_datalog::skolem_eclass_id("f", std::slice::from_ref(&gd));
    assert!(!build.eclasses().are_equivalent_accepted(&gc, &gd));
    assert!(build.eclasses().are_equivalent_proposed(&gc, &gd));
    assert!(!build.eclasses().are_equivalent_accepted(&fgc, &fgd));
    assert!(build.eclasses().are_equivalent_proposed(&fgc, &fgd));

    // `fg_node` collapses from 4 raw entities into 2 canonical classes: (a, fga) Accepted & (c, fgc) Proposed.
    let fg_rows = harness.query_all(&build, "fg_node", 16);
    assert_eq!(fg_rows.rows.len(), 2);
}

#[test]
fn algebraic_action_validation_enforces_bindings_constructors_and_depth() {
    let base_predicates = std::collections::BTreeMap::from([("relation".to_owned(), 3)]);
    let complete_predicates = std::collections::BTreeSet::from(["relation".to_owned()]);

    // 1. Valid chained `Action::Make` binding used in subsequent `Action::UnionExpr` and rule head.
    let valid_chained = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "valid-chain".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![
            mneme_datalog::Rule::make(
                "r-chain",
                atom("chained", vec![var("X"), var("E")]),
                "f",
                vec![mneme_datalog::TermExpr::var("X")],
                Some("E".to_owned()),
                vec![mneme_datalog::Literal::Positive(atom(
                    "relation",
                    vec![sym("alias_of"), var("X"), var("Y")],
                ))],
            )
            .with_action(mneme_datalog::Action::UnionExpr {
                left: mneme_datalog::TermExpr::var("E"),
                right: mneme_datalog::TermExpr::apply("g", vec![mneme_datalog::TermExpr::var("Y")]),
            }),
        ],
    });
    assert!(valid_chained.validate().is_ok());

    // 2. Empty constructor name rejected.
    let empty_ctor = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "empty-ctor".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![mneme_datalog::Rule::union_expr(
            "r-empty",
            mneme_datalog::TermExpr::apply("  ", vec![mneme_datalog::TermExpr::var("X")]),
            mneme_datalog::TermExpr::var("Y"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        )],
    });
    let diags = empty_ctor.validate().expect_err("must reject empty ctor");
    assert!(diags.iter().any(|d| d.code == "invalid-constructor"));

    // 3. Unbound variable in nested `TermExpr` rejected.
    let unbound_expr = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "unbound-expr".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: base_predicates.clone(),
        complete_predicates: complete_predicates.clone(),
        rules: vec![mneme_datalog::Rule::union_expr(
            "r-unbound",
            mneme_datalog::TermExpr::apply("f", vec![mneme_datalog::TermExpr::var("MISSING")]),
            mneme_datalog::TermExpr::var("X"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        )],
    });
    let diags = unbound_expr
        .validate()
        .expect_err("must reject unbound var");
    assert!(diags.iter().any(|d| d.code == "unsafe-action-variable"));

    // 4. Excessive nesting depth (> MAX_TERM_EXPR_DEPTH) rejected.
    let mut deep = mneme_datalog::TermExpr::var("X");
    for _ in 0..=mneme_datalog::MAX_TERM_EXPR_DEPTH {
        deep = mneme_datalog::TermExpr::apply("nest", vec![deep]);
    }
    let too_deep = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "too-deep".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates,
        rules: vec![mneme_datalog::Rule::union_expr(
            "r-deep",
            deep,
            mneme_datalog::TermExpr::var("Y"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        )],
    });
    let diags = too_deep
        .validate()
        .expect_err("must reject excessive depth");
    assert!(diags.iter().any(|d| d.code == "term-expr-depth"));
}

fn fresh_parity_bundle(rules: Vec<mneme_datalog::Rule>) -> mneme_datalog::RuleBundle {
    let base_predicates = std::collections::BTreeMap::from([
        ("entity".to_owned(), 3),
        ("relation".to_owned(), 3),
        ("source".to_owned(), 3),
    ]);
    let mut complete_predicates = std::collections::BTreeSet::from([
        "entity".to_owned(),
        "relation".to_owned(),
        "source".to_owned(),
    ]);
    for rule in &rules {
        complete_predicates.insert(rule.head.predicate.clone());
    }
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "fresh-parity".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates,
        rules,
    })
}

fn assert_repl_parity_with_fresh_build(
    harness: &mut Harness,
    session: &mut mneme_datalog::ReplSession,
    predicates: &[&str],
    extract_targets: &[mneme_core::Value],
) -> u64 {
    let bundle = fresh_parity_bundle(session.rules().to_vec());
    let fresh = harness.build_with(
        bundle,
        mneme_datalog::Limits {
            max_work: 100_000,
            max_time_ms: 2_000,
            max_result_rows: 1_000,
            max_supports_per_fact: 8,
            max_recursion_depth: 32,
        },
        mneme_datalog::EGraphConfig {
            max_rebuild_rounds: mneme_datalog::DEFAULT_MAX_EGRAPH_REBUILD_ROUNDS,
            max_unions: mneme_datalog::DEFAULT_MAX_EGRAPH_UNIONS,
        },
    );
    assert_eq!(fresh.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(
        session.eclasses().semantic_eq(fresh.eclasses()),
        "REPL eclasses must match fresh Service::build"
    );
    for predicate in predicates {
        let repl_rows: Vec<(Vec<mneme_core::Value>, mneme_datalog::EpistemicStatus)> = session
            .query_relation(None, mneme_datalog::Query::all(*predicate, 1_000))
            .expect("repl query")
            .rows
            .into_iter()
            .map(|row| (row.values, row.epistemic))
            .collect();
        let fresh_rows: Vec<(Vec<mneme_core::Value>, mneme_datalog::EpistemicStatus)> = harness
            .query_all(&fresh, predicate, 1_000)
            .rows
            .into_iter()
            .map(|row| (row.values, row.epistemic))
            .collect();
        assert_eq!(
            repl_rows, fresh_rows,
            "parity mismatch on predicate {predicate}"
        );
    }
    for target in extract_targets {
        for stratum in [
            mneme_datalog::EpistemicStatus::Accepted,
            mneme_datalog::EpistemicStatus::Proposed,
        ] {
            assert_eq!(
                session
                    .extract_expr(
                        &mneme_datalog::TermExpr::constant(target.clone()),
                        stratum,
                        &mneme_datalog::AstSizeCost,
                    )
                    .expect("extract within session limits"),
                fresh.extract_term(target, stratum, &mneme_datalog::AstSizeCost),
                "extract_term parity mismatch for {target:?} in {stratum:?}"
            );
        }
    }
    fresh.work()
}

#[test]
fn repl_session_incremental_egraph_maintenance_parity_and_efficiency() {
    let mut harness = Harness::new();
    let mut initial_records = Vec::with_capacity(120);
    let mut entities = Vec::with_capacity(40);
    for idx in 1_u32..=40 {
        let eid = tagged_rid(0xa0, idx);
        entities.push(eid);
        initial_records.push(entity_draft(
            eid,
            tagged_rev(0xa1, idx),
            &format!("ent-{idx}"),
            mneme_datalog::EpistemicStatus::Accepted,
        ));
    }
    // 20 independent sources for an unrelated derived predicate `source_avail`.
    let mut initial_blobs = Vec::with_capacity(20);
    for idx in 1_u32..=20 {
        let (draft, blob) = source_draft(
            tagged_rid(0xa4, idx),
            tagged_rev(0xa5, idx),
            &format!("doc-body-{idx}"),
        );
        initial_records.push(draft);
        initial_blobs.push(blob);
    }
    // 4 clusters of 5 entities linked by Accepted `alias_of`, plus `calls` edges.
    let mut rel_seq = 1_u32;
    let first_alias_rid = tagged_rid(0xa2, 1);
    let first_alias_rev = tagged_rev(0xa3, 1);
    for cluster in 0_usize..4 {
        let base = cluster.saturating_mul(5);
        for offset in 1_usize..5 {
            initial_records.push(relation_draft(RelationDraftSpec {
                id: tagged_rid(0xa2, rel_seq),
                rev: tagged_rev(0xa3, rel_seq),
                relation_type: "alias_of",
                from: entities[base],
                to: entities[base.saturating_add(offset)],
                status: mneme_datalog::EpistemicStatus::Accepted,
            }));
            rel_seq = rel_seq.saturating_add(1);
        }
        let next = cluster.saturating_add(1).checked_rem(4).expect("rem 4");
        initial_records.push(relation_draft(RelationDraftSpec {
            id: tagged_rid(0xa2, rel_seq),
            rev: tagged_rev(0xa3, rel_seq),
            relation_type: "calls",
            from: entities[base.saturating_add(2)],
            to: entities[next.saturating_mul(5).saturating_add(3)],
            status: mneme_datalog::EpistemicStatus::Accepted,
        }));
        rel_seq = rel_seq.saturating_add(1);
    }
    // One Proposed alias edge between entities[20] and entities[21].
    let prop_alias_rid = tagged_rid(0xa2, rel_seq);
    let prop_alias_rev = tagged_rev(0xa3, rel_seq);
    rel_seq = rel_seq.saturating_add(1);
    initial_records.push(relation_draft(RelationDraftSpec {
        id: prop_alias_rid,
        rev: prop_alias_rev,
        relation_type: "alias_of",
        from: entities[20],
        to: entities[21],
        status: mneme_datalog::EpistemicStatus::Proposed,
    }));
    initial_records.push(relation_draft(RelationDraftSpec {
        id: tagged_rid(0xa2, rel_seq),
        rev: tagged_rev(0xa3, rel_seq),
        relation_type: "calls",
        from: entities[21],
        to: entities[0],
        status: mneme_datalog::EpistemicStatus::Accepted,
    }));
    rel_seq = rel_seq.saturating_add(1);
    harness.commit_with_blobs("repl-egraph-init", initial_records, initial_blobs);

    // 1. Open session & add unrelated predicate + e-graph union + Action::Make + canonical calls.
    let mut session = mneme_datalog::ReplSession::open(
        &mut harness.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "repl-egraph-test".to_owned(),
            scope: scope(),
            revision: None,
            limits: mneme_datalog::ReplLimits::default(),
            incomplete_extents: std::collections::BTreeSet::new(),
            complete_predicates: std::collections::BTreeSet::new(),
            access: mneme_memory::Access::Operator,
            at: None,
        },
    )
    .expect("open repl session");

    session
        .add_rule(mneme_datalog::Rule::new(
            "r-sources",
            atom("source_avail", vec![var("S"), var("A")]),
            vec![mneme_datalog::Literal::Positive(atom(
                "source",
                vec![var("S"), var("R"), var("A")],
            ))],
        ))
        .expect("add source_avail");

    let union_summary = session
        .add_rule(mneme_datalog::Rule::union(
            "r-union-alias",
            var("X"),
            var("Y"),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("alias_of"), var("X"), var("Y")],
            ))],
        ))
        .expect("add union rule");
    assert!(
        union_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail"),
        "source_avail must be reused when adding union rule"
    );

    let make_summary = session
        .add_rule(mneme_datalog::Rule::make(
            "r-mk-call",
            atom("call_expr", vec![var("X"), var("Y"), var("E")]),
            "call",
            vec![
                mneme_datalog::TermExpr::var("X"),
                mneme_datalog::TermExpr::var("Y"),
            ],
            Some("E".to_owned()),
            vec![mneme_datalog::Literal::Positive(atom(
                "relation",
                vec![sym("calls"), var("X"), var("Y")],
            ))],
        ))
        .expect("add make rule");
    assert!(
        make_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail")
    );
    assert!(session.eclasses().enode_count() >= 5);

    let sample_call_id =
        mneme_datalog::skolem_eclass_id("call", &[entities[0].to_value(), entities[5].to_value()]);
    let extracted_call = session
        .extract_expr(
            &mneme_datalog::TermExpr::constant(sample_call_id.clone()),
            mneme_datalog::EpistemicStatus::Accepted,
            &mneme_datalog::AstSizeCost,
        )
        .expect("extract within session limits")
        .expect("extract call from live ReplSession");
    assert_eq!(extracted_call.cost, 3);
    assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[sample_call_id.clone(), entities[1].to_value()],
    );

    // 2. Monotone advance: add 2 new entities + 1 new Accepted `calls` edge (no new union, fast path!).
    let e_new1 = tagged_rid(0xa0, 101);
    let e_new2 = tagged_rid(0xa0, 102);
    harness.commit(
        "repl-egraph-monotone-insert",
        vec![
            entity_draft(
                e_new1,
                tagged_rev(0xa1, 101),
                "ent-101",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            entity_draft(
                e_new2,
                tagged_rev(0xa1, 102),
                "ent-102",
                mneme_datalog::EpistemicStatus::Accepted,
            ),
            relation_draft(RelationDraftSpec {
                id: tagged_rid(0xa2, rel_seq),
                rev: tagged_rev(0xa3, rel_seq),
                relation_type: "calls",
                from: entities[3],
                to: e_new1,
                status: mneme_datalog::EpistemicStatus::Accepted,
            }),
        ],
    );
    rel_seq = rel_seq.saturating_add(1);
    let adv_insert_summary = session
        .advance_to_revision(&mut harness.workspace, None)
        .expect("monotone advance");
    assert!(
        adv_insert_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail"),
        "source_avail must be reused on monotone advance"
    );
    let new_call_id =
        mneme_datalog::skolem_eclass_id("call", &[entities[0].to_value(), e_new1.to_value()]);
    let full_work = assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[sample_call_id.clone(), new_call_id.clone()],
    );
    assert!(
        adv_insert_summary.step_work < full_work,
        "incremental advance work ({}) must be strictly lower than full rebuild work ({full_work})",
        adv_insert_summary.step_work
    );

    // 3. Monotone advance adding a new Accepted `alias_of` union between e_new1 and e_new2.
    harness.commit(
        "repl-egraph-monotone-union",
        vec![relation_draft(RelationDraftSpec {
            id: tagged_rid(0xa2, rel_seq),
            rev: tagged_rev(0xa3, rel_seq),
            relation_type: "alias_of",
            from: e_new1,
            to: e_new2,
            status: mneme_datalog::EpistemicStatus::Accepted,
        })],
    );
    rel_seq = rel_seq.saturating_add(1);
    let adv_union_summary = session
        .advance_to_revision(&mut harness.workspace, None)
        .expect("monotone union advance");
    assert!(
        adv_union_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail")
    );
    assert!(
        session
            .eclasses()
            .are_equivalent_accepted(&e_new1.to_value(), &e_new2.to_value())
    );
    let full_work_union = assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[sample_call_id.clone(), new_call_id.clone()],
    );
    assert!(
        adv_union_summary.step_work < full_work_union,
        "incremental union advance work ({}) must be strictly lower than full rebuild ({full_work_union})",
        adv_union_summary.step_work
    );

    // 4. Advance promoting previously Proposed union (entities[20] == entities[21]) to Accepted.
    harness.commit(
        "repl-egraph-promote-union",
        vec![relation_draft(RelationDraftSpec {
            id: tagged_rid(0xa2, rel_seq),
            rev: tagged_rev(0xa3, rel_seq),
            relation_type: "alias_of",
            from: entities[20],
            to: entities[21],
            status: mneme_datalog::EpistemicStatus::Accepted,
        })],
    );
    rel_seq = rel_seq.saturating_add(1);
    let _ = session
        .advance_to_revision(&mut harness.workspace, None)
        .expect("promote union advance");
    assert!(
        session
            .eclasses()
            .are_equivalent_accepted(&entities[20].to_value(), &entities[21].to_value())
    );
    let _ = assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[entities[21].to_value(), sample_call_id.clone()],
    );

    // 5. Advance with fact retraction: supersede `first_alias_rid` to Rejected so entities[0] != entities[1].
    harness.commit(
        "repl-egraph-retract-fact",
        vec![revised_relation_draft(
            RelationDraftSpec {
                id: first_alias_rid,
                rev: tagged_rev(0xa3, rel_seq),
                relation_type: "alias_of",
                from: entities[0],
                to: entities[1],
                status: mneme_datalog::EpistemicStatus::Rejected,
            },
            first_alias_rev,
        )],
    );
    let adv_retract_summary = session
        .advance_to_revision(&mut harness.workspace, None)
        .expect("retract fact advance");
    assert!(
        adv_retract_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail"),
        "independent source_avail must still be reused on e-graph fact retraction"
    );
    assert!(
        !session
            .eclasses()
            .are_equivalent_proposed(&entities[0].to_value(), &entities[1].to_value())
    );
    let _ = assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[entities[1].to_value(), sample_call_id.clone()],
    );

    // 6. Retract the e-graph union rule: all alias unions disappear cleanly while `source_avail` stays reused!
    let retract_rule_summary = session
        .retract_rule("r-union-alias")
        .expect("retract union rule");
    assert!(
        retract_rule_summary
            .reused_predicates
            .iter()
            .any(|p| p == "source_avail"),
        "independent source_avail must still be reused on union rule retraction"
    );
    assert_eq!(session.eclasses().total_unions(), 0);
    assert!(
        !session
            .eclasses()
            .are_equivalent_proposed(&e_new1.to_value(), &e_new2.to_value())
    );
    let _ = assert_repl_parity_with_fresh_build(
        &mut harness,
        &mut session,
        &["source_avail", "call_expr"],
        &[e_new1.to_value()],
    );

    // 7. Retract the last e-graph rule (`r-mk-call`): eclasses becomes completely empty and matches fresh build!
    let _ = session
        .retract_rule("r-mk-call")
        .expect("retract make rule");
    assert!(session.eclasses().is_empty());
    let _ = assert_repl_parity_with_fresh_build(&mut harness, &mut session, &["source_avail"], &[]);
}

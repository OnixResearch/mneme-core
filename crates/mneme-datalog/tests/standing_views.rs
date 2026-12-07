//! Issue #61: standing views advance by revision deltas and always equal
//! from-scratch evaluation.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::expect_used)] // fixtures fail by panic, not a production path

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "standing").expect("scope")
}

fn tagged(tag: u8, index: u32) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[12..16].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn node(index: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0x0e, index))
}

fn edge(index: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0xed, index))
}

fn node_draft(index: u32) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: node(index),
        revision_id: mneme_core::RevisionId::from_bytes(tagged(0x1e, index)),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("module"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(format!("n{index}")),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

/// Revision `version` of edge `index`, a `kind` relation from `from` to `to`.
fn edge_draft(index: u32, version: u8, kind: &str, from: u32, to: u32) -> mneme_store::RecordDraft {
    let endpoint = |id| mneme_core::Reference::local(id, mneme_core::RecordKind::Entity).to_value();
    let revision = |version: u8| {
        let mut bytes = tagged(0x2e, index);
        bytes[1] = version;
        mneme_core::RevisionId::from_bytes(bytes)
    };
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: edge(index),
        revision_id: revision(version),
        predecessor: version.checked_sub(1).map(revision),
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(kind),
            ),
            (mneme_core::Symbol::from("from"), endpoint(node(from))),
            (mneme_core::Symbol::from("to"), endpoint(node(to))),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

struct Vault {
    _temp: tempfile::TempDir,
    workspace: mneme_store::Workspace,
    commits: u32,
}

impl Vault {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temp");
        let workspace = mneme_store::Workspace::create(
            temp.path(),
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(1_000),
                )),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("create");
        Vault {
            _temp: temp,
            workspace,
            commits: 0,
        }
    }

    fn commit(&mut self, records: Vec<mneme_store::RecordDraft>) {
        self.commits = self.commits.saturating_add(1);
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.workspace.current_revision().expect("base"),
                actor: "standing-views".to_owned(),
                scope: scope(),
                idempotency_key: format!("commit-{}", self.commits),
                records,
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }
}

fn atom(predicate: &str, terms: Vec<mneme_datalog::Term>) -> mneme_datalog::Atom {
    mneme_datalog::Atom::new(predicate, terms)
}

fn var(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::var(name)
}

fn relation(kind: &str, from: &str, to: &str) -> mneme_datalog::Atom {
    atom(
        "relation",
        vec![
            mneme_datalog::Term::constant(mneme_core::Value::symbol(kind)),
            var(from),
            var(to),
        ],
    )
}

/// Recursive reachability plus a stratified negation over the same edges.
fn graph_bundle(id: &str) -> mneme_datalog::RuleBundle {
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: id.to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::new(
                "reach_edge",
                atom("reach", vec![var("x"), var("y")]),
                vec![mneme_datalog::Literal::Positive(relation(
                    "depends", "x", "y",
                ))],
            ),
            mneme_datalog::Rule::new(
                "reach_step",
                atom("reach", vec![var("x"), var("z")]),
                vec![
                    mneme_datalog::Literal::Positive(relation("depends", "x", "y")),
                    mneme_datalog::Literal::Positive(atom("reach", vec![var("y"), var("z")])),
                ],
            ),
            mneme_datalog::Rule::new(
                "unshadowed",
                atom("unshadowed", vec![var("x"), var("y")]),
                vec![
                    mneme_datalog::Literal::Positive(relation("depends", "x", "y")),
                    mneme_datalog::Literal::Negative(relation("shadows", "x", "y")),
                ],
            ),
        ],
    })
}

/// One non-recursive rule, so a large vault stays cheap to evaluate.
fn direct_bundle() -> mneme_datalog::RuleBundle {
    let mut bundle = graph_bundle("direct");
    bundle.rules.truncate(1);
    bundle
}

fn limits() -> mneme_datalog::Limits {
    mneme_datalog::Limits {
        max_work: 10_000_000,
        max_time_ms: 60_000,
        max_result_rows: 100_000,
        max_supports_per_fact: 8,
        max_recursion_depth: 64,
    }
}

fn request(bundle: mneme_datalog::RuleBundle) -> mneme_datalog::StandingViewRequest {
    mneme_datalog::StandingViewRequest {
        actor: "standing-views".to_owned(),
        scope: scope(),
        revision: None,
        bundle,
        limits: limits(),
        incomplete_extents: std::collections::BTreeSet::new(),
        access: mneme_memory::Access::Operator,
        at: None,
    }
}

fn normalized(mut rows: Vec<mneme_datalog::QueryRow>) -> Vec<mneme_datalog::QueryRow> {
    for row in &mut rows {
        row.supports.sort_by_key(|support| format!("{support:?}"));
    }
    rows.sort_by(|left, right| left.values.cmp(&right.values));
    rows
}

/// Query `predicate` from scratch at head through the reference service.
fn scratch_rows(
    vault: &mut Vault,
    request: &mneme_datalog::StandingViewRequest,
    predicate: &str,
) -> Vec<mneme_datalog::QueryRow> {
    let revision = vault.workspace.current_revision().expect("head");
    let mut service = mneme_datalog::Service::new(&mut vault.workspace);
    let build = service
        .build(mneme_datalog::BuildRequest {
            actor: request.actor.clone(),
            scope: request.scope.clone(),
            revision,
            bundle: request.bundle.clone(),
            limits: request.limits.clone(),
            publish: false,
            incomplete_extents: request.incomplete_extents.clone(),
            cancellation: None,
            access: request.access.clone(),
            at: request.at,
        })
        .expect("scratch build");
    let result = service
        .query_build(&build, mneme_datalog::Query::all(predicate, 0))
        .expect("scratch query");
    normalized(result.rows)
}

/// Refresh the standing view, check every relation against scratch, and
/// return how the refresh happened.
fn assert_matches_scratch(
    views: &mut mneme_datalog::StandingViews,
    vault: &mut Vault,
    request: &mneme_datalog::StandingViewRequest,
) -> mneme_datalog::StandingViewOutcome {
    let outcome = views
        .refresh(&mut vault.workspace, request)
        .expect("refresh");
    let head = vault.workspace.current_revision().expect("head");
    assert_eq!(outcome.context.served_revision, head);
    let derived = request
        .bundle
        .rules
        .iter()
        .map(|rule| rule.head.predicate.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for predicate in derived {
        let query = mneme_datalog::Query::all(predicate.clone(), 0);
        let standing = views
            .query(&mut vault.workspace, request, query)
            .expect("standing query");
        assert_eq!(
            standing.outcome.refresh,
            mneme_datalog::StandingViewRefresh::Reused
        );
        let expected = scratch_rows(vault, request, &predicate);
        assert!(!expected.is_empty(), "{predicate} is empty");
        assert_eq!(normalized(standing.result.rows), expected, "{predicate}");
    }
    outcome
}

fn graph_vault() -> Vault {
    let mut vault = Vault::new();
    let mut records = (0..6).map(node_draft).collect::<Vec<_>>();
    records.push(edge_draft(0, 0, "depends", 0, 1));
    records.push(edge_draft(1, 0, "depends", 1, 2));
    records.push(edge_draft(2, 0, "depends", 2, 3));
    records.push(edge_draft(3, 0, "shadows", 2, 3));
    vault.commit(records);
    vault
}

#[test]
fn standing_view_tracks_inserts_replacements_and_retractions_like_scratch() {
    let advanced = mneme_datalog::StandingViewRefresh::Advanced;
    let mut vault = graph_vault();
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let request = request(graph_bundle("graph"));
    let opened = assert_matches_scratch(&mut views, &mut vault, &request);
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    let again = views
        .refresh(&mut vault.workspace, &request)
        .expect("reuse");
    assert_eq!(
        (again.refresh, again.work),
        (mneme_datalog::StandingViewRefresh::Reused, 0)
    );

    vault.commit(vec![edge_draft(4, 0, "depends", 3, 4)]);
    assert_eq!(
        assert_matches_scratch(&mut views, &mut vault, &request).refresh,
        advanced
    );

    vault.commit(vec![edge_draft(1, 1, "depends", 1, 5)]);
    assert_eq!(
        assert_matches_scratch(&mut views, &mut vault, &request).refresh,
        advanced
    );

    vault.commit(vec![edge_draft(3, 1, "unrelated", 2, 3)]);
    assert_eq!(
        assert_matches_scratch(&mut views, &mut vault, &request).refresh,
        advanced
    );

    vault.commit(vec![edge_draft(0, 1, "unrelated", 0, 1)]);
    assert_eq!(
        assert_matches_scratch(&mut views, &mut vault, &request).refresh,
        advanced
    );
    assert_eq!(views.view_count(), 1);
}

#[test]
fn one_record_commit_advances_a_large_view_with_delta_work() {
    let mut vault = Vault::new();
    let size = 1_000_u32;
    let mut records = (0..size).map(node_draft).collect::<Vec<_>>();
    records.extend(
        (0..size / 2).map(|index| edge_draft(index, 0, "depends", 2 * index, 2 * index + 1)),
    );
    vault.commit(records);
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let request = request(direct_bundle());
    let opened = assert_matches_scratch(&mut views, &mut vault, &request);
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);

    vault.commit(vec![edge_draft(size, 0, "depends", 1, 2)]);
    let advanced = assert_matches_scratch(&mut views, &mut vault, &request);
    assert_eq!(
        advanced.refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    eprintln!(
        "rebuilt work {} advanced work {}",
        opened.work, advanced.work
    );
    assert!(advanced.work > 0);
    assert!(advanced.work.saturating_mul(100) < opened.work);
}

#[test]
fn standing_views_stay_within_view_and_row_bounds() {
    let mut vault = graph_vault();
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits {
        max_views: 2,
        max_total_rows: 1_000,
    });
    let first = request(graph_bundle("first"));
    let second = request(graph_bundle("second"));
    let third = request(graph_bundle("third"));
    for view in [&first, &second, &first, &third] {
        let _outcome = views.refresh(&mut vault.workspace, view).expect("refresh");
    }
    assert_eq!(views.view_count(), 2);
    let kept = views.refresh(&mut vault.workspace, &first).expect("first");
    assert_eq!(kept.refresh, mneme_datalog::StandingViewRefresh::Reused);
    let evicted = views
        .refresh(&mut vault.workspace, &second)
        .expect("second");
    assert_eq!(evicted.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);

    let one_view_rows = views.total_rows() / 2;
    let mut tight = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits {
        max_views: 8,
        max_total_rows: one_view_rows,
    });
    for view in [&first, &second] {
        let _outcome = tight.refresh(&mut vault.workspace, view).expect("refresh");
    }
    assert_eq!(tight.view_count(), 1);
    assert!(tight.total_rows() <= one_view_rows);
}

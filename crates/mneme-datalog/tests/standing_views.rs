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
        self.commit_in(&scope(), records);
    }

    fn commit_in(&mut self, scope: &mneme_core::ScopeId, records: Vec<mneme_store::RecordDraft>) {
        self.commits = self.commits.saturating_add(1);
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.workspace.current_revision().expect("base"),
                actor: "standing-views".to_owned(),
                scope: scope.clone(),
                idempotency_key: format!("commit-{}", self.commits),
                records,
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }

    /// Commit a batch of memory records through the memory engine.
    fn commit_memory(&mut self, records: Vec<mneme_store::RecordDraft>) {
        self.commits = self.commits.saturating_add(1);
        mneme_memory::Engine::new(&mut self.workspace, mneme_memory::Access::Operator)
            .commit(mneme_memory::Batch {
                actor: "test".to_owned(),
                scope: scope(),
                idempotency_key: format!("memory-{}", self.commits),
                records,
                source_blobs: Vec::new(),
                publications: Vec::new(),
            })
            .expect("memory commit");
    }

    fn root(&self) -> std::path::PathBuf {
        self.workspace.root().to_path_buf()
    }
}

fn config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig {
        clock: Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(1_000),
        )),
        faults: Box::new(mneme_store::NoFaults),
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
    if request.revision.is_none() {
        assert!(outcome.context.requested_was_head);
    }
    let derived = request
        .bundle
        .rules
        .iter()
        .filter(|rule| rule.head.predicate != mneme_datalog::UNION_HEAD_PREDICATE)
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

/// Rows `predicate` has in the standing view, after a refresh.
fn standing_rows(
    views: &mut mneme_datalog::StandingViews,
    vault: &mut Vault,
    request: &mneme_datalog::StandingViewRequest,
    predicate: &str,
) -> (
    mneme_datalog::StandingViewOutcome,
    Vec<mneme_datalog::QueryRow>,
) {
    let standing = views
        .query(
            &mut vault.workspace,
            request,
            mneme_datalog::Query::all(predicate, 0),
        )
        .expect("standing query");
    (standing.outcome, normalized(standing.result.rows))
}

fn build_request(
    request: &mneme_datalog::StandingViewRequest,
    revision: mneme_core::WorkspaceRevisionId,
) -> mneme_datalog::BuildRequest {
    mneme_datalog::BuildRequest {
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
    }
}

fn confidential() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "confidential").expect("scope")
}

/// Refresh the confidential view and require it to equal the reference build
/// at head, returning how the refresh happened.
fn refreshed_like_reference(
    views: &mut mneme_datalog::StandingViews,
    vault: &mut Vault,
    request: &mneme_datalog::StandingViewRequest,
) -> mneme_datalog::StandingViewRefresh {
    let (outcome, rows) = standing_rows(views, vault, request, "reach");
    let head = vault.workspace.current_revision().expect("head");
    assert_eq!(outcome.context.served_revision, head);
    let mut service = mneme_datalog::Service::new(&mut vault.workspace);
    let build = service
        .build(build_request(request, head))
        .expect("reference build");
    let reference = service
        .query_build(&build, mneme_datalog::Query::all("reach", 0))
        .expect("reference query");
    assert_eq!(rows, normalized(reference.rows));
    outcome.refresh
}

#[test]
fn encrypted_scope_commits_advance_and_punctures_drop_the_view() {
    let secret = confidential();
    let in_secret = |draft: mneme_store::RecordDraft| mneme_store::RecordDraft {
        scope: secret.clone(),
        ..draft
    };
    let mut vault = Vault::new();
    let mut records = (0..6).map(node_draft).map(in_secret).collect::<Vec<_>>();
    records
        .extend((0..3).map(|index| in_secret(edge_draft(index, 0, "depends", index, index + 1))));
    vault.commit_in(&secret, records);
    let tree = mneme_store::keytree::db_path(&vault.root(), &secret);
    assert!(tree.is_file(), "a confidential scope keeps a key tree");
    let request = mneme_datalog::StandingViewRequest {
        scope: secret.clone(),
        ..request(direct_bundle())
    };
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Rebuilt
    );

    // Each commit allocates key slots and rewrites the key tree; neither is a
    // custody change, so the view advances by the delta.
    for index in 3..5 {
        let slots_before = mneme_store::PuncturableTree::open_existing(&vault.root(), &secret)
            .expect("open key tree")
            .expect("key tree")
            .slots_for_record(edge(index), None)
            .expect("slots");
        assert!(slots_before.is_empty());
        vault.commit_in(
            &secret,
            vec![in_secret(edge_draft(index, 0, "depends", index, index + 1))],
        );
        let slots_after = mneme_store::PuncturableTree::open_existing(&vault.root(), &secret)
            .expect("open key tree")
            .expect("key tree")
            .slots_for_record(edge(index), None)
            .expect("slots");
        assert!(!slots_after.is_empty(), "the commit allocated a key slot");
        assert_eq!(
            refreshed_like_reference(&mut views, &mut vault, &request),
            mneme_datalog::StandingViewRefresh::Advanced
        );
    }
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Reused
    );

    // A puncture barrier on a slot no record uses changes custody without
    // making any record unreadable: the view is evaluated again.
    let generation = vault
        .workspace
        .eligibility_generation()
        .expect("generation");
    let _report = vault
        .workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: secret.clone(),
            key_slot: 1_000_000,
            generation,
            digest: None,
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("barrier puncture");
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Reused
    );

    // A direct puncture records no ledger barrier; the tree's record of it is
    // read while the puncturing handle is still open.
    let mut puncturer = mneme_store::PuncturableTree::open_existing(&vault.root(), &secret)
        .expect("open key tree")
        .expect("key tree");
    let _report = puncturer
        .puncture_slot(2_000_000, generation)
        .expect("direct puncture");
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
    drop(puncturer);
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Reused
    );

    // A key tree replaced by another file is a custody change too.
    let moved = tree.with_extension("moved");
    std::fs::copy(&tree, &moved).expect("copy key tree");
    std::fs::rename(&moved, &tree).expect("replace key tree");
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
}

#[cfg(unix)]
fn inode(path: &std::path::Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path).expect("metadata");
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
#[test]
fn a_key_tree_overwritten_in_place_drops_the_warm_view() {
    let secret = confidential();
    let in_secret = |draft: mneme_store::RecordDraft| mneme_store::RecordDraft {
        scope: secret.clone(),
        ..draft
    };
    let secret_graph = |vault: &mut Vault, nodes: std::ops::Range<u32>| {
        let edges = nodes.start..nodes.end.saturating_sub(1);
        let mut records = nodes.map(node_draft).map(in_secret).collect::<Vec<_>>();
        records.extend(
            edges.map(|index| in_secret(edge_draft(index, 0, "depends", index, index + 1))),
        );
        vault.commit_in(&secret, records);
    };
    let mut vault = Vault::new();
    secret_graph(&mut vault, 0..4);
    let request = mneme_datalog::StandingViewRequest {
        scope: secret.clone(),
        ..request(direct_bundle())
    };
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
    vault.commit_in(
        &secret,
        vec![
            in_secret(node_draft(4)),
            in_secret(edge_draft(3, 0, "depends", 3, 4)),
        ],
    );
    assert_eq!(
        refreshed_like_reference(&mut views, &mut vault, &request),
        mneme_datalog::StandingViewRefresh::Advanced,
        "a commit to the encrypted scope only allocates key slots"
    );

    // Another vault's key tree for the same scope, written over this one's
    // bytes so the file keeps its inode and records no puncture.
    let mut other = Vault::new();
    secret_graph(&mut other, 0..4);
    let other_tree = mneme_store::keytree::db_path(&other.root(), &secret);
    let other_bytes = std::fs::read(&other_tree).expect("other key tree");
    drop(other);
    let tree = mneme_store::keytree::db_path(&vault.root(), &secret);
    let identity = inode(&tree);
    std::fs::write(&tree, &other_bytes).expect("overwrite key tree in place");
    assert_eq!(inode(&tree), identity, "the overwrite kept the inode");
    assert!(
        mneme_store::PuncturableTree::open_existing(&vault.root(), &secret)
            .expect("open key tree")
            .expect("key tree")
            .punctured_slots()
            .expect("punctured slots")
            .is_empty()
    );

    let head = vault.workspace.current_revision().expect("head");
    let standing = views.query(
        &mut vault.workspace,
        &request,
        mneme_datalog::Query::all("reach", 0),
    );
    let mut service = mneme_datalog::Service::new(&mut vault.workspace);
    let reference = service
        .build(build_request(&request, head))
        .and_then(|build| service.query_build(&build, mneme_datalog::Query::all("reach", 0)));
    let standing = standing.map(|standing| standing.outcome.refresh);
    let refused = standing.as_ref().err().map(ToString::to_string);
    let reference = reference.err().map(|error| error.to_string());
    assert!(
        reference.is_some(),
        "the reference cannot decrypt with another vault's keys"
    );
    assert_eq!(refused, reference, "the warm view was served: {standing:?}");
    assert_eq!(views.view_count(), 0, "the warm view was dropped");
}

#[test]
fn reopened_workspace_handles_reuse_the_cached_view() {
    let vault = graph_vault();
    let Vault {
        _temp: temp,
        workspace,
        ..
    } = vault;
    let mut workspace = workspace;
    let request = request(graph_bundle("reopened"));
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let opened = views.refresh(&mut workspace, &request).expect("open");
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    for _ in 0..3 {
        drop(workspace);
        workspace = mneme_store::Workspace::open(temp.path(), config()).expect("reopen");
        let again = views.refresh(&mut workspace, &request).expect("refresh");
        assert_eq!(again.refresh, mneme_datalog::StandingViewRefresh::Reused);
        assert_eq!(views.view_count(), 1);
    }
}

#[test]
fn punctured_key_slot_invalidates_a_warm_view() {
    let secret = confidential();
    let mut vault = Vault::new();
    let mut records = (0..4)
        .map(|index| mneme_store::RecordDraft {
            scope: secret.clone(),
            ..node_draft(index)
        })
        .collect::<Vec<_>>();
    records.extend((0..3).map(|index| mneme_store::RecordDraft {
        scope: secret.clone(),
        ..edge_draft(index, 0, "depends", index, index + 1)
    }));
    vault.commit_in(&secret, records);
    assert!(mneme_store::keytree::is_scope_encrypted(
        &vault.root(),
        &secret
    ));
    let request = mneme_datalog::StandingViewRequest {
        scope: secret.clone(),
        ..request(direct_bundle())
    };
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let (opened, warm_rows) = standing_rows(&mut views, &mut vault, &request, "reach");
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    assert_eq!(warm_rows.len(), 3);
    let again = views.refresh(&mut vault.workspace, &request).expect("warm");
    assert_eq!(again.refresh, mneme_datalog::StandingViewRefresh::Reused);

    // Erase the key of the middle edge's record without a retention commit,
    // so the eligibility generation does not move.
    let generation = vault
        .workspace
        .eligibility_generation()
        .expect("generation");
    let slots = mneme_store::PuncturableTree::open_existing(&vault.root(), &secret)
        .expect("open key tree")
        .expect("encrypted scope has a key tree")
        .slots_for_record(edge(1), None)
        .expect("slots");
    assert!(!slots.is_empty());
    for (key_slot, _) in slots {
        let _report = vault
            .workspace
            .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
                scope: secret.clone(),
                key_slot,
                generation,
                digest: None,
                signer_key_id: None,
                signature_hex: None,
            })
            .expect("puncture");
    }
    assert_eq!(
        vault
            .workspace
            .eligibility_generation()
            .expect("generation"),
        generation
    );

    let head = vault.workspace.current_revision().expect("head");
    let standing = views.query(
        &mut vault.workspace,
        &request,
        mneme_datalog::Query::all("reach", 0),
    );
    let mut service = mneme_datalog::Service::new(&mut vault.workspace);
    let reference = service
        .build(build_request(&request, head))
        .and_then(|build| service.query_build(&build, mneme_datalog::Query::all("reach", 0)));
    match (standing, reference) {
        (Ok(standing), Ok(reference)) => {
            assert_ne!(
                standing.outcome.refresh,
                mneme_datalog::StandingViewRefresh::Reused
            );
            assert_eq!(normalized(standing.result.rows), normalized(reference.rows));
        }
        (standing, reference) => {
            // The reference refuses the erased record; so must the view.
            let standing = standing.err().map(|error| error.to_string());
            let reference = reference.err().map(|error| error.to_string());
            assert!(standing.is_some(), "a warm view served an erased record");
            assert_eq!(standing, reference);
        }
    }
}

#[test]
fn a_restored_workspace_refuses_warm_views_like_a_build() {
    let mut vault = graph_vault();
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let request = request(graph_bundle("restored"));
    let _warm = assert_matches_scratch(&mut views, &mut vault, &request);
    let Vault {
        _temp: temp,
        workspace,
        ..
    } = vault;
    drop(workspace);
    let mut restored =
        mneme_store::Workspace::open_restored(temp.path(), config()).expect("open restored");
    let head = restored.current_revision().expect("head");
    let refused = views
        .refresh(&mut restored, &request)
        .expect_err("a restore-pending workspace serves no view");
    let reference = mneme_datalog::Service::new(&mut restored)
        .build(build_request(&request, head))
        .expect_err("a restore-pending workspace builds nothing");
    assert_eq!(refused.to_string(), reference.to_string());
}

#[test]
fn a_view_of_one_workspace_is_never_served_for_another() {
    let mut first = graph_vault();
    let mut second = Vault::new();
    second.commit(vec![
        node_draft(7),
        node_draft(8),
        edge_draft(9, 0, "depends", 7, 8),
    ]);
    let first_head = first.workspace.current_revision().expect("head");
    let pinned = mneme_datalog::StandingViewRequest {
        revision: Some(first_head),
        ..request(graph_bundle("pinned"))
    };
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let opened = views
        .refresh(&mut first.workspace, &pinned)
        .expect("first workspace");
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);

    let other = views.refresh(&mut second.workspace, &pinned);
    assert!(
        other.is_err(),
        "the first workspace's revision is not committed in the second: {other:?}"
    );
    let reference = mneme_datalog::Service::new(&mut second.workspace)
        .build(build_request(&pinned, first_head));
    assert!(reference.is_err());

    let head_request = request(graph_bundle("pinned"));
    let rebuilt = assert_matches_scratch(&mut views, &mut second, &head_request);
    assert_eq!(rebuilt.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    let again = views
        .refresh(&mut first.workspace, &pinned)
        .expect("first workspace again");
    assert_eq!(again.refresh, mneme_datalog::StandingViewRefresh::Reused);
}

fn alias(from: &str, to: &str) -> mneme_datalog::Atom {
    relation("alias_of", from, to)
}

/// Reachability over an e-graph that merges aliased nodes.
fn egraph_bundle() -> mneme_datalog::RuleBundle {
    let mut bundle = graph_bundle("egraph");
    bundle.rules.truncate(2);
    bundle.rules.push(mneme_datalog::Rule::union(
        "alias",
        var("x"),
        var("y"),
        vec![mneme_datalog::Literal::Positive(alias("x", "y"))],
    ));
    bundle
}

#[test]
fn egraph_views_advance_with_the_served_revision_stamped() {
    let mut vault = graph_vault();
    vault.commit(vec![edge_draft(5, 0, "alias_of", 4, 5)]);
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let request = request(egraph_bundle());
    let opened = assert_matches_scratch(&mut views, &mut vault, &request);
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);

    vault.commit(vec![edge_draft(6, 0, "depends", 3, 4)]);
    let advanced = assert_matches_scratch(&mut views, &mut vault, &request);
    assert_eq!(
        advanced.refresh,
        mneme_datalog::StandingViewRefresh::Advanced
    );
    let head = vault.workspace.current_revision().expect("head");
    let (_, rows) = standing_rows(&mut views, &mut vault, &request, "reach");
    assert!(
        rows.iter()
            .flat_map(|row| &row.supports)
            .all(|support| support.revision == head)
    );
}

fn direct_request(max_work: u64) -> mneme_datalog::StandingViewRequest {
    let mut request = request(direct_bundle());
    request.limits.max_work = max_work;
    request
}

#[test]
fn a_failed_advance_falls_back_to_a_rebuild() {
    let mut vault = Vault::new();
    vault.commit(vec![
        node_draft(0),
        node_draft(1),
        edge_draft(0, 0, "depends", 0, 1),
    ]);
    let first = vault.workspace.current_revision().expect("first");
    let size = 400_u32;
    let mut records = (2..size).map(node_draft).collect::<Vec<_>>();
    records.extend(
        (1..size / 2).map(|index| edge_draft(index, 0, "depends", 2 * index, 2 * index + 1)),
    );
    vault.commit(records);

    // The least per-step work one evaluation from scratch at head needs.
    let fits = |vault: &mut Vault, max_work: u64| {
        mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default())
            .refresh(&mut vault.workspace, &direct_request(max_work))
            .is_ok()
    };
    let (mut low, mut high) = (1_u64, 10_000_000_u64);
    assert!(fits(&mut vault, high));
    while low < high {
        let middle = low + (high - low) / 2;
        if fits(&mut vault, middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    let rebuild_work = high;

    // Advancing from the first revision needs more than one step allows.
    let mut probe = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let generous = mneme_datalog::StandingViewRequest {
        revision: Some(first),
        ..direct_request(10_000_000)
    };
    let _opened = probe
        .refresh(&mut vault.workspace, &generous)
        .expect("first");
    let delta = probe
        .refresh(
            &mut vault.workspace,
            &mneme_datalog::StandingViewRequest {
                revision: None,
                ..generous
            },
        )
        .expect("advance");
    assert_eq!(delta.refresh, mneme_datalog::StandingViewRefresh::Advanced);
    assert!(
        delta.work > rebuild_work,
        "advance work {} must exceed the rebuild step bound {rebuild_work}",
        delta.work
    );

    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let tight = mneme_datalog::StandingViewRequest {
        revision: Some(first),
        ..direct_request(rebuild_work)
    };
    let opened = views.refresh(&mut vault.workspace, &tight).expect("first");
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    let head_request = mneme_datalog::StandingViewRequest {
        revision: None,
        ..tight
    };
    let recovered = views
        .refresh(&mut vault.workspace, &head_request)
        .expect("a failed advance rebuilds the view");
    assert_eq!(
        recovered.refresh,
        mneme_datalog::StandingViewRefresh::Rebuilt
    );
    let (_, rows) = standing_rows(&mut views, &mut vault, &head_request, "reach");
    assert_eq!(
        rows,
        scratch_rows(&mut vault, &direct_request(10_000_000), "reach")
    );
}

#[test]
fn a_view_larger_than_the_row_bound_is_served_but_not_kept() {
    let mut vault = graph_vault();
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits {
        max_views: 4,
        max_total_rows: 1,
    });
    let request = request(graph_bundle("oversized"));
    let (opened, rows) = standing_rows(&mut views, &mut vault, &request, "reach");
    assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
    assert_eq!(rows, scratch_rows(&mut vault, &request, "reach"));
    assert_eq!(views.view_count(), 0);
    assert_eq!(views.total_rows(), 0);
    let again = views
        .refresh(&mut vault.workspace, &request)
        .expect("again");
    assert_eq!(again.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
}

const HOUR_NS: i64 = 3_600_000_000_000;

fn memory_id(tag: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0x77, tag))
}

fn memory_revision(tag: u32) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes(tagged(0x88, tag))
}

/// A vault holding one source and the entity assertions are about.
fn memory_vault() -> Vault {
    let mut vault = Vault::new();
    let (source, blob) = mneme_memory::build_source(
        memory_id(1),
        memory_revision(1),
        &scope(),
        mneme_memory::SourceOptions {
            media_type: "text/asciidoc",
            bytes: b"= Source\n\nStanding view fixture.\n",
            entity: Some(memory_id(2)),
            path_hint: Some("fixture.adoc"),
        },
    )
    .expect("source");
    let entity = mneme_store::RecordDraft {
        record_id: memory_id(2),
        revision_id: memory_revision(2),
        ..node_draft(0)
    };
    vault.commits = vault.commits.saturating_add(1);
    vault
        .workspace
        .commit(mneme_store::CommitCommand {
            base: vault.workspace.current_revision().expect("base"),
            actor: "standing-views".to_owned(),
            scope: scope(),
            idempotency_key: "memory-init".to_owned(),
            records: vec![entity, source],
            source_blobs: vec![blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("init");
    vault
}

impl Vault {
    /// Propose and accept one `tested` assertion about the fixture entity.
    fn accept_tested(&mut self, tag: u32, valid_time: mneme_core::ValidTime) {
        let assertion_id = self.propose_tested(tag, valid_time);
        self.accept(assertion_id, tag.saturating_add(2));
    }

    /// Propose one `tested` assertion with its evidence; tags `tag` and `tag + 1`.
    fn propose_tested(
        &mut self,
        tag: u32,
        valid_time: mneme_core::ValidTime,
    ) -> mneme_core::RecordId {
        let assertion_tag = tag.saturating_add(1);
        let evidence_id = memory_id(tag);
        let assertion_id = memory_id(assertion_tag);
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            memory_revision(tag),
            &scope(),
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: memory_id(1),
                source_revision: memory_revision(1),
                span: None,
                anchor: Some("fixture-anchor"),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let assertion = mneme_memory::build_proposed_assertion(
            assertion_id,
            memory_revision(assertion_tag),
            &scope(),
            mneme_memory::ProposedAssertionOptions {
                subject: memory_id(2),
                predicate: "tested",
                value: mneme_core::Value::string(format!("run-{tag}")),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "test",
                evidence: &[mneme_core::Reference::local(
                    evidence_id,
                    mneme_core::RecordKind::Evidence,
                )],
                valid_time,
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit_memory(vec![evidence, assertion]);
        assertion_id
    }

    /// Accept a proposed assertion; tags `tag` and `tag + 1`.
    fn accept(&mut self, assertion_id: mneme_core::RecordId, tag: u32) {
        let base = self.workspace.current_revision().expect("base");
        let proposed = self
            .workspace
            .snapshot()
            .expect("snapshot")
            .records
            .into_iter()
            .find(|record| record.record_id == assertion_id)
            .expect("proposed assertion");
        let decision_id = memory_id(tag);
        let decision = mneme_memory::build_decision(
            decision_id,
            memory_revision(tag),
            &scope(),
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "test",
                policy: "test/v1",
                input_revision: base,
                outcome: "accepted",
                rationale: "accept for the standing view test",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &proposed,
            memory_revision(tag.saturating_add(1)),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit_memory(vec![decision, accepted]);
    }
}

/// `tested` facts and whether one held within the past 24 hours.
fn retest_bundle() -> mneme_datalog::RuleBundle {
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "retest".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates: std::collections::BTreeMap::from([("assertion".to_owned(), 4)]),
        complete_predicates: std::collections::BTreeSet::new(),
        rules: vec![
            mneme_datalog::Rule::new(
                "tested-base",
                atom("tested", vec![var("x")]),
                vec![mneme_datalog::Literal::Positive(atom(
                    "assertion",
                    vec![
                        var("x"),
                        mneme_datalog::Term::constant(mneme_core::Value::symbol("tested")),
                        var("v"),
                        var("id"),
                    ],
                ))],
            ),
            mneme_datalog::Rule::new(
                "retested-24h",
                atom("retested_within_24h", vec![var("x")]),
                vec![mneme_datalog::Literal::DiamondMinus {
                    atom: atom("tested", vec![var("x")]),
                    lower_ns: 0,
                    upper_ns: i128::from(24 * HOUR_NS),
                }],
            ),
        ],
    })
}

#[test]
fn temporal_and_instant_views_match_the_reference_build() {
    let t0 = mneme_core::Timestamp::from_nanos(10 * 24 * HOUR_NS);
    let hours_after = |hours: i64| mneme_core::Timestamp::from_nanos(t0.nanos() + hours * HOUR_NS);
    let mut vault = memory_vault();
    vault.accept_tested(100, mneme_core::ValidTime::instant(t0));
    let mut views = mneme_datalog::StandingViews::new(mneme_datalog::StandingViewLimits::default());
    let base = request(retest_bundle());
    let instants = [None, Some(hours_after(12)), Some(hours_after(50))];
    let at = |instant| mneme_datalog::StandingViewRequest {
        at: instant,
        ..base.clone()
    };

    for (instant, expected) in instants.into_iter().zip([1, 1, 0]) {
        let request = at(instant);
        let (opened, rows) = standing_rows(&mut views, &mut vault, &request, "retested_within_24h");
        assert_eq!(opened.refresh, mneme_datalog::StandingViewRefresh::Rebuilt);
        assert_eq!(rows.len(), expected, "at {instant:?}");
        assert_eq!(
            rows,
            scratch_rows(&mut vault, &request, "retested_within_24h")
        );
        let (reused, again) =
            standing_rows(&mut views, &mut vault, &request, "retested_within_24h");
        assert_eq!(reused.refresh, mneme_datalog::StandingViewRefresh::Reused);
        assert_eq!(again, rows);
    }

    // A later retest moves the revision: every view follows the reference.
    vault.accept_tested(110, mneme_core::ValidTime::instant(hours_after(30)));
    for (instant, expected) in instants.into_iter().zip([1, 1, 1]) {
        let request = at(instant);
        let (refreshed, rows) =
            standing_rows(&mut views, &mut vault, &request, "retested_within_24h");
        assert_eq!(
            refreshed.refresh,
            mneme_datalog::StandingViewRefresh::Rebuilt
        );
        assert_eq!(rows.len(), expected, "at {instant:?}");
        assert_eq!(
            rows,
            scratch_rows(&mut vault, &request, "retested_within_24h")
        );
        let (_, tested) = standing_rows(&mut views, &mut vault, &request, "tested");
        assert_eq!(tested, scratch_rows(&mut vault, &request, "tested"));
    }
}

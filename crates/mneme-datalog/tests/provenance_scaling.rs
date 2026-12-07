//! Issue #55: the cost of one firing is independent of derivation depth, and
//! transitive provenance is still complete when a caller reads it.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::expect_used)] // fixtures fail by panic, not a production path

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "code").expect("scope")
}

fn tagged(tag: u8, index: u32) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[12..16].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn function_id(index: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0x0f, index))
}

fn call_id(index: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0xca, index))
}

fn function_draft(index: u32) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: function_id(index),
        revision_id: mneme_core::RevisionId::from_bytes(tagged(0x1f, index)),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("function"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(format!("f{index}")),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

/// `f(index)` calls `f(index + 1)`.
fn call_draft(index: u32) -> mneme_store::RecordDraft {
    let endpoint = |id| mneme_core::Reference::local(id, mneme_core::RecordKind::Entity).to_value();
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: call_id(index),
        revision_id: mneme_core::RevisionId::from_bytes(tagged(0x2c, index)),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol("calls"),
            ),
            (
                mneme_core::Symbol::from("from"),
                endpoint(function_id(index)),
            ),
            (
                mneme_core::Symbol::from("to"),
                endpoint(function_id(index.saturating_add(1))),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

/// A workspace holding one call chain `f0 -> f1 -> ... -> f(n-1)`.
struct Chain {
    _temp: tempfile::TempDir,
    workspace: mneme_store::Workspace,
}

fn chain(n: u32) -> Chain {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create");
    let mut records = (0..n).map(function_draft).collect::<Vec<_>>();
    records.extend((0..n.saturating_sub(1)).map(call_draft));
    workspace
        .commit(mneme_store::CommitCommand {
            base: workspace.current_revision().expect("base"),
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            idempotency_key: format!("chain-{n}"),
            records,
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit chain");
    Chain {
        _temp: temp,
        workspace,
    }
}

fn atom(predicate: &str, terms: Vec<mneme_datalog::Term>) -> mneme_datalog::Atom {
    mneme_datalog::Atom::new(predicate, terms)
}

fn var(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::var(name)
}

fn calls(caller: &str, callee: &str) -> mneme_datalog::Literal {
    mneme_datalog::Literal::Positive(atom(
        "relation",
        vec![
            mneme_datalog::Term::constant(mneme_core::Value::symbol("calls")),
            var(caller),
            var(callee),
        ],
    ))
}

/// The two `blast_radius` rules of Mneme's code-analysis bundle.
fn blast_radius_bundle() -> mneme_datalog::RuleBundle {
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "blast-radius".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::new(
                "blast_direct",
                atom("blast_radius", vec![var("symbol"), var("caller")]),
                vec![calls("caller", "symbol")],
            ),
            mneme_datalog::Rule::new(
                "blast_transitive",
                atom("blast_radius", vec![var("symbol"), var("outer")]),
                vec![
                    calls("outer", "mid"),
                    mneme_datalog::Literal::Positive(atom(
                        "blast_radius",
                        vec![var("symbol"), var("mid")],
                    )),
                ],
            ),
        ],
    })
}

/// Wall-clock budget the engine itself enforces on every chain evaluation,
/// loading included; an overrun ends the build as `Timeout`.
///
/// Before issue #55 the N = 400 chain took 24 s in a release build and grew
/// toward N³. It now takes a few seconds even on a heavily shared host, and an
/// unoptimized test build runs several times slower. The budgets leave room
/// for host load; the deterministic checks below are the precise guard.
const CHAIN_BUDGET_MS: u128 = if cfg!(debug_assertions) {
    120_000
} else {
    10_000
};

fn limits() -> mneme_datalog::Limits {
    mneme_datalog::Limits {
        max_work: 1_000_000_000,
        max_time_ms: CHAIN_BUDGET_MS,
        max_result_rows: 2_000_000,
        max_supports_per_fact: 8,
        max_recursion_depth: 4_096,
    }
}

fn build(chain: &mut Chain) -> mneme_datalog::Build {
    let revision = chain.workspace.current_revision().expect("revision");
    mneme_datalog::Service::new(&mut chain.workspace)
        .build(mneme_datalog::BuildRequest {
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            revision,
            bundle: blast_radius_bundle(),
            limits: limits(),
            publish: false,
            incomplete_extents: std::collections::BTreeSet::new(),
            cancellation: None,
            access: mneme_memory::Access::Operator,
            at: None,
        })
        .expect("build")
}

fn query_all(chain: &mut Chain, build: &mneme_datalog::Build) -> Vec<mneme_datalog::QueryRow> {
    let query = mneme_datalog::Query::all("blast_radius", 0);
    let result = mneme_datalog::Service::new(&mut chain.workspace)
        .query_build(build, query)
        .expect("query");
    assert!(result.exhaustive);
    result.rows
}

/// Every `(symbol, caller)` pair a breadth-first search over the call edges reaches.
fn reference_pairs(n: u32) -> std::collections::BTreeSet<(u32, u32)> {
    let mut pairs = std::collections::BTreeSet::new();
    for symbol in 0..n {
        let mut frontier = vec![symbol];
        while let Some(callee) = frontier.pop() {
            if let Some(caller) = callee.checked_sub(1) {
                pairs.insert((symbol, caller));
                frontier.push(caller);
            }
        }
    }
    pairs
}

fn row_pairs(n: u32, rows: &[mneme_datalog::QueryRow]) -> std::collections::BTreeSet<(u32, u32)> {
    let index = (0..n)
        .map(|i| (function_id(i).to_value(), i))
        .collect::<std::collections::BTreeMap<_, _>>();
    let function_index = |value: &mneme_core::Value| *index.get(value).expect("function id");
    rows.iter()
        .map(|row| {
            (
                function_index(&row.values[0]),
                function_index(&row.values[1]),
            )
        })
        .collect()
}

struct ChainRun {
    rows: u64,
    work: u64,
}

fn run_chain(n: u32) -> ChainRun {
    let mut chain = chain(n);
    let build = build(&mut chain);
    // A build that overran its wall-clock budget reports `Timeout`.
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(!build.limit_reached());
    let rows = u64::try_from(build.row_count("blast_radius")).expect("rows");
    let pairs = u64::from(n).saturating_mul(u64::from(n.saturating_sub(1)));
    assert_eq!(rows, pairs / 2);
    if n <= 100 {
        let pairs = row_pairs(n, &query_all(&mut chain, &build));
        assert_eq!(pairs, reference_pairs(n));
    }
    ChainRun {
        rows,
        work: build.work(),
    }
}

#[test]
fn blast_radius_chain_cost_grows_with_rows_not_with_depth() {
    for n in [50, 100, 200, 400] {
        let run = run_chain(n);
        eprintln!("chain n={n}: rows={} work={}", run.rows, run.work);
        // Each row costs a bounded number of firings, whatever its depth.
        assert!(run.work <= run.rows.saturating_mul(16).saturating_add(4_096));
    }
}

fn call_roots(range: std::ops::Range<u32>) -> std::collections::BTreeSet<mneme_core::RecordId> {
    range.map(call_id).collect()
}

fn premise_roots(
    support: &mneme_datalog::Derivation,
) -> Vec<(String, std::collections::BTreeSet<mneme_core::RecordId>)> {
    support
        .premises
        .iter()
        .map(|premise| (premise.predicate.clone(), premise.canonical_roots.clone()))
        .collect()
}

#[test]
fn deep_chain_provenance_is_complete_when_read() {
    let n = 100_u32;
    let mut chain = chain(n);
    let build = build(&mut chain);
    let terms = vec![function_id(n - 1).to_value(), function_id(0).to_value()];
    let expected = vec![
        ("relation".to_owned(), call_roots(0..1)),
        ("blast_radius".to_owned(), call_roots(1..n - 1)),
    ];

    let query = mneme_datalog::Query {
        constants: terms.iter().cloned().map(Some).collect(),
        ..mneme_datalog::Query::all("blast_radius", 0)
    };
    let result = mneme_datalog::Service::new(&mut chain.workspace)
        .query_build(&build, query)
        .expect("query");
    assert_eq!(result.rows.len(), 1);
    // A chain row has exactly one support.
    assert_eq!(result.rows[0].supports.len(), 1);
    let support = &result.rows[0].supports[0];
    assert_eq!(premise_roots(support), expected);
    assert!(support.sources.is_empty());

    let explained = build
        .explain_missing(
            "blast_radius",
            terms.clone(),
            mneme_datalog::ExplainLimits::default(),
        )
        .expect("explain");
    assert_eq!(explained.status, mneme_datalog::MissingStatus::Present);
    assert_eq!(explained.present_supports.len(), 1);
    assert_eq!(premise_roots(&explained.present_supports[0]), expected);

    let fact = ("blast_radius".to_owned(), terms);
    // Evaluation stored only local provenance: the deepest justification names
    // its premise facts and copies none of their transitive roots.
    let nodes = build.justifications().nodes_for(&fact);
    assert_eq!(nodes.len(), 1);
    assert!(nodes[0].canonical_roots.is_empty());
    assert!(
        nodes[0]
            .premises
            .iter()
            .all(|edge| edge.canonical_roots.is_empty())
    );
    let environments = build.justifications().minimal_environments(&fact, 8);
    assert_eq!(environments, vec![call_roots(0..n - 1)]);
    let (projected, _) = build.justifications().project_derivations(
        &fact,
        build.context().served_revision,
        &build.context().scope,
        8,
    );
    assert_eq!(projected.len(), 1);
    assert_eq!(premise_roots(&projected[0]), expected);
}

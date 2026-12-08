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
    build_with(chain, blast_radius_bundle(), limits())
}

fn build_with(
    chain: &mut Chain,
    bundle: mneme_datalog::RuleBundle,
    limits: mneme_datalog::Limits,
) -> mneme_datalog::Build {
    let revision = chain.workspace.current_revision().expect("revision");
    mneme_datalog::Service::new(&mut chain.workspace)
        .build(mneme_datalog::BuildRequest {
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            revision,
            bundle,
            limits,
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

/// The roots the support of `blast_radius(f(n-1), f0)` names, by premise.
fn deepest_premise_roots(
    n: u32,
) -> Vec<(String, std::collections::BTreeSet<mneme_core::RecordId>)> {
    vec![
        ("relation".to_owned(), call_roots(0..1)),
        (
            "blast_radius".to_owned(),
            call_roots(1..n.saturating_sub(1)),
        ),
    ]
}

fn deepest_row(n: u32, rows: &[mneme_datalog::QueryRow]) -> &mneme_datalog::QueryRow {
    let terms = vec![
        function_id(n.saturating_sub(1)).to_value(),
        function_id(0).to_value(),
    ];
    rows.iter()
        .find(|row| row.values == terms)
        .expect("deepest row")
}

#[test]
fn reading_provenance_folds_each_fact_once_within_the_read_budget() {
    let n = 200_u32;
    let mut chain = chain(n);
    // Every row folds a closure as long as its depth: about n³/6 set elements
    // for all rows, which a fold per fact keeps within this budget.
    let generous = mneme_datalog::Limits {
        max_work: 4_000_000,
        ..limits()
    };
    let build = build_with(&mut chain, blast_radius_bundle(), generous);
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    let started = std::time::Instant::now();
    let rows = query_all(&mut chain, &build);
    let elapsed = started.elapsed();
    eprintln!("chain n={n}: query of {} rows took {elapsed:?}", rows.len());
    assert_eq!(rows.len(), 19_900);
    assert!(elapsed.as_millis() < CHAIN_BUDGET_MS);
    let deepest = deepest_row(n, &rows);
    assert_eq!(deepest.supports.len(), 1);
    assert_eq!(
        premise_roots(&deepest.supports[0]),
        deepest_premise_roots(n)
    );

    // The same build fits a tighter budget; resolving every row's provenance
    // does not, and the read is refused rather than answered partially.
    let tight = mneme_datalog::Limits {
        max_work: 500_000,
        ..limits()
    };
    let tight_build = build_with(&mut chain, blast_radius_bundle(), tight);
    assert_eq!(
        tight_build.status(),
        mneme_datalog::ExecutionStatus::Complete
    );
    let refused = mneme_datalog::Service::new(&mut chain.workspace)
        .query_build(&tight_build, mneme_datalog::Query::all("blast_radius", 0));
    assert!(
        matches!(refused, Err(mneme_datalog::Error::LimitExceeded(_))),
        "{refused:?}"
    );
}

fn relation_draft(tag: u32, kind: &str, from: u32, to: u32) -> mneme_store::RecordDraft {
    let endpoint = |id| mneme_core::Reference::local(id, mneme_core::RecordKind::Entity).to_value();
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: mneme_core::RecordId::from_bytes(tagged(0xa1, tag)),
        revision_id: mneme_core::RevisionId::from_bytes(tagged(0xa2, tag)),
        predecessor: None,
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(kind),
            ),
            (
                mneme_core::Symbol::from("from"),
                endpoint(function_id(from)),
            ),
            (mneme_core::Symbol::from("to"), endpoint(function_id(to))),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn commit(chain: &mut Chain, key: &str, records: Vec<mneme_store::RecordDraft>) {
    chain
        .workspace
        .commit(mneme_store::CommitCommand {
            base: chain.workspace.current_revision().expect("base"),
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            idempotency_key: key.to_owned(),
            records,
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit");
}

#[test]
fn egraph_rounds_fold_provenance_only_for_rows_they_rekey() {
    let n = 60_u32;
    let mut chain = chain(n);
    commit(
        &mut chain,
        "alias",
        vec![
            function_draft(900),
            function_draft(901),
            relation_draft(0, "alias_of", 900, 901),
        ],
    );
    let mut bundle = blast_radius_bundle();
    bundle.rules.push(mneme_datalog::Rule::union(
        "alias",
        var("a"),
        var("b"),
        vec![mneme_datalog::Literal::Positive(atom(
            "relation",
            vec![
                mneme_datalog::Term::constant(mneme_core::Value::symbol("alias_of")),
                var("a"),
                var("b"),
            ],
        ))],
    ));
    let limits = mneme_datalog::Limits {
        max_time_ms: 3_000,
        ..limits()
    };
    let build = build_with(&mut chain, bundle, limits);
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(!build.limit_reached());
    assert!(build.eclasses().rebuild_rounds() >= 1);
    assert_eq!(build.row_count("blast_radius"), 1_770);
    let rows = query_all(&mut chain, &build);
    assert_eq!(row_pairs(n, &rows), reference_pairs(n));
    let deepest = deepest_row(n, &rows);
    assert_eq!(
        premise_roots(&deepest.supports[0]),
        deepest_premise_roots(n)
    );
}

fn literal(predicate: &str, terms: Vec<mneme_datalog::Term>) -> mneme_datalog::Literal {
    mneme_datalog::Literal::Positive(atom(predicate, terms))
}

fn kind(name: &str) -> mneme_datalog::Term {
    mneme_datalog::Term::constant(mneme_core::Value::symbol(name))
}

/// Transitive `cc` and two-hop `far` over `calls`, with `alias_of` endpoints
/// unified in the e-graph.
fn aliased_reach_bundle() -> mneme_datalog::RuleBundle {
    let cc = |left: &str, right: &str| literal("cc", vec![var(left), var(right)]);
    mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "aliased-reach".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
        rules: vec![
            mneme_datalog::Rule::union(
                "alias",
                var("a"),
                var("b"),
                vec![literal(
                    "relation",
                    vec![kind("alias_of"), var("a"), var("b")],
                )],
            ),
            mneme_datalog::Rule::new(
                "cc_edge",
                atom("cc", vec![var("x"), var("y")]),
                vec![calls("x", "y")],
            ),
            mneme_datalog::Rule::new(
                "cc_step",
                atom("cc", vec![var("x"), var("z")]),
                vec![calls("x", "y"), cc("y", "z")],
            ),
            mneme_datalog::Rule::new(
                "far",
                atom("far", vec![var("x"), var("z")]),
                vec![cc("x", "y"), cc("y", "z")],
            ),
        ],
    })
}

type PremiseLineage = (
    String,
    Vec<mneme_core::Value>,
    std::collections::BTreeSet<mneme_core::RecordId>,
    std::collections::BTreeSet<mneme_datalog::SourceKey>,
);

type SupportLineage = (
    String,
    Vec<PremiseLineage>,
    std::collections::BTreeSet<mneme_datalog::SourceKey>,
);

/// Every support's rule, premises with their resolved roots and sources, and
/// sources, in a stable order.
fn lineage(supports: &[mneme_datalog::Derivation]) -> Vec<SupportLineage> {
    let mut lineage = supports
        .iter()
        .map(|support| {
            let premises = support
                .premises
                .iter()
                .map(|premise| {
                    (
                        premise.predicate.clone(),
                        premise.terms.clone(),
                        premise.canonical_roots.clone(),
                        premise.sources.clone(),
                    )
                })
                .collect();
            (support.rule_id.clone(), premises, support.sources.clone())
        })
        .collect::<Vec<_>>();
    lineage.sort();
    lineage
}

/// The subsumption-minimal canonical record sets the supports rest on.
fn minimal_environments(
    supports: &[mneme_datalog::Derivation],
) -> Vec<std::collections::BTreeSet<mneme_core::RecordId>> {
    minimal_sets(
        supports
            .iter()
            .map(|support| {
                support
                    .premises
                    .iter()
                    .flat_map(|premise| premise.canonical_roots.iter().copied())
                    .collect()
            })
            .collect(),
    )
}

/// The aliased fixture's calls over canonical functions: the e-graph folds
/// `f6` into `f5`, the smaller of the pair.
struct AliasedCalls {
    edges: Vec<(u32, u32, mneme_core::RecordId)>,
}

impl AliasedCalls {
    fn canonical(function: u32) -> u32 {
        if function == 6 { 5 } else { function }
    }

    /// Whether a path of at least one call leads from `from` to `to`.
    fn reaches(&self, from: u32, to: u32) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        let mut frontier = vec![from];
        while let Some(at) = frontier.pop() {
            for &(caller, callee, _) in &self.edges {
                if caller == at && seen.insert(callee) {
                    frontier.push(callee);
                }
            }
        }
        seen.contains(&to)
    }

    /// Every call on any path from `from` to `to`: the transitive roots of
    /// `cc(from, to)`.
    fn path_roots(&self, from: u32, to: u32) -> std::collections::BTreeSet<mneme_core::RecordId> {
        self.edges
            .iter()
            .filter(|(caller, callee, _)| {
                (*caller == from || self.reaches(from, *caller))
                    && (*callee == to || self.reaches(*callee, to))
            })
            .map(|(_, _, record)| *record)
            .collect()
    }

    /// The minimal environments of `predicate(from, to)`, one per support.
    fn environments(
        &self,
        predicate: &str,
        from: u32,
        to: u32,
    ) -> Vec<std::collections::BTreeSet<mneme_core::RecordId>> {
        let supports = match predicate {
            "cc" => self
                .edges
                .iter()
                .filter(|(caller, _, _)| *caller == from)
                .filter_map(|&(_, callee, record)| {
                    let mut roots = std::collections::BTreeSet::from([record]);
                    if callee == to {
                        return Some(roots);
                    }
                    self.reaches(callee, to).then(|| {
                        roots.extend(self.path_roots(callee, to));
                        roots
                    })
                })
                .collect::<Vec<_>>(),
            _ => (0..12)
                .filter(|&mid| self.reaches(from, mid) && self.reaches(mid, to))
                .map(|mid| {
                    let mut roots = self.path_roots(from, mid);
                    roots.extend(self.path_roots(mid, to));
                    roots
                })
                .collect(),
        };
        minimal_sets(supports)
    }
}

/// The subsumption-minimal sets of `environments`, smallest first.
fn minimal_sets(
    mut environments: Vec<std::collections::BTreeSet<mneme_core::RecordId>>,
) -> Vec<std::collections::BTreeSet<mneme_core::RecordId>> {
    environments.sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
    let mut minimal: Vec<std::collections::BTreeSet<mneme_core::RecordId>> =
        Vec::with_capacity(environments.len());
    for environment in environments {
        if !minimal.iter().any(|kept| kept.is_subset(&environment)) {
            minimal.push(environment);
        }
    }
    minimal
}

fn relation_root(tag: u32) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes(tagged(0xa1, tag))
}

/// What the aliased fixture adds to `chain(6)`: f0 -> ... -> f5 ~ f6 -> ...
/// -> f11 with shortcuts f3 -> f9 and f1 -> f7, twelve functions and thirteen
/// edges, one of them the alias (relation tag 0).
fn aliased_records() -> Vec<mneme_store::RecordDraft> {
    let mut records = (6..12).map(function_draft).collect::<Vec<_>>();
    records.extend((6..11_u32).map(|from| {
        relation_draft(
            from.saturating_sub(5),
            "calls",
            from,
            from.saturating_add(1),
        )
    }));
    records.push(relation_draft(6, "calls", 3, 9));
    records.push(relation_draft(7, "calls", 1, 7));
    records.push(relation_draft(0, "alias_of", 5, 6));
    records
}

fn aliased_limits() -> mneme_datalog::Limits {
    mneme_datalog::Limits {
        max_supports_per_fact: 256,
        ..limits()
    }
}

#[test]
fn rekeyed_egraph_rows_keep_complete_lineage_in_every_read() {
    let mut chain = chain(6);
    commit(&mut chain, "aliased", aliased_records());
    let mut edges = (0..5)
        .map(|from| (from, from + 1, call_id(from)))
        .collect::<Vec<_>>();
    edges.extend((6..11).map(|from| (from, from + 1, relation_root(from - 5))));
    edges.push((3, 9, relation_root(6)));
    edges.push((1, 7, relation_root(7)));
    let reference = AliasedCalls {
        edges: edges
            .into_iter()
            .map(|(from, to, record)| {
                (
                    AliasedCalls::canonical(from),
                    AliasedCalls::canonical(to),
                    record,
                )
            })
            .collect(),
    };
    let function_of = (0..12)
        .map(|index| (function_id(index).to_value(), index))
        .collect::<std::collections::BTreeMap<_, _>>();

    let build = build_with(&mut chain, aliased_reach_bundle(), aliased_limits());
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert!(build.eclasses().rebuild_rounds() >= 1);
    let graph = build.justifications();
    let revision = build.context().served_revision;

    for predicate in ["cc", "far"] {
        let result = mneme_datalog::Service::new(&mut chain.workspace)
            .query_build(&build, mneme_datalog::Query::all(predicate, 0))
            .expect("query");
        assert!(result.exhaustive);
        let expected_pairs = (0..12)
            .flat_map(|from| (0..12).map(move |to| (from, to)))
            .filter(|&(from, to)| match predicate {
                "cc" => reference.reaches(from, to),
                _ => (0..12).any(|mid| reference.reaches(from, mid) && reference.reaches(mid, to)),
            })
            .collect::<std::collections::BTreeSet<_>>();
        let pairs = result
            .rows
            .iter()
            .map(|row| (function_of[&row.values[0]], function_of[&row.values[1]]))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(pairs, expected_pairs, "{predicate}");
        for row in result.rows {
            let fact = (predicate.to_owned(), row.values.clone());
            let (from, to) = (function_of[&row.values[0]], function_of[&row.values[1]]);
            let full = reference.environments(predicate, from, to);
            assert_eq!(minimal_environments(&row.supports), full, "{fact:?}");
            let expected = lineage(&row.supports);

            let explained = build
                .explain_missing(
                    predicate,
                    row.values.clone(),
                    mneme_datalog::ExplainLimits::default(),
                )
                .expect("explain");
            assert_eq!(explained.status, mneme_datalog::MissingStatus::Present);
            assert!(!explained.truncated);
            assert_eq!(lineage(&explained.present_supports), expected, "{fact:?}");

            let (projected, is_truncated) =
                graph.project_derivations(&fact, revision, &build.context().scope, 256);
            assert!(!is_truncated);
            assert_eq!(lineage(&projected), expected, "{fact:?}");

            let environments = graph.minimal_environments(&fact, 256);
            assert!(
                environments
                    .iter()
                    .all(|environment| !environment.is_empty()),
                "{fact:?} has an empty environment"
            );
            assert_eq!(environments, full, "{fact:?}");
        }
    }
}

/// A session over the head of `chain` holding every rule of the aliased
/// bundle, each added on its own.
fn aliased_session(chain: &mut Chain) -> mneme_datalog::ReplSession {
    let mut session = mneme_datalog::ReplSession::open(
        &mut chain.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            revision: None,
            limits: mneme_datalog::ReplLimits {
                per_step: aliased_limits(),
                max_total_work: 1_000_000_000,
                max_rules: 64,
                max_total_rows: 10_000,
            },
            incomplete_extents: std::collections::BTreeSet::new(),
            complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
            access: mneme_memory::Access::Operator,
            at: None,
        },
    )
    .expect("open session");
    for rule in aliased_reach_bundle().rules {
        let step = session.add_rule(rule).expect("add rule");
        assert_eq!(step.status, mneme_datalog::ExecutionStatus::Complete);
    }
    session
}

type PremiseName = (String, Vec<mneme_core::Value>);

type PremiseProvenance = (
    std::collections::BTreeSet<mneme_core::RecordId>,
    std::collections::BTreeSet<mneme_datalog::SourceKey>,
);

/// [`lineage`] with every premise term replaced by its accepted e-class
/// representative, and the supports that then coincide merged.
///
/// A rule firing before a union names its premises by their original terms,
/// one firing after it by canonical terms. Which of the two a fact keeps
/// depends on firing order, which an incremental step and a scratch build do
/// not share; the provenance each resolves to must still agree.
fn canonical_lineage(
    supports: &[mneme_datalog::Derivation],
    eclasses: &mneme_datalog::EClassTable,
) -> Vec<SupportLineage> {
    type Merged = (
        Vec<PremiseProvenance>,
        std::collections::BTreeSet<mneme_datalog::SourceKey>,
    );
    let mut merged = std::collections::BTreeMap::<(String, Vec<PremiseName>), Merged>::new();
    for (rule, premises, sources) in lineage(supports) {
        let names = premises
            .iter()
            .map(|(predicate, terms, _, _)| {
                let canonical = terms
                    .iter()
                    .map(|term| eclasses.find_accepted(term).clone())
                    .collect();
                (predicate.clone(), canonical)
            })
            .collect();
        let (provenance, merged_sources) = merged.entry((rule, names)).or_insert_with(|| {
            (
                vec![PremiseProvenance::default(); premises.len()],
                sources.clone(),
            )
        });
        for ((roots, sources), (_, _, premise_roots, premise_sources)) in
            provenance.iter_mut().zip(premises)
        {
            roots.extend(premise_roots);
            sources.extend(premise_sources);
        }
        merged_sources.extend(sources);
    }
    merged
        .into_iter()
        .map(|((rule, names), (provenance, sources))| {
            let premises = names
                .into_iter()
                .zip(provenance)
                .map(|((predicate, terms), (roots, premise_sources))| {
                    (predicate, terms, roots, premise_sources)
                })
                .collect();
            (rule, premises, sources)
        })
        .collect()
}

/// Compare the session's justification graph against a scratch build of the
/// same revision for every derived fact, returning how many were compared.
fn assert_session_lineage_matches_scratch(
    chain: &mut Chain,
    session: &mneme_datalog::ReplSession,
    label: &str,
) -> usize {
    let build = build_with(chain, aliased_reach_bundle(), aliased_limits());
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    assert_eq!(
        session.context().served_revision,
        build.context().served_revision
    );
    let scratch = build.justifications();
    let graph = session.justifications();
    let revision = build.context().served_revision;
    let mut compared: usize = 0;
    for name in ["cc", "far"].map(str::to_owned) {
        let predicate = name.as_str();
        let rows = mneme_datalog::Service::new(&mut chain.workspace)
            .query_build(&build, mneme_datalog::Query::all(predicate, 0))
            .expect("scratch query")
            .rows;
        let session_rows = session
            .query_relation(None, mneme_datalog::Query::all(predicate, 0))
            .expect("session query")
            .rows;
        let values = |rows: &[mneme_datalog::QueryRow]| {
            rows.iter()
                .map(|row| row.values.clone())
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(values(&session_rows), values(&rows), "{label}: {predicate}");
        for row in rows {
            let fact = (name.clone(), row.values);
            let (expected, _) = scratch.project_derivations(&fact, revision, &scope(), 256);
            let (projected, is_truncated) =
                graph.project_derivations(&fact, revision, &scope(), 256);
            assert!(!is_truncated, "{label}: {fact:?}");
            assert!(!projected.is_empty(), "{label}: {fact:?} lost its roots");
            assert_eq!(
                canonical_lineage(&projected, session.eclasses()),
                canonical_lineage(&expected, build.eclasses()),
                "{label}: {fact:?}"
            );
            let environments = graph.minimal_environments(&fact, 256);
            assert!(
                !environments.is_empty(),
                "{label}: {fact:?} has no environment"
            );
            assert!(
                environments.iter().all(|env| !env.is_empty()),
                "{label}: {fact:?} has an empty environment"
            );
            assert_eq!(
                environments,
                scratch.minimal_environments(&fact, 256),
                "{label}: {fact:?}"
            );
            compared = compared.saturating_add(1);
        }
    }
    compared
}

#[test]
fn egraph_session_lineage_matches_a_scratch_build_after_every_step() {
    // 55 `cc` and 45 `far` facts over the canonical functions.
    let derived_facts = 100;
    // Rules added one by one to a session at the head.
    let mut chain1 = chain(6);
    commit(&mut chain1, "aliased", aliased_records());
    let session = aliased_session(&mut chain1);
    let derived = assert_session_lineage_matches_scratch(&mut chain1, &session, "rules added");
    assert_eq!(derived, derived_facts);

    // An advance that adds the alias, re-keying rows inside the advance.
    let mut chain2 = chain(6);
    let (alias, rest): (Vec<_>, Vec<_>) = aliased_records()
        .into_iter()
        .partition(|record| record.record_id == relation_root(0));
    commit(&mut chain2, "unaliased", rest);
    let mut session = aliased_session(&mut chain2);
    commit(&mut chain2, "alias", alias);
    session
        .advance_to_revision(&mut chain2.workspace, None)
        .expect("advance alias");
    let derived = assert_session_lineage_matches_scratch(&mut chain2, &session, "alias advance");
    assert_eq!(derived, derived_facts);

    // An advance that adds calls over an existing alias.
    let mut chain3 = chain(6);
    let held_back = [relation_root(1), relation_root(7)];
    let (calls, rest): (Vec<_>, Vec<_>) = aliased_records()
        .into_iter()
        .partition(|record| held_back.contains(&record.record_id));
    commit(&mut chain3, "aliased-partial", rest);
    let mut session = aliased_session(&mut chain3);
    commit(&mut chain3, "calls", calls);
    session
        .advance_to_revision(&mut chain3.workspace, None)
        .expect("advance calls");
    let derived = assert_session_lineage_matches_scratch(&mut chain3, &session, "calls advance");
    assert_eq!(derived, derived_facts);
}

#[test]
fn aggregate_roots_past_the_premise_bound_reach_every_projection() {
    let mut chain = chain(1);
    let mut records = (1..=72).map(function_draft).collect::<Vec<_>>();
    records.extend((1..=70).map(|to| relation_draft(to, "links", 0, to)));
    records.extend((71..=72).map(|to| relation_draft(to, "alternate", 0, to)));
    let link_roots = records
        .iter()
        .filter(|record| record.kind == mneme_core::RecordKind::Relation)
        .map(|record| record.record_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(link_roots.len(), 72);
    commit(&mut chain, "fanout", records);
    let bundle = mneme_datalog::RuleBundle::new(mneme_datalog::RuleBundleOptions {
        id: "fanout".to_owned(),
        version: "1".to_owned(),
        schema_version: 3,
        base_predicates: std::collections::BTreeMap::from([
            ("entity".to_owned(), 3),
            ("relation".to_owned(), 3),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "relation".to_owned(),
            "linked".to_owned(),
        ]),
        rules: vec![
            mneme_datalog::Rule::new(
                "linked_links",
                atom("linked", vec![var("x"), var("y")]),
                vec![literal("relation", vec![kind("links"), var("x"), var("y")])],
            ),
            mneme_datalog::Rule::new(
                "linked_alternate",
                atom("linked", vec![var("x"), var("y")]),
                vec![literal(
                    "relation",
                    vec![kind("alternate"), var("x"), var("y")],
                )],
            ),
            mneme_datalog::Rule::new(
                "fanout",
                atom("fanout", vec![var("x"), var("n")]),
                vec![
                    literal("linked", vec![var("x"), var("y")]),
                    mneme_datalog::Literal::Aggregate {
                        function: mneme_datalog::AggregateFunction::Count,
                        input: var("y"),
                        output: "n".to_owned(),
                    },
                ],
            ),
            mneme_datalog::Rule::new(
                "hub",
                atom("hub", vec![var("x")]),
                vec![literal("fanout", vec![var("x"), var("n")])],
            ),
        ],
    });
    let build = build_with(&mut chain, bundle, limits());
    assert_eq!(build.status(), mneme_datalog::ExecutionStatus::Complete);
    let hub = ("hub".to_owned(), vec![function_id(0).to_value()]);

    let result = mneme_datalog::Service::new(&mut chain.workspace)
        .query_build(&build, mneme_datalog::Query::all("hub", 0))
        .expect("query");
    assert_eq!(result.rows.len(), 1);
    let row_roots = premise_roots(&result.rows[0].supports[0]);
    assert_eq!(row_roots, vec![("fanout".to_owned(), link_roots.clone())]);

    let graph = build.justifications();
    assert_eq!(
        graph.minimal_environments(&hub, 8),
        vec![link_roots.clone()]
    );
    let fanout = graph
        .nodes_for(&hub)
        .first()
        .and_then(|node| node.premises.first())
        .map(|edge| (edge.predicate.clone(), edge.terms.clone()))
        .expect("fanout premise");
    assert_eq!(
        graph.minimal_environments(&fanout, 8),
        vec![link_roots.clone()]
    );
    let (projected, _) = graph.project_derivations(
        &hub,
        build.context().served_revision,
        &build.context().scope,
        8,
    );
    assert_eq!(premise_roots(&projected[0]), row_roots);
}

#[test]
fn canonical_is_a_reserved_rule_id_and_leaves_are_structural() {
    let mut bundle = blast_radius_bundle();
    bundle.rules[0].id = "canonical".to_owned();
    let diagnostics = bundle.validate().expect_err("reserved rule id");
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "reserved-rule-id")
    );

    let mut chain = chain(3);
    let mut session = mneme_datalog::ReplSession::open(
        &mut chain.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            revision: None,
            limits: mneme_datalog::ReplLimits::default(),
            incomplete_extents: std::collections::BTreeSet::new(),
            complete_predicates: std::collections::BTreeSet::new(),
            access: mneme_memory::Access::Operator,
            at: None,
        },
    )
    .expect("session");
    let refused = session
        .add_rule(mneme_datalog::Rule::new(
            "canonical",
            atom("callers", vec![var("caller")]),
            vec![calls("caller", "callee")],
        ))
        .expect_err("reserved rule id");
    assert!(matches!(
        &refused,
        mneme_datalog::Error::InvalidBundle(diagnostics)
            if diagnostics.iter().any(|diagnostic| diagnostic.code == "reserved-rule-id")
    ));

    // A support's shape, not its rule id, decides whether it is a leaf: a rule
    // application interned under the reserved id still folds its premises.
    let record = call_id(0);
    let revision = mneme_core::WorkspaceRevisionId::from_bytes([0x11; 16]);
    let premise = |terms: Vec<mneme_core::Value>| mneme_datalog::Premise {
        predicate: "relation".to_owned(),
        terms,
        canonical: Some(record),
        canonical_roots: std::collections::BTreeSet::from([record]),
        sources: std::collections::BTreeSet::new(),
        source_availability: None,
        vault: None,
        vaults: std::collections::BTreeSet::new(),
        absent: false,
        coverage: None,
        epistemic: mneme_datalog::EpistemicStatus::Accepted,
    };
    let support = |rule_id: &str, premise: mneme_datalog::Premise| mneme_datalog::Derivation {
        rule_id: rule_id.to_owned(),
        rule_version: "1".to_owned(),
        premises: vec![premise],
        sources: std::collections::BTreeSet::new(),
        vaults: std::collections::BTreeSet::new(),
        temporal_parameters: Vec::new(),
        revision,
        scope: scope(),
        truncated: false,
        epistemic: mneme_datalog::EpistemicStatus::Accepted,
    };
    let base_terms = vec![
        mneme_core::Value::symbol("calls"),
        function_id(0).to_value(),
        function_id(1).to_value(),
    ];
    let base = ("relation".to_owned(), base_terms.clone());
    let head = ("callers".to_owned(), vec![function_id(0).to_value()]);
    let mut graph = mneme_datalog::JustificationGraph::default();
    let _leaf = graph
        .intern_derivation(base.clone(), &support("load", premise(Vec::new())))
        .expect("leaf");
    let applied = mneme_datalog::Premise {
        canonical_roots: std::collections::BTreeSet::new(),
        ..premise(base_terms)
    };
    let _rule = graph
        .intern_derivation(head.clone(), &support("canonical", applied))
        .expect("rule application");
    assert_eq!(
        graph.nodes_for(&base)[0].origin,
        mneme_datalog::NodeOrigin::Canonical
    );
    assert_eq!(
        graph.nodes_for(&head)[0].origin,
        mneme_datalog::NodeOrigin::Derived
    );
    let roots = std::collections::BTreeSet::from([record]);
    assert_eq!(graph.minimal_environments(&head, 8), vec![roots.clone()]);
    let (projected, _) = graph.project_derivations(&head, revision, &scope(), 8);
    assert_eq!(
        premise_roots(&projected[0]),
        vec![("relation".to_owned(), roots)]
    );
}

/// Build a workspace with `n` functions and custom `(caller, callee)` call edges.
fn call_graph(n: u32, edges: &[(u32, u32)]) -> Chain {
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
    let endpoint = |id| mneme_core::Reference::local(id, mneme_core::RecordKind::Entity).to_value();
    let mut records = (0..n).map(function_draft).collect::<Vec<_>>();
    for (edge_idx, &(caller, callee)) in edges.iter().enumerate() {
        let idx = u32::try_from(edge_idx).expect("edge index fits u32");
        records.push(mneme_store::RecordDraft {
            schema_version: 1,
            kind: mneme_core::RecordKind::Relation,
            record_id: call_id(idx),
            revision_id: mneme_core::RevisionId::from_bytes(tagged(0x2c, idx)),
            predecessor: None,
            scope: scope(),
            payload: mneme_core::Payload::new([
                (
                    mneme_core::Symbol::from("relation-type"),
                    mneme_core::Value::symbol("calls"),
                ),
                (
                    mneme_core::Symbol::from("from"),
                    endpoint(function_id(caller)),
                ),
                (
                    mneme_core::Symbol::from("to"),
                    endpoint(function_id(callee)),
                ),
                (
                    mneme_core::Symbol::from("properties"),
                    mneme_core::Value::dictionary([]),
                ),
            ]),
        });
    }
    workspace
        .commit(mneme_store::CommitCommand {
            base: workspace.current_revision().expect("base"),
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            idempotency_key: format!("graph-{n}-{}", edges.len()),
            records,
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit graph");
    Chain {
        _temp: temp,
        workspace,
    }
}

#[test]
fn dense_cyclic_reachability_does_not_blow_up_with_max_supports() {
    let n = 20_u32;
    let mut edges = Vec::new();
    for i in 0..n {
        for step in 1..=3_u32 {
            if i + step < n {
                edges.push((i, i + step));
            }
        }
    }
    // Back edges forming overlapping cycles across the dense diamond graph.
    edges.extend_from_slice(&[(19, 0), (14, 4), (9, 1), (17, 7)]);

    let mut graph = call_graph(n, &edges);

    let mut limits_one = limits();
    limits_one.max_supports_per_fact = 1;
    let build_one = build_with(&mut graph, blast_radius_bundle(), limits_one);

    let mut limits_eight = limits();
    limits_eight.max_supports_per_fact = 8;
    let build_eight = build_with(&mut graph, blast_radius_bundle(), limits_eight);

    assert_eq!(
        build_eight.status(),
        mneme_datalog::ExecutionStatus::Complete
    );
    let rows_one = query_all(&mut graph, &build_one);
    let rows_eight = query_all(&mut graph, &build_eight);
    assert_eq!(rows_one.len(), usize::try_from(n * n).expect("n*n"));
    assert_eq!(rows_eight.len(), usize::try_from(n * n).expect("n*n"));
    assert_eq!(row_pairs(n, &rows_eight), row_pairs(n, &rows_one));

    let committed_call_ids: std::collections::BTreeSet<_> = (0..u32::try_from(edges.len())
        .expect("len"))
        .map(call_id)
        .collect();
    let mut multi_support_rows = 0_usize;
    for row in &rows_eight {
        assert!(
            !row.supports.is_empty(),
            "every row must retain valid support"
        );
        if row.supports.len() > 1 {
            multi_support_rows += 1;
        }
        let roots: std::collections::BTreeSet<_> = row
            .supports
            .iter()
            .flat_map(|support| support.premises.iter())
            .flat_map(|premise| premise.canonical_roots.iter().copied())
            .collect();
        assert!(
            !roots.is_empty(),
            "every row must resolve non-empty transitive canonical roots"
        );
        assert!(
            roots.is_subset(&committed_call_ids),
            "every canonical root must be a committed call edge"
        );
    }
    assert!(
        multi_support_rows > 0,
        "dense cyclic graph must still record multiple distinct supports per fact"
    );
    assert_eq!(
        build_eight.work(),
        build_one.work(),
        "growing supports up to max_supports_per_fact must not re-queue already-derived tuples"
    );
}

#[test]
fn deep_recursive_chain_add_rule_completes_rapidly_in_repl_session() {
    let depth = 45_u32;
    let nodes = depth + 1;
    let mut c = chain(nodes);
    let mut session = mneme_datalog::ReplSession::open(
        &mut c.workspace,
        mneme_datalog::ReplSessionRequest {
            actor: "provenance-scaling".to_owned(),
            scope: scope(),
            revision: None,
            limits: mneme_datalog::ReplLimits {
                per_step: mneme_datalog::Limits {
                    max_work: 50_000_000,
                    max_time_ms: if cfg!(debug_assertions) {
                        15_000
                    } else {
                        5_000
                    },
                    max_result_rows: 100_000,
                    max_supports_per_fact: 8,
                    max_recursion_depth: 128,
                },
                max_total_work: 100_000_000,
                max_rules: 32,
                max_total_rows: 100_000,
            },
            incomplete_extents: std::collections::BTreeSet::new(),
            complete_predicates: std::collections::BTreeSet::from(["relation".to_owned()]),
            access: mneme_memory::Access::Operator,
            at: None,
        },
    )
    .expect("open repl session");

    let bundle = blast_radius_bundle();
    session
        .add_rule(bundle.rules[0].clone())
        .expect("add base rule");
    let summary = session
        .add_rule(bundle.rules[1].clone())
        .expect("add recursive rule");
    assert_eq!(summary.status, mneme_datalog::ExecutionStatus::Complete);
    assert!(
        summary.step_work <= 25_000,
        "deep recursive add_rule must stay O(rows), got step_work={}",
        summary.step_work
    );

    let result = session
        .query_relation(None, mneme_datalog::Query::all("blast_radius", 0))
        .expect("query blast_radius");
    assert!(result.exhaustive);
    let expected_rows = usize::try_from(depth * (depth + 1) / 2).expect("rows");
    assert_eq!(result.rows.len(), expected_rows);
    assert_eq!(row_pairs(nodes, &result.rows), reference_pairs(nodes));

    let deepest = result
        .rows
        .iter()
        .find(|row| {
            row.values.len() == 2
                && row.values[0] == function_id(depth).to_value()
                && row.values[1] == function_id(0).to_value()
        })
        .expect("deepest pair (f_depth, f_0)");
    let all_edges: std::collections::BTreeSet<_> = (0..depth).map(call_id).collect();
    let deepest_roots: std::collections::BTreeSet<_> = deepest
        .supports
        .iter()
        .flat_map(|support| support.premises.iter())
        .flat_map(|premise| premise.canonical_roots.iter().copied())
        .collect();
    assert_eq!(deepest_roots, all_edges);
}

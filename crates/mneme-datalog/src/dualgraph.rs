//! Dual-Graph architecture conventions, deterministic asset keying, and standing
//! coverage Datalog queries (`OnixResearch/mneme#139`).
//!
//! Mneme separates an exploration graph (`goal`, `intent`, `fact`, `finding`)
//! from an asset graph (`repo`, `module`, `symbol`, `paper`, `document`,
//! `host`, `service`) bridged by `anchored_to` edges. This module provides:
//!
//! 1. Canonical entity and relation vocabularies ([`AssetKind`],
//!    [`ExplorationKind`], and relation constants).
//! 2. Domain-separated, deterministic BLAKE3 asset deduplication keys via
//!    [`canonical_asset_key`].
//! 3. A versioned, stratified Datalog rule bundle
//!    ([`dual_graph_coverage_bundle`]) deriving live coverage, uncovered
//!    assets, superseded assets, stale findings, proven goals, and unproven
//!    goals.
//! 4. Typed coverage evaluators ([`evaluate_dual_graph_coverage`],
//!    [`evaluate_dual_graph_coverage_at`],
//!    [`evaluate_dual_graph_coverage_with_service`], and
//!    [`evaluate_dual_graph_coverage_in_view`]) that strictly propagate partial
//!    execution and truncation state.

/// Versioned rule bundle identifier for standing Dual-Graph coverage queries.
pub const DUAL_GRAPH_BUNDLE_ID: &str = "mneme.dual-graph-coverage";
/// Rule bundle version for standing Dual-Graph coverage queries.
pub const DUAL_GRAPH_BUNDLE_VERSION: &str = "1";
/// Schema version for standing Dual-Graph coverage queries.
pub const DUAL_GRAPH_SCHEMA_VERSION: u32 = 3;

/// Maximum UTF-8 byte length permitted for an asset locator passed to [`canonical_asset_key`].
pub const MAX_ASSET_LOCATOR_BYTES: u32 = 2048;

const ASSET_KEY_HEX_PREFIX_LEN: usize = 32;
const ASSET_KEY_DOMAIN: &[u8] = b"mneme.dual-graph.asset-key.v1\0";

const ENTITY_ARITY: usize = 3;
const RELATION_ARITY: usize = 3;
const ASSERTION_ARITY: usize = 4;
const VERDICT_ARITY: usize = 6;
const UNARY_ARITY: usize = 1;
const PAIR_ARITY: usize = 2;
const ENTITY_PROJECTION_ARITY: usize = 3;

const SEVERITY_COMPLETE: u8 = 0;
const SEVERITY_PARTIAL: u8 = 1;
const SEVERITY_TIMEOUT: u8 = 2;
const SEVERITY_CANCELLED: u8 = 3;
const SEVERITY_FAILED: u8 = 4;

/// Canonical lowercase entity types for Dual-Graph assets.
pub const ASSET_ENTITY_TYPES: &[&str] = &[
    "repo", "module", "symbol", "paper", "document", "host", "service",
];

/// Canonical lowercase entity types for Dual-Graph exploration nodes.
pub const EXPLORATION_ENTITY_TYPES: &[&str] = &["goal", "intent", "fact", "finding"];

/// Canonical relation type linking a `goal` to a spawned `intent` (or `intent` to sub-`intent`).
pub const SPAWNS_RELATION: &str = "spawns";
/// Canonical relation type linking an `intent` to a produced `fact`.
pub const YIELDS_RELATION: &str = "yields";
/// Canonical relation type recording derivation (`fact -> intent` or `finding -> fact`).
pub const DERIVED_FROM_RELATION: &str = "derived_from";
/// Canonical relation type linking an `intent` to a proven `finding`.
pub const PROVES_RELATION: &str = "proves";
/// Canonical relation type anchoring an exploration node to a target asset.
pub const ANCHORED_TO_RELATION: &str = "anchored_to";
/// Canonical relation type marking that a newer asset supersedes an older asset.
pub const SUPERSEDES_ASSET_RELATION: &str = "supersedes_asset";
/// Generic supersession relation also honored when both endpoints are assets.
pub const SUPERSEDES_RELATION: &str = "supersedes";
/// Canonical assertion predicate marking an asset as superseded.
pub const SUPERSEDED_BY_PREDICATE: &str = "superseded_by";

/// Oracle `verdict/6` outcome symbols accepted as passing asset verification.
pub const PASSING_VERDICT_OUTCOMES: &[&str] = &["verified", "passed", "pass"];

/// Derived predicate naming live visible asset entities: `asset(Asset, Kind, Label)`.
pub const ASSET_PREDICATE: &str = "asset";
/// Derived predicate naming live visible exploration entities: `exploration_node(Node, Kind, Label)`.
pub const EXPLORATION_NODE_PREDICATE: &str = "exploration_node";
/// Derived predicate naming live exploration-to-asset anchors: `anchored_to(Node, Asset)`.
pub const ANCHORED_TO_PREDICATE: &str = "anchored_to";
/// Derived predicate naming assets covered by an intent, proven finding, or passing oracle verdict.
pub const COVERED_ASSET_PREDICATE: &str = "covered_asset";
/// Derived predicate naming assets with no active coverage: `uncovered_asset(Asset)`.
pub const UNCOVERED_ASSET_PREDICATE: &str = "uncovered_asset";
/// Derived predicate naming assets superseded by a newer asset or assertion: `superseded_asset(Asset)`.
pub const SUPERSEDED_ASSET_PREDICATE: &str = "superseded_asset";
/// Derived predicate naming findings anchored to superseded assets: `stale_finding(Finding, Asset)`.
pub const STALE_FINDING_PREDICATE: &str = "stale_finding";
/// Derived predicate linking goals to reachable intents: `goal_intent(Goal, Intent)`.
pub const GOAL_INTENT_PREDICATE: &str = "goal_intent";
/// Derived predicate naming goals with at least one proven finding: `proven_goal(Goal)`.
pub const PROVEN_GOAL_PREDICATE: &str = "proven_goal";
/// Derived predicate naming goals with no proven finding: `unproven_goal(Goal)`.
pub const UNPROVEN_GOAL_PREDICATE: &str = "unproven_goal";

const DUAL_GRAPH_BASE_PREDICATES: &[(&str, usize)] = &[
    ("entity", ENTITY_ARITY),
    ("relation", RELATION_ARITY),
    ("assertion", ASSERTION_ARITY),
    ("verdict", VERDICT_ARITY),
];

const DUAL_GRAPH_DERIVED_PREDICATES: &[&str] = &[
    ASSET_PREDICATE,
    EXPLORATION_NODE_PREDICATE,
    ANCHORED_TO_PREDICATE,
    COVERED_ASSET_PREDICATE,
    UNCOVERED_ASSET_PREDICATE,
    SUPERSEDED_ASSET_PREDICATE,
    STALE_FINDING_PREDICATE,
    GOAL_INTENT_PREDICATE,
    PROVEN_GOAL_PREDICATE,
    UNPROVEN_GOAL_PREDICATE,
];

/// Canonical asset entity kinds in the Dual-Graph asset plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetKind {
    Repo,
    Module,
    Symbol,
    Paper,
    Document,
    Host,
    Service,
}

impl AssetKind {
    /// Canonical lowercase entity-type symbol name.
    pub const fn as_str(self) -> &'static str {
        match self {
            AssetKind::Repo => "repo",
            AssetKind::Module => "module",
            AssetKind::Symbol => "symbol",
            AssetKind::Paper => "paper",
            AssetKind::Document => "document",
            AssetKind::Host => "host",
            AssetKind::Service => "service",
        }
    }

    /// Parse a canonical lowercase asset kind name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "repo" => Some(AssetKind::Repo),
            "module" => Some(AssetKind::Module),
            "symbol" => Some(AssetKind::Symbol),
            "paper" => Some(AssetKind::Paper),
            "document" => Some(AssetKind::Document),
            "host" => Some(AssetKind::Host),
            "service" => Some(AssetKind::Service),
            _ => None,
        }
    }
}

impl std::fmt::Display for AssetKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Canonical exploration entity kinds in the Dual-Graph exploration plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExplorationKind {
    Goal,
    Intent,
    Fact,
    Finding,
}

impl ExplorationKind {
    /// Canonical lowercase entity-type symbol name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ExplorationKind::Goal => "goal",
            ExplorationKind::Intent => "intent",
            ExplorationKind::Fact => "fact",
            ExplorationKind::Finding => "finding",
        }
    }

    /// Parse a canonical lowercase exploration node kind name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "goal" => Some(ExplorationKind::Goal),
            "intent" => Some(ExplorationKind::Intent),
            "fact" => Some(ExplorationKind::Fact),
            "finding" => Some(ExplorationKind::Finding),
            _ => None,
        }
    }
}

impl std::fmt::Display for ExplorationKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Fail-closed validation errors for Dual-Graph asset keying.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DualGraphError {
    #[error("asset locator must not be empty or whitespace-only")]
    EmptyLocator,
    #[error("asset locator must not have leading or trailing whitespace")]
    UntrimmedLocator,
    #[error("asset locator must not contain control characters")]
    ControlCharInLocator,
    #[error("asset locator exceeds maximum length of {max_bytes} bytes")]
    LocatorTooLong { max_bytes: u32 },
}

/// Compute a deterministic, domain-separated BLAKE3 deduplication key for a
/// `(kind, locator)` asset identity: `asset:<kind>:<32-hex-chars>`.
///
/// Rejects empty/whitespace-only locators, leading/trailing whitespace,
/// control characters (including NUL, tabs, and newlines), and locators longer
/// than [`MAX_ASSET_LOCATOR_BYTES`] bytes fail-closed.
pub fn canonical_asset_key(kind: AssetKind, locator: &str) -> Result<String, DualGraphError> {
    if locator.len() > MAX_ASSET_LOCATOR_BYTES as usize {
        return Err(DualGraphError::LocatorTooLong {
            max_bytes: MAX_ASSET_LOCATOR_BYTES,
        });
    }
    if locator.trim().is_empty() {
        return Err(DualGraphError::EmptyLocator);
    }
    if locator != locator.trim() {
        return Err(DualGraphError::UntrimmedLocator);
    }
    if locator.chars().any(char::is_control) {
        return Err(DualGraphError::ControlCharInLocator);
    }
    let kind_str = kind.as_str();
    let capacity = ASSET_KEY_DOMAIN
        .len()
        .saturating_add(kind_str.len())
        .saturating_add(1)
        .saturating_add(locator.len());
    let mut framed = Vec::with_capacity(capacity);
    framed.extend_from_slice(ASSET_KEY_DOMAIN);
    framed.extend_from_slice(kind_str.as_bytes());
    framed.push(b':');
    framed.extend_from_slice(locator.as_bytes());
    let digest =
        mneme_core::ContentDigest::of_source_bytes_with(&framed, mneme_core::HashAlgorithm::Blake3);
    let hex = digest.to_hex();
    let prefix = hex.get(..ASSET_KEY_HEX_PREFIX_LEN).unwrap_or(&hex);
    Ok(format!("asset:{kind_str}:{prefix}"))
}

/// Construct the versioned, stratified Datalog [`crate::RuleBundle`] for
/// standing Dual-Graph coverage queries.
pub fn dual_graph_coverage_bundle() -> crate::RuleBundle {
    let mut base_predicates = std::collections::BTreeMap::new();
    let mut complete_predicates = std::collections::BTreeSet::new();
    for &(name, arity) in DUAL_GRAPH_BASE_PREDICATES {
        base_predicates.insert(name.to_owned(), arity);
        complete_predicates.insert(name.to_owned());
    }
    for &name in DUAL_GRAPH_DERIVED_PREDICATES {
        complete_predicates.insert(name.to_owned());
    }

    let mut rules = Vec::new();
    append_entity_classification_rules(&mut rules);
    append_anchor_and_coverage_rules(&mut rules);
    append_supersession_and_staleness_rules(&mut rules);
    append_goal_lineage_rules(&mut rules);

    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: DUAL_GRAPH_BUNDLE_ID.to_owned(),
        version: DUAL_GRAPH_BUNDLE_VERSION.to_owned(),
        schema_version: DUAL_GRAPH_SCHEMA_VERSION,
        base_predicates,
        complete_predicates,
        rules,
    })
}

fn sym_const(name: &str) -> crate::Term {
    crate::Term::constant(mneme_core::Value::symbol(name))
}

fn append_entity_classification_rules(rules: &mut Vec<crate::Rule>) {
    for &kind in ASSET_ENTITY_TYPES {
        rules.push(crate::Rule::new(
            format!("dual-graph-asset-{kind}"),
            crate::Atom::new(
                ASSET_PREDICATE,
                vec![
                    crate::Term::var("Asset"),
                    sym_const(kind),
                    crate::Term::var("Label"),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "entity",
                vec![
                    crate::Term::var("Asset"),
                    sym_const(kind),
                    crate::Term::var("Label"),
                ],
            ))],
        ));
    }
    for &kind in EXPLORATION_ENTITY_TYPES {
        rules.push(crate::Rule::new(
            format!("dual-graph-exploration-{kind}"),
            crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Node"),
                    sym_const(kind),
                    crate::Term::var("Label"),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "entity",
                vec![
                    crate::Term::var("Node"),
                    sym_const(kind),
                    crate::Term::var("Label"),
                ],
            ))],
        ));
    }
}

fn append_anchor_and_coverage_rules(rules: &mut Vec<crate::Rule>) {
    rules.push(crate::Rule::new(
        "dual-graph-anchored-to",
        crate::Atom::new(
            ANCHORED_TO_PREDICATE,
            vec![crate::Term::var("Node"), crate::Term::var("Asset")],
        ),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(ANCHORED_TO_RELATION),
                    crate::Term::var("Node"),
                    crate::Term::var("Asset"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Node"),
                    crate::Term::var("NodeKind"),
                    crate::Term::var("NodeLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                ASSET_PREDICATE,
                vec![
                    crate::Term::var("Asset"),
                    crate::Term::var("AssetKind"),
                    crate::Term::var("AssetLabel"),
                ],
            )),
        ],
    ));

    // Asset covered directly by an anchored intent.
    rules.push(crate::Rule::new(
        "dual-graph-covered-by-intent",
        crate::Atom::new(COVERED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Intent"),
                    sym_const(ExplorationKind::Intent.as_str()),
                    crate::Term::var("IntentLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                ANCHORED_TO_PREDICATE,
                vec![crate::Term::var("Intent"), crate::Term::var("Asset")],
            )),
        ],
    ));

    // Asset covered by a proven finding anchored to it.
    rules.push(crate::Rule::new(
        "dual-graph-covered-by-proven-finding",
        crate::Atom::new(COVERED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Intent"),
                    sym_const(ExplorationKind::Intent.as_str()),
                    crate::Term::var("IntentLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(PROVES_RELATION),
                    crate::Term::var("Intent"),
                    crate::Term::var("Finding"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Finding"),
                    sym_const(ExplorationKind::Finding.as_str()),
                    crate::Term::var("FindingLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                ANCHORED_TO_PREDICATE,
                vec![crate::Term::var("Finding"), crate::Term::var("Asset")],
            )),
        ],
    ));

    // Asset covered by a verified/passing oracle verdict/6 episode.
    for &outcome in PASSING_VERDICT_OUTCOMES {
        rules.push(crate::Rule::new(
            format!("dual-graph-covered-by-verdict-{outcome}"),
            crate::Atom::new(COVERED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    ASSET_PREDICATE,
                    vec![
                        crate::Term::var("Asset"),
                        crate::Term::var("AssetKind"),
                        crate::Term::var("AssetLabel"),
                    ],
                )),
                crate::Literal::Positive(crate::Atom::new(
                    "verdict",
                    vec![
                        crate::Term::var("VerdictId"),
                        crate::Term::var("Asset"),
                        sym_const(outcome),
                        crate::Term::var("ArtifactDigest"),
                        crate::Term::var("ToolchainDigest"),
                        crate::Term::var("EvalRev"),
                    ],
                )),
            ],
        ));
    }

    // Stratified negation: live assets with no active coverage.
    rules.push(crate::Rule::new(
        "dual-graph-uncovered-asset",
        crate::Atom::new(UNCOVERED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                ASSET_PREDICATE,
                vec![
                    crate::Term::var("Asset"),
                    crate::Term::var("AssetKind"),
                    crate::Term::var("AssetLabel"),
                ],
            )),
            crate::Literal::Negative(crate::Atom::new(
                COVERED_ASSET_PREDICATE,
                vec![crate::Term::var("Asset")],
            )),
        ],
    ));
}

fn append_supersession_and_staleness_rules(rules: &mut Vec<crate::Rule>) {
    for (rule_id, relation_type) in [
        ("dual-graph-superseded-asset-rel", SUPERSEDES_ASSET_RELATION),
        ("dual-graph-superseded-generic-rel", SUPERSEDES_RELATION),
    ] {
        rules.push(crate::Rule::new(
            rule_id,
            crate::Atom::new(SUPERSEDED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    ASSET_PREDICATE,
                    vec![
                        crate::Term::var("Asset"),
                        crate::Term::var("AssetKind"),
                        crate::Term::var("AssetLabel"),
                    ],
                )),
                crate::Literal::Positive(crate::Atom::new(
                    "relation",
                    vec![
                        sym_const(relation_type),
                        crate::Term::var("NewAsset"),
                        crate::Term::var("Asset"),
                    ],
                )),
                crate::Literal::Positive(crate::Atom::new(
                    ASSET_PREDICATE,
                    vec![
                        crate::Term::var("NewAsset"),
                        crate::Term::var("NewKind"),
                        crate::Term::var("NewLabel"),
                    ],
                )),
                crate::Literal::Compare {
                    op: crate::CompareOp::Ne,
                    left: crate::Term::var("NewAsset"),
                    right: crate::Term::var("Asset"),
                },
            ],
        ));
    }

    rules.push(crate::Rule::new(
        "dual-graph-superseded-assertion",
        crate::Atom::new(SUPERSEDED_ASSET_PREDICATE, vec![crate::Term::var("Asset")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                ASSET_PREDICATE,
                vec![
                    crate::Term::var("Asset"),
                    crate::Term::var("AssetKind"),
                    crate::Term::var("AssetLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "assertion",
                vec![
                    crate::Term::var("Asset"),
                    sym_const(SUPERSEDED_BY_PREDICATE),
                    crate::Term::var("Replacement"),
                    crate::Term::var("AssertionId"),
                ],
            )),
            crate::Literal::Compare {
                op: crate::CompareOp::Ne,
                left: crate::Term::var("Replacement"),
                right: crate::Term::var("Asset"),
            },
        ],
    ));

    rules.push(crate::Rule::new(
        "dual-graph-stale-finding",
        crate::Atom::new(
            STALE_FINDING_PREDICATE,
            vec![crate::Term::var("Finding"), crate::Term::var("Asset")],
        ),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Finding"),
                    sym_const(ExplorationKind::Finding.as_str()),
                    crate::Term::var("FindingLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                ANCHORED_TO_PREDICATE,
                vec![crate::Term::var("Finding"), crate::Term::var("Asset")],
            )),
            crate::Literal::Positive(crate::Atom::new(
                SUPERSEDED_ASSET_PREDICATE,
                vec![crate::Term::var("Asset")],
            )),
        ],
    ));
}

fn append_goal_lineage_rules(rules: &mut Vec<crate::Rule>) {
    // Base: goal -> spawns -> intent.
    rules.push(crate::Rule::new(
        "dual-graph-goal-spawns-intent",
        crate::Atom::new(
            GOAL_INTENT_PREDICATE,
            vec![crate::Term::var("Goal"), crate::Term::var("Intent")],
        ),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Goal"),
                    sym_const(ExplorationKind::Goal.as_str()),
                    crate::Term::var("GoalLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(SPAWNS_RELATION),
                    crate::Term::var("Goal"),
                    crate::Term::var("Intent"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Intent"),
                    sym_const(ExplorationKind::Intent.as_str()),
                    crate::Term::var("IntentLabel"),
                ],
            )),
        ],
    ));

    // Bounded transitive step: intent -> spawns -> next_intent.
    rules.push(crate::Rule::new(
        "dual-graph-intent-spawns-intent",
        crate::Atom::new(
            GOAL_INTENT_PREDICATE,
            vec![crate::Term::var("Goal"), crate::Term::var("NextIntent")],
        ),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                GOAL_INTENT_PREDICATE,
                vec![crate::Term::var("Goal"), crate::Term::var("Intent")],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(SPAWNS_RELATION),
                    crate::Term::var("Intent"),
                    crate::Term::var("NextIntent"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("NextIntent"),
                    sym_const(ExplorationKind::Intent.as_str()),
                    crate::Term::var("NextIntentLabel"),
                ],
            )),
        ],
    ));

    // Bounded transitive step: intent -> yields -> fact -> derived_from -> next_intent.
    rules.push(crate::Rule::new(
        "dual-graph-intent-fact-derived-intent",
        crate::Atom::new(
            GOAL_INTENT_PREDICATE,
            vec![crate::Term::var("Goal"), crate::Term::var("NextIntent")],
        ),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                GOAL_INTENT_PREDICATE,
                vec![crate::Term::var("Goal"), crate::Term::var("Intent")],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(YIELDS_RELATION),
                    crate::Term::var("Intent"),
                    crate::Term::var("Fact"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Fact"),
                    sym_const(ExplorationKind::Fact.as_str()),
                    crate::Term::var("FactLabel"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(DERIVED_FROM_RELATION),
                    crate::Term::var("Fact"),
                    crate::Term::var("NextIntent"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("NextIntent"),
                    sym_const(ExplorationKind::Intent.as_str()),
                    crate::Term::var("NextIntentLabel"),
                ],
            )),
        ],
    ));

    // Proven goal: any reachable intent proves a live finding.
    rules.push(crate::Rule::new(
        "dual-graph-proven-goal",
        crate::Atom::new(PROVEN_GOAL_PREDICATE, vec![crate::Term::var("Goal")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                GOAL_INTENT_PREDICATE,
                vec![crate::Term::var("Goal"), crate::Term::var("Intent")],
            )),
            crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    sym_const(PROVES_RELATION),
                    crate::Term::var("Intent"),
                    crate::Term::var("Finding"),
                ],
            )),
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Finding"),
                    sym_const(ExplorationKind::Finding.as_str()),
                    crate::Term::var("FindingLabel"),
                ],
            )),
        ],
    ));

    // Stratified negation: live goals without any proven finding.
    rules.push(crate::Rule::new(
        "dual-graph-unproven-goal",
        crate::Atom::new(UNPROVEN_GOAL_PREDICATE, vec![crate::Term::var("Goal")]),
        vec![
            crate::Literal::Positive(crate::Atom::new(
                EXPLORATION_NODE_PREDICATE,
                vec![
                    crate::Term::var("Goal"),
                    sym_const(ExplorationKind::Goal.as_str()),
                    crate::Term::var("GoalLabel"),
                ],
            )),
            crate::Literal::Negative(crate::Atom::new(
                PROVEN_GOAL_PREDICATE,
                vec![crate::Term::var("Goal")],
            )),
        ],
    ));
}

/// Typed, deterministically ordered report produced by standing Dual-Graph
/// coverage evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualGraphCoverageReport {
    /// Pinned workspace revision evaluated to produce this report.
    pub revision: mneme_core::WorkspaceRevisionId,
    /// Scope evaluated to produce this report.
    pub scope: mneme_core::ScopeId,
    /// Combined execution status across the build and every standing query.
    pub status: crate::ExecutionStatus,
    /// True only when the build and every standing query finished completely
    /// without hitting any limit, truncation, or incomplete dependency coverage.
    pub is_complete: bool,
    /// Work charged during the Datalog projection build.
    pub work: u64,
    /// Live visible asset entities (sorted and deduplicated).
    pub assets: Vec<mneme_core::RecordId>,
    /// Live visible exploration entities (sorted and deduplicated).
    pub exploration_nodes: Vec<mneme_core::RecordId>,
    /// Live `(exploration_node, asset)` anchor edges (sorted and deduplicated).
    pub anchors: Vec<(mneme_core::RecordId, mneme_core::RecordId)>,
    /// Assets with active coverage (sorted and deduplicated).
    pub covered_assets: Vec<mneme_core::RecordId>,
    /// Assets without active coverage (sorted and deduplicated).
    pub uncovered_assets: Vec<mneme_core::RecordId>,
    /// Findings anchored to superseded assets `(finding, asset)` (sorted and deduplicated).
    pub stale_findings: Vec<(mneme_core::RecordId, mneme_core::RecordId)>,
    /// Goals with at least one proven finding (sorted and deduplicated).
    pub proven_goals: Vec<mneme_core::RecordId>,
    /// Goals without any proven finding (sorted and deduplicated).
    pub unproven_goals: Vec<mneme_core::RecordId>,
}

/// Evaluate standing Dual-Graph coverage queries at the workspace's current
/// head revision under `scope` and `access`.
pub fn evaluate_dual_graph_coverage(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    limits: crate::Limits,
) -> Result<DualGraphCoverageReport, crate::Error> {
    let revision = workspace.current_revision()?;
    evaluate_dual_graph_coverage_at(workspace, revision, scope, access, limits)
}

/// Evaluate standing Dual-Graph coverage queries at a specific workspace
/// `revision` under `scope` and `access`.
pub fn evaluate_dual_graph_coverage_at(
    workspace: &mut mneme_store::Workspace,
    revision: mneme_core::WorkspaceRevisionId,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    limits: crate::Limits,
) -> Result<DualGraphCoverageReport, crate::Error> {
    let mut service = crate::Service::new(workspace);
    evaluate_dual_graph_coverage_with_service(&mut service, revision, scope, access, limits)
}

/// Evaluate standing Dual-Graph coverage queries through an existing
/// [`crate::Service`] at `revision` under `scope` and `access`.
pub fn evaluate_dual_graph_coverage_with_service(
    service: &mut crate::Service<'_>,
    revision: mneme_core::WorkspaceRevisionId,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    limits: crate::Limits,
) -> Result<DualGraphCoverageReport, crate::Error> {
    let request = coverage_build_request(revision, scope, access, limits);
    let build = service.build(request)?;
    collect_report(&build, |predicate| {
        service.query_build(&build, crate::Query::all(predicate, 0))
    })
}

/// Evaluate standing Dual-Graph coverage queries directly over an already
/// scope-filtered [`mneme_memory::View`] without workspace writes or caching.
///
/// # Preconditions
///
/// Callers MUST construct `view` with [`mneme_memory::View::with_retention`]
/// (retaining `history`, `revision_sequences`, and active `suppressions`),
/// narrow its snapshot to the operational projection via
/// [`crate::filter_visible_snapshot`], and attach an [`mneme_memory::Access`]
/// matching `access`. Unlike [`evaluate_dual_graph_coverage`] and
/// [`evaluate_dual_graph_coverage_with_service`], in-view evaluation cannot
/// verify live workspace `eligibility_generation` or overlay post-revision
/// `current_sources`; passing a bare [`mneme_memory::View::new`] omits history
/// and active suppressions.
pub fn evaluate_dual_graph_coverage_in_view(
    view: &mneme_memory::View,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    limits: crate::Limits,
) -> Result<DualGraphCoverageReport, crate::Error> {
    let request = coverage_build_request(view.revision(), scope, access, limits);
    let build = crate::build_in_view(view, &request)?;
    let requested_revision = build.context().requested_revision;
    collect_report(&build, |predicate| {
        let query = crate::Query::all(predicate, 0);
        crate::validate_query_arity(&build, &query)?;
        let coverage = crate::dependency_coverage(&build, &query.predicate);
        let rows = crate::matching_query_rows(&build, &query);
        crate::query_result(&build, &query, coverage, rows, requested_revision)
    })
}

fn coverage_build_request(
    revision: mneme_core::WorkspaceRevisionId,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    limits: crate::Limits,
) -> crate::BuildRequest {
    crate::BuildRequest {
        actor: "dual-graph-coverage".to_owned(),
        scope: scope.clone(),
        revision,
        bundle: dual_graph_coverage_bundle(),
        limits,
        publish: false,
        incomplete_extents: std::collections::BTreeSet::new(),
        cancellation: None,
        access: access.clone(),
        at: None,
    }
}

const fn status_severity(status: crate::ExecutionStatus) -> u8 {
    match status {
        crate::ExecutionStatus::Complete => SEVERITY_COMPLETE,
        crate::ExecutionStatus::Partial => SEVERITY_PARTIAL,
        crate::ExecutionStatus::Timeout => SEVERITY_TIMEOUT,
        crate::ExecutionStatus::Cancelled => SEVERITY_CANCELLED,
        crate::ExecutionStatus::Failed => SEVERITY_FAILED,
    }
}

struct CompletenessTracker {
    status: crate::ExecutionStatus,
    is_complete: bool,
}

impl CompletenessTracker {
    fn from_build(build: &crate::Build) -> Self {
        let is_complete =
            build.status() == crate::ExecutionStatus::Complete && !build.limit_reached();
        let status = if !is_complete && build.status() == crate::ExecutionStatus::Complete {
            crate::ExecutionStatus::Partial
        } else {
            build.status()
        };
        Self {
            status,
            is_complete,
        }
    }

    fn escalate(&mut self, candidate: crate::ExecutionStatus) {
        if status_severity(candidate) > status_severity(self.status) {
            self.status = candidate;
        }
    }

    fn observe_query(&mut self, result: &crate::QueryResult) {
        let coverage_complete = result
            .coverage
            .iter()
            .all(|cov| cov.status == crate::CoverageStatus::Complete);
        let query_complete = result.status == crate::ExecutionStatus::Complete
            && !result.truncated
            && result.exhaustive
            && coverage_complete;
        if !query_complete {
            self.is_complete = false;
            let degraded = if result.status == crate::ExecutionStatus::Complete {
                crate::ExecutionStatus::Partial
            } else {
                result.status
            };
            self.escalate(degraded);
        }
    }

    fn observe_limit_exceeded(&mut self) {
        self.is_complete = false;
        self.escalate(crate::ExecutionStatus::Timeout);
    }
}

fn collect_report<F>(
    build: &crate::Build,
    mut query_fn: F,
) -> Result<DualGraphCoverageReport, crate::Error>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    let mut tracker = CompletenessTracker::from_build(build);

    let accepted_assets = query_accepted_assets(&mut query_fn, &mut tracker)?;
    let (exploration_nodes, accepted_goals) =
        query_accepted_exploration_nodes(&mut query_fn, &mut tracker)?;
    let anchors = query_accepted_pair_ids(&mut query_fn, ANCHORED_TO_PREDICATE, &mut tracker)?;
    let covered_assets =
        query_accepted_unary_ids(&mut query_fn, COVERED_ASSET_PREDICATE, &mut tracker)?;
    let uncovered_assets = query_negated_unary_ids(
        &mut query_fn,
        UNCOVERED_ASSET_PREDICATE,
        &accepted_assets,
        &mut tracker,
    )?;
    let stale_findings =
        query_accepted_pair_ids(&mut query_fn, STALE_FINDING_PREDICATE, &mut tracker)?;
    let proven_goals =
        query_accepted_unary_ids(&mut query_fn, PROVEN_GOAL_PREDICATE, &mut tracker)?;
    let unproven_goals = query_negated_unary_ids(
        &mut query_fn,
        UNPROVEN_GOAL_PREDICATE,
        &accepted_goals,
        &mut tracker,
    )?;

    Ok(DualGraphCoverageReport {
        revision: build.context().served_revision,
        scope: build.context().scope.clone(),
        status: tracker.status,
        is_complete: tracker.is_complete,
        work: build.work(),
        assets: accepted_assets.into_iter().collect(),
        exploration_nodes,
        anchors,
        covered_assets,
        uncovered_assets,
        stale_findings,
        proven_goals,
        unproven_goals,
    })
}

fn require_arity(
    predicate: &str,
    row: &crate::QueryRow,
    expected: usize,
) -> Result<(), crate::Error> {
    if row.values.len() != expected {
        return Err(crate::Error::Failed(format!(
            "dual-graph predicate {predicate:?} returned row with arity {}, expected {expected}",
            row.values.len()
        )));
    }
    Ok(())
}

fn require_record_id(
    predicate: &str,
    row: &crate::QueryRow,
    column: usize,
) -> Result<mneme_core::RecordId, crate::Error> {
    let value = row.values.get(column).ok_or_else(|| {
        crate::Error::Failed(format!(
            "dual-graph predicate {predicate:?} row missing column {column}"
        ))
    })?;
    value_as_record_id(value).ok_or_else(|| {
        crate::Error::Failed(format!(
            "dual-graph predicate {predicate:?} column {column} is not a RecordId"
        ))
    })
}

fn query_accepted_assets<F>(
    query_fn: &mut F,
    tracker: &mut CompletenessTracker,
) -> Result<std::collections::BTreeSet<mneme_core::RecordId>, crate::Error>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    match query_fn(ASSET_PREDICATE) {
        Ok(result) => {
            tracker.observe_query(&result);
            let mut ids = std::collections::BTreeSet::new();
            for row in &result.rows {
                require_arity(ASSET_PREDICATE, row, ENTITY_PROJECTION_ARITY)?;
                let id = require_record_id(ASSET_PREDICATE, row, 0)?;
                if row.epistemic == crate::EpistemicStatus::Accepted {
                    ids.insert(id);
                }
            }
            Ok(ids)
        }
        Err(crate::Error::LimitExceeded(_)) => {
            tracker.observe_limit_exceeded();
            Ok(std::collections::BTreeSet::new())
        }
        Err(error) => Err(error),
    }
}

fn query_accepted_exploration_nodes<F>(
    query_fn: &mut F,
    tracker: &mut CompletenessTracker,
) -> Result<
    (
        Vec<mneme_core::RecordId>,
        std::collections::BTreeSet<mneme_core::RecordId>,
    ),
    crate::Error,
>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    match query_fn(EXPLORATION_NODE_PREDICATE) {
        Ok(result) => {
            tracker.observe_query(&result);
            let mut nodes = std::collections::BTreeSet::new();
            let mut goals = std::collections::BTreeSet::new();
            for row in &result.rows {
                require_arity(EXPLORATION_NODE_PREDICATE, row, ENTITY_PROJECTION_ARITY)?;
                let id = require_record_id(EXPLORATION_NODE_PREDICATE, row, 0)?;
                let kind = row
                    .values
                    .get(1)
                    .and_then(mneme_core::Value::as_symbol)
                    .ok_or_else(|| {
                        crate::Error::Failed(format!(
                            "dual-graph predicate {EXPLORATION_NODE_PREDICATE:?} column 1 is not a Symbol"
                        ))
                    })?;
                if row.epistemic == crate::EpistemicStatus::Accepted {
                    nodes.insert(id);
                    if kind.as_str() == ExplorationKind::Goal.as_str() {
                        goals.insert(id);
                    }
                }
            }
            Ok((nodes.into_iter().collect(), goals))
        }
        Err(crate::Error::LimitExceeded(_)) => {
            tracker.observe_limit_exceeded();
            Ok((Vec::new(), std::collections::BTreeSet::new()))
        }
        Err(error) => Err(error),
    }
}

fn query_accepted_unary_ids<F>(
    query_fn: &mut F,
    predicate: &str,
    tracker: &mut CompletenessTracker,
) -> Result<Vec<mneme_core::RecordId>, crate::Error>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    match query_fn(predicate) {
        Ok(result) => {
            tracker.observe_query(&result);
            let mut ids = std::collections::BTreeSet::new();
            for row in &result.rows {
                require_arity(predicate, row, UNARY_ARITY)?;
                let id = require_record_id(predicate, row, 0)?;
                if row.epistemic == crate::EpistemicStatus::Accepted {
                    ids.insert(id);
                }
            }
            Ok(ids.into_iter().collect())
        }
        Err(crate::Error::LimitExceeded(_)) => {
            tracker.observe_limit_exceeded();
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

/// Extract a stratified-negation predicate (`uncovered_asset` or `unproven_goal`).
///
/// Under Kleene negation (`¬Accepted = Rejected`, `¬Proposed = Proposed`), an
/// `Accepted` domain entity whose only positive witness is `Proposed` derives
/// the negated predicate with `EpistemicStatus::Proposed`, whereas a `Proposed`
/// domain entity is absent from `accepted_domain`. Filtering `Proposed` rows
/// through `accepted_domain` keeps the report strictly on the `Accepted`
/// epistemic plane without promoting `Proposed` records or synthesizing rows
/// outside the Datalog evaluation.
fn query_negated_unary_ids<F>(
    query_fn: &mut F,
    predicate: &str,
    accepted_domain: &std::collections::BTreeSet<mneme_core::RecordId>,
    tracker: &mut CompletenessTracker,
) -> Result<Vec<mneme_core::RecordId>, crate::Error>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    match query_fn(predicate) {
        Ok(result) => {
            tracker.observe_query(&result);
            let mut ids = std::collections::BTreeSet::new();
            for row in &result.rows {
                require_arity(predicate, row, UNARY_ARITY)?;
                let id = require_record_id(predicate, row, 0)?;
                if row.epistemic == crate::EpistemicStatus::Accepted
                    || (row.epistemic == crate::EpistemicStatus::Proposed
                        && accepted_domain.contains(&id))
                {
                    ids.insert(id);
                }
            }
            Ok(ids.into_iter().collect())
        }
        Err(crate::Error::LimitExceeded(_)) => {
            tracker.observe_limit_exceeded();
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

fn query_accepted_pair_ids<F>(
    query_fn: &mut F,
    predicate: &str,
    tracker: &mut CompletenessTracker,
) -> Result<Vec<(mneme_core::RecordId, mneme_core::RecordId)>, crate::Error>
where
    F: FnMut(&str) -> Result<crate::QueryResult, crate::Error>,
{
    match query_fn(predicate) {
        Ok(result) => {
            tracker.observe_query(&result);
            let mut pairs = std::collections::BTreeSet::new();
            for row in &result.rows {
                require_arity(predicate, row, PAIR_ARITY)?;
                let left = require_record_id(predicate, row, 0)?;
                let right = require_record_id(predicate, row, 1)?;
                if row.epistemic == crate::EpistemicStatus::Accepted {
                    pairs.insert((left, right));
                }
            }
            Ok(pairs.into_iter().collect())
        }
        Err(crate::Error::LimitExceeded(_)) => {
            tracker.observe_limit_exceeded();
            Ok(Vec::new())
        }
        Err(error) => Err(error),
    }
}

fn value_as_record_id(value: &mneme_core::Value) -> Option<mneme_core::RecordId> {
    mneme_core::RecordId::from_value(value, &mneme_core::Path::root()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completeness_tracker_escalates_status_by_severity() {
        let mut tracker = CompletenessTracker {
            status: crate::ExecutionStatus::Complete,
            is_complete: true,
        };
        tracker.escalate(crate::ExecutionStatus::Partial);
        assert_eq!(tracker.status, crate::ExecutionStatus::Partial);

        tracker.escalate(crate::ExecutionStatus::Timeout);
        assert_eq!(tracker.status, crate::ExecutionStatus::Timeout);

        // Lower severity must not downgrade an already escalated status.
        tracker.escalate(crate::ExecutionStatus::Partial);
        assert_eq!(tracker.status, crate::ExecutionStatus::Timeout);

        tracker.escalate(crate::ExecutionStatus::Cancelled);
        assert_eq!(tracker.status, crate::ExecutionStatus::Cancelled);

        tracker.escalate(crate::ExecutionStatus::Failed);
        assert_eq!(tracker.status, crate::ExecutionStatus::Failed);

        tracker.escalate(crate::ExecutionStatus::Timeout);
        assert_eq!(tracker.status, crate::ExecutionStatus::Failed);
    }

    #[test]
    fn row_extraction_fails_closed_on_arity_mismatch_or_non_record_id() {
        let bad_arity_row = crate::QueryRow {
            values: vec![mneme_core::Value::string("only-one")],
            supports: Vec::new(),
            support_truncated: false,
            epistemic: crate::EpistemicStatus::Accepted,
        };
        assert!(matches!(
            require_arity(ANCHORED_TO_PREDICATE, &bad_arity_row, PAIR_ARITY),
            Err(crate::Error::Failed(_))
        ));
        assert!(matches!(
            require_record_id(COVERED_ASSET_PREDICATE, &bad_arity_row, 0),
            Err(crate::Error::Failed(_))
        ));
    }
}

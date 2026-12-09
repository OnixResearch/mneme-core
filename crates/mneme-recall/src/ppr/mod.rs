//! Heterogeneous Personalized PageRank (`Mode::GraphPpr`) over one pinned snapshot.
//!
//! Builds an ephemeral heterogeneous graph strictly from visible, accepted,
//! non-suppressed records inside the request's `CachedIndex` and
//! `mneme_memory::View` snapshot:
//! - eligible accepted `Relation` edges (excluding `proposed`/`rejected` and
//!   never silently promoting `alias_of` proposals),
//! - accepted visible `same_entity` epistemic e-graph equivalence edges
//!   (when `Config::include_alias_equivalences` is enabled),
//! - `Entity <-> Assertion` membership edges,
//! - eligible `Supports` `Assertion <-> SourceRevision` edges deduplicated by
//!   canonical corroboration roots, and
//! - `Episode <-> SourceRevision` edges.
//!
//! Seeds are weighted by `s_0(u) / ln(e + deg(u))` to resist hub dilution,
//! walked deterministically via canonical-`RecordId`-ordered ACL push or bounded
//! power iteration while charging every edge traversal to `WorkBudget`, and
//! projected directly onto existing indexed `assertion:{id}` and
//! `source:{id}:{rev}` candidates with corroboration-root anti-inflation
//! clustering.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

pub(crate) mod equivalence;

/// Index/algorithm version reported for `Mode::GraphPpr`.
pub const GRAPH_INDEX_VERSION: &str = "mneme-graph-ppr-v1";
/// Default teleport/restart probability `alpha`.
pub const DEFAULT_DAMPING: f64 = 0.5;
/// Default and maximum power-iteration steps.
pub const DEFAULT_MAX_ITERATIONS: u32 = 20;
/// Maximum allowed power-iteration steps.
pub const MAX_ITERATIONS_LIMIT: u32 = 20;
/// Default ACL push residual-per-degree tolerance `epsilon`.
pub const DEFAULT_PUSH_TOLERANCE: f64 = 1e-3;
/// Default bounded push operations for ACL push.
pub const DEFAULT_MAX_PUSHES: u32 = 20_000;
/// Maximum allowed push operations for ACL push.
pub const MAX_PUSHES_LIMIT: u32 = 200_000;
/// Default number of top BM25F lexical matches used when no explicit seeds are given.
pub const DEFAULT_MAX_LEXICAL_SEEDS: u32 = 8;
/// Maximum explicit seed entities accepted in one request.
pub const MAX_SEED_ENTITIES: u32 = 64;
/// Maximum allowlisted relation types accepted in one request.
pub const MAX_RELATION_TYPES: u32 = 32;
/// Longest allowed relation type name, in bytes.
pub const MAX_RELATION_TYPE_BYTES: u32 = 128;
/// Maximum equivalence-class size wired as an all-pairs clique before falling
/// back to a canonical-representative star to keep edge count `O(N)`.
const MAX_CLIQUE_EQUIVALENCE_SIZE: usize = 32;

/// Whether `Relation` edges are traversed only forward or in both directions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeDirection {
    /// Follow `from -> to` only.
    Directed,
    /// Follow both `from -> to` and `to -> from`.
    Undirected,
}

/// Deterministic Personalized PageRank solver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Solver {
    /// Canonical-`RecordId`-ordered Andersen-Chung-Lang local push.
    AclPush,
    /// Bounded dense power iteration (`T <= 20`).
    PowerIteration,
}

/// Caller configuration for `Mode::GraphPpr`.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Explicit seed entity (or assertion) record identities. When empty,
    /// seeds are drawn deterministically from top-`max_lexical_seeds` BM25F matches.
    pub seeds: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Optional relation-type allowlist. When empty, all eligible accepted
    /// relation types are followed.
    pub relation_types: std::collections::BTreeSet<String>,
    /// Directionality of `Relation` edges (`Entity <-> Assertion`,
    /// `Assertion <-> Source`, `Episode <-> Source`, and accepted `same_entity`
    /// equivalence edges are always traversable in both directions).
    pub direction: EdgeDirection,
    /// Teleport probability `alpha` in `(0.0, 1.0)`.
    pub damping: f64,
    /// Bounded iteration count for `Solver::PowerIteration` (`1..=20`).
    pub max_iterations: u32,
    /// Local push tolerance `epsilon` in `(0.0, 1.0)` for `Solver::AclPush`
    /// and projection noise floor for `Solver::PowerIteration`.
    pub push_tolerance: f64,
    /// Maximum push steps for `Solver::AclPush`.
    pub max_pushes: u32,
    /// Maximum top BM25F matches used for automatic seeding when `seeds` is empty.
    pub max_lexical_seeds: u32,
    /// Deterministic solver algorithm.
    pub solver: Solver,
    /// Whether accepted visible `same_entity` assertions and `same_entity`
    /// relations bridge equivalent entities via undirected epistemic e-graph
    /// equivalence edges (`AliasEquivalencePolicy::ExplicitOnly`).
    pub include_alias_equivalences: bool,
}

impl Config {
    /// Construct a bounded graph-PPR configuration with standard defaults.
    pub const fn new() -> Self {
        Config {
            seeds: std::collections::BTreeSet::new(),
            relation_types: std::collections::BTreeSet::new(),
            direction: EdgeDirection::Directed,
            damping: DEFAULT_DAMPING,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            push_tolerance: DEFAULT_PUSH_TOLERANCE,
            max_pushes: DEFAULT_MAX_PUSHES,
            max_lexical_seeds: DEFAULT_MAX_LEXICAL_SEEDS,
            solver: Solver::AclPush,
            include_alias_equivalences: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::new()
    }
}

/// Validate a graph-PPR configuration before touching any snapshot data.
pub(crate) fn validate(config: &Config) -> crate::failure::Result<()> {
    let max_seeds = usize::try_from(MAX_SEED_ENTITIES).map_err(|_| {
        crate::failure::QueryError::InvalidRequest("seed bound exceeds platform range".to_owned())
    })?;
    if config.seeds.len() > max_seeds {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "graph-ppr accepts at most {MAX_SEED_ENTITIES} explicit seeds"
        )));
    }
    let max_relations = usize::try_from(MAX_RELATION_TYPES).map_err(|_| {
        crate::failure::QueryError::InvalidRequest(
            "relation type bound exceeds platform range".to_owned(),
        )
    })?;
    if config.relation_types.len() > max_relations {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "graph-ppr accepts at most {MAX_RELATION_TYPES} relation types"
        )));
    }
    let max_rel_bytes = usize::try_from(MAX_RELATION_TYPE_BYTES).map_err(|_| {
        crate::failure::QueryError::InvalidRequest(
            "relation type length bound exceeds platform range".to_owned(),
        )
    })?;
    for rel_type in &config.relation_types {
        if rel_type.is_empty()
            || rel_type.len() > max_rel_bytes
            || rel_type.chars().any(char::is_control)
        {
            return Err(crate::failure::QueryError::InvalidRequest(
                "graph-ppr relation type must be 1..=128 non-control bytes".to_owned(),
            ));
        }
    }
    validate_numeric_params(config)
}

fn validate_numeric_params(config: &Config) -> crate::failure::Result<()> {
    if !config.damping.is_finite() || config.damping <= 0.0 || config.damping >= 1.0 {
        return Err(crate::failure::QueryError::InvalidRequest(
            "graph-ppr damping must be finite and strictly inside (0, 1)".to_owned(),
        ));
    }
    if !config.push_tolerance.is_finite()
        || config.push_tolerance <= 0.0
        || config.push_tolerance >= 1.0
    {
        return Err(crate::failure::QueryError::InvalidRequest(
            "graph-ppr push_tolerance must be finite and strictly inside (0, 1)".to_owned(),
        ));
    }
    if config.max_iterations == 0 || config.max_iterations > MAX_ITERATIONS_LIMIT {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "graph-ppr max_iterations must be in 1..={MAX_ITERATIONS_LIMIT}"
        )));
    }
    if config.max_pushes == 0 || config.max_pushes > MAX_PUSHES_LIMIT {
        return Err(crate::failure::QueryError::InvalidRequest(format!(
            "graph-ppr max_pushes must be in 1..={MAX_PUSHES_LIMIT}"
        )));
    }
    if config.max_lexical_seeds == 0 {
        return Err(crate::failure::QueryError::InvalidRequest(
            "graph-ppr max_lexical_seeds must be greater than zero".to_owned(),
        ));
    }
    Ok(())
}

/// Canonical heterogeneous graph node identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    Entity(mneme_core::RecordId),
    Assertion(mneme_core::RecordId),
    Source(mneme_core::RecordId, mneme_core::RevisionId),
    Episode(mneme_core::RecordId),
}

/// Output of one deterministic heterogeneous PPR run.
pub(crate) struct RunOutput {
    /// Ranked citable candidates `(candidate_id, pi_score)`, sorted by score desc, id asc.
    pub ranking: Vec<(String, f64)>,
    /// Number of edge traversals charged during diffusion.
    pub work: u64,
    /// Whether the ACL push solver hit `max_pushes` before all residuals settled.
    pub truncated: bool,
}

/// Ephemeral heterogeneous graph built from one pinned view and `CachedIndex`.
struct Graph {
    nodes: std::collections::BTreeSet<Node>,
    adjacency: std::collections::BTreeMap<Node, std::collections::BTreeSet<Node>>,
    citable_ids: std::collections::BTreeMap<Node, String>,
    root_clusters: std::collections::BTreeMap<Node, equivalence::RootClusterKey>,
    transitions: std::collections::BTreeMap<Node, Vec<(Node, f64)>>,
    out_weight: std::collections::BTreeMap<Node, f64>,
    in_weight: std::collections::BTreeMap<Node, f64>,
}

impl Graph {
    const fn new() -> Self {
        Graph {
            nodes: std::collections::BTreeSet::new(),
            adjacency: std::collections::BTreeMap::new(),
            citable_ids: std::collections::BTreeMap::new(),
            root_clusters: std::collections::BTreeMap::new(),
            transitions: std::collections::BTreeMap::new(),
            out_weight: std::collections::BTreeMap::new(),
            in_weight: std::collections::BTreeMap::new(),
        }
    }

    fn add_edge(&mut self, from: Node, to: Node) {
        if !self.nodes.contains(&from) || !self.nodes.contains(&to) || from == to {
            return;
        }
        self.adjacency.entry(from).or_default().insert(to);
    }

    fn add_undirected_edge(&mut self, left: Node, right: Node) {
        self.add_edge(left, right);
        self.add_edge(right, left);
    }

    /// Precompute corroboration-cluster-normalized transition probabilities and
    /// effective degrees so adding `K` duplicate derivations sharing one source
    /// root never inflates mass or perturbs entity/source degrees.
    fn finalize_transitions(
        &mut self,
        budget: &mut crate::engine::WorkBudget,
    ) -> crate::engine::AttemptResult<()> {
        self.transitions.clear();
        self.out_weight.clear();
        self.in_weight.clear();
        let mut incoming_assertion_clusters: std::collections::BTreeMap<
            (Node, &equivalence::RootClusterKey),
            usize,
        > = std::collections::BTreeMap::new();
        for (&source, neighbors) in &self.adjacency {
            if matches!(source, Node::Assertion(_))
                && let Some(key) = self.root_clusters.get(&source)
            {
                for &target in neighbors {
                    budget.charge(1)?;
                    let slot = incoming_assertion_clusters
                        .entry((target, key))
                        .or_insert(0);
                    *slot = slot.saturating_add(1);
                }
            }
        }
        for (&node, neighbors) in &self.adjacency {
            if neighbors.is_empty() {
                continue;
            }
            let mut claim_cluster_counts: std::collections::BTreeMap<
                &equivalence::RootClusterKey,
                usize,
            > = std::collections::BTreeMap::new();
            for &neighbor in neighbors {
                if matches!(neighbor, Node::Assertion(_))
                    && let Some(key) = self.root_clusters.get(&neighbor)
                {
                    let slot = claim_cluster_counts.entry(key).or_insert(0);
                    *slot = slot.saturating_add(1);
                }
            }
            let mut raw_weights = Vec::with_capacity(neighbors.len());
            let mut total = 0.0_f64;
            for &neighbor in neighbors {
                budget.charge(1)?;
                let weight = if matches!(neighbor, Node::Assertion(_))
                    && let Some(key) = self.root_clusters.get(&neighbor)
                {
                    let count = claim_cluster_counts.get(key).copied().unwrap_or(1).max(1);
                    1.0 / (count as f64)
                } else {
                    1.0
                };
                total += weight;
                raw_weights.push((neighbor, weight));
            }
            if total <= 0.0 || !total.is_finite() {
                continue;
            }
            self.out_weight.insert(node, total);
            let source_assertion_key = matches!(node, Node::Assertion(_))
                .then(|| self.root_clusters.get(&node))
                .flatten();
            let mut probs = Vec::with_capacity(raw_weights.len());
            for (neighbor, weight) in raw_weights {
                let incoming = if let Some(key) = source_assertion_key {
                    let count = incoming_assertion_clusters
                        .get(&(neighbor, key))
                        .copied()
                        .unwrap_or(1)
                        .max(1);
                    1.0 / (count as f64)
                } else {
                    weight
                };
                *self.in_weight.entry(neighbor).or_insert(0.0) += incoming;
                probs.push((neighbor, weight / total));
            }
            self.transitions.insert(node, probs);
        }
        Ok(())
    }

    fn effective_out_degree(&self, node: Node) -> f64 {
        self.out_weight.get(&node).copied().unwrap_or(0.0)
    }

    fn total_degree(&self, node: Node) -> f64 {
        let out_deg = self.effective_out_degree(node);
        let in_deg = self.in_weight.get(&node).copied().unwrap_or(0.0);
        out_deg + in_deg
    }
}

/// Inputs for executing one heterogeneous PPR ranking pass.
pub(crate) struct RankInputs<'a> {
    pub index: &'a crate::model::CachedIndex,
    pub view: &'a mneme_memory::View,
    pub request: &'a crate::model::Request,
    pub query_plan: &'a crate::engine::QueryPlanContext<'a>,
    pub config: &'a Config,
    pub lexical_ranking: Option<&'a [(String, f64)]>,
    pub budget: &'a mut crate::engine::WorkBudget,
}

/// Execute heterogeneous PPR over the pinned snapshot and project directly onto
/// citable `assertion:{id}` and `source:{id}:{rev}` candidates.
pub(crate) fn rank(inputs: RankInputs<'_>) -> crate::engine::AttemptResult<RunOutput> {
    let RankInputs {
        index,
        view,
        request,
        query_plan,
        config,
        lexical_ranking,
        budget,
    } = inputs;
    budget.check()?;
    let graph = build_graph(index, view, request, query_plan, config, budget)?;
    if graph.citable_ids.is_empty() {
        return Ok(RunOutput {
            ranking: Vec::new(),
            work: 0,
            truncated: false,
        });
    }
    let seeds = build_seed_vector(SeedInputs {
        graph: &graph,
        index,
        query_plan,
        config,
        lexical_ranking,
        budget,
    })?;
    if seeds.is_empty() {
        return Ok(RunOutput {
            ranking: Vec::new(),
            work: 0,
            truncated: false,
        });
    }
    let (pi, work, truncated) = if config.solver == Solver::AclPush {
        run_acl_push(&graph, &seeds, config, budget)?
    } else {
        let (pi, work) = run_power_iteration(&graph, &seeds, config, budget)?;
        (pi, work, false)
    };
    let ranking = project_citable(&graph, index, query_plan, &pi, config);
    Ok(RunOutput {
        ranking,
        work,
        truncated,
    })
}

fn build_graph(
    index: &crate::model::CachedIndex,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    query_plan: &crate::engine::QueryPlanContext<'_>,
    config: &Config,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<Graph> {
    let mut graph = Graph::new();
    let eligible_entities = equivalence::collect_eligible_entity_ids(view, request, budget)?;
    for &entity_id in &eligible_entities {
        graph.nodes.insert(Node::Entity(entity_id));
    }
    collect_indexed_nodes(&mut graph, index, view, budget)?;
    connect_relations(&mut graph, view, request, config, budget)?;
    if config.include_alias_equivalences {
        connect_alias_equivalences(
            &mut graph,
            &eligible_entities,
            view,
            request,
            query_plan.temporal_plan.constraint.as_ref(),
            budget,
        )?;
    }
    connect_indexed_edges(&mut graph, index, view, budget)?;
    graph.finalize_transitions(budget)?;
    Ok(graph)
}

fn collect_indexed_nodes(
    graph: &mut Graph,
    index: &crate::model::CachedIndex,
    view: &mneme_memory::View,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    for document in &index.documents {
        budget.charge(1)?;
        if document.kind == crate::model::ContentKind::Claim {
            if !equivalence::is_claim_eligible(document) {
                continue;
            }
            if let Some(assertion_id) = document.assertion {
                let node = Node::Assertion(assertion_id);
                graph.nodes.insert(node);
                graph.citable_ids.insert(node, document.id.clone());
                let key = equivalence::canonical_corroboration_key(document, view, budget)?;
                graph.root_clusters.insert(node, key);
            }
        } else if document.kind == crate::model::ContentKind::SourceExcerpt {
            if let (Some(source_id), Some(source_rev)) = (document.source, document.source_revision)
            {
                let node = Node::Source(source_id, source_rev);
                graph.nodes.insert(node);
                graph.citable_ids.insert(node, document.id.clone());
                let key = equivalence::canonical_corroboration_key(document, view, budget)?;
                graph.root_clusters.insert(node, key);
            }
        } else if document.kind == crate::model::ContentKind::EpisodeSummary
            && let Some(episode_id) = document.episode
        {
            graph.nodes.insert(Node::Episode(episode_id));
        }
    }
    Ok(())
}

fn connect_relations(
    graph: &mut Graph,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    config: &Config,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    for record in &view.snapshot().records {
        if record.kind != mneme_core::RecordKind::Relation {
            continue;
        }
        budget.charge(1)?;
        if !equivalence::is_record_visible(request, &record.scope) {
            continue;
        }
        if view.suppression_for(record).is_some() || view.is_withdrawn(record.record_id) {
            continue;
        }
        if !equivalence::is_record_accepted(record) {
            continue;
        }
        if !is_relation_type_allowed(record, config) {
            continue;
        }
        let Some(from_id) = equivalence::reference_target(record, "from") else {
            continue;
        };
        let Some(to_id) = equivalence::reference_target(record, "to") else {
            continue;
        };
        let Some(from_node) = resolve_relation_node(graph, from_id) else {
            continue;
        };
        let Some(to_node) = resolve_relation_node(graph, to_id) else {
            continue;
        };
        if config.direction == EdgeDirection::Undirected {
            graph.add_undirected_edge(from_node, to_node);
        } else {
            graph.add_edge(from_node, to_node);
        }
    }
    Ok(())
}

fn connect_alias_equivalences(
    graph: &mut Graph,
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    temporal_constraint: Option<&crate::temporal::TemporalConstraint>,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    let equivalences = equivalence::build_entity_equivalences(
        eligible_entities,
        view,
        request,
        temporal_constraint,
        budget,
    )?;
    for (&canonical_root, members) in equivalences.components() {
        if members.len() <= 1 {
            continue;
        }
        if members.len() <= MAX_CLIQUE_EQUIVALENCE_SIZE {
            let ordered: Vec<mneme_core::RecordId> = members.iter().copied().collect();
            for (idx, &left) in ordered.iter().enumerate() {
                for &right in ordered.iter().skip(idx.saturating_add(1)) {
                    budget.charge(1)?;
                    graph.add_undirected_edge(Node::Entity(left), Node::Entity(right));
                }
            }
        } else {
            for &member in members {
                if member == canonical_root {
                    continue;
                }
                budget.charge(1)?;
                graph.add_undirected_edge(Node::Entity(canonical_root), Node::Entity(member));
            }
        }
    }
    Ok(())
}

fn connect_indexed_edges(
    graph: &mut Graph,
    index: &crate::model::CachedIndex,
    view: &mneme_memory::View,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    for document in &index.documents {
        budget.charge(1)?;
        if document.kind == crate::model::ContentKind::Claim {
            if !equivalence::is_claim_eligible(document) {
                continue;
            }
            let Some(assertion_id) = document.assertion else {
                continue;
            };
            let assertion_node = Node::Assertion(assertion_id);
            if let Some(entity_id) = document.entity {
                graph.add_undirected_edge(Node::Entity(entity_id), assertion_node);
            }
            connect_claim_evidence(graph, view, assertion_node, &document.evidence, budget)?;
        } else if document.kind == crate::model::ContentKind::EpisodeSummary
            && let (Some(episode_id), Some(source_id), Some(source_rev)) =
                (document.episode, document.source, document.source_revision)
        {
            graph.add_undirected_edge(
                Node::Episode(episode_id),
                Node::Source(source_id, source_rev),
            );
        }
    }
    Ok(())
}

fn connect_claim_evidence(
    graph: &mut Graph,
    view: &mneme_memory::View,
    assertion_node: Node,
    evidence_list: &[crate::model::Evidence],
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    let mut seen_roots: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)> =
        std::collections::BTreeSet::new();
    for evidence in evidence_list {
        let Some(roots) = equivalence::resolve_evidence_roots(view, evidence, budget)? else {
            continue;
        };
        let Some(source_rev) = evidence.source_revision else {
            continue;
        };
        for (root_id, root_rev) in roots {
            if !seen_roots.insert((root_id, root_rev)) {
                continue;
            }
            let root_node = Node::Source(root_id, root_rev);
            let target = if graph.nodes.contains(&root_node) {
                root_node
            } else {
                Node::Source(evidence.source, source_rev)
            };
            graph.add_undirected_edge(assertion_node, target);
        }
    }
    Ok(())
}

struct SeedInputs<'a> {
    graph: &'a Graph,
    index: &'a crate::model::CachedIndex,
    query_plan: &'a crate::engine::QueryPlanContext<'a>,
    config: &'a Config,
    lexical_ranking: Option<&'a [(String, f64)]>,
    budget: &'a mut crate::engine::WorkBudget,
}

fn build_seed_vector(
    inputs: SeedInputs<'_>,
) -> crate::engine::AttemptResult<std::collections::BTreeMap<Node, f64>> {
    let SeedInputs {
        graph,
        index,
        query_plan,
        config,
        lexical_ranking,
        budget,
    } = inputs;
    let mut raw_seeds: std::collections::BTreeMap<Node, f64> = std::collections::BTreeMap::new();
    if !config.seeds.is_empty() {
        for seed_id in &config.seeds {
            budget.charge(1)?;
            if let Some(node) = resolve_relation_node(graph, *seed_id) {
                raw_seeds.insert(node, 1.0);
            }
        }
    } else {
        let computed;
        let ranking: &[(String, f64)] = match lexical_ranking {
            Some(existing) => existing,
            None => {
                computed = crate::engine::lexical_rank_planned(index, query_plan, budget)?;
                &computed
            }
        };
        let limit = usize::try_from(config.max_lexical_seeds).map_err(|_| {
            crate::failure::QueryError::InvalidRequest(
                "graph-ppr max_lexical_seeds exceeds platform range".to_owned(),
            )
        })?;
        for (doc_id, score) in ranking.iter().take(limit) {
            budget.charge(1)?;
            if !score.is_finite() || *score <= 0.0 {
                continue;
            }
            let Some(document) = index.document(doc_id) else {
                continue;
            };
            if let Some(node) = node_for_document(graph, document) {
                let slot = raw_seeds.entry(node).or_insert(0.0);
                *slot = (*slot).max(*score);
            }
        }
    }
    Ok(normalize_degree_weighted_seeds(graph, &raw_seeds))
}

fn normalize_degree_weighted_seeds(
    graph: &Graph,
    raw_seeds: &std::collections::BTreeMap<Node, f64>,
) -> std::collections::BTreeMap<Node, f64> {
    let weighted: std::collections::BTreeMap<Node, f64> = raw_seeds
        .iter()
        .filter_map(|(&node, &raw_score)| {
            let deg = graph.total_degree(node);
            let denom = (std::f64::consts::E + deg).ln();
            let weight = if denom > 0.0 {
                raw_score / denom
            } else {
                raw_score
            };
            (weight.is_finite() && weight > 0.0).then_some((node, weight))
        })
        .collect();
    let total: f64 = weighted.values().copied().sum();
    if total <= 0.0 || !total.is_finite() {
        return std::collections::BTreeMap::new();
    }
    weighted
        .into_iter()
        .map(|(node, weight)| (node, weight / total))
        .collect()
}

fn run_acl_push(
    graph: &Graph,
    seeds: &std::collections::BTreeMap<Node, f64>,
    config: &Config,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<(std::collections::BTreeMap<Node, f64>, u64, bool)> {
    let alpha = config.damping;
    let one_minus_alpha = 1.0 - alpha;
    let eps = config.push_tolerance;
    let mut pi: std::collections::BTreeMap<Node, f64> = std::collections::BTreeMap::new();
    let mut residual = seeds.clone();
    let mut active: std::collections::BTreeSet<Node> = residual
        .iter()
        .filter_map(|(&node, &r_val)| {
            needs_push(r_val, graph.effective_out_degree(node), eps).then_some(node)
        })
        .collect();
    let mut work: u64 = 0;
    for _ in 0..config.max_pushes {
        let Some(node) = active.pop_first() else {
            break;
        };
        let r_val = residual.remove(&node).unwrap_or(0.0);
        let out_deg = graph.effective_out_degree(node);
        if !needs_push(r_val, out_deg, eps) {
            continue;
        }
        *pi.entry(node).or_insert(0.0) += alpha * r_val;
        let Some(neighbors) = graph.transitions.get(&node) else {
            budget.charge(1)?;
            work = work.saturating_add(1);
            continue;
        };
        let push_mass = one_minus_alpha * r_val;
        for &(neighbor, prob) in neighbors {
            budget.charge(1)?;
            work = work.saturating_add(1);
            let next_r = residual.entry(neighbor).or_insert(0.0);
            *next_r += push_mass * prob;
            if needs_push(*next_r, graph.effective_out_degree(neighbor), eps) {
                active.insert(neighbor);
            }
        }
    }
    let truncated = !active.is_empty();
    Ok((pi, work, truncated))
}

fn needs_push(residual: f64, out_degree: f64, eps: f64) -> bool {
    if !residual.is_finite() || residual <= 0.0 {
        return false;
    }
    if out_degree <= 0.0 {
        residual >= eps
    } else {
        (residual / out_degree) >= eps
    }
}

fn run_power_iteration(
    graph: &Graph,
    seeds: &std::collections::BTreeMap<Node, f64>,
    config: &Config,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<(std::collections::BTreeMap<Node, f64>, u64)> {
    let alpha = config.damping;
    let one_minus_alpha = 1.0 - alpha;
    let mut pi = seeds.clone();
    let mut work: u64 = 0;
    for _ in 0..config.max_iterations {
        let mut next: std::collections::BTreeMap<Node, f64> = std::collections::BTreeMap::new();
        for (&seed_node, &seed_mass) in seeds {
            *next.entry(seed_node).or_insert(0.0) += alpha * seed_mass;
        }
        let mut dangling_mass = 0.0_f64;
        for (&node, &mass) in &pi {
            if !mass.is_finite() || mass <= 0.0 {
                continue;
            }
            let Some(neighbors) = graph.transitions.get(&node) else {
                dangling_mass += one_minus_alpha * mass;
                budget.charge(1)?;
                work = work.saturating_add(1);
                continue;
            };
            let spread = one_minus_alpha * mass;
            for &(neighbor, prob) in neighbors {
                budget.charge(1)?;
                work = work.saturating_add(1);
                *next.entry(neighbor).or_insert(0.0) += spread * prob;
            }
        }
        if dangling_mass > 0.0 {
            for (&seed_node, &seed_mass) in seeds {
                *next.entry(seed_node).or_insert(0.0) += dangling_mass * seed_mass;
            }
        }
        pi = next;
    }
    Ok((pi, work))
}

fn project_citable(
    graph: &Graph,
    index: &crate::model::CachedIndex,
    query_plan: &crate::engine::QueryPlanContext<'_>,
    pi: &std::collections::BTreeMap<Node, f64>,
    config: &Config,
) -> Vec<(String, f64)> {
    let floor = if config.solver == Solver::AclPush {
        0.0
    } else {
        config.push_tolerance
    };
    let allowed_ids: Option<std::collections::BTreeSet<&str>> =
        query_plan.allowed_docs.map(|docs| {
            docs.iter()
                .filter_map(|doc_idx| index.documents.get(*doc_idx).map(|doc| doc.id.as_str()))
                .collect()
        });
    let mut entries = Vec::with_capacity(graph.citable_ids.len());
    let mut keys: std::collections::BTreeMap<String, equivalence::RootClusterKey> =
        std::collections::BTreeMap::new();
    for (&node, &mass) in pi {
        if !mass.is_finite() || mass <= floor {
            continue;
        }
        if let Some(doc_id) = graph.citable_ids.get(&node) {
            if allowed_ids
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(doc_id.as_str()))
            {
                continue;
            }
            entries.push((doc_id.clone(), mass));
            if let Some(key) = graph.root_clusters.get(&node) {
                keys.insert(doc_id.clone(), key.clone());
            }
        }
    }
    equivalence::attenuate_with_keys(entries, &keys)
}

fn is_relation_type_allowed(record: &mneme_core::RecordEnvelope, config: &Config) -> bool {
    let rel_type = equivalence::status_text(record.payload.get("relation-type"));
    // Unconditionally exclude `alias_of` (strictly Proposed-tier under
    // `ExplicitOnly`) and `same_entity` (handled exclusively by
    // `connect_alias_equivalences` when `config.include_alias_equivalences`
    // is enabled).
    if matches!(
        rel_type,
        Some(mneme_datalog::ALIAS_OF_RELATION | mneme_datalog::SAME_ENTITY_PREDICATE)
    ) {
        return false;
    }
    if config.relation_types.is_empty() {
        return true;
    }
    rel_type.is_some_and(|name| config.relation_types.contains(name))
}

fn resolve_relation_node(graph: &Graph, id: mneme_core::RecordId) -> Option<Node> {
    let entity = Node::Entity(id);
    if graph.nodes.contains(&entity) {
        return Some(entity);
    }
    let assertion = Node::Assertion(id);
    if graph.nodes.contains(&assertion) {
        return Some(assertion);
    }
    let episode = Node::Episode(id);
    if graph.nodes.contains(&episode) {
        return Some(episode);
    }
    None
}

fn node_for_document(graph: &Graph, document: &crate::model::IndexedDocument) -> Option<Node> {
    let candidate = if document.kind == crate::model::ContentKind::Claim {
        document.assertion.map(Node::Assertion)
    } else if document.kind == crate::model::ContentKind::SourceExcerpt {
        document
            .source
            .zip(document.source_revision)
            .map(|(src, rev)| Node::Source(src, rev))
    } else if document.kind == crate::model::ContentKind::EpisodeSummary {
        document.episode.map(Node::Episode)
    } else if document.kind == crate::model::ContentKind::TypedField {
        document.entity.map(Node::Entity)
    } else {
        None
    }?;
    graph.nodes.contains(&candidate).then_some(candidate)
}

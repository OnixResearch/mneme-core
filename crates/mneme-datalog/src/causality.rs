//! Pearl Rung 2-3 Causal Backdoor & d-Separation Identifiability Engine.
//!
//! Models Acyclic Directed Mixed Graphs (ADMGs) with directed causal edges
//! (`u -> v`), bidirected latent confounding edges (`u <-> v`), and explicit
//! node observability (`observed` vs `unobserved`). Provides:
//!
//! - Fail-closed directed acyclicity validation with cycle witness reporting.
//! - Exact deterministic Bayes-Ball d-separation (`is_d_separated`) supporting
//!   chains, forks, colliders, collider descendants, and bidirected edges.
//! - Pearl's backdoor criterion: active backdoor path enumeration, opened
//!   collider (M-bias / selection bias) detection, post-treatment descendant
//!   violation checks, and minimal valid backdoor adjustment set search.
//! - End-to-end causal identifiability assessment (`assess_causal_claim`) and
//!   erasure-aware projection from a pinned [`mneme_memory::View`] (`from_view`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Default upper bound on enumerated open backdoor paths during assessment.
pub const DEFAULT_MAX_BACKDOOR_PATHS: u64 = 64;
/// Default upper bound on minimal backdoor adjustment sets during assessment.
pub const DEFAULT_MAX_ADJUSTMENT_SETS: u64 = 64;
/// Deterministic work bound for simple path enumeration.
const MAX_PATH_SEARCH_STEPS: u64 = 100_000;
/// Deterministic state bound for minimal adjustment set search.
const MAX_ADJUSTMENT_SEARCH_STATES: u64 = 4_096;
/// Canonical relation type for directed causal edges (`u -> v`).
pub const CAUSES_RELATION: &str = "causes";
/// Canonical relation type for explicit confounding edges (`z -> u`, `z -> v`).
pub const CONFOUNDS_RELATION: &str = "confounds";
/// Canonical relation type for bidirected latent confounding (`u <-> v`).
pub const UNOBSERVED_CONFOUNDER_RELATION: &str = "unobserved_confounder";
/// Hyphenated alias for bidirected latent confounding (`u <-> v`).
pub const UNOBSERVED_CONFOUNDER_RELATION_ALT: &str = "unobserved-confounder";
/// Canonical relation type for `do(treatment)` intervention records.
pub const INTERVENES_ON_RELATION: &str = "intervenes_on";
/// Hyphenated alias for `do(treatment)` intervention records.
pub const INTERVENES_ON_RELATION_ALT: &str = "intervenes-on";
/// Canonical relation type for covariate adjustment records.
pub const ADJUSTED_FOR_RELATION: &str = "adjusted_for";
/// Hyphenated alias for covariate adjustment records.
pub const ADJUSTED_FOR_RELATION_ALT: &str = "adjusted-for";

/// Failure returned by causal graph validation or identifiability assessment.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CausalError {
    /// A directed cycle was detected in the causal graph (fails closed).
    #[error("directed causal cycle detected: {}", cycle.join(" -> "))]
    CycleDetected { cycle: Vec<String> },
    /// A treatment or outcome node identifier was invalid (e.g., empty).
    #[error("invalid causal node identifier: {0}")]
    InvalidNode(&'static str),
}

/// Edge traversal direction along an undirected path in an ADMG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeDirection {
    /// Directed edge `from -> to`.
    Forward,
    /// Directed edge `to -> from` traversed against the arrow.
    Backward,
    /// Bidirected latent confounding edge `from <-> to`.
    Bidirected,
}

/// One directed or bidirected step along a [`CausalPath`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CausalStep {
    pub from: String,
    pub to: String,
    pub direction: EdgeDirection,
}

/// An undirected path between two variables in a [`CausalGraph`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CausalPath {
    pub steps: Vec<CausalStep>,
}

impl CausalPath {
    /// Render the path in standard causal notation (e.g. `X <- Z -> Y`).
    pub fn render(&self) -> String {
        let Some(first) = self.steps.first() else {
            return String::new();
        };
        let mut out = first.from.clone();
        for step in &self.steps {
            let arrow = match step.direction {
                EdgeDirection::Forward => " -> ",
                EdgeDirection::Backward => " <- ",
                EdgeDirection::Bidirected => " <-> ",
            };
            out.push_str(arrow);
            out.push_str(&step.to);
        }
        out
    }

    /// Return the ordered sequence of node identifiers visited by this path.
    pub fn nodes(&self) -> Vec<&str> {
        let Some(first) = self.steps.first() else {
            return Vec::new();
        };
        let mut nodes = Vec::with_capacity(self.steps.len().saturating_add(1));
        nodes.push(first.from.as_str());
        for step in &self.steps {
            nodes.push(step.to.as_str());
        }
        nodes
    }
}

/// Whether evidence for a causal claim comes from observation or an explicit `do(X)` intervention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceRegime {
    /// Observational evidence where incoming edges into treatment remain active.
    Observational,
    /// Interventional evidence from `do(treatment)` severing incoming edges into treatment.
    Interventional,
}

/// Identifiability verdict for a causal claim `treatment -> outcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentifiabilityStatus {
    /// Evidence comes from an explicit `do(treatment)` intervention severing incoming edges.
    IdentifiedInterventional,
    /// Observational evidence with zero open backdoor paths and no collider or post-treatment bias.
    IdentifiedBackdoorAdjusted { adjusted_set: BTreeSet<String> },
    /// Observational evidence with open backdoor paths that can be blocked by observed covariates.
    Confounded {
        open_backdoor_paths: Vec<CausalPath>,
        minimal_adjustment_sets: Vec<BTreeSet<String>>,
    },
    /// Conditioning set opens a collider (M-bias / selection bias) or adjusts for a post-treatment descendant.
    SelectionBiased {
        opened_colliders: Vec<String>,
        descendant_violations: Vec<String>,
    },
    /// Observational evidence with open backdoor paths that no subset of observed covariates can block.
    UnidentifiableLatentConfounding {
        open_backdoor_paths: Vec<CausalPath>,
    },
}

/// Full identifiability assessment returned by [`CausalGraph::assess_causal_claim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalAssessment {
    pub treatment: String,
    pub outcome: String,
    pub regime: EvidenceRegime,
    pub adjusted_set: BTreeSet<String>,
    pub status: IdentifiabilityStatus,
}

/// Endpoint mark of a causal edge incident to a node (`Tail` for outgoing, `Head` for incoming).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EndpointMark {
    Tail,
    Head,
}

/// Acyclic Directed Mixed Graph (ADMG) for Pearl Rung 2-3 causal identifiability.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CausalGraph {
    children: BTreeMap<String, BTreeSet<String>>,
    parents: BTreeMap<String, BTreeSet<String>>,
    bidirected: BTreeMap<String, BTreeSet<String>>,
    observed: BTreeSet<String>,
    unobserved: BTreeSet<String>,
    interventions: BTreeMap<String, BTreeSet<String>>,
    adjustments: BTreeMap<String, BTreeSet<String>>,
}

impl CausalGraph {
    /// Construct an empty causal graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a node as observed (removing it from `unobserved` if previously marked latent).
    pub fn add_observed_node(&mut self, node: impl Into<String>) {
        let name = node.into();
        self.unobserved.remove(&name);
        self.observed.insert(name);
    }

    /// Register a node as unobserved / latent (removing it from `observed` if present).
    pub fn add_unobserved_node(&mut self, node: impl Into<String>) {
        let name = node.into();
        self.observed.remove(&name);
        self.unobserved.insert(name);
    }

    /// Register a node as observed only if it has not already been marked unobserved.
    fn ensure_node(&mut self, node: &str) {
        if !self.unobserved.contains(node) {
            self.observed.insert(node.to_owned());
        }
    }

    /// Add a directed causal edge `from -> to`.
    pub fn add_causes(&mut self, from: impl Into<String>, to: impl Into<String>) {
        let from_s = from.into();
        let to_s = to.into();
        self.ensure_node(&from_s);
        self.ensure_node(&to_s);
        self.children
            .entry(from_s.clone())
            .or_default()
            .insert(to_s.clone());
        self.parents.entry(to_s).or_default().insert(from_s);
    }

    /// Add an explicit confounder `confounder -> first` and `confounder -> second`.
    ///
    /// Preserves `confounder`'s observability if already marked unobserved; otherwise
    /// registers it as observed.
    pub fn add_confounds(
        &mut self,
        confounder: impl Into<String>,
        first: impl Into<String>,
        second: impl Into<String>,
    ) {
        let z = confounder.into();
        self.add_causes(z.clone(), first);
        self.add_causes(z, second);
    }

    /// Add a bidirected latent confounding edge `left <-> right`.
    pub fn add_unobserved_confounder(&mut self, left: impl Into<String>, right: impl Into<String>) {
        let left_s = left.into();
        let right_s = right.into();
        if left_s == right_s {
            self.ensure_node(&left_s);
            return;
        }
        self.ensure_node(&left_s);
        self.ensure_node(&right_s);
        self.bidirected
            .entry(left_s.clone())
            .or_default()
            .insert(right_s.clone());
        self.bidirected.entry(right_s).or_default().insert(left_s);
    }

    /// Record an explicit `intervenes_on(source -> treatment)` relation.
    pub fn add_intervention(&mut self, source: impl Into<String>, treatment: impl Into<String>) {
        let source_s = source.into();
        let treatment_s = treatment.into();
        self.ensure_node(&treatment_s);
        self.interventions
            .entry(source_s)
            .or_default()
            .insert(treatment_s);
    }

    /// Record an explicit `adjusted_for(source -> covariate)` relation.
    pub fn add_adjustment(&mut self, source: impl Into<String>, covariate: impl Into<String>) {
        let source_s = source.into();
        let covariate_s = covariate.into();
        self.ensure_node(&covariate_s);
        self.adjustments
            .entry(source_s)
            .or_default()
            .insert(covariate_s);
    }

    /// Observed nodes in the graph.
    pub fn observed_nodes(&self) -> &BTreeSet<String> {
        &self.observed
    }

    /// Unobserved (latent) nodes in the graph.
    pub fn unobserved_nodes(&self) -> &BTreeSet<String> {
        &self.unobserved
    }

    /// Recorded interventions keyed by source/experiment node.
    pub fn interventions(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.interventions
    }

    /// Recorded adjustments keyed by source/claim node.
    pub fn adjustments(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.adjustments
    }

    /// Project a causal graph from a pinned [`mneme_memory::View`].
    ///
    /// Respects erasure/suppression barriers (`Withdrawn` / `Forgotten`) and
    /// epistemic status (`Accepted` / `Proposed` active records only). Fails
    /// closed if the projected directed edges contain a cycle.
    pub fn from_view(view: &mneme_memory::View) -> Result<Self, CausalError> {
        let mut graph = Self::new();
        let mut live_entities = BTreeSet::new();

        for record in &view.snapshot().records {
            if is_record_suppressed(view, record) {
                continue;
            }
            if !crate::provenance::record_epistemic_status(record).is_active() {
                continue;
            }
            if record.kind == mneme_core::RecordKind::Entity {
                live_entities.insert(record.record_id);
                let node_id = record.record_id.to_string();
                if entity_is_unobserved(record) {
                    graph.add_unobserved_node(node_id);
                } else {
                    graph.add_observed_node(node_id);
                }
            }
        }

        for record in &view.snapshot().records {
            if record.kind != mneme_core::RecordKind::Relation {
                continue;
            }
            if is_record_suppressed(view, record) {
                continue;
            }
            if !crate::provenance::record_epistemic_status(record).is_active() {
                continue;
            }
            let Some(rel_type) = relation_type_str(record) else {
                continue;
            };
            let (Some(from_id), Some(to_id)) = (
                record.reference_target("from"),
                record.reference_target("to"),
            ) else {
                continue;
            };
            if !is_endpoint_live(view, &live_entities, from_id)
                || !is_endpoint_live(view, &live_entities, to_id)
            {
                continue;
            }
            let from_key = from_id.to_string();
            let to_key = to_id.to_string();
            match rel_type {
                CAUSES_RELATION | CONFOUNDS_RELATION => {
                    graph.add_causes(from_key, to_key);
                }
                UNOBSERVED_CONFOUNDER_RELATION | UNOBSERVED_CONFOUNDER_RELATION_ALT => {
                    graph.add_unobserved_confounder(from_key, to_key);
                }
                INTERVENES_ON_RELATION | INTERVENES_ON_RELATION_ALT => {
                    graph.add_intervention(from_key, to_key);
                }
                ADJUSTED_FOR_RELATION | ADJUSTED_FOR_RELATION_ALT => {
                    graph.add_adjustment(from_key, to_key);
                }
                _ => {}
            }
        }

        graph.validate_acyclic()?;
        Ok(graph)
    }

    /// Validate that the directed `causes` edges form a DAG (no directed cycles).
    ///
    /// Fails closed with [`CausalError::CycleDetected`] containing a deterministic
    /// cycle witness if any directed cycle (including a self-loop) exists.
    pub fn validate_acyclic(&self) -> Result<(), CausalError> {
        let mut all_nodes = BTreeSet::new();
        for node in self.observed.iter().chain(self.unobserved.iter()) {
            all_nodes.insert(node.as_str());
        }
        for (parent, kids) in &self.children {
            all_nodes.insert(parent.as_str());
            for kid in kids {
                all_nodes.insert(kid.as_str());
            }
        }

        // 0 = unvisited, 1 = on current DFS stack, 2 = completely explored.
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        let mut path: Vec<&str> = Vec::new();

        for start in all_nodes {
            if state.get(start).copied().unwrap_or(0) != 0 {
                continue;
            }
            if let Some(cycle) = self.dfs_find_cycle(start, &mut state, &mut path) {
                return Err(CausalError::CycleDetected { cycle });
            }
        }
        Ok(())
    }

    fn dfs_find_cycle<'a>(
        &'a self,
        node: &'a str,
        state: &mut BTreeMap<&'a str, u8>,
        path: &mut Vec<&'a str>,
    ) -> Option<Vec<String>> {
        state.insert(node, 1);
        path.push(node);

        if let Some(kids) = self.children.get(node) {
            for kid in kids {
                let kid_state = state.get(kid.as_str()).copied().unwrap_or(0);
                if kid_state == 1 {
                    let start_idx = path
                        .iter()
                        .position(|item| *item == kid.as_str())
                        .unwrap_or(0);
                    let mut cycle: Vec<String> = path[start_idx..]
                        .iter()
                        .map(|item| (*item).to_owned())
                        .collect();
                    cycle.push(kid.clone());
                    return Some(cycle);
                }
                if kid_state == 0
                    && let Some(cycle) = self.dfs_find_cycle(kid.as_str(), state, path)
                {
                    return Some(cycle);
                }
            }
        }

        path.pop();
        state.insert(node, 2);
        None
    }

    /// Return all proper directed descendants of `node` (reachable via >= 1 `causes` edge).
    pub fn descendants(&self, node: &str) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(kids) = self.children.get(node) {
            for kid in kids {
                if visited.insert(kid.clone()) {
                    queue.push_back(kid.as_str());
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(kids) = self.children.get(curr) {
                for kid in kids {
                    if visited.insert(kid.clone()) {
                        queue.push_back(kid.as_str());
                    }
                }
            }
        }
        visited
    }

    /// Compute `seeds` together with all directed ancestors of `seeds`.
    fn ancestors_inclusive(&self, seeds: &BTreeSet<String>) -> BTreeSet<String> {
        let mut ancestors = seeds.clone();
        let mut queue: VecDeque<String> = seeds.iter().cloned().collect();
        while let Some(curr) = queue.pop_front() {
            if let Some(pars) = self.parents.get(&curr) {
                for par in pars {
                    if ancestors.insert(par.clone()) {
                        queue.push_back(par.clone());
                    }
                }
            }
        }
        ancestors
    }

    /// Exact Bayes-Ball d-separation test for ADMGs.
    ///
    /// Returns `true` iff `x` and `y` are d-separated given `conditioning`
    /// (every undirected path between `x` and `y` is blocked by `conditioning`).
    pub fn is_d_separated(&self, x: &str, y: &str, conditioning: &BTreeSet<String>) -> bool {
        if x == y {
            return conditioning.contains(x);
        }
        let ancestors_of_z = self.ancestors_inclusive(conditioning);
        let mut visited: BTreeSet<(&str, EndpointMark)> = BTreeSet::new();
        let mut queue: VecDeque<(&str, EndpointMark)> = VecDeque::new();

        self.enqueue_neighbors_from(x, None, &mut visited, &mut queue);

        while let Some((curr, arrival)) = queue.pop_front() {
            if curr == y {
                return false;
            }
            let curr_conditioned = conditioning.contains(curr);
            match arrival {
                EndpointMark::Tail => {
                    // Arrived from a child (`curr -> prev`): every continuation is a non-collider.
                    if !curr_conditioned {
                        self.enqueue_neighbors_from(curr, None, &mut visited, &mut queue);
                    }
                }
                EndpointMark::Head => {
                    // Arrived via an arrowhead (`prev -> curr` or `prev <-> curr`).
                    // Exiting via Tail (`curr -> child`) is a chain (non-collider).
                    if !curr_conditioned && let Some(kids) = self.children.get(curr) {
                        for kid in kids {
                            if visited.insert((kid.as_str(), EndpointMark::Head)) {
                                queue.push_back((kid.as_str(), EndpointMark::Head));
                            }
                        }
                    }
                    // Exiting via Head (`curr <- parent` or `curr <-> peer`) is a collider.
                    if ancestors_of_z.contains(curr) {
                        if let Some(pars) = self.parents.get(curr) {
                            for par in pars {
                                if visited.insert((par.as_str(), EndpointMark::Tail)) {
                                    queue.push_back((par.as_str(), EndpointMark::Tail));
                                }
                            }
                        }
                        if let Some(peers) = self.bidirected.get(curr) {
                            for peer in peers {
                                if visited.insert((peer.as_str(), EndpointMark::Head)) {
                                    queue.push_back((peer.as_str(), EndpointMark::Head));
                                }
                            }
                        }
                    }
                }
            }
        }
        true
    }

    /// Enqueue neighbors of `node`, optionally suppressing outgoing directed edges from `skip_outgoing_of`.
    fn enqueue_neighbors_from<'a>(
        &'a self,
        node: &'a str,
        skip_outgoing_of: Option<&str>,
        visited: &mut BTreeSet<(&'a str, EndpointMark)>,
        queue: &mut VecDeque<(&'a str, EndpointMark)>,
    ) {
        let suppress_outgoing = skip_outgoing_of.is_some_and(|target| target == node);
        if !suppress_outgoing && let Some(kids) = self.children.get(node) {
            for kid in kids {
                if visited.insert((kid.as_str(), EndpointMark::Head)) {
                    queue.push_back((kid.as_str(), EndpointMark::Head));
                }
            }
        }
        if let Some(pars) = self.parents.get(node) {
            for par in pars {
                if visited.insert((par.as_str(), EndpointMark::Tail)) {
                    queue.push_back((par.as_str(), EndpointMark::Tail));
                }
            }
        }
        if let Some(peers) = self.bidirected.get(node) {
            for peer in peers {
                if visited.insert((peer.as_str(), EndpointMark::Head)) {
                    queue.push_back((peer.as_str(), EndpointMark::Head));
                }
            }
        }
    }

    /// Exact O(|V| + |E|) check whether `conditioning` blocks all backdoor paths
    /// from `treatment` to `outcome` (d-separation in the mutilated graph `G_{\underline{treatment}}`).
    ///
    /// Assumes `conditioning` contains no descendants of `treatment`.
    fn blocks_all_backdoor_paths(
        &self,
        treatment: &str,
        outcome: &str,
        conditioning: &BTreeSet<String>,
    ) -> bool {
        if treatment == outcome {
            return true;
        }
        let ancestors_of_z = self.ancestors_inclusive(conditioning);
        let mut visited: BTreeSet<(&str, EndpointMark)> = BTreeSet::new();
        let mut queue: VecDeque<(&str, EndpointMark)> = VecDeque::new();

        // Start only from incoming edges into `treatment` (`<-` and `<->`).
        self.enqueue_neighbors_from(treatment, Some(treatment), &mut visited, &mut queue);

        while let Some((curr, arrival)) = queue.pop_front() {
            if curr == outcome {
                return false;
            }
            if curr == treatment {
                continue;
            }
            let curr_conditioned = conditioning.contains(curr);
            match arrival {
                EndpointMark::Tail => {
                    if !curr_conditioned {
                        self.enqueue_neighbors_from(
                            curr,
                            Some(treatment),
                            &mut visited,
                            &mut queue,
                        );
                    }
                }
                EndpointMark::Head => {
                    if !curr_conditioned && let Some(kids) = self.children.get(curr) {
                        for kid in kids {
                            if visited.insert((kid.as_str(), EndpointMark::Head)) {
                                queue.push_back((kid.as_str(), EndpointMark::Head));
                            }
                        }
                    }
                    if ancestors_of_z.contains(curr) {
                        if let Some(pars) = self.parents.get(curr) {
                            for par in pars {
                                if visited.insert((par.as_str(), EndpointMark::Tail)) {
                                    queue.push_back((par.as_str(), EndpointMark::Tail));
                                }
                            }
                        }
                        if let Some(peers) = self.bidirected.get(curr) {
                            for peer in peers {
                                if visited.insert((peer.as_str(), EndpointMark::Head)) {
                                    queue.push_back((peer.as_str(), EndpointMark::Head));
                                }
                            }
                        }
                    }
                }
            }
        }
        true
    }

    /// Enumerate active simple backdoor paths from `treatment` to `outcome` given `adjusted`.
    ///
    /// A backdoor path starts with an incoming arrow into `treatment` (`treatment <- ...`
    /// or `treatment <-> ...`) and is d-connecting given `adjusted`.
    pub fn open_backdoor_paths(
        &self,
        treatment: &str,
        outcome: &str,
        adjusted: &BTreeSet<String>,
        max_paths: u64,
    ) -> Vec<CausalPath> {
        if max_paths == 0 || treatment == outcome {
            return Vec::new();
        }
        let ancestors_of_z = self.ancestors_inclusive(adjusted);
        let mut results = Vec::new();
        let mut found_count: u64 = 0;
        let mut steps_budget = MAX_PATH_SEARCH_STEPS;
        let mut visited = BTreeSet::new();
        visited.insert(treatment);
        let mut current_steps = Vec::new();

        // First step must be an incoming edge into `treatment`.
        let first_edges = self.incoming_steps_from(treatment);
        for (next, dir, entry_mark) in first_edges {
            if found_count >= max_paths || steps_budget == 0 {
                break;
            }
            if !visited.insert(next) {
                continue;
            }
            current_steps.push(CausalStep {
                from: treatment.to_owned(),
                to: next.to_owned(),
                direction: dir,
            });
            self.dfs_active_paths(
                next,
                entry_mark,
                outcome,
                adjusted,
                &ancestors_of_z,
                &mut visited,
                &mut current_steps,
                &mut results,
                &mut found_count,
                max_paths,
                &mut steps_budget,
            );
            current_steps.pop();
            visited.remove(next);
        }
        results
    }

    /// Detect collider nodes opened by `adjusted` along any active non-causal path
    /// between `treatment` and `outcome` (catches M-bias and selection/Berkson bias).
    pub fn opened_colliders(
        &self,
        treatment: &str,
        outcome: &str,
        adjusted: &BTreeSet<String>,
    ) -> Vec<String> {
        if adjusted.is_empty() || treatment == outcome {
            return Vec::new();
        }
        let ancestors_of_z = self.ancestors_inclusive(adjusted);
        let mut found = BTreeSet::new();
        let mut steps_budget = MAX_PATH_SEARCH_STEPS;
        let mut visited = BTreeSet::new();
        visited.insert(treatment);
        let mut current_steps = Vec::new();

        let all_first = self.all_steps_from(treatment);
        for (next, dir, entry_mark) in all_first {
            if steps_budget == 0 {
                break;
            }
            if !visited.insert(next) {
                continue;
            }
            current_steps.push(CausalStep {
                from: treatment.to_owned(),
                to: next.to_owned(),
                direction: dir,
            });
            self.dfs_opened_colliders(
                next,
                entry_mark,
                outcome,
                adjusted,
                &ancestors_of_z,
                &mut visited,
                &mut current_steps,
                &mut found,
                &mut steps_budget,
            );
            current_steps.pop();
            visited.remove(next);
        }
        found.into_iter().collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_active_paths<'a>(
        &'a self,
        curr: &'a str,
        arrival: EndpointMark,
        outcome: &str,
        adjusted: &BTreeSet<String>,
        ancestors_of_z: &BTreeSet<String>,
        visited: &mut BTreeSet<&'a str>,
        current_steps: &mut Vec<CausalStep>,
        results: &mut Vec<CausalPath>,
        found_count: &mut u64,
        cap: u64,
        steps_budget: &mut u64,
    ) {
        if *found_count >= cap || *steps_budget == 0 {
            return;
        }
        *steps_budget = steps_budget.saturating_sub(1);

        if curr == outcome {
            results.push(CausalPath {
                steps: current_steps.clone(),
            });
            *found_count = found_count.saturating_add(1);
            return;
        }

        let next_edges = self.active_continuations(curr, arrival, adjusted, ancestors_of_z);
        for (next, dir, entry_mark) in next_edges {
            if *found_count >= cap || *steps_budget == 0 {
                break;
            }
            if !visited.insert(next) {
                continue;
            }
            current_steps.push(CausalStep {
                from: curr.to_owned(),
                to: next.to_owned(),
                direction: dir,
            });
            self.dfs_active_paths(
                next,
                entry_mark,
                outcome,
                adjusted,
                ancestors_of_z,
                visited,
                current_steps,
                results,
                found_count,
                cap,
                steps_budget,
            );
            current_steps.pop();
            visited.remove(next);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_opened_colliders<'a>(
        &'a self,
        curr: &'a str,
        arrival: EndpointMark,
        outcome: &str,
        adjusted: &BTreeSet<String>,
        ancestors_of_z: &BTreeSet<String>,
        visited: &mut BTreeSet<&'a str>,
        current_steps: &mut Vec<CausalStep>,
        found: &mut BTreeSet<String>,
        steps_budget: &mut u64,
    ) {
        if *steps_budget == 0 {
            return;
        }
        *steps_budget = steps_budget.saturating_sub(1);

        if curr == outcome {
            // Only non-causal paths can contain colliders; record every collider on this active path.
            for pair in current_steps.windows(2) {
                let first = &pair[0];
                let second = &pair[1];
                let entry_head = matches!(
                    first.direction,
                    EdgeDirection::Forward | EdgeDirection::Bidirected
                );
                let exit_head = matches!(
                    second.direction,
                    EdgeDirection::Backward | EdgeDirection::Bidirected
                );
                if entry_head && exit_head {
                    found.insert(first.to.clone());
                }
            }
            return;
        }

        let next_edges = self.active_continuations(curr, arrival, adjusted, ancestors_of_z);
        for (next, dir, entry_mark) in next_edges {
            if *steps_budget == 0 {
                break;
            }
            if !visited.insert(next) {
                continue;
            }
            current_steps.push(CausalStep {
                from: curr.to_owned(),
                to: next.to_owned(),
                direction: dir,
            });
            self.dfs_opened_colliders(
                next,
                entry_mark,
                outcome,
                adjusted,
                ancestors_of_z,
                visited,
                current_steps,
                found,
                steps_budget,
            );
            current_steps.pop();
            visited.remove(next);
        }
    }

    /// Return incoming edges at `node` as `(neighbor, EdgeDirection, arrival_mark_at_neighbor)`.
    fn incoming_steps_from<'a>(
        &'a self,
        node: &'a str,
    ) -> Vec<(&'a str, EdgeDirection, EndpointMark)> {
        let mut edges = Vec::new();
        if let Some(pars) = self.parents.get(node) {
            for par in pars {
                edges.push((par.as_str(), EdgeDirection::Backward, EndpointMark::Tail));
            }
        }
        if let Some(peers) = self.bidirected.get(node) {
            for peer in peers {
                edges.push((peer.as_str(), EdgeDirection::Bidirected, EndpointMark::Head));
            }
        }
        edges
    }

    /// Return all edges incident to `node` as `(neighbor, EdgeDirection, arrival_mark_at_neighbor)`.
    fn all_steps_from<'a>(&'a self, node: &'a str) -> Vec<(&'a str, EdgeDirection, EndpointMark)> {
        let mut edges = Vec::new();
        if let Some(kids) = self.children.get(node) {
            for kid in kids {
                edges.push((kid.as_str(), EdgeDirection::Forward, EndpointMark::Head));
            }
        }
        edges.extend(self.incoming_steps_from(node));
        edges
    }

    /// Return all active outgoing steps from intermediate `curr` given `arrival`, `adjusted`, and `ancestors_of_z`.
    fn active_continuations<'a>(
        &'a self,
        curr: &'a str,
        arrival: EndpointMark,
        adjusted: &BTreeSet<String>,
        ancestors_of_z: &BTreeSet<String>,
    ) -> Vec<(&'a str, EdgeDirection, EndpointMark)> {
        let mut edges = Vec::new();
        let curr_conditioned = adjusted.contains(curr);
        match arrival {
            EndpointMark::Tail => {
                if !curr_conditioned {
                    edges.extend(self.all_steps_from(curr));
                }
            }
            EndpointMark::Head => {
                if !curr_conditioned && let Some(kids) = self.children.get(curr) {
                    for kid in kids {
                        edges.push((kid.as_str(), EdgeDirection::Forward, EndpointMark::Head));
                    }
                }
                if ancestors_of_z.contains(curr) {
                    edges.extend(self.incoming_steps_from(curr));
                }
            }
        }
        edges
    }

    /// Find inclusion-minimal subsets of observed non-descendants of `treatment`
    /// that block all backdoor paths from `treatment` to `outcome`.
    pub fn minimal_backdoor_adjustment_sets(
        &self,
        treatment: &str,
        outcome: &str,
        max_sets: u64,
    ) -> Vec<BTreeSet<String>> {
        if max_sets == 0 || treatment == outcome {
            return Vec::new();
        }
        let empty = BTreeSet::new();
        if self.blocks_all_backdoor_paths(treatment, outcome, &empty) {
            return vec![empty];
        }

        let desc = self.descendants(treatment);
        let mut xy_seeds = BTreeSet::new();
        xy_seeds.insert(treatment.to_owned());
        xy_seeds.insert(outcome.to_owned());
        let ancestors_xy = self.ancestors_inclusive(&xy_seeds);

        // By Tian-Paz-Pearl, every minimal separating set in G_{\underline{X}} is a subset
        // of Ancestors(X U Y) \ ({X, Y} U Descendants(X)) restricted to observed variables.
        let candidates: Vec<String> = self
            .observed
            .iter()
            .filter(|node| {
                let s = node.as_str();
                s != treatment && s != outcome && !desc.contains(s) && ancestors_xy.contains(s)
            })
            .cloned()
            .collect();

        if candidates.is_empty() {
            return Vec::new();
        }

        let mut results: Vec<BTreeSet<String>> = Vec::new();
        let mut found_count: u64 = 0;
        let mut states_visited: u64 = 0;

        // Iterative deepening by cardinality guarantees every newly found set
        // that is not a superset of a previously found set is inclusion-minimal.
        for target_size in 1..=candidates.len() {
            if found_count >= max_sets || states_visited >= MAX_ADJUSTMENT_SEARCH_STATES {
                break;
            }
            let mut chosen = BTreeSet::new();
            self.search_minimal_sets(
                treatment,
                outcome,
                &candidates,
                0,
                target_size,
                &mut chosen,
                &mut results,
                &mut found_count,
                max_sets,
                &mut states_visited,
            );
        }
        results
    }

    #[allow(clippy::too_many_arguments)]
    fn search_minimal_sets(
        &self,
        treatment: &str,
        outcome: &str,
        candidates: &[String],
        start_idx: usize,
        remaining: usize,
        chosen: &mut BTreeSet<String>,
        results: &mut Vec<BTreeSet<String>>,
        found_count: &mut u64,
        cap: u64,
        states_visited: &mut u64,
    ) {
        if *found_count >= cap || *states_visited >= MAX_ADJUSTMENT_SEARCH_STATES {
            return;
        }
        // Prune immediately if `chosen` is already a superset of a found minimal set.
        if results.iter().any(|found| found.is_subset(chosen)) {
            return;
        }
        if remaining == 0 {
            *states_visited = states_visited.saturating_add(1);
            if self.blocks_all_backdoor_paths(treatment, outcome, chosen) {
                results.push(chosen.clone());
                *found_count = found_count.saturating_add(1);
            }
            return;
        }
        let available = candidates.len().saturating_sub(start_idx);
        if available < remaining {
            return;
        }
        let max_start = candidates.len().saturating_sub(remaining);
        for idx in start_idx..=max_start {
            if *found_count >= cap || *states_visited >= MAX_ADJUSTMENT_SEARCH_STATES {
                break;
            }
            chosen.insert(candidates[idx].clone());
            self.search_minimal_sets(
                treatment,
                outcome,
                candidates,
                idx.saturating_add(1),
                remaining.saturating_sub(1),
                chosen,
                results,
                found_count,
                cap,
                states_visited,
            );
            chosen.remove(&candidates[idx]);
        }
    }

    /// Assess identifiability of the causal effect of `treatment` on `outcome`
    /// under `regime` and conditioning set `adjusted`.
    ///
    /// Fails closed if the graph contains a directed cycle or empty node names.
    pub fn assess_causal_claim(
        &self,
        treatment: &str,
        outcome: &str,
        regime: EvidenceRegime,
        adjusted: &BTreeSet<String>,
    ) -> Result<CausalAssessment, CausalError> {
        self.validate_acyclic()?;
        if treatment.is_empty() {
            return Err(CausalError::InvalidNode("treatment must be non-empty"));
        }
        if outcome.is_empty() {
            return Err(CausalError::InvalidNode("outcome must be non-empty"));
        }

        let status = match regime {
            EvidenceRegime::Interventional => IdentifiabilityStatus::IdentifiedInterventional,
            EvidenceRegime::Observational => {
                let desc = self.descendants(treatment);
                let descendant_violations: Vec<String> = adjusted
                    .iter()
                    .filter(|node| desc.contains(node.as_str()))
                    .cloned()
                    .collect();
                let opened_colliders = self.opened_colliders(treatment, outcome, adjusted);

                if !opened_colliders.is_empty() || !descendant_violations.is_empty() {
                    IdentifiabilityStatus::SelectionBiased {
                        opened_colliders,
                        descendant_violations,
                    }
                } else {
                    let open_backdoor_paths = self.open_backdoor_paths(
                        treatment,
                        outcome,
                        adjusted,
                        DEFAULT_MAX_BACKDOOR_PATHS,
                    );
                    if open_backdoor_paths.is_empty() {
                        IdentifiabilityStatus::IdentifiedBackdoorAdjusted {
                            adjusted_set: adjusted.clone(),
                        }
                    } else {
                        let minimal_adjustment_sets = self.minimal_backdoor_adjustment_sets(
                            treatment,
                            outcome,
                            DEFAULT_MAX_ADJUSTMENT_SETS,
                        );
                        if minimal_adjustment_sets.is_empty() {
                            IdentifiabilityStatus::UnidentifiableLatentConfounding {
                                open_backdoor_paths,
                            }
                        } else {
                            IdentifiabilityStatus::Confounded {
                                open_backdoor_paths,
                                minimal_adjustment_sets,
                            }
                        }
                    }
                }
            }
        };

        Ok(CausalAssessment {
            treatment: treatment.to_owned(),
            outcome: outcome.to_owned(),
            regime,
            adjusted_set: adjusted.clone(),
            status,
        })
    }
}

fn is_record_suppressed(view: &mneme_memory::View, record: &mneme_core::RecordEnvelope) -> bool {
    view.suppression_for(record).is_some_and(|suppression| {
        matches!(
            suppression.mode,
            mneme_store::SuppressionMode::Withdrawn | mneme_store::SuppressionMode::Forgotten
        )
    })
}

fn is_endpoint_live(
    view: &mneme_memory::View,
    live_entities: &BTreeSet<mneme_core::RecordId>,
    id: mneme_core::RecordId,
) -> bool {
    if live_entities.contains(&id) {
        return true;
    }
    view.record(id).ok().is_some_and(|record| {
        !is_record_suppressed(view, record)
            && crate::provenance::record_epistemic_status(record).is_active()
    })
}

fn relation_type_str(record: &mneme_core::RecordEnvelope) -> Option<&str> {
    record.payload.get("relation-type").and_then(|value| {
        value
            .as_symbol()
            .map(mneme_core::Symbol::as_str)
            .or_else(|| value.as_string())
    })
}

fn entity_is_unobserved(record: &mneme_core::RecordEnvelope) -> bool {
    let entity_type = record.payload.get("entity-type").and_then(|value| {
        value
            .as_symbol()
            .map(mneme_core::Symbol::as_str)
            .or_else(|| value.as_string())
    });
    if matches!(
        entity_type,
        Some("latent" | "unobserved" | "unobserved_confounder" | "unobserved-confounder")
    ) {
        return true;
    }
    let Some(props) = record
        .payload
        .get("properties")
        .and_then(mneme_core::Value::as_dictionary)
    else {
        return false;
    };
    let obs_val = props.get(&mneme_core::Value::symbol("observability"));
    if obs_val
        .and_then(|v| {
            v.as_symbol()
                .map(mneme_core::Symbol::as_str)
                .or_else(|| v.as_string())
        })
        .is_some_and(|s| matches!(s, "unobserved" | "latent"))
    {
        return true;
    }
    props
        .get(&mneme_core::Value::symbol("observed"))
        .and_then(mneme_core::Value::as_boolean)
        == Some(false)
}

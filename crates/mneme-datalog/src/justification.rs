//! Bounded, content-addressed justification hypergraph (ATMS minimal environments).
//!
//! Replaces flat truncated `FactData.supports` lists with a shared justification
//! DAG mapping content-addressed [`NodeId`]s to rule applications and
//! premise hyperedges. Supports exact $O(\Delta)$ reverse-dependency invalidation,
//! ATMS minimal environment extraction, and projection back to [`crate::Derivation`]
//! for API/CLI backward compatibility.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Default bound on justification nodes stored per build or session.
pub const DEFAULT_MAX_JUSTIFICATION_NODES: u64 = 65_536;

/// Ground fact reference `(predicate, terms)` used as a hypergraph vertex.
pub type FactRef = (String, Vec<mneme_core::Value>);

/// Content-addressed identifier for one justification hyperedge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Raw 32-byte digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lower-case hexadecimal representation.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(hex_nibble(hi));
            out.push(hex_nibble(lo));
        }
        out
    }
}

fn hex_nibble(nibble: u8) -> char {
    const DIGITS: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    DIGITS[usize::from(nibble & 0x0f)]
}

/// One premise hyperedge link inside a [`Node`].
///
/// The stored `canonical_roots` and `sources` are local: a premise naming a
/// materialized fact does not copy that fact's transitive provenance at intern
/// time. [`Hypergraph::project_derivations`] and
/// [`Hypergraph::minimal_environments`] fold it on demand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PremiseEdge {
    pub predicate: String,
    pub terms: Vec<mneme_core::Value>,
    /// Content-addressed justification IDs of the supporting premise fact at intern time.
    pub premise_node_ids: Vec<NodeId>,
    pub canonical: Option<mneme_core::RecordId>,
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    pub source_availability: Option<String>,
    pub vault: Option<String>,
    pub vaults: std::collections::BTreeSet<String>,
    pub absent: bool,
    pub coverage: Option<String>,
    pub epistemic: crate::EpistemicStatus,
}

impl PremiseEdge {
    /// Convert back to the public [`crate::Premise`] representation.
    pub fn to_premise(&self) -> crate::Premise {
        crate::Premise {
            predicate: self.predicate.clone(),
            terms: self.terms.clone(),
            canonical: self.canonical,
            canonical_roots: self.canonical_roots.clone(),
            sources: self.sources.clone(),
            source_availability: self.source_availability.clone(),
            vault: self.vault.clone(),
            vaults: self.vaults.clone(),
            absent: self.absent,
            coverage: self.coverage.clone(),
            epistemic: self.epistemic,
        }
    }
}

/// One content-addressed justification hyperedge deriving [`Node::head`].
///
/// `canonical_roots` and `sources` hold the provenance this rule application
/// adds itself; the graph resolves the transitive sets when they are read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub head: FactRef,
    pub rule_id: String,
    pub rule_version: String,
    pub premises: Vec<PremiseEdge>,
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub vaults: std::collections::BTreeSet<String>,
    pub temporal_parameters: Vec<String>,
    pub epistemic: crate::EpistemicStatus,
    pub truncated: bool,
}

impl Node {
    /// Project this hypergraph node back to a [`crate::Derivation`].
    pub fn to_derivation(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &mneme_core::ScopeId,
    ) -> crate::Derivation {
        crate::Derivation {
            rule_id: self.rule_id.clone(),
            rule_version: self.rule_version.clone(),
            premises: self.premises.iter().map(PremiseEdge::to_premise).collect(),
            sources: self.sources.clone(),
            vaults: self.vaults.clone(),
            temporal_parameters: self.temporal_parameters.clone(),
            revision,
            scope: scope.clone(),
            truncated: self.truncated,
            epistemic: self.epistemic,
        }
    }

    fn merge(
        &mut self,
        derivation: &crate::Derivation,
        incoming_premises: &[PremiseEdge],
        incoming_roots: &std::collections::BTreeSet<mneme_core::RecordId>,
    ) {
        self.sources.extend(derivation.sources.iter().copied());
        self.canonical_roots.extend(incoming_roots.iter().copied());
        self.vaults.extend(derivation.vaults.iter().cloned());
        self.truncated = self.truncated || derivation.truncated;
        for (left, right) in self.premises.iter_mut().zip(incoming_premises) {
            left.sources.extend(right.sources.iter().copied());
            left.canonical_roots
                .extend(right.canonical_roots.iter().copied());
            left.vaults.extend(right.vaults.iter().cloned());
            left.epistemic = left.epistemic.union(right.epistemic);
            for node_id in &right.premise_node_ids {
                if !left.premise_node_ids.contains(node_id) {
                    left.premise_node_ids.push(*node_id);
                }
            }
        }
        self.epistemic = self
            .premises
            .iter()
            .fold(crate::EpistemicStatus::ONE, |acc, edge| {
                acc.join(edge.epistemic)
            });
    }
}

/// Bounded, content-addressed justification hypergraph shared across derivations.
#[derive(Clone, Debug)]
pub struct Hypergraph {
    nodes: std::collections::BTreeMap<NodeId, Node>,
    by_fact: std::collections::BTreeMap<FactRef, std::collections::BTreeSet<NodeId>>,
    dependents: std::collections::BTreeMap<FactRef, std::collections::BTreeSet<NodeId>>,
    max_nodes: u64,
    /// Number of entries in `nodes`, kept alongside it so interning stays O(log n).
    stored_nodes: u64,
    truncated: bool,
}

impl Default for Hypergraph {
    fn default() -> Self {
        Self::with_capacity_bound(DEFAULT_MAX_JUSTIFICATION_NODES)
    }
}

impl Hypergraph {
    /// Create an empty justification DAG bounded to `max_nodes` distinct hyperedges.
    pub const fn with_capacity_bound(max_nodes: u64) -> Self {
        Self {
            nodes: std::collections::BTreeMap::new(),
            by_fact: std::collections::BTreeMap::new(),
            dependents: std::collections::BTreeMap::new(),
            max_nodes,
            stored_nodes: 0,
            truncated: false,
        }
    }

    /// Number of interned justification nodes.
    pub const fn node_count(&self) -> u64 {
        self.stored_nodes
    }

    /// Whether the justification graph contains no stored nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Whether the node bound was hit during interning.
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Look up one justification node by content-addressed id.
    pub fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    /// All justification node ids currently supporting `fact`.
    pub fn node_ids_for(&self, fact: &FactRef) -> Vec<NodeId> {
        self.by_fact
            .get(fact)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    /// All justification nodes currently supporting `fact`.
    pub fn nodes_for(&self, fact: &FactRef) -> Vec<&Node> {
        self.by_fact
            .get(fact)
            .map(|ids| ids.iter().filter_map(|id| self.nodes.get(id)).collect())
            .unwrap_or_default()
    }

    /// Intern one derivation for `head` into the content-addressed DAG.
    ///
    /// Returns `None` only when the graph's node capacity bound is reached.
    pub fn intern_derivation(
        &mut self,
        head: FactRef,
        derivation: &crate::Derivation,
    ) -> Option<NodeId> {
        let is_full = self.node_count() >= self.max_nodes;
        if is_full && !self.by_fact.contains_key(&head) {
            // No node of `head` exists to merge into, so no digest is needed.
            self.truncated = true;
            return None;
        }
        let id = compute_node_id(
            &head,
            &derivation.rule_id,
            &derivation.premises,
            &derivation.vaults,
        );
        if self.nodes.contains_key(&id) {
            let premises = self.premise_edges(derivation);
            let canonical_roots = edge_roots(&premises);
            if let Some(existing) = self.nodes.get_mut(&id) {
                existing.merge(derivation, &premises, &canonical_roots);
            }
            return Some(id);
        }
        if is_full {
            self.truncated = true;
            return None;
        }
        let premises = self.premise_edges(derivation);
        let node = Node {
            id,
            head: head.clone(),
            rule_id: derivation.rule_id.clone(),
            rule_version: derivation.rule_version.clone(),
            canonical_roots: edge_roots(&premises),
            premises,
            sources: derivation.sources.clone(),
            vaults: derivation.vaults.clone(),
            temporal_parameters: derivation.temporal_parameters.clone(),
            epistemic: derivation.epistemic,
            truncated: derivation.truncated,
        };
        for edge in &node.premises {
            let dep_key = (edge.predicate.clone(), edge.terms.clone());
            self.dependents.entry(dep_key).or_default().insert(id);
        }
        self.by_fact.entry(head).or_default().insert(id);
        self.nodes.insert(id, node);
        self.stored_nodes = self.stored_nodes.saturating_add(1);
        Some(id)
    }

    /// Premise hyperedges of one derivation, linked to the premise facts' current nodes.
    fn premise_edges(&self, derivation: &crate::Derivation) -> Vec<PremiseEdge> {
        derivation
            .premises
            .iter()
            .map(|premise| {
                let premise_ref = (premise.predicate.clone(), premise.terms.clone());
                let premise_node_ids = if premise.absent {
                    Vec::new()
                } else {
                    self.node_ids_for(&premise_ref)
                };
                let (predicate, terms) = premise_ref;
                PremiseEdge {
                    predicate,
                    terms,
                    premise_node_ids,
                    canonical: premise.canonical,
                    canonical_roots: premise.canonical_roots.clone(),
                    sources: premise.sources.clone(),
                    source_availability: premise.source_availability.clone(),
                    vault: premise.vault.clone(),
                    vaults: premise.vaults.clone(),
                    absent: premise.absent,
                    coverage: premise.coverage.clone(),
                    epistemic: premise.epistemic,
                }
            })
            .collect()
    }

    /// Remove all justifications for `fact` and return the reverse-dependent facts
    /// invalidated transitively in $O(\Delta)$ without scanning unrelated relations.
    pub fn invalidate_facts(
        &mut self,
        seed_facts: &[FactRef],
    ) -> std::collections::BTreeSet<FactRef> {
        let mut invalidated_facts = std::collections::BTreeSet::new();
        let mut queue = std::collections::VecDeque::with_capacity(seed_facts.len());
        for fact in seed_facts {
            if invalidated_facts.insert(fact.clone()) {
                queue.push_back(fact.clone());
            }
        }
        while let Some(current_fact) = queue.pop_front() {
            let dependent_ids: Vec<NodeId> = self
                .dependents
                .remove(&current_fact)
                .map(|set| set.into_iter().collect())
                .unwrap_or_default();
            for node_id in dependent_ids {
                if let Some(removed) = self.remove_node(node_id)
                    && invalidated_facts.insert(removed.head.clone())
                {
                    queue.push_back(removed.head);
                }
            }
        }
        invalidated_facts
    }

    /// Remove all justification nodes directly supporting `fact`.
    pub fn clear_fact(&mut self, fact: &FactRef) {
        let ids = self.node_ids_for(fact);
        for id in ids {
            let _ = self.remove_node(id);
        }
    }

    /// Project up to `max_supports` derivations for `fact` back into [`crate::Derivation`].
    ///
    /// Every fact premise carries the transitive canonical roots and sources
    /// folded over the justifications reachable from it.
    pub fn project_derivations(
        &self,
        fact: &FactRef,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &mneme_core::ScopeId,
        max_supports: u64,
    ) -> (Vec<crate::Derivation>, bool) {
        let Some(ids) = self.by_fact.get(fact) else {
            return (Vec::new(), false);
        };
        let mut out = Vec::with_capacity(ids.len());
        let mut emitted = 0_u64;
        let mut is_truncated = false;
        for id in ids {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if emitted >= max_supports {
                is_truncated = true;
                break;
            }
            if node.truncated {
                is_truncated = true;
            }
            out.push(self.resolved_derivation(node, revision, scope));
            emitted = emitted.saturating_add(1);
        }
        (out, is_truncated)
    }

    /// Unresolved projection; callers holding the build's facts resolve it there.
    pub(crate) fn project_derivations_bounded(
        &self,
        fact: &FactRef,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &mneme_core::ScopeId,
        max_supports: usize,
    ) -> (Vec<crate::Derivation>, bool) {
        let Some(ids) = self.by_fact.get(fact) else {
            return (Vec::new(), false);
        };
        let mut out = Vec::with_capacity(ids.len().min(max_supports));
        let mut is_truncated = false;
        for id in ids {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if out.len() >= max_supports {
                is_truncated = true;
                break;
            }
            if node.truncated {
                is_truncated = true;
            }
            out.push(node.to_derivation(revision, scope));
        }
        (out, is_truncated)
    }

    /// Extract ATMS subsumption-minimal canonical record environments supporting `fact`.
    ///
    /// One environment is every canonical record one justification rests on,
    /// transitively through the justifications of its premise facts.
    pub fn minimal_environments(
        &self,
        fact: &FactRef,
        max_envs: u64,
    ) -> Vec<std::collections::BTreeSet<mneme_core::RecordId>> {
        let mut candidates: Vec<std::collections::BTreeSet<mneme_core::RecordId>> = self
            .nodes_for(fact)
            .into_iter()
            .filter(|node| node.epistemic.is_active())
            .map(|node| self.node_environment(node))
            .collect();
        candidates
            .sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
        let mut minimal: Vec<std::collections::BTreeSet<mneme_core::RecordId>> =
            Vec::with_capacity(candidates.len());
        let mut emitted = 0_u64;
        for env in candidates {
            if emitted >= max_envs {
                break;
            }
            if minimal.iter().any(|existing| existing.is_subset(&env)) {
                continue;
            }
            minimal.push(env);
            emitted = emitted.saturating_add(1);
        }
        minimal
    }

    /// Transitive provenance one fact rests on, folded over the justifications
    /// reachable from it through premise edges.
    fn fact_closure(&self, fact: &FactRef) -> crate::lineage::Closure {
        let mut visited = std::collections::BTreeSet::new();
        let mut pending = vec![fact.clone()];
        let mut closure = crate::lineage::Closure::default();
        while let Some(current) = pending.pop() {
            if visited.contains(&current) {
                continue;
            }
            for node in self.nodes_for(&current) {
                pending.extend(edge_facts(node));
                closure.roots.extend(node_roots(node));
                closure.sources.extend(node_sources(node));
            }
            visited.insert(current);
        }
        closure
    }

    /// Every canonical record one justification rests on.
    fn node_environment(&self, node: &Node) -> std::collections::BTreeSet<mneme_core::RecordId> {
        let premise_roots = edge_facts(node).flat_map(|fact| self.fact_closure(&fact).roots);
        node_roots(node).chain(premise_roots).collect()
    }

    /// Project one node with every fact premise resolved transitively.
    fn resolved_derivation(
        &self,
        node: &Node,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &mneme_core::ScopeId,
    ) -> crate::Derivation {
        crate::lineage::derivation_with(node.to_derivation(revision, scope), |premise| {
            Some(self.fact_closure(&(premise.predicate.clone(), premise.terms.clone())))
        })
    }

    /// This graph with resolved transitive provenance copied into every stored
    /// fact premise.
    pub(crate) fn with_materialized_premises<'c, F>(self, closure_of: F) -> Self
    where
        F: Fn(&FactRef) -> Option<&'c crate::lineage::Closure>,
    {
        let nodes = self
            .nodes
            .into_iter()
            .map(|(id, node)| (id, materialized_node(node, &closure_of)))
            .collect();
        Hypergraph { nodes, ..self }
    }

    fn remove_node(&mut self, id: NodeId) -> Option<Node> {
        let node = self.nodes.remove(&id)?;
        self.stored_nodes = self.stored_nodes.saturating_sub(1);
        if let Some(set) = self.by_fact.get_mut(&node.head) {
            set.remove(&id);
            if set.is_empty() {
                self.by_fact.remove(&node.head);
            }
        }
        for edge in &node.premises {
            let dep_key = (edge.predicate.clone(), edge.terms.clone());
            if let Some(dep_set) = self.dependents.get_mut(&dep_key) {
                dep_set.remove(&id);
                if dep_set.is_empty() {
                    self.dependents.remove(&dep_key);
                }
            }
        }
        Some(node)
    }
}

/// `bytes` followed by `field`, framed by its length.
///
/// Every identity field is framed, so distinct justifications never share
/// identity bytes. Identities live only in memory, so the platform width of a
/// length never leaves the process.
fn framed(mut bytes: Vec<u8>, field: &[u8]) -> Vec<u8> {
    bytes.extend_from_slice(&field.len().to_le_bytes());
    bytes.extend_from_slice(field);
    bytes
}

/// `bytes` followed by a framed count and each value's canonical encoding.
fn framed_values(bytes: Vec<u8>, values: &[mneme_core::Value]) -> Vec<u8> {
    values.iter().fold(
        framed(bytes, &values.len().to_le_bytes()),
        |bytes, value| framed(bytes, &mneme_core::encode(value)),
    )
}

/// `bytes` followed by a presence flag and, when present, the framed field.
fn framed_optional(bytes: Vec<u8>, field: Option<&[u8]>) -> Vec<u8> {
    match field {
        Some(field) => framed(framed(bytes, &[1]), field),
        None => framed(bytes, &[0]),
    }
}

fn framed_premise(bytes: Vec<u8>, premise: &crate::Premise) -> Vec<u8> {
    let bytes = framed(bytes, premise.predicate.as_bytes());
    let bytes = framed_values(bytes, &premise.terms);
    let canonical = premise
        .canonical
        .as_ref()
        .map(|record| &record.as_bytes()[..]);
    let bytes = framed_optional(bytes, canonical);
    let bytes = framed_optional(bytes, premise.vault.as_ref().map(String::as_bytes));
    framed(bytes, &[u8::from(premise.absent)])
}

fn compute_node_id(
    head: &FactRef,
    rule_id: &str,
    premises: &[crate::Premise],
    vaults: &std::collections::BTreeSet<String>,
) -> NodeId {
    let bytes = framed(Vec::new(), b"justification-node-v2");
    let bytes = framed(bytes, head.0.as_bytes());
    let bytes = framed_values(bytes, &head.1);
    let bytes = framed(bytes, rule_id.as_bytes());
    let bytes = framed(bytes, &premises.len().to_le_bytes());
    let bytes = premises.iter().fold(bytes, framed_premise);
    let bytes = framed(bytes, &vaults.len().to_le_bytes());
    let bytes = vaults
        .iter()
        .fold(bytes, |bytes, vault| framed(bytes, vault.as_bytes()));
    NodeId(mneme_core::HashAlgorithm::Blake3.hash_bytes(&bytes))
}

/// Canonical records the premise edges themselves name.
fn edge_roots(premises: &[PremiseEdge]) -> std::collections::BTreeSet<mneme_core::RecordId> {
    premises
        .iter()
        .flat_map(|edge| edge.canonical_roots.iter().copied())
        .collect()
}

/// Premise facts one justification names; a canonical node's premise is its record.
fn edge_facts(node: &Node) -> impl Iterator<Item = FactRef> + '_ {
    let is_leaf = node.rule_id == crate::lineage::CANONICAL_RULE_ID;
    node.premises
        .iter()
        .filter(move |edge| !is_leaf && !edge.absent)
        .map(|edge| (edge.predicate.clone(), edge.terms.clone()))
}

/// Canonical records one justification and its present premises store.
fn node_roots(node: &Node) -> impl Iterator<Item = mneme_core::RecordId> + '_ {
    let edges = node.premises.iter().filter(|edge| !edge.absent);
    node.canonical_roots
        .iter()
        .copied()
        .chain(edges.flat_map(|edge| edge.canonical_roots.iter().copied()))
}

/// Source roots one justification and its present premises store.
fn node_sources(node: &Node) -> impl Iterator<Item = crate::SourceKey> + '_ {
    let edges = node.premises.iter().filter(|edge| !edge.absent);
    node.sources
        .iter()
        .copied()
        .chain(edges.flat_map(|edge| edge.sources.iter().copied()))
}

/// `edge` with one premise fact's resolved provenance added.
fn materialized_edge(edge: PremiseEdge, closure: &crate::lineage::Closure) -> PremiseEdge {
    PremiseEdge {
        canonical_roots: edge
            .canonical_roots
            .into_iter()
            .chain(closure.roots.iter().copied())
            .collect(),
        sources: edge
            .sources
            .into_iter()
            .chain(closure.sources.iter().copied())
            .collect(),
        ..edge
    }
}

/// `node` with every present fact premise carrying its resolved provenance.
fn materialized_node<'c, F>(node: Node, closure_of: &F) -> Node
where
    F: Fn(&FactRef) -> Option<&'c crate::lineage::Closure>,
{
    if node.rule_id == crate::lineage::CANONICAL_RULE_ID {
        return node;
    }
    let premises: Vec<PremiseEdge> = node
        .premises
        .into_iter()
        .map(|edge| {
            let fact = (edge.predicate.clone(), edge.terms.clone());
            match (!edge.absent).then(|| closure_of(&fact)).flatten() {
                Some(closure) => materialized_edge(edge, closure),
                None => edge,
            }
        })
        .collect();
    let edges = premises.iter().filter(|edge| !edge.absent);
    Node {
        canonical_roots: node
            .canonical_roots
            .into_iter()
            .chain(
                edges
                    .clone()
                    .flat_map(|edge| edge.canonical_roots.iter().copied()),
            )
            .collect(),
        sources: node
            .sources
            .into_iter()
            .chain(edges.flat_map(|edge| edge.sources.iter().copied()))
            .collect(),
        premises,
        ..node
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn content_addressed_dedup_invalidation_and_minimal_environments() {
        let mut graph = super::Hypergraph::default();
        let scope =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "dag").expect("scope");
        let rev = mneme_core::WorkspaceRevisionId::from_bytes([0x11; 16]);
        let r1 = mneme_core::RecordId::from_bytes([0x01; 16]);
        let r2 = mneme_core::RecordId::from_bytes([0x02; 16]);

        let base_a: super::FactRef = ("edge".to_owned(), vec![mneme_core::Value::integer(1)]);
        let base_b: super::FactRef = ("edge".to_owned(), vec![mneme_core::Value::integer(2)]);
        let derived: super::FactRef = ("reach".to_owned(), vec![mneme_core::Value::integer(1)]);

        let d_base_a = crate::Derivation {
            rule_id: "canonical".to_owned(),
            rule_version: "1".to_owned(),
            premises: vec![crate::Premise {
                predicate: "relation".to_owned(),
                terms: Vec::new(),
                canonical: Some(r1),
                canonical_roots: std::collections::BTreeSet::from([r1]),
                sources: std::collections::BTreeSet::new(),
                source_availability: None,
                vault: Some("primary".to_owned()),
                vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
                absent: false,
                coverage: None,
                epistemic: crate::EpistemicStatus::Accepted,
            }],
            sources: std::collections::BTreeSet::new(),
            vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
            temporal_parameters: Vec::new(),
            revision: rev,
            scope: scope.clone(),
            truncated: false,
            epistemic: crate::EpistemicStatus::Accepted,
        };
        let id_a = graph
            .intern_derivation(base_a.clone(), &d_base_a)
            .expect("intern a");
        let id_a_dup = graph
            .intern_derivation(base_a.clone(), &d_base_a)
            .expect("dedup a");
        assert_eq!(id_a, id_a_dup);
        assert_eq!(graph.node_count(), 1);

        // Two derivations for `derived`: minimal `{r1}` and subsumed `{r1, r2}`.
        let d_min = crate::Derivation {
            rule_id: "r_direct".to_owned(),
            rule_version: "1".to_owned(),
            premises: vec![crate::Premise {
                predicate: "edge".to_owned(),
                terms: vec![mneme_core::Value::integer(1)],
                canonical: Some(r1),
                canonical_roots: std::collections::BTreeSet::from([r1]),
                sources: std::collections::BTreeSet::new(),
                source_availability: None,
                vault: Some("primary".to_owned()),
                vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
                absent: false,
                coverage: None,
                epistemic: crate::EpistemicStatus::Accepted,
            }],
            sources: std::collections::BTreeSet::new(),
            vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
            temporal_parameters: Vec::new(),
            revision: rev,
            scope: scope.clone(),
            truncated: false,
            epistemic: crate::EpistemicStatus::Accepted,
        };
        let d_subsumed = crate::Derivation {
            rule_id: "r_two_hop".to_owned(),
            rule_version: "1".to_owned(),
            premises: vec![
                d_min.premises[0].clone(),
                crate::Premise {
                    predicate: "edge".to_owned(),
                    terms: vec![mneme_core::Value::integer(2)],
                    canonical: Some(r2),
                    canonical_roots: std::collections::BTreeSet::from([r2]),
                    sources: std::collections::BTreeSet::new(),
                    source_availability: None,
                    vault: Some("primary".to_owned()),
                    vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
                    absent: false,
                    coverage: None,
                    epistemic: crate::EpistemicStatus::Accepted,
                },
            ],
            sources: std::collections::BTreeSet::new(),
            vaults: std::collections::BTreeSet::from(["primary".to_owned()]),
            temporal_parameters: Vec::new(),
            revision: rev,
            scope: scope.clone(),
            truncated: false,
            epistemic: crate::EpistemicStatus::Accepted,
        };
        let _ = graph.intern_derivation(derived.clone(), &d_min);
        let _ = graph.intern_derivation(derived.clone(), &d_subsumed);

        let envs = graph.minimal_environments(&derived, 8);
        assert_eq!(envs, vec![std::collections::BTreeSet::from([r1])]);

        let (projected, truncated) = graph.project_derivations(&derived, rev, &scope, 8);
        assert_eq!(projected.len(), 2);
        assert!(!truncated);

        // Retracting base_b invalidates only `r_two_hop` (derived still keeps `r_direct`).
        let invalidated = graph.invalidate_facts(&[base_b]);
        assert!(invalidated.contains(&derived));
        assert_eq!(graph.nodes_for(&derived).len(), 1);
        assert_eq!(graph.nodes_for(&derived)[0].rule_id, "r_direct");

        // Retracting base_a invalidates `r_direct` too.
        let invalidated2 = graph.invalidate_facts(&[base_a]);
        assert!(invalidated2.contains(&derived));
        assert!(graph.nodes_for(&derived).is_empty());
    }
}

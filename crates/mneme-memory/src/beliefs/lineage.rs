//! Read-Set Lineage tracking and Effective Independent Sample Size (`N_eff`)
//! projection (Wave 16 Epistemic Cairn #1).
//!
//! Tracks causal read-sets across records and revisions so echo-chamber
//! paraphrase chains (`A -> B -> C` with distinct `RootIdentity` digests)
//! collapse to their independent causal roots instead of inflating belief.

/// Canonical payload field name for a record's causal read-set.
pub const READ_SET_FIELD: &str = "read-set";

/// Alternate underscore payload field name for a record's causal read-set.
pub const READ_SET_ALT_FIELD: &str = "read_set";

/// Hard bound on graph nodes visited during a single lineage traversal.
pub const MAX_LINEAGE_TRAVERSAL_NODES: u64 = 100_000;

/// Fallback denominator for rescaling rational evidence on `u128` overflow.
const FALLBACK_RESCALE_DENOM: u128 = 1_000_000_000;

/// Unit rational denominator for integer effective sample counts.
const UNIT_DENOM: u128 = 1;

/// Unit increment for counting records and observations.
const COUNT_ONE: u64 = 1;

/// An explicit causal read-set observation mapping a produced record (and
/// optional revision) to the records it read while being produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadSetObservation {
    pub producer_record: mneme_core::RecordId,
    pub producer_revision: Option<mneme_core::RevisionId>,
    pub read_set: Vec<mneme_core::RecordId>,
}

/// Bounded cycle-safe traversal result starting from one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageTraversal {
    /// All reachable causal ancestors, including the starting record itself.
    pub ancestors: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Maximal upstream roots (nodes with no further outgoing read-set edges).
    pub roots: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Whether a cycle was encountered during traversal.
    pub has_cycle: bool,
    /// Whether traversal stopped early due to [`MAX_LINEAGE_TRAVERSAL_NODES`].
    pub truncated: bool,
}

/// One collapsed causal dependency component sharing an upstream root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollapsedChain {
    /// Deterministic canonical root identity for this dependency component.
    pub root: mneme_core::RecordId,
    /// Sorted unique evidence record IDs collapsed into this component.
    pub members: Vec<mneme_core::RecordId>,
}

/// Exact fixed-point effective independent sample size after causal ancestor
/// collapse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSampleSize {
    pub raw_count: u64,
    pub independent_roots: u64,
    pub n_eff_num: u128,
    pub n_eff_denom: u128,
    pub collapsed_chains: Vec<CollapsedChain>,
}

/// One evidence item with its support/challenge polarity for lineage-adjusted
/// opinion projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineageEvidenceItem {
    pub record_id: mneme_core::RecordId,
    pub relation: crate::model::SupportRelation,
}

/// Directed causal read-set graph mapping produced records and revisions to
/// their recorded upstream `read_set`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadSetGraph {
    edges: std::collections::BTreeMap<mneme_core::RecordId, Vec<mneme_core::RecordId>>,
    revision_edges: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        Vec<mneme_core::RecordId>,
    >,
}

/// Type alias for [`ReadSetGraph`] matching the Wave 16 lineage specification.
pub type ReadSetLineage = ReadSetGraph;

impl ReadSetGraph {
    /// Construct an empty read-set lineage graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a read-set graph from explicit observations.
    pub fn from_observations(observations: &[ReadSetObservation]) -> Self {
        Self::new().with_observations(observations)
    }

    /// Merge explicit read-set observations into this graph.
    pub fn with_observations(mut self, observations: &[ReadSetObservation]) -> Self {
        for obs in observations {
            self.record_read_set(
                obs.producer_record,
                obs.producer_revision,
                obs.read_set.clone(),
            );
        }
        self
    }

    /// Extract a read-set graph from all readable envelopes in a pinned [`crate::beliefs::View`].
    ///
    /// Inspects explicit `read-set` / `read_set` payload properties as well as
    /// structural Mneme lineage edges (`DerivationView::premises`,
    /// `EvidenceView::source`, `EvidenceView::ancestry`, and `SourceView::derived_from`).
    pub fn from_view(view: &crate::beliefs::View) -> Self {
        let mut graph = Self::new();
        for envelope in view.all_envelopes() {
            let mut reads = extract_payload_read_set(envelope);
            match envelope.kind {
                mneme_core::RecordKind::SourceRevision => {
                    if let Ok(source) = crate::model::SourceView::parse(envelope.clone())
                        && let Some(parent) = source.derived_from
                    {
                        reads.push(parent.source());
                    }
                }
                mneme_core::RecordKind::Evidence => {
                    if let Ok(evidence) = crate::model::EvidenceView::parse(envelope.clone()) {
                        reads.push(evidence.source);
                        reads.extend(evidence.ancestry);
                    }
                }
                mneme_core::RecordKind::Derivation => {
                    if let Ok(deriv) = crate::model::DerivationView::parse(envelope.clone()) {
                        reads.extend(deriv.premises);
                    }
                }
                mneme_core::RecordKind::Assertion
                | mneme_core::RecordKind::Entity
                | mneme_core::RecordKind::Relation
                | mneme_core::RecordKind::Episode
                | mneme_core::RecordKind::Proposal
                | mneme_core::RecordKind::Decision
                | mneme_core::RecordKind::RetentionDirective
                | mneme_core::RecordKind::DocumentBinding
                | mneme_core::RecordKind::DocumentAnchor
                | mneme_core::RecordKind::Document
                | mneme_core::RecordKind::Comment
                | mneme_core::RecordKind::Checkpoint
                | mneme_core::RecordKind::RecognitionRun
                | mneme_core::RecordKind::RecognitionSegment
                | mneme_core::RecordKind::OracleVerdict => {}
            }
            if !reads.is_empty() {
                graph.record_read_set(envelope.record_id, Some(envelope.revision_id), reads);
            }
        }
        graph
    }

    /// Record a causal read-set for a produced record (and optional revision).
    pub fn record_read_set(
        &mut self,
        producer: mneme_core::RecordId,
        revision: Option<mneme_core::RevisionId>,
        read_set: Vec<mneme_core::RecordId>,
    ) {
        let deduped = dedup_record_ids(&read_set);
        let entry = self.edges.entry(producer).or_default();
        merge_sorted_unique(entry, &deduped);
        if let Some(rev) = revision {
            let rev_entry = self.revision_edges.entry((producer, rev)).or_default();
            merge_sorted_unique(rev_entry, &deduped);
        }
    }

    /// Direct upstream records read by `record`.
    pub fn direct_reads(&self, record: mneme_core::RecordId) -> &[mneme_core::RecordId] {
        match self.edges.get(&record) {
            Some(reads) => reads.as_slice(),
            None => &[],
        }
    }

    /// Direct upstream records read by an exact `(record, revision)` pair,
    /// falling back to record-level edges if no revision-specific entry exists.
    pub fn direct_reads_at(
        &self,
        record: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
    ) -> &[mneme_core::RecordId] {
        match self.revision_edges.get(&(record, revision)) {
            Some(reads) => reads.as_slice(),
            None => self.direct_reads(record),
        }
    }

    /// Cycle-safe bounded BFS traversal of causal ancestors starting from `start`.
    pub fn ancestors(&self, start: mneme_core::RecordId) -> LineageTraversal {
        let mut ancestors = std::collections::BTreeSet::new();
        let mut roots = std::collections::BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        let mut has_cycle = false;
        let mut truncated = false;

        ancestors.insert(start);
        queue.push_back(start);

        while let Some(current) = queue.pop_front() {
            let parents = self.direct_reads(current);
            if parents.is_empty() {
                roots.insert(current);
                continue;
            }
            for &parent in parents {
                if parent == current || ancestors.contains(&parent) {
                    has_cycle = true;
                    continue;
                }
                if (ancestors.len() as u64) >= MAX_LINEAGE_TRAVERSAL_NODES {
                    truncated = true;
                    break;
                }
                ancestors.insert(parent);
                queue.push_back(parent);
            }
            if truncated {
                break;
            }
        }

        if roots.is_empty()
            && let Some(&min_id) = ancestors.iter().next()
        {
            roots.insert(min_id);
        }

        LineageTraversal {
            ancestors,
            roots,
            has_cycle,
            truncated,
        }
    }
}

/// Extract `RecordId`s from a record envelope's `read-set` or `read_set`
/// payload field, supporting sequences or sets of references or record IDs.
fn extract_payload_read_set(envelope: &mneme_core::RecordEnvelope) -> Vec<mneme_core::RecordId> {
    let mut out = Vec::new();
    for field in [READ_SET_FIELD, READ_SET_ALT_FIELD] {
        let Some(value) = envelope.payload.get(field) else {
            continue;
        };
        if let Some(items) = value.as_sequence() {
            for item in items {
                if let Some(id) = parse_record_id_from_value(item, field) {
                    out.push(id);
                }
            }
        } else if let Some(items) = value.as_set() {
            for item in items {
                if let Some(id) = parse_record_id_from_value(item, field) {
                    out.push(id);
                }
            }
        }
    }
    out
}

fn parse_record_id_from_value(
    value: &mneme_core::Value,
    field: &'static str,
) -> Option<mneme_core::RecordId> {
    let path = mneme_core::Path::root().field(field);
    if let Ok(reference) = mneme_core::Reference::from_value(value, &path)
        && let Some(target) = reference.target()
    {
        return Some(target);
    }
    mneme_core::RecordId::from_value(value, &path).ok()
}

fn dedup_record_ids(ids: &[mneme_core::RecordId]) -> Vec<mneme_core::RecordId> {
    let mut set = std::collections::BTreeSet::new();
    for &id in ids {
        set.insert(id);
    }
    set.into_iter().collect()
}

fn merge_sorted_unique(target: &mut Vec<mneme_core::RecordId>, incoming: &[mneme_core::RecordId]) {
    let mut set = std::collections::BTreeSet::new();
    for &id in target.iter() {
        set.insert(id);
    }
    for &id in incoming {
        set.insert(id);
    }
    *target = set.into_iter().collect();
}

struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    fn new(len: usize) -> Self {
        let mut parent = Vec::with_capacity(len);
        let mut idx = 0_usize;
        while idx < len {
            parent.push(idx);
            idx = idx.saturating_add(1);
        }
        Self { parent }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while let Some(&p) = self.parent.get(x) {
            if p == x {
                break;
            }
            if let Some(&gp) = self.parent.get(p) {
                if let Some(slot) = self.parent.get_mut(x) {
                    *slot = gp;
                }
                x = gp;
            } else {
                x = p;
            }
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            let (keep, merge) = if ra < rb { (ra, rb) } else { (rb, ra) };
            if let Some(slot) = self.parent.get_mut(merge) {
                *slot = keep;
            }
        }
    }
}

/// Partition unique record IDs into causal dependency components using
/// `ReadSetGraph`. Any two items sharing at least one causal ancestor (including
/// direct chains `A -> B -> C` and diamond ancestors) collapse into the same
/// component.
pub(crate) fn collapse_dependency_components(
    graph: &ReadSetGraph,
    items: &[mneme_core::RecordId],
) -> Vec<CollapsedChain> {
    let unique = dedup_record_ids(items);
    let len = unique.len();
    if len == 0 {
        return Vec::new();
    }

    let mut traversals = Vec::with_capacity(len);
    for &id in &unique {
        traversals.push(graph.ancestors(id));
    }

    let mut dsu = DisjointSet::new(len);
    let mut ancestor_owner: std::collections::BTreeMap<mneme_core::RecordId, usize> =
        std::collections::BTreeMap::new();
    for (idx, trav) in traversals.iter().enumerate() {
        for &anc in &trav.ancestors {
            if let Some(&prev_idx) = ancestor_owner.get(&anc) {
                dsu.union(prev_idx, idx);
            } else {
                ancestor_owner.insert(anc, idx);
            }
        }
    }

    let mut groups: std::collections::BTreeMap<usize, Vec<usize>> =
        std::collections::BTreeMap::new();
    for idx in 0..len {
        let rep = dsu.find(idx);
        groups.entry(rep).or_default().push(idx);
    }

    let mut chains = Vec::with_capacity(groups.len());
    for indices in groups.into_values() {
        let mut members = Vec::with_capacity(indices.len());
        let mut candidate_roots = std::collections::BTreeSet::new();
        for idx in indices {
            if let Some(&id) = unique.get(idx) {
                members.push(id);
            }
            if let Some(trav) = traversals.get(idx) {
                for &r in &trav.roots {
                    candidate_roots.insert(r);
                }
            }
        }
        members.sort();
        let canonical_root = candidate_roots
            .iter()
            .next()
            .copied()
            .or_else(|| members.first().copied());
        if let Some(root) = canonical_root {
            chains.push(CollapsedChain { root, members });
        }
    }
    chains.sort_by_key(|chain| chain.root);
    chains
}

/// Compute exact fixed-point effective independent sample size (`N_eff`) over
/// a set of evidence record IDs.
pub fn compute_effective_sample_size(
    graph: &ReadSetGraph,
    items: &[mneme_core::RecordId],
) -> EffectiveSampleSize {
    let unique = dedup_record_ids(items);
    let raw_count = unique.len() as u64;
    let collapsed_chains = collapse_dependency_components(graph, &unique);
    let independent_roots = collapsed_chains.len() as u64;
    EffectiveSampleSize {
        raw_count,
        independent_roots,
        n_eff_num: independent_roots as u128,
        n_eff_denom: UNIT_DENOM,
        collapsed_chains,
    }
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let rem = match a.checked_rem(b) {
            Some(r) => r,
            None => 0,
        };
        a = b;
        b = rem;
    }
    a
}

pub(crate) fn reduce_kernel_evidence(
    ev: mneme_kernel::opinion::Evidence,
) -> mneme_kernel::opinion::Evidence {
    let divisor = gcd_u128(ev.r, gcd_u128(ev.s, ev.w));
    if divisor > UNIT_DENOM {
        mneme_kernel::opinion::Evidence {
            r: ev.r.checked_div(divisor).unwrap_or(ev.r),
            s: ev.s.checked_div(divisor).unwrap_or(ev.s),
            w: ev.w.checked_div(divisor).unwrap_or(ev.w),
            base_rate: ev.base_rate,
        }
    } else {
        ev
    }
}

pub(crate) fn rescale_kernel_evidence(
    ev: mneme_kernel::opinion::Evidence,
) -> mneme_kernel::opinion::Evidence {
    if ev.w <= FALLBACK_RESCALE_DENOM {
        return ev;
    }
    let scale =
        ev.w.checked_div(FALLBACK_RESCALE_DENOM)
            .unwrap_or(UNIT_DENOM);
    if scale <= UNIT_DENOM {
        return ev;
    }
    let new_w =
        ev.w.checked_div(scale)
            .unwrap_or(mneme_kernel::opinion::PRIOR_WEIGHT)
            .max(mneme_kernel::opinion::PRIOR_WEIGHT);
    mneme_kernel::opinion::Evidence {
        r: ev.r.checked_div(scale).unwrap_or(ev.r),
        s: ev.s.checked_div(scale).unwrap_or(ev.s),
        w: new_w,
        base_rate: ev.base_rate,
    }
}

pub(crate) fn safe_cumulative_fuse(
    left: mneme_kernel::opinion::Evidence,
    right: mneme_kernel::opinion::Evidence,
) -> mneme_kernel::opinion::Evidence {
    match mneme_kernel::opinion::cumulative_fuse(&left, &right) {
        Some(fused) => reduce_kernel_evidence(fused),
        None => {
            let l_scaled = rescale_kernel_evidence(left);
            let r_scaled = rescale_kernel_evidence(right);
            mneme_kernel::opinion::cumulative_fuse(&l_scaled, &r_scaled)
                .map(reduce_kernel_evidence)
                .unwrap_or(l_scaled)
        }
    }
}

/// Project a Subjective Logic [`crate::beliefs::aspic::Opinion`] whose `(r, s)`
/// evidence counts use collapsed independent lineage weight (`N_eff`).
///
/// Echo-chamber paraphrase chains (`A -> B -> C` even with distinct
/// `RootIdentity` digests) collapse into one averaging cluster (`N_eff = 1`)
/// and never inflate belief.
pub fn project_lineage_adjusted_opinion(
    graph: &ReadSetGraph,
    items: &[LineageEvidenceItem],
    base_rate: u64,
) -> (crate::beliefs::aspic::Opinion, EffectiveSampleSize) {
    let ids: Vec<mneme_core::RecordId> = items.iter().map(|item| item.record_id).collect();
    let eff = compute_effective_sample_size(graph, &ids);

    let mut polarity_by_id: std::collections::BTreeMap<mneme_core::RecordId, (u64, u64)> =
        std::collections::BTreeMap::new();
    for item in items {
        let counts = polarity_by_id.entry(item.record_id).or_insert((0, 0));
        match item.relation {
            crate::model::SupportRelation::Supports => {
                counts.0 = counts.0.saturating_add(COUNT_ONE);
            }
            crate::model::SupportRelation::Challenges => {
                counts.1 = counts.1.saturating_add(COUNT_ONE);
            }
        }
    }

    let mut acc = mneme_kernel::opinion::vacuous(base_rate);
    for chain in &eff.collapsed_chains {
        let mut supports: u64 = 0;
        let mut challenges: u64 = 0;
        for member in &chain.members {
            if let Some(&(s_cnt, c_cnt)) = polarity_by_id.get(member) {
                supports = supports.saturating_add(s_cnt);
                challenges = challenges.saturating_add(c_cnt);
            }
        }
        let cluster = reduce_kernel_evidence(mneme_kernel::opinion::averaging_cluster(
            supports, challenges, base_rate,
        ));
        acc = safe_cumulative_fuse(acc, cluster);
    }

    (crate::beliefs::aspic::Opinion::from_evidence(acc), eff)
}

/// Convenience helper computing lineage-adjusted opinion for an assertion
/// directly from a pinned [`crate::beliefs::View`] plus optional extra
/// [`ReadSetObservation`]s.
pub fn project_assertion_lineage_opinion(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
    extra_observations: &[ReadSetObservation],
) -> crate::failure::Result<(crate::beliefs::aspic::Opinion, EffectiveSampleSize)> {
    let graph = ReadSetGraph::from_view(view).with_observations(extra_observations);
    let base = &assertion.record.scope;
    let mut items = Vec::new();
    let mut seen = std::collections::BTreeSet::new();

    for evidence_id in &assertion.evidence {
        if !seen.insert(*evidence_id) {
            continue;
        }
        if let Ok(evidence) = view.evidence(*evidence_id)
            && evidence.assertion == assertion.record.record_id
            && view.content_readable_in(&evidence.record.scope, base)
            && view.suppression_for(&evidence.record).is_none()
        {
            items.push(LineageEvidenceItem {
                record_id: evidence.record.record_id,
                relation: evidence.relation,
            });
        }
    }
    for envelope in view.all_envelopes() {
        if envelope.kind != mneme_core::RecordKind::Evidence || !seen.insert(envelope.record_id) {
            continue;
        }
        if let Ok(evidence) = crate::model::EvidenceView::parse(envelope.clone())
            && evidence.assertion == assertion.record.record_id
            && matches!(evidence.relation, crate::model::SupportRelation::Challenges)
            && view.content_readable_in(&evidence.record.scope, base)
            && view.suppression_for(&evidence.record).is_none()
        {
            items.push(LineageEvidenceItem {
                record_id: evidence.record.record_id,
                relation: evidence.relation,
            });
        }
    }

    Ok(project_lineage_adjusted_opinion(
        &graph,
        &items,
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    ))
}

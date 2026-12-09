//! Epistemic e-graph entity equivalence classes and canonical corroboration-root
//! clustering shared by `Mode::GraphPpr` and hydrated entity-seeded expansion.
//!
//! Strictly enforces `AliasEquivalencePolicy::ExplicitOnly`: only visible,
//! accepted, decision-backed, currently based, non-suppressed, non-withdrawn
//! `same_entity` assertions and accepted `same_entity` relations bridge entities.
//! Cross-scope records, cross-scope targets, forgotten/suppressed records,
//! proposed/disputed/rejected/retracted/superseded records, and `alias_of`
//! proposals are filtered BEFORE union-find so they never bridge entities or
//! leak via degrees.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Canonical corroboration-root cluster key for anti-inflation grouping.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RootClusterKey {
    /// Sorted unique canonical `(source_id, source_rev)` roots.
    Roots(Vec<(mneme_core::RecordId, mneme_core::RevisionId)>),
    /// Rootless fallback keyed by exact document identity.
    Document(String),
}

impl RootClusterKey {
    /// Number of distinct independent corroboration roots backing this key.
    pub(crate) fn independent_root_count(&self) -> usize {
        match self {
            RootClusterKey::Roots(roots) => roots.len(),
            RootClusterKey::Document(_) => 0,
        }
    }
}

/// Deterministic canonical-`RecordId`-ordered entity equivalence components.
pub(crate) struct EntityEquivalences {
    components: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    entity_root: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId>,
}

impl EntityEquivalences {
    /// All equivalence components keyed by canonical (minimum) `RecordId`.
    pub(crate) fn components(
        &self,
    ) -> impl Iterator<
        Item = (
            &mneme_core::RecordId,
            &std::collections::BTreeSet<mneme_core::RecordId>,
        ),
    > {
        self.components.iter()
    }

    /// Canonical component root for `entity`, if `entity` is eligible.
    pub(crate) fn root_of(&self, entity: mneme_core::RecordId) -> Option<mneme_core::RecordId> {
        self.entity_root.get(&entity).copied()
    }

    /// All visible equivalent entities belonging to component `root`.
    pub(crate) fn component(
        &self,
        root: mneme_core::RecordId,
    ) -> Option<&std::collections::BTreeSet<mneme_core::RecordId>> {
        self.components.get(&root)
    }
}

struct UnionFind {
    parent: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId>,
}

impl UnionFind {
    fn new(entities: &std::collections::BTreeSet<mneme_core::RecordId>) -> Self {
        let parent = entities.iter().map(|&id| (id, id)).collect();
        UnionFind { parent }
    }

    fn find(&mut self, id: mneme_core::RecordId) -> mneme_core::RecordId {
        let mut current = id;
        while let Some(&next) = self.parent.get(&current) {
            if next == current {
                break;
            }
            current = next;
        }
        let root = current;
        let mut cursor = id;
        while let Some(&next) = self.parent.get(&cursor) {
            if next == root {
                break;
            }
            self.parent.insert(cursor, root);
            cursor = next;
        }
        root
    }

    fn union(&mut self, left: mneme_core::RecordId, right: mneme_core::RecordId) {
        let left_root = self.find(left);
        let right_root = self.find(right);
        if left_root == right_root {
            return;
        }
        // Always attach the larger `RecordId` under the smaller canonical `RecordId`.
        if left_root < right_root {
            self.parent.insert(right_root, left_root);
        } else {
            self.parent.insert(left_root, right_root);
        }
    }

    fn finish(mut self) -> EntityEquivalences {
        let keys: Vec<mneme_core::RecordId> = self.parent.keys().copied().collect();
        let mut components: std::collections::BTreeMap<
            mneme_core::RecordId,
            std::collections::BTreeSet<mneme_core::RecordId>,
        > = std::collections::BTreeMap::new();
        let mut entity_root: std::collections::BTreeMap<
            mneme_core::RecordId,
            mneme_core::RecordId,
        > = std::collections::BTreeMap::new();
        for entity in keys {
            let root = self.find(entity);
            entity_root.insert(entity, root);
            components.entry(root).or_default().insert(entity);
        }
        EntityEquivalences {
            components,
            entity_root,
        }
    }
}

/// Collect all visible, non-suppressed, non-withdrawn, accepted entity IDs from `view`.
pub(crate) fn collect_eligible_entity_ids(
    view: &mneme_memory::View,
    request: &crate::model::Request,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<std::collections::BTreeSet<mneme_core::RecordId>> {
    let mut entities = std::collections::BTreeSet::new();
    for record in &view.snapshot().records {
        if record.kind != mneme_core::RecordKind::Entity {
            continue;
        }
        budget.charge(1)?;
        if !is_record_visible(request, &record.scope) {
            continue;
        }
        if view.suppression_for(record).is_some() || view.is_withdrawn(record.record_id) {
            continue;
        }
        if !is_record_accepted(record) {
            continue;
        }
        entities.insert(record.record_id);
    }
    Ok(entities)
}

/// Build deterministic entity equivalence classes strictly from accepted visible
/// `same_entity` assertions and `same_entity` relations (`ExplicitOnly`).
pub(crate) fn build_entity_equivalences(
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    temporal_constraint: Option<&crate::temporal::TemporalConstraint>,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<EntityEquivalences> {
    let mut uf = UnionFind::new(eligible_entities);
    for record in &view.snapshot().records {
        match record.kind {
            mneme_core::RecordKind::Assertion => {
                budget.charge(1)?;
                if let Some((left, right)) = accepted_same_entity_assertion(
                    record,
                    eligible_entities,
                    view,
                    request,
                    temporal_constraint,
                ) {
                    uf.union(left, right);
                }
            }
            mneme_core::RecordKind::Relation => {
                budget.charge(1)?;
                if let Some((left, right)) = accepted_same_entity_relation(
                    record,
                    eligible_entities,
                    view,
                    request,
                    temporal_constraint,
                ) {
                    uf.union(left, right);
                }
            }
            _ => {}
        }
    }
    Ok(uf.finish())
}

fn accepted_same_entity_assertion(
    record: &mneme_core::RecordEnvelope,
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    temporal_constraint: Option<&crate::temporal::TemporalConstraint>,
) -> Option<(mneme_core::RecordId, mneme_core::RecordId)> {
    if !is_record_visible(request, &record.scope) {
        return None;
    }
    if view.suppression_for(record).is_some() || view.is_withdrawn(record.record_id) {
        return None;
    }
    if !is_record_accepted(record) {
        return None;
    }
    let assertion = mneme_memory::AssertionView::parse(record.clone()).ok()?;
    if assertion.predicate != mneme_datalog::SAME_ENTITY_PREDICATE {
        return None;
    }
    if assertion.lifecycle != mneme_core::Lifecycle::Accepted
        || assertion.stance != mneme_memory::Stance::Affirm
    {
        return None;
    }
    if !view.accepted_decision(&assertion).unwrap_or(false)
        || !view.assertion_has_current_basis(&assertion)
    {
        return None;
    }
    if request.temporal == crate::model::TemporalMode::Current
        && !valid_time_contains(assertion.valid_time, request.at)
    {
        return None;
    }
    if let Some(constraint) = temporal_constraint
        && !assertion_matches_constraint(assertion.valid_time, record.recorded.at(), constraint)
    {
        return None;
    }
    let subject = assertion.subject;
    let object = same_entity_value_target(&assertion.value)?;
    if subject == object
        || !eligible_entities.contains(&subject)
        || !eligible_entities.contains(&object)
    {
        return None;
    }
    Some((subject, object))
}

fn accepted_same_entity_relation(
    record: &mneme_core::RecordEnvelope,
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    temporal_constraint: Option<&crate::temporal::TemporalConstraint>,
) -> Option<(mneme_core::RecordId, mneme_core::RecordId)> {
    if !is_record_visible(request, &record.scope) {
        return None;
    }
    if view.suppression_for(record).is_some() || view.is_withdrawn(record.record_id) {
        return None;
    }
    if !is_record_accepted(record) {
        return None;
    }
    if status_text(record.payload.get("relation-type"))
        != Some(mneme_datalog::SAME_ENTITY_PREDICATE)
    {
        return None;
    }
    if let Some(constraint) = temporal_constraint
        && !relation_matches_recorded_constraint(record.recorded.at(), constraint)
    {
        return None;
    }
    let from_id = reference_target(record, "from")?;
    let to_id = reference_target(record, "to")?;
    if from_id == to_id
        || !eligible_entities.contains(&from_id)
        || !eligible_entities.contains(&to_id)
    {
        return None;
    }
    Some((from_id, to_id))
}

/// Whether `record_id` is suppressed (`Forgotten` / `Pruned` / `Withdrawn`),
/// withdrawn, or absent from `view` (fail-closed).
pub(crate) fn is_record_suppressed_or_withdrawn(
    view: &mneme_memory::View,
    record_id: mneme_core::RecordId,
) -> bool {
    if view.is_withdrawn(record_id) {
        return true;
    }
    match view.record(record_id) {
        Ok(record) => view.suppression_for(record).is_some(),
        Err(_) => true,
    }
}

/// Resolve canonical corroboration roots for one supporting evidence citation,
/// failing closed whenever evidence, source, or any ancestor is suppressed,
/// withdrawn, cyclic, or unresolvable.
pub(crate) fn resolve_evidence_roots(
    view: &mneme_memory::View,
    evidence: &crate::model::Evidence,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<
    Option<std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>>,
> {
    budget.charge(1)?;
    if evidence.relation != mneme_memory::SupportRelation::Supports {
        return Ok(None);
    }
    if evidence.withdrawn
        || is_record_suppressed_or_withdrawn(view, evidence.evidence)
        || is_record_suppressed_or_withdrawn(view, evidence.source)
    {
        return Ok(None);
    }
    let Some(source_rev) = evidence.source_revision else {
        return Ok(None);
    };
    let pin = mneme_core::SourcePin::new(evidence.source, source_rev);
    let Ok(resolved) = view.source_roots(pin) else {
        return Ok(None);
    };
    let mut roots = std::collections::BTreeSet::new();
    for (root_id, root_rev) in resolved {
        if is_record_suppressed_or_withdrawn(view, root_id) {
            return Ok(None);
        }
        roots.insert((root_id, root_rev));
    }
    if roots.is_empty() {
        Ok(None)
    } else {
        Ok(Some(roots))
    }
}

/// Resolve the canonical corroboration-root cluster key for one indexed document,
/// charging `WorkBudget` for every `source_roots` walk and failing closed when
/// ancestry cannot be resolved.
pub(crate) fn canonical_corroboration_key(
    document: &crate::model::IndexedDocument,
    view: &mneme_memory::View,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<RootClusterKey> {
    if document.kind == crate::model::ContentKind::Claim {
        let mut roots = std::collections::BTreeSet::new();
        for evidence in &document.evidence {
            if let Some(resolved) = resolve_evidence_roots(view, evidence, budget)? {
                roots.extend(resolved);
            }
        }
        if !roots.is_empty() {
            return Ok(RootClusterKey::Roots(roots.into_iter().collect()));
        }
        return Ok(RootClusterKey::Document(document.id.clone()));
    }
    if document.kind == crate::model::ContentKind::SourceExcerpt {
        if !document.ancestry_roots.is_empty() {
            let mut roots = Vec::with_capacity(document.ancestry_roots.len());
            for &(root_id, root_rev) in &document.ancestry_roots {
                if is_record_suppressed_or_withdrawn(view, root_id) {
                    return Ok(RootClusterKey::Document(document.id.clone()));
                }
                roots.push((root_id, root_rev));
            }
            return Ok(RootClusterKey::Roots(roots));
        }
        if let (Some(source_id), Some(source_rev)) = (document.source, document.source_revision) {
            budget.charge(1)?;
            if !is_record_suppressed_or_withdrawn(view, source_id)
                && let Ok(resolved) =
                    view.source_roots(mneme_core::SourcePin::new(source_id, source_rev))
                && !resolved.is_empty()
                && resolved
                    .iter()
                    .all(|&(root_id, _)| !is_record_suppressed_or_withdrawn(view, root_id))
            {
                return Ok(RootClusterKey::Roots(resolved.into_iter().collect()));
            }
        }
        return Ok(RootClusterKey::Document(document.id.clone()));
    }
    if !document.ancestry_roots.is_empty()
        && document
            .ancestry_roots
            .iter()
            .all(|&(root_id, _)| !is_record_suppressed_or_withdrawn(view, root_id))
    {
        Ok(RootClusterKey::Roots(
            document.ancestry_roots.iter().copied().collect(),
        ))
    } else {
        Ok(RootClusterKey::Document(document.id.clone()))
    }
}

/// Apply corroboration-root anti-inflation attenuation (`score / (1 + cluster_rank)`)
/// using caller-supplied precomputed cluster keys (zero redundant `source_roots` walks).
pub(crate) fn attenuate_with_keys(
    mut entries: Vec<(String, f64)>,
    keys: &std::collections::BTreeMap<String, RootClusterKey>,
) -> Vec<(String, f64)> {
    // Sort raw candidates first so the top representative of each corroboration
    // cluster keeps full score (`cluster_rank == 0`).
    entries.sort_by(|left, right| {
        let left_roots = keys
            .get(&left.0)
            .map_or(0, RootClusterKey::independent_root_count);
        let right_roots = keys
            .get(&right.0)
            .map_or(0, RootClusterKey::independent_root_count);
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| right_roots.cmp(&left_roots))
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut cluster_counts: std::collections::BTreeMap<RootClusterKey, usize> =
        std::collections::BTreeMap::new();
    let mut attenuated: Vec<(String, f64, usize)> = Vec::with_capacity(entries.len());
    for (doc_id, raw_score) in entries {
        let key = keys
            .get(&doc_id)
            .cloned()
            .unwrap_or_else(|| RootClusterKey::Document(doc_id.clone()));
        let root_count = key.independent_root_count();
        let rank_slot = cluster_counts.entry(key).or_insert(0);
        let cluster_rank = *rank_slot;
        *rank_slot = rank_slot.saturating_add(1);
        let boost = independent_corroboration_multiplier(root_count);
        let score = (raw_score * boost) / (1.0 + (cluster_rank as f64));
        attenuated.push((doc_id, score, root_count));
    }
    attenuated.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| left.0.cmp(&right.0))
    });
    attenuated
        .into_iter()
        .map(|(doc_id, score, _)| (doc_id, score))
        .collect()
}

/// Resolve canonical corroboration keys (charging `WorkBudget`) and apply
/// corroboration-root anti-inflation attenuation.
pub(crate) fn attenuate_by_corroboration_cluster(
    entries: Vec<(String, f64)>,
    index: &crate::model::CachedIndex,
    view: &mneme_memory::View,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<Vec<(String, f64)>> {
    let mut keys: std::collections::BTreeMap<String, RootClusterKey> =
        std::collections::BTreeMap::new();
    for (doc_id, _) in &entries {
        budget.charge(1)?;
        if let Some(document) = index.document(doc_id) {
            keys.insert(
                doc_id.clone(),
                canonical_corroboration_key(document, view, budget)?,
            );
        } else {
            keys.insert(doc_id.clone(), RootClusterKey::Document(doc_id.clone()));
        }
    }
    Ok(attenuate_with_keys(entries, &keys))
}

/// Bounded sublinear lift for genuinely independent corroboration roots (`root_count >= 2`).
///
/// Strictly `1.0` for `root_count <= 1` (so single-root items and repeated derivations of
/// one root never receive inflation) and strictly bounded below `1.05` so hop-distance
/// monotonicity (`1 / (1 + d)`) is preserved for every finite `root_count` within `MAX_HOPS`.
fn independent_corroboration_multiplier(root_count: usize) -> f64 {
    if root_count <= 1 {
        return 1.0;
    }
    let ln_roots = (root_count as f64).ln();
    1.0 + 0.05 * (ln_roots / (1.0 + ln_roots))
}

pub(crate) fn is_record_visible(
    request: &crate::model::Request,
    scope: &mneme_core::ScopeId,
) -> bool {
    mneme_kernel::isolation::record_visible(&mneme_kernel::isolation::VisibilityFacts {
        same_scope: scope == &request.scope,
        record_class: scope.class().to_kernel(),
        include_hypothetical: request.include_hypothetical,
        record_scope_authorized: request.access.allows(scope),
    })
}

pub(crate) fn is_claim_eligible(document: &crate::model::IndexedDocument) -> bool {
    match &document.claim_status {
        None => true,
        Some(status) => !matches!(
            status.lifecycle.as_str(),
            "proposed" | "rejected" | "retracted" | "superseded"
        ),
    }
}

/// Strictly accept records whose explicit `lifecycle`, `status`, or
/// `properties.status` field (when present) equals `"accepted"`.
///
/// Rejects `"proposed"`, `"disputed"`, `"rejected"`, `"retracted"`,
/// `"superseded"`, and any unrecognized status value fail-closed.
pub(crate) fn is_record_accepted(record: &mneme_core::RecordEnvelope) -> bool {
    if let Some(lifecycle) = record.payload.get("lifecycle")
        && status_text(Some(lifecycle)) != Some("accepted")
    {
        return false;
    }
    if let Some(status) = record.payload.get("status")
        && status_text(Some(status)) != Some("accepted")
    {
        return false;
    }
    if let Some(properties) = record
        .payload
        .get("properties")
        .and_then(mneme_core::Value::as_dictionary)
    {
        let prop_status = properties
            .get(&mneme_core::Value::symbol("status"))
            .or_else(|| properties.get(&mneme_core::Value::string("status")));
        if prop_status.is_some() && status_text(prop_status) != Some("accepted") {
            return false;
        }
    }
    true
}

pub(crate) fn status_text(value: Option<&mneme_core::Value>) -> Option<&str> {
    value.and_then(|item| {
        item.as_symbol()
            .map(mneme_core::Symbol::as_str)
            .or_else(|| item.as_string())
    })
}

pub(crate) fn reference_target(
    record: &mneme_core::RecordEnvelope,
    field: &str,
) -> Option<mneme_core::RecordId> {
    let value = record.payload.get(field)?;
    let reference = mneme_core::Reference::from_value(value, &mneme_core::Path::root()).ok()?;
    reference.target()
}

pub(crate) fn same_entity_value_target(value: &mneme_core::Value) -> Option<mneme_core::RecordId> {
    let root = mneme_core::Path::root();
    if let Ok(record_id) = mneme_core::RecordId::from_value(value, &root) {
        return Some(record_id);
    }
    mneme_core::Reference::from_value(value, &root)
        .ok()
        .and_then(|reference| reference.target())
}

fn valid_time_to_kernel(valid_time: mneme_core::ValidTime) -> mneme_kernel::temporal::Validity {
    match valid_time {
        mneme_core::ValidTime::Unknown => mneme_kernel::temporal::Validity::Unknown,
        mneme_core::ValidTime::Bounded { start, end } => {
            match mneme_kernel::temporal::from_legacy_bounds(
                start.map(mneme_core::Timestamp::nanos),
                end.map(mneme_core::Timestamp::nanos),
            ) {
                Some(period) => mneme_kernel::temporal::Validity::Known(period),
                None => mneme_kernel::temporal::Validity::Unknown,
            }
        }
    }
}

fn valid_time_contains(valid_time: mneme_core::ValidTime, at: mneme_core::Timestamp) -> bool {
    mneme_kernel::temporal::validity_contains(
        valid_time_to_kernel(valid_time),
        i128::from(at.nanos()),
    )
}

fn valid_time_overlaps(
    valid_time: mneme_core::ValidTime,
    start: mneme_core::Timestamp,
    end: mneme_core::Timestamp,
) -> bool {
    let mneme_core::ValidTime::Bounded {
        start: v_start,
        end: v_end,
    } = valid_time
    else {
        return false;
    };
    let low = v_start.map_or(i64::MIN, mneme_core::Timestamp::nanos);
    let high = v_end.map_or(i64::MAX, mneme_core::Timestamp::nanos);
    low <= high && low <= end.nanos() && high >= start.nanos()
}

fn assertion_matches_constraint(
    valid_time: mneme_core::ValidTime,
    recorded_at: mneme_core::Timestamp,
    constraint: &crate::temporal::TemporalConstraint,
) -> bool {
    match *constraint {
        crate::temporal::TemporalConstraint::ValidAt { at } => valid_time_contains(valid_time, at),
        crate::temporal::TemporalConstraint::ValidBetween { start, end } => {
            valid_time_overlaps(valid_time, start, end)
        }
        crate::temporal::TemporalConstraint::RecordedBetween { start, end } => {
            recorded_at >= start && recorded_at <= end
        }
        crate::temporal::TemporalConstraint::Bitemporal { valid, recorded } => {
            let valid_ok = match valid {
                Some((start, end)) => valid_time_overlaps(valid_time, start, end),
                None => true,
            };
            let recorded_ok = match recorded {
                Some((start, end)) => recorded_at >= start && recorded_at <= end,
                None => true,
            };
            valid_ok && recorded_ok
        }
    }
}

fn relation_matches_recorded_constraint(
    recorded_at: mneme_core::Timestamp,
    constraint: &crate::temporal::TemporalConstraint,
) -> bool {
    match *constraint {
        crate::temporal::TemporalConstraint::RecordedBetween { start, end } => {
            recorded_at >= start && recorded_at <= end
        }
        crate::temporal::TemporalConstraint::Bitemporal {
            recorded: Some((start, end)),
            ..
        } => recorded_at >= start && recorded_at <= end,
        crate::temporal::TemporalConstraint::ValidAt { .. }
        | crate::temporal::TemporalConstraint::ValidBetween { .. }
        | crate::temporal::TemporalConstraint::Bitemporal { recorded: None, .. } => true,
    }
}

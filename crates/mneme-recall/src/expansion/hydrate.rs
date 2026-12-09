//! Hydration of bounded entity-seeded Datalog expansion rows into ranked,
//! citable `Claim` and pinned `SourceExcerpt` candidates.
//!
//! Enforces scope visibility, `is_claim_eligible`, temporal pushdown
//! (`query_plan.allowed_docs`), accepted-only `same_entity` equivalence
//! expansion, corroboration-root anti-inflation clustering, and `WorkBudget`
//! charging at the release barrier.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Inputs for hydrating structured Datalog expansion rows into citable candidates.
pub(crate) struct HydrateInputs<'a> {
    pub index: &'a crate::model::CachedIndex,
    pub view: &'a mneme_memory::View,
    pub request: &'a crate::model::Request,
    pub query_plan: &'a crate::engine::QueryPlanContext<'a>,
    pub rows: &'a mneme_datalog::QueryResult,
    pub nearest_rows: Option<&'a mneme_datalog::QueryResult>,
    pub budget: &'a mut crate::engine::WorkBudget,
}

/// Hydrate reached entities and assertions from bounded Datalog expansion into
/// ranked citable `Claim` and pinned `SourceExcerpt` document IDs.
pub(crate) fn hydrate_rows(
    inputs: HydrateInputs<'_>,
) -> crate::engine::AttemptResult<Vec<(String, f64)>> {
    let HydrateInputs {
        index,
        view,
        request,
        query_plan,
        rows,
        nearest_rows,
        budget,
    } = inputs;
    budget.check()?;
    let eligible_entities =
        crate::ppr::equivalence::collect_eligible_entity_ids(view, request, budget)?;
    let mut reached_entities: std::collections::BTreeMap<mneme_core::RecordId, u64> =
        std::collections::BTreeMap::new();
    let mut reached_assertions: std::collections::BTreeMap<mneme_core::RecordId, u64> =
        std::collections::BTreeMap::new();

    for row in &rows.rows {
        budget.charge(1)?;
        extract_row_targets(
            &row.values,
            &eligible_entities,
            &mut reached_entities,
            &mut reached_assertions,
        );
    }
    if let Some(nearest) = nearest_rows {
        for row in &nearest.rows {
            budget.charge(1)?;
            extract_row_targets(
                &row.values,
                &eligible_entities,
                &mut reached_entities,
                &mut reached_assertions,
            );
        }
    }
    if reached_entities.is_empty() && reached_assertions.is_empty() {
        return Ok(Vec::new());
    }

    expand_reached_equivalences(
        &mut reached_entities,
        &eligible_entities,
        view,
        request,
        query_plan.temporal_plan.constraint.as_ref(),
        budget,
    )?;

    let allowed_ids: Option<std::collections::BTreeSet<&str>> =
        query_plan.allowed_docs.map(|docs| {
            docs.iter()
                .filter_map(|doc_idx| index.documents.get(*doc_idx).map(|doc| doc.id.as_str()))
                .collect()
        });
    let hydrated_docs = collect_hydrated_documents(
        HydrationCollection {
            index,
            view,
            request,
            allowed_ids: allowed_ids.as_ref(),
            reached_entities: &reached_entities,
            reached_assertions: &reached_assertions,
        },
        budget,
    )?;

    let raw_entries: Vec<(String, f64)> = hydrated_docs
        .into_iter()
        .map(|(doc_id, dist)| (doc_id, distance_score(dist)))
        .collect();
    crate::ppr::equivalence::attenuate_by_corroboration_cluster(raw_entries, index, view, budget)
}

struct HydrationCollection<'a> {
    index: &'a crate::model::CachedIndex,
    view: &'a mneme_memory::View,
    request: &'a crate::model::Request,
    allowed_ids: Option<&'a std::collections::BTreeSet<&'a str>>,
    reached_entities: &'a std::collections::BTreeMap<mneme_core::RecordId, u64>,
    reached_assertions: &'a std::collections::BTreeMap<mneme_core::RecordId, u64>,
}

fn expand_reached_equivalences(
    reached_entities: &mut std::collections::BTreeMap<mneme_core::RecordId, u64>,
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    view: &mneme_memory::View,
    request: &crate::model::Request,
    temporal_constraint: Option<&crate::temporal::TemporalConstraint>,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    if reached_entities.is_empty() {
        return Ok(());
    }
    let equivalences = crate::ppr::equivalence::build_entity_equivalences(
        eligible_entities,
        view,
        request,
        temporal_constraint,
        budget,
    )?;
    // Aggregate the minimum hop distance per touched equivalence component root
    // first so each component is expanded at most once in O(M) total work.
    let mut component_min_dist: std::collections::BTreeMap<mneme_core::RecordId, u64> =
        std::collections::BTreeMap::new();
    for (&entity, &dist) in reached_entities.iter() {
        budget.charge(1)?;
        if let Some(root) = equivalences.root_of(entity) {
            record_min_distance(&mut component_min_dist, root, dist);
        }
    }
    for (root, min_dist) in component_min_dist {
        if let Some(members) = equivalences.component(root) {
            for &member in members {
                budget.charge(1)?;
                record_min_distance(reached_entities, member, min_dist);
            }
        }
    }
    Ok(())
}

fn collect_hydrated_documents(
    ctx: HydrationCollection<'_>,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<std::collections::BTreeMap<String, u64>> {
    let mut hydrated_docs: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    let mut hydrated_sources: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        u64,
    > = std::collections::BTreeMap::new();

    for document in &ctx.index.documents {
        budget.charge(1)?;
        if !crate::ppr::equivalence::is_record_visible(ctx.request, &document.scope) {
            continue;
        }
        if ctx
            .allowed_ids
            .is_some_and(|allowed| !allowed.contains(document.id.as_str()))
        {
            continue;
        }
        if document.kind == crate::model::ContentKind::Claim {
            hydrate_claim_document(
                document,
                &ctx,
                &mut hydrated_docs,
                &mut hydrated_sources,
                budget,
            )?;
        } else if document.kind == crate::model::ContentKind::SourceExcerpt
            && let (Some(source_id), Some(source_rev)) = (document.source, document.source_revision)
            && !crate::ppr::equivalence::is_record_suppressed_or_withdrawn(ctx.view, source_id)
            && let Some(entity_id) = document.entity
            && let Some(&dist) = ctx.reached_entities.get(&entity_id)
        {
            record_min_distance(&mut hydrated_sources, (source_id, source_rev), dist);
        }
    }

    for ((source_id, source_rev), dist) in hydrated_sources {
        budget.charge(1)?;
        if crate::ppr::equivalence::is_record_suppressed_or_withdrawn(ctx.view, source_id) {
            continue;
        }
        let doc_id = format!("source:{source_id}:{source_rev}");
        if ctx
            .allowed_ids
            .is_some_and(|allowed| !allowed.contains(doc_id.as_str()))
        {
            continue;
        }
        let Some(document) = ctx.index.document(&doc_id) else {
            continue;
        };
        if document.kind != crate::model::ContentKind::SourceExcerpt
            || !crate::ppr::equivalence::is_record_visible(ctx.request, &document.scope)
        {
            continue;
        }
        record_min_distance(&mut hydrated_docs, doc_id, dist);
    }

    Ok(hydrated_docs)
}

fn hydrate_claim_document(
    document: &crate::model::IndexedDocument,
    ctx: &HydrationCollection<'_>,
    hydrated_docs: &mut std::collections::BTreeMap<String, u64>,
    hydrated_sources: &mut std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        u64,
    >,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<()> {
    if !crate::ppr::equivalence::is_claim_eligible(document) {
        return Ok(());
    }
    if let Some(assertion_id) = document.assertion
        && crate::ppr::equivalence::is_record_suppressed_or_withdrawn(ctx.view, assertion_id)
    {
        return Ok(());
    }
    let from_assertion = document
        .assertion
        .and_then(|id| ctx.reached_assertions.get(&id).copied());
    let from_entity = document
        .entity
        .and_then(|id| ctx.reached_entities.get(&id).copied());
    let Some(dist) = min_option(from_assertion, from_entity) else {
        return Ok(());
    };
    record_min_distance(hydrated_docs, document.id.clone(), dist);
    for evidence in &document.evidence {
        let Some(roots) =
            crate::ppr::equivalence::resolve_evidence_roots(ctx.view, evidence, budget)?
        else {
            continue;
        };
        let Some(source_rev) = evidence.source_revision else {
            continue;
        };
        record_min_distance(hydrated_sources, (evidence.source, source_rev), dist);
        for (root_id, root_rev) in roots {
            record_min_distance(hydrated_sources, (root_id, root_rev), dist);
        }
    }
    Ok(())
}

/// Strictly parse exact `Output::{Entities, Claims}` × `Order::{Distance, Record}`
/// expansion rows with `dist <= MAX_HOPS`. Unexpected arities or out-of-range
/// distances are ignored fail-closed.
fn extract_row_targets(
    values: &[mneme_core::Value],
    eligible_entities: &std::collections::BTreeSet<mneme_core::RecordId>,
    reached_entities: &mut std::collections::BTreeMap<mneme_core::RecordId, u64>,
    reached_assertions: &mut std::collections::BTreeMap<mneme_core::RecordId, u64>,
) {
    let max_hops = u64::from(crate::expansion::MAX_HOPS);
    if values.len() == 2 {
        if let (Some(dist), Some(entity)) = (
            value_as_distance(&values[0], max_hops),
            crate::ppr::equivalence::same_entity_value_target(&values[1]),
        ) {
            if eligible_entities.contains(&entity) {
                record_min_distance(reached_entities, entity, dist);
            }
            return;
        }
        if let (Some(entity), Some(dist)) = (
            crate::ppr::equivalence::same_entity_value_target(&values[0]),
            value_as_distance(&values[1], max_hops),
        ) {
            if eligible_entities.contains(&entity) {
                record_min_distance(reached_entities, entity, dist);
            }
            return;
        }
        return;
    }
    if values.len() == 5 {
        if let (Some(dist), Some(entity), Some(assertion)) = (
            value_as_distance(&values[0], max_hops),
            crate::ppr::equivalence::same_entity_value_target(&values[1]),
            crate::ppr::equivalence::same_entity_value_target(&values[4]),
        ) {
            if eligible_entities.contains(&entity) {
                record_min_distance(reached_entities, entity, dist);
            }
            record_min_distance(reached_assertions, assertion, dist);
            return;
        }
        if let (Some(assertion), Some(entity), Some(dist)) = (
            crate::ppr::equivalence::same_entity_value_target(&values[0]),
            crate::ppr::equivalence::same_entity_value_target(&values[1]),
            value_as_distance(&values[4], max_hops),
        ) {
            if eligible_entities.contains(&entity) {
                record_min_distance(reached_entities, entity, dist);
            }
            record_min_distance(reached_assertions, assertion, dist);
        }
    }
}

fn value_as_distance(value: &mneme_core::Value, max_hops: u64) -> Option<u64> {
    let integer = value.as_integer()?;
    let signed = integer.to_i64()?;
    let hops = u64::try_from(signed).ok()?;
    (hops <= max_hops).then_some(hops)
}

fn record_min_distance<K: Ord>(map: &mut std::collections::BTreeMap<K, u64>, key: K, dist: u64) {
    let slot = map.entry(key).or_insert(dist);
    *slot = (*slot).min(dist);
}

fn min_option(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn distance_score(min_distance: u64) -> f64 {
    1.0 / (1.0 + (min_distance as f64))
}

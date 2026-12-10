//! Executable Aumann Disagreement Decomposition over two pinned `View`s.
//!
//! Separates belief divergence between two peer views into:
//! - `NoDisagreement`: both views agree with no unresolved conflict.
//! - `InformationalResolvable`: asymmetric evidence explains the split and
//!   pooling non-suppressed evidence resolves into a single non-conflicting stance.
//! - `AxiomaticIrreducible`: conflict persists under identical pooled evidence.
//! - `RegimeDivergent`: differing regime envelopes explain the split.
//!
//! Strictly respects erasure and suppression barriers in both views so erased
//! or suppressed records never leak into `missing_for_*` or `evidence_only_in_*`.

const MAX_EVIDENCE_ITEMS: usize = 1_000_000;
const CONFLICT_THRESHOLD_MILLI: u64 = 250;

/// Classification of disagreement between two peer views on one assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisagreementKind {
    /// Both views agree on the assertion with no unresolved conflict.
    NoDisagreement { shared_outcome: String },
    /// Asymmetric evidence explains the divergence; sharing the missing
    /// non-suppressed evidence resolves the pooled stance cleanly.
    InformationalResolvable {
        missing_for_a: Vec<mneme_core::RecordId>,
        missing_for_b: Vec<mneme_core::RecordId>,
        pooled_stance: String,
        pooled_opinion: crate::beliefs::aspic::Opinion,
    },
    /// Contradiction persists even when all shareable evidence is pooled.
    AxiomaticIrreducible {
        shared_evidence_roots: Vec<mneme_core::RecordId>,
        stance_a: String,
        stance_b: String,
        pooled_conflict_milli: u64,
    },
    /// Differing regime envelopes account for the divergence.
    RegimeDivergent { regime_a: String, regime_b: String },
}

/// Complete Aumann disagreement decomposition report for one assertion across
/// two peer views.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisagreementReport {
    pub assertion_id: mneme_core::RecordId,
    pub opinion_a: crate::beliefs::aspic::Opinion,
    pub opinion_b: crate::beliefs::aspic::Opinion,
    pub evidence_only_in_a: Vec<mneme_core::RecordId>,
    pub evidence_only_in_b: Vec<mneme_core::RecordId>,
    pub shared_evidence: Vec<mneme_core::RecordId>,
    pub classification: DisagreementKind,
}

#[derive(Clone)]
struct EvaluatedEvidence {
    record_id: mneme_core::RecordId,
    source_id: mneme_core::RecordId,
    relation: crate::model::SupportRelation,
    is_explicit_defeat: bool,
    root_identities: Vec<crate::beliefs::RootIdentity>,
    root_records: Vec<mneme_core::RecordId>,
}

fn is_explicit_defeat_evidence(evidence: &crate::model::EvidenceView) -> bool {
    evidence
        .record
        .payload
        .get(crate::beliefs::aspic::EXPLICIT_DEFEAT_KEY)
        .is_some_and(|val| {
            val.as_boolean() == Some(true)
                || val
                    .as_symbol()
                    .is_some_and(|sym| sym.as_str() == "asymmetric" || sym.as_str() == "true")
        })
}

fn is_record_blocked_in_view(
    view: &crate::beliefs::View,
    evidence_id: mneme_core::RecordId,
    source_id: mneme_core::RecordId,
) -> bool {
    if view.is_withdrawn(evidence_id) || view.is_withdrawn(source_id) {
        return true;
    }
    let has_suppression = view
        .suppressions()
        .iter()
        .any(|supp| supp.target == evidence_id || supp.target == source_id);
    if has_suppression {
        return true;
    }
    if let Ok(ev_env) = view.record(evidence_id)
        && view.suppression_for(ev_env).is_some()
    {
        return true;
    }
    if let Ok(src) = view.source(source_id) {
        let is_erased = matches!(src.availability, crate::model::SourceAvailability::Erased);
        if is_erased || view.suppression_for(&src.record).is_some() {
            return true;
        }
    }
    false
}

fn collect_view_evidence(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> crate::failure::Result<std::collections::BTreeMap<mneme_core::RecordId, EvaluatedEvidence>> {
    let base = &assertion.record.scope;
    let mut raw_items: Vec<crate::model::EvidenceView> = Vec::new();
    let mut seen: std::collections::BTreeSet<mneme_core::RecordId> =
        std::collections::BTreeSet::new();

    for &evidence_id in &assertion.evidence {
        if raw_items.len() >= MAX_EVIDENCE_ITEMS || !seen.insert(evidence_id) {
            continue;
        }
        if let Ok(ev) = view.evidence(evidence_id)
            && ev.assertion == assertion.record.record_id
        {
            raw_items.push(ev);
        }
    }

    for envelope in view.all_envelopes() {
        if raw_items.len() >= MAX_EVIDENCE_ITEMS {
            break;
        }
        if envelope.kind != mneme_core::RecordKind::Evidence || !seen.insert(envelope.record_id) {
            continue;
        }
        if let Ok(ev) = crate::model::EvidenceView::parse(envelope.clone())
            && ev.assertion == assertion.record.record_id
            && matches!(ev.relation, crate::model::SupportRelation::Challenges)
        {
            raw_items.push(ev);
        }
    }

    let mut ancestry =
        crate::beliefs::Ancestry::new(view, crate::beliefs::MAX_ANCESTRY_NODES, true);
    let mut evaluated: std::collections::BTreeMap<mneme_core::RecordId, EvaluatedEvidence> =
        std::collections::BTreeMap::new();

    for ev in raw_items {
        if !view.content_readable_in(&ev.record.scope, base)
            || is_record_blocked_in_view(view, ev.record.record_id, ev.source)
        {
            continue;
        }
        let facts = ancestry.evaluate(ev.record.record_id)?;
        if !facts.complete || !facts.eligible {
            continue;
        }
        let (visible, _) = view.visible_roots(&facts.roots, base);
        let content_ids: Vec<(crate::beliefs::RootIdentity, mneme_core::RecordId)> = visible
            .iter()
            .filter(|(identity, key)| view.is_content_root(identity, **key))
            .map(|(identity, key)| (identity.clone(), key.0))
            .collect();
        let chosen: Vec<(crate::beliefs::RootIdentity, mneme_core::RecordId)> =
            if content_ids.is_empty() {
                visible
                    .iter()
                    .map(|(identity, key)| (identity.clone(), key.0))
                    .collect()
            } else {
                content_ids
            };
        let root_identities = chosen.iter().map(|(id, _)| id.clone()).collect();
        let root_records = chosen.iter().map(|(_, rec)| *rec).collect();
        evaluated.insert(
            ev.record.record_id,
            EvaluatedEvidence {
                record_id: ev.record.record_id,
                source_id: ev.source,
                relation: ev.relation,
                is_explicit_defeat: is_explicit_defeat_evidence(&ev),
                root_identities,
                root_records,
            },
        );
    }

    Ok(evaluated)
}

enum DefeatPresence {
    ExplicitDefeat,
    NoExplicitDefeat,
}

fn stance_label(opinion: &crate::beliefs::aspic::Opinion, defeat: DefeatPresence) -> &'static str {
    if matches!(defeat, DefeatPresence::ExplicitDefeat) {
        return "defeated";
    }
    if opinion.b_num == 0 && opinion.d_num == 0 {
        return "vacuous";
    }
    if opinion.d_num == 0 {
        return "supported";
    }
    if opinion.b_num == 0 {
        return "challenged";
    }
    let conflict_milli = crate::beliefs::voi::ratio_milli(opinion.conflict_num, opinion.denom);
    if conflict_milli < CONFLICT_THRESHOLD_MILLI {
        if opinion.b_num > opinion.d_num {
            "supported"
        } else if opinion.d_num > opinion.b_num {
            "challenged"
        } else {
            "conflicted"
        }
    } else {
        "conflicted"
    }
}

fn fuse_evaluated_evidence<'a>(
    items: impl Iterator<Item = &'a EvaluatedEvidence>,
) -> (
    crate::beliefs::aspic::Opinion,
    bool,
    std::collections::BTreeSet<mneme_core::RecordId>,
) {
    let mut clusters: std::collections::BTreeMap<crate::beliefs::RootIdentity, (u64, u64)> =
        std::collections::BTreeMap::new();
    let mut has_explicit_defeat = false;
    let mut roots: std::collections::BTreeSet<mneme_core::RecordId> =
        std::collections::BTreeSet::new();

    for ev in items {
        if ev.is_explicit_defeat {
            has_explicit_defeat = true;
        }
        let is_support = matches!(ev.relation, crate::model::SupportRelation::Supports);
        for identity in &ev.root_identities {
            let entry = clusters.entry(identity.clone()).or_insert((0, 0));
            if is_support {
                entry.0 = entry.0.saturating_add(1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
        }
        for &root_rec in &ev.root_records {
            roots.insert(root_rec);
        }
    }

    let opinion = crate::beliefs::aspic::fuse_root_clusters(
        &clusters,
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    (opinion, has_explicit_defeat, roots)
}

/// Decompose disagreement between two peer views on `assertion_id` without
/// external regime labels.
pub fn decompose_disagreement(
    view_a: &crate::beliefs::View,
    view_b: &crate::beliefs::View,
    assertion_id: mneme_core::RecordId,
) -> crate::failure::Result<DisagreementReport> {
    decompose_disagreement_with_regimes(view_a, view_b, assertion_id, None, None)
}

/// Decompose disagreement between two peer views on `assertion_id`, optionally
/// accounting for differing regime envelopes (`regime_a`, `regime_b`).
pub fn decompose_disagreement_with_regimes(
    view_a: &crate::beliefs::View,
    view_b: &crate::beliefs::View,
    assertion_id: mneme_core::RecordId,
    regime_a: Option<&str>,
    regime_b: Option<&str>,
) -> crate::failure::Result<DisagreementReport> {
    let assertion_a = view_a.assertion(assertion_id)?;
    let assertion_b = view_b.assertion(assertion_id)?;

    let opinion_a = crate::beliefs::aspic::compute_assertion_opinion(view_a, &assertion_a)?;
    let opinion_b = crate::beliefs::aspic::compute_assertion_opinion(view_b, &assertion_b)?;

    let ev_a = collect_view_evidence(view_a, &assertion_a)?;
    let ev_b = collect_view_evidence(view_b, &assertion_b)?;

    let defeat_a = if ev_a.values().any(|ev| ev.is_explicit_defeat) {
        DefeatPresence::ExplicitDefeat
    } else {
        DefeatPresence::NoExplicitDefeat
    };
    let defeat_b = if ev_b.values().any(|ev| ev.is_explicit_defeat) {
        DefeatPresence::ExplicitDefeat
    } else {
        DefeatPresence::NoExplicitDefeat
    };
    let stance_a = stance_label(&opinion_a, defeat_a);
    let stance_b = stance_label(&opinion_b, defeat_b);

    let mut evidence_only_in_a: Vec<mneme_core::RecordId> = Vec::new();
    let mut evidence_only_in_b: Vec<mneme_core::RecordId> = Vec::new();
    let mut shared_evidence: Vec<mneme_core::RecordId> = Vec::new();
    let mut pooled: std::collections::BTreeMap<mneme_core::RecordId, &EvaluatedEvidence> =
        std::collections::BTreeMap::new();

    for (&id, ev) in &ev_a {
        if is_record_blocked_in_view(view_b, ev.record_id, ev.source_id) {
            continue;
        }
        pooled.insert(id, ev);
        if ev_b.contains_key(&id) {
            shared_evidence.push(id);
        } else {
            evidence_only_in_a.push(id);
        }
    }

    for (&id, ev) in &ev_b {
        if is_record_blocked_in_view(view_a, ev.record_id, ev.source_id) {
            continue;
        }
        pooled.entry(id).or_insert(ev);
        if !ev_a.contains_key(&id) {
            evidence_only_in_b.push(id);
        }
    }

    evidence_only_in_a.sort();
    evidence_only_in_b.sort();
    shared_evidence.sort();

    let (pooled_opinion, pooled_has_defeat, pooled_roots) =
        fuse_evaluated_evidence(pooled.values().copied());
    let pooled_defeat = if pooled_has_defeat {
        DefeatPresence::ExplicitDefeat
    } else {
        DefeatPresence::NoExplicitDefeat
    };
    let pooled_stance = stance_label(&pooled_opinion, pooled_defeat);
    let pooled_conflict_milli =
        crate::beliefs::voi::ratio_milli(pooled_opinion.conflict_num, pooled_opinion.denom);

    let has_delta = !evidence_only_in_a.is_empty() || !evidence_only_in_b.is_empty();
    let regimes_differ = match (regime_a, regime_b) {
        (Some(ra), Some(rb)) => ra != rb,
        _ => false,
    };

    let classification = if regimes_differ {
        match (regime_a, regime_b) {
            (Some(ra), Some(rb)) => DisagreementKind::RegimeDivergent {
                regime_a: ra.to_owned(),
                regime_b: rb.to_owned(),
            },
            _ => DisagreementKind::NoDisagreement {
                shared_outcome: pooled_stance.to_owned(),
            },
        }
    } else if !has_delta
        && opinion_a == opinion_b
        && stance_a == stance_b
        && pooled_opinion.conflict_num == 0
        && pooled_stance != "conflicted"
    {
        DisagreementKind::NoDisagreement {
            shared_outcome: pooled_stance.to_owned(),
        }
    } else if has_delta && pooled_stance != "conflicted" {
        DisagreementKind::InformationalResolvable {
            missing_for_a: evidence_only_in_b.clone(),
            missing_for_b: evidence_only_in_a.clone(),
            pooled_stance: pooled_stance.to_owned(),
            pooled_opinion,
        }
    } else {
        DisagreementKind::AxiomaticIrreducible {
            shared_evidence_roots: pooled_roots.into_iter().collect(),
            stance_a: stance_a.to_owned(),
            stance_b: stance_b.to_owned(),
            pooled_conflict_milli,
        }
    };

    Ok(DisagreementReport {
        assertion_id,
        opinion_a,
        opinion_b,
        evidence_only_in_a,
        evidence_only_in_b,
        shared_evidence,
        classification,
    })
}

//! Evidence-backed epistemic e-graph entity resolution and neighborhood lookup.
//!
//! Canonical entity records and their opaque [`mneme_core::RecordId`]s are never
//! destructively overwritten or discarded. Entity equivalence (`same_entity(e1, e2)`)
//! is represented as ordinary evidence-backed Datalog facts carrying explicit
//! provenance, corroboration roots, scope, valid-time, and epistemic status.
//!
//! Queries and neighborhood lookups resolve modulo admitted equivalence classes
//! while preserving every original `RecordId` and citing the exact [`crate::MergeProof`]
//! bridging two distinct entities.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Canonical predicate name for evidence-backed entity equivalence assertions.
pub const SAME_ENTITY_PREDICATE: &str = "same_entity";
/// Canonical assertion predicate name for entity alias strings.
pub const ALIAS_PREDICATE: &str = "alias";
/// Canonical relation type for explicit alias-of edges.
pub const ALIAS_OF_RELATION: &str = "alias_of";

const STANDARD_BASE_PREDICATES: &[(&str, usize)] = &[
    ("entity", 3),
    ("relation", 3),
    ("assertion", 4),
    ("denial", 4),
    ("hypothesis", 4),
    ("evidence", 2),
    ("challenge", 2),
    ("document", 3),
    ("derivation", 2),
    ("source", 3),
];

/// Policy governing whether alias-derived equivalence proposals join explicit
/// `same_entity` assertions during entity resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AliasEquivalencePolicy {
    /// Admit only explicit `same_entity` assertions and `same_entity` relations.
    ExplicitOnly,
    /// Admit explicit `same_entity` assertions/relations (inheriting their
    /// epistemic status) AND alias-derived equivalence proposals (`alias_of`
    /// relations, `alias` assertions matching entity labels, and shared `alias`
    /// assertions) strictly in the `Proposed` overlay tier so aliases never
    /// silently promote into `Accepted`.
    #[default]
    IncludeAliasProposals,
}

/// Construct standard evidence-backed entity-resolution Datalog rules wired to
/// [`crate::Action::MergeEntity`] so every merge records full provenance and
/// automatically splits when the last supporting assertion is retracted or forgotten.
pub fn entity_resolution_rules(policy: AliasEquivalencePolicy) -> Vec<crate::Rule> {
    let mut rules = vec![
        // Explicit `Assertion` record: `assertion(E1, same_entity, E2, Aid)`.
        crate::Rule::new(
            "same-entity-assertion",
            crate::Atom::new(
                SAME_ENTITY_PREDICATE,
                vec![crate::Term::var("E1"), crate::Term::var("E2")],
            ),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    "assertion",
                    vec![
                        crate::Term::var("E1"),
                        crate::Term::constant(mneme_core::Value::symbol(SAME_ENTITY_PREDICATE)),
                        crate::Term::var("E2"),
                        crate::Term::var("Aid"),
                    ],
                )),
                crate::Literal::Compare {
                    op: crate::CompareOp::Ne,
                    left: crate::Term::var("E1"),
                    right: crate::Term::var("E2"),
                },
            ],
        )
        .with_action(crate::Action::MergeEntity {
            left: crate::Term::var("E1"),
            right: crate::Term::var("E2"),
            epistemic_cap: None,
        }),
        // Explicit `Relation` record: `relation(same_entity, E1, E2)`.
        crate::Rule::new(
            "same-entity-relation",
            crate::Atom::new(
                SAME_ENTITY_PREDICATE,
                vec![crate::Term::var("E1"), crate::Term::var("E2")],
            ),
            vec![
                crate::Literal::Positive(crate::Atom::new(
                    "relation",
                    vec![
                        crate::Term::constant(mneme_core::Value::symbol(SAME_ENTITY_PREDICATE)),
                        crate::Term::var("E1"),
                        crate::Term::var("E2"),
                    ],
                )),
                crate::Literal::Compare {
                    op: crate::CompareOp::Ne,
                    left: crate::Term::var("E1"),
                    right: crate::Term::var("E2"),
                },
            ],
        )
        .with_action(crate::Action::MergeEntity {
            left: crate::Term::var("E1"),
            right: crate::Term::var("E2"),
            epistemic_cap: None,
        }),
    ];

    if policy == AliasEquivalencePolicy::IncludeAliasProposals {
        // Alias-of relation proposal: strictly `Proposed` overlay unless explicitly accepted via `same_entity`.
        rules.push(
            crate::Rule::new(
                "same-entity-alias-of",
                crate::Atom::new(
                    SAME_ENTITY_PREDICATE,
                    vec![crate::Term::var("E1"), crate::Term::var("E2")],
                ),
                vec![
                    crate::Literal::Positive(crate::Atom::new(
                        "relation",
                        vec![
                            crate::Term::constant(mneme_core::Value::symbol(ALIAS_OF_RELATION)),
                            crate::Term::var("E1"),
                            crate::Term::var("E2"),
                        ],
                    )),
                    crate::Literal::Compare {
                        op: crate::CompareOp::Ne,
                        left: crate::Term::var("E1"),
                        right: crate::Term::var("E2"),
                    },
                ],
            )
            .with_action(crate::Action::MergeEntity {
                left: crate::Term::var("E1"),
                right: crate::Term::var("E2"),
                epistemic_cap: Some(crate::EpistemicStatus::Proposed),
            }),
        );
        // Alias assertion matching another entity's label: strictly `Proposed` overlay.
        rules.push(
            crate::Rule::new(
                "same-entity-alias-label",
                crate::Atom::new(
                    SAME_ENTITY_PREDICATE,
                    vec![crate::Term::var("E1"), crate::Term::var("E2")],
                ),
                vec![
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("E1"),
                            crate::Term::constant(mneme_core::Value::symbol(ALIAS_PREDICATE)),
                            crate::Term::var("Label"),
                            crate::Term::var("Aid"),
                        ],
                    )),
                    crate::Literal::Positive(crate::Atom::new(
                        "entity",
                        vec![
                            crate::Term::var("E2"),
                            crate::Term::var("Kind"),
                            crate::Term::var("Label"),
                        ],
                    )),
                    crate::Literal::Compare {
                        op: crate::CompareOp::Ne,
                        left: crate::Term::var("E1"),
                        right: crate::Term::var("E2"),
                    },
                ],
            )
            .with_action(crate::Action::MergeEntity {
                left: crate::Term::var("E1"),
                right: crate::Term::var("E2"),
                epistemic_cap: Some(crate::EpistemicStatus::Proposed),
            }),
        );
        // Two distinct entities sharing the same alias assertion string: strictly `Proposed` overlay.
        rules.push(
            crate::Rule::new(
                "same-entity-shared-alias",
                crate::Atom::new(
                    SAME_ENTITY_PREDICATE,
                    vec![crate::Term::var("E1"), crate::Term::var("E2")],
                ),
                vec![
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("E1"),
                            crate::Term::constant(mneme_core::Value::symbol(ALIAS_PREDICATE)),
                            crate::Term::var("Alias"),
                            crate::Term::var("Aid1"),
                        ],
                    )),
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("E2"),
                            crate::Term::constant(mneme_core::Value::symbol(ALIAS_PREDICATE)),
                            crate::Term::var("Alias"),
                            crate::Term::var("Aid2"),
                        ],
                    )),
                    crate::Literal::Compare {
                        op: crate::CompareOp::Lt,
                        left: crate::Term::var("E1"),
                        right: crate::Term::var("E2"),
                    },
                ],
            )
            .with_action(crate::Action::MergeEntity {
                left: crate::Term::var("E1"),
                right: crate::Term::var("E2"),
                epistemic_cap: Some(crate::EpistemicStatus::Proposed),
            }),
        );
    }

    rules
}

/// Construct a validated-ready [`crate::RuleBundle`] combining the standard
/// canonical base predicates, [`entity_resolution_rules`], and caller `extra_rules`.
pub fn entity_resolution_bundle(
    id: impl Into<String>,
    policy: AliasEquivalencePolicy,
    extra_rules: Vec<crate::Rule>,
) -> crate::RuleBundle {
    let mut base_predicates = std::collections::BTreeMap::new();
    let mut complete_predicates = std::collections::BTreeSet::new();
    for &(name, arity) in STANDARD_BASE_PREDICATES {
        base_predicates.insert(name.to_owned(), arity);
        complete_predicates.insert(name.to_owned());
    }
    let mut rules = entity_resolution_rules(policy);
    rules.extend(extra_rules);
    for rule in &rules {
        if rule.head.predicate != crate::UNION_HEAD_PREDICATE {
            complete_predicates.insert(rule.head.predicate.clone());
        }
    }
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: id.into(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates,
        rules,
    })
}

/// One original entity participating in an equivalence class, preserving its
/// opaque [`mneme_core::RecordId`] intact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEntityMember {
    pub entity_id: mneme_core::RecordId,
    pub entity_type: Option<String>,
    pub label: Option<String>,
    /// Exact merge proof bridging `query_entity` to this member (`None` when
    /// `entity_id` is the queried entity itself).
    pub bridged_via: Option<crate::MergeProof>,
    pub epistemic: crate::EpistemicStatus,
}

/// Non-destructive entity resolution result modulo admitted `same_entity` equivalences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityResolution {
    /// Original queried entity identifier (never overwritten or lost).
    pub query_entity: mneme_core::RecordId,
    /// Deterministic canonical representative for this equivalence class in `stratum`.
    pub canonical_id: mneme_core::RecordId,
    /// Every original entity ID belonging to this equivalence class (including `query_entity`).
    pub members: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Detailed per-member records with original types, labels, and merge proofs.
    pub member_details: Vec<ResolvedEntityMember>,
    /// All active [`crate::MergeAssertion`] edges within this equivalence class in `stratum`.
    pub merge_assertions: Vec<crate::MergeAssertion>,
    /// Epistemic status of resolving `query_entity` to `canonical_id`.
    pub epistemic: crate::EpistemicStatus,
    /// Authorized scope of the projection build.
    pub scope: mneme_core::ScopeId,
}

/// One fact in an entity's equivalence-aware neighborhood, preserving the
/// original entity IDs and citing the exact [`crate::MergeProof`] when reached
/// through an equivalent entity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighborhoodFact {
    pub predicate: String,
    /// Original (uncanonicalized) tuple preserving the originating entity IDs intact.
    pub original_values: Vec<mneme_core::Value>,
    /// Canonicalized tuple modulo the e-graph in the requested stratum.
    pub canonical_values: Vec<mneme_core::Value>,
    /// Original entity ID that directly owned this fact.
    pub owner_entity: mneme_core::RecordId,
    /// Exact merge proof bridging `query_entity` to `owner_entity` (`None` if direct).
    pub bridged_via: Option<crate::MergeProof>,
    /// Combined canonical record roots (fact roots plus bridging merge assertion roots).
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Combined corroboration sources (fact sources plus bridging merge sources).
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    /// Effective epistemic status (`fact.epistemic × bridged_via.epistemic`).
    pub epistemic: crate::EpistemicStatus,
    /// Effective coalesced valid-time validity (`fact.validity ∩ bridged_via.validity`).
    pub validity: crate::FactValidity,
}

/// Complete equivalence-aware neighborhood of one entity across its admitted e-class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityNeighborhood {
    pub resolution: EntityResolution,
    /// `relation` facts touching any member of the equivalence class.
    pub relations: Vec<NeighborhoodFact>,
    /// `assertion` facts whose subject is any member of the equivalence class.
    pub assertions: Vec<NeighborhoodFact>,
    /// `document` facts bound to any member of the equivalence class.
    pub documents: Vec<NeighborhoodFact>,
    /// Derived Datalog facts touching any member of the equivalence class.
    pub derived: Vec<NeighborhoodFact>,
}

fn value_as_record_id(value: &mneme_core::Value) -> Option<mneme_core::RecordId> {
    mneme_core::RecordId::from_value(value, &mneme_core::Path::root()).ok()
}

fn base_facts_view(build: &crate::Build) -> std::borrow::Cow<'_, crate::lineage::FactMap> {
    if !build.original_base_facts.is_empty() {
        std::borrow::Cow::Borrowed(&build.original_base_facts)
    } else if let Some(col) = &build.columnar {
        std::borrow::Cow::Owned(col.to_fact_map())
    } else {
        std::borrow::Cow::Borrowed(&build.facts)
    }
}

fn canonical_rep_in_stratum<'a>(
    eclasses: &'a crate::EClassTable,
    value: &'a mneme_core::Value,
    stratum: crate::EpistemicStatus,
) -> &'a mneme_core::Value {
    if stratum == crate::EpistemicStatus::Accepted {
        eclasses.find_accepted(value)
    } else if stratum == crate::EpistemicStatus::Proposed {
        eclasses.find_proposed(value)
    } else {
        value
    }
}

fn canonicalize_values_in_stratum(
    eclasses: &crate::EClassTable,
    values: &[mneme_core::Value],
    stratum: crate::EpistemicStatus,
) -> Vec<mneme_core::Value> {
    values
        .iter()
        .map(|val| canonical_rep_in_stratum(eclasses, val, stratum).clone())
        .collect()
}

fn entity_metadata_map(
    base_facts: &crate::lineage::FactMap,
) -> std::collections::BTreeMap<mneme_core::RecordId, (Option<String>, Option<String>)> {
    let mut out = std::collections::BTreeMap::new();
    let Some(rows) = base_facts.get("entity") else {
        return out;
    };
    for (terms, data) in rows {
        if !data.is_active() {
            continue;
        }
        let Some(eid) = terms.first().and_then(value_as_record_id) else {
            continue;
        };
        let entity_type = terms
            .get(1)
            .and_then(mneme_core::Value::as_symbol)
            .map(|sym| sym.as_str().to_owned());
        let label = terms
            .get(2)
            .and_then(mneme_core::Value::as_string)
            .map(str::to_owned);
        out.insert(eid, (entity_type, label));
    }
    out
}

/// Resolve one entity non-destructively against `build`'s epistemic e-graph in `stratum`.
pub(crate) fn resolve_entity_in_build(
    build: &crate::Build,
    entity: mneme_core::RecordId,
    stratum: crate::EpistemicStatus,
) -> EntityResolution {
    let query_val = entity.to_value();
    let eclasses = build.eclasses();
    let canonical_val = canonical_rep_in_stratum(eclasses, &query_val, stratum);
    let canonical_id = value_as_record_id(canonical_val).unwrap_or(entity);
    let raw_members = eclasses.class_members(&query_val, stratum);
    let mut members: std::collections::BTreeSet<mneme_core::RecordId> =
        raw_members.iter().filter_map(value_as_record_id).collect();
    members.insert(entity);

    let base_facts = base_facts_view(build);
    let meta = entity_metadata_map(&base_facts);
    let mut member_details = Vec::with_capacity(members.len());
    for &member_id in &members {
        let (entity_type, label) = meta.get(&member_id).cloned().unwrap_or((None, None));
        let (bridged_via, epistemic) = if member_id == entity {
            (None, crate::EpistemicStatus::Accepted)
        } else if let Some(proof) =
            eclasses.explain_equivalence(&query_val, &member_id.to_value(), stratum)
        {
            let epi = proof.epistemic;
            (Some(proof), epi)
        } else {
            let epi = if eclasses.are_equivalent_accepted(&query_val, &member_id.to_value()) {
                crate::EpistemicStatus::Accepted
            } else {
                crate::EpistemicStatus::Proposed
            };
            (None, epi)
        };
        member_details.push(ResolvedEntityMember {
            entity_id: member_id,
            entity_type,
            label,
            bridged_via,
            epistemic,
        });
    }

    let epistemic = if eclasses.are_equivalent_accepted(&query_val, canonical_val) {
        crate::EpistemicStatus::Accepted
    } else {
        crate::EpistemicStatus::Proposed
    };
    let merge_assertions = eclasses.class_assertions(&query_val, stratum);

    EntityResolution {
        query_entity: entity,
        canonical_id,
        members,
        member_details,
        merge_assertions,
        epistemic,
        scope: build.context().scope.clone(),
    }
}

/// Resolve one entity's complete equivalence-aware neighborhood in `build` within `stratum`.
pub(crate) fn entity_neighborhood_in_build(
    build: &crate::Build,
    entity: mneme_core::RecordId,
    stratum: crate::EpistemicStatus,
) -> EntityNeighborhood {
    let resolution = resolve_entity_in_build(build, entity, stratum);
    if stratum == crate::EpistemicStatus::Rejected {
        return EntityNeighborhood {
            resolution,
            relations: Vec::new(),
            assertions: Vec::new(),
            documents: Vec::new(),
            derived: Vec::new(),
        };
    }
    let base_facts = base_facts_view(build);
    let relations = collect_relation_neighborhood(build, &base_facts, &resolution, stratum);
    let assertions =
        collect_column_neighborhood(build, &base_facts, "assertion", 0, &resolution, stratum);
    let documents =
        collect_column_neighborhood(build, &base_facts, "document", 1, &resolution, stratum);
    let derived = collect_derived_neighborhood(build, &resolution, stratum);

    EntityNeighborhood {
        resolution,
        relations,
        assertions,
        documents,
        derived,
    }
}

fn build_neighborhood_fact(
    build: &crate::Build,
    predicate: &str,
    original_values: &[mneme_core::Value],
    data: &crate::FactData,
    owner_entity: mneme_core::RecordId,
    query_entity: mneme_core::RecordId,
    stratum: crate::EpistemicStatus,
) -> Option<NeighborhoodFact> {
    if !data.is_active() || data.epistemic < stratum {
        return None;
    }
    let eclasses = build.eclasses();
    let bridged_via = if owner_entity == query_entity {
        None
    } else {
        eclasses.explain_equivalence(&query_entity.to_value(), &owner_entity.to_value(), stratum)
    };
    let mut canonical_roots = data.canonical_roots.clone();
    let mut sources = data.sources.clone();
    let mut epistemic = data.epistemic;
    let mut validity = data.validity.clone();
    if let Some(proof) = &bridged_via {
        canonical_roots.extend(proof.canonical_roots.iter().copied());
        sources.extend(proof.sources.iter().copied());
        epistemic = epistemic.join(proof.epistemic);
        if let Some(bounded) = validity.intersect_bounded(
            &proof.validity,
            crate::DEFAULT_MAX_INTERVALS_PER_FACT,
            u64::MAX,
        ) {
            validity = crate::FactValidity::Known(bounded.set);
        }
    }
    if epistemic < stratum {
        return None;
    }
    Some(NeighborhoodFact {
        predicate: predicate.to_owned(),
        original_values: original_values.to_vec(),
        canonical_values: canonicalize_values_in_stratum(eclasses, original_values, stratum),
        owner_entity,
        bridged_via,
        canonical_roots,
        sources,
        epistemic,
        validity,
    })
}

fn collect_relation_neighborhood(
    build: &crate::Build,
    base_facts: &crate::lineage::FactMap,
    resolution: &EntityResolution,
    stratum: crate::EpistemicStatus,
) -> Vec<NeighborhoodFact> {
    let Some(rows) = base_facts.get("relation") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (terms, data) in rows {
        let from_id = terms.get(1).and_then(value_as_record_id);
        let to_id = terms.get(2).and_then(value_as_record_id);
        let owner = pick_neighborhood_owner(from_id, to_id, resolution);
        if let Some(owner_entity) = owner
            && let Some(fact) = build_neighborhood_fact(
                build,
                "relation",
                terms,
                data,
                owner_entity,
                resolution.query_entity,
                stratum,
            )
        {
            out.push(fact);
        }
    }
    sort_neighborhood_facts(&mut out);
    out
}

fn pick_neighborhood_owner(
    from_id: Option<mneme_core::RecordId>,
    to_id: Option<mneme_core::RecordId>,
    resolution: &EntityResolution,
) -> Option<mneme_core::RecordId> {
    let from_match = from_id.filter(|id| resolution.members.contains(id));
    let to_match = to_id.filter(|id| resolution.members.contains(id));
    if from_match == Some(resolution.query_entity) || to_match == Some(resolution.query_entity) {
        return Some(resolution.query_entity);
    }
    from_match.or(to_match)
}

fn collect_column_neighborhood(
    build: &crate::Build,
    base_facts: &crate::lineage::FactMap,
    predicate: &str,
    entity_col: usize,
    resolution: &EntityResolution,
    stratum: crate::EpistemicStatus,
) -> Vec<NeighborhoodFact> {
    let Some(rows) = base_facts.get(predicate) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (terms, data) in rows {
        let Some(owner_entity) = terms.get(entity_col).and_then(value_as_record_id) else {
            continue;
        };
        if !resolution.members.contains(&owner_entity) {
            continue;
        }
        if let Some(fact) = build_neighborhood_fact(
            build,
            predicate,
            terms,
            data,
            owner_entity,
            resolution.query_entity,
            stratum,
        ) {
            out.push(fact);
        }
    }
    sort_neighborhood_facts(&mut out);
    out
}

fn collect_derived_neighborhood(
    build: &crate::Build,
    resolution: &EntityResolution,
    stratum: crate::EpistemicStatus,
) -> Vec<NeighborhoodFact> {
    let owned_map = build.columnar.as_ref().map(|col| col.to_fact_map());
    let visible_facts = owned_map.as_ref().unwrap_or(&build.facts);
    let layered = crate::lineage::Layered {
        visible: visible_facts,
        hidden: &build.hidden_facts,
    };
    let mut resolver = crate::lineage::Resolver::over(&layered);
    let unbounded = crate::Limits {
        max_work: u64::MAX,
        max_time_ms: u128::MAX,
        ..crate::Limits::default()
    };
    let mut meter = crate::lineage::ReadMeter::new(&unbounded, || false);
    let eclasses = build.eclasses();
    let query_val = resolution.query_entity.to_value();
    let canonical_val = resolution.canonical_id.to_value();
    let mut out = Vec::new();

    for (predicate, rows) in visible_facts {
        if build.bundle.base_predicates.contains_key(predicate)
            || predicate == crate::UNION_HEAD_PREDICATE
            || predicate == SAME_ENTITY_PREDICATE
        {
            continue;
        }
        for (terms, data) in rows {
            if !data.is_active() || data.epistemic < stratum {
                continue;
            }
            let matched_owner = terms.iter().find_map(|val| {
                if val == &query_val {
                    Some(resolution.query_entity)
                } else if val == &canonical_val {
                    Some(resolution.canonical_id)
                } else {
                    value_as_record_id(val).filter(|id| resolution.members.contains(id))
                }
            });
            let Some(owner_entity) = matched_owner else {
                continue;
            };
            let bridged_via = if owner_entity == resolution.query_entity {
                None
            } else {
                eclasses.explain_equivalence(&query_val, &owner_entity.to_value(), stratum)
            };
            let closure = resolver
                .fact_closure(predicate, terms, &mut meter)
                .ok()
                .flatten();
            let mut canonical_roots = closure
                .as_ref()
                .map_or_else(|| data.canonical_roots.clone(), |c| c.roots.clone());
            let mut sources = closure
                .as_ref()
                .map_or_else(|| data.sources.clone(), |c| c.sources.clone());
            let mut epistemic = data.epistemic;
            let mut validity = data.validity.clone();
            if let Some(proof) = &bridged_via {
                canonical_roots.extend(proof.canonical_roots.iter().copied());
                sources.extend(proof.sources.iter().copied());
                epistemic = epistemic.join(proof.epistemic);
                if let Some(bounded) = validity.intersect_bounded(
                    &proof.validity,
                    crate::DEFAULT_MAX_INTERVALS_PER_FACT,
                    u64::MAX,
                ) {
                    validity = crate::FactValidity::Known(bounded.set);
                }
            }
            if epistemic < stratum {
                continue;
            }
            out.push(NeighborhoodFact {
                predicate: predicate.clone(),
                original_values: terms.clone(),
                canonical_values: canonicalize_values_in_stratum(eclasses, terms, stratum),
                owner_entity,
                bridged_via,
                canonical_roots,
                sources,
                epistemic,
                validity,
            });
        }
    }
    sort_neighborhood_facts(&mut out);
    out
}

fn sort_neighborhood_facts(facts: &mut [NeighborhoodFact]) {
    facts.sort_by(|left, right| {
        left.predicate
            .cmp(&right.predicate)
            .then_with(|| left.original_values.cmp(&right.original_values))
            .then_with(|| left.owner_entity.cmp(&right.owner_entity))
    });
}

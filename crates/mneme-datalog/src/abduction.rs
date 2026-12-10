//! `#80` NeurOWL deterministic neuro-symbolic ontology bridge-axiom abduction.
//!
//! Detects missing ontological bridges (`SubClassOf`, `SubPropertyOf`,
//! `Domain`, `Range`) from observed entity/relation facts and structural
//! co-occurring signatures, validates every candidate against existing
//! `DisjointClasses` and `DisjointProperties` axioms (and their transitive
//! closures) to reject counterexamples fail-closed, prunes non-minimal
//! redundant proposals, and returns strictly bounded proposals tagged
//! `status = EpistemicStatus::Proposed` (never auto-promoted to `Accepted`).

use std::collections::{BTreeMap, BTreeSet};

use crate::EpistemicStatus;

/// Fixed-point denominator representing `1.000000` (`1_000_000` ppm).
pub const ABDUCTION_SCORE_SCALE: u128 = 1_000_000;
/// Default upper bound on proposed bridge axioms returned per run.
pub const DEFAULT_MAX_PROPOSALS: u32 = 32;
/// Hard ceiling on proposed bridge axioms returned per run.
pub const HARD_MAX_PROPOSALS: u32 = 512;
/// Default metered work-step budget for closure and candidate search.
pub const DEFAULT_MAX_WORK_STEPS: u64 = 50_000;
/// Hard ceiling on metered work steps per run.
pub const HARD_MAX_WORK_STEPS: u64 = 1_000_000;
/// Default minimum independent witness count required to propose a bridge axiom.
pub const DEFAULT_MIN_WITNESS_COUNT: u32 = 2;
/// Default minimum fixed-point support ratio (`750_000` ppm = 75%).
pub const DEFAULT_MIN_SUPPORT_PPM: u128 = 750_000;
/// Default maximum transitive closure iterations for class/property hierarchies.
pub const DEFAULT_MAX_CLOSURE_DEPTH: u32 = 16;
/// Hard ceiling on transitive closure depth.
pub const HARD_MAX_CLOSURE_DEPTH: u32 = 64;
/// Maximum witness records attached to any single proposal.
pub const MAX_WITNESSES_PER_PROPOSAL: u32 = 16;

const KIND_RANK_SUBCLASS: u8 = 0;
const KIND_RANK_SUBPROPERTY: u8 = 1;
const KIND_RANK_DOMAIN: u8 = 2;
const KIND_RANK_RANGE: u8 = 3;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Failure returned by [`try_abduce_bridge_axioms`] on invalid budget configuration.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AbductionError {
    #[error("invalid ontology abduction budget: {0}")]
    InvalidBudget(String),
}

/// One observed factual input to ontology bridge-axiom abduction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OntologyFact {
    /// Observed class membership `entity ∈ class`.
    InstanceOf { entity: String, class: String },
    /// Observed directed relation `predicate(subject, object)`.
    Relation {
        subject: String,
        predicate: String,
        object: String,
    },
    /// Observed co-occurring structural signature/feature on an entity or class.
    Signature { entity: String, feature: String },
}

/// Existing ontology axiom participating in closure and counterexample checks.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OntologyAxiom {
    SubClassOf {
        sub_class: String,
        super_class: String,
    },
    SubPropertyOf {
        sub_property: String,
        super_property: String,
    },
    Domain {
        property: String,
        class: String,
    },
    Range {
        property: String,
        class: String,
    },
    DisjointClasses {
        left: String,
        right: String,
    },
    DisjointProperties {
        left: String,
        right: String,
    },
}

/// Kind of minimal connecting bridge axiom proposed by abduction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BridgeAxiomKind {
    SubClassOf {
        sub_class: String,
        super_class: String,
    },
    SubPropertyOf {
        sub_property: String,
        super_property: String,
    },
    Domain {
        property: String,
        class: String,
    },
    Range {
        property: String,
        class: String,
    },
}

impl BridgeAxiomKind {
    /// Deterministic canonical key for hashing, deduplication, and tie-breaking.
    pub fn canonical_key(&self) -> String {
        match self {
            BridgeAxiomKind::SubClassOf {
                sub_class,
                super_class,
            } => format!("subclass:{sub_class}->{super_class}"),
            BridgeAxiomKind::SubPropertyOf {
                sub_property,
                super_property,
            } => format!("subproperty:{sub_property}->{super_property}"),
            BridgeAxiomKind::Domain { property, class } => format!("domain:{property}->{class}"),
            BridgeAxiomKind::Range { property, class } => format!("range:{property}->{class}"),
        }
    }

    const fn kind_rank(&self) -> u8 {
        match self {
            BridgeAxiomKind::SubClassOf { .. } => KIND_RANK_SUBCLASS,
            BridgeAxiomKind::SubPropertyOf { .. } => KIND_RANK_SUBPROPERTY,
            BridgeAxiomKind::Domain { .. } => KIND_RANK_DOMAIN,
            BridgeAxiomKind::Range { .. } => KIND_RANK_RANGE,
        }
    }
}

/// Finite operational bounds for ontology bridge-axiom abduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbductionBudget {
    /// Maximum proposals returned (`1..=512`).
    pub max_proposals: u32,
    /// Maximum metered work steps (`1..=1_000_000`).
    pub max_work_steps: u64,
    /// Minimum distinct witness count required (`>= 1`).
    pub min_witness_count: u32,
    /// Minimum fixed-point support ratio (`1..=1_000_000` ppm).
    pub min_support_ppm: u128,
    /// Maximum transitive closure depth (`1..=64`).
    pub max_closure_depth: u32,
}

impl Default for AbductionBudget {
    fn default() -> Self {
        Self {
            max_proposals: DEFAULT_MAX_PROPOSALS,
            max_work_steps: DEFAULT_MAX_WORK_STEPS,
            min_witness_count: DEFAULT_MIN_WITNESS_COUNT,
            min_support_ppm: DEFAULT_MIN_SUPPORT_PPM,
            max_closure_depth: DEFAULT_MAX_CLOSURE_DEPTH,
        }
    }
}

impl AbductionBudget {
    /// Validate all finite bounds fail-closed.
    pub fn validate(&self) -> Result<(), AbductionError> {
        if self.max_proposals == 0 || self.max_proposals > HARD_MAX_PROPOSALS {
            return Err(AbductionError::InvalidBudget(format!(
                "max_proposals {} must be in 1..={HARD_MAX_PROPOSALS}",
                self.max_proposals
            )));
        }
        if self.max_work_steps == 0 || self.max_work_steps > HARD_MAX_WORK_STEPS {
            return Err(AbductionError::InvalidBudget(format!(
                "max_work_steps {} must be in 1..={HARD_MAX_WORK_STEPS}",
                self.max_work_steps
            )));
        }
        if self.min_witness_count == 0 {
            return Err(AbductionError::InvalidBudget(
                "min_witness_count must be at least 1".to_owned(),
            ));
        }
        if self.min_support_ppm == 0 || self.min_support_ppm > ABDUCTION_SCORE_SCALE {
            return Err(AbductionError::InvalidBudget(
                "min_support_ppm must be in 1..=1_000_000".to_owned(),
            ));
        }
        if self.max_closure_depth == 0 || self.max_closure_depth > HARD_MAX_CLOSURE_DEPTH {
            return Err(AbductionError::InvalidBudget(format!(
                "max_closure_depth {} must be in 1..={HARD_MAX_CLOSURE_DEPTH}",
                self.max_closure_depth
            )));
        }
        Ok(())
    }
}

/// One structural or instance witness supporting a proposed bridge axiom.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeWitness {
    pub witness_id: String,
    pub detail: String,
}

/// A minimal bounded ontology bridge axiom proposed by abduction.
///
/// Always carries `status == EpistemicStatus::Proposed` (never auto-promoted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedBridgeAxiom {
    pub id: String,
    pub axiom: BridgeAxiomKind,
    /// Strictly `EpistemicStatus::Proposed`; bridge abduction never auto-promotes.
    pub status: EpistemicStatus,
    /// Exact fixed-point support ratio in `0..=1_000_000` ppm.
    pub support_ppm: u128,
    pub witness_count: u32,
    pub witnesses: Vec<BridgeWitness>,
    pub rationale: String,
    /// Whether this candidate passed counterexample checks against all existing
    /// `DisjointClasses` and `DisjointProperties` axioms and their closures.
    pub counterexample_checked: bool,
}

/// Detect ontology gaps and propose minimal bounded bridge axioms strictly
/// tagged `status = EpistemicStatus::Proposed`.
///
/// Fails closed (returning an empty vector) if `budget` is invalid.
pub fn abduce_bridge_axioms(
    view_facts: &[OntologyFact],
    existing_axioms: &[OntologyAxiom],
    budget: AbductionBudget,
) -> Vec<ProposedBridgeAxiom> {
    try_abduce_bridge_axioms(view_facts, existing_axioms, budget).unwrap_or_default()
}

/// Validated variant of [`abduce_bridge_axioms`] returning [`AbductionError`] on
/// invalid budget parameters.
pub fn try_abduce_bridge_axioms(
    view_facts: &[OntologyFact],
    existing_axioms: &[OntologyAxiom],
    budget: AbductionBudget,
) -> Result<Vec<ProposedBridgeAxiom>, AbductionError> {
    budget.validate()?;
    if view_facts.is_empty() {
        return Ok(Vec::new());
    }

    let mut meter = WorkMeter::new(budget.max_work_steps);
    let theory = OntologyTheory::build(existing_axioms, budget.max_closure_depth, &mut meter);
    let stats = ObservedStats::build(view_facts, &theory, &mut meter);

    let mut proposals = Vec::new();
    proposals.extend(propose_subclass_bridges(
        &stats, &theory, budget, &mut meter,
    ));
    proposals.extend(propose_subproperty_bridges(
        &stats, &theory, budget, &mut meter,
    ));
    proposals.extend(propose_domain_bridges(&stats, &theory, budget, &mut meter));
    proposals.extend(propose_range_bridges(&stats, &theory, budget, &mut meter));

    let mut minimal = prune_non_minimal(proposals, &theory);
    minimal.sort_by(|left, right| {
        right
            .support_ppm
            .cmp(&left.support_ppm)
            .then_with(|| right.witness_count.cmp(&left.witness_count))
            .then_with(|| left.axiom.kind_rank().cmp(&right.axiom.kind_rank()))
            .then_with(|| left.axiom.canonical_key().cmp(&right.axiom.canonical_key()))
    });
    minimal.truncate(bound_u32_to_usize(budget.max_proposals));
    Ok(minimal)
}

/// Extract erasure-aware [`OntologyFact`] entries from a pinned [`mneme_memory::View`].
///
/// Only active, non-suppressed records are projected:
/// - `Entity` records emit `InstanceOf { entity, class: entity-type }`.
/// - `Relation` records with live endpoints emit `Relation { subject, predicate, object }`.
/// - Admissible `Assertion` records emit `Signature { entity: subject, feature: predicate }`.
pub fn extract_ontology_facts_from_view(view: &mneme_memory::View) -> Vec<OntologyFact> {
    let mut facts = BTreeSet::new();
    let mut live_entities = BTreeSet::new();

    for record in &view.snapshot().records {
        if view.suppression_for(record).is_some()
            || !crate::provenance::record_epistemic_status(record).is_active()
        {
            continue;
        }
        if record.kind == mneme_core::RecordKind::Entity {
            live_entities.insert(record.record_id);
            let entity = record.record_id.to_string();
            if let Some(entity_type) = record
                .payload
                .get("entity-type")
                .and_then(mneme_core::Value::as_symbol)
                .map(|sym| sym.as_str().to_owned())
                && !entity_type.trim().is_empty()
            {
                facts.insert(OntologyFact::InstanceOf {
                    entity,
                    class: entity_type,
                });
            }
        }
    }

    for record in &view.snapshot().records {
        if view.suppression_for(record).is_some()
            || !crate::provenance::record_epistemic_status(record).is_active()
        {
            continue;
        }
        if record.kind == mneme_core::RecordKind::Relation {
            let Some(rel_type) = record
                .payload
                .get("relation-type")
                .and_then(mneme_core::Value::as_symbol)
                .map(|sym| sym.as_str().to_owned())
            else {
                continue;
            };
            let (Some(from_id), Some(to_id)) = (
                record.reference_target("from"),
                record.reference_target("to"),
            ) else {
                continue;
            };
            if !live_entities.contains(&from_id) || !live_entities.contains(&to_id) {
                continue;
            }
            facts.insert(OntologyFact::Relation {
                subject: from_id.to_string(),
                predicate: rel_type,
                object: to_id.to_string(),
            });
        } else if record.kind == mneme_core::RecordKind::Assertion
            && let Ok(assertion) = mneme_memory::AssertionView::parse(record.clone())
            && live_entities.contains(&assertion.subject)
            && !assertion.predicate.trim().is_empty()
        {
            facts.insert(OntologyFact::Signature {
                entity: assertion.subject.to_string(),
                feature: format!("attr:{}", assertion.predicate),
            });
        }
    }

    facts.into_iter().collect()
}

/// Preview one [`ProposedBridgeAxiom`] as a range-restricted [`crate::Rule`] for
/// human/agent inspection without auto-registering or promoting it.
pub fn bridge_axiom_to_datalog_rule(proposal: &ProposedBridgeAxiom) -> crate::Rule {
    let rule_id = format!("proposed-bridge:{}", proposal.id);
    match &proposal.axiom {
        BridgeAxiomKind::SubClassOf {
            sub_class,
            super_class,
        } => crate::Rule::new(
            rule_id,
            crate::Atom::new(
                "instance_of",
                vec![
                    crate::Term::var("E"),
                    crate::Term::constant(mneme_core::Value::symbol(super_class.clone())),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "instance_of",
                vec![
                    crate::Term::var("E"),
                    crate::Term::constant(mneme_core::Value::symbol(sub_class.clone())),
                ],
            ))],
        ),
        BridgeAxiomKind::SubPropertyOf {
            sub_property,
            super_property,
        } => crate::Rule::new(
            rule_id,
            crate::Atom::new(
                "relation",
                vec![
                    crate::Term::var("S"),
                    crate::Term::constant(mneme_core::Value::symbol(super_property.clone())),
                    crate::Term::var("O"),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    crate::Term::var("S"),
                    crate::Term::constant(mneme_core::Value::symbol(sub_property.clone())),
                    crate::Term::var("O"),
                ],
            ))],
        ),
        BridgeAxiomKind::Domain { property, class } => crate::Rule::new(
            rule_id,
            crate::Atom::new(
                "instance_of",
                vec![
                    crate::Term::var("S"),
                    crate::Term::constant(mneme_core::Value::symbol(class.clone())),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    crate::Term::var("S"),
                    crate::Term::constant(mneme_core::Value::symbol(property.clone())),
                    crate::Term::var("O"),
                ],
            ))],
        ),
        BridgeAxiomKind::Range { property, class } => crate::Rule::new(
            rule_id,
            crate::Atom::new(
                "instance_of",
                vec![
                    crate::Term::var("O"),
                    crate::Term::constant(mneme_core::Value::symbol(class.clone())),
                ],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "relation",
                vec![
                    crate::Term::var("S"),
                    crate::Term::constant(mneme_core::Value::symbol(property.clone())),
                    crate::Term::var("O"),
                ],
            ))],
        ),
    }
}

struct WorkMeter {
    used: u64,
    limit: u64,
}

impl WorkMeter {
    const fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    fn charge(&mut self, cost: u64) -> bool {
        let Some(next) = mneme_kernel::budget::charge(self.used, cost, self.limit) else {
            return false;
        };
        self.used = next;
        true
    }
}

struct OntologyTheory {
    /// `sub -> {all superclasses reachable via existing SubClassOf (reflexive)}`.
    class_ancestors: BTreeMap<String, BTreeSet<String>>,
    /// `super -> {all subclasses reachable via existing SubClassOf (reflexive)}`.
    class_descendants: BTreeMap<String, BTreeSet<String>>,
    /// `sub -> {all superproperties reachable via existing SubPropertyOf (reflexive)}`.
    prop_ancestors: BTreeMap<String, BTreeSet<String>>,
    /// `super -> {all subproperties reachable via existing SubPropertyOf (reflexive)}`.
    prop_descendants: BTreeMap<String, BTreeSet<String>>,
    /// Symmetric disjoint class pairs propagated downwards along `SubClassOf`.
    disjoint_classes: BTreeSet<(String, String)>,
    /// Symmetric disjoint property pairs propagated downwards along `SubPropertyOf`.
    disjoint_properties: BTreeSet<(String, String)>,
    /// Existing `Domain(property, class)` assertions (including inherited from superproperties).
    domains: BTreeMap<String, BTreeSet<String>>,
    /// Existing `Range(property, class)` assertions (including inherited from superproperties).
    ranges: BTreeMap<String, BTreeSet<String>>,
}

impl OntologyTheory {
    fn build(axioms: &[OntologyAxiom], max_depth: u32, meter: &mut WorkMeter) -> Self {
        let mut class_parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut prop_parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut raw_disjoint_classes: Vec<(String, String)> = Vec::new();
        let mut raw_disjoint_props: Vec<(String, String)> = Vec::new();
        let mut raw_domains: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut raw_ranges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for axiom in axioms {
            if !meter.charge(1) {
                break;
            }
            match axiom {
                OntologyAxiom::SubClassOf {
                    sub_class,
                    super_class,
                } => {
                    class_parents
                        .entry(sub_class.clone())
                        .or_default()
                        .insert(super_class.clone());
                    class_parents.entry(super_class.clone()).or_default();
                }
                OntologyAxiom::SubPropertyOf {
                    sub_property,
                    super_property,
                } => {
                    prop_parents
                        .entry(sub_property.clone())
                        .or_default()
                        .insert(super_property.clone());
                    prop_parents.entry(super_property.clone()).or_default();
                }
                OntologyAxiom::Domain { property, class } => {
                    raw_domains
                        .entry(property.clone())
                        .or_default()
                        .insert(class.clone());
                    class_parents.entry(class.clone()).or_default();
                    prop_parents.entry(property.clone()).or_default();
                }
                OntologyAxiom::Range { property, class } => {
                    raw_ranges
                        .entry(property.clone())
                        .or_default()
                        .insert(class.clone());
                    class_parents.entry(class.clone()).or_default();
                    prop_parents.entry(property.clone()).or_default();
                }
                OntologyAxiom::DisjointClasses { left, right } => {
                    raw_disjoint_classes.push((left.clone(), right.clone()));
                    class_parents.entry(left.clone()).or_default();
                    class_parents.entry(right.clone()).or_default();
                }
                OntologyAxiom::DisjointProperties { left, right } => {
                    raw_disjoint_props.push((left.clone(), right.clone()));
                    prop_parents.entry(left.clone()).or_default();
                    prop_parents.entry(right.clone()).or_default();
                }
            }
        }

        let (class_ancestors, class_descendants) =
            compute_closure(&class_parents, max_depth, meter);
        let (prop_ancestors, prop_descendants) = compute_closure(&prop_parents, max_depth, meter);

        let disjoint_classes = propagate_disjoint(&raw_disjoint_classes, &class_descendants, meter);
        let disjoint_properties = propagate_disjoint(&raw_disjoint_props, &prop_descendants, meter);

        let domains = propagate_property_typing(&raw_domains, &prop_ancestors, &class_ancestors);
        let ranges = propagate_property_typing(&raw_ranges, &prop_ancestors, &class_ancestors);

        Self {
            class_ancestors,
            class_descendants,
            prop_ancestors,
            prop_descendants,
            disjoint_classes,
            disjoint_properties,
            domains,
            ranges,
        }
    }

    fn is_subclass_entailed(&self, sub: &str, sup: &str) -> bool {
        if sub == sup {
            return true;
        }
        self.class_ancestors
            .get(sub)
            .is_some_and(|ancestors| ancestors.contains(sup))
    }

    fn is_subproperty_entailed(&self, sub: &str, sup: &str) -> bool {
        if sub == sup {
            return true;
        }
        self.prop_ancestors
            .get(sub)
            .is_some_and(|ancestors| ancestors.contains(sup))
    }

    fn is_domain_entailed(&self, property: &str, class: &str) -> bool {
        self.domains
            .get(property)
            .is_some_and(|classes| classes.contains(class))
    }

    fn is_range_entailed(&self, property: &str, class: &str) -> bool {
        self.ranges
            .get(property)
            .is_some_and(|classes| classes.contains(class))
    }

    fn are_classes_disjoint(&self, left: &str, right: &str) -> bool {
        if self.disjoint_classes.contains(&canonical_pair(left, right)) {
            return true;
        }
        // Also check whether any ancestor of left is disjoint with any ancestor of right.
        let left_anc = self.ancestors_of_class(left);
        let right_anc = self.ancestors_of_class(right);
        for l in &left_anc {
            for r in &right_anc {
                if self.disjoint_classes.contains(&canonical_pair(l, r)) {
                    return true;
                }
            }
        }
        false
    }

    fn are_properties_disjoint(&self, left: &str, right: &str) -> bool {
        if self
            .disjoint_properties
            .contains(&canonical_pair(left, right))
        {
            return true;
        }
        let left_anc = self.ancestors_of_prop(left);
        let right_anc = self.ancestors_of_prop(right);
        for l in &left_anc {
            for r in &right_anc {
                if self.disjoint_properties.contains(&canonical_pair(l, r)) {
                    return true;
                }
            }
        }
        false
    }

    fn ancestors_of_class<'a>(&'a self, class: &'a str) -> Vec<&'a str> {
        let mut out = vec![class];
        if let Some(anc) = self.class_ancestors.get(class) {
            for item in anc {
                if item.as_str() != class {
                    out.push(item.as_str());
                }
            }
        }
        out
    }

    fn descendants_of_class<'a>(&'a self, class: &'a str) -> Vec<&'a str> {
        let mut out = vec![class];
        if let Some(desc) = self.class_descendants.get(class) {
            for item in desc {
                if item.as_str() != class {
                    out.push(item.as_str());
                }
            }
        }
        out
    }

    fn ancestors_of_prop<'a>(&'a self, prop: &'a str) -> Vec<&'a str> {
        let mut out = vec![prop];
        if let Some(anc) = self.prop_ancestors.get(prop) {
            for item in anc {
                if item.as_str() != prop {
                    out.push(item.as_str());
                }
            }
        }
        out
    }

    fn subclass_has_counterexample(
        &self,
        sub_class: &str,
        super_class: &str,
        stats: &ObservedStats,
    ) -> bool {
        // Direct or inherited disjointness between sub_class (or its descendants)
        // and super_class (or its ancestors).
        for sub_desc in self.descendants_of_class(sub_class) {
            if self.are_classes_disjoint(sub_desc, super_class) {
                return true;
            }
        }
        // Any observed instance of sub_class belonging to a class disjoint with super_class.
        if let Some(instances) = stats.closed_class_instances.get(sub_class) {
            for entity in instances {
                if let Some(classes) = stats.entity_classes.get(entity) {
                    for existing_class in classes {
                        if self.are_classes_disjoint(existing_class, super_class) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn subproperty_has_counterexample(
        &self,
        sub_prop: &str,
        super_prop: &str,
        stats: &ObservedStats,
    ) -> bool {
        if self.are_properties_disjoint(sub_prop, super_prop) {
            return true;
        }
        if let Some(sub_desc) = self.prop_descendants.get(sub_prop) {
            for desc in sub_desc {
                if self.are_properties_disjoint(desc, super_prop) {
                    return true;
                }
            }
        }
        // Check existing domain/range compatibility between sub_prop and super_prop.
        if let (Some(sub_doms), Some(sup_doms)) =
            (self.domains.get(sub_prop), self.domains.get(super_prop))
        {
            for sd in sub_doms {
                for pd in sup_doms {
                    if self.are_classes_disjoint(sd, pd) {
                        return true;
                    }
                }
            }
        }
        if let (Some(sub_rngs), Some(sup_rngs)) =
            (self.ranges.get(sub_prop), self.ranges.get(super_prop))
        {
            for sr in sub_rngs {
                for pr in sup_rngs {
                    if self.are_classes_disjoint(sr, pr) {
                        return true;
                    }
                }
            }
        }
        // Check observed subjects/objects of sub_prop against super_prop's domains/ranges.
        if let Some(sup_doms) = self.domains.get(super_prop)
            && let Some(subjects) = stats.prop_subjects.get(sub_prop)
        {
            for subj in subjects {
                if self.entity_conflicts_with_any_class(subj, sup_doms, stats) {
                    return true;
                }
            }
        }
        if let Some(sup_rngs) = self.ranges.get(super_prop)
            && let Some(objects) = stats.prop_objects.get(sub_prop)
        {
            for obj in objects {
                if self.entity_conflicts_with_any_class(obj, sup_rngs, stats) {
                    return true;
                }
            }
        }
        false
    }

    fn domain_has_counterexample(
        &self,
        property: &str,
        class: &str,
        stats: &ObservedStats,
    ) -> bool {
        if let Some(existing_doms) = self.domains.get(property) {
            for dom in existing_doms {
                if self.are_classes_disjoint(dom, class) {
                    return true;
                }
            }
        }
        if let Some(subjects) = stats.prop_subjects.get(property) {
            for subj in subjects {
                if self.entity_conflicts_with_class(subj, class, stats) {
                    return true;
                }
            }
        }
        false
    }

    fn range_has_counterexample(&self, property: &str, class: &str, stats: &ObservedStats) -> bool {
        if let Some(existing_rngs) = self.ranges.get(property) {
            for rng in existing_rngs {
                if self.are_classes_disjoint(rng, class) {
                    return true;
                }
            }
        }
        if let Some(objects) = stats.prop_objects.get(property) {
            for obj in objects {
                if self.entity_conflicts_with_class(obj, class, stats) {
                    return true;
                }
            }
        }
        false
    }

    fn entity_conflicts_with_class(
        &self,
        entity: &str,
        target_class: &str,
        stats: &ObservedStats,
    ) -> bool {
        stats.entity_classes.get(entity).is_some_and(|classes| {
            classes
                .iter()
                .any(|c| self.are_classes_disjoint(c, target_class))
        })
    }

    fn entity_conflicts_with_any_class(
        &self,
        entity: &str,
        target_classes: &BTreeSet<String>,
        stats: &ObservedStats,
    ) -> bool {
        target_classes
            .iter()
            .any(|target| self.entity_conflicts_with_class(entity, target, stats))
    }
}

struct ObservedStats {
    direct_class_instances: BTreeMap<String, BTreeSet<String>>,
    closed_class_instances: BTreeMap<String, BTreeSet<String>>,
    entity_classes: BTreeMap<String, BTreeSet<String>>,
    class_signatures: BTreeMap<String, BTreeSet<String>>,
    direct_prop_pairs: BTreeMap<String, BTreeSet<(String, String)>>,
    closed_prop_pairs: BTreeMap<String, BTreeSet<(String, String)>>,
    prop_subjects: BTreeMap<String, BTreeSet<String>>,
    prop_objects: BTreeMap<String, BTreeSet<String>>,
}

impl ObservedStats {
    fn build(facts: &[OntologyFact], theory: &OntologyTheory, meter: &mut WorkMeter) -> Self {
        let mut direct_class_instances: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut entity_classes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut entity_signatures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut direct_prop_pairs: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
        let mut prop_subjects: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut prop_objects: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for fact in facts {
            if !meter.charge(1) {
                break;
            }
            match fact {
                OntologyFact::InstanceOf { entity, class } => {
                    direct_class_instances
                        .entry(class.clone())
                        .or_default()
                        .insert(entity.clone());
                    entity_classes
                        .entry(entity.clone())
                        .or_default()
                        .insert(class.clone());
                }
                OntologyFact::Relation {
                    subject,
                    predicate,
                    object,
                } => {
                    direct_prop_pairs
                        .entry(predicate.clone())
                        .or_default()
                        .insert((subject.clone(), object.clone()));
                    prop_subjects
                        .entry(predicate.clone())
                        .or_default()
                        .insert(subject.clone());
                    prop_objects
                        .entry(predicate.clone())
                        .or_default()
                        .insert(object.clone());
                    entity_signatures
                        .entry(subject.clone())
                        .or_default()
                        .insert(format!("out:{predicate}"));
                    entity_signatures
                        .entry(object.clone())
                        .or_default()
                        .insert(format!("in:{predicate}"));
                }
                OntologyFact::Signature { entity, feature } => {
                    entity_signatures
                        .entry(entity.clone())
                        .or_default()
                        .insert(format!("sig:{feature}"));
                }
            }
        }

        // Propagate class instances upward along existing SubClassOf axioms.
        let mut closed_class_instances = direct_class_instances.clone();
        for (class, entities) in &direct_class_instances {
            if let Some(ancestors) = theory.class_ancestors.get(class) {
                for ancestor in ancestors {
                    if !meter.charge(1) {
                        break;
                    }
                    closed_class_instances
                        .entry(ancestor.clone())
                        .or_default()
                        .extend(entities.iter().cloned());
                }
            }
        }
        // Ensure entity_classes reflects closed class memberships too.
        for (class, entities) in &closed_class_instances {
            for entity in entities {
                entity_classes
                    .entry(entity.clone())
                    .or_default()
                    .insert(class.clone());
            }
        }

        // Propagate property pairs upward along existing SubPropertyOf axioms.
        let mut closed_prop_pairs = direct_prop_pairs.clone();
        for (prop, pairs) in &direct_prop_pairs {
            if let Some(ancestors) = theory.prop_ancestors.get(prop) {
                for ancestor in ancestors {
                    if !meter.charge(1) {
                        break;
                    }
                    closed_prop_pairs
                        .entry(ancestor.clone())
                        .or_default()
                        .extend(pairs.iter().cloned());
                }
            }
        }

        // Aggregate structural signatures per class from its direct instances.
        let mut class_signatures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (class, entities) in &direct_class_instances {
            let entry = class_signatures.entry(class.clone()).or_default();
            for entity in entities {
                if let Some(sigs) = entity_signatures.get(entity) {
                    entry.extend(sigs.iter().cloned());
                }
            }
        }
        // Also allow direct Signature facts keyed on class names themselves.
        for (class, sigs) in &entity_signatures {
            if direct_class_instances.contains_key(class) {
                class_signatures
                    .entry(class.clone())
                    .or_default()
                    .extend(sigs.iter().cloned());
            }
        }

        Self {
            direct_class_instances,
            closed_class_instances,
            entity_classes,
            class_signatures,
            direct_prop_pairs,
            closed_prop_pairs,
            prop_subjects,
            prop_objects,
        }
    }
}

fn propose_subclass_bridges(
    stats: &ObservedStats,
    theory: &OntologyTheory,
    budget: AbductionBudget,
    meter: &mut WorkMeter,
) -> Vec<ProposedBridgeAxiom> {
    let classes: Vec<&String> = stats.direct_class_instances.keys().collect();
    let mut proposals = Vec::new();

    for sub_class in &classes {
        let Some(sub_instances) = stats.direct_class_instances.get(*sub_class) else {
            continue;
        };
        if sub_instances.is_empty() {
            continue;
        }
        for super_class in &classes {
            if !meter.charge(1) {
                return proposals;
            }
            if sub_class == super_class
                || theory.is_subclass_entailed(sub_class, super_class)
                || theory.is_subclass_entailed(super_class, sub_class)
            {
                continue;
            }
            if theory.subclass_has_counterexample(sub_class, super_class, stats) {
                continue;
            }

            // Evidence path A: instance inclusion witnesses.
            let sup_instances = stats.closed_class_instances.get(*super_class);
            let mut best: Option<(u128, u32, Vec<BridgeWitness>, String)> = None;
            if let Some(sup_set) = sup_instances {
                let shared_instances: Vec<&String> = sub_instances.intersection(sup_set).collect();
                let count = saturating_usize_to_u32(shared_instances.len());
                let support_ppm =
                    scaled_ratio_ppm(shared_instances.len() as u128, sub_instances.len() as u128);
                // Break exact symmetric equivalence ties deterministically: prefer
                // narrower class as sub_class, or lexicographically greater sub_class.
                let asymmetric_ok = sub_instances.len() < sup_set.len()
                    || (sub_instances.len() == sup_set.len() && *sub_class > *super_class);
                if count >= budget.min_witness_count
                    && support_ppm >= budget.min_support_ppm
                    && asymmetric_ok
                {
                    let witnesses = shared_instances
                        .into_iter()
                        .take(bound_u32_to_usize(MAX_WITNESSES_PER_PROPOSAL))
                        .map(|entity| BridgeWitness {
                            witness_id: entity.clone(),
                            detail: format!("shared instance of {sub_class} and {super_class}"),
                        })
                        .collect();
                    let rationale = format!(
                        "{count}/{} instances of `{sub_class}` also witness `{super_class}`",
                        sub_instances.len()
                    );
                    best = Some((support_ppm, count, witnesses, rationale));
                }
            }

            // Evidence path B: co-occurring structural signature inclusion for
            // disconnected entity clusters sharing signatures.
            if best.is_none()
                && let (Some(sub_sigs), Some(sup_sigs)) = (
                    stats.class_signatures.get(*sub_class),
                    stats.class_signatures.get(*super_class),
                )
                && !sup_sigs.is_empty()
                && sub_sigs.len() > sup_sigs.len()
            {
                let shared_sigs: Vec<&String> = sub_sigs.intersection(sup_sigs).collect();
                let count = saturating_usize_to_u32(shared_sigs.len());
                let support_ppm =
                    scaled_ratio_ppm(shared_sigs.len() as u128, sup_sigs.len() as u128);
                if count >= budget.min_witness_count && support_ppm >= budget.min_support_ppm {
                    let witnesses = shared_sigs
                        .into_iter()
                        .take(bound_u32_to_usize(MAX_WITNESSES_PER_PROPOSAL))
                        .map(|sig| BridgeWitness {
                            witness_id: sig.clone(),
                            detail: format!(
                                "co-occurring structural signature shared by {sub_class} and {super_class}"
                            ),
                        })
                        .collect();
                    let rationale = format!(
                        "`{sub_class}` exhibits {count}/{} structural signatures of `{super_class}` with stricter specialization",
                        sup_sigs.len()
                    );
                    best = Some((support_ppm, count, witnesses, rationale));
                }
            }

            if let Some((support_ppm, witness_count, witnesses, rationale)) = best {
                proposals.push(build_proposal(
                    BridgeAxiomKind::SubClassOf {
                        sub_class: (*sub_class).clone(),
                        super_class: (*super_class).clone(),
                    },
                    support_ppm,
                    witness_count,
                    witnesses,
                    rationale,
                ));
            }
        }
    }

    proposals
}

fn propose_subproperty_bridges(
    stats: &ObservedStats,
    theory: &OntologyTheory,
    budget: AbductionBudget,
    meter: &mut WorkMeter,
) -> Vec<ProposedBridgeAxiom> {
    let props: Vec<&String> = stats.direct_prop_pairs.keys().collect();
    let mut proposals = Vec::new();

    for sub_prop in &props {
        let Some(sub_pairs) = stats.direct_prop_pairs.get(*sub_prop) else {
            continue;
        };
        if sub_pairs.is_empty() {
            continue;
        }
        for super_prop in &props {
            if !meter.charge(1) {
                return proposals;
            }
            if sub_prop == super_prop
                || theory.is_subproperty_entailed(sub_prop, super_prop)
                || theory.is_subproperty_entailed(super_prop, sub_prop)
            {
                continue;
            }
            if theory.subproperty_has_counterexample(sub_prop, super_prop, stats) {
                continue;
            }
            let Some(sup_pairs) = stats.closed_prop_pairs.get(*super_prop) else {
                continue;
            };
            let shared: Vec<&(String, String)> = sub_pairs.intersection(sup_pairs).collect();
            let count = saturating_usize_to_u32(shared.len());
            let support_ppm = scaled_ratio_ppm(shared.len() as u128, sub_pairs.len() as u128);
            let asymmetric_ok = sub_pairs.len() < sup_pairs.len()
                || (sub_pairs.len() == sup_pairs.len() && *sub_prop > *super_prop);

            if count >= budget.min_witness_count
                && support_ppm >= budget.min_support_ppm
                && asymmetric_ok
            {
                let witnesses = shared
                    .into_iter()
                    .take(bound_u32_to_usize(MAX_WITNESSES_PER_PROPOSAL))
                    .map(|(s, o)| BridgeWitness {
                        witness_id: format!("({s}, {o})"),
                        detail: format!("pair observed under both {sub_prop} and {super_prop}"),
                    })
                    .collect();
                let rationale = format!(
                    "{count}/{} pairs of `{sub_prop}` are also witnessed under `{super_prop}`",
                    sub_pairs.len()
                );
                proposals.push(build_proposal(
                    BridgeAxiomKind::SubPropertyOf {
                        sub_property: (*sub_prop).clone(),
                        super_property: (*super_prop).clone(),
                    },
                    support_ppm,
                    count,
                    witnesses,
                    rationale,
                ));
            }
        }
    }

    proposals
}

fn propose_domain_bridges(
    stats: &ObservedStats,
    theory: &OntologyTheory,
    budget: AbductionBudget,
    meter: &mut WorkMeter,
) -> Vec<ProposedBridgeAxiom> {
    let mut proposals = Vec::new();
    for (property, subjects) in &stats.prop_subjects {
        if subjects.is_empty() {
            continue;
        }
        for (class, instances) in &stats.closed_class_instances {
            if !meter.charge(1) {
                return proposals;
            }
            if theory.is_domain_entailed(property, class) {
                continue;
            }
            if theory.domain_has_counterexample(property, class, stats) {
                continue;
            }
            let shared: Vec<&String> = subjects.intersection(instances).collect();
            let count = saturating_usize_to_u32(shared.len());
            let support_ppm = scaled_ratio_ppm(shared.len() as u128, subjects.len() as u128);
            if count >= budget.min_witness_count && support_ppm >= budget.min_support_ppm {
                let witnesses = shared
                    .into_iter()
                    .take(bound_u32_to_usize(MAX_WITNESSES_PER_PROPOSAL))
                    .map(|entity| BridgeWitness {
                        witness_id: entity.clone(),
                        detail: format!("subject of {property} is an instance of {class}"),
                    })
                    .collect();
                let rationale = format!(
                    "{count}/{} subjects of `{property}` are instances of `{class}`",
                    subjects.len()
                );
                proposals.push(build_proposal(
                    BridgeAxiomKind::Domain {
                        property: property.clone(),
                        class: class.clone(),
                    },
                    support_ppm,
                    count,
                    witnesses,
                    rationale,
                ));
            }
        }
    }
    proposals
}

fn propose_range_bridges(
    stats: &ObservedStats,
    theory: &OntologyTheory,
    budget: AbductionBudget,
    meter: &mut WorkMeter,
) -> Vec<ProposedBridgeAxiom> {
    let mut proposals = Vec::new();
    for (property, objects) in &stats.prop_objects {
        if objects.is_empty() {
            continue;
        }
        for (class, instances) in &stats.closed_class_instances {
            if !meter.charge(1) {
                return proposals;
            }
            if theory.is_range_entailed(property, class) {
                continue;
            }
            if theory.range_has_counterexample(property, class, stats) {
                continue;
            }
            let shared: Vec<&String> = objects.intersection(instances).collect();
            let count = saturating_usize_to_u32(shared.len());
            let support_ppm = scaled_ratio_ppm(shared.len() as u128, objects.len() as u128);
            if count >= budget.min_witness_count && support_ppm >= budget.min_support_ppm {
                let witnesses = shared
                    .into_iter()
                    .take(bound_u32_to_usize(MAX_WITNESSES_PER_PROPOSAL))
                    .map(|entity| BridgeWitness {
                        witness_id: entity.clone(),
                        detail: format!("object of {property} is an instance of {class}"),
                    })
                    .collect();
                let rationale = format!(
                    "{count}/{} objects of `{property}` are instances of `{class}`",
                    objects.len()
                );
                proposals.push(build_proposal(
                    BridgeAxiomKind::Range {
                        property: property.clone(),
                        class: class.clone(),
                    },
                    support_ppm,
                    count,
                    witnesses,
                    rationale,
                ));
            }
        }
    }
    proposals
}

/// Remove weaker proposals already entailed by a more specific candidate in the
/// same proposal batch together with the existing hierarchy.
fn prune_non_minimal(
    proposals: Vec<ProposedBridgeAxiom>,
    theory: &OntologyTheory,
) -> Vec<ProposedBridgeAxiom> {
    let mut kept = Vec::with_capacity(proposals.len());
    for (idx, candidate) in proposals.iter().enumerate() {
        let is_redundant = proposals.iter().enumerate().any(|(other_idx, other)| {
            other_idx != idx && dominates(&other.axiom, &candidate.axiom, theory)
        });
        if !is_redundant {
            kept.push(candidate.clone());
        }
    }
    kept
}

fn dominates(
    stronger: &BridgeAxiomKind,
    weaker: &BridgeAxiomKind,
    theory: &OntologyTheory,
) -> bool {
    match (stronger, weaker) {
        (
            BridgeAxiomKind::SubClassOf {
                sub_class: s1,
                super_class: p1,
            },
            BridgeAxiomKind::SubClassOf {
                sub_class: s2,
                super_class: p2,
            },
        ) => s1 == s2 && p1 != p2 && theory.is_subclass_entailed(p1, p2),
        (
            BridgeAxiomKind::SubPropertyOf {
                sub_property: s1,
                super_property: p1,
            },
            BridgeAxiomKind::SubPropertyOf {
                sub_property: s2,
                super_property: p2,
            },
        ) => s1 == s2 && p1 != p2 && theory.is_subproperty_entailed(p1, p2),
        (
            BridgeAxiomKind::Domain {
                property: p1,
                class: c1,
            },
            BridgeAxiomKind::Domain {
                property: p2,
                class: c2,
            },
        ) => p1 == p2 && c1 != c2 && theory.is_subclass_entailed(c1, c2),
        (
            BridgeAxiomKind::Range {
                property: p1,
                class: c1,
            },
            BridgeAxiomKind::Range {
                property: p2,
                class: c2,
            },
        ) => p1 == p2 && c1 != c2 && theory.is_subclass_entailed(c1, c2),
        _ => false,
    }
}

fn build_proposal(
    axiom: BridgeAxiomKind,
    support_ppm: u128,
    witness_count: u32,
    witnesses: Vec<BridgeWitness>,
    rationale: String,
) -> ProposedBridgeAxiom {
    let id = proposal_digest(&axiom);
    ProposedBridgeAxiom {
        id,
        axiom,
        status: EpistemicStatus::Proposed,
        support_ppm,
        witness_count,
        witnesses,
        rationale,
        counterexample_checked: true,
    }
}

fn compute_closure(
    parents: &BTreeMap<String, BTreeSet<String>>,
    max_depth: u32,
    meter: &mut WorkMeter,
) -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let mut ancestors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (node, direct) in parents {
        let entry = ancestors.entry(node.clone()).or_default();
        entry.insert(node.clone());
        entry.extend(direct.iter().cloned());
    }

    for _step in 0..max_depth {
        let mut changed = false;
        let keys: Vec<String> = ancestors.keys().cloned().collect();
        for key in keys {
            if !meter.charge(1) {
                break;
            }
            let current: Vec<String> = ancestors
                .get(&key)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default();
            let mut to_add = Vec::new();
            for anc in &current {
                if let Some(super_ancs) = ancestors.get(anc) {
                    for super_anc in super_ancs {
                        if !current.contains(super_anc) {
                            to_add.push(super_anc.clone());
                        }
                    }
                }
            }
            if !to_add.is_empty()
                && let Some(entry) = ancestors.get_mut(&key)
            {
                for item in to_add {
                    if entry.insert(item) {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut descendants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (sub, ancs) in &ancestors {
        for anc in ancs {
            descendants
                .entry(anc.clone())
                .or_default()
                .insert(sub.clone());
        }
    }
    (ancestors, descendants)
}

fn propagate_disjoint(
    raw: &[(String, String)],
    descendants: &BTreeMap<String, BTreeSet<String>>,
    meter: &mut WorkMeter,
) -> BTreeSet<(String, String)> {
    let mut closed = BTreeSet::new();
    for (left, right) in raw {
        let left_desc: Vec<&str> = descendants
            .get(left)
            .map(|set| set.iter().map(String::as_str).collect())
            .unwrap_or_else(|| vec![left.as_str()]);
        let right_desc: Vec<&str> = descendants
            .get(right)
            .map(|set| set.iter().map(String::as_str).collect())
            .unwrap_or_else(|| vec![right.as_str()]);
        for l in &left_desc {
            for r in &right_desc {
                if !meter.charge(1) {
                    return closed;
                }
                closed.insert(canonical_pair(l, r));
            }
        }
    }
    closed
}

fn propagate_property_typing(
    raw: &BTreeMap<String, BTreeSet<String>>,
    prop_ancestors: &BTreeMap<String, BTreeSet<String>>,
    class_ancestors: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut closed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let all_props: BTreeSet<&String> = raw.keys().chain(prop_ancestors.keys()).collect();
    for prop in all_props {
        let mut classes = BTreeSet::new();
        let ancestors: Vec<&str> = prop_ancestors
            .get(prop)
            .map(|set| set.iter().map(String::as_str).collect())
            .unwrap_or_else(|| vec![prop.as_str()]);
        for anc_prop in ancestors {
            if let Some(direct_classes) = raw.get(anc_prop) {
                for cls in direct_classes {
                    classes.insert(cls.clone());
                    if let Some(cls_ancs) = class_ancestors.get(cls) {
                        classes.extend(cls_ancs.iter().cloned());
                    }
                }
            }
        }
        if !classes.is_empty() {
            closed.insert(prop.clone(), classes);
        }
    }
    closed
}

fn canonical_pair(left: &str, right: &str) -> (String, String) {
    if left <= right {
        (left.to_owned(), right.to_owned())
    } else {
        (right.to_owned(), left.to_owned())
    }
}

fn proposal_digest(axiom: &BridgeAxiomKind) -> String {
    let key = axiom.canonical_key();
    let mut hasher = mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
    hasher.update(b"mneme-datalog.bridge-axiom.v1\0");
    hasher.update(key.as_bytes());
    let digest = hasher.finish();
    let prefix = digest.get(..8).unwrap_or(&digest);
    format!("bridge-{}", hex_encode(prefix))
}

fn scaled_ratio_ppm(numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    numerator
        .saturating_mul(ABDUCTION_SCORE_SCALE)
        .checked_div(denominator)
        .unwrap_or(0)
        .min(ABDUCTION_SCORE_SCALE)
}

fn bound_u32_to_usize(value: u32) -> usize {
    if u128::from(value) >= usize::MAX as u128 {
        usize::MAX
    } else {
        value as usize
    }
}

fn saturating_usize_to_u32(value: usize) -> u32 {
    if value as u128 >= u128::from(u32::MAX) {
        u32::MAX
    } else {
        value as u32
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst(entity: &str, class: &str) -> OntologyFact {
        OntologyFact::InstanceOf {
            entity: entity.to_owned(),
            class: class.to_owned(),
        }
    }

    fn rel(subject: &str, predicate: &str, object: &str) -> OntologyFact {
        OntologyFact::Relation {
            subject: subject.to_owned(),
            predicate: predicate.to_owned(),
            object: object.to_owned(),
        }
    }

    fn sig(entity: &str, feature: &str) -> OntologyFact {
        OntologyFact::Signature {
            entity: entity.to_owned(),
            feature: feature.to_owned(),
        }
    }

    #[test]
    fn proposes_all_four_bridge_kinds_strictly_as_proposed() {
        let facts = vec![
            // SubClassOf(SeniorEngineer, Engineer) via shared instances
            inst("alice", "SeniorEngineer"),
            inst("bob", "SeniorEngineer"),
            inst("alice", "Engineer"),
            inst("bob", "Engineer"),
            inst("carol", "Engineer"),
            // Target class for Range
            inst("svc_a", "Service"),
            inst("svc_b", "Service"),
            // SubPropertyOf(maintains_critically, maintains) + Domain(maintains, Engineer) + Range(maintains, Service)
            rel("alice", "maintains_critically", "svc_a"),
            rel("bob", "maintains_critically", "svc_b"),
            rel("alice", "maintains", "svc_a"),
            rel("bob", "maintains", "svc_b"),
            rel("carol", "maintains", "svc_a"),
        ];

        let proposals = abduce_bridge_axioms(&facts, &[], AbductionBudget::default());
        assert!(!proposals.is_empty());
        for proposal in &proposals {
            assert_eq!(proposal.status, EpistemicStatus::Proposed);
            assert!(proposal.counterexample_checked);
            assert!(proposal.witness_count >= DEFAULT_MIN_WITNESS_COUNT);
            assert!(proposal.support_ppm >= DEFAULT_MIN_SUPPORT_PPM);
        }

        let kinds: BTreeSet<BridgeAxiomKind> = proposals.iter().map(|p| p.axiom.clone()).collect();
        assert!(kinds.contains(&BridgeAxiomKind::SubClassOf {
            sub_class: "SeniorEngineer".to_owned(),
            super_class: "Engineer".to_owned(),
        }));
        assert!(kinds.contains(&BridgeAxiomKind::SubPropertyOf {
            sub_property: "maintains_critically".to_owned(),
            super_property: "maintains".to_owned(),
        }));
        assert!(kinds.contains(&BridgeAxiomKind::Domain {
            property: "maintains".to_owned(),
            class: "Engineer".to_owned(),
        }));
        assert!(kinds.contains(&BridgeAxiomKind::Range {
            property: "maintains".to_owned(),
            class: "Service".to_owned(),
        }));

        // Preview rule conversion stays range-restricted and tagged proposed-bridge:.
        let rule = bridge_axiom_to_datalog_rule(&proposals[0]);
        assert!(rule.id.starts_with("proposed-bridge:"));
    }

    #[test]
    fn disjoint_axioms_block_counterexample_bridges_including_inherited_disjointness() {
        let facts = vec![
            inst("e1", "BotAccount"),
            inst("e2", "BotAccount"),
            inst("e1", "User"),
            inst("e2", "User"),
            inst("e3", "User"),
            rel("e1", "authored", "doc1"),
            rel("e2", "authored", "doc2"),
            rel("e1", "reviewed", "doc1"),
            rel("e2", "reviewed", "doc2"),
            rel("e3", "reviewed", "doc1"),
        ];
        let existing = vec![
            OntologyAxiom::SubClassOf {
                sub_class: "BotAccount".to_owned(),
                super_class: "AutomatedAgent".to_owned(),
            },
            OntologyAxiom::DisjointClasses {
                left: "AutomatedAgent".to_owned(),
                right: "User".to_owned(),
            },
            OntologyAxiom::DisjointProperties {
                left: "authored".to_owned(),
                right: "reviewed".to_owned(),
            },
        ];

        let proposals = abduce_bridge_axioms(&facts, &existing, AbductionBudget::default());
        let kinds: BTreeSet<BridgeAxiomKind> = proposals.iter().map(|p| p.axiom.clone()).collect();

        // Inherited disjointness (BotAccount ⊑ AutomatedAgent ⊥ User) blocks SubClassOf(BotAccount, User).
        assert!(!kinds.contains(&BridgeAxiomKind::SubClassOf {
            sub_class: "BotAccount".to_owned(),
            super_class: "User".to_owned(),
        }));
        // DisjointProperties(authored, reviewed) blocks SubPropertyOf(authored, reviewed).
        assert!(!kinds.contains(&BridgeAxiomKind::SubPropertyOf {
            sub_property: "authored".to_owned(),
            super_property: "reviewed".to_owned(),
        }));
        // Domain(authored, User) is also blocked because e1/e2 are AutomatedAgent ⊥ User!
        assert!(!kinds.contains(&BridgeAxiomKind::Domain {
            property: "authored".to_owned(),
            class: "User".to_owned(),
        }));
    }

    #[test]
    fn signature_witnesses_bridge_disconnected_clusters_and_minimality_prunes_redundant_superclasses()
     {
        let facts = vec![
            // Disconnected clusters: CancerCell and Cell share structural signatures,
            // and CancerCell carries extra specialization signature `uncontrolled_division`.
            inst("c1", "CancerCell"),
            inst("c2", "CancerCell"),
            sig("c1", "has_membrane"),
            sig("c1", "has_dna"),
            sig("c1", "uncontrolled_division"),
            sig("c2", "has_membrane"),
            sig("c2", "has_dna"),
            inst("n1", "Cell"),
            inst("n2", "Cell"),
            sig("n1", "has_membrane"),
            sig("n2", "has_dna"),
            inst("o1", "OrganismPart"),
            inst("o2", "OrganismPart"),
            sig("o1", "has_membrane"),
            sig("o2", "has_dna"),
        ];
        // Existing hierarchy: Cell ⊑ OrganismPart.
        let existing = vec![OntologyAxiom::SubClassOf {
            sub_class: "Cell".to_owned(),
            super_class: "OrganismPart".to_owned(),
        }];

        let proposals = abduce_bridge_axioms(&facts, &existing, AbductionBudget::default());
        let kinds: BTreeSet<BridgeAxiomKind> = proposals.iter().map(|p| p.axiom.clone()).collect();

        // Proposes minimal SubClassOf(CancerCell, Cell) and prunes weaker SubClassOf(CancerCell, OrganismPart).
        assert!(kinds.contains(&BridgeAxiomKind::SubClassOf {
            sub_class: "CancerCell".to_owned(),
            super_class: "Cell".to_owned(),
        }));
        assert!(!kinds.contains(&BridgeAxiomKind::SubClassOf {
            sub_class: "CancerCell".to_owned(),
            super_class: "OrganismPart".to_owned(),
        }));
    }

    #[test]
    fn abduction_is_deterministic_bounded_and_rejects_invalid_budget() {
        let bad = AbductionBudget {
            max_proposals: 0,
            ..AbductionBudget::default()
        };
        assert!(try_abduce_bridge_axioms(&[], &[], bad).is_err());
        assert!(abduce_bridge_axioms(&[], &[], bad).is_empty());

        let facts = vec![
            inst("a1", "Sub"),
            inst("a2", "Sub"),
            inst("a1", "Sup"),
            inst("a2", "Sup"),
            inst("a3", "Sup"),
        ];
        let run1 = abduce_bridge_axioms(&facts, &[], AbductionBudget::default());
        let run2 = abduce_bridge_axioms(&facts, &[], AbductionBudget::default());
        assert_eq!(run1, run2);
        assert_eq!(run1.len(), 1);
        assert_eq!(run1[0].status, EpistemicStatus::Proposed);
    }
}

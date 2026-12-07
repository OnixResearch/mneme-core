//! On-demand transitive provenance over the derivation hypergraph.
//!
//! Evaluation records O(1) local provenance per rule firing: a premise that
//! names a materialized fact carries no copy of that fact's transitive
//! canonical roots or sources, and a derived fact keeps only the provenance its
//! own supports add. The transitive sets are folded here, only when a caller
//! reads supports (query rows, explanations, minimal environments), by a walk
//! over the supports reachable from the premise fact.
//!
//! Union is idempotent and monotone, so the reachable-set fold equals the least
//! fixpoint eager propagation reached, recursive cycles included.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Rule id of the support a canonical base row gets from its own record.
pub(crate) const CANONICAL_RULE_ID: &str = "canonical";

type RowMap = std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>;

/// Ground-fact lookup over one of the crate's fact-map shapes.
pub(crate) trait FactLookup {
    fn fact(&self, predicate: &str, terms: &[mneme_core::Value]) -> Option<&crate::FactData>;
}

impl FactLookup for std::collections::BTreeMap<String, RowMap> {
    fn fact(&self, predicate: &str, terms: &[mneme_core::Value]) -> Option<&crate::FactData> {
        self.get(predicate)?.get(terms)
    }
}

impl FactLookup for std::collections::BTreeMap<String, crate::engine::FactStore> {
    fn fact(&self, predicate: &str, terms: &[mneme_core::Value]) -> Option<&crate::FactData> {
        self.get(predicate)?.rows.get(terms)
    }
}

/// Every canonical record and source/revision root one fact rests on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Closure {
    pub(crate) roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub(crate) sources: std::collections::BTreeSet<crate::SourceKey>,
}

type FactSlot<'a> = (&'a str, &'a [mneme_core::Value]);

/// Premise facts one support names; a canonical support's premise is its record.
fn premise_slots(support: &crate::Derivation) -> impl Iterator<Item = FactSlot<'_>> {
    let is_leaf = support.rule_id == CANONICAL_RULE_ID;
    support
        .premises
        .iter()
        .filter(move |premise| !is_leaf && !premise.absent)
        .map(|premise| (premise.predicate.as_str(), premise.terms.as_slice()))
}

/// The provenance one stored fact and its supports record themselves.
fn local_roots(data: &crate::FactData) -> impl Iterator<Item = mneme_core::RecordId> + '_ {
    let premises = data.supports.iter().flat_map(|support| &support.premises);
    data.canonical_roots.iter().copied().chain(
        premises
            .filter(|premise| !premise.absent)
            .flat_map(|premise| premise.canonical_roots.iter().copied()),
    )
}

fn local_sources(data: &crate::FactData) -> impl Iterator<Item = crate::SourceKey> + '_ {
    let premise_sources = data
        .supports
        .iter()
        .flat_map(|support| &support.premises)
        .filter(|premise| !premise.absent)
        .flat_map(|premise| premise.sources.iter().copied());
    let support_sources = data
        .supports
        .iter()
        .flat_map(|support| support.sources.iter().copied());
    data.sources
        .iter()
        .copied()
        .chain(support_sources)
        .chain(premise_sources)
}

/// Fold the transitive provenance of one fact over its reachable supports.
///
/// A missing fact contributes nothing; a canonical support is a leaf whose
/// premise names the record itself rather than another fact.
pub(crate) fn fact_closure<'a, L>(
    facts: &'a L,
    predicate: &'a str,
    terms: &'a [mneme_core::Value],
) -> Closure
where
    L: FactLookup + ?Sized,
{
    let mut visited: std::collections::BTreeSet<FactSlot<'a>> = std::collections::BTreeSet::new();
    let mut pending: Vec<FactSlot<'a>> = vec![(predicate, terms)];
    let mut closure = Closure::default();
    while let Some(slot) = pending.pop() {
        if !visited.insert(slot) {
            continue;
        }
        if let Some(data) = facts.fact(slot.0, slot.1) {
            pending.extend(data.supports.iter().flat_map(premise_slots));
            closure.roots.extend(local_roots(data));
            closure.sources.extend(local_sources(data));
        }
    }
    closure
}

/// `premise` and its support's sources extended with `closure`.
fn with_closure(premise: crate::Premise, closure: &Closure) -> crate::Premise {
    crate::Premise {
        canonical_roots: premise
            .canonical_roots
            .into_iter()
            .chain(closure.roots.iter().copied())
            .collect(),
        sources: premise
            .sources
            .into_iter()
            .chain(closure.sources.iter().copied())
            .collect(),
        ..premise
    }
}

/// `derivation` with every fact premise extended by the closure `closure_of` gives.
pub(crate) fn derivation_with<F>(derivation: crate::Derivation, closure_of: F) -> crate::Derivation
where
    F: Fn(&crate::Premise) -> Option<Closure>,
{
    if derivation.rule_id == CANONICAL_RULE_ID {
        return derivation;
    }
    let premises: Vec<crate::Premise> = derivation
        .premises
        .into_iter()
        .map(|premise| {
            let closure = (!premise.absent).then(|| closure_of(&premise)).flatten();
            match closure {
                Some(closure) => with_closure(premise, &closure),
                None => premise,
            }
        })
        .collect();
    let sources = derivation
        .sources
        .into_iter()
        .chain(
            premises
                .iter()
                .flat_map(|premise| premise.sources.iter().copied()),
        )
        .collect();
    crate::Derivation {
        premises,
        sources,
        ..derivation
    }
}

/// One support with every fact premise carrying its transitive roots and sources.
pub(crate) fn resolved<L>(facts: &L, derivation: crate::Derivation) -> crate::Derivation
where
    L: FactLookup + ?Sized,
{
    derivation_with(derivation, |premise| {
        Some(fact_closure(facts, &premise.predicate, &premise.terms))
    })
}

/// A batch of supports drawn from `facts`, each resolved.
pub(crate) fn resolved_supports<L>(
    facts: &L,
    supports: Vec<crate::Derivation>,
) -> Vec<crate::Derivation>
where
    L: FactLookup + ?Sized,
{
    supports
        .into_iter()
        .map(|support| resolved(facts, support))
        .collect()
}

/// Query rows whose supports are all resolved.
pub(crate) fn resolved_rows<L>(facts: &L, rows: Vec<crate::QueryRow>) -> Vec<crate::QueryRow>
where
    L: FactLookup + ?Sized,
{
    rows.into_iter()
        .map(|row| crate::QueryRow {
            supports: resolved_supports(facts, row.supports),
            ..row
        })
        .collect()
}

type ClosureMap = std::collections::BTreeMap<crate::FactRef, Closure>;

/// Transitive provenance of every materialized row.
fn all_closures(
    facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
) -> ClosureMap {
    facts
        .iter()
        .flat_map(|(predicate, store)| {
            store.rows.keys().map(move |terms| {
                let closure = fact_closure(facts, predicate, terms);
                ((predicate.clone(), terms.clone()), closure)
            })
        })
        .collect()
}

fn materialized_fact(
    fact: &crate::FactRef,
    data: crate::FactData,
    closures: &ClosureMap,
) -> crate::FactData {
    let own = closures.get(fact);
    let closure_of = |premise: &crate::Premise| {
        closures
            .get(&(premise.predicate.clone(), premise.terms.clone()))
            .cloned()
    };
    crate::FactData {
        canonical_roots: data
            .canonical_roots
            .into_iter()
            .chain(own.into_iter().flat_map(|own| own.roots.iter().copied()))
            .collect(),
        sources: data
            .sources
            .into_iter()
            .chain(own.into_iter().flat_map(|own| own.sources.iter().copied()))
            .collect(),
        supports: data
            .supports
            .into_iter()
            .map(|support| derivation_with(support, closure_of))
            .collect(),
        ..data
    }
}

/// Facts and justifications with transitive provenance copied into every
/// stored premise, before e-graph canonicalization re-keys rows a premise names
/// by its original terms.
///
/// Only e-graph evaluation re-keys rows, so only it pays this eager cost.
pub(crate) fn materialized(
    facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    justifications: crate::JustificationGraph,
) -> (
    std::collections::BTreeMap<String, crate::engine::FactStore>,
    crate::JustificationGraph,
) {
    let closures = all_closures(&facts);
    let facts = facts
        .into_iter()
        .map(|(predicate, store)| {
            let rows = store
                .rows
                .into_iter()
                .map(|(terms, data)| {
                    let fact = (predicate.clone(), terms);
                    let data = materialized_fact(&fact, data, &closures);
                    (fact.1, data)
                })
                .collect();
            (predicate, crate::engine::FactStore { rows, ..store })
        })
        .collect();
    let justifications = justifications.with_materialized_premises(|fact| closures.get(fact));
    (facts, justifications)
}

//! On-demand transitive provenance over the derivation hypergraph.
//!
//! Evaluation records O(1) local provenance per rule firing: a premise that
//! names a materialized fact carries no copy of that fact's transitive
//! canonical roots or sources, and a derived fact keeps only the provenance its
//! own supports add. The transitive sets are folded here, only when a caller
//! reads supports (query rows, explanations, minimal environments).
//!
//! Union is idempotent and monotone, so the reachable-set fold equals the least
//! fixpoint eager propagation reached, recursive cycles included. A
//! [`Resolver`] computes it once per strongly connected component of the
//! support graph and memoizes it, so one read pass folds each fact at most
//! once, and it charges every fact it visits and every set element it builds
//! to a [`Meter`].
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Rule id of the support a canonical base row gets from its own record.
///
/// Reserved: a bundle rule may not use it. Leaves are recognized by
/// [`crate::NodeOrigin`], never by this name.
pub(crate) const CANONICAL_RULE_ID: &str = "canonical";

type RowMap = std::collections::BTreeMap<Vec<mneme_core::Value>, crate::FactData>;

/// Materialized rows by predicate, as a [`crate::Build`] keeps them.
pub(crate) type FactMap = std::collections::BTreeMap<String, RowMap>;

/// A stored fact named by borrowed predicate and terms.
pub(crate) type FactSlot<'a> = (&'a str, &'a [mneme_core::Value]);

/// Ground-fact lookup over one of the crate's fact-map shapes.
pub(crate) trait FactLookup {
    /// The stored key and row of `predicate(terms)`.
    fn entry(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<(FactSlot<'_>, &crate::FactData)>;
}

impl FactLookup for FactMap {
    fn entry(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<(FactSlot<'_>, &crate::FactData)> {
        let (predicate, rows) = self.get_key_value(predicate)?;
        let (terms, data) = rows.get_key_value(terms)?;
        Some(((predicate.as_str(), terms.as_slice()), data))
    }
}

impl FactLookup for std::collections::BTreeMap<String, crate::engine::FactStore> {
    fn entry(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<(FactSlot<'_>, &crate::FactData)> {
        let (predicate, store) = self.get_key_value(predicate)?;
        let (terms, data) = store.rows.get_key_value(terms)?;
        Some(((predicate.as_str(), terms.as_slice()), data))
    }
}

/// The rows a build serves layered over the rows an `at` instant hid.
///
/// A row valid at `at` can rest on a premise that is not, so provenance reads
/// both layers while queries read only the visible one.
pub(crate) struct Layered<'m> {
    pub(crate) visible: &'m FactMap,
    pub(crate) hidden: &'m FactMap,
}

impl FactLookup for Layered<'_> {
    fn entry(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<(FactSlot<'_>, &crate::FactData)> {
        self.visible
            .entry(predicate, terms)
            .or_else(|| self.hidden.entry(predicate, terms))
    }
}

/// Every canonical record and source/revision root one fact rests on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Closure {
    pub(crate) roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub(crate) sources: std::collections::BTreeSet<crate::SourceKey>,
}

impl Closure {
    fn elements(&self) -> usize {
        self.roots.len().saturating_add(self.sources.len())
    }

    fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.sources.is_empty()
    }

    /// This closure extended with `other`.
    fn with(self, other: &Closure) -> Closure {
        let Closure {
            mut roots,
            mut sources,
        } = self;
        roots.extend(other.roots.iter().copied());
        sources.extend(other.sources.iter().copied());
        Closure { roots, sources }
    }

    /// The work building or copying this closure costs: one unit per element,
    /// plus one.
    pub(crate) fn cost(&self) -> Result<u64, Exhausted> {
        u64::try_from(self.elements().saturating_add(1)).map_err(|_| Exhausted)
    }
}

/// A budget lineage work is charged to.
pub(crate) trait Meter {
    /// Charge `amount` units, or report the budget spent.
    fn charge(&mut self, amount: u64) -> bool;
}

impl Meter for crate::engine::Budget<'_> {
    fn charge(&mut self, amount: u64) -> bool {
        crate::engine::Budget::charge(self, amount)
    }
}

/// The budget of one read pass: the build's work and time limits, started
/// afresh, plus whether the reader cancelled.
pub(crate) struct ReadMeter<C> {
    work: u64,
    max_work: u64,
    max_time_ms: u128,
    start: std::time::Instant,
    is_cancelled: C,
    has_cancelled: bool,
}

impl<C: Fn() -> bool> ReadMeter<C> {
    pub(crate) fn new(limits: &crate::Limits, is_cancelled: C) -> Self {
        ReadMeter {
            work: 0,
            max_work: limits.max_work,
            max_time_ms: limits.max_time_ms,
            start: crate::engine::evaluation_start(),
            is_cancelled,
            has_cancelled: false,
        }
    }

    /// The error a read pass reports once this budget is spent.
    pub(crate) fn exhausted(&self) -> crate::Error {
        if self.has_cancelled {
            return crate::Error::Cancelled;
        }
        crate::Error::LimitExceeded(format!(
            "provenance resolution exceeded the read budget ({} work units, {} ms)",
            self.max_work, self.max_time_ms
        ))
    }
}

impl<C: Fn() -> bool> Meter for ReadMeter<C> {
    #[allow(unknown_lints, ambient_clock)] // wall-clock read budget is the query shell
    fn charge(&mut self, amount: u64) -> bool {
        if (self.is_cancelled)() {
            self.has_cancelled = true;
            return false;
        }
        match mneme_kernel::budget::charge(self.work, amount, self.max_work) {
            Some(work) => self.work = work,
            None => return false,
        }
        self.start.elapsed().as_millis() <= self.max_time_ms
    }
}

/// The meter a read pass charged ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

/// A support graph whose vertices are facts.
pub(crate) trait LineageGraph {
    type Slot: Ord + Clone;

    /// The provenance `slot` records itself, and the facts its supports name.
    /// A canonical leaf names none.
    fn visit(&self, slot: &Self::Slot) -> (Closure, Vec<Self::Slot>);
}

/// One vertex of a Tarjan walk.
struct Visit<S> {
    slot: S,
    index: usize,
    low: usize,
    is_on_stack: bool,
    local: Closure,
    successors: Vec<S>,
}

/// State of one Tarjan walk from a root.
struct Walk<S> {
    visits: Vec<Visit<S>>,
    index_of: std::collections::BTreeMap<S, usize>,
    stack: Vec<usize>,
    calls: Vec<(usize, usize)>,
}

/// Memoized transitive provenance over one [`LineageGraph`].
///
/// Each fact's closure is folded at most once: a closure is the union of its
/// strongly connected component's local provenance and its successor
/// components' closures, which the iterative Tarjan walk finishes first.
pub(crate) struct Resolver<G: LineageGraph> {
    graph: G,
    memo: std::collections::BTreeMap<G::Slot, std::rc::Rc<Closure>>,
}

impl<G: LineageGraph> Resolver<G> {
    pub(crate) fn new(graph: G) -> Self {
        Resolver {
            graph,
            memo: std::collections::BTreeMap::new(),
        }
    }

    /// The transitive provenance of `root`.
    pub(crate) fn closure<M: Meter + ?Sized>(
        &mut self,
        root: &G::Slot,
        meter: &mut M,
    ) -> Result<std::rc::Rc<Closure>, Exhausted> {
        if let Some(done) = self.memo.get(root) {
            return Ok(std::rc::Rc::clone(done));
        }
        let mut walk = Walk {
            visits: Vec::new(),
            index_of: std::collections::BTreeMap::new(),
            stack: Vec::new(),
            calls: Vec::new(),
        };
        self.enter(root.clone(), &mut walk, meter)?;
        while let Some(&(node, next)) = walk.calls.last() {
            let successor = walk
                .visits
                .get(node)
                .and_then(|visit| visit.successors.get(next))
                .cloned();
            match successor {
                Some(successor) => {
                    if let Some(call) = walk.calls.last_mut() {
                        call.1 = next.saturating_add(1);
                    }
                    self.follow(node, successor, &mut walk, meter)?;
                }
                None => self.leave(node, &mut walk, meter)?,
            }
        }
        self.memo.get(root).map(std::rc::Rc::clone).ok_or(Exhausted)
    }

    fn enter<M: Meter + ?Sized>(
        &self,
        slot: G::Slot,
        walk: &mut Walk<G::Slot>,
        meter: &mut M,
    ) -> Result<(), Exhausted> {
        if !meter.charge(1) {
            return Err(Exhausted);
        }
        let (local, successors) = self.graph.visit(&slot);
        let index = walk.visits.len();
        walk.index_of.insert(slot.clone(), index);
        walk.visits.push(Visit {
            slot,
            index,
            low: index,
            is_on_stack: true,
            local,
            successors,
        });
        walk.stack.push(index);
        walk.calls.push((index, 0));
        Ok(())
    }

    /// Step from `node` to `successor`: descend into an unseen fact, or lower
    /// `node`'s link to a fact still on the stack.
    fn follow<M: Meter + ?Sized>(
        &self,
        node: usize,
        successor: G::Slot,
        walk: &mut Walk<G::Slot>,
        meter: &mut M,
    ) -> Result<(), Exhausted> {
        if self.memo.contains_key(&successor) {
            return Ok(());
        }
        let Some(&seen) = walk.index_of.get(&successor) else {
            return self.enter(successor, walk, meter);
        };
        let seen_index = walk
            .visits
            .get(seen)
            .filter(|visit| visit.is_on_stack)
            .map(|visit| visit.index);
        if let (Some(seen_index), Some(visit)) = (seen_index, walk.visits.get_mut(node)) {
            visit.low = visit.low.min(seen_index);
        }
        Ok(())
    }

    /// Finish `node`: pass its link to its caller and close its component
    /// when it is the component's root.
    fn leave<M: Meter + ?Sized>(
        &mut self,
        node: usize,
        walk: &mut Walk<G::Slot>,
        meter: &mut M,
    ) -> Result<(), Exhausted> {
        walk.calls.pop();
        let Some((index, low)) = walk.visits.get(node).map(|visit| (visit.index, visit.low)) else {
            return Ok(());
        };
        if let Some(&(caller, _)) = walk.calls.last()
            && let Some(visit) = walk.visits.get_mut(caller)
        {
            visit.low = visit.low.min(low);
        }
        if low != index {
            return Ok(());
        }
        let split = walk
            .stack
            .iter()
            .rposition(|&member| member == node)
            .unwrap_or(0);
        let members = walk.stack.split_off(split);
        let closure = self.component_closure(&members, walk, meter)?;
        for member in members {
            if let Some(visit) = walk.visits.get_mut(member) {
                visit.is_on_stack = false;
                self.memo
                    .insert(visit.slot.clone(), std::rc::Rc::clone(&closure));
            }
        }
        Ok(())
    }

    /// The closure of one finished component: its members' local provenance
    /// and the memoized closures of the components it names.
    fn component_closure<M: Meter + ?Sized>(
        &self,
        members: &[usize],
        walk: &Walk<G::Slot>,
        meter: &mut M,
    ) -> Result<std::rc::Rc<Closure>, Exhausted> {
        let visits = members
            .iter()
            .filter_map(|&member| walk.visits.get(member))
            .collect::<Vec<_>>();
        let mut parts = visits
            .iter()
            .flat_map(|visit| &visit.successors)
            .filter_map(|successor| self.memo.get(successor))
            .collect::<Vec<_>>();
        parts.sort_by_key(|part| std::rc::Rc::as_ptr(part));
        parts.dedup_by(|left, right| std::rc::Rc::ptr_eq(left, right));
        let has_local = visits.iter().any(|visit| !visit.local.is_empty());
        if let ([only], false) = (parts.as_slice(), has_local) {
            return Ok(std::rc::Rc::clone(only));
        }
        parts.sort_by_key(|part| std::cmp::Reverse(part.elements()));
        let largest = parts
            .first()
            .map(|largest| Closure::clone(largest))
            .unwrap_or_default();
        let closure = parts
            .iter()
            .skip(1)
            .map(|part| part.as_ref())
            .chain(visits.iter().map(|visit| &visit.local))
            .fold(largest, Closure::with);
        if !meter.charge(closure.cost()?) {
            return Err(Exhausted);
        }
        Ok(std::rc::Rc::new(closure))
    }
}

/// Premise facts one support names.
fn premise_slots(support: &crate::Derivation) -> impl Iterator<Item = FactSlot<'_>> {
    support
        .premises
        .iter()
        .filter(|premise| !premise.absent)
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

/// The support graph of one fact map; a canonical row is a leaf.
pub(crate) struct FactGraph<'f, L: ?Sized> {
    facts: &'f L,
}

impl<'f, L: FactLookup + ?Sized> LineageGraph for FactGraph<'f, L> {
    type Slot = FactSlot<'f>;

    fn visit(&self, slot: &FactSlot<'f>) -> (Closure, Vec<FactSlot<'f>>) {
        let facts: &'f L = self.facts;
        let Some((_, data)) = facts.entry(slot.0, slot.1) else {
            return (Closure::default(), Vec::new());
        };
        let local = Closure {
            roots: local_roots(data).collect(),
            sources: local_sources(data).collect(),
        };
        let successors = if data.origin == crate::NodeOrigin::Derived {
            data.supports.iter().flat_map(premise_slots).collect()
        } else {
            Vec::new()
        };
        (local, successors)
    }
}

/// A memoized resolver over one fact map.
pub(crate) type FactResolver<'f, L> = Resolver<FactGraph<'f, L>>;

impl<'f, L: FactLookup + ?Sized> Resolver<FactGraph<'f, L>> {
    pub(crate) fn over(facts: &'f L) -> Self {
        Resolver::new(FactGraph { facts })
    }

    /// The transitive provenance of the fact `predicate(terms)`, empty when
    /// no such fact is stored.
    pub(crate) fn fact_closure<M: Meter + ?Sized>(
        &mut self,
        predicate: &str,
        terms: &[mneme_core::Value],
        meter: &mut M,
    ) -> Result<Option<std::rc::Rc<Closure>>, Exhausted> {
        let facts: &'f L = self.graph.facts;
        let Some((slot, _)) = facts.entry(predicate, terms) else {
            return Ok(None);
        };
        self.closure(&slot, meter).map(Some)
    }

    /// Whether `predicate(terms)` is a stored canonical leaf.
    fn is_leaf(&self, predicate: &str, terms: &[mneme_core::Value]) -> bool {
        self.graph
            .facts
            .entry(predicate, terms)
            .is_some_and(|(_, data)| data.origin == crate::NodeOrigin::Canonical)
    }

    /// The supports of `predicate(terms)`, each fact premise carrying its
    /// transitive roots and sources. A canonical leaf's supports name its
    /// record, so they are returned as they are.
    pub(crate) fn resolved_supports<M: Meter + ?Sized>(
        &mut self,
        fact: FactSlot<'_>,
        supports: Vec<crate::Derivation>,
        meter: &mut M,
    ) -> Result<Vec<crate::Derivation>, Exhausted> {
        if self.is_leaf(fact.0, fact.1) {
            return Ok(supports);
        }
        supports
            .into_iter()
            .map(|support| {
                derivation_with(support, |premise| {
                    self.fact_closure(&premise.predicate, &premise.terms, meter)
                })
            })
            .collect()
    }
}

/// `premise` extended with `closure`.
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

/// `derivation` with every present premise extended by the closure
/// `closure_of` gives, and its sources by its premises' sources.
pub(crate) fn derivation_with<F, E>(
    derivation: crate::Derivation,
    mut closure_of: F,
) -> Result<crate::Derivation, E>
where
    F: FnMut(&crate::Premise) -> Result<Option<std::rc::Rc<Closure>>, E>,
{
    let premises = derivation
        .premises
        .into_iter()
        .map(|premise| {
            if premise.absent {
                return Ok(premise);
            }
            Ok(match closure_of(&premise)? {
                Some(closure) => with_closure(premise, &closure),
                None => premise,
            })
        })
        .collect::<Result<Vec<crate::Premise>, E>>()?;
    let sources = derivation
        .sources
        .into_iter()
        .chain(
            premises
                .iter()
                .flat_map(|premise| premise.sources.iter().copied()),
        )
        .collect();
    Ok(crate::Derivation {
        premises,
        sources,
        ..derivation
    })
}

/// Query rows of `predicate` whose supports are all resolved, folding each
/// fact's closure at most once for the whole batch.
pub(crate) fn resolved_rows<L, M>(
    facts: &L,
    predicate: &str,
    rows: Vec<crate::QueryRow>,
    meter: &mut M,
) -> Result<Vec<crate::QueryRow>, Exhausted>
where
    L: FactLookup + ?Sized,
    M: Meter + ?Sized,
{
    let mut resolver = Resolver::over(facts);
    rows.into_iter()
        .map(|row| {
            let supports =
                resolver.resolved_supports((predicate, &row.values), row.supports, meter)?;
            Ok(crate::QueryRow { supports, ..row })
        })
        .collect()
}

/// The union of the transitive provenance of every present premise in
/// `premises`, folded with one memoized resolver.
pub(crate) fn premises_closure<L, M>(
    facts: &L,
    premises: &[crate::Premise],
    meter: &mut M,
) -> Result<Closure, Exhausted>
where
    L: FactLookup + ?Sized,
    M: Meter + ?Sized,
{
    let mut resolver = Resolver::over(facts);
    premises.iter().filter(|premise| !premise.absent).try_fold(
        Closure::default(),
        |kept, premise| {
            let closure = resolver.fact_closure(&premise.predicate, &premise.terms, meter)?;
            Ok(match closure {
                Some(closure) => kept.with(&closure),
                None => kept,
            })
        },
    )
}

/// Closures of re-keyed facts, keyed by the caller's borrowed names.
type RekeyedClosures<'r> = std::collections::BTreeMap<FactSlot<'r>, std::rc::Rc<Closure>>;

/// Closures of the `rekeyed` facts some stored premise or some justification
/// in `graph` names; a re-keyed row no premise names needs no fold.
fn rekeyed_closures<'r, M: Meter + ?Sized>(
    facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
    graph: &crate::JustificationGraph,
    rekeyed: &'r std::collections::BTreeSet<crate::FactRef>,
    meter: &mut M,
) -> Result<RekeyedClosures<'r>, Exhausted> {
    let names = rekeyed
        .iter()
        .map(|(predicate, terms)| (predicate.as_str(), terms.as_slice()))
        .collect::<Vec<FactSlot<'r>>>();
    let positions = names
        .iter()
        .enumerate()
        .map(|(position, name)| (*name, position))
        .collect::<std::collections::BTreeMap<FactSlot<'r>, usize>>();
    let mut named = facts
        .values()
        .flat_map(|store| store.rows.values())
        .flat_map(|data| data.supports.iter().flat_map(premise_slots))
        .filter_map(|slot| positions.get(&slot).copied())
        .collect::<std::collections::BTreeSet<usize>>();
    named.extend(
        rekeyed
            .iter()
            .enumerate()
            .filter(|(_, fact)| graph.names_premise(fact))
            .map(|(position, _)| position),
    );
    let mut resolver = Resolver::over(facts);
    named
        .into_iter()
        .filter_map(|position| names.get(position).copied())
        .filter_map(|slot| {
            resolver
                .fact_closure(slot.0, slot.1, meter)
                .map(|closure| closure.map(|closure| (slot, closure)))
                .transpose()
        })
        .collect()
}

/// Copy the transitive provenance of every fact in `rekeyed` into each stored
/// premise and each justification premise edge in `graph` that names it,
/// before e-graph canonicalization re-keys those rows.
///
/// A premise names its fact by the terms it had when it fired; once the row
/// moves to its canonical key, the lazy fold can no longer find it. Only the
/// premises naming a row the round actually re-keys are materialized, so a
/// round that re-keys nothing does no lineage work.
pub(crate) fn materialize_rekeyed<M: Meter + ?Sized>(
    facts: &mut std::collections::BTreeMap<String, crate::engine::FactStore>,
    graph: &mut crate::JustificationGraph,
    rekeyed: &std::collections::BTreeSet<crate::FactRef>,
    meter: &mut M,
) -> Result<(), Exhausted> {
    if rekeyed.is_empty() {
        return Ok(());
    }
    let closures = rekeyed_closures(facts, graph, rekeyed, meter)?;
    if closures.is_empty() {
        return Ok(());
    }
    let supports = facts
        .values_mut()
        .flat_map(|store| store.rows.values_mut())
        .flat_map(|data| data.supports.iter_mut());
    for support in supports {
        let premises = support
            .premises
            .iter_mut()
            .filter(|premise| !premise.absent);
        for premise in premises {
            let name = (premise.predicate.as_str(), premise.terms.as_slice());
            let Some(closure) = closures.get(&name) else {
                continue;
            };
            if !meter.charge(closure.cost()?) {
                return Err(Exhausted);
            }
            premise
                .canonical_roots
                .extend(closure.roots.iter().copied());
            premise.sources.extend(closure.sources.iter().copied());
            support.sources.extend(closure.sources.iter().copied());
        }
    }
    for fact in rekeyed {
        if let Some(closure) = closures.get(&(fact.0.as_str(), fact.1.as_slice())) {
            graph.materialize_premise(fact, closure, meter)?;
        }
    }
    Ok(())
}

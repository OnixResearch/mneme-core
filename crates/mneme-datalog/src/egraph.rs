//! Projection-local, epistemic-stratified relational e-graphs and congruence closure.
//!
//! Canonical workspace records are never mutated. Equivalence classes live strictly
//! inside a disposable projection build and are stratified into two union-find tiers:
//! - `accepted`: populated exclusively by `EpistemicStatus::Accepted` unions.
//! - `proposed`: overlays `accepted` with `EpistemicStatus::Proposed` unions.
//!
//! Any term canonicalized through an edge present only in `proposed`
//! (`find_accepted(v) != find_proposed(v)`) inherits `EpistemicStatus::Proposed`
//! via semiring conjunction (`Accepted × Proposed = Proposed`), preventing silent
//! epistemic promotion by construction.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Reserved synthetic head predicate for pure `Action::Union` rules.
pub const UNION_HEAD_PREDICATE: &str = "__egraph_union";
/// Default maximum congruence-closure rebuild rounds permitted per stratum.
pub const DEFAULT_MAX_EGRAPH_REBUILD_ROUNDS: u64 = 32;
/// Default maximum total e-graph union operations permitted in one build.
pub const DEFAULT_MAX_EGRAPH_UNIONS: u64 = 100_000;
/// Maximum nesting depth permitted in a [`TermExpr`] constructor tree.
pub const MAX_TERM_EXPR_DEPTH: u32 = 16;
/// Canonical Preserves record label for deterministic Skolem e-class identifiers.
pub const SKOLEM_ECLASS_LABEL: &str = "eclass";
const SKOLEM_HEX_LEN: usize = 16;
const MAX_ENODES_PER_TIER: usize = 200_000;
const MAX_MERGE_ASSERTIONS: usize = 200_000;
const MAX_EXPR_WORKLIST: usize = 4_096;

/// Configuration bounding projection-local e-graph equality saturation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EGraphConfig {
    /// Maximum congruence-closure rebuild rounds permitted per stratum.
    pub max_rebuild_rounds: u64,
    /// Maximum total e-graph union operations permitted in one build.
    pub max_unions: u64,
}

impl Default for EGraphConfig {
    fn default() -> Self {
        Self {
            max_rebuild_rounds: DEFAULT_MAX_EGRAPH_REBUILD_ROUNDS,
            max_unions: DEFAULT_MAX_EGRAPH_UNIONS,
        }
    }
}

/// An algebraic term expression for e-graph construction, rewriting, and extraction.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TermExpr {
    /// A leaf Datalog term (variable or constant value).
    Leaf(crate::Term),
    /// An algebraic constructor application `constructor(args...)`.
    Apply {
        constructor: String,
        args: Vec<TermExpr>,
    },
}

impl TermExpr {
    /// Construct a variable leaf expression.
    pub fn var(name: impl Into<String>) -> Self {
        Self::Leaf(crate::Term::var(name))
    }

    /// Construct a constant leaf expression.
    pub fn constant(value: mneme_core::Value) -> Self {
        Self::Leaf(crate::Term::constant(value))
    }

    /// Construct an algebraic constructor application expression.
    pub fn apply(constructor: impl Into<String>, args: Vec<TermExpr>) -> Self {
        Self::Apply {
            constructor: constructor.into(),
            args,
        }
    }

    /// Format this expression in canonical S-expression form (`(add x 0)`).
    pub fn display_sexp(&self) -> String {
        format_term_expr(self, false)
    }

    /// Format this expression in canonical call form (`add(x, 0)`).
    pub fn display_call(&self) -> String {
        format_term_expr(self, true)
    }
}

enum FormatStep<'a> {
    Visit(&'a TermExpr),
    Emit(&'static str),
}

fn format_term_expr(root: &TermExpr, is_call: bool) -> String {
    let mut out = String::new();
    let mut stack = Vec::with_capacity(32);
    stack.push(FormatStep::Visit(root));
    for _ in 0..MAX_EXPR_WORKLIST {
        let Some(step) = stack.pop() else {
            break;
        };
        if let FormatStep::Emit(text) = step {
            out.push_str(text);
        } else if let FormatStep::Visit(TermExpr::Leaf(term)) = step {
            out = format_leaf_term(term, out);
        } else if let FormatStep::Visit(TermExpr::Apply { constructor, args }) = step {
            let (next_stack, next_out) = push_apply_format(stack, out, constructor, args, is_call);
            stack = next_stack;
            out = next_out;
        }
    }
    out
}

fn push_apply_format<'a>(
    mut stack: Vec<FormatStep<'a>>,
    mut out: String,
    constructor: &str,
    args: &'a [TermExpr],
    is_call: bool,
) -> (Vec<FormatStep<'a>>, String) {
    if is_call {
        out.push_str(constructor);
        out.push('(');
        stack.push(FormatStep::Emit(")"));
        for (idx, arg) in args.iter().enumerate().rev() {
            stack.push(FormatStep::Visit(arg));
            if idx > 0 {
                stack.push(FormatStep::Emit(", "));
            }
        }
    } else if args.is_empty() {
        out.push('(');
        out.push_str(constructor);
        out.push(')');
    } else {
        out.push('(');
        out.push_str(constructor);
        stack.push(FormatStep::Emit(")"));
        for arg in args.iter().rev() {
            stack.push(FormatStep::Visit(arg));
            stack.push(FormatStep::Emit(" "));
        }
    }
    (stack, out)
}

fn format_leaf_term(term: &crate::Term, mut out: String) -> String {
    if let crate::Term::Variable(name) = term {
        out.push('?');
        out.push_str(name);
        out
    } else if let crate::Term::Constant(value) = term {
        format_value(value, out)
    } else {
        out
    }
}

fn format_value(value: &mneme_core::Value, mut out: String) -> String {
    if let Some(symbol) = value.as_symbol() {
        out.push_str(symbol.as_str());
    } else if let Some(text) = value.as_string() {
        out.push('"');
        out.push_str(text);
        out.push('"');
    } else if let Some(int_val) = value.as_integer() {
        out.push_str(&int_val.as_bigint().to_string());
    } else if let Some(flag) = value.as_boolean() {
        out.push_str(if flag { "true" } else { "false" });
    } else if let Some(record) = value.as_record() {
        out.push('<');
        if let Some(label) = record.label().as_symbol() {
            out.push_str(label.as_str());
        } else {
            out.push_str(&format!("{:?}", record.label()));
        }
        for field in record.fields() {
            out.push(' ');
            if let Some(s) = field.as_string() {
                out.push('"');
                out.push_str(s);
                out.push('"');
            } else {
                out.push_str(&format!("{field:?}"));
            }
        }
        out.push('>');
    } else {
        out.push_str(&format!("{value:?}"));
    }
    out
}

/// How an e-graph union action records and propagates merge provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeProvenanceMode {
    /// Record merge evidence in [`EClassTable`] for proof inspection without
    /// injecting merge premises into re-keyed Datalog rows.
    EGraphOnly,
    /// Record merge evidence in [`EClassTable`] AND attach explicit `same_entity`
    /// merge premises onto every re-keyed row and derived join traversing the edge.
    TrackedEntity,
}

/// One evidence-backed equivalence assertion recorded when a union or entity-merge
/// rule fires in the epistemic e-graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeAssertion {
    /// First entity/value (deterministically ordered so `left <= right`).
    pub left: mneme_core::Value,
    /// Second entity/value (deterministically ordered so `left <= right`).
    pub right: mneme_core::Value,
    /// Rule identifier that admitted this equivalence edge.
    pub rule_id: String,
    /// Epistemic status of this merge edge (`Accepted` or `Proposed`).
    pub epistemic: crate::EpistemicStatus,
    /// Whether this edge propagates explicit merge premises onto re-keyed rows.
    pub provenance_mode: MergeProvenanceMode,
    /// Canonical assertion or relation record IDs grounding this merge edge.
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    /// Corroborating source/revision roots backing this merge edge.
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    /// Originating vault aliases backing this merge edge.
    pub vaults: std::collections::BTreeSet<String>,
    /// Structured coalesced valid-time validity of this merge edge.
    pub validity: crate::FactValidity,
    /// Scope in which this merge assertion was admitted.
    pub scope: Option<mneme_core::ScopeId>,
}

impl MergeAssertion {
    /// Construct a normalized [`MergeAssertion`] with `left <= right`.
    pub fn normalized(mut self) -> Self {
        if self.left > self.right {
            std::mem::swap(&mut self.left, &mut self.right);
        }
        self
    }

    fn sort_key(&self) -> impl Ord + '_ {
        (
            &self.left,
            &self.right,
            &self.rule_id,
            self.epistemic,
            self.provenance_mode,
            &self.canonical_roots,
            &self.sources,
            &self.vaults,
            self.validity.to_temporal_parameters(),
            &self.scope,
        )
    }
}

impl PartialOrd for MergeAssertion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MergeAssertion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

/// Deterministic, minimal-stratum witness chain of [`MergeAssertion`] edges
/// proving that two values belong to the same equivalence class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeProof {
    pub from: mneme_core::Value,
    pub to: mneme_core::Value,
    pub epistemic: crate::EpistemicStatus,
    pub edges: Vec<MergeAssertion>,
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    pub vaults: std::collections::BTreeSet<String>,
    pub validity: crate::FactValidity,
}

/// An equality-saturation action executed when a rule body matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Merge the equivalence classes of `left` and `right` in the projection-local
    /// epistemic-stratified e-graph.
    Union {
        left: crate::Term,
        right: crate::Term,
    },
    /// Evidence-backed entity equivalence merge: unions `left` and `right` in the
    /// epistemic e-graph, records the full [`MergeAssertion`] evidence, and attaches
    /// explicit `same_entity` merge provenance onto every re-keyed row and derived
    /// join traversing this equivalence edge.
    ///
    /// When `epistemic_cap` is `Some(EpistemicStatus::Proposed)`, the merge is capped
    /// to the `Proposed` overlay tier (for alias-derived equivalence proposals) and
    /// can never silently promote into `Accepted`.
    MergeEntity {
        left: crate::Term,
        right: crate::Term,
        epistemic_cap: Option<crate::EpistemicStatus>,
    },
    /// Evaluate two algebraic term expressions, hashconsing any intermediate e-nodes
    /// as Skolem e-classes, and union their root e-classes in the rule's epistemic tier.
    UnionExpr { left: TermExpr, right: TermExpr },
    /// Materialize/hashcons an e-node `constructor(args...)` into its deterministic
    /// Skolem e-class ID, optionally binding `bind` for subsequent actions and the rule head.
    Make {
        constructor: String,
        args: Vec<TermExpr>,
        bind: Option<String>,
    },
}

/// One algebraic e-node `constructor(args...)` with canonical e-class argument IDs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ENode {
    pub constructor: String,
    pub args: Vec<mneme_core::Value>,
}

/// One stored e-node entry with its output e-class ID and epistemic status.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoredENode {
    pub node: ENode,
    pub eclass: mneme_core::Value,
    pub status: crate::EpistemicStatus,
}

/// Compute the deterministic BLAKE3-hashed Skolem e-class identifier
/// `<eclass "<16-hex>">` for `(constructor, canonical_args)`.
pub fn skolem_eclass_id(
    constructor: &str,
    canonical_args: &[mneme_core::Value],
) -> mneme_core::Value {
    let payload = mneme_core::Value::record_named(
        "egraph-enode",
        vec![
            mneme_core::Value::string(constructor.to_owned()),
            mneme_core::Value::sequence(canonical_args.to_vec()),
        ],
    );
    let full_hex = mneme_core::ContentDigest::of_payload(&payload).to_hex();
    let short_hex: String = full_hex.chars().take(SKOLEM_HEX_LEN).collect();
    mneme_core::Value::record_named(
        SKOLEM_ECLASS_LABEL,
        vec![mneme_core::Value::string(short_hex)],
    )
}

/// Whether `value` is a deterministic Skolem e-class record `<eclass "<hex>">`.
pub fn is_skolem_eclass_id(value: &mneme_core::Value) -> bool {
    value.as_record().is_some_and(|record| {
        record.label() == &mneme_core::Value::symbol(SKOLEM_ECLASS_LABEL)
            && record.fields().len() == 1
            && record
                .fields()
                .first()
                .is_some_and(|field| field.as_string().is_some())
    })
}

/// Cost model guiding cycle-safe bottom-up extraction from an [`EClassTable`].
pub trait CostModel {
    /// Cost of extracting a concrete leaf value.
    fn leaf_cost(&self, value: &mneme_core::Value) -> u64;
    /// Cost of extracting an algebraic e-node given the costs of its children.
    fn node_cost(&self, constructor: &str, child_costs: &[u64]) -> u64;
}

/// AST size cost model: each leaf costs 1 and each node costs `1 + sum(children)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AstSizeCost;

impl CostModel for AstSizeCost {
    fn leaf_cost(&self, _value: &mneme_core::Value) -> u64 {
        1
    }

    fn node_cost(&self, _constructor: &str, child_costs: &[u64]) -> u64 {
        child_costs
            .iter()
            .fold(1_u64, |acc, &cost| acc.saturating_add(cost))
    }
}

/// Constructor-weighted cost model for domain-specific extraction preferences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedCost {
    pub constructor_weights: std::collections::BTreeMap<String, u64>,
    pub default_node_weight: u64,
    pub leaf_weight: u64,
}

impl Default for WeightedCost {
    fn default() -> Self {
        Self {
            constructor_weights: std::collections::BTreeMap::new(),
            default_node_weight: 1,
            leaf_weight: 1,
        }
    }
}

impl CostModel for WeightedCost {
    fn leaf_cost(&self, _value: &mneme_core::Value) -> u64 {
        self.leaf_weight
    }

    fn node_cost(&self, constructor: &str, child_costs: &[u64]) -> u64 {
        let base = self
            .constructor_weights
            .get(constructor)
            .copied()
            .unwrap_or(self.default_node_weight);
        child_costs
            .iter()
            .fold(base, |acc, &cost| acc.saturating_add(cost))
    }
}

/// Lowest-cost algebraic term extracted from an [`EClassTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedTerm {
    pub term: TermExpr,
    pub cost: u64,
    pub status: crate::EpistemicStatus,
}

impl ExtractedTerm {
    /// Format the extracted term in canonical S-expression form (`(shl x 1)`).
    pub fn display_sexp(&self) -> String {
        self.term.display_sexp()
    }

    /// Format the extracted term in canonical call form (`shl(x, 1)`).
    pub fn display_call(&self) -> String {
        self.term.display_call()
    }
}

/// Monotone semilattice join operator for functional e-graph head columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LatticeOp {
    /// Keep the greatest value under canonical (numeric-aware) ordering.
    Max,
    /// Keep the least value under canonical (numeric-aware) ordering.
    Min,
    /// Take the set union of `Value::Set` values (promoting scalars to singletons).
    SetUnion,
}

impl LatticeOp {
    /// Stable lower-case name.
    pub const fn name(self) -> &'static str {
        if matches!(self, Self::Max) {
            "max"
        } else if matches!(self, Self::Min) {
            "min"
        } else {
            "set-union"
        }
    }
}

/// Functional lattice merge specification on a rule head predicate.
///
/// Treats all columns other than `column` as the functional key and merges
/// values in `column` via `op` during congruence closure (`rebuild`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LatticeMerge {
    /// Zero-based column index in the head atom holding the lattice value.
    pub column: u32,
    /// Monotone join operator applied when two rows share the same canonical key.
    pub op: LatticeOp,
}

/// Outcome of one e-graph union operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnionStatus {
    /// Both values were already in the same equivalence class (or the union was inactive).
    Unchanged,
    /// Two distinct equivalence classes were merged.
    Merged,
}

fn slot(id: u32) -> Option<usize> {
    usize::try_from(id).ok()
}

/// Deterministic union-find selecting the lexicographically smallest
/// [`mneme_core::Value`] (including `<record-id "…">`) as canonical representative.
///
/// Uses interned `u32` identifiers and iterative path compression (zero recursion)
/// for insertion-order-invariant canonicalization.
#[derive(Clone, Debug, Default)]
pub struct UnionFind {
    value_to_id: std::collections::BTreeMap<mneme_core::Value, u32>,
    id_to_value: Vec<mneme_core::Value>,
    parent: Vec<u32>,
    node_count: u64,
    union_count: u64,
}

impl PartialEq for UnionFind {
    fn eq(&self, other: &Self) -> bool {
        self.classes() == other.classes()
    }
}

impl Eq for UnionFind {}

impl UnionFind {
    /// Construct an empty union-find.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct values tracked in this union-find.
    pub const fn len(&self) -> u64 {
        self.node_count
    }

    /// Whether no values have been unioned or interned.
    pub fn is_empty(&self) -> bool {
        self.id_to_value.is_empty()
    }

    /// Total number of non-trivial merges performed.
    pub const fn union_count(&self) -> u64 {
        self.union_count
    }

    /// Return the canonical representative of `value` without mutating internal state.
    pub fn find_ref<'a>(&'a self, value: &'a mneme_core::Value) -> &'a mneme_core::Value {
        let Some(&id) = self.value_to_id.get(value) else {
            return value;
        };
        let root = self.find_root_id(id);
        slot(root)
            .and_then(|idx| self.id_to_value.get(idx))
            .unwrap_or(value)
    }

    /// Return the cloned canonical representative of `value`.
    pub fn find(&self, value: &mneme_core::Value) -> mneme_core::Value {
        self.find_ref(value).clone()
    }

    /// Merge the equivalence classes of `left` and `right`, choosing the
    /// lexicographically smallest value as the canonical representative.
    pub fn union(&mut self, left: &mneme_core::Value, right: &mneme_core::Value) -> UnionStatus {
        let (next, status) = std::mem::take(self).into_union(left, right);
        *self = next;
        status
    }

    /// Pure state-transition merge returning the updated union-find and status.
    pub(crate) fn into_union(
        self,
        left: &mneme_core::Value,
        right: &mneme_core::Value,
    ) -> (Self, UnionStatus) {
        if left == right {
            return (self, UnionStatus::Unchanged);
        }
        let Some((s1, id_left)) = self.into_intern(left) else {
            return (Self::default(), UnionStatus::Unchanged);
        };
        let Some((mut s2, id_right)) = s1.into_intern(right) else {
            return (Self::default(), UnionStatus::Unchanged);
        };
        let root_left = s2.find_root_id(id_left);
        let root_right = s2.find_root_id(id_right);
        s2 = s2.into_compress_path(id_left, root_left);
        s2 = s2.into_compress_path(id_right, root_right);
        if root_left == root_right {
            return (s2, UnionStatus::Unchanged);
        }
        let (winner, loser) = match (
            slot(root_left).and_then(|idx| s2.id_to_value.get(idx)),
            slot(root_right).and_then(|idx| s2.id_to_value.get(idx)),
        ) {
            (Some(val_left), Some(val_right))
                if (is_skolem_eclass_id(val_left), val_left)
                    <= (is_skolem_eclass_id(val_right), val_right) =>
            {
                (root_left, root_right)
            }
            _ => (root_right, root_left),
        };
        if let Some(target) = slot(loser).and_then(|idx| s2.parent.get_mut(idx)) {
            *target = winner;
        }
        s2.union_count = s2.union_count.saturating_add(1);
        (s2, UnionStatus::Merged)
    }

    /// Whether `left` and `right` belong to the same equivalence class.
    pub fn are_equivalent(&self, left: &mneme_core::Value, right: &mneme_core::Value) -> bool {
        left == right || self.find_ref(left) == self.find_ref(right)
    }

    /// Whether `value` participates in at least one non-trivial equivalence class.
    pub(crate) fn contains(&self, value: &mneme_core::Value) -> bool {
        self.value_to_id.contains_key(value)
    }

    /// Flatten every parent pointer directly to its canonical root.
    pub fn into_compressed(mut self) -> Self {
        let count = self.parent.len();
        for index in 0..count {
            let Ok(id) = u32::try_from(index) else {
                break;
            };
            let root = self.find_root_id(id);
            if let Some(target) = self.parent.get_mut(index) {
                *target = root;
            }
        }
        self
    }

    /// Materialize all equivalence classes as `canonical_rep -> members`.
    pub fn classes(
        &self,
    ) -> std::collections::BTreeMap<mneme_core::Value, std::collections::BTreeSet<mneme_core::Value>>
    {
        let mut out: std::collections::BTreeMap<
            mneme_core::Value,
            std::collections::BTreeSet<mneme_core::Value>,
        > = std::collections::BTreeMap::new();
        for (index, value) in self.id_to_value.iter().enumerate() {
            let Ok(id) = u32::try_from(index) else {
                break;
            };
            let root = self.find_root_id(id);
            let rep = slot(root)
                .and_then(|idx| self.id_to_value.get(idx))
                .unwrap_or(value);
            out.entry(rep.clone()).or_default().insert(value.clone());
        }
        out
    }

    fn into_intern(mut self, value: &mneme_core::Value) -> Option<(Self, u32)> {
        if let Some(&id) = self.value_to_id.get(value) {
            return Some((self, id));
        }
        let next_id = u32::try_from(self.id_to_value.len()).ok()?;
        self.id_to_value.push(value.clone());
        self.parent.push(next_id);
        self.value_to_id.insert(value.clone(), next_id);
        self.node_count = self.node_count.saturating_add(1);
        Some((self, next_id))
    }

    fn find_root_id(&self, start: u32) -> u32 {
        let mut current = start;
        for _ in 0..self.parent.len() {
            let Some(&next) = slot(current).and_then(|idx| self.parent.get(idx)) else {
                break;
            };
            if next == current {
                return current;
            }
            current = next;
        }
        current
    }

    fn into_compress_path(mut self, start: u32, root: u32) -> Self {
        let mut current = start;
        for _ in 0..self.parent.len() {
            let Some(&next) = slot(current).and_then(|idx| self.parent.get(idx)) else {
                break;
            };
            if next == root {
                break;
            }
            if let Some(target) = slot(current).and_then(|idx| self.parent.get_mut(idx)) {
                *target = root;
            }
            current = next;
        }
        self
    }
}

/// Two-tier epistemic-stratified equivalence class table.
///
/// `accepted` holds ONLY `Accepted` equivalences and is never mutated by `Proposed`
/// unions. `proposed` overlays `accepted` with `Proposed` equivalences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EClassTable {
    accepted: UnionFind,
    proposed: UnionFind,
    accepted_enodes: std::collections::BTreeMap<ENode, mneme_core::Value>,
    proposed_enodes: std::collections::BTreeMap<ENode, mneme_core::Value>,
    merge_assertions: std::collections::BTreeSet<MergeAssertion>,
    has_tracked_merges: bool,
    new_tracked_merge_added: bool,
    accepted_unions: u64,
    proposed_unions: u64,
    rebuild_rounds: u64,
    is_dirty: bool,
}

impl EClassTable {
    /// Construct an empty epistemic-stratified e-class table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge `left` and `right` at the given `epistemic` tier.
    ///
    /// - `Accepted` updates both the `accepted` base and the `proposed` overlay.
    /// - `Proposed` updates ONLY the `proposed` overlay (`accepted` is never mutated).
    /// - `Rejected` is a no-op.
    pub fn union(
        &mut self,
        left: &mneme_core::Value,
        right: &mneme_core::Value,
        epistemic: crate::EpistemicStatus,
    ) -> UnionStatus {
        let (next, status) = std::mem::take(self).into_union(left, right, epistemic);
        *self = next;
        status
    }

    /// Record an evidence-backed [`MergeAssertion`] and merge its endpoints at its
    /// epistemic tier without losing either original entity identifier.
    pub fn union_with_evidence(&mut self, assertion: MergeAssertion) -> UnionStatus {
        let (next, status) = std::mem::take(self).into_union_with_evidence(assertion);
        *self = next;
        status
    }

    pub(crate) fn into_union_with_evidence(
        mut self,
        assertion: MergeAssertion,
    ) -> (Self, UnionStatus) {
        let assertion = assertion.normalized();
        if assertion.left == assertion.right || !assertion.epistemic.is_active() {
            return (self, UnionStatus::Unchanged);
        }
        let left = assertion.left.clone();
        let right = assertion.right.clone();
        let epistemic = assertion.epistemic;
        let is_tracked = assertion.provenance_mode == MergeProvenanceMode::TrackedEntity;
        if self.merge_assertions.len() < MAX_MERGE_ASSERTIONS {
            let is_inserted = self.merge_assertions.insert(assertion);
            if is_tracked {
                self.has_tracked_merges = true;
                if is_inserted {
                    self.new_tracked_merge_added = true;
                }
            }
        }
        self.into_union(&left, &right, epistemic)
    }

    /// All active evidence-backed merge assertions recorded in this e-class table.
    pub const fn merge_assertions(&self) -> &std::collections::BTreeSet<MergeAssertion> {
        &self.merge_assertions
    }

    /// Whether any provenance-tracked entity merge (`Action::MergeEntity`) is active.
    pub const fn has_tracked_merges(&self) -> bool {
        self.has_tracked_merges
    }

    pub(crate) fn take_new_tracked_merge_flag(&mut self) -> bool {
        std::mem::replace(&mut self.new_tracked_merge_added, false)
    }

    /// All original values/entity IDs belonging to `value`'s equivalence class within `stratum`.
    ///
    /// Always includes `value` itself; never overwrites or discards original IDs.
    pub fn class_members(
        &self,
        value: &mneme_core::Value,
        stratum: crate::EpistemicStatus,
    ) -> std::collections::BTreeSet<mneme_core::Value> {
        let mut members = std::collections::BTreeSet::from([value.clone()]);
        if stratum == crate::EpistemicStatus::Rejected {
            return members;
        }
        let tier = if stratum == crate::EpistemicStatus::Accepted {
            &self.accepted
        } else {
            &self.proposed
        };
        let target_rep = tier.find_ref(value);
        if let Some(found) = tier.classes().remove(target_rep) {
            members.extend(found);
        }
        members
    }

    /// All active [`MergeAssertion`] edges connecting members of `value`'s equivalence
    /// class within `stratum`.
    pub fn class_assertions(
        &self,
        value: &mneme_core::Value,
        stratum: crate::EpistemicStatus,
    ) -> Vec<MergeAssertion> {
        if stratum == crate::EpistemicStatus::Rejected {
            return Vec::new();
        }
        let members = self.class_members(value, stratum);
        self.merge_assertions
            .iter()
            .filter(|edge| {
                edge.epistemic >= stratum
                    && members.contains(&edge.left)
                    && members.contains(&edge.right)
            })
            .cloned()
            .collect()
    }

    /// Construct a deterministic, minimal-stratum [`MergeProof`] citing the exact
    /// [`MergeAssertion`] edge(s) that bridge `from` and `to` within `stratum`.
    ///
    /// Whenever `from` and `to` are equivalent using exclusively `Accepted` edges,
    /// returns an `Accepted` proof even if `stratum` is `Proposed`.
    pub fn explain_equivalence(
        &self,
        from: &mneme_core::Value,
        to: &mneme_core::Value,
        stratum: crate::EpistemicStatus,
    ) -> Option<MergeProof> {
        if stratum == crate::EpistemicStatus::Rejected {
            return None;
        }
        if from == to {
            return Some(MergeProof {
                from: from.clone(),
                to: to.clone(),
                epistemic: crate::EpistemicStatus::Accepted,
                edges: Vec::new(),
                canonical_roots: std::collections::BTreeSet::new(),
                sources: std::collections::BTreeSet::new(),
                vaults: std::collections::BTreeSet::new(),
                validity: crate::FactValidity::always(),
            });
        }
        if self.are_equivalent_accepted(from, to) {
            return find_shortest_merge_proof(
                &self.merge_assertions,
                from,
                to,
                crate::EpistemicStatus::Accepted,
            );
        }
        if stratum == crate::EpistemicStatus::Proposed && self.are_equivalent_proposed(from, to) {
            return find_shortest_merge_proof(
                &self.merge_assertions,
                from,
                to,
                crate::EpistemicStatus::Proposed,
            );
        }
        None
    }

    pub(crate) fn into_union(
        mut self,
        left: &mneme_core::Value,
        right: &mneme_core::Value,
        epistemic: crate::EpistemicStatus,
    ) -> (Self, UnionStatus) {
        match mneme_kernel::egraph::union_stratum(epistemic.to_kernel()) {
            mneme_kernel::egraph::EGraphStratum::Inactive => (self, UnionStatus::Unchanged),
            mneme_kernel::egraph::EGraphStratum::AcceptedOnly => {
                let (next_acc, acc_status) = self.accepted.into_union(left, right);
                let (next_prop, prop_status) = self.proposed.into_union(left, right);
                self.accepted = next_acc;
                self.proposed = next_prop;
                if acc_status == UnionStatus::Merged {
                    self.accepted_unions = self.accepted_unions.saturating_add(1);
                }
                if acc_status == UnionStatus::Merged || prop_status == UnionStatus::Merged {
                    self.is_dirty = true;
                    return (self, UnionStatus::Merged);
                }
                (self, UnionStatus::Unchanged)
            }
            mneme_kernel::egraph::EGraphStratum::ProposedOverlay => {
                let (next_prop, prop_status) = self.proposed.into_union(left, right);
                self.proposed = next_prop;
                if prop_status == UnionStatus::Merged {
                    self.proposed_unions = self.proposed_unions.saturating_add(1);
                    self.is_dirty = true;
                }
                (self, prop_status)
            }
        }
    }

    /// Canonical representative in the strict `Accepted` tier.
    pub fn find_accepted<'a>(&'a self, value: &'a mneme_core::Value) -> &'a mneme_core::Value {
        self.accepted.find_ref(value)
    }

    /// Canonical representative in the `Proposed` overlay tier (includes `Accepted` unions).
    pub fn find_proposed<'a>(&'a self, value: &'a mneme_core::Value) -> &'a mneme_core::Value {
        self.proposed.find_ref(value)
    }

    /// Canonicalize one value and report the epistemic status of the rewrite step.
    ///
    /// Returns `(rep, EpistemicStatus::Accepted)` iff `value` is equivalent to `rep`
    /// using exclusively `Accepted` unions (`find_accepted(value) == find_proposed(value)`).
    /// Otherwise returns `(rep, EpistemicStatus::Proposed)`.
    pub fn canonicalize_term<'a>(
        &'a self,
        value: &'a mneme_core::Value,
    ) -> (&'a mneme_core::Value, crate::EpistemicStatus) {
        let accepted_rep = self.accepted.find_ref(value);
        let proposed_rep = self.proposed.find_ref(value);
        let proposed_marker = u64::from(accepted_rep != proposed_rep);
        let epistemic = crate::EpistemicStatus::from_kernel(
            mneme_kernel::egraph::classify_canonicalization_status(
                mneme_kernel::epistemic::EpistemicStatus::Accepted,
                0,
                proposed_marker,
            ),
        );
        (proposed_rep, epistemic)
    }

    /// Canonicalize a tuple of values and combine the per-term epistemic tags via `join`.
    pub fn canonicalize_tuple(
        &self,
        terms: &[mneme_core::Value],
    ) -> (Vec<mneme_core::Value>, crate::EpistemicStatus) {
        let mut out = Vec::with_capacity(terms.len());
        let mut epistemic = crate::EpistemicStatus::Accepted;
        for term in terms {
            let (rep, term_epistemic) = self.canonicalize_term(term);
            out.push(rep.clone());
            epistemic = epistemic.join(term_epistemic);
        }
        (out, epistemic)
    }

    /// Whether `left` and `right` are equivalent using exclusively `Accepted` unions.
    pub fn are_equivalent_accepted(
        &self,
        left: &mneme_core::Value,
        right: &mneme_core::Value,
    ) -> bool {
        self.accepted.are_equivalent(left, right)
    }

    /// Whether `left` and `right` are equivalent in the `Proposed` overlay tier.
    pub fn are_equivalent_proposed(
        &self,
        left: &mneme_core::Value,
        right: &mneme_core::Value,
    ) -> bool {
        self.proposed.are_equivalent(left, right)
    }

    /// All equivalence classes in the strict `Accepted` tier.
    pub fn accepted_classes(
        &self,
    ) -> std::collections::BTreeMap<mneme_core::Value, std::collections::BTreeSet<mneme_core::Value>>
    {
        self.accepted.classes()
    }

    /// All equivalence classes in the `Proposed` overlay tier.
    pub fn proposed_classes(
        &self,
    ) -> std::collections::BTreeMap<mneme_core::Value, std::collections::BTreeSet<mneme_core::Value>>
    {
        self.proposed.classes()
    }

    /// Number of non-trivial unions applied in the `Accepted` tier.
    pub const fn accepted_unions(&self) -> u64 {
        self.accepted_unions
    }

    /// Number of non-trivial unions applied solely in the `Proposed` overlay tier.
    pub const fn proposed_unions(&self) -> u64 {
        self.proposed_unions
    }

    /// Total non-trivial unions applied across both tiers.
    pub const fn total_unions(&self) -> u64 {
        self.accepted_unions.saturating_add(self.proposed_unions)
    }

    /// Number of congruence-closure rebuild rounds executed.
    pub const fn rebuild_rounds(&self) -> u64 {
        self.rebuild_rounds
    }

    /// Whether no unions, merge assertions, or algebraic e-nodes have been recorded in either tier.
    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty()
            && self.proposed.is_empty()
            && self.accepted_enodes.is_empty()
            && self.proposed_enodes.is_empty()
            && self.merge_assertions.is_empty()
    }

    /// Whether unions have been added since the last `rebuild`.
    pub const fn is_dirty(&self) -> bool {
        self.is_dirty
    }

    /// Whether `value` belongs to a non-trivial equivalence class in the `Proposed` overlay.
    pub(crate) fn is_in_nontrivial_class(&self, value: &mneme_core::Value) -> bool {
        self.proposed.contains(value)
    }

    /// Whether two e-class tables have identical equivalence classes, stored e-nodes,
    /// and evidence-backed merge assertions (ignoring operational counters such as `rebuild_rounds`).
    pub fn semantic_eq(&self, other: &Self) -> bool {
        self.accepted == other.accepted
            && self.proposed == other.proposed
            && self.enodes() == other.enodes()
            && self.merge_assertions == other.merge_assertions
    }

    /// Intern (hashcons) an algebraic e-node `constructor(args...)` at `status`, returning
    /// its canonical Skolem e-class ID and whether a new e-node or union was added.
    ///
    /// - `Accepted` interns `constructor(accepted_args)` in the strict `Accepted` tier AND
    ///   projects it into the `Proposed` overlay (uniting with any colliding `Proposed` e-node
    ///   strictly in `Proposed`, never promoting into `Accepted`).
    /// - `Proposed` interns `constructor(proposed_args)` strictly in the `Proposed` overlay.
    /// - `Rejected` is a no-op.
    pub fn intern_enode(
        &mut self,
        constructor: &str,
        args: Vec<mneme_core::Value>,
        status: crate::EpistemicStatus,
        max_unions: u64,
    ) -> Result<(mneme_core::Value, bool), crate::Error> {
        if constructor.trim().is_empty() {
            return Err(crate::Error::InvalidQuery(
                "e-node constructor name must be non-empty",
            ));
        }
        if status == crate::EpistemicStatus::Rejected {
            return Ok((skolem_eclass_id(constructor, &args), false));
        }
        if status == crate::EpistemicStatus::Accepted {
            return self.intern_enode_accepted(constructor, &args, max_unions);
        }
        self.intern_enode_proposed(constructor, &args)
    }

    fn intern_enode_accepted(
        &mut self,
        constructor: &str,
        args: &[mneme_core::Value],
        max_unions: u64,
    ) -> Result<(mneme_core::Value, bool), crate::Error> {
        let acc_args: Vec<mneme_core::Value> =
            args.iter().map(|val| self.accepted.find(val)).collect();
        let acc_node = ENode {
            constructor: constructor.to_owned(),
            args: acc_args,
        };
        let (acc_rep, is_acc_new) = if let Some(existing) = self.accepted_enodes.get(&acc_node) {
            (self.accepted.find(existing), false)
        } else {
            if self.accepted_enodes.len() >= MAX_ENODES_PER_TIER {
                return Err(crate::Error::LimitExceeded(
                    "e-graph accepted e-node capacity exceeded".to_owned(),
                ));
            }
            let id = skolem_eclass_id(constructor, &acc_node.args);
            self.accepted_enodes.insert(acc_node, id.clone());
            (id, true)
        };
        let prop_args: Vec<mneme_core::Value> =
            args.iter().map(|val| self.proposed.find(val)).collect();
        let prop_node = ENode {
            constructor: constructor.to_owned(),
            args: prop_args,
        };
        let is_prop_changed = self.link_proposed_enode(prop_node, &acc_rep, max_unions)?;
        Ok((self.accepted.find(&acc_rep), is_acc_new || is_prop_changed))
    }

    fn link_proposed_enode(
        &mut self,
        prop_node: ENode,
        eclass: &mneme_core::Value,
        max_unions: u64,
    ) -> Result<bool, crate::Error> {
        if let Some(existing_prop) = self.proposed_enodes.get(&prop_node).cloned() {
            if !self.are_equivalent_proposed(eclass, &existing_prop) {
                if self.total_unions() >= max_unions {
                    return Err(crate::Error::LimitExceeded(
                        "e-graph union limit exceeded during e-node intern".to_owned(),
                    ));
                }
                let _ = self.union(eclass, &existing_prop, crate::EpistemicStatus::Proposed);
                let canon_out = self.proposed.find(eclass);
                self.proposed_enodes.insert(prop_node, canon_out);
                return Ok(true);
            }
            return Ok(false);
        }
        if self.proposed_enodes.len() >= MAX_ENODES_PER_TIER {
            return Err(crate::Error::LimitExceeded(
                "e-graph proposed e-node capacity exceeded".to_owned(),
            ));
        }
        let canon_out = self.proposed.find(eclass);
        self.proposed_enodes.insert(prop_node, canon_out);
        Ok(true)
    }

    fn intern_enode_proposed(
        &mut self,
        constructor: &str,
        args: &[mneme_core::Value],
    ) -> Result<(mneme_core::Value, bool), crate::Error> {
        let prop_args: Vec<mneme_core::Value> =
            args.iter().map(|val| self.proposed.find(val)).collect();
        let prop_node = ENode {
            constructor: constructor.to_owned(),
            args: prop_args,
        };
        if let Some(existing) = self.proposed_enodes.get(&prop_node) {
            return Ok((self.proposed.find(existing), false));
        }
        if self.proposed_enodes.len() >= MAX_ENODES_PER_TIER {
            return Err(crate::Error::LimitExceeded(
                "e-graph proposed e-node capacity exceeded".to_owned(),
            ));
        }
        let id = skolem_eclass_id(constructor, &prop_node.args);
        self.proposed_enodes.insert(prop_node, id.clone());
        Ok((id, true))
    }

    /// All distinct stored algebraic e-nodes across both epistemic tiers.
    pub fn enodes(&self) -> Vec<StoredENode> {
        let mut accepted_pairs = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(
            self.accepted_enodes
                .len()
                .saturating_add(self.proposed_enodes.len()),
        );
        for (node, eclass) in &self.accepted_enodes {
            let canon_node = canonicalize_enode_accepted(self, node);
            let canon_class = self.accepted.find(eclass);
            if accepted_pairs.insert((canon_node.clone(), canon_class.clone())) {
                out.push(StoredENode {
                    node: canon_node,
                    eclass: canon_class,
                    status: crate::EpistemicStatus::Accepted,
                });
            }
        }
        let mut seen_proposed = std::collections::BTreeSet::new();
        for (node, eclass) in &self.proposed_enodes {
            let canon_node = canonicalize_enode_proposed(self, node);
            let canon_class = self.proposed.find(eclass);
            let key = (canon_node.clone(), canon_class.clone());
            if !accepted_pairs.contains(&key) && seen_proposed.insert(key) {
                out.push(StoredENode {
                    node: canon_node,
                    eclass: canon_class,
                    status: crate::EpistemicStatus::Proposed,
                });
            }
        }
        out.sort();
        out
    }

    /// Number of distinct stored algebraic e-nodes across both tiers.
    pub fn enode_count(&self) -> u64 {
        let mut count = 0_u64;
        for _ in self.enodes() {
            count = count.saturating_add(1);
        }
        count
    }

    /// Whether a value is known to the graph, without rewriting it to a representative.
    pub fn contains_value(&self, value: &mneme_core::Value) -> bool {
        self.proposed.value_to_id.contains_key(value)
            || self
                .accepted_enodes
                .iter()
                .chain(&self.proposed_enodes)
                .any(|(node, out)| out == value || node.args.contains(value))
    }

    /// All algebraic e-nodes belonging to `value`'s equivalence class in `stratum`.
    pub fn enodes_for_class(
        &self,
        value: &mneme_core::Value,
        stratum: crate::EpistemicStatus,
    ) -> Vec<ENode> {
        if stratum == crate::EpistemicStatus::Rejected {
            return Vec::new();
        }
        let mut set = std::collections::BTreeSet::new();
        if stratum == crate::EpistemicStatus::Accepted {
            let target = self.find_accepted(value);
            for (node, eclass) in &self.accepted_enodes {
                if self.find_accepted(eclass) == target {
                    set.insert(canonicalize_enode_accepted(self, node));
                }
            }
        } else {
            let target = self.find_proposed(value);
            for (node, eclass) in self
                .proposed_enodes
                .iter()
                .chain(self.accepted_enodes.iter())
            {
                if self.find_proposed(eclass) == target {
                    set.insert(canonicalize_enode_proposed(self, node));
                }
            }
        }
        set.into_iter().collect()
    }

    /// Run bounded algebraic congruence closure over stored e-nodes in both tiers,
    /// returning the updated table and whether any equivalence classes were merged.
    pub fn into_rebuild_congruence(
        self,
        config: EGraphConfig,
    ) -> Result<(Self, bool), crate::Error> {
        let outcome = rebuild_enodes_congruence(EnodeCongruenceInput {
            eclasses: self,
            max_unions: config.max_unions,
            max_passes: config.max_rebuild_rounds.max(1),
            remaining_steps: u64::MAX,
        });
        let next = outcome.eclasses.into_prepared_for_rebuild();
        if outcome.is_union_limit_hit {
            return Err(crate::Error::LimitExceeded(
                "e-graph union limit exceeded during congruence closure".to_owned(),
            ));
        }
        if outcome.is_round_limit_hit {
            return Err(crate::Error::LimitExceeded(
                "e-graph rebuild round limit exceeded during congruence closure".to_owned(),
            ));
        }
        Ok((next, outcome.is_merged))
    }

    /// Extract the lowest-cost algebraic term representing `target` within `stratum`.
    ///
    /// - `Accepted` considers ONLY `accepted` unions and `Accepted` e-nodes.
    /// - `Proposed` considers all `Accepted` + `Proposed` unions and e-nodes, and marks
    ///   [`ExtractedTerm::status`] as `Accepted` iff the entire extracted tree is
    ///   `Accepted`-equivalent to `target`, otherwise `Proposed`.
    /// - Cycle-safe and deterministic: bounded Bellman-Ford breaks cost ties by
    ///   lexicographically smaller canonical S-expression string.
    pub fn extract(
        &self,
        target: &mneme_core::Value,
        stratum: crate::EpistemicStatus,
        cost_model: &dyn CostModel,
    ) -> Option<ExtractedTerm> {
        extract_from_table(
            self,
            ExtractInput {
                target,
                accepted_target: Some(target),
                stratum,
                cost_model,
            },
            |_| true,
        )
    }

    /// Extract for a ground expression without replacing its accepted witness
    /// with a representative obtained using proposed equalities.
    pub fn extract_expr(
        &self,
        target: &TermExpr,
        stratum: crate::EpistemicStatus,
        cost_model: &dyn CostModel,
    ) -> Option<ExtractedTerm> {
        self.extract_expr_with_work(target, stratum, cost_model, |_| true)
    }

    pub(crate) fn extract_expr_with_work(
        &self,
        target: &TermExpr,
        stratum: crate::EpistemicStatus,
        cost_model: &dyn CostModel,
        mut charge: impl FnMut(u64) -> bool,
    ) -> Option<ExtractedTerm> {
        if stratum == crate::EpistemicStatus::Rejected {
            return None;
        }
        if let TermExpr::Leaf(crate::Term::Constant(value)) = target {
            return extract_from_table(
                self,
                ExtractInput {
                    target: value,
                    accepted_target: Some(value),
                    stratum,
                    cost_model,
                },
                &mut charge,
            );
        }
        let accepted_target = eval_ground_term(self, target, true, &mut charge);
        if stratum == crate::EpistemicStatus::Accepted {
            return extract_from_table(
                self,
                ExtractInput {
                    target: accepted_target.as_ref()?,
                    accepted_target: None,
                    stratum,
                    cost_model,
                },
                &mut charge,
            );
        }
        let lookup = eval_ground_term(self, target, false, &mut charge)?;
        extract_from_table(
            self,
            ExtractInput {
                target: &lookup,
                accepted_target: accepted_target.as_ref(),
                stratum,
                cost_model,
            },
            &mut charge,
        )
    }

    fn into_prepared_for_rebuild(mut self) -> Self {
        self.rebuild_rounds = self.rebuild_rounds.saturating_add(1);
        self.accepted = self.accepted.into_compressed();
        self.proposed = self.proposed.into_compressed();
        self.is_dirty = false;
        self
    }
}

fn find_shortest_merge_proof(
    assertions: &std::collections::BTreeSet<MergeAssertion>,
    from: &mneme_core::Value,
    to: &mneme_core::Value,
    min_epistemic: crate::EpistemicStatus,
) -> Option<MergeProof> {
    let mut adj: std::collections::BTreeMap<
        &mneme_core::Value,
        std::collections::BTreeMap<&mneme_core::Value, Vec<&MergeAssertion>>,
    > = std::collections::BTreeMap::new();
    for edge in assertions {
        if edge.epistemic < min_epistemic {
            continue;
        }
        adj.entry(&edge.left)
            .or_default()
            .entry(&edge.right)
            .or_default()
            .push(edge);
        adj.entry(&edge.right)
            .or_default()
            .entry(&edge.left)
            .or_default()
            .push(edge);
    }
    let mut parent: std::collections::BTreeMap<&mneme_core::Value, &mneme_core::Value> =
        std::collections::BTreeMap::new();
    let mut queue = std::collections::VecDeque::new();
    let mut visited = std::collections::BTreeSet::from([from]);
    queue.push_back(from);
    let max_visits = adj.len().saturating_add(1);
    let mut is_found = false;
    for _ in 0..max_visits {
        let Some(current) = queue.pop_front() else {
            break;
        };
        if current == to {
            is_found = true;
            break;
        }
        if let Some(neighbors) = adj.get(current) {
            for &neighbor in neighbors.keys() {
                if visited.insert(neighbor) {
                    parent.insert(neighbor, current);
                    queue.push_back(neighbor);
                }
            }
        }
    }
    if !is_found {
        return None;
    }
    let mut path_nodes = Vec::new();
    let mut cursor = to;
    for _ in 0..max_visits {
        path_nodes.push(cursor);
        if cursor == from {
            break;
        }
        let &prev = parent.get(cursor)?;
        cursor = prev;
    }
    path_nodes.reverse();
    assemble_merge_proof(&adj, &path_nodes, from, to)
}

fn assemble_merge_proof(
    adj: &std::collections::BTreeMap<
        &mneme_core::Value,
        std::collections::BTreeMap<&mneme_core::Value, Vec<&MergeAssertion>>,
    >,
    path_nodes: &[&mneme_core::Value],
    from: &mneme_core::Value,
    to: &mneme_core::Value,
) -> Option<MergeProof> {
    let mut edges = Vec::new();
    let mut canonical_roots = std::collections::BTreeSet::new();
    let mut sources = std::collections::BTreeSet::new();
    let mut vaults = std::collections::BTreeSet::new();
    let mut overall_epistemic = crate::EpistemicStatus::Accepted;
    let mut overall_validity = crate::FactValidity::always();
    for pair in path_nodes.windows(2) {
        let hop_edges = adj.get(pair[0]).and_then(|map| map.get(pair[1]))?;
        let mut hop_epistemic = crate::EpistemicStatus::Rejected;
        let mut hop_validity: Option<crate::FactValidity> = None;
        for &edge in hop_edges {
            edges.push(edge.clone());
            canonical_roots.extend(edge.canonical_roots.iter().copied());
            sources.extend(edge.sources.iter().copied());
            vaults.extend(edge.vaults.iter().cloned());
            hop_epistemic = hop_epistemic.union(edge.epistemic);
            hop_validity = Some(match hop_validity {
                None => edge.validity.clone(),
                Some(current) => current
                    .union_bounded(
                        &edge.validity,
                        crate::DEFAULT_MAX_INTERVALS_PER_FACT,
                        u64::MAX,
                    )
                    .map_or(current, |bounded| bounded.validity),
            });
        }
        overall_epistemic = overall_epistemic.join(hop_epistemic);
        if let Some(hop_val) = hop_validity {
            overall_validity = overall_validity
                .intersect_bounded(&hop_val, crate::DEFAULT_MAX_INTERVALS_PER_FACT, u64::MAX)
                .map_or(overall_validity, |bounded| {
                    crate::FactValidity::Known(bounded.set)
                });
        }
    }
    Some(MergeProof {
        from: from.clone(),
        to: to.clone(),
        epistemic: overall_epistemic,
        edges,
        canonical_roots,
        sources,
        vaults,
        validity: overall_validity,
    })
}

fn canonicalize_enode_accepted(table: &EClassTable, node: &ENode) -> ENode {
    ENode {
        constructor: node.constructor.clone(),
        args: node
            .args
            .iter()
            .map(|arg| table.accepted.find(arg))
            .collect(),
    }
}

fn canonicalize_enode_proposed(table: &EClassTable, node: &ENode) -> ENode {
    ENode {
        constructor: node.constructor.clone(),
        args: node
            .args
            .iter()
            .map(|arg| table.proposed.find(arg))
            .collect(),
    }
}

struct EnodeCongruenceInput {
    eclasses: EClassTable,
    max_unions: u64,
    max_passes: u64,
    remaining_steps: u64,
}

struct EnodeCongruenceOutput {
    eclasses: EClassTable,
    steps: u64,
    is_merged: bool,
    is_union_limit_hit: bool,
    is_round_limit_hit: bool,
    is_timeout: bool,
}

fn rebuild_enodes_congruence(input: EnodeCongruenceInput) -> EnodeCongruenceOutput {
    let mut eclasses = input.eclasses;
    if eclasses.accepted_enodes.is_empty() && eclasses.proposed_enodes.is_empty() {
        return EnodeCongruenceOutput {
            eclasses,
            steps: 0,
            is_merged: false,
            is_union_limit_hit: false,
            is_round_limit_hit: false,
            is_timeout: false,
        };
    }
    let mut steps = 0_u64;
    let mut is_any_merged = false;
    let mut is_union_limit_hit = false;
    let mut is_timeout = false;
    let mut is_last_pass_merged = false;

    for _ in 0..input.max_passes {
        eclasses.accepted = eclasses.accepted.into_compressed();
        eclasses.proposed = eclasses.proposed.into_compressed();
        let acc_step = rebuild_enodes_tier(TierCongruenceInput {
            eclasses,
            tier: crate::EpistemicStatus::Accepted,
            max_unions: input.max_unions,
            remaining_steps: input.remaining_steps.saturating_sub(steps),
        });
        eclasses = acc_step.eclasses;
        steps = steps.saturating_add(acc_step.steps);
        if acc_step.is_timeout || acc_step.is_union_limit_hit {
            is_timeout = acc_step.is_timeout;
            is_union_limit_hit = acc_step.is_union_limit_hit;
            break;
        }
        let prop_step = rebuild_enodes_tier(TierCongruenceInput {
            eclasses,
            tier: crate::EpistemicStatus::Proposed,
            max_unions: input.max_unions,
            remaining_steps: input.remaining_steps.saturating_sub(steps),
        });
        eclasses = prop_step.eclasses;
        steps = steps.saturating_add(prop_step.steps);
        if prop_step.is_timeout || prop_step.is_union_limit_hit {
            is_timeout = prop_step.is_timeout;
            is_union_limit_hit = prop_step.is_union_limit_hit;
            break;
        }
        is_last_pass_merged = acc_step.is_merged || prop_step.is_merged;
        is_any_merged |= is_last_pass_merged;
        if !is_last_pass_merged {
            break;
        }
    }

    let is_round_limit_hit = is_last_pass_merged && !is_timeout && !is_union_limit_hit;
    EnodeCongruenceOutput {
        eclasses,
        steps,
        is_merged: is_any_merged,
        is_union_limit_hit,
        is_round_limit_hit,
        is_timeout,
    }
}

struct TierCongruenceInput {
    eclasses: EClassTable,
    tier: crate::EpistemicStatus,
    max_unions: u64,
    remaining_steps: u64,
}

struct TierCongruenceOutput {
    eclasses: EClassTable,
    steps: u64,
    is_merged: bool,
    is_union_limit_hit: bool,
    is_timeout: bool,
}

fn take_tier_enode_entries(
    mut eclasses: EClassTable,
    is_accepted: bool,
) -> (EClassTable, Vec<(ENode, mneme_core::Value)>) {
    let entries = if is_accepted {
        std::mem::take(&mut eclasses.accepted_enodes)
            .into_iter()
            .collect()
    } else {
        let mut combined: Vec<(ENode, mneme_core::Value)> =
            std::mem::take(&mut eclasses.proposed_enodes)
                .into_iter()
                .collect();
        for (node, out) in &eclasses.accepted_enodes {
            combined.push((node.clone(), out.clone()));
        }
        combined
    };
    (eclasses, entries)
}

fn rebuild_enodes_tier(input: TierCongruenceInput) -> TierCongruenceOutput {
    let is_accepted = input.tier == crate::EpistemicStatus::Accepted;
    let (mut eclasses, entries) = take_tier_enode_entries(input.eclasses, is_accepted);
    let mut rebuilt = std::collections::BTreeMap::new();
    let mut steps = 0_u64;
    let mut is_merged = false;
    let mut is_union_limit_hit = false;
    let mut is_timeout = false;

    for (node, out) in entries {
        if steps >= input.remaining_steps {
            is_timeout = true;
            break;
        }
        steps = steps.saturating_add(1);
        let canon_node = if is_accepted {
            canonicalize_enode_accepted(&eclasses, &node)
        } else {
            canonicalize_enode_proposed(&eclasses, &node)
        };
        let canon_out = tier_find(&eclasses, &out, is_accepted);
        if let Some(existing) = rebuilt.get(&canon_node).cloned() {
            if would_merge(&eclasses, &existing, &canon_out, input.tier) {
                if eclasses.total_unions() >= input.max_unions {
                    is_union_limit_hit = true;
                    break;
                }
                let (next_ec, status) = eclasses.into_union(&existing, &canon_out, input.tier);
                eclasses = next_ec;
                if status == UnionStatus::Merged {
                    is_merged = true;
                }
            }
            let updated_out = tier_find(&eclasses, &canon_out, is_accepted);
            if rebuilt.len() <= MAX_ENODES_PER_TIER {
                rebuilt.insert(canon_node, updated_out);
            }
        } else if rebuilt.len() < MAX_ENODES_PER_TIER {
            rebuilt.insert(canon_node, canon_out);
        }
    }

    if is_accepted {
        eclasses.accepted_enodes = rebuilt;
    } else {
        eclasses.proposed_enodes = rebuilt;
    }
    TierCongruenceOutput {
        eclasses,
        steps,
        is_merged,
        is_union_limit_hit,
        is_timeout,
    }
}

struct ExtractCandidate {
    cost: u64,
    size: u64,
    sexp: String,
    term: TermExpr,
    classes: std::collections::BTreeSet<mneme_core::Value>,
}

fn is_better_candidate(cand: &ExtractCandidate, current: &ExtractCandidate) -> bool {
    let (cand_tie, cur_tie) = match cand.sexp.cmp(&current.sexp) {
        std::cmp::Ordering::Less => (0_u64, 1_u64),
        std::cmp::Ordering::Equal => (0_u64, 0_u64),
        std::cmp::Ordering::Greater => (1_u64, 0_u64),
    };
    mneme_kernel::egraph::is_strictly_better_extraction(cand.cost, cand_tie, current.cost, cur_tie)
}

/// One extraction query: target, optional accepted witness, and cost policy.
struct ExtractInput<'a> {
    target: &'a mneme_core::Value,
    accepted_target: Option<&'a mneme_core::Value>,
    stratum: crate::EpistemicStatus,
    cost_model: &'a dyn CostModel,
}

fn extract_from_table(
    table: &EClassTable,
    input: ExtractInput<'_>,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<ExtractedTerm> {
    let ExtractInput {
        target,
        accepted_target,
        stratum,
        cost_model,
    } = input;
    if stratum == crate::EpistemicStatus::Rejected {
        return None;
    }
    let is_accepted = stratum == crate::EpistemicStatus::Accepted;
    let tier_enodes = collect_extraction_enodes(table, is_accepted, &mut charge)?;
    let tier = if is_accepted {
        &table.accepted
    } else {
        &table.proposed
    };
    if !charge(tier.len().saturating_add(1)) {
        return None;
    }
    let mut classes = tier.classes();
    let target_rep = tier_find(table, target, is_accepted);
    classes
        .entry(target_rep.clone())
        .or_default()
        .insert(target.clone());
    classes = register_enode_classes(&tier_enodes, classes);

    let mut best = seed_leaf_candidates(&classes, cost_model, &mut charge)?;
    let max_rounds = classes.len().saturating_add(1);
    for _ in 0..max_rounds {
        let (next_best, is_changed) =
            relax_extraction_round(&tier_enodes, cost_model, best, &mut charge)?;
        best = next_best;
        if !is_changed {
            break;
        }
    }

    let winner = best.remove(&target_rep)?;
    let is_witnessed = is_accepted
        || accepted_target.is_some_and(|target| {
            eval_ground_term(table, &winner.term, true, &mut charge).as_ref()
                == Some(table.find_accepted(target))
        });
    let status = if is_witnessed {
        crate::EpistemicStatus::Accepted
    } else {
        crate::EpistemicStatus::Proposed
    };
    Some(ExtractedTerm {
        term: winner.term,
        cost: winner.cost,
        status,
    })
}

fn tier_find(
    table: &EClassTable,
    value: &mneme_core::Value,
    is_accepted: bool,
) -> mneme_core::Value {
    if is_accepted {
        table.accepted.find(value)
    } else {
        table.proposed.find(value)
    }
}

fn collect_extraction_enodes(
    table: &EClassTable,
    is_accepted: bool,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<Vec<(ENode, mneme_core::Value)>> {
    let mut unique = std::collections::BTreeSet::new();
    if is_accepted {
        for (node, out) in &table.accepted_enodes {
            if !charge(enode_work(node)) {
                return None;
            }
            let canon_node = canonicalize_enode_accepted(table, node);
            let canon_out = table.accepted.find(out);
            unique.insert((canon_node, canon_out));
        }
    } else {
        for (node, out) in table
            .proposed_enodes
            .iter()
            .chain(table.accepted_enodes.iter())
        {
            if !charge(enode_work(node)) {
                return None;
            }
            let canon_node = canonicalize_enode_proposed(table, node);
            let canon_out = table.proposed.find(out);
            unique.insert((canon_node, canon_out));
        }
    }
    Some(unique.into_iter().collect())
}

fn enode_work(node: &ENode) -> u64 {
    (node.args.len() as u64).saturating_add(1)
}

type ClassMemberMap =
    std::collections::BTreeMap<mneme_core::Value, std::collections::BTreeSet<mneme_core::Value>>;

fn register_enode_classes(
    enodes: &[(ENode, mneme_core::Value)],
    mut classes: ClassMemberMap,
) -> ClassMemberMap {
    for (node, out_rep) in enodes {
        classes
            .entry(out_rep.clone())
            .or_default()
            .insert(out_rep.clone());
        for arg in &node.args {
            classes.entry(arg.clone()).or_default().insert(arg.clone());
        }
    }
    classes
}

fn seed_leaf_candidates(
    classes: &ClassMemberMap,
    cost_model: &dyn CostModel,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<std::collections::BTreeMap<mneme_core::Value, ExtractCandidate>> {
    let max_classes = classes.len();
    let mut best: std::collections::BTreeMap<mneme_core::Value, ExtractCandidate> =
        std::collections::BTreeMap::new();
    for (rep, members) in classes {
        for member in members {
            if !charge(1) {
                return None;
            }
            if is_skolem_eclass_id(member) {
                continue;
            }
            let cost = cost_model.leaf_cost(member);
            let term = TermExpr::constant(member.clone());
            let sexp = term.display_sexp();
            let cand = ExtractCandidate {
                cost,
                size: 1,
                sexp,
                term,
                classes: std::collections::BTreeSet::from([rep.clone()]),
            };
            let is_replace = best
                .get(rep)
                .is_none_or(|cur| is_better_candidate(&cand, cur));
            if is_replace && best.len() <= max_classes {
                best.insert(rep.clone(), cand);
            }
        }
    }
    Some(best)
}

fn relax_extraction_round(
    enodes: &[(ENode, mneme_core::Value)],
    cost_model: &dyn CostModel,
    mut best: std::collections::BTreeMap<mneme_core::Value, ExtractCandidate>,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<(
    std::collections::BTreeMap<mneme_core::Value, ExtractCandidate>,
    bool,
)> {
    let mut is_changed = false;
    for (node, out_rep) in enodes {
        if !charge(enode_work(node)) {
            return None;
        }
        let Some(cand) = build_enode_candidate(node, out_rep, cost_model, &best, &mut charge)
        else {
            if !charge(0) {
                return None;
            }
            continue;
        };
        let is_replace = best
            .get(out_rep)
            .is_none_or(|cur| is_better_candidate(&cand, cur));
        if is_replace {
            best.insert(out_rep.clone(), cand);
            is_changed = true;
        }
    }
    Some((best, is_changed))
}

fn build_enode_candidate(
    node: &ENode,
    out_rep: &mneme_core::Value,
    cost_model: &dyn CostModel,
    best: &std::collections::BTreeMap<mneme_core::Value, ExtractCandidate>,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<ExtractCandidate> {
    let mut child_costs = Vec::with_capacity(node.args.len());
    let mut child_terms = Vec::with_capacity(node.args.len());
    let mut classes = std::collections::BTreeSet::from([out_rep.clone()]);
    let mut size = 1_u64;
    for arg in &node.args {
        let child = best.get(arg)?;
        if child.classes.contains(out_rep) {
            return None;
        }
        if !charge(child.size) {
            return None;
        }
        size = size.saturating_add(child.size);
        child_costs.push(child.cost);
        child_terms.push(child.term.clone());
        classes.extend(child.classes.iter().cloned());
    }
    let cost = cost_model.node_cost(&node.constructor, &child_costs);
    let term = TermExpr::apply(node.constructor.clone(), child_terms);
    let sexp = term.display_sexp();
    Some(ExtractCandidate {
        cost,
        size,
        sexp,
        term,
        classes,
    })
}

enum GroundEvalFrame<'a> {
    Enter(&'a TermExpr),
    Combine { constructor: &'a str, arity: usize },
}

fn eval_ground_term(
    table: &EClassTable,
    root: &TermExpr,
    is_accepted: bool,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<mneme_core::Value> {
    let mut stack = Vec::with_capacity(32);
    let mut values: Vec<mneme_core::Value> = Vec::with_capacity(32);
    stack.push(GroundEvalFrame::Enter(root));
    for _ in 0..MAX_EXPR_WORKLIST {
        let Some(frame) = stack.pop() else {
            break;
        };
        if !charge(1) {
            return None;
        }
        if let GroundEvalFrame::Enter(TermExpr::Leaf(crate::Term::Constant(val))) = frame {
            values.push(tier_find(table, val, is_accepted));
        } else if let GroundEvalFrame::Enter(TermExpr::Leaf(crate::Term::Variable(_))) = frame {
            return None;
        } else if let GroundEvalFrame::Enter(TermExpr::Apply { constructor, args }) = frame {
            if !charge(args.len() as u64) {
                return None;
            }
            stack.push(GroundEvalFrame::Combine {
                constructor: constructor.as_str(),
                arity: args.len(),
            });
            for arg in args.iter().rev() {
                stack.push(GroundEvalFrame::Enter(arg));
            }
        } else if let GroundEvalFrame::Combine { constructor, arity } = frame {
            if values.len() < arity {
                return None;
            }
            let start = values.len().saturating_sub(arity);
            let arg_vals: Vec<mneme_core::Value> = values.drain(start..).collect();
            let found = find_enode_output(table, constructor, arg_vals, is_accepted, &mut charge)?;
            values.push(found);
        }
    }
    if stack.is_empty() && values.len() == 1 {
        values.pop()
    } else {
        None
    }
}

fn find_enode_output(
    table: &EClassTable,
    constructor: &str,
    canonical_args: Vec<mneme_core::Value>,
    is_accepted: bool,
    mut charge: impl FnMut(u64) -> bool,
) -> Option<mneme_core::Value> {
    let lookup = ENode {
        constructor: constructor.to_owned(),
        args: canonical_args,
    };
    let (enodes, tier) = if is_accepted {
        (&table.accepted_enodes, &table.accepted)
    } else {
        (&table.proposed_enodes, &table.proposed)
    };
    if let Some(out) = enodes.get(&lookup) {
        return Some(tier.find(out));
    }
    // A build can stop partway through a bounded rebuild, leaving keys in the
    // old representatives. Proposed lookup also admits accepted nodes.
    let inherited = (!is_accepted).then_some(&table.accepted_enodes);
    for (node, out) in enodes.iter().chain(inherited.into_iter().flatten()) {
        if !charge(enode_work(node)) {
            return None;
        }
        if node.constructor == constructor
            && node.args.len() == lookup.args.len()
            && node
                .args
                .iter()
                .zip(lookup.args.iter())
                .all(|(lhs, rhs)| tier.find_ref(lhs) == rhs)
        {
            return Some(tier.find(out));
        }
    }
    None
}

/// Apply one monotone lattice join operator to two values.
pub fn lattice_join(
    op: LatticeOp,
    left: &mneme_core::Value,
    right: &mneme_core::Value,
) -> mneme_core::Value {
    if op == LatticeOp::Max {
        if crate::engine::compare_fact_values(crate::CompareOp::Gt, left, right) {
            left.clone()
        } else if crate::engine::compare_fact_values(crate::CompareOp::Lt, left, right) {
            right.clone()
        } else if left >= right {
            left.clone()
        } else {
            right.clone()
        }
    } else if op == LatticeOp::Min {
        if crate::engine::compare_fact_values(crate::CompareOp::Lt, left, right) {
            left.clone()
        } else if crate::engine::compare_fact_values(crate::CompareOp::Gt, left, right) {
            right.clone()
        } else if left <= right {
            left.clone()
        } else {
            right.clone()
        }
    } else {
        let merged = extend_set_elements(std::collections::BTreeSet::new(), left);
        let merged = extend_set_elements(merged, right);
        mneme_core::Value::set(merged)
    }
}

fn extend_set_elements(
    mut target: std::collections::BTreeSet<mneme_core::Value>,
    value: &mneme_core::Value,
) -> std::collections::BTreeSet<mneme_core::Value> {
    if let Some(items) = value.as_set() {
        for item in items {
            target.insert(item.clone());
        }
    } else {
        target.insert(value.clone());
    }
    target
}

/// Whether a rule bundle declares any e-graph union action or lattice merge head.
pub(crate) fn bundle_has_rules(bundle: &crate::RuleBundle) -> bool {
    bundle
        .rules
        .iter()
        .any(|rule| !rule.actions.is_empty() || rule.lattice_merge.is_some())
}

/// Whether a rule bundle declares any provenance-tracked entity merge action.
pub(crate) fn bundle_has_merge_entity_rules(bundle: &crate::RuleBundle) -> bool {
    bundle.rules.iter().any(|rule| {
        rule.actions
            .iter()
            .any(|action| matches!(action, Action::MergeEntity { .. }))
    })
}

/// Collect validated per-predicate functional lattice merge specifications.
pub(crate) fn collect_lattice_specs(
    bundle: &crate::RuleBundle,
) -> std::collections::BTreeMap<String, LatticeMerge> {
    let mut specs = std::collections::BTreeMap::new();
    for rule in &bundle.rules {
        if specs.len() >= bundle.rules.len() {
            break;
        }
        if let Some(merge) = rule.lattice_merge {
            specs.insert(rule.head.predicate.clone(), merge);
        }
    }
    specs
}

/// Evidence grounding one e-graph union or entity-merge rule firing.
#[derive(Clone, Debug)]
pub(crate) struct ActionEvidence {
    pub rule_id: String,
    pub canonical_roots: std::collections::BTreeSet<mneme_core::RecordId>,
    pub sources: std::collections::BTreeSet<crate::SourceKey>,
    pub vaults: std::collections::BTreeSet<String>,
    pub validity: crate::FactValidity,
    pub scope: Option<mneme_core::ScopeId>,
}

/// Owned input for executing all actions for one matched binding.
pub(crate) struct ActionStepInput<'a> {
    pub eclasses: EClassTable,
    pub rule: &'a crate::Rule,
    pub binding: &'a crate::engine::Binding,
    pub epistemic: crate::EpistemicStatus,
    pub evidence: Option<ActionEvidence>,
    pub max_unions: u64,
    pub remaining_steps: u64,
}

/// Pure outcome of executing all actions for one matched binding.
pub(crate) struct ActionStepResult {
    pub eclasses: EClassTable,
    pub binding: crate::engine::Binding,
    pub head_epistemic: crate::EpistemicStatus,
    pub steps: u64,
    pub is_merged: bool,
    pub is_union_limit_hit: bool,
    pub is_budget_exhausted: bool,
}

struct ActionExecState {
    eclasses: EClassTable,
    binding: crate::engine::Binding,
    var_epistemic: std::collections::BTreeMap<String, crate::EpistemicStatus>,
    base_epistemic: crate::EpistemicStatus,
    head_epistemic_cap: Option<crate::EpistemicStatus>,
    evidence: Option<ActionEvidence>,
    max_unions: u64,
    remaining_steps: u64,
    steps: u64,
    is_merged: bool,
    is_union_limit_hit: bool,
    is_budget_exhausted: bool,
}

/// Execute all e-graph actions attached to one rule for one matched binding
/// as a pure state transition over `eclasses`.
pub(crate) fn apply_rule_actions_step(input: ActionStepInput<'_>) -> ActionStepResult {
    let ActionStepInput {
        eclasses,
        rule,
        binding,
        epistemic,
        evidence,
        max_unions,
        remaining_steps,
    } = input;
    if !epistemic.is_active() {
        return ActionStepResult {
            eclasses,
            binding: binding.clone(),
            head_epistemic: epistemic,
            steps: 0,
            is_merged: false,
            is_union_limit_hit: false,
            is_budget_exhausted: false,
        };
    }
    let mut state = ActionExecState {
        eclasses,
        binding: binding.clone(),
        var_epistemic: std::collections::BTreeMap::new(),
        base_epistemic: epistemic,
        head_epistemic_cap: None,
        evidence,
        max_unions,
        remaining_steps,
        steps: 0,
        is_merged: false,
        is_union_limit_hit: false,
        is_budget_exhausted: false,
    };
    for action in &rule.actions {
        state = execute_one_action(state, action);
        if state.is_budget_exhausted || state.is_union_limit_hit {
            break;
        }
    }
    let mut head_epistemic = compute_head_epistemic(rule, &state.var_epistemic, epistemic);
    if let Some(cap) = state.head_epistemic_cap {
        head_epistemic = head_epistemic.join(cap);
    }
    ActionStepResult {
        eclasses: state.eclasses,
        binding: state.binding,
        head_epistemic,
        steps: state.steps,
        is_merged: state.is_merged,
        is_union_limit_hit: state.is_union_limit_hit,
        is_budget_exhausted: state.is_budget_exhausted,
    }
}

fn compute_head_epistemic(
    rule: &crate::Rule,
    var_epistemic: &std::collections::BTreeMap<String, crate::EpistemicStatus>,
    base_epistemic: crate::EpistemicStatus,
) -> crate::EpistemicStatus {
    let mut acc = base_epistemic;
    for term in &rule.head.terms {
        if let crate::Term::Variable(name) = term
            && let Some(&epi) = var_epistemic.get(name)
        {
            acc = acc.join(epi);
        }
    }
    acc
}

fn execute_one_action(mut state: ActionExecState, action: &Action) -> ActionExecState {
    if let Action::Union { left, right } = action {
        let (next_state, is_ok) = charge_action_step(state);
        state = next_state;
        if !is_ok {
            return state;
        }
        let Some((left_val, left_epi)) = resolve_term_with_epistemic(&state, left) else {
            return state;
        };
        let Some((right_val, right_epi)) = resolve_term_with_epistemic(&state, right) else {
            return state;
        };
        return apply_union_in_state(
            state,
            &left_val,
            &right_val,
            left_epi.join(right_epi),
            MergeProvenanceMode::EGraphOnly,
        );
    }
    if let Action::MergeEntity {
        left,
        right,
        epistemic_cap,
    } = action
    {
        let (next_state, is_ok) = charge_action_step(state);
        state = next_state;
        if !is_ok {
            return state;
        }
        if let Some(cap) = epistemic_cap {
            state.head_epistemic_cap = Some(match state.head_epistemic_cap {
                Some(existing) => existing.join(*cap),
                None => *cap,
            });
        }
        let Some((left_val, left_epi)) = resolve_term_with_epistemic(&state, left) else {
            return state;
        };
        let Some((right_val, right_epi)) = resolve_term_with_epistemic(&state, right) else {
            return state;
        };
        let mut eff_epi = left_epi.join(right_epi);
        if let Some(cap) = epistemic_cap {
            eff_epi = eff_epi.join(*cap);
        }
        return apply_union_in_state(
            state,
            &left_val,
            &right_val,
            eff_epi,
            MergeProvenanceMode::TrackedEntity,
        );
    }
    if let Action::UnionExpr { left, right } = action {
        let (next_state, left_res) = eval_term_expr_in_state(state, left);
        state = next_state;
        let Some((left_val, left_epi)) = left_res else {
            return state;
        };
        if state.is_budget_exhausted || state.is_union_limit_hit {
            return state;
        }
        let (next_state, right_res) = eval_term_expr_in_state(state, right);
        state = next_state;
        let Some((right_val, right_epi)) = right_res else {
            return state;
        };
        if state.is_budget_exhausted || state.is_union_limit_hit {
            return state;
        }
        let (next_state, is_ok) = charge_action_step(state);
        state = next_state;
        if !is_ok {
            return state;
        }
        return apply_union_in_state(
            state,
            &left_val,
            &right_val,
            left_epi.join(right_epi),
            MergeProvenanceMode::EGraphOnly,
        );
    }
    if let Action::Make {
        constructor,
        args,
        bind,
    } = action
    {
        let expr = TermExpr::Apply {
            constructor: constructor.clone(),
            args: args.clone(),
        };
        let (next_state, res) = eval_term_expr_in_state(state, &expr);
        state = next_state;
        let Some((eclass_id, eff_epi)) = res else {
            return state;
        };
        if state.is_budget_exhausted || state.is_union_limit_hit {
            return state;
        }
        if let Some(var_name) = bind {
            state.binding.insert(var_name.clone(), eclass_id);
            state.var_epistemic.insert(var_name.clone(), eff_epi);
        }
    }
    state
}

fn charge_action_step(mut state: ActionExecState) -> (ActionExecState, bool) {
    if state.steps >= state.remaining_steps {
        state.is_budget_exhausted = true;
        return (state, false);
    }
    state.steps = state.steps.saturating_add(1);
    (state, true)
}

fn resolve_term_with_epistemic(
    state: &ActionExecState,
    term: &crate::Term,
) -> Option<(mneme_core::Value, crate::EpistemicStatus)> {
    let val = crate::engine::term_value_crate(term, &state.binding)?;
    let epi = if let crate::Term::Variable(name) = term {
        state
            .var_epistemic
            .get(name)
            .copied()
            .unwrap_or(state.base_epistemic)
    } else {
        state.base_epistemic
    };
    Some((val, epi))
}

fn build_merge_assertion(
    evidence: &ActionEvidence,
    left_val: &mneme_core::Value,
    right_val: &mneme_core::Value,
    epistemic: crate::EpistemicStatus,
    provenance_mode: MergeProvenanceMode,
) -> MergeAssertion {
    MergeAssertion {
        left: left_val.clone(),
        right: right_val.clone(),
        rule_id: evidence.rule_id.clone(),
        epistemic,
        provenance_mode,
        canonical_roots: evidence.canonical_roots.clone(),
        sources: evidence.sources.clone(),
        vaults: evidence.vaults.clone(),
        validity: evidence.validity.clone(),
        scope: evidence.scope.clone(),
    }
    .normalized()
}

fn apply_union_in_state(
    mut state: ActionExecState,
    left_val: &mneme_core::Value,
    right_val: &mneme_core::Value,
    epistemic: crate::EpistemicStatus,
    provenance_mode: MergeProvenanceMode,
) -> ActionExecState {
    if left_val == right_val || !epistemic.is_active() {
        return state;
    }
    let is_merging = would_merge(&state.eclasses, left_val, right_val, epistemic);
    if is_merging && state.eclasses.total_unions() >= state.max_unions {
        state.is_union_limit_hit = true;
        return state;
    }
    let assertion = state
        .evidence
        .as_ref()
        .map(|ev| build_merge_assertion(ev, left_val, right_val, epistemic, provenance_mode));
    if !is_merging {
        if let Some(assertion) = assertion
            && state.eclasses.merge_assertions.len() < MAX_MERGE_ASSERTIONS
        {
            let is_tracked = assertion.provenance_mode == MergeProvenanceMode::TrackedEntity;
            let is_inserted = state.eclasses.merge_assertions.insert(assertion);
            if is_tracked {
                state.eclasses.has_tracked_merges = true;
                if is_inserted {
                    state.eclasses.new_tracked_merge_added = true;
                }
            }
        }
        return state;
    }
    let taken = std::mem::take(&mut state.eclasses);
    let (next_eclasses, status) = match assertion {
        Some(assertion) => taken.into_union_with_evidence(assertion),
        None => taken.into_union(left_val, right_val, epistemic),
    };
    state.eclasses = next_eclasses;
    if status == UnionStatus::Merged {
        state.is_merged = true;
    }
    state
}

enum EvalExprFrame<'a> {
    Enter(&'a TermExpr),
    Apply { constructor: &'a str, arity: usize },
}

fn apply_eval_node(
    mut state: ActionExecState,
    constructor: &str,
    drained: Vec<(mneme_core::Value, crate::EpistemicStatus)>,
) -> (
    ActionExecState,
    Option<(mneme_core::Value, crate::EpistemicStatus)>,
) {
    let mut arg_vals = Vec::with_capacity(drained.len());
    let mut node_epi = state.base_epistemic;
    for (val, arg_epi) in drained {
        node_epi = node_epi.join(arg_epi);
        arg_vals.push(val);
    }
    match state
        .eclasses
        .intern_enode(constructor, arg_vals, node_epi, state.max_unions)
    {
        Ok((eclass_id, is_new)) => {
            if is_new {
                state.is_merged = true;
            }
            (state, Some((eclass_id, node_epi)))
        }
        Err(crate::Error::LimitExceeded(_)) => {
            state.is_union_limit_hit = true;
            (state, None)
        }
        Err(_) => (state, None),
    }
}

fn eval_term_expr_in_state(
    mut state: ActionExecState,
    root: &TermExpr,
) -> (
    ActionExecState,
    Option<(mneme_core::Value, crate::EpistemicStatus)>,
) {
    let mut stack = Vec::with_capacity(32);
    let mut values: Vec<(mneme_core::Value, crate::EpistemicStatus)> = Vec::with_capacity(32);
    stack.push(EvalExprFrame::Enter(root));
    for _ in 0..MAX_EXPR_WORKLIST {
        let Some(frame) = stack.pop() else {
            break;
        };
        if let EvalExprFrame::Enter(TermExpr::Leaf(term)) = frame {
            let Some(pair) = resolve_term_with_epistemic(&state, term) else {
                return (state, None);
            };
            values.push(pair);
        } else if let EvalExprFrame::Enter(TermExpr::Apply { constructor, args }) = frame {
            stack.push(EvalExprFrame::Apply {
                constructor: constructor.as_str(),
                arity: args.len(),
            });
            for arg in args.iter().rev() {
                stack.push(EvalExprFrame::Enter(arg));
            }
        } else if let EvalExprFrame::Apply { constructor, arity } = frame {
            let (next_state, is_ok) = charge_action_step(state);
            state = next_state;
            if !is_ok || values.len() < arity {
                return (state, None);
            }
            let start = values.len().saturating_sub(arity);
            let drained: Vec<(mneme_core::Value, crate::EpistemicStatus)> =
                values.drain(start..).collect();
            let (next_state, result) = apply_eval_node(state, constructor, drained);
            state = next_state;
            let Some(pair) = result else {
                return (state, None);
            };
            values.push(pair);
        }
    }
    let final_val = if values.len() == 1 {
        values.pop()
    } else {
        None
    };
    (state, final_val)
}

fn would_merge(
    eclasses: &EClassTable,
    left: &mneme_core::Value,
    right: &mneme_core::Value,
    epistemic: crate::EpistemicStatus,
) -> bool {
    if left == right || epistemic == crate::EpistemicStatus::Rejected {
        return false;
    }
    if epistemic == crate::EpistemicStatus::Accepted {
        !eclasses.are_equivalent_accepted(left, right)
            || !eclasses.are_equivalent_proposed(left, right)
    } else {
        !eclasses.are_equivalent_proposed(left, right)
    }
}

/// Result of running one congruence-closure rebuild pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RebuildOutcome {
    Clean,
    Unchanged,
    Changed,
    LimitReached,
}

/// Owned inputs for one pure congruence-closure rebuild pass.
pub(crate) struct RebuildInput<'a> {
    pub eclasses: EClassTable,
    pub facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub round_deltas: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub lattice_specs: &'a std::collections::BTreeMap<String, LatticeMerge>,
    pub stratum_rebuild_rounds: u64,
    pub max_rebuild_rounds: u64,
    pub max_unions: u64,
    pub max_supports: usize,
    pub max_intervals: u64,
    pub remaining_steps: u64,
    /// Called with the rows the round is about to re-key, before it does;
    /// `false` stops the round as out of budget.
    pub before_rekey: &'a mut dyn RekeyHook,
}

/// What a rebuild round does with the rows it is about to re-key.
pub(crate) trait RekeyHook {
    fn before_rekey(
        &mut self,
        facts: &mut std::collections::BTreeMap<String, crate::engine::FactStore>,
        rekeyed: &std::collections::BTreeSet<crate::FactRef>,
    ) -> bool;
}

/// Owned outputs from one pure congruence-closure rebuild pass.
pub(crate) struct RebuildOutput {
    pub eclasses: EClassTable,
    pub facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub round_deltas: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub changed_predicates: std::collections::BTreeSet<String>,
    /// Keys of the rows the pass rewrote, re-keyed rows' new keys included.
    pub changed_rows: ChangedRows,
    pub stratum_rebuild_rounds: u64,
    pub stored_rows: u64,
    pub steps: u64,
    pub is_support_truncated: bool,
    pub is_timeout: bool,
    pub is_round_limit_hit: bool,
    pub is_union_limit_hit: bool,
    pub outcome: RebuildOutcome,
}

/// Row keys by predicate.
pub(crate) type ChangedRows =
    std::collections::BTreeMap<String, std::collections::BTreeSet<crate::engine::FactKey>>;

/// Run metered congruence closure (`rebuild`) across algebraic e-nodes, materialized tables,
/// and `FactTrie`s whenever new unions or lattice-headed rows arrived in a round.
pub(crate) fn rebuild_step(input: RebuildInput<'_>) -> RebuildOutput {
    let is_unions_dirty = input.eclasses.is_dirty();
    let is_lattice_dirty = input
        .round_deltas
        .keys()
        .any(|predicate| input.lattice_specs.contains_key(predicate));
    if !is_unions_dirty && !is_lattice_dirty {
        return passthrough_rebuild(input, RebuildOutcome::Clean, false);
    }
    if input.stratum_rebuild_rounds >= input.max_rebuild_rounds {
        return passthrough_rebuild(input, RebuildOutcome::LimitReached, true);
    }
    execute_rebuild_pass(input, is_unions_dirty)
}

fn passthrough_rebuild(
    input: RebuildInput<'_>,
    outcome: RebuildOutcome,
    is_round_limit_hit: bool,
) -> RebuildOutput {
    let stored_rows = count_stored_rows(&input.facts);
    RebuildOutput {
        eclasses: input.eclasses,
        facts: input.facts,
        round_deltas: input.round_deltas,
        changed_predicates: std::collections::BTreeSet::new(),
        changed_rows: ChangedRows::new(),
        stratum_rebuild_rounds: input.stratum_rebuild_rounds,
        stored_rows,
        steps: 0,
        is_support_truncated: false,
        is_timeout: false,
        is_round_limit_hit,
        is_union_limit_hit: false,
        outcome,
    }
}

fn execute_rebuild_pass(input: RebuildInput<'_>, is_unions_dirty: bool) -> RebuildOutput {
    let next_stratum_rounds = input.stratum_rebuild_rounds.saturating_add(1);
    let remaining_rounds = input
        .max_rebuild_rounds
        .saturating_sub(input.stratum_rebuild_rounds)
        .max(1);
    let cong = rebuild_enodes_congruence(EnodeCongruenceInput {
        eclasses: input.eclasses,
        max_unions: input.max_unions,
        max_passes: remaining_rounds,
        remaining_steps: input.remaining_steps,
    });
    if cong.is_timeout || cong.is_union_limit_hit || cong.is_round_limit_hit {
        return RebuildOutput {
            eclasses: cong.eclasses,
            stored_rows: count_stored_rows(&input.facts),
            facts: input.facts,
            round_deltas: input.round_deltas,
            changed_predicates: std::collections::BTreeSet::new(),
            changed_rows: ChangedRows::new(),
            stratum_rebuild_rounds: next_stratum_rounds,
            steps: cong.steps,
            is_support_truncated: false,
            is_timeout: cong.is_timeout,
            is_round_limit_hit: cong.is_round_limit_hit,
            is_union_limit_hit: cong.is_union_limit_hit,
            outcome: RebuildOutcome::LimitReached,
        };
    }
    let eclasses = cong.eclasses.into_prepared_for_rebuild();
    let is_unions_dirty = is_unions_dirty || cong.is_merged;
    let mut facts = input.facts;
    let rekeyed = rekeyed_rows(&facts, &eclasses, input.lattice_specs, is_unions_dirty);
    if !rekeyed.is_empty() && !input.before_rekey.before_rekey(&mut facts, &rekeyed) {
        return RebuildOutput {
            eclasses,
            stored_rows: count_stored_rows(&facts),
            facts,
            round_deltas: input.round_deltas,
            changed_predicates: std::collections::BTreeSet::new(),
            changed_rows: ChangedRows::new(),
            stratum_rebuild_rounds: next_stratum_rounds,
            steps: cong.steps,
            is_support_truncated: false,
            is_timeout: true,
            is_round_limit_hit: false,
            is_union_limit_hit: false,
            outcome: RebuildOutcome::LimitReached,
        };
    }
    rebuild_all_predicates(AllPredicatesRebuildInput {
        eclasses,
        facts,
        round_deltas: input.round_deltas,
        lattice_specs: input.lattice_specs,
        next_stratum_rounds,
        is_unions_dirty,
        is_prior_changed: cong.is_merged,
        prior_steps: cong.steps,
        max_supports: input.max_supports,
        max_intervals: input.max_intervals,
        remaining_steps: input.remaining_steps,
    })
}

fn should_preserve_uncanonicalized(predicate: &str, eclasses: &EClassTable) -> bool {
    eclasses.has_tracked_merges() && predicate == crate::SAME_ENTITY_PREDICATE
}

/// Every row whose key the coming rebuild pass may move: a plain row whose
/// terms canonicalize differently, and a lattice row whose key columns move
/// or whose group folds it together with another row.
fn rekeyed_rows(
    facts: &std::collections::BTreeMap<String, crate::engine::FactStore>,
    eclasses: &EClassTable,
    lattice_specs: &std::collections::BTreeMap<String, LatticeMerge>,
    is_unions_dirty: bool,
) -> std::collections::BTreeSet<crate::FactRef> {
    let mut rekeyed = std::collections::BTreeSet::new();
    for (predicate, store) in facts {
        if should_preserve_uncanonicalized(predicate, eclasses) {
            continue;
        }
        let keys = match lattice_specs.get(predicate) {
            Some(spec) => rekeyed_lattice_keys(store, *spec, eclasses),
            None if is_unions_dirty => store
                .rows
                .keys()
                .filter(|key| eclasses.canonicalize_tuple(key).0 != **key)
                .collect(),
            None => Vec::new(),
        };
        rekeyed.extend(keys.into_iter().map(|key| (predicate.clone(), key.clone())));
    }
    rekeyed
}

fn rekeyed_lattice_keys<'s>(
    store: &'s crate::engine::FactStore,
    spec: LatticeMerge,
    eclasses: &EClassTable,
) -> Vec<&'s crate::engine::FactKey> {
    let Some(col) = slot(spec.column) else {
        return Vec::new();
    };
    let mut grouped = store
        .rows
        .keys()
        .map(|key| {
            let (group_key, _, is_key_moved) = canonicalize_key_columns(key, col, eclasses);
            (group_key, is_key_moved, key)
        })
        .collect::<Vec<_>>();
    grouped.sort_by(|left, right| left.0.cmp(&right.0));
    let moved = grouped
        .iter()
        .filter(|(_, is_key_moved, _)| *is_key_moved)
        .map(|(_, _, key)| *key);
    let folded = grouped
        .chunk_by(|left, right| left.0 == right.0)
        .filter(|members| members.len() > 1)
        .flatten()
        .map(|(_, _, key)| *key);
    moved.chain(folded).collect()
}

struct AllPredicatesRebuildInput<'a> {
    eclasses: EClassTable,
    facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    round_deltas: std::collections::BTreeMap<String, crate::engine::FactStore>,
    lattice_specs: &'a std::collections::BTreeMap<String, LatticeMerge>,
    next_stratum_rounds: u64,
    is_unions_dirty: bool,
    is_prior_changed: bool,
    prior_steps: u64,
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

fn rebuild_all_predicates(input: AllPredicatesRebuildInput<'_>) -> RebuildOutput {
    let mut facts = input.facts;
    let mut round_deltas = input.round_deltas;
    let mut changed_predicates = std::collections::BTreeSet::new();
    let predicates: Vec<String> = facts.keys().cloned().collect();
    let mut changed_rows = Vec::with_capacity(predicates.len());
    let mut steps = input.prior_steps;
    let mut is_any_changed = input.is_prior_changed;
    let mut is_support_truncated = false;
    let mut is_timeout = false;

    for predicate in predicates {
        if should_preserve_uncanonicalized(&predicate, &input.eclasses) {
            continue;
        }
        let lattice = input.lattice_specs.get(&predicate).copied();
        if !input.is_unions_dirty && lattice.is_none() {
            continue;
        }
        let Some(store) = facts.remove(&predicate) else {
            continue;
        };
        let pred_result = rebuild_predicate_store(PredicateRebuildArgs {
            store,
            lattice,
            eclasses: &input.eclasses,
            max_supports: input.max_supports,
            max_intervals: input.max_intervals,
            remaining_steps: input.remaining_steps.saturating_sub(steps),
        });
        steps = steps.saturating_add(pred_result.steps);
        is_support_truncated = is_support_truncated || pred_result.is_support_truncated;
        if pred_result.is_changed {
            is_any_changed = true;
            changed_predicates.insert(predicate.clone());
            round_deltas = record_predicate_deltas(
                round_deltas,
                &predicate,
                &pred_result.store,
                &pred_result.changed_keys,
            );
            changed_rows.push((predicate.clone(), pred_result.changed_keys));
        }
        facts.insert(predicate, pred_result.store);
        if pred_result.is_timeout {
            is_timeout = true;
            break;
        }
    }

    let stored_rows = count_stored_rows(&facts);
    let outcome = if is_timeout {
        RebuildOutcome::LimitReached
    } else if is_any_changed {
        RebuildOutcome::Changed
    } else {
        RebuildOutcome::Unchanged
    };
    RebuildOutput {
        eclasses: input.eclasses,
        facts,
        round_deltas,
        changed_predicates,
        changed_rows: changed_rows.into_iter().collect(),
        stratum_rebuild_rounds: input.next_stratum_rounds,
        stored_rows,
        steps,
        is_support_truncated,
        is_timeout,
        is_round_limit_hit: false,
        is_union_limit_hit: false,
        outcome,
    }
}

fn count_stored_rows(facts: &std::collections::BTreeMap<String, crate::engine::FactStore>) -> u64 {
    facts.values().fold(0_u64, |acc, store| {
        if let Ok(rows) = u64::try_from(store.rows.len()) {
            acc.saturating_add(rows)
        } else {
            acc
        }
    })
}

struct PredicateRebuildArgs<'a> {
    store: crate::engine::FactStore,
    lattice: Option<LatticeMerge>,
    eclasses: &'a EClassTable,
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

struct PredicateRebuildResult {
    store: crate::engine::FactStore,
    changed_keys: std::collections::BTreeSet<crate::engine::FactKey>,
    steps: u64,
    is_changed: bool,
    is_support_truncated: bool,
    is_timeout: bool,
}

fn rebuild_predicate_store(args: PredicateRebuildArgs<'_>) -> PredicateRebuildResult {
    let PredicateRebuildArgs {
        mut store,
        lattice,
        eclasses,
        max_supports,
        max_intervals,
        remaining_steps,
    } = args;
    if store.rows.is_empty() {
        return PredicateRebuildResult {
            store,
            changed_keys: std::collections::BTreeSet::new(),
            steps: 0,
            is_changed: false,
            is_support_truncated: false,
            is_timeout: false,
        };
    }
    let old_rows = std::mem::take(&mut store.rows);
    let row_result = match lattice {
        None => rebuild_plain_rows(PlainRowsArgs {
            old_rows,
            eclasses,
            max_supports,
            max_intervals,
            remaining_steps,
        }),
        Some(spec) => rebuild_lattice_rows(LatticeRowsArgs {
            old_rows,
            spec,
            eclasses,
            max_supports,
            max_intervals,
            remaining_steps,
        }),
    };
    store.rows = row_result.rows;
    let mut steps = row_result.steps;
    let mut is_timeout = row_result.is_timeout;
    if row_result.is_changed {
        store.indexes.clear();
        if lattice.is_some() {
            store.tries.clear();
        } else if !is_timeout && !store.tries.is_empty() {
            let trie_budget = remaining_steps.saturating_sub(steps);
            let trie_result =
                recanonicalize_tries(std::mem::take(&mut store.tries), eclasses, trie_budget);
            store.tries = trie_result.tries;
            steps = steps.saturating_add(trie_result.steps);
            if !trie_result.is_ok {
                is_timeout = true;
            }
        }
    }
    PredicateRebuildResult {
        store,
        changed_keys: row_result.changed_keys,
        steps,
        is_changed: row_result.is_changed,
        is_support_truncated: row_result.is_support_truncated,
        is_timeout,
    }
}

type TrieMap = std::collections::BTreeMap<(usize, Vec<usize>), crate::freejoin::FactTrie>;

struct RecanonicalizedTries {
    tries: TrieMap,
    steps: u64,
    is_ok: bool,
}

fn recanonicalize_tries(
    tries: TrieMap,
    eclasses: &EClassTable,
    remaining_steps: u64,
) -> RecanonicalizedTries {
    let max_tries = tries.len();
    let mut rebuilt = std::collections::BTreeMap::new();
    let mut steps = 0_u64;
    let mut is_ok = true;
    for (key, trie) in tries {
        let left = remaining_steps.saturating_sub(steps);
        let (next_trie, trie_steps, is_done) =
            trie.into_recanonicalized(left, &|value| eclasses.find_proposed(value).clone());
        steps = steps.saturating_add(trie_steps);
        if rebuilt.len() < max_tries {
            rebuilt.insert(key, next_trie);
        }
        if !is_done {
            is_ok = false;
            break;
        }
    }
    RecanonicalizedTries {
        tries: rebuilt,
        steps,
        is_ok,
    }
}

fn record_predicate_deltas(
    mut round_deltas: std::collections::BTreeMap<String, crate::engine::FactStore>,
    predicate: &str,
    store: &crate::engine::FactStore,
    changed_keys: &std::collections::BTreeSet<crate::engine::FactKey>,
) -> std::collections::BTreeMap<String, crate::engine::FactStore> {
    if changed_keys.is_empty() {
        return round_deltas;
    }
    let delta_store = round_deltas.entry(predicate.to_owned()).or_default();
    for key in changed_keys {
        if let Some(data) = store.rows.get(key)
            && data.is_active()
        {
            delta_store.rows.insert(key.clone(), data.clone());
        }
    }
    round_deltas
}

struct PlainRowsArgs<'a> {
    old_rows: std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    eclasses: &'a EClassTable,
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

struct RowsRebuildResult {
    rows: std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    changed_keys: std::collections::BTreeSet<crate::engine::FactKey>,
    steps: u64,
    is_changed: bool,
    is_support_truncated: bool,
    is_timeout: bool,
}

/// Build a [`crate::Premise`] representing one tracked [`MergeAssertion`] edge.
pub(crate) fn merge_edge_premise(edge: &MergeAssertion) -> crate::Premise {
    let canonical = (edge.canonical_roots.len() == 1)
        .then(|| edge.canonical_roots.iter().next().copied())
        .flatten();
    let vault = (edge.vaults.len() == 1)
        .then(|| edge.vaults.iter().next().cloned())
        .flatten();
    crate::Premise {
        predicate: crate::SAME_ENTITY_PREDICATE.to_owned(),
        terms: vec![edge.left.clone(), edge.right.clone()],
        canonical,
        canonical_roots: edge.canonical_roots.clone(),
        sources: edge.sources.clone(),
        source_availability: None,
        vault,
        vaults: edge.vaults.clone(),
        absent: false,
        coverage: None,
        epistemic: edge.epistemic,
    }
}

/// Attach explicit `same_entity` merge provenance from `eclasses` onto a fact
/// whose key moved from `old_key` to `canon_key`.
fn attach_merge_provenance_to_fact(
    mut data: crate::FactData,
    eclasses: &EClassTable,
    old_key: &[mneme_core::Value],
    canon_key: &[mneme_core::Value],
    max_intervals: u64,
) -> crate::FactData {
    if !eclasses.has_tracked_merges() {
        return data;
    }
    let mut tracked_edges: std::collections::BTreeSet<MergeAssertion> =
        std::collections::BTreeSet::new();
    let mut combined_validity = crate::FactValidity::always();
    for (old_term, canon_term) in old_key.iter().zip(canon_key.iter()) {
        if old_term == canon_term {
            continue;
        }
        let Some(proof) =
            eclasses.explain_equivalence(old_term, canon_term, crate::EpistemicStatus::Proposed)
        else {
            continue;
        };
        let mut has_tracked = false;
        for edge in proof.edges {
            if edge.provenance_mode == MergeProvenanceMode::TrackedEntity {
                has_tracked = true;
                tracked_edges.insert(edge);
            }
        }
        if has_tracked
            && let Some(bounded) =
                combined_validity.intersect_bounded(&proof.validity, max_intervals, u64::MAX)
        {
            combined_validity = crate::FactValidity::Known(bounded.set);
        }
    }
    if tracked_edges.is_empty() {
        return data;
    }
    if let Some(bounded) =
        data.validity
            .intersect_bounded(&combined_validity, max_intervals, u64::MAX)
    {
        data.validity = crate::FactValidity::Known(bounded.set);
        if bounded.is_truncated {
            data.truncated = true;
        }
    }
    let merge_premises: Vec<crate::Premise> =
        tracked_edges.iter().map(merge_edge_premise).collect();
    for edge in &tracked_edges {
        data.canonical_roots
            .extend(edge.canonical_roots.iter().copied());
        data.sources.extend(edge.sources.iter().copied());
        data.vaults.extend(edge.vaults.iter().cloned());
        data.epistemic = data.epistemic.join(edge.epistemic);
    }
    for support in &mut data.supports {
        for premise in &merge_premises {
            if !support.premises.contains(premise) {
                support.premises.push(premise.clone());
            }
            support.sources.extend(premise.sources.iter().copied());
            support.vaults.extend(premise.vaults.iter().cloned());
            support.epistemic = support.epistemic.join(premise.epistemic);
        }
        support.temporal_parameters = data.validity.to_temporal_parameters();
    }
    data
}

fn rebuild_plain_rows(args: PlainRowsArgs<'_>) -> RowsRebuildResult {
    let max_entries = args.old_rows.len();
    let mut state = RowsRebuildResult {
        rows: std::collections::BTreeMap::new(),
        changed_keys: std::collections::BTreeSet::new(),
        steps: 0,
        is_changed: false,
        is_support_truncated: false,
        is_timeout: false,
    };
    for (old_key, mut data) in args.old_rows {
        if state.steps >= args.remaining_steps {
            state.is_timeout = true;
            return state;
        }
        state.steps = state.steps.saturating_add(1);
        let (canon_key, canon_epistemic) = args.eclasses.canonicalize_tuple(&old_key);
        if canon_key != old_key {
            state.is_changed = true;
            if state.changed_keys.len() < max_entries {
                state.changed_keys.insert(canon_key.clone());
            }
            data = attach_merge_provenance_to_fact(
                data,
                args.eclasses,
                &old_key,
                &canon_key,
                args.max_intervals,
            );
        }
        if canon_epistemic == crate::EpistemicStatus::Proposed {
            data = demote_fact_data_to_proposed(data);
        }
        let bounds = MergeBounds {
            max_supports: args.max_supports,
            max_intervals: args.max_intervals,
            remaining_steps: args.remaining_steps.saturating_sub(state.steps),
        };
        state = insert_or_merge_plain(state, canon_key, data, max_entries, bounds);
        if state.is_timeout {
            return state;
        }
    }
    state
}

fn insert_or_merge_plain(
    mut state: RowsRebuildResult,
    canon_key: crate::engine::FactKey,
    data: crate::FactData,
    max_entries: usize,
    bounds: MergeBounds,
) -> RowsRebuildResult {
    if let Some(existing) = state.rows.remove(&canon_key) {
        state.is_changed = true;
        if state.changed_keys.len() < max_entries {
            state.changed_keys.insert(canon_key.clone());
        }
        let Some((merged, merge_steps, is_trunc)) = merge_fact_data(existing, data, bounds) else {
            state.is_timeout = true;
            return state;
        };
        state.steps = state.steps.saturating_add(merge_steps);
        state.is_support_truncated = state.is_support_truncated || is_trunc;
        state.rows.insert(canon_key, merged);
    } else if state.rows.len() < max_entries {
        state.rows.insert(canon_key, data);
    }
    state
}

struct LatticeRowsArgs<'a> {
    old_rows: std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    spec: LatticeMerge,
    eclasses: &'a EClassTable,
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

fn rebuild_lattice_rows(args: LatticeRowsArgs<'_>) -> RowsRebuildResult {
    let Some(col) = slot(args.spec.column) else {
        return empty_rebuild_result(args.old_rows, false);
    };
    let max_entries = args.old_rows.len();
    let mut grouped = LatticeGroupingState {
        grouped: std::collections::BTreeMap::new(),
        moved_groups: std::collections::BTreeSet::new(),
        steps: 0,
        is_changed: false,
        is_support_truncated: false,
        is_timeout: false,
    };
    for (old_key, mut data) in args.old_rows {
        if grouped.steps >= args.remaining_steps {
            return empty_rebuild_result(std::collections::BTreeMap::new(), true);
        }
        grouped.steps = grouped.steps.saturating_add(1);
        let Some(lattice_val) = old_key.get(col).cloned() else {
            continue;
        };
        let (group_key, canon_epistemic, is_key_moved) =
            canonicalize_key_columns(&old_key, col, args.eclasses);
        if is_key_moved {
            grouped.is_changed = true;
            if grouped.moved_groups.len() < max_entries {
                grouped.moved_groups.insert(group_key.clone());
            }
        }
        if canon_epistemic == crate::EpistemicStatus::Proposed {
            data = demote_fact_data_to_proposed(data);
        }
        let bounds = MergeBounds {
            max_supports: args.max_supports,
            max_intervals: args.max_intervals,
            remaining_steps: args.remaining_steps.saturating_sub(grouped.steps),
        };
        grouped = insert_lattice_bucket(
            grouped,
            LatticeBucketItem {
                group_key,
                lattice_val,
                data,
                max_entries,
                bounds,
            },
        );
        if grouped.is_timeout {
            return empty_rebuild_result(std::collections::BTreeMap::new(), true);
        }
    }
    fold_lattice_groups(FoldLatticeArgs {
        grouped: grouped.grouped,
        spec: args.spec,
        moved_groups: grouped.moved_groups,
        is_changed: grouped.is_changed,
        is_support_truncated: grouped.is_support_truncated,
        steps: grouped.steps,
        max_supports: args.max_supports,
        max_intervals: args.max_intervals,
        remaining_steps: args.remaining_steps,
    })
}

fn empty_rebuild_result(
    rows: std::collections::BTreeMap<crate::engine::FactKey, crate::FactData>,
    is_timeout: bool,
) -> RowsRebuildResult {
    RowsRebuildResult {
        rows,
        changed_keys: std::collections::BTreeSet::new(),
        steps: 0,
        is_changed: false,
        is_support_truncated: false,
        is_timeout,
    }
}

struct LatticeGroupingState {
    grouped: std::collections::BTreeMap<
        crate::engine::FactKey,
        std::collections::BTreeMap<mneme_core::Value, crate::FactData>,
    >,
    moved_groups: std::collections::BTreeSet<crate::engine::FactKey>,
    steps: u64,
    is_changed: bool,
    is_support_truncated: bool,
    is_timeout: bool,
}

struct LatticeBucketItem {
    group_key: crate::engine::FactKey,
    lattice_val: mneme_core::Value,
    data: crate::FactData,
    max_entries: usize,
    bounds: MergeBounds,
}

fn insert_lattice_bucket(
    mut state: LatticeGroupingState,
    item: LatticeBucketItem,
) -> LatticeGroupingState {
    let LatticeBucketItem {
        group_key,
        lattice_val,
        data,
        max_entries,
        bounds,
    } = item;
    let bucket = state.grouped.entry(group_key.clone()).or_default();
    if let Some(existing) = bucket.remove(&lattice_val) {
        state.is_changed = true;
        if state.moved_groups.len() < max_entries {
            state.moved_groups.insert(group_key);
        }
        let Some((merged, merge_steps, is_trunc)) = merge_fact_data(existing, data, bounds) else {
            state.is_timeout = true;
            return state;
        };
        state.steps = state.steps.saturating_add(merge_steps);
        state.is_support_truncated = state.is_support_truncated || is_trunc;
        bucket.insert(lattice_val, merged);
    } else if bucket.len() < max_entries {
        bucket.insert(lattice_val, data);
    }
    state
}

fn canonicalize_key_columns(
    terms: &[mneme_core::Value],
    lattice_col: usize,
    eclasses: &EClassTable,
) -> (crate::engine::FactKey, crate::EpistemicStatus, bool) {
    let mut key = Vec::with_capacity(terms.len().saturating_sub(1));
    let mut epistemic = crate::EpistemicStatus::Accepted;
    let mut is_moved = false;
    for (index, term) in terms.iter().enumerate() {
        if index == lattice_col {
            continue;
        }
        let (rep, term_epistemic) = eclasses.canonicalize_term(term);
        if rep != term {
            is_moved = true;
        }
        key.push(rep.clone());
        epistemic = epistemic.join(term_epistemic);
    }
    (key, epistemic, is_moved)
}

struct FoldLatticeArgs {
    grouped: std::collections::BTreeMap<
        crate::engine::FactKey,
        std::collections::BTreeMap<mneme_core::Value, crate::FactData>,
    >,
    spec: LatticeMerge,
    moved_groups: std::collections::BTreeSet<crate::engine::FactKey>,
    is_changed: bool,
    is_support_truncated: bool,
    steps: u64,
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

fn fold_lattice_groups(args: FoldLatticeArgs) -> RowsRebuildResult {
    let Some(col) = slot(args.spec.column) else {
        return empty_rebuild_result(std::collections::BTreeMap::new(), false);
    };
    let max_groups = args.grouped.len();
    let mut state = RowsRebuildResult {
        rows: std::collections::BTreeMap::new(),
        changed_keys: std::collections::BTreeSet::new(),
        steps: args.steps,
        is_changed: args.is_changed,
        is_support_truncated: args.is_support_truncated,
        is_timeout: false,
    };
    for (group_key, values_map) in args.grouped {
        let is_group_merged = values_map.len() > 1;
        if is_group_merged {
            state.is_changed = true;
        }
        let bounds = MergeBounds {
            max_supports: args.max_supports,
            max_intervals: args.max_intervals,
            remaining_steps: args.remaining_steps.saturating_sub(state.steps),
        };
        let Some((win_val, win_data, fold_steps, is_trunc)) =
            fold_one_lattice_group(args.spec.op, values_map, bounds)
        else {
            state.is_timeout = true;
            return state;
        };
        state.steps = state.steps.saturating_add(fold_steps);
        state.is_support_truncated = state.is_support_truncated || is_trunc;
        let full_key = reconstruct_full_key(&group_key, col, win_val);
        if (is_group_merged || args.moved_groups.contains(&group_key))
            && state.changed_keys.len() < max_groups
        {
            state.changed_keys.insert(full_key.clone());
        }
        if state.rows.len() < max_groups {
            state.rows.insert(full_key, win_data);
        }
    }
    state
}

fn fold_one_lattice_group(
    op: LatticeOp,
    values_map: std::collections::BTreeMap<mneme_core::Value, crate::FactData>,
    bounds: MergeBounds,
) -> Option<(mneme_core::Value, crate::FactData, u64, bool)> {
    let mut iter = values_map.into_iter();
    let (mut acc_val, mut acc_data) = iter.next()?;
    let mut steps = 0_u64;
    let mut is_truncated = false;
    for (next_val, next_data) in iter {
        if steps >= bounds.remaining_steps {
            return None;
        }
        steps = steps.saturating_add(1);
        let pair_bounds = MergeBounds {
            max_supports: bounds.max_supports,
            max_intervals: bounds.max_intervals,
            remaining_steps: bounds.remaining_steps.saturating_sub(steps),
        };
        let (joined_val, joined_data, merge_steps, is_trunc) =
            merge_lattice_pair(op, (acc_val, acc_data), (next_val, next_data), pair_bounds)?;
        steps = steps.saturating_add(merge_steps);
        is_truncated = is_truncated || is_trunc;
        acc_val = joined_val;
        acc_data = joined_data;
    }
    Some((acc_val, acc_data, steps, is_truncated))
}

fn reconstruct_full_key(
    group_key: &[mneme_core::Value],
    lattice_col: usize,
    lattice_val: mneme_core::Value,
) -> crate::engine::FactKey {
    let mut full = Vec::with_capacity(group_key.len().saturating_add(1));
    let mut group_iter = group_key.iter();
    for index in 0..=group_key.len() {
        if index == lattice_col {
            full.push(lattice_val.clone());
        } else if let Some(val) = group_iter.next() {
            full.push(val.clone());
        }
    }
    full
}

#[derive(Clone, Copy)]
struct MergeBounds {
    max_supports: usize,
    max_intervals: u64,
    remaining_steps: u64,
}

fn merge_lattice_pair(
    op: LatticeOp,
    left: (mneme_core::Value, crate::FactData),
    right: (mneme_core::Value, crate::FactData),
    bounds: MergeBounds,
) -> Option<(mneme_core::Value, crate::FactData, u64, bool)> {
    let (val_l, data_l) = left;
    let (val_r, data_r) = right;
    let joined = lattice_join(op, &val_l, &val_r);
    if joined == val_l && joined != val_r {
        return Some((joined, data_l, 0, false));
    }
    if joined == val_r && joined != val_l {
        return Some((joined, data_r, 0, false));
    }
    if joined == val_l && joined == val_r {
        let (merged, steps, is_trunc) = merge_fact_data(data_l, data_r, bounds)?;
        return Some((joined, merged, steps, is_trunc));
    }
    // Joined value genuinely combines both operands (e.g., SetUnion({a}, {b}) = {a, b}):
    // epistemic status MUST be their conjunction (`Accepted × Proposed = Proposed`).
    let combined_epistemic = data_l.epistemic.join(data_r.epistemic);
    let (mut merged, steps, is_trunc) = merge_fact_data(data_l, data_r, bounds)?;
    merged.epistemic = combined_epistemic;
    for support in &mut merged.supports {
        support.epistemic = support.epistemic.join(combined_epistemic);
    }
    Some((joined, merged, steps, is_trunc))
}

fn demote_fact_data_to_proposed(mut data: crate::FactData) -> crate::FactData {
    data.epistemic = data.epistemic.join(crate::EpistemicStatus::Proposed);
    for support in &mut data.supports {
        support.epistemic = support.epistemic.join(crate::EpistemicStatus::Proposed);
    }
    data
}

fn merge_fact_data(
    mut target: crate::FactData,
    incoming: crate::FactData,
    bounds: MergeBounds,
) -> Option<(crate::FactData, u64, bool)> {
    target.epistemic = target.epistemic.union(incoming.epistemic);
    let bounded = target.validity.union_bounded(
        &incoming.validity,
        bounds.max_intervals,
        bounds.remaining_steps,
    )?;
    let mut is_truncated = bounded.is_truncated || incoming.truncated;
    target.validity = bounded.validity;
    if is_truncated {
        target.truncated = true;
    }
    target.sources.extend(incoming.sources);
    target.canonical_roots.extend(incoming.canonical_roots);
    target.vaults.extend(incoming.vaults);
    if target.canonical != incoming.canonical {
        target.canonical = None;
    }
    for support in incoming.supports {
        if target.supports.contains(&support) {
            continue;
        }
        if target.supports.len() >= bounds.max_supports {
            target.truncated = true;
            is_truncated = true;
            break;
        }
        target.supports.push(support);
    }
    Some((target, bounded.steps, is_truncated))
}

pub(crate) struct RebuildRoundStatus {
    pub round_deltas: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub changed_predicates: std::collections::BTreeSet<String>,
    pub stratum_rebuild_rounds: u64,
    pub is_changed: bool,
}

/// Copies the provenance of rows about to be re-keyed into the premises and
/// justification premise edges that name them, charging the evaluation budget,
/// and remembers which rows it was.
struct LineageRekeyHook<'b, 'l> {
    budget: &'b mut crate::engine::Budget<'l>,
    justifications: &'b mut crate::JustificationGraph,
    rekeyed: std::collections::BTreeSet<crate::FactRef>,
}

impl RekeyHook for LineageRekeyHook<'_, '_> {
    fn before_rekey(
        &mut self,
        facts: &mut std::collections::BTreeMap<String, crate::engine::FactStore>,
        rekeyed: &std::collections::BTreeSet<crate::FactRef>,
    ) -> bool {
        let is_materialized =
            crate::lineage::materialize_rekeyed(facts, self.justifications, rekeyed, self.budget)
                .is_ok();
        if is_materialized {
            self.rekeyed.clone_from(rekeyed);
        }
        is_materialized
    }
}

/// Move the justifications of the rows a rebuild pass re-keyed to the keys
/// those rows now have.
///
/// The nodes of each re-keyed row's old key are dropped once no row is stored
/// there, and every support of each rewritten row is interned under its new
/// key, with the premise provenance the hook materialized. A pass that
/// re-keyed nothing does no graph work. Each interned support is charged one
/// unit; `false` reports the budget spent.
fn reintern_rekeyed(
    evaluation: &mut crate::engine::Evaluation<'_>,
    rekeyed: &std::collections::BTreeSet<crate::FactRef>,
    changed_rows: &ChangedRows,
) -> bool {
    for fact in rekeyed {
        let is_vacated = evaluation
            .facts
            .get(&fact.0)
            .is_none_or(|store| !store.rows.contains_key(&fact.1));
        if is_vacated {
            evaluation.justifications.clear_fact(fact);
        }
    }
    for (predicate, keys) in changed_rows {
        let Some(store) = evaluation.facts.get(predicate) else {
            continue;
        };
        for key in keys {
            let Some(data) = store.rows.get(key).filter(|data| data.is_active()) else {
                continue;
            };
            for support in &data.supports {
                if !evaluation.budget.charge(1) {
                    return false;
                }
                let _ = evaluation.justifications.intern_fact_support(
                    (predicate.clone(), key.clone()),
                    data,
                    support,
                );
            }
        }
    }
    true
}

pub(crate) fn run_rebuild_round(
    evaluation: &mut crate::engine::Evaluation<'_>,
    prev_delta: std::collections::BTreeMap<String, crate::engine::FactStore>,
    lattice_specs: &std::collections::BTreeMap<String, LatticeMerge>,
    rebuild_rounds: u64,
) -> RebuildRoundStatus {
    // Canonicalization re-keys rows that premises name by their original
    // terms; the hook copies those rows' provenance into the premises first,
    // and their justifications move to the new keys afterwards.
    let mut hook = LineageRekeyHook {
        budget: &mut evaluation.budget,
        justifications: &mut evaluation.justifications,
        rekeyed: std::collections::BTreeSet::new(),
    };
    let remaining_steps = hook.budget.remaining_steps();
    let max_supports = hook.budget.limits.max_supports_per_fact;
    let max_intervals = hook.budget.max_intervals_per_fact;
    let r = rebuild_step(RebuildInput {
        eclasses: std::mem::take(&mut evaluation.eclasses),
        facts: std::mem::take(&mut evaluation.facts),
        round_deltas: prev_delta,
        lattice_specs,
        stratum_rebuild_rounds: rebuild_rounds,
        max_rebuild_rounds: evaluation.egraph_config.max_rebuild_rounds,
        max_unions: evaluation.egraph_config.max_unions,
        max_supports,
        max_intervals,
        remaining_steps,
        before_rekey: &mut hook,
    });
    let rekeyed = hook.rekeyed;
    evaluation.eclasses = r.eclasses;
    evaluation.facts = r.facts;
    evaluation.budget.stored_rows = r.stored_rows;
    evaluation.budget.support_truncated |= r.is_support_truncated;
    let is_budget_spent = (r.steps > 0 && !evaluation.budget.charge(r.steps))
        || (!rekeyed.is_empty() && !reintern_rekeyed(evaluation, &rekeyed, &r.changed_rows));
    let is_changed = if is_budget_spent {
        false
    } else if r.is_timeout {
        evaluation.budget.stop(crate::ExecutionStatus::Timeout);
        false
    } else if r.is_round_limit_hit || r.is_union_limit_hit {
        evaluation.budget.stop(crate::ExecutionStatus::Partial);
        false
    } else {
        r.outcome == RebuildOutcome::Changed
    };
    RebuildRoundStatus {
        round_deltas: r.round_deltas,
        changed_predicates: r.changed_predicates,
        stratum_rebuild_rounds: r.stratum_rebuild_rounds,
        is_changed,
    }
}

/// Output of one incremental e-graph maintenance step for [`crate::ReplSession`].
pub(crate) struct IncrementalEGraphResult {
    pub build_facts: crate::engine::BuildFacts,
    pub touched_predicates: std::collections::BTreeSet<String>,
    pub is_proposed_upgraded: bool,
}

/// Parameters for monotone incremental e-graph evaluation after adding a rule.
pub(crate) struct IncrementalEGraphRuleRequest<'a> {
    pub bundle: &'a crate::RuleBundle,
    pub program: &'a crate::RuleProgram,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub kept_facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub initial_eclasses: EClassTable,
    pub seed_rule_ids: &'a std::collections::BTreeSet<String>,
    pub negation_semantics: crate::NegationSemantics,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

/// Incrementally evaluate newly added rule(s) over existing canonical facts and `eclasses`,
/// running congruence closure only when new unions or lattice deltas arrive.
pub(crate) fn evaluate_incremental_rule_change(
    base: &crate::engine::BaseSnapshot,
    request: IncrementalEGraphRuleRequest<'_>,
) -> IncrementalEGraphResult {
    let IncrementalEGraphRuleRequest {
        bundle,
        program,
        context,
        limits,
        kept_facts,
        initial_eclasses,
        seed_rule_ids,
        negation_semantics,
        at,
        start,
    } = request;
    let prev_eclasses_snapshot = if initial_eclasses.proposed_unions() > 0 {
        Some(initial_eclasses.clone())
    } else {
        None
    };
    let prev_acc_unions = initial_eclasses.accepted_unions();
    let mut initial_eclasses = initial_eclasses;
    let _ = initial_eclasses.take_new_tracked_merge_flag();
    let mut evaluation =
        crate::engine::build_incremental_evaluation(crate::engine::IncrementalEvalSetup {
            base,
            bundle,
            context,
            limits,
            facts: kept_facts,
            eclasses: initial_eclasses,
            negation_semantics,
            initial_work: 0,
            at,
            start,
        });
    let strata = group_rules_by_stratum(bundle, &program.strata);
    crate::engine::update_derived_coverage(&mut evaluation);
    let touched_predicates = crate::engine::evaluate_strata_incremental(
        &mut evaluation,
        &strata,
        std::collections::BTreeMap::new(),
        Some(seed_rule_ids),
    );
    crate::engine::update_derived_coverage(&mut evaluation);
    let has_new_tracked_merge = evaluation.eclasses.take_new_tracked_merge_flag();
    let is_proposed_upgraded = has_new_tracked_merge
        || prev_eclasses_snapshot.as_ref().is_some_and(|prev| {
            evaluation.eclasses.accepted_unions() > prev_acc_unions
                && did_promote_proposed_union(prev, &evaluation.eclasses)
        });
    let build_facts = crate::engine::finalize_incremental_build_facts(evaluation);
    IncrementalEGraphResult {
        build_facts,
        touched_predicates,
        is_proposed_upgraded,
    }
}

/// Parameters for monotone incremental e-graph advance on base fact additions.
pub(crate) struct IncrementalEGraphAdvanceRequest<'a> {
    pub bundle: &'a crate::RuleBundle,
    pub program: &'a crate::RuleProgram,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub current_facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub initial_eclasses: EClassTable,
    pub base_deltas:
        &'a std::collections::BTreeMap<String, crate::zset::EpistemicZSet<crate::engine::FactKey>>,
    pub negation_semantics: crate::NegationSemantics,
    pub initial_work: u64,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

/// Incrementally propagate monotone base fact additions through an existing e-graph and
/// derived relations using semi-naive delta evaluation and on-demand congruence closure.
pub(crate) fn evaluate_incremental_advance(
    next_base: &crate::engine::BaseSnapshot,
    request: IncrementalEGraphAdvanceRequest<'_>,
) -> IncrementalEGraphResult {
    let IncrementalEGraphAdvanceRequest {
        bundle,
        program,
        context,
        limits,
        current_facts,
        initial_eclasses,
        base_deltas,
        negation_semantics,
        initial_work,
        at,
        start,
    } = request;
    let prev_eclasses_snapshot = if initial_eclasses.proposed_unions() > 0 {
        Some(initial_eclasses.clone())
    } else {
        None
    };
    let prev_acc_unions = initial_eclasses.accepted_unions();
    let mut initial_eclasses = initial_eclasses;
    let _ = initial_eclasses.take_new_tracked_merge_flag();
    let mut evaluation =
        crate::engine::build_incremental_evaluation(crate::engine::IncrementalEvalSetup {
            base: next_base,
            bundle,
            context,
            limits,
            facts: current_facts,
            eclasses: initial_eclasses,
            negation_semantics,
            initial_work,
            at,
            start,
        });
    let (next_eval, initial_delta, is_proposed_demoted) =
        apply_monotone_base_deltas(evaluation, next_base, base_deltas);
    evaluation = next_eval;
    let strata = group_rules_by_stratum(bundle, &program.strata);
    crate::engine::update_derived_coverage(&mut evaluation);
    let touched_predicates =
        crate::engine::evaluate_strata_incremental(&mut evaluation, &strata, initial_delta, None);
    crate::engine::update_derived_coverage(&mut evaluation);
    let has_new_tracked_merge = evaluation.eclasses.take_new_tracked_merge_flag();
    let is_proposed_upgraded = is_proposed_demoted
        || has_new_tracked_merge
        || prev_eclasses_snapshot.as_ref().is_some_and(|prev| {
            evaluation.eclasses.accepted_unions() > prev_acc_unions
                && did_promote_proposed_union(prev, &evaluation.eclasses)
        });
    let build_facts = crate::engine::finalize_incremental_build_facts(evaluation);
    IncrementalEGraphResult {
        build_facts,
        touched_predicates,
        is_proposed_upgraded,
    }
}

/// Parameters for non-monotone e-graph recomputation while preserving independent derived predicates.
pub(crate) struct EGraphRecomputeRequest<'a> {
    pub bundle: &'a crate::RuleBundle,
    pub program: &'a crate::RuleProgram,
    pub context: &'a crate::BuildContext,
    pub limits: &'a crate::Limits,
    pub kept_facts: std::collections::BTreeMap<String, crate::engine::FactStore>,
    pub recompute_predicates: &'a std::collections::BTreeSet<String>,
    pub negation_semantics: crate::NegationSemantics,
    pub initial_work: u64,
    pub at: Option<mneme_core::Timestamp>,
    pub start: std::time::Instant,
}

/// Reset `eclasses` and recompute `recompute_predicates` from fresh uncanonicalized base facts
/// while keeping independent derived predicates cached.
pub(crate) fn evaluate_incremental_recompute(
    base: &crate::engine::BaseSnapshot,
    request: EGraphRecomputeRequest<'_>,
) -> crate::engine::BuildFacts {
    let EGraphRecomputeRequest {
        bundle,
        program,
        context,
        limits,
        kept_facts,
        recompute_predicates,
        negation_semantics,
        initial_work,
        at,
        start,
    } = request;
    let mut evaluation =
        crate::engine::build_incremental_evaluation(crate::engine::IncrementalEvalSetup {
            base,
            bundle,
            context,
            limits,
            facts: kept_facts,
            eclasses: EClassTable::new(),
            negation_semantics,
            initial_work,
            at,
            start,
        });
    let mut strata: std::collections::BTreeMap<usize, Vec<&crate::Rule>> =
        std::collections::BTreeMap::new();
    for rule in &bundle.rules {
        if recompute_predicates.contains(&rule.head.predicate) {
            let stratum = program
                .strata
                .get(&rule.head.predicate)
                .copied()
                .unwrap_or(0);
            strata.entry(stratum).or_default().push(rule);
        }
    }
    crate::engine::update_derived_coverage(&mut evaluation);
    crate::engine::evaluate_strata(&mut evaluation, &strata);
    crate::engine::update_derived_coverage(&mut evaluation);
    crate::engine::finalize_incremental_build_facts(evaluation)
}

fn group_rules_by_stratum<'a>(
    bundle: &'a crate::RuleBundle,
    rule_strata: &std::collections::BTreeMap<String, usize>,
) -> std::collections::BTreeMap<usize, Vec<&'a crate::Rule>> {
    let mut strata: std::collections::BTreeMap<usize, Vec<&crate::Rule>> =
        std::collections::BTreeMap::new();
    for rule in &bundle.rules {
        let stratum = rule_strata.get(&rule.head.predicate).copied().unwrap_or(0);
        strata.entry(stratum).or_default().push(rule);
    }
    strata
}

fn is_tracked_merge_delta_row(
    bundle: &crate::RuleBundle,
    predicate: &str,
    key: &[mneme_core::Value],
) -> bool {
    if !bundle_has_merge_entity_rules(bundle) {
        return false;
    }
    if predicate == "assertion" {
        return key
            .get(1)
            .and_then(mneme_core::Value::as_symbol)
            .is_some_and(|sym| {
                sym.as_str() == crate::SAME_ENTITY_PREDICATE
                    || sym.as_str() == crate::ALIAS_PREDICATE
            });
    }
    if predicate == "relation" {
        return key
            .first()
            .and_then(mneme_core::Value::as_symbol)
            .is_some_and(|sym| {
                sym.as_str() == crate::SAME_ENTITY_PREDICATE
                    || sym.as_str() == crate::ALIAS_OF_RELATION
            });
    }
    bundle.rules.iter().any(|rule| {
        let has_merge = rule
            .actions
            .iter()
            .any(|action| matches!(action, Action::MergeEntity { .. }));
        has_merge
            && rule.body.iter().any(|literal| {
                matches!(literal, crate::Literal::Positive(atom) if atom.predicate == predicate)
            })
    })
}

fn apply_monotone_base_deltas<'a>(
    mut evaluation: crate::engine::Evaluation<'a>,
    next_base: &crate::engine::BaseSnapshot,
    base_deltas: &std::collections::BTreeMap<
        String,
        crate::zset::EpistemicZSet<crate::engine::FactKey>,
    >,
) -> (
    crate::engine::Evaluation<'a>,
    std::collections::BTreeMap<String, crate::engine::FactStore>,
    bool,
) {
    let mut initial_delta: std::collections::BTreeMap<String, crate::engine::FactStore> =
        std::collections::BTreeMap::new();
    let mut is_proposed_demoted = false;
    for (predicate, delta_zset) in base_deltas {
        let Some(base_store) = next_base.facts.get(predicate) else {
            continue;
        };
        for (key, weight) in delta_zset.iter() {
            if !weight.is_active() {
                continue;
            }
            let Some(data) = base_store.rows.get(key) else {
                continue;
            };
            if is_tracked_merge_delta_row(evaluation.bundle, predicate, key) {
                is_proposed_demoted = true;
            }
            if !evaluation.budget.charge(1) {
                return (evaluation, initial_delta, is_proposed_demoted);
            }
            if data.epistemic == crate::EpistemicStatus::Accepted {
                let (_, canon_epi) = evaluation.eclasses.canonicalize_tuple(key);
                if canon_epi == crate::EpistemicStatus::Proposed {
                    is_proposed_demoted = true;
                }
            }
            let store = evaluation.facts.remove(predicate).unwrap_or_default();
            let bounds = MergeBounds {
                max_supports: evaluation.budget.limits.max_supports_per_fact,
                max_intervals: evaluation.budget.max_intervals_per_fact,
                remaining_steps: evaluation.budget.remaining_steps(),
            };
            let inserted =
                into_canonicalized_row(store, &evaluation.eclasses, key, data.clone(), bounds);
            evaluation.facts.insert(predicate.clone(), inserted.store);
            let Some((canon_key, canon_data)) = inserted.inserted_row else {
                evaluation.budget.stop(crate::ExecutionStatus::Timeout);
                return (evaluation, initial_delta, is_proposed_demoted);
            };
            if inserted.steps > 0 && !evaluation.budget.charge(inserted.steps) {
                return (evaluation, initial_delta, is_proposed_demoted);
            }
            if inserted.did_merge_existing {
                // Canonicalizing this base delta collided with an existing canonical
                // base row and changed its merged provenance/validity/epistemic state.
                // Recomputing via the exact e-graph path prevents stale premise
                // snapshots and duplicate derived supports on downstream rows.
                is_proposed_demoted = true;
            }
            evaluation.budget.support_truncated |= inserted.is_truncated;
            initial_delta
                .entry(predicate.clone())
                .or_default()
                .rows
                .insert(canon_key, canon_data);
        }
    }
    (evaluation, initial_delta, is_proposed_demoted)
}

fn did_promote_proposed_union(prev: &EClassTable, next: &EClassTable) -> bool {
    for members in next.accepted_classes().values() {
        let mut iter = members.iter();
        let Some(first) = iter.next() else {
            continue;
        };
        for member in iter {
            if !prev.are_equivalent_accepted(first, member)
                && prev.are_equivalent_proposed(first, member)
            {
                return true;
            }
        }
    }
    false
}

struct CanonicalInsertOutput {
    store: crate::engine::FactStore,
    inserted_row: Option<(crate::engine::FactKey, crate::FactData)>,
    steps: u64,
    is_truncated: bool,
    did_merge_existing: bool,
}

fn into_canonicalized_row(
    mut store: crate::engine::FactStore,
    eclasses: &EClassTable,
    key: &crate::engine::FactKey,
    mut data: crate::FactData,
    bounds: MergeBounds,
) -> CanonicalInsertOutput {
    let (canon_key, canon_epistemic) = eclasses.canonicalize_tuple(key);
    if canon_key != *key {
        data =
            attach_merge_provenance_to_fact(data, eclasses, key, &canon_key, bounds.max_intervals);
    }
    if canon_epistemic == crate::EpistemicStatus::Proposed {
        data = demote_fact_data_to_proposed(data);
    }
    store.indexes.clear();
    store.tries.clear();
    if let Some(existing) = store.rows.remove(&canon_key) {
        let Some((merged, steps, is_truncated)) = merge_fact_data(existing, data, bounds) else {
            return CanonicalInsertOutput {
                store,
                inserted_row: None,
                steps: 0,
                is_truncated: false,
                did_merge_existing: true,
            };
        };
        store.rows.insert(canon_key.clone(), merged.clone());
        CanonicalInsertOutput {
            store,
            inserted_row: Some((canon_key, merged)),
            steps,
            is_truncated,
            did_merge_existing: true,
        }
    } else {
        store.rows.insert(canon_key.clone(), data.clone());
        CanonicalInsertOutput {
            store,
            inserted_row: Some((canon_key, data)),
            steps: 0,
            is_truncated: false,
            did_merge_existing: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(byte: u8) -> mneme_core::Value {
        mneme_core::RecordId::from_bytes([byte; 16]).to_value()
    }

    #[test]
    fn union_find_picks_smallest_rep_regardless_of_order() {
        let vals = [rid(1), rid(2), rid(3), rid(4), rid(5)];

        let mut forward = UnionFind::new();
        for pair in vals.windows(2) {
            assert_eq!(forward.union(&pair[0], &pair[1]), UnionStatus::Merged);
        }

        let mut reverse = UnionFind::new();
        for pair in vals.windows(2).rev() {
            assert_eq!(reverse.union(&pair[1], &pair[0]), UnionStatus::Merged);
        }

        let mut star = UnionFind::new();
        assert_eq!(star.union(&vals[4], &vals[2]), UnionStatus::Merged);
        assert_eq!(star.union(&vals[0], &vals[3]), UnionStatus::Merged);
        assert_eq!(star.union(&vals[1], &vals[4]), UnionStatus::Merged);
        assert_eq!(star.union(&vals[2], &vals[3]), UnionStatus::Merged);

        for val in &vals {
            assert_eq!(forward.find_ref(val), &vals[0]);
            assert_eq!(reverse.find_ref(val), &vals[0]);
            assert_eq!(star.find_ref(val), &vals[0]);
        }
        assert_eq!(forward, reverse);
        assert_eq!(forward, star);
    }

    #[test]
    fn eclass_table_strictly_separates_accepted_and_proposed_tiers() {
        let a = rid(1);
        let b = rid(2);
        let c = rid(3);
        let mut table = EClassTable::new();

        assert_eq!(
            table.union(&a, &b, crate::EpistemicStatus::Accepted),
            UnionStatus::Merged
        );
        assert!(table.are_equivalent_accepted(&a, &b));
        assert!(table.are_equivalent_proposed(&a, &b));
        assert_eq!(
            table.canonicalize_term(&b),
            (&a, crate::EpistemicStatus::Accepted)
        );

        assert_eq!(
            table.union(&b, &c, crate::EpistemicStatus::Proposed),
            UnionStatus::Merged
        );
        assert!(!table.are_equivalent_accepted(&a, &c));
        assert!(!table.are_equivalent_accepted(&b, &c));
        assert_eq!(table.find_accepted(&c), &c);
        assert!(table.are_equivalent_proposed(&a, &c));
        assert_eq!(table.find_proposed(&c), &a);
        assert_eq!(
            table.canonicalize_term(&c),
            (&a, crate::EpistemicStatus::Proposed)
        );
        assert_eq!(
            table.canonicalize_term(&b),
            (&a, crate::EpistemicStatus::Accepted)
        );
    }

    #[test]
    fn eclass_table_proposed_smaller_rep_demotes_accepted_member() {
        let smaller = rid(1);
        let larger = rid(2);
        let mut table = EClassTable::new();

        assert_eq!(
            table.union(&larger, &smaller, crate::EpistemicStatus::Proposed),
            UnionStatus::Merged
        );
        assert_eq!(table.find_accepted(&larger), &larger);
        assert_eq!(table.find_accepted(&smaller), &smaller);
        assert!(!table.are_equivalent_accepted(&larger, &smaller));
        assert_eq!(
            table.canonicalize_term(&larger),
            (&smaller, crate::EpistemicStatus::Proposed)
        );
        assert_eq!(
            table.canonicalize_term(&smaller),
            (&smaller, crate::EpistemicStatus::Accepted)
        );
    }

    #[test]
    fn lattice_join_operators_are_monotone_and_commutative() {
        let ten = mneme_core::Value::integer(10);
        let fifty = mneme_core::Value::integer(50);
        assert_eq!(lattice_join(LatticeOp::Max, &ten, &fifty), fifty);
        assert_eq!(lattice_join(LatticeOp::Max, &fifty, &ten), fifty);
        assert_eq!(lattice_join(LatticeOp::Min, &ten, &fifty), ten);
        assert_eq!(lattice_join(LatticeOp::Min, &fifty, &ten), ten);

        let s1 = mneme_core::Value::set([mneme_core::Value::symbol("alpha")]);
        let s2 = mneme_core::Value::set([mneme_core::Value::symbol("beta")]);
        let expected = mneme_core::Value::set([
            mneme_core::Value::symbol("alpha"),
            mneme_core::Value::symbol("beta"),
        ]);
        assert_eq!(lattice_join(LatticeOp::SetUnion, &s1, &s2), expected);
        assert_eq!(lattice_join(LatticeOp::SetUnion, &s2, &s1), expected);
    }

    #[test]
    fn fact_trie_recanonicalize_matches_fresh_canonical_trie_and_meters_budget() {
        let mut table = EClassTable::new();
        let a1 = rid(1);
        let a2 = rid(2);
        let b1 = rid(3);
        let b2 = rid(4);
        assert_eq!(
            table.union(&a1, &a2, crate::EpistemicStatus::Accepted),
            UnionStatus::Merged
        );
        assert_eq!(
            table.union(&b1, &b2, crate::EpistemicStatus::Proposed),
            UnionStatus::Merged
        );

        let cols = [0_usize, 1_usize];
        let tuples = vec![
            vec![a2.clone(), b2.clone()],
            vec![a1.clone(), b2.clone()],
            vec![a2.clone(), b1.clone()],
        ];
        let mut trie = crate::freejoin::FactTrie::default();
        for tuple in &tuples {
            trie.insert(tuple, &cols);
        }

        let (rebuilt, steps, is_ok) =
            trie.into_recanonicalized(100, &|v| table.find_proposed(v).clone());
        assert!(is_ok);
        assert!(steps > 0);

        let mut expected = crate::freejoin::FactTrie::default();
        expected.insert(&[a1.clone(), b1.clone()], &cols);
        assert_eq!(rebuilt, expected);

        let mut tiny_trie = crate::freejoin::FactTrie::default();
        tiny_trie.insert(&[a2, b2], &cols);
        let (_, _, is_tiny_ok) =
            tiny_trie.into_recanonicalized(1, &|v| table.find_proposed(v).clone());
        assert!(!is_tiny_ok);
    }

    fn tracked_merge_edge(
        left: &mneme_core::Value,
        right: &mneme_core::Value,
        rule_id: &str,
        epistemic: crate::EpistemicStatus,
        root: mneme_core::RecordId,
    ) -> MergeAssertion {
        MergeAssertion {
            left: left.clone(),
            right: right.clone(),
            rule_id: rule_id.to_owned(),
            epistemic,
            provenance_mode: MergeProvenanceMode::TrackedEntity,
            canonical_roots: std::collections::BTreeSet::from([root]),
            sources: std::collections::BTreeSet::new(),
            vaults: std::collections::BTreeSet::new(),
            validity: crate::FactValidity::always(),
            scope: None,
        }
        .normalized()
    }

    #[test]
    fn explain_equivalence_prefers_accepted_paths_and_merges_parallel_roots() {
        let a = rid(1);
        let b = rid(2);
        let c = rid(3);
        let root_prop_ac = mneme_core::RecordId::from_bytes([0xA1; 16]);
        let root_acc_ab_1 = mneme_core::RecordId::from_bytes([0xA2; 16]);
        let root_acc_ab_2 = mneme_core::RecordId::from_bytes([0xA3; 16]);
        let root_acc_bc = mneme_core::RecordId::from_bytes([0xA4; 16]);

        let mut table = EClassTable::new();
        // Shorter 1-hop Proposed path a ~ c, plus 2-hop Accepted path a ~ b ~ c with 2 parallel roots on a ~ b.
        table.union_with_evidence(tracked_merge_edge(
            &a,
            &c,
            "alias-proposal",
            crate::EpistemicStatus::Proposed,
            root_prop_ac,
        ));
        table.union_with_evidence(tracked_merge_edge(
            &a,
            &b,
            "same-entity-assertion",
            crate::EpistemicStatus::Accepted,
            root_acc_ab_1,
        ));
        table.union_with_evidence(tracked_merge_edge(
            &b,
            &a,
            "same-entity-relation",
            crate::EpistemicStatus::Accepted,
            root_acc_ab_2,
        ));
        table.union_with_evidence(tracked_merge_edge(
            &b,
            &c,
            "same-entity-assertion",
            crate::EpistemicStatus::Accepted,
            root_acc_bc,
        ));

        // Even when queried in Proposed stratum, `explain_equivalence` must prefer the Accepted path
        // so Accepted equivalences are never downgraded to Proposed!
        let maybe_proof = table.explain_equivalence(&a, &c, crate::EpistemicStatus::Proposed);
        assert!(maybe_proof.is_some());
        if let Some(proof) = maybe_proof {
            assert_eq!(proof.epistemic, crate::EpistemicStatus::Accepted);
            assert!(proof.canonical_roots.contains(&root_acc_ab_1));
            assert!(proof.canonical_roots.contains(&root_acc_ab_2));
            assert!(proof.canonical_roots.contains(&root_acc_bc));
            assert!(!proof.canonical_roots.contains(&root_prop_ac));
            assert_eq!(proof.edges.len(), 3);
        }
        assert_eq!(
            table.class_members(&c, crate::EpistemicStatus::Accepted),
            std::collections::BTreeSet::from([a.clone(), b.clone(), c.clone()])
        );
        assert_eq!(
            table
                .class_assertions(&a, crate::EpistemicStatus::Accepted)
                .len(),
            3
        );
        assert_eq!(
            table
                .class_assertions(&a, crate::EpistemicStatus::Proposed)
                .len(),
            4
        );
    }
}

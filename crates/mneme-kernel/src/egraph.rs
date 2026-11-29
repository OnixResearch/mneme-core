//! Epistemic-stratified e-graph congruence closure, lattice joins, extraction
//! ordering, and bounded saturation step guards.
//!
//! Every function here is a pure, total, `#![no_std]`, zero-allocation decision
//! in the Aeneas-extractable Rust subset, formally verified in Lean 4 under
//! `proofs/kernel/MnemeKernelProofs/EGraph.lean`:
//! - `canonical_pair_rep`: deterministic smallest-key canonical representative.
//! - `union_stratum`: epistemic tier routing (`Accepted -> AcceptedOnly`,
//!   `Proposed -> ProposedOverlay`, `Rejected -> Inactive`).
//! - `classify_canonicalization_status`: non-promoting canonicalization status
//!   when traversing a proposed-only equivalence edge.
//! - `enode_congruence_status`: commutative, non-promoting, `Rejected`-absorbing
//!   e-node congruence provenance combination.
//! - `lattice_join_u64` & `lattice_join_mask`: ACI monotonic e-class lattice
//!   analysis joins (`Max`, `Min`, and bitwise-OR mask).
//! - `is_strictly_better_extraction`: strict total order over `(cost, tie)`
//!   pairs for deterministic cycle-safe term extraction.
//! - `can_apply_egraph_step`: fail-closed round and union budget guard.
#![allow(unknown_lints, fragile_exhaustive_enum_match)] // closed kernel enums verified exhaustively in Lean 4

/// Epistemic storage stratum for an e-graph union operation.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[allow(unknown_lints, path_segment_repetition)] // required public kernel type name in `mneme_kernel::egraph`
pub enum EGraphStratum {
    /// Equivalence edge populates the canonical accepted union-find tier.
    AcceptedOnly,
    /// Equivalence edge lives exclusively in the hypothetical proposed overlay.
    ProposedOverlay,
    /// Annihilated (`Rejected`) rule produces no active equivalence edge.
    Inactive,
}

/// Whether congruence matching traversed any proposed-only argument edge.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum ArgEdgeTier {
    /// Every argument canonicalization edge belonged to the accepted tier.
    AcceptedOnly,
    /// At least one argument canonicalization edge traversed the proposed overlay.
    ProposedOverlay,
}

/// Monotonic u64 lattice join operator for e-class analysis values.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
#[allow(unknown_lints, path_segment_repetition)] // required public kernel type name in `mneme_kernel::egraph`
pub enum KernelLatticeOp {
    /// Upper-bound semilattice join (`max(left, right)`).
    Max,
    /// Lower-bound semilattice join (`min(left, right)`).
    Min,
}

/// Deterministic smallest-key canonical representative for merging two e-classes.
pub fn canonical_pair_rep(left: u64, right: u64) -> u64 {
    if left <= right { left } else { right }
}

/// Map a rule's epistemic status to the e-graph union stratum it may populate.
pub fn union_stratum(rule_status: crate::epistemic::EpistemicStatus) -> EGraphStratum {
    match rule_status {
        crate::epistemic::EpistemicStatus::Accepted => EGraphStratum::AcceptedOnly,
        crate::epistemic::EpistemicStatus::Proposed => EGraphStratum::ProposedOverlay,
        crate::epistemic::EpistemicStatus::Rejected => EGraphStratum::Inactive,
    }
}

/// Classify the epistemic status of a canonicalized value given its base status
/// and its canonical representatives in the accepted tier vs. proposed overlay.
///
/// - `Rejected` is absorbing: a rejected base always stays `Rejected`.
/// - Whenever `accepted_rep != proposed_rep` (a proposed-only equivalence edge
///   was traversed), the result is downgraded to `Proposed` and never `Accepted`.
/// - Otherwise `base` is preserved unchanged.
pub fn classify_canonicalization_status(
    base: crate::epistemic::EpistemicStatus,
    accepted_rep: u64,
    proposed_rep: u64,
) -> crate::epistemic::EpistemicStatus {
    if matches!(base, crate::epistemic::EpistemicStatus::Rejected) {
        crate::epistemic::EpistemicStatus::Rejected
    } else if accepted_rep != proposed_rep {
        crate::epistemic::EpistemicStatus::Proposed
    } else {
        base
    }
}

/// Combine the epistemic statuses of two congruent e-nodes, accounting for
/// whether any argument equivalence edge traversed the proposed overlay.
///
/// Combines `left_status` and `right_status` via [`crate::epistemic::join`] and
/// downgrades `Accepted` to `Proposed` whenever `arg_edge_tier` is
/// [`ArgEdgeTier::ProposedOverlay`], preserving `Rejected` absorption.
pub fn enode_congruence_status(
    left_status: crate::epistemic::EpistemicStatus,
    right_status: crate::epistemic::EpistemicStatus,
    arg_edge_tier: ArgEdgeTier,
) -> crate::epistemic::EpistemicStatus {
    let combined = crate::epistemic::join(left_status, right_status);
    match arg_edge_tier {
        ArgEdgeTier::AcceptedOnly => combined,
        ArgEdgeTier::ProposedOverlay => {
            if matches!(combined, crate::epistemic::EpistemicStatus::Accepted) {
                crate::epistemic::EpistemicStatus::Proposed
            } else {
                combined
            }
        }
    }
}

/// Join two `u64` e-class lattice analysis values under `op` (`Max` or `Min`).
pub fn lattice_join_u64(op: KernelLatticeOp, left: u64, right: u64) -> u64 {
    match op {
        KernelLatticeOp::Max => {
            if left >= right {
                left
            } else {
                right
            }
        }
        KernelLatticeOp::Min => {
            if left <= right {
                left
            } else {
                right
            }
        }
    }
}

/// Join two `u64` bitmask e-class lattice analysis values via bitwise OR.
pub fn lattice_join_mask(left: u64, right: u64) -> u64 {
    left | right
}

/// Strict lexicographic ordering over `(cost, tie)` pairs for deterministic
/// e-graph extraction: strictly lower `cand_cost`, or equal cost with strictly
/// smaller `cand_tie`.
pub fn is_strictly_better_extraction(
    cand_cost: u64,
    cand_tie: u64,
    best_cost: u64,
    best_tie: u64,
) -> bool {
    cand_cost < best_cost || (cand_cost == best_cost && cand_tie < best_tie)
}

/// Fail-closed saturation budget check for applying one e-graph step.
#[allow(unknown_lints, path_segment_repetition)] // required public kernel function name in `mneme_kernel::egraph`
pub fn can_apply_egraph_step(
    current_rounds: u64,
    max_rounds: u64,
    current_unions: u64,
    max_unions: u64,
) -> bool {
    current_rounds < max_rounds && current_unions < max_unions
}

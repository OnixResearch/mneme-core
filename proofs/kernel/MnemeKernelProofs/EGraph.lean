import MnemeKernel
open Aeneas Aeneas.Std Result

/-!
# Epistemic-stratified e-graph kernel proofs

Theorems about the generated translation of `crates/mneme-kernel/src/egraph.rs`.
Covers deterministic smallest-key canonical representatives, epistemic union
stratification, non-promoting canonicalization and e-node congruence closure,
ACI monotonic lattice joins (`Max`, `Min`, and bitwise-OR masks), strict total
ordering for cycle-safe deterministic extraction, and fail-closed saturation
budget bounds.
-/

namespace mneme_kernel.egraph

/-! ## Private `U64` algebraic helpers -/

private theorem u64_eq_of_val_eq {a b : U64} (h : a.val = b.val) : a = b := by
  cases a with | mk va =>
  cases b with | mk vb =>
  have hnat : va.toNat = vb.toNat := by
    simpa [UScalar.val] using h
  congr 1
  exact BitVec.eq_of_toNat_eq hnat

private theorem u64_or_comm (a b : U64) : (a ||| b) = (b ||| a) := by
  cases a; cases b
  simp only [HOr.hOr, OrOp.or, UScalar.or]
  congr 1
  exact BitVec.or_comm _ _

private theorem u64_or_assoc (a b c : U64) : ((a ||| b) ||| c) = (a ||| (b ||| c)) := by
  cases a; cases b; cases c
  simp only [HOr.hOr, OrOp.or, UScalar.or]
  congr 1
  exact BitVec.or_assoc _ _ _

private theorem u64_or_self (a : U64) : (a ||| a) = a := by
  cases a
  simp only [HOr.hOr, OrOp.or, UScalar.or]
  congr 1
  exact BitVec.or_self

private theorem u64_and_or_left (a b : U64) : (a &&& (a ||| b)) = a := by
  cases a with | mk va =>
  cases b with | mk vb =>
  change UScalar.mk (va &&& (va ||| vb)) = UScalar.mk va
  congr 1
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases va.getLsbD i <;> cases vb.getLsbD i <;> rfl

private theorem u64_and_or_right (a b : U64) : (b &&& (a ||| b)) = b := by
  rw [u64_or_comm a b]
  exact u64_and_or_left b a

private theorem u64_min_val (a b : U64) :
    ∃ r, canonical_pair_rep a b = ok r ∧ r.val = min a.val b.val := by
  by_cases h : a ≤ b
  · refine ⟨a, by simp [canonical_pair_rep, h], ?_⟩
    have hval : a.val ≤ b.val := by scalar_tac
    omega
  · refine ⟨b, by simp [canonical_pair_rep, h], ?_⟩
    have hval : b.val < a.val := by scalar_tac
    omega

/-! ## `canonical_pair_rep` (deterministic smallest-key canonical representative) -/

/-- `canonical_pair_rep` never fails or diverges. -/
theorem canonical_pair_rep_total (left right : U64) :
    ∃ r, canonical_pair_rep left right = ok r := by
  by_cases h : left ≤ right
  · exact ⟨left, by simp [canonical_pair_rep, h]⟩
  · exact ⟨right, by simp [canonical_pair_rep, h]⟩

/-- `canonical_pair_rep` is commutative. -/
theorem canonical_pair_rep_comm (left right : U64) :
    ∃ r, canonical_pair_rep left right = ok r ∧
      canonical_pair_rep right left = ok r := by
  by_cases hlr : left ≤ right
  · by_cases hrl : right ≤ left
    · have heq : left = right := u64_eq_of_val_eq (by scalar_tac)
      exact ⟨left, by simp [canonical_pair_rep, hlr], by simp [canonical_pair_rep, heq]⟩
    · exact ⟨left, by simp [canonical_pair_rep, hlr], by simp [canonical_pair_rep, hrl]⟩
  · have hrl : right ≤ left := by scalar_tac
    exact ⟨right, by simp [canonical_pair_rep, hlr], by simp [canonical_pair_rep, hrl]⟩

/-- `canonical_pair_rep` is associative. -/
theorem canonical_pair_rep_assoc (a b c : U64) :
    ∃ ab bc r, canonical_pair_rep a b = ok ab ∧
      canonical_pair_rep b c = ok bc ∧
      canonical_pair_rep ab c = ok r ∧
      canonical_pair_rep a bc = ok r := by
  obtain ⟨ab, hab, hvab⟩ := u64_min_val a b
  obtain ⟨bc, hbc, hvbc⟩ := u64_min_val b c
  obtain ⟨r1, hr1, hvr1⟩ := u64_min_val ab c
  obtain ⟨r2, hr2, hvr2⟩ := u64_min_val a bc
  have heq : r1 = r2 := u64_eq_of_val_eq (by omega)
  rw [← heq] at hr2
  exact ⟨ab, bc, r1, hab, hbc, hr1, hr2⟩

/-- `canonical_pair_rep` is idempotent. -/
theorem canonical_pair_rep_idem (a : U64) :
    canonical_pair_rep a a = ok a := by
  simp [canonical_pair_rep]

/-- `canonical_pair_rep` returns a lower bound equal to one of its inputs. -/
theorem canonical_pair_rep_lower_bound (left right : U64) :
    ∃ r, canonical_pair_rep left right = ok r ∧
      r.val ≤ left.val ∧ r.val ≤ right.val ∧ (r = left ∨ r = right) := by
  by_cases h : left ≤ right
  · refine ⟨left, by simp [canonical_pair_rep, h], le_refl _, ?_, Or.inl rfl⟩
    scalar_tac
  · refine ⟨right, by simp [canonical_pair_rep, h], ?_, le_refl _, Or.inr rfl⟩
    scalar_tac

/-- `canonical_pair_rep` is invariant across all six permutations of three keys. -/
theorem canonical_pair_rep_perm_invariant (a b c : U64) :
    ∃ ab ac ba bc ca cb r,
      canonical_pair_rep a b = ok ab ∧ canonical_pair_rep ab c = ok r ∧
      canonical_pair_rep a c = ok ac ∧ canonical_pair_rep ac b = ok r ∧
      canonical_pair_rep b a = ok ba ∧ canonical_pair_rep ba c = ok r ∧
      canonical_pair_rep b c = ok bc ∧ canonical_pair_rep bc a = ok r ∧
      canonical_pair_rep c a = ok ca ∧ canonical_pair_rep ca b = ok r ∧
      canonical_pair_rep c b = ok cb ∧ canonical_pair_rep cb a = ok r := by
  obtain ⟨ab, hab, hvab⟩ := u64_min_val a b
  obtain ⟨ac, hac, hvac⟩ := u64_min_val a c
  obtain ⟨ba, hba, hvba⟩ := u64_min_val b a
  obtain ⟨bc, hbc, hvbc⟩ := u64_min_val b c
  obtain ⟨ca, hca, hvca⟩ := u64_min_val c a
  obtain ⟨cb, hcb, hvcb⟩ := u64_min_val c b
  obtain ⟨r1, hr1, hvr1⟩ := u64_min_val ab c
  obtain ⟨r2, hr2, hvr2⟩ := u64_min_val ac b
  obtain ⟨r3, hr3, hvr3⟩ := u64_min_val ba c
  obtain ⟨r4, hr4, hvr4⟩ := u64_min_val bc a
  obtain ⟨r5, hr5, hvr5⟩ := u64_min_val ca b
  obtain ⟨r6, hr6, hvr6⟩ := u64_min_val cb a
  have h12 : r2 = r1 := u64_eq_of_val_eq (by omega)
  have h13 : r3 = r1 := u64_eq_of_val_eq (by omega)
  have h14 : r4 = r1 := u64_eq_of_val_eq (by omega)
  have h15 : r5 = r1 := u64_eq_of_val_eq (by omega)
  have h16 : r6 = r1 := u64_eq_of_val_eq (by omega)
  rw [h12] at hr2
  rw [h13] at hr3
  rw [h14] at hr4
  rw [h15] at hr5
  rw [h16] at hr6
  exact ⟨ab, ac, ba, bc, ca, cb, r1, hab, hr1, hac, hr2, hba, hr3, hbc, hr4, hca, hr5, hcb, hr6⟩

/-! ## `union_stratum` (epistemic union tier routing) -/

/-- `union_stratum` never fails or diverges. -/
theorem union_stratum_total (rule_status : epistemic.EpistemicStatus) :
    ∃ s, union_stratum rule_status = ok s := by
  cases rule_status <;> simp [union_stratum]

/-- An `Accepted` rule populates the accepted e-graph tier. -/
theorem union_stratum_accepted :
    union_stratum epistemic.EpistemicStatus.Accepted = ok EGraphStratum.AcceptedOnly := by
  simp [union_stratum]

/-- A `Proposed` rule populates only the proposed overlay and never the accepted tier. -/
theorem union_stratum_proposed_never_accepted :
    union_stratum epistemic.EpistemicStatus.Proposed = ok EGraphStratum.ProposedOverlay ∧
      union_stratum epistemic.EpistemicStatus.Proposed ≠ ok EGraphStratum.AcceptedOnly := by
  simp [union_stratum]

/-- A `Rejected` rule is always inactive. -/
theorem union_stratum_rejected_inactive :
    union_stratum epistemic.EpistemicStatus.Rejected = ok EGraphStratum.Inactive := by
  simp [union_stratum]

/-- Only an `Accepted` rule can populate `EGraphStratum.AcceptedOnly`. -/
theorem union_stratum_accepted_only_iff (rule_status : epistemic.EpistemicStatus) :
    union_stratum rule_status = ok EGraphStratum.AcceptedOnly ↔
      rule_status = epistemic.EpistemicStatus.Accepted := by
  cases rule_status <;> simp [union_stratum]

/-! ## `classify_canonicalization_status` (non-promoting canonicalization) -/

/-- `classify_canonicalization_status` never fails or diverges. -/
theorem classify_canonicalization_status_total (base : epistemic.EpistemicStatus)
    (accepted_rep proposed_rep : U64) :
    ∃ s, classify_canonicalization_status base accepted_rep proposed_rep = ok s := by
  cases base with
  | Rejected => exact ⟨epistemic.EpistemicStatus.Rejected, by simp [classify_canonicalization_status]⟩
  | Proposed =>
    by_cases h : accepted_rep != proposed_rep
    · exact ⟨epistemic.EpistemicStatus.Proposed, by simp [classify_canonicalization_status, h]⟩
    · exact ⟨epistemic.EpistemicStatus.Proposed, by simp [classify_canonicalization_status, h]⟩
  | Accepted =>
    by_cases h : accepted_rep != proposed_rep
    · exact ⟨epistemic.EpistemicStatus.Proposed, by simp [classify_canonicalization_status, h]⟩
    · exact ⟨epistemic.EpistemicStatus.Accepted, by simp [classify_canonicalization_status, h]⟩

/-- Non-promotion: whenever `accepted_rep ≠ proposed_rep`, canonicalization never yields `Accepted`. -/
theorem classify_canonicalization_status_non_promoting (base : epistemic.EpistemicStatus)
    (accepted_rep proposed_rep : U64) (hdiff : accepted_rep ≠ proposed_rep) :
    ∃ s, classify_canonicalization_status base accepted_rep proposed_rep = ok s ∧
      s ≠ epistemic.EpistemicStatus.Accepted := by
  have hne : (accepted_rep != proposed_rep) = true := bne_iff_ne.mpr hdiff
  cases base with
  | Rejected =>
    exact ⟨epistemic.EpistemicStatus.Rejected, by simp [classify_canonicalization_status], by intro h; cases h⟩
  | Proposed =>
    exact ⟨epistemic.EpistemicStatus.Proposed, by simp [classify_canonicalization_status, hne], by intro h; cases h⟩
  | Accepted =>
    exact ⟨epistemic.EpistemicStatus.Proposed, by simp [classify_canonicalization_status, hne], by intro h; cases h⟩

/-- Traversing a proposed-only equivalence edge downgrades an `Accepted` base to `Proposed`. -/
theorem classify_canonicalization_status_accepted_downgrades_on_proposed_edge
    (accepted_rep proposed_rep : U64) (hdiff : accepted_rep ≠ proposed_rep) :
    classify_canonicalization_status epistemic.EpistemicStatus.Accepted accepted_rep proposed_rep =
      ok epistemic.EpistemicStatus.Proposed := by
  have hne : (accepted_rep != proposed_rep) = true := bne_iff_ne.mpr hdiff
  simp [classify_canonicalization_status, hne]

/-- Accepted preservation: when `accepted_rep = proposed_rep`, an `Accepted` base remains `Accepted`. -/
theorem classify_canonicalization_status_preserves_accepted (rep : U64) :
    classify_canonicalization_status epistemic.EpistemicStatus.Accepted rep rep =
      ok epistemic.EpistemicStatus.Accepted := by
  simp [classify_canonicalization_status]

/-- Rejected absorption: a `Rejected` base always remains `Rejected`. -/
theorem classify_canonicalization_status_rejected_absorbs (accepted_rep proposed_rep : U64) :
    classify_canonicalization_status epistemic.EpistemicStatus.Rejected accepted_rep proposed_rep =
      ok epistemic.EpistemicStatus.Rejected := by
  simp [classify_canonicalization_status]

/-! ## `enode_congruence_status` (epistemic congruence closure provenance) -/

/-- `enode_congruence_status` never fails or diverges. -/
theorem enode_congruence_status_total (left_status right_status : epistemic.EpistemicStatus)
    (arg_edge_tier : ArgEdgeTier) :
    ∃ s, enode_congruence_status left_status right_status arg_edge_tier = ok s := by
  cases left_status <;> cases right_status <;> cases arg_edge_tier <;>
    simp [enode_congruence_status, epistemic.join, epistemic.rank]

/-- `enode_congruence_status` is commutative in `(left_status, right_status)`. -/
theorem enode_congruence_status_comm (left_status right_status : epistemic.EpistemicStatus)
    (arg_edge_tier : ArgEdgeTier) :
    ∃ s, enode_congruence_status left_status right_status arg_edge_tier = ok s ∧
      enode_congruence_status right_status left_status arg_edge_tier = ok s := by
  cases left_status <;> cases right_status <;> cases arg_edge_tier <;>
    simp [enode_congruence_status, epistemic.join, epistemic.rank]

/-- `Rejected` absorbs congruence closure regardless of the other e-node or argument edge tier. -/
theorem enode_congruence_status_rejected_absorbs
    (left_status right_status : epistemic.EpistemicStatus) (arg_edge_tier : ArgEdgeTier)
    (hrej : left_status = epistemic.EpistemicStatus.Rejected ∨
      right_status = epistemic.EpistemicStatus.Rejected) :
    enode_congruence_status left_status right_status arg_edge_tier =
      ok epistemic.EpistemicStatus.Rejected := by
  rcases hrej with rfl | rfl <;>
    cases arg_edge_tier <;>
    first
    | (cases right_status <;> simp [enode_congruence_status, epistemic.join, epistemic.rank])
    | (cases left_status <;> simp [enode_congruence_status, epistemic.join, epistemic.rank])

/-- Non-promotion: traversing any proposed argument edge never yields `Accepted`. -/
theorem enode_congruence_status_non_promoting_proposed_edge
    (left_status right_status : epistemic.EpistemicStatus) :
    ∃ s, enode_congruence_status left_status right_status ArgEdgeTier.ProposedOverlay = ok s ∧
      s ≠ epistemic.EpistemicStatus.Accepted := by
  cases left_status <;> cases right_status <;>
    simp [enode_congruence_status, epistemic.join, epistemic.rank]

/-- Non-promotion: if either congruent e-node is `Proposed`, the result is never `Accepted`. -/
theorem enode_congruence_status_non_promoting_proposed_input
    (left_status right_status : epistemic.EpistemicStatus) (arg_edge_tier : ArgEdgeTier)
    (hprop : left_status = epistemic.EpistemicStatus.Proposed ∨
      right_status = epistemic.EpistemicStatus.Proposed) :
    ∃ s, enode_congruence_status left_status right_status arg_edge_tier = ok s ∧
      s ≠ epistemic.EpistemicStatus.Accepted := by
  rcases hprop with rfl | rfl <;>
    cases arg_edge_tier <;>
    first
    | (cases right_status <;> simp [enode_congruence_status, epistemic.join, epistemic.rank])
    | (cases left_status <;> simp [enode_congruence_status, epistemic.join, epistemic.rank])

/-- Congruence preserves `Accepted` iff both e-nodes are `Accepted` and only accepted argument edges were used. -/
theorem enode_congruence_status_accepted_iff
    (left_status right_status : epistemic.EpistemicStatus) (arg_edge_tier : ArgEdgeTier) :
    enode_congruence_status left_status right_status arg_edge_tier =
        ok epistemic.EpistemicStatus.Accepted ↔
      left_status = epistemic.EpistemicStatus.Accepted ∧
        right_status = epistemic.EpistemicStatus.Accepted ∧
        arg_edge_tier = ArgEdgeTier.AcceptedOnly := by
  cases left_status <;> cases right_status <;> cases arg_edge_tier <;>
    simp [enode_congruence_status, epistemic.join, epistemic.rank]

/-! ## `lattice_join_u64` and `lattice_join_mask` (ACI monotonic e-class analyses) -/

private theorem lattice_join_u64_val (op : KernelLatticeOp) (a b : U64) :
    ∃ r, lattice_join_u64 op a b = ok r ∧
      match op with
      | KernelLatticeOp.Max => r.val = max a.val b.val
      | KernelLatticeOp.Min => r.val = min a.val b.val := by
  cases op with
  | Max =>
    by_cases h : a ≥ b
    · refine ⟨a, by simp [lattice_join_u64, h], ?_⟩
      have hv : b.val ≤ a.val := by scalar_tac
      omega
    · refine ⟨b, by simp [lattice_join_u64, h], ?_⟩
      have hv : a.val < b.val := by scalar_tac
      omega
  | Min =>
    by_cases h : a ≤ b
    · refine ⟨a, by simp [lattice_join_u64, h], ?_⟩
      have hv : a.val ≤ b.val := by scalar_tac
      omega
    · refine ⟨b, by simp [lattice_join_u64, h], ?_⟩
      have hv : b.val < a.val := by scalar_tac
      omega

/-- `lattice_join_u64` never fails or diverges. -/
theorem lattice_join_u64_total (op : KernelLatticeOp) (left right : U64) :
    ∃ r, lattice_join_u64 op left right = ok r := by
  obtain ⟨r, hr, _⟩ := lattice_join_u64_val op left right
  exact ⟨r, hr⟩

/-- `lattice_join_u64` is commutative for both `Max` and `Min`. -/
theorem lattice_join_u64_comm (op : KernelLatticeOp) (left right : U64) :
    ∃ r, lattice_join_u64 op left right = ok r ∧
      lattice_join_u64 op right left = ok r := by
  obtain ⟨r1, h1, hv1⟩ := lattice_join_u64_val op left right
  obtain ⟨r2, h2, hv2⟩ := lattice_join_u64_val op right left
  have heq : r1 = r2 := by
    cases op with
    | Max => exact u64_eq_of_val_eq (by dsimp at hv1 hv2; omega)
    | Min => exact u64_eq_of_val_eq (by dsimp at hv1 hv2; omega)
  rw [← heq] at h2
  exact ⟨r1, h1, h2⟩

/-- `lattice_join_u64` is associative for both `Max` and `Min`. -/
theorem lattice_join_u64_assoc (op : KernelLatticeOp) (a b c : U64) :
    ∃ ab bc r, lattice_join_u64 op a b = ok ab ∧
      lattice_join_u64 op b c = ok bc ∧
      lattice_join_u64 op ab c = ok r ∧
      lattice_join_u64 op a bc = ok r := by
  obtain ⟨ab, hab, hvab⟩ := lattice_join_u64_val op a b
  obtain ⟨bc, hbc, hvbc⟩ := lattice_join_u64_val op b c
  obtain ⟨r1, hr1, hvr1⟩ := lattice_join_u64_val op ab c
  obtain ⟨r2, hr2, hvr2⟩ := lattice_join_u64_val op a bc
  have heq : r1 = r2 := by
    cases op with
    | Max => exact u64_eq_of_val_eq (by dsimp at hvab hvbc hvr1 hvr2; omega)
    | Min => exact u64_eq_of_val_eq (by dsimp at hvab hvbc hvr1 hvr2; omega)
  rw [← heq] at hr2
  exact ⟨ab, bc, r1, hab, hbc, hr1, hr2⟩

/-- `lattice_join_u64` is idempotent for both `Max` and `Min`. -/
theorem lattice_join_u64_idem (op : KernelLatticeOp) (a : U64) :
    lattice_join_u64 op a a = ok a := by
  cases op with
  | Max => simp [lattice_join_u64]
  | Min => simp [lattice_join_u64]

/-- `lattice_join_u64 Max` is an upper bound on both inputs. -/
theorem lattice_join_u64_max_monotone (left right : U64) :
    ∃ r, lattice_join_u64 KernelLatticeOp.Max left right = ok r ∧
      left.val ≤ r.val ∧ right.val ≤ r.val := by
  obtain ⟨r, hr, hv⟩ := lattice_join_u64_val KernelLatticeOp.Max left right
  dsimp at hv
  exact ⟨r, hr, by omega, by omega⟩

/-- `lattice_join_u64 Min` is a lower bound on both inputs. -/
theorem lattice_join_u64_min_monotone (left right : U64) :
    ∃ r, lattice_join_u64 KernelLatticeOp.Min left right = ok r ∧
      r.val ≤ left.val ∧ r.val ≤ right.val := by
  obtain ⟨r, hr, hv⟩ := lattice_join_u64_val KernelLatticeOp.Min left right
  dsimp at hv
  exact ⟨r, hr, by omega, by omega⟩

/-- `lattice_join_mask` never fails or diverges. -/
theorem lattice_join_mask_total (left right : U64) :
    ∃ r, lattice_join_mask left right = ok r := by
  exact ⟨left ||| right, by simp [lattice_join_mask]⟩

/-- `lattice_join_mask` is commutative. -/
theorem lattice_join_mask_comm (left right : U64) :
    ∃ r, lattice_join_mask left right = ok r ∧
      lattice_join_mask right left = ok r := by
  refine ⟨left ||| right, by simp [lattice_join_mask], ?_⟩
  simp [lattice_join_mask, u64_or_comm]

/-- `lattice_join_mask` is associative. -/
theorem lattice_join_mask_assoc (a b c : U64) :
    ∃ ab bc r, lattice_join_mask a b = ok ab ∧
      lattice_join_mask b c = ok bc ∧
      lattice_join_mask ab c = ok r ∧
      lattice_join_mask a bc = ok r := by
  refine ⟨a ||| b, b ||| c, (a ||| b) ||| c,
    by simp [lattice_join_mask], by simp [lattice_join_mask], by simp [lattice_join_mask], ?_⟩
  simp [lattice_join_mask, u64_or_assoc]

/-- `lattice_join_mask` is idempotent. -/
theorem lattice_join_mask_idem (a : U64) :
    lattice_join_mask a a = ok a := by
  simp [lattice_join_mask, u64_or_self]

/-- `lattice_join_mask` subsumes every bit of both inputs. -/
theorem lattice_join_mask_subsumes (left right : U64) :
    ∃ r, lattice_join_mask left right = ok r ∧
      (left &&& r) = left ∧ (right &&& r) = right := by
  exact ⟨left ||| right, by simp [lattice_join_mask],
    u64_and_or_left left right, u64_and_or_right left right⟩

/-! ## `is_strictly_better_extraction` (strict total order on `(cost, tie)`) -/

private theorem is_strictly_better_extraction_iff (c1 t1 c2 t2 : U64) :
    is_strictly_better_extraction c1 t1 c2 t2 = ok true ↔
      c1.val < c2.val ∨ (c1.val = c2.val ∧ t1.val < t2.val) := by
  by_cases hlt : c1 < c2
  · have hltv : c1.val < c2.val := by scalar_tac
    simp [is_strictly_better_extraction, hlt, hltv]
  · by_cases heq : c1 = c2
    · subst heq
      simp only [is_strictly_better_extraction, hlt, ite_false, ite_true, Result.ok.injEq,
        decide_eq_true_eq, lt_self_iff_false, true_and, false_or]
      constructor <;> intro h <;> scalar_tac
    · have hneqv : c1.val ≠ c2.val := by
        intro hv
        exact heq (u64_eq_of_val_eq hv)
      have hnltv : ¬ (c1.val < c2.val) := by
        intro hv
        exact hlt (by scalar_tac)
      simp [is_strictly_better_extraction, hlt, heq, hnltv, hneqv]

private theorem is_strictly_better_extraction_false_iff (c1 t1 c2 t2 : U64) :
    is_strictly_better_extraction c1 t1 c2 t2 = ok false ↔
      ¬ (c1.val < c2.val ∨ (c1.val = c2.val ∧ t1.val < t2.val)) := by
  by_cases hlt : c1 < c2
  · have hltv : c1.val < c2.val := by scalar_tac
    simp [is_strictly_better_extraction, hlt, hltv]
  · by_cases heq : c1 = c2
    · subst heq
      simp only [is_strictly_better_extraction, hlt, ite_false, ite_true, Result.ok.injEq,
        decide_eq_false_iff_not, lt_self_iff_false, true_and, false_or]
      constructor <;> intro h hcontra <;> apply h <;> scalar_tac
    · have hneqv : c1.val ≠ c2.val := by
        intro hv
        exact heq (u64_eq_of_val_eq hv)
      have hnltv : ¬ (c1.val < c2.val) := by
        intro hv
        exact hlt (by scalar_tac)
      simp [is_strictly_better_extraction, hlt, heq, hnltv, hneqv]

/-- `is_strictly_better_extraction` never fails or diverges. -/
theorem is_strictly_better_extraction_total (cand_cost cand_tie best_cost best_tie : U64) :
    ∃ b, is_strictly_better_extraction cand_cost cand_tie best_cost best_tie = ok b := by
  by_cases hlt : cand_cost < best_cost
  · exact ⟨true, by simp [is_strictly_better_extraction, hlt]⟩
  · by_cases heq : cand_cost = best_cost
    · exact ⟨decide (cand_tie < best_tie), by simp [is_strictly_better_extraction, heq]⟩
    · exact ⟨false, by simp [is_strictly_better_extraction, hlt, heq]⟩

/-- `is_strictly_better_extraction` is irreflexive. -/
theorem is_strictly_better_extraction_irrefl (cost tie : U64) :
    is_strictly_better_extraction cost tie cost tie = ok false := by
  rw [is_strictly_better_extraction_false_iff]
  omega

/-- `is_strictly_better_extraction` is asymmetric. -/
theorem is_strictly_better_extraction_asymm (c1 t1 c2 t2 : U64)
    (h : is_strictly_better_extraction c1 t1 c2 t2 = ok true) :
    is_strictly_better_extraction c2 t2 c1 t1 = ok false := by
  rw [is_strictly_better_extraction_iff] at h
  rw [is_strictly_better_extraction_false_iff]
  omega

/-- `is_strictly_better_extraction` is transitive. -/
theorem is_strictly_better_extraction_trans (c1 t1 c2 t2 c3 t3 : U64)
    (h12 : is_strictly_better_extraction c1 t1 c2 t2 = ok true)
    (h23 : is_strictly_better_extraction c2 t2 c3 t3 = ok true) :
    is_strictly_better_extraction c1 t1 c3 t3 = ok true := by
  rw [is_strictly_better_extraction_iff] at h12 h23 ⊢
  omega

/-- Extraction tie-breaking is deterministic: incomparable pairs are identical. -/
theorem is_strictly_better_extraction_deterministic (c1 t1 c2 t2 : U64)
    (h12 : is_strictly_better_extraction c1 t1 c2 t2 = ok false)
    (h21 : is_strictly_better_extraction c2 t2 c1 t1 = ok false) :
    c1 = c2 ∧ t1 = t2 := by
  rw [is_strictly_better_extraction_false_iff] at h12 h21
  exact ⟨u64_eq_of_val_eq (by omega), u64_eq_of_val_eq (by omega)⟩

/-! ## `can_apply_egraph_step` (fail-closed saturation budget guard) -/

/-- `can_apply_egraph_step` never fails or diverges. -/
theorem can_apply_egraph_step_total (current_rounds max_rounds current_unions max_unions : U64) :
    ∃ b, can_apply_egraph_step current_rounds max_rounds current_unions max_unions = ok b := by
  by_cases hr : current_rounds < max_rounds
  · exact ⟨decide (current_unions < max_unions), by simp [can_apply_egraph_step, hr]⟩
  · exact ⟨false, by simp [can_apply_egraph_step, hr]⟩

/-- An e-graph saturation step is permitted iff both rounds and unions are strictly below budget. -/
theorem can_apply_egraph_step_iff (current_rounds max_rounds current_unions max_unions : U64) :
    can_apply_egraph_step current_rounds max_rounds current_unions max_unions = ok true ↔
      current_rounds.val < max_rounds.val ∧ current_unions.val < max_unions.val := by
  by_cases hr : current_rounds < max_rounds
  · have hrv : current_rounds.val < max_rounds.val := by scalar_tac
    simp only [can_apply_egraph_step, hr, ite_true, Result.ok.injEq, decide_eq_true_eq, hrv,
      true_and]
    constructor <;> intro h <;> scalar_tac
  · have hnrv : ¬ (current_rounds.val < max_rounds.val) := by
      intro hv
      exact hr (by scalar_tac)
    simp [can_apply_egraph_step, hr, hnrv]

/-- Saturation fails closed whenever rounds have reached `max_rounds`. -/
theorem can_apply_egraph_step_stops_at_round_limit
    (current_rounds max_rounds current_unions max_unions : U64)
    (h : max_rounds.val ≤ current_rounds.val) :
    can_apply_egraph_step current_rounds max_rounds current_unions max_unions = ok false := by
  have hnr : ¬ (current_rounds < max_rounds) := by
    intro hlt
    have : current_rounds.val < max_rounds.val := by scalar_tac
    omega
  simp [can_apply_egraph_step, hnr]

/-- Saturation fails closed whenever unions have reached `max_unions`. -/
theorem can_apply_egraph_step_stops_at_union_limit
    (current_rounds max_rounds current_unions max_unions : U64)
    (h : max_unions.val ≤ current_unions.val) :
    can_apply_egraph_step current_rounds max_rounds current_unions max_unions = ok false := by
  by_cases hr : current_rounds < max_rounds
  · have hnu : ¬ (current_unions < max_unions) := by
      intro hlt
      have : current_unions.val < max_unions.val := by scalar_tac
      omega
    simp [can_apply_egraph_step, hr, hnu]
  · simp [can_apply_egraph_step, hr]

end mneme_kernel.egraph

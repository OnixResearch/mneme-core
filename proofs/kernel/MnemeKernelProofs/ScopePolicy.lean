import MnemeKernel
open Aeneas Aeneas.Std Result

/-!
# Policy-tiered scope admission proofs

Theorems about the generated translation of
`crates/mneme-kernel/src/scopepolicy.rs` (`mneme_kernel::scope_policy`).

Both decision functions are total (`*_total`) and enforce four security
invariants:
1. Human-gated canonical safety: `ScopeTier.HumanGated` NEVER returns
   `ScopeAdmissionOutcome.AdmitByPolicy`.
2. Erasure & conflict barrier: `!is_erasure_clean` or `is_conflicted` NEVER
   returns `ScopeAdmissionOutcome.AdmitByPolicy`.
3. Criteria soundness & completeness: `AdmitByPolicy` holds iff the scope is
   `WorkingAgent`, policy is `PolicyAdmitted` with positive matching version,
   erasure-clean, non-conflicted, and at least one enabled criterion holds.
4. No silent scope escalation: `can_promote_across_tiers` from `WorkingAgent`
   to `HumanGated` returns `true` iff `has_explicit_human_decision = true` and
   `is_erasure_clean = true`.
-/

namespace mneme_kernel.scope_policy

private theorem u32_eq_zero_iff (x : U32) : (x = 0#u32) ↔ x.val = 0 := by
  constructor
  · intro h
    rw [h]
    scalar_tac
  · intro h
    apply UScalar.eq_of_val_eq
    have hz : (0#u32).val = 0 := by scalar_tac
    omega

private theorem u32_gt_zero_iff (x : U32) : (x > 0#u32) ↔ 0 < x.val := by
  have hz : (0#u32).val = 0 := by scalar_tac
  constructor
  · intro h
    have : (0#u32).val < x.val := h
    omega
  · intro h
    show (0#u32).val < x.val
    omega

private theorem u32_ge_iff (a b : U32) : (a >= b) ↔ b.val ≤ a.val := by
  rfl

/-! ## `decide_scope_admission` -/

/-- `decide_scope_admission` never fails or diverges. -/
theorem decide_scope_admission_total (tier : ScopeTier) (policy : AdmissionPolicy)
    (evidence : AdmissionEvidence) :
    ∃ outcome, decide_scope_admission tier policy evidence = ok outcome := by
  obtain ⟨det, tool, roots, clean, conflicted, ver_match⟩ := evidence
  cases tier with
  | HumanGated =>
    cases policy <;> simp [decide_scope_admission]
  | WorkingAgent =>
    cases policy with
    | HumanGatedOnly => simp [decide_scope_admission]
    | PolicyAdmitted min_roots allow_det allow_tool version =>
      unfold decide_scope_admission
      by_cases hv : version = 0#u32
      · simp [hv]
      · cases ver_match with
        | false => simp [hv]
        | true =>
          cases clean with
          | false => simp [hv]
          | true =>
            cases conflicted with
            | true => simp [hv]
            | false =>
              by_cases hm : min_roots > 0#u32
              · by_cases hr : roots >= min_roots
                · cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                    simp [hv, hm, hr]
                · cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                    simp [hv, hm, hr]
              · cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                  simp [hv, hm]

/-- Theorem 1 (Human-gated canonical safety): a `HumanGated` scope NEVER
returns `AdmitByPolicy`, even if misconfigured with `PolicyAdmitted`. -/
theorem human_gated_never_admits_by_policy (policy : AdmissionPolicy)
    (evidence : AdmissionEvidence) (v : U32) :
    decide_scope_admission ScopeTier.HumanGated policy evidence ≠
      ok (ScopeAdmissionOutcome.AdmitByPolicy v) := by
  cases policy <;> simp [decide_scope_admission]

/-- Exact behavior on `HumanGated` scopes: `HumanGatedOnly` requires human
review and `PolicyAdmitted` is refused as a policy violation. -/
theorem human_gated_exact (policy : AdmissionPolicy) (evidence : AdmissionEvidence) :
    decide_scope_admission ScopeTier.HumanGated policy evidence =
      ok (match policy with
        | AdmissionPolicy.HumanGatedOnly => ScopeAdmissionOutcome.RequireHumanReview
        | AdmissionPolicy.PolicyAdmitted _ _ _ _ => ScopeAdmissionOutcome.RefusePolicyViolation) := by
  cases policy <;> simp [decide_scope_admission]

/-- `HumanGatedOnly` always requires human review regardless of tier or evidence. -/
theorem human_gated_only_never_admits_by_policy (tier : ScopeTier)
    (evidence : AdmissionEvidence) :
    decide_scope_admission tier AdmissionPolicy.HumanGatedOnly evidence =
      ok ScopeAdmissionOutcome.RequireHumanReview := by
  cases tier <;> simp [decide_scope_admission]

/-- Version zero or a version mismatch under `PolicyAdmitted` is always refused. -/
theorem version_zero_or_mismatch_never_admits_by_policy (tier : ScopeTier)
    (min_roots : U32) (allow_det allow_tool : Bool) (policy_version : U32)
    (evidence : AdmissionEvidence)
    (h : policy_version.val = 0 ∨ evidence.policy_version_matches = false) :
    decide_scope_admission tier
      (AdmissionPolicy.PolicyAdmitted min_roots allow_det allow_tool policy_version)
      evidence = ok ScopeAdmissionOutcome.RefusePolicyViolation := by
  cases tier with
  | HumanGated => simp [decide_scope_admission]
  | WorkingAgent =>
    unfold decide_scope_admission
    rcases h with hv | hm
    · have hv0 : policy_version = 0#u32 := (u32_eq_zero_iff policy_version).mpr hv
      simp [hv0]
    · by_cases hv0 : policy_version = 0#u32 <;> simp [hv0, hm]

/-- Theorem 2a (Erasure barrier): erasure-dirty evidence NEVER returns `AdmitByPolicy`. -/
theorem erasure_dirty_never_admits_by_policy (tier : ScopeTier)
    (policy : AdmissionPolicy) (evidence : AdmissionEvidence)
    (h : evidence.is_erasure_clean = false) (v : U32) :
    decide_scope_admission tier policy evidence ≠
      ok (ScopeAdmissionOutcome.AdmitByPolicy v) := by
  cases tier with
  | HumanGated => exact human_gated_never_admits_by_policy policy evidence v
  | WorkingAgent =>
    cases policy with
    | HumanGatedOnly => simp [decide_scope_admission]
    | PolicyAdmitted min_roots allow_det allow_tool version =>
      unfold decide_scope_admission
      by_cases hv : version = 0#u32
      · simp [hv]
      · cases evidence.policy_version_matches <;> simp [hv, h]

/-- Theorem 2b (Conflict barrier): conflicted evidence NEVER returns `AdmitByPolicy`. -/
theorem conflicted_never_admits_by_policy (tier : ScopeTier)
    (policy : AdmissionPolicy) (evidence : AdmissionEvidence)
    (h : evidence.is_conflicted = true) (v : U32) :
    decide_scope_admission tier policy evidence ≠
      ok (ScopeAdmissionOutcome.AdmitByPolicy v) := by
  cases tier with
  | HumanGated => exact human_gated_never_admits_by_policy policy evidence v
  | WorkingAgent =>
    cases policy with
    | HumanGatedOnly => simp [decide_scope_admission]
    | PolicyAdmitted min_roots allow_det allow_tool version =>
      unfold decide_scope_admission
      by_cases hv : version = 0#u32
      · simp [hv]
      · cases evidence.policy_version_matches <;>
          cases evidence.is_erasure_clean <;> simp [hv, h]

/-- Theorem 2 (Combined erasure & conflict barrier): if `!is_erasure_clean` or
`is_conflicted`, `decide_scope_admission` NEVER returns `AdmitByPolicy`. -/
theorem erasure_or_conflict_never_admits_by_policy (tier : ScopeTier)
    (policy : AdmissionPolicy) (evidence : AdmissionEvidence)
    (h : evidence.is_erasure_clean = false ∨ evidence.is_conflicted = true) (v : U32) :
    decide_scope_admission tier policy evidence ≠
      ok (ScopeAdmissionOutcome.AdmitByPolicy v) := by
  rcases h with hclean | hconf
  · exact erasure_dirty_never_admits_by_policy tier policy evidence hclean v
  · exact conflicted_never_admits_by_policy tier policy evidence hconf v

/-- Theorem 3 (Criteria soundness and completeness): `decide_scope_admission`
returns `AdmitByPolicy v` if and only if the scope is `WorkingAgent`, the policy
is `PolicyAdmitted` with positive matching version `v`, erasure is clean, there
is no conflict, and at least one enabled criterion holds. -/
theorem admit_by_policy_iff (tier : ScopeTier) (policy : AdmissionPolicy)
    (evidence : AdmissionEvidence) (v : U32) :
    decide_scope_admission tier policy evidence =
      ok (ScopeAdmissionOutcome.AdmitByPolicy v) ↔
      tier = ScopeTier.WorkingAgent ∧
        ∃ min_roots allow_det allow_tool,
          policy = AdmissionPolicy.PolicyAdmitted min_roots allow_det allow_tool v ∧
            0 < v.val ∧
            evidence.policy_version_matches = true ∧
            evidence.is_erasure_clean = true ∧
            evidence.is_conflicted = false ∧
            ((allow_det = true ∧ evidence.is_deterministic_extractor = true) ∨
              (allow_tool = true ∧ evidence.is_verified_tool_outcome = true) ∨
              (0 < min_roots.val ∧ min_roots.val ≤ evidence.independent_root_count.val)) := by
  obtain ⟨det, tool, roots, clean, conflicted, ver_match⟩ := evidence
  cases tier with
  | HumanGated =>
    cases policy <;> simp [decide_scope_admission]
  | WorkingAgent =>
    cases policy with
    | HumanGatedOnly => simp [decide_scope_admission]
    | PolicyAdmitted min_roots allow_det allow_tool version =>
      unfold decide_scope_admission
      by_cases hv : version = 0#u32
      · have hv0 : version.val = 0 := (u32_eq_zero_iff version).mp hv
        constructor
        · intro h; simp [hv] at h
        · rintro ⟨_, _, _, _, hpol, hpos, _⟩
          cases hpol
          omega
      · have hpos : 0 < version.val := by
          have hne : version.val ≠ 0 := fun h0 => hv ((u32_eq_zero_iff version).mpr h0)
          omega
        cases ver_match with
        | false =>
          constructor
          · intro h; simp [hv] at h
          · rintro ⟨_, _, _, _, _, _, hm, _⟩; cases hm
        | true =>
          cases clean with
          | false =>
            constructor
            · intro h; simp [hv] at h
            · rintro ⟨_, _, _, _, _, _, _, hc, _⟩; cases hc
          | true =>
            cases conflicted with
            | true =>
              constructor
              · intro h; simp [hv] at h
              · rintro ⟨_, _, _, _, _, _, _, _, hcf, _⟩; cases hcf
            | false =>
              by_cases hm : min_roots > 0#u32
              · have hm_pos : 0 < min_roots.val := (u32_gt_zero_iff min_roots).mp hm
                by_cases hr : roots >= min_roots
                · have hr_le : min_roots.val ≤ roots.val := (u32_ge_iff roots min_roots).mp hr
                  cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                    (simp [hv, hm, hr, hm_pos, hr_le, eq_comm]; try (rintro rfl; exact hpos))
                · have hr_not_le : ¬ min_roots.val ≤ roots.val := fun hle =>
                    hr ((u32_ge_iff roots min_roots).mpr hle)
                  cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                    (simp [hv, hm, hr, hr_not_le, eq_comm]; try (rintro rfl; exact hpos))
              · have hm_not_pos : ¬ 0 < min_roots.val := fun hgt =>
                  hm ((u32_gt_zero_iff min_roots).mpr hgt)
                cases allow_det <;> cases det <;> cases allow_tool <;> cases tool <;>
                  (simp [hv, hm, hm_not_pos, eq_comm]; try (rintro rfl; exact hpos))

/-! ## `can_promote_across_tiers` -/

/-- `can_promote_across_tiers` never fails or diverges. -/
theorem can_promote_across_tiers_total (facts : TierPromotionFacts) :
    ∃ allowed, can_promote_across_tiers facts = ok allowed := by
  obtain ⟨src, dst, human, clean⟩ := facts
  cases clean <;> cases src <;> cases dst <;> cases human <;>
    simp [can_promote_across_tiers]

/-- Complete specification of `can_promote_across_tiers`. -/
theorem can_promote_across_tiers_iff (facts : TierPromotionFacts) :
    can_promote_across_tiers facts = ok true ↔
      facts.is_erasure_clean = true ∧
        (facts.source_tier = ScopeTier.WorkingAgent ∧
          facts.target_tier = ScopeTier.HumanGated →
          facts.has_explicit_human_decision = true) := by
  obtain ⟨src, dst, human, clean⟩ := facts
  cases clean <;> cases src <;> cases dst <;> cases human <;>
    simp [can_promote_across_tiers]

/-- Theorem 4 (No silent scope escalation): promoting from `WorkingAgent` into
`HumanGated` returns `false` unless an explicit human decision is present AND
erasure barriers are clean. -/
theorem no_silent_scope_escalation (facts : TierPromotionFacts)
    (hs : facts.source_tier = ScopeTier.WorkingAgent)
    (ht : facts.target_tier = ScopeTier.HumanGated)
    (h : facts.has_explicit_human_decision = false ∨ facts.is_erasure_clean = false) :
    can_promote_across_tiers facts = ok false := by
  obtain ⟨src, dst, human, clean⟩ := facts
  cases clean <;> cases src <;> cases dst <;> cases human <;>
    simp_all [can_promote_across_tiers]

/-- Exact characterization of `WorkingAgent -> HumanGated` promotion. -/
theorem working_to_human_requires_explicit_human_and_clean_erasure
    (facts : TierPromotionFacts)
    (hs : facts.source_tier = ScopeTier.WorkingAgent)
    (ht : facts.target_tier = ScopeTier.HumanGated) :
    can_promote_across_tiers facts = ok true ↔
      facts.has_explicit_human_decision = true ∧ facts.is_erasure_clean = true := by
  obtain ⟨src, dst, human, clean⟩ := facts
  cases clean <;> cases src <;> cases dst <;> cases human <;>
    simp_all [can_promote_across_tiers]

/-- Erasure-dirty ancestry never promotes across any scope tier. -/
theorem erasure_dirty_never_promotes_across_tiers (facts : TierPromotionFacts)
    (h : facts.is_erasure_clean = false) :
    can_promote_across_tiers facts = ok false := by
  obtain ⟨src, dst, human, clean⟩ := facts
  simp_all [can_promote_across_tiers]

end mneme_kernel.scope_policy

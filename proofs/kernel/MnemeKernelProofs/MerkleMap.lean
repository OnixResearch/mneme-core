import MnemeKernel
import MnemeKernelProofs.Hashing
open Aeneas Aeneas.Std Result

/-!
# History-independent Merkle map node decisions

Theorems about the generated translation of `crates/mneme-kernel/src/merklemap.rs`
(`mneme_kernel::merkle_map`): the content-defined key level, canonical node shape,
node digest binding, point lookups, and the subtree diff-skip decision.
-/

namespace mneme_kernel.merkle_map

private instance : DecidableEq hashing.Digest := fun a b =>
  match a, b with
  | ⟨ahi, alo⟩, ⟨bhi, blo⟩ =>
    if h1 : ahi = bhi then
      if h2 : alo = blo then isTrue (by rw [h1, h2])
      else isFalse (fun h => h2 (by cases h; rfl))
    else isFalse (fun h => h1 (by cases h; rfl))

private theorem spec_imp_exists {α : Type} {m : Result α} {p : α → Prop}
    (h : WP.spec m p) : ∃ v, m = ok v ∧ p v := by
  cases m with
  | ret r => exact ⟨r, rfl, by simpa using h⟩
  | vis i k => simp at h
  | div => simp at h

private theorem digest_eq_ok (a b : hashing.Digest) :
    hashing.digest_eq a b = ok (decide (a = b)) := by
  obtain ⟨r, hr, hiff⟩ := hashing.digest_eq_iff a b
  rw [hr]
  cases r <;> by_cases h : a = b <;> simp_all

/-! ## Key levels -/

/-- `l` is the number of trailing zero nibbles of the 128-bit low word `lo`, at most 32:
    `16 ^ l` divides `lo`, and unless `l` is the cap `16 ^ (l + 1)` does not. -/
def LevelOf (lo l : Nat) : Prop :=
  l ≤ 32 ∧ 16 ^ l ∣ lo ∧ (l < 32 → ¬ 16 ^ (l + 1) ∣ lo)

private theorem level_of_lt (lo a b : Nat) (ha : LevelOf lo a) (hb : LevelOf lo b)
    (hab : a < b) : False :=
  ha.2.2 (by have := hb.1; omega)
    (Nat.dvd_trans (Nat.pow_dvd_pow 16 (by omega)) hb.2.1)

private theorem level_of_unique (lo a b : Nat) (ha : LevelOf lo a) (hb : LevelOf lo b) :
    a = b := by
  rcases Nat.lt_trichotomy a b with hlt | heq | hgt
  · exact (level_of_lt lo a b ha hb hlt).elim
  · exact heq
  · exact (level_of_lt lo b a hb ha hgt).elim

private theorem u32_saturating_add_one_val (x : U32) (h : x.val < 32) :
    (core.num.U32.saturating_add x 1#u32).val = x.val + 1 := by
  have h1 : (1#u32).val = 1 := by scalar_tac
  have hmax : UScalar.max UScalarTy.U32 = 2 ^ 32 - 1 := by
    simp [U32.max, U32.numBits]
  have hmin : min (UScalar.max UScalarTy.U32) (x.val + (1#u32).val) = x.val + 1 := by
    rw [hmax, h1]; omega
  have hval : (core.num.U32.saturating_add x 1#u32).val =
      (min (UScalar.max UScalarTy.U32) (x.val + (1#u32).val)) % 2 ^ 32 := rfl
  rw [hval, hmin]
  omega

private theorem u128_shr_level_bits (x : U128) :
    ∃ y : U128, x >>> LEVEL_BITS = ok y ∧ y.val = x.val / 16 := by
  have hb : (LEVEL_BITS : U32).val = 4 := by unfold LEVEL_BITS; scalar_tac
  have hshift : (LEVEL_BITS : U32).val < 128 := by rw [hb]; omega
  obtain ⟨y, hy, hval⟩ := spec_imp_exists (U128.ShiftRight_spec x LEVEL_BITS hshift)
  refine ⟨y, hy, ?_⟩
  rw [hval.1, hb, Nat.shiftRight_eq_div_pow]

private theorem u128_low_nibble (x : U128) : (x &&& NIBBLE_MASK).val = x.val % 16 := by
  have hm : (NIBBLE_MASK : U128).val = 2 ^ 4 - 1 := by unfold NIBBLE_MASK; scalar_tac
  rw [UScalar.val_and, hm, Nat.and_two_pow_sub_one_eq_mod]

/-- Once the scan has stopped, the level reached is `LevelOf` the low word. -/
private theorem level_of_stop (lo w l : Nat) (hl : l ≤ 32) (hw : lo = w * 16 ^ l)
    (hstop : l < 32 → w % 16 ≠ 0) : LevelOf lo l := by
  refine ⟨hl, ⟨w, by rw [hw, Nat.mul_comm]⟩, fun hlt hdvd => hstop hlt ?_⟩
  have hpos : 0 < 16 ^ l := pow_pos (by norm_num) l
  rw [hw, pow_succ, Nat.mul_comm (16 ^ l) 16] at hdvd
  exact Nat.mod_eq_zero_of_dvd (Nat.dvd_of_mul_dvd_mul_right hpos hdvd)

private theorem key_level_loop_spec (lo : Nat) (level : U32) (word : U128)
    (hl : level.val ≤ 32) (hw : lo = word.val * 16 ^ level.val) :
    key_level_loop level word ⦃ r => LevelOf lo r.val ⦄ := by
  unfold key_level_loop
  apply loop.spec_decr_nat
    (fun (x : U32 × U128) => 32 - x.1.val)
    (fun (x : U32 × U128) => x.1.val ≤ 32 ∧ lo = x.2.val * 16 ^ x.1.val)
  · rintro ⟨l, w⟩ ⟨hl, hw⟩
    simp only at hl hw ⊢
    unfold key_level_loop.body
    have hmax : (MAX_LEVEL : U32).val = 32 := by unfold MAX_LEVEL; scalar_tac
    by_cases hlt : l < MAX_LEVEL
    · have hlt' : l.val < 32 := by rw [← hmax]; scalar_tac
      by_cases hz : (w &&& NIBBLE_MASK) = 0#u128
      · have hmod : w.val % 16 = 0 := by
          rw [← u128_low_nibble, hz]; scalar_tac
        have hsat := u32_saturating_add_one_val l hlt'
        obtain ⟨w', hw', hwv⟩ := u128_shr_level_bits w
        simp only [hlt, ↓reduceIte, hz, lift, bind_ok, hw', WP.spec_ok]
        refine ⟨⟨by omega, ?_⟩, by omega⟩
        rw [hsat, hwv, hw, pow_succ]
        have hsplit : w.val = w.val / 16 * 16 :=
          (Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero hmod)).symm
        calc w.val * 16 ^ l.val = (w.val / 16 * 16) * 16 ^ l.val := by rw [← hsplit]
          _ = w.val / 16 * (16 ^ l.val * 16) := by ring
      · have hmod : w.val % 16 ≠ 0 := by
          intro hm
          apply hz
          apply UScalar.eq_of_val_eq
          rw [u128_low_nibble, hm]
          scalar_tac
        simp only [hlt, ↓reduceIte, hz, lift, bind_ok, WP.spec_ok]
        exact level_of_stop lo w.val l.val hl hw (fun _ => hmod)
    · have h32 : l.val = 32 := by
        have : ¬ l.val < 32 := by rw [← hmax]; scalar_tac
        omega
      simp only [hlt, ↓reduceIte, WP.spec_ok]
      exact level_of_stop lo w.val l.val hl hw (fun h => absurd h (by omega))
  · exact ⟨hl, hw⟩

/-- `key_level` always returns, and returns the number of trailing zero nibbles of the
    key digest's low word, at most `MAX_LEVEL = 32`. The level ignores the high word,
    which dominates the key order, so levels are spread through the key order rather
    than sorted by it. -/
theorem key_level_spec (key : hashing.Digest) :
    ∃ l : U32, key_level key = ok l ∧ LevelOf key.lo.val l.val := by
  unfold key_level
  have h0 : (0#u32).val = 0 := by scalar_tac
  have hw : key.lo.val = key.lo.val * 16 ^ (0#u32).val := by rw [h0]; simp
  exact spec_imp_exists (key_level_loop_spec key.lo.val 0#u32 key.lo (by rw [h0]; omega) hw)

/-- `key_level` returns exactly the level `LevelOf` characterizes: the content-defined
    boundary level is a function of the key alone. -/
theorem key_level_eq_iff (key : hashing.Digest) (l : U32) :
    key_level key = ok l ↔ LevelOf key.lo.val l.val := by
  obtain ⟨l0, h0, hl0⟩ := key_level_spec key
  rw [h0]
  constructor
  · intro h
    rw [ok.injEq] at h
    subst h
    exact hl0
  · intro h
    rw [UScalar.eq_of_val_eq (level_of_unique _ _ _ hl0 h)]

/-- History independence of node boundaries: keys whose digests agree on the low word
    have the same level, whatever the insertion order. -/
theorem key_level_deterministic (a b : hashing.Digest) (h : a.lo = b.lo) :
    key_level a = key_level b := by
  obtain ⟨la, ha, hla⟩ := key_level_spec a
  obtain ⟨lb, hb, hlb⟩ := key_level_spec b
  rw [ha, hb]
  rw [h] at hla
  rw [UScalar.eq_of_val_eq (level_of_unique _ _ _ hla hlb)]

/-- In particular, equal key digests have the same level. -/
theorem key_level_deterministic_of_eq (a b : hashing.Digest) (h : a = b) :
    key_level a = key_level b :=
  key_level_deterministic a b (by rw [h])

/-! ## Key order -/

/-- Strict big-endian order on 256-bit digests: high word first, then low word. -/
def KeyBefore (a b : hashing.Digest) : Prop :=
  a.hi.val < b.hi.val ∨ (a.hi = b.hi ∧ a.lo.val < b.lo.val)

instance (a b : hashing.Digest) : Decidable (KeyBefore a b) := by
  unfold KeyBefore; infer_instance

private theorem key_before_eq (a b : hashing.Digest) :
    key_before a b = ok (decide (KeyBefore a b)) := by
  unfold key_before KeyBefore
  by_cases h : a.hi = b.hi
  · have hv : ¬ a.hi.val < b.hi.val := by rw [h]; omega
    simp [h]
  · have hv : a.hi.val ≠ b.hi.val := fun hv => h (UScalar.eq_of_val_eq hv)
    simp [h]

private theorem key_before_irrefl (a : hashing.Digest) : ¬ KeyBefore a a := by
  unfold KeyBefore
  omega

private theorem key_before_trans (a b c : hashing.Digest) (hab : KeyBefore a b)
    (hbc : KeyBefore b c) : KeyBefore a c := by
  unfold KeyBefore at *
  rcases hab with hab | ⟨eab, lab⟩ <;> rcases hbc with hbc | ⟨ebc, lbc⟩
  · left; omega
  · left; rw [← ebc]; exact hab
  · left; rw [eab]; exact hbc
  · right; exact ⟨eab.trans ebc, by omega⟩

private theorem key_before_ne (a b : hashing.Digest) (h : KeyBefore a b) : a ≠ b := by
  intro heq
  subst heq
  exact key_before_irrefl a h

/-! ## Canonical node shape -/

/-- `k` lies strictly above an optional exclusive lower bound. -/
def Above : Option hashing.Digest → hashing.Digest → Prop
  | none, _ => True
  | some floor, k => KeyBefore floor k

/-- An optional key lies strictly below an optional exclusive upper bound. -/
def Below : Option hashing.Digest → Option hashing.Digest → Prop
  | some k, some ceiling => KeyBefore k ceiling
  | _, _ => True

/-- Only interior nodes (level above zero) may reference a child subtree. -/
def ChildAllowed (level : U32) : Option hashing.Digest → Prop
  | none => True
  | some _ => 0 < level.val

/-- One entry belongs in a node at `level` right after the key `prev`. -/
def EntryFits (level : U32) (prev : Option hashing.Digest) (e : NodeEntry) : Prop :=
  key_level e.key = ok level ∧ Above prev e.key ∧ ChildAllowed level e.left

/-- Every entry fits after its predecessor, starting from the lower bound `prev`. -/
def EntriesFit (level : U32) : Option hashing.Digest → List NodeEntry → Prop
  | _, [] => True
  | prev, e :: rest => EntryFits level prev e ∧ EntriesFit level (some e.key) rest

/-- The last key of a list of entries, or `prev` when the list is empty. -/
def lastKey : Option hashing.Digest → List NodeEntry → Option hashing.Digest
  | prev, [] => prev
  | _, e :: rest => lastKey (some e.key) rest

/-- A node is placed canonically: a child sits exactly one level below the parent that
    references it, and the root carries no key range bounds. -/
def Placed (node : NodeFacts) : Prop :=
  match node.parent_level with
  | some p => p.val = node.level.val + 1
  | none => node.low = none ∧ node.high = none

/-- A node has entries, or is the empty map's level-0 root, or is an interior node whose
    only gap holds a subtree. -/
def Occupied (node : NodeFacts) (entries : List NodeEntry) : Prop :=
  entries ≠ [] ∨ (node.parent_level ≠ none ∧ node.right ≠ none) ∨
    (node.parent_level = none ∧ node.right = none ∧ node.level.val = 0)

/-- The canonical shape of a node for the range and level its parent assigned. -/
def NodeCanonical (node : NodeFacts) (entries : List NodeEntry) : Prop :=
  EntriesFit node.level node.low entries ∧ Below (lastKey node.low entries) node.high ∧
    ChildAllowed node.level node.right ∧ Placed node ∧
    Occupied node entries

private theorem is_above_spec (bound : Option hashing.Digest) (k : hashing.Digest) :
    ∃ b, is_above bound k = ok b ∧ (b = true ↔ Above bound k) := by
  cases bound with
  | none => exact ⟨true, rfl, by simp [Above]⟩
  | some f => exact ⟨decide (KeyBefore f k), by simp [is_above, key_before_eq], by simp [Above]⟩

private theorem is_below_spec (last bound : Option hashing.Digest) :
    ∃ b, is_below last bound = ok b ∧ (b = true ↔ Below last bound) := by
  cases last with
  | none => exact ⟨true, rfl, by simp [Below]⟩
  | some k =>
    cases bound with
    | none => exact ⟨true, rfl, by simp [Below]⟩
    | some c => exact ⟨decide (KeyBefore k c), by simp [is_below, key_before_eq], by simp [Below]⟩

private theorem is_child_allowed_spec (level : U32) (child : Option hashing.Digest) :
    ∃ b, is_child_allowed level child = ok b ∧ (b = true ↔ ChildAllowed level child) := by
  cases child with
  | none => exact ⟨true, rfl, by simp [ChildAllowed]⟩
  | some d =>
    refine ⟨decide (level > 0#u32), rfl, ?_⟩
    simp only [ChildAllowed, decide_eq_true_eq]
    constructor <;> intro h <;> scalar_tac

private theorem entry_fits_spec (level : U32) (prev : Option hashing.Digest) (e : NodeEntry) :
    ∃ b, entry_fits level prev e = ok b ∧ (b = true ↔ EntryFits level prev e) := by
  obtain ⟨l, hl, _⟩ := key_level_spec e.key
  obtain ⟨a, ha, haiff⟩ := is_above_spec prev e.key
  obtain ⟨c, hc, hciff⟩ := is_child_allowed_spec level e.left
  unfold entry_fits EntryFits
  rw [hl]
  simp only [bind_ok, ha, hc, ok.injEq]
  by_cases hle : l = level
  · subst hle
    cases a with
    | false => exact ⟨false, by simp, by simp_all⟩
    | true => exact ⟨c, by simp, by simp_all⟩
  · exact ⟨false, by simp [hle], by simp [hle]⟩

private theorem index_entry (s : Slice NodeEntry) (i : Usize) (h : i.val < s.val.length) :
    Slice.index_usize s i = ok (s.val[i.val]'h) := by
  obtain ⟨x, hx, hv⟩ := spec_imp_exists (Slice.index_usize_spec s i h)
  rw [hx, hv]

private theorem usize_saturating_add_one_val (x : Usize) (h : x.val < Usize.max) :
    (core.num.Usize.saturating_add x 1#usize).val = x.val + 1 := by
  have h1_val : (1#usize).val = 1 := by scalar_tac
  have h1 : (1#usize).bv.toNat = 1 := h1_val
  have hmax_def : UScalar.max UScalarTy.Usize = 2 ^ UScalarTy.Usize.numBits - 1 := by
    simp [UScalar.max]
  have hmax_eq : Usize.max = UScalar.max UScalarTy.Usize := by
    simp [Usize.max, UScalar.max, Usize.numBits, UScalarTy.numBits]
  have hpos : 0 < 2 ^ UScalarTy.Usize.numBits := Nat.two_pow_pos _
  have hx : x.bv.toNat = x.val := rfl
  have hlt_pow : x.bv.toNat + 1 < 2 ^ UScalarTy.Usize.numBits := by omega
  have hmin : min (UScalar.max UScalarTy.Usize) (x.bv.toNat + 1) = x.bv.toNat + 1 := by omega
  simp only [core.num.Usize.saturating_add, UScalar.saturating_add, UScalar.val,
    BitVec.toNat_ofNat]
  rw [h1, hmin, Nat.mod_eq_of_lt hlt_pow]

private theorem scan_entries_loop_spec (level : U32) (s : Slice NodeEntry)
    (last0 : Option hashing.Digest) (idx0 : Usize) (hidx : idx0.val ≤ s.val.length) :
    scan_entries_loop level s last0 true idx0 ⦃ r =>
      (r.1 = true ↔ EntriesFit level last0 (s.val.drop idx0.val)) ∧
      (r.1 = true → r.2 = lastKey last0 (s.val.drop idx0.val)) ⦄ := by
  unfold scan_entries_loop
  apply loop.spec_decr_nat
    (fun (x : Option hashing.Digest × Bool × Usize) => s.val.length - x.2.2.val)
    (fun (x : Option hashing.Digest × Bool × Usize) =>
      x.2.2.val ≤ s.val.length ∧
      (x.2.1 = true →
        (EntriesFit level x.1 (s.val.drop x.2.2.val) ↔
          EntriesFit level last0 (s.val.drop idx0.val)) ∧
        lastKey x.1 (s.val.drop x.2.2.val) = lastKey last0 (s.val.drop idx0.val)) ∧
      (x.2.1 = false → ¬ EntriesFit level last0 (s.val.drop idx0.val)))
  · rintro ⟨lst, fit, i⟩ ⟨hi, htrue, hfalse⟩
    simp only at hi htrue hfalse ⊢
    unfold scan_entries_loop.body
    by_cases hlt : i < Slice.len s
    · have hlt' : i.val < s.val.length := by scalar_tac
      have himax : i.val < Usize.max := by scalar_tac
      cases fit with
      | true =>
        obtain ⟨hiff, hlast⟩ := htrue rfl
        have hdrop : s.val.drop i.val = (s.val[i.val]'hlt') :: s.val.drop (i.val + 1) :=
          List.drop_eq_getElem_cons hlt'
        obtain ⟨b, hb, hbiff⟩ := entry_fits_spec level lst (s.val[i.val]'hlt')
        have hsat := usize_saturating_add_one_val i himax
        rw [hdrop] at hiff hlast
        simp only [EntriesFit, lastKey] at hiff hlast
        simp only [hlt, ↓reduceIte, index_entry s i hlt', bind_ok, hb, lift, WP.spec_ok, hsat]
        refine ⟨⟨by omega, ?_, ?_⟩, by omega⟩
        · intro hbt
          refine ⟨?_, hlast⟩
          rw [← hiff]
          have hfits : EntryFits level lst (s.val[i.val]'hlt') := hbiff.mp hbt
          simp [hfits]
        · intro hbf hall
          rw [← hiff] at hall
          have := hbiff.mpr hall.1
          rw [hbf] at this
          cases this
      | false =>
        simp only [hlt, ↓reduceIte, Bool.false_eq_true, WP.spec_ok]
        constructor
        · simp only [false_iff]
          exact hfalse rfl
        · intro h
          simp at h
    · have heq : i.val = s.val.length := by scalar_tac
      simp only [hlt, ↓reduceIte, WP.spec_ok]
      cases fit with
      | true =>
        obtain ⟨hiff, hlast⟩ := htrue rfl
        rw [heq, List.drop_length] at hiff hlast
        simp only [EntriesFit, lastKey, true_iff] at hiff hlast
        exact ⟨by simp [hiff], fun _ => hlast⟩
      | false =>
        constructor
        · simp only [Bool.false_eq_true, false_iff]
          exact hfalse rfl
        · intro h
          simp at h
  · exact ⟨hidx, fun _ => ⟨Iff.rfl, rfl⟩, fun h => absurd h (by simp)⟩

private theorem is_placed_spec (node : NodeFacts) :
    ∃ b, is_placed node = ok b ∧ (b = true ↔ Placed node) := by
  unfold is_placed Placed
  cases hp : node.parent_level with
  | none =>
    cases hlo : node.low <;> cases hhi : node.high <;> simp
  | some p =>
    have hsub : (core.num.U32.saturating_sub p node.level).val = p.val - node.level.val := by
      simp only [core.num.U32.saturating_sub, UScalar.saturating_sub]
      simp only [UScalar.val, BitVec.toNat_ofNat, UScalarTy.numBits]
      have hp : p.bv.toNat = p.val := rfl
      have hl : node.level.bv.toNat = node.level.val := rfl
      have hpb : p.val < 2 ^ 32 := by scalar_tac
      omega
    refine ⟨decide (core.num.U32.saturating_sub p node.level = 1#u32), by simp [lift], ?_⟩
    simp only [decide_eq_true_eq]
    constructor
    · intro h
      have := congrArg UScalar.val h
      rw [hsub] at this
      have h1 : (1#u32).val = 1 := by scalar_tac
      omega
    · intro h
      apply UScalar.eq_of_val_eq
      rw [hsub]
      have h1 : (1#u32).val = 1 := by scalar_tac
      omega

private theorem is_occupied_spec (node : NodeFacts) (has : Bool) :
    ∃ b, is_occupied node has = ok b ∧
      (b = true ↔ has = true ∨ (node.parent_level ≠ none ∧ node.right ≠ none) ∨
        (node.parent_level = none ∧ node.right = none ∧ node.level.val = 0)) := by
  unfold is_occupied
  cases hp : node.parent_level with
  | none =>
    cases hr : node.right with
    | none =>
      cases has with
      | true => exact ⟨true, by simp, by simp⟩
      | false =>
        refine ⟨decide (node.level = 0#u32), by simp, ?_⟩
        have hz : node.level = 0#u32 ↔ node.level.val = 0 := by
          constructor
          · intro h; rw [h]; scalar_tac
          · intro h; exact UScalar.eq_of_val_eq (by rw [h]; scalar_tac)
        simp [hz]
    | some d => exact ⟨has, by simp, by simp⟩
  | some p =>
    cases hr : node.right with
    | none => exact ⟨has, by simp, by simp⟩
    | some d => exact ⟨true, by simp, by simp⟩

private theorem is_canonical_node_spec (node : NodeFacts) (s : Slice NodeEntry) :
    ∃ b, is_canonical_node node s = ok b ∧ (b = true ↔ NodeCanonical node s.val) := by
  obtain ⟨⟨fit, lst⟩, hscan, hfit, hlast⟩ :=
    spec_imp_exists (scan_entries_loop_spec node.level s node.low 0#usize (by scalar_tac))
  simp only [show (0#usize).val = 0 by scalar_tac, List.drop_zero] at hfit hlast
  obtain ⟨bb, hbb, hbbiff⟩ := is_below_spec lst node.high
  obtain ⟨br, hbr, hbriff⟩ := is_child_allowed_spec node.level node.right
  obtain ⟨bs, hbs, hbsiff⟩ := is_placed_spec node
  have hempty : core.slice.Slice.is_empty s = ok (decide (s.val.length = 0)) := rfl
  obtain ⟨bo, hbo, hboiff⟩ :=
    is_occupied_spec node (decide ¬ (decide (s.val.length = 0) = true))
  unfold is_canonical_node scan_entries NodeCanonical
  simp only [hscan, bind_ok, hbr, hbs, hempty, hbo]
  have hocc : (bo = true ↔ Occupied node s.val) := by
    rw [hboiff]
    unfold Occupied
    have hne : (decide ¬ (decide (s.val.length = 0) = true)) = true ↔ s.val ≠ [] := by
      simp
    rw [hne]
  cases fit with
  | false =>
    refine ⟨false, by simp [hbb], ?_⟩
    simp only [Bool.false_eq_true, false_iff]
    intro h
    exact absurd (hfit.mpr h.1) (by simp)
  | true =>
    have hl := hlast rfl
    have hf := hfit.mp rfl
    subst hl
    cases bb with
    | false =>
      refine ⟨false, by simp [hbb], ?_⟩
      simp only [Bool.false_eq_true, false_iff]
      intro h
      exact absurd (hbbiff.mpr h.2.1) (by simp)
    | true =>
      cases br with
      | false =>
        refine ⟨false, by simp [hbb], ?_⟩
        simp only [Bool.false_eq_true, false_iff]
        intro h
        exact absurd (hbriff.mpr h.2.2.1) (by simp)
      | true =>
        cases bs with
        | false =>
          refine ⟨false, by simp [hbb], ?_⟩
          simp only [Bool.false_eq_true, false_iff]
          intro h
          exact absurd (hbsiff.mpr h.2.2.2.1) (by simp)
        | true =>
          refine ⟨bo, by simp [hbb], ?_⟩
          rw [hocc]
          constructor
          · intro h
            exact ⟨hf, hbbiff.mp rfl, hbriff.mp rfl, hbsiff.mp rfl, h⟩
          · intro h
            exact h.2.2.2.2

/-! ## Node verification -/

/-- Digest binding: `verify_node_digest` always returns, and succeeds exactly when the
    claimed digest equals the recomputed digest of the node's canonical encoding. -/
theorem verify_node_digest_iff (claimed recomputed : hashing.Digest) :
    ∃ r : Bool, verify_node_digest claimed recomputed = ok r ∧
      (r = true ↔ claimed = recomputed) := by
  unfold verify_node_digest
  exact hashing.digest_eq_iff claimed recomputed

/-- `verify_node` always returns, reports a digest mismatch exactly when the claimed and
    recomputed digests differ, and accepts exactly the digest-bound canonical nodes. -/
theorem verify_node_spec (node : NodeFacts) (entries : Slice NodeEntry) :
    ∃ v, verify_node node entries = ok v ∧
      (v = NodeVerdict.Valid ↔
        node.claimed = node.recomputed ∧ NodeCanonical node entries.val) ∧
      (v = NodeVerdict.DigestMismatch ↔ node.claimed ≠ node.recomputed) ∧
      (v = NodeVerdict.NonCanonical ↔
        node.claimed = node.recomputed ∧ ¬ NodeCanonical node entries.val) := by
  obtain ⟨d, hd, hdiff⟩ := verify_node_digest_iff node.claimed node.recomputed
  obtain ⟨c, hc, hciff⟩ := is_canonical_node_spec node entries
  unfold verify_node
  rw [hd]
  simp only [bind_ok]
  cases d with
  | false =>
    have hne : node.claimed ≠ node.recomputed := fun h => Bool.false_ne_true (hdiff.mpr h)
    exact ⟨NodeVerdict.DigestMismatch, by simp, by simp [hne], by simp [hne], by simp [hne]⟩
  | true =>
    have heq : node.claimed = node.recomputed := hdiff.mp rfl
    rw [hc]
    cases c with
    | false =>
      have hn : ¬ NodeCanonical node entries.val := fun h => Bool.false_ne_true (hciff.mpr h)
      exact ⟨NodeVerdict.NonCanonical, by simp, by simp [hn], by simp [heq], by simp [heq, hn]⟩
    | true =>
      have hy : NodeCanonical node entries.val := hciff.mp rfl
      exact ⟨NodeVerdict.Valid, by simp, by simp [heq, hy], by simp [heq], by simp [hy]⟩

private theorem valid_canonical (node : NodeFacts) (entries : Slice NodeEntry)
    (h : verify_node node entries = ok NodeVerdict.Valid) :
    node.claimed = node.recomputed ∧ NodeCanonical node entries.val := by
  obtain ⟨v, hv, hvalid, _, _⟩ := verify_node_spec node entries
  rw [h] at hv
  rw [ok.injEq] at hv
  subst hv
  exact hvalid.mp rfl

private theorem above_trans (prev : Option hashing.Digest) (a b : hashing.Digest)
    (ha : Above prev a) (hab : KeyBefore a b) : Above prev b := by
  cases prev with
  | none => trivial
  | some p => exact key_before_trans p a b ha hab

private theorem entries_fit_above (level : U32) (prev : Option hashing.Digest)
    (entries : List NodeEntry) (h : EntriesFit level prev entries) :
    ∀ e ∈ entries, Above prev e.key := by
  induction entries generalizing prev with
  | nil => simp
  | cons e rest ih =>
    rcases h with ⟨he, hrest⟩
    intro f hf
    rcases List.mem_cons.mp hf with rfl | hf
    · exact he.2.1
    · exact above_trans prev e.key f.key he.2.1 (ih (some e.key) hrest f hf)

private theorem entries_fit_pairwise (level : U32) (prev : Option hashing.Digest)
    (entries : List NodeEntry) (h : EntriesFit level prev entries) :
    entries.Pairwise (fun a b => KeyBefore a.key b.key) := by
  induction entries generalizing prev with
  | nil => simp
  | cons e rest ih =>
    rcases h with ⟨_, hrest⟩
    refine List.pairwise_cons.mpr ⟨?_, ih (some e.key) hrest⟩
    intro f hf
    exact entries_fit_above level (some e.key) rest hrest f hf

private theorem below_of_last (level : U32) (prev high : Option hashing.Digest)
    (rest : List NodeEntry) (h : EntriesFit level prev rest)
    (hb : Below (lastKey prev rest) high) : Below prev high := by
  induction rest generalizing prev with
  | nil => exact hb
  | cons f t ih =>
    rcases h with ⟨hf, ht⟩
    have hbf : Below (some f.key) high := ih (some f.key) ht hb
    cases prev with
    | none => cases high <;> trivial
    | some p =>
      cases high with
      | none => trivial
      | some c => exact key_before_trans p f.key c hf.2.1 hbf

private theorem entries_fit_below (level : U32) (prev high : Option hashing.Digest)
    (entries : List NodeEntry) (h : EntriesFit level prev entries)
    (hb : Below (lastKey prev entries) high) :
    ∀ e ∈ entries, Below (some e.key) high := by
  induction entries generalizing prev with
  | nil => simp
  | cons e rest ih =>
    rcases h with ⟨_, hrest⟩
    intro f hf
    rcases List.mem_cons.mp hf with rfl | hf
    · exact below_of_last level (some f.key) high rest hrest hb
    · exact ih (some e.key) hrest hb f hf

private theorem entries_fit_members (level : U32) (prev : Option hashing.Digest)
    (entries : List NodeEntry) (h : EntriesFit level prev entries) :
    ∀ e ∈ entries, key_level e.key = ok level ∧ ChildAllowed level e.left := by
  induction entries generalizing prev with
  | nil => simp
  | cons e rest ih =>
    rcases h with ⟨he, hrest⟩
    intro f hf
    rcases List.mem_cons.mp hf with rfl | hf
    · exact ⟨he.1, he.2.2⟩
    · exact ih (some e.key) hrest f hf

/-- Strict key ordering and key-range partitioning: a valid node's keys are pairwise
    strictly ascending (hence distinct) and all lie strictly inside the open range its
    parent assigned, and a valid root is assigned no range at all. -/
theorem verify_node_valid_ordered (node : NodeFacts) (entries : Slice NodeEntry)
    (h : verify_node node entries = ok NodeVerdict.Valid) :
    entries.val.Pairwise (fun a b => KeyBefore a.key b.key) ∧
      entries.val.Pairwise (fun a b => a.key ≠ b.key) ∧
      (∀ e ∈ entries.val, Above node.low e.key ∧ Below (some e.key) node.high) ∧
      (node.parent_level = none → node.low = none ∧ node.high = none) := by
  obtain ⟨_, hfit, hbelow, _, hplaced, _⟩ := valid_canonical node entries h
  have hpw := entries_fit_pairwise node.level node.low entries.val hfit
  refine ⟨hpw, hpw.imp (fun hab => key_before_ne _ _ hab), ?_, ?_⟩
  · intro e he
    exact ⟨entries_fit_above node.level node.low entries.val hfit e he,
      entries_fit_below node.level node.low node.high entries.val hfit hbelow e he⟩
  · intro hroot
    simp only [Placed, hroot] at hplaced
    exact hplaced

/-- Level monotonicity: every key of a valid node has exactly the node's level, a non-root
    node sits exactly one level below its parent, and a level-0 node has no children. -/
theorem verify_node_valid_levels (node : NodeFacts) (entries : Slice NodeEntry)
    (h : verify_node node entries = ok NodeVerdict.Valid) :
    (∀ e ∈ entries.val, key_level e.key = ok node.level) ∧
      (∀ p, node.parent_level = some p → p.val = node.level.val + 1) ∧
      (node.level.val = 0 → node.right = none ∧ ∀ e ∈ entries.val, e.left = none) := by
  obtain ⟨_, hfit, _, hright, hstep, _⟩ := valid_canonical node entries h
  have hmem := entries_fit_members node.level node.low entries.val hfit
  refine ⟨fun e he => (hmem e he).1, ?_, ?_⟩
  · intro p hp
    simp only [Placed, hp] at hstep
    exact hstep
  · intro h0
    refine ⟨?_, ?_⟩
    · cases hr : node.right with
      | none => rfl
      | some d =>
        rw [hr] at hright
        simp only [ChildAllowed] at hright
        omega
    · intro e he
      have hc := (hmem e he).2
      cases hl : e.left with
      | none => rfl
      | some d =>
        rw [hl] at hc
        simp only [ChildAllowed] at hc
        omega

/-- Canonical height: a valid root without entries is the empty map — a level-0 node with
    no child, never a taller chain of empty nodes. -/
theorem verify_node_valid_empty_root (node : NodeFacts) (entries : Slice NodeEntry)
    (h : verify_node node entries = ok NodeVerdict.Valid)
    (hroot : node.parent_level = none) (hempty : entries.val = []) :
    node.level.val = 0 ∧ node.right = none := by
  obtain ⟨_, _, _, _, _, hocc⟩ := valid_canonical node entries h
  rcases hocc with hne | ⟨hp, _⟩ | ⟨_, hr, hl⟩
  · exact absurd hempty hne
  · exact absurd hroot hp
  · exact ⟨hl, hr⟩

/-! ## Point lookups -/

/-- Where a lookup goes when the key falls into the gap before `child`. -/
def childStep : Option hashing.Digest → Lookup
  | none => Lookup.Absent
  | some root => Lookup.Descend root

/-- The decision `locate_key` makes, stated over the node's list of entries: stop at the
    first entry not below the key. -/
def lookupSpec (key : hashing.Digest) (right : Option hashing.Digest) :
    List NodeEntry → Lookup
  | [] => childStep right
  | e :: rest =>
    if KeyBefore e.key key then lookupSpec key right rest
    else if e.key = key then Lookup.Found e.value
    else childStep e.left

private theorem child_step_eq (child : Option hashing.Digest) :
    child_step child = ok (childStep child) := by
  cases child <;> rfl

private theorem entry_step_eq (key : hashing.Digest) (e : NodeEntry) :
    entry_step key e =
      ok (if e.key = key then Lookup.Found e.value else childStep e.left) := by
  unfold entry_step
  rw [digest_eq_ok]
  by_cases h : e.key = key
  · simp [h]
  · simp [h, child_step_eq]

private theorem locate_key_loop_spec (key : hashing.Digest) (s : Slice NodeEntry)
    (right : Option hashing.Digest) (idx0 : Usize) (hidx : idx0.val ≤ s.val.length) :
    locate_key_loop key s (childStep right) true idx0 ⦃ r =>
      r = lookupSpec key right (s.val.drop idx0.val) ⦄ := by
  unfold locate_key_loop
  apply loop.spec_decr_nat
    (fun (x : Lookup × Bool × Usize) => s.val.length - x.2.2.val)
    (fun (x : Lookup × Bool × Usize) =>
      x.2.2.val ≤ s.val.length ∧
      (x.2.1 = true → x.1 = childStep right ∧
        lookupSpec key right (s.val.drop x.2.2.val) =
          lookupSpec key right (s.val.drop idx0.val)) ∧
      (x.2.1 = false → x.1 = lookupSpec key right (s.val.drop idx0.val)))
  · rintro ⟨out, searching, i⟩ ⟨hi, htrue, hfalse⟩
    simp only at hi htrue hfalse ⊢
    unfold locate_key_loop.body
    by_cases hlt : i < Slice.len s
    · have hlt' : i.val < s.val.length := by scalar_tac
      have himax : i.val < Usize.max := by scalar_tac
      cases searching with
      | true =>
        obtain ⟨hout, hspec⟩ := htrue rfl
        have hdrop : s.val.drop i.val = (s.val[i.val]'hlt') :: s.val.drop (i.val + 1) :=
          List.drop_eq_getElem_cons hlt'
        have hsat := usize_saturating_add_one_val i himax
        rw [hdrop] at hspec
        simp only [lookupSpec] at hspec
        by_cases hb : KeyBefore (s.val[i.val]'hlt').key key
        · simp only [hlt, ↓reduceIte, index_entry s i hlt', bind_ok, key_before_eq, hb,
            decide_true, lift, WP.spec_ok, hsat]
          simp only [hb, ↓reduceIte] at hspec
          refine ⟨⟨by omega, fun _ => ⟨hout, hspec⟩, fun h => absurd h (by simp)⟩, by omega⟩
        · simp only [hlt, ↓reduceIte, index_entry s i hlt', bind_ok, key_before_eq, hb,
            decide_false, Bool.false_eq_true, entry_step_eq, lift, WP.spec_ok, hsat]
          simp only [hb, ↓reduceIte] at hspec
          refine ⟨⟨by omega, fun h => absurd h (by simp), fun _ => hspec⟩, by omega⟩
      | false =>
        simp only [hlt, ↓reduceIte, Bool.false_eq_true, WP.spec_ok]
        exact hfalse rfl
    · have heq : i.val = s.val.length := by scalar_tac
      simp only [hlt, ↓reduceIte, WP.spec_ok]
      cases searching with
      | true =>
        obtain ⟨hout, hspec⟩ := htrue rfl
        rw [heq, List.drop_length] at hspec
        simp only [lookupSpec] at hspec
        rw [hout, hspec]
      | false => exact hfalse rfl
  · exact ⟨hidx, fun _ => ⟨rfl, rfl⟩, fun h => absurd h (by simp)⟩

/-- `locate_key` always returns, and returns exactly `lookupSpec`: the first entry not
    below the key decides between a hit and the subtree just before it; past the last
    entry the lookup goes to the right subtree. -/
theorem locate_key_spec (key : hashing.Digest) (entries : Slice NodeEntry)
    (right : Option hashing.Digest) :
    locate_key key entries right = ok (lookupSpec key right entries.val) := by
  unfold locate_key
  rw [child_step_eq]
  simp only [bind_ok]
  obtain ⟨r, hr, hspec⟩ :=
    spec_imp_exists (locate_key_loop_spec key entries right 0#usize (by scalar_tac))
  rw [hr, hspec]
  simp [show (0#usize).val = 0 by scalar_tac]

private theorem lookup_spec_found_mem (key : hashing.Digest) (right : Option hashing.Digest)
    (entries : List NodeEntry) (v : hashing.Digest)
    (h : lookupSpec key right entries = Lookup.Found v) :
    ∃ e ∈ entries, e.key = key ∧ e.value = v := by
  induction entries with
  | nil =>
    cases right <;> simp [lookupSpec, childStep] at h
  | cons e rest ih =>
    simp only [lookupSpec] at h
    by_cases hb : KeyBefore e.key key
    · simp only [hb, ↓reduceIte] at h
      obtain ⟨f, hf, hfk, hfv⟩ := ih h
      exact ⟨f, List.mem_cons_of_mem e hf, hfk, hfv⟩
    · simp only [hb, ↓reduceIte] at h
      by_cases hk : e.key = key
      · simp only [hk, ↓reduceIte, Lookup.Found.injEq] at h
        exact ⟨e, List.mem_cons_self, hk, h⟩
      · simp only [hk, ↓reduceIte] at h
        cases hl : e.left <;> simp [hl, childStep] at h

private theorem lookup_spec_found_complete (key : hashing.Digest)
    (right : Option hashing.Digest) (entries : List NodeEntry)
    (hsorted : entries.Pairwise (fun a b => KeyBefore a.key b.key))
    (e : NodeEntry) (he : e ∈ entries) (hk : e.key = key) :
    lookupSpec key right entries = Lookup.Found e.value := by
  induction entries with
  | nil => simp at he
  | cons f rest ih =>
    rcases List.pairwise_cons.mp hsorted with ⟨hf, hrest⟩
    simp only [lookupSpec]
    rcases List.mem_cons.mp he with rfl | he'
    · simp [hk, key_before_irrefl]
    · have hb : KeyBefore f.key key := by rw [← hk]; exact hf e he'
      simp only [hb, ↓reduceIte]
      exact ih hrest he'

/-- Inclusion soundness: a hit names an entry of the node holding exactly that key, and
    returns the value bound to it. -/
theorem locate_key_found_mem (key : hashing.Digest) (entries : Slice NodeEntry)
    (right : Option hashing.Digest) (v : hashing.Digest)
    (h : locate_key key entries right = ok (Lookup.Found v)) :
    ∃ e ∈ entries.val, e.key = key ∧ e.value = v := by
  rw [locate_key_spec] at h
  rw [ok.injEq] at h
  exact lookup_spec_found_mem key right entries.val v h

/-- Inclusion completeness: in a node with strictly ascending keys, looking up a key the
    node holds returns that entry's value. -/
theorem locate_key_found_complete (key : hashing.Digest) (entries : Slice NodeEntry)
    (right : Option hashing.Digest)
    (hsorted : entries.val.Pairwise (fun a b => KeyBefore a.key b.key))
    (e : NodeEntry) (he : e ∈ entries.val) (hk : e.key = key) :
    locate_key key entries right = ok (Lookup.Found e.value) := by
  rw [locate_key_spec, lookup_spec_found_complete key right entries.val hsorted e he hk]

/-- Non-inclusion soundness: in a node with strictly ascending keys, a lookup that does
    not hit (it descends or reports absence) proves the node holds no entry for the key. -/
theorem locate_key_miss_sound (key : hashing.Digest) (entries : Slice NodeEntry)
    (right : Option hashing.Digest)
    (hsorted : entries.val.Pairwise (fun a b => KeyBefore a.key b.key))
    (r : Lookup) (h : locate_key key entries right = ok r)
    (hmiss : ∀ v, r ≠ Lookup.Found v) :
    ∀ e ∈ entries.val, e.key ≠ key := by
  intro e he hk
  rw [locate_key_found_complete key entries right hsorted e he hk] at h
  rw [ok.injEq] at h
  subst h
  exact hmiss e.value rfl

/-! ## Subtree diffs -/

/-- `decide_subtree_diff` always returns and classifies the pair of subtrees exactly. -/
theorem decide_subtree_diff_spec (older newer : Option hashing.Digest) :
    ∃ d, decide_subtree_diff older newer = ok d ∧
      (d = SubtreeDiff.Same ↔ older = newer) ∧
      (d = SubtreeDiff.Changed ↔ ∃ a b, older = some a ∧ newer = some b ∧ a ≠ b) ∧
      (d = SubtreeDiff.Added ↔ older = none ∧ newer ≠ none) ∧
      (d = SubtreeDiff.Removed ↔ older ≠ none ∧ newer = none) := by
  cases older with
  | none =>
    cases newer with
    | none => exact ⟨SubtreeDiff.Same, rfl, by simp, by simp, by simp, by simp⟩
    | some b => exact ⟨SubtreeDiff.Added, rfl, by simp, by simp, by simp, by simp⟩
  | some a =>
    cases newer with
    | none => exact ⟨SubtreeDiff.Removed, rfl, by simp, by simp, by simp, by simp⟩
    | some b =>
      have hd : decide_subtree_diff (some a) (some b) =
          ok (if a = b then SubtreeDiff.Same else SubtreeDiff.Changed) := by
        simp only [decide_subtree_diff, digest_eq_ok, bind_ok]
        by_cases hab : a = b <;> simp [hab]
      rw [hd]
      by_cases hab : a = b
      · exact ⟨SubtreeDiff.Same, by simp [hab], by simp [hab], by simp [hab], by simp,
          by simp⟩
      · exact ⟨SubtreeDiff.Changed, by simp [hab], by simp [hab], by simp [hab], by simp,
          by simp⟩

/-- Diff-skip soundness: a diff skips a pair of subtrees (no descent) exactly when both
    are absent or their root digests are equal; any digest difference forces descent or
    a whole-subtree addition or removal. -/
theorem decide_subtree_diff_skip_iff (older newer : Option hashing.Digest) :
    decide_subtree_diff older newer = ok SubtreeDiff.Same ↔ older = newer := by
  obtain ⟨d, hd, hsame, _⟩ := decide_subtree_diff_spec older newer
  rw [hd]
  constructor
  · intro h
    rw [ok.injEq] at h
    subst h
    exact hsame.mp rfl
  · intro h
    rw [hsame.mpr h]

end mneme_kernel.merkle_map

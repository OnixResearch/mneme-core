//! Arena-backed compact provenance and epistemic semiring storage.
//!
//! Replaces per-row heap-allocated `Vec<Derivation>`, `Vec<Premise>`, and
//! `BTreeSet`s with flat integer slabs (`CompactSupport`, `CompactPremise`),
//! interned vault sets, and interned valid-time intervals. Full public
//! [`crate::Derivation`] and [`crate::Premise`] values are materialized lazily
//! only for returned query rows, explanations, or lineage queries.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

use crate::interner::{Interner, PredId, RecordIdIdx, RuleIdx, SourceKeyId, ValueId, VaultId};

/// Packed `u8` representation of [`crate::EpistemicStatus`].
#[inline]
pub const fn epistemic_to_u8(status: crate::EpistemicStatus) -> u8 {
    match status {
        crate::EpistemicStatus::Rejected => 0,
        crate::EpistemicStatus::Proposed => 1,
        crate::EpistemicStatus::Accepted => 2,
    }
}

/// Decode a packed `u8` into [`crate::EpistemicStatus`].
#[inline]
pub const fn epistemic_from_u8(code: u8) -> crate::EpistemicStatus {
    match code {
        1 => crate::EpistemicStatus::Proposed,
        2 => crate::EpistemicStatus::Accepted,
        _ => crate::EpistemicStatus::Rejected,
    }
}

/// Dense identifier for one [`CompactSupport`] inside [`ProvenanceArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SupportId(pub u32);

/// Sentinel for "no support".
pub const NO_SUPPORT: u32 = u32::MAX;

/// Sentinel for "no canonical record".
pub const NO_RECORD: u32 = u32::MAX;

/// Default vault-set handle representing `{"primary"}`.
pub const PRIMARY_VAULT_SET_ID: u16 = 0;

/// Default validity handle representing [`crate::FactValidity::always()`].
pub const ALWAYS_VALIDITY_ID: u32 = 0;

/// Premise flag bits.
pub const PREMISE_FLAG_ABSENT: u8 = 1 << 0;
pub const PREMISE_FLAG_CANONICAL_LEAF: u8 = 1 << 1;
pub const PREMISE_FLAG_HAS_EXTRA: u8 = 1 << 2;

/// Support flag bits.
pub const SUPPORT_FLAG_TRUNCATED: u8 = 1 << 0;
pub const SUPPORT_FLAG_HAS_EXTRA: u8 = 1 << 1;

/// Whether a premise names a fact that held or, for a negated literal, a fact
/// that was absent when the support was derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PremisePresence {
    /// The premise fact held.
    Present,
    /// The premise is a negated literal whose fact was absent.
    Absent,
}

/// Whether a support recorded every premise or was cut short by a provenance limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportCompleteness {
    /// Every premise was recorded.
    Complete,
    /// A provenance limit truncated the premise list.
    Truncated,
}

impl SupportCompleteness {
    /// The completeness recorded by an evaluator's `truncated` flag.
    pub(crate) const fn of_truncation(truncated: bool) -> Self {
        if truncated {
            SupportCompleteness::Truncated
        } else {
            SupportCompleteness::Complete
        }
    }
}

/// One 8-byte compact premise entry stored in [`ProvenanceArena::premises`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactPremise {
    /// Predicate id in [`Interner`] (for canonical leaves: record kind symbol).
    pub pred_id: u16,
    /// Packed [`crate::EpistemicStatus`].
    pub epistemic: u8,
    /// Bitmask of `PREMISE_FLAG_*`.
    pub flags: u8,
    /// Interpretation depends on `flags`:
    /// - `PREMISE_FLAG_HAS_EXTRA`: index into `ProvenanceArena::premise_extras`.
    /// - `PREMISE_FLAG_CANONICAL_LEAF` (no extra): `RecordIdIdx`.
    /// - Otherwise (positive materialized premise): `RowId` inside `pred_id`.
    pub target: u32,
}

impl CompactPremise {
    #[inline]
    pub const fn positive_row(
        pred_id: PredId,
        row_id: u32,
        epistemic: crate::EpistemicStatus,
    ) -> Self {
        Self {
            pred_id: pred_id.0,
            epistemic: epistemic_to_u8(epistemic),
            flags: 0,
            target: row_id,
        }
    }

    #[inline]
    pub const fn canonical_leaf(
        kind_pred_id: PredId,
        record_idx: RecordIdIdx,
        epistemic: crate::EpistemicStatus,
    ) -> Self {
        Self {
            pred_id: kind_pred_id.0,
            epistemic: epistemic_to_u8(epistemic),
            flags: PREMISE_FLAG_CANONICAL_LEAF,
            target: record_idx.0,
        }
    }

    #[inline]
    pub const fn extra(
        pred_id: PredId,
        extra_idx: u32,
        epistemic: crate::EpistemicStatus,
        presence: PremisePresence,
        origin: crate::NodeOrigin,
    ) -> Self {
        let mut flags = PREMISE_FLAG_HAS_EXTRA;
        if matches!(presence, PremisePresence::Absent) {
            flags |= PREMISE_FLAG_ABSENT;
        }
        if matches!(origin, crate::NodeOrigin::Canonical) {
            flags |= PREMISE_FLAG_CANONICAL_LEAF;
        }
        Self {
            pred_id: pred_id.0,
            epistemic: epistemic_to_u8(epistemic),
            flags,
            target: extra_idx,
        }
    }

    #[inline]
    pub const fn is_absent(self) -> bool {
        (self.flags & PREMISE_FLAG_ABSENT) != 0
    }

    #[inline]
    pub const fn is_canonical_leaf(self) -> bool {
        (self.flags & PREMISE_FLAG_CANONICAL_LEAF) != 0
    }

    #[inline]
    pub const fn has_extra(self) -> bool {
        (self.flags & PREMISE_FLAG_HAS_EXTRA) != 0
    }

    #[inline]
    pub const fn epistemic_status(self) -> crate::EpistemicStatus {
        epistemic_from_u8(self.epistemic)
    }
}

/// Overflow metadata for premises that carry non-default fields (negated
/// premises, source availability, federated vaults, local sources, or
/// mixed-arity term vectors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PremiseExtra {
    pub terms: Vec<ValueId>,
    pub canonical: Option<RecordIdIdx>,
    pub canonical_roots: Vec<RecordIdIdx>,
    pub sources: Vec<SourceKeyId>,
    pub source_availability: Option<String>,
    pub vault: Option<VaultId>,
    pub vault_set_id: u16,
    pub absent: bool,
    pub coverage: Option<String>,
    /// Optional referenced materialized row ID when positive with non-default vaults/sources.
    pub positive_row: Option<u32>,
}

/// One 16-byte compact support entry stored in [`ProvenanceArena::supports`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactSupport {
    pub rule_idx: u16,
    pub epistemic: u8,
    pub flags: u8,
    pub vault_set_id: u16,
    pub premise_len: u16,
    pub premise_start: u32,
    /// `0` means default (empty sources, always-valid, build's served revision & bundle version).
    /// Non-zero `k` indexes `ProvenanceArena::support_extras[k - 1]`.
    pub extras_id: u32,
}

impl CompactSupport {
    #[inline]
    pub const fn is_truncated(self) -> bool {
        (self.flags & SUPPORT_FLAG_TRUNCATED) != 0
    }

    #[inline]
    pub const fn epistemic_status(self) -> crate::EpistemicStatus {
        epistemic_from_u8(self.epistemic)
    }
}

/// Overflow metadata for a [`CompactSupport`] with non-default sources,
/// temporal parameters, revision, or rule version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportExtras {
    pub sources: Vec<SourceKeyId>,
    pub temporal_parameters: Vec<String>,
    pub revision: Option<mneme_core::WorkspaceRevisionId>,
    pub rule_version: Option<String>,
}

/// Sparse per-row metadata allocated only for canonical rows or rows with
/// non-default validity, non-primary vaults, or row-local sources/roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowExtras {
    pub canonical: Option<RecordIdIdx>,
    pub validity_id: u32,
    pub vault_set_id: u16,
    pub local_sources: Vec<SourceKeyId>,
    pub local_roots: Vec<RecordIdIdx>,
}

impl Default for RowExtras {
    fn default() -> Self {
        Self {
            canonical: None,
            validity_id: ALWAYS_VALIDITY_ID,
            vault_set_id: PRIMARY_VAULT_SET_ID,
            local_sources: Vec::new(),
            local_roots: Vec::new(),
        }
    }
}

/// Arena storing all compact supports, premises, vault sets, and validities
/// for one [`crate::relation::ColumnarDatabase`].
#[derive(Clone, Debug)]
pub struct ProvenanceArena {
    pub supports: Vec<CompactSupport>,
    pub premises: Vec<CompactPremise>,
    pub premise_extras: Vec<PremiseExtra>,
    pub support_extras: Vec<SupportExtras>,
    /// Vault-set interning table. Index `0` is always `[VaultId(0)]` (`{"primary"}`).
    pub vault_sets: Vec<Vec<VaultId>>,
    vault_set_lookup: std::collections::HashMap<Vec<VaultId>, u16>,
    /// Valid-time interning table. Index `0` is always `FactValidity::always()`.
    pub validities: Vec<crate::FactValidity>,
    /// Build-wide defaults used when reconstructing [`crate::Derivation`].
    pub default_revision: mneme_core::WorkspaceRevisionId,
    pub default_scope: mneme_core::ScopeId,
    pub default_rule_version: String,
}

impl ProvenanceArena {
    /// Create a new provenance arena with build-wide revision/scope/version defaults.
    pub fn new(
        default_revision: mneme_core::WorkspaceRevisionId,
        default_scope: mneme_core::ScopeId,
        default_rule_version: String,
    ) -> Self {
        let primary_set = vec![Interner::PRIMARY_VAULT_ID];
        let mut vault_set_lookup = std::collections::HashMap::with_capacity(4);
        vault_set_lookup.insert(primary_set.clone(), PRIMARY_VAULT_SET_ID);
        Self {
            supports: Vec::new(),
            premises: Vec::new(),
            premise_extras: Vec::new(),
            support_extras: Vec::new(),
            vault_sets: vec![primary_set],
            vault_set_lookup,
            validities: vec![crate::FactValidity::always()],
            default_revision,
            default_scope,
            default_rule_version,
        }
    }

    /// Rebuild internal lookup maps after deserializing raw arena vectors.
    pub fn rebuild_lookups(&mut self) {
        self.vault_set_lookup.clear();
        self.vault_set_lookup.reserve(self.vault_sets.len());
        for (idx, set) in self.vault_sets.iter().enumerate() {
            if let Ok(id) = u16::try_from(idx) {
                self.vault_set_lookup.insert(set.clone(), id);
            }
        }
    }

    /// Intern a sorted, deduplicated vault set, returning its compact `u16` ID.
    pub fn intern_vault_set(&mut self, mut vaults: Vec<VaultId>) -> u16 {
        vaults.sort_unstable();
        vaults.dedup();
        if vaults.len() == 1 && vaults.first().copied() == Some(Interner::PRIMARY_VAULT_ID) {
            return PRIMARY_VAULT_SET_ID;
        }
        if let Some(&id) = self.vault_set_lookup.get(&vaults) {
            return id;
        }
        let Ok(id) = u16::try_from(self.vault_sets.len()) else {
            return PRIMARY_VAULT_SET_ID;
        };
        self.vault_sets.push(vaults.clone());
        self.vault_set_lookup.insert(vaults, id);
        id
    }

    /// Union two interned vault sets, returning the resulting vault-set ID.
    #[inline]
    pub fn union_vault_sets(&mut self, left: u16, right: u16) -> u16 {
        if left == right {
            return left;
        }
        let mut merged = self
            .vault_sets
            .get(usize::from(left))
            .cloned()
            .unwrap_or_default();
        if let Some(other) = self.vault_sets.get(usize::from(right)) {
            merged.extend_from_slice(other);
        }
        self.intern_vault_set(merged)
    }

    /// Borrow the vault IDs for `vault_set_id`.
    #[inline]
    pub fn get_vault_set(&self, vault_set_id: u16) -> &[VaultId] {
        self.vault_sets
            .get(usize::from(vault_set_id))
            .map_or(&[], Vec::as_slice)
    }

    /// Decode a vault-set handle into a `BTreeSet<String>`.
    pub fn decode_vault_set(
        &self,
        vault_set_id: u16,
        interner: &Interner,
    ) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for &vid in self.get_vault_set(vault_set_id) {
            if let Some(name) = interner.get_vault(vid) {
                out.insert(name.to_owned());
            }
        }
        out
    }

    /// Intern a [`crate::FactValidity`], returning `ALWAYS_VALIDITY_ID` for always-valid.
    pub fn intern_validity(&mut self, validity: crate::FactValidity) -> u32 {
        if validity == crate::FactValidity::always() {
            return ALWAYS_VALIDITY_ID;
        }
        // Linear scan only if small; for larger sets, append.
        if let Some(pos) = self
            .validities
            .iter()
            .position(|existing| existing == &validity)
            && let Ok(id) = u32::try_from(pos)
        {
            return id;
        }
        let Ok(id) = u32::try_from(self.validities.len()) else {
            return ALWAYS_VALIDITY_ID;
        };
        self.validities.push(validity);
        id
    }

    /// Borrow the [`crate::FactValidity`] for `validity_id`.
    #[inline]
    pub fn get_validity(&self, validity_id: u32) -> &crate::FactValidity {
        self.validities
            .get(validity_id as usize)
            .unwrap_or(&self.validities[0])
    }

    /// Push a [`PremiseExtra`] and return its dense index.
    pub fn push_premise_extra(&mut self, extra: PremiseExtra) -> Option<u32> {
        let idx = u32::try_from(self.premise_extras.len()).ok()?;
        self.premise_extras.push(extra);
        Some(idx)
    }

    /// Push a [`SupportExtras`] and return its 1-based `extras_id`.
    pub fn push_support_extras(&mut self, extras: SupportExtras) -> Option<u32> {
        let idx = u32::try_from(self.support_extras.len()).ok()?;
        let id = idx.checked_add(1)?;
        self.support_extras.push(extras);
        Some(id)
    }

    /// Borrow the [`SupportExtras`] for a 1-based `extras_id`.
    #[inline]
    pub fn get_support_extras(&self, extras_id: u32) -> Option<&SupportExtras> {
        let idx = extras_id.checked_sub(1)?;
        self.support_extras.get(idx as usize)
    }

    /// Append a [`CompactSupport`] together with its premises, returning its [`SupportId`].
    pub fn push_support(
        &mut self,
        rule_idx: RuleIdx,
        epistemic: crate::EpistemicStatus,
        vault_set_id: u16,
        completeness: SupportCompleteness,
        premises: &[CompactPremise],
        extras_id: u32,
    ) -> Option<SupportId> {
        let premise_start = u32::try_from(self.premises.len()).ok()?;
        let premise_len = u16::try_from(premises.len()).ok()?;
        let support_idx = u32::try_from(self.supports.len()).ok()?;
        if support_idx == NO_SUPPORT {
            return None;
        }
        self.premises.extend_from_slice(premises);
        let mut flags = 0_u8;
        if matches!(completeness, SupportCompleteness::Truncated) {
            flags |= SUPPORT_FLAG_TRUNCATED;
        }
        if extras_id != 0 {
            flags |= SUPPORT_FLAG_HAS_EXTRA;
        }
        self.supports.push(CompactSupport {
            rule_idx: rule_idx.0,
            epistemic: epistemic_to_u8(epistemic),
            flags,
            vault_set_id,
            premise_len,
            premise_start,
            extras_id,
        });
        Some(SupportId(support_idx))
    }

    /// Borrow the [`CompactPremise`] slice of `support`.
    #[inline]
    pub fn support_premises(&self, support: CompactSupport) -> &[CompactPremise] {
        let start = support.premise_start as usize;
        let end = start.saturating_add(usize::from(support.premise_len));
        self.premises.get(start..end).unwrap_or(&[])
    }

    /// Check whether two compact supports represent the exact same proof
    /// (matching `engine::same_proof`: same rule, same vaults, same premise identities).
    pub fn same_proof(
        &self,
        left_id: SupportId,
        right_rule_idx: RuleIdx,
        right_vault_set_id: u16,
        right_premises: &[CompactPremise],
        interner: &Interner,
    ) -> bool {
        let Some(&left) = self.supports.get(left_id.0 as usize) else {
            return false;
        };
        if left.rule_idx != right_rule_idx.0 || left.vault_set_id != right_vault_set_id {
            return false;
        }
        let left_premises = self.support_premises(left);
        if left_premises.len() != right_premises.len() {
            return false;
        }
        left_premises
            .iter()
            .zip(right_premises)
            .all(|(&lp, &rp)| self.same_premise_identity(lp, rp, interner))
    }

    fn same_premise_identity(
        &self,
        left: CompactPremise,
        right: CompactPremise,
        interner: &Interner,
    ) -> bool {
        if left.pred_id != right.pred_id || left.is_absent() != right.is_absent() {
            return false;
        }
        if !left.has_extra() && !right.has_extra() {
            return left.is_canonical_leaf() == right.is_canonical_leaf()
                && left.target == right.target;
        }
        // Slow path when either premise has extra metadata.
        let left_extra = left
            .has_extra()
            .then(|| self.premise_extras.get(left.target as usize))
            .flatten();
        let right_extra = right
            .has_extra()
            .then(|| self.premise_extras.get(right.target as usize))
            .flatten();
        match (left_extra, right_extra) {
            (Some(le), Some(re)) => {
                le.terms == re.terms
                    && le.canonical == re.canonical
                    && le.vault == re.vault
                    && le.vault_set_id == re.vault_set_id
                    && le.absent == re.absent
            }
            (Some(le), None) => {
                if right.is_canonical_leaf() {
                    le.terms.is_empty()
                        && le.canonical == Some(RecordIdIdx(right.target))
                        && le.vault == Some(Interner::PRIMARY_VAULT_ID)
                        && le.vault_set_id == PRIMARY_VAULT_SET_ID
                } else {
                    let _ = interner;
                    le.positive_row == Some(right.target)
                        && le.canonical.is_none()
                        && le.vault == Some(Interner::PRIMARY_VAULT_ID)
                        && le.vault_set_id == PRIMARY_VAULT_SET_ID
                }
            }
            (None, Some(re)) => {
                if left.is_canonical_leaf() {
                    re.terms.is_empty()
                        && re.canonical == Some(RecordIdIdx(left.target))
                        && re.vault == Some(Interner::PRIMARY_VAULT_ID)
                        && re.vault_set_id == PRIMARY_VAULT_SET_ID
                } else {
                    re.positive_row == Some(left.target)
                        && re.canonical.is_none()
                        && re.vault == Some(Interner::PRIMARY_VAULT_ID)
                        && re.vault_set_id == PRIMARY_VAULT_SET_ID
                }
            }
            (None, None) => false,
        }
    }

    /// Update an existing support in place when the same proof is re-derived
    /// (for instance when a premise upgraded from `Proposed` to `Accepted`).
    pub fn merge_same_proof(
        &mut self,
        existing_id: SupportId,
        incoming_premises: &[CompactPremise],
        incoming_epistemic: crate::EpistemicStatus,
        incoming_completeness: SupportCompleteness,
    ) {
        let Some(support) = self.supports.get_mut(existing_id.0 as usize) else {
            return;
        };
        let start = support.premise_start as usize;
        let len = usize::from(support.premise_len);
        let mut combined_epistemic = crate::EpistemicStatus::ONE;
        for (i, incoming_prem) in incoming_premises.iter().enumerate().take(len) {
            if let Some(slot) = self.premises.get_mut(start.saturating_add(i)) {
                let merged = slot
                    .epistemic_status()
                    .union(incoming_prem.epistemic_status());
                slot.epistemic = epistemic_to_u8(merged);
                combined_epistemic = combined_epistemic.join(merged);
            }
        }
        let final_epistemic = if len == 0 {
            support.epistemic_status().union(incoming_epistemic)
        } else {
            combined_epistemic
        };
        support.epistemic = epistemic_to_u8(final_epistemic);
        if matches!(incoming_completeness, SupportCompleteness::Truncated) {
            support.flags |= SUPPORT_FLAG_TRUNCATED;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_sizes_stay_tiny() {
        assert_eq!(std::mem::size_of::<CompactPremise>(), 8);
        assert_eq!(std::mem::size_of::<CompactSupport>(), 16);
    }

    #[test]
    fn arena_interns_supports_and_vault_sets() {
        let rev = mneme_core::WorkspaceRevisionId::from_bytes([1_u8; 16]);
        let Ok(scope) = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "test") else {
            return;
        };
        let mut arena = ProvenanceArena::new(rev, scope, "1".to_owned());
        let p0 = CompactPremise::positive_row(PredId(0), 7, crate::EpistemicStatus::Accepted);
        let p1 = CompactPremise::positive_row(PredId(1), 42, crate::EpistemicStatus::Proposed);
        let sid = arena.push_support(
            RuleIdx(1),
            crate::EpistemicStatus::Proposed,
            PRIMARY_VAULT_SET_ID,
            crate::provenance_arena::SupportCompleteness::Complete,
            &[p0, p1],
            0,
        );
        assert_eq!(sid, Some(SupportId(0)));
        let s = arena.supports[0];
        assert_eq!(arena.support_premises(s), &[p0, p1]);
        assert_eq!(s.epistemic_status(), crate::EpistemicStatus::Proposed);

        let vset = arena.intern_vault_set(vec![VaultId(1), VaultId(0), VaultId(1)]);
        assert_ne!(vset, PRIMARY_VAULT_SET_ID);
        assert_eq!(arena.get_vault_set(vset), &[VaultId(0), VaultId(1)]);
    }
}

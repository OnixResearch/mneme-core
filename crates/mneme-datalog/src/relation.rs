//! Compact columnar and CSR relation storage over dense `ValueId(u32)` tuples.
//!
//! Hot arities `1..=4` are stored as packed `Vec<[ValueId; K]>` with parallel
//! 1-byte epistemic and flag side-columns, an open-addressed `u32` membership
//! hash index, O(1) projected CSR adjacency indices for binary/filtered-ternary
//! joins, and flat sorted columnar tries for Worst-Case Optimal Free Join.
// Octet structural exception: domain-qualified names and macro-only imports are intentional
#![allow(unknown_lints, usize_in_public_api)] // arities, row positions and trie depths index in-memory slices

use crate::interner::{Interner, PredId, RecordIdIdx, ValueId};
use crate::provenance_arena::{
    ALWAYS_VALIDITY_ID, CompactPremise, CompactSupport, NO_SUPPORT, PRIMARY_VAULT_SET_ID,
    ProvenanceArena, RowExtras, SupportId, epistemic_from_u8, epistemic_to_u8,
};

const EMPTY_BUCKET: u32 = u32::MAX;
const HASH_MUL: u64 = 0x517c_c1b7_2722_0a95;

/// Dense 32-bit row index inside one [`ArityPartition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowId(pub u32);

/// Row flag bits stored in [`ArityPartition::flags`].
pub const ROW_FLAG_ACTIVE: u8 = 1 << 0;
pub const ROW_FLAG_CANONICAL: u8 = 1 << 1;
pub const ROW_FLAG_TRUNCATED: u8 = 1 << 2;
pub const ROW_FLAG_HAS_EXTRAS: u8 = 1 << 3;

/// Packed columnar tuple storage specialized for hot arities `0..=4`.
#[derive(Clone, Debug)]
pub enum TupleStorage {
    Arity0 { count: u32 },
    Arity1(Vec<[ValueId; 1]>),
    Arity2(Vec<[ValueId; 2]>),
    Arity3(Vec<[ValueId; 3]>),
    Arity4(Vec<[ValueId; 4]>),
    Generic { arity: usize, data: Vec<ValueId> },
}

impl TupleStorage {
    /// Create empty storage for tuples of `arity`.
    pub fn with_arity(arity: usize) -> Self {
        match arity {
            0 => TupleStorage::Arity0 { count: 0 },
            1 => TupleStorage::Arity1(Vec::new()),
            2 => TupleStorage::Arity2(Vec::new()),
            3 => TupleStorage::Arity3(Vec::new()),
            4 => TupleStorage::Arity4(Vec::new()),
            _ => TupleStorage::Generic {
                arity,
                data: Vec::new(),
            },
        }
    }

    #[inline]
    pub const fn arity(&self) -> usize {
        match self {
            TupleStorage::Arity0 { .. } => 0,
            TupleStorage::Arity1(_) => 1,
            TupleStorage::Arity2(_) => 2,
            TupleStorage::Arity3(_) => 3,
            TupleStorage::Arity4(_) => 4,
            TupleStorage::Generic { arity, .. } => *arity,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            TupleStorage::Arity0 { count } => *count as usize,
            TupleStorage::Arity1(v) => v.len(),
            TupleStorage::Arity2(v) => v.len(),
            TupleStorage::Arity3(v) => v.len(),
            TupleStorage::Arity4(v) => v.len(),
            TupleStorage::Generic { arity, data } => data.len().checked_div(*arity).unwrap_or(0),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow row `row` as a `&[ValueId]` slice.
    #[inline]
    pub fn get_slice(&self, row: RowId) -> &[ValueId] {
        let idx = row.0 as usize;
        match self {
            TupleStorage::Arity0 { .. } => &[],
            TupleStorage::Arity1(v) => v.get(idx).map_or(&[], <[ValueId; 1]>::as_slice),
            TupleStorage::Arity2(v) => v.get(idx).map_or(&[], <[ValueId; 2]>::as_slice),
            TupleStorage::Arity3(v) => v.get(idx).map_or(&[], <[ValueId; 3]>::as_slice),
            TupleStorage::Arity4(v) => v.get(idx).map_or(&[], <[ValueId; 4]>::as_slice),
            TupleStorage::Generic { arity, data } => {
                let start = idx.saturating_mul(*arity);
                let end = start.saturating_add(*arity);
                data.get(start..end).unwrap_or(&[])
            }
        }
    }

    /// Fast direct read of a 2-ary tuple.
    #[inline]
    pub fn get_pair(&self, row: RowId) -> Option<[ValueId; 2]> {
        if let TupleStorage::Arity2(v) = self {
            return v.get(row.0 as usize).copied();
        }
        let s = self.get_slice(row);
        if s.len() == 2 {
            Some([s[0], s[1]])
        } else {
            None
        }
    }

    /// Fast direct read of a single column `col` of `row`.
    #[inline]
    pub fn get_col(&self, row: RowId, col: usize) -> Option<ValueId> {
        let idx = row.0 as usize;
        match self {
            TupleStorage::Arity0 { .. } => None,
            TupleStorage::Arity1(v) => v.get(idx).and_then(|t| t.get(col).copied()),
            TupleStorage::Arity2(v) => v.get(idx).and_then(|t| t.get(col).copied()),
            TupleStorage::Arity3(v) => v.get(idx).and_then(|t| t.get(col).copied()),
            TupleStorage::Arity4(v) => v.get(idx).and_then(|t| t.get(col).copied()),
            TupleStorage::Generic { arity, data } => {
                if col >= *arity {
                    return None;
                }
                data.get(idx.saturating_mul(*arity).saturating_add(col))
                    .copied()
            }
        }
    }

    /// Push a tuple matching this storage's arity, returning its [`RowId`].
    pub fn push(&mut self, tuple: &[ValueId]) -> Option<RowId> {
        let id = u32::try_from(self.len()).ok()?;
        if id == EMPTY_BUCKET {
            return None;
        }
        match self {
            TupleStorage::Arity0 { count } => {
                if !tuple.is_empty() {
                    return None;
                }
                *count = count.checked_add(1)?;
            }
            TupleStorage::Arity1(v) => {
                if tuple.len() != 1 {
                    return None;
                }
                v.push([tuple[0]]);
            }
            TupleStorage::Arity2(v) => {
                if tuple.len() != 2 {
                    return None;
                }
                v.push([tuple[0], tuple[1]]);
            }
            TupleStorage::Arity3(v) => {
                if tuple.len() != 3 {
                    return None;
                }
                v.push([tuple[0], tuple[1], tuple[2]]);
            }
            TupleStorage::Arity4(v) => {
                if tuple.len() != 4 {
                    return None;
                }
                v.push([tuple[0], tuple[1], tuple[2], tuple[3]]);
            }
            TupleStorage::Generic { arity, data } => {
                if tuple.len() != *arity {
                    return None;
                }
                data.extend_from_slice(tuple);
            }
        }
        Some(RowId(id))
    }

    /// Fast specialized push for 2-ary tuples.
    #[inline]
    pub fn push_pair(&mut self, pair: [ValueId; 2]) -> Option<RowId> {
        if let TupleStorage::Arity2(v) = self {
            let id = u32::try_from(v.len()).ok()?;
            if id == EMPTY_BUCKET {
                return None;
            }
            v.push(pair);
            return Some(RowId(id));
        }
        self.push(&pair)
    }
}

#[inline]
pub fn hash_pair(a: ValueId, b: ValueId) -> u64 {
    let packed = (u64::from(a.0) << 32) | u64::from(b.0);
    let mut x = packed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
pub fn hash_tuple(tuple: &[ValueId]) -> u64 {
    match tuple {
        [] => 0x9e37_79b9_7f4a_7c15,
        [a] => {
            let mut x = u64::from(a.0).wrapping_add(0x9e37_79b9_7f4a_7c15);
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x ^ (x >> 27)
        }
        [a, b] => hash_pair(*a, *b),
        _ => {
            let mut h = 0xcbf2_9ce4_8422_2325_u64;
            for &id in tuple {
                h = (h ^ u64::from(id.0)).wrapping_mul(HASH_MUL);
            }
            h ^ (h >> 33)
        }
    }
}

/// Compact open-addressed hash table mapping tuples in [`TupleStorage`] to [`RowId`].
///
/// Stores only 4 bytes per slot (`RowId`), avoiding any key duplication.
#[derive(Clone, Debug, Default)]
pub struct RowHashIndex {
    buckets: Vec<u32>,
    count: usize,
}

impl RowHashIndex {
    /// Look up a tuple slice in `storage`.
    #[inline]
    pub fn lookup(&self, storage: &TupleStorage, key: &[ValueId]) -> Option<RowId> {
        if self.buckets.is_empty() {
            return None;
        }
        let hash = hash_tuple(key);
        let mask = self.buckets.len().saturating_sub(1);
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = *self.buckets.get(slot)?;
            if entry == EMPTY_BUCKET {
                return None;
            }
            let row = RowId(entry);
            if storage.get_slice(row) == key {
                return Some(row);
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    /// Fast specialized lookup for a 2-ary tuple.
    #[inline]
    pub fn lookup_pair(&self, pairs: &[[ValueId; 2]], pair: [ValueId; 2]) -> Option<RowId> {
        if self.buckets.is_empty() {
            return None;
        }
        let hash = hash_pair(pair[0], pair[1]);
        let mask = self.buckets.len().saturating_sub(1);
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = *self.buckets.get(slot)?;
            if entry == EMPTY_BUCKET {
                return None;
            }
            if pairs.get(entry as usize).copied() == Some(pair) {
                return Some(RowId(entry));
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    /// Insert a newly pushed `row` from `storage` into the hash index.
    #[inline]
    pub fn insert(&mut self, storage: &TupleStorage, row: RowId) {
        let next_count = self.count.saturating_add(1);
        if self.buckets.is_empty()
            || next_count.saturating_mul(10) >= self.buckets.len().saturating_mul(6)
        {
            let next_len = if self.buckets.is_empty() {
                64
            } else {
                self.buckets.len().saturating_mul(2)
            };
            self.rehash(storage, next_len);
            return;
        }
        let hash = hash_tuple(storage.get_slice(row));
        let mask = self.buckets.len().saturating_sub(1);
        let mut slot = (hash as usize) & mask;
        loop {
            if let Some(entry) = self.buckets.get_mut(slot) {
                if *entry == EMPTY_BUCKET {
                    *entry = row.0;
                    self.count = next_count;
                    return;
                }
            } else {
                return;
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }

    /// Rebuild the hash index from scratch for all rows in `storage`.
    pub fn rebuild_from(&mut self, storage: &TupleStorage) {
        let len = storage.len();
        if len == 0 {
            self.buckets.clear();
            self.count = 0;
            return;
        }
        let bucket_count = (len.saturating_mul(10) / 6 + 1).next_power_of_two().max(64);
        self.rehash(storage, bucket_count);
    }

    fn rehash(&mut self, storage: &TupleStorage, new_len: usize) {
        let mut next = vec![EMPTY_BUCKET; new_len];
        let mask = new_len.saturating_sub(1);
        let total = storage.len();
        for idx in 0..total {
            let row = RowId(idx as u32);
            let hash = hash_tuple(storage.get_slice(row));
            let mut slot = (hash as usize) & mask;
            while let Some(entry) = next.get_mut(slot) {
                if *entry == EMPTY_BUCKET {
                    *entry = row.0;
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
        self.buckets = next;
        self.count = total;
    }
}

/// Cache key for a [`ProjectedBinaryCsr`] index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectedCsrKey {
    pub const_filters: Vec<(usize, ValueId)>,
    pub key_col: usize,
    pub val_col: usize,
}

/// O(1) cache-resident CSR adjacency index for a single join column (`key_col -> val_col`)
/// with optional constant column filters (e.g. `relation('calls, Outer, Mid)` keyed on `Mid`).
#[derive(Clone, Debug)]
pub struct ProjectedBinaryCsr {
    /// Direct offsets array indexed by `key.0` (`offsets[k]..offsets[k+1]`).
    offsets: Vec<u32>,
    /// Target column values grouped contiguously by key.
    targets: Vec<ValueId>,
    /// Source [`RowId`] parallel to `targets` for provenance/epistemic lookup.
    row_ids: Vec<RowId>,
    /// Number of rows in the partition when this CSR was built.
    pub built_len: usize,
}

impl ProjectedBinaryCsr {
    /// Build a CSR in `O(N)` two-pass counting sort over active rows matching `key.const_filters`.
    pub fn build(
        partition: &ArityPartition,
        key: &ProjectedCsrKey,
        canonical_ranks: Option<&[u32]>,
    ) -> Self {
        let n = partition.tuples.len();
        let mut max_key: u32 = 0;
        let mut has_any = false;
        let mut matched_count: usize = 0;

        for idx in 0..n {
            if !partition.is_active_row(RowId(idx as u32)) {
                continue;
            }
            let slice = partition.tuples.get_slice(RowId(idx as u32));
            if !matches_const_filters(slice, &key.const_filters) {
                continue;
            }
            if let Some(&kv) = slice.get(key.key_col) {
                if kv.0 > max_key {
                    max_key = kv.0;
                }
                has_any = true;
                matched_count = matched_count.saturating_add(1);
            }
        }

        if !has_any || max_key > 2_097_152 {
            // Empty or sparse huge ID space: return empty offsets (caller falls back to CsrColumnIndex).
            return Self {
                offsets: Vec::new(),
                targets: Vec::new(),
                row_ids: Vec::new(),
                built_len: n,
            };
        }

        let offset_len = (max_key as usize).saturating_add(2);
        let mut counts = vec![0_u32; offset_len];
        for idx in 0..n {
            if !partition.is_active_row(RowId(idx as u32)) {
                continue;
            }
            let slice = partition.tuples.get_slice(RowId(idx as u32));
            if !matches_const_filters(slice, &key.const_filters) {
                continue;
            }
            if let Some(&kv) = slice.get(key.key_col)
                && let Some(slot) = counts.get_mut((kv.0 as usize).saturating_add(1))
            {
                *slot = slot.saturating_add(1);
            }
        }

        // Prefix sum to compute CSR offsets.
        let mut acc: u32 = 0;
        for slot in &mut counts {
            acc = acc.saturating_add(*slot);
            *slot = acc;
        }
        let offsets = counts.clone();
        let mut cursor = counts;
        let mut targets = vec![ValueId(0); matched_count];
        let mut row_ids = vec![RowId(0); matched_count];

        for idx in 0..n {
            let row = RowId(idx as u32);
            if !partition.is_active_row(row) {
                continue;
            }
            let slice = partition.tuples.get_slice(row);
            if !matches_const_filters(slice, &key.const_filters) {
                continue;
            }
            if let (Some(&kv), Some(&vv)) = (slice.get(key.key_col), slice.get(key.val_col))
                && let Some(pos_ref) = cursor.get_mut(kv.0 as usize)
            {
                let pos = *pos_ref as usize;
                *pos_ref = pos_ref.saturating_add(1);
                if let Some(t) = targets.get_mut(pos) {
                    *t = vv;
                }
                if let Some(r) = row_ids.get_mut(pos) {
                    *r = row;
                }
            }
        }

        // Sort each adjacency list by canonical rank (if provided) or ValueId for deterministic support order.
        if let Some(ranks) = canonical_ranks {
            let mut scratch: Vec<(u32, ValueId, RowId)> = Vec::new();
            for k in 0..offset_len.saturating_sub(1) {
                let start = offsets[k] as usize;
                let end = offsets[k + 1] as usize;
                if end.saturating_sub(start) <= 1 {
                    continue;
                }
                scratch.clear();
                for pos in start..end {
                    let val = targets[pos];
                    let rank = ranks.get(val.0 as usize).copied().unwrap_or(val.0);
                    scratch.push((rank, val, row_ids[pos]));
                }
                scratch.sort_unstable_by_key(|&(rank, val, row)| (rank, val, row));
                for (offset, &(_, val, row)) in scratch.iter().enumerate() {
                    targets[start + offset] = val;
                    row_ids[start + offset] = row;
                }
            }
        }

        Self {
            offsets,
            targets,
            row_ids,
            built_len: n,
        }
    }

    #[inline]
    pub fn is_usable(&self) -> bool {
        !self.offsets.is_empty()
    }

    /// Look up all `(targets, row_ids)` matching `key` in O(1).
    #[inline]
    pub fn lookup(&self, key: ValueId) -> (&[ValueId], &[RowId]) {
        let k = key.0 as usize;
        if k.saturating_add(1) >= self.offsets.len() {
            return (&[], &[]);
        }
        let start = self.offsets[k] as usize;
        let end = self.offsets[k + 1] as usize;
        (
            self.targets.get(start..end).unwrap_or(&[]),
            self.row_ids.get(start..end).unwrap_or(&[]),
        )
    }
}

#[inline]
fn matches_const_filters(slice: &[ValueId], filters: &[(usize, ValueId)]) -> bool {
    filters
        .iter()
        .all(|&(col, expected)| slice.get(col).copied() == Some(expected))
}

/// Sorted multi-column CSR index mapping any subset of `bound_cols` to matching [`RowId`]s.
#[derive(Clone, Debug)]
pub struct CsrColumnIndex {
    pub bound_cols: Vec<usize>,
    /// Active row IDs sorted lexicographically by `(tuple[bound_cols[0]], ..., row_id)`.
    pub entries: Vec<RowId>,
    pub built_len: usize,
}

impl CsrColumnIndex {
    /// Build a sorted column index over all active rows in `partition`.
    pub fn build(partition: &ArityPartition, bound_cols: Vec<usize>) -> Self {
        let n = partition.tuples.len();
        let mut entries = Vec::with_capacity(n);
        for idx in 0..n {
            let row = RowId(idx as u32);
            if partition.is_active_row(row) {
                entries.push(row);
            }
        }
        entries.sort_unstable_by(|&a, &b| {
            let sa = partition.tuples.get_slice(a);
            let sb = partition.tuples.get_slice(b);
            for &col in &bound_cols {
                let ord = sa.get(col).cmp(&sb.get(col));
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a.cmp(&b)
        });
        Self {
            bound_cols,
            entries,
            built_len: n,
        }
    }

    /// Binary-search all [`RowId`]s whose `bound_cols` equal `probe_key`.
    pub fn lookup(&self, storage: &TupleStorage, probe_key: &[ValueId]) -> &[RowId] {
        if self.entries.is_empty() || probe_key.len() != self.bound_cols.len() {
            return &[];
        }
        let lo = self.entries.partition_point(|&row| {
            let slice = storage.get_slice(row);
            for (&col, &target) in self.bound_cols.iter().zip(probe_key) {
                match slice.get(col).copied().cmp(&Some(target)) {
                    std::cmp::Ordering::Less => return true,
                    std::cmp::Ordering::Greater => return false,
                    std::cmp::Ordering::Equal => {}
                }
            }
            false
        });
        let hi = self.entries[lo..].partition_point(|&row| {
            let slice = storage.get_slice(row);
            for (&col, &target) in self.bound_cols.iter().zip(probe_key) {
                if slice.get(col).copied() != Some(target) {
                    return false;
                }
            }
            true
        });
        &self.entries[lo..lo.saturating_add(hi)]
    }
}

/// Flat sorted columnar trie over `ValueId`s for Worst-Case Optimal Free Join.
///
/// Replaces recursive `BTreeMap<Value, TrieNode>` with a single contiguous
/// sorted `Vec<ValueId>` buffer + parallel `Vec<RowId>`, where every trie node
/// at depth `d` is simply a `(lo..hi)` slice range.
#[derive(Clone, Debug)]
pub struct CompactTrie {
    pub arity: usize,
    pub col_order: Vec<usize>,
    /// Contiguous row-major tuples permuted by `col_order`, sorted lexicographically.
    pub flat: Vec<ValueId>,
    /// Parallel source [`RowId`] for each row in `flat`.
    pub row_ids: Vec<RowId>,
    pub built_len: usize,
}

impl CompactTrie {
    /// Build a flat sorted trie for `col_order` over active rows in `partition`.
    pub fn build(partition: &ArityPartition, col_order: Vec<usize>) -> Self {
        let arity = col_order.len();
        let n = partition.tuples.len();
        let mut active_rows = Vec::with_capacity(n);
        for idx in 0..n {
            let row = RowId(idx as u32);
            if partition.is_active_row(row) {
                active_rows.push(row);
            }
        }
        active_rows.sort_unstable_by(|&a, &b| {
            let sa = partition.tuples.get_slice(a);
            let sb = partition.tuples.get_slice(b);
            for &col in &col_order {
                let ord = sa.get(col).cmp(&sb.get(col));
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a.cmp(&b)
        });
        let mut flat = Vec::with_capacity(active_rows.len().saturating_mul(arity));
        for &row in &active_rows {
            let slice = partition.tuples.get_slice(row);
            for &col in &col_order {
                flat.push(slice.get(col).copied().unwrap_or(ValueId(0)));
            }
        }
        Self {
            arity,
            col_order,
            flat,
            row_ids: active_rows,
            built_len: n,
        }
    }

    /// Build a flat sorted trie over only a subset of `selected_rows` (used for semi-naive deltas).
    pub fn build_subset(
        partition: &ArityPartition,
        col_order: Vec<usize>,
        selected_rows: &[RowId],
    ) -> Self {
        let arity = col_order.len();
        let mut active_rows: Vec<RowId> = selected_rows
            .iter()
            .copied()
            .filter(|&row| partition.is_active_row(row))
            .collect();
        active_rows.sort_unstable_by(|&a, &b| {
            let sa = partition.tuples.get_slice(a);
            let sb = partition.tuples.get_slice(b);
            for &col in &col_order {
                let ord = sa.get(col).cmp(&sb.get(col));
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a.cmp(&b)
        });
        active_rows.dedup();
        let mut flat = Vec::with_capacity(active_rows.len().saturating_mul(arity));
        for &row in &active_rows {
            let slice = partition.tuples.get_slice(row);
            for &col in &col_order {
                flat.push(slice.get(col).copied().unwrap_or(ValueId(0)));
            }
        }
        Self {
            arity,
            col_order,
            flat,
            row_ids: active_rows,
            built_len: partition.tuples.len(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.row_ids.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.row_ids.is_empty()
    }

    /// Value at row `row_pos` and trie `depth`.
    #[inline]
    pub fn value_at(&self, row_pos: usize, depth: usize) -> ValueId {
        self.flat
            .get(row_pos.saturating_mul(self.arity).saturating_add(depth))
            .copied()
            .unwrap_or(ValueId(0))
    }

    /// Find the sub-range `[sub_lo..sub_hi)` within `[lo..hi)` where column `depth == target`.
    #[inline]
    pub fn seek_range(
        &self,
        lo: usize,
        hi: usize,
        depth: usize,
        target: ValueId,
    ) -> Option<(usize, usize)> {
        if lo >= hi || depth >= self.arity {
            return None;
        }
        let arity = self.arity;
        let flat = &self.flat;
        // Binary search lower bound within lo..hi.
        let mut l = lo;
        let mut r = hi;
        while l < r {
            let mid = l + (r - l) / 2;
            let v = flat[mid * arity + depth];
            if v < target {
                l = mid + 1;
            } else {
                r = mid;
            }
        }
        if l >= hi || flat[l * arity + depth] != target {
            return None;
        }
        let sub_lo = l;
        // Binary search upper bound within sub_lo..hi.
        let mut ul = sub_lo + 1;
        let mut ur = hi;
        while ul < ur {
            let mid = ul + (ur - ul) / 2;
            let v = flat[mid * arity + depth];
            if v <= target {
                ul = mid + 1;
            } else {
                ur = mid;
            }
        }
        Some((sub_lo, ul))
    }

    /// Given a cursor at `pos` inside `[lo..hi)` at `depth`, return `(value, run_end)` where
    /// `[pos..run_end)` all share `value` at `depth`.
    #[inline]
    pub fn current_run(&self, pos: usize, hi: usize, depth: usize) -> (ValueId, usize) {
        let val = self.value_at(pos, depth);
        let arity = self.arity;
        let flat = &self.flat;
        // Exponential (galloping) search for run end — O(log run_len).
        let mut step = 1_usize;
        let mut probe = pos.saturating_add(1);
        while probe < hi && flat[probe * arity + depth] == val {
            step = step.saturating_mul(2);
            probe = pos.saturating_add(step);
        }
        let mut l = pos.saturating_add(step / 2);
        let mut r = probe.min(hi);
        while l < r {
            let mid = l + (r - l) / 2;
            if flat[mid * arity + depth] == val {
                l = mid + 1;
            } else {
                r = mid;
            }
        }
        (val, l)
    }

    /// Count distinct values at `depth` in `[lo..hi)` (capped at `cap` for fast driver choice).
    #[inline]
    pub fn estimated_fanout(&self, lo: usize, hi: usize, _depth: usize) -> usize {
        hi.saturating_sub(lo)
    }
}

/// Fixed-arity columnar partition holding tuples, packed side-columns,
/// membership hash index, and lazy CSR/trie indices.
#[derive(Clone, Debug)]
pub struct ArityPartition {
    pub tuples: TupleStorage,
    pub row_index: RowHashIndex,
    pub epistemic: Vec<u8>,
    pub flags: Vec<u8>,
    pub first_support: Vec<u32>,
    pub extra_supports: std::collections::HashMap<u32, Vec<u32>>,
    pub extras: std::collections::HashMap<u32, RowExtras>,
    pub truncated: bool,
    pub projected_csrs: std::collections::BTreeMap<ProjectedCsrKey, ProjectedBinaryCsr>,
    pub column_indexes: std::collections::BTreeMap<Vec<usize>, CsrColumnIndex>,
    pub tries: std::collections::BTreeMap<Vec<usize>, CompactTrie>,
}

impl ArityPartition {
    pub fn new(arity: usize) -> Self {
        Self {
            tuples: TupleStorage::with_arity(arity),
            row_index: RowHashIndex::default(),
            epistemic: Vec::new(),
            flags: Vec::new(),
            first_support: Vec::new(),
            extra_supports: std::collections::HashMap::new(),
            extras: std::collections::HashMap::new(),
            truncated: false,
            projected_csrs: std::collections::BTreeMap::new(),
            column_indexes: std::collections::BTreeMap::new(),
            tries: std::collections::BTreeMap::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.tuples.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tuples.is_empty()
    }

    #[inline]
    pub fn is_active_row(&self, row: RowId) -> bool {
        self.flags
            .get(row.0 as usize)
            .is_some_and(|&f| (f & ROW_FLAG_ACTIVE) != 0)
    }

    #[inline]
    pub fn row_epistemic(&self, row: RowId) -> crate::EpistemicStatus {
        self.epistemic
            .get(row.0 as usize)
            .copied()
            .map_or(crate::EpistemicStatus::Rejected, epistemic_from_u8)
    }

    #[inline]
    pub fn row_origin(&self, row: RowId) -> crate::NodeOrigin {
        if self
            .flags
            .get(row.0 as usize)
            .is_some_and(|&f| (f & ROW_FLAG_CANONICAL) != 0)
        {
            crate::NodeOrigin::Canonical
        } else {
            crate::NodeOrigin::Derived
        }
    }

    #[inline]
    pub fn row_is_truncated(&self, row: RowId) -> bool {
        self.flags
            .get(row.0 as usize)
            .is_some_and(|&f| (f & ROW_FLAG_TRUNCATED) != 0)
    }

    #[inline]
    pub fn row_has_extras(&self, row: RowId) -> bool {
        self.flags
            .get(row.0 as usize)
            .is_some_and(|&f| (f & ROW_FLAG_HAS_EXTRAS) != 0)
    }

    #[inline]
    pub fn row_vault_set_id(&self, row: RowId) -> u16 {
        if !self.row_has_extras(row) {
            return PRIMARY_VAULT_SET_ID;
        }
        self.extras
            .get(&row.0)
            .map_or(PRIMARY_VAULT_SET_ID, |e| e.vault_set_id)
    }

    #[inline]
    pub fn row_validity_id(&self, row: RowId) -> u32 {
        if !self.row_has_extras(row) {
            return ALWAYS_VALIDITY_ID;
        }
        self.extras
            .get(&row.0)
            .map_or(ALWAYS_VALIDITY_ID, |e| e.validity_id)
    }

    #[inline]
    pub fn row_canonical(&self, row: RowId) -> Option<RecordIdIdx> {
        if !self.row_has_extras(row) {
            return None;
        }
        self.extras.get(&row.0).and_then(|e| e.canonical)
    }

    /// Number of recorded supports on `row`.
    #[inline]
    pub fn support_count(&self, row: RowId) -> usize {
        let first = self
            .first_support
            .get(row.0 as usize)
            .copied()
            .unwrap_or(NO_SUPPORT);
        if first == NO_SUPPORT {
            return 0;
        }
        1_usize.saturating_add(self.extra_supports.get(&row.0).map_or(0, Vec::len))
    }

    /// Collect all [`SupportId`]s recorded for `row`.
    pub fn support_ids(&self, row: RowId) -> Vec<SupportId> {
        let first = self
            .first_support
            .get(row.0 as usize)
            .copied()
            .unwrap_or(NO_SUPPORT);
        if first == NO_SUPPORT {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.support_count(row));
        out.push(SupportId(first));
        if let Some(extra) = self.extra_supports.get(&row.0) {
            out.extend(extra.iter().copied().map(SupportId));
        }
        out
    }

    /// Look up an existing row by tuple slice in O(1).
    #[inline]
    pub fn lookup(&self, key: &[ValueId]) -> Option<RowId> {
        self.row_index.lookup(&self.tuples, key)
    }

    /// Fast O(1) lookup for 2-ary tuples.
    #[inline]
    pub fn lookup_pair(&self, pair: [ValueId; 2]) -> Option<RowId> {
        if let TupleStorage::Arity2(pairs) = &self.tuples {
            return self.row_index.lookup_pair(pairs, pair);
        }
        self.row_index.lookup(&self.tuples, &pair)
    }

    /// Append a brand-new row (caller has already confirmed it is not present).
    pub fn insert_new(
        &mut self,
        tuple: &[ValueId],
        epistemic: crate::EpistemicStatus,
        origin: crate::NodeOrigin,
        support_id: SupportId,
        extras: Option<RowExtras>,
    ) -> Option<RowId> {
        let row = self.tuples.push(tuple)?;
        let mut flags = 0_u8;
        if epistemic.is_active() {
            flags |= ROW_FLAG_ACTIVE;
        }
        if matches!(origin, crate::NodeOrigin::Canonical) {
            flags |= ROW_FLAG_CANONICAL;
        }
        if let Some(row_extras) = extras {
            flags |= ROW_FLAG_HAS_EXTRAS;
            self.extras.insert(row.0, row_extras);
        }
        self.epistemic.push(epistemic_to_u8(epistemic));
        self.flags.push(flags);
        self.first_support.push(support_id.0);
        self.row_index.insert(&self.tuples, row);
        Some(row)
    }

    /// Fast specialized insert for a new derived 2-ary row with default extras.
    #[inline]
    pub fn insert_new_derived_pair(
        &mut self,
        pair: [ValueId; 2],
        epistemic: crate::EpistemicStatus,
        support_id: SupportId,
    ) -> Option<RowId> {
        let row = self.tuples.push_pair(pair)?;
        let flags = if epistemic.is_active() {
            ROW_FLAG_ACTIVE
        } else {
            0
        };
        self.epistemic.push(epistemic_to_u8(epistemic));
        self.flags.push(flags);
        self.first_support.push(support_id.0);
        self.row_index.insert(&self.tuples, row);
        Some(row)
    }

    /// Record an additional support ID on `row`.
    pub fn push_extra_support(&mut self, row: RowId, support_id: SupportId) {
        if let Some(first) = self.first_support.get_mut(row.0 as usize)
            && *first == NO_SUPPORT
        {
            *first = support_id.0;
            return;
        }
        self.extra_supports
            .entry(row.0)
            .or_default()
            .push(support_id.0);
    }

    /// Mark `row` and this partition as support-truncated.
    #[inline]
    pub fn mark_row_truncated(&mut self, row: RowId) {
        if let Some(f) = self.flags.get_mut(row.0 as usize) {
            *f |= ROW_FLAG_TRUNCATED;
        }
        self.truncated = true;
    }

    /// Clear cached derived indices (e.g. after row mutations or deserialization).
    pub fn invalidate_indexes(&mut self) {
        self.projected_csrs.clear();
        self.column_indexes.clear();
        self.tries.clear();
    }

    /// Ensure a [`ProjectedBinaryCsr`] exists and is up to date for `key`.
    pub fn ensure_projected_csr(
        &mut self,
        key: &ProjectedCsrKey,
        canonical_ranks: Option<&[u32]>,
    ) -> &ProjectedBinaryCsr {
        let current_len = self.tuples.len();
        let needs_build = self
            .projected_csrs
            .get(key)
            .is_none_or(|csr| csr.built_len != current_len);
        if needs_build {
            let csr = ProjectedBinaryCsr::build(self, key, canonical_ranks);
            self.projected_csrs.insert(key.clone(), csr);
        }
        // Safe because we just inserted if absent.
        &self.projected_csrs[key]
    }

    /// Ensure a [`CsrColumnIndex`] exists and is up to date for `bound_cols`.
    pub fn ensure_column_index(&mut self, bound_cols: &[usize]) -> &CsrColumnIndex {
        let current_len = self.tuples.len();
        let key = bound_cols.to_vec();
        let needs_build = self
            .column_indexes
            .get(&key)
            .is_none_or(|idx| idx.built_len != current_len);
        if needs_build {
            let idx = CsrColumnIndex::build(self, key.clone());
            self.column_indexes.insert(key.clone(), idx);
        }
        &self.column_indexes[&key]
    }

    /// Ensure a [`CompactTrie`] exists and is up to date for `col_order`.
    pub fn ensure_trie(&mut self, col_order: &[usize]) -> &CompactTrie {
        let current_len = self.tuples.len();
        let key = col_order.to_vec();
        let needs_build = self
            .tries
            .get(&key)
            .is_none_or(|trie| trie.built_len != current_len);
        if needs_build {
            let trie = CompactTrie::build(self, key.clone());
            self.tries.insert(key.clone(), trie);
        }
        &self.tries[&key]
    }
}

/// One predicate's columnar relation, optimized for the single-arity case
/// while supporting mixed arities when untyped rules require it.
#[derive(Clone, Debug, Default)]
pub struct CompactRelation {
    pub primary: Option<ArityPartition>,
    pub extra_arities: std::collections::BTreeMap<usize, ArityPartition>,
}

impl CompactRelation {
    /// Total number of materialized rows across all arities of this predicate.
    #[inline]
    pub fn len(&self) -> usize {
        let primary_len = self.primary.as_ref().map_or(0, ArityPartition::len);
        let extra_len: usize = self.extra_arities.values().map(ArityPartition::len).sum();
        primary_len.saturating_add(extra_len)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow the partition for `arity`, if present.
    #[inline]
    pub fn partition(&self, arity: usize) -> Option<&ArityPartition> {
        if let Some(primary) = &self.primary
            && primary.tuples.arity() == arity
        {
            return Some(primary);
        }
        self.extra_arities.get(&arity)
    }

    /// Borrow or create the partition for `arity`.
    #[inline]
    pub fn partition_mut(&mut self, arity: usize) -> &mut ArityPartition {
        if self.primary.is_none() {
            self.primary = Some(ArityPartition::new(arity));
        }
        if self
            .primary
            .as_ref()
            .is_some_and(|p| p.tuples.arity() == arity)
            && let Some(primary) = self.primary.as_mut()
        {
            return primary;
        }
        self.extra_arities
            .entry(arity)
            .or_insert_with(|| ArityPartition::new(arity))
    }

    /// Iterate over all non-empty `(arity, &ArityPartition)` pairs in deterministic arity order.
    pub fn partitions(&self) -> Vec<(usize, &ArityPartition)> {
        let mut out = Vec::with_capacity(1 + self.extra_arities.len());
        if let Some(primary) = &self.primary
            && !primary.is_empty()
        {
            out.push((primary.tuples.arity(), primary));
        }
        for (&arity, part) in &self.extra_arities {
            if !part.is_empty() {
                out.push((arity, part));
            }
        }
        out.sort_by_key(|&(arity, _)| arity);
        out
    }

    /// Whether this relation holds multiple distinct arities.
    #[inline]
    pub fn is_mixed_arity(&self) -> bool {
        !self.extra_arities.is_empty()
    }
}

/// Complete columnar interned relational database for one evaluated build or
/// persistent standing view.
#[derive(Clone, Debug)]
pub struct ColumnarDatabase {
    pub interner: Interner,
    pub provenance: ProvenanceArena,
    /// Relations indexed directly by `PredId.0`.
    pub relations: Vec<CompactRelation>,
    /// Cached canonical ranks computed lazily once the database is read/queried.
    canonical_ranks: std::sync::OnceLock<Vec<u32>>,
}

impl ColumnarDatabase {
    pub fn new(
        default_revision: mneme_core::WorkspaceRevisionId,
        default_scope: mneme_core::ScopeId,
        default_rule_version: String,
    ) -> Self {
        Self {
            interner: Interner::default(),
            provenance: ProvenanceArena::new(default_revision, default_scope, default_rule_version),
            relations: Vec::new(),
            canonical_ranks: std::sync::OnceLock::new(),
        }
    }

    /// Ensure a relation slot exists for `predicate` and return its [`PredId`].
    pub fn ensure_predicate(
        &mut self,
        predicate: &str,
    ) -> Result<PredId, crate::interner::InternError> {
        let id = self.interner.intern_predicate(predicate)?;
        let idx = usize::from(id.0);
        if self.relations.len() <= idx {
            self.relations
                .resize_with(idx + 1, CompactRelation::default);
        }
        Ok(id)
    }

    #[inline]
    pub fn relation(&self, pred_id: PredId) -> Option<&CompactRelation> {
        self.relations.get(usize::from(pred_id.0))
    }

    #[inline]
    pub fn relation_mut(&mut self, pred_id: PredId) -> Option<&mut CompactRelation> {
        self.relations.get_mut(usize::from(pred_id.0))
    }

    #[inline]
    pub fn relation_by_name(&self, predicate: &str) -> Option<(PredId, &CompactRelation)> {
        let id = self.interner.lookup_predicate(predicate)?;
        let rel = self.relations.get(usize::from(id.0))?;
        Some((id, rel))
    }

    /// Cached canonical lexicographic ranks over `self.interner.symbols`.
    pub fn canonical_ranks(&self) -> &[u32] {
        self.canonical_ranks
            .get_or_init(|| self.interner.symbols.canonical_ranks())
            .as_slice()
    }

    /// Reset cached canonical ranks if new symbols were interned after initialization.
    pub fn clear_cached_ranks(&mut self) {
        self.canonical_ranks = std::sync::OnceLock::new();
    }

    /// Number of materialized rows in `predicate`.
    pub fn row_count(&self, predicate: &str) -> usize {
        self.relation_by_name(predicate)
            .map_or(0, |(_, rel)| rel.len())
    }

    /// Total number of materialized rows across all predicates.
    pub fn total_row_count(&self) -> usize {
        self.relations.iter().map(CompactRelation::len).sum()
    }

    /// Look up the [`crate::FactValidity`] of an active fact without materializing its supports.
    pub fn fact_validity(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<&crate::FactValidity> {
        let (_, rel) = self.relation_by_name(predicate)?;
        let part = rel.partition(terms.len())?;
        let ids = self.interner.lookup_tuple(terms)?;
        let row = part.lookup(&ids)?;
        if !part.is_active_row(row) {
            return None;
        }
        let validity_id = part.row_validity_id(row);
        Some(self.provenance.get_validity(validity_id))
    }

    /// Return all `(arity, RowId)` of `predicate` sorted in exact canonical
    /// `BTreeMap<Vec<mneme_core::Value>, _>` lexicographic order.
    pub fn canonical_sorted_rows(&self, pred_id: PredId) -> Vec<(usize, RowId)> {
        let Some(rel) = self.relation(pred_id) else {
            return Vec::new();
        };
        let ranks = self.canonical_ranks();
        let mut rows = Vec::with_capacity(rel.len());
        for (arity, part) in rel.partitions() {
            for idx in 0..part.len() {
                rows.push((arity, RowId(idx as u32)));
            }
        }
        rows.sort_unstable_by(|&(a_arity, a_row), &(b_arity, b_row)| {
            let a_slice = rel
                .partition(a_arity)
                .map_or(&[][..], |p| p.tuples.get_slice(a_row));
            let b_slice = rel
                .partition(b_arity)
                .map_or(&[][..], |p| p.tuples.get_slice(b_row));
            for (&va, &vb) in a_slice.iter().zip(b_slice.iter()) {
                let ra = ranks.get(va.0 as usize).copied().unwrap_or(va.0);
                let rb = ranks.get(vb.0 as usize).copied().unwrap_or(vb.0);
                let ord = ra.cmp(&rb);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a_slice.len().cmp(&b_slice.len())
        });
        rows
    }

    /// Decode a [`CompactPremise`] back into the public [`crate::Premise`] representation.
    pub fn decode_premise(&self, premise: CompactPremise) -> crate::Premise {
        let predicate = self
            .interner
            .get_predicate(PredId(premise.pred_id))
            .unwrap_or("")
            .to_owned();
        if premise.has_extra()
            && let Some(extra) = self.provenance.premise_extras.get(premise.target as usize)
        {
            let terms = self.interner.decode_tuple(&extra.terms).unwrap_or_default();
            let canonical = extra
                .canonical
                .and_then(|idx| self.interner.get_record(idx));
            let canonical_roots = extra
                .canonical_roots
                .iter()
                .filter_map(|&idx| self.interner.get_record(idx))
                .collect();
            let sources = extra
                .sources
                .iter()
                .filter_map(|&idx| self.interner.get_source(idx))
                .collect();
            let vault = extra
                .vault
                .and_then(|vid| self.interner.get_vault(vid))
                .map(str::to_owned);
            let vaults = self
                .provenance
                .decode_vault_set(extra.vault_set_id, &self.interner);
            return crate::Premise {
                predicate,
                terms,
                canonical,
                canonical_roots,
                sources,
                source_availability: extra.source_availability.clone(),
                vault,
                vaults,
                absent: extra.absent,
                coverage: extra.coverage.clone(),
                epistemic: premise.epistemic_status(),
            };
        }
        if premise.is_canonical_leaf() {
            let record = self.interner.get_record(RecordIdIdx(premise.target));
            let mut canonical_roots = std::collections::BTreeSet::new();
            if let Some(rec) = record {
                canonical_roots.insert(rec);
            }
            let vaults = self
                .provenance
                .decode_vault_set(PRIMARY_VAULT_SET_ID, &self.interner);
            return crate::Premise {
                predicate,
                terms: Vec::new(),
                canonical: record,
                canonical_roots,
                sources: std::collections::BTreeSet::new(),
                source_availability: None,
                vault: Some(crate::PRIMARY_VAULT_ALIAS.to_owned()),
                vaults,
                absent: false,
                coverage: None,
                epistemic: premise.epistemic_status(),
            };
        }
        // Standard positive materialized premise referencing a row in `premise.pred_id`.
        let row = RowId(premise.target);
        let (terms, canonical, vault_set_id, source_availability) = self
            .relation(PredId(premise.pred_id))
            .and_then(|rel| rel.primary.as_ref())
            .map(|part| {
                let ids = part.tuples.get_slice(row);
                let terms = self.interner.decode_tuple(ids).unwrap_or_default();
                let canonical = part
                    .row_canonical(row)
                    .and_then(|idx| self.interner.get_record(idx));
                let vsid = part.row_vault_set_id(row);
                let avail = part.support_ids(row).into_iter().find_map(|sid| {
                    let sup = self.provenance.supports.get(sid.0 as usize)?;
                    self.provenance.support_premises(*sup).iter().find_map(|p| {
                        p.has_extra()
                            .then(|| self.provenance.premise_extras.get(p.target as usize))
                            .flatten()
                            .and_then(|ex| ex.source_availability.clone())
                    })
                });
                (terms, canonical, vsid, avail)
            })
            .unwrap_or_else(|| (Vec::new(), None, PRIMARY_VAULT_SET_ID, None));
        let vaults = self
            .provenance
            .decode_vault_set(vault_set_id, &self.interner);
        let vault = (vaults.len() == 1)
            .then(|| vaults.iter().next().cloned())
            .flatten();
        crate::Premise {
            predicate,
            terms,
            canonical,
            canonical_roots: std::collections::BTreeSet::new(),
            sources: std::collections::BTreeSet::new(),
            source_availability,
            vault,
            vaults,
            absent: false,
            coverage: None,
            epistemic: premise.epistemic_status(),
        }
    }

    /// Decode a [`CompactSupport`] back into [`crate::Derivation`].
    pub fn decode_derivation(&self, support_id: SupportId) -> Option<crate::Derivation> {
        let &support = self.provenance.supports.get(support_id.0 as usize)?;
        Some(self.decode_compact_support(support))
    }

    pub fn decode_compact_support(&self, support: CompactSupport) -> crate::Derivation {
        let rule_id = self
            .interner
            .get_rule(crate::interner::RuleIdx(support.rule_idx))
            .unwrap_or("")
            .to_owned();
        let is_canonical_rule = support.rule_idx == Interner::CANONICAL_RULE_IDX.0;
        let extras = self.provenance.get_support_extras(support.extras_id);
        let rule_version = extras
            .and_then(|e| e.rule_version.clone())
            .unwrap_or_else(|| {
                if is_canonical_rule {
                    "1".to_owned()
                } else {
                    self.provenance.default_rule_version.clone()
                }
            });
        let revision = extras
            .and_then(|e| e.revision)
            .unwrap_or(self.provenance.default_revision);
        let sources = extras
            .map(|e| {
                e.sources
                    .iter()
                    .filter_map(|&sid| self.interner.get_source(sid))
                    .collect()
            })
            .unwrap_or_default();
        let temporal_parameters = extras
            .map(|e| e.temporal_parameters.clone())
            .unwrap_or_default();
        let vaults = self
            .provenance
            .decode_vault_set(support.vault_set_id, &self.interner);
        let premises = self
            .provenance
            .support_premises(support)
            .iter()
            .map(|&p| self.decode_premise(p))
            .collect();
        crate::Derivation {
            rule_id,
            rule_version,
            premises,
            sources,
            vaults,
            temporal_parameters,
            revision,
            scope: self.provenance.default_scope.clone(),
            truncated: support.is_truncated(),
            epistemic: support.epistemic_status(),
        }
    }

    /// Decode one stored row into a [`crate::FactData`].
    pub(crate) fn decode_fact_data(&self, part: &ArityPartition, row: RowId) -> crate::FactData {
        let supports: Vec<crate::Derivation> = part
            .support_ids(row)
            .into_iter()
            .filter_map(|sid| self.decode_derivation(sid))
            .collect();
        let origin = part.row_origin(row);
        let epistemic = part.row_epistemic(row);
        let truncated = part.row_is_truncated(row);
        let (canonical, sources, canonical_roots, vaults, validity) = if part.row_has_extras(row)
            && let Some(extras) = part.extras.get(&row.0)
        {
            let canonical = extras
                .canonical
                .and_then(|idx| self.interner.get_record(idx));
            let sources = extras
                .local_sources
                .iter()
                .filter_map(|&sid| self.interner.get_source(sid))
                .collect();
            let mut canonical_roots: std::collections::BTreeSet<mneme_core::RecordId> = extras
                .local_roots
                .iter()
                .filter_map(|&idx| self.interner.get_record(idx))
                .collect();
            if canonical_roots.is_empty()
                && origin == crate::NodeOrigin::Canonical
                && let Some(rec) = canonical
            {
                canonical_roots.insert(rec);
            }
            let vaults = self
                .provenance
                .decode_vault_set(extras.vault_set_id, &self.interner);
            let validity = self.provenance.get_validity(extras.validity_id).clone();
            (canonical, sources, canonical_roots, vaults, validity)
        } else {
            (
                None,
                std::collections::BTreeSet::new(),
                std::collections::BTreeSet::new(),
                self.provenance
                    .decode_vault_set(PRIMARY_VAULT_SET_ID, &self.interner),
                crate::FactValidity::always(),
            )
        };
        crate::FactData {
            supports,
            sources,
            truncated,
            canonical,
            origin,
            canonical_roots,
            vaults,
            validity,
            epistemic,
        }
    }

    /// Look up and decode a single fact's [`crate::FactData`].
    pub(crate) fn get_fact_data(
        &self,
        predicate: &str,
        terms: &[mneme_core::Value],
    ) -> Option<crate::FactData> {
        let (_, rel) = self.relation_by_name(predicate)?;
        let part = rel.partition(terms.len())?;
        let ids = self.interner.lookup_tuple(terms)?;
        let row = part.lookup(&ids)?;
        Some(self.decode_fact_data(part, row))
    }

    /// Materialize the entire database into a legacy [`crate::lineage::FactMap`].
    ///
    /// Intended for small builds, tests, and compatibility bridges.
    pub(crate) fn to_fact_map(&self) -> crate::lineage::FactMap {
        let mut map = crate::lineage::FactMap::new();
        for (idx, rel) in self.relations.iter().enumerate() {
            if rel.is_empty() {
                continue;
            }
            let Some(pred_name) = self.interner.get_predicate(PredId(idx as u16)) else {
                continue;
            };
            let mut rows = std::collections::BTreeMap::new();
            for (_, part) in rel.partitions() {
                for row_idx in 0..part.len() {
                    let row = RowId(row_idx as u32);
                    let ids = part.tuples.get_slice(row);
                    if let Some(terms) = self.interner.decode_tuple(ids) {
                        rows.insert(terms, self.decode_fact_data(part, row));
                    }
                }
            }
            if !rows.is_empty() {
                map.insert(pred_name.to_owned(), rows);
            }
        }
        map
    }

    /// Lazily materialize a bounded [`crate::JustificationGraph`] from this database.
    pub fn build_justification_graph(&self, max_nodes: u64) -> crate::JustificationGraph {
        let mut graph = crate::JustificationGraph::with_capacity_bound(max_nodes);
        // Canonical leaves first, then derived rows (premise-closed up to max_nodes).
        let mut pred_order: Vec<(PredId, &str)> = self
            .interner
            .predicates_slice()
            .iter()
            .enumerate()
            .map(|(i, name)| (PredId(i as u16), name.as_str()))
            .collect();
        pred_order.sort_by_key(|&(_, name)| name);

        for pass in 0..2 {
            let want_canonical = pass == 0;
            for &(pred_id, pred_name) in &pred_order {
                let Some(rel) = self.relation(pred_id) else {
                    continue;
                };
                if rel.is_empty() {
                    continue;
                }
                for (arity, row) in self.canonical_sorted_rows(pred_id) {
                    let Some(part) = rel.partition(arity) else {
                        continue;
                    };
                    if !part.is_active_row(row) {
                        continue;
                    }
                    let is_canonical = part.row_origin(row) == crate::NodeOrigin::Canonical;
                    if is_canonical != want_canonical {
                        continue;
                    }
                    if graph.node_count() >= max_nodes {
                        return graph.into_truncated();
                    }
                    let Some(terms) = self.interner.decode_tuple(part.tuples.get_slice(row)) else {
                        continue;
                    };
                    let data = self.decode_fact_data(part, row);
                    for support in &data.supports {
                        if graph
                            .intern_fact_support(
                                (pred_name.to_owned(), terms.clone()),
                                &data,
                                support,
                            )
                            .is_none()
                        {
                            return graph;
                        }
                    }
                }
            }
        }
        graph
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_csr_and_compact_trie_match_ground_truth() {
        let rev = mneme_core::WorkspaceRevisionId::from_bytes([2_u8; 16]);
        let Ok(scope) = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "rel-test")
        else {
            return;
        };
        let mut db = ColumnarDatabase::new(rev, scope, "1".to_owned());
        let rel_pred_res = db.ensure_predicate("relation");
        assert!(rel_pred_res.is_ok());
        let Ok(rel_pred) = rel_pred_res else {
            return;
        };
        let calls = match db
            .interner
            .symbols
            .intern(mneme_core::Value::symbol("calls"))
        {
            Ok(id) => id,
            Err(_) => return,
        };
        let imports = match db
            .interner
            .symbols
            .intern(mneme_core::Value::symbol("imports"))
        {
            Ok(id) => id,
            Err(_) => return,
        };
        let a = match db.interner.symbols.intern(mneme_core::Value::string("a")) {
            Ok(id) => id,
            Err(_) => return,
        };
        let b = match db.interner.symbols.intern(mneme_core::Value::string("b")) {
            Ok(id) => id,
            Err(_) => return,
        };
        let c = match db.interner.symbols.intern(mneme_core::Value::string("c")) {
            Ok(id) => id,
            Err(_) => return,
        };

        let sid = match db.provenance.push_support(
            Interner::CANONICAL_RULE_IDX,
            crate::EpistemicStatus::Accepted,
            PRIMARY_VAULT_SET_ID,
            crate::provenance_arena::SupportCompleteness::Complete,
            &[],
            0,
        ) {
            Some(id) => id,
            None => return,
        };

        if let Some(rel) = db.relation_mut(rel_pred) {
            let part = rel.partition_mut(3);
            let _ = part.insert_new(
                &[calls, b, a],
                crate::EpistemicStatus::Accepted,
                crate::NodeOrigin::Canonical,
                sid,
                None,
            );
            let _ = part.insert_new(
                &[calls, c, a],
                crate::EpistemicStatus::Accepted,
                crate::NodeOrigin::Canonical,
                sid,
                None,
            );
            let _ = part.insert_new(
                &[imports, c, b],
                crate::EpistemicStatus::Accepted,
                crate::NodeOrigin::Canonical,
                sid,
                None,
            );

            let csr_key = ProjectedCsrKey {
                const_filters: vec![(0, calls)],
                key_col: 2,
                val_col: 1,
            };
            let csr = part.ensure_projected_csr(&csr_key, None);
            let (targets, rows) = csr.lookup(a);
            assert_eq!(targets.len(), 2);
            assert_eq!(rows.len(), 2);
            assert!(targets.contains(&b));
            assert!(targets.contains(&c));
            assert!(csr.lookup(b).0.is_empty());

            let trie = part.ensure_trie(&[0, 2, 1]);
            assert_eq!(trie.len(), 3);
            let range1 = trie.seek_range(0, trie.len(), 0, calls);
            assert!(range1.is_some());
            let Some((lo, hi)) = range1 else {
                return;
            };
            assert_eq!(hi - lo, 2);
            let range2 = trie.seek_range(lo, hi, 1, a);
            assert!(range2.is_some());
            let Some((lo2, hi2)) = range2 else {
                return;
            };
            assert_eq!(hi2 - lo2, 2);
        }
    }
}

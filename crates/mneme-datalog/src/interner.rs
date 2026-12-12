//! Dense integer interning tables for columnar Datalog evaluation.
//!
//! Maps `mneme_core::Value`, `RecordId`, `SourceKey`, vault aliases, predicate
//! names, and rule identifiers onto contiguous integer handles (`ValueId(u32)`,
//! `RecordIdIdx(u32)`, `SourceKeyId(u32)`, `VaultId(u16)`, `PredId(u16)`,
//! `RuleIdx(u16)`). Values are decoded back to `mneme_core::Value` only at
//! query projection, provenance rendering, or serialization boundaries.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

const EMPTY_BUCKET: u32 = u32::MAX;
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Default maximum number of distinct interned values in one [`SymbolTable`].
pub const DEFAULT_MAX_INTERNED_VALUES: u32 = u32::MAX - 1;

/// Dense 32-bit identifier for a [`mneme_core::Value`] within a [`SymbolTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValueId(pub u32);

/// Dense 32-bit identifier for a [`mneme_core::RecordId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordIdIdx(pub u32);

/// Dense 32-bit identifier for a [`crate::SourceKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceKeyId(pub u32);

/// Dense 16-bit identifier for an originating vault alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultId(pub u16);

/// Dense 16-bit identifier for a Datalog predicate name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PredId(pub u16);

/// Dense 16-bit identifier for a rule identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleIdx(pub u16);

/// Failure returned when an interning table exceeds its configured capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InternError {
    CapacityExceeded { table: &'static str, capacity: u32 },
}

impl std::fmt::Display for InternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InternError::CapacityExceeded { table, capacity } => {
                write!(f, "interner table `{table}` exceeded capacity {capacity}")
            }
        }
    }
}

impl std::error::Error for InternError {}

#[inline]
fn mix_u64(state: u64, word: u64) -> u64 {
    (state ^ word).wrapping_mul(FNV_PRIME)
}

#[inline]
fn mix_bytes(mut state: u64, bytes: &[u8]) -> u64 {
    state = mix_u64(state, bytes.len() as u64);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        state = mix_u64(state, u64::from_le_bytes(chunk));
    }
    if !rem.is_empty() {
        let mut tail = [0_u8; 8];
        for (slot, byte) in tail.iter_mut().zip(rem) {
            *slot = *byte;
        }
        state = mix_u64(state, u64::from_le_bytes(tail));
    }
    state
}

/// Deterministic 64-bit hash consistent with [`mneme_core::Value`]'s [`Eq`] semantics.
pub fn hash_value(value: &mneme_core::Value) -> u64 {
    hash_value_into(FNV_OFFSET_BASIS, value)
}

fn hash_value_into(state: u64, value: &mneme_core::Value) -> u64 {
    match value {
        mneme_core::Value::Boolean(flag) => mix_u64(mix_u64(state, 1), u64::from(*flag)),
        mneme_core::Value::Double(double) => mix_u64(mix_u64(state, 2), double.bits()),
        mneme_core::Value::SignedInteger(integer) => {
            if let Some(small) = integer.to_i64() {
                mix_u64(mix_u64(state, 3), small as u64)
            } else {
                let bytes = integer.as_bigint().to_signed_bytes_le();
                mix_bytes(mix_u64(state, 13), &bytes)
            }
        }
        mneme_core::Value::String(text) => mix_bytes(mix_u64(state, 4), text.as_bytes()),
        mneme_core::Value::ByteString(bytes) => mix_bytes(mix_u64(state, 5), bytes.as_slice()),
        mneme_core::Value::Symbol(symbol) => {
            mix_bytes(mix_u64(state, 6), symbol.as_str().as_bytes())
        }
        mneme_core::Value::Record(record) => {
            let mut next = mix_u64(state, 7);
            next = hash_value_into(next, record.label());
            next = mix_u64(next, record.fields().len() as u64);
            for field in record.fields() {
                next = hash_value_into(next, field);
            }
            next
        }
        mneme_core::Value::Sequence(items) => {
            let mut next = mix_u64(mix_u64(state, 8), items.len() as u64);
            for item in items {
                next = hash_value_into(next, item);
            }
            next
        }
        mneme_core::Value::Set(items) => {
            let mut next = mix_u64(mix_u64(state, 9), items.len() as u64);
            for item in items {
                next = hash_value_into(next, item);
            }
            next
        }
        mneme_core::Value::Dictionary(entries) => {
            let mut next = mix_u64(mix_u64(state, 10), entries.len() as u64);
            for (key, val) in entries {
                next = hash_value_into(next, key);
                next = hash_value_into(next, val);
            }
            next
        }
        mneme_core::Value::Embedded(inner) => hash_value_into(mix_u64(state, 11), inner),
    }
}

/// Evaluation-scoped interner mapping [`mneme_core::Value`] to dense [`ValueId`].
///
/// Backed by a contiguous `Vec<mneme_core::Value>` plus an open-addressed `u32`
/// hash index so each distinct `Value` is stored once with zero key duplication.
#[derive(Clone, Debug)]
pub struct SymbolTable {
    values: Vec<mneme_core::Value>,
    hashes: Vec<u64>,
    buckets: Vec<u32>,
    max_values: u32,
}

impl Default for SymbolTable {
    fn default() -> Self {
        Self::with_capacity_limit(DEFAULT_MAX_INTERNED_VALUES)
    }
}

impl SymbolTable {
    /// Create an empty symbol table bounded to `max_values` distinct entries.
    pub fn with_capacity_limit(max_values: u32) -> Self {
        Self {
            values: Vec::new(),
            hashes: Vec::new(),
            buckets: Vec::new(),
            max_values: max_values.min(DEFAULT_MAX_INTERNED_VALUES),
        }
    }

    /// Reconstruct a symbol table from an ordered vector of distinct values.
    pub fn from_values(
        values: Vec<mneme_core::Value>,
        max_values: u32,
    ) -> Result<Self, InternError> {
        let cap = max_values.min(DEFAULT_MAX_INTERNED_VALUES);
        if values.len() > cap as usize {
            return Err(InternError::CapacityExceeded {
                table: "symbols",
                capacity: cap,
            });
        }
        let mut table = Self::with_capacity_limit(cap);
        if values.is_empty() {
            return Ok(table);
        }
        let bucket_count = next_bucket_capacity(values.len());
        table.buckets = vec![EMPTY_BUCKET; bucket_count];
        table.hashes = Vec::with_capacity(values.len());
        table.values = values;
        let mask = bucket_count.saturating_sub(1);
        for (idx, value) in table.values.iter().enumerate() {
            let hash = hash_value(value);
            table.hashes.push(hash);
            let mut slot = (hash as usize) & mask;
            while let Some(entry) = table.buckets.get_mut(slot) {
                if *entry == EMPTY_BUCKET {
                    *entry = idx as u32;
                    break;
                }
                slot = (slot.wrapping_add(1)) & mask;
            }
        }
        Ok(table)
    }

    /// Number of distinct interned values.
    #[inline]
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the symbol table contains no values.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Configured maximum distinct value capacity.
    #[inline]
    pub const fn max_values(&self) -> u32 {
        self.max_values
    }

    /// Borrow all interned values in dense ID order.
    #[inline]
    pub fn as_slice(&self) -> &[mneme_core::Value] {
        &self.values
    }

    /// Look up the [`mneme_core::Value`] for `id`.
    #[inline]
    pub fn get(&self, id: ValueId) -> Option<&mneme_core::Value> {
        self.values.get(id.0 as usize)
    }

    /// Look up `value` without inserting or allocating.
    pub fn lookup(&self, value: &mneme_core::Value) -> Option<ValueId> {
        if self.buckets.is_empty() {
            return None;
        }
        let hash = hash_value(value);
        let mask = self.buckets.len().saturating_sub(1);
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = *self.buckets.get(slot)?;
            if entry == EMPTY_BUCKET {
                return None;
            }
            let idx = entry as usize;
            if self.hashes.get(idx).copied() == Some(hash)
                && self
                    .values
                    .get(idx)
                    .is_some_and(|existing| existing == value)
            {
                return Some(ValueId(entry));
            }
            slot = (slot.wrapping_add(1)) & mask;
        }
    }

    /// Intern an owned [`mneme_core::Value`], returning its dense [`ValueId`].
    pub fn intern(&mut self, value: mneme_core::Value) -> Result<ValueId, InternError> {
        if let Some(existing) = self.lookup(&value) {
            return Ok(existing);
        }
        let hash = hash_value(&value);
        self.intern_with_hash(hash, value)
    }

    /// Intern a borrowed [`mneme_core::Value`], cloning only on a miss.
    pub fn intern_ref(&mut self, value: &mneme_core::Value) -> Result<ValueId, InternError> {
        let hash = hash_value(value);
        if !self.buckets.is_empty() {
            let mask = self.buckets.len().saturating_sub(1);
            let mut slot = (hash as usize) & mask;
            while let Some(&entry) = self.buckets.get(slot) {
                if entry == EMPTY_BUCKET {
                    break;
                }
                let idx = entry as usize;
                if self.hashes.get(idx).copied() == Some(hash)
                    && self
                        .values
                        .get(idx)
                        .is_some_and(|existing| existing == value)
                {
                    return Ok(ValueId(entry));
                }
                slot = (slot.wrapping_add(1)) & mask;
            }
        }
        self.intern_with_hash(hash, value.clone())
    }

    fn intern_with_hash(
        &mut self,
        hash: u64,
        value: mneme_core::Value,
    ) -> Result<ValueId, InternError> {
        self.ensure_capacity_for_one()?;
        let mask = self.buckets.len().saturating_sub(1);
        let mut slot = (hash as usize) & mask;
        loop {
            let Some(&entry) = self.buckets.get(slot) else {
                return Err(InternError::CapacityExceeded {
                    table: "symbols",
                    capacity: self.max_values,
                });
            };
            if entry == EMPTY_BUCKET {
                let id = u32::try_from(self.values.len()).map_err(|_| {
                    InternError::CapacityExceeded {
                        table: "symbols",
                        capacity: self.max_values,
                    }
                })?;
                if id >= self.max_values {
                    return Err(InternError::CapacityExceeded {
                        table: "symbols",
                        capacity: self.max_values,
                    });
                }
                self.values.push(value);
                self.hashes.push(hash);
                if let Some(bucket) = self.buckets.get_mut(slot) {
                    *bucket = id;
                }
                return Ok(ValueId(id));
            }
            let idx = entry as usize;
            if self.hashes.get(idx).copied() == Some(hash)
                && self
                    .values
                    .get(idx)
                    .is_some_and(|existing| existing == &value)
            {
                return Ok(ValueId(entry));
            }
            slot = (slot.wrapping_add(1)) & mask;
        }
    }

    fn ensure_capacity_for_one(&mut self) -> Result<(), InternError> {
        let needed = self.values.len().saturating_add(1);
        if needed > self.max_values as usize {
            return Err(InternError::CapacityExceeded {
                table: "symbols",
                capacity: self.max_values,
            });
        }
        if self.buckets.is_empty()
            || needed.saturating_mul(10) >= self.buckets.len().saturating_mul(6)
        {
            let next_len = if self.buckets.is_empty() {
                64
            } else {
                self.buckets.len().saturating_mul(2)
            };
            self.rehash(next_len);
        }
        Ok(())
    }

    fn rehash(&mut self, new_bucket_count: usize) {
        let mut next = vec![EMPTY_BUCKET; new_bucket_count];
        let mask = new_bucket_count.saturating_sub(1);
        for (idx, &hash) in self.hashes.iter().enumerate() {
            let mut slot = (hash as usize) & mask;
            while let Some(entry) = next.get_mut(slot) {
                if *entry == EMPTY_BUCKET {
                    *entry = idx as u32;
                    break;
                }
                slot = (slot.wrapping_add(1)) & mask;
            }
        }
        self.buckets = next;
    }

    /// Compute canonical lexicographic rank for every interned [`ValueId`].
    ///
    /// For any valid `a, b: ValueId`, `ranks[a.0].cmp(&ranks[b.0])` equals
    /// `self.get(a).cmp(&self.get(b))`, preserving exact `BTreeMap<FactKey, _>`
    /// canonical ordering using pure `u32` comparisons.
    pub fn canonical_ranks(&self) -> Vec<u32> {
        let len = self.values.len();
        let mut order: Vec<u32> = (0..len as u32).collect();
        order.sort_unstable_by(|&a, &b| {
            let left = self.values.get(a as usize);
            let right = self.values.get(b as usize);
            left.cmp(&right)
        });
        let mut ranks = vec![0_u32; len];
        for (rank, &id) in order.iter().enumerate() {
            if let Some(slot) = ranks.get_mut(id as usize) {
                *slot = rank as u32;
            }
        }
        ranks
    }

    /// Compare two interned values according to [`mneme_core::Value`]'s total order.
    #[inline]
    pub fn compare_ids(&self, left: ValueId, right: ValueId) -> std::cmp::Ordering {
        if left == right {
            return std::cmp::Ordering::Equal;
        }
        self.get(left).cmp(&self.get(right))
    }
}

fn next_bucket_capacity(count: usize) -> usize {
    let min_buckets = count.saturating_mul(10) / 6 + 1;
    min_buckets.next_power_of_two().max(64)
}

/// Complete set of dense interning tables for one columnar evaluation or
/// persistent standing view.
#[derive(Clone, Debug)]
pub struct Interner {
    pub symbols: SymbolTable,
    records: Vec<mneme_core::RecordId>,
    record_lookup: std::collections::HashMap<mneme_core::RecordId, RecordIdIdx>,
    record_value_ids: std::collections::HashMap<mneme_core::RecordId, ValueId>,
    sources: Vec<crate::SourceKey>,
    source_lookup: std::collections::HashMap<crate::SourceKey, SourceKeyId>,
    vaults: Vec<String>,
    vault_lookup: std::collections::HashMap<String, VaultId>,
    predicates: Vec<String>,
    pred_lookup: std::collections::HashMap<String, PredId>,
    rules: Vec<String>,
    rule_lookup: std::collections::HashMap<String, RuleIdx>,
}

impl Default for Interner {
    fn default() -> Self {
        Self::with_symbol_limit(DEFAULT_MAX_INTERNED_VALUES)
    }
}

impl Interner {
    /// Pre-seeded vault ID for [`crate::PRIMARY_VAULT_ALIAS`].
    pub const PRIMARY_VAULT_ID: VaultId = VaultId(0);

    /// Pre-seeded rule ID for [`crate::lineage::CANONICAL_RULE_ID`].
    pub const CANONICAL_RULE_IDX: RuleIdx = RuleIdx(0);

    /// Create an empty interner with a symbol table capacity ceiling.
    pub fn with_symbol_limit(max_values: u32) -> Self {
        let mut vaults = Vec::with_capacity(4);
        let mut vault_lookup = std::collections::HashMap::with_capacity(4);
        vaults.push(crate::PRIMARY_VAULT_ALIAS.to_owned());
        vault_lookup.insert(
            crate::PRIMARY_VAULT_ALIAS.to_owned(),
            Self::PRIMARY_VAULT_ID,
        );

        let mut rules = Vec::with_capacity(16);
        let mut rule_lookup = std::collections::HashMap::with_capacity(16);
        rules.push(crate::lineage::CANONICAL_RULE_ID.to_owned());
        rule_lookup.insert(
            crate::lineage::CANONICAL_RULE_ID.to_owned(),
            Self::CANONICAL_RULE_IDX,
        );

        Self {
            symbols: SymbolTable::with_capacity_limit(max_values),
            records: Vec::new(),
            record_lookup: std::collections::HashMap::new(),
            record_value_ids: std::collections::HashMap::new(),
            sources: Vec::new(),
            source_lookup: std::collections::HashMap::new(),
            vaults,
            vault_lookup,
            predicates: Vec::new(),
            pred_lookup: std::collections::HashMap::new(),
            rules,
            rule_lookup,
        }
    }

    /// Reconstruct an interner from persisted component vectors.
    pub fn from_parts(
        symbols: SymbolTable,
        records: Vec<mneme_core::RecordId>,
        sources: Vec<crate::SourceKey>,
        vaults: Vec<String>,
        predicates: Vec<String>,
        rules: Vec<String>,
    ) -> Result<Self, InternError> {
        let mut record_lookup = std::collections::HashMap::with_capacity(records.len());
        for (idx, &rec) in records.iter().enumerate() {
            let id = u32::try_from(idx).map_err(|_| InternError::CapacityExceeded {
                table: "records",
                capacity: u32::MAX,
            })?;
            record_lookup.insert(rec, RecordIdIdx(id));
        }
        let mut source_lookup = std::collections::HashMap::with_capacity(sources.len());
        for (idx, &src) in sources.iter().enumerate() {
            let id = u32::try_from(idx).map_err(|_| InternError::CapacityExceeded {
                table: "sources",
                capacity: u32::MAX,
            })?;
            source_lookup.insert(src, SourceKeyId(id));
        }
        let mut vault_lookup = std::collections::HashMap::with_capacity(vaults.len());
        for (idx, vault) in vaults.iter().enumerate() {
            let id = u16::try_from(idx).map_err(|_| InternError::CapacityExceeded {
                table: "vaults",
                capacity: u32::from(u16::MAX),
            })?;
            vault_lookup.insert(vault.clone(), VaultId(id));
        }
        let mut pred_lookup = std::collections::HashMap::with_capacity(predicates.len());
        for (idx, pred) in predicates.iter().enumerate() {
            let id = u16::try_from(idx).map_err(|_| InternError::CapacityExceeded {
                table: "predicates",
                capacity: u32::from(u16::MAX),
            })?;
            pred_lookup.insert(pred.clone(), PredId(id));
        }
        let mut rule_lookup = std::collections::HashMap::with_capacity(rules.len());
        for (idx, rule) in rules.iter().enumerate() {
            let id = u16::try_from(idx).map_err(|_| InternError::CapacityExceeded {
                table: "rules",
                capacity: u32::from(u16::MAX),
            })?;
            rule_lookup.insert(rule.clone(), RuleIdx(id));
        }
        Ok(Self {
            symbols,
            records,
            record_lookup,
            record_value_ids: std::collections::HashMap::new(),
            sources,
            source_lookup,
            vaults,
            vault_lookup,
            predicates,
            pred_lookup,
            rules,
            rule_lookup,
        })
    }

    /// Intern a `RecordId` into its dense [`RecordIdIdx`].
    pub fn intern_record(
        &mut self,
        record: mneme_core::RecordId,
    ) -> Result<RecordIdIdx, InternError> {
        if let Some(&idx) = self.record_lookup.get(&record) {
            return Ok(idx);
        }
        let next =
            u32::try_from(self.records.len()).map_err(|_| InternError::CapacityExceeded {
                table: "records",
                capacity: u32::MAX - 1,
            })?;
        if next == u32::MAX {
            return Err(InternError::CapacityExceeded {
                table: "records",
                capacity: u32::MAX - 1,
            });
        }
        let idx = RecordIdIdx(next);
        self.records.push(record);
        self.record_lookup.insert(record, idx);
        Ok(idx)
    }

    /// Intern `record.to_value()` directly, caching `RecordId -> ValueId` so
    /// repeated references avoid constructing temporary `Value` objects.
    pub fn intern_record_value(
        &mut self,
        record: mneme_core::RecordId,
    ) -> Result<ValueId, InternError> {
        if let Some(&vid) = self.record_value_ids.get(&record) {
            return Ok(vid);
        }
        let vid = self.symbols.intern(record.to_value())?;
        self.record_value_ids.insert(record, vid);
        Ok(vid)
    }

    #[inline]
    pub fn get_record(&self, idx: RecordIdIdx) -> Option<mneme_core::RecordId> {
        self.records.get(idx.0 as usize).copied()
    }

    #[inline]
    pub fn records_slice(&self) -> &[mneme_core::RecordId] {
        &self.records
    }

    /// Intern a [`crate::SourceKey`] into its dense [`SourceKeyId`].
    pub fn intern_source(&mut self, source: crate::SourceKey) -> Result<SourceKeyId, InternError> {
        if let Some(&idx) = self.source_lookup.get(&source) {
            return Ok(idx);
        }
        let next =
            u32::try_from(self.sources.len()).map_err(|_| InternError::CapacityExceeded {
                table: "sources",
                capacity: u32::MAX - 1,
            })?;
        let idx = SourceKeyId(next);
        self.sources.push(source);
        self.source_lookup.insert(source, idx);
        Ok(idx)
    }

    #[inline]
    pub fn get_source(&self, idx: SourceKeyId) -> Option<crate::SourceKey> {
        self.sources.get(idx.0 as usize).copied()
    }

    #[inline]
    pub fn sources_slice(&self) -> &[crate::SourceKey] {
        &self.sources
    }

    /// Intern a vault alias into its dense [`VaultId`].
    pub fn intern_vault(&mut self, vault: &str) -> Result<VaultId, InternError> {
        if let Some(&idx) = self.vault_lookup.get(vault) {
            return Ok(idx);
        }
        let next = u16::try_from(self.vaults.len()).map_err(|_| InternError::CapacityExceeded {
            table: "vaults",
            capacity: u32::from(u16::MAX),
        })?;
        let idx = VaultId(next);
        self.vaults.push(vault.to_owned());
        self.vault_lookup.insert(vault.to_owned(), idx);
        Ok(idx)
    }

    #[inline]
    pub fn get_vault(&self, idx: VaultId) -> Option<&str> {
        self.vaults.get(usize::from(idx.0)).map(String::as_str)
    }

    #[inline]
    pub fn vaults_slice(&self) -> &[String] {
        &self.vaults
    }

    /// Intern a predicate name into its dense [`PredId`].
    pub fn intern_predicate(&mut self, predicate: &str) -> Result<PredId, InternError> {
        if let Some(&idx) = self.pred_lookup.get(predicate) {
            return Ok(idx);
        }
        let next =
            u16::try_from(self.predicates.len()).map_err(|_| InternError::CapacityExceeded {
                table: "predicates",
                capacity: u32::from(u16::MAX),
            })?;
        let idx = PredId(next);
        self.predicates.push(predicate.to_owned());
        self.pred_lookup.insert(predicate.to_owned(), idx);
        Ok(idx)
    }

    #[inline]
    pub fn lookup_predicate(&self, predicate: &str) -> Option<PredId> {
        self.pred_lookup.get(predicate).copied()
    }

    #[inline]
    pub fn get_predicate(&self, idx: PredId) -> Option<&str> {
        self.predicates.get(usize::from(idx.0)).map(String::as_str)
    }

    #[inline]
    pub fn predicates_slice(&self) -> &[String] {
        &self.predicates
    }

    /// Intern a rule identifier into its dense [`RuleIdx`].
    pub fn intern_rule(&mut self, rule_id: &str) -> Result<RuleIdx, InternError> {
        if let Some(&idx) = self.rule_lookup.get(rule_id) {
            return Ok(idx);
        }
        let next = u16::try_from(self.rules.len()).map_err(|_| InternError::CapacityExceeded {
            table: "rules",
            capacity: u32::from(u16::MAX),
        })?;
        let idx = RuleIdx(next);
        self.rules.push(rule_id.to_owned());
        self.rule_lookup.insert(rule_id.to_owned(), idx);
        Ok(idx)
    }

    #[inline]
    pub fn get_rule(&self, idx: RuleIdx) -> Option<&str> {
        self.rules.get(usize::from(idx.0)).map(String::as_str)
    }

    #[inline]
    pub fn rules_slice(&self) -> &[String] {
        &self.rules
    }

    /// Decode a slice of [`ValueId`] back into `Vec<mneme_core::Value>`.
    pub fn decode_tuple(&self, ids: &[ValueId]) -> Option<Vec<mneme_core::Value>> {
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            out.push(self.symbols.get(id)?.clone());
        }
        Some(out)
    }

    /// Look up a full tuple of [`mneme_core::Value`] without inserting.
    pub fn lookup_tuple(&self, values: &[mneme_core::Value]) -> Option<Vec<ValueId>> {
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            out.push(self.symbols.lookup(value)?);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_table_intern_lookup_and_canonical_ranks() {
        let mut table = SymbolTable::default();
        let values = vec![
            mneme_core::Value::string("zebra"),
            mneme_core::Value::integer(42),
            mneme_core::Value::symbol("calls"),
            mneme_core::Value::Boolean(true),
            mneme_core::Value::string("alpha"),
            mneme_core::Value::Double(mneme_core::Double::new(3.5)),
        ];
        let mut ids = Vec::new();
        for value in &values {
            let id = match table.intern_ref(value) {
                Ok(id) => id,
                Err(error) => {
                    assert_eq!(error.to_string(), "");
                    return;
                }
            };
            ids.push(id);
        }
        // Re-interning produces identical IDs.
        for (value, &expected) in values.iter().zip(&ids) {
            assert_eq!(table.lookup(value), Some(expected));
            assert_eq!(table.intern_ref(value), Ok(expected));
        }
        // Canonical ranks match Value::cmp for every pair.
        let ranks = table.canonical_ranks();
        for &a in &ids {
            for &b in &ids {
                assert_eq!(
                    ranks[a.0 as usize].cmp(&ranks[b.0 as usize]),
                    table.compare_ids(a, b)
                );
            }
        }
    }

    #[test]
    fn symbol_table_fails_closed_at_capacity() {
        let mut table = SymbolTable::with_capacity_limit(2);
        assert_eq!(table.intern(mneme_core::Value::integer(1)), Ok(ValueId(0)));
        assert_eq!(table.intern(mneme_core::Value::integer(2)), Ok(ValueId(1)));
        // Duplicate still succeeds at capacity.
        assert_eq!(table.intern(mneme_core::Value::integer(1)), Ok(ValueId(0)));
        // Distinct value fails closed.
        assert_eq!(
            table.intern(mneme_core::Value::integer(3)),
            Err(InternError::CapacityExceeded {
                table: "symbols",
                capacity: 2,
            })
        );
    }

    #[test]
    fn symbol_table_roundtrips_from_values_across_rehash() {
        let mut table = SymbolTable::default();
        for i in 0..500_i64 {
            assert!(table.intern(mneme_core::Value::integer(i)).is_ok());
            assert!(
                table
                    .intern(mneme_core::Value::string(format!("sym-{i}")))
                    .is_ok()
            );
        }
        let rebuilt =
            SymbolTable::from_values(table.as_slice().to_vec(), DEFAULT_MAX_INTERNED_VALUES);
        assert!(rebuilt.is_ok());
        if let Ok(rebuilt) = rebuilt {
            assert_eq!(rebuilt.len(), table.len());
            for (idx, val) in table.as_slice().iter().enumerate() {
                assert_eq!(rebuilt.lookup(val), Some(ValueId(idx as u32)));
            }
        }
    }
}

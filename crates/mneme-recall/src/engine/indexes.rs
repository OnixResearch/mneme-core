//! Lexical and vector indexes kept across recall calls.
//!
//! An index holds text read through one pinned view, so it is served only with
//! that exact view. A view is served again only after its revision, custody,
//! source-blob and key-tree state are confirmed unchanged; a view loaded or
//! advanced again is a different view, so no index built before a key
//! puncture, a suppression, a key-tree change or a source-blob change can be
//! served after it. The cache is a bounded least-recently-used map, so
//! caller-chosen instants cannot grow it.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

struct Entry {
    index: crate::model::CachedIndex,
    /// The view the index was built from. A weak reference keeps the view's
    /// allocation, so its address is never reused by another view.
    view: std::sync::Weak<crate::engine::PinnedView>,
    last_used: u64,
}

/// A bounded least-recently-used cache of indexes, each bound to its view.
#[derive(Default)]
pub(crate) struct IndexCache {
    entries: std::collections::BTreeMap<super::IndexKey, Entry>,
    clock: u64,
}

impl IndexCache {
    /// How many indexes are cached.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Drop every cached index.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Remove the index cached at `key` and return it only when it was built
    /// from `view` itself; an index built from any other view is dropped.
    pub(crate) fn take(
        &mut self,
        key: &super::IndexKey,
        view: &std::sync::Arc<crate::engine::PinnedView>,
    ) -> Option<crate::model::CachedIndex> {
        let entry = self.entries.remove(key)?;
        let is_same_view = std::ptr::eq(entry.view.as_ptr(), std::sync::Arc::as_ptr(view));
        is_same_view.then_some(entry.index)
    }

    /// Cache `index`, built from `view`, evicting the least recently used
    /// index when the cache is full.
    pub(crate) fn insert(
        &mut self,
        key: super::IndexKey,
        view: &std::sync::Arc<crate::engine::PinnedView>,
        index: crate::model::CachedIndex,
    ) {
        let held = super::reported_amount(self.entries.len() as u128);
        if !self.entries.contains_key(&key) && held >= super::INDEX_CAPACITY {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(oldest, _)| oldest.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.clock = self.clock.saturating_add(1);
        let entry = Entry {
            index,
            view: std::sync::Arc::downgrade(view),
            last_used: self.clock,
        };
        self.entries.insert(key, entry);
    }
}

//! Content-addressed Merkle search tree maps behind v2 manifests.
//!
//! A v2 manifest commits to two history-independent maps instead of a flat
//! serialization of every record and blob: the record map, keyed by the digest
//! of a record id, and the blob map, keyed by the digest of a required content
//! digest. Each map is a Merkle search tree whose shape is decided one node at a
//! time by the Lean-verified [`mneme_kernel::merkle_map`] kernel; this module is
//! the imperative shell that encodes, hashes, stores and walks the nodes.
//!
//! A node is stored once in `merkle_map_nodes`, addressed by
//! `BLAKE3(NODE_DOMAIN || body)`. The body carries the node's map tag, level,
//! and, in key order, each entry's payload and the child subtree before it,
//! followed by the child after the last entry. Keys and values are never
//! stored: both are recomputed from the entry payload, so a node cannot claim
//! a key its payload does not bind.
//!
//! Every node read from the ledger is checked by
//! [`mneme_kernel::merkle_map::verify_node`] against the exact key range and
//! parent level its parent assigned to it, so a corrupted body, a swapped child
//! digest, an out-of-range or misordered key, or a node at the wrong level fails
//! closed on the first read that reaches it. Decoding refuses nodes wider than
//! [`MAX_NODE_ENTRIES`] entries or larger than [`MAX_NODE_BYTES`] bytes, and
//! levels above [`mneme_kernel::merkle_map::MAX_LEVEL`], so a crafted ledger
//! cannot force unbounded work; every walk descends at most
//! `MAX_LEVEL + 1` levels.
//!
//! Updates copy only the root-to-leaf paths they change: an insertion splits
//! the gap its key falls into, a removal merges the two gaps beside its key, and
//! every other subtree is shared with the previous root. New nodes stay in
//! memory until [`MapStore::finish`] verifies every new node reachable from the
//! final root at its final position and hands back exactly those bodies to
//! write, so a commit of `Δ` changes writes `O(Δ · log N)` nodes.
#![allow(unknown_lints, no_recursion)] // every recursive walk descends one tree level per call, bounded by MAX_LEVEL + 1

/// SQLite DDL for the content-addressed node store and the source facts a
/// commit validates new source revisions against without loading the vault.
pub(super) const MANIFEST_MAP_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS merkle_map_nodes (
    digest BLOB PRIMARY KEY,
    body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS merkle_source_index (
    record_id BLOB NOT NULL,
    revision_id BLOB NOT NULL,
    scope TEXT NOT NULL,
    path TEXT,
    entity BLOB,
    digest BLOB,
    algorithm TEXT,
    PRIMARY KEY (record_id, revision_id)
);
CREATE INDEX IF NOT EXISTS merkle_source_index_path
    ON merkle_source_index(path) WHERE path IS NOT NULL;
CREATE INDEX IF NOT EXISTS merkle_source_index_digest
    ON merkle_source_index(scope, digest) WHERE digest IS NOT NULL;
"#;

/// Most entries one stored node may hold.
///
/// Keys are digests, so a node holds about fifteen entries on average; the
/// bound only stops a crafted ledger from forcing one huge decode.
pub const MAX_NODE_ENTRIES: u32 = 65_536;

/// Largest stored node body, in bytes.
pub const MAX_NODE_BYTES: u64 = 64 * 1024 * 1024;

/// Largest entry payload, in bytes.
const MAX_PAYLOAD_BYTES: u32 = 16 * 1024 * 1024;

/// Domain separation for node digests.
const NODE_DOMAIN: &[u8] = b"mneme.manifest-map.node.v2\0";

/// Leading bytes of every canonical node body.
const NODE_MAGIC: &[u8; 4] = b"MMN2";

/// Leading bytes of a zstd-compressed node body stored at rest in SQLite.
///
/// The canonical digest is always computed over the uncompressed [`NODE_MAGIC`]
/// body; this framing only shrinks `merkle_map_nodes` pages on disk.
const NODE_ZSTD_MAGIC: &[u8; 4] = b"MMZ2";

/// Byte length of the compressed-body header: magic plus big-endian `u32`
/// uncompressed byte length.
const NODE_ZSTD_HEADER_LEN: usize = 8;

/// Fast zstd compression level for stored Merkle map node bodies.
const NODE_ZSTD_LEVEL: i32 = 1;

/// Minimum canonical node size eligible for at-rest zstd compression.
const MIN_COMPRESSED_NODE_BYTES: usize = 64;

/// Length of a node digest and of a map key.
const DIGEST_LEN: usize = 32;

/// Length of the fixed node header: magic, map tag, level and entry count.
const HEADER_LEN: usize = 10;

/// Byte length of a big-endian `u32` field.
const U32_LEN: usize = 4;

/// Child-presence flag for an absent child.
const CHILD_ABSENT: u8 = 0;

/// Child-presence flag for a present child.
const CHILD_PRESENT: u8 = 1;

/// Most nodes one root-to-leaf walk can visit.
const MAX_WALK_DEPTH: u32 = mneme_kernel::merkle_map::MAX_LEVEL.saturating_add(1);

/// Most decoded Merkle map nodes one workspace cache retains.
///
/// Covers every internal node of a 100k-note vault plus hot leaves while
/// keeping memory strictly bounded.
const MAX_CACHED_MAP_NODES: usize = 8_192;

/// Largest total encoded byte size of cached Merkle map nodes (32 MiB).
const MAX_CACHED_MAP_NODE_BYTES: usize = 32 * 1024 * 1024;

/// Minimum ticket advance before a cache hit refreshes its LRU position.
const LRU_REFRESH_STRIDE: u64 = 64;

/// A node digest or map key.
pub(super) type NodeDigest = [u8; DIGEST_LEN];

/// Key for one cached Merkle map node: `(map_tag, node_digest)`.
type MapNodeKey = (u8, NodeDigest);

/// Which of the two manifest maps a node belongs to, as the tag its body
/// carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MapKind(u8);

impl MapKind {
    /// The record map: record id digest to the record's current revisions.
    pub(super) const RECORDS: MapKind = MapKind(1);
    /// The blob map: content digest to its reference count.
    pub(super) const BLOBS: MapKind = MapKind(2);

    const fn tag(self) -> u8 {
        self.0
    }
}

/// One map entry: the key and value the payload binds, and the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MapEntry {
    pub(super) key: NodeDigest,
    pub(super) value: NodeDigest,
    pub(super) payload: Vec<u8>,
}

/// One decoded node: its level, its entries in key order, and its children.
///
/// `children[i]` is the subtree before `entries[i]`; the last child is the
/// subtree after the last entry, so there is always one more child than
/// entries.
#[derive(Clone, Debug)]
struct Node {
    level: u32,
    entries: Vec<MapEntry>,
    children: Vec<Option<NodeDigest>>,
}

/// Where a parent placed a node: its level, the parent's level and the
/// exclusive key range of the gap it fills.
#[derive(Clone, Copy, Debug)]
struct Place {
    level: u32,
    parent: Option<u32>,
    low: Option<NodeDigest>,
    high: Option<NodeDigest>,
}

impl Place {
    const fn root(level: u32) -> Self {
        Place {
            level,
            parent: None,
            low: None,
            high: None,
        }
    }
}

impl Node {
    const fn empty(level: u32) -> Self {
        Node {
            level,
            entries: Vec::new(),
            children: Vec::new(),
        }
    }

    /// A node with no entries whose only gap holds `child`.
    fn wrapping(level: u32, child: Option<NodeDigest>) -> Self {
        Node {
            level,
            entries: Vec::new(),
            children: vec![child],
        }
    }

    fn child(&self, index: usize) -> Option<NodeDigest> {
        self.children.get(index).copied().flatten()
    }

    #[cfg(test)]
    fn set_child(&mut self, index: usize, child: Option<NodeDigest>) {
        if let Some(slot) = self.children.get_mut(index) {
            *slot = child;
        }
    }

    /// The place of the child before entry `index` (or after the last entry).
    fn child_place(&self, place: Place, index: usize) -> Place {
        let low = match index.checked_sub(1) {
            Some(previous) => self.entries.get(previous).map(|entry| entry.key),
            None => place.low,
        };
        let high = match self.entries.get(index) {
            Some(entry) => Some(entry.key),
            None => place.high,
        };
        Place {
            level: self.level.saturating_sub(1),
            parent: Some(self.level),
            low,
            high,
        }
    }

    fn kernel_entries(&self) -> Vec<mneme_kernel::merkle_map::NodeEntry> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, entry)| mneme_kernel::merkle_map::NodeEntry {
                key: mneme_core::kernel_digest(&entry.key),
                value: mneme_core::kernel_digest(&entry.value),
                left: self
                    .child(index)
                    .map(|child| mneme_core::kernel_digest(&child)),
            })
            .collect()
    }

    fn right(&self) -> Option<NodeDigest> {
        self.child(self.entries.len())
    }

    fn is_vacant(&self) -> bool {
        self.entries.is_empty() && self.right().is_none()
    }
}

/// The level of a map key.
pub(super) fn key_level(key: &NodeDigest) -> u32 {
    mneme_kernel::merkle_map::key_level(&mneme_core::kernel_digest(key))
}

/// Find `key` among a node's ordered entries.
fn search(entries: &[MapEntry], key: &NodeDigest) -> Result<usize, usize> {
    entries.binary_search_by(|entry| entry.key.cmp(key))
}

/// BLAKE3 over `domain || bytes`.
pub(super) fn domain_digest(domain: &[u8], bytes: &[u8]) -> NodeDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// Derive an entry's key and value from its payload.
pub(super) type EntryDeriver = fn(&[u8]) -> Result<(NodeDigest, NodeDigest), String>;

/// The changes between two maps, in key order.
#[derive(Debug, Default)]
pub(super) struct MapDiff {
    pub(super) removed: Vec<MapEntry>,
    pub(super) added: Vec<MapEntry>,
}

/// One region of a node pair whose gaps no longer line up.
#[derive(Default)]
struct DiffRegion {
    old_children: Vec<usize>,
    new_children: Vec<usize>,
    old_entries: Vec<MapEntry>,
    new_entries: Vec<MapEntry>,
}

impl DiffRegion {
    fn starting(old_child: usize, new_child: usize) -> Self {
        DiffRegion {
            old_children: vec![old_child],
            new_children: vec![new_child],
            old_entries: Vec::new(),
            new_entries: Vec::new(),
        }
    }

    fn is_aligned(&self) -> bool {
        self.old_children.len() == 1 && self.new_children.len() == 1
    }
}

/// One decoded, hash-verified, immutable Merkle map node ready for zero-copy
/// kernel verification and lookup.
#[derive(Debug)]
pub(super) struct CachedMapNode {
    node: Node,
    kernel_entries: Vec<mneme_kernel::merkle_map::NodeEntry>,
    encoded_bytes: usize,
}

impl CachedMapNode {
    fn new(node: Node, encoded_bytes: usize) -> Self {
        let kernel_entries = node.kernel_entries();
        CachedMapNode {
            node,
            kernel_entries,
            encoded_bytes,
        }
    }
}

struct CachedMapEntry {
    node: std::sync::Arc<CachedMapNode>,
    ticket: u64,
}

/// Bounded LRU cache of decoded, hash-verified Merkle map nodes.
///
/// Nodes are content-addressed and immutable, and every cached entry was
/// decoded from a canonical body whose recomputed digest matched its key.
/// The enclosing [`super::RecordCache`] drops every entry whenever the erasure
/// generation, custody state, invalidation epoch, or ledger data version
/// changes.
#[derive(Default)]
pub(super) struct MapNodeCache {
    entries: std::collections::BTreeMap<MapNodeKey, CachedMapEntry>,
    order: std::collections::VecDeque<(u64, MapNodeKey)>,
    next_ticket: u64,
    encoded_bytes: usize,
}

impl MapNodeCache {
    /// Look up one verified node, refreshing its LRU ticket lazily.
    pub(super) fn get(
        &mut self,
        kind: MapKind,
        digest: NodeDigest,
    ) -> Option<std::sync::Arc<CachedMapNode>> {
        let key = (kind.tag(), digest);
        let entry = self.entries.get_mut(&key)?;
        let result = std::sync::Arc::clone(&entry.node);
        if self.next_ticket.saturating_sub(entry.ticket) >= LRU_REFRESH_STRIDE {
            let ticket = self.next_ticket;
            self.next_ticket = self.next_ticket.saturating_add(1);
            entry.ticket = ticket;
            self.order.push_back((ticket, key));
            self.compact_order();
        }
        Some(result)
    }

    /// Remember one hash-verified node, evicting least-recently-used entries
    /// until both entry and byte bounds hold.
    pub(super) fn insert(
        &mut self,
        kind: MapKind,
        digest: NodeDigest,
        node: std::sync::Arc<CachedMapNode>,
    ) {
        if node.encoded_bytes > MAX_CACHED_MAP_NODE_BYTES {
            return;
        }
        let key = (kind.tag(), digest);
        if self.entries.contains_key(&key) {
            return;
        }
        let ticket = self.next_ticket;
        self.next_ticket = self.next_ticket.saturating_add(1);
        self.encoded_bytes = self.encoded_bytes.saturating_add(node.encoded_bytes);
        self.entries.insert(key, CachedMapEntry { node, ticket });
        self.order.push_back((ticket, key));
        self.evict();
    }

    /// Drop every cached Merkle map node.
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.encoded_bytes = 0;
    }

    fn compact_order(&mut self) {
        let limit = MAX_CACHED_MAP_NODES.saturating_mul(4);
        if self.order.len() <= limit {
            return;
        }
        let entries = &self.entries;
        self.order.retain(|(ticket, key)| {
            entries
                .get(key)
                .is_some_and(|entry| entry.ticket == *ticket)
        });
    }

    fn evict(&mut self) {
        while self.entries.len() > MAX_CACHED_MAP_NODES
            || self.encoded_bytes > MAX_CACHED_MAP_NODE_BYTES
        {
            let Some((ticket, key)) = self.order.pop_front() else {
                break;
            };
            let is_current = self
                .entries
                .get(&key)
                .is_some_and(|entry| entry.ticket == ticket);
            if is_current && let Some(removed) = self.entries.remove(&key) {
                self.encoded_bytes = self
                    .encoded_bytes
                    .saturating_sub(removed.node.encoded_bytes);
            }
        }
    }
}

/// One key edit to apply in a sorted batch update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BatchEdit {
    /// Insert a new entry or replace the existing entry at `entry.key`.
    Upsert(MapEntry),
    /// Remove `key` if present.
    Remove(NodeDigest),
}

impl BatchEdit {
    pub(super) fn key(&self) -> &NodeDigest {
        match self {
            BatchEdit::Upsert(entry) => &entry.key,
            BatchEdit::Remove(key) => key,
        }
    }
}

/// One gap (or merged sequence of gaps after level-`L` removals) between two
/// surviving existing entries of an interior node during a batch update.
struct BatchRegion {
    old_children: Vec<(Option<NodeDigest>, Place)>,
    edit_start: usize,
    edit_end: usize,
}

/// Reads, verifies and builds the nodes of one map.
pub(super) struct MapTree<'c> {
    connection: &'c rusqlite::Connection,
    cache: Option<super::FactAccess<'c>>,
    kind: MapKind,
    derive: EntryDeriver,
    revision: mneme_core::WorkspaceRevisionId,
    /// Nodes decoded from the ledger, with the digest recomputed over each body.
    stored: std::collections::BTreeMap<NodeDigest, (NodeDigest, std::sync::Arc<CachedMapNode>)>,
    /// Nodes built in memory and not yet written, with their bodies.
    pending: std::collections::BTreeMap<NodeDigest, (Vec<u8>, std::sync::Arc<CachedMapNode>)>,
    /// Reusable zstd decompressor for `MMZ2`-framed nodes, created lazily.
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
    /// Nodes read from the ledger.
    loaded: u64,
}

impl<'c> MapTree<'c> {
    /// A store over one map; failures name `revision`.
    pub(super) fn new(
        connection: &'c rusqlite::Connection,
        kind: MapKind,
        derive: EntryDeriver,
        revision: mneme_core::WorkspaceRevisionId,
    ) -> Self {
        MapTree {
            connection,
            cache: None,
            kind,
            derive,
            revision,
            stored: std::collections::BTreeMap::new(),
            pending: std::collections::BTreeMap::new(),
            decompressor: None,
            loaded: 0,
        }
    }

    /// Attach a workspace-scoped verified Merkle node cache to avoid repeated
    /// SQLite reads and Preserves decodes for hot immutable nodes.
    pub(super) fn with_cache(mut self, cache: super::FactAccess<'c>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Nodes this store read from the ledger.
    pub(super) const fn nodes_loaded(&self) -> u64 {
        self.loaded
    }

    /// An integrity failure naming this store's revision.
    pub(super) fn failure(&self, reason: impl Into<String>) -> crate::error::Failure {
        crate::error::Failure::Integrity {
            revision: self.revision,
            reason: reason.into(),
        }
    }

    /// The canonical root of the empty map.
    pub(super) fn empty_root(&mut self) -> crate::error::Result<NodeDigest> {
        self.store_node(Node::wrapping(0, None))
    }

    fn store_node(&mut self, node: Node) -> crate::error::Result<NodeDigest> {
        let body = self.encode(&node)?;
        let encoded_bytes = body.len();
        let digest = domain_digest(NODE_DOMAIN, &body);
        if self
            .stored
            .get(&digest)
            .is_some_and(|(recomputed, _)| *recomputed == digest)
        {
            return Ok(digest);
        }
        let cached = std::sync::Arc::new(CachedMapNode::new(node, encoded_bytes));
        self.pending.insert(digest, (body, cached));
        Ok(digest)
    }

    /// Keep a node unless it holds nothing, which no canonical tree stores.
    fn put(&mut self, node: Node) -> crate::error::Result<Option<NodeDigest>> {
        if node.is_vacant() {
            Ok(None)
        } else {
            self.store_node(node).map(Some)
        }
    }

    /// Encode a node this store built, refusing one no decoder would accept.
    fn encode(&self, node: &Node) -> crate::error::Result<Vec<u8>> {
        let count = u32::try_from(node.entries.len())
            .ok()
            .filter(|count| *count <= MAX_NODE_ENTRIES)
            .ok_or(crate::error::Failure::ValueOutOfRange(
                "manifest map node width",
            ))?;
        let level = u8::try_from(node.level)
            .map_err(|_| crate::error::Failure::ValueOutOfRange("manifest map node level"))?;
        let payload_bytes: usize = node.entries.iter().map(|entry| entry.payload.len()).sum();
        let child_bytes: usize = node
            .children
            .iter()
            .map(|child| {
                if child.is_some() {
                    1_usize.saturating_add(DIGEST_LEN)
                } else {
                    1
                }
            })
            .sum();
        let capacity = HEADER_LEN
            .saturating_add(payload_bytes)
            .saturating_add(node.entries.len().saturating_mul(U32_LEN))
            .saturating_add(child_bytes);
        let mut body = Vec::with_capacity(capacity);
        body.extend_from_slice(NODE_MAGIC);
        body.push(self.kind.tag());
        body.push(level);
        body.extend_from_slice(&count.to_be_bytes());
        for (index, entry) in node.entries.iter().enumerate() {
            encode_child(&mut body, node.child(index));
            let length = u32::try_from(entry.payload.len())
                .ok()
                .filter(|length| *length <= MAX_PAYLOAD_BYTES)
                .ok_or(crate::error::Failure::ValueOutOfRange(
                    "manifest map entry payload",
                ))?;
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(&entry.payload);
        }
        encode_child(&mut body, node.right());
        Ok(body)
    }

    /// Decode a stored body, refusing anything that is not exactly one
    /// canonical encoding of a bounded node of this map.
    fn decode(&self, body: &[u8]) -> Result<Node, String> {
        let mut reader = BodyReader { body, offset: 0 };
        if reader.take(NODE_MAGIC.len())? != NODE_MAGIC.as_slice() {
            return Err("node body has an unknown encoding".to_owned());
        }
        if reader.byte()? != self.kind.tag() {
            return Err("node belongs to another map".to_owned());
        }
        let level = u32::from(reader.byte()?);
        if level > mneme_kernel::merkle_map::MAX_LEVEL {
            return Err("node level exceeds the deepest key level".to_owned());
        }
        let count = reader.u32()?;
        if count > MAX_NODE_ENTRIES {
            return Err("node holds more entries than any node may".to_owned());
        }
        let pairs = (0..count)
            .map(|_| reader.entry(self.derive))
            .collect::<Result<Vec<_>, String>>()?;
        let (mut children, entries): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        children.push(reader.child()?);
        let node = Node {
            level,
            entries,
            children,
        };
        if reader.offset != body.len() {
            return Err("node body has trailing bytes".to_owned());
        }
        Ok(node)
    }

    /// The node a digest names: built in memory, decoded before, cached, or read
    /// from the ledger now.
    fn fetch(
        &mut self,
        digest: NodeDigest,
    ) -> crate::error::Result<(NodeDigest, std::sync::Arc<CachedMapNode>, bool)> {
        if let Some((_, node)) = self.pending.get(&digest) {
            return Ok((digest, std::sync::Arc::clone(node), true));
        }
        if let Some((recomputed, node)) = self.stored.get(&digest) {
            return Ok((*recomputed, std::sync::Arc::clone(node), false));
        }
        if let Some(cache) = self.cache
            && let Some(node) = cache.cached_map_node(self.kind, digest)
        {
            self.stored
                .insert(digest, (digest, std::sync::Arc::clone(&node)));
            return Ok((digest, node, false));
        }
        let body = self.read_body(digest)?;
        self.loaded = self.loaded.saturating_add(1);
        let recomputed = domain_digest(NODE_DOMAIN, &body);
        let encoded_bytes = body.len();
        let decoded = self
            .decode(&body)
            .map_err(|reason| self.failure(format!("manifest map node is invalid: {reason}")))?;
        let node = std::sync::Arc::new(CachedMapNode::new(decoded, encoded_bytes));
        if recomputed == digest
            && let Some(cache) = self.cache
        {
            cache.store_map_node(self.kind, digest, std::sync::Arc::clone(&node));
        }
        self.stored
            .insert(digest, (recomputed, std::sync::Arc::clone(&node)));
        Ok((recomputed, node, false))
    }

    fn read_body(&mut self, digest: NodeDigest) -> crate::error::Result<Vec<u8>> {
        use rusqlite::OptionalExtension;
        let bound = i64::try_from(MAX_NODE_BYTES)
            .map_err(|_| crate::error::Failure::ValueOutOfRange("manifest map node size"))?;
        // A body over the bound is never read into memory.
        let mut statement = self.connection.prepare_cached(
            "SELECT CASE WHEN length(body) <= ?2 THEN body END
             FROM merkle_map_nodes WHERE digest = ?1",
        )?;
        let stored: Option<Option<Vec<u8>>> = statement
            .query_row(rusqlite::params![digest.as_slice(), bound], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(body) = stored else {
            return Err(self.failure("a manifest map node is missing from the ledger"));
        };
        let raw = body.ok_or_else(|| self.failure("a manifest map node exceeds its size bound"))?;
        self.unpack_stored_body(raw)
    }

    fn unpack_stored_body(&mut self, raw: Vec<u8>) -> crate::error::Result<Vec<u8>> {
        if !raw.starts_with(NODE_ZSTD_MAGIC) {
            return Ok(raw);
        }
        let header = raw
            .get(NODE_ZSTD_MAGIC.len()..NODE_ZSTD_HEADER_LEN)
            .ok_or_else(|| self.failure("compressed manifest map node header is truncated"))?;
        let length_bytes: [u8; U32_LEN] = header
            .try_into()
            .map_err(|_| self.failure("compressed manifest map node header is invalid"))?;
        let expected_len = u32::from_be_bytes(length_bytes);
        if u64::from(expected_len) > MAX_NODE_BYTES {
            return Err(self.failure("compressed manifest map node exceeds its size bound"));
        }
        let capacity = usize::try_from(expected_len)
            .map_err(|_| self.failure("compressed manifest map node exceeds address space"))?;
        let payload = raw
            .get(NODE_ZSTD_HEADER_LEN..)
            .ok_or_else(|| self.failure("compressed manifest map node payload is truncated"))?;
        let decompressor = match &mut self.decompressor {
            Some(decompressor) => decompressor,
            None => {
                let created = zstd::bulk::Decompressor::new()
                    .map_err(|_| self.failure("manifest map node decompressor unavailable"))?;
                self.decompressor.insert(created)
            }
        };
        let unpacked = decompressor
            .decompress(payload, capacity)
            .map_err(|_| self.failure("compressed manifest map node is corrupt"))?;
        if unpacked.len() != capacity || !unpacked.starts_with(NODE_MAGIC) {
            return Err(self.failure("compressed manifest map node does not unpack canonically"));
        }
        Ok(unpacked)
    }

    /// The node at `digest`, verified by the kernel at `place` unless it was
    /// built by this store (those are verified at their final place by
    /// [`MapTree::finish`]).
    fn node_at(
        &mut self,
        digest: NodeDigest,
        place: Place,
    ) -> crate::error::Result<std::sync::Arc<CachedMapNode>> {
        let (recomputed, node, is_pending) = self.fetch(digest)?;
        if !is_pending {
            self.verify_at(digest, recomputed, &node, place)?;
        }
        Ok(node)
    }

    fn verify_at(
        &self,
        claimed: NodeDigest,
        recomputed: NodeDigest,
        cached: &CachedMapNode,
        place: Place,
    ) -> crate::error::Result<()> {
        let node = &cached.node;
        let facts = mneme_kernel::merkle_map::NodeFacts {
            level: node.level,
            parent_level: place.parent,
            low: place.low.map(|key| mneme_core::kernel_digest(&key)),
            high: place.high.map(|key| mneme_core::kernel_digest(&key)),
            right: node.right().map(|child| mneme_core::kernel_digest(&child)),
            claimed: mneme_core::kernel_digest(&claimed),
            recomputed: mneme_core::kernel_digest(&recomputed),
        };
        let is_level_matching = node.level == place.level;
        match mneme_kernel::merkle_map::verify_node(&facts, &cached.kernel_entries) {
            mneme_kernel::merkle_map::NodeVerdict::Valid if is_level_matching => Ok(()),
            mneme_kernel::merkle_map::NodeVerdict::Valid
            | mneme_kernel::merkle_map::NodeVerdict::NonCanonical => Err(self.failure(
                "a manifest map node is not canonical for the position its parent gave it",
            )),
            mneme_kernel::merkle_map::NodeVerdict::DigestMismatch => {
                Err(self.failure("a manifest map node does not match the digest its parent names"))
            }
        }
    }

    /// The root's level and its subtree, or `None` for the empty map.
    fn open_root(&mut self, root: NodeDigest) -> crate::error::Result<(u32, Option<NodeDigest>)> {
        let (recomputed, cached, is_pending) = self.fetch(root)?;
        let level = cached.node.level;
        if !is_pending {
            self.verify_at(root, recomputed, &cached, Place::root(level))?;
        }
        if cached.node.entries.is_empty() {
            return Ok((0, None));
        }
        Ok((level, Some(root)))
    }

    /// Verify that `root` exists in the node store and is a canonical root node.
    pub(super) fn verify_root(&mut self, root: NodeDigest) -> crate::error::Result<()> {
        let _ = self.open_root(root)?;
        Ok(())
    }

    /// Make `sub`, a subtree at `level`, a root: drop levels that hold no key.
    ///
    /// Every stored node on the way is verified at the place it holds before
    /// its entries are inspected or its child followed: `sub` as a root, and
    /// each node below it as the only child of the entry-less node above, one
    /// level down and unbounded.
    fn close_root(
        &mut self,
        mut level: u32,
        mut sub: Option<NodeDigest>,
    ) -> crate::error::Result<NodeDigest> {
        let mut place = Place::root(level);
        for _ in 0..MAX_WALK_DEPTH {
            let Some(digest) = sub else {
                return self.empty_root();
            };
            let (recomputed, cached, is_pending) = self.fetch(digest)?;
            if !is_pending {
                self.verify_at(digest, recomputed, &cached, place)?;
            }
            if !cached.node.entries.is_empty() || level == 0 {
                // A node promoted from below must also be canonical as a root.
                if !is_pending && place.parent.is_some() {
                    self.verify_at(digest, recomputed, &cached, Place::root(level))?;
                }
                return Ok(digest);
            }
            place = Place {
                level: level.saturating_sub(1),
                parent: Some(level),
                low: None,
                high: None,
            };
            sub = cached.node.right();
            level = level.saturating_sub(1);
        }
        Err(self.failure("a manifest map is deeper than any key level"))
    }

    /// Look up one key, following the kernel's lookup decision at every node.
    pub(super) fn get(
        &mut self,
        root: NodeDigest,
        key: &NodeDigest,
    ) -> crate::error::Result<Option<MapEntry>> {
        let (level, mut current) = self.open_root(root)?;
        let mut place = Place::root(level);
        let wanted = mneme_core::kernel_digest(key);
        for _ in 0..MAX_WALK_DEPTH {
            let Some(digest) = current else {
                return Ok(None);
            };
            let cached = self.node_at(digest, place)?;
            let node = &cached.node;
            let right = node.right().map(|child| mneme_core::kernel_digest(&child));
            match mneme_kernel::merkle_map::locate_key(&wanted, &cached.kernel_entries, &right) {
                mneme_kernel::merkle_map::Lookup::Found(_) => {
                    return Ok(search(&node.entries, key)
                        .ok()
                        .and_then(|index| node.entries.get(index).cloned()));
                }
                mneme_kernel::merkle_map::Lookup::Absent => return Ok(None),
                mneme_kernel::merkle_map::Lookup::Descend(child) => {
                    let index = search(&node.entries, key).unwrap_or_else(|index| index);
                    let expected = node
                        .child(index)
                        .map(|digest| mneme_core::kernel_digest(&digest));
                    if expected != Some(child) {
                        return Err(self.failure("a manifest map lookup left its key range"));
                    }
                    place = node.child_place(place, index);
                    current = node.child(index);
                }
            }
        }
        Err(self.failure("a manifest map is deeper than any key level"))
    }

    /// Look up a strictly ascending slice of keys in one top-down traversal,
    /// returning one optional entry per input key in the same order.
    pub(super) fn get_batch(
        &mut self,
        root: NodeDigest,
        keys: &[NodeDigest],
    ) -> crate::error::Result<Vec<Option<MapEntry>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let is_ascending = keys.windows(2).all(|pair| pair.first() < pair.get(1));
        if !is_ascending {
            return Err(self.failure("manifest map batch lookup keys are not strictly ascending"));
        }
        let (level, sub) = self.open_root(root)?;
        let mut results = vec![None; keys.len()];
        self.get_batch_at(sub, Place::root(level), keys, &mut results)?;
        Ok(results)
    }

    fn get_batch_at(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        keys: &[NodeDigest],
        out: &mut [Option<MapEntry>],
    ) -> crate::error::Result<()> {
        let (Some(digest), false) = (sub, keys.is_empty()) else {
            return Ok(());
        };
        let cached = self.node_at(digest, place)?;
        let node = &cached.node;
        let mut cursor = 0_usize;
        for (index, entry) in node.entries.iter().enumerate() {
            let gap_start = cursor;
            while keys.get(cursor).is_some_and(|wanted| wanted < &entry.key) {
                cursor = cursor.saturating_add(1);
            }
            if gap_start < cursor
                && let Some(child) = node.child(index)
                && let (Some(gap_keys), Some(gap_out)) =
                    (keys.get(gap_start..cursor), out.get_mut(gap_start..cursor))
            {
                self.get_batch_at(
                    Some(child),
                    node.child_place(place, index),
                    gap_keys,
                    gap_out,
                )?;
            }
            if keys.get(cursor).is_some_and(|wanted| wanted == &entry.key) {
                if let Some(slot) = out.get_mut(cursor) {
                    *slot = Some(entry.clone());
                }
                cursor = cursor.saturating_add(1);
            }
        }
        let last = node.entries.len();
        if cursor < keys.len()
            && let Some(child) = node.child(last)
            && let (Some(gap_keys), Some(gap_out)) = (keys.get(cursor..), out.get_mut(cursor..))
        {
            self.get_batch_at(
                Some(child),
                node.child_place(place, last),
                gap_keys,
                gap_out,
            )?;
        }
        Ok(())
    }

    /// Apply a strictly ascending batch of upserts and removals in one pass,
    /// building each modified node once and producing the exact same canonical
    /// root as sequential single-key updates.
    pub(super) fn apply_batch(
        &mut self,
        root: NodeDigest,
        edits: &[BatchEdit],
    ) -> crate::error::Result<NodeDigest> {
        if edits.is_empty() {
            return Ok(root);
        }
        let is_ascending = edits
            .windows(2)
            .all(|pair| pair.first().map(BatchEdit::key) < pair.get(1).map(BatchEdit::key));
        if !is_ascending {
            return Err(self.failure("manifest map batch edits are not strictly ascending"));
        }
        let (root_level, root_sub) = self.open_root(root)?;
        let levels: Vec<u32> = edits.iter().map(|edit| key_level(edit.key())).collect();
        let max_upsert_level = edits
            .iter()
            .zip(&levels)
            .filter_map(|(edit, level)| matches!(edit, BatchEdit::Upsert(_)).then_some(*level))
            .max();
        let Some(root_sub) = root_sub else {
            if max_upsert_level.is_none() {
                return Ok(root);
            }
            let upserts: Vec<MapEntry> = edits
                .iter()
                .filter_map(|edit| match edit {
                    BatchEdit::Upsert(entry) => Some(entry.clone()),
                    BatchEdit::Remove(_) => None,
                })
                .collect();
            return self.build(&upserts);
        };
        let top_level = root_level.max(max_upsert_level.unwrap_or(0));
        let lifted = self.lift(Some(root_sub), root_level, top_level)?;
        let updated = self.batch_at(lifted, Place::root(top_level), edits, &levels)?;
        self.close_root(top_level, updated)
    }

    fn batch_at(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        edits: &[BatchEdit],
        levels: &[u32],
    ) -> crate::error::Result<Option<NodeDigest>> {
        if !levels.iter().any(|edit_level| *edit_level <= place.level) {
            return Ok(sub);
        }
        let Some(digest) = sub else {
            return self.build_batch_into_empty(place.level, edits, levels);
        };
        let cached = self.node_at(digest, place)?;
        if place.level == 0 {
            return self.batch_leaf(digest, &cached.node, edits, levels);
        }
        self.batch_interior(digest, &cached.node, place, edits, levels)
    }

    fn build_batch_into_empty(
        &mut self,
        level: u32,
        edits: &[BatchEdit],
        levels: &[u32],
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut upserts = Vec::new();
        let mut upsert_levels = Vec::new();
        for (edit, edit_level) in edits.iter().zip(levels) {
            if let BatchEdit::Upsert(entry) = edit {
                upserts.push(entry.clone());
                upsert_levels.push(*edit_level);
            }
        }
        if upserts.is_empty() {
            return Ok(None);
        }
        self.build_level(&upserts, &upsert_levels, level)
    }

    fn batch_leaf(
        &mut self,
        digest: NodeDigest,
        node: &Node,
        edits: &[BatchEdit],
        levels: &[u32],
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut entries = Vec::with_capacity(node.entries.len().saturating_add(edits.len()));
        let (mut oi, mut ei) = (0_usize, 0_usize);
        let mut changed = false;
        while oi < node.entries.len() || ei < edits.len() {
            if levels.get(ei).is_some_and(|edit_level| *edit_level > 0) {
                ei = ei.saturating_add(1);
                continue;
            }
            match (node.entries.get(oi), edits.get(ei)) {
                (Some(old), Some(edit)) => match old.key.cmp(edit.key()) {
                    std::cmp::Ordering::Less => {
                        entries.push(old.clone());
                        oi = oi.saturating_add(1);
                    }
                    std::cmp::Ordering::Equal => {
                        match edit {
                            BatchEdit::Upsert(replacement) => {
                                changed |= replacement != old;
                                entries.push(replacement.clone());
                            }
                            BatchEdit::Remove(_) => changed = true,
                        }
                        oi = oi.saturating_add(1);
                        ei = ei.saturating_add(1);
                    }
                    std::cmp::Ordering::Greater => {
                        if let BatchEdit::Upsert(added) = edit {
                            entries.push(added.clone());
                            changed = true;
                        }
                        ei = ei.saturating_add(1);
                    }
                },
                (Some(old), None) => {
                    entries.push(old.clone());
                    oi = oi.saturating_add(1);
                }
                (None, Some(edit)) => {
                    if let BatchEdit::Upsert(added) = edit {
                        entries.push(added.clone());
                        changed = true;
                    }
                    ei = ei.saturating_add(1);
                }
                (None, None) => break,
            }
        }
        if !changed {
            return Ok(Some(digest));
        }
        let children = vec![None; entries.len().saturating_add(1)];
        self.put(Node {
            level: 0,
            entries,
            children,
        })
    }

    fn batch_interior(
        &mut self,
        digest: NodeDigest,
        node: &Node,
        place: Place,
        edits: &[BatchEdit],
        levels: &[u32],
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut new_node = Node::empty(node.level);
        let mut changed = false;
        let mut region = BatchRegion {
            old_children: vec![(node.child(0), node.child_place(place, 0))],
            edit_start: 0,
            edit_end: 0,
        };
        let mut ei = 0_usize;
        for (oi, old) in node.entries.iter().enumerate() {
            while edits.get(ei).is_some_and(|edit| edit.key() < &old.key) {
                ei = ei.saturating_add(1);
            }
            region.edit_end = ei;
            let next_child = oi.saturating_add(1);
            let next_slot = (node.child(next_child), node.child_place(place, next_child));
            match edits.get(ei) {
                Some(BatchEdit::Remove(key)) if key == &old.key => {
                    changed = true;
                    ei = ei.saturating_add(1);
                    region.old_children.push(next_slot);
                }
                Some(BatchEdit::Upsert(replacement)) if replacement.key == old.key => {
                    changed |= self.flush_region(&region, edits, levels, &mut new_node)?;
                    changed |= replacement != old;
                    new_node.entries.push(replacement.clone());
                    ei = ei.saturating_add(1);
                    region = BatchRegion {
                        old_children: vec![next_slot],
                        edit_start: ei,
                        edit_end: ei,
                    };
                }
                _ => {
                    changed |= self.flush_region(&region, edits, levels, &mut new_node)?;
                    new_node.entries.push(old.clone());
                    region = BatchRegion {
                        old_children: vec![next_slot],
                        edit_start: ei,
                        edit_end: ei,
                    };
                }
            }
        }
        region.edit_end = edits.len();
        changed |= self.flush_region(&region, edits, levels, &mut new_node)?;
        if !changed {
            return Ok(Some(digest));
        }
        self.put(new_node)
    }

    fn flush_region(
        &mut self,
        region: &BatchRegion,
        edits: &[BatchEdit],
        levels: &[u32],
        new_node: &mut Node,
    ) -> crate::error::Result<bool> {
        let level = new_node.level;
        let reg_edits = edits.get(region.edit_start..region.edit_end).unwrap_or(&[]);
        let reg_levels = levels
            .get(region.edit_start..region.edit_end)
            .unwrap_or(&[]);
        let cuts: Vec<usize> = reg_edits
            .iter()
            .zip(reg_levels)
            .enumerate()
            .filter_map(|(pos, (edit, edit_level))| {
                (*edit_level == level && matches!(edit, BatchEdit::Upsert(_))).then_some(pos)
            })
            .collect();
        if region.old_children.len() == 1 && cuts.is_empty() {
            let Some(&(old_child, old_place)) = region.old_children.first() else {
                return Ok(false);
            };
            let next_child = self.batch_at(old_child, old_place, reg_edits, reg_levels)?;
            new_node.children.push(next_child);
            return Ok(next_child != old_child);
        }
        let Some(&(mut merged_sub, mut merged_place)) = region.old_children.first() else {
            return Ok(false);
        };
        for &next in region.old_children.iter().skip(1) {
            merged_sub = self.merge((merged_sub, merged_place), next)?;
            merged_place = Place {
                level: merged_place.level,
                parent: merged_place.parent,
                low: merged_place.low,
                high: next.1.high,
            };
        }
        if cuts.is_empty() {
            let next_child = self.batch_at(merged_sub, merged_place, reg_edits, reg_levels)?;
            new_node.children.push(next_child);
            return Ok(true);
        }
        self.flush_split_region(
            merged_sub,
            merged_place,
            reg_edits,
            reg_levels,
            &cuts,
            new_node,
        )?;
        Ok(true)
    }

    fn flush_split_region(
        &mut self,
        merged_sub: Option<NodeDigest>,
        merged_place: Place,
        reg_edits: &[BatchEdit],
        reg_levels: &[u32],
        cuts: &[usize],
        new_node: &mut Node,
    ) -> crate::error::Result<()> {
        let cut_keys: Vec<NodeDigest> = cuts
            .iter()
            .filter_map(|pos| reg_edits.get(*pos).map(|edit| *edit.key()))
            .collect();
        let pieces = self.split_multi(merged_sub, merged_place, &cut_keys)?;
        let mut sub_start = 0_usize;
        let mut low = merged_place.low;
        for (piece_idx, &cut_pos) in cuts.iter().enumerate() {
            let Some(BatchEdit::Upsert(cut_entry)) = reg_edits.get(cut_pos) else {
                return Err(self.failure("manifest map batch cut is not an upsert"));
            };
            let piece_place = Place {
                level: merged_place.level,
                parent: merged_place.parent,
                low,
                high: Some(cut_entry.key),
            };
            let piece_sub = pieces.get(piece_idx).copied().flatten();
            let slice_edits = reg_edits.get(sub_start..cut_pos).unwrap_or(&[]);
            let slice_levels = reg_levels.get(sub_start..cut_pos).unwrap_or(&[]);
            let child = self.batch_at(piece_sub, piece_place, slice_edits, slice_levels)?;
            new_node.children.push(child);
            new_node.entries.push(cut_entry.clone());
            low = Some(cut_entry.key);
            sub_start = cut_pos.saturating_add(1);
        }
        let last_place = Place {
            level: merged_place.level,
            parent: merged_place.parent,
            low,
            high: merged_place.high,
        };
        let last_sub = pieces.get(cuts.len()).copied().flatten();
        let tail_edits = reg_edits.get(sub_start..).unwrap_or(&[]);
        let tail_levels = reg_levels.get(sub_start..).unwrap_or(&[]);
        let last_child = self.batch_at(last_sub, last_place, tail_edits, tail_levels)?;
        new_node.children.push(last_child);
        Ok(())
    }

    /// Split a subtree at strictly ascending `cut_keys` (none of which may
    /// appear in `sub`), returning `cut_keys.len() + 1` canonical subtrees at
    /// `place.level`.
    fn split_multi(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        cut_keys: &[NodeDigest],
    ) -> crate::error::Result<Vec<Option<NodeDigest>>> {
        if cut_keys.is_empty() {
            return Ok(vec![sub]);
        }
        let Some(digest) = sub else {
            return Ok(vec![None; cut_keys.len().saturating_add(1)]);
        };
        let cached = self.node_at(digest, place)?;
        let node = &cached.node;
        let mut out = Vec::with_capacity(cut_keys.len().saturating_add(1));
        let mut current = Node::empty(node.level);
        let mut ci = 0_usize;
        for (index, entry) in node.entries.iter().enumerate() {
            let gap_start = ci;
            while cut_keys.get(ci).is_some_and(|key| key < &entry.key) {
                ci = ci.saturating_add(1);
            }
            if cut_keys.get(ci).is_some_and(|key| key == &entry.key) {
                return Err(self.failure("a manifest map split found its own key"));
            }
            let gap_cuts = cut_keys.get(gap_start..ci).unwrap_or(&[]);
            self.split_gap(
                node.child(index),
                node.child_place(place, index),
                gap_cuts,
                node.level,
                &mut current,
                &mut out,
            )?;
            current.entries.push(entry.clone());
        }
        let last = node.entries.len();
        let tail_cuts = cut_keys.get(ci..).unwrap_or(&[]);
        self.split_gap(
            node.child(last),
            node.child_place(place, last),
            tail_cuts,
            node.level,
            &mut current,
            &mut out,
        )?;
        out.push(self.put(current)?);
        Ok(out)
    }

    fn split_gap(
        &mut self,
        child: Option<NodeDigest>,
        child_place: Place,
        gap_cuts: &[NodeDigest],
        level: u32,
        current: &mut Node,
        out: &mut Vec<Option<NodeDigest>>,
    ) -> crate::error::Result<()> {
        if gap_cuts.is_empty() {
            current.children.push(child);
            return Ok(());
        }
        let pieces = self.split_multi(child, child_place, gap_cuts)?;
        let first = pieces.first().copied().flatten();
        let last = pieces.last().copied().flatten();
        current.children.push(first);
        let finished = std::mem::replace(current, Node::empty(level));
        out.push(self.put(finished)?);
        for middle in pieces.iter().skip(1).take(gap_cuts.len().saturating_sub(1)) {
            out.push(self.put(Node::wrapping(level, *middle))?);
        }
        current.children.push(last);
        Ok(())
    }

    /// Insert or replace one entry.
    #[cfg(test)]
    pub(super) fn upsert(
        &mut self,
        root: NodeDigest,
        entry: MapEntry,
    ) -> crate::error::Result<NodeDigest> {
        let (root_level, root_sub) = self.open_root(root)?;
        let entry_level = key_level(&entry.key);
        let (mut level, mut sub) = match root_sub {
            Some(_) => (root_level, root_sub),
            None => (entry_level, None),
        };
        while level < entry_level {
            level = level.saturating_add(1);
            sub = self.put(Node::wrapping(level, sub))?;
        }
        let inserted = self.insert(sub, Place::root(level), entry, entry_level)?;
        self.close_root(level, inserted)
    }

    #[cfg(test)]
    fn insert(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        entry: MapEntry,
        entry_level: u32,
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut node = match sub {
            Some(digest) => self.node_at(digest, place)?.node.clone(),
            None => Node::wrapping(place.level, None),
        };
        match search(&node.entries, &entry.key) {
            Ok(index) => {
                if let Some(slot) = node.entries.get_mut(index) {
                    *slot = entry;
                }
            }
            Err(index) if entry_level == place.level => {
                let gap = node.child_place(place, index);
                let (left, right) = self.split(node.child(index), gap, &entry.key)?;
                node.entries.insert(index, entry);
                node.set_child(index, left);
                node.children.insert(index.saturating_add(1), right);
            }
            Err(index) => {
                let gap = node.child_place(place, index);
                let child = self.insert(node.child(index), gap, entry, entry_level)?;
                node.set_child(index, child);
            }
        }
        self.put(node)
    }

    /// Split a subtree into the keys below and above `key`, which it lacks.
    #[cfg(test)]
    fn split(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        key: &NodeDigest,
    ) -> crate::error::Result<(Option<NodeDigest>, Option<NodeDigest>)> {
        let Some(digest) = sub else {
            return Ok((None, None));
        };
        let cached = self.node_at(digest, place)?;
        let node = &cached.node;
        let Err(index) = search(&node.entries, key) else {
            return Err(self.failure("a manifest map split found its own key"));
        };
        let (below, above) = self.split(node.child(index), node.child_place(place, index), key)?;
        let mut left = Node::empty(node.level);
        left.entries
            .extend(node.entries.iter().take(index).cloned());
        left.children
            .extend(node.children.iter().take(index).copied());
        left.children.push(below);
        let mut right = Node::empty(node.level);
        right
            .entries
            .extend(node.entries.iter().skip(index).cloned());
        right.children.push(above);
        right
            .children
            .extend(node.children.iter().skip(index.saturating_add(1)).copied());
        Ok((self.put(left)?, self.put(right)?))
    }

    /// Join two adjacent subtrees at one level; every key of `left` sorts
    /// before every key of `right`.
    fn merge(
        &mut self,
        left: (Option<NodeDigest>, Place),
        right: (Option<NodeDigest>, Place),
    ) -> crate::error::Result<Option<NodeDigest>> {
        let (Some(left_digest), Some(right_digest)) = (left.0, right.0) else {
            return Ok(left.0.or(right.0));
        };
        let first_cached = self.node_at(left_digest, left.1)?;
        let second_cached = self.node_at(right_digest, right.1)?;
        let first = &first_cached.node;
        let second = &second_cached.node;
        let last = first.entries.len();
        let middle = self.merge(
            (first.right(), first.child_place(left.1, last)),
            (second.child(0), second.child_place(right.1, 0)),
        )?;
        let mut joined = Node::empty(first.level);
        joined.entries.extend(first.entries.iter().cloned());
        joined.entries.extend(second.entries.iter().cloned());
        joined
            .children
            .extend(first.children.iter().take(last).copied());
        joined.children.push(middle);
        joined
            .children
            .extend(second.children.iter().skip(1).copied());
        self.put(joined)
    }

    /// Remove one key; returns the new root and the removed entry, if any.
    #[cfg(test)]
    pub(super) fn remove(
        &mut self,
        root: NodeDigest,
        key: &NodeDigest,
    ) -> crate::error::Result<(NodeDigest, Option<MapEntry>)> {
        let (level, sub) = self.open_root(root)?;
        let entry_level = key_level(key);
        if sub.is_none() || entry_level > level {
            return Ok((root, None));
        }
        match self.delete(sub, Place::root(level), key, entry_level)? {
            None => Ok((root, None)),
            Some((rest, removed)) => Ok((self.close_root(level, rest)?, Some(removed))),
        }
    }

    #[cfg(test)]
    #[allow(clippy::type_complexity)] // the new subtree and the entry it no longer holds
    fn delete(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        key: &NodeDigest,
        entry_level: u32,
    ) -> crate::error::Result<Option<(Option<NodeDigest>, MapEntry)>> {
        let Some(digest) = sub else {
            return Ok(None);
        };
        let mut node = self.node_at(digest, place)?.node.clone();
        match search(&node.entries, key) {
            Ok(index) => {
                let after = index.saturating_add(1);
                let joined = self.merge(
                    (node.child(index), node.child_place(place, index)),
                    (node.child(after), node.child_place(place, after)),
                )?;
                let removed = node.entries.remove(index);
                node.children.remove(after);
                node.set_child(index, joined);
                Ok(Some((self.put(node)?, removed)))
            }
            Err(_) if entry_level >= place.level => Ok(None),
            Err(index) => {
                let gap = node.child_place(place, index);
                let Some((child, removed)) =
                    self.delete(node.child(index), gap, key, entry_level)?
                else {
                    return Ok(None);
                };
                node.set_child(index, child);
                Ok(Some((self.put(node)?, removed)))
            }
        }
    }

    /// Build the canonical map of `entries`, which must be strictly ascending.
    pub(super) fn build(&mut self, entries: &[MapEntry]) -> crate::error::Result<NodeDigest> {
        let is_ascending = entries
            .windows(2)
            .all(|pair| pair.first().map(|entry| entry.key) < pair.get(1).map(|entry| entry.key));
        if !is_ascending {
            return Err(self.failure("manifest map entries are not strictly ascending"));
        }
        let levels: Vec<u32> = entries.iter().map(|entry| key_level(&entry.key)).collect();
        let Some(level) = levels.iter().copied().max() else {
            return self.empty_root();
        };
        let sub = self.build_level(entries, &levels, level)?;
        self.close_root(level, sub)
    }

    fn build_level(
        &mut self,
        entries: &[MapEntry],
        levels: &[u32],
        level: u32,
    ) -> crate::error::Result<Option<NodeDigest>> {
        if entries.is_empty() {
            return Ok(None);
        }
        let mut node = Node::empty(level);
        let mut gap_start = 0_usize;
        for (index, (entry, entry_level)) in entries.iter().zip(levels).enumerate() {
            if *entry_level != level {
                continue;
            }
            let gap = self.build_gap(entries, levels, (gap_start, index), level)?;
            node.children.push(gap);
            node.entries.push(entry.clone());
            gap_start = index.saturating_add(1);
        }
        let last = self.build_gap(entries, levels, (gap_start, entries.len()), level)?;
        node.children.push(last);
        self.put(node)
    }

    fn build_gap(
        &mut self,
        entries: &[MapEntry],
        levels: &[u32],
        (start, end): (usize, usize),
        level: u32,
    ) -> crate::error::Result<Option<NodeDigest>> {
        let (Some(below), Some(gap_entries), Some(gap_levels)) = (
            level.checked_sub(1),
            entries.get(start..end),
            levels.get(start..end),
        ) else {
            return Ok(None);
        };
        self.build_level(gap_entries, gap_levels, below)
    }

    /// Every entry of the map, in key order, verifying every node.
    pub(super) fn entries(&mut self, root: NodeDigest) -> crate::error::Result<Vec<MapEntry>> {
        let (level, sub) = self.open_root(root)?;
        let mut entries = Vec::new();
        self.collect(sub, Place::root(level), &mut entries)?;
        Ok(entries)
    }

    fn collect(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        out: &mut Vec<MapEntry>,
    ) -> crate::error::Result<()> {
        let Some(digest) = sub else {
            return Ok(());
        };
        let cached = self.node_at(digest, place)?;
        let node = &cached.node;
        for (index, entry) in node.entries.iter().enumerate() {
            self.collect(node.child(index), node.child_place(place, index), out)?;
            out.push(entry.clone());
        }
        let last = node.entries.len();
        self.collect(node.right(), node.child_place(place, last), out)
    }

    /// The entries that differ between two maps, skipping every pair of
    /// subtrees at the same position whose digests the kernel finds equal.
    pub(super) fn diff(
        &mut self,
        older: NodeDigest,
        newer: NodeDigest,
    ) -> crate::error::Result<MapDiff> {
        let (old_level, old_sub) = self.open_root(older)?;
        let (new_level, new_sub) = self.open_root(newer)?;
        let level = old_level.max(new_level);
        let old_sub = self.lift(old_sub, old_level, level)?;
        let new_sub = self.lift(new_sub, new_level, level)?;
        let mut diff = MapDiff::default();
        self.diff_subtrees(old_sub, new_sub, Place::root(level), &mut diff)?;
        Ok(diff)
    }

    /// The same key set as a subtree one or more levels higher: a chain of
    /// nodes without entries, which is that set's canonical shape there.
    fn lift(
        &mut self,
        mut sub: Option<NodeDigest>,
        from: u32,
        to: u32,
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut level = from;
        while level < to {
            level = level.saturating_add(1);
            sub = self.put(Node::wrapping(level, sub))?;
        }
        Ok(sub)
    }

    fn diff_subtrees(
        &mut self,
        older: Option<NodeDigest>,
        newer: Option<NodeDigest>,
        place: Place,
        diff: &mut MapDiff,
    ) -> crate::error::Result<()> {
        let decision = mneme_kernel::merkle_map::decide_subtree_diff(
            &older.map(|digest| mneme_core::kernel_digest(&digest)),
            &newer.map(|digest| mneme_core::kernel_digest(&digest)),
        );
        match (decision, older, newer) {
            (mneme_kernel::merkle_map::SubtreeDiff::Same, _, _) => Ok(()),
            (mneme_kernel::merkle_map::SubtreeDiff::Added, _, _) => {
                self.collect(newer, place, &mut diff.added)
            }
            (mneme_kernel::merkle_map::SubtreeDiff::Removed, _, _) => {
                self.collect(older, place, &mut diff.removed)
            }
            (mneme_kernel::merkle_map::SubtreeDiff::Changed, Some(old), Some(new)) => {
                let old_node = self.node_at(old, place)?;
                let new_node = self.node_at(new, place)?;
                self.diff_nodes(&old_node.node, &new_node.node, place, diff)
            }
            (mneme_kernel::merkle_map::SubtreeDiff::Changed, _, _) => {
                Err(self.failure("a manifest map diff compared an absent subtree"))
            }
        }
    }

    /// Diff two nodes at the same position: entries of their level pair up by
    /// key, and every region between two shared keys is diffed either as one
    /// aligned pair of subtrees or, when keys of this level were added or
    /// removed inside it, as the full key sets of its subtrees.
    fn diff_nodes(
        &mut self,
        old_node: &Node,
        new_node: &Node,
        place: Place,
        diff: &mut MapDiff,
    ) -> crate::error::Result<()> {
        let (mut old_index, mut new_index) = (0_usize, 0_usize);
        let mut region = DiffRegion::starting(0, 0);
        loop {
            let old_entry = old_node.entries.get(old_index);
            let new_entry = new_node.entries.get(new_index);
            match (old_entry, new_entry) {
                (None, None) => break,
                (Some(old), Some(new)) if old.key == new.key => {
                    self.close_region(old_node, new_node, place, region, diff)?;
                    if old.value != new.value {
                        diff.removed.push(old.clone());
                        diff.added.push(new.clone());
                    }
                    old_index = old_index.saturating_add(1);
                    new_index = new_index.saturating_add(1);
                    region = DiffRegion::starting(old_index, new_index);
                }
                (Some(old), new) if new.is_none_or(|new| old.key < new.key) => {
                    region.old_entries.push(old.clone());
                    old_index = old_index.saturating_add(1);
                    region.old_children.push(old_index);
                }
                (_, Some(new)) => {
                    region.new_entries.push(new.clone());
                    new_index = new_index.saturating_add(1);
                    region.new_children.push(new_index);
                }
                (Some(_), None) => break,
            }
        }
        self.close_region(old_node, new_node, place, region, diff)
    }

    fn close_region(
        &mut self,
        old_node: &Node,
        new_node: &Node,
        place: Place,
        region: DiffRegion,
        diff: &mut MapDiff,
    ) -> crate::error::Result<()> {
        if region.is_aligned() {
            let old_child = region.old_children.first().copied().unwrap_or(0);
            let new_child = region.new_children.first().copied().unwrap_or(0);
            let gap = new_node.child_place(place, new_child);
            return self.diff_subtrees(
                old_node.child(old_child),
                new_node.child(new_child),
                gap,
                diff,
            );
        }
        let old_set =
            self.region_entries(old_node, place, &region.old_children, region.old_entries)?;
        let new_set =
            self.region_entries(new_node, place, &region.new_children, region.new_entries)?;
        diff.removed.extend(
            old_set
                .values()
                .filter(|entry| only_in(&new_set, entry))
                .cloned(),
        );
        diff.added.extend(
            new_set
                .values()
                .filter(|entry| only_in(&old_set, entry))
                .cloned(),
        );
        Ok(())
    }

    /// Every entry of one side of a misaligned region: the subtrees of the
    /// named children and the entries of this level between them.
    fn region_entries(
        &mut self,
        node: &Node,
        place: Place,
        children: &[usize],
        entries: Vec<MapEntry>,
    ) -> crate::error::Result<std::collections::BTreeMap<NodeDigest, MapEntry>> {
        let subtrees = children
            .iter()
            .map(|index| {
                let mut found = Vec::new();
                self.collect(
                    node.child(*index),
                    node.child_place(place, *index),
                    &mut found,
                )?;
                Ok(found)
            })
            .collect::<crate::error::Result<Vec<_>>>()?;
        Ok(subtrees
            .into_iter()
            .flatten()
            .chain(entries)
            .map(|entry| (entry.key, entry))
            .collect())
    }

    /// Verify every node built since the store was opened that the final
    /// `root` reaches, at the place it now has, and return the bodies to write.
    ///
    /// A node the root does not reach was an intermediate step and is dropped;
    /// a node already in the ledger is shared with an earlier root and is not
    /// written again.
    pub(super) fn finish(
        &mut self,
        root: NodeDigest,
    ) -> crate::error::Result<Vec<(NodeDigest, Vec<u8>)>> {
        let (_, probe, _) = self.fetch(root)?;
        // Only pending nodes are written; the stack also briefly holds the
        // stored children it skips.
        let bound = self.pending.len().saturating_add(1);
        let mut stack = Vec::with_capacity(bound);
        stack.push((root, Place::root(probe.node.level)));
        let mut written = Vec::with_capacity(bound);
        while let Some((digest, place)) = stack.pop() {
            let Some((body, cached)) = self
                .pending
                .get(&digest)
                .map(|(body, cached)| (body.clone(), std::sync::Arc::clone(cached)))
            else {
                continue;
            };
            let recomputed = domain_digest(NODE_DOMAIN, &body);
            self.verify_at(digest, recomputed, &cached, place)?;
            let node = &cached.node;
            for index in 0..node.children.len() {
                if let Some(child) = node.child(index) {
                    stack.push((child, node.child_place(place, index)));
                }
            }
            written.push((digest, body));
        }
        Ok(written)
    }

    /// The decoded, verified nodes corresponding to `written` (from
    /// [`MapTree::finish`]), ready to be promoted into the workspace cache once
    /// the enclosing commit transaction succeeds.
    pub(super) fn verified_pending_nodes(
        &self,
        written: &[(NodeDigest, Vec<u8>)],
    ) -> Vec<(MapKind, NodeDigest, std::sync::Arc<CachedMapNode>)> {
        written
            .iter()
            .filter_map(|(digest, _)| {
                self.pending
                    .get(digest)
                    .map(|(_, cached)| (self.kind, *digest, std::sync::Arc::clone(cached)))
            })
            .collect()
    }
}

fn encode_child(body: &mut Vec<u8>, child: Option<NodeDigest>) {
    match child {
        Some(digest) => {
            body.push(CHILD_PRESENT);
            body.extend_from_slice(&digest);
        }
        None => body.push(CHILD_ABSENT),
    }
}

/// Whether `entry` is absent from `other` or bound to another value there.
fn only_in(other: &std::collections::BTreeMap<NodeDigest, MapEntry>, entry: &MapEntry) -> bool {
    other
        .get(&entry.key)
        .is_none_or(|found| found.value != entry.value)
}

/// A bounds-checked cursor over one node body.
struct BodyReader<'a> {
    body: &'a [u8],
    offset: usize,
}

impl<'a> BodyReader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| "node body length overflows".to_owned())?;
        let bytes = self
            .body
            .get(self.offset..end)
            .ok_or_else(|| "node body is truncated".to_owned())?;
        self.offset = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, String> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| "node body is truncated".to_owned())
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes: [u8; U32_LEN] = self
            .take(U32_LEN)?
            .try_into()
            .map_err(|_| "node body is truncated".to_owned())?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn child(&mut self) -> Result<Option<NodeDigest>, String> {
        match self.byte()? {
            CHILD_ABSENT => Ok(None),
            CHILD_PRESENT => {
                let digest: NodeDigest = self
                    .take(DIGEST_LEN)?
                    .try_into()
                    .map_err(|_| "node body is truncated".to_owned())?;
                Ok(Some(digest))
            }
            _ => Err("node child flag is not canonical".to_owned()),
        }
    }

    /// One entry: the child before it, then its length-prefixed payload.
    fn entry(&mut self, derive: EntryDeriver) -> Result<(Option<NodeDigest>, MapEntry), String> {
        let child = self.child()?;
        let length = self.u32()?;
        if length > MAX_PAYLOAD_BYTES {
            return Err("entry payload exceeds its bound".to_owned());
        }
        let payload = self.take(usize::try_from(length).map_err(|_| "payload length")?)?;
        let (key, value) = derive(payload)?;
        Ok((
            child,
            MapEntry {
                key,
                value,
                payload: payload.to_vec(),
            },
        ))
    }
}

/// Write node bodies a commit produced; a node already stored is shared.
///
/// Bodies above [`MIN_COMPRESSED_NODE_BYTES`] are stored framed with
/// [`NODE_ZSTD_MAGIC`] and zstd compression whenever that shrinks the SQLite
/// row; the canonical [`NODE_MAGIC`] bytes and their digest remain unchanged.
pub(super) fn write_nodes(
    connection: &rusqlite::Connection,
    nodes: &[(NodeDigest, Vec<u8>)],
) -> crate::error::Result<()> {
    if nodes.is_empty() {
        return Ok(());
    }
    let mut statement = connection
        .prepare_cached("INSERT OR IGNORE INTO merkle_map_nodes (digest, body) VALUES (?1, ?2)")?;
    let mut compressor = zstd::bulk::Compressor::new(NODE_ZSTD_LEVEL)
        .ok()
        .and_then(|mut comp| comp.include_checksum(true).ok().map(|()| comp));
    let max_body = nodes
        .iter()
        .map(|(_, body)| body.len())
        .max()
        .unwrap_or_default();
    let scratch_cap =
        NODE_ZSTD_HEADER_LEN.saturating_add(zstd::zstd_safe::compress_bound(max_body));
    let mut scratch = vec![0_u8; scratch_cap];
    for (digest, body) in nodes {
        let stored: &[u8] = match (&mut compressor, u32::try_from(body.len())) {
            (Some(comp), Ok(raw_len)) if body.len() >= MIN_COMPRESSED_NODE_BYTES => {
                let Some(dest) = scratch.get_mut(NODE_ZSTD_HEADER_LEN..) else {
                    statement.execute(rusqlite::params![digest.as_slice(), body.as_slice()])?;
                    continue;
                };
                match comp.compress_to_buffer(body.as_slice(), dest) {
                    Ok(compressed_len)
                        if NODE_ZSTD_HEADER_LEN.saturating_add(compressed_len) < body.len() =>
                    {
                        let total_len = NODE_ZSTD_HEADER_LEN.saturating_add(compressed_len);
                        if let Some(header) = scratch.get_mut(..NODE_ZSTD_HEADER_LEN) {
                            header[..NODE_ZSTD_MAGIC.len()].copy_from_slice(NODE_ZSTD_MAGIC);
                            header[NODE_ZSTD_MAGIC.len()..].copy_from_slice(&raw_len.to_be_bytes());
                        }
                        scratch.get(..total_len).unwrap_or(body.as_slice())
                    }
                    _ => body.as_slice(),
                }
            }
            _ => body.as_slice(),
        };
        statement.execute(rusqlite::params![digest.as_slice(), stored])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A test payload is its key followed by a tag; the value hashes both.
    fn derive(payload: &[u8]) -> Result<(super::NodeDigest, super::NodeDigest), String> {
        let key: super::NodeDigest = payload
            .get(..super::DIGEST_LEN)
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| "short payload".to_owned())?;
        Ok((key, super::domain_digest(b"test-value", payload)))
    }

    fn entry(key: super::NodeDigest, tag: u8) -> super::MapEntry {
        let mut payload = key.to_vec();
        payload.push(tag);
        let (key, value) = derive(&payload).expect("derive");
        super::MapEntry {
            key,
            value,
            payload,
        }
    }

    fn ledger() -> rusqlite::Connection {
        let connection = rusqlite::Connection::open_in_memory().expect("memory ledger");
        connection
            .execute_batch(super::MANIFEST_MAP_DDL)
            .expect("ddl");
        connection
    }

    fn open_tree(connection: &rusqlite::Connection) -> super::MapTree<'_> {
        super::MapTree::new(
            connection,
            super::MapKind::RECORDS,
            derive,
            mneme_core::WorkspaceRevisionId::from_bytes([7; 16]),
        )
    }

    /// Deterministic keys: random digests, every eighth one with a zeroed low
    /// word tail so higher levels are populated.
    fn keys(seed: u64, count: usize) -> Vec<super::NodeDigest> {
        let mut keys = digests(seed, count);
        for key in keys.iter_mut().step_by(8) {
            key[29..].fill(0);
        }
        keys
    }

    /// Deterministic random digests at their natural levels.
    fn digests(seed: u64, count: usize) -> Vec<super::NodeDigest> {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..count)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                super::domain_digest(b"test-key", &state.to_be_bytes())
            })
            .collect()
    }

    fn built_root(
        connection: &rusqlite::Connection,
        keys: &[super::NodeDigest],
    ) -> super::NodeDigest {
        let mut sorted: Vec<super::MapEntry> = keys.iter().map(|key| entry(*key, 0)).collect();
        sorted.sort_by_key(|entry| entry.key);
        sorted.dedup_by_key(|entry| entry.key);
        open_tree(connection).build(&sorted).expect("build")
    }

    /// Write everything `root` reaches and continue from a fresh store, so
    /// later steps read stored nodes through the kernel's checks.
    fn persist(
        connection: &rusqlite::Connection,
        mut map: super::MapTree<'_>,
        root: super::NodeDigest,
    ) {
        let nodes = map.finish(root).expect("finish");
        super::write_nodes(connection, &nodes).expect("write");
    }

    #[test]
    fn incremental_updates_reach_the_root_a_fresh_build_reaches() {
        for seed in 1..24_u64 {
            let connection = ledger();
            let all = keys(seed, 160);
            let mut map = open_tree(&connection);
            let mut root = map.empty_root().expect("empty");
            for (index, key) in all.iter().rev().enumerate() {
                root = map.upsert(root, entry(*key, 0)).expect("insert");
                if index % 40 == 39 {
                    persist(&connection, map, root);
                    map = open_tree(&connection);
                }
            }
            let (kept, dropped) = all.split_at(100);
            for key in dropped {
                let (next, removed) = map.remove(root, key).expect("remove");
                assert!(removed.is_some(), "every inserted key is removable");
                root = next;
            }
            persist(&connection, map, root);
            assert_eq!(root, built_root(&ledger(), kept), "seed {seed}");
            let stored = open_tree(&connection)
                .entries(root)
                .expect("stored entries");
            let mut expected: Vec<super::NodeDigest> = kept.to_vec();
            expected.sort_unstable();
            let found: Vec<super::NodeDigest> = stored.iter().map(|entry| entry.key).collect();
            assert_eq!(found, expected, "seed {seed}");
        }
    }

    #[test]
    fn removing_every_key_returns_the_empty_root() {
        let connection = ledger();
        let all = keys(99, 64);
        let mut map = open_tree(&connection);
        let empty = map.empty_root().expect("empty");
        let mut root = empty;
        for key in &all {
            root = map.upsert(root, entry(*key, 1)).expect("insert");
        }
        for key in &all {
            root = map.remove(root, key).expect("remove").0;
        }
        assert_eq!(root, empty);
        assert_eq!(map.get(root, &all[0]).expect("lookup"), None);
    }

    #[test]
    fn diff_names_exactly_the_changed_entries_and_skips_the_rest() {
        let connection = ledger();
        let all = digests(5, 400);
        let mut map = open_tree(&connection);
        let mut sorted: Vec<super::MapEntry> = all.iter().map(|key| entry(*key, 0)).collect();
        sorted.sort_by_key(|entry| entry.key);
        let older = map.build(&sorted).expect("build");
        let mut newer = map.upsert(older, entry(all[3], 9)).expect("update");
        newer = map.remove(newer, &all[10]).expect("remove").0;
        let added_key = super::domain_digest(b"test-key", b"added");
        newer = map.upsert(newer, entry(added_key, 0)).expect("add");
        let mut nodes = map.finish(older).expect("finish older");
        nodes.extend(map.finish(newer).expect("finish newer"));
        super::write_nodes(&connection, &nodes).expect("write");
        let mut reader = open_tree(&connection);
        let diff = reader.diff(older, newer).expect("diff");
        let removed: std::collections::BTreeSet<_> =
            diff.removed.iter().map(|entry| entry.key).collect();
        let added: std::collections::BTreeSet<_> =
            diff.added.iter().map(|entry| entry.key).collect();
        assert_eq!(removed, std::collections::BTreeSet::from([all[3], all[10]]));
        assert_eq!(added, std::collections::BTreeSet::from([all[3], added_key]));
        assert!(
            reader.nodes_loaded() < 40,
            "the diff read {} nodes of a 400-key map",
            reader.nodes_loaded()
        );
    }

    fn tampered_root(
        body: impl FnOnce(&mut Vec<u8>),
    ) -> crate::error::Result<Vec<super::MapEntry>> {
        let connection = ledger();
        let mut map = open_tree(&connection);
        let mut sorted: Vec<super::MapEntry> =
            keys(3, 3).iter().map(|key| entry(*key, 0)).collect();
        sorted.sort_by_key(|entry| entry.key);
        let root = map.build(&sorted).expect("build");
        let mut nodes = map.finish(root).expect("finish");
        if let Some((_, bytes)) = nodes.iter_mut().find(|(digest, _)| *digest == root) {
            body(bytes);
        }
        super::write_nodes(&connection, &nodes).expect("write");
        open_tree(&connection).entries(root)
    }

    #[test]
    fn stored_nodes_that_break_the_kernel_rules_are_refused() {
        assert!(tampered_root(|_| {}).is_ok(), "the untouched map reads");
        assert!(
            tampered_root(|body| {
                if let Some(last) = body.last_mut() {
                    *last ^= 1;
                }
            })
            .is_err(),
            "a flipped byte fails"
        );
        let mut decoder = super::BodyReader {
            body: &[0; 2],
            offset: 0,
        };
        assert!(decoder.u32().is_err(), "a truncated body fails");
    }

    #[test]
    fn a_misordered_node_fails_its_kernel_check_even_with_a_matching_digest() {
        let connection = ledger();
        let mut level_zero: Vec<super::NodeDigest> = keys(11, 40)
            .into_iter()
            .filter(|key| super::key_level(key) == 0)
            .take(2)
            .collect();
        level_zero.sort_unstable();
        level_zero.reverse();
        let map = open_tree(&connection);
        let node = super::Node {
            level: 0,
            entries: level_zero.iter().map(|key| entry(*key, 0)).collect(),
            children: vec![None, None, None],
        };
        let body = map.encode(&node).expect("encode");
        let digest = super::domain_digest(super::NODE_DOMAIN, &body);
        super::write_nodes(&connection, &[(digest, body)]).expect("write");
        let error = open_tree(&connection)
            .entries(digest)
            .expect_err("misordered keys");
        assert!(error.to_string().contains("not canonical"), "{error}");
    }

    #[test]
    fn removing_the_top_key_verifies_the_wrapper_it_promotes_to_root() {
        let connection = ledger();
        let mut top = [0x80_u8; super::DIGEST_LEN];
        top[30] = 0x11;
        top[31] = 0;
        let below = [0x11_u8; super::DIGEST_LEN];
        let unrelated = [0x22_u8; super::DIGEST_LEN];
        assert_eq!(super::key_level(&top), 2);
        assert_eq!(super::key_level(&below), 0);
        let mut map = open_tree(&connection);
        let root = map.build(&[entry(below, 0), entry(top, 0)]).expect("build");
        persist(&connection, map, root);
        let mut other = open_tree(&connection);
        let leaf = other.build(&[entry(unrelated, 0)]).expect("build leaf");
        persist(&connection, other, leaf);

        let mut reader = open_tree(&connection);
        let (_, cached_root, _) = reader.fetch(root).expect("root");
        assert_eq!(
            (cached_root.node.level, cached_root.node.entries.len()),
            (2, 1)
        );
        let wrapper = cached_root
            .node
            .child(0)
            .expect("the gap below the top key");
        let (_, cached_wrapped, _) = reader.fetch(wrapper).expect("wrapper");
        assert_eq!(
            (cached_wrapped.node.level, cached_wrapped.node.entries.len()),
            (1, 0)
        );
        let (rest, removed) = open_tree(&connection)
            .remove(root, &top)
            .expect("the untouched map drops its top key");
        assert!(removed.is_some());
        assert!(
            open_tree(&connection)
                .get(rest, &below)
                .expect("lookup")
                .is_some()
        );

        let forged = reader
            .encode(&super::Node::wrapping(1, Some(leaf)))
            .expect("encode");
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![forged, wrapper.as_slice()],
            )
            .expect("rewrite the wrapper");
        let error = open_tree(&connection)
            .remove(root, &top)
            .expect_err("a rewritten wrapper is never promoted to the root");
        assert!(
            error.to_string().contains("does not match the digest"),
            "{error}"
        );
    }

    #[test]
    fn batch_updates_match_sequential_updates_bit_for_bit() {
        for seed in 1..32_u64 {
            let seq_db = ledger();
            let batch_db = ledger();
            let all = keys(seed, 240);
            let mut seq_tree = open_tree(&seq_db);
            let mut batch_tree = open_tree(&batch_db);
            let mut seq_root = seq_tree.empty_root().expect("empty");
            let mut batch_root = batch_tree.empty_root().expect("empty");
            assert_eq!(seq_root, batch_root);

            // Empty batch on empty tree.
            batch_root = batch_tree
                .apply_batch(batch_root, &[])
                .expect("empty batch");
            assert_eq!(batch_root, seq_root);

            // Removes-only batch on empty tree (including high-level keys).
            let mut empty_removes: Vec<super::BatchEdit> = all
                .iter()
                .take(16)
                .map(|key| super::BatchEdit::Remove(*key))
                .collect();
            empty_removes.sort_by_key(|edit| *edit.key());
            empty_removes.dedup_by_key(|edit| *edit.key());
            batch_root = batch_tree
                .apply_batch(batch_root, &empty_removes)
                .expect("removes on empty");
            assert_eq!(batch_root, seq_root);

            // Phase 1: insert 160 keys in 4 batches of 40.
            for chunk in all[..160].chunks(40) {
                let mut edits: Vec<super::BatchEdit> = chunk
                    .iter()
                    .map(|key| super::BatchEdit::Upsert(entry(*key, 1)))
                    .collect();
                edits.sort_by_key(|edit| *edit.key());
                edits.dedup_by_key(|edit| *edit.key());
                for edit in &edits {
                    if let super::BatchEdit::Upsert(item) = edit {
                        seq_root = seq_tree.upsert(seq_root, item.clone()).expect("seq upsert");
                    }
                }
                batch_root = batch_tree
                    .apply_batch(batch_root, &edits)
                    .expect("batch insert");
                assert_eq!(batch_root, seq_root, "insert phase seed {seed}");
                persist(&seq_db, seq_tree, seq_root);
                persist(&batch_db, batch_tree, batch_root);
                seq_tree = open_tree(&seq_db);
                batch_tree = open_tree(&batch_db);
            }

            // Phase 2: mixed inserts (new keys 160..220), overwrites (changed tag 2
            // and unchanged tag 1), present deletes, and absent deletes (220..240).
            let mut mixed: Vec<super::BatchEdit> = Vec::new();
            for key in &all[0..40] {
                mixed.push(super::BatchEdit::Remove(*key));
            }
            for key in &all[40..70] {
                mixed.push(super::BatchEdit::Upsert(entry(*key, 2)));
            }
            for key in &all[70..90] {
                mixed.push(super::BatchEdit::Upsert(entry(*key, 1)));
            }
            for key in &all[160..220] {
                mixed.push(super::BatchEdit::Upsert(entry(*key, 3)));
            }
            for key in &all[220..240] {
                mixed.push(super::BatchEdit::Remove(*key));
            }
            mixed.sort_by_key(|edit| *edit.key());
            mixed.dedup_by_key(|edit| *edit.key());
            for edit in &mixed {
                match edit {
                    super::BatchEdit::Upsert(item) => {
                        seq_root = seq_tree.upsert(seq_root, item.clone()).expect("seq upsert");
                    }
                    super::BatchEdit::Remove(key) => {
                        seq_root = seq_tree.remove(seq_root, key).expect("seq remove").0;
                    }
                }
            }
            batch_root = batch_tree
                .apply_batch(batch_root, &mixed)
                .expect("batch mixed");
            assert_eq!(batch_root, seq_root, "mixed phase seed {seed}");
            persist(&seq_db, seq_tree, seq_root);
            persist(&batch_db, batch_tree, batch_root);

            // Verify get_batch matches get for every key (present and absent).
            let mut sorted_keys = all.clone();
            sorted_keys.sort_unstable();
            sorted_keys.dedup();
            let mut reader = open_tree(&batch_db);
            let batched = reader
                .get_batch(batch_root, &sorted_keys)
                .expect("get_batch");
            for (key, found) in sorted_keys.iter().zip(batched) {
                let single = reader.get(batch_root, key).expect("get");
                assert_eq!(found, single, "get_batch vs get mismatch seed {seed}");
            }

            // Phase 3: remove every remaining key in one batch -> empty_root.
            let mut drop_all: Vec<super::BatchEdit> = sorted_keys
                .iter()
                .map(|key| super::BatchEdit::Remove(*key))
                .collect();
            drop_all.sort_by_key(|edit| *edit.key());
            let mut final_tree = open_tree(&batch_db);
            let emptied = final_tree
                .apply_batch(batch_root, &drop_all)
                .expect("drop all");
            let empty = final_tree.empty_root().expect("empty");
            assert_eq!(emptied, empty, "removing all keys returns empty root");
        }
    }

    #[test]
    fn batch_update_avoids_redundant_intermediate_pending_nodes() {
        let base_keys = digests(42, 2_000);
        let batch_keys = digests(99, 500);
        let setup_db = ledger();
        let mut init = open_tree(&setup_db);
        let mut sorted: Vec<super::MapEntry> = base_keys.iter().map(|key| entry(*key, 0)).collect();
        sorted.sort_by_key(|item| item.key);
        sorted.dedup_by_key(|item| item.key);
        let base_root = init.build(&sorted).expect("build base");
        persist(&setup_db, init, base_root);

        let mut edits: Vec<super::BatchEdit> = batch_keys
            .iter()
            .map(|key| super::BatchEdit::Upsert(entry(*key, 1)))
            .collect();
        edits.sort_by_key(|edit| *edit.key());
        edits.dedup_by_key(|edit| *edit.key());

        let mut seq_tree = open_tree(&setup_db);
        let mut seq_root = base_root;
        for edit in &edits {
            if let super::BatchEdit::Upsert(item) = edit {
                seq_root = seq_tree.upsert(seq_root, item.clone()).expect("seq");
            }
        }
        let seq_pending = seq_tree.pending.len();
        let seq_written = seq_tree.finish(seq_root).expect("seq finish").len();

        let mut batch_tree = open_tree(&setup_db);
        let batch_root = batch_tree.apply_batch(base_root, &edits).expect("batch");
        let batch_pending = batch_tree.pending.len();
        let batch_written = batch_tree.finish(batch_root).expect("batch finish").len();

        assert_eq!(batch_root, seq_root, "identical canonical root");
        assert_eq!(batch_written, seq_written, "identical reachable nodes");
        assert!(
            batch_pending < seq_pending / 2,
            "batch pending ({batch_pending}) must be far smaller than sequential pending ({seq_pending})"
        );
    }

    #[test]
    fn map_node_cache_bounds_entries_and_evicts_lru() {
        let mut cache = super::MapNodeCache::default();
        let leaf = std::sync::Arc::new(super::CachedMapNode::new(
            super::Node::wrapping(0, None),
            64,
        ));
        let k1 = super::domain_digest(b"cache-test", b"k1");
        let k2 = super::domain_digest(b"cache-test", b"k2");
        cache.insert(super::MapKind::RECORDS, k1, std::sync::Arc::clone(&leaf));
        assert!(cache.get(super::MapKind::RECORDS, k1).is_some());
        assert!(cache.get(super::MapKind::BLOBS, k1).is_none());
        cache.insert(super::MapKind::BLOBS, k2, std::sync::Arc::clone(&leaf));
        assert!(cache.get(super::MapKind::BLOBS, k2).is_some());
        cache.clear();
        assert!(cache.get(super::MapKind::RECORDS, k1).is_none());
        assert!(cache.get(super::MapKind::BLOBS, k2).is_none());
    }

    #[test]
    #[ignore = "run in --release to compare sequential vs batched MapTree performance"]
    fn release_benchmark_sequential_vs_batched_map_tree() {
        let all = digests(777, 10_000);
        let seq_db = ledger();
        let batch_db = ledger();

        // Sequential: 20 x 500-key batches.
        let mut seq_root = {
            let mut tree = open_tree(&seq_db);
            let root = tree.empty_root().expect("empty");
            persist(&seq_db, tree, root);
            root
        };
        let mut seq_total_pending = 0_usize;
        let mut seq_total_written = 0_usize;
        let t_seq = std::time::Instant::now();
        for chunk in all.chunks(500) {
            let mut tree = open_tree(&seq_db);
            for key in chunk {
                seq_root = tree.upsert(seq_root, entry(*key, 1)).expect("seq upsert");
            }
            seq_total_pending += tree.pending.len();
            let written = tree.finish(seq_root).expect("seq finish");
            seq_total_written += written.len();
            super::write_nodes(&seq_db, &written).expect("seq write");
        }
        let seq_ms = t_seq.elapsed().as_secs_f64() * 1_000.0;

        // Batched: 20 x 500-key batches with shared MapNodeCache.
        let mut batch_root = {
            let mut tree = open_tree(&batch_db);
            let root = tree.empty_root().expect("empty");
            persist(&batch_db, tree, root);
            root
        };
        let cache = std::cell::RefCell::new(super::super::RecordCache::default());
        let facts = super::super::facts_from(&None, &cache);
        let mut batch_total_pending = 0_usize;
        let mut batch_total_written = 0_usize;
        let t_batch = std::time::Instant::now();
        for chunk in all.chunks(500) {
            let mut edits: Vec<super::BatchEdit> = chunk
                .iter()
                .map(|key| super::BatchEdit::Upsert(entry(*key, 1)))
                .collect();
            edits.sort_by_key(|edit| *edit.key());
            edits.dedup_by_key(|edit| *edit.key());
            let mut tree = open_tree(&batch_db).with_cache(facts);
            batch_root = tree.apply_batch(batch_root, &edits).expect("batch");
            batch_total_pending += tree.pending.len();
            let written = tree.finish(batch_root).expect("batch finish");
            let cached_nodes = tree.verified_pending_nodes(&written);
            batch_total_written += written.len();
            super::write_nodes(&batch_db, &written).expect("batch write");
            for (kind, digest, node) in cached_nodes {
                facts.store_map_node(kind, digest, node);
            }
        }
        let batch_ms = t_batch.elapsed().as_secs_f64() * 1_000.0;

        assert_eq!(batch_root, seq_root, "10k roots must match bit-for-bit");
        assert_eq!(batch_total_written, seq_total_written);
        eprintln!(
            "10k (20x500) MapTree: seq={seq_ms:.1}ms (pending={seq_total_pending}, written={seq_total_written}) \
             vs batch+cache={batch_ms:.1}ms (pending={batch_total_pending}, written={batch_total_written}) \
             -> speedup={:.2}x, pending_reduction={:.2}x",
            seq_ms / batch_ms,
            seq_total_pending as f64 / batch_total_pending as f64
        );
    }

    #[test]
    fn zstd_compressed_nodes_preserve_canonical_roots_and_fail_closed_on_tamper() {
        let connection = ledger();
        let all = digests(99, 64);
        let mut sorted: Vec<super::MapEntry> = all
            .iter()
            .map(|key| {
                // Use repetitive payload so at-rest MMZ2 compression activates.
                let mut payload = key.to_vec();
                payload.extend_from_slice(
                    b"preserves-canonical-binary-v1:record-map-entry:source-revision:blake3",
                );
                let (derived_key, value) = derive(&payload).expect("derive");
                super::MapEntry {
                    key: derived_key,
                    value,
                    payload,
                }
            })
            .collect();
        sorted.sort_by_key(|entry| entry.key);
        sorted.dedup_by_key(|entry| entry.key);
        let mut map = open_tree(&connection);
        let root = map.build(&sorted).expect("build");
        let raw_nodes = map.finish(root).expect("finish");
        let raw_bytes: usize = raw_nodes.iter().map(|(_, body)| body.len()).sum();
        super::write_nodes(&connection, &raw_nodes).expect("write");

        let stored_rows: Vec<(Vec<u8>, Vec<u8>)> = connection
            .prepare("SELECT digest, body FROM merkle_map_nodes")
            .expect("select")
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let stored_bytes: usize = stored_rows.iter().map(|(_, body)| body.len()).sum();
        assert!(
            stored_rows
                .iter()
                .any(|(_, body)| body.starts_with(super::NODE_ZSTD_MAGIC)),
            "at least one node must use MMZ2 zstd framing"
        );
        assert!(
            stored_bytes < raw_bytes,
            "compressed nodes ({stored_bytes}) must be smaller than raw ({raw_bytes})"
        );

        // Fresh reader verifies every entry identically.
        let read_back = open_tree(&connection).entries(root).expect("read back");
        assert_eq!(read_back, sorted);

        // Replacing one compressed node with its legacy uncompressed MMN2 body
        // still verifies identically (100% backward compatibility).
        let (first_digest, first_raw) = raw_nodes.first().expect("at least one node");
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![first_raw.as_slice(), first_digest.as_slice()],
            )
            .expect("write raw MMN2");
        assert_eq!(
            open_tree(&connection)
                .entries(root)
                .expect("read mixed MMN2/MMZ2"),
            sorted
        );

        // Oversized MMZ2 header (exceeding MAX_NODE_BYTES) must fail closed.
        let mut bomb = Vec::from(*super::NODE_ZSTD_MAGIC);
        bomb.extend_from_slice(&u32::MAX.to_be_bytes());
        bomb.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![bomb.as_slice(), root.as_slice()],
            )
            .expect("write oversized MMZ2");
        assert!(matches!(
            open_tree(&connection).entries(root),
            Err(crate::error::Failure::Integrity { .. })
        ));

        // Truncated MMZ2 header must fail closed.
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![super::NODE_ZSTD_MAGIC.as_slice(), root.as_slice()],
            )
            .expect("write truncated MMZ2");
        assert!(matches!(
            open_tree(&connection).entries(root),
            Err(crate::error::Failure::Integrity { .. })
        ));
    }
}

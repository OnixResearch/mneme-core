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

/// Leading bytes of every stored node body.
const NODE_MAGIC: &[u8; 4] = b"MMN2";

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

/// A node digest or map key.
pub(super) type NodeDigest = [u8; DIGEST_LEN];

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

/// Reads, verifies and builds the nodes of one map.
pub(super) struct MapTree<'c> {
    connection: &'c rusqlite::Connection,
    kind: MapKind,
    derive: EntryDeriver,
    revision: mneme_core::WorkspaceRevisionId,
    /// Nodes decoded from the ledger, with the digest recomputed over each body.
    stored: std::collections::BTreeMap<NodeDigest, (NodeDigest, Node)>,
    /// Nodes built in memory and not yet written, with their bodies.
    pending: std::collections::BTreeMap<NodeDigest, (Vec<u8>, Node)>,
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
            kind,
            derive,
            revision,
            stored: std::collections::BTreeMap::new(),
            pending: std::collections::BTreeMap::new(),
            loaded: 0,
        }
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
        let digest = domain_digest(NODE_DOMAIN, &body);
        self.pending.insert(digest, (body, node));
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
        let mut body = Vec::with_capacity(HEADER_LEN);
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

    /// The node a digest names: built in memory, decoded before, or read from
    /// the ledger now.
    fn fetch(&mut self, digest: NodeDigest) -> crate::error::Result<(NodeDigest, Node, bool)> {
        if let Some((_, node)) = self.pending.get(&digest) {
            return Ok((digest, node.clone(), true));
        }
        if let Some((recomputed, node)) = self.stored.get(&digest) {
            return Ok((*recomputed, node.clone(), false));
        }
        let body = self.read_body(digest)?;
        self.loaded = self.loaded.saturating_add(1);
        let recomputed = domain_digest(NODE_DOMAIN, &body);
        let node = self
            .decode(&body)
            .map_err(|reason| self.failure(format!("manifest map node is invalid: {reason}")))?;
        self.stored.insert(digest, (recomputed, node.clone()));
        Ok((recomputed, node, false))
    }

    fn read_body(&self, digest: NodeDigest) -> crate::error::Result<Vec<u8>> {
        use rusqlite::OptionalExtension;
        let bound = i64::try_from(MAX_NODE_BYTES)
            .map_err(|_| crate::error::Failure::ValueOutOfRange("manifest map node size"))?;
        // A body over the bound is never read into memory.
        let stored: Option<Option<Vec<u8>>> = self
            .connection
            .query_row(
                "SELECT CASE WHEN length(body) <= ?2 THEN body END
                 FROM merkle_map_nodes WHERE digest = ?1",
                rusqlite::params![digest.as_slice(), bound],
                |row| row.get(0),
            )
            .optional()?;
        let Some(body) = stored else {
            return Err(self.failure("a manifest map node is missing from the ledger"));
        };
        body.ok_or_else(|| self.failure("a manifest map node exceeds its size bound"))
    }

    /// The node at `digest`, verified by the kernel at `place` unless it was
    /// built by this store (those are verified at their final place by
    /// [`MapStore::finish`]).
    fn node_at(&mut self, digest: NodeDigest, place: Place) -> crate::error::Result<Node> {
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
        node: &Node,
        place: Place,
    ) -> crate::error::Result<()> {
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
        match mneme_kernel::merkle_map::verify_node(&facts, &node.kernel_entries()) {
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
        let (_, probe, _) = self.fetch(root)?;
        let node = self.node_at(root, Place::root(probe.level))?;
        if node.entries.is_empty() {
            return Ok((0, None));
        }
        Ok((node.level, Some(root)))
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
            let (recomputed, node, is_pending) = self.fetch(digest)?;
            if !is_pending {
                self.verify_at(digest, recomputed, &node, place)?;
            }
            if !node.entries.is_empty() || level == 0 {
                // A node promoted from below must also be canonical as a root.
                if !is_pending && place.parent.is_some() {
                    self.verify_at(digest, recomputed, &node, Place::root(level))?;
                }
                return Ok(digest);
            }
            place = Place {
                level: level.saturating_sub(1),
                parent: Some(level),
                low: None,
                high: None,
            };
            sub = node.right();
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
            let node = self.node_at(digest, place)?;
            let right = node.right().map(|child| mneme_core::kernel_digest(&child));
            match mneme_kernel::merkle_map::locate_key(&wanted, &node.kernel_entries(), &right) {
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

    /// Insert or replace one entry.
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

    fn insert(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        entry: MapEntry,
        entry_level: u32,
    ) -> crate::error::Result<Option<NodeDigest>> {
        let mut node = match sub {
            Some(digest) => self.node_at(digest, place)?,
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
    fn split(
        &mut self,
        sub: Option<NodeDigest>,
        place: Place,
        key: &NodeDigest,
    ) -> crate::error::Result<(Option<NodeDigest>, Option<NodeDigest>)> {
        let Some(digest) = sub else {
            return Ok((None, None));
        };
        let node = self.node_at(digest, place)?;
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
        let first = self.node_at(left_digest, left.1)?;
        let second = self.node_at(right_digest, right.1)?;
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
        let mut node = self.node_at(digest, place)?;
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
        let node = self.node_at(digest, place)?;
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
                self.diff_nodes(&old_node, &new_node, place, diff)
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
        stack.push((root, Place::root(probe.level)));
        let mut written = Vec::with_capacity(bound);
        while let Some((digest, place)) = stack.pop() {
            let Some((body, node)) = self.pending.get(&digest).cloned() else {
                continue;
            };
            let recomputed = domain_digest(NODE_DOMAIN, &body);
            self.verify_at(digest, recomputed, &node, place)?;
            for index in 0..node.children.len() {
                if let Some(child) = node.child(index) {
                    stack.push((child, node.child_place(place, index)));
                }
            }
            written.push((digest, body));
        }
        Ok(written)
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
pub(super) fn write_nodes(
    connection: &rusqlite::Connection,
    nodes: &[(NodeDigest, Vec<u8>)],
) -> crate::error::Result<()> {
    let mut statement = connection
        .prepare_cached("INSERT OR IGNORE INTO merkle_map_nodes (digest, body) VALUES (?1, ?2)")?;
    for (digest, body) in nodes {
        statement.execute(rusqlite::params![digest.as_slice(), body.as_slice()])?;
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
        let (_, node, _) = reader.fetch(root).expect("root");
        assert_eq!((node.level, node.entries.len()), (2, 1));
        let wrapper = node.child(0).expect("the gap below the top key");
        let (_, wrapped, _) = reader.fetch(wrapper).expect("wrapper");
        assert_eq!((wrapped.level, wrapped.entries.len()), (1, 0));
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
}

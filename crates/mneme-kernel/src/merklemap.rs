//! History-independent Merkle search tree decisions for the manifest's record
//! and blob sets.
//!
//! The map is a Merkle search tree keyed by the canonical 256-bit digest of a
//! record id. A key's level is the number of leading zero nibbles of its
//! digest's high word ([`key_level`]), so where a key sits in the tree depends
//! only on the key, never on the order in which keys were inserted.
//!
//! A node at level `L` holds, in strictly ascending order, exactly the keys of
//! level `L` that fall inside the open key range its parent assigned to it.
//! Before each entry and after the last one sits an optional child subtree at
//! level `L - 1` holding the lower-level keys of that gap; a child is present
//! exactly when its gap holds a key. The root's level is the highest key level,
//! and the empty map is one level-0 root with no entries and no children. Equal
//! key sets therefore have one canonical shape and, under a collision-resistant
//! node hash, one root digest.
//!
//! The imperative shell computes node digests (BLAKE3 over the canonical node
//! encoding) and reads each node with the range and level its parent assigned.
//! This kernel decides whether a node is canonical and binds the claimed digest
//! ([`verify_node`]), where a point lookup goes next ([`locate_key`]), and
//! whether a diff of two subtrees may skip them ([`decide_subtree_diff`]).

/// Bits of the key digest that each tree level consumes: a fanout of sixteen.
const LEVEL_BITS: u32 = 4;

/// Highest level any key can reach: its digest's whole high word is zero.
pub const MAX_LEVEL: u32 = 32;

/// Largest high word whose leading nibble is zero: `2^124 - 1`.
const LEVEL_ONE_LIMIT: u128 = 0x0fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff;

/// One key of a node, the value bound to it, and the subtree just before it.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub struct NodeEntry {
    /// Canonical digest of the record id this entry maps.
    pub key: crate::hashing::Digest,
    /// Digest of the value bound to `key`.
    pub value: crate::hashing::Digest,
    /// Root digest of the child subtree holding the keys between the previous
    /// entry (or the node's lower bound) and `key`, when that gap holds any.
    pub left: Option<crate::hashing::Digest>,
}

/// Facts about one stored node: where its parent placed it and its digests.
#[derive(Clone, Copy)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub struct NodeFacts {
    /// Level the node is stored at.
    pub level: u32,
    /// Level of the parent that references the node; `None` for the root.
    pub parent_level: Option<u32>,
    /// Exclusive lower key bound from the parent; `None` when unbounded.
    pub low: Option<crate::hashing::Digest>,
    /// Exclusive upper key bound from the parent; `None` when unbounded.
    pub high: Option<crate::hashing::Digest>,
    /// Root digest of the child subtree after the last entry, when present.
    pub right: Option<crate::hashing::Digest>,
    /// Digest under which the node was referenced (by its parent or as root).
    pub claimed: crate::hashing::Digest,
    /// Digest the shell recomputed over the node's canonical encoding.
    pub recomputed: crate::hashing::Digest,
}

/// Outcome of verifying one stored node.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum NodeVerdict {
    /// The node binds its claimed digest and has the canonical shape.
    Valid,
    /// The recomputed digest differs from the claimed one.
    DigestMismatch,
    /// The digest binds, but the node breaks ordering, level, range, or
    /// occupancy rules, so it is not the canonical node for its range.
    NonCanonical,
}

/// Where a point lookup goes after reading one node.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum Lookup {
    /// The node holds the key; this is the bound value's digest.
    Found(crate::hashing::Digest),
    /// The key can only be in the child subtree with this root digest.
    Descend(crate::hashing::Digest),
    /// The key is not in the map: the gap it falls into holds no subtree.
    Absent,
}

/// What a diff of two subtrees at the same position must do.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "debug", derive(Debug))]
pub enum SubtreeDiff {
    /// Both sides are absent or have the same root digest: skip the subtree.
    Same,
    /// Only the newer side has a subtree: every key in it was added.
    Added,
    /// Only the older side has a subtree: every key in it was removed.
    Removed,
    /// Both sides have subtrees with different digests: descend into both.
    Changed,
}

/// The tree level of a key: the number of leading zero nibbles of its digest's
/// high word, at most [`MAX_LEVEL`].
pub fn key_level(key: &crate::hashing::Digest) -> u32 {
    let hi = key.hi;
    let mut level = 0_u32;
    let mut limit = LEVEL_ONE_LIMIT;
    while level < MAX_LEVEL && hi <= limit {
        level = level.saturating_add(1);
        limit >>= LEVEL_BITS;
    }
    level
}

/// Whether `left` sorts strictly before `right` as a big-endian 256-bit value.
const fn key_before(left: crate::hashing::Digest, right: crate::hashing::Digest) -> bool {
    if left.hi == right.hi {
        left.lo < right.lo
    } else {
        left.hi < right.hi
    }
}

/// Whether `key` lies strictly above an optional exclusive lower bound.
const fn is_above(bound: Option<crate::hashing::Digest>, key: crate::hashing::Digest) -> bool {
    match bound {
        Some(floor) => key_before(floor, key),
        None => true,
    }
}

/// Whether an optional last key lies strictly below an optional upper bound.
const fn is_below(
    last: Option<crate::hashing::Digest>,
    bound: Option<crate::hashing::Digest>,
) -> bool {
    match (last, bound) {
        (Some(found), Some(ceiling)) => key_before(found, ceiling),
        _ => true,
    }
}

/// Whether a node at `level` may reference `child`: only interior nodes have children.
const fn is_child_allowed(level: u32, child: Option<crate::hashing::Digest>) -> bool {
    match child {
        Some(_) => level > 0,
        None => true,
    }
}

/// Whether one entry belongs in a node at `level` right after the key `prev`.
fn entry_fits(level: u32, prev: Option<crate::hashing::Digest>, entry: NodeEntry) -> bool {
    let is_on_level = key_level(&entry.key) == level;
    let is_ascending = is_above(prev, entry.key);
    let is_shaped = is_child_allowed(level, entry.left);
    is_on_level && is_ascending && is_shaped
}

/// Check every entry in order; returns whether all fit and the last key seen.
fn scan_entries(
    level: u32,
    low: Option<crate::hashing::Digest>,
    entries: &[NodeEntry],
) -> (bool, Option<crate::hashing::Digest>) {
    let mut last = low;
    let mut is_fit = true;
    let mut index = 0_usize;
    while index < entries.len() && is_fit {
        let entry = entries[index];
        is_fit = entry_fits(level, last, entry);
        last = Some(entry.key);
        index = index.saturating_add(1);
    }
    (is_fit, last)
}

/// Whether a node sits exactly one level below the parent that references it.
const fn is_level_step(level: u32, parent_level: Option<u32>) -> bool {
    match parent_level {
        Some(above) => above.saturating_sub(level) == 1,
        None => true,
    }
}

/// Whether a node is occupied canonically: it has entries, or it is the empty
/// map's level-0 root, or it is an interior node whose only gap holds a subtree.
const fn is_occupied(node: &NodeFacts, has_entries: bool) -> bool {
    match (node.parent_level, node.right) {
        (Some(_), Some(_)) => true,
        (None, None) => has_entries || node.level == 0,
        _ => has_entries,
    }
}

/// Whether a node has the canonical shape for the range and level its parent gave it.
fn is_canonical_node(node: &NodeFacts, entries: &[NodeEntry]) -> bool {
    let (is_fit, last) = scan_entries(node.level, node.low, entries);
    let is_bounded = is_below(last, node.high);
    let is_right_allowed = is_child_allowed(node.level, node.right);
    let is_stepped = is_level_step(node.level, node.parent_level);
    let has_entries = !entries.is_empty();
    let is_filled = is_occupied(node, has_entries);
    is_fit && is_bounded && is_right_allowed && is_stepped && is_filled
}

/// Whether a stored node's claimed digest is the digest of its canonical encoding.
pub fn verify_node_digest(
    claimed: &crate::hashing::Digest,
    recomputed: &crate::hashing::Digest,
) -> bool {
    crate::hashing::digest_eq(claimed, recomputed)
}

/// Verify one stored node: its digest first, then its canonical shape.
pub fn verify_node(node: &NodeFacts, entries: &[NodeEntry]) -> NodeVerdict {
    if !verify_node_digest(&node.claimed, &node.recomputed) {
        NodeVerdict::DigestMismatch
    } else if is_canonical_node(node, entries) {
        NodeVerdict::Valid
    } else {
        NodeVerdict::NonCanonical
    }
}

/// Where a lookup goes when the key falls into the gap before `child`.
const fn child_step(child: Option<crate::hashing::Digest>) -> Lookup {
    match child {
        Some(root) => Lookup::Descend(root),
        None => Lookup::Absent,
    }
}

/// Where a lookup for `key` goes at the first entry not below it.
fn entry_step(key: crate::hashing::Digest, entry: NodeEntry) -> Lookup {
    if crate::hashing::digest_eq(&entry.key, &key) {
        Lookup::Found(entry.value)
    } else {
        child_step(entry.left)
    }
}

/// Decide a point lookup in one node: the key is here, in exactly one child
/// subtree, or absent. The node's entries must already be verified ascending.
pub fn locate_key(
    key: &crate::hashing::Digest,
    entries: &[NodeEntry],
    right: &Option<crate::hashing::Digest>,
) -> Lookup {
    let mut outcome = child_step(*right);
    let mut is_searching = true;
    let mut index = 0_usize;
    while index < entries.len() && is_searching {
        let entry = entries[index];
        if !key_before(entry.key, *key) {
            outcome = entry_step(*key, entry);
            is_searching = false;
        }
        index = index.saturating_add(1);
    }
    outcome
}

/// Decide how a diff treats the subtrees at the same position in two maps.
pub fn decide_subtree_diff(
    older: &Option<crate::hashing::Digest>,
    newer: &Option<crate::hashing::Digest>,
) -> SubtreeDiff {
    match (older, newer) {
        (None, None) => SubtreeDiff::Same,
        (None, Some(_)) => SubtreeDiff::Added,
        (Some(_), None) => SubtreeDiff::Removed,
        (Some(before), Some(after)) => {
            if crate::hashing::digest_eq(before, after) {
                SubtreeDiff::Same
            } else {
                SubtreeDiff::Changed
            }
        }
    }
}

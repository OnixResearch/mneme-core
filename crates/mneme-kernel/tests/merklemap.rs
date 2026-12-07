//! Behavioural checks for the Merkle map node decisions. The Lean proofs state
//! the general properties; these tests pin concrete boundaries and drive the
//! decisions over whole canonical trees, built both in one pass from a key set
//! and by inserting keys one at a time in different orders.

type Digest = mneme_kernel::hashing::Digest;
type Entry = mneme_kernel::merkle_map::NodeEntry;
type Facts = mneme_kernel::merkle_map::NodeFacts;

const MIX: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;

/// A level-0 key: the low word's lowest nibble is non-zero.
fn digest_with_hi(hi: u128) -> Digest {
    Digest { hi, lo: 1 }
}

/// A key whose low word has exactly `level` trailing zero nibbles.
fn digest_at_level(hi: u128, level: u32) -> Digest {
    Digest {
        hi,
        lo: 1_u128 << level.saturating_mul(4),
    }
}

/// A test-only node hash: deterministic and order-sensitive, not cryptographic.
fn mix(words: &[u128]) -> Digest {
    let mut state = MIX;
    for word in words {
        state = (state ^ word).wrapping_mul(MIX).rotate_left(29);
    }
    Digest {
        hi: state,
        lo: state.rotate_left(64) ^ MIX,
    }
}

fn node_digest(entries: &[Entry], right: Option<Digest>) -> Digest {
    let mut words = Vec::with_capacity(entries.len().saturating_mul(6).saturating_add(2));
    for entry in entries {
        words.extend([entry.key.hi, entry.key.lo, entry.value.hi, entry.value.lo]);
        words.extend(entry.left.map_or([0, 0], |child| [child.hi, child.lo]));
    }
    words.extend(right.map_or([1, 1], |child| [child.hi, child.lo]));
    mix(&words)
}

fn value_of(key: Digest) -> Digest {
    Digest {
        hi: key.lo,
        lo: key.hi,
    }
}

fn leaf_facts(entries: &[Entry]) -> Facts {
    let digest = node_digest(entries, None);
    Facts {
        level: 0,
        parent_level: None,
        low: None,
        high: None,
        right: None,
        claimed: digest,
        recomputed: digest,
    }
}

fn level_zero_entry(hi: u128) -> Entry {
    let key = digest_with_hi(hi);
    Entry {
        key,
        value: value_of(key),
        left: None,
    }
}

/// One stored node of a test tree: its facts and its entries.
type Stored = (Facts, Vec<Entry>);

/// Placement a parent hands to the child it builds.
struct Placement {
    level: u32,
    parent_level: Option<u32>,
    low: Option<Digest>,
    high: Option<Digest>,
}

/// The placement of the child filling the gap `(low, high)` of a node at `level`.
const fn child_placement(level: u32, low: Option<Digest>, high: Option<Digest>) -> Placement {
    Placement {
        level: level.saturating_sub(1),
        parent_level: Some(level),
        low,
        high,
    }
}

/// Record one node in `store` and return its digest.
fn store_node(
    level: u32,
    placement: &Placement,
    entries: Vec<Entry>,
    right: Option<Digest>,
    store: &mut Vec<Stored>,
) -> Digest {
    let digest = node_digest(&entries, right);
    let facts = Facts {
        level,
        parent_level: placement.parent_level,
        low: placement.low,
        high: placement.high,
        right,
        claimed: digest,
        recomputed: digest,
    };
    store.push((facts, entries));
    digest
}

/// Build the canonical node for `keys` (sorted, distinct, all at or below
/// `placement.level`) and its subtrees, returning the node's digest.
fn build(keys: &[Digest], placement: &Placement, store: &mut Vec<Stored>) -> Digest {
    let mut entries = Vec::with_capacity(keys.len());
    let mut gap = Vec::with_capacity(keys.len());
    let mut low = placement.low;
    for key in keys {
        if mneme_kernel::merkle_map::key_level(key) == placement.level {
            let left = build_gap(&gap, placement.level, low, Some(*key), store);
            entries.push(Entry {
                key: *key,
                value: value_of(*key),
                left,
            });
            gap.clear();
            low = Some(*key);
        } else {
            gap.push(*key);
        }
    }
    let right = build_gap(&gap, placement.level, low, placement.high, store);
    store_node(placement.level, placement, entries, right, store)
}

fn build_gap(
    gap: &[Digest],
    level: u32,
    low: Option<Digest>,
    high: Option<Digest>,
    store: &mut Vec<Stored>,
) -> Option<Digest> {
    if gap.is_empty() {
        None
    } else {
        Some(build(gap, &child_placement(level, low, high), store))
    }
}

fn sorted_set(keys: &[Digest]) -> Vec<Digest> {
    let mut sorted = keys.to_vec();
    sorted.sort_by_key(|key| (key.hi, key.lo));
    sorted.dedup();
    sorted
}

const fn root_placement(level: u32) -> Placement {
    Placement {
        level,
        parent_level: None,
        low: None,
        high: None,
    }
}

fn build_map(keys: &[Digest]) -> (Digest, Vec<Stored>) {
    let sorted = sorted_set(keys);
    let level = sorted
        .iter()
        .map(mneme_kernel::merkle_map::key_level)
        .max()
        .unwrap_or(0);
    let mut store = Vec::new();
    let root = build(&sorted, &root_placement(level), &mut store);
    (root, store)
}

/// An in-memory tree node maintained by incremental insertion: its level, its
/// entries (each key with the subtree just before it), and its right subtree.
struct Tree {
    level: u32,
    entries: Vec<(Digest, Option<Box<Tree>>)>,
    right: Option<Box<Tree>>,
}

fn key_order(key: &Digest) -> (u128, u128) {
    (key.hi, key.lo)
}

/// Drop a node that holds nothing: an empty gap has no subtree.
fn occupied(tree: Tree) -> Option<Box<Tree>> {
    if tree.entries.is_empty() && tree.right.is_none() {
        None
    } else {
        Some(Box::new(tree))
    }
}

fn empty_tree(level: u32) -> Box<Tree> {
    Box::new(Tree {
        level,
        entries: Vec::new(),
        right: None,
    })
}

/// A bridge one level above `tree`: no entries, `tree` as its only gap.
fn bridge_over(tree: Tree) -> Box<Tree> {
    let level = tree.level.saturating_add(1);
    Box::new(Tree {
        level,
        entries: Vec::new(),
        right: occupied(tree),
    })
}

/// The position of the first entry not below `key`.
fn position(tree: &Tree, key: Digest) -> usize {
    tree.entries
        .partition_point(|(entry_key, _)| key_order(entry_key) < key_order(&key))
}

/// The gap at `at`: the subtree before entry `at`, or the right subtree.
fn gap_at(tree: &mut Tree, at: usize) -> &mut Option<Box<Tree>> {
    match tree.entries.get_mut(at) {
        Some(entry) => &mut entry.1,
        None => &mut tree.right,
    }
}

/// Nodes on one root-to-leaf path: at most one per level `0..=MAX_LEVEL`.
const PATH_LIMIT: usize = 33;

/// Split a subtree into its keys below `key` and its keys above `key`, each
/// in canonical shape at the subtree's level. `key` itself is not present.
/// The split runs down the single path of gaps that `key` falls into, then
/// reassembles both halves bottom-up.
fn split(tree: Option<Box<Tree>>, key: Digest) -> (Option<Box<Tree>>, Option<Box<Tree>>) {
    let mut lowers = Vec::with_capacity(PATH_LIMIT);
    let mut uppers = Vec::with_capacity(PATH_LIMIT);
    let mut current = tree;
    while let Some(node) = current {
        let at = position(&node, key);
        let Tree {
            level,
            mut entries,
            right,
        } = *node;
        let mut upper_entries = entries.split_off(at);
        let (gap, upper_right) = match upper_entries.first_mut() {
            Some(first) => (first.1.take(), right),
            None => (right, None),
        };
        lowers.push(Tree {
            level,
            entries,
            right: None,
        });
        uppers.push(Tree {
            level,
            entries: upper_entries,
            right: upper_right,
        });
        current = gap;
    }
    let mut lower = None;
    let mut upper = None;
    while let (Some(mut lower_node), Some(mut upper_node)) = (lowers.pop(), uppers.pop()) {
        lower_node.right = lower;
        *gap_at(&mut upper_node, 0) = upper;
        lower = occupied(lower_node);
        upper = occupied(upper_node);
    }
    (lower, upper)
}

/// Insert `key` into the map rooted at `root`, raising the root first when the
/// key's level is above it, then descending to the key's level.
fn insert(root: Box<Tree>, key: Digest) -> Box<Tree> {
    let key_level = mneme_kernel::merkle_map::key_level(&key);
    let mut root = root;
    while root.level < key_level {
        root = bridge_over(*root);
    }
    let mut node: &mut Tree = &mut root;
    loop {
        let at = position(node, key);
        if node
            .entries
            .get(at)
            .is_some_and(|(entry_key, _)| *entry_key == key)
        {
            break;
        }
        if node.level == key_level {
            let (below, above) = split(gap_at(node, at).take(), key);
            *gap_at(node, at) = above;
            node.entries.insert(at, (key, below));
            break;
        }
        let child_level = node.level.saturating_sub(1);
        node = &mut **gap_at(node, at).get_or_insert_with(|| empty_tree(child_level));
    }
    root
}

fn insert_all(keys: &[Digest]) -> Box<Tree> {
    keys.iter()
        .fold(empty_tree(0), |root, key| insert(root, *key))
}

/// Store a tree's nodes with the placement each parent hands its children.
fn emit(tree: &Tree, placement: &Placement, store: &mut Vec<Stored>) -> Digest {
    let mut entries = Vec::with_capacity(tree.entries.len());
    let mut low = placement.low;
    for (key, child) in &tree.entries {
        let left = emit_gap(child.as_deref(), tree.level, low, Some(*key), store);
        entries.push(Entry {
            key: *key,
            value: value_of(*key),
            left,
        });
        low = Some(*key);
    }
    let right = emit_gap(
        tree.right.as_deref(),
        tree.level,
        low,
        placement.high,
        store,
    );
    store_node(tree.level, placement, entries, right, store)
}

fn emit_gap(
    child: Option<&Tree>,
    level: u32,
    low: Option<Digest>,
    high: Option<Digest>,
    store: &mut Vec<Stored>,
) -> Option<Digest> {
    child.map(|child| emit(child, &child_placement(level, low, high), store))
}

fn emit_map(root: &Tree) -> (Digest, Vec<Stored>) {
    let mut store = Vec::new();
    let digest = emit(root, &root_placement(root.level), &mut store);
    (digest, store)
}

/// Follow lookups from the root until a terminal decision.
fn lookup(root: Digest, store: &[Stored], key: Digest) -> mneme_kernel::merkle_map::Lookup {
    let mut current = root;
    let mut hops = 0_u32;
    loop {
        let Some((facts, entries)) = store.iter().find(|(facts, _)| facts.claimed == current)
        else {
            return mneme_kernel::merkle_map::Lookup::Absent;
        };
        let step = mneme_kernel::merkle_map::locate_key(&key, entries, &facts.right);
        hops = hops.saturating_add(1);
        match step {
            mneme_kernel::merkle_map::Lookup::Descend(child) if hops <= 40 => current = child,
            other => return other,
        }
    }
}

fn assert_all_valid(store: &[Stored]) {
    for (facts, entries) in store {
        assert_eq!(
            mneme_kernel::merkle_map::verify_node(facts, entries),
            mneme_kernel::merkle_map::NodeVerdict::Valid
        );
    }
}

/// Keys whose low words carry forced trailing zero nibbles, so even a few
/// hundred keys reach several levels.
fn layered_keys(count: u32) -> Vec<Digest> {
    (1..=count)
        .map(|seed| {
            let spread = u128::from(seed).wrapping_mul(MIX);
            let shift = (seed % 4).saturating_mul(4);
            Digest {
                hi: spread,
                lo: (spread.rotate_left(17) | 1) << shift,
            }
        })
        .collect()
}

/// One SplitMix64 step: a statistically uniform 64-bit stream.
fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Uniformly distributed 256-bit keys, standing in for BLAKE3 record-id
/// digests (the kernel crate deliberately has no hashing dependency).
fn uniform_keys(count: usize, seed: u64) -> Vec<Digest> {
    let mut state = seed;
    let mut word = || (u128::from(splitmix(&mut state)) << 64) | u128::from(splitmix(&mut state));
    (0..count)
        .map(|_| Digest {
            hi: word(),
            lo: word(),
        })
        .collect()
}

#[test]
fn key_level_counts_trailing_zero_nibbles_of_the_low_word() {
    let level = |lo: u128| mneme_kernel::merkle_map::key_level(&Digest { hi: u128::MAX, lo });
    assert_eq!(level(u128::MAX), 0);
    assert_eq!(level(1), 0);
    assert_eq!(level(0x8), 0);
    assert_eq!(level(0xf), 0);
    assert_eq!(level(0x10), 1);
    assert_eq!(level(0x80), 1);
    assert_eq!(level(0x100), 2);
    assert_eq!(level(0xabc0_0000), 5);
    assert_eq!(level(1_u128 << 124), 31);
    assert_eq!(level(1_u128 << 127), 31);
    assert_eq!(level(0), mneme_kernel::merkle_map::MAX_LEVEL);
    let high_word_ignored = |hi: u128| {
        mneme_kernel::merkle_map::key_level(&Digest {
            hi,
            lo: 0x7_0000_0000,
        })
    };
    assert_eq!(high_word_ignored(0), 8);
    assert_eq!(high_word_ignored(u128::MAX), 8);
    assert_eq!(high_word_ignored(1_u128 << 120), 8);
}

#[test]
fn leaf_nodes_need_ascending_level_zero_keys_inside_their_range() {
    let first = level_zero_entry(u128::MAX.saturating_sub(9));
    let second = level_zero_entry(u128::MAX.saturating_sub(5));
    let ascending = [first, second];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&ascending), &ascending),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    let descending = [second, first];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&descending), &descending),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let duplicated = [first, first];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&duplicated), &duplicated),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let raised_key = digest_at_level(1 << 120, 1);
    let raised = [Entry {
        key: raised_key,
        value: value_of(raised_key),
        left: None,
    }];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&raised), &raised),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let mut bounded = leaf_facts(&ascending);
    bounded.parent_level = Some(1);
    bounded.low = Some(level_zero_entry(1).key);
    bounded.high = Some(level_zero_entry(u128::MAX).key);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&bounded, &ascending),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    bounded.high = Some(second.key);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&bounded, &ascending),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    bounded.high = None;
    bounded.low = Some(first.key);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&bounded, &ascending),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
}

#[test]
fn a_root_carries_no_range_bounds() {
    let entries = [level_zero_entry(u128::MAX.saturating_sub(9))];
    let below = Some(level_zero_entry(1).key);
    let above = Some(level_zero_entry(u128::MAX).key);
    let mut root = leaf_facts(&entries);
    root.low = below;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&root, &entries),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    root.low = None;
    root.high = above;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&root, &entries),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    root.low = below;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&root, &entries),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    root.parent_level = Some(1);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&root, &entries),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    let mut empty_root = leaf_facts(&[]);
    empty_root.high = above;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&empty_root, &[]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
}

#[test]
fn digest_mismatch_is_reported_before_shape() {
    let descending = [
        level_zero_entry(u128::MAX),
        level_zero_entry(u128::MAX.saturating_sub(1)),
    ];
    let mut facts = leaf_facts(&descending);
    facts.claimed = mix(&[7]);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&facts, &descending),
        mneme_kernel::merkle_map::NodeVerdict::DigestMismatch
    );
    assert!(!mneme_kernel::merkle_map::verify_node_digest(
        &facts.claimed,
        &facts.recomputed
    ));
    assert!(mneme_kernel::merkle_map::verify_node_digest(
        &facts.recomputed,
        &facts.recomputed
    ));
}

#[test]
fn levels_step_down_by_one_and_leaves_have_no_children() {
    let child = mix(&[3]);
    let entries = [Entry {
        left: Some(child),
        ..level_zero_entry(u128::MAX)
    }];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&entries), &entries),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let mut facts = leaf_facts(&[level_zero_entry(u128::MAX)]);
    facts.right = Some(child);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&facts, &[level_zero_entry(u128::MAX)]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let mut stepped = leaf_facts(&[level_zero_entry(u128::MAX)]);
    stepped.parent_level = Some(1);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&stepped, &[level_zero_entry(u128::MAX)]),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    stepped.parent_level = Some(2);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&stepped, &[level_zero_entry(u128::MAX)]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    stepped.parent_level = Some(0);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&stepped, &[level_zero_entry(u128::MAX)]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
}

#[test]
fn only_the_empty_map_root_and_bridging_interior_nodes_hold_no_entries() {
    let empty_root = leaf_facts(&[]);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&empty_root, &[]),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    let mut tall_root = empty_root;
    tall_root.level = 1;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&tall_root, &[]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    tall_root.right = Some(mix(&[5]));
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&tall_root, &[]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let mut bridge = tall_root;
    bridge.parent_level = Some(2);
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&bridge, &[]),
        mneme_kernel::merkle_map::NodeVerdict::Valid
    );
    bridge.right = None;
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&bridge, &[]),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
}

#[test]
fn subtree_diff_skips_exactly_the_equal_digests() {
    let before = Some(mix(&[1]));
    let after = Some(mix(&[2]));
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&before, &before),
        mneme_kernel::merkle_map::SubtreeDiff::Same
    );
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&None, &None),
        mneme_kernel::merkle_map::SubtreeDiff::Same
    );
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&before, &after),
        mneme_kernel::merkle_map::SubtreeDiff::Changed
    );
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&None, &after),
        mneme_kernel::merkle_map::SubtreeDiff::Added
    );
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&before, &None),
        mneme_kernel::merkle_map::SubtreeDiff::Removed
    );
}

#[test]
fn canonical_trees_verify_and_answer_inclusion_and_non_inclusion() {
    let keys = layered_keys(300);
    let (root, store) = build_map(&keys);
    assert_all_valid(&store);
    let levels: std::collections::BTreeSet<u32> =
        store.iter().map(|(facts, _)| facts.level).collect();
    assert!(levels.len() >= 3);
    for key in &keys {
        assert_eq!(
            lookup(root, &store, *key),
            mneme_kernel::merkle_map::Lookup::Found(value_of(*key))
        );
    }
    for missing in layered_keys(330).iter().skip(300) {
        assert_eq!(
            lookup(root, &store, *missing),
            mneme_kernel::merkle_map::Lookup::Absent
        );
    }
}

#[test]
fn uniform_keys_spread_into_bounded_nodes_and_removal_touches_one_path() {
    let keys = uniform_keys(10_000, 0x5eed);
    let (root, store) = build_map(&keys);
    assert_all_valid(&store);
    assert!(store.len() >= 256, "only {} nodes", store.len());
    let levels: std::collections::BTreeSet<u32> =
        store.iter().map(|(facts, _)| facts.level).collect();
    assert!(levels.len() >= 3, "levels {levels:?}");
    let widest = store
        .iter()
        .map(|(_, entries)| entries.len())
        .max()
        .unwrap_or(0);
    assert!(widest <= 256, "a node holds {widest} entries");
    let left_children = store
        .iter()
        .flat_map(|(_, entries)| entries.iter())
        .filter(|entry| entry.left.is_some())
        .count();
    assert!(left_children > 100, "only {left_children} left children");

    let removed_at = keys
        .iter()
        .position(|key| mneme_kernel::merkle_map::key_level(key) == 0)
        .unwrap_or(0);
    let mut remaining = keys.clone();
    let removed = remaining.remove(removed_at);
    let (smaller_root, smaller_store) = build_map(&remaining);
    assert_ne!(root, smaller_root);
    let before: std::collections::BTreeSet<(u128, u128)> = store
        .iter()
        .map(|(facts, _)| (facts.claimed.hi, facts.claimed.lo))
        .collect();
    let rewritten = smaller_store
        .iter()
        .filter(|(facts, _)| !before.contains(&(facts.claimed.hi, facts.claimed.lo)))
        .count();
    assert!(
        (1..64).contains(&rewritten),
        "removing one key rewrote {rewritten} of {} nodes",
        store.len()
    );
    assert_eq!(
        lookup(smaller_root, &smaller_store, removed),
        mneme_kernel::merkle_map::Lookup::Absent
    );
}

#[test]
fn incremental_insertion_in_any_order_reaches_the_canonical_root() {
    let keys = uniform_keys(10_000, 0x0dd5);
    let (canonical_root, _) = build_map(&keys);

    let ascending = sorted_set(&keys);
    let mut descending = ascending.clone();
    descending.reverse();
    let mut shuffled = keys.clone();
    shuffled.sort_by_key(|key| mix(&[key.lo, key.hi]).hi);
    let mut with_repeats = shuffled.clone();
    with_repeats.extend_from_slice(&ascending[..500]);

    for order in [&ascending, &descending, &shuffled, &with_repeats] {
        let tree = insert_all(order);
        let (root, store) = emit_map(&tree);
        assert_all_valid(&store);
        assert_eq!(root, canonical_root);
    }

    let layered = layered_keys(300);
    let (layered_root, _) = build_map(&layered);
    let (inserted_root, _) = emit_map(&insert_all(&layered));
    assert_eq!(inserted_root, layered_root);
}

#[test]
fn a_changed_key_set_changes_the_root() {
    let keys = uniform_keys(120, 7);
    let (root, _) = build_map(&keys);
    let (smaller_root, _) = build_map(&keys[1..]);
    assert_ne!(root, smaller_root);
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&Some(root), &Some(smaller_root)),
        mneme_kernel::merkle_map::SubtreeDiff::Changed
    );
    let (empty_root, empty_store) = build_map(&[]);
    assert_eq!(empty_store.len(), 1);
    assert_eq!(emit_map(&insert_all(&[])).0, empty_root);
    assert_eq!(
        lookup(empty_root, &empty_store, keys[0]),
        mneme_kernel::merkle_map::Lookup::Absent
    );
}

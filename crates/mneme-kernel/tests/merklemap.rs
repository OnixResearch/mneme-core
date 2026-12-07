//! Behavioural checks for the Merkle map node decisions. The Lean proofs state
//! the general properties; these tests pin concrete boundaries and drive the
//! decisions over whole canonical trees built from a key set.

type Digest = mneme_kernel::hashing::Digest;
type Entry = mneme_kernel::merkle_map::NodeEntry;
type Facts = mneme_kernel::merkle_map::NodeFacts;

const MIX: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;

fn digest_with_hi(hi: u128) -> Digest {
    Digest { hi, lo: !hi }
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
    let digest = node_digest(&entries, right);
    let facts = Facts {
        level: placement.level,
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
        let placement = Placement {
            level: level.saturating_sub(1),
            parent_level: Some(level),
            low,
            high,
        };
        Some(build(gap, &placement, store))
    }
}

fn sorted_set(keys: &[Digest]) -> Vec<Digest> {
    let mut sorted = keys.to_vec();
    sorted.sort_by_key(|key| (key.hi, key.lo));
    sorted.dedup();
    sorted
}

fn build_map(keys: &[Digest]) -> (Digest, Vec<Stored>) {
    let sorted = sorted_set(keys);
    let level = sorted
        .iter()
        .map(mneme_kernel::merkle_map::key_level)
        .max()
        .unwrap_or(0);
    let placement = Placement {
        level,
        parent_level: None,
        low: None,
        high: None,
    };
    let mut store = Vec::new();
    let root = build(&sorted, &placement, &mut store);
    (root, store)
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

fn sample_keys(count: u32) -> Vec<Digest> {
    (1..=count)
        .map(|seed| {
            let spread = u128::from(seed).wrapping_mul(MIX);
            let shift = (seed % 4).saturating_mul(4);
            Digest {
                hi: spread >> shift,
                lo: spread.rotate_left(17),
            }
        })
        .collect()
}

#[test]
fn key_level_counts_leading_zero_nibbles_of_the_high_word() {
    let level = |hi: u128| mneme_kernel::merkle_map::key_level(&digest_with_hi(hi));
    assert_eq!(level(u128::MAX), 0);
    assert_eq!(level(1_u128 << 124), 0);
    assert_eq!(level((1_u128 << 124).saturating_sub(1)), 1);
    assert_eq!(level(1_u128 << 123), 1);
    assert_eq!(level(1_u128 << 119), 2);
    assert_eq!(level(1), 31);
    assert_eq!(level(0), mneme_kernel::merkle_map::MAX_LEVEL);
    let low_word_ignored = Digest {
        hi: 1 << 119,
        lo: 0,
    };
    assert_eq!(mneme_kernel::merkle_map::key_level(&low_word_ignored), 2);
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
    let raised = [level_zero_entry(1 << 120)];
    assert_eq!(
        mneme_kernel::merkle_map::verify_node(&leaf_facts(&raised), &raised),
        mneme_kernel::merkle_map::NodeVerdict::NonCanonical
    );
    let mut bounded = leaf_facts(&ascending);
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
    let keys = sample_keys(300);
    let (root, store) = build_map(&keys);
    let mut levels = std::collections::BTreeSet::new();
    for (facts, entries) in &store {
        levels.insert(facts.level);
        assert_eq!(
            mneme_kernel::merkle_map::verify_node(facts, entries),
            mneme_kernel::merkle_map::NodeVerdict::Valid
        );
    }
    assert!(levels.len() >= 3);
    for key in &keys {
        assert_eq!(
            lookup(root, &store, *key),
            mneme_kernel::merkle_map::Lookup::Found(value_of(*key))
        );
    }
    for missing in sample_keys(330).iter().skip(300) {
        assert_eq!(
            lookup(root, &store, *missing),
            mneme_kernel::merkle_map::Lookup::Absent
        );
    }
}

#[test]
fn equal_key_sets_share_a_root_and_a_changed_set_does_not() {
    let keys = sample_keys(120);
    let mut reordered = keys.clone();
    reordered.reverse();
    reordered.rotate_left(37);
    reordered.extend_from_slice(&keys[..10]);
    let (root, _) = build_map(&keys);
    let (same_root, _) = build_map(&reordered);
    assert_eq!(root, same_root);
    let (smaller_root, _) = build_map(&keys[1..]);
    assert_ne!(root, smaller_root);
    assert_eq!(
        mneme_kernel::merkle_map::decide_subtree_diff(&Some(root), &Some(smaller_root)),
        mneme_kernel::merkle_map::SubtreeDiff::Changed
    );
    let (empty_root, empty_store) = build_map(&[]);
    assert_eq!(empty_store.len(), 1);
    assert_eq!(
        lookup(empty_root, &empty_store, keys[0]),
        mneme_kernel::merkle_map::Lookup::Absent
    );
}

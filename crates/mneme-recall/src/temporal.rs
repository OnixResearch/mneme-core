//! Scope-isolated, erasure-fenced bitemporal interval index and deterministic
//! temporal constraint planner.
//!
//! Every [`BitemporalIndex`] is constructed strictly from the authorized,
//! erasure-fenced documents of one pinned recall view: unauthorized scopes and
//! forgotten/suppressed records never enter the index, and valid time is never
//! silently substituted with recorded time on explicit valid-time predicates.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Version identifier for the bitemporal interval index and planner.
pub const TEMPORAL_INDEX_VERSION: &str = "mneme-bitemporal-interval-v1";

/// Maximum tokens inspected by the bounded temporal constraint planner.
const MAX_PLANNER_TOKENS: usize = 512;

/// Nanoseconds per UTC day (86,400 seconds).
const NANOS_PER_DAY: i64 = 86_400_i64 * 1_000_000_000_i64;

/// Nanoseconds per UTC hour.
const NANOS_PER_HOUR: i64 = 3_600_i64 * 1_000_000_000_i64;

/// Maximum days accepted in a relative offset (strictly below `i64::MAX / NANOS_PER_DAY = 106_751`).
const MAX_RELATIVE_DAYS: i64 = 100_000;

/// Maximum hours accepted in a relative offset (`MAX_RELATIVE_DAYS * 24`).
const MAX_RELATIVE_HOURS: i64 = MAX_RELATIVE_DAYS * 24;

/// Half-life in days for smooth temporal-proximity decay outside the anchor window.
const PROXIMITY_HALF_LIFE_DAYS: f64 = 7.0;

/// Temporal metadata captured for one indexed document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocumentTemporal {
    /// Claim valid-time interval or episode occurrence interval; `Unknown` for
    /// sources and entities without declared valid time.
    pub valid_time: mneme_core::ValidTime,
    /// Coordinator-assigned recorded wall-clock instant.
    pub recorded_at: mneme_core::Timestamp,
    /// Coordinator-assigned monotonic revision order.
    pub recorded_order: u64,
    /// Whether this document originates from an `Episode` record.
    pub is_episode: bool,
}

impl DocumentTemporal {
    /// Temporal metadata for records that declare only a recorded timestamp.
    pub const fn recorded_only(recorded_at: mneme_core::Timestamp, recorded_order: u64) -> Self {
        DocumentTemporal {
            valid_time: mneme_core::ValidTime::Unknown,
            recorded_at,
            recorded_order,
            is_episode: false,
        }
    }
}

/// Which temporal dimension a constraint or proximity signal targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemporalAxis {
    /// Valid-time / episode occurrence intervals only (never substitutes recorded time).
    ValidTime,
    /// Recorded transaction timestamps only.
    RecordedTime,
    /// Bitemporal (uses valid-time when bounded, else recorded-time for soft proximity).
    Bitemporal,
}

impl TemporalAxis {
    pub const fn name(self) -> &'static str {
        match self {
            TemporalAxis::ValidTime => "valid-time",
            TemporalAxis::RecordedTime => "recorded-time",
            TemporalAxis::Bitemporal => "bitemporal",
        }
    }
}

/// Explicit bitemporal filter pushed down to [`BitemporalIndex`] before scoring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemporalConstraint {
    /// Records whose valid-time or episode occurrence interval covers `at`.
    ValidAt { at: mneme_core::Timestamp },
    /// Records whose valid-time or episode occurrence interval overlaps `[start, end]`.
    ValidBetween {
        start: mneme_core::Timestamp,
        end: mneme_core::Timestamp,
    },
    /// Records whose recorded timestamp lies in `[start, end]`.
    RecordedBetween {
        start: mneme_core::Timestamp,
        end: mneme_core::Timestamp,
    },
    /// Combined valid-time and/or recorded-time range intersection.
    Bitemporal {
        valid: Option<(mneme_core::Timestamp, mneme_core::Timestamp)>,
        recorded: Option<(mneme_core::Timestamp, mneme_core::Timestamp)>,
    },
}

impl TemporalConstraint {
    /// Target anchor window `(start, end)` for proximity boosting.
    pub const fn anchor_window(&self) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp)> {
        match *self {
            TemporalConstraint::ValidAt { at } => Some((at, at)),
            TemporalConstraint::ValidBetween { start, end }
            | TemporalConstraint::RecordedBetween { start, end } => Some((start, end)),
            TemporalConstraint::Bitemporal { valid, recorded } => match valid {
                Some(window) => Some(window),
                None => recorded,
            },
        }
    }

    /// Primary axis governed by this constraint.
    pub const fn axis(&self) -> TemporalAxis {
        match self {
            TemporalConstraint::ValidAt { .. } | TemporalConstraint::ValidBetween { .. } => {
                TemporalAxis::ValidTime
            }
            TemporalConstraint::RecordedBetween { .. } => TemporalAxis::RecordedTime,
            TemporalConstraint::Bitemporal { .. } => TemporalAxis::Bitemporal,
        }
    }

    /// Deterministic summary string for provenance and diagnostics.
    pub fn describe(&self) -> String {
        match *self {
            TemporalConstraint::ValidAt { at } => format!("valid_at({})", at.to_rfc3339()),
            TemporalConstraint::ValidBetween { start, end } => {
                format!(
                    "valid_between({}..{})",
                    start.to_rfc3339(),
                    end.to_rfc3339()
                )
            }
            TemporalConstraint::RecordedBetween { start, end } => {
                format!(
                    "recorded_between({}..{})",
                    start.to_rfc3339(),
                    end.to_rfc3339()
                )
            }
            TemporalConstraint::Bitemporal { valid, recorded } => {
                let mut parts = Vec::new();
                if let Some((start, end)) = valid {
                    parts.push(format!(
                        "valid({}..{})",
                        start.to_rfc3339(),
                        end.to_rfc3339()
                    ));
                }
                if let Some((start, end)) = recorded {
                    parts.push(format!(
                        "recorded({}..{})",
                        start.to_rfc3339(),
                        end.to_rfc3339()
                    ));
                }
                format!("bitemporal({})", parts.join(","))
            }
        }
    }
}

/// Output of one `O(log N + k)` lookup against [`BitemporalIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntervalQueryResult {
    /// Sorted, deduplicated document indices in `CachedIndex::documents`.
    pub doc_indices: Vec<usize>,
    /// Tree nodes / binary-search steps inspected (bounded by `O(log N)`).
    pub nodes_visited: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValidEntry {
    low: i64,
    high: i64,
    doc_idx: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordedEntry {
    recorded_nanos: i64,
    recorded_order: u64,
    doc_idx: usize,
}

#[derive(Clone, Debug)]
struct CenteredNode {
    mid: i64,
    by_low: Vec<ValidEntry>,
    by_high: Vec<ValidEntry>,
    left: Option<usize>,
    right: Option<usize>,
}

/// Scope-isolated, erasure-fenced bitemporal interval index.
///
/// Supports `O(log N + k)` point-in-time stabbing (`valid_at`), `O(log N + k)`
/// interval overlap (`valid_between`), and `O(log N + k)` recorded-time range
/// lookups (`recorded_between`) over the eligible documents of one pinned view.
#[derive(Clone, Debug, Default)]
pub struct BitemporalIndex {
    root: Option<usize>,
    nodes: Vec<CenteredNode>,
    valid_by_low: Vec<ValidEntry>,
    recorded_by_time: Vec<RecordedEntry>,
    valid_bounded_count: usize,
    episode_count: usize,
    total_docs: usize,
}

impl BitemporalIndex {
    /// Build a bitemporal index from the authorized, erasure-fenced documents
    /// of one pinned index.
    pub(crate) fn build(documents: &[crate::model::IndexedDocument]) -> Self {
        let mut valid_entries = Vec::new();
        let mut recorded_entries = Vec::with_capacity(documents.len());
        let mut episode_count = 0_usize;

        for (doc_idx, doc) in documents.iter().enumerate() {
            if doc.temporal.is_episode {
                episode_count = episode_count.saturating_add(1);
            }
            recorded_entries.push(RecordedEntry {
                recorded_nanos: doc.temporal.recorded_at.nanos(),
                recorded_order: doc.temporal.recorded_order,
                doc_idx,
            });
            if let mneme_core::ValidTime::Bounded { start, end } = doc.temporal.valid_time {
                let low = start.map_or(i64::MIN, mneme_core::Timestamp::nanos);
                let high = end.map_or(i64::MAX, mneme_core::Timestamp::nanos);
                if low <= high {
                    valid_entries.push(ValidEntry { low, high, doc_idx });
                }
            }
        }

        valid_entries.sort_unstable_by(|left, right| {
            left.low
                .cmp(&right.low)
                .then_with(|| left.high.cmp(&right.high))
                .then_with(|| left.doc_idx.cmp(&right.doc_idx))
        });
        recorded_entries.sort_unstable_by(|left, right| {
            left.recorded_nanos
                .cmp(&right.recorded_nanos)
                .then_with(|| left.recorded_order.cmp(&right.recorded_order))
                .then_with(|| left.doc_idx.cmp(&right.doc_idx))
        });

        let valid_bounded_count = valid_entries.len();
        let mut nodes = Vec::new();
        let root = build_centered_node(valid_entries.clone(), &mut nodes);

        BitemporalIndex {
            root,
            nodes,
            valid_by_low: valid_entries,
            recorded_by_time: recorded_entries,
            valid_bounded_count,
            episode_count,
            total_docs: documents.len(),
        }
    }

    /// Number of indexed documents with bounded valid-time or episode intervals.
    pub fn valid_bounded_count(&self) -> u64 {
        crate::engine::reported_amount(self.valid_bounded_count as u128)
    }

    /// Number of indexed episode documents.
    pub fn episode_count(&self) -> u64 {
        crate::engine::reported_amount(self.episode_count as u128)
    }

    /// Total documents covered by this index.
    pub fn total_docs(&self) -> u64 {
        crate::engine::reported_amount(self.total_docs as u128)
    }

    /// `O(log N + k)` point-in-time stabbing lookup over bounded valid-time and
    /// episode intervals.
    pub fn valid_at(&self, at: mneme_core::Timestamp) -> IntervalQueryResult {
        let mut doc_indices = Vec::new();
        let nodes_visited = self.stab_into(at.nanos(), &mut doc_indices);
        doc_indices.sort_unstable();
        doc_indices.dedup();
        IntervalQueryResult {
            doc_indices,
            nodes_visited,
        }
    }

    /// `O(log N + k)` interval-overlap lookup over bounded valid-time and
    /// episode intervals overlapping `[start, end]`.
    pub fn valid_between(
        &self,
        start: mneme_core::Timestamp,
        end: mneme_core::Timestamp,
    ) -> IntervalQueryResult {
        let q_low = start.nanos();
        let q_high = end.nanos();
        if q_high < q_low {
            return IntervalQueryResult {
                doc_indices: Vec::new(),
                nodes_visited: 0,
            };
        }
        let mut doc_indices = Vec::new();
        // Part 1: intervals containing q_low (`low <= q_low <= high`) in O(log N + k1).
        let nodes_visited = self.stab_into(q_low, &mut doc_indices);
        // Part 2: intervals starting strictly in `(q_low, q_high]` in O(log N + k2).
        let first = self
            .valid_by_low
            .partition_point(|entry| entry.low <= q_low);
        let stop = self
            .valid_by_low
            .partition_point(|entry| entry.low <= q_high);
        if first < stop {
            for entry in &self.valid_by_low[first..stop] {
                doc_indices.push(entry.doc_idx);
            }
        }
        doc_indices.sort_unstable();
        doc_indices.dedup();
        IntervalQueryResult {
            doc_indices,
            nodes_visited: nodes_visited.saturating_add(1),
        }
    }

    /// `O(log N + k)` range lookup over recorded timestamps in `[start, end]`.
    pub fn recorded_between(
        &self,
        start: mneme_core::Timestamp,
        end: mneme_core::Timestamp,
    ) -> IntervalQueryResult {
        let q_low = start.nanos();
        let q_high = end.nanos();
        if q_high < q_low {
            return IntervalQueryResult {
                doc_indices: Vec::new(),
                nodes_visited: 0,
            };
        }
        let first = self
            .recorded_by_time
            .partition_point(|entry| entry.recorded_nanos < q_low);
        let stop = self
            .recorded_by_time
            .partition_point(|entry| entry.recorded_nanos <= q_high);
        let mut doc_indices = Vec::with_capacity(stop.saturating_sub(first));
        if first < stop {
            for entry in &self.recorded_by_time[first..stop] {
                doc_indices.push(entry.doc_idx);
            }
        }
        doc_indices.sort_unstable();
        doc_indices.dedup();
        let search_steps = (self.recorded_by_time.len().saturating_add(1))
            .ilog2()
            .saturating_add(1) as usize;
        IntervalQueryResult {
            doc_indices,
            nodes_visited: search_steps,
        }
    }

    /// Evaluate any [`TemporalConstraint`] in `O(log N + k)`.
    pub fn filter(&self, constraint: &TemporalConstraint) -> IntervalQueryResult {
        match *constraint {
            TemporalConstraint::ValidAt { at } => self.valid_at(at),
            TemporalConstraint::ValidBetween { start, end } => self.valid_between(start, end),
            TemporalConstraint::RecordedBetween { start, end } => self.recorded_between(start, end),
            TemporalConstraint::Bitemporal { valid, recorded } => match (valid, recorded) {
                (Some((vs, ve)), Some((rs, re))) => {
                    let v = self.valid_between(vs, ve);
                    let r = self.recorded_between(rs, re);
                    IntervalQueryResult {
                        doc_indices: intersect_sorted(&v.doc_indices, &r.doc_indices),
                        nodes_visited: v.nodes_visited.saturating_add(r.nodes_visited),
                    }
                }
                (Some((vs, ve)), None) => self.valid_between(vs, ve),
                (None, Some((rs, re))) => self.recorded_between(rs, re),
                (None, None) => IntervalQueryResult {
                    doc_indices: (0..self.total_docs).collect(),
                    nodes_visited: 0,
                },
            },
        }
    }

    fn stab_into(&self, query: i64, out: &mut Vec<usize>) -> usize {
        let mut visited = 0_usize;
        let mut current = self.root;
        while let Some(node_idx) = current {
            visited = visited.saturating_add(1);
            let Some(node) = self.nodes.get(node_idx) else {
                break;
            };
            if query < node.mid {
                for entry in &node.by_low {
                    if entry.low <= query {
                        out.push(entry.doc_idx);
                    } else {
                        break;
                    }
                }
                current = node.left;
            } else if query > node.mid {
                for entry in &node.by_high {
                    if entry.high >= query {
                        out.push(entry.doc_idx);
                    } else {
                        break;
                    }
                }
                current = node.right;
            } else {
                for entry in &node.by_low {
                    out.push(entry.doc_idx);
                }
                break;
            }
        }
        visited
    }
}

fn build_centered_node(entries: Vec<ValidEntry>, nodes: &mut Vec<CenteredNode>) -> Option<usize> {
    if entries.is_empty() {
        return None;
    }
    // `entries` is already sorted ascending by `low`, so `entries[len / 2].low`
    // guarantees `left.len() <= len / 2` and `right.len() <= len / 2`, bounding
    // tree depth to `<= floor(log2(N)) + 1`.
    let pivot = entries.len() / 2;
    let mid = entries[pivot].low;
    let mut left_entries = Vec::new();
    let mut right_entries = Vec::new();
    let mut spanning = Vec::new();
    for entry in entries {
        if entry.high < mid {
            left_entries.push(entry);
        } else if entry.low > mid {
            right_entries.push(entry);
        } else {
            spanning.push(entry);
        }
    }
    let by_low = spanning.clone();
    let mut by_high = spanning;
    by_high.sort_unstable_by(|left, right| {
        right
            .high
            .cmp(&left.high)
            .then_with(|| left.doc_idx.cmp(&right.doc_idx))
    });
    let left = build_centered_node(left_entries, nodes);
    let right = build_centered_node(right_entries, nodes);
    let idx = nodes.len();
    nodes.push(CenteredNode {
        mid,
        by_low,
        by_high,
        left,
        right,
    });
    Some(idx)
}

fn intersect_sorted(left: &[usize], right: &[usize]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0_usize;
    let mut j = 0_usize;
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            std::cmp::Ordering::Less => i = i.saturating_add(1),
            std::cmp::Ordering::Greater => j = j.saturating_add(1),
            std::cmp::Ordering::Equal => {
                out.push(left[i]);
                i = i.saturating_add(1);
                j = j.saturating_add(1);
            }
        }
    }
    out
}

/// Deterministic plan emitted by [`plan_temporal_query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemporalPlan {
    /// Hard pushdown constraint when explicitly specified (or when strict
    /// relative-date pushdown is enabled).
    pub constraint: Option<TemporalConstraint>,
    /// Target anchor window `(start, end)` used for temporal-proximity boosting.
    pub anchor_window: Option<(mneme_core::Timestamp, mneme_core::Timestamp)>,
    /// Primary temporal axis.
    pub axis: TemporalAxis,
    /// Query text with explicit inline directives (`valid_at:`, `valid_between:`,
    /// `recorded_between:`) removed so lexical terms stay clean.
    pub cleaned_query: String,
    /// Compact deterministic summary for provenance/diagnostics.
    pub explanation: String,
    /// True when `constraint` is pushed down as a hard pre-scoring filter.
    pub is_hard_filter: bool,
}

impl TemporalPlan {
    /// Whether this plan carries either a hard filter or a proximity anchor.
    pub const fn is_active(&self) -> bool {
        self.constraint.is_some() || self.anchor_window.is_some()
    }
}

/// Policy governing whether natural-language relative temporal cues (such as
/// `"167 days ago"` or `"last week"`) act as soft proximity anchors or hard
/// pre-scoring valid-time pushdown filters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelativeTemporalPolicy {
    /// Boost in-window and nearby records via `temporal-proximity` without
    /// dropping records just outside the inferred window.
    #[default]
    SoftProximity,
    /// Push inferred relative windows down to [`BitemporalIndex`] as hard
    /// pre-scoring valid-time filters.
    HardFilter,
}

/// Deterministically plan temporal filtering and proximity boosting for `query`
/// anchored to `anchor` (`context.at`).
pub fn plan_temporal_query(
    query: &str,
    anchor: mneme_core::Timestamp,
    explicit: Option<TemporalConstraint>,
    relative_policy: RelativeTemporalPolicy,
) -> TemporalPlan {
    let (cleaned_query, directive_constraint) = extract_inline_directives(query);
    if let Some(constraint) = explicit.or(directive_constraint) {
        let explanation = format!("hard-filter:{}", constraint.describe());
        return TemporalPlan {
            anchor_window: constraint.anchor_window(),
            axis: constraint.axis(),
            constraint: Some(constraint),
            cleaned_query,
            explanation,
            is_hard_filter: true,
        };
    }

    if let Some((start, end, label, is_explicit_range)) =
        extract_natural_temporal(&cleaned_query, anchor)
    {
        let hard = is_explicit_range || relative_policy == RelativeTemporalPolicy::HardFilter;
        let constraint = if hard {
            Some(TemporalConstraint::ValidBetween { start, end })
        } else {
            None
        };
        let mode_tag = if hard {
            "hard-filter"
        } else {
            "proximity-anchor"
        };
        let explanation = format!(
            "{mode_tag}:{label}({}..{})",
            start.to_rfc3339(),
            end.to_rfc3339()
        );
        return TemporalPlan {
            constraint,
            anchor_window: Some((start, end)),
            axis: if hard {
                TemporalAxis::ValidTime
            } else {
                TemporalAxis::Bitemporal
            },
            cleaned_query,
            explanation,
            is_hard_filter: hard,
        };
    }

    TemporalPlan {
        constraint: None,
        anchor_window: None,
        axis: TemporalAxis::Bitemporal,
        cleaned_query,
        explanation: String::new(),
        is_hard_filter: false,
    }
}

/// Compute a deterministic temporal-proximity feature in `[0.0, 1.0]` for one
/// document relative to `[window_start, window_end]`.
///
/// Overlapping intervals score `1.0`. Non-overlapping intervals decay smoothly
/// as `1.0 / (1.0 + gap_days / 7.0)`. On `TemporalAxis::ValidTime`, documents
/// with `ValidTime::Unknown` always score `0.0` (never substituting recorded
/// time for valid time).
pub fn temporal_proximity(
    doc: &DocumentTemporal,
    window_start: mneme_core::Timestamp,
    window_end: mneme_core::Timestamp,
    axis: TemporalAxis,
) -> f64 {
    let interval = match axis {
        TemporalAxis::ValidTime => match doc.valid_time {
            mneme_core::ValidTime::Bounded { start, end } => Some((
                start.map_or(i64::MIN, mneme_core::Timestamp::nanos),
                end.map_or(i64::MAX, mneme_core::Timestamp::nanos),
            )),
            mneme_core::ValidTime::Unknown => None,
        },
        TemporalAxis::RecordedTime => Some((doc.recorded_at.nanos(), doc.recorded_at.nanos())),
        TemporalAxis::Bitemporal => match doc.valid_time {
            mneme_core::ValidTime::Bounded { start, end } => Some((
                start.map_or(i64::MIN, mneme_core::Timestamp::nanos),
                end.map_or(i64::MAX, mneme_core::Timestamp::nanos),
            )),
            mneme_core::ValidTime::Unknown => {
                Some((doc.recorded_at.nanos(), doc.recorded_at.nanos()))
            }
        },
    };
    let Some((d_low, d_high)) = interval else {
        return 0.0;
    };
    let w_low = window_start.nanos();
    let w_high = window_end.nanos();
    if d_low <= w_high && d_high >= w_low {
        return 1.0;
    }
    let gap_nanos: u64 = if d_high < w_low {
        w_low.abs_diff(d_high)
    } else {
        d_low.abs_diff(w_high)
    };
    let gap_days = (gap_nanos as f64) / (NANOS_PER_DAY as f64);
    1.0 / (1.0 + gap_days / PROXIMITY_HALF_LIFE_DAYS)
}

fn extract_inline_directives(query: &str) -> (String, Option<TemporalConstraint>) {
    let mut kept_tokens = Vec::new();
    let mut valid_range: Option<(mneme_core::Timestamp, mneme_core::Timestamp)> = None;
    let mut valid_at: Option<mneme_core::Timestamp> = None;
    let mut recorded_range: Option<(mneme_core::Timestamp, mneme_core::Timestamp)> = None;

    for (count, token) in query.split_whitespace().enumerate() {
        if count >= MAX_PLANNER_TOKENS {
            kept_tokens.push(token);
            continue;
        }
        let cleaned = token.trim_matches(|ch: char| matches!(ch, ',' | ';' | '(' | ')' | '"'));
        if let Some(arg) = strip_prefix_ignore_ascii_case(cleaned, "valid_at:")
            && let Some(parsed) = parse_instant_or_day(arg)
        {
            match parsed {
                ParsedDate::Instant(ts) => valid_at = Some(ts),
                ParsedDate::Day(start, end) => valid_range = Some((start, end)),
            }
            continue;
        }
        if let Some(arg) = strip_prefix_ignore_ascii_case(cleaned, "valid_between:")
            && let Some((start, end)) = parse_date_range_arg(arg)
        {
            valid_range = Some((start, end));
            continue;
        }
        if let Some(arg) = strip_prefix_ignore_ascii_case(cleaned, "recorded_between:")
            && let Some((start, end)) = parse_date_range_arg(arg)
        {
            recorded_range = Some((start, end));
            continue;
        }
        kept_tokens.push(token);
    }

    let constraint = combine_directives(valid_at, valid_range, recorded_range);
    let cleaned_query = if constraint.is_some() {
        kept_tokens.join(" ")
    } else {
        query.to_owned()
    };
    (cleaned_query, constraint)
}

fn combine_directives(
    valid_at: Option<mneme_core::Timestamp>,
    valid_range: Option<(mneme_core::Timestamp, mneme_core::Timestamp)>,
    recorded_range: Option<(mneme_core::Timestamp, mneme_core::Timestamp)>,
) -> Option<TemporalConstraint> {
    match (valid_at, valid_range, recorded_range) {
        (Some(at), None, None) => Some(TemporalConstraint::ValidAt { at }),
        (None, Some((start, end)), None) => Some(TemporalConstraint::ValidBetween { start, end }),
        (None, None, Some((start, end))) => {
            Some(TemporalConstraint::RecordedBetween { start, end })
        }
        (Some(at), None, Some(recorded)) => Some(TemporalConstraint::Bitemporal {
            valid: Some((at, at)),
            recorded: Some(recorded),
        }),
        (_, valid, recorded) if valid.is_some() || recorded.is_some() => {
            Some(TemporalConstraint::Bitemporal { valid, recorded })
        }
        _ => None,
    }
}

fn extract_natural_temporal(
    query: &str,
    anchor: mneme_core::Timestamp,
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp, String, bool)> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .take(MAX_PLANNER_TOKENS)
        .map(|tok| {
            tok.trim_matches(|ch: char| matches!(ch, ',' | ';' | '.' | '?' | '!' | '(' | ')' | '"'))
                .to_ascii_lowercase()
        })
        .filter(|tok| !tok.is_empty())
        .collect();

    // 1. Explicit range phrases: "between YYYY-MM-DD and YYYY-MM-DD" / "from ... to ..."
    if let Some((start, end)) = match_explicit_between(&tokens) {
        return Some((start, end, "between".to_owned(), true));
    }

    // 2. Relative offsets: "N days/weeks/months/years/hours ago"
    if let Some(found) = match_numeric_ago(&tokens, anchor) {
        return Some(found);
    }

    // 3. Relative named windows: "last week", "last month", "last year", "yesterday", "today"
    if let Some(found) = match_named_relative(&tokens, anchor) {
        return Some(found);
    }

    // 4. Bare RFC 3339 timestamp or ISO date YYYY-MM-DD
    for tok in &tokens {
        if let Some(parsed) = parse_instant_or_day(tok) {
            let (start, end) = match parsed {
                ParsedDate::Instant(ts) => (ts, ts),
                ParsedDate::Day(s, e) => (s, e),
            };
            return Some((start, end, format!("iso:{tok}"), false));
        }
    }
    None
}

fn match_explicit_between(
    tokens: &[String],
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp)> {
    for idx in 0..tokens.len() {
        let is_between =
            tokens[idx] == "between" && idx + 3 < tokens.len() && tokens[idx + 2] == "and";
        let is_from_to = tokens[idx] == "from" && idx + 3 < tokens.len() && tokens[idx + 2] == "to";
        if (is_between || is_from_to)
            && let (Some(first), Some(second)) = (
                parse_instant_or_day(&tokens[idx + 1]),
                parse_instant_or_day(&tokens[idx + 3]),
            )
        {
            let start = first.start();
            let end = second.end();
            if start <= end {
                return Some((start, end));
            }
        }
    }
    None
}

fn match_numeric_ago(
    tokens: &[String],
    anchor: mneme_core::Timestamp,
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp, String, bool)> {
    for idx in 0..tokens.len().saturating_sub(2) {
        if tokens[idx + 2] != "ago" {
            continue;
        }
        let Ok(amount) = tokens[idx].parse::<i64>() else {
            continue;
        };
        if amount <= 0 {
            continue;
        }
        let unit = tokens[idx + 1].as_str();
        if let Some((start, end)) = resolve_numeric_ago_window(amount, unit, anchor) {
            return Some((start, end, format!("{amount}-{unit}-ago"), false));
        }
    }
    None
}

fn resolve_numeric_ago_window(
    amount: i64,
    unit: &str,
    anchor: mneme_core::Timestamp,
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp)> {
    match unit {
        "day" | "days" => {
            if amount > MAX_RELATIVE_DAYS {
                return None;
            }
            let delta = amount.checked_mul(-NANOS_PER_DAY)?;
            let target = shift_nanos(anchor, delta)?;
            Some(utc_day_bounds(target))
        }
        "week" | "weeks" => {
            let days = amount.checked_mul(7)?;
            centered_days_window(anchor, days, 3)
        }
        "month" | "months" => {
            let days = amount.checked_mul(30)?;
            centered_days_window(anchor, days, 15)
        }
        "year" | "years" => {
            let days = amount.checked_mul(365)?;
            centered_days_window(anchor, days, 182)
        }
        "hour" | "hours" => {
            if amount > MAX_RELATIVE_HOURS {
                return None;
            }
            let delta = amount.checked_mul(-NANOS_PER_HOUR)?;
            let center = shift_nanos(anchor, delta)?;
            let half = NANOS_PER_HOUR / 2;
            Some((shift_nanos(center, -half)?, shift_nanos(center, half)?))
        }
        _ => None,
    }
}

fn centered_days_window(
    anchor: mneme_core::Timestamp,
    days: i64,
    half_days: i64,
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp)> {
    if days > MAX_RELATIVE_DAYS {
        return None;
    }
    let delta = days.checked_mul(-NANOS_PER_DAY)?;
    let center = shift_nanos(anchor, delta)?;
    let half = half_days.checked_mul(NANOS_PER_DAY)?;
    Some((shift_nanos(center, -half)?, shift_nanos(center, half)?))
}

fn match_named_relative(
    tokens: &[String],
    anchor: mneme_core::Timestamp,
) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp, String, bool)> {
    for idx in 0..tokens.len() {
        if tokens[idx] == "yesterday" {
            let target = shift_nanos(anchor, -NANOS_PER_DAY)?;
            let (start, end) = utc_day_bounds(target);
            return Some((start, end, "yesterday".to_owned(), false));
        }
        if tokens[idx] == "today" {
            let (start, end) = utc_day_bounds(anchor);
            return Some((start, end, "today".to_owned(), false));
        }
        if tokens[idx] == "last" && idx + 1 < tokens.len() {
            let days = match tokens[idx + 1].as_str() {
                "week" => Some((7_i64, "last-week")),
                "month" => Some((30_i64, "last-month")),
                "year" => Some((365_i64, "last-year")),
                _ => None,
            };
            if let Some((days, label)) = days {
                let delta = days.checked_mul(-NANOS_PER_DAY)?;
                let start = shift_nanos(anchor, delta)?;
                return Some((start, anchor, label.to_owned(), false));
            }
        }
    }
    None
}

fn shift_nanos(ts: mneme_core::Timestamp, delta: i64) -> Option<mneme_core::Timestamp> {
    ts.nanos()
        .checked_add(delta)
        .map(mneme_core::Timestamp::from_nanos)
}

fn utc_day_bounds(ts: mneme_core::Timestamp) -> (mneme_core::Timestamp, mneme_core::Timestamp) {
    let day_index = ts.nanos().div_euclid(NANOS_PER_DAY);
    let start_nanos = day_index.saturating_mul(NANOS_PER_DAY);
    let end_nanos = start_nanos.saturating_add(NANOS_PER_DAY).saturating_sub(1);
    (
        mneme_core::Timestamp::from_nanos(start_nanos),
        mneme_core::Timestamp::from_nanos(end_nanos),
    )
}

enum ParsedDate {
    Instant(mneme_core::Timestamp),
    Day(mneme_core::Timestamp, mneme_core::Timestamp),
}

impl ParsedDate {
    const fn start(&self) -> mneme_core::Timestamp {
        match *self {
            ParsedDate::Instant(ts) => ts,
            ParsedDate::Day(start, _) => start,
        }
    }

    const fn end(&self) -> mneme_core::Timestamp {
        match *self {
            ParsedDate::Instant(ts) => ts,
            ParsedDate::Day(_, end) => end,
        }
    }
}

fn parse_date_range_arg(arg: &str) -> Option<(mneme_core::Timestamp, mneme_core::Timestamp)> {
    let (left, right) = arg.split_once("..")?;
    let start = parse_instant_or_day(left)?.start();
    let end = parse_instant_or_day(right)?.end();
    if start <= end {
        Some((start, end))
    } else {
        None
    }
}

fn parse_instant_or_day(text: &str) -> Option<ParsedDate> {
    if text.len() == 10 {
        let start_str = format!("{text}T00:00:00Z");
        let end_str = format!("{text}T23:59:59.999999999Z");
        let start = mneme_core::Timestamp::parse(&start_str).ok()?;
        let end = mneme_core::Timestamp::parse(&end_str).ok()?;
        return Some(ParsedDate::Day(start, end));
    }
    mneme_core::Timestamp::parse(text)
        .ok()
        .map(ParsedDate::Instant)
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() {
        return None;
    }
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    fn ts(rfc3339: &str) -> mneme_core::Timestamp {
        mneme_core::Timestamp::parse(rfc3339).expect("valid timestamp")
    }

    fn doc_with_temporal(
        id: &str,
        valid_time: mneme_core::ValidTime,
        recorded_at: mneme_core::Timestamp,
        is_episode: bool,
    ) -> crate::model::IndexedDocument {
        crate::model::IndexedDocument {
            id: id.to_owned(),
            scope: mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "test")
                .expect("test scope"),
            kind: crate::model::ContentKind::Claim,
            text: id.to_owned(),
            normalized: id.to_owned(),
            fields: std::array::from_fn(|_| crate::model::FieldTerms::default()),
            trigrams: std::collections::BTreeMap::new(),
            trigram_norm: 0.0,
            field_path: "test".to_owned(),
            source: None,
            source_revision: None,
            span: None,
            assertion: None,
            episode: None,
            entity: None,
            claim_status: None,
            evidence: Vec::new(),
            ancestry_roots: std::collections::BTreeSet::new(),
            media_locations: Vec::new(),
            temporal: super::DocumentTemporal {
                valid_time,
                recorded_at,
                recorded_order: 1,
                is_episode,
            },
        }
    }

    #[test]
    fn centered_interval_tree_answers_point_and_range_queries_in_sublinear_node_visits() {
        let base = ts("2020-01-01T00:00:00Z").nanos();
        let day = super::NANOS_PER_DAY;
        let mut docs = Vec::with_capacity(2048);
        for i in 0_i64..2048_i64 {
            let start = mneme_core::Timestamp::from_nanos(base + i * 2 * day);
            let end = mneme_core::Timestamp::from_nanos(base + i * 2 * day + day);
            let valid = mneme_core::ValidTime::between(start, end).expect("valid");
            docs.push(doc_with_temporal(
                &format!("d{i}"),
                valid,
                start,
                i % 5 == 0,
            ));
        }
        let index = super::BitemporalIndex::build(&docs);
        assert_eq!(index.valid_bounded_count(), 2048);

        // Point query hits exactly one interval and visits O(log N) <= 16 nodes.
        let target = mneme_core::Timestamp::from_nanos(base + 1000 * 2 * day + day / 2);
        let point = index.valid_at(target);
        assert_eq!(point.doc_indices, vec![1000]);
        assert!(
            point.nodes_visited <= 16,
            "expected O(log N) visits, got {}",
            point.nodes_visited
        );

        // Range query hits exactly 4 intervals [500..=503] in O(log N + k).
        let range_start = mneme_core::Timestamp::from_nanos(base + 500 * 2 * day);
        let range_end = mneme_core::Timestamp::from_nanos(base + 503 * 2 * day + day / 2);
        let range = index.valid_between(range_start, range_end);
        assert_eq!(range.doc_indices, vec![500, 501, 502, 503]);
        assert!(
            range.nodes_visited <= 18,
            "expected O(log N) visits, got {}",
            range.nodes_visited
        );

        // Recorded-time range query hits exact slice in O(log N + k).
        let rec = index.recorded_between(range_start, range_end);
        assert_eq!(rec.doc_indices, vec![500, 501, 502, 503]);
    }

    #[test]
    fn planner_resolves_relative_offsets_iso_dates_and_explicit_directives() {
        let anchor = ts("2025-07-01T12:00:00Z");

        let rel = super::plan_temporal_query(
            "outage report 167 days ago",
            anchor,
            None,
            super::RelativeTemporalPolicy::SoftProximity,
        );
        assert!(rel.is_active());
        assert!(!rel.is_hard_filter);
        let (start, end) = rel.anchor_window.expect("anchor window");
        assert_eq!(start, ts("2025-01-15T00:00:00Z"));
        assert_eq!(end, ts("2025-01-15T23:59:59.999999999Z"));

        let last_week = super::plan_temporal_query(
            "deployments last week",
            anchor,
            None,
            super::RelativeTemporalPolicy::SoftProximity,
        );
        let (lw_start, lw_end) = last_week.anchor_window.expect("last week");
        assert_eq!(lw_start, ts("2025-06-24T12:00:00Z"));
        assert_eq!(lw_end, anchor);

        let directive = super::plan_temporal_query(
            "valid_between:2024-03-01..2024-03-31 sqlite migration",
            anchor,
            None,
            super::RelativeTemporalPolicy::SoftProximity,
        );
        assert!(directive.is_hard_filter);
        assert_eq!(directive.cleaned_query, "sqlite migration");
        assert_eq!(
            directive.constraint,
            Some(super::TemporalConstraint::ValidBetween {
                start: ts("2024-03-01T00:00:00Z"),
                end: ts("2024-03-31T23:59:59.999999999Z"),
            })
        );
    }

    #[test]
    fn temporal_proximity_never_substitutes_recorded_time_for_valid_time() {
        let target = ts("2025-01-15T12:00:00Z");
        let unknown_valid = super::DocumentTemporal::recorded_only(target, 1);
        assert_eq!(
            super::temporal_proximity(
                &unknown_valid,
                target,
                target,
                super::TemporalAxis::ValidTime
            ),
            0.0
        );
        assert_eq!(
            super::temporal_proximity(
                &unknown_valid,
                target,
                target,
                super::TemporalAxis::RecordedTime
            ),
            1.0
        );
    }

    #[test]
    fn out_of_range_relative_offsets_are_rejected_without_saturation() {
        let anchor = ts("2025-07-01T12:00:00Z");
        for query in [
            "outage 120000 days ago",
            "event 20000 weeks ago",
            "history 500 years ago",
            "ancient 5000000 hours ago",
        ] {
            let plan = super::plan_temporal_query(
                query,
                anchor,
                None,
                super::RelativeTemporalPolicy::SoftProximity,
            );
            assert!(
                !plan.is_active(),
                "out-of-range offset {query:?} must not saturate into an active window: {plan:?}"
            );
        }
    }
}

//! `#68` PageIndex vectorless hierarchical tree-navigation recall.
//!
//! Parses Markdown and AsciiDoc documents into a deterministic [`OutlineTree`]
//! with section IDs, titles, depths, exact UTF-8 byte spans, and bounded
//! integer token summaries, then executes bounded beam-search hierarchical
//! navigation ([`navigate_outline_tree`]) with exact path provenance
//! (`root -> section -> subsection`) and pure fixed-point `u128` scoring
//! (zero floats, zero embeddings, zero recursion).

use std::collections::{BTreeMap, BTreeSet};

use crate::lookup::lexical_terms;

/// Fixed-point denominator representing `1.000000` (`1_000_000` ppm).
pub const TREENAV_SCORE_SCALE: u128 = 1_000_000;
/// Default beam width retained at each tree level during navigation.
pub const DEFAULT_BEAM_WIDTH: u32 = 4;
/// Hard ceiling on beam width per level.
pub const HARD_MAX_BEAM_WIDTH: u32 = 64;
/// Default maximum tree depth explored during navigation.
pub const DEFAULT_MAX_DEPTH: u32 = 8;
/// Hard ceiling on navigable tree depth.
pub const HARD_MAX_DEPTH: u32 = 32;
/// Default maximum nodes visited per navigation call.
pub const DEFAULT_MAX_NODES_VISITED: u64 = 256;
/// Hard ceiling on nodes visited per navigation call.
pub const HARD_MAX_NODES_VISITED: u64 = 16_384;
/// Default maximum ranked hits returned.
pub const DEFAULT_MAX_RESULTS: u32 = 8;
/// Hard ceiling on ranked hits returned.
pub const HARD_MAX_RESULTS: u32 = 128;
/// Default maximum distinct top terms retained per node summary.
pub const DEFAULT_SUMMARY_TERM_LIMIT: u32 = 32;
/// Maximum heading depth recognized in Markdown / AsciiDoc (`#`..`######`).
pub const MAX_HEADING_DEPTH: u32 = 6;
/// Hard ceiling on total sections parsed from one document.
pub const HARD_MAX_OUTLINE_SECTIONS: u32 = 4_096;

const ROUTE_SUBTREE_WEIGHT_PPM: u128 = 450_000;
const ROUTE_ANCESTOR_WEIGHT_PPM: u128 = 250_000;
const ROUTE_TITLE_WEIGHT_PPM: u128 = 200_000;
const ROUTE_BODY_WEIGHT_PPM: u128 = 100_000;

const HIT_PATH_COVERAGE_WEIGHT_PPM: u128 = 450_000;
const HIT_TITLE_WEIGHT_PPM: u128 = 300_000;
const HIT_BODY_WEIGHT_PPM: u128 = 250_000;

const MIN_SETEXT_UNDERLINE_LEN: usize = 3;
const MIN_ASCIIDOC_DELIM_LEN: usize = 4;
const MIN_FENCE_LEN: usize = 3;
const DEFAULT_MIN_SCORE_PPM: u128 = 1;

/// Failure returned by outline parsing or bounded tree navigation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TreeNavError {
    #[error("invalid tree navigation configuration: {0}")]
    InvalidConfig(String),
    #[error("outline tree exceeds maximum section bound ({max_sections})")]
    SectionLimitExceeded { max_sections: u32 },
    #[error("outline tree is empty or has no root node")]
    EmptyTree,
}

/// Source markup grammar used to parse an [`OutlineTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OutlineFormat {
    /// Automatically detect AsciiDoc (`= ` / `== `) vs Markdown (`# ` / Setext).
    #[default]
    Auto,
    /// Markdown ATX (`#`) and Setext (`===` / `---`) headings.
    Markdown,
    /// AsciiDoc ATX (`=`..`======`) headings.
    AsciiDoc,
}

/// Exact UTF-8 half-open byte span `[start, end)` inside the source document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSpan {
    pub start: u64,
    pub end: u64,
}

impl ByteSpan {
    /// Construct a half-open byte span `[start, end)`.
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    /// Length in bytes (`end - start`, saturating at zero).
    pub const fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Whether the byte span covers zero bytes.
    pub const fn is_empty(self) -> bool {
        self.end <= self.start
    }
}

/// One deterministic lexical term and its exact integer frequency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermFrequency {
    pub term: String,
    pub count: u32,
}

/// Bounded integer token summary for a section or subtree.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TokenSummary {
    pub total_tokens: u64,
    pub unique_terms: u32,
    pub top_terms: Vec<TermFrequency>,
}

/// One node in an [`OutlineTree`], stored in an arena indexed by `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineNode {
    pub id: u32,
    pub section_id: String,
    pub title: String,
    pub depth: u32,
    /// Full byte span covering this section and all nested subsections.
    pub byte_span: ByteSpan,
    /// Direct byte span covering this heading and its immediate body before the first child.
    pub body_span: ByteSpan,
    pub parent: Option<u32>,
    pub children: Vec<u32>,
    pub title_terms: Vec<String>,
    pub own_summary: TokenSummary,
    pub subtree_summary: TokenSummary,
}

/// Deterministic hierarchical document outline parsed from Markdown or AsciiDoc.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineTree {
    pub format: OutlineFormat,
    pub source_bytes: u64,
    nodes: Vec<OutlineNode>,
}

impl OutlineTree {
    /// Parse `source` into a deterministic [`OutlineTree`].
    pub fn parse(
        document_title: impl Into<String>,
        source: &str,
        format: OutlineFormat,
    ) -> Result<Self, TreeNavError> {
        let resolved_format = match format {
            OutlineFormat::Auto => detect_format(source),
            explicit => explicit,
        };
        let headings = match resolved_format {
            OutlineFormat::AsciiDoc => scan_asciidoc_headings(source),
            OutlineFormat::Markdown | OutlineFormat::Auto => scan_markdown_headings(source),
        };
        if headings.len() as u128 >= u128::from(HARD_MAX_OUTLINE_SECTIONS) {
            return Err(TreeNavError::SectionLimitExceeded {
                max_sections: HARD_MAX_OUTLINE_SECTIONS,
            });
        }
        Ok(build_outline_tree(
            document_title.into(),
            source,
            resolved_format,
            &headings,
        ))
    }

    /// Parse Markdown text into an [`OutlineTree`].
    pub fn parse_markdown(
        document_title: impl Into<String>,
        source: &str,
    ) -> Result<Self, TreeNavError> {
        Self::parse(document_title, source, OutlineFormat::Markdown)
    }

    /// Parse AsciiDoc text into an [`OutlineTree`].
    pub fn parse_asciidoc(
        document_title: impl Into<String>,
        source: &str,
    ) -> Result<Self, TreeNavError> {
        Self::parse(document_title, source, OutlineFormat::AsciiDoc)
    }

    /// Borrow all arena nodes in deterministic pre-order (`nodes[0]` is root).
    pub fn nodes(&self) -> &[OutlineNode] {
        &self.nodes
    }

    /// Look up one node by arena `id`.
    pub fn node(&self, id: u32) -> Option<&OutlineNode> {
        self.nodes.get(bound_u32_to_usize(id))
    }

    /// Total number of nodes (including root).
    pub fn node_count(&self) -> u32 {
        saturating_usize_to_u32(self.nodes.len())
    }

    /// Compute the exact root-to-node provenance path for `node_id`.
    pub fn path_to(&self, node_id: u32) -> Vec<PathStep> {
        let mut reversed = Vec::new();
        let mut cursor = Some(node_id);
        let mut guard = 0_u32;
        while let Some(current_id) = cursor {
            if guard > HARD_MAX_OUTLINE_SECTIONS {
                break;
            }
            guard = guard.saturating_add(1);
            let Some(node) = self.node(current_id) else {
                break;
            };
            reversed.push(PathStep {
                node_id: node.id,
                section_id: node.section_id.clone(),
                title: node.title.clone(),
                depth: node.depth,
            });
            cursor = node.parent;
        }
        reversed.reverse();
        reversed
    }
}

/// One step along the exact root-to-section provenance path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathStep {
    pub node_id: u32,
    pub section_id: String,
    pub title: String,
    pub depth: u32,
}

/// Finite operational bounds for bounded beam-search tree navigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeNavConfig {
    /// Maximum frontier nodes kept at each depth level (`1..=64`).
    pub beam_width: u32,
    /// Maximum tree depth expanded (`1..=32`).
    pub max_depth: u32,
    /// Hard upper bound on total tree nodes visited (`1..=16_384`).
    pub max_nodes_visited: u64,
    /// Maximum ranked section hits returned (`1..=128`).
    pub max_results: u32,
    /// Minimum fixed-point hit score in `0..=1_000_000` ppm required to surface.
    pub min_score_ppm: u128,
}

impl Default for TreeNavConfig {
    fn default() -> Self {
        Self {
            beam_width: DEFAULT_BEAM_WIDTH,
            max_depth: DEFAULT_MAX_DEPTH,
            max_nodes_visited: DEFAULT_MAX_NODES_VISITED,
            max_results: DEFAULT_MAX_RESULTS,
            min_score_ppm: DEFAULT_MIN_SCORE_PPM,
        }
    }
}

impl TreeNavConfig {
    /// Validate all finite bounds fail-closed.
    pub fn validate(&self) -> Result<(), TreeNavError> {
        if self.beam_width == 0 || self.beam_width > HARD_MAX_BEAM_WIDTH {
            return Err(TreeNavError::InvalidConfig(format!(
                "beam_width {} must be in 1..={HARD_MAX_BEAM_WIDTH}",
                self.beam_width
            )));
        }
        if self.max_depth == 0 || self.max_depth > HARD_MAX_DEPTH {
            return Err(TreeNavError::InvalidConfig(format!(
                "max_depth {} must be in 1..={HARD_MAX_DEPTH}",
                self.max_depth
            )));
        }
        if self.max_nodes_visited == 0 || self.max_nodes_visited > HARD_MAX_NODES_VISITED {
            return Err(TreeNavError::InvalidConfig(format!(
                "max_nodes_visited {} must be in 1..={HARD_MAX_NODES_VISITED}",
                self.max_nodes_visited
            )));
        }
        if self.max_results == 0 || self.max_results > HARD_MAX_RESULTS {
            return Err(TreeNavError::InvalidConfig(format!(
                "max_results {} must be in 1..={HARD_MAX_RESULTS}",
                self.max_results
            )));
        }
        if self.min_score_ppm > TREENAV_SCORE_SCALE {
            return Err(TreeNavError::InvalidConfig(
                "min_score_ppm must be in 0..=1_000_000".to_owned(),
            ));
        }
        Ok(())
    }
}

/// One ranked section returned by [`navigate_outline_tree`] with exact path provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeNavHit {
    pub node_id: u32,
    pub section_id: String,
    pub title: String,
    pub depth: u32,
    pub byte_span: ByteSpan,
    pub body_span: ByteSpan,
    /// Exact provenance chain from root (`depth = 0`) to this section.
    pub path: Vec<PathStep>,
    /// Human-readable provenance path (`root -> Section -> Subsection`).
    pub path_label: String,
    /// Final exact fixed-point relevance score (`0..=1_000_000` ppm).
    pub score_ppm: u128,
    /// Direct title match fraction (`0..=1_000_000` ppm).
    pub title_match_ppm: u128,
    /// Direct body/summary match fraction (`0..=1_000_000` ppm).
    pub body_match_ppm: u128,
    /// Ancestor-path + section combined query coverage (`0..=1_000_000` ppm).
    pub ancestor_context_ppm: u128,
    /// Distinct query terms matched along the section and its ancestor chain.
    pub matched_terms: Vec<String>,
}

/// Output of bounded beam-search hierarchical tree navigation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeNavResult {
    pub hits: Vec<TreeNavHit>,
    pub nodes_visited: u64,
    pub max_depth_reached: u32,
    pub budget_exhausted: bool,
    pub query_terms: Vec<String>,
}

/// Execute bounded beam-search hierarchical navigation over `tree` for `query`.
///
/// Traverses top-down from root (`depth = 0`) maintaining at most
/// `config.beam_width` frontier branches per level, bounded by
/// `config.max_depth` and `config.max_nodes_visited`, returning exact path
/// provenance (`root -> section -> subsection`) and deterministic fixed-point
/// scores (`0..=1_000_000` ppm).
pub fn navigate_outline_tree(
    tree: &OutlineTree,
    query: &str,
    config: TreeNavConfig,
) -> Result<TreeNavResult, TreeNavError> {
    config.validate()?;
    let Some(root) = tree.node(0) else {
        return Err(TreeNavError::EmptyTree);
    };

    let query_term_set: BTreeSet<String> = lexical_terms(query).into_iter().collect();
    let query_terms: Vec<String> = query_term_set.iter().cloned().collect();
    if query_terms.is_empty() {
        return Ok(TreeNavResult {
            hits: Vec::new(),
            nodes_visited: 1,
            max_depth_reached: 0,
            budget_exhausted: false,
            query_terms,
        });
    }

    let mut nodes_visited = 1_u64;
    let mut max_depth_reached = 0_u32;
    let mut budget_exhausted = false;
    let mut collected_hits: Vec<TreeNavHit> = Vec::new();

    let root_matched = matched_terms_in_node(root, &query_term_set);
    if !root_matched.is_empty() && root.children.is_empty() {
        let hit = build_hit(tree, root, &query_term_set, &root_matched);
        if hit.score_ppm >= config.min_score_ppm {
            collected_hits.push(hit);
        }
    }

    let mut frontier: Vec<FrontierState> = vec![FrontierState {
        node_id: root.id,
        ancestor_matched: root_matched,
    }];

    for _level in 0..config.max_depth {
        if frontier.is_empty() {
            break;
        }
        let mut next_candidates: Vec<ScoredExpansion> = Vec::new();
        for state in &frontier {
            let Some(parent) = tree.node(state.node_id) else {
                continue;
            };
            for &child_id in &parent.children {
                if nodes_visited >= config.max_nodes_visited {
                    budget_exhausted = true;
                    break;
                }
                let Some(child) = tree.node(child_id) else {
                    continue;
                };
                nodes_visited = nodes_visited.saturating_add(1);
                max_depth_reached = max_depth_reached.max(child.depth);

                let own_matched = matched_terms_in_node(child, &query_term_set);
                let mut path_matched = state.ancestor_matched.clone();
                path_matched.extend(own_matched.iter().cloned());

                let route_score_ppm =
                    compute_route_score_ppm(child, &query_term_set, &path_matched);
                let hit = build_hit(tree, child, &query_term_set, &path_matched);
                if hit.score_ppm >= config.min_score_ppm && !own_matched.is_empty() {
                    collected_hits.push(hit);
                }

                if route_score_ppm > 0 || !child.children.is_empty() {
                    next_candidates.push(ScoredExpansion {
                        node_id: child.id,
                        section_id: child.section_id.clone(),
                        route_score_ppm,
                        path_matched,
                    });
                }
            }
            if budget_exhausted {
                break;
            }
        }

        if budget_exhausted || next_candidates.is_empty() {
            break;
        }

        next_candidates.sort_by(|left, right| {
            right
                .route_score_ppm
                .cmp(&left.route_score_ppm)
                .then_with(|| left.section_id.cmp(&right.section_id))
        });

        let beam_cap = bound_u32_to_usize(config.beam_width);
        frontier = next_candidates
            .into_iter()
            .take(beam_cap)
            .filter(|cand| cand.route_score_ppm > 0)
            .map(|cand| FrontierState {
                node_id: cand.node_id,
                ancestor_matched: cand.path_matched,
            })
            .collect();
    }

    // Also include root as a fallback hit if no deeper section matched directly.
    if collected_hits.is_empty() {
        let root_hit_matched = matched_terms_in_node(root, &query_term_set);
        if !root_hit_matched.is_empty() {
            let hit = build_hit(tree, root, &query_term_set, &root_hit_matched);
            if hit.score_ppm >= config.min_score_ppm {
                collected_hits.push(hit);
            }
        }
    }

    collected_hits.sort_by(|left, right| {
        right
            .score_ppm
            .cmp(&left.score_ppm)
            .then_with(|| right.ancestor_context_ppm.cmp(&left.ancestor_context_ppm))
            .then_with(|| right.title_match_ppm.cmp(&left.title_match_ppm))
            .then_with(|| right.depth.cmp(&left.depth))
            .then_with(|| left.section_id.cmp(&right.section_id))
    });
    collected_hits.truncate(bound_u32_to_usize(config.max_results));

    Ok(TreeNavResult {
        hits: collected_hits,
        nodes_visited,
        max_depth_reached,
        budget_exhausted,
        query_terms,
    })
}

struct FrontierState {
    node_id: u32,
    ancestor_matched: BTreeSet<String>,
}

struct ScoredExpansion {
    node_id: u32,
    section_id: String,
    route_score_ppm: u128,
    path_matched: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct RawHeading {
    depth: u32,
    title: String,
    start_byte: usize,
}

fn detect_format(source: &str) -> OutlineFormat {
    let md = scan_markdown_headings(source);
    let adoc = scan_asciidoc_headings(source);
    match (md.first(), adoc.first()) {
        (None, Some(_)) => OutlineFormat::AsciiDoc,
        (Some(m), Some(a)) if a.start_byte < m.start_byte => OutlineFormat::AsciiDoc,
        _ => OutlineFormat::Markdown,
    }
}

fn scan_markdown_headings(source: &str) -> Vec<RawHeading> {
    let mut headings = Vec::new();
    let mut in_fence: Option<(u8, usize)> = None;
    let mut prev_line: Option<(usize, &str)> = None;
    let mut offset = 0_usize;

    for raw_line in source.split_inclusive('\n') {
        let line_start = offset;
        offset = offset.saturating_add(raw_line.len());
        let line = raw_line.trim_end_matches(['\r', '\n']);

        if let Some((fence_ch, fence_len)) = in_fence {
            if is_closing_markdown_fence(line, fence_ch, fence_len) {
                in_fence = None;
            }
            prev_line = None;
            continue;
        }
        if let Some(fence) = opening_markdown_fence(line) {
            in_fence = Some(fence);
            prev_line = None;
            continue;
        }

        if let Some((depth, title)) = parse_markdown_atx_heading(line) {
            headings.push(RawHeading {
                depth,
                title,
                start_byte: line_start,
            });
            prev_line = None;
            continue;
        }

        if let Some((prev_start, prev_text)) = prev_line
            && let Some(depth) = parse_markdown_setext_underline(line)
        {
            headings.push(RawHeading {
                depth,
                title: prev_text.trim().to_owned(),
                start_byte: prev_start,
            });
            prev_line = None;
            continue;
        }

        if line.trim().is_empty() {
            prev_line = None;
        } else {
            prev_line = Some((line_start, line));
        }
    }

    headings
}

fn opening_markdown_fence(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start();
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count >= MIN_FENCE_LEN {
        Some((first, count))
    } else {
        None
    }
}

fn is_closing_markdown_fence(line: &str, fence_ch: u8, min_len: usize) -> bool {
    let trimmed = line.trim();
    trimmed.len() >= min_len && trimmed.bytes().all(|b| b == fence_ch)
}

fn parse_markdown_atx_heading(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > bound_u32_to_usize(MAX_HEADING_DEPTH) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        return None;
    }
    Some((saturating_usize_to_u32(hashes), title.to_owned()))
}

fn parse_markdown_setext_underline(line: &str) -> Option<u32> {
    let trimmed = line.trim();
    if trimmed.len() < MIN_SETEXT_UNDERLINE_LEN {
        return None;
    }
    if trimmed.bytes().all(|b| b == b'=') {
        Some(1)
    } else if trimmed.bytes().all(|b| b == b'-') {
        Some(2)
    } else {
        None
    }
}

fn scan_asciidoc_headings(source: &str) -> Vec<RawHeading> {
    let mut headings = Vec::new();
    let mut active_delim: Option<(u8, usize)> = None;
    let mut offset = 0_usize;

    for raw_line in source.split_inclusive('\n') {
        let line_start = offset;
        offset = offset.saturating_add(raw_line.len());
        let line = raw_line.trim_end_matches(['\r', '\n']);

        if let Some(delim) = asciidoc_delimiter(line) {
            if active_delim == Some(delim) {
                active_delim = None;
            } else if active_delim.is_none() {
                active_delim = Some(delim);
            }
            continue;
        }
        if active_delim.is_some() {
            continue;
        }

        if let Some((depth, title)) = parse_asciidoc_heading(line) {
            headings.push(RawHeading {
                depth,
                title,
                start_byte: line_start,
            });
        }
    }

    headings
}

fn asciidoc_delimiter(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim();
    if trimmed.len() < MIN_ASCIIDOC_DELIM_LEN {
        return None;
    }
    let first = *trimmed.as_bytes().first()?;
    if !matches!(first, b'-' | b'.' | b'=' | b'+' | b'*') {
        return None;
    }
    if trimmed.bytes().all(|b| b == first) {
        Some((first, trimmed.len()))
    } else {
        None
    }
}

fn parse_asciidoc_heading(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim_start();
    let equals = trimmed.bytes().take_while(|&b| b == b'=').count();
    if equals == 0 || equals > bound_u32_to_usize(MAX_HEADING_DEPTH) {
        return None;
    }
    let rest = &trimmed[equals..];
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('=').trim();
    if title.is_empty() {
        return None;
    }
    Some((saturating_usize_to_u32(equals), title.to_owned()))
}

fn build_outline_tree(
    document_title: String,
    source: &str,
    format: OutlineFormat,
    headings: &[RawHeading],
) -> OutlineTree {
    let total_bytes = source.len() as u64;
    let root_title = if document_title.trim().is_empty() {
        "root".to_owned()
    } else {
        document_title
    };

    let root_body_end = headings
        .first()
        .map_or(source.len(), |first| first.start_byte);

    let mut nodes: Vec<OutlineNode> = Vec::with_capacity(headings.len().saturating_add(1));
    nodes.push(OutlineNode {
        id: 0,
        section_id: "root".to_owned(),
        title: root_title.clone(),
        depth: 0,
        byte_span: ByteSpan::new(0, total_bytes),
        body_span: ByteSpan::new(0, root_body_end as u64),
        parent: None,
        children: Vec::new(),
        title_terms: unique_lexical_terms(&root_title),
        own_summary: TokenSummary::default(),
        subtree_summary: TokenSummary::default(),
    });

    // Stack of open ancestor arena IDs.
    let mut stack: Vec<u32> = vec![0];
    let mut child_ordinals: BTreeMap<u32, u32> = BTreeMap::new();

    for (idx, heading) in headings.iter().enumerate() {
        let next_start = headings
            .get(idx.saturating_add(1))
            .map_or(source.len(), |next| next.start_byte);

        while let Some(&top_id) = stack.last() {
            let top_depth = nodes[bound_u32_to_usize(top_id)].depth;
            if top_depth >= heading.depth {
                nodes[bound_u32_to_usize(top_id)].byte_span.end = heading.start_byte as u64;
                stack.pop();
            } else {
                break;
            }
        }

        let parent_id = stack.last().copied().unwrap_or(0);
        let ordinal = child_ordinals
            .entry(parent_id)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        let section_id = if parent_id == 0 {
            format!("sec-{ordinal}")
        } else {
            let parent_sec = &nodes[bound_u32_to_usize(parent_id)].section_id;
            format!("{parent_sec}-{ordinal}")
        };

        let node_id = saturating_usize_to_u32(nodes.len());
        nodes.push(OutlineNode {
            id: node_id,
            section_id,
            title: heading.title.clone(),
            depth: heading.depth,
            byte_span: ByteSpan::new(heading.start_byte as u64, total_bytes),
            body_span: ByteSpan::new(heading.start_byte as u64, next_start as u64),
            parent: Some(parent_id),
            children: Vec::new(),
            title_terms: unique_lexical_terms(&heading.title),
            own_summary: TokenSummary::default(),
            subtree_summary: TokenSummary::default(),
        });
        nodes[bound_u32_to_usize(parent_id)].children.push(node_id);
        stack.push(node_id);
    }

    // Close remaining open sections at EOF.
    for open_id in stack {
        nodes[bound_u32_to_usize(open_id)].byte_span.end = total_bytes;
    }

    // Populate exact per-node token summaries and aggregate bottom-up subtree summaries.
    let mut own_counts: Vec<BTreeMap<String, u32>> = Vec::with_capacity(nodes.len());
    for node in &mut nodes {
        let start = clamp_u64_to_usize(node.body_span.start, source.len());
        let end = clamp_u64_to_usize(node.body_span.end, source.len());
        let body_slice = source.get(start..end).unwrap_or("");
        let mut freq = BTreeMap::new();
        let mut total_tokens = 0_u64;
        for term in lexical_terms(&node.title)
            .into_iter()
            .chain(lexical_terms(body_slice))
        {
            total_tokens = total_tokens.saturating_add(1);
            freq.entry(term)
                .and_modify(|count: &mut u32| *count = count.saturating_add(1))
                .or_insert(1);
        }
        node.own_summary = build_token_summary(&freq, total_tokens);
        own_counts.push(freq);
    }

    let mut subtree_counts = own_counts;
    let mut subtree_totals: Vec<u64> = nodes
        .iter()
        .map(|node| node.own_summary.total_tokens)
        .collect();

    // Reverse pre-order guarantees every child is processed before its parent.
    for idx in (0..nodes.len()).rev() {
        let children = nodes[idx].children.clone();
        for child_id in children {
            let child_idx = bound_u32_to_usize(child_id);
            subtree_totals[idx] = subtree_totals[idx].saturating_add(subtree_totals[child_idx]);
            let child_map = subtree_counts[child_idx].clone();
            for (term, count) in child_map {
                subtree_counts[idx]
                    .entry(term)
                    .and_modify(|existing| *existing = existing.saturating_add(count))
                    .or_insert(count);
            }
        }
        nodes[idx].subtree_summary = build_token_summary(&subtree_counts[idx], subtree_totals[idx]);
    }

    OutlineTree {
        format,
        source_bytes: total_bytes,
        nodes,
    }
}

fn build_token_summary(freq: &BTreeMap<String, u32>, total_tokens: u64) -> TokenSummary {
    let mut entries: Vec<TermFrequency> = freq
        .iter()
        .map(|(term, &count)| TermFrequency {
            term: term.clone(),
            count,
        })
        .collect();
    entries.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.term.cmp(&right.term))
    });
    entries.truncate(bound_u32_to_usize(DEFAULT_SUMMARY_TERM_LIMIT));
    TokenSummary {
        total_tokens,
        unique_terms: saturating_usize_to_u32(freq.len()),
        top_terms: entries,
    }
}

fn unique_lexical_terms(text: &str) -> Vec<String> {
    let set: BTreeSet<String> = lexical_terms(text).into_iter().collect();
    set.into_iter().collect()
}

fn matched_terms_in_node(node: &OutlineNode, query_terms: &BTreeSet<String>) -> BTreeSet<String> {
    let mut matched = BTreeSet::new();
    for term in &node.title_terms {
        if query_terms.contains(term) {
            matched.insert(term.clone());
        }
    }
    for entry in &node.own_summary.top_terms {
        if query_terms.contains(&entry.term) {
            matched.insert(entry.term.clone());
        }
    }
    matched
}

fn matched_terms_in_summary(summary: &TokenSummary, query_terms: &BTreeSet<String>) -> u128 {
    summary
        .top_terms
        .iter()
        .filter(|entry| query_terms.contains(&entry.term))
        .count() as u128
}

fn matched_terms_in_title(node: &OutlineNode, query_terms: &BTreeSet<String>) -> u128 {
    node.title_terms
        .iter()
        .filter(|term| query_terms.contains(*term))
        .count() as u128
}

fn compute_route_score_ppm(
    node: &OutlineNode,
    query_terms: &BTreeSet<String>,
    path_matched: &BTreeSet<String>,
) -> u128 {
    let q_len = query_terms.len() as u128;
    if q_len == 0 {
        return 0;
    }
    let subtree_ppm = scaled_ratio_ppm(
        matched_terms_in_summary(&node.subtree_summary, query_terms),
        q_len,
    );
    let ancestor_ppm = scaled_ratio_ppm(path_matched.len() as u128, q_len);
    let title_ppm = scaled_ratio_ppm(matched_terms_in_title(node, query_terms), q_len);
    let body_ppm = scaled_ratio_ppm(
        matched_terms_in_summary(&node.own_summary, query_terms),
        q_len,
    );

    let weighted = subtree_ppm
        .saturating_mul(ROUTE_SUBTREE_WEIGHT_PPM)
        .saturating_add(ancestor_ppm.saturating_mul(ROUTE_ANCESTOR_WEIGHT_PPM))
        .saturating_add(title_ppm.saturating_mul(ROUTE_TITLE_WEIGHT_PPM))
        .saturating_add(body_ppm.saturating_mul(ROUTE_BODY_WEIGHT_PPM));
    (weighted / TREENAV_SCORE_SCALE).min(TREENAV_SCORE_SCALE)
}

fn build_hit(
    tree: &OutlineTree,
    node: &OutlineNode,
    query_terms: &BTreeSet<String>,
    path_matched: &BTreeSet<String>,
) -> TreeNavHit {
    let q_len = query_terms.len() as u128;
    let title_match_ppm = scaled_ratio_ppm(matched_terms_in_title(node, query_terms), q_len);
    let body_match_ppm = scaled_ratio_ppm(
        matched_terms_in_summary(&node.own_summary, query_terms),
        q_len,
    );
    let ancestor_context_ppm = scaled_ratio_ppm(path_matched.len() as u128, q_len);

    let weighted = ancestor_context_ppm
        .saturating_mul(HIT_PATH_COVERAGE_WEIGHT_PPM)
        .saturating_add(title_match_ppm.saturating_mul(HIT_TITLE_WEIGHT_PPM))
        .saturating_add(body_match_ppm.saturating_mul(HIT_BODY_WEIGHT_PPM));
    let score_ppm = (weighted / TREENAV_SCORE_SCALE).min(TREENAV_SCORE_SCALE);

    let path = tree.path_to(node.id);
    let path_label = format_path_label(&path);

    TreeNavHit {
        node_id: node.id,
        section_id: node.section_id.clone(),
        title: node.title.clone(),
        depth: node.depth,
        byte_span: node.byte_span,
        body_span: node.body_span,
        path,
        path_label,
        score_ppm,
        title_match_ppm,
        body_match_ppm,
        ancestor_context_ppm,
        matched_terms: path_matched.iter().cloned().collect(),
    }
}

fn format_path_label(path: &[PathStep]) -> String {
    let mut out = String::new();
    for (idx, step) in path.iter().enumerate() {
        if idx > 0 {
            out.push_str(" -> ");
        }
        out.push_str(&step.title);
    }
    out
}

fn scaled_ratio_ppm(numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    numerator
        .saturating_mul(TREENAV_SCORE_SCALE)
        .checked_div(denominator)
        .unwrap_or(0)
        .min(TREENAV_SCORE_SCALE)
}

fn bound_u32_to_usize(value: u32) -> usize {
    if u128::from(value) >= usize::MAX as u128 {
        usize::MAX
    } else {
        value as usize
    }
}

fn clamp_u64_to_usize(value: u64, ceiling: usize) -> usize {
    if u128::from(value) >= ceiling as u128 {
        ceiling
    } else {
        value as usize
    }
}

fn saturating_usize_to_u32(value: usize) -> u32 {
    if value as u128 >= u128::from(u32::MAX) {
        u32::MAX
    } else {
        value as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MARKDOWN: &str = "\
# Distributed Storage
Architecture overview for durable replication and erasure recovery.

## Replication
Follower log shipping and Raft consensus quorum rules.

### Retry Policy
Exponential backoff with jitter capped at thirty seconds for transient failures.

```markdown
# Fake Heading Inside Fence
## Not A Real Section
```

## Compaction
Background SSTable compaction and tombstone cleanup.

# UI Client
Desktop rendering and interactive button handlers.

## Retry Policy
Transient failures use exponential backoff with jitter and toast notifications.
";

    const SAMPLE_ASCIIDOC: &str = "\
= System Runbook
Operational guide for cluster deployments.

== Database Failover
Primary promotion and WAL fencing procedures.

----
== Literal Block Not A Heading
----

=== Checkpoint Recovery
Verify manifest checksum and replay committed segments.

== Monitoring
Prometheus scrape intervals and alert thresholds.
";

    fn flat_lexical_score_ppm(section_text: &str, query: &str) -> u128 {
        let q: BTreeSet<String> = lexical_terms(query).into_iter().collect();
        let doc: BTreeSet<String> = lexical_terms(section_text).into_iter().collect();
        let matched = q.intersection(&doc).count() as u128;
        scaled_ratio_ppm(matched, q.len() as u128)
    }

    #[test]
    fn markdown_outline_parses_hierarchy_ignores_fences_and_preserves_exact_byte_spans() {
        let tree =
            OutlineTree::parse("Architecture", SAMPLE_MARKDOWN, OutlineFormat::Auto).unwrap();
        assert_eq!(tree.format, OutlineFormat::Markdown);

        let titles: Vec<&str> = tree.nodes().iter().map(|n| n.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "Architecture",
                "Distributed Storage",
                "Replication",
                "Retry Policy",
                "Compaction",
                "UI Client",
                "Retry Policy",
            ]
        );

        // Every section byte_span slices valid UTF-8 starting at its own heading.
        for node in tree.nodes().iter().skip(1) {
            let start = node.byte_span.start as usize;
            let end = node.byte_span.end as usize;
            let slice = &SAMPLE_MARKDOWN[start..end];
            assert!(slice.contains(&node.title));
        }

        let repl_retry = tree.node(3).unwrap();
        assert_eq!(repl_retry.depth, 3);
        let path = tree.path_to(repl_retry.id);
        let labels: Vec<&str> = path.iter().map(|step| step.title.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "Architecture",
                "Distributed Storage",
                "Replication",
                "Retry Policy"
            ]
        );
    }

    #[test]
    fn asciidoc_outline_parses_headings_and_skips_delimited_literal_blocks() {
        let tree = OutlineTree::parse("Runbook", SAMPLE_ASCIIDOC, OutlineFormat::Auto).unwrap();
        assert_eq!(tree.format, OutlineFormat::AsciiDoc);

        let titles: Vec<&str> = tree.nodes().iter().map(|n| n.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "Runbook",
                "System Runbook",
                "Database Failover",
                "Checkpoint Recovery",
                "Monitoring",
            ]
        );

        let result = navigate_outline_tree(
            &tree,
            "failover checkpoint recovery checksum",
            TreeNavConfig::default(),
        )
        .unwrap();
        assert!(!result.hits.is_empty());
        assert_eq!(result.hits[0].title, "Checkpoint Recovery");
        assert_eq!(
            result.hits[0].path_label,
            "Runbook -> System Runbook -> Database Failover -> Checkpoint Recovery"
        );
    }

    #[test]
    fn hierarchical_navigation_disambiguates_ambiguous_leaf_better_than_flat_lexical_recall() {
        let tree = OutlineTree::parse_markdown("Manual", SAMPLE_MARKDOWN).unwrap();
        let query = "replication retry policy exponential backoff";

        // Under flat lexical recall over just the two leaf bodies, both "Retry Policy"
        // sections contain identical leaf terms ("retry", "policy", "exponential", "backoff")
        // and neither leaf repeats "replication" — so flat recall ties them!
        let repl_leaf = tree.node(3).unwrap();
        let ui_leaf = tree.node(6).unwrap();
        let repl_flat = flat_lexical_score_ppm(
            &SAMPLE_MARKDOWN[repl_leaf.body_span.start as usize..repl_leaf.body_span.end as usize],
            query,
        );
        let ui_flat = flat_lexical_score_ppm(
            &SAMPLE_MARKDOWN[ui_leaf.body_span.start as usize..ui_leaf.body_span.end as usize],
            query,
        );
        assert_eq!(repl_flat, ui_flat);

        // Hierarchical navigation carries ancestor provenance ("Distributed Storage -> Replication -> Retry Policy")
        // and strictly ranks the Replication Retry Policy first!
        let nav = navigate_outline_tree(&tree, query, TreeNavConfig::default()).unwrap();
        assert!(!nav.hits.is_empty());
        assert_eq!(nav.hits[0].node_id, repl_leaf.id);
        assert_eq!(
            nav.hits[0].path_label,
            "Manual -> Distributed Storage -> Replication -> Retry Policy"
        );
        assert_eq!(nav.hits[0].ancestor_context_ppm, TREENAV_SCORE_SCALE);

        let ui_hit = nav.hits.iter().find(|h| h.node_id == ui_leaf.id).unwrap();
        assert!(nav.hits[0].score_ppm > ui_hit.score_ppm);
    }

    #[test]
    fn navigation_respects_beam_and_visit_bounds_deterministically() {
        let tree = OutlineTree::parse_markdown("Manual", SAMPLE_MARKDOWN).unwrap();
        let tight = TreeNavConfig {
            beam_width: 1,
            max_depth: 3,
            max_nodes_visited: 4,
            max_results: 2,
            min_score_ppm: 1,
        };
        let run1 = navigate_outline_tree(&tree, "replication retry policy", tight).unwrap();
        let run2 = navigate_outline_tree(&tree, "replication retry policy", tight).unwrap();
        assert_eq!(run1, run2);
        assert!(run1.nodes_visited <= 4);
        assert!(run1.hits.len() <= 2);

        let invalid = TreeNavConfig {
            beam_width: 0,
            ..TreeNavConfig::default()
        };
        assert!(matches!(
            navigate_outline_tree(&tree, "retry", invalid),
            Err(TreeNavError::InvalidConfig(_))
        ));
    }
}

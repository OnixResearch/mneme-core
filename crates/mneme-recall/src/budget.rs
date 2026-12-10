//! Deterministic, bounded long-query selector.
//!
//! Queries within [`DEFAULT_QUERY_BUDGET_BYTES`] pass through untouched.
//! Longer queries up to [`HARD_MAX_QUERY_BYTES`] are reduced deterministically
//! to the highest-signal windows/terms that fit within the active byte budget,
//! and every reduction is disclosed transparently via [`QueryBudgetMetadata`].
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Default query byte budget for lexical/vector/planner execution.
pub const DEFAULT_QUERY_BUDGET_BYTES: u64 = 4096;

/// Hard outer sanity ceiling on accepted query bytes to prevent DoS (`64 KiB`).
pub const HARD_MAX_QUERY_BYTES: u64 = 64 * 1024;

/// Maximum IDF-ranked salient query terms retained in [`QueryBudgetMetadata`].
pub const MAX_SALIENT_TERMS: usize = 128;

/// Strategy identifier for pass-through queries within budget.
pub const QUERY_BUDGET_PASS_THROUGH: &str = "pass-through";

/// Strategy identifier for budgeted high-signal window/term selection.
pub const QUERY_BUDGET_STRATEGY: &str = "signal-window-v1";

/// Maximum segments considered while selecting a long query.
const MAX_SEGMENTS: usize = 4096;

/// Target byte ceiling for one candidate segment split from a long line.
const MAX_SEGMENT_BYTES: usize = 256;

/// Common English boilerplate words downweighted when corpus IDF is absent.
const BOILERPLATE_STOPWORDS: [&str; 44] = [
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can", "could", "do", "does",
    "for", "from", "had", "has", "have", "in", "into", "is", "it", "its", "may", "of", "on", "or",
    "should", "so", "such", "that", "the", "their", "them", "there", "these", "this", "to", "was",
    "were", "will", "with", "would",
];

/// Transparent metadata describing whether and how a query was budgeted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryBudgetMetadata {
    /// Deterministic selection strategy (`"pass-through"` or `"signal-window-v1"`).
    pub strategy: &'static str,
    /// True when the original query exceeded `budget_bytes` and was reduced.
    pub truncated: bool,
    /// Original query length in UTF-8 bytes.
    pub original_bytes: u64,
    /// Selected query length in UTF-8 bytes (`<= budget_bytes`).
    pub selected_bytes: u64,
    /// Active selection budget in UTF-8 bytes.
    pub budget_bytes: u64,
    /// Hard outer ceiling enforced against DoS.
    pub hard_limit_bytes: u64,
    /// Number of candidate segments evaluated.
    pub segments_considered: u64,
    /// Number of segments retained in the selected query.
    pub segments_selected: u64,
    /// Distinct lexical terms retained in the selected query.
    pub terms_retained: u64,
    /// Distinct lexical terms present in the original query that were dropped.
    pub terms_dropped: u64,
    /// Deterministic IDF-ranked salient terms selected (capped at [`MAX_SALIENT_TERMS`]).
    pub salient_terms: Vec<String>,
}

impl QueryBudgetMetadata {
    /// Whether the original query exceeded the active byte budget and was reduced.
    pub const fn truncated_query(&self) -> bool {
        self.truncated
    }

    /// Deterministic IDF-ranked salient terms retained for this query.
    pub fn selected_terms(&self) -> &[String] {
        &self.salient_terms
    }

    /// Compact deterministic diagnostic value suitable for `context.index_versions`.
    pub fn diagnostic_value(&self) -> String {
        format!(
            "{}:original={}:selected={}:budget={}:segments={}/{}:terms={}/{}",
            self.strategy,
            self.original_bytes,
            self.selected_bytes,
            self.budget_bytes,
            self.segments_selected,
            self.segments_considered,
            self.terms_retained,
            self.terms_retained.saturating_add(self.terms_dropped),
        )
    }

    /// Human-readable disclosure when the query was reduced to fit budget.
    pub fn disclosure_reason(&self) -> Option<String> {
        if !self.truncated {
            return None;
        }
        Some(format!(
            "query exceeded {}-byte budget ({} -> {} bytes via {}; {}/{} segments selected, {} terms retained, {} dropped)",
            self.budget_bytes,
            self.original_bytes,
            self.selected_bytes,
            self.strategy,
            self.segments_selected,
            self.segments_considered,
            self.terms_retained,
            self.terms_dropped,
        ))
    }
}

/// The selected query text and its transparent budget disclosure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedQuery {
    pub text: String,
    pub metadata: QueryBudgetMetadata,
}

/// Select a deterministic, bounded query within `budget_bytes` using corpus-free
/// signal heuristics (code symbols, rarity inside the prompt, temporal cues,
/// and opening/closing prompt anchors).
pub fn select_query_budget(query: &str, budget_bytes: u64) -> SelectedQuery {
    select_query_budget_with_stats(query, budget_bytes, None, None)
}

/// Select a deterministic, bounded query within `budget_bytes`, optionally
/// guided by strictly per-scope [`crate::model::LexicalStatistics`].
pub(crate) fn select_query_budget_with_stats(
    query: &str,
    budget_bytes: u64,
    stats: Option<&crate::model::LexicalStatistics>,
    language_hint: Option<&str>,
) -> SelectedQuery {
    let clamped_u64 = budget_bytes.clamp(1, HARD_MAX_QUERY_BYTES);
    let effective_budget = bounded_query_usize(clamped_u64);
    let original_bytes = query.len();
    if original_bytes <= effective_budget {
        let terms: std::collections::BTreeSet<String> =
            crate::lookup::lexical_terms_with_language(query, language_hint)
                .into_iter()
                .collect();
        let salient_terms = rank_salient_terms(&terms, stats);
        let seg_count = u64::from(!query.is_empty());
        return SelectedQuery {
            text: query.to_owned(),
            metadata: QueryBudgetMetadata {
                strategy: QUERY_BUDGET_PASS_THROUGH,
                truncated: false,
                original_bytes: to_u64(original_bytes),
                selected_bytes: to_u64(original_bytes),
                budget_bytes: clamped_u64,
                hard_limit_bytes: HARD_MAX_QUERY_BYTES,
                segments_considered: seg_count,
                segments_selected: seg_count,
                terms_retained: to_u64(terms.len()),
                terms_dropped: 0,
                salient_terms,
            },
        };
    }

    let segments = split_query_segments(query);
    let (all_terms, term_freq, segment_terms) = analyze_segments(&segments, language_hint);
    let scored = score_segments(&segments, &segment_terms, &term_freq, stats);
    let (selected_text, selected_count) =
        pack_segments(&segments, &scored, effective_budget, stats, language_hint);
    let retained: std::collections::BTreeSet<String> =
        crate::lookup::lexical_terms_with_language(&selected_text, language_hint)
            .into_iter()
            .collect();
    let salient_terms = rank_salient_terms(&retained, stats);
    let terms_retained = retained.len();
    let terms_dropped = all_terms.difference(&retained).count();

    SelectedQuery {
        metadata: QueryBudgetMetadata {
            strategy: QUERY_BUDGET_STRATEGY,
            truncated: true,
            original_bytes: to_u64(original_bytes),
            selected_bytes: to_u64(selected_text.len()),
            budget_bytes: clamped_u64,
            hard_limit_bytes: HARD_MAX_QUERY_BYTES,
            segments_considered: to_u64(segments.len()),
            segments_selected: to_u64(selected_count),
            terms_retained: to_u64(terms_retained),
            terms_dropped: to_u64(terms_dropped),
            salient_terms,
        },
        text: selected_text,
    }
}

/// Deterministically rank distinct terms by scope corpus IDF (or corpus-free
/// rarity heuristics when corpus stats are absent), breaking ties
/// lexicographically and capping at [`MAX_SALIENT_TERMS`].
fn rank_salient_terms(
    terms: &std::collections::BTreeSet<String>,
    stats: Option<&crate::model::LexicalStatistics>,
) -> Vec<String> {
    let mut ranked: Vec<(String, f64)> = terms
        .iter()
        .map(|term| (term.clone(), term_signal_weight(term, stats)))
        .collect();
    ranked.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.0.cmp(&right.0))
    });
    ranked.truncate(MAX_SALIENT_TERMS);
    ranked.into_iter().map(|(term, _)| term).collect()
}

fn to_u64(value: usize) -> u64 {
    crate::engine::reported_amount(value as u128)
}

#[allow(unknown_lints, unchecked_narrowing)] // range check proves `clamped <= usize::MAX`
fn bounded_query_usize(value: u64) -> usize {
    let clamped = value.clamp(1, HARD_MAX_QUERY_BYTES);
    if clamped > usize::MAX as u64 {
        return usize::MAX;
    }
    clamped as usize
}

struct QuerySegment<'a> {
    index: usize,
    offset: usize,
    text: &'a str,
}

fn split_query_segments(query: &str) -> Vec<QuerySegment<'_>> {
    let mut segments = Vec::new();
    let mut byte_cursor = 0_usize;
    for raw_line in query.split('\n') {
        let line_start = byte_cursor;
        byte_cursor = byte_cursor.saturating_add(raw_line.len()).saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let leading = raw_line.len().saturating_sub(raw_line.trim_start().len());
        let trim_offset = line_start.saturating_add(leading);
        push_bounded_chunks(trimmed, trim_offset, &mut segments);
        if segments.len() >= MAX_SEGMENTS {
            break;
        }
    }
    segments
}

fn push_bounded_chunks<'a>(line: &'a str, base_offset: usize, out: &mut Vec<QuerySegment<'a>>) {
    let mut start = 0_usize;
    while start < line.len() && out.len() < MAX_SEGMENTS {
        let remaining = &line[start..];
        if remaining.len() <= MAX_SEGMENT_BYTES {
            let chunk = remaining.trim();
            if !chunk.is_empty() {
                let idx = out.len();
                out.push(QuerySegment {
                    index: idx,
                    offset: base_offset.saturating_add(start),
                    text: chunk,
                });
            }
            break;
        }
        let cut = choose_chunk_boundary(remaining, MAX_SEGMENT_BYTES);
        let chunk = remaining[..cut].trim();
        if !chunk.is_empty() {
            let idx = out.len();
            out.push(QuerySegment {
                index: idx,
                offset: base_offset.saturating_add(start),
                text: chunk,
            });
        }
        start = start.saturating_add(cut);
        while start < line.len() && line.as_bytes()[start].is_ascii_whitespace() {
            start = start.saturating_add(1);
        }
    }
}

fn choose_chunk_boundary(text: &str, max_bytes: usize) -> usize {
    let floor = mneme_kernel::extent::floor_boundary(text.as_bytes(), max_bytes);
    if floor == 0 {
        return text.chars().next().map_or(0, char::len_utf8);
    }
    let slice = &text[..floor];
    if let Some(pos) = slice.rfind(char::is_whitespace)
        && pos > 0
    {
        return pos;
    }
    floor
}

type SegmentAnalysis = (
    std::collections::BTreeSet<String>,
    std::collections::BTreeMap<String, usize>,
    Vec<std::collections::BTreeSet<String>>,
);

fn analyze_segments(segments: &[QuerySegment<'_>], language_hint: Option<&str>) -> SegmentAnalysis {
    let mut all_terms = std::collections::BTreeSet::new();
    let mut term_freq: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut per_segment = Vec::with_capacity(segments.len());
    for segment in segments {
        let terms = crate::lookup::lexical_terms_with_language(segment.text, language_hint);
        let mut unique = std::collections::BTreeSet::new();
        for term in terms {
            let count = term_freq.entry(term.clone()).or_insert(0);
            *count = count.saturating_add(1);
            all_terms.insert(term.clone());
            unique.insert(term);
        }
        per_segment.push(unique);
    }
    (all_terms, term_freq, per_segment)
}

fn score_segments(
    segments: &[QuerySegment<'_>],
    segment_terms: &[std::collections::BTreeSet<String>],
    term_freq: &std::collections::BTreeMap<String, usize>,
    stats: Option<&crate::model::LexicalStatistics>,
) -> Vec<(usize, f64)> {
    let last_idx = segments.len().saturating_sub(1);
    let mut scored: Vec<(usize, f64)> = segments
        .iter()
        .zip(segment_terms.iter())
        .map(|(segment, unique_terms)| {
            let mut signal = 0.0_f64;
            for term in unique_terms {
                let tf = term_freq.get(term).copied().unwrap_or(1);
                let tf_penalty = 1.0 + (tf as f64).ln();
                let weight = term_signal_weight(term, stats);
                signal += weight / tf_penalty;
            }
            let norm = (unique_terms.len() as f64).sqrt().max(1.0);
            let mut score = signal / norm;
            if segment.index == 0 || segment.index == last_idx {
                score += 1.5;
            }
            if has_temporal_cue(segment.text) {
                score += 2.0;
            }
            if has_code_identifier_cue(segment.text) {
                score += 1.0;
            }
            (segment.index, score)
        })
        .collect();
    scored.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| segments[left.0].offset.cmp(&segments[right.0].offset))
    });
    scored
}

fn term_signal_weight(term: &str, stats: Option<&crate::model::LexicalStatistics>) -> f64 {
    if let Some(lexical) = stats {
        let idf = lexical.idf(term);
        let symbol_bonus = if is_symbol_like(term) { 1.35 } else { 1.0 };
        return idf * symbol_bonus;
    }
    if BOILERPLATE_STOPWORDS.binary_search(&term).is_ok() {
        return 0.15;
    }
    let mut weight = 1.0_f64;
    if is_symbol_like(term) {
        weight += 1.5;
    }
    if term.chars().any(|ch| ch.is_ascii_digit()) {
        weight += 0.5;
    }
    if term.chars().count() >= 7 {
        weight += 0.4;
    }
    weight
}

fn is_symbol_like(term: &str) -> bool {
    term.contains('_')
        || term.contains("::")
        || term.contains('/')
        || term.contains('.')
        || term.contains('-')
}

fn has_code_identifier_cue(text: &str) -> bool {
    text.contains("::") || text.contains('_') || text.contains('/') || has_internal_camel(text)
}

fn has_internal_camel(text: &str) -> bool {
    let mut prev_lower = false;
    for ch in text.chars() {
        if prev_lower && ch.is_ascii_uppercase() {
            return true;
        }
        prev_lower = ch.is_ascii_lowercase();
    }
    false
}

fn has_temporal_cue(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("valid_at:")
        || lower.contains("valid_between:")
        || lower.contains("recorded_between:")
        || lower.contains("days ago")
        || lower.contains("day ago")
        || lower.contains("weeks ago")
        || lower.contains("week ago")
        || lower.contains("months ago")
        || lower.contains("years ago")
        || lower.contains("last week")
        || lower.contains("last month")
        || lower.contains("yesterday")
        || has_iso_date_token(&lower)
}

fn has_iso_date_token(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    for start in 0..=bytes.len().saturating_sub(10) {
        if bytes[start + 4] == b'-'
            && bytes[start + 7] == b'-'
            && bytes[start..start + 4].iter().all(u8::is_ascii_digit)
            && bytes[start + 5..start + 7].iter().all(u8::is_ascii_digit)
            && bytes[start + 8..start + 10].iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn pack_segments(
    segments: &[QuerySegment<'_>],
    scored: &[(usize, f64)],
    budget_bytes: usize,
    stats: Option<&crate::model::LexicalStatistics>,
    language_hint: Option<&str>,
) -> (String, usize) {
    let mut chosen: Vec<usize> = Vec::new();
    let mut seen_text: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut used_bytes = 0_usize;
    for (seg_idx, _score) in scored {
        let text = segments[*seg_idx].text;
        if !seen_text.insert(text) {
            continue;
        }
        let separator = usize::from(!chosen.is_empty());
        let needed = text.len().saturating_add(separator);
        if used_bytes.saturating_add(needed) <= budget_bytes {
            used_bytes = used_bytes.saturating_add(needed);
            chosen.push(*seg_idx);
        }
    }
    if chosen.is_empty() {
        let fallback = select_fallback_terms(segments, budget_bytes, stats, language_hint);
        return (fallback, usize::from(!segments.is_empty()));
    }
    chosen.sort_unstable();
    let mut out = String::with_capacity(used_bytes);
    for (pos, seg_idx) in chosen.iter().enumerate() {
        if pos > 0 {
            out.push('\n');
        }
        out.push_str(segments[*seg_idx].text);
    }
    (out, chosen.len())
}

fn select_fallback_terms(
    segments: &[QuerySegment<'_>],
    budget_bytes: usize,
    stats: Option<&crate::model::LexicalStatistics>,
    language_hint: Option<&str>,
) -> String {
    let mut ranked_tokens: std::collections::BTreeMap<String, (f64, usize)> =
        std::collections::BTreeMap::new();
    let mut order = 0_usize;
    for segment in segments {
        for term in crate::lookup::lexical_terms_with_language(segment.text, language_hint) {
            ranked_tokens.entry(term.clone()).or_insert_with(|| {
                let current_order = order;
                order = order.saturating_add(1);
                (term_signal_weight(&term, stats), current_order)
            });
        }
    }
    let mut items: Vec<(String, f64, usize)> = ranked_tokens
        .into_iter()
        .map(|(term, (weight, idx))| (term, weight, idx))
        .collect();
    items.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.2.cmp(&right.2))
    });
    let mut out = String::new();
    for (term, _, _) in items {
        let sep = usize::from(!out.is_empty());
        if out.len().saturating_add(sep).saturating_add(term.len()) > budget_bytes {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&term);
    }
    if !out.is_empty() {
        return out;
    }
    let first = segments.first().map_or("", |seg| seg.text);
    let end = mneme_kernel::extent::floor_boundary(first.as_bytes(), budget_bytes);
    first[..end].to_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    fn short_queries_pass_through_untouched() {
        let selected = super::select_query_budget("parseCapabilityToken 167 days ago", 4096);
        assert!(!selected.metadata.truncated);
        assert_eq!(selected.metadata.strategy, super::QUERY_BUDGET_PASS_THROUGH);
        assert_eq!(selected.text, "parseCapabilityToken 167 days ago");
        assert_eq!(selected.metadata.terms_dropped, 0);
        assert!(selected.metadata.disclosure_reason().is_none());
    }

    #[test]
    fn long_obliq_prompt_selects_high_signal_tail_and_symbols_within_budget() {
        let mut prompt = String::from("System framing header for memory benchmark.\n");
        for idx in 0..220 {
            prompt.push_str(&format!(
                "Generic repeated boilerplate instruction line {idx} that explains the standard formatting rules for the assistant response.\n"
            ));
        }
        prompt.push_str(
            "Target symbol: sync_doctor::run in mneme-cli/src/foo.rs via parseCapabilityToken from 167 days ago.\n",
        );
        assert!(prompt.len() > 16_000, "prompt len = {}", prompt.len());

        let selected = super::select_query_budget(&prompt, super::DEFAULT_QUERY_BUDGET_BYTES);
        assert!(selected.metadata.truncated);
        assert_eq!(selected.metadata.strategy, super::QUERY_BUDGET_STRATEGY);
        assert!(selected.text.len() as u64 <= super::DEFAULT_QUERY_BUDGET_BYTES);
        assert_eq!(selected.metadata.selected_bytes, selected.text.len() as u64);
        assert_eq!(selected.metadata.original_bytes, prompt.len() as u64);
        assert!(selected.text.contains("parseCapabilityToken"));
        assert!(selected.text.contains("sync_doctor::run"));
        assert!(selected.text.contains("167 days ago"));
        assert!(selected.metadata.disclosure_reason().is_some());

        // Strictly deterministic across repeated runs.
        let second = super::select_query_budget(&prompt, super::DEFAULT_QUERY_BUDGET_BYTES);
        assert_eq!(selected, second);
    }

    #[test]
    fn single_oversized_multibyte_line_never_splits_utf8_codepoint() {
        let long = "日本語検索テスト".repeat(600);
        let selected = super::select_query_budget(&long, 512);
        assert!(selected.metadata.truncated);
        assert!(selected.text.len() <= 512);
        assert!(!selected.text.is_empty());
    }
}

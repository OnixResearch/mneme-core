//! Pure-Rust deterministic quote-to-span pinner over exact committed UTF-8
//! `SourceRevision` bytes.
//!
//! Models emit verbatim quote substrings plus optional `context_before` /
//! `context_after` hints instead of raw byte offsets. This module resolves
//! exact UTF-8 byte spans `(start, end)` (half-open `[start, end)` with
//! `source.is_char_boundary(start) && source.is_char_boundary(end) &&
//! &source[start..end] == quote`), enforces `mneme-kernel` extent invariants,
//! and rejects missing, empty, ambiguous, or over-budget quotes with explicit,
//! content-free typed diagnostics — never guessing or fabricating a citation.

/// Default maximum source bytes scanned by one deterministic span-pin call.
pub const DEFAULT_MAX_SOURCE_BYTES: u64 = 1_048_576;
/// Default maximum repeated quote occurrences scanned before refusing over-budget.
pub const DEFAULT_MAX_MATCHES_SCANNED: u32 = 256;

/// Optional surrounding context hints used only to disambiguate repeated quotes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuoteContext<'a> {
    pub before: Option<&'a str>,
    pub after: Option<&'a str>,
}

impl<'a> QuoteContext<'a> {
    /// No surrounding context hints.
    pub const fn none() -> Self {
        QuoteContext {
            before: None,
            after: None,
        }
    }

    /// Construct context hints from optional before/after slices.
    pub const fn new(before: Option<&'a str>, after: Option<&'a str>) -> Self {
        QuoteContext { before, after }
    }
}

/// Finite resource bounds enforced before and during deterministic span pinning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpanPinBudget {
    pub max_quote_bytes: u64,
    pub max_context_bytes: u64,
    pub max_source_bytes: u64,
    pub max_matches_scanned: u32,
}

impl SpanPinBudget {
    /// Default span-pinning budget aligned with `mneme.extraction-contract.v1`.
    pub const fn default_v1() -> Self {
        Self::from_contract(&crate::contract::ContractBounds::v1_default())
    }

    /// Derive span-pinning bounds from a versioned extraction contract.
    pub const fn from_contract(bounds: &crate::contract::ContractBounds) -> Self {
        SpanPinBudget {
            max_quote_bytes: bounds.max_quote_bytes,
            max_context_bytes: bounds.max_context_bytes,
            max_source_bytes: DEFAULT_MAX_SOURCE_BYTES,
            max_matches_scanned: DEFAULT_MAX_MATCHES_SCANNED,
        }
    }
}

/// A verified half-open UTF-8 byte span `[start, end)` in exact source bytes.
///
/// For any `PinnedSpan` returned by [`pin_quote_to_source`]:
/// - `start < end`,
/// - `mneme_kernel::extent::span_in_text(start, end, source.len() as u64)`,
/// - `source.is_char_boundary(start)` and `source.is_char_boundary(end)`,
/// - `&source[start..end] == quote`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedSpan {
    /// Inclusive UTF-8 byte start offset.
    pub start: u64,
    /// Exclusive UTF-8 byte end offset.
    pub end: u64,
}

impl PinnedSpan {
    /// Byte length computed through `mneme_kernel::extent::span_length`.
    pub fn byte_len(self) -> Option<u64> {
        mneme_kernel::extent::span_length(self.start, self.end)
    }

    /// Convert this non-empty half-open span `[start, end)` to `mneme-core`'s
    /// inclusive [`mneme_core::SourceSpan`] (`[start, end - 1]`).
    pub fn to_source_span(self) -> Result<mneme_core::SourceSpan, SpanPinDiagnostic> {
        let Some(length) = self.byte_len() else {
            return Err(SpanPinDiagnostic::InvalidSourceExtent {
                reason: "pinned span end precedes start".to_owned(),
            });
        };
        if length == 0 {
            return Err(SpanPinDiagnostic::EmptyQuote);
        }
        let Some(inclusive_end) = self.end.checked_sub(1) else {
            return Err(SpanPinDiagnostic::EmptyQuote);
        };
        mneme_core::SourceSpan::new(self.start, inclusive_end).map_err(|reason| {
            SpanPinDiagnostic::InvalidSourceExtent {
                reason: reason.to_owned(),
            }
        })
    }

    /// Translate this source-relative half-open span into an absolute inclusive
    /// [`mneme_core::SourceSpan`] starting at `base_offset`.
    pub fn to_absolute_source_span(
        self,
        base_offset: u64,
    ) -> Result<mneme_core::SourceSpan, SpanPinDiagnostic> {
        let relative = self.to_source_span()?;
        let start = base_offset.checked_add(relative.start()).ok_or_else(|| {
            SpanPinDiagnostic::InvalidSourceExtent {
                reason: "absolute pinned span start overflows u64".to_owned(),
            }
        })?;
        let end = base_offset.checked_add(relative.end()).ok_or_else(|| {
            SpanPinDiagnostic::InvalidSourceExtent {
                reason: "absolute pinned span end overflows u64".to_owned(),
            }
        })?;
        mneme_core::SourceSpan::new(start, end).map_err(|reason| {
            SpanPinDiagnostic::InvalidSourceExtent {
                reason: reason.to_owned(),
            }
        })
    }

    /// Slice `source` if and only if `mneme-kernel` extent bounds and UTF-8
    /// character boundaries hold.
    pub fn slice(self, source: &str) -> Option<&str> {
        let source_len = u64::try_from(source.len()).ok()?;
        if !mneme_kernel::extent::span_in_text(self.start, self.end, source_len) {
            return None;
        }
        let start = usize::try_from(self.start).ok()?;
        let end = usize::try_from(self.end).ok()?;
        let bytes = source.as_bytes();
        if mneme_kernel::extent::floor_boundary(bytes, start) != start
            || mneme_kernel::extent::floor_boundary(bytes, end) != end
        {
            return None;
        }
        if !source.is_char_boundary(start) || !source.is_char_boundary(end) {
            return None;
        }
        source.get(start..end)
    }

    /// Verify that slicing `source` at this span yields `quote` byte-for-byte.
    pub fn verify_against(self, source: &str, quote: &str) -> bool {
        self.slice(source) == Some(quote)
    }
}

/// Which finite budget dimension was exceeded during span pinning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetDimension {
    QuoteBytes,
    ContextBeforeBytes,
    ContextAfterBytes,
    SourceBytes,
    MatchScanCount,
}

impl BudgetDimension {
    /// Stable diagnostic name for the exceeded dimension.
    pub const fn name(self) -> &'static str {
        match self {
            BudgetDimension::QuoteBytes => "quote_bytes",
            BudgetDimension::ContextBeforeBytes => "context_before_bytes",
            BudgetDimension::ContextAfterBytes => "context_after_bytes",
            BudgetDimension::SourceBytes => "source_bytes",
            BudgetDimension::MatchScanCount => "match_scan_count",
        }
    }
}

/// Content-free deterministic diagnostic explaining why a quote was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpanPinDiagnostic {
    /// The quote was empty or contained only whitespace.
    EmptyQuote,
    /// The quote did not occur verbatim anywhere in the committed source bytes.
    QuoteNotFound,
    /// The quote occurred multiple times and optional context did not uniquely
    /// identify exactly one occurrence.
    QuoteAmbiguous {
        total_matches: u32,
        context_matches: u32,
    },
    /// A quote, context hint, source size, or match scan exceeded finite bounds.
    OverBudget {
        dimension: BudgetDimension,
        observed: u64,
        limit: u64,
    },
    /// Source bytes were not valid UTF-8 or violated `mneme-kernel` extent bounds.
    InvalidSourceExtent { reason: String },
}

impl SpanPinDiagnostic {
    /// Stable machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            SpanPinDiagnostic::EmptyQuote => "empty_quote",
            SpanPinDiagnostic::QuoteNotFound => "quote_not_found",
            SpanPinDiagnostic::QuoteAmbiguous { .. } => "quote_ambiguous",
            SpanPinDiagnostic::OverBudget { .. } => "over_budget",
            SpanPinDiagnostic::InvalidSourceExtent { .. } => "invalid_source_extent",
        }
    }
}

impl std::fmt::Display for SpanPinDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpanPinDiagnostic::EmptyQuote => {
                formatter.write_str("quote is empty or whitespace-only")
            }
            SpanPinDiagnostic::QuoteNotFound => {
                formatter.write_str("quote does not occur verbatim in source bytes")
            }
            SpanPinDiagnostic::QuoteAmbiguous {
                total_matches,
                context_matches,
            } => write!(
                formatter,
                "quote is ambiguous across {total_matches} occurrences ({context_matches} matched context)"
            ),
            SpanPinDiagnostic::OverBudget {
                dimension,
                observed,
                limit,
            } => write!(
                formatter,
                "span pinning exceeded {} budget ({observed} > {limit})",
                dimension.name()
            ),
            SpanPinDiagnostic::InvalidSourceExtent { reason } => {
                write!(formatter, "invalid source extent: {reason}")
            }
        }
    }
}

/// Content-free job diagnostic recorded when one extracted item is rejected
/// during deterministic quote-to-span pinning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionDiagnostic {
    pub input: Option<crate::InputKey>,
    pub item_id: String,
    pub item_kind: crate::contract::ExtractedItemKind,
    pub diagnostic: SpanPinDiagnostic,
}

impl std::fmt::Display for ExtractionDiagnostic {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} item '{}' rejected ({}): {}",
            self.item_kind.name(),
            self.item_id,
            self.diagnostic.code(),
            self.diagnostic
        )
    }
}

/// Deterministically pin a verbatim `quote` onto exact committed UTF-8 `source`
/// bytes, returning a verified half-open `(start, end)` [`PinnedSpan`].
///
/// Behavior:
/// - Rejects empty/whitespace-only quotes with [`SpanPinDiagnostic::EmptyQuote`].
/// - Enforces all finite [`SpanPinBudget`] bounds with [`SpanPinDiagnostic::OverBudget`].
/// - Locates every exact UTF-8 occurrence (including overlapping occurrences).
/// - Zero occurrences -> [`SpanPinDiagnostic::QuoteNotFound`].
/// - Single occurrence -> verified [`PinnedSpan`] checked against `mneme-kernel::extent`.
/// - Multiple occurrences -> disambiguated ONLY when supplied `context.before` /
///   `context.after` uniquely matches exactly one occurrence; otherwise rejected
///   with [`SpanPinDiagnostic::QuoteAmbiguous`].
pub fn pin_quote_to_source(
    source: &str,
    quote: &str,
    context: QuoteContext<'_>,
    budget: SpanPinBudget,
) -> Result<PinnedSpan, SpanPinDiagnostic> {
    let source_len =
        u64::try_from(source.len()).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
            reason: "source byte length exceeds u64".to_owned(),
        })?;
    if source_len > budget.max_source_bytes {
        return Err(SpanPinDiagnostic::OverBudget {
            dimension: BudgetDimension::SourceBytes,
            observed: source_len,
            limit: budget.max_source_bytes,
        });
    }
    if quote.trim().is_empty() {
        return Err(SpanPinDiagnostic::EmptyQuote);
    }
    let quote_len =
        u64::try_from(quote.len()).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
            reason: "quote byte length exceeds u64".to_owned(),
        })?;
    if quote_len > budget.max_quote_bytes {
        return Err(SpanPinDiagnostic::OverBudget {
            dimension: BudgetDimension::QuoteBytes,
            observed: quote_len,
            limit: budget.max_quote_bytes,
        });
    }
    let before = validate_context_hint(
        context.before,
        BudgetDimension::ContextBeforeBytes,
        budget.max_context_bytes,
    )?;
    let after = validate_context_hint(
        context.after,
        BudgetDimension::ContextAfterBytes,
        budget.max_context_bytes,
    )?;
    if budget.max_matches_scanned == 0 {
        return Err(SpanPinDiagnostic::OverBudget {
            dimension: BudgetDimension::MatchScanCount,
            observed: 0,
            limit: 0,
        });
    }

    let matches = collect_exact_matches(source, quote, budget.max_matches_scanned)?;
    if matches.is_empty() {
        return Err(SpanPinDiagnostic::QuoteNotFound);
    }
    if matches.len() == 1 {
        let (start, end) = matches[0];
        return verified_pinned_span(source, quote, start, end, source_len, quote_len);
    }

    let total_matches =
        u32::try_from(matches.len()).map_err(|_| SpanPinDiagnostic::OverBudget {
            dimension: BudgetDimension::MatchScanCount,
            observed: u64::from(u32::MAX),
            limit: u64::from(budget.max_matches_scanned),
        })?;
    if before.is_none() && after.is_none() {
        return Err(SpanPinDiagnostic::QuoteAmbiguous {
            total_matches,
            context_matches: total_matches,
        });
    }

    let mut filtered = Vec::with_capacity(matches.len());
    for (start, end) in matches {
        let before_ok = before.is_none_or(|hint| source[..start].ends_with(hint));
        let after_ok = after.is_none_or(|hint| source[end..].starts_with(hint));
        if before_ok && after_ok {
            filtered.push((start, end));
        }
    }
    if filtered.len() == 1 {
        let (start, end) = filtered[0];
        return verified_pinned_span(source, quote, start, end, source_len, quote_len);
    }
    let context_matches =
        u32::try_from(filtered.len()).map_err(|_| SpanPinDiagnostic::OverBudget {
            dimension: BudgetDimension::MatchScanCount,
            observed: u64::from(u32::MAX),
            limit: u64::from(budget.max_matches_scanned),
        })?;
    Err(SpanPinDiagnostic::QuoteAmbiguous {
        total_matches,
        context_matches,
    })
}

/// Deterministically pin a verbatim `quote` onto raw committed `SourceRevision`
/// bytes after verifying valid UTF-8.
pub fn pin_quote_to_source_bytes(
    source_bytes: &[u8],
    quote: &str,
    context: QuoteContext<'_>,
    budget: SpanPinBudget,
) -> Result<PinnedSpan, SpanPinDiagnostic> {
    let source =
        std::str::from_utf8(source_bytes).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
            reason: "source revision bytes are not valid UTF-8".to_owned(),
        })?;
    pin_quote_to_source(source, quote, context, budget)
}

fn validate_context_hint(
    hint: Option<&str>,
    dimension: BudgetDimension,
    limit: u64,
) -> Result<Option<&str>, SpanPinDiagnostic> {
    let Some(text) = hint else {
        return Ok(None);
    };
    let observed =
        u64::try_from(text.len()).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
            reason: "context hint length exceeds u64".to_owned(),
        })?;
    if observed > limit {
        return Err(SpanPinDiagnostic::OverBudget {
            dimension,
            observed,
            limit,
        });
    }
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

fn collect_exact_matches(
    source: &str,
    quote: &str,
    max_matches_scanned: u32,
) -> Result<Vec<(usize, usize)>, SpanPinDiagnostic> {
    let limit = usize::try_from(max_matches_scanned).map_err(|_| {
        SpanPinDiagnostic::InvalidSourceExtent {
            reason: "match scan limit exceeds addressable size".to_owned(),
        }
    })?;
    let mut matches = Vec::new();
    let mut search_from = 0_usize;
    while search_from < source.len() {
        let Some(relative) = source[search_from..].find(quote) else {
            break;
        };
        let Some(start) = search_from.checked_add(relative) else {
            return Err(SpanPinDiagnostic::InvalidSourceExtent {
                reason: "match start offset overflows usize".to_owned(),
            });
        };
        let Some(end) = start.checked_add(quote.len()) else {
            return Err(SpanPinDiagnostic::InvalidSourceExtent {
                reason: "match end offset overflows usize".to_owned(),
            });
        };
        if matches.len() >= limit {
            let observed = u64::from(max_matches_scanned).saturating_add(1);
            return Err(SpanPinDiagnostic::OverBudget {
                dimension: BudgetDimension::MatchScanCount,
                observed,
                limit: u64::from(max_matches_scanned),
            });
        }
        matches.push((start, end));
        let Some(first_char) = source[start..].chars().next() else {
            break;
        };
        let Some(next_from) = start.checked_add(first_char.len_utf8()) else {
            break;
        };
        search_from = next_from;
    }
    Ok(matches)
}

fn verified_pinned_span(
    source: &str,
    quote: &str,
    start: usize,
    end: usize,
    source_len: u64,
    quote_len: u64,
) -> Result<PinnedSpan, SpanPinDiagnostic> {
    let start_u64 = u64::try_from(start).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
        reason: "pinned span start exceeds u64".to_owned(),
    })?;
    let end_u64 = u64::try_from(end).map_err(|_| SpanPinDiagnostic::InvalidSourceExtent {
        reason: "pinned span end exceeds u64".to_owned(),
    })?;
    if !mneme_kernel::extent::span_in_text(start_u64, end_u64, source_len) {
        return Err(SpanPinDiagnostic::InvalidSourceExtent {
            reason: "pinned span violates mneme-kernel extent bounds".to_owned(),
        });
    }
    if mneme_kernel::extent::span_length(start_u64, end_u64) != Some(quote_len) {
        return Err(SpanPinDiagnostic::InvalidSourceExtent {
            reason: "pinned span length disagrees with quote byte length".to_owned(),
        });
    }
    let bytes = source.as_bytes();
    if mneme_kernel::extent::floor_boundary(bytes, start) != start
        || mneme_kernel::extent::floor_boundary(bytes, end) != end
        || !source.is_char_boundary(start)
        || !source.is_char_boundary(end)
    {
        return Err(SpanPinDiagnostic::InvalidSourceExtent {
            reason: "pinned span is not aligned to UTF-8 character boundaries".to_owned(),
        });
    }
    if source.get(start..end) != Some(quote) {
        return Err(SpanPinDiagnostic::InvalidSourceExtent {
            reason: "pinned span bytes do not match verbatim quote".to_owned(),
        });
    }
    Ok(PinnedSpan {
        start: start_u64,
        end: end_u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_single_exact_ascii_and_multibyte_utf8_quotes() {
        let source = "日本語のメモ: Café Cedar uses SQLite 🚀 for storage.";
        let budget = SpanPinBudget::default_v1();

        for quote in ["日本語のメモ", "Café", "SQLite 🚀", "storage."] {
            let pinned = pin_quote_to_source(source, quote, QuoteContext::none(), budget)
                .expect("exact unique quote pins");
            let start = usize::try_from(pinned.start).expect("start");
            let end = usize::try_from(pinned.end).expect("end");
            assert!(source.is_char_boundary(start));
            assert!(source.is_char_boundary(end));
            assert_eq!(&source[start..end], quote);
            assert_eq!(
                pinned.byte_len(),
                Some(u64::try_from(quote.len()).expect("len"))
            );
            assert!(pinned.verify_against(source, quote));

            let inclusive = pinned.to_source_span().expect("inclusive SourceSpan");
            let inc_start = usize::try_from(inclusive.start()).expect("inc start");
            let inc_end = usize::try_from(inclusive.end()).expect("inc end");
            assert_eq!(&source.as_bytes()[inc_start..=inc_end], quote.as_bytes());
        }
    }

    #[test]
    fn disambiguates_repeated_quotes_only_when_context_identifies_one_match() {
        let source = "Primary DB: SQLite (local). Mirror DB: SQLite (backup).";
        let budget = SpanPinBudget::default_v1();

        let ambiguous = pin_quote_to_source(source, "SQLite", QuoteContext::none(), budget)
            .expect_err("repeated quote without context must reject");
        assert_eq!(
            ambiguous,
            SpanPinDiagnostic::QuoteAmbiguous {
                total_matches: 2,
                context_matches: 2,
            }
        );

        let shared_before = pin_quote_to_source(
            source,
            "SQLite",
            QuoteContext::new(Some("DB: "), None),
            budget,
        )
        .expect_err("shared context still matches both occurrences");
        assert_eq!(
            shared_before,
            SpanPinDiagnostic::QuoteAmbiguous {
                total_matches: 2,
                context_matches: 2,
            }
        );

        let mismatched_context = pin_quote_to_source(
            source,
            "SQLite",
            QuoteContext::new(Some("Archive DB: "), None),
            budget,
        )
        .expect_err("non-matching context on repeated quote rejects deterministically");
        assert_eq!(
            mismatched_context,
            SpanPinDiagnostic::QuoteAmbiguous {
                total_matches: 2,
                context_matches: 0,
            }
        );

        let second = pin_quote_to_source(
            source,
            "SQLite",
            QuoteContext::new(Some("Mirror DB: "), Some(" (backup)")),
            budget,
        )
        .expect("unique context pins exact second occurrence");
        let expected_start = source.rfind("SQLite").expect("second SQLite");
        assert_eq!(second.start, u64::try_from(expected_start).expect("start"));
        assert_eq!(
            second.end,
            u64::try_from(expected_start + "SQLite".len()).expect("end")
        );
        assert!(second.verify_against(source, "SQLite"));
    }

    #[test]
    fn overlapping_exact_occurrences_are_detected_as_ambiguous() {
        let source = "aaa";
        let budget = SpanPinBudget::default_v1();
        let err = pin_quote_to_source(source, "aa", QuoteContext::none(), budget)
            .expect_err("overlapping matches must be flagged ambiguous");
        assert_eq!(
            err,
            SpanPinDiagnostic::QuoteAmbiguous {
                total_matches: 2,
                context_matches: 2,
            }
        );

        let pinned = pin_quote_to_source(source, "aa", QuoteContext::new(Some("a"), None), budget)
            .expect("leading context disambiguates second overlapping match");
        assert_eq!(pinned, PinnedSpan { start: 1, end: 3 });
    }

    #[test]
    fn rejects_empty_missing_over_budget_and_non_utf8_inputs() {
        let source = "The Cedar project uses SQLite.";
        let budget = SpanPinBudget::default_v1();

        assert_eq!(
            pin_quote_to_source(source, "", QuoteContext::none(), budget),
            Err(SpanPinDiagnostic::EmptyQuote)
        );
        assert_eq!(
            pin_quote_to_source(source, "   \t\n", QuoteContext::none(), budget),
            Err(SpanPinDiagnostic::EmptyQuote)
        );
        assert_eq!(
            pin_quote_to_source(source, "PostgreSQL", QuoteContext::none(), budget),
            Err(SpanPinDiagnostic::QuoteNotFound)
        );

        let tight = SpanPinBudget {
            max_quote_bytes: 4,
            max_context_bytes: 3,
            max_source_bytes: 64,
            max_matches_scanned: 2,
        };
        assert_eq!(
            pin_quote_to_source(source, "SQLite", QuoteContext::none(), tight),
            Err(SpanPinDiagnostic::OverBudget {
                dimension: BudgetDimension::QuoteBytes,
                observed: 6,
                limit: 4,
            })
        );
        assert_eq!(
            pin_quote_to_source(
                source,
                "uses",
                QuoteContext::new(Some("project "), None),
                tight
            ),
            Err(SpanPinDiagnostic::OverBudget {
                dimension: BudgetDimension::ContextBeforeBytes,
                observed: 8,
                limit: 3,
            })
        );
        assert_eq!(
            pin_quote_to_source("x x x", "x", QuoteContext::none(), tight),
            Err(SpanPinDiagnostic::OverBudget {
                dimension: BudgetDimension::MatchScanCount,
                observed: 3,
                limit: 2,
            })
        );

        let invalid_utf8 =
            pin_quote_to_source_bytes(&[0xff, 0xfe, 0x00], "x", QuoteContext::none(), budget);
        assert!(matches!(
            invalid_utf8,
            Err(SpanPinDiagnostic::InvalidSourceExtent { .. })
        ));
    }

    #[test]
    fn translates_pinned_span_to_absolute_source_span() {
        let excerpt = "uses SQLite.";
        let base_offset = 100_u64;
        let pinned = pin_quote_to_source(
            excerpt,
            "SQLite",
            QuoteContext::none(),
            SpanPinBudget::default_v1(),
        )
        .expect("pin excerpt");
        assert_eq!(pinned, PinnedSpan { start: 5, end: 11 });
        let absolute = pinned
            .to_absolute_source_span(base_offset)
            .expect("absolute inclusive span");
        assert_eq!(
            absolute,
            mneme_core::SourceSpan::new(105, 110).expect("span")
        );
    }
}

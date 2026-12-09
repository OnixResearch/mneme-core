//! Parsing, fail-closed validation, and diagnostics encoding for Wave 6/7
//! [`mneme_recall::RecallOptions`] carried by [`crate::command::ApiCommand::Recall`].
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Maximum UTF-8 byte length of an optional BCP-47 language hint.
pub const MAX_LANGUAGE_HINT_BYTES: usize = 32;

/// Maximum UTF-8 byte overlap accepted for hierarchical semantic chunking.
pub const MAX_CHUNK_OVERLAP_BYTES: u32 = 4096;

/// Allowed Wave 6/7 optional member names on a `recall` command payload.
pub(crate) const RECALL_OPTION_FIELDS: &[&str] = &[
    "lexical-version",
    "language-hint",
    "temporal-constraint",
    "relative-temporal-policy",
    "query-budget-bytes",
    "chunk-overlap-bytes",
    "shard-search",
];

/// Canonical wire name for [`mneme_recall::LexicalVersion`].
pub(crate) const fn lexical_version_name(version: mneme_recall::LexicalVersion) -> &'static str {
    match version {
        mneme_recall::LexicalVersion::Bm25fV3 => "bm25f-v3",
        mneme_recall::LexicalVersion::Bm25V2 => "bm25-v2",
    }
}

/// Canonical wire symbol for [`mneme_recall::ShardStatus`].
const fn shard_status_name(status: mneme_recall::ShardStatus) -> &'static str {
    match status {
        mneme_recall::ShardStatus::Hit => "hit",
        mneme_recall::ShardStatus::Built => "built",
        mneme_recall::ShardStatus::PurgedAndRebuilt => "purged-and-rebuilt",
        mneme_recall::ShardStatus::Ephemeral => "ephemeral",
    }
}

/// Parse optional Wave 6/7 recall options from a validated `recall` payload map.
///
/// Returns `Ok(None)` when none of the Wave 6/7 fields are present so existing
/// callers omitting all optional fields preserve byte-identical behavior.
pub(crate) fn parse_recall_options(
    values: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    payload_path: &mneme_core::Path,
) -> crate::error::CallResult<Option<Box<mneme_recall::RecallOptions>>> {
    let any_present = RECALL_OPTION_FIELDS
        .iter()
        .any(|name| values.contains_key(&mneme_core::Value::symbol(*name)));
    if !any_present {
        return Ok(None);
    }

    let mut options = mneme_recall::RecallOptions::default();

    if let Some(value) = values.get(&mneme_core::Value::symbol("lexical-version")) {
        options.lexical_version =
            parse_lexical_version(value, payload_path.field("lexical-version"))?;
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("language-hint")) {
        options.language_hint = Some(parse_language_hint(
            value,
            payload_path.field("language-hint"),
        )?);
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("temporal-constraint")) {
        options.temporal_constraint = Some(parse_temporal_constraint(
            value,
            &payload_path.field("temporal-constraint"),
        )?);
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("relative-temporal-policy")) {
        options.relative_temporal_policy =
            parse_relative_temporal_policy(value, payload_path.field("relative-temporal-policy"))?;
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("query-budget-bytes")) {
        options.query_budget_bytes = Some(parse_bounded_u64(
            value,
            payload_path.field("query-budget-bytes"),
            "query-budget-bytes",
            1,
            mneme_recall::HARD_MAX_QUERY_BYTES,
        )?);
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("chunk-overlap-bytes")) {
        let overlap = parse_bounded_u64(
            value,
            payload_path.field("chunk-overlap-bytes"),
            "chunk-overlap-bytes",
            0,
            u64::from(MAX_CHUNK_OVERLAP_BYTES),
        )?;
        let overlap_u32 = u32::try_from(overlap).map_err(|_| {
            limit_error(
                payload_path.field("chunk-overlap-bytes"),
                format!("chunk-overlap-bytes must be between 0 and {MAX_CHUNK_OVERLAP_BYTES}"),
            )
        })?;
        options.chunk_overlap_bytes = Some(overlap_u32);
    }
    if let Some(value) = values.get(&mneme_core::Value::symbol("shard-search")) {
        options.shard_search = Some(parse_shard_search(
            value,
            &payload_path.field("shard-search"),
        )?);
    }

    Ok(Some(Box::new(options)))
}

/// Fail-closed validation for programmatic [`mneme_recall::RecallOptions`]
/// passed directly via [`crate::command::ApiCommand::Recall`].
pub(crate) fn validate_recall_options(
    options: &mneme_recall::RecallOptions,
) -> crate::error::CallResult<()> {
    let root = mneme_core::Path::root().field("payload");
    if let Some(hint) = &options.language_hint {
        validate_language_hint_text(hint, root.field("language-hint"))?;
    }
    if let Some(constraint) = &options.temporal_constraint {
        validate_temporal_constraint(constraint, &root.field("temporal-constraint"))?;
    }
    if let Some(budget) = options.query_budget_bytes
        && (budget == 0 || budget > mneme_recall::HARD_MAX_QUERY_BYTES)
    {
        return Err(limit_error(
            root.field("query-budget-bytes"),
            format!(
                "query-budget-bytes must be between 1 and {}",
                mneme_recall::HARD_MAX_QUERY_BYTES
            ),
        ));
    }
    if let Some(overlap) = options.chunk_overlap_bytes
        && overlap > MAX_CHUNK_OVERLAP_BYTES
    {
        return Err(limit_error(
            root.field("chunk-overlap-bytes"),
            format!("chunk-overlap-bytes must be between 0 and {MAX_CHUNK_OVERLAP_BYTES}"),
        ));
    }
    if let Some(shard) = &options.shard_search {
        validate_shard_search(shard, &root.field("shard-search"))?;
    }
    if let Some(binding) = &options.reranker {
        validate_reranker_binding(binding)?;
    }
    Ok(())
}

/// Validate a reranker binding's identity and bounds fail-closed.
pub(crate) fn validate_reranker_binding(
    binding: &mneme_recall::RerankerBinding,
) -> crate::error::CallResult<()> {
    binding.reranker.identity().validate().map_err(|error| {
        crate::error::ApiError::invalid(format!("reranker identity is invalid: {error}"))
    })?;
    binding.config.validate().map_err(|error| {
        crate::error::ApiError::invalid(format!("reranker configuration is invalid: {error}"))
    })?;
    Ok(())
}

/// Append Wave 6/7 diagnostic metadata entries to the recall `data` dictionary.
pub(crate) fn append_recall_diagnostics(
    fields: &mut Vec<(mneme_core::Symbol, mneme_core::Value)>,
    diagnostics: &mneme_recall::RecallDiagnostics,
    options: &mneme_recall::RecallOptions,
) {
    fields.push((
        mneme_core::Symbol::from("lexical-version"),
        mneme_core::Value::string(lexical_version_name(diagnostics.lexical_version)),
    ));
    if let Some(hint) = &options.language_hint {
        fields.push((
            mneme_core::Symbol::from("language-hint"),
            mneme_core::Value::string(hint.clone()),
        ));
    }
    fields.push((
        mneme_core::Symbol::from("query-budget"),
        query_budget_value(&diagnostics.query_budget),
    ));
    if let Some(plan) = &diagnostics.temporal_plan {
        fields.push((
            mneme_core::Symbol::from("temporal-plan"),
            temporal_plan_value(plan, diagnostics),
        ));
    }
    if let Some(shard) = &diagnostics.shard {
        fields.push((mneme_core::Symbol::from("shard"), shard_value(shard)));
    }
    if let Some(rerank) = &diagnostics.rerank {
        fields.push((mneme_core::Symbol::from("rerank"), rerank_value(rerank)));
    }
}

fn parse_lexical_version(
    value: &mneme_core::Value,
    path: mneme_core::Path,
) -> crate::error::CallResult<mneme_recall::LexicalVersion> {
    let text = symbol_or_text(value, &path, "lexical-version")?;
    match text {
        "bm25f-v3" => Ok(mneme_recall::LexicalVersion::Bm25fV3),
        "bm25-v2" => Ok(mneme_recall::LexicalVersion::Bm25V2),
        other => Err(crate::error::ApiError::invalid_envelope(
            path,
            mneme_core::ErrorCode::TypeMismatch,
            format!("unsupported lexical-version {other:?}; expected \"bm25f-v3\" or \"bm25-v2\""),
        )),
    }
}

fn parse_relative_temporal_policy(
    value: &mneme_core::Value,
    path: mneme_core::Path,
) -> crate::error::CallResult<mneme_recall::RelativeTemporalPolicy> {
    let text = symbol_or_text(value, &path, "relative-temporal-policy")?;
    match text {
        "soft-proximity" => Ok(mneme_recall::RelativeTemporalPolicy::SoftProximity),
        "hard-filter" => Ok(mneme_recall::RelativeTemporalPolicy::HardFilter),
        other => Err(crate::error::ApiError::invalid_envelope(
            path,
            mneme_core::ErrorCode::TypeMismatch,
            format!(
                "unsupported relative-temporal-policy {other:?}; expected \"soft-proximity\" or \"hard-filter\""
            ),
        )),
    }
}

fn parse_language_hint(
    value: &mneme_core::Value,
    path: mneme_core::Path,
) -> crate::error::CallResult<String> {
    let text = value.as_string().ok_or_else(|| {
        crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            "language-hint must be text",
        )
    })?;
    validate_language_hint_text(text, path)?;
    Ok(text.to_owned())
}

fn validate_language_hint_text(text: &str, path: mneme_core::Path) -> crate::error::CallResult<()> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed != text
        || trimmed.len() > MAX_LANGUAGE_HINT_BYTES
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(crate::error::ApiError::invalid_envelope(
            path,
            mneme_core::ErrorCode::TypeMismatch,
            format!(
                "language-hint must be 1..={MAX_LANGUAGE_HINT_BYTES} ASCII [A-Za-z0-9_-] bytes"
            ),
        ));
    }
    Ok(())
}

fn parse_temporal_constraint(
    value: &mneme_core::Value,
    path: &mneme_core::Path,
) -> crate::error::CallResult<mneme_recall::TemporalConstraint> {
    let entries = checked_dict(
        value,
        &["valid-at", "valid-between", "recorded-between"],
        path,
    )?;
    let valid_at = entries
        .get(&mneme_core::Value::symbol("valid-at"))
        .map(|raw| parse_timestamp_value(raw, path.field("valid-at"), "valid-at"))
        .transpose()?;
    let valid_between = entries
        .get(&mneme_core::Value::symbol("valid-between"))
        .map(|raw| parse_timestamp_pair(raw, &path.field("valid-between"), "valid-between"))
        .transpose()?;
    let recorded_between = entries
        .get(&mneme_core::Value::symbol("recorded-between"))
        .map(|raw| parse_timestamp_pair(raw, &path.field("recorded-between"), "recorded-between"))
        .transpose()?;

    if valid_at.is_some() && valid_between.is_some() {
        return Err(crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            "temporal-constraint cannot specify both valid-at and valid-between",
        ));
    }
    match (valid_at, valid_between, recorded_between) {
        (Some(at), None, None) => Ok(mneme_recall::TemporalConstraint::ValidAt { at }),
        (None, Some((start, end)), None) => {
            Ok(mneme_recall::TemporalConstraint::ValidBetween { start, end })
        }
        (None, None, Some((start, end))) => {
            Ok(mneme_recall::TemporalConstraint::RecordedBetween { start, end })
        }
        (Some(at), None, Some(recorded)) => Ok(mneme_recall::TemporalConstraint::Bitemporal {
            valid: Some((at, at)),
            recorded: Some(recorded),
        }),
        (None, Some(valid), Some(recorded)) => Ok(mneme_recall::TemporalConstraint::Bitemporal {
            valid: Some(valid),
            recorded: Some(recorded),
        }),
        _ => Err(crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::MissingField,
            "temporal-constraint must specify at least one of valid-at, valid-between, or recorded-between",
        )),
    }
}

fn validate_temporal_constraint(
    constraint: &mneme_recall::TemporalConstraint,
    path: &mneme_core::Path,
) -> crate::error::CallResult<()> {
    match *constraint {
        mneme_recall::TemporalConstraint::ValidAt { .. } => Ok(()),
        mneme_recall::TemporalConstraint::ValidBetween { start, end } if start > end => {
            Err(crate::error::ApiError::invalid_envelope(
                path.field("valid-between"),
                mneme_core::ErrorCode::TypeMismatch,
                "valid-between start timestamp must not exceed end timestamp",
            ))
        }
        mneme_recall::TemporalConstraint::RecordedBetween { start, end } if start > end => {
            Err(crate::error::ApiError::invalid_envelope(
                path.field("recorded-between"),
                mneme_core::ErrorCode::TypeMismatch,
                "recorded-between start timestamp must not exceed end timestamp",
            ))
        }
        mneme_recall::TemporalConstraint::Bitemporal {
            valid: None,
            recorded: None,
        } => Err(crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::MissingField,
            "temporal-constraint must specify at least one bound",
        )),
        mneme_recall::TemporalConstraint::Bitemporal { valid, recorded } => {
            if let Some((start, end)) = valid
                && start > end
            {
                return Err(crate::error::ApiError::invalid_envelope(
                    path.field("valid-between"),
                    mneme_core::ErrorCode::TypeMismatch,
                    "valid-between start timestamp must not exceed end timestamp",
                ));
            }
            if let Some((start, end)) = recorded
                && start > end
            {
                return Err(crate::error::ApiError::invalid_envelope(
                    path.field("recorded-between"),
                    mneme_core::ErrorCode::TypeMismatch,
                    "recorded-between start timestamp must not exceed end timestamp",
                ));
            }
            Ok(())
        }
        mneme_recall::TemporalConstraint::ValidBetween { .. }
        | mneme_recall::TemporalConstraint::RecordedBetween { .. } => Ok(()),
    }
}

fn parse_shard_search(
    value: &mneme_core::Value,
    path: &mneme_core::Path,
) -> crate::error::CallResult<mneme_recall::ShardSearchConfig> {
    let entries = checked_dict(
        value,
        &[
            "quantization",
            "rescore-top-m",
            "binary-prefilter-candidates",
        ],
        path,
    )?;
    let mut config = mneme_recall::ShardSearchConfig::default();
    if let Some(raw) = entries.get(&mneme_core::Value::symbol("quantization")) {
        let mode_path = path.field("quantization");
        let text = symbol_or_text(raw, &mode_path, "quantization")?;
        config.mode = match text {
            "int8" => mneme_recall::QuantizationMode::Int8,
            "binary-prefilter-int8" => mneme_recall::QuantizationMode::BinaryPrefilterInt8,
            "float32" => mneme_recall::QuantizationMode::Float32,
            other => {
                return Err(crate::error::ApiError::invalid_envelope(
                    mode_path,
                    mneme_core::ErrorCode::TypeMismatch,
                    format!(
                        "unsupported quantization {other:?}; expected \"int8\", \"binary-prefilter-int8\", or \"float32\""
                    ),
                ));
            }
        };
    }
    if let Some(raw) = entries.get(&mneme_core::Value::symbol("rescore-top-m")) {
        let field_path = path.field("rescore-top-m");
        let value = parse_bounded_u64(
            raw,
            field_path.clone(),
            "rescore-top-m",
            0,
            u64::from(mneme_recall::MAX_SHARD_CHUNKS),
        )?;
        config.rescore_top_m = u32::try_from(value).map_err(|_| {
            limit_error(
                field_path,
                format!(
                    "rescore-top-m must be between 0 and {}",
                    mneme_recall::MAX_SHARD_CHUNKS
                ),
            )
        })?;
    }
    if let Some(raw) = entries.get(&mneme_core::Value::symbol("binary-prefilter-candidates")) {
        let field_path = path.field("binary-prefilter-candidates");
        let value = parse_bounded_u64(
            raw,
            field_path.clone(),
            "binary-prefilter-candidates",
            0,
            u64::from(mneme_recall::MAX_SHARD_CHUNKS),
        )?;
        config.binary_prefilter_candidates = u32::try_from(value).map_err(|_| {
            limit_error(
                field_path,
                format!(
                    "binary-prefilter-candidates must be between 0 and {}",
                    mneme_recall::MAX_SHARD_CHUNKS
                ),
            )
        })?;
    }
    Ok(config)
}

fn validate_shard_search(
    config: &mneme_recall::ShardSearchConfig,
    path: &mneme_core::Path,
) -> crate::error::CallResult<()> {
    if config.rescore_top_m > mneme_recall::MAX_SHARD_CHUNKS {
        return Err(limit_error(
            path.field("rescore-top-m"),
            format!(
                "rescore-top-m must be between 0 and {}",
                mneme_recall::MAX_SHARD_CHUNKS
            ),
        ));
    }
    if config.binary_prefilter_candidates > mneme_recall::MAX_SHARD_CHUNKS {
        return Err(limit_error(
            path.field("binary-prefilter-candidates"),
            format!(
                "binary-prefilter-candidates must be between 0 and {}",
                mneme_recall::MAX_SHARD_CHUNKS
            ),
        ));
    }
    Ok(())
}

fn checked_dict<'a>(
    value: &'a mneme_core::Value,
    allowed: &[&str],
    path: &mneme_core::Path,
) -> crate::error::CallResult<&'a std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>>
{
    let values = value.as_dictionary().ok_or_else(|| {
        crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            "expected an object",
        )
    })?;
    let diagnostics = values
        .keys()
        .filter_map(
            |key| match key.as_symbol().map(mneme_core::Symbol::as_str) {
                Some(name) if allowed.contains(&name) => None,
                Some(name) => Some(mneme_core::Diagnostic::new(
                    mneme_core::Stage::Envelope,
                    mneme_core::ErrorCode::UnexpectedFieldKind,
                    path.named(name),
                    format!("unknown request member {name}"),
                )),
                None => Some(mneme_core::Diagnostic::new(
                    mneme_core::Stage::Envelope,
                    mneme_core::ErrorCode::UnexpectedFieldKind,
                    path.named(key.to_text()),
                    "request member names must be symbols",
                )),
            },
        )
        .collect::<Vec<_>>();
    if diagnostics.is_empty() {
        Ok(values)
    } else {
        Err(crate::error::ApiError::diagnostics(diagnostics))
    }
}

fn symbol_or_text<'a>(
    value: &'a mneme_core::Value,
    path: &mneme_core::Path,
    name: &str,
) -> crate::error::CallResult<&'a str> {
    if let Some(symbol) = value.as_symbol() {
        return Ok(symbol.as_str());
    }
    if let Some(text) = value.as_string() {
        return Ok(text);
    }
    Err(crate::error::ApiError::invalid_envelope(
        path.clone(),
        mneme_core::ErrorCode::TypeMismatch,
        format!("{name} must be a symbol or text"),
    ))
}

fn parse_timestamp_value(
    value: &mneme_core::Value,
    path: mneme_core::Path,
    name: &str,
) -> crate::error::CallResult<mneme_core::Timestamp> {
    let text = value.as_string().ok_or_else(|| {
        crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} must be an RFC 3339 timestamp string"),
        )
    })?;
    mneme_core::Timestamp::parse(text).map_err(|message| {
        crate::error::ApiError::invalid_envelope(
            path,
            mneme_core::ErrorCode::InvalidTimestamp,
            format!("{name}: {message}"),
        )
    })
}

fn parse_timestamp_pair(
    value: &mneme_core::Value,
    path: &mneme_core::Path,
    name: &str,
) -> crate::error::CallResult<(mneme_core::Timestamp, mneme_core::Timestamp)> {
    let items = value.as_sequence().ok_or_else(|| {
        crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} must be a 2-element sequence [from, until] of RFC 3339 timestamps"),
        )
    })?;
    if items.len() != 2 {
        return Err(crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} must contain exactly two RFC 3339 timestamps [from, until]"),
        ));
    }
    let start = parse_timestamp_value(&items[0], path.index(0), name)?;
    let end = parse_timestamp_value(&items[1], path.index(1), name)?;
    if start > end {
        return Err(crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} start timestamp must not exceed end timestamp"),
        ));
    }
    Ok((start, end))
}

fn parse_bounded_u64(
    value: &mneme_core::Value,
    path: mneme_core::Path,
    name: &str,
    min: u64,
    max: u64,
) -> crate::error::CallResult<u64> {
    let integer = value.as_integer().ok_or_else(|| {
        crate::error::ApiError::invalid_envelope(
            path.clone(),
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} must be an integer"),
        )
    })?;
    if integer < &mneme_core::SignedInteger::from(0_i64) {
        return Err(crate::error::ApiError::invalid_envelope(
            path,
            mneme_core::ErrorCode::TypeMismatch,
            format!("{name} must be a non-negative integer"),
        ));
    }
    if integer < &mneme_core::SignedInteger::from(min)
        || integer > &mneme_core::SignedInteger::from(max)
    {
        return Err(limit_error(
            path,
            format!("{name} must be between {min} and {max}"),
        ));
    }
    integer
        .to_i64()
        .and_then(|number| u64::try_from(number).ok())
        .ok_or_else(|| limit_error(path, format!("{name} must be between {min} and {max}")))
}

fn limit_error(path: mneme_core::Path, message: impl Into<String>) -> crate::error::ApiError {
    let message = message.into();
    crate::error::ApiError::new(crate::error::ApiErrorCode::Limit, message.clone()).with_diagnostic(
        mneme_core::Diagnostic::new(
            mneme_core::Stage::Envelope,
            mneme_core::ErrorCode::TypeMismatch,
            path,
            message,
        ),
    )
}

fn none_value() -> mneme_core::Value {
    mneme_core::Value::symbol("none")
}

fn query_budget_value(meta: &mneme_recall::QueryBudgetMetadata) -> mneme_core::Value {
    mneme_core::Value::symbol_dictionary([
        (
            mneme_core::Symbol::from("strategy"),
            mneme_core::Value::string(meta.strategy),
        ),
        (
            mneme_core::Symbol::from("truncated"),
            mneme_core::Value::Boolean(meta.truncated),
        ),
        (
            mneme_core::Symbol::from("original-bytes"),
            mneme_core::Value::integer(meta.original_bytes),
        ),
        (
            mneme_core::Symbol::from("selected-bytes"),
            mneme_core::Value::integer(meta.selected_bytes),
        ),
        (
            mneme_core::Symbol::from("budget-bytes"),
            mneme_core::Value::integer(meta.budget_bytes),
        ),
        (
            mneme_core::Symbol::from("hard-limit-bytes"),
            mneme_core::Value::integer(meta.hard_limit_bytes),
        ),
        (
            mneme_core::Symbol::from("segments-considered"),
            mneme_core::Value::integer(meta.segments_considered),
        ),
        (
            mneme_core::Symbol::from("segments-selected"),
            mneme_core::Value::integer(meta.segments_selected),
        ),
        (
            mneme_core::Symbol::from("terms-retained"),
            mneme_core::Value::integer(meta.terms_retained),
        ),
        (
            mneme_core::Symbol::from("terms-dropped"),
            mneme_core::Value::integer(meta.terms_dropped),
        ),
    ])
}

fn temporal_plan_value(
    plan: &mneme_recall::TemporalPlan,
    diagnostics: &mneme_recall::RecallDiagnostics,
) -> mneme_core::Value {
    let mut fields = vec![
        (
            mneme_core::Symbol::from("axis"),
            mneme_core::Value::symbol(plan.axis.name()),
        ),
        (
            mneme_core::Symbol::from("explanation"),
            mneme_core::Value::string(plan.explanation.clone()),
        ),
        (
            mneme_core::Symbol::from("cleaned-query"),
            mneme_core::Value::string(plan.cleaned_query.clone()),
        ),
        (
            mneme_core::Symbol::from("is-hard-filter"),
            mneme_core::Value::Boolean(plan.is_hard_filter),
        ),
        (
            mneme_core::Symbol::from("nodes-visited"),
            diagnostics
                .temporal_nodes_visited
                .map(mneme_core::Value::integer)
                .unwrap_or_else(none_value),
        ),
        (
            mneme_core::Symbol::from("filtered-docs"),
            diagnostics
                .temporal_filtered_docs
                .map(mneme_core::Value::integer)
                .unwrap_or_else(none_value),
        ),
    ];
    if let Some((start, end)) = plan.anchor_window {
        fields.push((
            mneme_core::Symbol::from("anchor-window"),
            mneme_core::Value::symbol_dictionary([
                (
                    mneme_core::Symbol::from("start"),
                    mneme_core::Value::string(start.to_rfc3339()),
                ),
                (
                    mneme_core::Symbol::from("end"),
                    mneme_core::Value::string(end.to_rfc3339()),
                ),
            ]),
        ));
    }
    mneme_core::Value::symbol_dictionary(fields)
}

fn shard_value(shard: &mneme_recall::ShardDiagnostics) -> mneme_core::Value {
    mneme_core::Value::symbol_dictionary([
        (
            mneme_core::Symbol::from("status"),
            mneme_core::Value::symbol(shard_status_name(shard.status)),
        ),
        (
            mneme_core::Symbol::from("quantization"),
            mneme_core::Value::symbol(shard.quantization.name()),
        ),
        (
            mneme_core::Symbol::from("rescore-top-m"),
            mneme_core::Value::integer(shard.rescore_top_m),
        ),
        (
            mneme_core::Symbol::from("chunk-count"),
            mneme_core::Value::integer(shard.chunk_count),
        ),
        (
            mneme_core::Symbol::from("scope-shards-touched"),
            mneme_core::Value::integer(shard.scope_shards_touched),
        ),
        (
            mneme_core::Symbol::from("shard-hashes"),
            mneme_core::Value::sequence(
                shard
                    .shard_hashes
                    .iter()
                    .cloned()
                    .map(mneme_core::Value::string)
                    .collect(),
            ),
        ),
        (
            mneme_core::Symbol::from("purge-reason"),
            shard
                .purge_reason
                .as_ref()
                .map(|reason| mneme_core::Value::string(reason.clone()))
                .unwrap_or_else(none_value),
        ),
    ])
}

fn rerank_value(rerank: &mneme_recall::RerankDiagnostics) -> mneme_core::Value {
    let identity = mneme_core::Value::symbol_dictionary([
        (
            mneme_core::Symbol::from("adapter-id"),
            mneme_core::Value::string(rerank.identity.adapter_id.clone()),
        ),
        (
            mneme_core::Symbol::from("model-id"),
            mneme_core::Value::string(rerank.identity.model_id.clone()),
        ),
        (
            mneme_core::Symbol::from("model-revision"),
            mneme_core::Value::string(rerank.identity.model_revision.clone()),
        ),
        (
            mneme_core::Symbol::from("artifact-digest"),
            mneme_core::Value::string(rerank.identity.artifact_digest.clone()),
        ),
    ]);
    mneme_core::Value::symbol_dictionary([
        (
            mneme_core::Symbol::from("contract-version"),
            mneme_core::Value::string(mneme_recall::RERANKER_CONTRACT_VERSION),
        ),
        (mneme_core::Symbol::from("identity"), identity),
        (
            mneme_core::Symbol::from("identity-digest"),
            mneme_core::Value::string(rerank.identity_digest.clone()),
        ),
        (
            mneme_core::Symbol::from("status"),
            mneme_core::Value::symbol(rerank.status.name()),
        ),
        (
            mneme_core::Symbol::from("candidates-submitted"),
            mneme_core::Value::integer(rerank.candidates_submitted),
        ),
        (
            mneme_core::Symbol::from("candidates-reranked"),
            mneme_core::Value::integer(rerank.candidates_reranked),
        ),
        (
            mneme_core::Symbol::from("candidates-filtered-min-score"),
            mneme_core::Value::integer(rerank.candidates_filtered_min_score),
        ),
        (
            mneme_core::Symbol::from("query-truncated"),
            mneme_core::Value::Boolean(rerank.query_truncated),
        ),
        (
            mneme_core::Symbol::from("reason"),
            rerank
                .reason
                .as_ref()
                .map(|reason| mneme_core::Value::string(reason.clone()))
                .unwrap_or_else(none_value),
        ),
    ])
}

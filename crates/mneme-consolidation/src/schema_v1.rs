//! Versioned `mneme.extractor-schema.v1` grammar-constrained extraction contract
//! and 4-gate post-decode verification pipeline.
//!
//! Defines:
//! - Canonical JSON Schema (Draft 2020-12, `strict: true`) and matching
//!   llama.cpp-compatible GBNF grammar bound by canonical BLAKE3 `grammar_digest`
//!   (`blake3:<64 hex>`).
//! - Structured schema fields:
//!   - `claims[]`: `{ predicate, subject, object, posture, source_span: { start_byte, end_byte }, quote, confidence_milli }`
//!   - `entities[]`: `{ canonical_name, kind, aliases[] }`
//!   - `metric_bounds[]`: optional `{ metric, unit, op, lower_scaled, upper_scaled, scale }`
//! - Deterministic 4-gate post-decode verification pipeline:
//!   1. Strict `UniqueJson` duplicate-key, NaN/Inf, and integer-range rejection.
//!   2. Exact `SourceRevision` UTF-8 byte-span + verbatim `quote` verification.
//!   3. `read_set` lineage tagging + Wave 16 `check_warrant_conservation` enforcement.
//!   4. Strict `Proposed`-only non-promotion + `extractor:<model_digest>:<grammar_digest>`
//!      producer attribution for Wave 16 `CalibrationLedger`.
// Octet structural exception: schema builders and verification pipeline are cohesive

use serde::{Deserialize, Serialize};

/// Canonical version identifier for `mneme.extractor-schema.v1`.
pub const EXTRACTOR_SCHEMA_V1_VERSION: &str = "mneme.extractor-schema.v1";

/// JSON Schema name sent in `response_format.json_schema.name`.
pub const EXTRACTOR_SCHEMA_V1_JSON_NAME: &str = "mneme_extractor_schema_v1";

/// Maximum claims accepted in one `mneme.extractor-schema.v1` response.
pub const MAX_SCHEMA_V1_CLAIMS: u32 = 32;
/// Maximum entities accepted in one `mneme.extractor-schema.v1` response.
pub const MAX_SCHEMA_V1_ENTITIES: u32 = 32;
/// Maximum metric bounds accepted in one `mneme.extractor-schema.v1` response.
pub const MAX_SCHEMA_V1_METRIC_BOUNDS: u32 = 16;
/// Maximum aliases per extracted entity.
pub const MAX_ENTITY_ALIASES: u32 = 16;
/// Maximum UTF-8 byte length for one claim quote.
pub const MAX_SCHEMA_V1_QUOTE_BYTES: u64 = 1_024;
/// Maximum UTF-8 byte length for labels, predicates, subjects, and units.
pub const MAX_SCHEMA_V1_LABEL_BYTES: u64 = 256;
/// Maximum UTF-8 byte length for claim objects.
pub const MAX_SCHEMA_V1_OBJECT_BYTES: u64 = 1_024;
/// Maximum milli-confidence (`1000` = 1.000).
pub const CONFIDENCE_MILLI_SCALE: u64 = 1_000;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Format canonical Wave 16 `CalibrationLedger` producer attribution for a
/// grammar-constrained model extractor: `extractor:<model_digest>:<grammar_digest>`.
pub fn extractor_producer_id(model_digest: &str, grammar_digest: &str) -> String {
    format!("extractor:{model_digest}:{grammar_digest}")
}

/// Canonical `blake3:<64 lowercase hex>` digest helper.
pub fn blake3_digest(bytes: &[u8]) -> String {
    let hash = mneme_core::HashAlgorithm::Blake3.hash_bytes(bytes);
    let mut out = String::with_capacity("blake3:".len() + hash.len() * 2);
    out.push_str("blake3:");
    for byte in hash {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}

/// Versioned `mneme.extractor-schema.v1` contract carrying the canonical JSON
/// Schema, llama.cpp GBNF grammar, and BLAKE3 digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractorSchemaV1 {
    pub schema_version: String,
    pub gbnf_grammar: String,
    pub json_schema: serde_json::Value,
    pub json_schema_canonical: String,
    /// Canonical `blake3:<64 hex>` digest of `gbnf_grammar`.
    pub grammar_digest: String,
    /// Canonical `blake3:<64 hex>` digest of `json_schema_canonical`.
    pub schema_digest: String,
}

impl ExtractorSchemaV1 {
    /// Build the canonical deterministic `mneme.extractor-schema.v1` artifact.
    pub fn canonical() -> Self {
        let gbnf_grammar = build_extractor_schema_v1_gbnf();
        let json_schema = build_extractor_schema_v1_json_schema();
        let json_schema_canonical = canonical_json(&json_schema);
        let grammar_digest = blake3_digest(gbnf_grammar.as_bytes());
        let schema_digest = blake3_digest(json_schema_canonical.as_bytes());
        ExtractorSchemaV1 {
            schema_version: EXTRACTOR_SCHEMA_V1_VERSION.to_owned(),
            gbnf_grammar,
            json_schema,
            json_schema_canonical,
            grammar_digest,
            schema_digest,
        }
    }

    /// Build the [`mneme_recall::inference::GrammarConstraint`] for worker capability
    /// negotiation and constrained decoding request injection.
    pub fn grammar_constraint(&self) -> mneme_recall::inference::GrammarConstraint {
        mneme_recall::inference::GrammarConstraint {
            schema_name: EXTRACTOR_SCHEMA_V1_JSON_NAME.to_owned(),
            json_schema: Some(self.json_schema.clone()),
            gbnf_grammar: Some(self.gbnf_grammar.clone()),
            grammar_digest: self.grammar_digest.clone(),
        }
    }
}

/// Half-open UTF-8 byte span `[start_byte, end_byte)` emitted in `mneme.extractor-schema.v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaV1SourceSpan {
    pub start_byte: u64,
    pub end_byte: u64,
}

/// One extracted claim under `mneme.extractor-schema.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaV1Claim {
    pub predicate: String,
    pub subject: String,
    pub object: String,
    pub posture: String,
    pub source_span: SchemaV1SourceSpan,
    pub quote: String,
    pub confidence_milli: u16,
}

/// One extracted entity under `mneme.extractor-schema.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaV1Entity {
    pub canonical_name: String,
    pub kind: String,
    pub aliases: Vec<String>,
}

/// One optional extracted quantitative metric bound under `mneme.extractor-schema.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaV1MetricBound {
    pub metric: String,
    pub unit: String,
    pub op: String,
    pub lower_scaled: Option<i64>,
    pub upper_scaled: Option<i64>,
    pub scale: u32,
}

/// Canonical wire payload for `mneme.extractor-schema.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractorSchemaV1Payload {
    pub claims: Vec<SchemaV1Claim>,
    pub entities: Vec<SchemaV1Entity>,
    #[serde(default)]
    pub metric_bounds: Vec<SchemaV1MetricBound>,
}

/// Typed failure taxonomy recorded in [`ConsolidationExtractionReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExtractionFailureKind {
    /// Backend lacks required JSON Schema or GBNF grammar support (fail-closed).
    WorkerUnavailable,
    /// Output was not valid UTF-8 / RFC 8259 JSON or contained Markdown fences.
    MalformedJson,
    /// Output contained duplicate JSON object keys (`UniqueJson` gate).
    DuplicateKey,
    /// JSON violated `mneme.extractor-schema.v1` structural or value bounds.
    SchemaViolation,
    /// Cited `source_span` was out-of-bounds, split UTF-8, or mismatched `quote`.
    HallucinatedCitation,
    /// Claim violated Wave 16 `check_warrant_conservation` (posture escalation,
    /// belief inflation, taint, missing grounding, or self-citation).
    WarrantViolation,
}

impl ExtractionFailureKind {
    pub const fn code(self) -> &'static str {
        match self {
            ExtractionFailureKind::WorkerUnavailable => "worker_unavailable",
            ExtractionFailureKind::MalformedJson => "malformed_json",
            ExtractionFailureKind::DuplicateKey => "duplicate_key",
            ExtractionFailureKind::SchemaViolation => "schema_violation",
            ExtractionFailureKind::HallucinatedCitation => "hallucinated_citation",
            ExtractionFailureKind::WarrantViolation => "warrant_violation",
        }
    }
}

/// Content-free diagnostic for one rejected item or payload during verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionRejection {
    pub kind: ExtractionFailureKind,
    pub item_index: Option<usize>,
    pub detail: String,
}

/// One verified, grounded, strictly-`Proposed` claim ready for workspace commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedExtractedClaim {
    pub predicate: String,
    pub subject: String,
    pub object: String,
    pub span: mneme_core::SourceSpan,
    pub quote: String,
    pub confidence_milli: u16,
    /// Exact input `SourceRevision` `RecordId`s grounding this extraction.
    pub read_set: Vec<mneme_core::RecordId>,
    /// Always strictly `Lifecycle::Proposed` (never auto-promoted).
    pub lifecycle: mneme_core::Lifecycle,
    /// Always `extractor:<model_digest>:<grammar_digest>` for `CalibrationLedger`.
    pub producer_id: String,
    /// Any Wave 16 warrant violations recorded if downgraded under non-strict mode.
    pub warrant_violations: Vec<mneme_memory::WarrantViolation>,
}

/// Complete deterministic accounting report from verifying one extractor response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationExtractionReport {
    pub schema_version: String,
    pub grammar_digest: String,
    pub producer_id: String,
    pub admitted_claims: Vec<AdmittedExtractedClaim>,
    pub entities: Vec<SchemaV1Entity>,
    pub metric_bounds: Vec<SchemaV1MetricBound>,
    pub rejections: Vec<ExtractionRejection>,
    pub malformed_count: u64,
    pub hallucinated_citation_count: u64,
    pub warrant_violation_count: u64,
}

impl ConsolidationExtractionReport {
    /// Record a fail-closed `WorkerUnavailable` outcome (no fallback to unconstrained sampling).
    pub fn worker_unavailable(
        schema: &ExtractorSchemaV1,
        model_digest: &str,
        reason: String,
    ) -> Self {
        ConsolidationExtractionReport {
            schema_version: schema.schema_version.clone(),
            grammar_digest: schema.grammar_digest.clone(),
            producer_id: extractor_producer_id(model_digest, &schema.grammar_digest),
            admitted_claims: Vec::new(),
            entities: Vec::new(),
            metric_bounds: Vec::new(),
            rejections: vec![ExtractionRejection {
                kind: ExtractionFailureKind::WorkerUnavailable,
                item_index: None,
                detail: reason,
            }],
            malformed_count: 0,
            hallucinated_citation_count: 0,
            warrant_violation_count: 0,
        }
    }
}

/// Pinned source context supplied to the 4-gate post-decode verification pipeline.
#[derive(Clone, Debug)]
pub struct SourceVerificationContext<'a> {
    pub source_id: mneme_core::RecordId,
    pub source_revision: mneme_core::RevisionId,
    /// Exact committed UTF-8 bytes of the pinned `SourceRevision`.
    pub source_bytes: &'a [u8],
    /// Grounding `PremiseWarrant`s for the input source(s) (Wave 16 warrant conservation).
    pub premise_warrants: Vec<mneme_memory::PremiseWarrant>,
    /// Canonical digest of the extractor model artifact.
    pub model_digest: String,
    /// When `true`, any Wave 16 warrant-conservation escalation/laundering
    /// violation refuses the offending claim outright (`0` laundered admissions).
    pub refuse_warrant_laundering: bool,
}

/// Execute all four deterministic Rust verification gates over raw model JSON
/// bytes conforming to `mneme.extractor-schema.v1`:
///
/// 1. **Strict `UniqueJson` gate:** rejects Markdown fences, duplicate keys (at
///    any depth, including Unicode-escaped keys), NaN/Inf, and out-of-range integers.
/// 2. **Exact source-span + quote gate:** verifies `source_span` is on valid
///    UTF-8 boundaries inside `source_bytes` (`mneme-kernel::extent`) and
///    matches `quote` byte-for-byte.
/// 3. **Read-set lineage & Wave 16 `check_warrant_conservation` gate:** tags
///    exact input `SourceRevision` IDs in `read_set` and enforces warrant
///    conservation (no posture escalation, belief inflation, self-citation, or
///    unqualified acceptance over disputed/drifted premises).
/// 4. **Strict `Proposed`-only non-promotion & `CalibrationLedger` attribution:**
///    emits strictly `Lifecycle::Proposed` claims attributed to
///    `extractor:<model_digest>:<grammar_digest>`.
pub fn verify_and_admit_schema_v1(
    raw_json_bytes: &[u8],
    schema: &ExtractorSchemaV1,
    ctx: &SourceVerificationContext<'_>,
) -> ConsolidationExtractionReport {
    let producer_id = extractor_producer_id(&ctx.model_digest, &schema.grammar_digest);
    let mut report = ConsolidationExtractionReport {
        schema_version: schema.schema_version.clone(),
        grammar_digest: schema.grammar_digest.clone(),
        producer_id: producer_id.clone(),
        admitted_claims: Vec::new(),
        entities: Vec::new(),
        metric_bounds: Vec::new(),
        rejections: Vec::new(),
        malformed_count: 0,
        hallucinated_citation_count: 0,
        warrant_violation_count: 0,
    };

    // Gate 1a: UTF-8 and no Markdown fences.
    let Ok(raw_text) = std::str::from_utf8(raw_json_bytes) else {
        report.malformed_count = 1;
        report.rejections.push(ExtractionRejection {
            kind: ExtractionFailureKind::MalformedJson,
            item_index: None,
            detail: "extractor output is not valid UTF-8".to_owned(),
        });
        return report;
    };
    if raw_text.trim_start().starts_with("```") {
        report.malformed_count = 1;
        report.rejections.push(ExtractionRejection {
            kind: ExtractionFailureKind::MalformedJson,
            item_index: None,
            detail: "extractor output contained forbidden Markdown code fences".to_owned(),
        });
        return report;
    }

    // Gate 1b: Strict `UniqueJson` duplicate-key, finite-number, and range check.
    if let Err(err) = mneme_recall::inference::validate_unique_json(raw_json_bytes) {
        let kind = match err {
            mneme_recall::inference::UniqueJsonError::DuplicateKey { .. } => {
                ExtractionFailureKind::DuplicateKey
            }
            mneme_recall::inference::UniqueJsonError::NonFiniteOrOutOfRangeNumber { .. }
            | mneme_recall::inference::UniqueJsonError::DepthExceeded { .. } => {
                ExtractionFailureKind::SchemaViolation
            }
            mneme_recall::inference::UniqueJsonError::InvalidUtf8
            | mneme_recall::inference::UniqueJsonError::Syntax(_) => {
                ExtractionFailureKind::MalformedJson
            }
        };
        report.malformed_count = 1;
        report.rejections.push(ExtractionRejection {
            kind,
            item_index: None,
            detail: err.to_string(),
        });
        return report;
    }

    // Gate 1c: Strict `deny_unknown_fields` deserialization and finite bounds check.
    let payload: ExtractorSchemaV1Payload = match serde_json::from_slice(raw_json_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            report.malformed_count = 1;
            report.rejections.push(ExtractionRejection {
                kind: ExtractionFailureKind::SchemaViolation,
                item_index: None,
                detail: format!("payload failed mneme.extractor-schema.v1 validation: {err}"),
            });
            return report;
        }
    };

    if let Err(reason) = validate_payload_bounds(&payload) {
        report.malformed_count = 1;
        report.rejections.push(ExtractionRejection {
            kind: ExtractionFailureKind::SchemaViolation,
            item_index: None,
            detail: reason,
        });
        return report;
    }

    let Ok(source_str) = std::str::from_utf8(ctx.source_bytes) else {
        report.hallucinated_citation_count = report.hallucinated_citation_count.saturating_add(1);
        report.rejections.push(ExtractionRejection {
            kind: ExtractionFailureKind::HallucinatedCitation,
            item_index: None,
            detail: "pinned SourceRevision bytes are not valid UTF-8".to_owned(),
        });
        return report;
    };

    // Build exact read-set from input SourceRevision + premise warrants.
    let mut read_set_ids = std::collections::BTreeSet::new();
    read_set_ids.insert(ctx.source_id);
    for premise in &ctx.premise_warrants {
        read_set_ids.insert(premise.record_id);
    }
    let read_set: Vec<mneme_core::RecordId> = read_set_ids.into_iter().collect();

    for (idx, claim) in payload.claims.iter().enumerate() {
        // Gate 2: Exact UTF-8 byte-span + verbatim quote verification against SourceRevision bytes.
        let verified_span =
            match verify_exact_span_and_quote(source_str, claim.source_span, &claim.quote) {
                Ok(span) => span,
                Err(reason) => {
                    report.hallucinated_citation_count =
                        report.hallucinated_citation_count.saturating_add(1);
                    report.rejections.push(ExtractionRejection {
                        kind: ExtractionFailureKind::HallucinatedCitation,
                        item_index: Some(idx),
                        detail: reason,
                    });
                    continue;
                }
            };

        // Gate 3: Wave 16 `check_warrant_conservation` anti-laundering check.
        let claimed_posture = match parse_epistemic_posture(&claim.posture) {
            Ok(posture) => posture,
            Err(reason) => {
                report.malformed_count = report.malformed_count.saturating_add(1);
                report.rejections.push(ExtractionRejection {
                    kind: ExtractionFailureKind::SchemaViolation,
                    item_index: Some(idx),
                    detail: reason,
                });
                continue;
            }
        };
        let candidate = mneme_memory::DerivedClaimCandidate {
            candidate_id: None,
            claimed_posture,
            claimed_belief_num: u128::from(claim.confidence_milli),
            claimed_belief_denom: u128::from(CONFIDENCE_MILLI_SCALE),
            read_set: read_set.clone(),
        };
        let decision = mneme_memory::check_warrant_conservation(&ctx.premise_warrants, &candidate);

        // Strict non-promotion: an extractor can NEVER emit `Accepted` claims;
        // any attempt to claim `Accepted` or escalate above premise warrant is
        // flagged as a warrant violation.
        let warrant_violations = match decision {
            mneme_memory::WarrantDecision::Admitted => {
                if claimed_posture == mneme_memory::EpistemicPosture::Accepted {
                    report.warrant_violation_count =
                        report.warrant_violation_count.saturating_add(1);
                    let violation = mneme_memory::WarrantViolation::PostureEscalation {
                        claimed: claimed_posture,
                        max_allowed: mneme_memory::EpistemicPosture::UnverifiedProposal,
                    };
                    if ctx.refuse_warrant_laundering {
                        report.rejections.push(ExtractionRejection {
                            kind: ExtractionFailureKind::WarrantViolation,
                            item_index: Some(idx),
                            detail: "extractor attempted to auto-promote claim to Accepted posture"
                                .to_owned(),
                        });
                        continue;
                    }
                    vec![violation]
                } else {
                    Vec::new()
                }
            }
            mneme_memory::WarrantDecision::Refused { violations } => {
                report.warrant_violation_count = report.warrant_violation_count.saturating_add(1);
                report.rejections.push(ExtractionRejection {
                    kind: ExtractionFailureKind::WarrantViolation,
                    item_index: Some(idx),
                    detail: format!(
                        "warrant conservation refused claim: {} violation(s)",
                        violations.len()
                    ),
                });
                continue;
            }
            mneme_memory::WarrantDecision::DowngradedToProposed { violations } => {
                report.warrant_violation_count = report.warrant_violation_count.saturating_add(1);
                if ctx.refuse_warrant_laundering {
                    report.rejections.push(ExtractionRejection {
                        kind: ExtractionFailureKind::WarrantViolation,
                        item_index: Some(idx),
                        detail: format!(
                            "warrant conservation rejected laundering escalation: {} violation(s)",
                            violations.len()
                        ),
                    });
                    continue;
                }
                violations
            }
        };

        // Gate 4: Strict `Proposed`-only admission with `extractor:<model>:<grammar>` attribution.
        report.admitted_claims.push(AdmittedExtractedClaim {
            predicate: claim.predicate.clone(),
            subject: claim.subject.clone(),
            object: claim.object.clone(),
            span: verified_span,
            quote: claim.quote.clone(),
            confidence_milli: claim.confidence_milli,
            read_set: read_set.clone(),
            lifecycle: mneme_core::Lifecycle::Proposed,
            producer_id: producer_id.clone(),
            warrant_violations,
        });
    }

    report.entities = payload.entities;
    report.metric_bounds = payload.metric_bounds;
    report
}

/// Record and revision identifiers for turning one admitted extracted claim into
/// strictly `Proposed` assertion + evidence drafts.
#[derive(Clone, Debug)]
pub struct ProposedClaimDraftContext<'a> {
    pub scope: &'a mneme_core::ScopeId,
    pub subject: mneme_core::RecordId,
    pub source_id: mneme_core::RecordId,
    pub source_revision: mneme_core::RevisionId,
    pub assertion_id: mneme_core::RecordId,
    pub assertion_revision: mneme_core::RevisionId,
    pub evidence_id: mneme_core::RecordId,
    pub evidence_revision: mneme_core::RevisionId,
}

/// Build strictly `Proposed` assertion + evidence [`mneme_store::RecordDraft`]s
/// from one admitted claim, carrying `read-set` lineage, `confidence` (ppm),
/// and `asserted_by = extractor:<model_digest>:<grammar_digest>` for Wave 16
/// `CalibrationLedger` tracking.
pub fn build_proposed_drafts_for_admitted_claim(
    ctx: &ProposedClaimDraftContext<'_>,
    claim: &AdmittedExtractedClaim,
    schema: &ExtractorSchemaV1,
) -> (mneme_store::RecordDraft, mneme_store::RecordDraft) {
    let evidence = mneme_memory::build_evidence(
        ctx.evidence_id,
        ctx.evidence_revision,
        ctx.scope,
        mneme_memory::EvidenceOptions {
            assertion: ctx.assertion_id,
            source: ctx.source_id,
            source_revision: ctx.source_revision,
            span: Some(claim.span),
            anchor: None,
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::ModelExtraction,
            ancestry: &[],
        },
    );

    let mut assertion = mneme_memory::build_proposed_assertion(
        ctx.assertion_id,
        ctx.assertion_revision,
        ctx.scope,
        mneme_memory::ProposedAssertionOptions {
            subject: ctx.subject,
            predicate: &claim.predicate,
            value: mneme_core::Value::string(claim.object.clone()),
            stance: mneme_memory::Stance::Hypothesis,
            origin: mneme_core::Origin::ModelExtraction,
            asserted_by: &claim.producer_id,
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &[mneme_core::Reference::local(
                ctx.evidence_id,
                mneme_core::RecordKind::Evidence,
            )],
            extraction: Some((&claim.producer_id, &schema.grammar_digest)),
            superseded_by: None,
        },
    );

    // Populate Wave 16 `read-set` lineage with exact pinned input SourceRevision references.
    let read_set_refs: Vec<mneme_core::Value> = claim
        .read_set
        .iter()
        .map(|&record_id| {
            if record_id == ctx.source_id {
                mneme_core::Reference::pinned(
                    ctx.source_id,
                    ctx.source_revision,
                    mneme_core::RecordKind::SourceRevision,
                )
                .to_value()
            } else {
                mneme_core::Reference::local(record_id, mneme_core::RecordKind::SourceRevision)
                    .to_value()
            }
        })
        .collect();
    assertion.payload.insert(
        mneme_core::Symbol::from(mneme_memory::READ_SET_FIELD),
        mneme_core::Value::sequence(read_set_refs),
    );
    // Record exact milli-confidence scaled to [0.0, 1.0] string for Wave 16 CalibrationLedger.
    let conf_thousandths = format!(
        "{}.{:03}",
        claim.confidence_milli / 1000,
        claim.confidence_milli % 1000
    );
    assertion.payload.insert(
        mneme_core::Symbol::from("confidence"),
        mneme_core::Value::string(conf_thousandths),
    );
    assertion.payload.insert(
        mneme_core::Symbol::from("x-schema-version"),
        mneme_core::Value::string(schema.schema_version.clone()),
    );
    assertion.payload.insert(
        mneme_core::Symbol::from("x-grammar-digest"),
        mneme_core::Value::string(schema.grammar_digest.clone()),
    );

    (evidence, assertion)
}

fn verify_exact_span_and_quote(
    source_str: &str,
    span: SchemaV1SourceSpan,
    quote: &str,
) -> Result<mneme_core::SourceSpan, String> {
    if quote.trim().is_empty() {
        return Err("extracted claim quote is empty or whitespace-only".to_owned());
    }
    let source_len =
        u64::try_from(source_str.len()).map_err(|_| "source length exceeds u64".to_owned())?;
    if !mneme_kernel::extent::span_in_text(span.start_byte, span.end_byte, source_len) {
        return Err(format!(
            "source_span [{}..{}) violates source extent (len={source_len})",
            span.start_byte, span.end_byte
        ));
    }
    if span.start_byte >= span.end_byte {
        return Err("source_span must be non-empty (start_byte < end_byte)".to_owned());
    }
    let start = usize::try_from(span.start_byte)
        .map_err(|_| "source_span.start_byte exceeds host usize".to_owned())?;
    let end = usize::try_from(span.end_byte)
        .map_err(|_| "source_span.end_byte exceeds host usize".to_owned())?;
    if !source_str.is_char_boundary(start) || !source_str.is_char_boundary(end) {
        return Err("source_span does not fall on valid UTF-8 character boundaries".to_owned());
    }
    let Some(actual_slice) = source_str.get(start..end) else {
        return Err("source_span slice out of bounds".to_owned());
    };
    if actual_slice != quote {
        return Err("extracted quote does not match exact SourceRevision byte slice".to_owned());
    }
    let inclusive_end = span
        .end_byte
        .checked_sub(1)
        .ok_or_else(|| "empty source_span".to_owned())?;
    mneme_core::SourceSpan::new(span.start_byte, inclusive_end).map_err(str::to_owned)
}

fn parse_epistemic_posture(value: &str) -> Result<mneme_memory::EpistemicPosture, String> {
    match value {
        "unknown" => Ok(mneme_memory::EpistemicPosture::Unknown),
        "unverified_proposal" | "proposed" | "hypothesis" => {
            Ok(mneme_memory::EpistemicPosture::UnverifiedProposal)
        }
        "regime_drifted" => Ok(mneme_memory::EpistemicPosture::RegimeDrifted),
        "disputed" => Ok(mneme_memory::EpistemicPosture::Disputed),
        "accepted" => Ok(mneme_memory::EpistemicPosture::Accepted),
        other => Err(format!("unsupported epistemic posture '{other}'")),
    }
}

fn validate_payload_bounds(payload: &ExtractorSchemaV1Payload) -> Result<(), String> {
    if payload.claims.len() > MAX_SCHEMA_V1_CLAIMS as usize {
        return Err("claims count exceeds MAX_SCHEMA_V1_CLAIMS".to_owned());
    }
    if payload.entities.len() > MAX_SCHEMA_V1_ENTITIES as usize {
        return Err("entities count exceeds MAX_SCHEMA_V1_ENTITIES".to_owned());
    }
    if payload.metric_bounds.len() > MAX_SCHEMA_V1_METRIC_BOUNDS as usize {
        return Err("metric_bounds count exceeds MAX_SCHEMA_V1_METRIC_BOUNDS".to_owned());
    }
    for claim in &payload.claims {
        check_nonempty_bounded(
            &claim.predicate,
            MAX_SCHEMA_V1_LABEL_BYTES,
            "claim.predicate",
        )?;
        check_nonempty_bounded(&claim.subject, MAX_SCHEMA_V1_LABEL_BYTES, "claim.subject")?;
        check_nonempty_bounded(&claim.object, MAX_SCHEMA_V1_OBJECT_BYTES, "claim.object")?;
        check_nonempty_bounded(&claim.quote, MAX_SCHEMA_V1_QUOTE_BYTES, "claim.quote")?;
        if u64::from(claim.confidence_milli) > CONFIDENCE_MILLI_SCALE {
            return Err(format!(
                "claim.confidence_milli {} exceeds {CONFIDENCE_MILLI_SCALE}",
                claim.confidence_milli
            ));
        }
    }
    for entity in &payload.entities {
        check_nonempty_bounded(
            &entity.canonical_name,
            MAX_SCHEMA_V1_LABEL_BYTES,
            "entity.canonical_name",
        )?;
        check_nonempty_bounded(&entity.kind, MAX_SCHEMA_V1_LABEL_BYTES, "entity.kind")?;
        if entity.aliases.len() > MAX_ENTITY_ALIASES as usize {
            return Err("entity.aliases count exceeds MAX_ENTITY_ALIASES".to_owned());
        }
        for alias in &entity.aliases {
            check_nonempty_bounded(alias, MAX_SCHEMA_V1_LABEL_BYTES, "entity.alias")?;
        }
    }
    for bound in &payload.metric_bounds {
        check_nonempty_bounded(
            &bound.metric,
            MAX_SCHEMA_V1_LABEL_BYTES,
            "metric_bound.metric",
        )?;
        check_nonempty_bounded(&bound.unit, MAX_SCHEMA_V1_LABEL_BYTES, "metric_bound.unit")?;
        if !matches!(
            bound.op.as_str(),
            "eq" | "lt" | "le" | "gt" | "ge" | "between"
        ) {
            return Err(format!("unsupported metric_bound.op '{}'", bound.op));
        }
        if bound.scale == 0 {
            return Err("metric_bound.scale must be positive".to_owned());
        }
        if let (Some(lo), Some(hi)) = (bound.lower_scaled, bound.upper_scaled)
            && lo > hi
        {
            return Err("metric_bound lower_scaled exceeds upper_scaled".to_owned());
        }
    }
    Ok(())
}

fn check_nonempty_bounded(text: &str, max_bytes: u64, field: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    let len = u64::try_from(text.len()).map_err(|_| format!("{field} length exceeds u64"))?;
    if len > max_bytes {
        return Err(format!("{field} exceeds {max_bytes}-byte bound"));
    }
    Ok(())
}

/// Emit the deterministic llama.cpp-compatible GBNF grammar for `mneme.extractor-schema.v1`.
pub fn build_extractor_schema_v1_gbnf() -> String {
    let claim_tail = MAX_SCHEMA_V1_CLAIMS.saturating_sub(1);
    let entity_tail = MAX_SCHEMA_V1_ENTITIES.saturating_sub(1);
    let alias_tail = MAX_ENTITY_ALIASES.saturating_sub(1);
    let metric_tail = MAX_SCHEMA_V1_METRIC_BOUNDS.saturating_sub(1);

    let mut g = String::with_capacity(2_560);
    g.push_str(
        "root ::= ws \"{\" ws \"\\\"claims\\\"\" ws \":\" ws claim-list \
         ws \",\" ws \"\\\"entities\\\"\" ws \":\" ws entity-list \
         opt-metric-bounds? ws \"}\" ws\n",
    );
    g.push_str(&format!(
        "claim-list ::= \"[\" ws (claim-item (ws \",\" ws claim-item){{0,{claim_tail}}})? ws \"]\"\n"
    ));
    g.push_str(&format!(
        "entity-list ::= \"[\" ws (entity-item (ws \",\" ws entity-item){{0,{entity_tail}}})? ws \"]\"\n"
    ));
    g.push_str(&format!(
        "alias-list ::= \"[\" ws (label-string (ws \",\" ws label-string){{0,{alias_tail}}})? ws \"]\"\n"
    ));
    g.push_str(
        "opt-metric-bounds ::= ws \",\" ws \"\\\"metric_bounds\\\"\" ws \":\" ws metric-bound-list\n",
    );
    g.push_str(&format!(
        "metric-bound-list ::= \"[\" ws (metric-bound-item (ws \",\" ws metric-bound-item){{0,{metric_tail}}})? ws \"]\"\n"
    ));
    g.push_str(
        "claim-item ::= \"{\" ws \
         \"\\\"predicate\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"subject\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"object\\\"\" ws \":\" ws object-string \
         ws \",\" ws \"\\\"posture\\\"\" ws \":\" ws posture-enum \
         ws \",\" ws \"\\\"source_span\\\"\" ws \":\" ws source-span \
         ws \",\" ws \"\\\"quote\\\"\" ws \":\" ws quote-string \
         ws \",\" ws \"\\\"confidence_milli\\\"\" ws \":\" ws confidence-milli \
         ws \"}\"\n",
    );
    g.push_str(
        "source-span ::= \"{\" ws \"\\\"start_byte\\\"\" ws \":\" ws uint-num \
         ws \",\" ws \"\\\"end_byte\\\"\" ws \":\" ws uint-num ws \"}\"\n",
    );
    g.push_str(
        "entity-item ::= \"{\" ws \
         \"\\\"canonical_name\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"kind\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"aliases\\\"\" ws \":\" ws alias-list \
         ws \"}\"\n",
    );
    g.push_str(
        "metric-bound-item ::= \"{\" ws \
         \"\\\"metric\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"unit\\\"\" ws \":\" ws label-string \
         ws \",\" ws \"\\\"op\\\"\" ws \":\" ws metric-op \
         ws \",\" ws \"\\\"lower_scaled\\\"\" ws \":\" ws opt-int-num \
         ws \",\" ws \"\\\"upper_scaled\\\"\" ws \":\" ws opt-int-num \
         ws \",\" ws \"\\\"scale\\\"\" ws \":\" ws pos-uint-num \
         ws \"}\"\n",
    );
    g.push_str(
        "posture-enum ::= \"\\\"unknown\\\"\" | \"\\\"unverified_proposal\\\"\" | \"\\\"proposed\\\"\" | \"\\\"hypothesis\\\"\" | \"\\\"disputed\\\"\" | \"\\\"regime_drifted\\\"\" | \"\\\"accepted\\\"\"\n",
    );
    g.push_str(
        "metric-op ::= \"\\\"eq\\\"\" | \"\\\"lt\\\"\" | \"\\\"le\\\"\" | \"\\\"gt\\\"\" | \"\\\"ge\\\"\" | \"\\\"between\\\"\"\n",
    );
    g.push_str("confidence-milli ::= \"1000\" | [1-9] [0-9]{0,2} | \"0\"\n");
    g.push_str("uint-num ::= \"0\" | [1-9] [0-9]{0,18}\n");
    g.push_str("pos-uint-num ::= [1-9] [0-9]{0,9}\n");
    g.push_str("opt-int-num ::= \"null\" | \"-\"? uint-num\n");
    g.push_str(&format!(
        "label-string ::= \"\\\"\" json-char{{1,{MAX_SCHEMA_V1_LABEL_BYTES}}} \"\\\"\"\n"
    ));
    g.push_str(&format!(
        "object-string ::= \"\\\"\" json-char{{1,{MAX_SCHEMA_V1_OBJECT_BYTES}}} \"\\\"\"\n"
    ));
    g.push_str(&format!(
        "quote-string ::= \"\\\"\" json-char{{1,{MAX_SCHEMA_V1_QUOTE_BYTES}}} \"\\\"\"\n"
    ));
    g.push_str(
        "json-char ::= [^\"\\\\\\x7F\\x00-\\x1F] | \"\\\\\" ([\"\\\\/bfnrt] | \"u\" [0-9a-fA-F]{4})\n",
    );
    g.push_str("ws ::= [ \\t\\n\\r]{0,16}\n");
    g
}

/// Build the canonical strict JSON Schema (Draft 2020-12) for `mneme.extractor-schema.v1`.
pub fn build_extractor_schema_v1_json_schema() -> serde_json::Value {
    let label_schema = serde_json::json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAX_SCHEMA_V1_LABEL_BYTES
    });
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("https://mneme.onixresearch.dev/schemas/{EXTRACTOR_SCHEMA_V1_VERSION}.json"),
        "title": EXTRACTOR_SCHEMA_V1_VERSION,
        "type": "object",
        "additionalProperties": false,
        "required": ["claims", "entities"],
        "properties": {
            "claims": {
                "type": "array",
                "maxItems": MAX_SCHEMA_V1_CLAIMS,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["predicate", "subject", "object", "posture", "source_span", "quote", "confidence_milli"],
                    "properties": {
                        "predicate": label_schema,
                        "subject": label_schema,
                        "object": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_SCHEMA_V1_OBJECT_BYTES
                        },
                        "posture": {
                            "type": "string",
                            "enum": ["unknown", "unverified_proposal", "proposed", "hypothesis", "disputed", "regime_drifted", "accepted"]
                        },
                        "source_span": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["start_byte", "end_byte"],
                            "properties": {
                                "start_byte": { "type": "integer", "minimum": 0 },
                                "end_byte": { "type": "integer", "minimum": 1 }
                            }
                        },
                        "quote": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_SCHEMA_V1_QUOTE_BYTES
                        },
                        "confidence_milli": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": CONFIDENCE_MILLI_SCALE
                        }
                    }
                }
            },
            "entities": {
                "type": "array",
                "maxItems": MAX_SCHEMA_V1_ENTITIES,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["canonical_name", "kind", "aliases"],
                    "properties": {
                        "canonical_name": label_schema,
                        "kind": label_schema,
                        "aliases": {
                            "type": "array",
                            "maxItems": MAX_ENTITY_ALIASES,
                            "items": label_schema
                        }
                    }
                }
            },
            "metric_bounds": {
                "type": "array",
                "maxItems": MAX_SCHEMA_V1_METRIC_BOUNDS,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["metric", "unit", "op", "lower_scaled", "upper_scaled", "scale"],
                    "properties": {
                        "metric": label_schema,
                        "unit": label_schema,
                        "op": {
                            "type": "string",
                            "enum": ["eq", "lt", "le", "gt", "ge", "between"]
                        },
                        "lower_scaled": { "type": ["integer", "null"] },
                        "upper_scaled": { "type": ["integer", "null"] },
                        "scale": { "type": "integer", "minimum": 1 }
                    }
                }
            }
        }
    })
}

fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_owned(),
        serde_json::Value::Bool(b) => {
            if *b {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => {
            serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = String::from("{");
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_owned());
                out.push_str(&encoded_key);
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
    }
}

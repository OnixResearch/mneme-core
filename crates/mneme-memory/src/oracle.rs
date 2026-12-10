//! Typed builder helpers for first-class schema v7 `oracle-verdict` records.

/// Inputs for building a first-class schema v7 [`mneme_core::RecordKind::OracleVerdict`] draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleVerdictOptions<'a> {
    /// Stable record identity for this verdict.
    pub record_id: mneme_core::RecordId,
    /// Immutable revision identity for this revision.
    pub revision_id: mneme_core::RevisionId,
    /// Scope owning this verdict record.
    pub scope: &'a mneme_core::ScopeId,
    /// Producing oracle identifier matching `[a-z0-9][a-z0-9_.-]{0,63}`.
    pub oracle_kind: &'a str,
    /// Subject artifact digest (`sha256:<64 hex>` or `blake3:<64 hex>`).
    pub artifact_digest: &'a str,
    /// Closed verdict outcome (`verified`, `falsified`, or `inconclusive`).
    pub outcome: mneme_core::OracleVerdictOutcome,
    /// Target hypothesis or asset reference (`local-ref` or `pinned-ref`).
    pub hypothesis: mneme_core::Reference,
    /// Optional boundary conditions text.
    pub boundary_conditions: Option<&'a str>,
    /// Source revisions cited as artifact provenance (`source-revision` references).
    pub artifact_sources: Vec<mneme_core::Reference>,
    /// Optional embedded reproducibility receipt.
    pub receipt: Option<mneme_core::ReproducibilityReceipt>,
    /// Epistemic lifecycle status (`proposed`, `accepted`, `rejected`, `superseded`, or `retracted`).
    pub status: mneme_core::OracleVerdictStatus,
}

/// Build an initial schema v7 `oracle-verdict` [`mneme_store::RecordDraft`].
pub fn build_oracle_verdict(options: OracleVerdictOptions<'_>) -> mneme_store::RecordDraft {
    build_oracle_verdict_with_predecessor(options, None)
}

/// Build a replacement revision of an existing `oracle-verdict` (for example,
/// promoting `proposed -> accepted` or retracting `accepted -> retracted`).
pub fn build_oracle_verdict_revision(
    previous: &mneme_core::RecordEnvelope,
    revision_id: mneme_core::RevisionId,
    status: mneme_core::OracleVerdictStatus,
) -> crate::failure::Result<mneme_store::RecordDraft> {
    let mut payload =
        mneme_core::OracleVerdictPayload::from_envelope(previous).map_err(|diag| {
            crate::failure::EvidenceError::invalid(
                previous.record_id,
                "oracle-verdict",
                diag.to_string(),
            )
        })?;
    payload.status = status;
    let mut wire_payload = previous.payload.clone();
    for (key, value) in payload.to_payload().as_map() {
        wire_payload.insert(key.clone(), value.clone());
    }
    Ok(mneme_store::RecordDraft {
        schema_version: mneme_core::ORACLE_VERDICT_SCHEMA_VERSION,
        kind: mneme_core::RecordKind::OracleVerdict,
        record_id: previous.record_id,
        revision_id,
        predecessor: Some(previous.revision_id),
        scope: previous.scope.clone(),
        payload: wire_payload,
    })
}

fn build_oracle_verdict_with_predecessor(
    options: OracleVerdictOptions<'_>,
    predecessor: Option<mneme_core::RevisionId>,
) -> mneme_store::RecordDraft {
    let payload = mneme_core::OracleVerdictPayload {
        oracle_kind: options.oracle_kind.to_owned(),
        artifact_digest: options.artifact_digest.to_owned(),
        outcome: options.outcome,
        hypothesis: options.hypothesis,
        boundary_conditions: options.boundary_conditions.map(str::to_owned),
        artifact_sources: options.artifact_sources,
        receipt: options.receipt,
        status: options.status,
    };
    mneme_store::RecordDraft {
        schema_version: mneme_core::ORACLE_VERDICT_SCHEMA_VERSION,
        kind: mneme_core::RecordKind::OracleVerdict,
        record_id: options.record_id,
        revision_id: options.revision_id,
        predecessor,
        scope: options.scope.clone(),
        payload: payload.to_payload(),
    }
}

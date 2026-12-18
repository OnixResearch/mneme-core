//! Purely functional Mneme vault derivation envelopes (`mantle.vcs.commit-derivation.v1`).
//!
//! Maps committed [`crate::Snapshot`] states and downstream vault build stages
//! (`mneme-doc` structured fact extraction, `mneme-datalog` fixed-point belief
//! projection, `research-lab` reconciliation, and pinned `mneme-consolidation`
//! fixed-output inference summaries) onto wire-compatible
//! `mantle.vcs.commit-derivation.v1` envelopes with canonical domain-separated
//! BLAKE3 `derivation_id` framing.

use std::collections::{BTreeMap, BTreeSet};

/// Schema version identifier for `mantle.vcs.commit-derivation.v1`.
pub const COMMIT_DERIVATION_SCHEMA_V1: &str = "mantle.vcs.commit-derivation.v1";

/// Domain-separation tag for canonical commit-derivation BLAKE3 identities (`drv_id`).
pub const COMMIT_DERIVATION_DOMAIN_V1: &str = "mantle.vcs.commit-derivation.v1";

/// Domain-separation tag for canonical output tree BLAKE3 digests (`tree_id`).
pub const TREE_DIGEST_DOMAIN_V1: &str = "mantle.vcs.tree.v1";

/// Domain-separation tag for committed `mneme-store` snapshot root trees.
pub const SNAPSHOT_TREE_DOMAIN_V1: &str = "mneme.store.snapshot-tree.v1";

/// Canonical lowercase hexadecimal length of a 32-byte BLAKE3 digest.
pub const BLAKE3_HEX_LENGTH: usize = 64;

/// Maximum parent tree digests admitted in one vault derivation envelope.
pub const MAXIMUM_VAULT_DERIVATION_PARENTS: usize = 256;

/// Maximum sampler parameter entries admitted in FOD inference provenance.
pub const MAXIMUM_FOD_SAMPLER_PARAMS: usize = 64;

/// Maximum byte length of a single FOD sampler parameter key or value.
pub const MAXIMUM_FOD_SAMPLER_PARAM_BYTES: usize = 256;

/// Canonical artifact name for `mneme-doc` structured fact extraction.
pub const ARTIFACT_CANONICAL_FACTS_PRESERVES: &str = "canonical_facts_preserves";

/// Canonical artifact name for `mneme-datalog` fixed-point belief projections.
pub const ARTIFACT_BELIEF_PROJECTION_TREE: &str = "belief_projection_tree";

/// Canonical artifact name for `research-lab` Egglog reconciliation outputs.
pub const ARTIFACT_HYPOTHESES_AND_CONFLICTS: &str = "hypotheses_and_conflicts";

/// Canonical artifact name for `mneme-consolidation` pinned bounded summaries.
pub const ARTIFACT_BOUNDED_SUMMARIES: &str = "bounded_summaries";

const ENVELOPE_RECORD_LABEL: &str = "vault-derivation-envelope-v1";
const FOD_RECORD_LABEL: &str = "vault-fod-provenance-v1";

/// Execution mode for a vault derivation envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VaultDerivationKind {
    /// Pure deterministic sandboxed recipe (`mneme-doc`, `mneme-datalog`, `research-lab`).
    HermeticRecipe,
    /// Fixed-output derivation for non-hermetic inference (`mneme-consolidation`) with
    /// an explicitly pinned BLAKE3 output hash.
    FodInference,
}

impl VaultDerivationKind {
    /// Canonical wire string matching `mantle.vcs.commit-derivation.v1`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HermeticRecipe => "hermetic_recipe",
            Self::FodInference => "fod_inference",
        }
    }

    /// Parse a canonical wire mode string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "hermetic_recipe" => Some(Self::HermeticRecipe),
            "fod_inference" => Some(Self::FodInference),
            _ => None,
        }
    }
}

/// Functional stage within the `drv-mneme` vault derivation chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VaultDerivationStage {
    /// `mneme-doc` structured fact extraction -> `canonical_facts_preserves`.
    DocExtract,
    /// `mneme-datalog` fixed-point belief projection -> `belief_projection_tree`.
    DatalogProjection,
    /// `research-lab` Egglog reconciliation -> `hypotheses_and_conflicts`.
    Reconcile,
    /// `mneme-consolidation` bounded summaries -> `bounded_summaries` (`fod_inference`).
    ConsolidationSummary,
}

impl VaultDerivationStage {
    /// Stable lowercase stage identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocExtract => "doc_extract",
            Self::DatalogProjection => "datalog_projection",
            Self::Reconcile => "reconcile",
            Self::ConsolidationSummary => "consolidation_summary",
        }
    }

    /// Parse a canonical stage identifier.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "doc_extract" => Some(Self::DocExtract),
            "datalog_projection" => Some(Self::DatalogProjection),
            "reconcile" => Some(Self::Reconcile),
            "consolidation_summary" => Some(Self::ConsolidationSummary),
            _ => None,
        }
    }

    /// Required [`VaultDerivationKind`] for this stage.
    pub const fn required_kind(self) -> VaultDerivationKind {
        match self {
            Self::DocExtract | Self::DatalogProjection | Self::Reconcile => {
                VaultDerivationKind::HermeticRecipe
            }
            Self::ConsolidationSummary => VaultDerivationKind::FodInference,
        }
    }

    /// Canonical output artifact name emitted by this stage.
    pub const fn output_artifact_name(self) -> &'static str {
        match self {
            Self::DocExtract => ARTIFACT_CANONICAL_FACTS_PRESERVES,
            Self::DatalogProjection => ARTIFACT_BELIEF_PROJECTION_TREE,
            Self::Reconcile => ARTIFACT_HYPOTHESES_AND_CONFLICTS,
            Self::ConsolidationSummary => ARTIFACT_BOUNDED_SUMMARIES,
        }
    }
}

/// Fixed-output inference provenance pinning non-hermetic consolidation outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFodProvenance {
    /// Pinned 64-char lowercase BLAKE3 hex digest of the expected output tree.
    pub expected_tree_id: String,
    /// 64-char lowercase BLAKE3 hex digest of the canonical consolidation prompt.
    pub prompt_digest: String,
    /// 64-char lowercase BLAKE3 hex digest of the model weights.
    pub model_weights_blake3: String,
    /// Deterministic sorted sampler parameters (e.g., `temperature`, `top_p`).
    pub sampler_params: BTreeMap<String, String>,
    /// Explicit RNG seed recorded for auditability.
    pub seed: u64,
}

/// Wire-compatible `mantle.vcs.commit-derivation.v1` envelope for a Mneme vault stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultDerivationEnvelopeV1 {
    pub schema_version: String,
    pub stage: VaultDerivationStage,
    pub kind: VaultDerivationKind,
    pub snapshot_revision: mneme_core::WorkspaceRevisionId,
    pub snapshot_sequence: u64,
    pub parent_tree_ids: Vec<String>,
    pub recipe_digest: String,
    pub tool_closure_digest: String,
    pub output_artifact_name: String,
    pub output_tree_id: String,
    pub fod_provenance: Option<VaultFodProvenance>,
}

/// Fail-closed validation and verification errors for vault derivation envelopes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VaultDerivationError {
    #[error("unsupported vault derivation schema version: {0}")]
    UnsupportedSchemaVersion(String),
    #[error("stage {stage} requires mode {expected}, got {actual}")]
    StageKindMismatch {
        stage: &'static str,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("stage {stage} requires output artifact {expected}, got {actual}")]
    OutputArtifactMismatch {
        stage: &'static str,
        expected: &'static str,
        actual: String,
    },
    #[error("parent_tree_ids exceeds maximum bound of {MAXIMUM_VAULT_DERIVATION_PARENTS}")]
    ParentLimitExceeded,
    #[error("malformed BLAKE3 lowercase 64-hex digest in field {field}")]
    InvalidHexDigest { field: &'static str },
    #[error("parent_tree_ids contains duplicate digest {0}")]
    DuplicateParentTreeId(String),
    #[error("parent_tree_ids must be sorted strictly ascending")]
    UnsortedParentTreeIds,
    #[error("fod_inference derivation requires pinned fod_provenance with expected_tree_id")]
    MissingFodProvenance,
    #[error("fod_provenance is only valid for fod_inference derivations")]
    UnexpectedFodProvenance,
    #[error("fod_provenance sampler_params exceeds maximum bound of {MAXIMUM_FOD_SAMPLER_PARAMS}")]
    SamplerParamLimitExceeded,
    #[error("fod_provenance sampler_params contains empty, oversized, or control-char entry")]
    InvalidSamplerParam,
    #[error("output_tree_id mismatch: expected {expected}, observed {observed}")]
    OutputHashMismatch { expected: String, observed: String },
    #[error("invalid vault derivation Preserves encoding: {0}")]
    InvalidEncoding(String),
}

/// Returns `true` iff `value` is an exact 64-character lowercase hexadecimal BLAKE3 digest.
pub fn is_canonical_blake3_hex(value: &str) -> bool {
    value.len() == BLAKE3_HEX_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Compute the deterministic domain-separated BLAKE3 tree digest for a canonical artifact payload.
pub fn canonical_tree_digest(artifact_name: &str, canonical_bytes: &[u8]) -> String {
    let mut frame = CanonicalFrame::new(TREE_DIGEST_DOMAIN_V1);
    frame.text("artifact_name", artifact_name);
    frame.bytes("payload", canonical_bytes);
    frame.finish_hex()
}

/// Compute the deterministic domain-separated BLAKE3 tree digest for a committed [`crate::Snapshot`].
///
/// Binds revision identity, sequence, optional parent revision, manifest digest,
/// eligibility generation, and every committed record envelope in canonical sorted order.
pub fn snapshot_tree_id(snapshot: &crate::Snapshot) -> String {
    let mut frame = CanonicalFrame::new(SNAPSHOT_TREE_DOMAIN_V1);
    frame.text("revision", &snapshot.revision.to_hex());
    frame.bytes("sequence", &snapshot.sequence.to_le_bytes());
    match snapshot.parent {
        Some(parent) => {
            frame.bytes("has_parent", &[1]);
            frame.text("parent", &parent.to_hex());
        }
        None => frame.bytes("has_parent", &[0]),
    }
    frame.text(
        "manifest_algorithm",
        snapshot.manifest_digest.algorithm().symbol(),
    );
    frame.text("manifest_digest", &snapshot.manifest_digest.to_hex());
    frame.bytes(
        "eligibility_generation",
        &snapshot.eligibility_generation.to_le_bytes(),
    );

    let mut canonical_records: Vec<(mneme_core::RecordId, mneme_core::RevisionId, Vec<u8>)> =
        snapshot
            .records
            .iter()
            .map(|envelope| {
                (
                    envelope.record_id,
                    envelope.revision_id,
                    mneme_core::encode(&envelope.to_value()),
                )
            })
            .collect();
    canonical_records.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });
    frame.count("record_count", canonical_records.len());
    for (record_id, revision_id, encoded) in &canonical_records {
        frame.text("record_id", &record_id.to_hex());
        frame.text("revision_id", &revision_id.to_hex());
        frame.bytes("record_bytes", encoded);
    }
    frame.finish_hex()
}

impl VaultDerivationEnvelopeV1 {
    /// Construct a `hermetic_recipe` envelope for `mneme-doc` structured fact extraction
    /// over a committed [`crate::Snapshot`], emitting `canonical_facts_preserves`.
    pub fn for_doc_extract(
        snapshot: &crate::Snapshot,
        recipe_digest: impl Into<String>,
        tool_closure_digest: impl Into<String>,
        canonical_facts_preserves_bytes: &[u8],
    ) -> Result<Self, VaultDerivationError> {
        let envelope = Self {
            schema_version: COMMIT_DERIVATION_SCHEMA_V1.to_owned(),
            stage: VaultDerivationStage::DocExtract,
            kind: VaultDerivationKind::HermeticRecipe,
            snapshot_revision: snapshot.revision,
            snapshot_sequence: snapshot.sequence,
            parent_tree_ids: vec![snapshot_tree_id(snapshot)],
            recipe_digest: recipe_digest.into(),
            tool_closure_digest: tool_closure_digest.into(),
            output_artifact_name: ARTIFACT_CANONICAL_FACTS_PRESERVES.to_owned(),
            output_tree_id: canonical_tree_digest(
                ARTIFACT_CANONICAL_FACTS_PRESERVES,
                canonical_facts_preserves_bytes,
            ),
            fod_provenance: None,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Construct a `hermetic_recipe` envelope for `mneme-datalog` fixed-point belief projection
    /// chained onto `canonical_facts_tree_id`, emitting `belief_projection_tree`.
    pub fn for_datalog_projection(
        snapshot: &crate::Snapshot,
        canonical_facts_tree_id: impl Into<String>,
        recipe_digest: impl Into<String>,
        tool_closure_digest: impl Into<String>,
        belief_projection_bytes: &[u8],
    ) -> Result<Self, VaultDerivationError> {
        let envelope = Self {
            schema_version: COMMIT_DERIVATION_SCHEMA_V1.to_owned(),
            stage: VaultDerivationStage::DatalogProjection,
            kind: VaultDerivationKind::HermeticRecipe,
            snapshot_revision: snapshot.revision,
            snapshot_sequence: snapshot.sequence,
            parent_tree_ids: vec![canonical_facts_tree_id.into()],
            recipe_digest: recipe_digest.into(),
            tool_closure_digest: tool_closure_digest.into(),
            output_artifact_name: ARTIFACT_BELIEF_PROJECTION_TREE.to_owned(),
            output_tree_id: canonical_tree_digest(
                ARTIFACT_BELIEF_PROJECTION_TREE,
                belief_projection_bytes,
            ),
            fod_provenance: None,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Construct a `hermetic_recipe` envelope for `research-lab` Egglog reconciliation
    /// chained onto `belief_projection_tree_id`, emitting `hypotheses_and_conflicts`.
    pub fn for_reconcile(
        snapshot: &crate::Snapshot,
        belief_projection_tree_id: impl Into<String>,
        recipe_digest: impl Into<String>,
        tool_closure_digest: impl Into<String>,
        hypotheses_and_conflicts_bytes: &[u8],
    ) -> Result<Self, VaultDerivationError> {
        let envelope = Self {
            schema_version: COMMIT_DERIVATION_SCHEMA_V1.to_owned(),
            stage: VaultDerivationStage::Reconcile,
            kind: VaultDerivationKind::HermeticRecipe,
            snapshot_revision: snapshot.revision,
            snapshot_sequence: snapshot.sequence,
            parent_tree_ids: vec![belief_projection_tree_id.into()],
            recipe_digest: recipe_digest.into(),
            tool_closure_digest: tool_closure_digest.into(),
            output_artifact_name: ARTIFACT_HYPOTHESES_AND_CONFLICTS.to_owned(),
            output_tree_id: canonical_tree_digest(
                ARTIFACT_HYPOTHESES_AND_CONFLICTS,
                hypotheses_and_conflicts_bytes,
            ),
            fod_provenance: None,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Construct a `fod_inference` envelope for `mneme-consolidation` bounded summaries,
    /// failing closed unless the observed `bounded_summaries_bytes` digest matches
    /// `fod_provenance.expected_tree_id`.
    pub fn for_consolidation_fod(
        snapshot: &crate::Snapshot,
        parent_tree_ids: Vec<String>,
        recipe_digest: impl Into<String>,
        tool_closure_digest: impl Into<String>,
        fod_provenance: VaultFodProvenance,
        bounded_summaries_bytes: &[u8],
    ) -> Result<Self, VaultDerivationError> {
        let observed_tree_id =
            canonical_tree_digest(ARTIFACT_BOUNDED_SUMMARIES, bounded_summaries_bytes);
        let envelope = Self {
            schema_version: COMMIT_DERIVATION_SCHEMA_V1.to_owned(),
            stage: VaultDerivationStage::ConsolidationSummary,
            kind: VaultDerivationKind::FodInference,
            snapshot_revision: snapshot.revision,
            snapshot_sequence: snapshot.sequence,
            parent_tree_ids,
            recipe_digest: recipe_digest.into(),
            tool_closure_digest: tool_closure_digest.into(),
            output_artifact_name: ARTIFACT_BOUNDED_SUMMARIES.to_owned(),
            output_tree_id: observed_tree_id,
            fod_provenance: Some(fod_provenance),
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validate every schema, digest, parent-ordering, stage-mode, and FOD-pinning invariant
    /// fail-closed.
    pub fn validate(&self) -> Result<(), VaultDerivationError> {
        if self.schema_version != COMMIT_DERIVATION_SCHEMA_V1 {
            return Err(VaultDerivationError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        let expected_kind = self.stage.required_kind();
        if self.kind != expected_kind {
            return Err(VaultDerivationError::StageKindMismatch {
                stage: self.stage.as_str(),
                expected: expected_kind.as_str(),
                actual: self.kind.as_str(),
            });
        }
        let expected_artifact = self.stage.output_artifact_name();
        if self.output_artifact_name != expected_artifact {
            return Err(VaultDerivationError::OutputArtifactMismatch {
                stage: self.stage.as_str(),
                expected: expected_artifact,
                actual: self.output_artifact_name.clone(),
            });
        }
        validate_parent_tree_ids(&self.parent_tree_ids)?;
        if !is_canonical_blake3_hex(&self.recipe_digest) {
            return Err(VaultDerivationError::InvalidHexDigest {
                field: "recipe_digest",
            });
        }
        if !is_canonical_blake3_hex(&self.tool_closure_digest) {
            return Err(VaultDerivationError::InvalidHexDigest {
                field: "tool_closure_digest",
            });
        }
        if !is_canonical_blake3_hex(&self.output_tree_id) {
            return Err(VaultDerivationError::InvalidHexDigest {
                field: "output_tree_id",
            });
        }
        validate_fod_provenance(
            self.kind,
            &self.output_tree_id,
            self.fod_provenance.as_ref(),
        )
    }

    /// Validate and compute the deterministic canonical `derivation_id` (64-char lowercase
    /// BLAKE3 hex) using exact `mantle.vcs.commit-derivation.v1` domain-separated framing.
    pub fn derivation_id(&self) -> Result<String, VaultDerivationError> {
        self.validate()?;
        let mut frame = CanonicalFrame::new(COMMIT_DERIVATION_DOMAIN_V1);
        frame.text("schema_version", &self.schema_version);
        frame.count("parent_tree_id_count", self.parent_tree_ids.len());
        for parent in &self.parent_tree_ids {
            frame.text("parent_tree_id", parent);
        }
        frame.text("mode", self.kind.as_str());
        frame.text("recipe_digest", &self.recipe_digest);
        frame.text("tool_closure_digest", &self.tool_closure_digest);
        match &self.fod_provenance {
            None => {
                frame.bytes("has_fod_provenance", &[0]);
            }
            Some(fod) => {
                frame.bytes("has_fod_provenance", &[1]);
                frame.text("expected_tree_id", &fod.expected_tree_id);
                frame.text("prompt_digest", &fod.prompt_digest);
                frame.text("model_weights_blake3", &fod.model_weights_blake3);
                frame.count("sampler_param_count", fod.sampler_params.len());
                for (key, value) in &fod.sampler_params {
                    frame.text("sampler_param_key", key);
                    frame.text("sampler_param_value", value);
                }
                frame.bytes("seed", &fod.seed.to_le_bytes());
            }
        }
        Ok(frame.finish_hex())
    }

    /// Verify that `output_bytes` reproduces this envelope's `output_tree_id` (and pinned
    /// `expected_tree_id` for `FodInference`), failing closed on any tamper or drift.
    pub fn verify_output_bytes(&self, output_bytes: &[u8]) -> Result<(), VaultDerivationError> {
        self.validate()?;
        let observed = canonical_tree_digest(&self.output_artifact_name, output_bytes);
        if observed != self.output_tree_id {
            return Err(VaultDerivationError::OutputHashMismatch {
                expected: self.output_tree_id.clone(),
                observed,
            });
        }
        Ok(())
    }

    /// Encode this envelope as a canonical Preserves [`mneme_core::Value`].
    pub fn to_value(&self) -> mneme_core::Value {
        let fod_value = match &self.fod_provenance {
            None => mneme_core::Value::symbol("none"),
            Some(fod) => mneme_core::Value::record_named(
                FOD_RECORD_LABEL,
                vec![
                    mneme_core::Value::string(fod.expected_tree_id.clone()),
                    mneme_core::Value::string(fod.prompt_digest.clone()),
                    mneme_core::Value::string(fod.model_weights_blake3.clone()),
                    mneme_core::Value::dictionary(fod.sampler_params.iter().map(|(k, v)| {
                        (
                            mneme_core::Value::string(k.clone()),
                            mneme_core::Value::string(v.clone()),
                        )
                    })),
                    mneme_core::Value::integer(fod.seed),
                ],
            ),
        };
        mneme_core::Value::record_named(
            ENVELOPE_RECORD_LABEL,
            vec![
                mneme_core::Value::string(self.schema_version.clone()),
                mneme_core::Value::symbol(self.stage.as_str()),
                mneme_core::Value::symbol(self.kind.as_str()),
                self.snapshot_revision.to_value(),
                mneme_core::Value::integer(self.snapshot_sequence),
                mneme_core::Value::sequence(
                    self.parent_tree_ids
                        .iter()
                        .cloned()
                        .map(mneme_core::Value::string)
                        .collect(),
                ),
                mneme_core::Value::string(self.recipe_digest.clone()),
                mneme_core::Value::string(self.tool_closure_digest.clone()),
                mneme_core::Value::string(self.output_artifact_name.clone()),
                mneme_core::Value::string(self.output_tree_id.clone()),
                fod_value,
            ],
        )
    }

    /// Decode and fail-closed validate an envelope from a Preserves [`mneme_core::Value`].
    pub fn from_value(value: &mneme_core::Value) -> Result<Self, VaultDerivationError> {
        let record = value.as_record().ok_or_else(|| {
            VaultDerivationError::InvalidEncoding("expected Preserves record".to_owned())
        })?;
        if record.label() != &mneme_core::Value::symbol(ENVELOPE_RECORD_LABEL)
            || record.fields().len() != 11
        {
            return Err(VaultDerivationError::InvalidEncoding(
                "unexpected envelope record label or arity".to_owned(),
            ));
        }
        let fields = record.fields();
        let schema_version = expect_string(&fields[0], "schema_version")?;
        let stage_sym = expect_symbol(&fields[1], "stage")?;
        let stage = VaultDerivationStage::parse(stage_sym).ok_or_else(|| {
            VaultDerivationError::InvalidEncoding(format!("unknown stage symbol {stage_sym}"))
        })?;
        let kind_sym = expect_symbol(&fields[2], "kind")?;
        let kind = VaultDerivationKind::parse(kind_sym).ok_or_else(|| {
            VaultDerivationError::InvalidEncoding(format!("unknown kind symbol {kind_sym}"))
        })?;
        let snapshot_revision =
            mneme_core::WorkspaceRevisionId::from_value(&fields[3], &mneme_core::Path::root())
                .map_err(|diag| VaultDerivationError::InvalidEncoding(diag.message))?;
        let snapshot_sequence = expect_u64(&fields[4], "snapshot_sequence")?;
        let parent_seq = fields[5].as_sequence().ok_or_else(|| {
            VaultDerivationError::InvalidEncoding("parent_tree_ids must be a sequence".to_owned())
        })?;
        let mut parent_tree_ids = Vec::with_capacity(parent_seq.len());
        for item in parent_seq {
            parent_tree_ids.push(expect_string(item, "parent_tree_id")?);
        }
        let recipe_digest = expect_string(&fields[6], "recipe_digest")?;
        let tool_closure_digest = expect_string(&fields[7], "tool_closure_digest")?;
        let output_artifact_name = expect_string(&fields[8], "output_artifact_name")?;
        let output_tree_id = expect_string(&fields[9], "output_tree_id")?;
        let fod_provenance = decode_fod_value(&fields[10])?;

        let envelope = Self {
            schema_version,
            stage,
            kind,
            snapshot_revision,
            snapshot_sequence,
            parent_tree_ids,
            recipe_digest,
            tool_closure_digest,
            output_artifact_name,
            output_tree_id,
            fod_provenance,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validate and serialize to canonical Preserves binary bytes.
    pub fn to_preserves_bytes(&self) -> Result<Vec<u8>, VaultDerivationError> {
        self.validate()?;
        Ok(mneme_core::encode(&self.to_value()))
    }

    /// Strictly decode from canonical Preserves binary bytes and validate fail-closed.
    pub fn from_preserves_bytes(bytes: &[u8]) -> Result<Self, VaultDerivationError> {
        let value = mneme_core::decode_canonical(bytes)
            .map_err(|error| VaultDerivationError::InvalidEncoding(error.to_string()))?;
        Self::from_value(&value)
    }

    /// Validate and emit the exact `mantle.vcs.commit-derivation.v1` JSON object wire payload
    /// consumed by `mantle-build-contract::CommitDerivationV1`.
    pub fn to_mantle_commit_derivation_json(&self) -> Result<String, VaultDerivationError> {
        self.validate()?;
        let mut out = String::with_capacity(384);
        out.push_str("{\"schema_version\":\"");
        out.push_str(&self.schema_version);
        out.push_str("\",\"parent_tree_ids\":[");
        for (idx, parent) in self.parent_tree_ids.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(parent);
            out.push('"');
        }
        out.push_str("],\"mode\":\"");
        out.push_str(self.kind.as_str());
        out.push_str("\",\"recipe_digest\":\"");
        out.push_str(&self.recipe_digest);
        out.push_str("\",\"tool_closure_digest\":\"");
        out.push_str(&self.tool_closure_digest);
        out.push('"');
        if let Some(fod) = &self.fod_provenance {
            out.push_str(",\"fod_provenance\":{\"expected_tree_id\":\"");
            out.push_str(&fod.expected_tree_id);
            out.push_str("\",\"prompt_digest\":\"");
            out.push_str(&fod.prompt_digest);
            out.push_str("\",\"model_weights_blake3\":\"");
            out.push_str(&fod.model_weights_blake3);
            out.push_str("\",\"sampler_params\":{");
            for (idx, (key, value)) in fod.sampler_params.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_escaped_str(&mut out, key);
                out.push(':');
                push_json_escaped_str(&mut out, value);
            }
            out.push_str("},\"seed\":");
            out.push_str(&fod.seed.to_string());
            out.push('}');
        }
        out.push('}');
        Ok(out)
    }
}

fn validate_parent_tree_ids(parent_tree_ids: &[String]) -> Result<(), VaultDerivationError> {
    if parent_tree_ids.len() > MAXIMUM_VAULT_DERIVATION_PARENTS {
        return Err(VaultDerivationError::ParentLimitExceeded);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for parent in parent_tree_ids {
        if !is_canonical_blake3_hex(parent) {
            return Err(VaultDerivationError::InvalidHexDigest {
                field: "parent_tree_ids",
            });
        }
        if !seen.insert(parent.as_str()) {
            return Err(VaultDerivationError::DuplicateParentTreeId(parent.clone()));
        }
    }
    let mut previous: Option<&str> = None;
    for parent in parent_tree_ids {
        if previous.is_some_and(|prev| prev >= parent.as_str()) {
            return Err(VaultDerivationError::UnsortedParentTreeIds);
        }
        previous = Some(parent.as_str());
    }
    Ok(())
}

fn validate_fod_provenance(
    kind: VaultDerivationKind,
    output_tree_id: &str,
    fod_provenance: Option<&VaultFodProvenance>,
) -> Result<(), VaultDerivationError> {
    match (kind, fod_provenance) {
        (VaultDerivationKind::FodInference, None) => {
            Err(VaultDerivationError::MissingFodProvenance)
        }
        (VaultDerivationKind::HermeticRecipe, Some(_)) => {
            Err(VaultDerivationError::UnexpectedFodProvenance)
        }
        (VaultDerivationKind::HermeticRecipe, None) => Ok(()),
        (VaultDerivationKind::FodInference, Some(fod)) => {
            if fod.expected_tree_id.is_empty() {
                return Err(VaultDerivationError::MissingFodProvenance);
            }
            if !is_canonical_blake3_hex(&fod.expected_tree_id) {
                return Err(VaultDerivationError::InvalidHexDigest {
                    field: "fod_provenance.expected_tree_id",
                });
            }
            if !is_canonical_blake3_hex(&fod.prompt_digest) {
                return Err(VaultDerivationError::InvalidHexDigest {
                    field: "fod_provenance.prompt_digest",
                });
            }
            if !is_canonical_blake3_hex(&fod.model_weights_blake3) {
                return Err(VaultDerivationError::InvalidHexDigest {
                    field: "fod_provenance.model_weights_blake3",
                });
            }
            if fod.sampler_params.len() > MAXIMUM_FOD_SAMPLER_PARAMS {
                return Err(VaultDerivationError::SamplerParamLimitExceeded);
            }
            for (key, value) in &fod.sampler_params {
                let key_ok = !key.is_empty()
                    && key.len() <= MAXIMUM_FOD_SAMPLER_PARAM_BYTES
                    && !key.bytes().any(|byte| byte.is_ascii_control());
                let value_ok = value.len() <= MAXIMUM_FOD_SAMPLER_PARAM_BYTES
                    && !value.bytes().any(|byte| byte.is_ascii_control());
                if !key_ok || !value_ok {
                    return Err(VaultDerivationError::InvalidSamplerParam);
                }
            }
            if output_tree_id != fod.expected_tree_id {
                return Err(VaultDerivationError::OutputHashMismatch {
                    expected: fod.expected_tree_id.clone(),
                    observed: output_tree_id.to_owned(),
                });
            }
            Ok(())
        }
    }
}

fn expect_string(
    value: &mneme_core::Value,
    field: &'static str,
) -> Result<String, VaultDerivationError> {
    value
        .as_string()
        .map(ToOwned::to_owned)
        .ok_or_else(|| VaultDerivationError::InvalidEncoding(format!("{field} must be a string")))
}

fn expect_symbol<'a>(
    value: &'a mneme_core::Value,
    field: &'static str,
) -> Result<&'a str, VaultDerivationError> {
    value
        .as_symbol()
        .map(mneme_core::Symbol::as_str)
        .ok_or_else(|| VaultDerivationError::InvalidEncoding(format!("{field} must be a symbol")))
}

fn expect_u64(value: &mneme_core::Value, field: &'static str) -> Result<u64, VaultDerivationError> {
    let integer = value.as_integer().ok_or_else(|| {
        VaultDerivationError::InvalidEncoding(format!("{field} must be an integer"))
    })?;
    integer
        .to_string()
        .parse::<u64>()
        .map_err(|_| VaultDerivationError::InvalidEncoding(format!("{field} out of u64 range")))
}

fn decode_fod_value(
    value: &mneme_core::Value,
) -> Result<Option<VaultFodProvenance>, VaultDerivationError> {
    if value.as_symbol().is_some_and(|sym| sym.as_str() == "none") {
        return Ok(None);
    }
    let record = value.as_record().ok_or_else(|| {
        VaultDerivationError::InvalidEncoding(
            "fod_provenance must be symbol 'none' or a record".to_owned(),
        )
    })?;
    if record.label() != &mneme_core::Value::symbol(FOD_RECORD_LABEL) || record.fields().len() != 5
    {
        return Err(VaultDerivationError::InvalidEncoding(
            "unexpected fod_provenance record label or arity".to_owned(),
        ));
    }
    let fields = record.fields();
    let expected_tree_id = expect_string(&fields[0], "fod_provenance.expected_tree_id")?;
    let prompt_digest = expect_string(&fields[1], "fod_provenance.prompt_digest")?;
    let model_weights_blake3 = expect_string(&fields[2], "fod_provenance.model_weights_blake3")?;
    let dict = fields[3].as_dictionary().ok_or_else(|| {
        VaultDerivationError::InvalidEncoding(
            "fod_provenance.sampler_params must be a dictionary".to_owned(),
        )
    })?;
    let mut sampler_params = BTreeMap::new();
    for (k, v) in dict {
        let key = expect_string(k, "fod_provenance.sampler_params.key")?;
        let val = expect_string(v, "fod_provenance.sampler_params.value")?;
        sampler_params.insert(key, val);
    }
    let seed = expect_u64(&fields[4], "fod_provenance.seed")?;
    Ok(Some(VaultFodProvenance {
        expected_tree_id,
        prompt_digest,
        model_weights_blake3,
        sampler_params,
        seed,
    }))
}

fn push_json_escaped_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('"');
}

struct CanonicalFrame(blake3::Hasher);

impl CanonicalFrame {
    fn new(domain: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain.as_bytes());
        Self(hasher)
    }

    fn bytes(&mut self, label: &str, value: &[u8]) {
        self.part(label.as_bytes());
        self.part(value);
    }

    fn text(&mut self, label: &str, value: &str) {
        self.bytes(label, value.as_bytes());
    }

    fn encode_len_le(value: usize) -> [u8; 8] {
        const { assert!(usize::BITS <= u64::BITS) };
        let mut bytes = [0u8; 8];
        for (dst, src) in bytes.iter_mut().zip(value.to_le_bytes()) {
            *dst = src;
        }
        bytes
    }

    fn count(&mut self, label: &str, count: usize) {
        let encoded = Self::encode_len_le(count);
        self.bytes(label, &encoded);
    }

    fn part(&mut self, value: &[u8]) {
        let length = Self::encode_len_le(value.len());
        self.0.update(&length);
        self.0.update(value);
    }

    fn finish_hex(self) -> String {
        self.0.finalize().to_hex().as_str().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(ch: char) -> String {
        ch.to_string().repeat(BLAKE3_HEX_LENGTH)
    }

    fn sample_snapshot() -> crate::Snapshot {
        let revision = mneme_core::WorkspaceRevisionId::from_bytes([0x11; 16]);
        let manifest = crate::Manifest::genesis(revision);
        crate::Snapshot {
            revision,
            sequence: 7,
            parent: None,
            manifest_digest: manifest.digest(),
            eligibility_generation: 1,
            records: Vec::new(),
            index: mneme_core::SnapshotIndex::new(),
        }
    }

    fn sample_fod_provenance(expected_tree_id: String) -> VaultFodProvenance {
        let mut sampler_params = BTreeMap::new();
        sampler_params.insert("temperature".to_owned(), "0.2".to_owned());
        sampler_params.insert("top_p".to_owned(), "0.95".to_owned());
        VaultFodProvenance {
            expected_tree_id,
            prompt_digest: hex_of('e'),
            model_weights_blake3: hex_of('f'),
            sampler_params,
            seed: 42,
        }
    }

    #[test]
    fn hermetic_recipe_chain_doc_extract_to_datalog_is_deterministic() {
        let snapshot = sample_snapshot();
        let facts_bytes = mneme_core::encode(&mneme_core::Value::record_named(
            "canonical-facts",
            vec![mneme_core::Value::string("claim-1")],
        ));
        let doc_drv = VaultDerivationEnvelopeV1::for_doc_extract(
            &snapshot,
            hex_of('1'),
            hex_of('2'),
            &facts_bytes,
        )
        .expect("doc_extract envelope should validate");
        assert_eq!(doc_drv.kind, VaultDerivationKind::HermeticRecipe);
        assert_eq!(
            doc_drv.output_artifact_name,
            ARTIFACT_CANONICAL_FACTS_PRESERVES
        );
        assert!(doc_drv.verify_output_bytes(&facts_bytes).is_ok());

        let beliefs_bytes = mneme_core::encode(&mneme_core::Value::record_named(
            "belief-projection",
            vec![mneme_core::Value::string("derived-1")],
        ));
        let datalog_drv = VaultDerivationEnvelopeV1::for_datalog_projection(
            &snapshot,
            doc_drv.output_tree_id.clone(),
            hex_of('3'),
            hex_of('4'),
            &beliefs_bytes,
        )
        .expect("datalog_projection envelope should validate");
        assert_eq!(datalog_drv.kind, VaultDerivationKind::HermeticRecipe);
        assert_eq!(
            datalog_drv.parent_tree_ids,
            vec![doc_drv.output_tree_id.clone()]
        );
        assert_eq!(
            datalog_drv.output_artifact_name,
            ARTIFACT_BELIEF_PROJECTION_TREE
        );
        assert!(datalog_drv.verify_output_bytes(&beliefs_bytes).is_ok());

        let doc_id_1 = doc_drv.derivation_id().expect("doc drv_id");
        let doc_id_2 = doc_drv.derivation_id().expect("doc drv_id repeat");
        let datalog_id = datalog_drv.derivation_id().expect("datalog drv_id");
        assert_eq!(doc_id_1, doc_id_2);
        assert!(is_canonical_blake3_hex(&doc_id_1));
        assert!(is_canonical_blake3_hex(&datalog_id));
        assert_ne!(doc_id_1, datalog_id);
    }

    #[test]
    fn fod_inference_pins_output_hash_and_rejects_tamper_or_missing_pin() {
        let snapshot = sample_snapshot();
        let summary_bytes = b"bounded-summary-v1: concise verified digest";
        let pinned_hash = canonical_tree_digest(ARTIFACT_BOUNDED_SUMMARIES, summary_bytes);

        let fod_drv = VaultDerivationEnvelopeV1::for_consolidation_fod(
            &snapshot,
            vec![hex_of('a')],
            hex_of('b'),
            hex_of('c'),
            sample_fod_provenance(pinned_hash.clone()),
            summary_bytes,
        )
        .expect("pinned FOD derivation should validate");
        assert_eq!(fod_drv.kind, VaultDerivationKind::FodInference);
        assert_eq!(fod_drv.output_tree_id, pinned_hash);
        assert!(fod_drv.verify_output_bytes(summary_bytes).is_ok());

        // Tampered payload fails closed on verify_output_bytes
        let tampered_err = fod_drv
            .verify_output_bytes(b"bounded-summary-v1: tampered text")
            .expect_err("tampered summary bytes must fail closed");
        assert!(matches!(
            tampered_err,
            VaultDerivationError::OutputHashMismatch { .. }
        ));

        // Mismatched pinned expected_tree_id fails closed on construction
        let mismatch_err = VaultDerivationEnvelopeV1::for_consolidation_fod(
            &snapshot,
            vec![hex_of('a')],
            hex_of('b'),
            hex_of('c'),
            sample_fod_provenance(hex_of('9')),
            summary_bytes,
        )
        .expect_err("mismatched FOD pinned hash must fail closed");
        assert!(matches!(
            mismatch_err,
            VaultDerivationError::OutputHashMismatch { .. }
        ));

        // Missing FOD provenance fails closed
        let mut missing_fod = fod_drv.clone();
        missing_fod.fod_provenance = None;
        assert_eq!(
            missing_fod.validate(),
            Err(VaultDerivationError::MissingFodProvenance)
        );
        assert_eq!(
            missing_fod.derivation_id(),
            Err(VaultDerivationError::MissingFodProvenance)
        );
    }

    #[test]
    fn rejects_malformed_hex_unsorted_parents_and_unexpected_fod_provenance() {
        let snapshot = sample_snapshot();
        let mut drv = VaultDerivationEnvelopeV1::for_doc_extract(
            &snapshot,
            hex_of('1'),
            hex_of('2'),
            b"facts",
        )
        .expect("valid base");

        let mut upper_recipe = drv.clone();
        upper_recipe.recipe_digest = hex_of('A');
        assert_eq!(
            upper_recipe.validate(),
            Err(VaultDerivationError::InvalidHexDigest {
                field: "recipe_digest"
            })
        );

        let mut unsorted = drv.clone();
        unsorted.parent_tree_ids = vec![hex_of('b'), hex_of('a')];
        assert_eq!(
            unsorted.validate(),
            Err(VaultDerivationError::UnsortedParentTreeIds)
        );

        let mut duplicate = drv.clone();
        duplicate.parent_tree_ids = vec![hex_of('a'), hex_of('a')];
        assert_eq!(
            duplicate.validate(),
            Err(VaultDerivationError::DuplicateParentTreeId(hex_of('a')))
        );

        drv.fod_provenance = Some(sample_fod_provenance(drv.output_tree_id.clone()));
        assert_eq!(
            drv.validate(),
            Err(VaultDerivationError::UnexpectedFodProvenance)
        );
    }

    #[test]
    fn deterministic_preserves_round_trip_and_mantle_v1_golden_derivation_id() {
        fn ref_part(hasher: &mut blake3::Hasher, value: &[u8]) {
            let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
            hasher.update(&len.to_le_bytes());
            hasher.update(value);
        }
        fn ref_field(hasher: &mut blake3::Hasher, label: &str, value: &[u8]) {
            ref_part(hasher, label.as_bytes());
            ref_part(hasher, value);
        }

        let snapshot = sample_snapshot();
        let summary_bytes = b"summary";
        let expected_tree = canonical_tree_digest(ARTIFACT_BOUNDED_SUMMARIES, summary_bytes);
        let fod = VaultDerivationEnvelopeV1::for_consolidation_fod(
            &snapshot,
            vec![hex_of('a')],
            hex_of('b'),
            hex_of('c'),
            sample_fod_provenance(expected_tree.clone()),
            summary_bytes,
        )
        .expect("valid FOD envelope");

        // Golden check matching mantle-build-contract CommitDerivationV1::drv_id framing bit-for-bit.
        let mut h = blake3::Hasher::new();
        h.update(b"mantle.vcs.commit-derivation.v1");
        ref_field(&mut h, "schema_version", b"mantle.vcs.commit-derivation.v1");
        ref_field(&mut h, "parent_tree_id_count", &1u64.to_le_bytes());
        ref_field(&mut h, "parent_tree_id", hex_of('a').as_bytes());
        ref_field(&mut h, "mode", b"fod_inference");
        ref_field(&mut h, "recipe_digest", hex_of('b').as_bytes());
        ref_field(&mut h, "tool_closure_digest", hex_of('c').as_bytes());
        ref_field(&mut h, "has_fod_provenance", &[1]);
        ref_field(&mut h, "expected_tree_id", expected_tree.as_bytes());
        ref_field(&mut h, "prompt_digest", hex_of('e').as_bytes());
        ref_field(&mut h, "model_weights_blake3", hex_of('f').as_bytes());
        ref_field(&mut h, "sampler_param_count", &2u64.to_le_bytes());
        ref_field(&mut h, "sampler_param_key", b"temperature");
        ref_field(&mut h, "sampler_param_value", b"0.2");
        ref_field(&mut h, "sampler_param_key", b"top_p");
        ref_field(&mut h, "sampler_param_value", b"0.95");
        ref_field(&mut h, "seed", &42u64.to_le_bytes());
        let golden = h.finalize().to_hex().as_str().to_owned();
        assert_eq!(fod.derivation_id(), Ok(golden));

        // Canonical Preserves binary round-trip
        let encoded_a = fod.to_preserves_bytes().expect("encode A");
        let encoded_b = fod.to_preserves_bytes().expect("encode B");
        assert_eq!(encoded_a, encoded_b);
        let decoded =
            VaultDerivationEnvelopeV1::from_preserves_bytes(&encoded_a).expect("decode Preserves");
        assert_eq!(decoded, fod);
        assert_eq!(decoded.derivation_id(), fod.derivation_id());

        // Mantle commit-derivation.v1 JSON projection check
        let json = fod.to_mantle_commit_derivation_json().expect("mantle json");
        assert!(json.contains("\"schema_version\":\"mantle.vcs.commit-derivation.v1\""));
        assert!(json.contains("\"mode\":\"fod_inference\""));
        assert!(json.contains(&format!("\"expected_tree_id\":\"{expected_tree}\"")));
    }
}

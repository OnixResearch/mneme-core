//! `mantle.vcs.commit-derivation.v1` transport envelopes for `mneme-sync` Iroh BLAKE3 bundles.
//!
//! Wraps exported Iroh BLAKE3 archive bundles and their `mneme-store` derivation chains
//! in [`SyncDerivationBundleV1`] so a receiving peer verifies bundle root BLAKE3
//! integrity, per-chunk payloads, and recipe provenance fail-closed before accepting a
//! remote vault snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

/// Domain-separation tag for [`SyncDerivationBundleV1`] bundle root BLAKE3 digests.
pub const SYNC_BUNDLE_ROOT_DOMAIN_V1: &str = "mneme.sync.derivation-bundle-root.v1";

/// Maximum chunks admitted in one [`SyncDerivationBundleV1`].
pub const MAXIMUM_SYNC_BUNDLE_CHUNKS: usize = 65_536;

/// Maximum derivation stages admitted in one [`SyncDerivationBundleV1`].
pub const MAXIMUM_SYNC_DERIVATION_CHAIN: usize = 64;

/// Verified BLAKE3 reference to one ordered chunk of a synced portable archive.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncBundleChunkRef {
    pub index: u64,
    pub byte_length: u64,
    pub chunk_blake3: String,
}

/// Wire representation of [`mneme_store::VaultFodProvenance`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncFodProvenanceV1 {
    pub expected_tree_id: String,
    pub prompt_digest: String,
    pub model_weights_blake3: String,
    pub sampler_params: BTreeMap<String, String>,
    pub seed: u64,
}

impl SyncFodProvenanceV1 {
    /// Convert from [`mneme_store::VaultFodProvenance`].
    pub fn from_store(provenance: &mneme_store::VaultFodProvenance) -> Self {
        Self {
            expected_tree_id: provenance.expected_tree_id.clone(),
            prompt_digest: provenance.prompt_digest.clone(),
            model_weights_blake3: provenance.model_weights_blake3.clone(),
            sampler_params: provenance.sampler_params.clone(),
            seed: provenance.seed,
        }
    }

    /// Convert to [`mneme_store::VaultFodProvenance`].
    pub fn to_store(&self) -> mneme_store::VaultFodProvenance {
        mneme_store::VaultFodProvenance {
            expected_tree_id: self.expected_tree_id.clone(),
            prompt_digest: self.prompt_digest.clone(),
            model_weights_blake3: self.model_weights_blake3.clone(),
            sampler_params: self.sampler_params.clone(),
            seed: self.seed,
        }
    }
}

/// Wire-serializable derivation record bound to a [`mneme_store::VaultDerivationEnvelopeV1`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDerivationRecordV1 {
    pub schema_version: String,
    pub derivation_id: String,
    pub stage: String,
    pub mode: String,
    pub parent_tree_ids: Vec<String>,
    pub recipe_digest: String,
    pub tool_closure_digest: String,
    pub output_artifact_name: String,
    pub output_tree_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fod_provenance: Option<SyncFodProvenanceV1>,
}

impl SyncDerivationRecordV1 {
    /// Construct a wire record from a validated [`mneme_store::VaultDerivationEnvelopeV1`].
    pub fn from_store_envelope(
        envelope: &mneme_store::VaultDerivationEnvelopeV1,
    ) -> Result<Self, DerivationBundleError> {
        let derivation_id = envelope
            .derivation_id()
            .map_err(DerivationBundleError::StoreDerivation)?;
        Ok(Self {
            schema_version: envelope.schema_version.clone(),
            derivation_id,
            stage: envelope.stage.as_str().to_owned(),
            mode: envelope.kind.as_str().to_owned(),
            parent_tree_ids: envelope.parent_tree_ids.clone(),
            recipe_digest: envelope.recipe_digest.clone(),
            tool_closure_digest: envelope.tool_closure_digest.clone(),
            output_artifact_name: envelope.output_artifact_name.clone(),
            output_tree_id: envelope.output_tree_id.clone(),
            fod_provenance: envelope
                .fod_provenance
                .as_ref()
                .map(SyncFodProvenanceV1::from_store),
        })
    }

    /// Reconstruct and validate the corresponding [`mneme_store::VaultDerivationEnvelopeV1`],
    /// checking exact `derivation_id` parity with `mneme-store`.
    pub fn to_verified_store_envelope(
        &self,
        snapshot_revision: mneme_core::WorkspaceRevisionId,
        snapshot_sequence: u64,
    ) -> Result<mneme_store::VaultDerivationEnvelopeV1, DerivationBundleError> {
        let stage = mneme_store::VaultDerivationStage::parse(&self.stage).ok_or_else(|| {
            DerivationBundleError::InvalidProvenance(format!("unknown stage {}", self.stage))
        })?;
        let kind = mneme_store::VaultDerivationKind::parse(&self.mode).ok_or_else(|| {
            DerivationBundleError::InvalidProvenance(format!("unknown mode {}", self.mode))
        })?;
        let envelope = mneme_store::VaultDerivationEnvelopeV1 {
            schema_version: self.schema_version.clone(),
            stage,
            kind,
            snapshot_revision,
            snapshot_sequence,
            parent_tree_ids: self.parent_tree_ids.clone(),
            recipe_digest: self.recipe_digest.clone(),
            tool_closure_digest: self.tool_closure_digest.clone(),
            output_artifact_name: self.output_artifact_name.clone(),
            output_tree_id: self.output_tree_id.clone(),
            fod_provenance: self
                .fod_provenance
                .as_ref()
                .map(SyncFodProvenanceV1::to_store),
        };
        let computed_id = envelope
            .derivation_id()
            .map_err(DerivationBundleError::StoreDerivation)?;
        if computed_id != self.derivation_id {
            return Err(DerivationBundleError::DerivationIdMismatch {
                stage: self.stage.clone(),
                declared: self.derivation_id.clone(),
                computed: computed_id,
            });
        }
        Ok(envelope)
    }
}

/// Transport envelope pairing an Iroh BLAKE3 sync bundle with its
/// `mantle.vcs.commit-derivation.v1` recipe provenance chain.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDerivationBundleV1 {
    pub schema_version: String,
    pub vault_id: String,
    pub scope: String,
    pub snapshot_revision: String,
    pub snapshot_sequence: u64,
    pub snapshot_tree_id: String,
    pub archive_blake3: String,
    pub archive_bytes: u64,
    pub chunks: Vec<SyncBundleChunkRef>,
    pub blob_digests: Vec<String>,
    pub bundle_root_blake3: String,
    pub derivation_chain: Vec<SyncDerivationRecordV1>,
}

/// Fail-closed verification errors for [`SyncDerivationBundleV1`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DerivationBundleError {
    #[error("unsupported sync derivation bundle schema version: {0}")]
    UnsupportedSchemaVersion(String),
    #[error("invalid bundle metadata: {0}")]
    InvalidMetadata(String),
    #[error("malformed BLAKE3 digest in field {field}")]
    InvalidDigest { field: &'static str },
    #[error("bundle chunks are invalid: {0}")]
    InvalidChunks(String),
    #[error("blob_digests must be sorted unique canonical 64-hex BLAKE3 digests")]
    InvalidBlobDigests,
    #[error("bundle_root_blake3 mismatch: declared {declared}, computed {computed}")]
    BundleRootMismatch { declared: String, computed: String },
    #[error("chunk count mismatch: expected {expected}, received {received}")]
    ChunkCountMismatch { expected: u64, received: u64 },
    #[error("chunk {index} failed integrity verification: {reason}")]
    ChunkTampered { index: u64, reason: String },
    #[error("archive BLAKE3 hash mismatch: declared {declared}, observed {observed}")]
    ArchiveHashMismatch { declared: String, observed: String },
    #[error("derivation chain is empty or exceeds maximum length")]
    InvalidDerivationChain,
    #[error("derivation provenance error: {0}")]
    InvalidProvenance(String),
    #[error("store derivation validation failed: {0}")]
    StoreDerivation(#[from] mneme_store::VaultDerivationError),
    #[error("derivation_id mismatch for stage {stage}: declared {declared}, computed {computed}")]
    DerivationIdMismatch {
        stage: String,
        declared: String,
        computed: String,
    },
    #[error("derivation stage {stage} references unknown parent_tree_id {parent_tree_id}")]
    BrokenProvenanceChain {
        stage: String,
        parent_tree_id: String,
    },
    #[error("derivation stage {stage} uses untrusted tool_closure_digest {tool_closure_digest}")]
    UntrustedToolClosure {
        stage: String,
        tool_closure_digest: String,
    },
}

/// Compute the canonical domain-separated BLAKE3 root digest for a sync derivation bundle.
pub fn compute_bundle_root_blake3(
    snapshot_tree_id: &str,
    archive_blake3: &str,
    archive_bytes: u64,
    chunks: &[SyncBundleChunkRef],
    blob_digests: &[String],
) -> String {
    let mut frame = CanonicalFrame::new(SYNC_BUNDLE_ROOT_DOMAIN_V1);
    frame.text("snapshot_tree_id", snapshot_tree_id);
    frame.text("archive_blake3", archive_blake3);
    frame.bytes("archive_bytes", &archive_bytes.to_le_bytes());
    frame.count("chunk_count", chunks.len());
    for chunk in chunks {
        frame.bytes("chunk_index", &chunk.index.to_le_bytes());
        frame.bytes("chunk_length", &chunk.byte_length.to_le_bytes());
        frame.text("chunk_blake3", &chunk.chunk_blake3);
    }
    frame.count("blob_digest_count", blob_digests.len());
    for digest in blob_digests {
        frame.text("blob_digest", digest);
    }
    frame.finish_hex()
}

impl SyncDerivationBundleV1 {
    /// Construct and validate a [`SyncDerivationBundleV1`] from a [`crate::VaultSnapshotInfo`],
    /// ordered archive chunks, snapshot root tree digest, and `mneme-store` derivation chain.
    pub fn from_snapshot_and_chunks(
        info: &crate::protocol::VaultSnapshotInfo,
        snapshot_tree_id: impl Into<String>,
        archive_chunks: &[&[u8]],
        envelopes: &[mneme_store::VaultDerivationEnvelopeV1],
    ) -> Result<Self, DerivationBundleError> {
        let snapshot_tree_id = snapshot_tree_id.into();
        if archive_chunks.is_empty() || archive_chunks.len() > MAXIMUM_SYNC_BUNDLE_CHUNKS {
            return Err(DerivationBundleError::InvalidChunks(
                "archive_chunks must be non-empty and within chunk bound".to_owned(),
            ));
        }

        let mut full_hasher = blake3::Hasher::new();
        let mut chunks = Vec::with_capacity(archive_chunks.len());
        let mut total_bytes = 0_u64;
        for (idx, payload) in archive_chunks.iter().enumerate() {
            let chunk_len = u64::try_from(payload.len()).map_err(|_| {
                DerivationBundleError::InvalidChunks("chunk length overflows u64".to_owned())
            })?;
            total_bytes = total_bytes.checked_add(chunk_len).ok_or_else(|| {
                DerivationBundleError::InvalidChunks("archive length overflows u64".to_owned())
            })?;
            full_hasher.update(payload);
            let chunk_blake3 = blake3::hash(payload).to_hex().as_str().to_owned();
            let index = u64::try_from(idx).map_err(|_| {
                DerivationBundleError::InvalidChunks("chunk index overflows u64".to_owned())
            })?;
            chunks.push(SyncBundleChunkRef {
                index,
                byte_length: chunk_len,
                chunk_blake3,
            });
        }

        let computed_archive_hash =
            iroh_blobs::Hash::from_bytes(*full_hasher.finalize().as_bytes());
        let declared_archive_hash = info.parsed_bundle_hash().map_err(|error| {
            DerivationBundleError::InvalidMetadata(format!(
                "invalid VaultSnapshotInfo hash: {error}"
            ))
        })?;
        if computed_archive_hash != declared_archive_hash {
            return Err(DerivationBundleError::ArchiveHashMismatch {
                declared: declared_archive_hash.to_string(),
                observed: computed_archive_hash.to_string(),
            });
        }
        if total_bytes != info.bundle_bytes {
            return Err(DerivationBundleError::InvalidChunks(format!(
                "archive byte length mismatch: info declares {}, chunks total {}",
                info.bundle_bytes, total_bytes
            )));
        }

        let archive_blake3 = computed_archive_hash.to_string();
        let mut blob_set: BTreeSet<String> = BTreeSet::new();
        for blob in &info.blobs {
            blob_set.insert(blob.content_digest.hex.clone());
        }
        let blob_digests: Vec<String> = blob_set.into_iter().collect();

        let mut derivation_chain = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            derivation_chain.push(SyncDerivationRecordV1::from_store_envelope(envelope)?);
        }

        let bundle_root_blake3 = compute_bundle_root_blake3(
            &snapshot_tree_id,
            &archive_blake3,
            total_bytes,
            &chunks,
            &blob_digests,
        );

        let bundle = Self {
            schema_version: mneme_store::COMMIT_DERIVATION_SCHEMA_V1.to_owned(),
            vault_id: info.vault_id.clone(),
            scope: info.scope.clone(),
            snapshot_revision: info.head_revision.clone(),
            snapshot_sequence: info.sequence,
            snapshot_tree_id,
            archive_blake3,
            archive_bytes: total_bytes,
            chunks,
            blob_digests,
            bundle_root_blake3,
            derivation_chain,
        };
        bundle.verify_metadata(None)?;
        Ok(bundle)
    }

    /// Parse the Iroh BLAKE3 [`iroh_blobs::Hash`] of the bundled portable archive.
    pub fn parsed_archive_hash(&self) -> Result<iroh_blobs::Hash, DerivationBundleError> {
        iroh_blobs::Hash::from_str(&self.archive_blake3).map_err(|_| {
            DerivationBundleError::InvalidDigest {
                field: "archive_blake3",
            }
        })
    }

    /// Verify bundle metadata, `bundle_root_blake3`, and full `mneme-store` recipe provenance
    /// without requiring chunk bytes in memory.
    ///
    /// When `trusted_tool_closures` is `Some`, every derivation's `tool_closure_digest` must
    /// appear in that allowlist.
    pub fn verify_metadata(
        &self,
        trusted_tool_closures: Option<&BTreeSet<String>>,
    ) -> Result<Vec<mneme_store::VaultDerivationEnvelopeV1>, DerivationBundleError> {
        if self.schema_version != mneme_store::COMMIT_DERIVATION_SCHEMA_V1 {
            return Err(DerivationBundleError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.vault_id.is_empty() {
            return Err(DerivationBundleError::InvalidMetadata(
                "vault_id must be non-empty".to_owned(),
            ));
        }
        crate::protocol::parse_scope_id(&self.scope).map_err(|error| {
            DerivationBundleError::InvalidMetadata(format!("invalid scope: {error}"))
        })?;
        let snapshot_revision = mneme_core::WorkspaceRevisionId::from_hex(&self.snapshot_revision)
            .map_err(|reason| {
                DerivationBundleError::InvalidMetadata(format!(
                    "invalid snapshot_revision: {reason}"
                ))
            })?;
        if !mneme_store::is_canonical_blake3_hex(&self.snapshot_tree_id) {
            return Err(DerivationBundleError::InvalidDigest {
                field: "snapshot_tree_id",
            });
        }
        if !mneme_store::is_canonical_blake3_hex(&self.archive_blake3) {
            return Err(DerivationBundleError::InvalidDigest {
                field: "archive_blake3",
            });
        }
        let _ = self.parsed_archive_hash()?;
        if !mneme_store::is_canonical_blake3_hex(&self.bundle_root_blake3) {
            return Err(DerivationBundleError::InvalidDigest {
                field: "bundle_root_blake3",
            });
        }
        if self.chunks.is_empty() || self.chunks.len() > MAXIMUM_SYNC_BUNDLE_CHUNKS {
            return Err(DerivationBundleError::InvalidChunks(
                "chunks must be non-empty and within chunk bound".to_owned(),
            ));
        }
        let mut summed_bytes = 0_u64;
        for (expected_idx, chunk) in self.chunks.iter().enumerate() {
            let expected_index = u64::try_from(expected_idx).map_err(|_| {
                DerivationBundleError::InvalidChunks("chunk index overflows u64".to_owned())
            })?;
            if chunk.index != expected_index {
                return Err(DerivationBundleError::InvalidChunks(format!(
                    "expected contiguous chunk index {expected_index}, got {}",
                    chunk.index
                )));
            }
            if !mneme_store::is_canonical_blake3_hex(&chunk.chunk_blake3) {
                return Err(DerivationBundleError::InvalidDigest {
                    field: "chunks.chunk_blake3",
                });
            }
            summed_bytes = summed_bytes.checked_add(chunk.byte_length).ok_or_else(|| {
                DerivationBundleError::InvalidChunks("archive length overflows u64".to_owned())
            })?;
        }
        if summed_bytes != self.archive_bytes {
            return Err(DerivationBundleError::InvalidChunks(format!(
                "declared archive_bytes {} does not equal chunk sum {summed_bytes}",
                self.archive_bytes
            )));
        }

        let mut prev_blob: Option<&str> = None;
        for digest in &self.blob_digests {
            if !mneme_store::is_canonical_blake3_hex(digest) {
                return Err(DerivationBundleError::InvalidBlobDigests);
            }
            if prev_blob.is_some_and(|prev| prev >= digest.as_str()) {
                return Err(DerivationBundleError::InvalidBlobDigests);
            }
            prev_blob = Some(digest.as_str());
        }

        let computed_root = compute_bundle_root_blake3(
            &self.snapshot_tree_id,
            &self.archive_blake3,
            self.archive_bytes,
            &self.chunks,
            &self.blob_digests,
        );
        if computed_root != self.bundle_root_blake3 {
            return Err(DerivationBundleError::BundleRootMismatch {
                declared: self.bundle_root_blake3.clone(),
                computed: computed_root,
            });
        }

        if self.derivation_chain.is_empty()
            || self.derivation_chain.len() > MAXIMUM_SYNC_DERIVATION_CHAIN
        {
            return Err(DerivationBundleError::InvalidDerivationChain);
        }

        let mut known_trees: BTreeSet<String> = BTreeSet::new();
        known_trees.insert(self.snapshot_tree_id.clone());
        known_trees.insert(self.bundle_root_blake3.clone());
        let mut verified_envelopes = Vec::with_capacity(self.derivation_chain.len());

        for record in &self.derivation_chain {
            let envelope =
                record.to_verified_store_envelope(snapshot_revision, self.snapshot_sequence)?;
            if let Some(allowlist) = trusted_tool_closures
                && !allowlist.contains(&envelope.tool_closure_digest)
            {
                return Err(DerivationBundleError::UntrustedToolClosure {
                    stage: record.stage.clone(),
                    tool_closure_digest: envelope.tool_closure_digest.clone(),
                });
            }
            if envelope.parent_tree_ids.is_empty() {
                return Err(DerivationBundleError::InvalidProvenance(format!(
                    "stage {} must declare at least one parent_tree_id",
                    record.stage
                )));
            }
            for parent in &envelope.parent_tree_ids {
                if !known_trees.contains(parent) {
                    return Err(DerivationBundleError::BrokenProvenanceChain {
                        stage: record.stage.clone(),
                        parent_tree_id: parent.clone(),
                    });
                }
            }
            known_trees.insert(envelope.output_tree_id.clone());
            verified_envelopes.push(envelope);
        }

        Ok(verified_envelopes)
    }

    /// Fail-closed end-to-end verification of bundle metadata, recipe provenance, every
    /// individual archive chunk's BLAKE3 digest, and the full streaming archive BLAKE3 root.
    pub fn verify_with_chunks(
        &self,
        chunk_payloads: &[&[u8]],
        trusted_tool_closures: Option<&BTreeSet<String>>,
    ) -> Result<Vec<mneme_store::VaultDerivationEnvelopeV1>, DerivationBundleError> {
        let envelopes = self.verify_metadata(trusted_tool_closures)?;
        if chunk_payloads.len() != self.chunks.len() {
            return Err(DerivationBundleError::ChunkCountMismatch {
                expected: usize_to_u64(self.chunks.len()),
                received: usize_to_u64(chunk_payloads.len()),
            });
        }
        let mut full_hasher = blake3::Hasher::new();
        for (chunk_ref, payload) in self.chunks.iter().zip(chunk_payloads.iter()) {
            let observed_len = usize_to_u64(payload.len());
            if observed_len != chunk_ref.byte_length {
                return Err(DerivationBundleError::ChunkTampered {
                    index: chunk_ref.index,
                    reason: format!(
                        "length mismatch: expected {}, got {observed_len}",
                        chunk_ref.byte_length
                    ),
                });
            }
            let observed_chunk_hash = blake3::hash(payload).to_hex().as_str().to_owned();
            if observed_chunk_hash != chunk_ref.chunk_blake3 {
                return Err(DerivationBundleError::ChunkTampered {
                    index: chunk_ref.index,
                    reason: format!(
                        "digest mismatch: expected {}, got {observed_chunk_hash}",
                        chunk_ref.chunk_blake3
                    ),
                });
            }
            full_hasher.update(payload);
        }

        let observed_archive_hash =
            iroh_blobs::Hash::from_bytes(*full_hasher.finalize().as_bytes()).to_string();
        if observed_archive_hash != self.archive_blake3 {
            return Err(DerivationBundleError::ArchiveHashMismatch {
                declared: self.archive_blake3.clone(),
                observed: observed_archive_hash,
            });
        }
        Ok(envelopes)
    }
}

fn usize_to_u64(value: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    let mut bytes = [0u8; 8];
    for (dst, src) in bytes.iter_mut().zip(value.to_le_bytes()) {
        *dst = src;
    }
    u64::from_le_bytes(bytes)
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

    fn count(&mut self, label: &str, count: usize) {
        let encoded = usize_to_u64(count);
        self.bytes(label, &encoded.to_le_bytes());
    }

    fn part(&mut self, value: &[u8]) {
        let length = usize_to_u64(value.len());
        self.0.update(&length.to_le_bytes());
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
        ch.to_string().repeat(mneme_store::BLAKE3_HEX_LENGTH)
    }

    fn build_fixture() -> (
        SyncDerivationBundleV1,
        Vec<Vec<u8>>,
        Vec<mneme_store::VaultDerivationEnvelopeV1>,
    ) {
        let revision = mneme_core::WorkspaceRevisionId::from_bytes([0x22; 16]);
        let manifest = mneme_store::Manifest::genesis(revision);
        let snapshot = mneme_store::Snapshot {
            revision,
            sequence: 12,
            parent: None,
            manifest_digest: manifest.digest(),
            eligibility_generation: 2,
            records: Vec::new(),
            index: mneme_core::SnapshotIndex::new(),
        };
        let snap_tree = mneme_store::snapshot_tree_id(&snapshot);

        let doc_drv = mneme_store::VaultDerivationEnvelopeV1::for_doc_extract(
            &snapshot,
            hex_of('1'),
            hex_of('2'),
            b"canonical-facts-preserves-v1",
        )
        .expect("doc drv");
        let datalog_drv = mneme_store::VaultDerivationEnvelopeV1::for_datalog_projection(
            &snapshot,
            doc_drv.output_tree_id.clone(),
            hex_of('3'),
            hex_of('4'),
            b"belief-projection-tree-v1",
        )
        .expect("datalog drv");
        let summary_bytes = b"bounded-summary-v1";
        let summary_tree = mneme_store::canonical_tree_digest(
            mneme_store::ARTIFACT_BOUNDED_SUMMARIES,
            summary_bytes,
        );
        let mut sampler_params = BTreeMap::new();
        sampler_params.insert("temperature".to_owned(), "0.0".to_owned());
        let fod_drv = mneme_store::VaultDerivationEnvelopeV1::for_consolidation_fod(
            &snapshot,
            vec![datalog_drv.output_tree_id.clone()],
            hex_of('5'),
            hex_of('6'),
            mneme_store::VaultFodProvenance {
                expected_tree_id: summary_tree,
                prompt_digest: hex_of('7'),
                model_weights_blake3: hex_of('8'),
                sampler_params,
                seed: 9,
            },
            summary_bytes,
        )
        .expect("fod drv");

        let chunk_0 = b"iroh-archive-chunk-0:header-and-records".to_vec();
        let chunk_1 = b"iroh-archive-chunk-1:blobs-and-manifest".to_vec();
        let mut full_archive = Vec::new();
        full_archive.extend_from_slice(&chunk_0);
        full_archive.extend_from_slice(&chunk_1);
        let archive_hash = iroh_blobs::Hash::new(&full_archive);

        let info = crate::protocol::VaultSnapshotInfo {
            vault_id: "vault-research-alpha".to_owned(),
            scope: mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "research")
                .expect("scope")
                .to_string(),
            head_revision: revision.to_hex(),
            head_revision_digest: crate::protocol::WireDigest::from_digest(manifest.digest()),
            sequence: snapshot.sequence,
            eligibility_generation: snapshot.eligibility_generation,
            bundle_hash: archive_hash.to_string(),
            bundle_bytes: u64::try_from(full_archive.len()).unwrap_or(0),
            blobs: Vec::new(),
            hlc: None,
            signed_tree_head: None,
            consistency_proof: None,
        };

        let envelopes = vec![doc_drv, datalog_drv, fod_drv];
        let chunk_slices: Vec<&[u8]> = vec![chunk_0.as_slice(), chunk_1.as_slice()];
        let bundle = SyncDerivationBundleV1::from_snapshot_and_chunks(
            &info,
            snap_tree,
            &chunk_slices,
            &envelopes,
        )
        .expect("bundle should build and verify");
        (bundle, vec![chunk_0, chunk_1], envelopes)
    }

    #[test]
    fn valid_bundle_verifies_and_matches_mneme_store_derivation_ids() {
        let (bundle, chunks, store_envelopes) = build_fixture();
        let chunk_slices: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let trusted_tools: BTreeSet<String> = [hex_of('2'), hex_of('4'), hex_of('6')]
            .into_iter()
            .collect();

        let verified = bundle
            .verify_with_chunks(&chunk_slices, Some(&trusted_tools))
            .expect("valid bundle must verify");
        assert_eq!(verified, store_envelopes);

        for (record, envelope) in bundle.derivation_chain.iter().zip(store_envelopes.iter()) {
            assert_eq!(Ok(record.derivation_id.clone()), envelope.derivation_id());
        }

        let json = serde_json::to_string(&bundle).expect("serialize bundle");
        let decoded: SyncDerivationBundleV1 =
            serde_json::from_str(&json).expect("deserialize bundle");
        assert_eq!(decoded, bundle);
        assert!(
            decoded
                .verify_with_chunks(&chunk_slices, Some(&trusted_tools))
                .is_ok()
        );
    }

    #[test]
    fn tampered_chunk_and_root_fail_closed() {
        let (bundle, chunks, _) = build_fixture();

        // Tamper one byte in chunk 1
        let mut tampered_chunk_1 = chunks[1].clone();
        tampered_chunk_1[0] ^= 0xFF;
        let bad_slices: Vec<&[u8]> = vec![chunks[0].as_slice(), tampered_chunk_1.as_slice()];
        let err = bundle
            .verify_with_chunks(&bad_slices, None)
            .expect_err("tampered chunk must fail closed");
        assert!(matches!(
            err,
            DerivationBundleError::ChunkTampered { index: 1, .. }
        ));

        // Tamper bundle_root_blake3
        let mut tampered_root = bundle.clone();
        tampered_root.bundle_root_blake3 = hex_of('0');
        let good_slices: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let root_err = tampered_root
            .verify_with_chunks(&good_slices, None)
            .expect_err("tampered bundle root must fail closed");
        assert!(matches!(
            root_err,
            DerivationBundleError::BundleRootMismatch { .. }
        ));

        // Untrusted tool closure
        let restricted: BTreeSet<String> = [hex_of('2')].into_iter().collect();
        let tool_err = bundle
            .verify_with_chunks(&good_slices, Some(&restricted))
            .expect_err("untrusted tool closure must fail closed");
        assert!(matches!(
            tool_err,
            DerivationBundleError::UntrustedToolClosure { .. }
        ));
    }

    #[test]
    fn tampered_derivation_id_or_broken_chain_fails_closed() {
        let (bundle, chunks, _) = build_fixture();
        let good_slices: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();

        let mut bad_drv_id = bundle.clone();
        bad_drv_id.derivation_chain[0].derivation_id = hex_of('9');
        let id_err = bad_drv_id
            .verify_with_chunks(&good_slices, None)
            .expect_err("mismatched derivation_id must fail closed");
        assert!(matches!(
            id_err,
            DerivationBundleError::DerivationIdMismatch { .. }
        ));

        // Break parent linkage on stage 1 (recompute its derivation_id so only chain continuity fails)
        let mut broken_chain = bundle;
        let revision = mneme_core::WorkspaceRevisionId::from_hex(&broken_chain.snapshot_revision)
            .expect("rev");
        let mut env = broken_chain.derivation_chain[1]
            .to_verified_store_envelope(revision, broken_chain.snapshot_sequence)
            .expect("env");
        env.parent_tree_ids = vec![hex_of('d')];
        broken_chain.derivation_chain[1] =
            SyncDerivationRecordV1::from_store_envelope(&env).expect("re-sign record");
        let chain_err = broken_chain
            .verify_with_chunks(&good_slices, None)
            .expect_err("disconnected derivation chain must fail closed");
        assert!(matches!(
            chain_err,
            DerivationBundleError::BrokenProvenanceChain { .. }
        ));
    }
}

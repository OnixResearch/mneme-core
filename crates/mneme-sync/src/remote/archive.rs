//! Archival push, erasure-barrier-safe restore, and thin-client lazy blob
//! hydration across any [`super::CaRemote`].
//!
//! - [`push_workspace_archive`] exports a scope-eligible portable `.mneme`
//!   exchange archive, all referenced source blobs, and the workspace's
//!   suppression ledger, transforms them via [`super::codec`], uploads
//!   write-once, and publishes a [`super::SignedRemoteManifest`]. It never
//!   reads or uploads `ledger.sqlite3`.
//! - [`restore_workspace_archive`] verifies the target manifest AND scans every
//!   trusted manifest for `vault_id` to construct the monotonic highest-generation
//!   merged suppression ledger, rebuilds the destination strictly via signed
//!   portable restore, applies the merged suppression ledger via
//!   [`mneme_store::Workspace::apply_restore_suppression_ledger`], and runs
//!   [`mneme_store::verify_workspace`] in [`mneme_store::VerifyMode::Full`].
//! - [`hydrate_blob_with_fallback`] resolves a blob from a primary remote
//!   (e.g. `IrohBlobsRemote`) and falls back transparently to a secondary
//!   remote (e.g. encrypted `S3CaRemote`), verifying AEAD/Zstd and digest.

use std::io::Write;

const EXCHANGE_BUNDLE_MEDIA_TYPE: &str = "application/vnd.mneme.portable-archive";
const SUPPRESSION_LEDGER_MEDIA_TYPE: &str = "application/vnd.mneme.suppression-ledger";
const DEFAULT_BLOB_MEDIA_TYPE: &str = "application/octet-stream";
const RETENTION_LEDGER_LABEL: &str = "retention-state";
const RETENTION_LEDGER_V2_VERSION: i64 = 2;
const RETENTION_LEDGER_V2_FIELDS: usize = 5;
const LEDGER_IDX_VERSION: usize = 0;
const LEDGER_IDX_GENERATION: usize = 1;
const LEDGER_IDX_GENESIS: usize = 2;
const LEDGER_IDX_SUPPRESSIONS: usize = 3;
const LEDGER_IDX_PRUNINGS: usize = 4;

/// Parameters for archiving one workspace scope onto a [`super::CaRemote`].
pub struct ArchivePushRequest<'a> {
    pub workspace: &'a mneme_store::Workspace,
    pub vault_id: &'a str,
    pub scope: &'a mneme_core::ScopeId,
    pub signing_key: &'a iroh::SecretKey,
    pub issued_at_unix_secs: u64,
    pub transform: &'a super::codec::BlobTransformConfig,
}

/// Summary returned by [`push_workspace_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivePushReport {
    pub manifest_key: String,
    pub manifest: super::SignedRemoteManifest,
    pub blobs_uploaded: u64,
    pub blobs_deduplicated: u64,
    pub total_encoded_bytes: u64,
}

/// Parameters for restoring a workspace from a [`super::CaRemote`].
pub struct ArchiveRestoreRequest<'a> {
    pub vault_id: &'a str,
    pub manifest_key: Option<&'a str>,
    pub destination: &'a std::path::Path,
    pub trusted_signers: &'a std::collections::BTreeSet<iroh::EndpointId>,
    pub transform: &'a super::codec::BlobTransformConfig,
    pub workspace_config: crate::node::WorkspaceConfigFactory,
    pub max_blob_bytes: u64,
}

/// Summary returned by [`restore_workspace_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRestoreReport {
    pub manifest_key: String,
    pub manifest: super::SignedRemoteManifest,
    pub local_revision: mneme_core::WorkspaceRevisionId,
    pub local_sequence: u64,
    pub suppression_ledgers_scanned: u64,
    pub effective_eligibility_generation: u64,
    pub blobs_verified: u64,
    pub verify_report: mneme_store::VerifyReport,
}

/// Which remote served a lazily hydrated blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HydratedBlobSource {
    /// Served and verified from the primary remote.
    Primary,
    /// Primary missed or failed; served and verified from the fallback remote.
    Fallback,
}

/// Verified blob payload returned by [`hydrate_blob_with_fallback`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedBlob {
    pub bytes: Vec<u8>,
    pub source: HydratedBlobSource,
}

/// Export `request.scope` from `request.workspace`, upload all blobs, the
/// portable `mneme exchange` archive, and the suppression ledger write-once to
/// `remote`, then publish a signed [`super::SignedRemoteManifest`].
pub async fn push_workspace_archive(
    remote: &dyn super::CaRemote,
    request: &ArchivePushRequest<'_>,
) -> crate::error::Result<ArchivePushReport> {
    super::validate_vault_id(request.vault_id)?;

    let head_revision = request.workspace.current_revision()?;
    let sequence = request.workspace.current_sequence()?;
    let staging_dir = tempfile::tempdir().map_err(|error| {
        crate::error::Failure::Io(format!("create archive push staging dir: {error}"))
    })?;
    let archive_path = staging_dir.path().join("exchange.mneme");
    let export_report = request
        .workspace
        .export_portable(&archive_path, request.scope)?;
    if export_report.revision != head_revision || export_report.sequence != sequence {
        return Err(crate::error::Failure::Protocol(
            "workspace advanced during archive export; retry".to_owned(),
        ));
    }

    let portable_manifest = mneme_store::portability::read_archive_manifest(&archive_path)?;
    let archive_bytes = std::fs::read(&archive_path).map_err(|error| {
        crate::error::Failure::Io(format!("read exported portable archive: {error}"))
    })?;
    let ledger_bytes = request.workspace.export_suppression_ledger()?;

    let exchange_bundle_digest = mneme_core::ContentDigest::of_source_bytes(&archive_bytes);
    let suppression_ledger_digest = mneme_core::ContentDigest::of_source_bytes(&ledger_bytes);

    let mut blobs_uploaded = 0_u64;
    let mut blobs_deduplicated = 0_u64;
    let mut total_encoded_bytes = 0_u64;

    let encoded_bundle = super::codec::encode_remote_blob(
        request.vault_id,
        &exchange_bundle_digest,
        EXCHANGE_BUNDLE_MEDIA_TYPE,
        &archive_bytes,
        request.transform,
    )?;
    record_upload(
        upload_if_absent(remote, &exchange_bundle_digest, &encoded_bundle).await?,
        encoded_bundle.len() as u64,
        &mut blobs_uploaded,
        &mut blobs_deduplicated,
        &mut total_encoded_bytes,
    );

    let encoded_ledger = super::codec::encode_remote_blob(
        request.vault_id,
        &suppression_ledger_digest,
        SUPPRESSION_LEDGER_MEDIA_TYPE,
        &ledger_bytes,
        request.transform,
    )?;
    record_upload(
        upload_if_absent(remote, &suppression_ledger_digest, &encoded_ledger).await?,
        encoded_ledger.len() as u64,
        &mut blobs_uploaded,
        &mut blobs_deduplicated,
        &mut total_encoded_bytes,
    );

    let media_types = collect_blob_media_types(&portable_manifest);
    let mut blob_entries = Vec::with_capacity(portable_manifest.blobs.len());
    for blob in &portable_manifest.blobs {
        let plaintext = mneme_store::payload::read(request.workspace.root(), blob.digest)?;
        let actual_len = plaintext.len() as u64;
        if actual_len != blob.length {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "source blob {} length {actual_len} differs from portable manifest {}",
                blob.digest.to_hex(),
                blob.length
            )));
        }
        let media_type = media_types
            .get(blob.digest.as_bytes())
            .cloned()
            .unwrap_or_else(|| DEFAULT_BLOB_MEDIA_TYPE.to_owned());
        let blake3_digest = match blob.digest.algorithm() {
            mneme_core::HashAlgorithm::Blake3 => None,
            mneme_core::HashAlgorithm::Sha256 => {
                Some(blake3::hash(&plaintext).to_hex().to_string())
            }
        };
        let encoded = super::codec::encode_remote_blob(
            request.vault_id,
            &blob.digest,
            &media_type,
            &plaintext,
            request.transform,
        )?;
        let transformed = encoded != plaintext;
        record_upload(
            upload_if_absent(remote, &blob.digest, &encoded).await?,
            encoded.len() as u64,
            &mut blobs_uploaded,
            &mut blobs_deduplicated,
            &mut total_encoded_bytes,
        );
        blob_entries.push(super::RemoteBlobEntry {
            digest: blob.digest,
            blake3_digest,
            media_type,
            size_bytes: blob.length,
            transformed,
        });
    }

    let mut manifest = super::SignedRemoteManifest {
        schema: super::REMOTE_MANIFEST_SCHEMA.to_owned(),
        vault_id: request.vault_id.to_owned(),
        scope: request.scope.to_string(),
        sequence,
        revision: head_revision,
        eligibility_generation: portable_manifest.generation,
        manifest_digest: String::new(),
        exchange_bundle_digest,
        suppression_ledger_digest,
        blob_entries,
        signer: request.signing_key.public(),
        issued_at_unix_secs: request.issued_at_unix_secs,
        signature_hex: String::new(),
    };
    manifest.sign(request.signing_key)?;
    let manifest_key = manifest.object_key()?;
    remote.put_manifest(&manifest).await?;

    Ok(ArchivePushReport {
        manifest_key,
        manifest,
        blobs_uploaded,
        blobs_deduplicated,
        total_encoded_bytes,
    })
}

/// Restore a verified workspace from `remote` into `request.destination`,
/// enforcing the highest-generation merged suppression ledger across ALL
/// trusted manifests for `request.vault_id` so restoring an older snapshot can
/// never resurrect any record erased past a newer erasure barrier.
pub async fn restore_workspace_archive(
    remote: &dyn super::CaRemote,
    request: &ArchiveRestoreRequest<'_>,
) -> crate::error::Result<ArchiveRestoreReport> {
    super::validate_vault_id(request.vault_id)?;
    if request.trusted_signers.is_empty() {
        return Err(crate::error::Failure::InvalidConfig(
            "trusted_signers must contain at least one Ed25519 signer".to_owned(),
        ));
    }

    let summaries = remote.list_manifests(request.vault_id).await?;
    if summaries.is_empty() {
        return Err(crate::error::Failure::Protocol(format!(
            "no remote manifests found for vault {}",
            request.vault_id
        )));
    }

    let mut verified_manifests: Vec<(String, super::SignedRemoteManifest)> =
        Vec::with_capacity(summaries.len());
    for summary in &summaries {
        let manifest = remote.get_manifest(request.vault_id, &summary.key).await?;
        manifest.verify(request.trusted_signers)?;
        if manifest.vault_id != request.vault_id {
            return Err(crate::error::Failure::VerificationFailed(
                "verified manifest vault_id disagrees with restore request".to_owned(),
            ));
        }
        verified_manifests.push((summary.key.clone(), manifest));
    }

    let (target_key, target_manifest) =
        select_target_manifest(&verified_manifests, request.manifest_key)?;

    // Scan ALL verified manifests for this vault to compute the monotonic
    // merged suppression barrier across all generations.
    let target_ledger_bytes = fetch_and_decode_blob(
        remote,
        request.vault_id,
        &target_manifest.suppression_ledger_digest,
        request.max_blob_bytes,
        request.transform,
    )
    .await?;
    let mut merged_ledger = decode_suppression_ledger_v2(&target_ledger_bytes)?;
    let expected_source_genesis = merged_ledger.genesis;
    let mut suppression_ledgers_scanned = 1_u64;

    for (key, manifest) in &verified_manifests {
        if key == &target_key {
            continue;
        }
        let ledger_bytes = fetch_and_decode_blob(
            remote,
            request.vault_id,
            &manifest.suppression_ledger_digest,
            request.max_blob_bytes,
            request.transform,
        )
        .await?;
        let parsed = decode_suppression_ledger_v2(&ledger_bytes)?;
        if parsed.genesis != expected_source_genesis {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "remote manifest {key} carries a suppression ledger from a foreign workspace genesis"
            )));
        }
        merged_ledger.merge_from(parsed);
        suppression_ledgers_scanned = suppression_ledgers_scanned.saturating_add(1);
    }

    // Download, decrypt/decompress, and verify every blob listed in the target manifest.
    let mut blobs_verified = 0_u64;
    for entry in &target_manifest.blob_entries {
        let plaintext = fetch_and_decode_blob(
            remote,
            request.vault_id,
            &entry.digest,
            request.max_blob_bytes,
            request.transform,
        )
        .await?;
        if plaintext.len() as u64 != entry.size_bytes {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "remote blob {} decoded length {} differs from manifest {}",
                entry.digest.to_hex(),
                plaintext.len(),
                entry.size_bytes
            )));
        }
        if let Some(expected_b3) = &entry.blake3_digest {
            let actual_b3 = blake3::hash(&plaintext).to_hex().to_string();
            if actual_b3 != *expected_b3 {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "remote blob {} BLAKE3 mapping disagrees with manifest",
                    entry.digest.to_hex()
                )));
            }
        }
        blobs_verified = blobs_verified.saturating_add(1);
    }

    // Download, verify, and stage the signed portable exchange archive.
    let archive_bytes = fetch_and_decode_blob(
        remote,
        request.vault_id,
        &target_manifest.exchange_bundle_digest,
        request.max_blob_bytes,
        request.transform,
    )
    .await?;
    let staging_dir = tempfile::tempdir().map_err(|error| {
        crate::error::Failure::Io(format!("create restore staging dir: {error}"))
    })?;
    let staged_archive = staging_dir.path().join("restore-exchange.mneme");
    write_synced_file(&staged_archive, &archive_bytes)?;

    let portable_manifest = mneme_store::portability::read_archive_manifest(&staged_archive)?;
    verify_archive_matches_remote_manifest(&portable_manifest, &target_manifest)?;

    // Reconstruct the destination workspace strictly via portable exchange restore
    // (zero ledger.sqlite3 copying!).
    let _restored = mneme_store::portability::restore(
        &staged_archive,
        request.destination,
        (request.workspace_config)(),
    )?;

    // Open with META_RESTORE_PENDING set (fail-closed until suppression ledger is applied),
    // rebind the verified merged suppression ledger to the freshly reconstructed workspace's
    // genesis revision, and apply via apply_restore_suppression_ledger.
    let mut workspace =
        mneme_store::Workspace::open_restored(request.destination, (request.workspace_config)())?;
    let restored_genesis = workspace.genesis_revision()?;
    let restored_generation = workspace.eligibility_generation()?;
    let rebound_ledger = merged_ledger.encode_for_genesis(
        restored_genesis,
        merged_ledger.generation.max(restored_generation),
    )?;
    workspace.apply_restore_suppression_ledger(&rebound_ledger)?;

    let local_revision = workspace.current_revision()?;
    let local_sequence = workspace.current_sequence()?;
    let effective_eligibility_generation = workspace.eligibility_generation()?;
    drop(workspace);

    let verify_report =
        mneme_store::verify_workspace(request.destination, mneme_store::VerifyMode::Full)?;
    if !verify_report.is_healthy() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "{} integrity issues reported by verify_workspace after remote restore",
            verify_report.issues.len()
        )));
    }

    Ok(ArchiveRestoreReport {
        manifest_key: target_key,
        manifest: target_manifest,
        local_revision,
        local_sequence,
        suppression_ledgers_scanned,
        effective_eligibility_generation,
        blobs_verified,
        verify_report,
    })
}

/// Thin-client lazy blob hydration: attempt `primary` (e.g. `IrohBlobsRemote`)
/// and transparently fall back to `fallback` (e.g. encrypted `S3CaRemote`),
/// verifying AEAD/Zstd framing and canonical `ContentDigest` before returning.
pub async fn hydrate_blob_with_fallback(
    primary: &dyn super::CaRemote,
    fallback: Option<&dyn super::CaRemote>,
    vault_id: &str,
    digest: &mneme_core::ContentDigest,
    max_bytes: u64,
    transform: &super::codec::BlobTransformConfig,
) -> crate::error::Result<HydratedBlob> {
    super::validate_vault_id(vault_id)?;
    if matches!(primary.has_blob(digest).await, Ok(true)) {
        let raw = primary.get_blob(digest, max_bytes).await?;
        let bytes = super::codec::decode_remote_blob(vault_id, digest, &raw, transform)?;
        return Ok(HydratedBlob {
            bytes,
            source: HydratedBlobSource::Primary,
        });
    }
    let Some(secondary) = fallback else {
        return Err(crate::error::Failure::Protocol(format!(
            "blob {} unavailable on primary remote and no fallback remote configured",
            digest.to_hex()
        )));
    };
    let raw = secondary.get_blob(digest, max_bytes).await?;
    let bytes = super::codec::decode_remote_blob(vault_id, digest, &raw, transform)?;
    Ok(HydratedBlob {
        bytes,
        source: HydratedBlobSource::Fallback,
    })
}

async fn upload_if_absent(
    remote: &dyn super::CaRemote,
    digest: &mneme_core::ContentDigest,
    encoded_bytes: &[u8],
) -> crate::error::Result<super::PutBlobDisposition> {
    if remote.has_blob(digest).await? {
        return Ok(super::PutBlobDisposition::AlreadyPresent);
    }
    remote.put_blob(digest, encoded_bytes).await
}

fn record_upload(
    disposition: super::PutBlobDisposition,
    encoded_bytes: u64,
    uploaded: &mut u64,
    deduplicated: &mut u64,
    total_bytes: &mut u64,
) {
    match disposition {
        super::PutBlobDisposition::Uploaded => {
            *uploaded = uploaded.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(encoded_bytes);
        }
        super::PutBlobDisposition::AlreadyPresent => {
            *deduplicated = deduplicated.saturating_add(1);
        }
    }
}

async fn fetch_and_decode_blob(
    remote: &dyn super::CaRemote,
    vault_id: &str,
    digest: &mneme_core::ContentDigest,
    max_bytes: u64,
    transform: &super::codec::BlobTransformConfig,
) -> crate::error::Result<Vec<u8>> {
    let stored = remote.get_blob(digest, max_bytes).await?;
    super::codec::decode_remote_blob(vault_id, digest, &stored, transform)
}

fn select_target_manifest(
    verified: &[(String, super::SignedRemoteManifest)],
    requested_key: Option<&str>,
) -> crate::error::Result<(String, super::SignedRemoteManifest)> {
    if let Some(wanted) = requested_key {
        let found = verified
            .iter()
            .find(|(key, _)| key == wanted)
            .ok_or_else(|| {
                crate::error::Failure::Protocol(format!(
                    "requested remote manifest {wanted} not found"
                ))
            })?;
        return Ok((found.0.clone(), found.1.clone()));
    }
    let latest = verified
        .iter()
        .max_by(|(_, left), (_, right)| {
            (left.sequence, left.revision.to_hex()).cmp(&(right.sequence, right.revision.to_hex()))
        })
        .ok_or_else(|| {
            crate::error::Failure::Protocol("no verified remote manifests available".to_owned())
        })?;
    Ok((latest.0.clone(), latest.1.clone()))
}

fn collect_blob_media_types(
    portable_manifest: &mneme_store::portability::PortableManifest,
) -> std::collections::BTreeMap<[u8; 32], String> {
    let mut media_types = std::collections::BTreeMap::new();
    for record in &portable_manifest.records {
        for revision in &record.revisions {
            if revision.envelope.kind != mneme_core::RecordKind::SourceRevision {
                continue;
            }
            let Some(value) = revision.envelope.payload.get("content") else {
                continue;
            };
            if let Ok(mneme_core::SourceContent::Retained(retained)) =
                mneme_core::SourceContent::from_value(value, &mneme_core::Path::root())
            {
                media_types
                    .entry(*retained.digest().as_bytes())
                    .or_insert_with(|| retained.media_type().as_str().to_owned());
            }
        }
    }
    media_types
}

fn verify_archive_matches_remote_manifest(
    portable: &mneme_store::portability::PortableManifest,
    remote: &super::SignedRemoteManifest,
) -> crate::error::Result<()> {
    if portable.revision != remote.revision
        || portable.sequence != remote.sequence
        || portable.scope.to_string() != remote.scope
    {
        return Err(crate::error::Failure::VerificationFailed(
            "portable archive revision, sequence, or scope disagrees with signed remote manifest"
                .to_owned(),
        ));
    }
    let manifest_digests: std::collections::BTreeSet<mneme_core::ContentDigest> = remote
        .blob_entries
        .iter()
        .map(|entry| entry.digest)
        .collect();
    for blob in &portable.blobs {
        if !manifest_digests.contains(&blob.digest) {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "portable archive references blob {} absent from signed remote manifest",
                blob.digest.to_hex()
            )));
        }
    }
    Ok(())
}

struct ParsedSuppressionLedger {
    generation: u64,
    genesis: mneme_core::WorkspaceRevisionId,
    suppressions: std::collections::BTreeSet<mneme_core::Value>,
    prunings: std::collections::BTreeSet<mneme_core::Value>,
}

impl ParsedSuppressionLedger {
    fn merge_from(&mut self, other: Self) {
        self.generation = self.generation.max(other.generation);
        self.suppressions.extend(other.suppressions);
        self.prunings.extend(other.prunings);
    }

    fn encode_for_genesis(
        &self,
        genesis: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<Vec<u8>> {
        let gen_i64 = i64::try_from(generation).map_err(|_| {
            crate::error::Failure::Protocol("suppression ledger generation exceeds i64".to_owned())
        })?;
        let value = mneme_core::Value::record_named(
            RETENTION_LEDGER_LABEL,
            vec![
                mneme_core::Value::integer(RETENTION_LEDGER_V2_VERSION),
                mneme_core::Value::integer(gen_i64),
                genesis.to_value(),
                mneme_core::Value::set(self.suppressions.iter().cloned()),
                mneme_core::Value::set(self.prunings.iter().cloned()),
            ],
        );
        Ok(mneme_core::binary::encode(&value))
    }
}

fn decode_suppression_ledger_v2(bytes: &[u8]) -> crate::error::Result<ParsedSuppressionLedger> {
    let value = mneme_core::binary::decode(bytes).map_err(|error| {
        crate::error::Failure::VerificationFailed(format!(
            "suppression ledger is not valid canonical Preserves: {error}"
        ))
    })?;
    let record = value.as_record().ok_or_else(|| {
        crate::error::Failure::VerificationFailed(
            "suppression ledger root is not a Preserves record".to_owned(),
        )
    })?;
    if record.label() != &mneme_core::Value::symbol(RETENTION_LEDGER_LABEL)
        || record.fields().len() != RETENTION_LEDGER_V2_FIELDS
    {
        return Err(crate::error::Failure::VerificationFailed(
            "suppression ledger does not match v2 retention-state envelope".to_owned(),
        ));
    }
    let version = record.fields()[LEDGER_IDX_VERSION]
        .as_integer()
        .and_then(mneme_core::SignedInteger::to_i64)
        .ok_or_else(|| {
            crate::error::Failure::VerificationFailed(
                "suppression ledger version is not an integer".to_owned(),
            )
        })?;
    if version != RETENTION_LEDGER_V2_VERSION {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "unsupported suppression ledger version {version}"
        )));
    }
    let generation = record.fields()[LEDGER_IDX_GENERATION]
        .as_integer()
        .and_then(mneme_core::SignedInteger::to_i64)
        .and_then(|val| u64::try_from(val).ok())
        .ok_or_else(|| {
            crate::error::Failure::VerificationFailed(
                "suppression ledger generation is not a non-negative integer".to_owned(),
            )
        })?;
    let genesis = mneme_core::WorkspaceRevisionId::from_value(
        &record.fields()[LEDGER_IDX_GENESIS],
        &mneme_core::Path::root().index(LEDGER_IDX_GENESIS),
    )
    .map_err(|error| {
        crate::error::Failure::VerificationFailed(format!(
            "suppression ledger genesis revision invalid: {error}"
        ))
    })?;
    let suppressions = record.fields()[LEDGER_IDX_SUPPRESSIONS]
        .as_set()
        .ok_or_else(|| {
            crate::error::Failure::VerificationFailed(
                "suppression ledger suppressions field is not a set".to_owned(),
            )
        })?
        .iter()
        .cloned()
        .collect();
    let prunings = record.fields()[LEDGER_IDX_PRUNINGS]
        .as_set()
        .ok_or_else(|| {
            crate::error::Failure::VerificationFailed(
                "suppression ledger prunings field is not a set".to_owned(),
            )
        })?
        .iter()
        .cloned()
        .collect();
    Ok(ParsedSuppressionLedger {
        generation,
        genesis,
        suppressions,
        prunings,
    })
}

fn write_synced_file(path: &std::path::Path, bytes: &[u8]) -> crate::error::Result<()> {
    let mut file = std::fs::File::create(path).map_err(|error| {
        crate::error::Failure::Io(format!("create staged file {}: {error}", path.display()))
    })?;
    file.write_all(bytes).map_err(|error| {
        crate::error::Failure::Io(format!("write staged file {}: {error}", path.display()))
    })?;
    file.sync_all().map_err(|error| {
        crate::error::Failure::Io(format!("sync staged file {}: {error}", path.display()))
    })
}

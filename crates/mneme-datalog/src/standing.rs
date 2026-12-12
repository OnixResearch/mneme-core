//! Persistent, BLAKE3-verified, zstd-compressed revision-stamped standing views.
//!
//! Stores compiled columnar checkpoints under `<workspace>/indexes/datalog-standing/`
//! keyed by `(workspace_genesis, scope, revision_id, eligibility_generation,
//! schema_version, rules_digest, custody_fingerprint)`.
//!
//! Safety and fail-closed invariants:
//! - Every read enforces `mneme-kernel` scope visibility (`access.allows(scope)`).
//! - Any advance in `eligibility_generation` or scope key-puncture custody
//!   immediately unlinks stale checkpoint files before serving any read.
//! - Every file is checked with `symlink_metadata` (symlinks refused), bounded
//!   against decompression bombs, verified against its 32-byte BLAKE3 digest,
//!   and validated on all key fields; corruption causes unlink + clean rebuild.
//! - Writes are atomic via temp file + `fsync` + `rename`.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

use crate::interner::{Interner, PredId, RecordIdIdx, SourceKeyId, SymbolTable, ValueId, VaultId};
use crate::provenance_arena::{
    CompactPremise, CompactSupport, PremiseExtra, ProvenanceArena, RowExtras, SupportExtras,
};
use crate::relation::{
    ArityPartition, ColumnarDatabase, CompactRelation, ROW_FLAG_ACTIVE, ROW_FLAG_CANONICAL,
    ROW_FLAG_HAS_EXTRAS, RowId, TupleStorage,
};

/// Subdirectory under `<workspace_root>` storing standing-view checkpoints.
pub const STANDING_VIEW_DIR: &str = "indexes/datalog-standing";
/// Storage role registered with `mneme-store` / `mneme-retention` for physical forget cleanup.
pub const STANDING_VIEW_STORAGE_ROLE: &str = "datalog-standing-view-projection";

/// Canonical retention-participant / projection name for one scope's standing-view checkpoints.
pub fn standing_projection_name(scope: &mneme_core::ScopeId) -> String {
    let hash = blake3::hash(scope.to_string().as_bytes())
        .to_hex()
        .to_string();
    format!("datalog-standing:{hash}")
}

/// Reserved `rules_digest` marker for compiled base-extent checkpoints.
pub const BASE_EXTENTS_RULES_DIGEST: &str = "base-extents-v1";

const MAGIC: &[u8; 8] = b"MNEMEDSV";
const FORMAT_VERSION: u32 = 1;
const HEADER_LEN: usize = 8 + 4 + 4 + 8 + 8 + 32; // 64 bytes
const MAX_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB fail-closed ceiling
const ZSTD_LEVEL: i32 = 3;
const CUSTODY_DOMAIN: &[u8] = b"mneme.datalog.standing-custody.v1\0";
const KEY_DOMAIN: &[u8] = b"mneme.datalog.standing-key.v1\0";

static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Cache key identifying one persistent standing-view checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingCheckpointKey {
    pub workspace_genesis: mneme_core::WorkspaceRevisionId,
    pub scope: mneme_core::ScopeId,
    pub revision_id: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
    pub schema_version: u64,
    pub rules_digest: String,
    pub custody_fingerprint: [u8; 32],
}

impl StandingCheckpointKey {
    /// Deterministic BLAKE3 hex filename stem for this key.
    pub fn file_stem(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(KEY_DOMAIN);
        hasher.update(self.workspace_genesis.as_bytes());
        hasher.update(self.scope.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(self.revision_id.as_bytes());
        hasher.update(&self.eligibility_generation.to_le_bytes());
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(self.rules_digest.as_bytes());
        hasher.update(b"\0");
        hasher.update(&self.custody_fingerprint);
        hasher.finalize().to_hex().to_string()
    }

    /// Logical family stem (ignoring `revision_id`) used to locate prior checkpoints
    /// eligible for incremental DBSP delta advance.
    pub fn family_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(KEY_DOMAIN);
        hasher.update(b"family\0");
        hasher.update(self.workspace_genesis.as_bytes());
        hasher.update(self.scope.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(&self.eligibility_generation.to_le_bytes());
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(self.rules_digest.as_bytes());
        hasher.update(b"\0");
        hasher.update(&self.custody_fingerprint);
        *hasher.finalize().as_bytes()
    }
}

/// Outcome of loading or advancing a persistent standing view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistentLoadMode {
    /// Exact revision checkpoint hit on disk (BLAKE3-verified, zero SQLite load).
    DiskHit,
    /// Loaded earlier revision checkpoint and advanced via revision delta.
    DiskAdvanced,
    /// Built fresh from workspace and persisted atomically to disk.
    Rebuilt,
}

/// Loaded persistent standing-view result.
pub struct LoadedStandingView {
    pub db: ColumnarDatabase,
    pub key: StandingCheckpointKey,
    pub mode: PersistentLoadMode,
    pub unlinked_stale_files: usize,
}

/// Persistent standing-view manager bound to `<workspace>/indexes/datalog-standing/`.
pub struct PersistentStandingStore {
    dir: std::path::PathBuf,
}

impl PersistentStandingStore {
    /// Bind to `<workspace>/indexes/datalog-standing/`.
    pub fn for_workspace(workspace: &mneme_store::Workspace) -> Self {
        Self {
            dir: workspace.root().join(STANDING_VIEW_DIR),
        }
    }

    /// Directory where checkpoint files live.
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// Immediately invalidate and unlink any checkpoint files whose header
    /// `eligibility_generation != current_generation` (or that are corrupt/symlinks).
    ///
    /// Returns the number of stale or invalid files unlinked.
    #[allow(unknown_lints, usize_in_public_api)] // counts entries of one directory scan
    pub fn purge_stale_generation(&self, current_generation: u64) -> Result<usize, crate::Error> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Ok(0);
        };
        let mut removed = 0_usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dsv = path
                .extension()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|ext| ext == "dsv");
            if !is_dsv {
                continue;
            }
            let should_unlink = match read_header_checked(&path) {
                Ok(hdr) => hdr.eligibility_generation != current_generation,
                Err(_) => true,
            };
            if should_unlink && std::fs::remove_file(&path).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
        Ok(removed)
    }

    /// Compute the scope's custody fingerprint (covering active suppressions,
    /// key-puncture barriers, key-tree file identity, punctured slots, and seed).
    pub fn custody_fingerprint(
        workspace: &mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
    ) -> Result<[u8; 32], crate::Error> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CUSTODY_DOMAIN);
        let generation = workspace.eligibility_generation()?;
        hasher.update(&generation.to_le_bytes());

        // Active suppressions sorted canonically.
        let mut suppressions = workspace.active_suppressions()?;
        suppressions.sort_by(|a, b| {
            (a.target, a.revision, a.mode.as_str(), a.generation).cmp(&(
                b.target,
                b.revision,
                b.mode.as_str(),
                b.generation,
            ))
        });
        hasher.update(&(suppressions.len() as u64).to_le_bytes());
        for sup in &suppressions {
            hasher.update(sup.target.as_bytes());
            if let Some(rev) = sup.revision {
                hasher.update(&[1]);
                hasher.update(rev.as_bytes());
            } else {
                hasher.update(&[0]);
            }
            hasher.update(sup.mode.as_str().as_bytes());
            hasher.update(&sup.generation.to_le_bytes());
        }

        // Scope key-puncture barriers and key-tree custody.
        let barriers = workspace.key_puncture_barriers(scope)?;
        hasher.update(&(barriers.len() as u64).to_le_bytes());
        for b in &barriers {
            hasher.update(&b.key_slot.to_le_bytes());
            hasher.update(&b.generation.to_le_bytes());
        }
        let tree_path = mneme_store::keytree::db_path(workspace.root(), scope);
        match std::fs::symlink_metadata(&tree_path) {
            Ok(meta) if meta.file_type().is_file() => {
                hasher.update(&[1]);
                if let Some(tree) =
                    mneme_store::PuncturableTree::open_existing_read_only(workspace.root(), scope)?
                {
                    let punctured = tree.punctured_slots()?;
                    hasher.update(&(punctured.len() as u64).to_le_bytes());
                    for (slot, seq) in punctured {
                        hasher.update(&slot.to_le_bytes());
                        hasher.update(&seq.to_le_bytes());
                    }
                    hasher.update(&tree.subtree_key_count()?.to_le_bytes());
                    match tree.derive_dek(u32::MAX, "") {
                        Ok(key) => {
                            let h = blake3::hash(key.as_slice());
                            hasher.update(&[1]);
                            hasher.update(h.as_bytes());
                        }
                        Err(mneme_store::Failure::CryptographicallyErased { .. }) => {
                            hasher.update(&[2]);
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            Ok(_) => {
                return Err(crate::Error::Failed(format!(
                    "key tree {} is not a regular file",
                    tree_path.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                hasher.update(&[0]);
            }
            Err(err) => {
                return Err(crate::Error::Store(mneme_store::Failure::io(
                    &tree_path, err,
                )));
            }
        }

        Ok(*hasher.finalize().as_bytes())
    }

    /// Build the exact checkpoint key for `(workspace, scope, revision, schema_version, rules_digest)`.
    pub fn build_key(
        workspace: &mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
        revision_id: mneme_core::WorkspaceRevisionId,
        schema_version: u64,
        rules_digest: impl Into<String>,
    ) -> Result<StandingCheckpointKey, crate::Error> {
        Ok(StandingCheckpointKey {
            workspace_genesis: workspace.genesis_revision()?,
            scope: scope.clone(),
            revision_id,
            eligibility_generation: workspace.eligibility_generation()?,
            schema_version,
            rules_digest: rules_digest.into(),
            custody_fingerprint: Self::custody_fingerprint(workspace, scope)?,
        })
    }

    /// Atomically persist `db` under `key` (temp file + `fsync` + `rename`).
    pub fn save_checkpoint(
        &self,
        key: &StandingCheckpointKey,
        db: &ColumnarDatabase,
    ) -> Result<std::path::PathBuf, crate::Error> {
        std::fs::create_dir_all(&self.dir)
            .map_err(|err| crate::Error::Store(mneme_store::Failure::io(&self.dir, err)))?;
        let payload = encode_payload(key, db)?;
        let uncompressed_len = u64::try_from(payload.len()).map_err(|_| {
            crate::Error::LimitExceeded("standing checkpoint payload exceeds u64".to_owned())
        })?;
        if uncompressed_len > MAX_UNCOMPRESSED_BYTES {
            return Err(crate::Error::LimitExceeded(
                "standing checkpoint payload exceeds maximum allowed size".to_owned(),
            ));
        }
        let digest = blake3::hash(&payload);
        let compressed =
            zstd::stream::encode_all(payload.as_slice(), ZSTD_LEVEL).map_err(|err| {
                crate::Error::Failed(format!("failed to compress standing checkpoint: {err}"))
            })?;

        let final_path = self.dir.join(format!("{}.dsv", key.file_stem()));
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_name = format!(".tmp-{}-{seq}.dsv", std::process::id());
        let tmp_path = self.dir.join(tmp_name);

        let write_result = (|| -> Result<(), std::io::Error> {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            let mut header = [0_u8; HEADER_LEN];
            header[0..8].copy_from_slice(MAGIC);
            header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            header[12..16].copy_from_slice(&0_u32.to_le_bytes());
            header[16..24].copy_from_slice(&key.eligibility_generation.to_le_bytes());
            header[24..32].copy_from_slice(&uncompressed_len.to_le_bytes());
            header[32..64].copy_from_slice(digest.as_bytes());
            file.write_all(&header)?;
            file.write_all(&compressed)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(crate::Error::Store(mneme_store::Failure::io(
                &tmp_path, err,
            )));
        }
        if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(crate::Error::Store(mneme_store::Failure::io(
                &final_path,
                err,
            )));
        }
        Ok(final_path)
    }

    /// Persist `db` under `key` and register both the retention participant and
    /// projection fence with `workspace` so `forget` physically purges stale
    /// standing checkpoints and reports `physical_cleanup_complete = true`.
    pub fn save_checkpoint_to_workspace(
        &self,
        workspace: &mut mneme_store::Workspace,
        key: &StandingCheckpointKey,
        db: &ColumnarDatabase,
    ) -> Result<std::path::PathBuf, crate::Error> {
        let projection_name = standing_projection_name(&key.scope);
        let schema_version = u32::try_from(key.schema_version).map_err(|_| {
            crate::Error::LimitExceeded("standing checkpoint schema version exceeds u32".to_owned())
        })?;
        workspace.register_retention_participant(mneme_store::RetentionParticipant {
            name: projection_name.clone(),
            storage_role: STANDING_VIEW_STORAGE_ROLE.to_owned(),
            supports_invalidation: true,
            supports_purge: true,
            checks_generation: true,
            inventory_locator: STANDING_VIEW_DIR.to_owned(),
        })?;
        let path = self.save_checkpoint(key, db)?;
        if let Err(err) = workspace.register_projection(mneme_store::ProjectionRegistration {
            name: projection_name,
            revision: key.revision_id,
            eligibility_generation: key.eligibility_generation,
            schema_version,
            rule_version: key.rules_digest.clone(),
            index_version: format!("datalog-standing-v{FORMAT_VERSION}"),
            scope: key.scope.to_string(),
        }) {
            let _ = std::fs::remove_file(&path);
            return Err(err.into());
        }
        Ok(path)
    }

    /// Load and verify an exact checkpoint for `key`, after checking visibility and purging stale generations.
    ///
    /// Returns `Ok(None)` on miss or corrupt file (unlinking the corrupt file fail-closed).
    #[allow(unknown_lints, usize_in_public_api)] // counts files unlinked by the same directory scan
    pub fn load_exact(
        &self,
        workspace: &mneme_store::Workspace,
        access: &mneme_memory::Access,
        key: &StandingCheckpointKey,
    ) -> Result<(Option<ColumnarDatabase>, usize), crate::Error> {
        ensure_scope_authorized(&key.scope, access)?;
        let current_gen = workspace.eligibility_generation()?;
        let unlinked = self.purge_stale_generation(current_gen)?;
        if key.eligibility_generation != current_gen {
            return Ok((None, unlinked));
        }
        let path = self.dir.join(format!("{}.dsv", key.file_stem()));
        match load_and_verify_file(&path, Some(key)) {
            Ok((loaded_key, db)) if &loaded_key == key => Ok((Some(db), unlinked)),
            Ok(_) => {
                let _ = std::fs::remove_file(&path);
                Ok((None, unlinked.saturating_add(1)))
            }
            Err(LoadFileError::NotFound) => Ok((None, unlinked)),
            Err(LoadFileError::Corrupt) => {
                let _ = std::fs::remove_file(&path);
                Ok((None, unlinked.saturating_add(1)))
            }
        }
    }

    /// Find an earlier-revision checkpoint in the same `(scope, generation, schema, rules_digest, custody)`
    /// family so the caller can advance it incrementally via DBSP/revision delta.
    pub fn find_earlier_checkpoint(
        &self,
        workspace: &mneme_store::Workspace,
        access: &mneme_memory::Access,
        target_key: &StandingCheckpointKey,
    ) -> Result<Option<(StandingCheckpointKey, ColumnarDatabase, std::path::PathBuf)>, crate::Error>
    {
        ensure_scope_authorized(&target_key.scope, access)?;
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Ok(None);
        };
        let target_family = target_key.family_digest();
        let target_seq = workspace
            .revision_sequences_for(&std::collections::BTreeSet::from([target_key.revision_id]))?
            .get(&target_key.revision_id)
            .copied();
        let Some(target_seq) = target_seq else {
            return Ok(None);
        };

        let mut best: Option<(
            u64,
            StandingCheckpointKey,
            ColumnarDatabase,
            std::path::PathBuf,
        )> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("dsv") {
                continue;
            }
            let Ok((cand_key, db)) = load_and_verify_file(&path, None) else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if cand_key.family_digest() != target_family
                || cand_key.revision_id == target_key.revision_id
            {
                continue;
            }
            let Some(&cand_seq) = workspace
                .revision_sequences_for(&std::collections::BTreeSet::from([cand_key.revision_id]))?
                .get(&cand_key.revision_id)
            else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if cand_seq < target_seq
                && best
                    .as_ref()
                    .is_none_or(|(best_seq, _, _, _)| cand_seq > *best_seq)
            {
                best = Some((cand_seq, cand_key, db, path));
            }
        }
        Ok(best.map(|(_, k, db, p)| (k, db, p)))
    }

    /// Load, incrementally advance (from an earlier revision checkpoint via revision delta),
    /// or rebuild a compiled columnar base-extents checkpoint for `(scope, revision)`.
    ///
    /// Always enforces `mneme-kernel` visibility, purges stale-generation files before reading,
    /// and verifies `eligibility_generation` did not move before persisting.
    pub fn load_or_build_base(
        &self,
        workspace: &mneme_store::Workspace,
        scope: &mneme_core::ScopeId,
        access: &mneme_memory::Access,
        revision: mneme_core::WorkspaceRevisionId,
        schema_version: u64,
        limits: &crate::Limits,
    ) -> Result<LoadedStandingView, crate::Error> {
        ensure_scope_authorized(scope, access)?;
        let key = Self::build_key(
            workspace,
            scope,
            revision,
            schema_version,
            BASE_EXTENTS_RULES_DIGEST,
        )?;
        let (exact, unlinked) = self.load_exact(workspace, access, &key)?;
        if let Some(db) = exact {
            return Ok(LoadedStandingView {
                db,
                key,
                mode: PersistentLoadMode::DiskHit,
                unlinked_stale_files: unlinked,
            });
        }

        // Try incremental delta advance from an earlier revision under identical custody & generation.
        if let Some((prev_key, mut prev_db, prev_path)) =
            self.find_earlier_checkpoint(workspace, access, &key)?
            && let Ok(delta) = workspace.revision_delta(
                prev_key.revision_id,
                revision,
                Some(key.eligibility_generation),
            )
            && try_apply_additive_base_delta(&mut prev_db, scope, access, &delta)
            && workspace.eligibility_generation()? == key.eligibility_generation
        {
            prev_db.provenance.default_revision = revision;
            prev_db.clear_cached_ranks();
            let _ = self.save_checkpoint(&key, &prev_db);
            let _ = std::fs::remove_file(&prev_path);
            return Ok(LoadedStandingView {
                db: prev_db,
                key,
                mode: PersistentLoadMode::DiskAdvanced,
                unlinked_stale_files: unlinked,
            });
        }

        // Full rebuild of canonical base extents for `scope` at `revision`.
        let start = crate::engine::evaluation_start();
        let snapshot =
            workspace.snapshot_at_for_scope(revision, scope, Some(key.eligibility_generation))?;
        let visible = crate::visible_snapshot(snapshot, scope, access);
        let needs_history = crate::snapshot_needs_memory_history(&visible);
        let (history, revision_sequences) = if needs_history {
            let loaded = mneme_memory::view_context(workspace, &visible)
                .map_err(crate::view_context_error)?;
            (loaded.history, loaded.revision_sequences)
        } else {
            (
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
            )
        };
        let suppressions = workspace.active_suppressions()?;
        let current_sources = crate::source_availability_overlay(workspace, revision)?;
        let view = mneme_memory::View::with_retention(
            visible,
            workspace.root(),
            history,
            revision_sequences,
            suppressions,
        )
        .with_access(access.clone());

        let schema_v32 = u32::try_from(schema_version).unwrap_or(1);
        let base_bundle = crate::RuleBundle::new(crate::RuleBundleOptions {
            id: BASE_EXTENTS_RULES_DIGEST.to_owned(),
            version: "1".to_owned(),
            schema_version: schema_v32,
            base_predicates: std::collections::BTreeMap::new(),
            complete_predicates: std::collections::BTreeSet::new(),
            rules: Vec::new(),
        });
        let request = crate::BuildRequest {
            actor: "standing-view".to_owned(),
            revision,
            scope: scope.clone(),
            bundle: base_bundle,
            limits: limits.clone(),
            incomplete_extents: std::collections::BTreeSet::new(),
            publish: false,
            access: access.clone(),
            at: None,
            cancellation: None,
        };
        let context = crate::BuildContext {
            requested_revision: revision,
            served_revision: revision,
            scope: scope.clone(),
            schema_version: schema_v32,
            rule_bundle_id: BASE_EXTENTS_RULES_DIGEST.to_owned(),
            rule_bundle_version: "1".to_owned(),
            projection_build_id: key.file_stem(),
            eligibility_generation: key.eligibility_generation,
            requested_was_head: false,
            vaults: vec![crate::VaultRevision {
                alias: crate::PRIMARY_VAULT_ALIAS.to_owned(),
                root: workspace.root().to_path_buf(),
                requested_revision: revision,
                served_revision: revision,
            }],
        };
        let sources = [crate::engine::VaultSource {
            alias: crate::PRIMARY_VAULT_ALIAS,
            served_revision: revision,
            view: &view,
            current_sources: &current_sources,
        }];
        let built = crate::columnar_eval::load_base_only_columnar(
            &sources,
            &request,
            &context,
            start,
            crate::EvaluationConfig::default(),
        );
        if workspace.eligibility_generation()? != key.eligibility_generation {
            return Err(crate::Error::Failed(
                "eligibility barrier advanced while building standing view".to_owned(),
            ));
        }
        if built.status == crate::ExecutionStatus::Complete {
            let _ = self.save_checkpoint(&key, &built.db);
        }
        Ok(LoadedStandingView {
            db: built.db,
            key,
            mode: PersistentLoadMode::Rebuilt,
            unlinked_stale_files: unlinked,
        })
    }
}

/// Enforce `mneme-kernel` visibility rules before serving any standing view.
fn ensure_scope_authorized(
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
) -> Result<(), crate::Error> {
    let visible =
        mneme_kernel::isolation::record_visible(&mneme_kernel::isolation::VisibilityFacts {
            same_scope: true,
            record_class: scope.class().to_kernel(),
            include_hypothetical: false,
            record_scope_authorized: access.allows(scope),
        });
    if !visible {
        return Err(crate::Error::Engine(mneme_memory::EvidenceError::policy(
            format!("caller is not authorized to read standing view for scope {scope}"),
        )));
    }
    Ok(())
}

/// Apply a purely additive revision delta (`Entity`, `Relation`, `Document`, `SourceRevision`)
/// directly onto a columnar base database in `O(|delta|)` time.
///
/// Returns `false` (triggering clean rebuild) if any record was removed, forgotten, or
/// is a complex record kind (`Assertion`, `Evidence`, `Derivation`, `Decision`, etc.).
fn try_apply_additive_base_delta(
    db: &mut ColumnarDatabase,
    scope: &mneme_core::ScopeId,
    access: &mneme_memory::Access,
    delta: &mneme_store::RevisionDelta,
) -> bool {
    if !delta.forgotten_identities.is_empty()
        || !delta.forgotten_revisions.is_empty()
        || !delta.removed.is_empty()
    {
        return false;
    }
    // Check all visible added records are simple additive base kinds.
    let visible_added: Vec<&mneme_core::RecordEnvelope> = delta
        .added
        .iter()
        .filter(|rec| {
            rec.scope == *scope
                && mneme_kernel::isolation::record_visible(
                    &mneme_kernel::isolation::VisibilityFacts {
                        same_scope: true,
                        record_class: rec.scope.class().to_kernel(),
                        include_hypothetical: false,
                        record_scope_authorized: access.allows(&rec.scope),
                    },
                )
        })
        .collect();

    for rec in &visible_added {
        match rec.kind {
            mneme_core::RecordKind::Entity if !mneme_memory::is_playbook_record(rec) => {}
            mneme_core::RecordKind::Relation
            | mneme_core::RecordKind::Document
            | mneme_core::RecordKind::SourceRevision => {}
            _ => return false,
        }
    }

    // Track newly added record IDs so relations referencing them within the same commit succeed.
    let mut newly_added_ids: std::collections::HashSet<mneme_core::RecordId> =
        std::collections::HashSet::with_capacity(visible_added.len());
    for rec in &visible_added {
        newly_added_ids.insert(rec.record_id);
    }

    let known_record = |db: &ColumnarDatabase, id: mneme_core::RecordId| -> bool {
        newly_added_ids.contains(&id) || db.interner.records_slice().contains(&id)
    };

    for rec in &visible_added {
        let Ok(rec_idx) = db.interner.intern_record(rec.record_id) else {
            return false;
        };
        let Ok(kind_pred) = db.interner.intern_predicate(rec.kind.symbol()) else {
            return false;
        };
        let ep = crate::provenance::record_epistemic_status(rec);
        match rec.kind {
            mneme_core::RecordKind::Entity => {
                let entity_type = rec
                    .payload
                    .get("entity-type")
                    .and_then(mneme_core::Value::as_symbol)
                    .map(|s| mneme_core::Value::symbol(s.as_str().to_owned()))
                    .unwrap_or_else(|| mneme_core::Value::symbol("unknown"));
                let label = rec
                    .payload
                    .get("label")
                    .and_then(mneme_core::Value::as_string)
                    .map(|s| mneme_core::Value::string(s.to_owned()))
                    .unwrap_or_else(|| mneme_core::Value::string(""));
                let (Ok(v0), Ok(v1), Ok(v2), Ok(pid)) = (
                    db.interner.intern_record_value(rec.record_id),
                    db.interner.symbols.intern(entity_type),
                    db.interner.symbols.intern(label),
                    db.ensure_predicate("entity"),
                ) else {
                    return false;
                };
                if !insert_simple_delta_fact(db, pid, &[v0, v1, v2], kind_pred, rec_idx, ep) {
                    return false;
                }
            }
            mneme_core::RecordKind::Relation => {
                let (Some(from), Some(to)) =
                    (rec.reference_target("from"), rec.reference_target("to"))
                else {
                    continue;
                };
                if !known_record(db, from) || !known_record(db, to) {
                    continue;
                }
                let rel_type = rec
                    .payload
                    .get("relation-type")
                    .and_then(mneme_core::Value::as_symbol)
                    .map(mneme_core::Symbol::as_str)
                    .unwrap_or("unknown");
                if rel_type == crate::SAME_ENTITY_PREDICATE || rel_type == crate::ALIAS_OF_RELATION
                {
                    return false;
                }
                let (Ok(v0), Ok(v1), Ok(v2), Ok(pid)) = (
                    db.interner
                        .symbols
                        .intern(mneme_core::Value::symbol(rel_type.to_owned())),
                    db.interner.intern_record_value(from),
                    db.interner.intern_record_value(to),
                    db.ensure_predicate("relation"),
                ) else {
                    return false;
                };
                if !insert_simple_delta_fact(db, pid, &[v0, v1, v2], kind_pred, rec_idx, ep) {
                    return false;
                }
            }
            mneme_core::RecordKind::Document => {
                let v1 = match rec.reference_target("entity") {
                    Some(e) if !known_record(db, e) => continue,
                    Some(e) => match db.interner.intern_record_value(e) {
                        Ok(id) => id,
                        Err(_) => return false,
                    },
                    None => match db
                        .interner
                        .symbols
                        .intern(mneme_core::Value::symbol("unbound"))
                    {
                        Ok(id) => id,
                        Err(_) => return false,
                    },
                };
                let path_val = rec
                    .payload
                    .get("path")
                    .and_then(mneme_core::Value::as_string)
                    .map(|p| mneme_core::Value::string(p.to_owned()))
                    .unwrap_or_else(|| mneme_core::Value::symbol("unpathed"));
                let (Ok(v0), Ok(v2), Ok(pid)) = (
                    db.interner.intern_record_value(rec.record_id),
                    db.interner.symbols.intern(path_val),
                    db.ensure_predicate("document"),
                ) else {
                    return false;
                };
                if !insert_simple_delta_fact(db, pid, &[v0, v1, v2], kind_pred, rec_idx, ep) {
                    return false;
                }
            }
            mneme_core::RecordKind::SourceRevision => {
                let Ok(source) = mneme_memory::SourceView::parse((*rec).clone()) else {
                    continue;
                };
                let (Ok(v0), Ok(v1), Ok(v2), Ok(pid), Ok(src_id)) = (
                    db.interner.intern_record_value(rec.record_id),
                    db.interner.symbols.intern(rec.revision_id.to_value()),
                    db.interner.symbols.intern(mneme_core::Value::string(
                        source.availability.name().to_owned(),
                    )),
                    db.ensure_predicate("source"),
                    db.interner.intern_source((rec.record_id, rec.revision_id)),
                ) else {
                    return false;
                };
                let Some(extra_idx) = db.provenance.push_premise_extra(PremiseExtra {
                    terms: Vec::new(),
                    canonical: Some(rec_idx),
                    canonical_roots: vec![rec_idx],
                    sources: vec![src_id],
                    source_availability: None,
                    vault: Some(Interner::PRIMARY_VAULT_ID),
                    vault_set_id: crate::provenance_arena::PRIMARY_VAULT_SET_ID,
                    absent: false,
                    coverage: None,
                    positive_row: None,
                }) else {
                    return false;
                };
                let prem = CompactPremise::extra(
                    kind_pred,
                    extra_idx,
                    ep,
                    crate::provenance_arena::PremisePresence::Present,
                    crate::NodeOrigin::Canonical,
                );
                let Some(seid) = db.provenance.push_support_extras(SupportExtras {
                    sources: vec![src_id],
                    temporal_parameters: Vec::new(),
                    revision: None,
                    rule_version: Some("1".to_owned()),
                }) else {
                    return false;
                };
                let Some(sid) = db.provenance.push_support(
                    Interner::CANONICAL_RULE_IDX,
                    ep,
                    crate::provenance_arena::PRIMARY_VAULT_SET_ID,
                    crate::provenance_arena::SupportCompleteness::Complete,
                    &[prem],
                    seid,
                ) else {
                    return false;
                };
                if let Some(rel) = db.relation_mut(pid) {
                    let part = rel.partition_mut(3);
                    if part.lookup(&[v0, v1, v2]).is_none() {
                        let _ = part.insert_new(
                            &[v0, v1, v2],
                            ep,
                            crate::NodeOrigin::Canonical,
                            sid,
                            Some(RowExtras {
                                canonical: Some(rec_idx),
                                validity_id: crate::provenance_arena::ALWAYS_VALIDITY_ID,
                                vault_set_id: crate::provenance_arena::PRIMARY_VAULT_SET_ID,
                                local_sources: vec![src_id],
                                local_roots: vec![rec_idx],
                            }),
                        );
                        part.invalidate_indexes();
                    }
                }
            }
            _ => return false,
        }
    }
    true
}

fn insert_simple_delta_fact(
    db: &mut ColumnarDatabase,
    pred_id: PredId,
    tuple: &[ValueId],
    kind_pred: PredId,
    rec_idx: RecordIdIdx,
    epistemic: crate::EpistemicStatus,
) -> bool {
    let prem = CompactPremise::canonical_leaf(kind_pred, rec_idx, epistemic);
    let Some(sid) = db.provenance.push_support(
        Interner::CANONICAL_RULE_IDX,
        epistemic,
        crate::provenance_arena::PRIMARY_VAULT_SET_ID,
        crate::provenance_arena::SupportCompleteness::Complete,
        &[prem],
        0,
    ) else {
        return false;
    };
    if let Some(rel) = db.relation_mut(pred_id) {
        let part = rel.partition_mut(tuple.len());
        if part.lookup(tuple).is_none() {
            let _ = part.insert_new(
                tuple,
                epistemic,
                crate::NodeOrigin::Canonical,
                sid,
                Some(RowExtras {
                    canonical: Some(rec_idx),
                    validity_id: crate::provenance_arena::ALWAYS_VALIDITY_ID,
                    vault_set_id: crate::provenance_arena::PRIMARY_VAULT_SET_ID,
                    local_sources: Vec::new(),
                    local_roots: vec![rec_idx],
                }),
            );
            part.invalidate_indexes();
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Binary Header & Columnar Payload Codec (zero unsafe, bounded, BLAKE3-verified)
// ---------------------------------------------------------------------------

struct CheckpointHeader {
    eligibility_generation: u64,
    uncompressed_len: u64,
    blake3_digest: [u8; 32],
}

enum LoadFileError {
    NotFound,
    Corrupt,
}

fn read_header_checked(path: &std::path::Path) -> Result<CheckpointHeader, LoadFileError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LoadFileError::NotFound);
        }
        Err(_) => return Err(LoadFileError::Corrupt),
    };
    if !meta.file_type().is_file() {
        return Err(LoadFileError::Corrupt);
    }
    let mut file = std::fs::File::open(path).map_err(|_| LoadFileError::Corrupt)?;
    let mut buf = [0_u8; HEADER_LEN];
    use std::io::Read as _;
    file.read_exact(&mut buf)
        .map_err(|_| LoadFileError::Corrupt)?;
    parse_header(&buf).ok_or(LoadFileError::Corrupt)
}

fn parse_header(buf: &[u8]) -> Option<CheckpointHeader> {
    if buf.len() < HEADER_LEN || &buf[0..8] != MAGIC {
        return None;
    }
    let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if version != FORMAT_VERSION {
        return None;
    }
    let eligibility_generation = u64::from_le_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    let uncompressed_len = u64::from_le_bytes([
        buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
    ]);
    if uncompressed_len > MAX_UNCOMPRESSED_BYTES {
        return None;
    }
    let mut blake3_digest = [0_u8; 32];
    blake3_digest.copy_from_slice(&buf[32..64]);
    Some(CheckpointHeader {
        eligibility_generation,
        uncompressed_len,
        blake3_digest,
    })
}

fn load_and_verify_file(
    path: &std::path::Path,
    expected_key: Option<&StandingCheckpointKey>,
) -> Result<(StandingCheckpointKey, ColumnarDatabase), LoadFileError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LoadFileError::NotFound);
        }
        Err(_) => return Err(LoadFileError::Corrupt),
    };
    if !meta.file_type().is_file() {
        return Err(LoadFileError::Corrupt);
    }
    let bytes = std::fs::read(path).map_err(|_| LoadFileError::Corrupt)?;
    let header = parse_header(&bytes).ok_or(LoadFileError::Corrupt)?;
    if let Some(exp) = expected_key
        && header.eligibility_generation != exp.eligibility_generation
    {
        return Err(LoadFileError::Corrupt);
    }
    let compressed = bytes.get(HEADER_LEN..).ok_or(LoadFileError::Corrupt)?;
    let decoder =
        zstd::stream::read::Decoder::new(compressed).map_err(|_| LoadFileError::Corrupt)?;
    use std::io::Read as _;
    let limit = header.uncompressed_len.saturating_add(1);
    let capacity = usize::try_from(header.uncompressed_len).map_err(|_| LoadFileError::Corrupt)?;
    let mut payload = Vec::with_capacity(capacity);
    decoder
        .take(limit)
        .read_to_end(&mut payload)
        .map_err(|_| LoadFileError::Corrupt)?;
    if u64::try_from(payload.len()).ok() != Some(header.uncompressed_len) {
        return Err(LoadFileError::Corrupt);
    }
    if blake3::hash(&payload).as_bytes() != &header.blake3_digest {
        return Err(LoadFileError::Corrupt);
    }
    decode_payload(&payload).ok_or(LoadFileError::Corrupt)
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(65_536),
        }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes16(&mut self, b: &[u8; 16]) {
        self.buf.extend_from_slice(b);
    }
    fn bytes32(&mut self, b: &[u8; 32]) {
        self.buf.extend_from_slice(b);
    }
    fn slice_bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn string(&mut self, s: &str) {
        self.slice_bytes(s.as_bytes());
    }
    fn opt_string(&mut self, s: Option<&str>) {
        match s {
            Some(text) => {
                self.u8(1);
                self.string(text);
            }
            None => self.u8(0),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.take(8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn bytes16(&mut self) -> Option<[u8; 16]> {
        let b = self.take(16)?;
        let mut out = [0_u8; 16];
        out.copy_from_slice(b);
        Some(out)
    }
    fn bytes32(&mut self) -> Option<[u8; 32]> {
        let b = self.take(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(b);
        Some(out)
    }
    fn slice_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
    fn string(&mut self) -> Option<String> {
        let b = self.slice_bytes()?;
        std::str::from_utf8(b).ok().map(str::to_owned)
    }
    fn opt_string(&mut self) -> Option<Option<String>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.string()?)),
            _ => None,
        }
    }
}

fn encode_payload(
    key: &StandingCheckpointKey,
    db: &ColumnarDatabase,
) -> Result<Vec<u8>, crate::Error> {
    let mut w = Writer::new();
    // 1. Key metadata.
    w.bytes16(key.workspace_genesis.as_bytes());
    w.slice_bytes(&mneme_core::encode(&key.scope.to_value()));
    w.bytes16(key.revision_id.as_bytes());
    w.u64(key.eligibility_generation);
    w.u64(key.schema_version);
    w.string(&key.rules_digest);
    w.bytes32(&key.custody_fingerprint);

    // 2. Interner tables.
    let syms = db.interner.symbols.as_slice();
    w.u32(syms.len() as u32);
    for val in syms {
        let encoded = mneme_core::encode(val);
        w.slice_bytes(&encoded);
    }
    let recs = db.interner.records_slice();
    w.u32(recs.len() as u32);
    for rec in recs {
        w.bytes16(rec.as_bytes());
    }
    let srcs = db.interner.sources_slice();
    w.u32(srcs.len() as u32);
    for (rid, rev) in srcs {
        w.bytes16(rid.as_bytes());
        w.bytes16(rev.as_bytes());
    }
    let vaults = db.interner.vaults_slice();
    w.u32(vaults.len() as u32);
    for v in vaults {
        w.string(v);
    }
    let preds = db.interner.predicates_slice();
    w.u32(preds.len() as u32);
    for p in preds {
        w.string(p);
    }
    let rules = db.interner.rules_slice();
    w.u32(rules.len() as u32);
    for r in rules {
        w.string(r);
    }

    // 3. ProvenanceArena.
    w.bytes16(db.provenance.default_revision.as_bytes());
    w.slice_bytes(&mneme_core::encode(&db.provenance.default_scope.to_value()));
    w.string(&db.provenance.default_rule_version);

    w.u32(db.provenance.supports.len() as u32);
    for s in &db.provenance.supports {
        w.u16(s.rule_idx);
        w.u8(s.epistemic);
        w.u8(s.flags);
        w.u16(s.vault_set_id);
        w.u16(s.premise_len);
        w.u32(s.premise_start);
        w.u32(s.extras_id);
    }
    w.u32(db.provenance.premises.len() as u32);
    for p in &db.provenance.premises {
        w.u16(p.pred_id);
        w.u8(p.epistemic);
        w.u8(p.flags);
        w.u32(p.target);
    }
    w.u32(db.provenance.premise_extras.len() as u32);
    for pe in &db.provenance.premise_extras {
        w.u32(pe.terms.len() as u32);
        for &t in &pe.terms {
            w.u32(t.0);
        }
        match pe.canonical {
            Some(c) => {
                w.u8(1);
                w.u32(c.0);
            }
            None => w.u8(0),
        }
        w.u32(pe.canonical_roots.len() as u32);
        for &c in &pe.canonical_roots {
            w.u32(c.0);
        }
        w.u32(pe.sources.len() as u32);
        for &s in &pe.sources {
            w.u32(s.0);
        }
        w.opt_string(pe.source_availability.as_deref());
        match pe.vault {
            Some(v) => {
                w.u8(1);
                w.u16(v.0);
            }
            None => w.u8(0),
        }
        w.u16(pe.vault_set_id);
        w.u8(u8::from(pe.absent));
        w.opt_string(pe.coverage.as_deref());
        match pe.positive_row {
            Some(r) => {
                w.u8(1);
                w.u32(r);
            }
            None => w.u8(0),
        }
    }
    w.u32(db.provenance.support_extras.len() as u32);
    for se in &db.provenance.support_extras {
        w.u32(se.sources.len() as u32);
        for &s in &se.sources {
            w.u32(s.0);
        }
        w.u32(se.temporal_parameters.len() as u32);
        for tp in &se.temporal_parameters {
            w.string(tp);
        }
        match se.revision {
            Some(r) => {
                w.u8(1);
                w.bytes16(r.as_bytes());
            }
            None => w.u8(0),
        }
        w.opt_string(se.rule_version.as_deref());
    }
    w.u32(db.provenance.vault_sets.len() as u32);
    for vs in &db.provenance.vault_sets {
        w.u32(vs.len() as u32);
        for &v in vs {
            w.u16(v.0);
        }
    }
    w.u32(db.provenance.validities.len() as u32);
    for val in &db.provenance.validities {
        match val.as_interval_set() {
            Some(set) => {
                w.u8(1);
                let periods = set.periods();
                w.u32(periods.len() as u32);
                for p in periods {
                    w.buf.extend_from_slice(&p.start.to_le_bytes());
                    w.buf.extend_from_slice(&p.stop.to_le_bytes());
                }
            }
            None => w.u8(0),
        }
    }

    // 4. Relations.
    w.u32(db.relations.len() as u32);
    for rel in &db.relations {
        let parts = rel.partitions();
        w.u32(parts.len() as u32);
        for (arity, part) in parts {
            w.u32(arity as u32);
            w.u32(part.len() as u32);
            w.u8(u8::from(part.truncated));
            for r in 0..part.len() {
                for &vid in part.tuples.get_slice(RowId(r as u32)) {
                    w.u32(vid.0);
                }
            }
            w.slice_bytes(&part.epistemic);
            w.slice_bytes(&part.flags);
            w.u32(part.first_support.len() as u32);
            for &fs in &part.first_support {
                w.u32(fs);
            }
            w.u32(part.extra_supports.len() as u32);
            for (&row_idx, sids) in &part.extra_supports {
                w.u32(row_idx);
                w.u32(sids.len() as u32);
                for &s in sids {
                    w.u32(s);
                }
            }
            w.u32(part.extras.len() as u32);
            for (&row_idx, ex) in &part.extras {
                w.u32(row_idx);
                match ex.canonical {
                    Some(c) => {
                        w.u8(1);
                        w.u32(c.0);
                    }
                    None => w.u8(0),
                }
                w.u32(ex.validity_id);
                w.u16(ex.vault_set_id);
                w.u32(ex.local_sources.len() as u32);
                for &s in &ex.local_sources {
                    w.u32(s.0);
                }
                w.u32(ex.local_roots.len() as u32);
                for &r in &ex.local_roots {
                    w.u32(r.0);
                }
            }
        }
    }

    Ok(w.buf)
}

fn decode_i128(r: &mut Reader<'_>) -> Option<i128> {
    let bytes = r.take(16)?;
    let mut arr = [0_u8; 16];
    arr.copy_from_slice(bytes);
    Some(i128::from_le_bytes(arr))
}

fn decode_scope(r: &mut Reader<'_>) -> Option<mneme_core::ScopeId> {
    let raw = r.slice_bytes()?;
    let val = mneme_core::decode(raw).ok()?;
    mneme_core::ScopeId::from_value(&val, &mneme_core::Path::root()).ok()
}

fn decode_payload(buf: &[u8]) -> Option<(StandingCheckpointKey, ColumnarDatabase)> {
    let mut r = Reader::new(buf);
    // 1. Key metadata.
    let workspace_genesis = mneme_core::WorkspaceRevisionId::from_bytes(r.bytes16()?);
    let scope = decode_scope(&mut r)?;
    let revision_id = mneme_core::WorkspaceRevisionId::from_bytes(r.bytes16()?);
    let eligibility_generation = r.u64()?;
    let schema_version = r.u64()?;
    let rules_digest = r.string()?;
    let custody_fingerprint = r.bytes32()?;
    let key = StandingCheckpointKey {
        workspace_genesis,
        scope,
        revision_id,
        eligibility_generation,
        schema_version,
        rules_digest,
        custody_fingerprint,
    };

    // 2. Interner tables.
    let sym_count = r.u32()? as usize;
    let mut syms = Vec::with_capacity(sym_count);
    for _ in 0..sym_count {
        let raw = r.slice_bytes()?;
        let val = mneme_core::decode(raw).ok()?;
        syms.push(val);
    }
    let symbol_table =
        SymbolTable::from_values(syms, crate::interner::DEFAULT_MAX_INTERNED_VALUES).ok()?;

    let rec_count = r.u32()? as usize;
    let mut recs = Vec::with_capacity(rec_count);
    for _ in 0..rec_count {
        recs.push(mneme_core::RecordId::from_bytes(r.bytes16()?));
    }
    let src_count = r.u32()? as usize;
    let mut srcs = Vec::with_capacity(src_count);
    for _ in 0..src_count {
        let rid = mneme_core::RecordId::from_bytes(r.bytes16()?);
        let rev = mneme_core::RevisionId::from_bytes(r.bytes16()?);
        srcs.push((rid, rev));
    }
    let vault_count = r.u32()? as usize;
    let mut vaults = Vec::with_capacity(vault_count);
    for _ in 0..vault_count {
        vaults.push(r.string()?);
    }
    let pred_count = r.u32()? as usize;
    let mut preds = Vec::with_capacity(pred_count);
    for _ in 0..pred_count {
        preds.push(r.string()?);
    }
    let rule_count = r.u32()? as usize;
    let mut rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        rules.push(r.string()?);
    }
    let interner = Interner::from_parts(symbol_table, recs, srcs, vaults, preds, rules).ok()?;

    // 3. ProvenanceArena.
    let default_revision = mneme_core::WorkspaceRevisionId::from_bytes(r.bytes16()?);
    let default_scope = decode_scope(&mut r)?;
    let default_rule_version = r.string()?;
    let mut provenance =
        ProvenanceArena::new(default_revision, default_scope, default_rule_version);

    let sup_count = r.u32()? as usize;
    provenance.supports = Vec::with_capacity(sup_count);
    for _ in 0..sup_count {
        provenance.supports.push(CompactSupport {
            rule_idx: r.u16()?,
            epistemic: r.u8()?,
            flags: r.u8()?,
            vault_set_id: r.u16()?,
            premise_len: r.u16()?,
            premise_start: r.u32()?,
            extras_id: r.u32()?,
        });
    }
    let prem_count = r.u32()? as usize;
    provenance.premises = Vec::with_capacity(prem_count);
    for _ in 0..prem_count {
        provenance.premises.push(CompactPremise {
            pred_id: r.u16()?,
            epistemic: r.u8()?,
            flags: r.u8()?,
            target: r.u32()?,
        });
    }
    let pe_count = r.u32()? as usize;
    provenance.premise_extras = Vec::with_capacity(pe_count);
    for _ in 0..pe_count {
        let tlen = r.u32()? as usize;
        let mut terms = Vec::with_capacity(tlen);
        for _ in 0..tlen {
            terms.push(ValueId(r.u32()?));
        }
        let canonical = match r.u8()? {
            0 => None,
            1 => Some(RecordIdIdx(r.u32()?)),
            _ => return None,
        };
        let rlen = r.u32()? as usize;
        let mut canonical_roots = Vec::with_capacity(rlen);
        for _ in 0..rlen {
            canonical_roots.push(RecordIdIdx(r.u32()?));
        }
        let slen = r.u32()? as usize;
        let mut sources = Vec::with_capacity(slen);
        for _ in 0..slen {
            sources.push(SourceKeyId(r.u32()?));
        }
        let source_availability = r.opt_string()?;
        let vault = match r.u8()? {
            0 => None,
            1 => Some(VaultId(r.u16()?)),
            _ => return None,
        };
        let vault_set_id = r.u16()?;
        let absent = r.u8()? != 0;
        let coverage = r.opt_string()?;
        let positive_row = match r.u8()? {
            0 => None,
            1 => Some(r.u32()?),
            _ => return None,
        };
        provenance.premise_extras.push(PremiseExtra {
            terms,
            canonical,
            canonical_roots,
            sources,
            source_availability,
            vault,
            vault_set_id,
            absent,
            coverage,
            positive_row,
        });
    }
    let se_count = r.u32()? as usize;
    provenance.support_extras = Vec::with_capacity(se_count);
    for _ in 0..se_count {
        let slen = r.u32()? as usize;
        let mut sources = Vec::with_capacity(slen);
        for _ in 0..slen {
            sources.push(SourceKeyId(r.u32()?));
        }
        let tlen = r.u32()? as usize;
        let mut temporal_parameters = Vec::with_capacity(tlen);
        for _ in 0..tlen {
            temporal_parameters.push(r.string()?);
        }
        let revision = match r.u8()? {
            0 => None,
            1 => Some(mneme_core::WorkspaceRevisionId::from_bytes(r.bytes16()?)),
            _ => return None,
        };
        let rule_version = r.opt_string()?;
        provenance.support_extras.push(SupportExtras {
            sources,
            temporal_parameters,
            revision,
            rule_version,
        });
    }
    let vs_count = r.u32()? as usize;
    provenance.vault_sets = Vec::with_capacity(vs_count);
    for _ in 0..vs_count {
        let len = r.u32()? as usize;
        let mut set = Vec::with_capacity(len);
        for _ in 0..len {
            set.push(VaultId(r.u16()?));
        }
        provenance.vault_sets.push(set);
    }
    let val_count = r.u32()? as usize;
    provenance.validities = Vec::with_capacity(val_count);
    for _ in 0..val_count {
        match r.u8()? {
            0 => provenance.validities.push(crate::FactValidity::Unknown),
            1 => {
                let p_count = r.u32()? as usize;
                let mut periods = Vec::with_capacity(p_count);
                for _ in 0..p_count {
                    let start = decode_i128(&mut r)?;
                    let stop = decode_i128(&mut r)?;
                    periods.push(mneme_kernel::temporal::Period { start, stop });
                }
                provenance.validities.push(crate::FactValidity::Known(
                    crate::IntervalSet::from_periods(periods),
                ));
            }
            _ => return None,
        }
    }
    provenance.rebuild_lookups();

    // 4. Relations.
    let rel_count = r.u32()? as usize;
    let mut relations = Vec::with_capacity(rel_count);
    for _ in 0..rel_count {
        let mut rel = CompactRelation::default();
        let part_count = r.u32()? as usize;
        for _ in 0..part_count {
            let arity = r.u32()? as usize;
            let row_count = r.u32()? as usize;
            let truncated = r.u8()? != 0;
            let mut tuples = TupleStorage::with_arity(arity);
            let mut row_buf = vec![ValueId(0); arity];
            for _ in 0..row_count {
                for slot in &mut row_buf {
                    *slot = ValueId(r.u32()?);
                }
                tuples.push(&row_buf)?;
            }
            let epistemic = r.slice_bytes()?.to_vec();
            let flags = r.slice_bytes()?.to_vec();
            let fs_count = r.u32()? as usize;
            let mut first_support = Vec::with_capacity(fs_count);
            for _ in 0..fs_count {
                first_support.push(r.u32()?);
            }
            if epistemic.len() != row_count
                || flags.len() != row_count
                || first_support.len() != row_count
            {
                return None;
            }
            let es_count = r.u32()? as usize;
            let mut extra_supports = std::collections::HashMap::with_capacity(es_count);
            for _ in 0..es_count {
                let row_idx = r.u32()?;
                let len = r.u32()? as usize;
                let mut list = Vec::with_capacity(len);
                for _ in 0..len {
                    list.push(r.u32()?);
                }
                extra_supports.insert(row_idx, list);
            }
            let ex_count = r.u32()? as usize;
            let mut extras = std::collections::HashMap::with_capacity(ex_count);
            for _ in 0..ex_count {
                let row_idx = r.u32()?;
                let canonical = match r.u8()? {
                    0 => None,
                    1 => Some(RecordIdIdx(r.u32()?)),
                    _ => return None,
                };
                let validity_id = r.u32()?;
                let vault_set_id = r.u16()?;
                let ls_len = r.u32()? as usize;
                let mut local_sources = Vec::with_capacity(ls_len);
                for _ in 0..ls_len {
                    local_sources.push(SourceKeyId(r.u32()?));
                }
                let lr_len = r.u32()? as usize;
                let mut local_roots = Vec::with_capacity(lr_len);
                for _ in 0..lr_len {
                    local_roots.push(RecordIdIdx(r.u32()?));
                }
                extras.insert(
                    row_idx,
                    RowExtras {
                        canonical,
                        validity_id,
                        vault_set_id,
                        local_sources,
                        local_roots,
                    },
                );
            }
            let mut part = ArityPartition::new(arity);
            part.tuples = tuples;
            part.epistemic = epistemic;
            part.flags = flags;
            part.first_support = first_support;
            part.extra_supports = extra_supports;
            part.extras = extras;
            part.truncated = truncated;
            part.row_index.rebuild_from(&part.tuples);
            if rel.primary.is_none() {
                rel.primary = Some(part);
            } else {
                rel.extra_arities.insert(arity, part);
            }
        }
        relations.push(rel);
    }

    let mut db = ColumnarDatabase::new(
        provenance.default_revision,
        provenance.default_scope.clone(),
        provenance.default_rule_version.clone(),
    );
    db.interner = interner;
    db.provenance = provenance;
    db.relations = relations;
    let _ = (ROW_FLAG_ACTIVE, ROW_FLAG_CANONICAL, ROW_FLAG_HAS_EXTRAS);
    Some((key, db))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_roundtrips_and_detects_bitflip_corruption() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let store = PersistentStandingStore {
            dir: dir.path().join(STANDING_VIEW_DIR),
        };
        let rev = mneme_core::WorkspaceRevisionId::from_bytes([7_u8; 16]);
        let Ok(scope) = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "standing-unit")
        else {
            return;
        };
        let mut db = ColumnarDatabase::new(rev, scope.clone(), "1".to_owned());
        let pid = match db.ensure_predicate("blast_radius") {
            Ok(p) => p,
            Err(_) => return,
        };
        let a = match db
            .interner
            .symbols
            .intern(mneme_core::Value::string("fn_a"))
        {
            Ok(v) => v,
            Err(_) => return,
        };
        let b = match db
            .interner
            .symbols
            .intern(mneme_core::Value::string("fn_b"))
        {
            Ok(v) => v,
            Err(_) => return,
        };
        let sid = match db.provenance.push_support(
            Interner::CANONICAL_RULE_IDX,
            crate::EpistemicStatus::Accepted,
            crate::provenance_arena::PRIMARY_VAULT_SET_ID,
            crate::provenance_arena::SupportCompleteness::Complete,
            &[],
            0,
        ) {
            Some(s) => s,
            None => return,
        };
        if let Some(rel) = db.relation_mut(pid) {
            let _ = rel.partition_mut(2).insert_new_derived_pair(
                [a, b],
                crate::EpistemicStatus::Accepted,
                sid,
            );
        }

        let key = StandingCheckpointKey {
            workspace_genesis: mneme_core::WorkspaceRevisionId::from_bytes([1_u8; 16]),
            scope,
            revision_id: rev,
            eligibility_generation: 3,
            schema_version: 1,
            rules_digest: "test-rules".to_owned(),
            custody_fingerprint: [9_u8; 32],
        };
        let path_res = store.save_checkpoint(&key, &db);
        assert!(path_res.is_ok());
        let Ok(path) = path_res else {
            return;
        };
        assert!(path.exists());

        // Exact load succeeds.
        let loaded = load_and_verify_file(&path, Some(&key));
        assert!(loaded.is_ok());
        if let Ok((loaded_key, loaded_db)) = loaded {
            assert_eq!(loaded_key, key);
            assert_eq!(loaded_db.row_count("blast_radius"), 1);
        }

        // Flip 1 byte in the compressed body -> BLAKE3/zstd fails closed!
        if let Ok(mut raw) = std::fs::read(&path) {
            if let Some(last) = raw.last_mut() {
                *last ^= 0xff;
            }
            let _ = std::fs::write(&path, &raw);
        }
        assert!(load_and_verify_file(&path, Some(&key)).is_err());

        // Generation purge unlinks stale files.
        let path2 = match store.save_checkpoint(&key, &db) {
            Ok(p) => p,
            Err(_) => return,
        };
        assert!(path2.exists());
        let purged = store.purge_stale_generation(4);
        assert_eq!(purged.ok(), Some(1));
        assert!(!path2.exists());
    }
}

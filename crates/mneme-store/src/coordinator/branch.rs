//! Copy-on-write epistemic memory branch storage and Memory PR coordinator.
//!
//! Branch creation writes a single metadata row anchored at `(base_revision,
//! base_sequence, eligibility_generation)` with zero blob copying. Speculative
//! commits append isolated branch records and source blobs without mutating the
//! parent head or sibling branches. Every branch read, conflict check, rebase,
//! and merge re-checks live parent erasure barriers, suppressions, and key
//! punctures fail-closed.

use rusqlite::OptionalExtension;

/// Schema for copy-on-write branches and isolated speculative deltas.
pub(super) const BRANCH_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS branches (
    branch_id BLOB PRIMARY KEY,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    base_revision BLOB NOT NULL,
    base_sequence INTEGER NOT NULL,
    base_eligibility_generation INTEGER NOT NULL,
    head_sequence INTEGER NOT NULL,
    created_at_ns INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL,
    state TEXT NOT NULL,
    UNIQUE (scope, name)
);
CREATE TABLE IF NOT EXISTS branch_commits (
    branch_id BLOB NOT NULL,
    branch_sequence INTEGER NOT NULL,
    actor TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest BLOB NOT NULL,
    committed_at_ns INTEGER NOT NULL,
    PRIMARY KEY (branch_id, branch_sequence),
    UNIQUE (branch_id, actor, idempotency_key),
    FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS branch_records (
    branch_id BLOB NOT NULL,
    branch_sequence INTEGER NOT NULL,
    record_id BLOB NOT NULL,
    revision_id BLOB NOT NULL,
    predecessor BLOB,
    kind TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    scope TEXT NOT NULL,
    recorded_at_ns INTEGER NOT NULL,
    recorded_order INTEGER NOT NULL,
    envelope_digest BLOB NOT NULL,
    payload_digest BLOB NOT NULL,
    full_digest BLOB NOT NULL,
    envelope_bytes BLOB NOT NULL,
    PRIMARY KEY (branch_id, record_id, revision_id),
    FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS branch_records_seq
    ON branch_records(branch_id, branch_sequence);
CREATE TABLE IF NOT EXISTS branch_source_blobs (
    branch_id BLOB NOT NULL,
    digest BLOB NOT NULL,
    algorithm TEXT NOT NULL,
    media_type TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    PRIMARY KEY (branch_id, digest),
    FOREIGN KEY (branch_id) REFERENCES branches(branch_id) ON DELETE CASCADE
);
"#;

/// Live retention suppressions, forgotten content digests, and key punctures
/// read atomically from the parent workspace ledger.
struct LiveBarriers {
    forgotten: super::sweep::ForgottenSuppressions,
    withdrawn_identities: std::collections::BTreeSet<mneme_core::RecordId>,
    withdrawn_revisions: std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
    forgotten_digests: std::collections::BTreeSet<Vec<u8>>,
    punctures: Vec<crate::keytree::KeyPunctureBarrier>,
    punctured_digests: std::collections::BTreeSet<[u8; 32]>,
}

impl LiveBarriers {
    fn load(
        connection: &rusqlite::Connection,
        root: &std::path::Path,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<Self> {
        super::custody::require_key_tree_in(connection, root, scope)?;
        let all = super::sweep::all_suppressions(connection)?;
        let mut forgotten_list = Vec::new();
        let mut withdrawn_identities = std::collections::BTreeSet::new();
        let mut withdrawn_revisions = std::collections::BTreeSet::new();
        for entry in all {
            match entry.mode {
                crate::lifecycle::SuppressionMode::Forgotten => forgotten_list.push(entry),
                crate::lifecycle::SuppressionMode::Withdrawn => match entry.revision {
                    Some(revision) => {
                        withdrawn_revisions.insert((entry.target, revision));
                    }
                    None => {
                        withdrawn_identities.insert(entry.target);
                    }
                },
            }
        }
        let forgotten = super::sweep::ForgottenSuppressions::from(forgotten_list);
        let forgotten_digests = super::sweep::forgotten_content_digests(connection, scope)?;
        let punctures = if super::table_exists(connection, "retention_punctures")? {
            super::custody::load_puncture_barriers_in(connection, scope)?
        } else {
            Vec::new()
        };
        let punctured_digests = punctures
            .iter()
            .filter_map(|barrier| barrier.digest.map(|digest| *digest.as_bytes()))
            .collect();
        Ok(LiveBarriers {
            forgotten,
            withdrawn_identities,
            withdrawn_revisions,
            forgotten_digests,
            punctures,
            punctured_digests,
        })
    }

    fn is_record_forgotten(
        &self,
        record_id: mneme_core::RecordId,
        revision_id: mneme_core::RevisionId,
    ) -> bool {
        self.forgotten.matches(record_id, revision_id)
    }

    fn is_record_withdrawn(
        &self,
        record_id: mneme_core::RecordId,
        revision_id: mneme_core::RevisionId,
    ) -> bool {
        self.withdrawn_identities.contains(&record_id)
            || self.withdrawn_revisions.contains(&(record_id, revision_id))
    }

    fn is_digest_forgotten(&self, digest: mneme_core::ContentDigest) -> bool {
        self.forgotten_digests
            .contains(digest.as_bytes().as_slice())
    }

    fn puncture_for_digest(
        &self,
        digest: mneme_core::ContentDigest,
    ) -> Option<&crate::keytree::KeyPunctureBarrier> {
        self.punctures.iter().find(|barrier| {
            barrier
                .digest
                .is_some_and(|d| d.as_bytes() == digest.as_bytes())
        })
    }

    fn suppression_reason(&self, record: &mneme_core::RecordEnvelope) -> Option<&'static str> {
        if self.is_record_forgotten(record.record_id, record.revision_id) {
            return Some("record is forgotten by parent retention barrier");
        }
        if self.is_record_withdrawn(record.record_id, record.revision_id) {
            return Some("record is withdrawn by parent retention barrier");
        }
        if let Some(digest) = super::validation::retained_source_digest(record) {
            if self.is_digest_forgotten(digest) {
                return Some("source content digest is forgotten by parent retention barrier");
            }
            if self.punctured_digests.contains(digest.as_bytes()) {
                return Some("source content is cryptographically punctured in parent scope");
            }
        }
        if self
            .punctured_digests
            .contains(record.full_digest().as_bytes())
        {
            return Some("record blob is cryptographically punctured in parent scope");
        }
        None
    }

    fn hides_from_snapshot(&self, record: &mneme_core::RecordEnvelope) -> bool {
        if self.is_record_forgotten(record.record_id, record.revision_id) {
            return true;
        }
        if let Some(digest) = super::validation::retained_source_digest(record)
            && (self.is_digest_forgotten(digest)
                || self.punctured_digests.contains(digest.as_bytes()))
        {
            return true;
        }
        self.punctured_digests
            .contains(record.full_digest().as_bytes())
    }
}

/// Stored metadata for one branch-local source blob.
struct StoredBranchBlob {
    digest: mneme_core::ContentDigest,
    media_type: mneme_core::Symbol,
    byte_length: u64,
}

/// Branch delta records collapsed to their latest revision per record id,
/// preserving deterministic order.
struct CollapsedDelta {
    /// Latest branch envelope per `record_id`, ordered by `record_id`.
    latest: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope>,
    /// All revisions recorded on this branch (for history & pinned refs).
    all_revisions: Vec<mneme_core::RecordEnvelope>,
}

/// Inputs bundled for assembling a `MarkDisputed` merge commit.
struct MergePlanInput<'a> {
    branch: &'a crate::branch::BranchMetadata,
    parent_snapshot: &'a super::Snapshot,
    delta: &'a CollapsedDelta,
    report: &'a crate::branch::ConflictReport,
    policy: crate::branch::MergePolicy,
}

impl super::Workspace {
    /// Run full read-only integrity verification on this workspace.
    pub fn verify(&self) -> crate::error::Result<super::verify::VerifyReport> {
        super::verify::verify_workspace(&self.root, super::verify::VerifyMode::Full)
    }

    /// Create an `O(1)` copy-on-write epistemic memory branch anchored at
    /// `base_revision` with zero blob copying.
    pub fn create_branch(
        &mut self,
        name: &str,
        scope: mneme_core::ScopeId,
        base_revision: mneme_core::WorkspaceRevisionId,
    ) -> crate::error::Result<crate::branch::BranchMetadata> {
        self.require_writable()?;
        self.require_restore_suppression()?;
        validate_branch_name(name)?;
        let _guard = self.shared_commit_lock()?;
        let now_ns = self.clock.now().nanos();
        let branch_id = crate::branch::BranchId::from_bytes(crate::payload::random_bytes()?);
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(row) = super::revision_row_by_id(&transaction, base_revision)? else {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "base revision {base_revision} does not exist in workspace"
            )));
        };
        let scope_text = scope.to_string();
        let duplicate: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM branches WHERE scope = ?1 AND name = ?2",
                rusqlite::params![&scope_text, name],
                |found| found.get(0),
            )
            .optional()?;
        if duplicate.is_some() {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {name:?} already exists in scope {scope_text}"
            )));
        }
        let generation = super::meta_u64(&transaction, super::META_GENERATION)?;
        let metadata = crate::branch::BranchMetadata {
            branch_id,
            name: name.to_owned(),
            scope,
            base_revision,
            base_sequence: row.sequence,
            base_eligibility_generation: generation,
            head_sequence: 0,
            state: crate::branch::BranchState::Open,
            created_at_ns: now_ns,
            updated_at_ns: now_ns,
        };
        transaction.execute(
            "INSERT INTO branches (branch_id, name, scope, base_revision, base_sequence,
                 base_eligibility_generation, head_sequence, created_at_ns, updated_at_ns, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?7, ?8)",
            rusqlite::params![
                metadata.branch_id.as_bytes().as_slice(),
                metadata.name,
                scope_text,
                metadata.base_revision.as_bytes().as_slice(),
                super::db_i64(metadata.base_sequence, "base sequence")?,
                super::db_i64(
                    metadata.base_eligibility_generation,
                    "base eligibility generation"
                )?,
                metadata.created_at_ns,
                metadata.state.as_str(),
            ],
        )?;
        transaction.commit()?;
        debug_assert_eq!(metadata.head_sequence, 0);
        Ok(metadata)
    }

    /// Look up one branch's metadata by identity.
    pub fn branch(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<Option<crate::branch::BranchMetadata>> {
        let db = self.ledger()?;
        if !super::table_exists(&db, "branches")? {
            return Ok(None);
        }
        load_branch_by_id(&db, branch_id)
    }

    /// Look up one branch's metadata by name across all scopes.
    ///
    /// Fails closed with [`crate::error::Failure::InvalidCommand`] if multiple
    /// scopes have a branch with `name`. Prefer
    /// [`Workspace::branch_by_name_in_scope`] for scope-isolated lookups.
    pub fn branch_by_name(
        &self,
        name: &str,
    ) -> crate::error::Result<Option<crate::branch::BranchMetadata>> {
        let db = self.ledger()?;
        if !super::table_exists(&db, "branches")? {
            return Ok(None);
        }
        let mut statement = db.prepare(
            "SELECT branch_id, name, scope, base_revision, base_sequence,
                    base_eligibility_generation, head_sequence, created_at_ns,
                    updated_at_ns, state
             FROM branches
             WHERE name = ?1
             ORDER BY created_at_ns, scope, branch_id
             LIMIT 2",
        )?;
        let rows = statement
            .query_map(rusqlite::params![name], raw_branch_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut iter = rows.into_iter();
        match (iter.next(), iter.next()) {
            (None, _) => Ok(None),
            (Some(row), None) => row.into_metadata().map(Some),
            (Some(_), Some(_)) => Err(crate::error::Failure::InvalidCommand(format!(
                "branch name {name:?} is ambiguous across scopes; use branch_by_name_in_scope"
            ))),
        }
    }

    /// Look up one branch's metadata by `(scope, name)`, strictly isolated to
    /// `scope`.
    pub fn branch_by_name_in_scope(
        &self,
        scope: &mneme_core::ScopeId,
        name: &str,
    ) -> crate::error::Result<Option<crate::branch::BranchMetadata>> {
        let db = self.ledger()?;
        if !super::table_exists(&db, "branches")? {
            return Ok(None);
        }
        let row = db
            .query_row(
                "SELECT branch_id, name, scope, base_revision, base_sequence,
                        base_eligibility_generation, head_sequence, created_at_ns,
                        updated_at_ns, state
                 FROM branches WHERE scope = ?1 AND name = ?2",
                rusqlite::params![scope.to_string(), name],
                raw_branch_row,
            )
            .optional()?;
        row.map(RawBranchRow::into_metadata).transpose()
    }

    /// List every branch in the workspace, ordered deterministically.
    pub fn list_branches(&self) -> crate::error::Result<Vec<crate::branch::BranchMetadata>> {
        let db = self.ledger()?;
        if !super::table_exists(&db, "branches")? {
            return Ok(Vec::new());
        }
        let mut statement = db.prepare(
            "SELECT branch_id, name, scope, base_revision, base_sequence,
                    base_eligibility_generation, head_sequence, created_at_ns,
                    updated_at_ns, state
             FROM branches ORDER BY created_at_ns, name, branch_id",
        )?;
        let rows = statement
            .query_map([], raw_branch_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut branches = Vec::with_capacity(rows.len());
        for row in rows {
            branches.push(row.into_metadata()?);
        }
        Ok(branches)
    }

    /// Delete one branch and its isolated speculative delta files without
    /// touching parent blobs or sibling branches.
    pub fn delete_branch(
        &mut self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<bool> {
        self.require_writable()?;
        let _guard = self.shared_commit_lock()?;
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM branch_source_blobs WHERE branch_id = ?1",
            rusqlite::params![branch_id.as_bytes().as_slice()],
        )?;
        transaction.execute(
            "DELETE FROM branch_records WHERE branch_id = ?1",
            rusqlite::params![branch_id.as_bytes().as_slice()],
        )?;
        transaction.execute(
            "DELETE FROM branch_commits WHERE branch_id = ?1",
            rusqlite::params![branch_id.as_bytes().as_slice()],
        )?;
        let deleted = transaction.execute(
            "DELETE FROM branches WHERE branch_id = ?1",
            rusqlite::params![branch_id.as_bytes().as_slice()],
        )?;
        transaction.commit()?;
        remove_branch_directory(&self.root, branch_id)?;
        Ok(deleted > 0)
    }

    /// Append a speculative commit to an open branch without mutating the
    /// parent workspace head, parent blobs, or sibling branches.
    pub fn commit_on_branch(
        &mut self,
        branch_id: crate::branch::BranchId,
        command: crate::branch::BranchCommitCommand,
    ) -> crate::error::Result<crate::branch::BranchCommitOutcome> {
        self.require_writable()?;
        self.require_restore_suppression()?;
        validate_branch_command(&command)?;
        let _guard = self.shared_commit_lock()?;
        let branch = self.require_open_branch(branch_id)?;
        validate_branch_record_scopes(&command, &branch.scope)?;
        let request_digest = command.request_digest();
        if let Some(existing) = self.lookup_branch_commit(branch_id, &command)? {
            return replay_or_conflict_branch_commit(
                &branch,
                existing,
                request_digest,
                &command.idempotency_key,
            );
        }
        let snapshot = self.branch_snapshot(branch_id)?;
        let generation = snapshot.eligibility_generation;
        let current_generation = self.eligibility_generation()?;
        if current_generation != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: current_generation,
            });
        }
        self.ensure_branch_command_not_suppressed(&branch.scope, &command)?;
        let next_branch_seq = branch.head_sequence.saturating_add(1);
        let recorded_order = branch.base_sequence.saturating_add(next_branch_seq);
        let now = self.clock.now();
        let recorded = mneme_core::RecordedTime::new(now, recorded_order);
        let new_records = self.validate_branch_batch(&branch, &snapshot, &command, recorded)?;
        let staged_blobs =
            stage_branch_source_blobs(&self.root, branch_id, &command.source_blobs, &new_records)?;
        let outcome = self.write_branch_commit(
            &branch,
            &command,
            request_digest,
            BranchWriteInput {
                branch_sequence: next_branch_seq,
                recorded_order,
                committed_at_ns: now.nanos(),
                eligibility_generation: current_generation,
                records: &new_records,
                blobs: &staged_blobs,
            },
        )?;
        Ok(outcome)
    }

    /// Read the merged snapshot of `branch_id` (`base_revision` overlayed with
    /// branch delta) while strictly applying the parent workspace's live
    /// erasure barriers, suppressions, and key punctures.
    pub fn branch_snapshot(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::BranchSnapshot> {
        let _fence = self.begin_read()?;
        let branch = self.require_branch(branch_id)?;
        let generation = self.eligibility_generation()?;
        let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
        let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
        transaction.commit()?;
        drop(db);
        let after_generation = self.eligibility_generation()?;
        if after_generation != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: after_generation,
            });
        }
        assemble_branch_snapshot(branch, generation, base_snapshot, delta, &barriers)
    }

    /// Read retained source bytes visible to `branch_id`, checking live parent
    /// erasure barriers and key punctures first and falling back to parent's
    /// zero-copy content-addressed blob store.
    pub fn branch_source_bytes(
        &self,
        branch_id: crate::branch::BranchId,
        digest: mneme_core::ContentDigest,
    ) -> crate::error::Result<Vec<u8>> {
        let _fence = self.begin_read()?;
        let generation = self.eligibility_generation()?;
        let branch = self.require_branch(branch_id)?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
        let local_blob = lookup_branch_source_blob(&transaction, branch_id, digest)?;
        let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
        transaction.commit()?;
        drop(db);
        if barriers.is_digest_forgotten(digest) {
            return Err(crate::error::Failure::RetentionSuppressed {
                target: "forgotten-content".to_owned(),
            });
        }
        if let Some(puncture) = barriers.puncture_for_digest(digest) {
            return Err(crate::error::Failure::CryptographicallyErased {
                scope: puncture.scope.to_string(),
                key_slot: puncture.key_slot,
                digest: digest.to_hex(),
            });
        }
        let bytes = if let Some(blob) = local_blob {
            let is_bound_in_branch = delta.latest.values().any(|record| {
                record.scope == branch.scope
                    && !barriers.hides_from_snapshot(record)
                    && super::validation::retained_source_digest(record) == Some(digest)
            });
            if !is_bound_in_branch {
                return Err(crate::error::Failure::RetentionSuppressed {
                    target: "forgotten-content".to_owned(),
                });
            }
            read_verified_branch_blob(&self.root, branch_id, blob.digest, blob.byte_length)?
        } else {
            let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
            let is_bound_in_scope = base_snapshot.records.iter().any(|record| {
                record.scope == branch.scope
                    && !barriers.hides_from_snapshot(record)
                    && super::validation::retained_source_digest(record) == Some(digest)
            });
            if !is_bound_in_scope {
                return Err(crate::error::Failure::MissingSource {
                    digest: digest.to_hex(),
                });
            }
            crate::payload::read(&self.root, digest)?
        };
        let after_generation = self.eligibility_generation()?;
        if after_generation != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: after_generation,
            });
        }
        Ok(bytes)
    }

    /// Compute the typed diff (`added`, `updated`, `retracted`) of `branch_id`
    /// relative to its base anchor under live parent suppressions.
    pub fn diff_branch(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::BranchDiff> {
        let _fence = self.begin_read()?;
        let branch = self.require_branch(branch_id)?;
        let generation = self.eligibility_generation()?;
        let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
        let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
        transaction.commit()?;
        drop(db);
        Ok(compute_branch_diff(
            &branch,
            generation,
            &base_snapshot,
            &delta,
            &barriers,
        ))
    }

    /// Inspect every conflict and downstream blast-radius impact of `branch_id`
    /// against the parent workspace's current live head.
    pub fn check_branch_conflicts(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::ConflictReport> {
        let _fence = self.begin_read()?;
        let branch = self.require_branch(branch_id)?;
        let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
        let parent_snapshot = self.snapshot()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
        let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
        transaction.commit()?;
        drop(db);
        Ok(evaluate_branch_conflicts(
            &branch,
            &base_snapshot,
            &parent_snapshot,
            &delta,
            &barriers,
        ))
    }

    /// Advance `branch_id`'s anchor to the parent workspace's current head when
    /// conflict-free, or return exact conflicts fail-closed without mutating
    /// the branch.
    pub fn rebase_branch(
        &mut self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::RebaseOutcome> {
        self.require_writable()?;
        self.require_restore_suppression()?;
        let _guard = self.shared_commit_lock()?;
        let branch = self.require_open_branch(branch_id)?;
        let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
        let parent_snapshot = self.snapshot()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
        let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
        let local_blobs = load_branch_source_blobs(&transaction, branch_id)?;
        transaction.commit()?;
        drop(db);
        let report =
            evaluate_branch_conflicts(&branch, &base_snapshot, &parent_snapshot, &delta, &barriers);
        if report.has_rebase_blockers() {
            return Ok(crate::branch::RebaseOutcome::Conflicted(report));
        }
        validate_rebased_delta(
            &self.root,
            &branch,
            &parent_snapshot,
            &delta,
            &local_blobs,
            self.clock.now(),
        )?;
        let previous_base_revision = branch.base_revision;
        let previous_eligibility_generation = branch.base_eligibility_generation;
        let now_ns = self.clock.now().nanos();
        let tx = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current_head =
            super::revision_from_blob(&super::meta_blob(&tx, super::META_CURRENT_REVISION)?)?;
        let current_generation = super::meta_u64(&tx, super::META_GENERATION)?;
        if current_head != parent_snapshot.revision {
            return Err(crate::error::Failure::StaleBase {
                base: parent_snapshot.revision,
                current: current_head,
            });
        }
        if current_generation != parent_snapshot.eligibility_generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: parent_snapshot.eligibility_generation,
                current: current_generation,
            });
        }
        let updated_rows = tx.execute(
            "UPDATE branches
             SET base_revision = ?1, base_sequence = ?2, base_eligibility_generation = ?3,
                 updated_at_ns = ?4
             WHERE branch_id = ?5 AND state = 'open' AND head_sequence = ?6",
            rusqlite::params![
                parent_snapshot.revision.as_bytes().as_slice(),
                super::db_i64(parent_snapshot.sequence, "base sequence")?,
                super::db_i64(
                    parent_snapshot.eligibility_generation,
                    "base eligibility generation"
                )?,
                now_ns,
                branch_id.as_bytes().as_slice(),
                super::db_i64(branch.head_sequence, "expected branch head sequence")?,
            ],
        )?;
        if updated_rows != 1 {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {branch_id} state or head sequence changed concurrently during rebase"
            )));
        }
        tx.commit()?;
        let updated = self.require_branch(branch_id)?;
        Ok(crate::branch::RebaseOutcome::Rebased {
            branch: updated,
            previous_base_revision,
            previous_eligibility_generation,
        })
    }

    /// Merge accepted records from `branch_id` into the parent workspace under
    /// `policy`, re-checking live erasure barriers before committing.
    pub fn merge_branch(
        &mut self,
        branch_id: crate::branch::BranchId,
        policy: crate::branch::MergePolicy,
    ) -> crate::error::Result<crate::branch::MergeOutcome> {
        let branch = self.require_open_branch(branch_id)?;
        let actor = self
            .last_branch_actor(branch_id)?
            .unwrap_or_else(|| "branch-merge".to_owned());
        let idempotency_key = format!(
            "branch-merge:{}:{}",
            branch_id.to_hex(),
            branch.head_sequence
        );
        self.merge_branch_as(branch_id, policy, &actor, &idempotency_key)
    }

    /// Merge accepted records from `branch_id` into the parent workspace with
    /// explicit `actor` and `idempotency_key` attribution.
    pub fn merge_branch_as(
        &mut self,
        branch_id: crate::branch::BranchId,
        policy: crate::branch::MergePolicy,
        actor: &str,
        idempotency_key: &str,
    ) -> crate::error::Result<crate::branch::MergeOutcome> {
        self.require_writable()?;
        self.require_restore_suppression()?;
        let commit_outcome;
        let merged_record_count;
        let disputed_pairs;
        {
            let _guard = self.shared_commit_lock()?;
            let branch = self.require_open_branch(branch_id)?;
            let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
            let parent_snapshot = self.snapshot()?;
            let db = self.ledger()?;
            let transaction = db.unchecked_transaction()?;
            let custody_before = super::reads::custody_state_in(&transaction, &self.root)?;
            let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
            let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
            let local_blobs = load_branch_source_blobs(&transaction, branch_id)?;
            transaction.commit()?;
            drop(db);
            let report = evaluate_branch_conflicts(
                &branch,
                &base_snapshot,
                &parent_snapshot,
                &delta,
                &barriers,
            );
            if should_refuse_merge(&report, policy) {
                return Ok(crate::branch::MergeOutcome::Conflicted(report));
            }
            let (drafts, pairs) = build_merge_drafts(&MergePlanInput {
                branch: &branch,
                parent_snapshot: &parent_snapshot,
                delta: &delta,
                report: &report,
                policy,
            })?;
            let source_blobs = collect_merge_source_blobs(
                &self.root,
                branch_id,
                &drafts,
                &local_blobs,
                &barriers,
            )?;
            merged_record_count = u64::try_from(drafts.len())
                .map_err(|_| crate::error::Failure::ValueOutOfRange("merged record count"))?;
            disputed_pairs = pairs;
            let command = crate::requests::CommitCommand {
                base: parent_snapshot.revision,
                actor: actor.to_owned(),
                scope: branch.scope.clone(),
                idempotency_key: idempotency_key.to_owned(),
                records: drafts,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            };
            let merge_guard = super::commit::BranchMergeCommitGuard {
                branch_id,
                expected_head_sequence: branch.head_sequence,
                expected_generation: parent_snapshot.eligibility_generation,
                expected_custody: custody_before,
                now_ns: self.clock.now().nanos(),
            };
            commit_outcome = match self.commit_branch_merge_locked(command, None, &merge_guard)? {
                super::commit::BranchMergeCommitResult::Created(outcome)
                | super::commit::BranchMergeCommitResult::Replayed(outcome) => outcome,
            };
        }
        remove_branch_directory(&self.root, branch_id)?;
        Ok(crate::branch::MergeOutcome::Merged(
            crate::branch::MergedBranch {
                branch_id,
                commit: commit_outcome,
                policy,
                merged_record_count,
                disputed_pairs,
            },
        ))
    }

    /// Atomically merge `branch_id` into the parent workspace using explicit
    /// per-conflict [`crate::branch::ConflictChoice`] resolutions.
    ///
    /// Executes conflict evaluation, live erasure/puncture barrier checks,
    /// parent assertion retractions, `Disputed` splits + reference retargeting,
    /// branch record promotion, and the `open -> merged` state transition
    /// inside `shared_commit_lock()` and one single SQLite `IMMEDIATE`
    /// transaction.
    ///
    /// Never performs silent last-write-wins: every semantic conflict must be
    /// explicitly resolved, unknown or non-semantic conflict IDs in
    /// `resolutions` are rejected, and live erasure/puncture barrier violations
    /// always refuse fail-closed.
    pub fn merge_branch_with_resolutions(
        &mut self,
        branch_id: crate::branch::BranchId,
        actor: impl Into<String>,
        resolutions: &std::collections::BTreeMap<String, crate::branch::ConflictChoice>,
        idempotency_key: Option<String>,
    ) -> crate::error::Result<crate::branch::BranchMergeOutcome> {
        self.require_writable()?;
        self.require_restore_suppression()?;
        let actor = actor.into();
        validate_merge_actor_and_key(&actor, idempotency_key.as_deref())?;
        let merged;
        {
            let _guard = self.shared_commit_lock()?;
            let branch = self.require_branch(branch_id)?;
            let fingerprint =
                merge_resolutions_fingerprint(branch_id, branch.head_sequence, resolutions);
            let effective_key = idempotency_key.unwrap_or_else(|| {
                default_resolution_idempotency_key(
                    branch_id,
                    branch.head_sequence,
                    resolutions,
                    fingerprint,
                )
            });
            if let Some(existing_commit) =
                self.replay_outcome(&actor, &branch.scope, &effective_key, &fingerprint)?
            {
                let replayed =
                    self.reconstruct_replayed_merge(branch_id, existing_commit, resolutions)?;
                drop(_guard);
                remove_branch_directory(&self.root, branch_id)?;
                return Ok(crate::branch::MergeOutcome::Merged(replayed));
            }
            if branch.state != crate::branch::BranchState::Open {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "branch {} is already {}",
                    branch.name,
                    branch.state.as_str()
                )));
            }
            let base_snapshot = self.snapshot_at(branch.base_revision, None)?;
            let parent_snapshot = self.snapshot()?;
            let db = self.ledger()?;
            let transaction = db.unchecked_transaction()?;
            let custody_before = super::reads::custody_state_in(&transaction, &self.root)?;
            let barriers = LiveBarriers::load(&transaction, &self.root, &branch.scope)?;
            let delta = load_branch_delta(&transaction, branch_id, branch.base_revision)?;
            let local_blobs = load_branch_source_blobs(&transaction, branch_id)?;
            transaction.commit()?;
            drop(db);
            let report = evaluate_branch_conflicts(
                &branch,
                &base_snapshot,
                &parent_snapshot,
                &delta,
                &barriers,
            );
            if report.has_erasure_violations() {
                return Ok(crate::branch::MergeOutcome::Conflicted(report));
            }
            let plan = build_resolution_plan(&report, resolutions)?;
            let has_unresolved_semantic = report.conflicts.iter().any(|conflict| {
                conflict.is_semantic() && !resolutions.contains_key(&conflict.conflict_id())
            });
            if has_unresolved_semantic || (resolutions.is_empty() && report.has_conflicts()) {
                return Ok(crate::branch::MergeOutcome::Conflicted(report));
            }
            let (drafts, pairs) = build_resolved_merge_drafts(&ResolvedMergePlanInput {
                branch: &branch,
                parent_snapshot: &parent_snapshot,
                delta: &delta,
                actor: &actor,
                plan: &plan,
            })?;
            let source_blobs = collect_merge_source_blobs(
                &self.root,
                branch_id,
                &drafts,
                &local_blobs,
                &barriers,
            )?;
            let merged_record_count = u64::try_from(drafts.len())
                .map_err(|_| crate::error::Failure::ValueOutOfRange("merged record count"))?;
            let policy = if !pairs.is_empty() || plan.has_mark_disputed {
                crate::branch::MergePolicy::MarkDisputed
            } else {
                crate::branch::MergePolicy::FailOnConflict
            };
            let command = crate::requests::CommitCommand {
                base: parent_snapshot.revision,
                actor,
                scope: branch.scope.clone(),
                idempotency_key: effective_key,
                records: drafts,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            };
            let merge_guard = super::commit::BranchMergeCommitGuard {
                branch_id,
                expected_head_sequence: branch.head_sequence,
                expected_generation: parent_snapshot.eligibility_generation,
                expected_custody: custody_before,
                now_ns: self.clock.now().nanos(),
            };
            merged =
                match self.commit_branch_merge_locked(command, Some(fingerprint), &merge_guard)? {
                    super::commit::BranchMergeCommitResult::Created(commit_outcome) => {
                        crate::branch::MergedBranch {
                            branch_id,
                            commit: commit_outcome,
                            policy,
                            merged_record_count,
                            disputed_pairs: pairs,
                        }
                    }
                    super::commit::BranchMergeCommitResult::Replayed(existing_commit) => {
                        self.reconstruct_replayed_merge(branch_id, existing_commit, resolutions)?
                    }
                };
        }
        remove_branch_directory(&self.root, branch_id)?;
        Ok(crate::branch::MergeOutcome::Merged(merged))
    }

    fn reconstruct_replayed_merge(
        &self,
        branch_id: crate::branch::BranchId,
        commit: super::CommitOutcome,
        resolutions: &std::collections::BTreeMap<String, crate::branch::ConflictChoice>,
    ) -> crate::error::Result<crate::branch::MergedBranch> {
        let db = self.ledger()?;
        let seq_i64 = super::db_i64(commit.sequence, "replayed commit sequence")?;
        let merged_count_i64: i64 = db.query_row(
            "SELECT COUNT(*) FROM record_membership WHERE first_sequence = ?1",
            rusqlite::params![seq_i64],
            |row| row.get(0),
        )?;
        let merged_record_count = super::db_u64(merged_count_i64, "merged record count")?;
        let mut statement = db.prepare(
            "SELECT record_id, revision_id FROM record_membership WHERE first_sequence = ?1",
        )?;
        let opened_rows: Vec<(Vec<u8>, Vec<u8>)> = statement
            .query_map(rusqlite::params![seq_i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(statement);
        drop(db);
        let mut opened_revs = std::collections::BTreeSet::new();
        for (rec_bytes, rev_bytes) in opened_rows {
            if let (Ok(rec_arr), Ok(rev_arr)) = (
                <[u8; RECORD_ID_BYTES]>::try_from(rec_bytes.as_slice()),
                <[u8; RECORD_ID_BYTES]>::try_from(rev_bytes.as_slice()),
            ) {
                opened_revs.insert((
                    mneme_core::RecordId::from_bytes(rec_arr),
                    mneme_core::RevisionId::from_bytes(rev_arr),
                ));
            }
        }
        let has_mark_disputed = resolutions
            .values()
            .any(|choice| *choice == crate::branch::ConflictChoice::MarkDisputed);
        let mut disputed_pairs = Vec::new();
        if has_mark_disputed && let Ok(snap) = self.snapshot_at(commit.revision, None) {
            let branch_hex = branch_id.to_hex();
            for record in &snap.records {
                if !opened_revs.contains(&(record.record_id, record.revision_id)) {
                    continue;
                }
                extract_disputed_pairs_from_record(record, &branch_hex, &mut disputed_pairs);
            }
        }
        let policy = if has_mark_disputed || !disputed_pairs.is_empty() {
            crate::branch::MergePolicy::MarkDisputed
        } else {
            crate::branch::MergePolicy::FailOnConflict
        };
        Ok(crate::branch::MergedBranch {
            branch_id,
            commit,
            policy,
            merged_record_count,
            disputed_pairs,
        })
    }

    fn require_branch(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::BranchMetadata> {
        self.branch(branch_id)?.ok_or_else(|| {
            crate::error::Failure::InvalidCommand(format!("branch {branch_id} does not exist"))
        })
    }

    fn require_open_branch(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<crate::branch::BranchMetadata> {
        let branch = self.require_branch(branch_id)?;
        if branch.state != crate::branch::BranchState::Open {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {} is already {}",
                branch.name,
                branch.state.as_str()
            )));
        }
        Ok(branch)
    }

    fn last_branch_actor(
        &self,
        branch_id: crate::branch::BranchId,
    ) -> crate::error::Result<Option<String>> {
        self.ledger()?
            .query_row(
                "SELECT actor FROM branch_commits WHERE branch_id = ?1
                 ORDER BY branch_sequence DESC LIMIT 1",
                rusqlite::params![branch_id.as_bytes().as_slice()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(crate::error::Failure::from)
    }

    fn lookup_branch_commit(
        &self,
        branch_id: crate::branch::BranchId,
        command: &crate::branch::BranchCommitCommand,
    ) -> crate::error::Result<Option<(u64, Vec<u8>)>> {
        let row = self
            .ledger()?
            .query_row(
                "SELECT branch_sequence, request_digest FROM branch_commits
                 WHERE branch_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
                rusqlite::params![
                    branch_id.as_bytes().as_slice(),
                    command.actor,
                    command.idempotency_key,
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        match row {
            Some((seq, digest)) => Ok(Some((super::db_u64(seq, "branch sequence")?, digest))),
            None => Ok(None),
        }
    }

    fn ensure_branch_command_not_suppressed(
        &self,
        scope: &mneme_core::ScopeId,
        command: &crate::branch::BranchCommitCommand,
    ) -> crate::error::Result<()> {
        let db = self.ledger()?;
        let barriers = LiveBarriers::load(&db, &self.root, scope)?;
        for draft in &command.records {
            if barriers.is_record_forgotten(draft.record_id, draft.revision_id) {
                return Err(crate::error::Failure::RetentionSuppressed {
                    target: draft.record_id.to_string(),
                });
            }
            if let Some((digest, _, _)) = super::validation::retained_source_draft(draft)? {
                ensure_digest_not_erased(&barriers, digest)?;
            }
        }
        for blob in &command.source_blobs {
            ensure_digest_not_erased(&barriers, blob.digest())?;
            if blob.file.is_none() {
                let sha_digest = mneme_core::ContentDigest::of_source_bytes_with(
                    &blob.bytes,
                    mneme_core::HashAlgorithm::Sha256,
                );
                ensure_digest_not_erased(&barriers, sha_digest)?;
            }
        }
        Ok(())
    }

    fn validate_branch_batch(
        &self,
        branch: &crate::branch::BranchMetadata,
        snapshot: &crate::branch::BranchSnapshot,
        command: &crate::branch::BranchCommitCommand,
        recorded: mneme_core::RecordedTime,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let envelopes: Vec<mneme_core::RecordEnvelope> = command
            .records
            .iter()
            .cloned()
            .map(|draft| draft.into_envelope(recorded))
            .collect();
        let values: Vec<mneme_core::Value> = envelopes
            .iter()
            .map(mneme_core::RecordEnvelope::to_value)
            .collect();
        let validated = mneme_core::validate_batch(
            &values,
            &mneme_core::SchemaRegistry::production(),
            Some(&snapshot.index),
        )
        .map_err(crate::error::Failure::Validation)?;
        let new_records = validated.records;
        self.ensure_branch_revisions_unused(branch.branch_id, &new_records)?;
        super::validation::validate_record_scopes(&branch.scope, &snapshot.records, &new_records)?;
        let prior_bindings = collect_prior_bindings(&snapshot.records)?;
        super::validation::validate_bindings(&prior_bindings, &snapshot.records, &new_records)?;
        let bound_in_scope = collect_bound_source_digests(&snapshot.records, &branch.scope);
        super::validation::validate_sources(
            &command.source_blobs,
            &[],
            &bound_in_scope,
            &new_records,
        )?;
        Ok(new_records)
    }

    fn ensure_branch_revisions_unused(
        &self,
        branch_id: crate::branch::BranchId,
        records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<()> {
        let db = self.ledger()?;
        let mut parent_stmt = db.prepare_cached("SELECT 1 FROM records WHERE revision_id = ?1")?;
        let mut branch_stmt = db.prepare_cached(
            "SELECT 1 FROM branch_records WHERE branch_id = ?1 AND revision_id = ?2",
        )?;
        for record in records {
            let in_parent: Option<i64> = parent_stmt
                .query_row(
                    rusqlite::params![record.revision_id.as_bytes().as_slice()],
                    |row| row.get(0),
                )
                .optional()?;
            if in_parent.is_some() {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "revision {} is already committed in parent workspace",
                    record.revision_id
                )));
            }
            let in_branch: Option<i64> = branch_stmt
                .query_row(
                    rusqlite::params![
                        branch_id.as_bytes().as_slice(),
                        record.revision_id.as_bytes().as_slice(),
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if in_branch.is_some() {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "revision {} is already committed on branch {}",
                    record.revision_id, branch_id
                )));
            }
        }
        Ok(())
    }

    fn write_branch_commit(
        &mut self,
        branch: &crate::branch::BranchMetadata,
        command: &crate::branch::BranchCommitCommand,
        request_digest: mneme_core::ContentDigest,
        input: BranchWriteInput<'_>,
    ) -> crate::error::Result<crate::branch::BranchCommitOutcome> {
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current_generation = super::meta_u64(&transaction, super::META_GENERATION)?;
        if current_generation != input.eligibility_generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: input.eligibility_generation,
                current: current_generation,
            });
        }
        let branch_row: Option<(String, i64)> = transaction
            .query_row(
                "SELECT state, head_sequence FROM branches WHERE branch_id = ?1",
                rusqlite::params![branch.branch_id.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((state, head_sequence)) = branch_row else {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {} does not exist",
                branch.branch_id
            )));
        };
        if state != crate::branch::BranchState::Open.as_str() {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {} is already {state}",
                branch.name
            )));
        }
        let actual_head = super::db_u64(head_sequence, "branch head sequence")?;
        if actual_head != branch.head_sequence {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {} head sequence moved concurrently from {} to {actual_head}",
                branch.name, branch.head_sequence
            )));
        }
        let branch_seq_i64 = super::db_i64(input.branch_sequence, "branch sequence")?;
        transaction.execute(
            "INSERT INTO branch_commits (branch_id, branch_sequence, actor, idempotency_key,
                 request_digest, committed_at_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                branch.branch_id.as_bytes().as_slice(),
                branch_seq_i64,
                command.actor,
                command.idempotency_key,
                request_digest.as_bytes().as_slice(),
                input.committed_at_ns,
            ],
        )?;
        for record in input.records {
            let encoded = mneme_core::binary::encode(&record.to_value());
            let full_digest = record.full_digest();
            let payload_digest = record.payload_digest();
            let predecessor_bytes = record.predecessor.map(|rev| rev.as_bytes().to_vec());
            transaction.execute(
                "INSERT INTO branch_records (branch_id, branch_sequence, record_id, revision_id,
                     predecessor, kind, schema_version, scope, recorded_at_ns, recorded_order,
                     envelope_digest, payload_digest, full_digest, envelope_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![
                    branch.branch_id.as_bytes().as_slice(),
                    branch_seq_i64,
                    record.record_id.as_bytes().as_slice(),
                    record.revision_id.as_bytes().as_slice(),
                    predecessor_bytes,
                    record.kind.symbol(),
                    i64::from(record.schema_version),
                    record.scope.to_string(),
                    record.recorded.at().nanos(),
                    super::db_i64(input.recorded_order, "recorded order")?,
                    full_digest.as_bytes().as_slice(),
                    payload_digest.as_bytes().as_slice(),
                    full_digest.as_bytes().as_slice(),
                    encoded,
                ],
            )?;
        }
        for blob in input.blobs {
            transaction.execute(
                "INSERT OR IGNORE INTO branch_source_blobs (branch_id, digest, algorithm,
                     media_type, byte_length)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    branch.branch_id.as_bytes().as_slice(),
                    blob.digest.as_bytes().as_slice(),
                    blob.digest.algorithm().symbol(),
                    blob.media_type.as_str(),
                    super::db_i64(blob.byte_length, "branch source blob length")?,
                ],
            )?;
        }
        let updated_rows = transaction.execute(
            "UPDATE branches SET head_sequence = ?1, updated_at_ns = ?2
             WHERE branch_id = ?3 AND state = 'open' AND head_sequence = ?4",
            rusqlite::params![
                branch_seq_i64,
                input.committed_at_ns,
                branch.branch_id.as_bytes().as_slice(),
                super::db_i64(branch.head_sequence, "expected branch head sequence")?,
            ],
        )?;
        if updated_rows != 1 {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch {} state or head sequence changed concurrently",
                branch.name
            )));
        }
        transaction.commit()?;
        let record_count = u64::try_from(input.records.len())
            .map_err(|_| crate::error::Failure::ValueOutOfRange("branch record count"))?;
        Ok(crate::branch::BranchCommitOutcome {
            branch_id: branch.branch_id,
            branch_sequence: input.branch_sequence,
            base_revision: branch.base_revision,
            eligibility_generation: current_generation,
            record_count,
        })
    }
}

fn ensure_digest_not_erased(
    barriers: &LiveBarriers,
    digest: mneme_core::ContentDigest,
) -> crate::error::Result<()> {
    if barriers.is_digest_forgotten(digest) {
        return Err(crate::error::Failure::RetentionSuppressed {
            target: "forgotten-content".to_owned(),
        });
    }
    if let Some(puncture) = barriers.puncture_for_digest(digest) {
        return Err(crate::error::Failure::CryptographicallyErased {
            scope: puncture.scope.to_string(),
            key_slot: puncture.key_slot,
            digest: digest.to_hex(),
        });
    }
    Ok(())
}

struct BranchWriteInput<'a> {
    branch_sequence: u64,
    recorded_order: u64,
    committed_at_ns: i64,
    eligibility_generation: u64,
    records: &'a [mneme_core::RecordEnvelope],
    blobs: &'a [StoredBranchBlob],
}

struct RawBranchRow {
    branch_id: Vec<u8>,
    name: String,
    scope: String,
    base_revision: Vec<u8>,
    base_sequence: i64,
    base_eligibility_generation: i64,
    head_sequence: i64,
    created_at_ns: i64,
    updated_at_ns: i64,
    state: String,
}

fn raw_branch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawBranchRow> {
    Ok(RawBranchRow {
        branch_id: row.get(0)?,
        name: row.get(1)?,
        scope: row.get(2)?,
        base_revision: row.get(3)?,
        base_sequence: row.get(4)?,
        base_eligibility_generation: row.get(5)?,
        head_sequence: row.get(6)?,
        created_at_ns: row.get(7)?,
        updated_at_ns: row.get(8)?,
        state: row.get(9)?,
    })
}

impl RawBranchRow {
    fn into_metadata(self) -> crate::error::Result<crate::branch::BranchMetadata> {
        let branch_bytes: [u8; 16] = self.branch_id.try_into().map_err(|_| {
            crate::error::Failure::UnsupportedLayout("branch id is not 16 bytes".to_owned())
        })?;
        let state = crate::branch::BranchState::parse(&self.state).ok_or_else(|| {
            crate::error::Failure::UnsupportedLayout(format!("unknown branch state {}", self.state))
        })?;
        Ok(crate::branch::BranchMetadata {
            branch_id: crate::branch::BranchId::from_bytes(branch_bytes),
            name: self.name,
            scope: super::recovery::scope_from_text(&self.scope)?,
            base_revision: super::revision_from_blob(&self.base_revision)?,
            base_sequence: super::db_u64(self.base_sequence, "base sequence")?,
            base_eligibility_generation: super::db_u64(
                self.base_eligibility_generation,
                "base eligibility generation",
            )?,
            head_sequence: super::db_u64(self.head_sequence, "head sequence")?,
            state,
            created_at_ns: self.created_at_ns,
            updated_at_ns: self.updated_at_ns,
        })
    }
}

fn load_branch_by_id(
    connection: &rusqlite::Connection,
    branch_id: crate::branch::BranchId,
) -> crate::error::Result<Option<crate::branch::BranchMetadata>> {
    let row = connection
        .query_row(
            "SELECT branch_id, name, scope, base_revision, base_sequence,
                    base_eligibility_generation, head_sequence, created_at_ns,
                    updated_at_ns, state
             FROM branches WHERE branch_id = ?1",
            rusqlite::params![branch_id.as_bytes().as_slice()],
            raw_branch_row,
        )
        .optional()?;
    row.map(RawBranchRow::into_metadata).transpose()
}

fn validate_branch_name(name: &str) -> crate::error::Result<()> {
    if name.trim().is_empty()
        || name.trim() != name
        || name.len() > 128
        || name.chars().any(char::is_control)
    {
        return Err(crate::error::Failure::InvalidCommand(
            "branch name must be non-empty, trimmed, at most 128 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_branch_command(
    command: &crate::branch::BranchCommitCommand,
) -> crate::error::Result<()> {
    if command.actor.trim().is_empty()
        || command.actor.len() > 128
        || command.actor.chars().any(char::is_control)
    {
        return Err(crate::error::Failure::InvalidCommand(
            "actor must be non-empty, at most 128 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    if command.idempotency_key.trim().is_empty()
        || command.idempotency_key.len() > 256
        || command.idempotency_key.chars().any(char::is_control)
    {
        return Err(crate::error::Failure::InvalidCommand(
            "idempotency key must be non-empty, at most 256 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    for record in &command.records {
        if record.kind != mneme_core::RecordKind::SourceRevision {
            continue;
        }
        if let Some(path) = record
            .payload
            .get("path-hint")
            .and_then(mneme_core::Value::as_string)
        {
            crate::payload::validate_relative_path(path)?;
        }
    }
    Ok(())
}

fn validate_branch_record_scopes(
    command: &crate::branch::BranchCommitCommand,
    branch_scope: &mneme_core::ScopeId,
) -> crate::error::Result<()> {
    for record in &command.records {
        if record.scope != *branch_scope {
            return Err(crate::error::Failure::ScopeMismatch {
                record_scope: record.scope.to_string(),
                command_scope: branch_scope.to_string(),
            });
        }
    }
    Ok(())
}

fn replay_or_conflict_branch_commit(
    branch: &crate::branch::BranchMetadata,
    existing: (u64, Vec<u8>),
    request_digest: mneme_core::ContentDigest,
    key: &str,
) -> crate::error::Result<crate::branch::BranchCommitOutcome> {
    let (branch_sequence, stored_digest) = existing;
    if stored_digest.as_slice() != request_digest.as_bytes().as_slice() {
        return Err(crate::error::Failure::IdempotencyConflict {
            key: key.to_owned(),
        });
    }
    Ok(crate::branch::BranchCommitOutcome {
        branch_id: branch.branch_id,
        branch_sequence,
        base_revision: branch.base_revision,
        eligibility_generation: branch.base_eligibility_generation,
        record_count: 0,
    })
}

fn load_branch_delta(
    connection: &rusqlite::Connection,
    branch_id: crate::branch::BranchId,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<CollapsedDelta> {
    let mut statement = connection.prepare(
        "SELECT envelope_bytes, full_digest FROM branch_records
         WHERE branch_id = ?1
         ORDER BY branch_sequence, recorded_order, revision_id",
    )?;
    let rows = statement
        .query_map(rusqlite::params![branch_id.as_bytes().as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut latest = std::collections::BTreeMap::new();
    let mut all_revisions = Vec::with_capacity(rows.len());
    for (bytes, full_digest) in rows {
        let value = mneme_core::binary::decode(&bytes).map_err(|diagnostic| {
            crate::error::Failure::Integrity {
                revision: context,
                reason: format!("branch record payload is not valid Preserves: {diagnostic}"),
            }
        })?;
        let record = mneme_core::RecordEnvelope::from_value(&value).map_err(|diagnostics| {
            crate::error::Failure::Integrity {
                revision: context,
                reason: format!(
                    "branch record payload is not a valid envelope: {}",
                    super::join(&diagnostics)
                ),
            }
        })?;
        if record.full_digest().as_bytes().as_slice() != full_digest.as_slice() {
            return Err(crate::error::Failure::Integrity {
                revision: context,
                reason: format!(
                    "branch record {} digest does not match ledger row",
                    record.record_id
                ),
            });
        }
        latest.insert(record.record_id, record.clone());
        all_revisions.push(record);
    }
    Ok(CollapsedDelta {
        latest,
        all_revisions,
    })
}

fn assemble_branch_snapshot(
    branch: crate::branch::BranchMetadata,
    generation: u64,
    base_snapshot: super::Snapshot,
    delta: CollapsedDelta,
    barriers: &LiveBarriers,
) -> crate::error::Result<crate::branch::BranchSnapshot> {
    let mut by_id: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordEnvelope> =
        std::collections::BTreeMap::new();
    let mut index = base_snapshot.index;
    for record in base_snapshot.records {
        if barriers.hides_from_snapshot(&record) {
            continue;
        }
        by_id.insert(record.record_id, record);
    }
    let mut suppressed_count = 0_u64;
    for record in delta.latest.into_values() {
        if barriers.hides_from_snapshot(&record) {
            by_id.remove(&record.record_id);
            suppressed_count = suppressed_count.saturating_add(1);
            continue;
        }
        index.upsert(record.record_id, record.kind, record.revision_id);
        by_id.insert(record.record_id, record);
    }
    for rev in &delta.all_revisions {
        if !barriers.hides_from_snapshot(rev) && by_id.contains_key(&rev.record_id) {
            index.record_revision(rev.record_id, rev.revision_id);
        }
    }
    let records: Vec<mneme_core::RecordEnvelope> = by_id.into_values().collect();
    Ok(crate::branch::BranchSnapshot {
        branch,
        eligibility_generation: generation,
        records,
        index,
        suppressed_branch_record_count: suppressed_count,
    })
}

fn compute_branch_diff(
    branch: &crate::branch::BranchMetadata,
    generation: u64,
    base_snapshot: &super::Snapshot,
    delta: &CollapsedDelta,
    barriers: &LiveBarriers,
) -> crate::branch::BranchDiff {
    let base_by_id: std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope> =
        base_snapshot
            .records
            .iter()
            .filter(|record| !barriers.hides_from_snapshot(record))
            .map(|record| (record.record_id, record))
            .collect();
    let mut added = Vec::new();
    let mut updated = Vec::new();
    let mut retracted = Vec::new();
    for branch_record in delta.latest.values() {
        if barriers.hides_from_snapshot(branch_record) {
            continue;
        }
        match base_by_id.get(&branch_record.record_id) {
            None => added.push(branch_record.clone()),
            Some(&base_record) => {
                let entry = crate::branch::UpdatedRecord {
                    record_id: branch_record.record_id,
                    base: base_record.clone(),
                    branch: branch_record.clone(),
                };
                let is_retraction = branch_record.kind == mneme_core::RecordKind::Assertion
                    && branch_record.assertion_lifecycle()
                        == Some(mneme_core::Lifecycle::Retracted)
                    && base_record.assertion_lifecycle() != Some(mneme_core::Lifecycle::Retracted);
                if is_retraction {
                    retracted.push(entry);
                } else {
                    updated.push(entry);
                }
            }
        }
    }
    crate::branch::BranchDiff {
        branch_id: branch.branch_id,
        base_revision: branch.base_revision,
        head_sequence: branch.head_sequence,
        eligibility_generation: generation,
        added,
        updated,
        retracted,
    }
}

fn evaluate_branch_conflicts(
    branch: &crate::branch::BranchMetadata,
    base_snapshot: &super::Snapshot,
    parent_snapshot: &super::Snapshot,
    delta: &CollapsedDelta,
    barriers: &LiveBarriers,
) -> crate::branch::ConflictReport {
    let mut conflicts = Vec::new();
    if parent_snapshot.revision != branch.base_revision {
        conflicts.push(crate::branch::BranchConflict::StaleBase {
            base_revision: branch.base_revision,
            base_sequence: branch.base_sequence,
            current_revision: parent_snapshot.revision,
            current_sequence: parent_snapshot.sequence,
        });
    }
    if parent_snapshot.eligibility_generation != branch.base_eligibility_generation {
        conflicts.push(crate::branch::BranchConflict::BarrierAdvanced {
            base_generation: branch.base_eligibility_generation,
            current_generation: parent_snapshot.eligibility_generation,
        });
    }
    let base_by_id: std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope> =
        base_snapshot
            .records
            .iter()
            .map(|record| (record.record_id, record))
            .collect();
    let parent_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    > = parent_snapshot
        .records
        .iter()
        .map(|record| (record.record_id, record))
        .collect();
    let suppressed_branch_ids = collect_suppressed_branch_records(delta, barriers, &mut conflicts);
    let invalidated_evidence =
        collect_invalidated_evidence(&parent_by_id, delta, &suppressed_branch_ids, barriers);
    check_branch_references(
        delta,
        &base_by_id,
        &parent_by_id,
        &suppressed_branch_ids,
        &invalidated_evidence,
        barriers,
        &mut conflicts,
    );
    check_concurrent_and_competing(
        delta,
        &base_by_id,
        &parent_by_id,
        &suppressed_branch_ids,
        &mut conflicts,
    );
    let changed_ids: std::collections::BTreeSet<mneme_core::RecordId> =
        delta.latest.keys().copied().collect();
    let blast_radius = crate::branch::compute_blast_radius(&parent_snapshot.records, &changed_ids);
    crate::branch::ConflictReport {
        branch_id: branch.branch_id,
        base_revision: branch.base_revision,
        current_revision: parent_snapshot.revision,
        base_eligibility_generation: branch.base_eligibility_generation,
        current_eligibility_generation: parent_snapshot.eligibility_generation,
        conflicts,
        blast_radius,
    }
}

fn collect_suppressed_branch_records(
    delta: &CollapsedDelta,
    barriers: &LiveBarriers,
    conflicts: &mut Vec<crate::branch::BranchConflict>,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let mut suppressed = std::collections::BTreeSet::new();
    for record in delta.latest.values() {
        if let Some(reason) = barriers.suppression_reason(record) {
            suppressed.insert(record.record_id);
            conflicts.push(crate::branch::BranchConflict::SuppressedRecord {
                record_id: record.record_id,
                revision_id: record.revision_id,
                reason: reason.to_owned(),
            });
        }
    }
    suppressed
}

fn collect_invalidated_evidence(
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    delta: &CollapsedDelta,
    suppressed_branch_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
    barriers: &LiveBarriers,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let mut invalidated = std::collections::BTreeSet::new();
    let mut check_evidence = |record: &mneme_core::RecordEnvelope| {
        if record.kind != mneme_core::RecordKind::Evidence {
            return;
        }
        let Some(source_val) = record.payload.get("source") else {
            return;
        };
        let Ok(reference) =
            mneme_core::Reference::from_value(source_val, &mneme_core::Path::root())
        else {
            return;
        };
        let Some(source_id) = reference.target() else {
            return;
        };
        let source_suppressed = barriers.forgotten.identities.contains(&source_id)
            || barriers.withdrawn_identities.contains(&source_id)
            || suppressed_branch_ids.contains(&source_id);
        let source_absent =
            !parent_by_id.contains_key(&source_id) && !delta.latest.contains_key(&source_id);
        let source_unavailable = parent_by_id
            .get(&source_id)
            .is_some_and(|source| is_source_unavailable(source));
        if source_suppressed || source_absent || source_unavailable {
            invalidated.insert(record.record_id);
        }
    };
    for record in parent_by_id.values() {
        check_evidence(record);
    }
    for record in delta.latest.values() {
        check_evidence(record);
    }
    invalidated
}

fn is_source_unavailable(record: &mneme_core::RecordEnvelope) -> bool {
    if record.kind != mneme_core::RecordKind::SourceRevision {
        return false;
    }
    let Some(content) = record.payload.get("content") else {
        return false;
    };
    matches!(
        mneme_core::SourceContent::from_value(content, &mneme_core::Path::root()),
        Ok(mneme_core::SourceContent::Unavailable { .. })
    )
}

#[allow(unknown_lints, too_many_parameters)] // internal reference audit joins base, parent, branch, and live barriers
fn check_branch_references(
    delta: &CollapsedDelta,
    base_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    suppressed_branch_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
    invalidated_evidence: &std::collections::BTreeSet<mneme_core::RecordId>,
    barriers: &LiveBarriers,
    conflicts: &mut Vec<crate::branch::BranchConflict>,
) {
    let active_branch_ids: std::collections::BTreeSet<mneme_core::RecordId> = delta
        .latest
        .keys()
        .filter(|id| !suppressed_branch_ids.contains(id))
        .copied()
        .collect();
    for record in delta.latest.values() {
        for parent_rev in record.parents() {
            if barriers.is_record_forgotten(record.record_id, parent_rev)
                || barriers.is_record_withdrawn(record.record_id, parent_rev)
            {
                conflicts.push(crate::branch::BranchConflict::InvalidatedReference {
                    branch_record_id: record.record_id,
                    branch_revision_id: record.revision_id,
                    referenced_record_id: record.record_id,
                    field: "predecessor".to_owned(),
                    reason: "ancestor revision is suppressed by parent retention barrier"
                        .to_owned(),
                });
            }
        }
        for reference in crate::branch::extract_record_references(record) {
            if reference.target == record.record_id {
                continue;
            }
            if let Some(reason) = reference_invalidation_reason(
                record,
                &reference,
                base_by_id,
                parent_by_id,
                &active_branch_ids,
                invalidated_evidence,
                barriers,
            ) {
                conflicts.push(crate::branch::BranchConflict::InvalidatedReference {
                    branch_record_id: record.record_id,
                    branch_revision_id: record.revision_id,
                    referenced_record_id: reference.target,
                    field: reference.field,
                    reason: reason.to_owned(),
                });
            }
        }
    }
}

#[allow(unknown_lints, too_many_parameters)] // internal reference predicate over live workspace maps
fn reference_invalidation_reason(
    branch_record: &mneme_core::RecordEnvelope,
    reference: &crate::branch::RecordReference,
    base_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    active_branch_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
    invalidated_evidence: &std::collections::BTreeSet<mneme_core::RecordId>,
    barriers: &LiveBarriers,
) -> Option<&'static str> {
    if barriers.forgotten.identities.contains(&reference.target)
        || reference
            .pinned_revision
            .is_some_and(|rev| barriers.is_record_forgotten(reference.target, rev))
    {
        return Some("referenced record is forgotten on parent workspace");
    }
    if barriers.withdrawn_identities.contains(&reference.target)
        || reference
            .pinned_revision
            .is_some_and(|rev| barriers.is_record_withdrawn(reference.target, rev))
    {
        return Some("referenced record is withdrawn on parent workspace");
    }
    if invalidated_evidence.contains(&reference.target) {
        return Some("referenced evidence cites a forgotten, suppressed, or unavailable source");
    }
    if active_branch_ids.contains(&reference.target) {
        return None;
    }
    let Some(parent_target) = parent_by_id.get(&reference.target) else {
        return Some("referenced record is no longer present on parent head");
    };
    if is_source_unavailable(parent_target)
        && base_by_id
            .get(&reference.target)
            .is_some_and(|base_target| !is_source_unavailable(base_target))
    {
        return Some("referenced source content became unavailable on parent head");
    }
    if parent_target.kind == mneme_core::RecordKind::Assertion
        && parent_target.assertion_lifecycle() == Some(mneme_core::Lifecycle::Retracted)
        && branch_record.kind != mneme_core::RecordKind::Decision
    {
        return Some("referenced assertion was retracted on parent head");
    }
    None
}

fn check_concurrent_and_competing(
    delta: &CollapsedDelta,
    base_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    suppressed_branch_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
    conflicts: &mut Vec<crate::branch::BranchConflict>,
) {
    for branch_record in delta.latest.values() {
        if suppressed_branch_ids.contains(&branch_record.record_id) {
            continue;
        }
        if let Some(&parent_record) = parent_by_id.get(&branch_record.record_id) {
            let base_rev = base_by_id
                .get(&branch_record.record_id)
                .map(|record| record.revision_id);
            if Some(parent_record.revision_id) != base_rev
                && parent_record.revision_id != branch_record.revision_id
            {
                if let Some(competing) =
                    crate::branch::competing_assertion_conflict(parent_record, branch_record)
                {
                    conflicts.push(competing);
                } else {
                    conflicts.push(crate::branch::BranchConflict::ConcurrentRecordEdit {
                        record_id: branch_record.record_id,
                        kind: branch_record.kind,
                        base_revision_id: base_rev,
                        parent_revision_id: parent_record.revision_id,
                        branch_revision_id: branch_record.revision_id,
                    });
                }
            }
        }
        if branch_record.kind != mneme_core::RecordKind::Assertion {
            continue;
        }
        for &parent_record in parent_by_id.values() {
            if parent_record.record_id == branch_record.record_id {
                continue;
            }
            if is_cleanly_deactivated_by_branch(parent_record, base_by_id, delta) {
                continue;
            }
            if let Some(competing) =
                crate::branch::competing_assertion_conflict(parent_record, branch_record)
            {
                conflicts.push(competing);
            }
        }
    }
}

fn is_cleanly_deactivated_by_branch(
    parent_record: &mneme_core::RecordEnvelope,
    base_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    delta: &CollapsedDelta,
) -> bool {
    let Some(branch_update) = delta.latest.get(&parent_record.record_id) else {
        return false;
    };
    let parent_unchanged = base_by_id
        .get(&parent_record.record_id)
        .is_some_and(|base| base.revision_id == parent_record.revision_id);
    if !parent_unchanged {
        return false;
    }
    branch_update
        .assertion_lifecycle()
        .is_some_and(|lifecycle| !crate::branch::is_active_lifecycle(lifecycle))
}

fn should_refuse_merge(
    report: &crate::branch::ConflictReport,
    policy: crate::branch::MergePolicy,
) -> bool {
    match policy {
        crate::branch::MergePolicy::FailOnConflict => report.has_conflicts(),
        crate::branch::MergePolicy::MarkDisputed => report.conflicts.iter().any(|conflict| {
            matches!(
                conflict,
                crate::branch::BranchConflict::SuppressedRecord { .. }
                    | crate::branch::BranchConflict::InvalidatedReference { .. }
                    | crate::branch::BranchConflict::ConcurrentRecordEdit { .. }
            )
        }),
    }
}

fn build_merge_drafts(
    input: &MergePlanInput<'_>,
) -> crate::error::Result<(
    Vec<crate::requests::RecordDraft>,
    Vec<crate::branch::DisputedMergePair>,
)> {
    let parent_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    > = input
        .parent_snapshot
        .records
        .iter()
        .map(|record| (record.record_id, record))
        .collect();
    if input.policy == crate::branch::MergePolicy::FailOnConflict {
        let mut drafts = Vec::with_capacity(input.delta.latest.len());
        for record in input.delta.latest.values() {
            drafts.push(normalize_branch_draft_for_parent(record, &parent_by_id)?);
        }
        return Ok((drafts, Vec::new()));
    }
    build_mark_disputed_drafts(input, &parent_by_id)
}

fn build_mark_disputed_drafts(
    input: &MergePlanInput<'_>,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
) -> crate::error::Result<(
    Vec<crate::requests::RecordDraft>,
    Vec<crate::branch::DisputedMergePair>,
)> {
    let mut competing_by_branch: std::collections::BTreeMap<
        mneme_core::RecordId,
        Vec<(
            mneme_core::RecordId,
            mneme_core::RevisionId,
            String,
            mneme_core::RecordId,
        )>,
    > = std::collections::BTreeMap::new();
    let mut split_same_id: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId> =
        std::collections::BTreeMap::new();
    for conflict in &input.report.conflicts {
        if let crate::branch::BranchConflict::CompetingAssertion {
            subject,
            predicate,
            parent_record_id,
            parent_revision_id,
            branch_record_id,
            ..
        } = conflict
        {
            competing_by_branch
                .entry(*branch_record_id)
                .or_default()
                .push((
                    *parent_record_id,
                    *parent_revision_id,
                    predicate.clone(),
                    *subject,
                ));
            if parent_record_id == branch_record_id && !split_same_id.contains_key(branch_record_id)
            {
                let fresh_id = mneme_core::RecordId::from_bytes(crate::payload::random_bytes()?);
                split_same_id.insert(*branch_record_id, fresh_id);
            }
        }
    }
    let mut drafts_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        crate::requests::RecordDraft,
    > = std::collections::BTreeMap::new();
    let mut parent_disputes: std::collections::BTreeMap<
        mneme_core::RecordId,
        Vec<(
            mneme_core::RecordId,
            mneme_core::RevisionId,
            String,
            mneme_core::RecordId,
        )>,
    > = std::collections::BTreeMap::new();
    for record in input.delta.latest.values() {
        if let Some(peers) = competing_by_branch.get(&record.record_id) {
            let final_branch_id = split_same_id
                .get(&record.record_id)
                .copied()
                .unwrap_or(record.record_id);
            let predecessor = if split_same_id.contains_key(&record.record_id) {
                None
            } else {
                parent_by_id.get(&final_branch_id).map(|p| p.revision_id)
            };
            let new_branch_rev =
                mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
            let mut draft = crate::requests::RecordDraft {
                schema_version: record.schema_version,
                kind: record.kind,
                record_id: final_branch_id,
                revision_id: new_branch_rev,
                predecessor,
                scope: record.scope.clone(),
                payload: record.payload.clone(),
            };
            for (parent_rec_id, parent_rev_id, predicate, subject) in peers {
                let disputed = crate::branch::build_disputed_assertion_draft(
                    crate::branch::DisputedDraftInput {
                        source: &draft.clone().into_envelope(record.recorded),
                        origin_record_id: record.record_id,
                        origin_revision_id: record.revision_id,
                        record_id: final_branch_id,
                        revision_id: new_branch_rev,
                        predecessor,
                        competing_record_id: *parent_rec_id,
                        competing_revision_id: *parent_rev_id,
                        branch_id: input.branch.branch_id,
                        branch_name: &input.branch.name,
                        side: "branch",
                    },
                );
                draft = disputed;
                parent_disputes.entry(*parent_rec_id).or_default().push((
                    final_branch_id,
                    new_branch_rev,
                    predicate.clone(),
                    *subject,
                ));
            }
            if split_same_id.contains_key(&record.record_id) {
                draft.payload.insert(
                    mneme_core::Symbol::from("branch-origin-record"),
                    record.record_id.to_value(),
                );
            }
            drafts_by_id.insert(final_branch_id, draft);
        } else {
            let mut draft = normalize_branch_draft_for_parent(record, parent_by_id)?;
            retarget_split_references(&mut draft, &split_same_id)?;
            drafts_by_id.insert(draft.record_id, draft);
        }
    }
    let mut disputed_pairs = Vec::new();
    for (parent_rec_id, branch_peers) in parent_disputes {
        let Some(&parent_record) = parent_by_id.get(&parent_rec_id) else {
            continue;
        };
        let new_parent_rev = mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
        let mut draft = crate::requests::RecordDraft {
            schema_version: parent_record.schema_version,
            kind: parent_record.kind,
            record_id: parent_record.record_id,
            revision_id: new_parent_rev,
            predecessor: Some(parent_record.revision_id),
            scope: parent_record.scope.clone(),
            payload: parent_record.payload.clone(),
        };
        for (branch_rec_id, branch_rev_id, predicate, subject) in branch_peers {
            draft =
                crate::branch::build_disputed_assertion_draft(crate::branch::DisputedDraftInput {
                    source: &draft.clone().into_envelope(parent_record.recorded),
                    origin_record_id: parent_record.record_id,
                    origin_revision_id: parent_record.revision_id,
                    record_id: parent_record.record_id,
                    revision_id: new_parent_rev,
                    predecessor: Some(parent_record.revision_id),
                    competing_record_id: branch_rec_id,
                    competing_revision_id: branch_rev_id,
                    branch_id: input.branch.branch_id,
                    branch_name: &input.branch.name,
                    side: "parent",
                });
            disputed_pairs.push(crate::branch::DisputedMergePair {
                subject,
                predicate,
                parent_record_id: parent_record.record_id,
                parent_revision_id: new_parent_rev,
                branch_record_id: branch_rec_id,
                branch_revision_id: branch_rev_id,
            });
        }
        if drafts_by_id.contains_key(&parent_record.record_id) {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch modifies parent assertion {} while a distinct branch assertion disputes it",
                parent_record.record_id.to_hex()
            )));
        }
        drafts_by_id.insert(parent_record.record_id, draft);
    }
    Ok((drafts_by_id.into_values().collect(), disputed_pairs))
}

fn retarget_split_references(
    draft: &mut crate::requests::RecordDraft,
    split_same_id: &std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId>,
) -> crate::error::Result<()> {
    if split_same_id.is_empty() {
        return Ok(());
    }
    let path = mneme_core::Path::root();
    let updates: Vec<(mneme_core::Symbol, mneme_core::Value)> = draft
        .payload
        .as_map()
        .iter()
        .filter_map(|(key, value)| {
            retarget_value_references(value, split_same_id, &path)
                .map(|updated| (key.clone(), updated))
        })
        .collect();
    if updates.is_empty() {
        return Ok(());
    }
    for (key, value) in updates {
        draft.payload.insert(key, value);
    }
    draft.revision_id = mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
    Ok(())
}

fn retarget_value_references(
    value: &mneme_core::Value,
    split_same_id: &std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId>,
    path: &mneme_core::Path,
) -> Option<mneme_core::Value> {
    if let Ok(reference) = mneme_core::Reference::from_value(value, path) {
        let target = reference.target()?;
        let &split_id = split_same_id.get(&target)?;
        let kind = match reference {
            mneme_core::Reference::Local { kind, .. }
            | mneme_core::Reference::Pinned { kind, .. } => kind,
            _ => mneme_core::RecordKind::Assertion,
        };
        return Some(mneme_core::Reference::local(split_id, kind).to_value());
    }
    match value {
        mneme_core::Value::Set(items) => {
            let mut changed = false;
            let mut rebuilt = std::collections::BTreeSet::new();
            for item in items {
                if let Some(updated) = retarget_value_references(item, split_same_id, path) {
                    changed = true;
                    rebuilt.insert(updated);
                } else {
                    rebuilt.insert(item.clone());
                }
            }
            changed.then_some(mneme_core::Value::Set(rebuilt))
        }
        mneme_core::Value::Sequence(items) => {
            let mut changed = false;
            let mut rebuilt = Vec::with_capacity(items.len());
            for item in items {
                if let Some(updated) = retarget_value_references(item, split_same_id, path) {
                    changed = true;
                    rebuilt.push(updated);
                } else {
                    rebuilt.push(item.clone());
                }
            }
            changed.then_some(mneme_core::Value::Sequence(rebuilt))
        }
        mneme_core::Value::Dictionary(entries) => {
            let mut changed = false;
            let mut rebuilt = std::collections::BTreeMap::new();
            for (key, item) in entries {
                if let Some(updated) = retarget_value_references(item, split_same_id, path) {
                    changed = true;
                    rebuilt.insert(key.clone(), updated);
                } else {
                    rebuilt.insert(key.clone(), item.clone());
                }
            }
            changed.then_some(mneme_core::Value::Dictionary(rebuilt))
        }
        _ => None,
    }
}

fn normalize_branch_draft_for_parent(
    record: &mneme_core::RecordEnvelope,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
) -> crate::error::Result<crate::requests::RecordDraft> {
    let expected_predecessor = parent_by_id.get(&record.record_id).map(|p| p.revision_id);
    let mut payload = record.payload.clone();
    payload.set_envelope_extra_parents(std::collections::BTreeSet::new());
    let needs_fresh_revision = record.predecessor != expected_predecessor
        || !record.payload.envelope_extra_parents().is_empty();
    let revision_id = if needs_fresh_revision {
        mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?)
    } else {
        record.revision_id
    };
    Ok(crate::requests::RecordDraft {
        schema_version: record.schema_version,
        kind: record.kind,
        record_id: record.record_id,
        revision_id,
        predecessor: expected_predecessor,
        scope: record.scope.clone(),
        payload,
    })
}

fn validate_rebased_delta(
    root: &std::path::Path,
    branch: &crate::branch::BranchMetadata,
    parent_snapshot: &super::Snapshot,
    delta: &CollapsedDelta,
    local_blobs: &[StoredBranchBlob],
    now: mneme_core::Timestamp,
) -> crate::error::Result<()> {
    if delta.latest.is_empty() {
        return Ok(());
    }
    let parent_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    > = parent_snapshot
        .records
        .iter()
        .map(|record| (record.record_id, record))
        .collect();
    let recorded = mneme_core::RecordedTime::new(now, parent_snapshot.sequence.saturating_add(1));
    let mut envelopes = Vec::with_capacity(delta.latest.len());
    for record in delta.latest.values() {
        let draft = normalize_branch_draft_for_parent(record, &parent_by_id)?;
        envelopes.push(draft.into_envelope(recorded));
    }
    let values: Vec<mneme_core::Value> = envelopes
        .iter()
        .map(mneme_core::RecordEnvelope::to_value)
        .collect();
    let validated = mneme_core::validate_batch(
        &values,
        &mneme_core::SchemaRegistry::production(),
        Some(&parent_snapshot.index),
    )
    .map_err(crate::error::Failure::Validation)?;
    super::validation::validate_record_scopes(
        &branch.scope,
        &parent_snapshot.records,
        &validated.records,
    )?;
    let prior_bindings = collect_prior_bindings(&parent_snapshot.records)?;
    super::validation::validate_bindings(
        &prior_bindings,
        &parent_snapshot.records,
        &validated.records,
    )?;
    let mut bound_in_scope = collect_bound_source_digests(&parent_snapshot.records, &branch.scope);
    for blob in local_blobs {
        let _verified =
            read_verified_branch_blob(root, branch.branch_id, blob.digest, blob.byte_length)?;
        bound_in_scope.insert(blob.digest);
    }
    super::validation::validate_sources(&[], &[], &bound_in_scope, &validated.records)?;
    Ok(())
}

fn collect_prior_bindings(
    records: &[mneme_core::RecordEnvelope],
) -> crate::error::Result<Vec<(String, mneme_core::RecordId)>> {
    let mut bindings = Vec::new();
    for record in records {
        if let Some(binding) = super::validation::source_binding(record)? {
            bindings.push(binding);
        }
    }
    Ok(bindings)
}

fn collect_bound_source_digests(
    records: &[mneme_core::RecordEnvelope],
    scope: &mneme_core::ScopeId,
) -> std::collections::BTreeSet<mneme_core::ContentDigest> {
    records
        .iter()
        .filter(|record| record.scope == *scope)
        .filter_map(super::validation::retained_source_digest)
        .collect()
}

fn branch_blob_directory(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
) -> std::path::PathBuf {
    root.join(crate::payload::BRANCH_DIRECTORY)
        .join(branch_id.to_hex())
}

fn branch_blob_path(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
    digest: mneme_core::ContentDigest,
) -> std::path::PathBuf {
    branch_blob_directory(root, branch_id).join(digest.to_hex())
}

fn remove_branch_directory(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
) -> crate::error::Result<()> {
    let dir = branch_blob_directory(root, branch_id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|error| crate::error::Failure::io(&dir, error))?;
    }
    Ok(())
}

fn stage_branch_source_blobs(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
    sources: &[crate::requests::SourceBlobDraft],
    new_records: &[mneme_core::RecordEnvelope],
) -> crate::error::Result<Vec<StoredBranchBlob>> {
    if sources.is_empty() {
        return Ok(Vec::new());
    }
    let dir = branch_blob_directory(root, branch_id);
    crate::payload::create_directory_chain_flushed(&dir)?;
    let referenced: std::collections::BTreeSet<mneme_core::ContentDigest> = new_records
        .iter()
        .filter_map(super::validation::retained_source_digest)
        .collect();
    let mut staged = Vec::with_capacity(sources.len());
    for source in sources {
        let bytes = read_source_draft_bytes(source)?;
        let mut target_digests = Vec::new();
        let default_digest = source.digest();
        if referenced.contains(&default_digest) {
            target_digests.push(default_digest);
        }
        if source.file.is_none() {
            let sha_digest = mneme_core::ContentDigest::of_source_bytes_with(
                &bytes,
                mneme_core::HashAlgorithm::Sha256,
            );
            if sha_digest != default_digest && referenced.contains(&sha_digest) {
                target_digests.push(sha_digest);
            }
        }
        for digest in target_digests {
            let path = branch_blob_path(root, branch_id, digest);
            if !path.exists() {
                crate::payload::write_flushed(&path, &bytes)?;
            }
            staged.push(StoredBranchBlob {
                digest,
                media_type: source.media_type.clone(),
                byte_length: source.byte_length(),
            });
        }
    }
    Ok(staged)
}

fn read_source_draft_bytes(
    source: &crate::requests::SourceBlobDraft,
) -> crate::error::Result<Vec<u8>> {
    match &source.file {
        Some(file) => {
            let bytes = std::fs::read(&file.path)
                .map_err(|error| crate::error::Failure::io(&file.path, error))?;
            let actual =
                mneme_core::ContentDigest::of_source_bytes_with(&bytes, file.digest.algorithm());
            if actual != file.digest || bytes.len() as u64 != file.size_bytes {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "source file {} changed concurrently before branch staging",
                    file.path.display()
                )));
            }
            Ok(bytes)
        }
        None => Ok(source.bytes.clone()),
    }
}

fn read_verified_branch_blob(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
    digest: mneme_core::ContentDigest,
    expected_length: u64,
) -> crate::error::Result<Vec<u8>> {
    let path = branch_blob_path(root, branch_id, digest);
    let bytes = std::fs::read(&path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            crate::error::Failure::MissingBlob {
                digest: digest.to_hex(),
            }
        } else {
            crate::error::Failure::io(&path, error)
        }
    })?;
    if bytes.len() as u64 != expected_length {
        return Err(crate::error::Failure::CorruptBlob {
            digest: digest.to_hex(),
            reason: format!(
                "branch source blob length {} disagrees with recorded length {expected_length}",
                bytes.len()
            ),
        });
    }
    let computed = mneme_core::ContentDigest::of_source_bytes_with(&bytes, digest.algorithm());
    if computed != digest {
        return Err(crate::error::Failure::CorruptBlob {
            digest: digest.to_hex(),
            reason: "branch source blob bytes do not match recorded digest".to_owned(),
        });
    }
    Ok(bytes)
}

fn lookup_branch_source_blob(
    connection: &rusqlite::Connection,
    branch_id: crate::branch::BranchId,
    digest: mneme_core::ContentDigest,
) -> crate::error::Result<Option<StoredBranchBlob>> {
    let row = connection
        .query_row(
            "SELECT algorithm, media_type, byte_length FROM branch_source_blobs
             WHERE branch_id = ?1 AND digest = ?2",
            rusqlite::params![
                branch_id.as_bytes().as_slice(),
                digest.as_bytes().as_slice(),
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some((algorithm, media_type, byte_length)) => {
            let parsed_algo = mneme_core::HashAlgorithm::parse(&algorithm).ok_or_else(|| {
                crate::error::Failure::UnsupportedLayout(format!(
                    "unknown branch blob algorithm {algorithm}"
                ))
            })?;
            let stored_digest = mneme_core::ContentDigest::from_parts(
                parsed_algo,
                mneme_core::EncodingProfile::RawBytesV1,
                mneme_core::ValueBoundary::SourceBytes,
                *digest.as_bytes(),
            )
            .map_err(|reason| crate::error::Failure::UnsupportedLayout(reason.to_owned()))?;
            Ok(Some(StoredBranchBlob {
                digest: stored_digest,
                media_type: mneme_core::Symbol::from(media_type),
                byte_length: super::db_u64(byte_length, "branch source blob length")?,
            }))
        }
        None => Ok(None),
    }
}

fn load_branch_source_blobs(
    connection: &rusqlite::Connection,
    branch_id: crate::branch::BranchId,
) -> crate::error::Result<Vec<StoredBranchBlob>> {
    let mut statement = connection.prepare(
        "SELECT digest, algorithm, media_type, byte_length FROM branch_source_blobs
         WHERE branch_id = ?1 ORDER BY digest",
    )?;
    let rows = statement
        .query_map(rusqlite::params![branch_id.as_bytes().as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut blobs = Vec::with_capacity(rows.len());
    for (digest_bytes, algorithm, media_type, byte_length) in rows {
        let raw = super::digest_32(&digest_bytes)?;
        let parsed_algo = mneme_core::HashAlgorithm::parse(&algorithm).ok_or_else(|| {
            crate::error::Failure::UnsupportedLayout(format!(
                "unknown branch blob algorithm {algorithm}"
            ))
        })?;
        let digest = mneme_core::ContentDigest::from_parts(
            parsed_algo,
            mneme_core::EncodingProfile::RawBytesV1,
            mneme_core::ValueBoundary::SourceBytes,
            raw,
        )
        .map_err(|reason| crate::error::Failure::UnsupportedLayout(reason.to_owned()))?;
        blobs.push(StoredBranchBlob {
            digest,
            media_type: mneme_core::Symbol::from(media_type),
            byte_length: super::db_u64(byte_length, "branch source blob length")?,
        });
    }
    Ok(blobs)
}

fn collect_merge_source_blobs(
    root: &std::path::Path,
    branch_id: crate::branch::BranchId,
    drafts: &[crate::requests::RecordDraft],
    local_blobs: &[StoredBranchBlob],
    barriers: &LiveBarriers,
) -> crate::error::Result<Vec<crate::requests::SourceBlobDraft>> {
    if local_blobs.is_empty() {
        return Ok(Vec::new());
    }
    let mut referenced = std::collections::BTreeSet::new();
    for draft in drafts {
        if let Some((digest, _, _)) = super::validation::retained_source_draft(draft)? {
            referenced.insert(digest);
        }
    }
    let mut result = Vec::new();
    let mut seen_bytes = std::collections::BTreeSet::new();
    for blob in local_blobs {
        if !referenced.contains(&blob.digest) {
            continue;
        }
        ensure_digest_not_erased(barriers, blob.digest)?;
        let bytes = read_verified_branch_blob(root, branch_id, blob.digest, blob.byte_length)?;
        let default_digest = mneme_core::ContentDigest::of_source_bytes(&bytes);
        ensure_digest_not_erased(barriers, default_digest)?;
        let sha_digest = mneme_core::ContentDigest::of_source_bytes_with(
            &bytes,
            mneme_core::HashAlgorithm::Sha256,
        );
        ensure_digest_not_erased(barriers, sha_digest)?;
        if !seen_bytes.insert(default_digest) {
            continue;
        }
        result.push(crate::requests::SourceBlobDraft::inline(
            bytes,
            blob.media_type.clone(),
        ));
    }
    Ok(result)
}

const MAX_ACTOR_BYTES: usize = 128;
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;
const FINGERPRINT_KEY_PREFIX_HEX: usize = 16;
const RECORD_ID_BYTES: usize = 16;

/// Transparently migrate legacy `branches` tables from workspace-global
/// `UNIQUE(name)` to per-scope `UNIQUE(scope, name)`, preserving every row and
/// verifying foreign-key integrity.
pub(super) fn migrate_branch_schema(
    connection: &mut rusqlite::Connection,
) -> crate::error::Result<()> {
    if !super::table_exists(connection, "branches")? {
        return Ok(());
    }
    if !branches_has_global_name_unique(connection)? {
        return Ok(());
    }
    connection.pragma_update(None, "foreign_keys", "OFF")?;
    let migration = (|| -> crate::error::Result<()> {
        let transaction =
            connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if !branches_has_global_name_unique(&transaction)? {
            transaction.commit()?;
            return Ok(());
        }
        transaction.execute_batch(
            "CREATE TABLE branches_v2 (
                 branch_id BLOB PRIMARY KEY,
                 name TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 base_revision BLOB NOT NULL,
                 base_sequence INTEGER NOT NULL,
                 base_eligibility_generation INTEGER NOT NULL,
                 head_sequence INTEGER NOT NULL,
                 created_at_ns INTEGER NOT NULL,
                 updated_at_ns INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 UNIQUE (scope, name)
             );
             INSERT INTO branches_v2 (
                 branch_id, name, scope, base_revision, base_sequence,
                 base_eligibility_generation, head_sequence, created_at_ns,
                 updated_at_ns, state
             )
             SELECT
                 branch_id, name, scope, base_revision, base_sequence,
                 base_eligibility_generation, head_sequence, created_at_ns,
                 updated_at_ns, state
             FROM branches;
             DROP TABLE branches;
             ALTER TABLE branches_v2 RENAME TO branches;",
        )?;
        let fk_violation: Option<String> = transaction
            .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
            .optional()?;
        if let Some(table) = fk_violation {
            return Err(crate::error::Failure::UnsupportedLayout(format!(
                "branch schema migration failed foreign key check on table {table}"
            )));
        }
        transaction.commit()?;
        Ok(())
    })();
    let restore_fk = connection.pragma_update(None, "foreign_keys", "ON");
    migration?;
    restore_fk?;
    Ok(())
}

fn branches_has_global_name_unique(
    connection: &rusqlite::Connection,
) -> crate::error::Result<bool> {
    let mut list_stmt = connection.prepare("PRAGMA index_list('branches')")?;
    let unique_indexes: Vec<String> = list_stmt
        .query_map([], |row| {
            let index_name: String = row.get(1)?;
            let is_unique: i64 = row.get(2)?;
            Ok((index_name, is_unique))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .filter_map(|(name, is_unique)| (is_unique != 0).then_some(name))
        .collect();
    for index_name in unique_indexes {
        let escaped = index_name.replace('\'', "''");
        let pragma = format!("PRAGMA index_info('{escaped}')");
        let mut info_stmt = connection.prepare(&pragma)?;
        let cols: Vec<Option<String>> = info_stmt
            .query_map([], |row| row.get::<_, Option<String>>(2))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if cols.len() == 1 && cols[0].as_deref() == Some("name") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_merge_actor_and_key(
    actor: &str,
    idempotency_key: Option<&str>,
) -> crate::error::Result<()> {
    if actor.trim().is_empty()
        || actor.len() > MAX_ACTOR_BYTES
        || actor.chars().any(char::is_control)
    {
        return Err(crate::error::Failure::InvalidCommand(
            "actor must be non-empty, at most 128 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    if let Some(key) = idempotency_key
        && (key.trim().is_empty()
            || key.len() > MAX_IDEMPOTENCY_KEY_BYTES
            || key.chars().any(char::is_control))
    {
        return Err(crate::error::Failure::InvalidCommand(
            "idempotency key must be non-empty, at most 256 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

fn merge_resolutions_fingerprint(
    branch_id: crate::branch::BranchId,
    head_sequence: u64,
    resolutions: &std::collections::BTreeMap<String, crate::branch::ConflictChoice>,
) -> mneme_core::ContentDigest {
    let entries: Vec<mneme_core::Value> = resolutions
        .iter()
        .map(|(conflict_id, choice)| {
            mneme_core::Value::record_named(
                "conflict-resolution",
                vec![
                    mneme_core::Value::string(conflict_id.clone()),
                    mneme_core::Value::symbol(choice.as_str()),
                ],
            )
        })
        .collect();
    let value = mneme_core::Value::record_named(
        "branch-merge-resolutions-request",
        vec![
            mneme_core::Value::string(branch_id.to_hex()),
            mneme_core::Value::string(head_sequence.to_string()),
            mneme_core::Value::sequence(entries),
        ],
    );
    mneme_core::ContentDigest::of_payload(&value)
}

fn default_resolution_idempotency_key(
    branch_id: crate::branch::BranchId,
    head_sequence: u64,
    resolutions: &std::collections::BTreeMap<String, crate::branch::ConflictChoice>,
    fingerprint: mneme_core::ContentDigest,
) -> String {
    if resolutions.is_empty() {
        format!("branch-merge:{}:{head_sequence}", branch_id.to_hex())
    } else {
        let hex = fingerprint.to_hex();
        let prefix = hex
            .get(..FINGERPRINT_KEY_PREFIX_HEX)
            .unwrap_or(hex.as_str());
        format!(
            "branch-merge-resolved:{}:{head_sequence}:{prefix}",
            branch_id.to_hex()
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParentResolutionAction {
    PromoteBranch,
    Retract,
    MarkDisputed,
}

impl ParentResolutionAction {
    const fn as_str(self) -> &'static str {
        match self {
            ParentResolutionAction::PromoteBranch => "take-branch (same-id)",
            ParentResolutionAction::Retract => "take-branch (retract parent)",
            ParentResolutionAction::MarkDisputed => "mark-disputed",
        }
    }
}

type DisputedPeer = (
    mneme_core::RecordId,
    mneme_core::RevisionId,
    String,
    mneme_core::RecordId,
);

struct ResolvedPlan {
    keep_parent_branch_ids: std::collections::BTreeSet<mneme_core::RecordId>,
    disputed_by_branch: std::collections::BTreeMap<mneme_core::RecordId, Vec<DisputedPeer>>,
    same_id_disputed: std::collections::BTreeSet<mneme_core::RecordId>,
    parent_retractions: std::collections::BTreeMap<
        mneme_core::RecordId,
        std::collections::BTreeSet<mneme_core::RecordId>,
    >,
    has_mark_disputed: bool,
}

fn build_resolution_plan(
    report: &crate::branch::ConflictReport,
    resolutions: &std::collections::BTreeMap<String, crate::branch::ConflictChoice>,
) -> crate::error::Result<ResolvedPlan> {
    let conflict_by_id: std::collections::BTreeMap<String, &crate::branch::BranchConflict> = report
        .conflicts
        .iter()
        .map(|conflict| (conflict.conflict_id(), conflict))
        .collect();
    for key in resolutions.keys() {
        let Some(&conflict) = conflict_by_id.get(key) else {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "resolution references unknown conflict id {key:?}"
            )));
        };
        if !conflict.is_semantic() {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "resolution cannot target non-semantic conflict {key:?}"
            )));
        }
    }
    let mut plan = ResolvedPlan {
        keep_parent_branch_ids: std::collections::BTreeSet::new(),
        disputed_by_branch: std::collections::BTreeMap::new(),
        same_id_disputed: std::collections::BTreeSet::new(),
        parent_retractions: std::collections::BTreeMap::new(),
        has_mark_disputed: false,
    };
    let mut branch_choices: std::collections::BTreeMap<
        mneme_core::RecordId,
        crate::branch::ConflictChoice,
    > = std::collections::BTreeMap::new();
    let mut parent_actions: std::collections::BTreeMap<
        mneme_core::RecordId,
        ParentResolutionAction,
    > = std::collections::BTreeMap::new();
    for conflict in &report.conflicts {
        let id = conflict.conflict_id();
        let Some(&choice) = resolutions.get(&id) else {
            continue;
        };
        match conflict {
            crate::branch::BranchConflict::ConcurrentRecordEdit { record_id, .. } => {
                if choice == crate::branch::ConflictChoice::MarkDisputed {
                    return Err(crate::error::Failure::InvalidCommand(format!(
                        "mark-disputed is only valid for competing assertions, not concurrent record edit {id:?}"
                    )));
                }
                record_branch_choice(&mut branch_choices, *record_id, choice)?;
                match choice {
                    crate::branch::ConflictChoice::KeepParent => {
                        plan.keep_parent_branch_ids.insert(*record_id);
                    }
                    crate::branch::ConflictChoice::TakeBranch => {
                        record_parent_action(
                            &mut parent_actions,
                            *record_id,
                            ParentResolutionAction::PromoteBranch,
                        )?;
                    }
                    crate::branch::ConflictChoice::MarkDisputed => {}
                }
            }
            crate::branch::BranchConflict::CompetingAssertion {
                subject,
                predicate,
                parent_record_id,
                parent_revision_id,
                branch_record_id,
                ..
            } => {
                record_branch_choice(&mut branch_choices, *branch_record_id, choice)?;
                match choice {
                    crate::branch::ConflictChoice::KeepParent => {
                        plan.keep_parent_branch_ids.insert(*branch_record_id);
                    }
                    crate::branch::ConflictChoice::TakeBranch => {
                        if parent_record_id == branch_record_id {
                            record_parent_action(
                                &mut parent_actions,
                                *parent_record_id,
                                ParentResolutionAction::PromoteBranch,
                            )?;
                        } else {
                            record_parent_action(
                                &mut parent_actions,
                                *parent_record_id,
                                ParentResolutionAction::Retract,
                            )?;
                            plan.parent_retractions
                                .entry(*parent_record_id)
                                .or_default()
                                .insert(*branch_record_id);
                        }
                    }
                    crate::branch::ConflictChoice::MarkDisputed => {
                        record_parent_action(
                            &mut parent_actions,
                            *parent_record_id,
                            ParentResolutionAction::MarkDisputed,
                        )?;
                        plan.has_mark_disputed = true;
                        plan.disputed_by_branch
                            .entry(*branch_record_id)
                            .or_default()
                            .push((
                                *parent_record_id,
                                *parent_revision_id,
                                predicate.clone(),
                                *subject,
                            ));
                        if parent_record_id == branch_record_id {
                            plan.same_id_disputed.insert(*branch_record_id);
                        }
                    }
                }
            }
            crate::branch::BranchConflict::StaleBase { .. }
            | crate::branch::BranchConflict::BarrierAdvanced { .. }
            | crate::branch::BranchConflict::SuppressedRecord { .. }
            | crate::branch::BranchConflict::InvalidatedReference { .. } => {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "resolution cannot target non-semantic conflict {id:?}"
                )));
            }
        }
    }
    Ok(plan)
}

fn record_branch_choice(
    branch_choices: &mut std::collections::BTreeMap<
        mneme_core::RecordId,
        crate::branch::ConflictChoice,
    >,
    record_id: mneme_core::RecordId,
    choice: crate::branch::ConflictChoice,
) -> crate::error::Result<()> {
    if let Some(&previous) = branch_choices.get(&record_id)
        && previous != choice
    {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "contradictory resolutions ({} vs {}) for branch record {}",
            previous.as_str(),
            choice.as_str(),
            record_id.to_hex()
        )));
    }
    branch_choices.insert(record_id, choice);
    Ok(())
}

fn record_parent_action(
    parent_actions: &mut std::collections::BTreeMap<mneme_core::RecordId, ParentResolutionAction>,
    record_id: mneme_core::RecordId,
    action: ParentResolutionAction,
) -> crate::error::Result<()> {
    if let Some(&previous) = parent_actions.get(&record_id)
        && previous != action
    {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "contradictory parent actions ({} vs {}) for parent record {}",
            previous.as_str(),
            action.as_str(),
            record_id.to_hex()
        )));
    }
    parent_actions.insert(record_id, action);
    Ok(())
}

struct ResolvedMergePlanInput<'a> {
    branch: &'a crate::branch::BranchMetadata,
    parent_snapshot: &'a super::Snapshot,
    delta: &'a CollapsedDelta,
    actor: &'a str,
    plan: &'a ResolvedPlan,
}

fn build_resolved_merge_drafts(
    input: &ResolvedMergePlanInput<'_>,
) -> crate::error::Result<(
    Vec<crate::requests::RecordDraft>,
    Vec<crate::branch::DisputedMergePair>,
)> {
    let parent_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    > = input
        .parent_snapshot
        .records
        .iter()
        .map(|record| (record.record_id, record))
        .collect();
    let omitted = compute_omitted_branch_ids(
        input.delta,
        &parent_by_id,
        &input.plan.keep_parent_branch_ids,
    )?;
    let mut split_same_id: std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId> =
        std::collections::BTreeMap::new();
    for &record_id in &input.plan.same_id_disputed {
        let fresh_id = mneme_core::RecordId::from_bytes(crate::payload::random_bytes()?);
        split_same_id.insert(record_id, fresh_id);
    }
    let mut drafts_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        crate::requests::RecordDraft,
    > = std::collections::BTreeMap::new();
    let mut parent_disputes: std::collections::BTreeMap<mneme_core::RecordId, Vec<DisputedPeer>> =
        std::collections::BTreeMap::new();
    for record in input.delta.latest.values() {
        if omitted.contains(&record.record_id) {
            continue;
        }
        if let Some(peers) = input.plan.disputed_by_branch.get(&record.record_id) {
            let final_branch_id = split_same_id
                .get(&record.record_id)
                .copied()
                .unwrap_or(record.record_id);
            let predecessor = if split_same_id.contains_key(&record.record_id) {
                None
            } else {
                parent_by_id.get(&final_branch_id).map(|p| p.revision_id)
            };
            let new_branch_rev =
                mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
            let mut draft = crate::requests::RecordDraft {
                schema_version: record.schema_version,
                kind: record.kind,
                record_id: final_branch_id,
                revision_id: new_branch_rev,
                predecessor,
                scope: record.scope.clone(),
                payload: record.payload.clone(),
            };
            retarget_payload_references(&mut draft.payload, &split_same_id);
            for (parent_rec_id, parent_rev_id, predicate, subject) in peers {
                draft = crate::branch::build_disputed_assertion_draft(
                    crate::branch::DisputedDraftInput {
                        source: &draft.clone().into_envelope(record.recorded),
                        origin_record_id: record.record_id,
                        origin_revision_id: record.revision_id,
                        record_id: final_branch_id,
                        revision_id: new_branch_rev,
                        predecessor,
                        competing_record_id: *parent_rec_id,
                        competing_revision_id: *parent_rev_id,
                        branch_id: input.branch.branch_id,
                        branch_name: &input.branch.name,
                        side: "branch",
                    },
                );
                parent_disputes.entry(*parent_rec_id).or_default().push((
                    final_branch_id,
                    new_branch_rev,
                    predicate.clone(),
                    *subject,
                ));
            }
            if split_same_id.contains_key(&record.record_id) {
                draft.payload.insert(
                    mneme_core::Symbol::from("branch-origin-record"),
                    record.record_id.to_value(),
                );
            }
            drafts_by_id.insert(final_branch_id, draft);
        } else {
            let mut draft = normalize_branch_draft_for_parent(record, &parent_by_id)?;
            retarget_split_references(&mut draft, &split_same_id)?;
            drafts_by_id.insert(draft.record_id, draft);
        }
    }
    let mut disputed_pairs = Vec::new();
    for (parent_rec_id, branch_peers) in parent_disputes {
        let Some(&parent_record) = parent_by_id.get(&parent_rec_id) else {
            continue;
        };
        if parent_record.scope != input.branch.scope {
            return Err(crate::error::Failure::ScopeMismatch {
                record_scope: parent_record.scope.to_string(),
                command_scope: input.branch.scope.to_string(),
            });
        }
        let new_parent_rev = mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
        let mut draft = crate::requests::RecordDraft {
            schema_version: parent_record.schema_version,
            kind: parent_record.kind,
            record_id: parent_record.record_id,
            revision_id: new_parent_rev,
            predecessor: Some(parent_record.revision_id),
            scope: parent_record.scope.clone(),
            payload: parent_record.payload.clone(),
        };
        for (branch_rec_id, branch_rev_id, predicate, subject) in branch_peers {
            draft =
                crate::branch::build_disputed_assertion_draft(crate::branch::DisputedDraftInput {
                    source: &draft.clone().into_envelope(parent_record.recorded),
                    origin_record_id: parent_record.record_id,
                    origin_revision_id: parent_record.revision_id,
                    record_id: parent_record.record_id,
                    revision_id: new_parent_rev,
                    predecessor: Some(parent_record.revision_id),
                    competing_record_id: branch_rec_id,
                    competing_revision_id: branch_rev_id,
                    branch_id: input.branch.branch_id,
                    branch_name: &input.branch.name,
                    side: "parent",
                });
            disputed_pairs.push(crate::branch::DisputedMergePair {
                subject,
                predicate,
                parent_record_id: parent_record.record_id,
                parent_revision_id: new_parent_rev,
                branch_record_id: branch_rec_id,
                branch_revision_id: branch_rev_id,
            });
        }
        if drafts_by_id.contains_key(&parent_record.record_id) {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch modifies parent assertion {} while a distinct branch assertion disputes it",
                parent_record.record_id.to_hex()
            )));
        }
        drafts_by_id.insert(parent_record.record_id, draft);
    }
    for (&parent_rec_id, replacing_ids) in &input.plan.parent_retractions {
        let Some(&parent_record) = parent_by_id.get(&parent_rec_id) else {
            continue;
        };
        if parent_record.scope != input.branch.scope {
            return Err(crate::error::Failure::ScopeMismatch {
                record_scope: parent_record.scope.to_string(),
                command_scope: input.branch.scope.to_string(),
            });
        }
        if drafts_by_id.contains_key(&parent_record.record_id) {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "branch modifies parent assertion {} while a distinct branch assertion retracts it",
                parent_record.record_id.to_hex()
            )));
        }
        let decision_id = mneme_core::RecordId::from_bytes(crate::payload::random_bytes()?);
        let decision_revision_id =
            mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
        let retracted_revision_id =
            mneme_core::RevisionId::from_bytes(crate::payload::random_bytes()?);
        let replacing_branch_ids: Vec<mneme_core::RecordId> =
            replacing_ids.iter().copied().collect();
        let (decision_draft, retracted_draft) =
            crate::branch::build_parent_retraction_drafts(crate::branch::ParentRetractionInput {
                parent: parent_record,
                decision_id,
                decision_revision_id,
                retracted_revision_id,
                actor: input.actor,
                input_revision: input.parent_snapshot.revision,
                branch_name: &input.branch.name,
                replacing_branch_ids: &replacing_branch_ids,
            });
        drafts_by_id.insert(decision_draft.record_id, decision_draft);
        drafts_by_id.insert(retracted_draft.record_id, retracted_draft);
    }
    Ok((drafts_by_id.into_values().collect(), disputed_pairs))
}

fn retarget_payload_references(
    payload: &mut mneme_core::Payload,
    split_same_id: &std::collections::BTreeMap<mneme_core::RecordId, mneme_core::RecordId>,
) {
    if split_same_id.is_empty() {
        return;
    }
    let path = mneme_core::Path::root();
    let updates: Vec<(mneme_core::Symbol, mneme_core::Value)> = payload
        .as_map()
        .iter()
        .filter_map(|(key, value)| {
            retarget_value_references(value, split_same_id, &path)
                .map(|updated| (key.clone(), updated))
        })
        .collect();
    for (key, value) in updates {
        payload.insert(key, value);
    }
}

fn compute_omitted_branch_ids(
    delta: &CollapsedDelta,
    parent_by_id: &std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope>,
    initial_omitted: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> crate::error::Result<std::collections::BTreeSet<mneme_core::RecordId>> {
    let mut omitted = initial_omitted.clone();
    if omitted.is_empty() {
        return Ok(omitted);
    }
    let mut omitted_branch_revs: std::collections::BTreeSet<(
        mneme_core::RecordId,
        mneme_core::RevisionId,
    )> = delta
        .all_revisions
        .iter()
        .filter(|rev| omitted.contains(&rev.record_id))
        .map(|rev| (rev.record_id, rev.revision_id))
        .collect();
    loop {
        let mut added = false;
        for record in delta.latest.values() {
            if omitted.contains(&record.record_id) || parent_by_id.contains_key(&record.record_id) {
                continue;
            }
            let refs = crate::branch::extract_record_references(record);
            let references_missing_omitted = refs.iter().any(|reference| {
                reference.target != record.record_id
                    && omitted.contains(&reference.target)
                    && !parent_by_id.contains_key(&reference.target)
            });
            let pins_omitted_branch_rev = refs.iter().any(|reference| {
                reference.target != record.record_id
                    && reference
                        .pinned_revision
                        .is_some_and(|rev| omitted_branch_revs.contains(&(reference.target, rev)))
            });
            let is_orphaned_branch_evidence = record.kind == mneme_core::RecordKind::Evidence
                && refs.iter().any(|reference| {
                    reference.field == "assertion" && omitted.contains(&reference.target)
                });
            if references_missing_omitted || pins_omitted_branch_rev || is_orphaned_branch_evidence
            {
                omitted.insert(record.record_id);
                for rev in &delta.all_revisions {
                    if rev.record_id == record.record_id {
                        omitted_branch_revs.insert((rev.record_id, rev.revision_id));
                    }
                }
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    loop {
        let mut referenced_by_omitted = std::collections::BTreeSet::new();
        let mut referenced_by_kept = std::collections::BTreeSet::new();
        for record in delta.latest.values() {
            let bucket = if omitted.contains(&record.record_id) {
                &mut referenced_by_omitted
            } else {
                &mut referenced_by_kept
            };
            for reference in crate::branch::extract_record_references(record) {
                if reference.target != record.record_id {
                    bucket.insert(reference.target);
                }
            }
        }
        let mut added = false;
        for record in delta.latest.values() {
            if omitted.contains(&record.record_id) || parent_by_id.contains_key(&record.record_id) {
                continue;
            }
            let is_support_kind = matches!(
                record.kind,
                mneme_core::RecordKind::Evidence | mneme_core::RecordKind::SourceRevision
            );
            if is_support_kind
                && referenced_by_omitted.contains(&record.record_id)
                && !referenced_by_kept.contains(&record.record_id)
            {
                omitted.insert(record.record_id);
                for rev in &delta.all_revisions {
                    if rev.record_id == record.record_id {
                        omitted_branch_revs.insert((rev.record_id, rev.revision_id));
                    }
                }
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    for record in delta.latest.values() {
        if omitted.contains(&record.record_id) || !parent_by_id.contains_key(&record.record_id) {
            continue;
        }
        for reference in crate::branch::extract_record_references(record) {
            if reference.target == record.record_id {
                continue;
            }
            let targets_omitted_branch_only = omitted.contains(&reference.target)
                && !parent_by_id.contains_key(&reference.target);
            let pins_omitted_rev = reference
                .pinned_revision
                .is_some_and(|rev| omitted_branch_revs.contains(&(reference.target, rev)));
            if targets_omitted_branch_only || pins_omitted_rev {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "branch edit to parent record {} references omitted branch record {}",
                    record.record_id.to_hex(),
                    reference.target.to_hex()
                )));
            }
        }
    }
    Ok(omitted)
}

fn extract_disputed_pairs_from_record(
    record: &mneme_core::RecordEnvelope,
    branch_hex: &str,
    out: &mut Vec<crate::branch::DisputedMergePair>,
) {
    let Some(facts) = crate::branch::assertion_facts(record) else {
        return;
    };
    let Some(mneme_core::Value::Set(entries)) = record.payload.get("disputed-with") else {
        return;
    };
    let path = mneme_core::Path::root();
    for entry in entries {
        let Some(rec) = entry.as_record() else {
            continue;
        };
        if rec.label().as_symbol().map(mneme_core::Symbol::as_str) != Some("branch-dispute") {
            continue;
        }
        let [branch_val, _name, side_val, comp_rec_val, comp_rev_val, ..] = rec.fields() else {
            continue;
        };
        if branch_val.as_string() != Some(branch_hex) {
            continue;
        }
        if side_val.as_symbol().map(mneme_core::Symbol::as_str) != Some("parent") {
            continue;
        }
        let Ok(branch_record_id) = mneme_core::RecordId::from_value(comp_rec_val, &path) else {
            continue;
        };
        let Ok(branch_revision_id) = mneme_core::RevisionId::from_value(comp_rev_val, &path) else {
            continue;
        };
        out.push(crate::branch::DisputedMergePair {
            subject: facts.subject,
            predicate: facts.predicate.clone(),
            parent_record_id: record.record_id,
            parent_revision_id: record.revision_id,
            branch_record_id,
            branch_revision_id,
        });
    }
}

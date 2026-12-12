//! One commit's transaction: validation, blob staging, manifest identity, and
//! the ledger rows and publication intents the commit writes atomically.

use rusqlite::OptionalExtension;

#[derive(Clone, Copy)]
enum ValidationMode<'a> {
    Strict,
    MerkleDag,
    VerifiedBase(&'a super::Snapshot),
}

/// The base one commit derives its new revision from.
///
/// When the head's v2 maps are current the commit validates against a partial
/// base and copies only the changed map paths; otherwise it loads the head's
/// snapshot once (the bound one, for a verified base) and builds the maps.
struct PlanBase<'a> {
    head: Option<super::planning::HeadMaps>,
    prior: Option<std::borrow::Cow<'a, super::Snapshot>>,
}

/// An ordinary commit's verified base, borrowed from the originating handle.
/// Only the store can issue one. The shared snapshot cannot be mutated while
/// this handle can use it for validation.
pub struct BoundBase<'a> {
    workspace: &'a mut super::Workspace,
    scope: &'a mneme_core::ScopeId,
    snapshot: std::sync::Arc<super::Snapshot>,
}

impl BoundBase<'_> {
    /// Read the workspace while assembling the command.
    pub fn workspace(&self) -> &super::Workspace {
        self.workspace
    }

    /// Share the verified base with the adapter preparing this command.
    pub fn snapshot(&self) -> std::sync::Arc<super::Snapshot> {
        std::sync::Arc::clone(&self.snapshot)
    }

    /// Commit once using this base; normal validation and publication still run.
    pub fn commit(
        self,
        command: crate::requests::CommitCommand,
        fingerprint: mneme_core::ContentDigest,
    ) -> crate::error::Result<super::CommitOutcome> {
        if command.base != self.snapshot.revision {
            return Err(crate::error::Failure::InvalidCommand(
                "command does not name its verified base revision".to_owned(),
            ));
        }
        if &command.scope != self.scope {
            return Err(crate::error::Failure::InvalidCommand(
                "command does not name its verified base scope".to_owned(),
            ));
        }
        if command.retention.is_some() {
            return Err(crate::error::Failure::InvalidCommand(
                "retention commands cannot reuse a verified base".to_owned(),
            ));
        }
        self.workspace.commit_command(
            command,
            Some(fingerprint),
            ValidationMode::VerifiedBase(&self.snapshot),
        )
    }
}

/// Guards checked atomically inside the single `IMMEDIATE` SQLite transaction
/// that commits a branch merge and transitions the branch to `merged`.
pub(super) struct BranchMergeCommitGuard {
    pub(super) branch_id: crate::branch::BranchId,
    pub(super) expected_head_sequence: u64,
    pub(super) expected_generation: u64,
    pub(super) expected_custody: super::reads::CustodyState,
    pub(super) now_ns: i64,
}

/// Whether a locked branch-merge commit wrote a new parent revision or replayed
/// an identical stored idempotency entry.
pub(super) enum BranchMergeCommitResult {
    Created(super::CommitOutcome),
    Replayed(super::CommitOutcome),
}

struct SourceStageContext<'a> {
    scope: &'a mneme_core::ScopeId,
    new_records: &'a [mneme_core::RecordEnvelope],
    is_encrypted: bool,
    policy: crate::payload::StoragePolicy,
}

impl super::Workspace {
    /// Read and hold a base for one ordinary commit, at the current eligibility
    /// generation. The command must use the same scope and base revision; the
    /// coordinator rechecks the head and generation before admitting a write.
    pub fn bound_commit_base<'a>(
        &'a mut self,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &'a mneme_core::ScopeId,
    ) -> crate::error::Result<BoundBase<'a>> {
        let snapshot = std::sync::Arc::new(self.snapshot_at(revision, None)?);
        Ok(BoundBase {
            workspace: self,
            scope,
            snapshot,
        })
    }

    /// Commit one command through the serialized coordinator.
    ///
    /// The command carries no adapter fingerprint, so its idempotency key
    /// replays only the identical request digest. Adapters that rebuild a
    /// command from current state use [`Workspace::commit_bound`] instead.
    pub fn commit(
        &mut self,
        command: crate::requests::CommitCommand,
    ) -> crate::error::Result<super::CommitOutcome> {
        self.commit_command(command, None, ValidationMode::Strict)
    }

    /// Commit one Merkle-CRDT DAG batch without rewriting causal `parents`.
    ///
    /// Admits concurrent revisions whose parents exist in the workspace's
    /// retained DAG history (or earlier in the same batch), maintaining the
    /// exact maximal frontier in `record_membership`.
    pub fn commit_merkle_dag(
        &mut self,
        command: crate::requests::CommitCommand,
    ) -> crate::error::Result<super::CommitOutcome> {
        self.commit_command(command, None, ValidationMode::MerkleDag)
    }

    /// Commit one command whose idempotency key is bound to `fingerprint`.
    ///
    /// The fingerprint is the adapter's request identity, computed over every
    /// input that changes the outcome. A retry that rebuilt the same request on
    /// a newer base replays the recorded outcome instead of conflicting.
    pub fn commit_bound(
        &mut self,
        command: crate::requests::CommitCommand,
        fingerprint: mneme_core::ContentDigest,
    ) -> crate::error::Result<super::CommitOutcome> {
        self.commit_command(command, Some(fingerprint), ValidationMode::Strict)
    }

    /// Commit a branch merge while the caller holds `shared_commit_lock`,
    /// writing the parent revision and transitioning the branch to `merged`
    /// atomically inside one SQLite `IMMEDIATE` transaction.
    pub(super) fn commit_branch_merge_locked(
        &mut self,
        command: crate::requests::CommitCommand,
        fingerprint: Option<mneme_core::ContentDigest>,
        merge_guard: &BranchMergeCommitGuard,
    ) -> crate::error::Result<BranchMergeCommitResult> {
        self.require_restore_suppression()?;
        super::validation::validate_command(&command)?;
        self.validate_retention_command(&command)?;
        let request_digest = command.request_digest();
        let prepared = self.prepare_commit(
            &command,
            request_digest,
            fingerprint,
            ValidationMode::Strict,
        )?;
        let written =
            self.write_prepared_commit_with_branch(&command, &prepared, Some(merge_guard))?;
        if let Some(marker) = &prepared.in_flight_marker {
            super::publishing::remove_in_flight_marker(marker);
        }
        match written {
            super::CommitWrite::Existing(outcome) => Ok(BranchMergeCommitResult::Replayed(outcome)),
            super::CommitWrite::New(intent_ids) => {
                self.remember_committed_records(&prepared);
                let outcome = self.finish_new_commit(&command, &prepared, intent_ids)?;
                Ok(BranchMergeCommitResult::Created(outcome))
            }
        }
    }

    fn commit_command(
        &mut self,
        command: crate::requests::CommitCommand,
        fingerprint: Option<mneme_core::ContentDigest>,
        mode: ValidationMode<'_>,
    ) -> crate::error::Result<super::CommitOutcome> {
        self.require_restore_suppression()?;
        super::validation::validate_command(&command)?;
        self.validate_retention_command(&command)?;
        let request_digest = command.request_digest();
        // Optimisation only: the same kernel decision runs again inside the
        // transaction, where the stored row is authoritative.
        if let Some(stored) = self.lookup_command(&command)? {
            match Self::decide_stored(&stored, &request_digest, &fingerprint)? {
                mneme_kernel::admission::CommitDecision::Replay => {
                    return self.outcome_for_stored(&stored);
                }
                mneme_kernel::admission::CommitDecision::IdempotencyConflict => {
                    return Err(crate::error::Failure::IdempotencyConflict {
                        key: command.idempotency_key,
                    });
                }
                _ => {}
            }
        }

        // Ordinary commits share the staging lock; retention barriers take it
        // exclusively so no old-generation participant write can overlap the
        // generation advance. Publication runs after the guard is dropped.
        let (prepared, written) = if command.retention.is_some() {
            let _guard = self.exclusive_sweep_lock()?;
            let prepared = self.prepare_commit(&command, request_digest, fingerprint, mode)?;
            let written = self.write_prepared_commit(&command, &prepared)?;
            if let Some(marker) = &prepared.in_flight_marker {
                super::publishing::remove_in_flight_marker(marker);
            }
            (prepared, written)
        } else {
            let _guard = self.shared_commit_lock()?;
            let prepared = self.prepare_commit(&command, request_digest, fingerprint, mode)?;
            let written = self.write_prepared_commit(&command, &prepared)?;
            if let Some(marker) = &prepared.in_flight_marker {
                super::publishing::remove_in_flight_marker(marker);
            }
            (prepared, written)
        };
        match written {
            super::CommitWrite::Existing(outcome) => Ok(outcome),
            super::CommitWrite::New(intent_ids) => {
                self.remember_committed_records(&prepared);
                self.finish_new_commit(&command, &prepared, intent_ids)
            }
        }
    }

    /// Remember the record envelopes this commit wrote, so the next load on the
    /// same handle decodes only the records whose payloads it has never seen.
    ///
    /// Each entry carries the blob file identity that was captured immediately
    /// after the bytes were staged and verified, so a later hit is only served
    /// while that file is still in place. A retention commit advances the erasure
    /// generation first, so nothing decoded under the old generation survives it.
    fn remember_committed_records(&self, prepared: &super::PreparedCommit) {
        if !self.realign_facts(prepared.next_generation) {
            return;
        }
        let facts = self.facts();
        for record in &prepared.new_records {
            let digest = record.full_digest();
            let Some((_, length, _, _)) = prepared.staged.get(digest.as_bytes()) else {
                continue;
            };
            let Ok(encoded_bytes) = usize::try_from(*length) else {
                continue;
            };
            let Some(file) = prepared.record_files.get(digest.as_bytes()).copied() else {
                continue;
            };
            let payload_digest = record.payload_digest();
            facts.store_envelope(digest, record.clone(), payload_digest, encoded_bytes, file);
        }
    }

    /// Decide what a stored command row means for the request being committed.
    fn decide_stored(
        stored: &super::StoredCommand,
        request_digest: &mneme_core::ContentDigest,
        fingerprint: &Option<mneme_core::ContentDigest>,
    ) -> crate::error::Result<mneme_kernel::admission::CommitDecision> {
        let facts = mneme_kernel::admission::CommitFacts {
            stored: Some(stored.kernel()?),
            command: request_digest.to_kernel(),
            fingerprint: fingerprint
                .as_ref()
                .map(mneme_core::ContentDigest::to_kernel),
            base_is_current: true,
            generation_is_pinned: true,
        };
        Ok(mneme_kernel::admission::decide_commit(&facts))
    }

    /// Publish the new revision's intents and report them.
    ///
    /// The revision is already committed, so a failure to record or read back a
    /// publication result must not be reported as a failed commit: the intent
    /// stays pending in the ledger and is reported as such.
    fn finish_new_commit(
        &self,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
        intent_ids: Vec<String>,
    ) -> crate::error::Result<super::CommitOutcome> {
        #[cfg(feature = "trace-spec")]
        emit_written_trace(command, prepared);
        #[cfg(feature = "trace-spec")]
        let fault_check = crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::AfterCommit,
        )
        .inspect_err(|_| {
            crate::trace::emit(crate::trace::Event::CommitFault {
                point: "AfterCommit".to_owned(),
            });
        });
        #[cfg(not(feature = "trace-spec"))]
        let fault_check = crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::AfterCommit,
        );
        fault_check?;
        let mut publications = Vec::with_capacity(intent_ids.len());
        for (index, intent_id) in intent_ids.into_iter().enumerate() {
            let path = command
                .publications
                .get(index)
                .map(|publication| publication.path.clone())
                .unwrap_or_default();
            match self.publish_intent(&intent_id) {
                Ok(outcome) => publications.push(outcome),
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(error) => {
                    publications.push(self.recorded_publication_failure(&intent_id, &path, &error))
                }
            }
        }
        Ok(super::CommitOutcome {
            revision: prepared.revision_id,
            sequence: prepared.next_sequence,
            manifest_digest: prepared.manifest_digest,
            eligibility_generation: prepared.next_generation,
            publications,
        })
    }

    /// Record a publication failure and describe the intent as it now stands.
    ///
    /// When the bookkeeping write itself fails, the ledger still says `pending`
    /// and recovery can resume it, so that is what the caller is told.
    fn recorded_publication_failure(
        &self,
        intent_id: &str,
        path: &str,
        error: &crate::error::Failure,
    ) -> super::PublicationOutcome {
        let recorded = self
            .mark_intent_failed(intent_id, error)
            .and_then(|()| self.publication_outcome(intent_id));
        match recorded {
            Ok(Some(outcome)) => outcome,
            _ => super::PublicationOutcome {
                intent_id: intent_id.to_owned(),
                path: path.to_owned(),
                state: super::PublicationState::Pending,
                observed: None,
                detail: Some("publication state could not be recorded".to_owned()),
            },
        }
    }

    fn validate_retention_command(
        &self,
        command: &crate::requests::CommitCommand,
    ) -> crate::error::Result<()> {
        if let Some(retention) = &command.retention {
            retention
                .validate()
                .map_err(crate::error::Failure::InvalidCommand)?;
            for suppression in &retention.suppressions {
                mneme_core::RecordKind::parse(&suppression.target_kind).ok_or_else(|| {
                    crate::error::Failure::InvalidCommand(format!(
                        "unknown retention target kind {}",
                        suppression.target_kind
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn prepare_commit(
        &self,
        command: &crate::requests::CommitCommand,
        request_digest: mneme_core::ContentDigest,
        fingerprint: Option<mneme_core::ContentDigest>,
        mode: ValidationMode<'_>,
    ) -> crate::error::Result<super::PreparedCommit> {
        let base = self.current_revision()?;
        if command.base != base {
            return Err(crate::error::Failure::StaleBase {
                base: command.base,
                current: base,
            });
        }
        let next_sequence = self.current_sequence()?.saturating_add(1);
        let generation = self.eligibility_generation()?;
        let next_generation = if command.retention.is_some() {
            generation.saturating_add(1)
        } else {
            generation
        };
        if let Some(retention) = &command.retention
            && retention
                .suppressions
                .iter()
                .any(|suppression| suppression.generation != next_generation)
        {
            return Err(crate::error::Failure::InvalidCommand(
                "retention suppressions must target the new eligibility generation".to_owned(),
            ));
        }
        let recorded = mneme_core::RecordedTime::new(self.clock.now(), next_sequence);
        let hlc = self.tick_hlc()?;
        self.ensure_not_suppressed(command)?;
        let plan_base = self.plan_base(base, mode, generation)?;
        let validation = self.validation_base(command, &plan_base, generation)?;
        let new_records = self.validate_commit_records(command, recorded, &validation, mode)?;
        drop(validation);
        let in_flight_marker = if !new_records.is_empty()
            || !command.source_blobs.is_empty()
            || !command.import_candidates.is_empty()
            || !command.publications.is_empty()
        {
            Some(super::publishing::create_in_flight_marker(&self.root)?)
        } else {
            None
        };
        let (staged, record_files) = self.stage_commit_blobs(command, &new_records)?;
        crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::AfterBlobStaging,
        )?;
        let (plan, revision_id, manifest_digest) =
            self.plan_commit(command, base, &plan_base, &new_records)?;
        let blob_lengths = self.verify_commit_blobs(&plan, &staged)?;
        crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::BeforeCommitTransaction,
        )?;
        Ok(super::PreparedCommit {
            request_digest,
            fingerprint,
            base,
            next_sequence,
            generation,
            next_generation,
            recorded,
            hlc,
            new_records,
            staged,
            record_files,
            blob_lengths,
            revision_id,
            plan,
            manifest_digest,
            in_flight_marker,
        })
    }

    /// The base a commit derives from: the head's current maps when it has
    /// them, otherwise its snapshot (the bound one, for a verified base).
    fn plan_base<'a>(
        &self,
        base: mneme_core::WorkspaceRevisionId,
        mode: ValidationMode<'a>,
        generation: u64,
    ) -> crate::error::Result<PlanBase<'a>> {
        if let ValidationMode::VerifiedBase(snapshot) = mode
            && snapshot.eligibility_generation != generation
        {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: snapshot.eligibility_generation,
                current: generation,
            });
        }
        if let Some(head) = self.incremental_head(base)? {
            return Ok(PlanBase {
                head: Some(head),
                prior: None,
            });
        }
        let prior = if let ValidationMode::VerifiedBase(snapshot) = mode {
            std::borrow::Cow::Borrowed(snapshot)
        } else {
            std::borrow::Cow::Owned(self.prior_snapshot_for_commit()?)
        };
        Ok(PlanBase {
            head: None,
            prior: Some(prior),
        })
    }

    /// What the batch validates against: the partial base of an incremental
    /// commit, or the full base snapshot.
    fn validation_base<'p>(
        &self,
        command: &crate::requests::CommitCommand,
        plan_base: &'p PlanBase<'_>,
        generation: u64,
    ) -> crate::error::Result<super::planning::ValidationBase<'p>> {
        if let Some(head) = &plan_base.head {
            return self.incremental_base(command, head, generation);
        }
        super::planning::ValidationBase::of_snapshot(full_prior(plan_base)?, &command.scope)
    }

    /// The new revision's identity and everything its commit writes beyond
    /// its own record and blob rows.
    fn plan_commit(
        &self,
        command: &crate::requests::CommitCommand,
        base: mneme_core::WorkspaceRevisionId,
        plan_base: &PlanBase<'_>,
        new_records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<(
        super::planning::CommitPlan,
        mneme_core::WorkspaceRevisionId,
        mneme_core::ContentDigest,
    )> {
        let plan = if let Some(head) = &plan_base.head {
            self.plan_incremental(command, head, new_records)?
        } else {
            let state = self.full_state(full_prior(plan_base)?, new_records)?;
            self.plan_full(command, state)?
        };
        let revision_id =
            mneme_core::WorkspaceRevisionId::from_bytes(crate::payload::random_bytes()?);
        let manifest_digest = crate::catalog::ManifestV2 {
            revision: revision_id,
            parents: std::collections::BTreeSet::from([base]),
            roots: plan.roots,
        }
        .digest();
        Ok((plan, revision_id, manifest_digest))
    }

    /// The current snapshot as a commit needs it.
    ///
    /// A commit validates its batch against this snapshot and derives the new
    /// manifest from it, so the payloads must be decoded and bound to the
    /// ledger identity. They are not re-hashed: this load checks each inherited
    /// blob for presence at its recorded length, the commit hashes every blob it
    /// stages, and the commit transaction re-checks presence once more before the
    /// rows that require them are written.
    ///
    /// A full snapshot of the current revision that a read already verified is
    /// reused instead: it was hashed (not only sized) and every payload it served
    /// still has its verified file identity, so the commit performs no full
    /// build of its prior revision.
    fn prior_snapshot_for_commit(&self) -> crate::error::Result<super::Snapshot> {
        if let Some(snapshot) = self.reusable_current_snapshot()? {
            return Ok(snapshot);
        }
        let revision = self.current_revision()?;
        let row = super::revision_row_by_id(&*self.ledger()?, revision)?.ok_or_else(|| {
            crate::error::Failure::Integrity {
                revision,
                reason: "current revision is not present in the ledger".to_owned(),
            }
        })?;
        let generation = self.eligibility_generation()?;
        self.build_snapshot(&row, generation, super::PayloadCheck::Presence)
    }

    fn validate_commit_records(
        &self,
        command: &crate::requests::CommitCommand,
        recorded: mneme_core::RecordedTime,
        prior: &super::planning::ValidationBase<'_>,
        mode: ValidationMode<'_>,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let envelopes: Vec<mneme_core::RecordEnvelope> = command
            .records
            .clone()
            .into_iter()
            .map(|draft| draft.into_envelope(recorded))
            .collect();
        let new_records = if matches!(mode, ValidationMode::MerkleDag) {
            validate_merkle_dag_batch(&envelopes, &prior.index)?
        } else {
            let values: Vec<mneme_core::Value> = envelopes
                .iter()
                .map(mneme_core::RecordEnvelope::to_value)
                .collect();
            let validated = mneme_core::validate_batch(
                &values,
                &mneme_core::SchemaRegistry::production(),
                Some(&prior.index),
            )
            .map_err(crate::error::Failure::Validation)?;
            validated.records
        };
        self.ensure_revisions_unused(&new_records)?;
        super::validation::validate_record_scopes(&command.scope, &prior.records, &new_records)?;
        super::validation::validate_bindings(&prior.bindings, &prior.records, &new_records)?;
        super::validation::validate_sources(
            &command.source_blobs,
            &command.import_candidates,
            &prior.bound_in_scope,
            &new_records,
        )?;
        super::validation::validate_publication_paths(
            &command.publications,
            &command.import_candidates,
        )?;
        Ok(new_records)
    }

    fn stage_commit_blobs(
        &self,
        command: &crate::requests::CommitCommand,
        new_records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<(
        super::BlobIndex,
        std::collections::BTreeMap<[u8; 32], super::FileIdentity>,
    )> {
        let mut staged = std::collections::BTreeMap::new();
        let mut record_files = std::collections::BTreeMap::new();
        self.stage_record_blobs(new_records, &mut staged, &mut record_files)?;
        self.stage_source_blobs(
            &command.scope,
            &command.source_blobs,
            new_records,
            &mut staged,
        )?;
        self.stage_import_candidate_blobs(
            &command.scope,
            &command.import_candidates,
            new_records,
            &mut staged,
        )?;
        self.stage_publication_blobs(
            &command.scope,
            &command.publications,
            &command.source_blobs,
            new_records,
            &mut staged,
        )?;
        Ok((staged, record_files))
    }

    fn stage_record_blobs(
        &self,
        records: &[mneme_core::RecordEnvelope],
        staged: &mut super::BlobIndex,
        record_files: &mut std::collections::BTreeMap<[u8; 32], super::FileIdentity>,
    ) -> crate::error::Result<()> {
        for record in records {
            let value = record.to_value();
            let bytes = mneme_core::binary::encode(&value);
            let digest = mneme_core::ContentDigest::of_full_record(&value);
            let staged_blob = if self.prepare_scope_encryption(&record.scope)? {
                let (blob, _slot) = crate::payload::stage_encrypted(
                    &self.root,
                    digest,
                    &bytes,
                    crate::payload::EncryptedStageTarget {
                        scope: &record.scope,
                        record_id: Some(record.record_id),
                        revision_id: Some(record.revision_id),
                        media_type: "application/preserves",
                    },
                )?;
                blob
            } else {
                crate::payload::stage(&self.root, digest, &bytes)?
            };
            // The identity the bytes were just verified from, so a later cache
            // hit can prove the blob file was not replaced behind it.
            if let Some(file) = super::blob_file_identity(&self.root, digest)
                && file.byte_length == staged_blob.byte_length
            {
                record_files.insert(*digest.as_bytes(), file);
            }
            staged.insert(
                *digest.as_bytes(),
                (
                    digest,
                    staged_blob.byte_length,
                    mneme_core::EncodingProfile::CanonicalBinaryV1,
                    mneme_core::ValueBoundary::FullRecord,
                ),
            );
        }
        Ok(())
    }

    fn stage_source_blobs(
        &self,
        scope: &mneme_core::ScopeId,
        sources: &[crate::requests::SourceBlobDraft],
        new_records: &[mneme_core::RecordEnvelope],
        staged: &mut super::BlobIndex,
    ) -> crate::error::Result<()> {
        let policy = self.storage_policy();
        let is_encrypted = self.prepare_scope_encryption(scope)?;
        let referenced: std::collections::BTreeSet<mneme_core::ContentDigest> = new_records
            .iter()
            .filter_map(super::validation::retained_source_digest)
            .collect();
        debug_assert!(self.root.is_absolute());
        debug_assert!(
            sources
                .iter()
                .all(|source| !source.media_type.as_str().is_empty())
        );
        let stage_ctx = SourceStageContext {
            scope,
            new_records,
            is_encrypted,
            policy,
        };
        for source in sources {
            if let Some(file) = &source.file {
                let staged_blob = self.stage_file_source(&stage_ctx, source, file)?;
                insert_staged_source(staged, staged_blob);
                continue;
            }
            let target_digests = matching_inline_source_digests(&source.bytes, &referenced);
            for digest in target_digests {
                let staged_blob = self.stage_inline_source(&stage_ctx, digest, source)?;
                insert_staged_source(staged, staged_blob);
            }
        }
        Ok(())
    }

    fn stage_file_source(
        &self,
        ctx: &SourceStageContext<'_>,
        source: &crate::requests::SourceBlobDraft,
        file: &crate::requests::SourceFile,
    ) -> crate::error::Result<crate::payload::StagedBlob> {
        let digest = source.digest();
        let staged_blob = if ctx.is_encrypted {
            let file_bytes = std::fs::read(&file.path)
                .map_err(|error| crate::error::Failure::io(&file.path, error))?;
            let owner = source_owner_for_digest(ctx.new_records, digest);
            let (blob, _slot) = crate::payload::stage_encrypted_with_policy(
                &self.root,
                digest,
                &file_bytes,
                crate::payload::EncryptedStageTarget {
                    scope: ctx.scope,
                    record_id: owner.map(|(record_id, _)| record_id),
                    revision_id: owner.map(|(_, revision_id)| revision_id),
                    media_type: source.media_type.as_str(),
                },
                ctx.policy,
            )?;
            blob
        } else {
            crate::payload::stage_file_with_policy(
                &self.root,
                digest,
                crate::payload::StreamedStageInput {
                    source: &file.path,
                    expected_bytes: file.size_bytes,
                    policy: ctx.policy,
                    media_type: source.media_type.as_str(),
                },
            )?
        };
        debug_assert_eq!(staged_blob.digest, digest);
        debug_assert_eq!(staged_blob.byte_length, source.byte_length());
        Ok(staged_blob)
    }

    fn stage_inline_source(
        &self,
        ctx: &SourceStageContext<'_>,
        digest: mneme_core::ContentDigest,
        source: &crate::requests::SourceBlobDraft,
    ) -> crate::error::Result<crate::payload::StagedBlob> {
        let staged_blob = if ctx.is_encrypted {
            let owner = source_owner_for_digest(ctx.new_records, digest);
            let (blob, _slot) = crate::payload::stage_encrypted_with_policy(
                &self.root,
                digest,
                &source.bytes,
                crate::payload::EncryptedStageTarget {
                    scope: ctx.scope,
                    record_id: owner.map(|(record_id, _)| record_id),
                    revision_id: owner.map(|(_, revision_id)| revision_id),
                    media_type: source.media_type.as_str(),
                },
                ctx.policy,
            )?;
            blob
        } else {
            crate::payload::stage_with_policy(
                &self.root,
                digest,
                &source.bytes,
                ctx.policy,
                source.media_type.as_str(),
            )?
        };
        debug_assert_eq!(staged_blob.digest, digest);
        debug_assert_eq!(staged_blob.byte_length, source.byte_length());
        Ok(staged_blob)
    }

    fn stage_import_candidate_blobs(
        &self,
        scope: &mneme_core::ScopeId,
        candidates: &[crate::requests::ImportCandidateDraft],
        records: &[mneme_core::RecordEnvelope],
        staged: &mut super::BlobIndex,
    ) -> crate::error::Result<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        let policy = self.storage_policy();
        let is_encrypted = self.prepare_scope_encryption(scope)?;
        debug_assert!(!self.root.as_os_str().is_empty());
        let mut by_key: std::collections::BTreeMap<
            (&str, mneme_core::ContentDigest, u64),
            &mneme_core::RecordEnvelope,
        > = std::collections::BTreeMap::new();
        for record in records {
            if let Some(key) = super::validation::candidate_key(record) {
                by_key.entry(key).or_insert(record);
            }
        }
        for candidate in candidates {
            crate::payload::validate_relative_path(&candidate.path)?;
            let current = crate::payload::read_working_file(&self.root, &candidate.path)?;
            let digest = candidate.digest();
            let byte_length = u64::try_from(candidate.bytes.len())
                .map_err(|_| crate::error::Failure::ValueOutOfRange("candidate length"))?;
            let matching_record = by_key
                .get(&(candidate.path.as_str(), digest, byte_length))
                .copied();
            if current.as_deref() != Some(candidate.bytes.as_slice()) || matching_record.is_none() {
                return Err(crate::error::Failure::InvalidCandidate {
                    path: candidate.path.clone(),
                });
            }
            let media_type = matching_record
                .and_then(super::validation::retained_source_media_type)
                .map(|(_, media_type)| media_type);
            let staged_blob = if is_encrypted {
                let (blob, _slot) = crate::payload::stage_encrypted_with_policy(
                    &self.root,
                    digest,
                    &candidate.bytes,
                    crate::payload::EncryptedStageTarget {
                        scope,
                        record_id: matching_record.map(|record| record.record_id),
                        revision_id: matching_record.map(|record| record.revision_id),
                        media_type: media_type.as_ref().map_or("", mneme_core::Symbol::as_str),
                    },
                    policy,
                )?;
                blob
            } else {
                crate::payload::stage_with_policy(
                    &self.root,
                    digest,
                    &candidate.bytes,
                    policy,
                    media_type.as_ref().map_or("", mneme_core::Symbol::as_str),
                )?
            };
            insert_staged_source(staged, staged_blob);
            debug_assert!(staged.contains_key(digest.as_bytes()));
        }
        Ok(())
    }

    fn stage_publication_blobs(
        &self,
        scope: &mneme_core::ScopeId,
        publications: &[crate::requests::PublicationDraft],
        sources: &[crate::requests::SourceBlobDraft],
        records: &[mneme_core::RecordEnvelope],
        staged: &mut super::BlobIndex,
    ) -> crate::error::Result<()> {
        let policy = self.storage_policy();
        let is_encrypted = self.prepare_scope_encryption(scope)?;
        for publication in publications {
            crate::payload::validate_relative_path(&publication.path)?;
            let digest = publication.desired_digest();
            let media_type = publication_media_type(publication, digest, sources, records);
            let staged_blob = if is_encrypted {
                let owner = source_owner_for_digest(records, digest);
                let (blob, _slot) = crate::payload::stage_encrypted_with_policy(
                    &self.root,
                    digest,
                    &publication.bytes,
                    crate::payload::EncryptedStageTarget {
                        scope,
                        record_id: owner.map(|(record_id, _)| record_id),
                        revision_id: owner.map(|(_, revision_id)| revision_id),
                        media_type,
                    },
                    policy,
                )?;
                blob
            } else {
                crate::payload::stage_with_policy(
                    &self.root,
                    digest,
                    &publication.bytes,
                    policy,
                    media_type,
                )?
            };
            insert_staged_source(staged, staged_blob);
        }
        Ok(())
    }

    /// The new record set the full path derives from the base snapshot, and
    /// the full-record digest the manifest names for each of its revisions.
    fn full_state<'p>(
        &self,
        prior: &'p super::Snapshot,
        new_records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<super::planning::FullState<'p>> {
        let mut snapshot_records: std::collections::BTreeMap<
            (mneme_core::RecordId, mneme_core::RevisionId),
            mneme_core::RecordEnvelope,
        > = prior
            .records
            .iter()
            .map(|record| ((record.record_id, record.revision_id), record.clone()))
            .collect();
        let mut new_keys = std::collections::BTreeSet::new();
        let mut cited_parents = std::collections::BTreeSet::new();
        for record in new_records {
            new_keys.insert((record.record_id, record.revision_id));
            for parent in record.parents() {
                cited_parents.insert((record.record_id, parent));
            }
            snapshot_records.insert((record.record_id, record.revision_id), record.clone());
        }
        // Any revision cited as a parent by an ingested child is no longer a
        // maximal frontier head.
        for cited in &cited_parents {
            snapshot_records.remove(cited);
        }
        super::validation::validate_snapshot_bindings(&snapshot_records)?;
        let prior_blobs =
            super::manifest_blob_set(&*self.ledger()?, prior.sequence, prior.revision)?;
        let mut digest_scratch = mneme_core::hashing::FullRecordDigestScratch::new();
        let full_digests = snapshot_records
            .iter()
            .map(|(key, record)| {
                let value = record.to_value();
                let b3 = digest_scratch.digest(&value);
                let full_digest = if !new_keys.contains(key) && !prior_blobs.contains(&b3) {
                    let sha = digest_scratch.digest_with(&value, mneme_core::HashAlgorithm::Sha256);
                    if prior_blobs.contains(&sha) { sha } else { b3 }
                } else {
                    b3
                };
                (*key, full_digest)
            })
            .collect();
        Ok(super::planning::FullState {
            prior,
            snapshot_records,
            full_digests,
            prior_blobs,
        })
    }

    /// The ledger facts of every blob the prepared revision requires.
    ///
    /// One statement reads exactly the digests this revision names, staged
    /// metadata is compared against any row that already holds the digest, and
    /// the resulting lengths are reused by the commit transaction instead of one
    /// statement per blob. A staged blob was hashed when it was staged and an
    /// inherited one was hashed by the read that serves it, so their presence at
    /// the recorded length is re-established once, inside the transaction.
    fn verify_commit_blobs(
        &self,
        plan: &super::planning::CommitPlan,
        staged: &super::BlobIndex,
    ) -> crate::error::Result<super::BlobIndex> {
        let keys = plan
            .required
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect::<std::collections::BTreeSet<_>>();
        let mut blob_lengths = super::publishing::blob_lengths_for(&*self.ledger()?, &keys)?;
        for (key, (digest, length, profile, boundary)) in staged {
            if let Some(existing) = blob_lengths.get(key) {
                if existing.1 != *length || existing.2 != *profile || existing.3 != *boundary {
                    return Err(crate::error::Failure::CorruptBlob {
                        digest: digest.to_hex(),
                        reason: "blob metadata differs from an existing digest".to_owned(),
                    });
                }
            } else {
                blob_lengths.insert(*key, (*digest, *length, *profile, *boundary));
            }
        }
        super::validation::validate_snapshot_sources(&plan.source_records, &blob_lengths)?;
        // Every manifest blob is either staged by this commit or already recorded
        // in the ledger; only a ledger that names bytes no revision committed
        // reaches this failure.
        for digest in &plan.required {
            if !blob_lengths.contains_key(digest.as_bytes()) {
                return Err(crate::error::Failure::MissingBlob {
                    digest: digest.to_hex(),
                });
            }
        }
        Ok(blob_lengths)
    }

    fn write_prepared_commit(
        &mut self,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<super::CommitWrite> {
        self.write_prepared_commit_with_branch(command, prepared, None)
    }

    fn write_prepared_commit_with_branch(
        &mut self,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
        merge_guard: Option<&BranchMergeCommitGuard>,
    ) -> crate::error::Result<super::CommitWrite> {
        let policy = self.storage_policy();
        debug_assert!(!self.root.as_os_str().is_empty());
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current_now = super::meta_blob(&transaction, super::META_CURRENT_REVISION)?;
        let generation_now = super::meta_u64(&transaction, super::META_GENERATION)?;
        let stored = super::publishing::lookup_command_in(&transaction, command)?;
        let facts = mneme_kernel::admission::CommitFacts {
            stored: stored
                .as_ref()
                .map(super::StoredCommand::kernel)
                .transpose()?,
            command: prepared.request_digest.to_kernel(),
            fingerprint: prepared
                .fingerprint
                .as_ref()
                .map(mneme_core::ContentDigest::to_kernel),
            base_is_current: current_now.as_slice() == prepared.base.as_bytes(),
            generation_is_pinned: generation_now == prepared.generation,
        };
        match mneme_kernel::admission::decide_commit(&facts) {
            mneme_kernel::admission::CommitDecision::Proceed => {}
            mneme_kernel::admission::CommitDecision::Replay => {
                let stored = stored.ok_or_else(|| crate::error::Failure::Integrity {
                    revision: prepared.base,
                    reason: "idempotent replay has no stored command".to_owned(),
                })?;
                drop(transaction);
                return self
                    .outcome_for_stored(&stored)
                    .map(super::CommitWrite::Existing);
            }
            mneme_kernel::admission::CommitDecision::IdempotencyConflict => {
                return Err(crate::error::Failure::IdempotencyConflict {
                    key: command.idempotency_key.clone(),
                });
            }
            mneme_kernel::admission::CommitDecision::StaleBase => {
                return Err(crate::error::Failure::StaleBase {
                    base: prepared.base,
                    current: super::revision_from_blob(&current_now)?,
                });
            }
            mneme_kernel::admission::CommitDecision::BarrierAdvanced => {
                return Err(crate::error::Failure::BarrierAdvanced {
                    pinned: prepared.generation,
                    current: generation_now,
                });
            }
        }
        if let Some(guard) = merge_guard {
            verify_branch_merge_guard(&self.root, &transaction, guard, generation_now)?;
        }
        if self.mixed_scope_class_policy == super::MixedScopeClassPolicy::Reject
            && !prepared.new_records.is_empty()
        {
            let mut checked_scopes = std::collections::BTreeSet::new();
            checked_scopes.insert(command.scope.clone());
            for record in &prepared.new_records {
                checked_scopes.insert(record.scope.clone());
            }
            for scope in &checked_scopes {
                if let Some(conflict) = super::check_mixed_scope_class_in(&transaction, scope)? {
                    let existing = conflict
                        .existing
                        .iter()
                        .map(|(other, count)| format!("{other} ({count})"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(crate::error::Failure::InvalidCommand(format!(
                        "mixed scope class rejected for local scope '{}': requested {} while active records exist under {}",
                        conflict.local, conflict.requested, existing
                    )));
                }
            }
        }
        debug_assert_eq!(current_now.as_slice(), prepared.base.as_bytes());
        Self::ensure_commit_blobs_present(&self.root, &transaction, command, prepared, policy)?;
        let intent_ids =
            Self::insert_prepared_commit(&self.root, &transaction, command, prepared, policy)?;
        if let Some(guard) = merge_guard {
            mark_branch_merged_in(&transaction, guard, prepared)?;
        }
        transaction.commit()?;
        Ok(super::CommitWrite::New(intent_ids))
    }

    /// Re-establish every blob the prepared revision names before its rows are
    /// written.
    ///
    /// The check runs inside the immediate transaction that writes the rows, so
    /// a recovery sweep cannot delete a blob between the check and the commit.
    /// A staged blob that a concurrent sweep removed is rewritten from the
    /// command's own bytes; an inherited blob that is absent fails closed.
    fn ensure_commit_blobs_present(
        root: &std::path::Path,
        connection: &rusqlite::Connection,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
        policy: crate::payload::StoragePolicy,
    ) -> crate::error::Result<()> {
        debug_assert!(!root.as_os_str().is_empty());
        super::publishing::restore_staged_blobs(root, connection, command, prepared, policy)?;
        for digest in &prepared.plan.required {
            if prepared.staged.contains_key(digest.as_bytes()) {
                continue;
            }
            // Blob rows are immutable once written: the length read before the
            // transaction is the length the ledger records now, and the check
            // that the file still has it runs here, inside the transaction.
            let Some((_, recorded, _, _)) = prepared.blob_lengths.get(digest.as_bytes()) else {
                return Err(crate::error::Failure::MissingBlob {
                    digest: digest.to_hex(),
                });
            };
            if !crate::payload::blob_is_present(root, *digest, *recorded)? {
                return Err(crate::error::Failure::MissingBlob {
                    digest: digest.to_hex(),
                });
            }
        }
        Ok(())
    }

    fn insert_prepared_commit(
        root: &std::path::Path,
        transaction: &rusqlite::Transaction<'_>,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
        policy: crate::payload::StoragePolicy,
    ) -> crate::error::Result<Vec<String>> {
        Self::insert_revision_row(transaction, command, prepared)?;
        Self::insert_blob_rows(transaction, &prepared.staged)?;
        super::publishing::record_staged_shard_stamps(root, transaction, &prepared.staged, policy)?;
        Self::insert_record_rows(transaction, &prepared.new_records)?;
        super::searchtree::write_nodes(transaction, &prepared.plan.nodes)?;
        Self::insert_membership(transaction, prepared)?;
        Self::insert_blob_set_changes(transaction, prepared)?;
        Self::update_source_index(transaction, prepared)?;
        let intent_ids = Self::insert_publication_intents(transaction, command, prepared)?;
        Self::insert_command_row(transaction, command, prepared)?;
        if command.retention.is_some() {
            Self::insert_retention_commit(root, transaction, command, prepared)?;
            super::planning::scrub_forgotten_source_facts(transaction)?;
        }
        super::index::apply_commit(
            transaction,
            &prepared.new_records,
            &prepared.plan.membership.dropped,
            command.retention.as_ref(),
        )?;
        super::set_meta(
            transaction,
            super::META_CURRENT_REVISION,
            prepared.revision_id.as_bytes(),
        )?;
        super::set_meta(
            transaction,
            super::META_METADATA_PROJECTION_REVISION,
            prepared.revision_id.as_bytes(),
        )?;
        super::set_meta_u64(
            transaction,
            super::META_CURRENT_SEQUENCE,
            prepared.next_sequence,
        )?;
        // The maps and source facts this transaction wrote are current for the
        // new head; the next commit may edit them incrementally.
        super::set_meta_u64(
            transaction,
            super::manifestv2::META_MAP_HEAD,
            prepared.next_sequence,
        )?;
        if command.retention.is_some() {
            super::set_meta_u64(
                transaction,
                super::META_GENERATION,
                prepared.next_generation,
            )?;
        }
        Ok(intent_ids)
    }

    fn insert_revision_row(
        transaction: &rusqlite::Transaction<'_>,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        transaction.execute(
            "INSERT INTO revisions (sequence, revision_id, parent_revision_id, committed_at_ns,
                 actor, scope, command_id, request_digest, eligibility_generation, manifest,
                 manifest_digest, manifest_algorithm, hlc_physical_ns, hlc_logical,
                 manifest_profile, record_map_root, blob_map_root)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            rusqlite::params![
                super::db_i64(prepared.next_sequence, "sequence")?,
                prepared.revision_id.as_bytes().as_slice(),
                prepared.base.as_bytes().as_slice(),
                prepared.recorded.at().nanos(),
                command.actor,
                command.scope.to_string(),
                command.idempotency_key,
                prepared.request_digest.as_bytes().as_slice(),
                super::db_i64(prepared.next_generation, "generation")?,
                Vec::<u8>::new(),
                prepared.manifest_digest.as_bytes().as_slice(),
                prepared.manifest_digest.algorithm().symbol(),
                prepared.hlc.physical_ns,
                i64::from(prepared.hlc.logical),
                crate::catalog::ManifestProfile::MerkleMapV2.symbol(),
                prepared.plan.roots.record_map_root.as_slice(),
                prepared.plan.roots.blob_map_root.as_slice(),
            ],
        )?;
        let leaf_digest = super::merkle::hash_history_leaf(
            prepared.next_sequence,
            prepared.revision_id,
            prepared.manifest_digest,
            prepared.next_generation,
        );
        super::merkle::append_leaf(transaction, prepared.next_sequence, leaf_digest)?;
        Ok(())
    }

    fn insert_blob_rows(
        transaction: &rusqlite::Transaction<'_>,
        staged: &super::BlobIndex,
    ) -> crate::error::Result<()> {
        let mut lookup = transaction
            .prepare_cached("SELECT profile, boundary, byte_length FROM blobs WHERE digest = ?1")?;
        let mut insert = transaction.prepare_cached(
            "INSERT INTO blobs (digest, algorithm, profile, boundary, byte_length)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (key, (digest, length, profile, boundary)) in staged {
            let existing = lookup
                .query_row(rusqlite::params![key.as_slice()], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .optional()?;
            if let Some((existing_profile, existing_boundary, existing_length)) = existing {
                if existing_profile != profile.symbol()
                    || existing_boundary != boundary.symbol()
                    || existing_length != super::db_i64(*length, "blob length")?
                {
                    return Err(crate::error::Failure::CorruptBlob {
                        digest: digest.to_hex(),
                        reason: "stored blob metadata differs from this command".to_owned(),
                    });
                }
            } else {
                insert.execute(rusqlite::params![
                    key.as_slice(),
                    digest.algorithm().symbol(),
                    profile.symbol(),
                    boundary.symbol(),
                    super::db_i64(*length, "blob length")?,
                ])?;
            }
        }
        Ok(())
    }

    fn insert_record_rows(
        transaction: &rusqlite::Transaction<'_>,
        records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<()> {
        let mut insert = transaction.prepare_cached(
            "INSERT INTO records (record_id, revision_id, kind, schema_version, scope,
                 recorded_at_ns, recorded_order, envelope_digest, payload_digest, full_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for record in records {
            let full = record.full_digest();
            insert.execute(rusqlite::params![
                record.record_id.as_bytes().as_slice(),
                record.revision_id.as_bytes().as_slice(),
                record.kind.symbol(),
                i64::from(record.schema_version),
                record.scope.to_string(),
                record.recorded.at().nanos(),
                super::db_i64(record.recorded.revision_order(), "revision order")?,
                full.as_bytes().as_slice(),
                record.payload_digest().as_bytes().as_slice(),
                full.as_bytes().as_slice(),
            ])?;
        }
        Ok(())
    }

    /// Close the intervals of the records this commit replaces or drops and
    /// open intervals for the records it adds.
    ///
    /// The written rows are proportional to the records this commit changes,
    /// never to the size of the snapshot. Every closed interval must be open:
    /// a plan that names a revision membership does not hold fails the commit.
    fn insert_membership(
        transaction: &rusqlite::Transaction<'_>,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        let closing = super::db_i64(prepared.next_sequence.saturating_sub(1), "sequence")?;
        let membership = &prepared.plan.membership;
        let mut close_stmt = transaction.prepare_cached(
            "UPDATE record_membership SET last_sequence = ?1
             WHERE record_id = ?2 AND revision_id = ?3 AND last_sequence IS NULL",
        )?;
        for (record_id, revision_id) in &membership.closed {
            let closed = close_stmt.execute(rusqlite::params![
                closing,
                record_id.as_bytes().as_slice(),
                revision_id.as_bytes().as_slice(),
            ])?;
            if closed != 1 {
                return Err(crate::error::Failure::Integrity {
                    revision: prepared.base,
                    reason: "the manifest maps name a current revision membership does not hold"
                        .to_owned(),
                });
            }
        }
        let next_seq = super::db_i64(prepared.next_sequence, "sequence")?;
        let mut open_stmt = transaction.prepare_cached(
            "INSERT INTO record_membership
                 (record_id, revision_id, first_sequence, last_sequence)
             VALUES (?1, ?2, ?3, NULL)",
        )?;
        for (record_id, revision_id) in &membership.opened {
            open_stmt.execute(rusqlite::params![
                record_id.as_bytes().as_slice(),
                revision_id.as_bytes().as_slice(),
                next_seq,
            ])?;
        }
        Ok(())
    }

    /// Record how this revision's required-digest set differs from its parent's.
    fn insert_blob_set_changes(
        transaction: &rusqlite::Transaction<'_>,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        let sequence = super::db_i64(prepared.next_sequence, "sequence")?;
        let mut add_stmt = transaction.prepare_cached(
            "INSERT INTO revision_blob_changes (revision_sequence, digest, change)
             VALUES (?1, ?2, 'add')",
        )?;
        for digest in &prepared.plan.blobs_added {
            add_stmt.execute(rusqlite::params![sequence, digest.as_bytes().as_slice()])?;
        }
        let mut remove_stmt = transaction.prepare_cached(
            "INSERT INTO revision_blob_changes (revision_sequence, digest, change)
             VALUES (?1, ?2, 'remove')",
        )?;
        for digest in &prepared.plan.blobs_removed {
            remove_stmt.execute(rusqlite::params![sequence, digest.as_bytes().as_slice()])?;
        }
        Ok(())
    }

    /// Bring the source facts in line with the new head's current revisions.
    ///
    /// An incremental plan patches facts that were current for its base when it
    /// was prepared; when a repair dropped them since, the commit fails rather
    /// than leave the new head with only its own changes.
    fn update_source_index(
        transaction: &rusqlite::Transaction<'_>,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        let plan = &prepared.plan;
        if plan.is_source_rebuild {
            transaction.execute("DELETE FROM merkle_source_index", [])?;
        } else {
            let base_sequence = prepared.next_sequence.saturating_sub(1);
            let marker = super::meta_blob_optional(transaction, super::manifestv2::META_MAP_HEAD)?;
            if marker.as_deref() != Some(base_sequence.to_string().as_bytes()) {
                return Err(crate::error::Failure::Integrity {
                    revision: prepared.base,
                    reason: "the source facts stopped being current while the commit was prepared"
                        .to_owned(),
                });
            }
        }
        let mut remove = transaction.prepare_cached(
            "DELETE FROM merkle_source_index WHERE record_id = ?1 AND revision_id = ?2",
        )?;
        for (record_id, revision_id) in &plan.sources_removed {
            remove.execute(rusqlite::params![
                record_id.as_bytes().as_slice(),
                revision_id.as_bytes().as_slice()
            ])?;
        }
        let mut insert = transaction.prepare_cached(
            "INSERT INTO merkle_source_index
                 (record_id, revision_id, scope, path, entity, digest, algorithm)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for row in &plan.sources_added {
            let columns = row.columns();
            insert.execute(rusqlite::params![
                row.record_id.as_bytes().as_slice(),
                row.revision_id.as_bytes().as_slice(),
                columns.scope,
                columns.path,
                columns.entity,
                columns.digest,
                columns.algorithm,
            ])?;
        }
        Ok(())
    }

    fn insert_publication_intents(
        transaction: &rusqlite::Transaction<'_>,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<Vec<String>> {
        let mut intent_ids = Vec::with_capacity(command.publications.len());
        for publication in &command.publications {
            let intent_id = crate::payload::random_hex(16)?;
            transaction.execute(
                "INSERT INTO publication_intents (intent_id, revision_sequence, target_path,
                     expected_digest, expected_algorithm, desired_digest, eligibility_generation,
                     state, observed_digest, observed_algorithm, detail, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, NULL, NULL, ?8)",
                rusqlite::params![
                    intent_id,
                    super::db_i64(prepared.next_sequence, "sequence")?,
                    publication.path,
                    publication
                        .expected_previous
                        .map(|digest| digest.as_bytes().to_vec()),
                    publication
                        .expected_previous
                        .map(|digest| digest.algorithm().symbol()),
                    publication.desired_digest().as_bytes().as_slice(),
                    super::db_i64(prepared.generation, "generation")?,
                    prepared.recorded.at().nanos(),
                ],
            )?;
            intent_ids.push(intent_id);
        }
        Ok(intent_ids)
    }

    fn insert_command_row(
        transaction: &rusqlite::Transaction<'_>,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        transaction.execute(
            "INSERT INTO commands (actor, scope, idempotency_key, request_digest, fingerprint,
                 base_revision, outcome_revision, outcome_sequence, committed_at_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                command.actor,
                command.scope.to_string(),
                command.idempotency_key,
                prepared.request_digest.as_bytes().as_slice(),
                prepared
                    .fingerprint
                    .map(|fingerprint| fingerprint.as_bytes().to_vec()),
                prepared.base.as_bytes().as_slice(),
                prepared.revision_id.as_bytes().as_slice(),
                super::db_i64(prepared.next_sequence, "sequence")?,
                prepared.recorded.at().nanos(),
            ],
        )?;
        Ok(())
    }

    fn insert_retention_commit(
        root: &std::path::Path,
        transaction: &rusqlite::Transaction<'_>,
        command: &crate::requests::CommitCommand,
        prepared: &super::PreparedCommit,
    ) -> crate::error::Result<()> {
        let Some(retention) = &command.retention else {
            return Ok(());
        };
        let retained_metadata = retention.retained_metadata.join("\n");
        transaction.execute(
            "INSERT INTO retention_operations (operation_id, operation_kind, actor, scope,
                 policy_version, idempotency_key, request_digest, state, generation,
                 outcome_revision, outcome_sequence, retained_metadata, created_at_ns,
                 updated_at_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'barrier-committed', ?8, ?9, ?10, ?11,
                 ?12, ?12)",
            rusqlite::params![
                retention.operation_id,
                retention.operation_kind,
                command.actor,
                command.scope.to_string(),
                retention.policy_version,
                command.idempotency_key,
                prepared.request_digest.as_bytes().as_slice(),
                super::db_i64(prepared.next_generation, "generation")?,
                prepared.revision_id.as_bytes().as_slice(),
                super::db_i64(prepared.next_sequence, "sequence")?,
                retained_metadata,
                prepared.recorded.at().nanos(),
            ],
        )?;
        Self::insert_retention_selectors(transaction, retention)?;
        Self::insert_retention_suppressions(transaction, retention)?;
        Self::insert_retention_locations(transaction, retention, prepared.recorded)?;
        puncture_forgotten_keytree_slots(
            root,
            transaction,
            &command.scope,
            retention,
            prepared.next_generation,
        )?;
        transaction.execute(
            "UPDATE publication_intents
             SET state = 'suppressed', detail = 'retention barrier',
                 updated_at_ns = ?1
             WHERE state = 'pending' AND eligibility_generation < ?2",
            rusqlite::params![
                prepared.recorded.at().nanos(),
                super::db_i64(prepared.next_generation, "generation")?,
            ],
        )?;
        Ok(())
    }

    fn insert_retention_selectors(
        transaction: &rusqlite::Transaction<'_>,
        retention: &crate::lifecycle::RetentionCommit,
    ) -> crate::error::Result<()> {
        for selector in &retention.selectors {
            transaction.execute(
                "INSERT INTO retention_selectors (operation_id, ordinal, selector_kind,
                     target_id, target_revision, target_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    retention.operation_id,
                    i64::from(selector.ordinal),
                    selector.kind,
                    selector.target.map(|target| target.as_bytes().to_vec()),
                    selector
                        .revision
                        .map(|revision| revision.as_bytes().to_vec()),
                    selector.digest.map(|digest| digest.as_bytes().to_vec()),
                ],
            )?;
        }
        Ok(())
    }

    fn insert_retention_suppressions(
        transaction: &rusqlite::Transaction<'_>,
        retention: &crate::lifecycle::RetentionCommit,
    ) -> crate::error::Result<()> {
        for suppression in &retention.suppressions {
            transaction.execute(
                "INSERT INTO retention_suppressions (operation_id, target_id, target_revision,
                     target_kind, mode, content_digest, generation)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    suppression.operation_id,
                    suppression.target.as_bytes().as_slice(),
                    suppression
                        .revision
                        .map(|revision| revision.as_bytes().to_vec())
                        .unwrap_or_default(),
                    suppression.target_kind,
                    suppression.mode.as_str(),
                    suppression
                        .content_digest
                        .map(|digest| digest.as_bytes().to_vec()),
                    super::db_i64(suppression.generation, "generation")?,
                ],
            )?;
        }
        Ok(())
    }

    fn insert_retention_locations(
        transaction: &rusqlite::Transaction<'_>,
        retention: &crate::lifecycle::RetentionCommit,
        recorded: mneme_core::RecordedTime,
    ) -> crate::error::Result<()> {
        for location in &retention.locations {
            transaction.execute(
                "INSERT INTO retention_locations (operation_id, location_id, location_kind,
                     locator, state, attempts, verified, detail_code, updated_at_ns)
                 VALUES (?1, ?2, ?3, ?4, 'pending', 0, 0, NULL, ?5)",
                rusqlite::params![
                    retention.operation_id,
                    location.location_id,
                    location.location_kind,
                    location.locator,
                    recorded.at().nanos(),
                ],
            )?;
        }
        Ok(())
    }

    fn ensure_revisions_unused(
        &self,
        records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let db = self.ledger()?;
        let mut statement = db.prepare_cached("SELECT 1 FROM records WHERE revision_id = ?1")?;
        for record in records {
            let exists: Option<i64> = statement
                .query_row(
                    rusqlite::params![record.revision_id.as_bytes().as_slice()],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Err(crate::error::Failure::InvalidCommand(format!(
                    "revision {} is already committed",
                    record.revision_id
                )));
            }
        }
        Ok(())
    }

    /// Refuse a command that would recreate forgotten bytes.
    ///
    /// Identity suppressions apply to every scope: a forgotten record identity
    /// stays unusable. Content suppressions apply only to the scope of the
    /// retention operation that created them, so a forget in one scope neither
    /// blocks nor discloses the same bytes held by another scope. Every byte
    /// input of the command is checked, whether the bytes arrive as a source
    /// blob, a publication, an import candidate or a bare digest reference.
    fn ensure_not_suppressed(
        &self,
        command: &crate::requests::CommitCommand,
    ) -> crate::error::Result<()> {
        let forgotten = self.forgotten_suppressions()?;
        debug_assert!(!self.root.as_os_str().is_empty());
        for draft in &command.records {
            if forgotten.identities.contains(&draft.record_id)
                || forgotten
                    .revisions
                    .contains(&(draft.record_id, draft.revision_id))
            {
                return Err(crate::error::Failure::RetentionSuppressed {
                    target: draft.record_id.to_string(),
                });
            }
        }
        // Every command input contributes at most one digest reference.
        let digest_count = command
            .source_blobs
            .len()
            .saturating_add(command.publications.len())
            .saturating_add(command.import_candidates.len())
            .saturating_add(command.records.len());
        let mut digests: Vec<mneme_core::ContentDigest> = Vec::with_capacity(digest_count);
        for blob in &command.source_blobs {
            digests.push(blob.digest());
            if blob.file.is_none() {
                digests.push(mneme_core::ContentDigest::of_source_bytes_with(
                    &blob.bytes,
                    mneme_core::HashAlgorithm::Sha256,
                ));
            }
        }
        for publication in &command.publications {
            digests.push(publication.desired_digest());
            digests.push(mneme_core::ContentDigest::of_source_bytes_with(
                &publication.bytes,
                mneme_core::HashAlgorithm::Sha256,
            ));
        }
        for candidate in &command.import_candidates {
            digests.push(candidate.digest());
            digests.push(mneme_core::ContentDigest::of_source_bytes_with(
                &candidate.bytes,
                mneme_core::HashAlgorithm::Sha256,
            ));
        }
        for draft in &command.records {
            if let Some((digest, _, _)) = super::validation::retained_source_draft(draft)? {
                digests.push(digest);
            }
        }
        if digests.is_empty() {
            return Ok(());
        }
        debug_assert!(!digests.is_empty());
        let forbidden = super::sweep::forgotten_content_digests(&*self.ledger()?, &command.scope)?;
        if forbidden.is_empty() {
            return Ok(());
        }
        for digest in digests {
            if forbidden.contains(digest.as_bytes().as_slice()) {
                return Err(crate::error::Failure::RetentionSuppressed {
                    target: "forgotten-content".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn lookup_command(
        &self,
        command: &crate::requests::CommitCommand,
    ) -> crate::error::Result<Option<super::StoredCommand>> {
        super::publishing::lookup_command_in(&*self.ledger()?, command)
    }

    /// Read the outcome recorded for one request fingerprint.
    ///
    /// Returns `None` when no command is stored under the key, the recorded
    /// outcome when the stored fingerprint is this request's fingerprint, and
    /// an idempotency conflict when the key is bound to a different request or
    /// to a command that was committed without a fingerprint.
    pub fn replay_outcome(
        &self,
        actor: &str,
        scope: &mneme_core::ScopeId,
        idempotency_key: &str,
        fingerprint: &mneme_core::ContentDigest,
    ) -> crate::error::Result<Option<super::CommitOutcome>> {
        let stored = super::publishing::lookup_stored_command(
            &*self.ledger()?,
            actor,
            scope,
            idempotency_key,
        )?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let offered = fingerprint.to_kernel();
        let decision = mneme_kernel::admission::decide_replay(&Some(stored.kernel()?), &offered);
        match decision {
            mneme_kernel::admission::ReplayDecision::Fresh => Ok(None),
            mneme_kernel::admission::ReplayDecision::Replay => {
                self.outcome_for_stored(&stored).map(Some)
            }
            mneme_kernel::admission::ReplayDecision::Conflict => {
                Err(crate::error::Failure::IdempotencyConflict {
                    key: idempotency_key.to_owned(),
                })
            }
        }
    }

    fn outcome_for_stored(
        &self,
        stored: &super::StoredCommand,
    ) -> crate::error::Result<super::CommitOutcome> {
        let row = super::revision_row_by_id(&*self.ledger()?, stored.outcome_revision)?
            .ok_or_else(|| crate::error::Failure::Integrity {
                revision: stored.outcome_revision,
                reason: "idempotent outcome revision is missing".to_owned(),
            })?;
        if row.sequence != stored.outcome_sequence {
            return Err(crate::error::Failure::Integrity {
                revision: stored.outcome_revision,
                reason: "idempotent outcome sequence does not match the revision row".to_owned(),
            });
        }
        let publications = super::publishing::publication_outcomes(&*self.ledger()?, row.sequence)?;
        Ok(super::CommitOutcome {
            revision: row.revision,
            sequence: row.sequence,
            manifest_digest: row.manifest_digest,
            eligibility_generation: row.eligibility_generation,
            publications,
        })
    }
}

fn insert_staged_source(staged: &mut super::BlobIndex, staged_blob: crate::payload::StagedBlob) {
    staged.insert(
        *staged_blob.digest.as_bytes(),
        (
            staged_blob.digest,
            staged_blob.byte_length,
            mneme_core::EncodingProfile::RawBytesV1,
            mneme_core::ValueBoundary::SourceBytes,
        ),
    );
}

/// The snapshot a full-path commit derives from.
fn full_prior<'p>(plan_base: &'p PlanBase<'_>) -> crate::error::Result<&'p super::Snapshot> {
    plan_base.prior.as_deref().ok_or_else(|| {
        crate::error::Failure::InvalidCommand("a full commit has no base snapshot".to_owned())
    })
}

fn matching_inline_source_digests(
    bytes: &[u8],
    referenced: &std::collections::BTreeSet<mneme_core::ContentDigest>,
) -> Vec<mneme_core::ContentDigest> {
    let blake3 = mneme_core::ContentDigest::of_source_bytes(bytes);
    let sha256 =
        mneme_core::ContentDigest::of_source_bytes_with(bytes, mneme_core::HashAlgorithm::Sha256);
    let mut matched = Vec::with_capacity(2);
    if referenced.contains(&blake3) {
        matched.push(blake3);
    }
    if referenced.contains(&sha256) {
        matched.push(sha256);
    }
    if matched.is_empty() {
        matched.push(blake3);
    }
    matched
}

fn source_owner_for_digest(
    records: &[mneme_core::RecordEnvelope],
    digest: mneme_core::ContentDigest,
) -> Option<(mneme_core::RecordId, mneme_core::RevisionId)> {
    records.iter().find_map(|record| {
        if super::validation::retained_source_digest(record) == Some(digest) {
            Some((record.record_id, record.revision_id))
        } else {
            None
        }
    })
}

fn puncture_forgotten_keytree_slots(
    root: &std::path::Path,
    transaction: &rusqlite::Transaction<'_>,
    scope: &mneme_core::ScopeId,
    retention: &crate::lifecycle::RetentionCommit,
    generation: u64,
) -> crate::error::Result<()> {
    let Some(mut tree) = crate::keytree::PuncturableTree::open_existing(root, scope)? else {
        return Ok(());
    };
    let mut slots: std::collections::BTreeMap<u32, Option<mneme_core::ContentDigest>> =
        std::collections::BTreeMap::new();
    for suppression in &retention.suppressions {
        if suppression.mode != crate::lifecycle::SuppressionMode::Forgotten {
            continue;
        }
        for (slot, _digest_bytes) in
            tree.slots_for_record(suppression.target, suppression.revision)?
        {
            slots.entry(slot).or_insert(suppression.content_digest);
        }
        if let Some(digest) = suppression.content_digest
            && let Some(slot) = tree.slot_for_digest(digest)?
        {
            if slots.len() >= crate::portability::MAX_PORTABLE_BLOBS {
                return Err(crate::error::Failure::HistoryLimitExceeded);
            }
            slots.insert(slot, Some(digest));
        }
    }
    if slots.is_empty() {
        return Ok(());
    }
    super::custody::ensure_retention_punctures_table(transaction)?;
    for (key_slot, digest) in slots {
        let _report = tree.puncture_slot(key_slot, generation)?;
        let barrier = crate::keytree::KeyPunctureBarrier {
            scope: scope.clone(),
            key_slot,
            generation,
            digest,
            signer_key_id: None,
            signature_hex: None,
        };
        super::custody::record_puncture_barrier_in(transaction, &barrier)?;
    }
    Ok(())
}

fn validate_merkle_dag_batch(
    envelopes: &[mneme_core::RecordEnvelope],
    prior_index: &mneme_core::SnapshotIndex,
) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
    let registry = mneme_core::SchemaRegistry::production();
    let mut resolution = prior_index.clone();
    let mut batch_revisions = std::collections::BTreeSet::new();
    let mut diagnostics = Vec::with_capacity(envelopes.len());
    for (position, envelope) in envelopes.iter().enumerate() {
        let prefix = mneme_core::Path::root().index(position);
        let value = envelope.to_value();
        if let Err(mut diag) = mneme_core::binary::check_profile(&value) {
            diag.path = prefix;
            diagnostics.push(diag);
            continue;
        }
        if !batch_revisions.insert((envelope.record_id, envelope.revision_id)) {
            diagnostics.push(mneme_core::Diagnostic::new(
                mneme_core::Stage::Envelope,
                mneme_core::ErrorCode::DuplicateRevisionId,
                prefix.field("revision-id"),
                "duplicate revision in Merkle-CRDT batch",
            ));
            continue;
        }
        resolution.add_frontier_revision(
            envelope.record_id,
            envelope.kind,
            envelope.revision_id,
            &envelope.parents(),
        );
    }
    if !diagnostics.is_empty() {
        return Err(crate::error::Failure::Validation(diagnostics));
    }
    let mut seen_in_batch = std::collections::BTreeSet::new();
    let context = mneme_core::RecordContext {
        registry: &registry,
        resolution: Some(&resolution),
        prior: None,
    };
    for (position, envelope) in envelopes.iter().enumerate() {
        let prefix = mneme_core::Path::root().index(position);
        let record_diags = mneme_core::validate_record(envelope, &context, &prefix);
        diagnostics.reserve(record_diags.len());
        diagnostics.extend(record_diags);
        if let Some(entry) = prior_index.get(&envelope.record_id)
            && entry.kind != envelope.kind
        {
            diagnostics.push(mneme_core::Diagnostic::new(
                mneme_core::Stage::Envelope,
                mneme_core::ErrorCode::InvalidPredecessor,
                prefix.field("kind"),
                "record kind cannot change between revisions",
            ));
        }
        for parent in envelope.parents() {
            let is_known = prior_index.knows_revision(&envelope.record_id, &parent)
                || seen_in_batch.contains(&(envelope.record_id, parent));
            if !is_known {
                diagnostics.push(mneme_core::Diagnostic::new(
                    mneme_core::Stage::Envelope,
                    mneme_core::ErrorCode::InvalidPredecessor,
                    prefix.field("predecessor"),
                    "Merkle-CRDT revision names an unknown causal parent",
                ));
            }
        }
        seen_in_batch.insert((envelope.record_id, envelope.revision_id));
    }
    if !diagnostics.is_empty() {
        return Err(crate::error::Failure::Validation(diagnostics));
    }
    Ok(envelopes.to_vec())
}

fn publication_media_type<'a>(
    publication: &'a crate::requests::PublicationDraft,
    digest: mneme_core::ContentDigest,
    sources: &'a [crate::requests::SourceBlobDraft],
    records: &[mneme_core::RecordEnvelope],
) -> &'a str {
    if let Some(source) = sources.iter().find(|source| source.digest() == digest) {
        return source.media_type.as_str();
    }
    for record in records {
        if let Some((record_digest, media_type)) =
            super::validation::retained_source_media_type(record)
            && record_digest == digest
            && crate::payload::is_compressible_media_type(media_type.as_str())
        {
            return "text/plain";
        }
    }
    infer_publication_media_type(&publication.path)
}

const TEXT_PUBLICATION_EXTENSIONS: &[&str] =
    &["adoc", "txt", "md", "markdown", "rs", "toml", "yaml", "yml"];

pub(super) fn infer_publication_media_type(path: &str) -> &'static str {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return "";
    };
    if TEXT_PUBLICATION_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
    {
        "text/plain"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("xml") {
        "application/xml"
    } else if ext.eq_ignore_ascii_case("pr") || ext.eq_ignore_ascii_case("preserves") {
        "application/preserves"
    } else {
        ""
    }
}

fn verify_branch_merge_guard(
    root: &std::path::Path,
    transaction: &rusqlite::Transaction<'_>,
    guard: &BranchMergeCommitGuard,
    generation_now: u64,
) -> crate::error::Result<()> {
    let custody_now = super::reads::custody_state_in(transaction, root)?;
    if generation_now != guard.expected_generation || custody_now != guard.expected_custody {
        return Err(crate::error::Failure::BarrierAdvanced {
            pinned: guard.expected_generation,
            current: generation_now,
        });
    }
    let row: Option<(String, i64)> = transaction
        .query_row(
            "SELECT state, head_sequence FROM branches WHERE branch_id = ?1",
            rusqlite::params![guard.branch_id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((state, head_sequence)) = row else {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "branch {} does not exist",
            guard.branch_id
        )));
    };
    if state != crate::branch::BranchState::Open.as_str() {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "branch {} is already {state}",
            guard.branch_id
        )));
    }
    let actual_head = super::db_u64(head_sequence, "branch head sequence")?;
    if actual_head != guard.expected_head_sequence {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "branch {} head sequence moved concurrently from {} to {actual_head}",
            guard.branch_id, guard.expected_head_sequence
        )));
    }
    Ok(())
}

fn mark_branch_merged_in(
    transaction: &rusqlite::Transaction<'_>,
    guard: &BranchMergeCommitGuard,
    prepared: &super::PreparedCommit,
) -> crate::error::Result<()> {
    let updated = transaction.execute(
        "UPDATE branches
         SET state = ?1, base_revision = ?2, base_sequence = ?3,
             base_eligibility_generation = ?4, updated_at_ns = ?5
         WHERE branch_id = ?6 AND state = 'open' AND head_sequence = ?7",
        rusqlite::params![
            crate::branch::BranchState::Merged.as_str(),
            prepared.revision_id.as_bytes().as_slice(),
            super::db_i64(prepared.next_sequence, "merged sequence")?,
            super::db_i64(prepared.next_generation, "merged generation")?,
            guard.now_ns,
            guard.branch_id.as_bytes().as_slice(),
            super::db_i64(
                guard.expected_head_sequence,
                "expected branch head sequence"
            )?,
        ],
    )?;
    if updated != 1 {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "branch {} could not transition from open to merged atomically",
            guard.branch_id
        )));
    }
    Ok(())
}

#[cfg(feature = "trace-spec")]
fn emit_written_trace(command: &crate::requests::CommitCommand, prepared: &super::PreparedCommit) {
    let is_retention = command.retention.is_some();
    let blob = if is_retention {
        String::new()
    } else {
        prepared
            .new_records
            .first()
            .map(|record| record.full_digest().to_hex())
            .unwrap_or_default()
    };
    crate::trace::emit(crate::trace::Event::CommitWritten(
        crate::trace::CommitWrittenData {
            sequence: prepared.next_sequence,
            generation: prepared.next_generation,
            pinned_generation: prepared.generation,
            blob,
            is_retention,
        },
    ));
}

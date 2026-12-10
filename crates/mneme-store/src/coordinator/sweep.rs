//! Retention and purge: operation, selector, suppression and cleanup-location
//! reads, plus the blob, working-file and participant-file purge sweeps.

use rusqlite::OptionalExtension;

impl super::Workspace {
    /// Read one retention operation by identity.
    pub fn retention_operation(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<Option<crate::lifecycle::RetentionOperation>> {
        let row = self
            .ledger()?
            .query_row(
                "SELECT operation_id, operation_kind, actor, scope, policy_version, state,
                generation, outcome_revision, outcome_sequence, retained_metadata,
                created_at_ns, updated_at_ns
         FROM retention_operations WHERE operation_id = ?1",
                rusqlite::params![operation_id],
                raw_retention_operation,
            )
            .optional()?;
        row.map(RawRetentionOperation::into_operation).transpose()
    }

    /// Read the operation committed under one idempotency key.
    pub fn retention_operation_by_key(
        &self,
        actor: &str,
        scope: &mneme_core::ScopeId,
        idempotency_key: &str,
    ) -> crate::error::Result<Option<crate::lifecycle::RetentionOperation>> {
        let row = self
            .ledger()?
            .query_row(
                "SELECT operation_id, operation_kind, actor, scope, policy_version, state,
                generation, outcome_revision, outcome_sequence, retained_metadata,
                created_at_ns, updated_at_ns
         FROM retention_operations
         WHERE actor = ?1 AND scope = ?2 AND idempotency_key = ?3",
                rusqlite::params![actor, scope.to_string(), idempotency_key],
                raw_retention_operation,
            )
            .optional()?;
        row.map(RawRetentionOperation::into_operation).transpose()
    }

    /// Selectors retained in one operation's plan.
    pub fn retention_selectors(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<Vec<crate::lifecycle::RetentionSelector>> {
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT ordinal, selector_kind, target_id, target_revision, target_digest
                 FROM retention_selectors WHERE operation_id = ?1 ORDER BY ordinal",
        )?;
        let rows = statement
            .query_map(rusqlite::params![operation_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<Vec<u8>>>(4)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut selectors = Vec::with_capacity(rows.len());
        for (ordinal, kind, target, revision, digest) in rows {
            selectors.push(crate::lifecycle::RetentionSelector {
                ordinal: super::db_u32(ordinal, "ordinal")?,
                kind,
                target: target
                    .map(|bytes| super::record_id_from_blob(&bytes, self.current_revision()?))
                    .transpose()?,
                revision: revision
                    .map(|bytes| super::revision_id_from_blob(&bytes, self.current_revision()?))
                    .transpose()?,
                digest: digest
                    .map(|bytes| {
                        let algorithm = super::blob_algorithm(&*self.ledger()?, &bytes)?;
                        super::digest_with(
                            &bytes,
                            algorithm.symbol(),
                            "raw-bytes-v1",
                            "source-bytes",
                            self.current_revision()
                                .unwrap_or(mneme_core::WorkspaceRevisionId::from_bytes([0; 16])),
                        )
                    })
                    .transpose()?,
            });
        }
        Ok(selectors)
    }

    /// Every suppression in one operation.
    pub fn retention_suppressions(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<Vec<crate::lifecycle::RetentionSuppression>> {
        Ok(all_suppressions(&*self.ledger()?)?
            .into_iter()
            .filter(|suppression| suppression.operation_id == operation_id)
            .collect())
    }

    /// Every currently effective suppression.
    pub fn active_suppressions(
        &self,
    ) -> crate::error::Result<Vec<crate::lifecycle::RetentionSuppression>> {
        all_suppressions(&*self.ledger()?)
    }

    /// Managed locations and their cleanup state.
    pub fn retention_locations(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<Vec<crate::lifecycle::RetentionLocationStateRecord>> {
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT location_id, location_kind, locator, state, attempts, verified, detail_code
                 FROM retention_locations WHERE operation_id = ?1 ORDER BY location_id",
        )?;
        let rows = statement
            .query_map(rusqlite::params![operation_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(
                |(location_id, location_kind, locator, state, attempts, verified, detail_code)| {
                    Ok(crate::lifecycle::RetentionLocationStateRecord {
                        location_id,
                        location_kind,
                        locator,
                        state: crate::lifecycle::RetentionLocationState::parse(&state).ok_or_else(
                            || {
                                crate::error::Failure::UnsupportedLayout(format!(
                                    "unknown retention location state {state}"
                                ))
                            },
                        )?,
                        attempts: super::db_u32(attempts, "attempts")?,
                        verified: verified != 0,
                        detail_code,
                    })
                },
            )
            .collect()
    }

    /// Change a retention operation's lifecycle state.
    pub fn set_retention_state(
        &mut self,
        operation_id: &str,
        state: crate::lifecycle::RetentionJobState,
    ) -> crate::error::Result<()> {
        let changed = self.ledger()?.execute(
            "UPDATE retention_operations SET state = ?1, updated_at_ns = ?2
         WHERE operation_id = ?3",
            rusqlite::params![state.as_str(), self.clock.now().nanos(), operation_id],
        )?;
        if changed == 0 {
            return Err(crate::error::Failure::InvalidCommand(format!(
                "retention operation {operation_id} is missing"
            )));
        }
        Ok(())
    }

    /// Remove one planned content-addressed payload when no permitted live
    /// reference requires it.
    ///
    /// The requirement set is read, the decision is taken with the kernel, and
    /// the removal and its recorded outcome happen inside one immediate
    /// transaction while the exclusive sweep lock is held, so no commit can
    /// install a new requirement between the check and the delete.
    #[allow(unknown_lints, ambiguous_params)] // public retention API
    pub fn purge_retention_blob(
        &mut self,
        operation_id: &str,
        location_id: &str,
        location_kind: &str,
        locator: &str,
    ) -> crate::error::Result<crate::lifecycle::BlobPurgeOutcome> {
        let digest = super::recovery::digest_from_locator(
            &*self.ledger()?,
            &self.root,
            location_kind,
            locator,
        )?;
        let path = crate::payload::blob_path(&self.root, digest);
        debug_assert!(!self.root.as_os_str().is_empty());
        debug_assert!(path.starts_with(&self.root));
        let now_ns = self.clock.now().nanos();
        let _sweep = self.exclusive_sweep_lock()?;
        // The requirement read runs under the ledger transaction, so the fact
        // access is built from the fields the transaction does not borrow.
        let facts = super::facts_from(&self.shared, &self.records);
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let requirements =
            cached_retention_requirements(&self.requirements, &self.root, &transaction, facts)?;
        let is_present = blob_file_present(&path)?;
        let decision = mneme_kernel::purge::decide_blob(&mneme_kernel::purge::BlobFacts {
            required: requirements.digests.contains(digest.as_bytes()),
            present: is_present,
        });
        let (outcome, state, detail) =
            purge_decided_blob(self.faults.as_ref(), &self.root, digest, decision)?;
        update_retention_location_in(
            &transaction,
            now_ns,
            operation_id,
            location_id,
            RetentionLocationUpdate {
                state,
                detail_code: detail,
                verified: state.is_terminal(),
                increment_attempts: true,
            },
        )?;
        transaction.commit()?;
        if outcome == crate::lifecycle::BlobPurgeOutcome::Purged {
            // The removed file may be a record envelope this handle decoded or a
            // source whose identity it verified; serving either after the purge
            // would outlive the erasure.
            facts.forget_envelope(digest);
            facts.forget_source(digest);
        }
        #[cfg(feature = "trace-spec")]
        emit_purge_trace(digest, outcome);
        Ok(outcome)
    }

    /// Remove an exact managed working-file copy identified by
    /// `relative-path#source-digest`.
    ///
    /// The entry is displaced first and the kernel decides over the displaced
    /// bytes, so a file edited between the plan and the purge is reported, a
    /// symbolic link is never followed or hashed through, and a non-regular
    /// entry is reported unavailable instead of deleted.
    pub fn purge_retention_working_file(
        &mut self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
    ) -> crate::error::Result<crate::lifecycle::BlobPurgeOutcome> {
        let (relative, digest_hex) = locator.rsplit_once('#').ok_or_else(|| {
            crate::error::Failure::InvalidCommand(
                "working-file retention locator lacks a content digest".to_owned(),
            )
        })?;
        let relative = crate::payload::validate_relative_path(relative)?;
        let relative_text = relative.to_string_lossy().into_owned();
        let digest = super::recovery::digest_from_locator(
            &*self.ledger()?,
            &self.root,
            "source-blob",
            digest_hex,
        )?;
        if self.working_file_required(&relative_text, digest)? {
            self.update_retention_location(
                operation_id,
                location_id,
                RetentionLocationUpdate {
                    state: crate::lifecycle::RetentionLocationState::RetainedShared,
                    detail_code: Some("shared-path-binding"),
                    verified: false,
                    increment_attempts: true,
                },
            )?;
            return Ok(crate::lifecycle::BlobPurgeOutcome::RetainedShared);
        }
        let (outcome, state, detail) = self.purge_unshared_working_file(&relative_text, digest)?;
        self.update_retention_location(
            operation_id,
            location_id,
            RetentionLocationUpdate {
                state,
                detail_code: detail,
                verified: state.is_terminal(),
                increment_attempts: true,
            },
        )?;
        Ok(outcome)
    }

    /// Whether another live binding still requires this exact working copy.
    ///
    /// A path-addressed copy is kept only when a live source binds the same path
    /// to the same bytes, or a publication intent still has to write that path.
    /// Content sharing elsewhere in the workspace does not keep it: no other
    /// record owns this path.
    fn working_file_required(
        &self,
        relative: &str,
        digest: mneme_core::ContentDigest,
    ) -> crate::error::Result<bool> {
        let requirements = self.cached_requirements(&*self.ledger()?)?;
        if requirements.pending_paths.contains(relative) {
            return Ok(true);
        }
        Ok(requirements
            .paths
            .get(relative)
            .is_some_and(|digests| digests.contains(digest.as_bytes())))
    }

    /// Purge one displaced working copy, reporting instead of deleting a
    /// divergent or non-regular entry.
    fn purge_unshared_working_file(
        &self,
        relative: &str,
        digest: mneme_core::ContentDigest,
    ) -> crate::error::Result<(
        crate::lifecycle::BlobPurgeOutcome,
        crate::lifecycle::RetentionLocationState,
        Option<&'static str>,
    )> {
        crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::BeforeRetentionPurge,
        )?;
        let (state, detail) = purge_working_copy(&self.root, relative, digest)?;
        if state == crate::lifecycle::RetentionLocationState::Purged {
            crate::injectors::check(
                self.faults.as_ref(),
                crate::injectors::FaultPoint::AfterRetentionPurge,
            )?;
        }
        let outcome = match state {
            crate::lifecycle::RetentionLocationState::Purged => {
                crate::lifecycle::BlobPurgeOutcome::Purged
            }
            crate::lifecycle::RetentionLocationState::Absent => {
                crate::lifecycle::BlobPurgeOutcome::Absent
            }
            _ => crate::lifecycle::BlobPurgeOutcome::RetainedShared,
        };
        Ok((outcome, state, detail))
    }

    /// Remove one planned participant file named by a workspace-relative path.
    ///
    /// A participant manages its own store, so the path identifies the target.
    /// The entry must be a regular file that is not reached through a symbolic
    /// link. When the locator also names a digest (`path#hex`), only exactly
    /// those bytes are purged; a differing file is reported instead.
    pub fn purge_retention_participant_file(
        &mut self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
    ) -> crate::error::Result<crate::lifecycle::BlobPurgeOutcome> {
        let parsed = parse_participant_locator(&*self.ledger()?, &self.root, locator);
        let (relative, planned) = match parsed {
            Ok(parsed) => parsed,
            Err(detail) => {
                return self.retain_participant_file(operation_id, location_id, detail);
            }
        };
        if crate::payload::validate_relative_path(relative).is_err() {
            return self.retain_participant_file(
                operation_id,
                location_id,
                "participant-path-unsafe",
            );
        }
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.retain_participant_file(
                    operation_id,
                    location_id,
                    "participant-purge-lock-unavailable",
                );
            }
        };
        crate::injectors::check(
            self.faults.as_ref(),
            crate::injectors::FaultPoint::BeforeRetentionPurge,
        )?;
        let mut guard = match quarantine_participant_file(&self.root, relative) {
            Ok(guard) => guard,
            Err(detail) => return self.retain_participant_file(operation_id, location_id, detail),
        };
        let decision = match participant_file_decision(&guard, planned) {
            Ok(decision) => decision,
            Err(_) => {
                drop(guard);
                return self.retain_participant_file(
                    operation_id,
                    location_id,
                    "participant-file-unreadable",
                );
            }
        };
        let (outcome, state, detail) = self.purge_decided_working(&mut guard, decision)?;
        self.update_retention_location(
            operation_id,
            location_id,
            RetentionLocationUpdate {
                state,
                detail_code: detail,
                verified: state.is_terminal(),
                increment_attempts: true,
            },
        )?;
        Ok(outcome)
    }

    fn retain_participant_file(
        &mut self,
        operation_id: &str,
        location_id: &str,
        detail: &'static str,
    ) -> crate::error::Result<crate::lifecycle::BlobPurgeOutcome> {
        self.record_location_state(
            operation_id,
            location_id,
            crate::lifecycle::RetentionLocationState::Unavailable,
            Some(detail),
        )?;
        Ok(crate::lifecycle::BlobPurgeOutcome::RetainedShared)
    }

    /// Apply one kernel working-entry decision to the displaced entry.
    fn purge_decided_working(
        &self,
        guard: &mut crate::payload::QuarantineGuard,
        decision: mneme_kernel::purge::WorkingDecision,
    ) -> crate::error::Result<(
        crate::lifecycle::BlobPurgeOutcome,
        crate::lifecycle::RetentionLocationState,
        Option<&'static str>,
    )> {
        match decision {
            mneme_kernel::purge::WorkingDecision::Purge => {
                guard.discard()?;
                crate::injectors::check(
                    self.faults.as_ref(),
                    crate::injectors::FaultPoint::AfterRetentionPurge,
                )?;
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::Purged,
                    crate::lifecycle::RetentionLocationState::Purged,
                    None,
                ))
            }
            mneme_kernel::purge::WorkingDecision::AlreadyAbsent => {
                guard.restore()?;
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::Absent,
                    crate::lifecycle::RetentionLocationState::Absent,
                    None,
                ))
            }
            mneme_kernel::purge::WorkingDecision::ExternalEdit => {
                guard.restore()?;
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::RetainedShared,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("external-edit-present"),
                ))
            }
            mneme_kernel::purge::WorkingDecision::Unsupported => {
                guard.restore()?;
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::RetainedShared,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("not-a-regular-file"),
                ))
            }
        }
    }

    /// Record the outcome of one inventory location.
    ///
    /// For the built-in inventory kinds the store inspects the location and
    /// records what it found: a location is reported absent or purged only
    /// after it was searched for the operation's targeted bytes, never because
    /// the caller asserted it. A caller may not claim success for a kind the
    /// store cannot inspect; that location is reported unavailable instead.
    pub fn verify_retention_location(
        &mut self,
        operation_id: &str,
        location_id: &str,
        state: crate::lifecycle::RetentionLocationState,
        detail_code: Option<&str>,
    ) -> crate::error::Result<()> {
        let (location_kind, locator) =
            self.retention_location_identity(operation_id, location_id)?;
        match location_kind.as_str() {
            "staging" => self.inspect_temporaries(operation_id, location_id),
            "asset-transfers" => self.inspect_transfers(operation_id, location_id),
            "sqlite-payloads" => self.inspect_ledger(operation_id, location_id),
            "temporary-exports" => self.inspect_unregistered_store(operation_id, location_id),
            "participant-store" => {
                self.inspect_participant_store(operation_id, location_id, &locator)
            }
            "publication-intent" => {
                let is_suppressed = self
                    .publication_intent_has_state(&locator, super::PublicationState::Suppressed)?;
                let (state, detail) = if is_suppressed {
                    (crate::lifecycle::RetentionLocationState::Verified, None)
                } else {
                    (
                        crate::lifecycle::RetentionLocationState::Failed,
                        Some("publication-not-suppressed"),
                    )
                };
                self.record_location_state(operation_id, location_id, state, detail)
            }
            _ => {
                // The caller owns the outcome only for kinds the store cannot
                // inspect; it may not turn that into a verified success.
                let (state, detail) = if state.is_terminal() {
                    (
                        crate::lifecycle::RetentionLocationState::Unavailable,
                        Some("unverified-location-kind"),
                    )
                } else {
                    (state, detail_code)
                };
                self.record_location_state(operation_id, location_id, state, detail)
            }
        }
    }

    /// Read one location's kind and locator.
    fn retention_location_identity(
        &self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<(String, String)> {
        self.ledger()?
            .query_row(
                "SELECT location_kind, locator FROM retention_locations
         WHERE operation_id = ?1 AND location_id = ?2",
                rusqlite::params![operation_id, location_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .ok_or_else(|| {
                crate::error::Failure::InvalidCommand(format!(
                    "retention location {location_id} is missing"
                ))
            })
    }

    /// Record one inspected cleanup outcome.
    fn record_location_state(
        &self,
        operation_id: &str,
        location_id: &str,
        state: crate::lifecycle::RetentionLocationState,
        detail_code: Option<&str>,
    ) -> crate::error::Result<()> {
        self.update_retention_location(
            operation_id,
            location_id,
            RetentionLocationUpdate {
                state,
                detail_code,
                verified: state.is_terminal(),
                increment_attempts: true,
            },
        )
    }

    /// The digests one operation plans to remove.
    ///
    /// Blob locations name their digest; a suppression may also carry a content
    /// digest used for replay blocking. These are the only bytes a leftover in a
    /// staging or temporary file may hold for this operation's cleanup to
    /// remove it.
    fn retention_target_digests(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<std::collections::BTreeSet<[u8; 32]>> {
        let mut targets = std::collections::BTreeSet::new();
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT location_kind, locator FROM retention_locations WHERE operation_id = ?1",
        )?;
        let rows = statement
            .query_map(rusqlite::params![operation_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let max_targets = 1_000_000_usize;
        for (kind, locator) in rows {
            if !matches!(kind.as_str(), "source-blob" | "record-blob") {
                continue;
            }
            let bytes = super::recovery::decode_hex(&locator)?;
            let digest: [u8; 32] = bytes.try_into().map_err(|_| {
                crate::error::Failure::UnsupportedLayout(
                    "retention blob locator is not 32 bytes".to_owned(),
                )
            })?;
            if targets.len() >= max_targets {
                return Err(crate::error::Failure::UnsupportedLayout(
                    "retention target set exceeds its operation bound".to_owned(),
                ));
            }
            targets.insert(digest);
        }
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT content_digest FROM retention_suppressions
                 WHERE operation_id = ?1 AND content_digest IS NOT NULL",
        )?;
        let rows = statement
            .query_map(rusqlite::params![operation_id], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for bytes in rows {
            targets.insert(super::digest_32(&bytes)?);
        }
        Ok(targets)
    }

    /// Inspect and purge leftover staging and working temporary files that hold
    /// the operation's targeted bytes.
    fn inspect_temporaries(
        &mut self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<()> {
        let targets = self.retention_target_digests(operation_id)?;
        let _sweep = self.exclusive_sweep_lock()?;
        let (removed, _inspected) =
            match crate::payload::purge_targeted_temporaries(&self.root, &targets) {
                Ok(found) => found,
                Err(_) => {
                    return self.record_location_state(
                        operation_id,
                        location_id,
                        crate::lifecycle::RetentionLocationState::Failed,
                        Some("temporary-inspection-failed"),
                    );
                }
            };
        let state = if removed > 0 {
            crate::lifecycle::RetentionLocationState::Purged
        } else {
            crate::lifecycle::RetentionLocationState::Absent
        };
        self.record_location_state(operation_id, location_id, state, None)
    }

    /// Remove pending asset transfers of the operation's targeted bytes, so a
    /// forgotten source's chunks cannot finish arriving and be published.
    fn inspect_transfers(
        &mut self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<()> {
        let targets = self.retention_target_digests(operation_id)?;
        let _sweep = self.exclusive_sweep_lock()?;
        let Ok(removed) = crate::payload::purge_targeted_transfers(&self.root, &targets) else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Failed,
                Some("transfer-inspection-failed"),
            );
        };
        let state = if removed > 0 {
            crate::lifecycle::RetentionLocationState::Purged
        } else {
            crate::lifecycle::RetentionLocationState::Absent
        };
        self.record_location_state(operation_id, location_id, state, None)
    }

    /// Inspect the ledger for cells holding the operation's targeted bytes.
    fn inspect_ledger(
        &mut self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<()> {
        let targets = self.retention_target_digests(operation_id)?;
        let is_found = match ledger_holds_targets(&*self.ledger()?, &targets) {
            Ok(is_found) => is_found,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Failed,
                    Some("ledger-inspection-failed"),
                );
            }
        };
        let (state, detail) = if is_found {
            (
                crate::lifecycle::RetentionLocationState::Failed,
                Some("payload-present-in-ledger"),
            )
        } else {
            (crate::lifecycle::RetentionLocationState::Absent, None)
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    /// Report unregistered payload stores under the workspace root.
    ///
    /// The application manages no temporary export store of its own, so the
    /// inspection is the root inventory: when an unregistered entry could hold
    /// payload bytes the location is reported unavailable instead of absent.
    fn inspect_unregistered_store(
        &mut self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<()> {
        let entries = self.unregistered_payload_entries()?;
        let (state, detail) = if entries.is_empty() {
            (crate::lifecycle::RetentionLocationState::Absent, None)
        } else {
            (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("unregistered-payload-store"),
            )
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    /// Verify that every descendant of a registered document store is known,
    /// readable, bounded, and free of artifacts owned by this operation.
    fn inspect_participant_store(
        &mut self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
    ) -> crate::error::Result<()> {
        let participant_name = location_id.strip_prefix("participant:");
        let participant = match participant_name {
            Some(name) => self.retention_participant(name)?,
            None => None,
        };
        let Some(participant) = participant else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-registration-missing"),
            );
        };
        if participant.inventory_locator != locator {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("unverified-location-kind"),
            );
        }
        if participant.storage_role == VECTOR_SHARD_STORAGE_ROLE {
            return self.purge_and_audit_vector_shard_store(
                operation_id,
                location_id,
                locator,
                &participant,
            );
        }
        if participant.storage_role == LEXICAL_INDEX_STORAGE_ROLE {
            return self.purge_and_audit_lexical_index_store(
                operation_id,
                location_id,
                locator,
                &participant,
            );
        }
        if participant.storage_role == DATALOG_STANDING_STORAGE_ROLE {
            return self.purge_and_audit_datalog_standing_store(
                operation_id,
                location_id,
                locator,
                &participant,
            );
        }
        if !matches!(
            participant.storage_role.as_str(),
            "document-keyed-files" | "document-session-files"
        ) {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("unverified-location-kind"),
            );
        }
        let participants = self.retention_participants()?;
        let is_session_role_registered = participants.iter().any(|candidate| {
            candidate.inventory_locator == locator
                && candidate.storage_role == "document-session-files"
        });
        let Some(targeted_documents) =
            self.targeted_participant_documents(operation_id, locator)?
        else {
            return self.mark_participant_inventory_bound(operation_id, location_id);
        };
        self.purge_and_audit_participant_store(ParticipantAuditRequest {
            operation_id,
            location_id,
            locator,
            participant: &participant,
            is_session_role_registered,
            targeted_documents: &targeted_documents,
            participants: &participants,
        })
    }

    fn targeted_participant_documents(
        &self,
        operation_id: &str,
        locator: &str,
    ) -> crate::error::Result<Option<std::collections::BTreeSet<String>>> {
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT locator FROM retention_locations
                 WHERE operation_id = ?1 AND location_kind = 'participant-file'",
        )?;
        let rows = statement.query_map(rusqlite::params![operation_id], |row| {
            row.get::<_, String>(0)
        })?;
        let mut targeted_documents = std::collections::BTreeSet::new();
        let mut visited = 0_usize;
        for row in rows {
            visited = visited.saturating_add(1);
            if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                return Ok(None);
            }
            if let Some(document) = participant_document_from_path(locator, &row?)
                && !targeted_documents.contains(&document)
            {
                if targeted_documents.len() >= MAX_PARTICIPANT_INVENTORY_ENTRIES {
                    return Ok(None);
                }
                targeted_documents.insert(document);
            }
        }
        Ok(Some(targeted_documents))
    }

    fn mark_participant_inventory_bound(
        &mut self,
        operation_id: &str,
        location_id: &str,
    ) -> crate::error::Result<()> {
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("participant-purge-lock-unavailable"),
                );
            }
        };
        self.record_location_state(
            operation_id,
            location_id,
            crate::lifecycle::RetentionLocationState::Unavailable,
            Some("participant-inventory-bound-exceeded"),
        )
    }

    fn purge_and_audit_participant_store(
        &mut self,
        audit: ParticipantAuditRequest<'_>,
    ) -> crate::error::Result<()> {
        let ParticipantAuditRequest {
            operation_id,
            location_id,
            locator,
            participant,
            is_session_role_registered,
            targeted_documents,
            participants,
        } = audit;
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("participant-purge-lock-unavailable"),
                );
            }
        };
        let is_purged = self.purge_known_participant_artifacts(
            locator,
            targeted_documents,
            is_session_role_registered,
        )?;
        let audit_result = if is_purged {
            audit_document_participant(ParticipantAudit {
                workspace_root: &self.root,
                locator,
                storage_role: &participant.storage_role,
                is_session_role_registered,
                targeted_documents,
                participants,
            })
        } else {
            Err("participant-inventory-incomplete")
        };
        let (state, detail) = match audit_result {
            Ok(()) => (crate::lifecycle::RetentionLocationState::Absent, None),
            Err("participant-files-remain") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-files-remain"),
            ),
            Err("participant-inventory-bound-exceeded") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            ),
            Err(_) => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-incomplete"),
            ),
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    fn purge_and_audit_vector_shard_store(
        &mut self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
        participant: &crate::lifecycle::RetentionParticipant,
    ) -> crate::error::Result<()> {
        let Some(participant_hash) = parse_vector_shard_participant_hash(&participant.name) else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-incomplete"),
            );
        };
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("participant-purge-lock-unavailable"),
                );
            }
        };
        let participants = self.retention_participants()?;
        let current_generation = self.eligibility_generation()?;
        let mut registered_hashes = std::collections::BTreeMap::new();
        for candidate in &participants {
            if candidate.storage_role != VECTOR_SHARD_STORAGE_ROLE
                || candidate.inventory_locator != locator
            {
                continue;
            }
            if let Some(scope_hash) = parse_vector_shard_participant_hash(&candidate.name) {
                let is_current = self
                    .projection(&candidate.name)?
                    .is_some_and(|proj| proj.eligibility_generation == current_generation);
                registered_hashes.insert(scope_hash.to_owned(), is_current);
            }
        }
        let Some(targeted_files) = self.targeted_participant_locators(operation_id)? else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            );
        };
        let is_purged = self.purge_stale_vector_shard_artifacts(
            locator,
            participant_hash,
            &registered_hashes,
            &targeted_files,
        )?;
        let audit_result = if is_purged {
            audit_vector_shard_participant(
                &self.root,
                locator,
                &participants,
                &registered_hashes,
                &targeted_files,
            )
        } else {
            Err("participant-inventory-incomplete")
        };
        let (state, detail) = match audit_result {
            Ok(()) => (crate::lifecycle::RetentionLocationState::Absent, None),
            Err("participant-files-remain") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-files-remain"),
            ),
            Err("participant-inventory-bound-exceeded") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            ),
            Err(_) => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-incomplete"),
            ),
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    fn purge_and_audit_lexical_index_store(
        &self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
        participant: &crate::lifecycle::RetentionParticipant,
    ) -> crate::error::Result<()> {
        let Some(_participant_hash) = parse_lexical_index_participant_hash(&participant.name)
        else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("unverified-location-kind"),
            );
        };
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("participant-purge-lock-unavailable"),
                );
            }
        };
        let participants = self.retention_participants()?;
        let current_generation = self.eligibility_generation()?;
        let mut registered_hashes = std::collections::BTreeMap::new();
        for candidate in &participants {
            if candidate.storage_role != LEXICAL_INDEX_STORAGE_ROLE
                || candidate.inventory_locator != locator
            {
                continue;
            }
            if let Some(scope_hash) = parse_lexical_index_participant_hash(&candidate.name) {
                let is_current = self
                    .projection(&candidate.name)?
                    .is_some_and(|proj| proj.eligibility_generation == current_generation);
                registered_hashes.insert(scope_hash.to_owned(), is_current);
            }
        }
        let Some(targeted_files) = self.targeted_participant_locators(operation_id)? else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            );
        };
        let is_purged =
            self.purge_stale_lexical_index_artifacts(locator, &registered_hashes, &targeted_files)?;
        let audit_result = if is_purged {
            audit_lexical_index_participant(
                &self.root,
                locator,
                &participants,
                &registered_hashes,
                &targeted_files,
            )
        } else {
            Err("participant-inventory-incomplete")
        };
        let (state, detail) = match audit_result {
            Ok(()) => (crate::lifecycle::RetentionLocationState::Absent, None),
            Err("participant-files-remain") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-files-remain"),
            ),
            Err("participant-inventory-bound-exceeded") => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            ),
            Err(_) => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-incomplete"),
            ),
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    fn purge_stale_lexical_index_artifacts(
        &self,
        locator: &str,
        registered_hashes: &std::collections::BTreeMap<String, bool>,
        targeted_files: &std::collections::BTreeSet<String>,
    ) -> crate::error::Result<bool> {
        let Ok(relative) = crate::payload::validate_relative_path(locator) else {
            return Ok(false);
        };
        let Ok(canonical_root) = self.root.canonicalize() else {
            return Ok(false);
        };
        let Ok(Some(base)) = safe_inventory_directory(&canonical_root, &relative) else {
            return Ok(true);
        };
        let base_str = locator.trim_end_matches('/');
        let Ok(entries) = std::fs::read_dir(&base) else {
            return Ok(false);
        };
        let mut to_purge_files = Vec::new();
        let mut to_remove_dirs = Vec::new();
        let mut visited = 0_usize;
        for entry in entries {
            visited = visited.saturating_add(1);
            if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                return Ok(false);
            }
            let Ok(entry) = entry else {
                return Ok(false);
            };
            let Ok(scope_hash) = entry.file_name().into_string() else {
                continue;
            };
            if !is_lower_hex_hash(&scope_hash) {
                continue;
            }
            let Ok(scope_meta) = std::fs::symlink_metadata(entry.path()) else {
                return Ok(false);
            };
            if scope_meta.file_type().is_symlink() || !scope_meta.is_dir() {
                continue;
            }
            let is_current = registered_hashes.get(&scope_hash).copied().unwrap_or(false);
            let scope_prefix = format!("{base_str}/{scope_hash}/");
            let has_targeted = targeted_files
                .iter()
                .any(|path| path.starts_with(&scope_prefix));
            if is_current && !has_targeted {
                continue;
            }
            let Ok(scope_entries) = std::fs::read_dir(entry.path()) else {
                return Ok(false);
            };
            for child in scope_entries {
                visited = visited.saturating_add(1);
                if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                    return Ok(false);
                }
                let Ok(child) = child else {
                    return Ok(false);
                };
                let Ok(child_name) = child.file_name().into_string() else {
                    continue;
                };
                let Ok(child_meta) = std::fs::symlink_metadata(child.path()) else {
                    return Ok(false);
                };
                if child_meta.file_type().is_symlink() {
                    continue;
                }
                if child_name == "lexical" && child_meta.is_dir() {
                    let Ok(seg_entries) = std::fs::read_dir(child.path()) else {
                        return Ok(false);
                    };
                    for seg in seg_entries {
                        visited = visited.saturating_add(1);
                        if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                            return Ok(false);
                        }
                        let Ok(seg) = seg else {
                            return Ok(false);
                        };
                        let Ok(seg_name) = seg.file_name().into_string() else {
                            continue;
                        };
                        let Ok(seg_meta) = std::fs::symlink_metadata(seg.path()) else {
                            return Ok(false);
                        };
                        if !seg_meta.file_type().is_symlink()
                            && seg_meta.is_file()
                            && is_lexical_segment_artifact(&seg_name)
                        {
                            to_purge_files
                                .push(format!("{base_str}/{scope_hash}/lexical/{seg_name}"));
                        }
                    }
                    to_remove_dirs.push(child.path());
                } else if child_meta.is_file() && is_lexical_index_root_artifact(&child_name) {
                    to_purge_files.push(format!("{base_str}/{scope_hash}/{child_name}"));
                }
            }
            to_remove_dirs.push(entry.path());
        }
        let mut is_complete = true;
        for rel_path in to_purge_files {
            crate::injectors::check(
                self.faults.as_ref(),
                crate::injectors::FaultPoint::BeforeRetentionPurge,
            )?;
            let mut guard = match crate::payload::quarantine_workspace_file(&self.root, &rel_path) {
                Ok(guard) => guard,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    is_complete = false;
                    continue;
                }
            };
            let decision = match participant_file_decision(&guard, None) {
                Ok(decision) => decision,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    drop(guard);
                    is_complete = false;
                    continue;
                }
            };
            match self.purge_decided_working(&mut guard, decision) {
                Ok((_, state, _)) if state.is_terminal() => {}
                Ok(_) => is_complete = false,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => is_complete = false,
            }
        }
        for dir_path in to_remove_dirs {
            let _ = std::fs::remove_dir(&dir_path);
        }
        Ok(is_complete)
    }

    fn purge_and_audit_datalog_standing_store(
        &self,
        operation_id: &str,
        location_id: &str,
        locator: &str,
        participant: &crate::lifecycle::RetentionParticipant,
    ) -> crate::error::Result<()> {
        if parse_datalog_standing_participant_hash(&participant.name).is_none() {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("unverified-location-kind"),
            );
        }
        let _sweep = match self.exclusive_sweep_lock() {
            Ok(guard) => guard,
            Err(_) => {
                return self.record_location_state(
                    operation_id,
                    location_id,
                    crate::lifecycle::RetentionLocationState::Unavailable,
                    Some("participant-purge-lock-unavailable"),
                );
            }
        };
        let participants = self.retention_participants()?;
        let current_generation = self.eligibility_generation()?;
        let mut any_current = false;
        for candidate in &participants {
            if candidate.storage_role != DATALOG_STANDING_STORAGE_ROLE
                || candidate.inventory_locator != locator
            {
                continue;
            }
            if parse_datalog_standing_participant_hash(&candidate.name).is_some()
                && self
                    .projection(&candidate.name)?
                    .is_some_and(|proj| proj.eligibility_generation == current_generation)
            {
                any_current = true;
            }
        }
        let Some(targeted_files) = self.targeted_participant_locators(operation_id)? else {
            return self.record_location_state(
                operation_id,
                location_id,
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("participant-inventory-bound-exceeded"),
            );
        };
        let is_purged =
            self.purge_stale_datalog_standing_artifacts(locator, any_current, &targeted_files)?;
        let audit_result = if is_purged {
            audit_datalog_standing_participant(
                &self.root,
                locator,
                &participants,
                any_current,
                &targeted_files,
            )
        } else {
            Err("participant-inventory-incomplete")
        };
        let (state, detail) = match audit_result {
            Ok(()) => (crate::lifecycle::RetentionLocationState::Purged, None),
            Err(detail) => (
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some(detail),
            ),
        };
        self.record_location_state(operation_id, location_id, state, detail)
    }

    fn purge_stale_datalog_standing_artifacts(
        &self,
        locator: &str,
        any_current: bool,
        targeted_files: &std::collections::BTreeSet<String>,
    ) -> crate::error::Result<bool> {
        let Ok(relative) = crate::payload::validate_relative_path(locator) else {
            return Ok(false);
        };
        let Ok(canonical_root) = self.root.canonicalize() else {
            return Ok(false);
        };
        let Ok(Some(base)) = safe_inventory_directory(&canonical_root, &relative) else {
            return Ok(true);
        };
        let base_str = locator.trim_end_matches('/');
        let Ok(entries) = std::fs::read_dir(&base) else {
            return Ok(false);
        };
        let mut to_purge = Vec::new();
        let mut visited = 0_usize;
        for entry in entries {
            visited = visited.saturating_add(1);
            if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                return Ok(false);
            }
            let Ok(entry) = entry else {
                return Ok(false);
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let rel_path = format!("{base_str}/{name}");
            if is_datalog_standing_artifact(&name)
                && (!any_current || targeted_files.contains(&rel_path))
            {
                to_purge.push(rel_path);
            }
        }
        let mut is_complete = true;
        for rel_path in to_purge {
            crate::injectors::check(
                self.faults.as_ref(),
                crate::injectors::FaultPoint::BeforeRetentionPurge,
            )?;
            let mut guard = match crate::payload::quarantine_workspace_file(&self.root, &rel_path) {
                Ok(guard) => guard,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    is_complete = false;
                    continue;
                }
            };
            let decision = match participant_file_decision(&guard, None) {
                Ok(decision) => decision,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    drop(guard);
                    is_complete = false;
                    continue;
                }
            };
            match self.purge_decided_working(&mut guard, decision) {
                Ok((_, state, _)) if state.is_terminal() => {}
                Ok(_) => is_complete = false,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => is_complete = false,
            }
        }
        let _ = std::fs::remove_dir(&base);
        Ok(is_complete)
    }

    fn targeted_participant_locators(
        &self,
        operation_id: &str,
    ) -> crate::error::Result<Option<std::collections::BTreeSet<String>>> {
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT locator FROM retention_locations
                 WHERE operation_id = ?1 AND location_kind = 'participant-file'",
        )?;
        let rows = statement.query_map(rusqlite::params![operation_id], |row| {
            row.get::<_, String>(0)
        })?;
        let mut locators = std::collections::BTreeSet::new();
        let mut visited = 0_usize;
        for row in rows {
            visited = visited.saturating_add(1);
            if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                return Ok(None);
            }
            locators.insert(row?);
        }
        Ok(Some(locators))
    }

    fn purge_stale_vector_shard_artifacts(
        &self,
        locator: &str,
        participant_hash: &str,
        registered_hashes: &std::collections::BTreeMap<String, bool>,
        targeted_files: &std::collections::BTreeSet<String>,
    ) -> crate::error::Result<bool> {
        let Ok(relative) = crate::payload::validate_relative_path(locator) else {
            return Ok(false);
        };
        let Ok(canonical_root) = self.root.canonicalize() else {
            return Ok(false);
        };
        let Ok(Some(base)) = safe_inventory_directory(&canonical_root, &relative) else {
            return Ok(true);
        };
        let base_str = locator.trim_end_matches('/');
        let Ok(entries) = std::fs::read_dir(&base) else {
            return Ok(false);
        };
        let mut to_purge = Vec::new();
        let mut visited = 0_usize;
        for entry in entries {
            visited = visited.saturating_add(1);
            if visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
                return Ok(false);
            }
            let Ok(entry) = entry else {
                return Ok(false);
            };
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let rel_path = format!("{base_str}/{name}");
            let should_purge = if let Some(hash) = parse_vector_shard_filename(&name) {
                let is_current = registered_hashes.get(hash).copied().unwrap_or(false);
                !is_current || targeted_files.contains(&rel_path)
            } else if let Some(hash) = parse_vector_shard_temp_filename(&name) {
                let is_current = registered_hashes.get(hash).copied().unwrap_or(false);
                hash == participant_hash || !is_current || targeted_files.contains(&rel_path)
            } else {
                false
            };
            if should_purge {
                to_purge.push(rel_path);
            }
        }
        let mut is_complete = true;
        for rel_path in to_purge {
            crate::injectors::check(
                self.faults.as_ref(),
                crate::injectors::FaultPoint::BeforeRetentionPurge,
            )?;
            let mut guard = match crate::payload::quarantine_workspace_file(&self.root, &rel_path) {
                Ok(guard) => guard,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    is_complete = false;
                    continue;
                }
            };
            let decision = match participant_file_decision(&guard, None) {
                Ok(decision) => decision,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    drop(guard);
                    is_complete = false;
                    continue;
                }
            };
            match self.purge_decided_working(&mut guard, decision) {
                Ok((_, state, _)) if state.is_terminal() => {}
                Ok(_) => is_complete = false,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => is_complete = false,
            }
        }
        Ok(is_complete)
    }

    fn purge_known_participant_artifacts(
        &self,
        locator: &str,
        targeted_documents: &std::collections::BTreeSet<String>,
        is_session_role_registered: bool,
    ) -> crate::error::Result<bool> {
        let paths = collect_known_target_participant_files(
            &self.root,
            locator,
            targeted_documents,
            is_session_role_registered,
        );
        let mut is_complete = true;
        for relative in paths {
            crate::injectors::check(
                self.faults.as_ref(),
                crate::injectors::FaultPoint::BeforeRetentionPurge,
            )?;
            let mut guard = match crate::payload::quarantine_workspace_file(&self.root, &relative) {
                Ok(guard) => guard,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    is_complete = false;
                    continue;
                }
            };
            let decision = match participant_file_decision(&guard, None) {
                Ok(decision) => decision,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => {
                    drop(guard);
                    is_complete = false;
                    continue;
                }
            };
            match self.purge_decided_working(&mut guard, decision) {
                Ok((_, state, _)) if state.is_terminal() => {}
                Ok(_) => is_complete = false,
                Err(crate::error::Failure::InjectedFault(point)) => {
                    return Err(crate::error::Failure::InjectedFault(point));
                }
                Err(_) => is_complete = false,
            }
        }
        Ok(is_complete)
    }

    /// Every registered retention participant.
    pub fn retention_participants(
        &self,
    ) -> crate::error::Result<Vec<crate::lifecycle::RetentionParticipant>> {
        let db = self.ledger()?;
        let mut statement = db.prepare(
            "SELECT name, storage_role, supports_invalidation, supports_purge,
                        checks_generation, inventory_locator
                 FROM retention_participants ORDER BY name",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok(crate::lifecycle::RetentionParticipant {
                    name: row.get(0)?,
                    storage_role: row.get(1)?,
                    supports_invalidation: row.get::<_, i64>(2)? != 0,
                    supports_purge: row.get::<_, i64>(3)? != 0,
                    checks_generation: row.get::<_, i64>(4)? != 0,
                    inventory_locator: row.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Top-level workspace entries that no store component or participant owns.
    ///
    /// These are payload stores the store cannot account for, so retention
    /// reports them instead of claiming that no copied bytes remain.
    pub fn unregistered_payload_entries(&self) -> crate::error::Result<Vec<String>> {
        let mut registered = std::collections::BTreeSet::new();
        for participant in self.retention_participants()? {
            let Ok(path) = crate::payload::validate_relative_path(&participant.inventory_locator)
            else {
                continue;
            };
            if let Some(std::path::Component::Normal(name)) = path.components().next()
                && let Some(name) = name.to_str()
            {
                registered.insert(name.to_owned());
            }
        }
        let max_entries = 100_000_usize;
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&self.root)
            .map_err(|error| crate::error::Failure::io(&self.root, error))?
        {
            let entry = entry.map_err(|error| crate::error::Failure::io(&self.root, error))?;
            let name = entry.file_name();
            if super::is_artifact_file(&name) || super::is_workspace_directory(&name) {
                continue;
            }
            let text = name.to_string_lossy().into_owned();
            if registered.contains(&text) {
                continue;
            }
            // An interrupted workspace creation leaves its own hidden sibling;
            // it is never a payload store of this workspace.
            if text.starts_with('.') && text.contains(".mneme-init-") {
                continue;
            }
            if entries.len() >= max_entries {
                return Err(crate::error::Failure::UnsupportedLayout(
                    "workspace root inventory exceeds its entry bound".to_owned(),
                ));
            }
            entries.push(text);
        }
        entries.sort();
        Ok(entries)
    }

    fn update_retention_location(
        &self,
        operation_id: &str,
        location_id: &str,
        update: RetentionLocationUpdate<'_>,
    ) -> crate::error::Result<()> {
        update_retention_location_in(
            &*self.ledger()?,
            self.clock.now().nanos(),
            operation_id,
            location_id,
            update,
        )
    }

    /// Digests still required by a live record revision, source, or pending
    /// publication.
    pub fn retention_required_digests(
        &self,
    ) -> crate::error::Result<std::collections::BTreeSet<[u8; 32]>> {
        Ok(self.cached_requirements(&*self.ledger()?)?.digests)
    }

    /// The required-digest and working-path sets for one ledger state.
    ///
    /// The answer is cached per revision and generation: a cleanup pass asks it
    /// once per location, and any commit or barrier changes the key so a stale
    /// answer is never reused.
    fn cached_requirements(
        &self,
        connection: &rusqlite::Connection,
    ) -> crate::error::Result<super::RetentionRequirements> {
        cached_retention_requirements(&self.requirements, &self.root, connection, self.facts())
    }
}

/// The forgotten suppression index for one ledger state.
pub(super) fn forgotten_suppressions_in(
    connection: &rusqlite::Connection,
) -> crate::error::Result<ForgottenSuppressions> {
    let suppressions = all_suppressions(connection)?
        .into_iter()
        .filter(|suppression| suppression.mode == crate::lifecycle::SuppressionMode::Forgotten)
        .collect::<Vec<_>>();
    Ok(ForgottenSuppressions::from(suppressions))
}

/// The required digests and working-path bindings, reused while the ledger
/// revision and generation are unchanged.
fn cached_retention_requirements(
    cache: &std::cell::RefCell<Option<super::RetentionRequirements>>,
    root: &std::path::Path,
    connection: &rusqlite::Connection,
    facts: super::FactAccess<'_>,
) -> crate::error::Result<super::RetentionRequirements> {
    let stored = super::meta_blob(connection, super::META_CURRENT_REVISION)?;
    let revision = super::revision_from_blob(&stored)?;
    let generation = super::meta_u64(connection, super::META_GENERATION)?;
    if let Some(cached) = cache.borrow().as_ref()
        && cached.revision == revision
        && cached.generation == generation
    {
        return Ok(cached.clone());
    }
    let computed = retention_requirements(connection, root, revision, generation, facts)?;
    *cache.borrow_mut() = Some(computed.clone());
    Ok(computed)
}

/// The required digests and working-path bindings for one ledger state.
pub(super) fn retention_requirements(
    connection: &rusqlite::Connection,
    root: &std::path::Path,
    revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    facts: super::FactAccess<'_>,
) -> crate::error::Result<super::RetentionRequirements> {
    let forgotten = forgotten_suppressions_in(connection)?;
    let bindings = super::recovery::current_source_bindings(connection, root, revision, facts)?;
    let mut statement = connection.prepare(
        "SELECT record_id, revision_id, kind, envelope_digest, full_digest, payload_digest
         FROM records ORDER BY recorded_order, recorded_at_ns, revision_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut digests = std::collections::BTreeSet::new();
    let mut scan = RequirementScan {
        connection,
        root,
        context: revision,
        forgotten: &forgotten,
        current: &bindings.states,
        required: &mut digests,
    };
    for row in rows {
        include_retention_record_digests(row, &mut scan)?;
    }
    let mut pending_paths = std::collections::BTreeSet::new();
    let mut intents = connection.prepare(
        "SELECT target_path, desired_digest FROM publication_intents
         WHERE state = 'pending'",
    )?;
    let rows = intents
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (path, bytes) in rows {
        digests.insert(super::digest_32(&bytes)?);
        pending_paths.insert(path);
    }
    Ok(super::RetentionRequirements {
        revision,
        generation,
        digests,
        paths: bindings.paths,
        pending_paths,
    })
}

/// The facts one requirement scan shares across every retained row it folds.
struct RequirementScan<'a> {
    connection: &'a rusqlite::Connection,
    root: &'a std::path::Path,
    context: mneme_core::WorkspaceRevisionId,
    forgotten: &'a ForgottenSuppressions,
    current: &'a std::collections::BTreeMap<mneme_core::RecordId, super::SourcePresence>,
    required: &'a mut std::collections::BTreeSet<[u8; 32]>,
}

fn include_retention_record_digests(
    row: super::RetainedRecordRow,
    scan: &mut RequirementScan<'_>,
) -> crate::error::Result<()> {
    let context = scan.context;
    let (record_id, revision_id, kind, envelope_digest, full_digest, payload_digest) = row;
    let record_id = super::record_id_from_blob(&record_id, context)?;
    let revision_id = super::revision_id_from_blob(&revision_id, context)?;
    if scan.forgotten.matches(record_id, revision_id) {
        return Ok(());
    }
    let kind =
        mneme_core::RecordKind::parse(&kind).ok_or_else(|| crate::error::Failure::Integrity {
            revision: context,
            reason: format!("unknown record kind {kind}"),
        })?;
    let algorithm = super::blob_algorithm(scan.connection, &full_digest)?;
    let full = super::digest_with(
        &full_digest,
        algorithm.symbol(),
        "preserves-canonical-binary-v1",
        "full-record",
        context,
    )?;
    if full.as_bytes() != envelope_digest.as_slice() {
        return Err(crate::error::Failure::Integrity {
            revision: context,
            reason: "record envelope digest columns disagree".to_owned(),
        });
    }
    scan.required.insert(*full.as_bytes());
    if kind == mneme_core::RecordKind::SourceRevision {
        include_source_record_digest(
            scan.root,
            super::SourceRecordDigestInput {
                record_id,
                full,
                payload_digest: &payload_digest,
                context,
                current: scan.current,
                required: &mut *scan.required,
            },
        )?;
    }
    Ok(())
}

fn include_source_record_digest(
    root: &std::path::Path,
    input: super::SourceRecordDigestInput<'_>,
) -> crate::error::Result<()> {
    let super::SourceRecordDigestInput {
        record_id,
        full,
        payload_digest,
        context,
        current,
        required,
    } = input;
    debug_assert!(!root.as_os_str().is_empty());
    let payload = super::digest_with(
        payload_digest,
        full.algorithm().symbol(),
        "preserves-canonical-binary-v1",
        "payload",
        context,
    )?;
    let bytes =
        crate::payload::read(root, full).map_err(|error| crate::error::Failure::Integrity {
            revision: context,
            reason: format!("source record {record_id} blob {full} is unavailable: {error}"),
        })?;
    let value = mneme_core::binary::decode(&bytes).map_err(|diagnostic| {
        crate::error::Failure::Integrity {
            revision: context,
            reason: format!("source record {full} is not valid Preserves: {diagnostic}"),
        }
    })?;
    let record = mneme_core::RecordEnvelope::from_value(&value).map_err(|diagnostics| {
        crate::error::Failure::Integrity {
            revision: context,
            reason: format!(
                "source record {full} is not an envelope: {}",
                super::join(&diagnostics)
            ),
        }
    })?;
    if record.payload_digest_with(full.algorithm()) != payload {
        return Err(crate::error::Failure::Integrity {
            revision: context,
            reason: "source record payload digest disagrees".to_owned(),
        });
    }
    debug_assert_eq!(record.payload_digest_with(full.algorithm()), payload);
    if let Some(digest) = super::validation::retained_source_digest(&record)
        && !super::source_payload_pruned(current, record_id)
    {
        required.insert(*digest.as_bytes());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct RawRetentionOperation {
    operation_id: String,
    operation_kind: String,
    actor: String,
    scope: String,
    policy_version: String,
    state: String,
    generation: i64,
    outcome_revision: Vec<u8>,
    outcome_sequence: i64,
    retained_metadata: String,
    created_at_ns: i64,
    updated_at_ns: i64,
}

fn raw_retention_operation(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRetentionOperation> {
    Ok(RawRetentionOperation {
        operation_id: row.get(0)?,
        operation_kind: row.get(1)?,
        actor: row.get(2)?,
        scope: row.get(3)?,
        policy_version: row.get(4)?,
        state: row.get(5)?,
        generation: row.get(6)?,
        outcome_revision: row.get(7)?,
        outcome_sequence: row.get(8)?,
        retained_metadata: row.get(9)?,
        created_at_ns: row.get(10)?,
        updated_at_ns: row.get(11)?,
    })
}

impl RawRetentionOperation {
    fn into_operation(self) -> crate::error::Result<crate::lifecycle::RetentionOperation> {
        Ok(crate::lifecycle::RetentionOperation {
            operation_id: self.operation_id,
            operation_kind: self.operation_kind,
            actor: self.actor,
            scope: super::recovery::scope_from_text(&self.scope)?,
            policy_version: self.policy_version,
            state: crate::lifecycle::RetentionJobState::parse(&self.state).ok_or_else(|| {
                crate::error::Failure::UnsupportedLayout(format!(
                    "unknown retention job state {}",
                    self.state
                ))
            })?,
            generation: super::db_u64(self.generation, "generation")?,
            outcome_revision: super::revision_from_blob(&self.outcome_revision)?,
            outcome_sequence: super::db_u64(self.outcome_sequence, "outcome sequence")?,
            retained_metadata: self
                .retained_metadata
                .split('\n')
                .filter(|entry| !entry.is_empty())
                .map(str::to_owned)
                .collect(),
            created_at_ns: self.created_at_ns,
            updated_at_ns: self.updated_at_ns,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct ForgottenSuppressions {
    pub(super) identities: std::collections::BTreeSet<mneme_core::RecordId>,
    pub(super) revisions:
        std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
}

impl ForgottenSuppressions {
    pub(super) fn matches(
        &self,
        record: mneme_core::RecordId,
        revision: mneme_core::RevisionId,
    ) -> bool {
        self.identities.contains(&record) || self.revisions.contains(&(record, revision))
    }
}

impl From<Vec<crate::lifecycle::RetentionSuppression>> for ForgottenSuppressions {
    fn from(suppressions: Vec<crate::lifecycle::RetentionSuppression>) -> Self {
        let mut forgotten = ForgottenSuppressions::default();
        for suppression in suppressions {
            match suppression.revision {
                Some(revision) => {
                    forgotten.revisions.insert((suppression.target, revision));
                }
                None => {
                    forgotten.identities.insert(suppression.target);
                }
            }
        }
        forgotten
    }
}

pub(super) fn all_suppressions(
    connection: &rusqlite::Connection,
) -> crate::error::Result<Vec<crate::lifecycle::RetentionSuppression>> {
    let mut statement = connection.prepare_cached(
        "SELECT operation_id, target_id, target_revision, target_kind, mode, content_digest,
                generation
         FROM retention_suppressions ORDER BY operation_id, target_id, target_revision",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut suppressions = Vec::with_capacity(rows.len());
    for (operation_id, target, revision, target_kind, mode, digest, generation) in rows {
        let context = mneme_core::WorkspaceRevisionId::from_bytes([0; 16]);
        suppressions.push(crate::lifecycle::RetentionSuppression {
            operation_id,
            target: super::record_id_from_blob(&target, context)?,
            revision: if revision.is_empty() {
                None
            } else {
                Some(super::revision_id_from_blob(&revision, context)?)
            },
            target_kind,
            mode: crate::lifecycle::SuppressionMode::parse(&mode).ok_or_else(|| {
                crate::error::Failure::UnsupportedLayout(format!("unknown suppression mode {mode}"))
            })?,
            content_digest: digest
                .map(|bytes| {
                    let algorithm = super::blob_algorithm(connection, &bytes)?;
                    super::digest_with(
                        &bytes,
                        algorithm.symbol(),
                        "raw-bytes-v1",
                        "source-bytes",
                        context,
                    )
                })
                .transpose()?,
            generation: super::db_u64(generation, "generation")?,
        });
    }
    Ok(suppressions)
}

/// Content digests forgotten by the retention operations of one scope.
///
/// Suppression by content identity is scoped to the operation that created it:
/// a forget in one scope neither blocks nor discloses the same bytes held by
/// another scope. A suppression applied by a restore ledger can outlive its
/// operation row; its scope is then read from its target record, and a
/// suppression whose target has no recorded scope keeps blocking everywhere so
/// a restore can never make forgotten content replayable.
pub(super) fn forgotten_content_digests(
    connection: &rusqlite::Connection,
    scope: &mneme_core::ScopeId,
) -> crate::error::Result<std::collections::BTreeSet<Vec<u8>>> {
    let mode = crate::lifecycle::SuppressionMode::Forgotten.as_str();
    let mut digests = std::collections::BTreeSet::new();
    let mut scoped = connection.prepare(
        "SELECT DISTINCT s.content_digest
         FROM retention_suppressions s
         JOIN retention_operations o ON o.operation_id = s.operation_id
         WHERE s.mode = ?1 AND o.scope = ?2 AND s.content_digest IS NOT NULL",
    )?;
    let rows = scoped.query_map(rusqlite::params![mode, scope.to_string()], |row| {
        row.get::<_, Vec<u8>>(0)
    })?;
    for row in rows {
        digests.insert(row?);
    }
    let mut orphaned = connection.prepare(
        "SELECT DISTINCT s.target_id, s.content_digest
         FROM retention_suppressions s
         LEFT JOIN retention_operations o ON o.operation_id = s.operation_id
         WHERE s.mode = ?1 AND o.operation_id IS NULL AND s.content_digest IS NOT NULL",
    )?;
    let rows = orphaned.query_map(rusqlite::params![mode], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let orphans = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    for (target, digest) in orphans {
        let scopes = record_scopes(connection, &target)?;
        if scopes.is_empty() || scopes.contains(&scope.to_string()) {
            digests.insert(digest);
        }
    }
    Ok(digests)
}

/// Every scope in which a retained revision of one record was recorded.
fn record_scopes(
    connection: &rusqlite::Connection,
    target: &[u8],
) -> crate::error::Result<std::collections::BTreeSet<String>> {
    let mut statement =
        connection.prepare("SELECT DISTINCT scope FROM records WHERE record_id = ?1")?;
    let rows = statement.query_map(rusqlite::params![target], |row| row.get::<_, String>(0))?;
    let mut scopes = std::collections::BTreeSet::new();
    for row in rows {
        scopes.insert(row?);
    }
    Ok(scopes)
}

/// Map a kernel cleanup summary to the persisted job state.
pub(super) fn cleanup_job_state(
    summary: mneme_kernel::cleanup::JobSummary,
) -> crate::lifecycle::RetentionJobState {
    match summary {
        mneme_kernel::cleanup::JobSummary::Complete => {
            crate::lifecycle::RetentionJobState::Complete
        }
        mneme_kernel::cleanup::JobSummary::Partial => crate::lifecycle::RetentionJobState::Partial,
        mneme_kernel::cleanup::JobSummary::Pending => {
            crate::lifecycle::RetentionJobState::CleanupPending
        }
        mneme_kernel::cleanup::JobSummary::Failed => crate::lifecycle::RetentionJobState::Failed,
    }
}

#[derive(Clone, Copy)]
pub(super) struct RetentionLocationUpdate<'a> {
    /// The verified/attempted state the inspected location is moved to.
    pub(super) state: crate::lifecycle::RetentionLocationState,
    /// The stable detail code the stored location keeps, when it has one.
    pub(super) detail_code: Option<&'a str>,
    pub(super) verified: bool,
    pub(super) increment_attempts: bool,
}

/// Record one cleanup location outcome inside the caller's transaction.
pub(super) fn update_retention_location_in(
    connection: &rusqlite::Connection,
    now_ns: i64,
    operation_id: &str,
    location_id: &str,
    update: RetentionLocationUpdate<'_>,
) -> crate::error::Result<()> {
    let changed = connection.execute(
        "UPDATE retention_locations
         SET state = ?1, verified = ?2, detail_code = ?3, updated_at_ns = ?4,
             attempts = attempts + ?5
         WHERE operation_id = ?6 AND location_id = ?7",
        rusqlite::params![
            update.state.as_str(),
            i64::from(update.verified),
            update.detail_code,
            now_ns,
            i64::from(update.increment_attempts),
            operation_id,
            location_id,
        ],
    )?;
    if changed == 0 {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "retention location {location_id} is missing"
        )));
    }
    Ok(())
}

/// Whether the blob file at this path is a regular file right now.
fn blob_file_present(path: &std::path::Path) -> crate::error::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(crate::error::Failure::io(path, error)),
    }
}

/// Apply one kernel blob decision: only bytes no live revision needs are removed,
/// and a removal is reported only when the file really existed.
fn purge_decided_blob(
    faults: &dyn crate::injectors::FaultInjector,
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
    decision: mneme_kernel::purge::BlobDecision,
) -> crate::error::Result<(
    crate::lifecycle::BlobPurgeOutcome,
    crate::lifecycle::RetentionLocationState,
    Option<&'static str>,
)> {
    match decision {
        mneme_kernel::purge::BlobDecision::RetainShared => Ok((
            crate::lifecycle::BlobPurgeOutcome::RetainedShared,
            crate::lifecycle::RetentionLocationState::RetainedShared,
            Some("shared-live-reference"),
        )),
        mneme_kernel::purge::BlobDecision::AlreadyAbsent => Ok((
            crate::lifecycle::BlobPurgeOutcome::Absent,
            crate::lifecycle::RetentionLocationState::Absent,
            None,
        )),
        mneme_kernel::purge::BlobDecision::Purge => {
            crate::injectors::check(faults, crate::injectors::FaultPoint::BeforeRetentionPurge)?;
            let is_removed = crate::payload::remove_blob_and_gc(root, digest)?;
            crate::injectors::check(faults, crate::injectors::FaultPoint::AfterRetentionPurge)?;
            if is_removed {
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::Purged,
                    crate::lifecycle::RetentionLocationState::Purged,
                    None,
                ))
            } else {
                Ok((
                    crate::lifecycle::BlobPurgeOutcome::Absent,
                    crate::lifecycle::RetentionLocationState::Absent,
                    None,
                ))
            }
        }
    }
}

/// Split the optional digest binding from a participant file locator.
fn parse_participant_locator<'a>(
    connection: &rusqlite::Connection,
    root: &std::path::Path,
    locator: &'a str,
) -> std::result::Result<(&'a str, Option<mneme_core::ContentDigest>), &'static str> {
    let Some((path, hex)) = locator.rsplit_once('#') else {
        return Ok((locator, None));
    };
    let digest = super::recovery::digest_from_locator(connection, root, "source-blob", hex)
        .map_err(|_| "participant-locator-invalid")?;
    Ok((path, Some(digest)))
}

fn quarantine_participant_file(
    workspace_root: &std::path::Path,
    relative: &str,
) -> std::result::Result<crate::payload::QuarantineGuard, &'static str> {
    match crate::payload::quarantine_workspace_file(workspace_root, relative) {
        Ok(guard) => Ok(guard),
        Err(crate::error::Failure::PathEscapes(_)) => Err("participant-path-unsafe"),
        Err(crate::error::Failure::Io { .. }) => Err("participant-file-inaccessible"),
        Err(_) => Err("participant-file-unavailable"),
    }
}

/// Decide with the kernel over one participant file that was displaced.
///
/// A participant manages its own store, so without a planned digest the bytes
/// found at the locator are the bytes the plan removes.
fn participant_file_decision(
    guard: &crate::payload::QuarantineGuard,
    planned: Option<mneme_core::ContentDigest>,
) -> crate::error::Result<mneme_kernel::purge::WorkingDecision> {
    // The kernel ignores the planned digest for an absent or unsupported entry;
    // this placeholder only satisfies the facts struct.
    let placeholder_digest = mneme_core::ContentDigest::of_source_bytes(b"");
    debug_assert_eq!(
        placeholder_digest.algorithm(),
        mneme_core::HashAlgorithm::Blake3
    );
    let placeholder = placeholder_digest.to_kernel();
    let facts = match guard.entry() {
        None => mneme_kernel::purge::WorkingFacts {
            kind: mneme_kernel::purge::EntryKind::Absent,
            observed: None,
            planned: placeholder,
        },
        Some(file) => {
            let entry = file.read()?;
            if let crate::payload::WorkingEntry::Regular(bytes) = entry {
                let algorithm = planned
                    .map(mneme_core::ContentDigest::algorithm)
                    .unwrap_or(mneme_core::HashAlgorithm::Blake3);
                let observed = mneme_core::ContentDigest::of_source_bytes_with(&bytes, algorithm);
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Regular,
                    observed: Some(observed.to_kernel()),
                    planned: planned.unwrap_or(observed).to_kernel(),
                }
            } else if matches!(entry, crate::payload::WorkingEntry::Absent) {
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Absent,
                    observed: None,
                    planned: placeholder,
                }
            } else {
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Other,
                    observed: None,
                    planned: placeholder,
                }
            }
        }
    };
    debug_assert_eq!(
        matches!(facts.kind, mneme_kernel::purge::EntryKind::Regular),
        facts.observed.is_some()
    );
    Ok(mneme_kernel::purge::decide_working(&facts))
}

const MAX_PARTICIPANT_INVENTORY_ENTRIES: usize = 100_000;
const MAX_PARTICIPANT_INVENTORY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VECTOR_SHARD_INVENTORY_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LEXICAL_INDEX_INVENTORY_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DATALOG_STANDING_INVENTORY_FILE_BYTES: u64 = 512 * 1024 * 1024;
const VECTOR_SHARD_STORAGE_ROLE: &str = "vector-shard-projection";
const LEXICAL_INDEX_STORAGE_ROLE: &str = "lexical-recall-index-projection";
const DATALOG_STANDING_STORAGE_ROLE: &str = "datalog-standing-view-projection";
const VECTOR_SHARD_HASH_HEX_LEN: usize = 64;

struct ParticipantAuditRequest<'a> {
    operation_id: &'a str,
    location_id: &'a str,
    locator: &'a str,
    participant: &'a crate::lifecycle::RetentionParticipant,
    is_session_role_registered: bool,
    targeted_documents: &'a std::collections::BTreeSet<String>,
    participants: &'a [crate::lifecycle::RetentionParticipant],
}

struct ParticipantAudit<'a> {
    workspace_root: &'a std::path::Path,
    locator: &'a str,
    storage_role: &'a str,
    is_session_role_registered: bool,
    targeted_documents: &'a std::collections::BTreeSet<String>,
    participants: &'a [crate::lifecycle::RetentionParticipant],
}

fn participant_document_from_path(base: &str, locator: &str) -> Option<String> {
    let relative = locator
        .strip_prefix(base.trim_end_matches('/'))?
        .strip_prefix('/')?;
    let first = relative.split('/').next()?;
    let document = first.split('.').next()?;
    is_lower_hex_identity(document).then(|| document.to_owned())
}

fn is_lower_hex_identity(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_legacy_draft_name(name: &str) -> Option<&str> {
    let (document, suffix) = name.split_once(".json")?;
    if !matches!(suffix, "" | ".tmp" | ".corrupt") || !is_lower_hex_identity(document) {
        return None;
    }
    Some(document)
}

/// Whether `name` is a recognized session-draft artifact filename (`.owner.lock`
/// or a 20-digit version with `.json`, `.tmp`, or `.corrupt` extension).
pub fn is_draft_session_artifact(name: &str) -> bool {
    if name == ".owner.lock" {
        return true;
    }
    let Some((version, extension)) = name.split_once('.') else {
        return false;
    };
    version.len() == 20
        && version.bytes().all(|byte| byte.is_ascii_digit())
        && matches!(extension, "json" | "tmp" | "corrupt")
}

fn collect_known_target_participant_files(
    workspace_root: &std::path::Path,
    locator: &str,
    targeted_documents: &std::collections::BTreeSet<String>,
    is_session_role_registered: bool,
) -> Vec<String> {
    let Ok(relative_root) = crate::payload::validate_relative_path(locator) else {
        return Vec::new();
    };
    let Ok(canonical_workspace) = workspace_root.canonicalize() else {
        return Vec::new();
    };
    let Ok(Some(base)) = safe_inventory_directory(&canonical_workspace, &relative_root) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut paths = Vec::with_capacity(
        targeted_documents
            .len()
            .min(MAX_PARTICIPANT_INVENTORY_ENTRIES),
    );
    {
        let mut inventory = ParticipantInventory {
            locator,
            targeted_documents,
            is_session_role_registered,
            visited: 0,
            paths: &mut paths,
        };
        for entry in entries {
            if !inventory.charge_entry() {
                break;
            }
            let Ok(entry) = entry else {
                continue;
            };
            inventory.collect_root_entry(entry);
        }
    }
    paths
}

struct ParticipantInventory<'a> {
    locator: &'a str,
    targeted_documents: &'a std::collections::BTreeSet<String>,
    is_session_role_registered: bool,
    visited: usize,
    paths: &'a mut Vec<String>,
}

impl ParticipantInventory<'_> {
    fn charge_entry(&mut self) -> bool {
        self.visited = self.visited.saturating_add(1);
        self.visited <= MAX_PARTICIPANT_INVENTORY_ENTRIES
    }

    fn collect_root_entry(&mut self, entry: std::fs::DirEntry) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(document) = parse_legacy_draft_name(&name) {
            if self.targeted_documents.contains(document)
                && std::fs::symlink_metadata(entry.path())
                    .is_ok_and(|metadata| !metadata.file_type().is_symlink() && metadata.is_file())
            {
                self.push_path(format!("{}/{}", self.locator.trim_end_matches('/'), name));
            }
            return;
        }
        if !self.is_session_role_registered
            || !is_lower_hex_identity(&name)
            || !self.targeted_documents.contains(&name)
        {
            return;
        }
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            return;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return;
        }
        self.collect_document_sessions(&entry.path(), &name);
    }

    fn collect_document_sessions(&mut self, document_directory: &std::path::Path, document: &str) {
        let Ok(sessions) = std::fs::read_dir(document_directory) else {
            return;
        };
        for session in sessions {
            if !self.charge_entry() {
                break;
            }
            let Ok(session) = session else {
                continue;
            };
            let session_id = session.file_name().to_string_lossy().into_owned();
            if !is_lower_hex_identity(&session_id) {
                continue;
            }
            let Ok(metadata) = std::fs::symlink_metadata(session.path()) else {
                continue;
            };
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            self.collect_session_artifacts(&session.path(), document, &session_id);
        }
    }

    fn collect_session_artifacts(
        &mut self,
        session_directory: &std::path::Path,
        document: &str,
        session_id: &str,
    ) {
        let Ok(artifacts) = std::fs::read_dir(session_directory) else {
            return;
        };
        for artifact in artifacts {
            if !self.charge_entry() {
                break;
            }
            let Ok(artifact) = artifact else {
                continue;
            };
            let artifact_name = artifact.file_name().to_string_lossy().into_owned();
            if !is_draft_session_artifact(&artifact_name) {
                continue;
            }
            let Ok(metadata) = std::fs::symlink_metadata(artifact.path()) else {
                continue;
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                continue;
            }
            self.push_path(format!(
                "{}/{}/{}/{}",
                self.locator.trim_end_matches('/'),
                document,
                session_id,
                artifact_name
            ));
        }
    }

    fn push_path(&mut self, path: String) {
        if self.paths.len() == self.paths.capacity() {
            self.paths
                .reserve(self.visited.saturating_sub(self.paths.len()));
        }
        self.paths.push(path);
    }
}

fn audit_document_participant(
    audit: ParticipantAudit<'_>,
) -> std::result::Result<(), &'static str> {
    let ParticipantAudit {
        workspace_root,
        locator,
        storage_role,
        is_session_role_registered,
        targeted_documents,
        participants,
    } = audit;
    if !matches!(
        storage_role,
        "document-keyed-files" | "document-session-files"
    ) {
        return Err("participant-inventory-incomplete");
    }
    let relative = crate::payload::validate_relative_path(locator)
        .map_err(|_| "participant-inventory-incomplete")?;
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|_| "participant-inventory-incomplete")?;
    let parent_relative = relative
        .parent()
        .ok_or("participant-inventory-incomplete")?;
    let Some(parent) = safe_inventory_directory(&canonical_root, parent_relative)? else {
        return Ok(());
    };
    let mut visited = 0_usize;
    audit_registered_participant_siblings(&parent, parent_relative, participants, &mut visited)?;
    let Some(base) = safe_inventory_directory(&canonical_root, &relative)? else {
        return Ok(());
    };
    let has_targeted_file_remains = audit_participant_document_entries(
        &base,
        is_session_role_registered,
        targeted_documents,
        &mut visited,
    )?;
    if has_targeted_file_remains {
        return Err("participant-files-remain");
    }
    Ok(())
}

fn audit_participant_document_entries(
    base: &std::path::Path,
    is_session_role_registered: bool,
    targeted_documents: &std::collections::BTreeSet<String>,
    visited: &mut usize,
) -> std::result::Result<bool, &'static str> {
    let mut has_targeted_file_remains = false;
    for entry in std::fs::read_dir(base).map_err(|_| "participant-inventory-incomplete")? {
        charge_participant_entry(visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        if let Some(document) = parse_legacy_draft_name(&name) {
            let metadata = std::fs::symlink_metadata(entry.path())
                .map_err(|_| "participant-inventory-incomplete")?;
            inspect_participant_file(&entry.path(), &metadata)?;
            has_targeted_file_remains |= targeted_documents.contains(document);
            continue;
        }
        if !is_lower_hex_identity(&name) {
            return Err("participant-inventory-incomplete");
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("participant-inventory-incomplete");
        }
        if is_session_role_registered {
            has_targeted_file_remains |= audit_session_directory(
                &entry.path(),
                targeted_documents.contains(&name),
                visited,
            )?;
        } else {
            let mut children =
                std::fs::read_dir(entry.path()).map_err(|_| "participant-inventory-incomplete")?;
            if children
                .next()
                .transpose()
                .map_err(|_| "participant-inventory-incomplete")?
                .is_some()
            {
                return Err("participant-inventory-incomplete");
            }
        }
    }
    Ok(has_targeted_file_remains)
}

fn audit_registered_participant_siblings(
    parent: &std::path::Path,
    parent_relative: &std::path::Path,
    participants: &[crate::lifecycle::RetentionParticipant],
    visited: &mut usize,
) -> std::result::Result<(), &'static str> {
    let registered_siblings = participants
        .iter()
        .filter_map(|participant| {
            let path =
                crate::payload::validate_relative_path(&participant.inventory_locator).ok()?;
            (path.parent() == Some(parent_relative))
                .then(|| path.file_name()?.to_str().map(str::to_owned))
                .flatten()
        })
        .collect::<std::collections::BTreeSet<_>>();
    for entry in std::fs::read_dir(parent).map_err(|_| "participant-inventory-incomplete")? {
        charge_participant_entry(visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        if !registered_siblings.contains(&name) {
            return Err("participant-inventory-incomplete");
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("participant-inventory-incomplete");
        }
    }
    Ok(())
}

fn safe_inventory_directory(
    workspace_root: &std::path::Path,
    relative: &std::path::Path,
) -> std::result::Result<Option<std::path::PathBuf>, &'static str> {
    let mut current = workspace_root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err("participant-inventory-incomplete");
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err("participant-inventory-incomplete");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("participant-inventory-incomplete"),
        }
    }
    let canonical = current
        .canonicalize()
        .map_err(|_| "participant-inventory-incomplete")?;
    if !canonical.starts_with(workspace_root) {
        return Err("participant-inventory-incomplete");
    }
    Ok(Some(canonical))
}

fn audit_session_directory(
    document_directory: &std::path::Path,
    targeted_document: bool,
    visited: &mut usize,
) -> std::result::Result<bool, &'static str> {
    let mut has_targeted_file_remains = false;
    for entry in
        std::fs::read_dir(document_directory).map_err(|_| "participant-inventory-incomplete")?
    {
        charge_participant_entry(visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let session = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        if !is_lower_hex_identity(&session) {
            return Err("participant-inventory-incomplete");
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err("participant-inventory-incomplete");
        }
        for artifact in
            std::fs::read_dir(entry.path()).map_err(|_| "participant-inventory-incomplete")?
        {
            charge_participant_entry(visited)?;
            let artifact = artifact.map_err(|_| "participant-inventory-incomplete")?;
            let name = artifact
                .file_name()
                .into_string()
                .map_err(|_| "participant-inventory-incomplete")?;
            if !is_draft_session_artifact(&name) {
                return Err("participant-inventory-incomplete");
            }
            let metadata = std::fs::symlink_metadata(artifact.path())
                .map_err(|_| "participant-inventory-incomplete")?;
            inspect_participant_file(&artifact.path(), &metadata)?;
            if name == ".owner.lock" && metadata.len() != 0 {
                return Err("participant-inventory-incomplete");
            }
            has_targeted_file_remains |= targeted_document;
        }
    }
    Ok(has_targeted_file_remains)
}

fn audit_vector_shard_participant(
    workspace_root: &std::path::Path,
    locator: &str,
    participants: &[crate::lifecycle::RetentionParticipant],
    registered_hashes: &std::collections::BTreeMap<String, bool>,
    targeted_files: &std::collections::BTreeSet<String>,
) -> std::result::Result<(), &'static str> {
    let relative = crate::payload::validate_relative_path(locator)
        .map_err(|_| "participant-inventory-incomplete")?;
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|_| "participant-inventory-incomplete")?;
    let parent_relative = relative
        .parent()
        .ok_or("participant-inventory-incomplete")?;
    let Some(parent) = safe_inventory_directory(&canonical_root, parent_relative)? else {
        return Ok(());
    };
    let mut visited = 0_usize;
    audit_registered_participant_siblings(&parent, parent_relative, participants, &mut visited)?;
    let Some(base) = safe_inventory_directory(&canonical_root, &relative)? else {
        return Ok(());
    };
    let base_str = locator.trim_end_matches('/');
    let mut has_stale_or_targeted_remains = false;
    for entry in std::fs::read_dir(&base).map_err(|_| "participant-inventory-incomplete")? {
        charge_participant_entry(&mut visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        let Some(scope_hash) = parse_vector_shard_filename(&name) else {
            return Err("participant-inventory-incomplete");
        };
        let Some(&is_current_generation) = registered_hashes.get(scope_hash) else {
            return Err("participant-inventory-incomplete");
        };
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_VECTOR_SHARD_INVENTORY_FILE_BYTES
        {
            return Err("participant-inventory-incomplete");
        }
        std::fs::File::open(entry.path()).map_err(|_| "participant-inventory-incomplete")?;
        let rel_path = format!("{base_str}/{name}");
        if !is_current_generation || targeted_files.contains(&rel_path) {
            has_stale_or_targeted_remains = true;
        }
    }
    if has_stale_or_targeted_remains {
        return Err("participant-files-remain");
    }
    Ok(())
}

fn parse_vector_shard_participant_hash(name: &str) -> Option<&str> {
    let hash = name.strip_prefix("vector-shard:")?;
    is_lower_hex_hash(hash).then_some(hash)
}

fn parse_lexical_index_participant_hash(name: &str) -> Option<&str> {
    let hash = name.strip_prefix("lexical-recall:")?;
    is_lower_hex_hash(hash).then_some(hash)
}

fn parse_datalog_standing_participant_hash(name: &str) -> Option<&str> {
    let hash = name.strip_prefix("datalog-standing:")?;
    is_lower_hex_hash(hash).then_some(hash)
}

fn is_datalog_standing_artifact(name: &str) -> bool {
    if let Some(stem) = name.strip_suffix(".dsv") {
        if is_lower_hex_hash(stem) {
            return true;
        }
        return stem.starts_with(".tmp-");
    }
    false
}

fn audit_datalog_standing_participant(
    workspace_root: &std::path::Path,
    locator: &str,
    participants: &[crate::lifecycle::RetentionParticipant],
    any_current: bool,
    targeted_files: &std::collections::BTreeSet<String>,
) -> std::result::Result<(), &'static str> {
    let relative = crate::payload::validate_relative_path(locator)
        .map_err(|_| "participant-inventory-incomplete")?;
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|_| "participant-inventory-incomplete")?;
    let parent_relative = relative
        .parent()
        .ok_or("participant-inventory-incomplete")?;
    let Some(parent) = safe_inventory_directory(&canonical_root, parent_relative)? else {
        return Ok(());
    };
    let mut visited = 0_usize;
    audit_registered_participant_siblings(&parent, parent_relative, participants, &mut visited)?;
    let Some(base) = safe_inventory_directory(&canonical_root, &relative)? else {
        return Ok(());
    };
    let base_str = locator.trim_end_matches('/');
    let mut has_stale_or_targeted_remains = false;
    for entry in std::fs::read_dir(&base).map_err(|_| "participant-inventory-incomplete")? {
        charge_participant_entry(&mut visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        if !is_datalog_standing_artifact(&name) || name.starts_with('.') {
            return Err("participant-inventory-incomplete");
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_DATALOG_STANDING_INVENTORY_FILE_BYTES
        {
            return Err("participant-inventory-incomplete");
        }
        std::fs::File::open(entry.path()).map_err(|_| "participant-inventory-incomplete")?;
        let rel_path = format!("{base_str}/{name}");
        if !any_current || targeted_files.contains(&rel_path) {
            has_stale_or_targeted_remains = true;
        }
    }
    if has_stale_or_targeted_remains {
        return Err("participant-files-remain");
    }
    Ok(())
}

fn is_lexical_index_root_artifact(name: &str) -> bool {
    matches!(name, "meta.bin" | "tombstone.bin")
        || (name.starts_with('.') && name.contains(".tmp."))
}

fn is_lexical_segment_artifact(name: &str) -> bool {
    if let Some(stem) = name
        .strip_prefix("seg-")
        .and_then(|s| s.strip_suffix(".bin"))
    {
        return !stem.is_empty() && stem.bytes().all(|byte| byte.is_ascii_digit());
    }
    name.starts_with('.') && name.contains(".tmp.")
}

fn audit_lexical_index_participant(
    workspace_root: &std::path::Path,
    locator: &str,
    participants: &[crate::lifecycle::RetentionParticipant],
    registered_hashes: &std::collections::BTreeMap<String, bool>,
    targeted_files: &std::collections::BTreeSet<String>,
) -> std::result::Result<(), &'static str> {
    let relative = crate::payload::validate_relative_path(locator)
        .map_err(|_| "participant-inventory-incomplete")?;
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|_| "participant-inventory-incomplete")?;
    let parent_relative = relative
        .parent()
        .ok_or("participant-inventory-incomplete")?;
    let Some(parent) = safe_inventory_directory(&canonical_root, parent_relative)? else {
        return Ok(());
    };
    let mut visited = 0_usize;
    audit_registered_participant_siblings(&parent, parent_relative, participants, &mut visited)?;
    let Some(base) = safe_inventory_directory(&canonical_root, &relative)? else {
        return Ok(());
    };
    let base_str = locator.trim_end_matches('/');
    let mut has_stale_or_targeted_remains = false;
    for entry in std::fs::read_dir(&base).map_err(|_| "participant-inventory-incomplete")? {
        charge_participant_entry(&mut visited)?;
        let entry = entry.map_err(|_| "participant-inventory-incomplete")?;
        let scope_hash = entry
            .file_name()
            .into_string()
            .map_err(|_| "participant-inventory-incomplete")?;
        if !is_lower_hex_hash(&scope_hash) {
            return Err("participant-inventory-incomplete");
        }
        let Some(&is_current_generation) = registered_hashes.get(&scope_hash) else {
            return Err("participant-inventory-incomplete");
        };
        let scope_meta = std::fs::symlink_metadata(entry.path())
            .map_err(|_| "participant-inventory-incomplete")?;
        if scope_meta.file_type().is_symlink() || !scope_meta.is_dir() {
            return Err("participant-inventory-incomplete");
        }
        if !is_current_generation {
            has_stale_or_targeted_remains = true;
        }
        for child in
            std::fs::read_dir(entry.path()).map_err(|_| "participant-inventory-incomplete")?
        {
            charge_participant_entry(&mut visited)?;
            let child = child.map_err(|_| "participant-inventory-incomplete")?;
            let child_name = child
                .file_name()
                .into_string()
                .map_err(|_| "participant-inventory-incomplete")?;
            let child_meta = std::fs::symlink_metadata(child.path())
                .map_err(|_| "participant-inventory-incomplete")?;
            if child_meta.file_type().is_symlink() {
                return Err("participant-inventory-incomplete");
            }
            if child_name == "lexical" && child_meta.is_dir() {
                for seg in std::fs::read_dir(child.path())
                    .map_err(|_| "participant-inventory-incomplete")?
                {
                    charge_participant_entry(&mut visited)?;
                    let seg = seg.map_err(|_| "participant-inventory-incomplete")?;
                    let seg_name = seg
                        .file_name()
                        .into_string()
                        .map_err(|_| "participant-inventory-incomplete")?;
                    if !is_lexical_segment_artifact(&seg_name) || seg_name.starts_with('.') {
                        return Err("participant-inventory-incomplete");
                    }
                    let seg_meta = std::fs::symlink_metadata(seg.path())
                        .map_err(|_| "participant-inventory-incomplete")?;
                    if seg_meta.file_type().is_symlink()
                        || !seg_meta.is_file()
                        || seg_meta.len() > MAX_LEXICAL_INDEX_INVENTORY_FILE_BYTES
                    {
                        return Err("participant-inventory-incomplete");
                    }
                    std::fs::File::open(seg.path())
                        .map_err(|_| "participant-inventory-incomplete")?;
                    let rel_path = format!("{base_str}/{scope_hash}/lexical/{seg_name}");
                    if !is_current_generation || targeted_files.contains(&rel_path) {
                        has_stale_or_targeted_remains = true;
                    }
                }
            } else if matches!(child_name.as_str(), "meta.bin" | "tombstone.bin")
                && child_meta.is_file()
                && child_meta.len() <= MAX_LEXICAL_INDEX_INVENTORY_FILE_BYTES
            {
                std::fs::File::open(child.path())
                    .map_err(|_| "participant-inventory-incomplete")?;
                let rel_path = format!("{base_str}/{scope_hash}/{child_name}");
                if !is_current_generation || targeted_files.contains(&rel_path) {
                    has_stale_or_targeted_remains = true;
                }
            } else {
                return Err("participant-inventory-incomplete");
            }
        }
    }
    if has_stale_or_targeted_remains {
        return Err("participant-files-remain");
    }
    Ok(())
}

fn parse_vector_shard_filename(name: &str) -> Option<&str> {
    let hash = name.strip_prefix("scope-")?.strip_suffix(".mvec")?;
    is_lower_hex_hash(hash).then_some(hash)
}

fn parse_vector_shard_temp_filename(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(".scope-")?;
    let (hash, _tail) = rest.split_once(".mvec.tmp.")?;
    is_lower_hex_hash(hash).then_some(hash)
}

fn is_lower_hex_hash(text: &str) -> bool {
    text.len() == VECTOR_SHARD_HASH_HEX_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn inspect_participant_file(
    path: &std::path::Path,
    metadata: &std::fs::Metadata,
) -> std::result::Result<(), &'static str> {
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_PARTICIPANT_INVENTORY_FILE_BYTES
    {
        return Err("participant-inventory-incomplete");
    }
    std::fs::File::open(path).map_err(|_| "participant-inventory-incomplete")?;
    Ok(())
}

fn charge_participant_entry(visited: &mut usize) -> std::result::Result<(), &'static str> {
    *visited = visited.saturating_add(1);
    if *visited > MAX_PARTICIPANT_INVENTORY_ENTRIES {
        return Err("participant-inventory-bound-exceeded");
    }
    Ok(())
}

/// Whether any ledger cell holds bytes with one of the targeted payload digests.
///
/// The ledger is meant to hold identifiers, kinds, scopes and digests only, so
/// a cell whose exact bytes hash to a targeted payload digest means a payload
/// copy survived in SQLite. Every table is scanned under a fixed cell bound;
/// exceeding the bound fails closed rather than claiming the ledger is clean.
fn ledger_holds_targets(
    connection: &rusqlite::Connection,
    targets: &std::collections::BTreeSet<[u8; 32]>,
) -> crate::error::Result<bool> {
    if targets.is_empty() {
        return Ok(false);
    }
    let mut statement =
        connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let max_cells = 1_000_000_usize;
    let mut visited = 0_usize;
    for table in tables {
        let quoted = format!("\"{}\"", table.replace('"', "\"\""));
        let mut rows = connection.prepare(&format!("SELECT * FROM {quoted}"))?;
        let columns = rows.column_count();
        let mut result = rows.query([])?;
        while let Some(row) = result.next()? {
            for index in 0..columns {
                let value: rusqlite::types::Value = row.get(index)?;
                let bytes = match &value {
                    rusqlite::types::Value::Text(text) => Some(text.as_bytes()),
                    rusqlite::types::Value::Blob(bytes) => Some(bytes.as_slice()),
                    rusqlite::types::Value::Null
                    | rusqlite::types::Value::Integer(_)
                    | rusqlite::types::Value::Real(_) => None,
                };
                let Some(bytes) = bytes else {
                    continue;
                };
                visited = visited.saturating_add(1);
                if visited > max_cells {
                    return Err(crate::error::Failure::UnsupportedLayout(
                        "ledger inspection exceeds its cell bound".to_owned(),
                    ));
                }
                if targets.contains(&crate::payload::sha256(bytes))
                    || targets.contains(&crate::payload::blake3(bytes))
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Purge one working copy by displacing it and deciding over its exact bytes.
///
/// A displaced entry that is not the planned content, or that is not a regular
/// file, is put back and reported instead of being deleted.
pub(super) fn purge_working_copy(
    root: &std::path::Path,
    relative: &str,
    digest: mneme_core::ContentDigest,
) -> crate::error::Result<(
    crate::lifecycle::RetentionLocationState,
    Option<&'static str>,
)> {
    debug_assert!(!root.as_os_str().is_empty());
    debug_assert!(!relative.is_empty());
    let mut guard = crate::payload::quarantine_working_file(root, relative)?;
    let planned = digest.to_kernel();
    let facts = match guard.entry() {
        None => mneme_kernel::purge::WorkingFacts {
            kind: mneme_kernel::purge::EntryKind::Absent,
            observed: None,
            planned,
        },
        Some(file) => {
            let entry = file.read()?;
            if let crate::payload::WorkingEntry::Regular(bytes) = entry {
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Regular,
                    observed: Some(
                        mneme_core::ContentDigest::of_source_bytes_with(&bytes, digest.algorithm())
                            .to_kernel(),
                    ),
                    planned,
                }
            } else if matches!(entry, crate::payload::WorkingEntry::Absent) {
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Absent,
                    observed: None,
                    planned,
                }
            } else {
                mneme_kernel::purge::WorkingFacts {
                    kind: mneme_kernel::purge::EntryKind::Other,
                    observed: None,
                    planned,
                }
            }
        }
    };
    match mneme_kernel::purge::decide_working(&facts) {
        mneme_kernel::purge::WorkingDecision::Purge => {
            guard.discard()?;
            Ok((crate::lifecycle::RetentionLocationState::Purged, None))
        }
        mneme_kernel::purge::WorkingDecision::AlreadyAbsent => {
            guard.restore()?;
            Ok((crate::lifecycle::RetentionLocationState::Absent, None))
        }
        mneme_kernel::purge::WorkingDecision::ExternalEdit => {
            guard.restore()?;
            Ok((
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("external-edit-present"),
            ))
        }
        mneme_kernel::purge::WorkingDecision::Unsupported => {
            guard.restore()?;
            Ok((
                crate::lifecycle::RetentionLocationState::Unavailable,
                Some("not-a-regular-file"),
            ))
        }
    }
}

#[cfg(feature = "trace-spec")]
fn emit_purge_trace(
    digest: mneme_core::ContentDigest,
    outcome: crate::lifecycle::BlobPurgeOutcome,
) {
    let outcome_label = if outcome == crate::lifecycle::BlobPurgeOutcome::Purged {
        "purged"
    } else if outcome == crate::lifecycle::BlobPurgeOutcome::RetainedShared {
        "retained"
    } else {
        "absent"
    };
    crate::trace::emit(crate::trace::Event::PurgeBlob(
        crate::trace::PurgeBlobData {
            blob: digest.to_hex(),
            outcome: outcome_label.to_owned(),
            leaked_chunks: 0,
            is_cache_invalidated: outcome == crate::lifecycle::BlobPurgeOutcome::Purged,
        },
    ));
}

//! Verified per-revision reuse and on-demand snapshot reads.
//!
//! A revision's verified state is the membership set its ledger rows name, the
//! result of reconstructing its manifest against the committed digest, and its
//! snapshot index. None of it depends on payload bytes, so it is computed once
//! per [`RevisionKey`] and kept in the handle's verified-fact cache (or the
//! [`super::SharedRecordCache`] the handle shares), together with the complete
//! [`super::Snapshot`] the first full read assembled from it.
//!
//! The key is the workspace genesis, the revision, the eligibility generation
//! and the [`CustodyState`] read from the ledger inside the read transaction, so
//! a barrier, a restore marker, a suppression change or a key puncture changes
//! the key and the next read never reuses state verified before it.
//!
//! What a reuse re-checks: every reuse reads the generation and the custody
//! state live from the ledger, refuses a pending restore, and confirms with one
//! metadata call per payload that every record blob and every required retained
//! source still has the file identity it had when its bytes were hashed. A
//! removed or rewritten payload therefore fails the reuse, and the read falls
//! back to a full load that reports today's exact error. In-place corruption that
//! preserves length and modification time is found by a cold read in another
//! process or by [`super::Workspace::scrub_workspace`], as before.
//!
//! [`SnapshotHandle`] serves reads on demand from the verified membership: one
//! record, the records of one kind or a record-identity range load and verify
//! only those payloads, and a full scan is charged to an explicit
//! [`ScanBudget`].

use sha2::Digest;

/// Most verified revisions one cache keeps.
///
/// A read pattern touches the head and a few historical pins; the bound keeps a
/// handle that walks history from pinning one full snapshot per revision.
const MAX_CACHED_REVISIONS: usize = 8;

/// Most complete snapshots one cache keeps.
///
/// A full snapshot holds a decoded copy of every visible record, so far fewer
/// are kept than memberships: the head and one pinned revision. Older ones keep
/// their payload-independent membership, so a handle read on them still avoids
/// a membership rebuild.
const MAX_CACHED_SNAPSHOTS: usize = 2;

/// Counters of the read work one workspace handle performed.
///
/// The counters are per handle and monotonic, so a caller measures one
/// operation by comparing the trace before and after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadTrace {
    /// Full snapshots assembled by loading every record of a revision.
    pub snapshot_builds: u64,
    /// Full snapshots served from the verified-revision cache.
    pub snapshot_reuses: u64,
    /// Verified memberships built from the ledger (membership set, manifest
    /// check and snapshot index).
    pub membership_builds: u64,
    /// Record envelopes loaded and verified against their ledger rows by any
    /// read: snapshots, on-demand handle reads, histories and deltas.
    pub records_loaded: u64,
}

/// The custody facts a verified read is bound to.
///
/// Every field is read from the ledger, never from a handle, so a marker or a
/// puncture another handle or process wrote is observed by the next read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyState {
    /// Whether a restore is waiting for its retention ledger to be applied.
    pub is_restore_pending: bool,
    /// Digest of every retention suppression row, in a canonical order.
    pub suppression_digest: [u8; 32],
    /// Digest of every recorded key-puncture barrier, in a canonical order.
    pub puncture_digest: [u8; 32],
}

/// The identity one verified revision state is cached under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RevisionKey {
    genesis: mneme_core::WorkspaceRevisionId,
    revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    custody: CustodyState,
}

/// One visible record revision of a verified membership.
struct MemberRow {
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    kind: mneme_core::RecordKind,
    envelope_digest: Vec<u8>,
    payload_digest: Vec<u8>,
    full_digest: Vec<u8>,
}

/// The payload-independent verified state of one committed revision.
pub(super) struct VerifiedRevision {
    row: super::RevisionRow,
    generation: u64,
    /// Visible (not forgotten) members, in the order a full snapshot lists them.
    members: Vec<MemberRow>,
    /// The number of visible members, counted when they were verified.
    member_count: u64,
    by_record: std::collections::BTreeMap<mneme_core::RecordId, Vec<usize>>,
    by_kind: std::collections::BTreeMap<mneme_core::RecordKind, Vec<usize>>,
    /// Ledger facts of every member's record blob, so a load needs no
    /// per-record algorithm statement.
    blobs: super::BlobIndex,
    index: mneme_core::SnapshotIndex,
}

/// One full snapshot and the payload identities its reuse re-checks.
pub(super) struct CachedSnapshot {
    snapshot: super::Snapshot,
    records: Vec<mneme_core::ContentDigest>,
    sources: Vec<(mneme_core::ContentDigest, u64)>,
}

struct CachedRevision {
    key: RevisionKey,
    membership: Option<std::sync::Arc<VerifiedRevision>>,
    snapshot: Option<std::sync::Arc<CachedSnapshot>>,
}

/// A bounded, most-recently-used cache of verified revision states.
#[derive(Default)]
pub(super) struct RevisionCache {
    entries: std::collections::VecDeque<CachedRevision>,
}

impl RevisionCache {
    /// Move the entry for `key` to the front and return it.
    fn touch(&mut self, key: &RevisionKey) -> Option<&mut CachedRevision> {
        let position = self.entries.iter().position(|entry| entry.key == *key)?;
        let entry = self.entries.remove(position)?;
        self.entries.push_front(entry);
        self.entries.front_mut()
    }

    /// The entry for `key`, created at the front when absent; the least
    /// recently used entries beyond the bound are evicted.
    fn entry(&mut self, key: RevisionKey) -> Option<&mut CachedRevision> {
        if self.touch(&key).is_none() {
            self.entries.push_front(CachedRevision {
                key,
                membership: None,
                snapshot: None,
            });
            self.entries.truncate(MAX_CACHED_REVISIONS);
        }
        self.entries.front_mut()
    }

    pub(super) fn membership(
        &mut self,
        key: &RevisionKey,
    ) -> Option<std::sync::Arc<VerifiedRevision>> {
        self.touch(key)?.membership.clone()
    }

    pub(super) fn snapshot(&mut self, key: &RevisionKey) -> Option<std::sync::Arc<CachedSnapshot>> {
        self.touch(key)?.snapshot.clone()
    }

    pub(super) fn store_membership(
        &mut self,
        key: RevisionKey,
        membership: std::sync::Arc<VerifiedRevision>,
    ) {
        if let Some(entry) = self.entry(key) {
            entry.membership = Some(membership);
        }
    }

    pub(super) fn store_snapshot(
        &mut self,
        key: RevisionKey,
        snapshot: std::sync::Arc<CachedSnapshot>,
    ) {
        if let Some(entry) = self.entry(key) {
            entry.snapshot = Some(snapshot);
        }
        // The entry just stored is at the front, so the most recently used
        // snapshots are the ones kept.
        let mut kept = 0_usize;
        for entry in &mut self.entries {
            if entry.snapshot.is_some() {
                kept = kept.saturating_add(1);
                if kept > MAX_CACHED_SNAPSHOTS {
                    entry.snapshot = None;
                }
            }
        }
    }

    /// Drop the full snapshot cached for `key`, keeping its membership.
    pub(super) fn forget_snapshot(&mut self, key: &RevisionKey) {
        if let Some(entry) = self.touch(key) {
            entry.snapshot = None;
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    /// Drop every cached full snapshot, keeping the payload-independent
    /// memberships.
    pub(super) fn forget_snapshots(&mut self) {
        for entry in &mut self.entries {
            entry.snapshot = None;
        }
    }
}

impl VerifiedRevision {
    fn new(
        row: super::RevisionRow,
        generation: u64,
        members: Vec<MemberRow>,
        blobs: super::BlobIndex,
        index: mneme_core::SnapshotIndex,
    ) -> crate::error::Result<Self> {
        let member_count = u64::try_from(members.len())
            .map_err(|_| crate::error::Failure::ValueOutOfRange("snapshot member count"))?;
        let mut by_record: std::collections::BTreeMap<_, Vec<usize>> =
            std::collections::BTreeMap::new();
        let mut by_kind: std::collections::BTreeMap<_, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (position, member) in members.iter().enumerate() {
            by_record
                .entry(member.record_id)
                .or_default()
                .push(position);
            by_kind.entry(member.kind).or_default().push(position);
        }
        Ok(VerifiedRevision {
            row,
            generation,
            members,
            member_count,
            by_record,
            by_kind,
            blobs,
            index,
        })
    }

    /// The load input for one member.
    fn input(
        &self,
        position: usize,
    ) -> crate::error::Result<super::VerifiedRecordEnvelopeInput<'_>> {
        let member = self.members.get(position).ok_or_else(member_out_of_range)?;
        Ok(super::VerifiedRecordEnvelopeInput {
            record_id: member.record_id,
            revision_id: member.revision_id,
            kind: member.kind,
            envelope_digest: &member.envelope_digest,
            payload_digest: &member.payload_digest,
            full_digest: &member.full_digest,
            revision: self.row.revision,
            generation: self.generation,
            lengths: &self.blobs,
        })
    }

    /// The content digest of one member's record blob, as a load names it.
    fn record_digest(&self, position: usize) -> crate::error::Result<mneme_core::ContentDigest> {
        let member = self.members.get(position).ok_or_else(member_out_of_range)?;
        let algorithm = super::digest_32(&member.full_digest)
            .ok()
            .and_then(|key| self.blobs.get(&key).map(|entry| entry.0.algorithm()))
            .unwrap_or(mneme_core::HashAlgorithm::Sha256);
        super::digest_with(
            &member.envelope_digest,
            algorithm.symbol(),
            "preserves-canonical-binary-v1",
            "full-record",
            self.row.revision,
        )
    }

    fn all_positions(&self) -> Vec<usize> {
        (0..self.members.len()).collect()
    }
}

/// The refusal for a member position the verified membership does not hold.
fn member_out_of_range() -> crate::error::Failure {
    crate::error::Failure::InvalidCommand("snapshot member is out of range".to_owned())
}

/// The canonical digest of every row one custody statement selects.
///
/// Every selected column is an SQL `quote(...)` literal, so each value hashes
/// as one length-prefixed text that also names its storage type.
fn rows_digest(
    connection: &rusqlite::Connection,
    table: &'static str,
    sql: &str,
) -> crate::error::Result<[u8; 32]> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(table.as_bytes());
    if !super::table_exists(connection, table)? {
        return Ok(hasher.finalize().into());
    }
    let mut statement = connection.prepare_cached(sql)?;
    let columns = statement.column_count();
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        for column in 0..columns {
            let literal = row
                .get_ref(column)?
                .as_bytes()
                .map_err(rusqlite::Error::from)?;
            let length = u64::try_from(literal.len())
                .map_err(|_| crate::error::Failure::ValueOutOfRange("custody value length"))?;
            hasher.update(length.to_le_bytes());
            hasher.update(literal);
        }
    }
    Ok(hasher.finalize().into())
}

/// The custody state the ledger records, read on the caller's connection.
pub(super) fn custody_state_in(
    connection: &rusqlite::Connection,
) -> crate::error::Result<CustodyState> {
    let is_restore_pending = super::meta_blob_optional(connection, super::META_RESTORE_PENDING)?
        .is_some_and(|value| !value.is_empty());
    let suppression_digest = rows_digest(
        connection,
        "retention_suppressions",
        "SELECT quote(operation_id), quote(target_id), quote(target_revision),
                quote(target_kind), quote(mode), quote(content_digest), quote(generation)
         FROM retention_suppressions
         ORDER BY operation_id, target_id, target_revision",
    )?;
    let puncture_digest = rows_digest(
        connection,
        "retention_punctures",
        "SELECT quote(scope), quote(key_slot), quote(generation), quote(digest)
         FROM retention_punctures
         ORDER BY scope, key_slot",
    )?;
    Ok(CustodyState {
        is_restore_pending,
        suppression_digest,
        puncture_digest,
    })
}

/// The refusal a pending restore imposes on every read.
fn restore_pending_failure() -> crate::error::Failure {
    crate::error::Failure::MissingRetentionState {
        reason: "restored workspace has not applied the current suppression ledger".to_owned(),
    }
}

/// Decode one membership row into a visible member, or `None` when forgotten.
fn member_row(
    entry: super::MembershipEntry,
    manifest: &mut std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        crate::catalog::ManifestRecord,
    >,
    forgotten: &super::sweep::ForgottenSuppressions,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Option<MemberRow>> {
    let (record_id, revision_id, kind) = super::membership_record(&entry, revision)?;
    super::insert_manifest_record(manifest, record_id, revision_id, kind, revision)?;
    if forgotten.matches(record_id, revision_id) {
        return Ok(None);
    }
    let (_, _, _, envelope_digest, payload_digest, full_digest) = entry;
    Ok(Some(MemberRow {
        record_id,
        revision_id,
        kind,
        envelope_digest,
        payload_digest,
        full_digest,
    }))
}

/// Build one revision's verified membership from the ledger alone.
fn verified_revision_in(
    connection: &rusqlite::Connection,
    row: &super::RevisionRow,
    generation: u64,
) -> crate::error::Result<VerifiedRevision> {
    let revision = row.revision;
    let forgotten = super::sweep::forgotten_suppressions_in(connection)?;
    let entries = super::membership_entries(connection, row.sequence, None)?;
    let mut manifest = std::collections::BTreeMap::new();
    let mut members = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(member) = member_row(entry, &mut manifest, &forgotten, revision)? {
            members.push(member);
        }
    }
    // The committed manifest identity binds the complete record set, so a
    // membership row that was added, removed or left open cannot match it.
    super::reconstructed_manifest(connection, row, manifest.into_values().collect())?;
    let frontier = members
        .iter()
        .map(|member| (member.record_id, member.kind, member.revision_id))
        .collect::<Vec<_>>();
    let index = super::snapshot_index(connection, &frontier, revision, row.sequence, &forgotten)?;
    let keys = members
        .iter()
        .map(|member| super::digest_32(&member.full_digest))
        .collect::<crate::error::Result<std::collections::BTreeSet<_>>>()?;
    let blobs = super::publishing::blob_lengths_for(connection, &keys)?;
    VerifiedRevision::new(row.clone(), generation, members, blobs, index)
}

/// The records one served load returns and the identities it verified.
struct ServedRecords {
    records: Vec<mneme_core::RecordEnvelope>,
    digests: Vec<mneme_core::ContentDigest>,
    sources: Vec<(mneme_core::ContentDigest, u64)>,
}

impl super::Workspace {
    /// The read work this handle performed since it was opened.
    pub fn read_trace(&self) -> ReadTrace {
        self.trace.get()
    }

    pub(super) fn count(&self, update: impl FnOnce(&mut ReadTrace)) {
        let mut trace = self.trace.get();
        update(&mut trace);
        self.trace.set(trace);
    }

    /// The cache key of one revision, read on the caller's transaction.
    ///
    /// A pending restore is refused here, from the ledger, so a marker another
    /// handle wrote stops this handle's reads too.
    fn revision_key_in(
        &self,
        connection: &rusqlite::Connection,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<RevisionKey> {
        let custody = custody_state_in(connection)?;
        if custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        Ok(RevisionKey {
            genesis: super::read_genesis(connection)?,
            revision,
            generation,
            custody,
        })
    }

    /// The verified membership for `key`, built once and then reused.
    fn membership_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        key: RevisionKey,
    ) -> crate::error::Result<std::sync::Arc<VerifiedRevision>> {
        let facts = self.facts();
        if let Some(membership) = facts.cached_membership(&key) {
            return Ok(membership);
        }
        let membership =
            std::sync::Arc::new(verified_revision_in(connection, row, key.generation)?);
        self.count(|trace| trace.membership_builds = trace.membership_builds.saturating_add(1));
        facts.store_membership(key, std::sync::Arc::clone(&membership));
        Ok(membership)
    }

    /// Load and verify the members at `positions`, then the retained sources
    /// those records still require.
    fn serve_members_in(
        &self,
        connection: &rusqlite::Connection,
        membership: &VerifiedRevision,
        positions: &[usize],
    ) -> crate::error::Result<ServedRecords> {
        let mut records = Vec::with_capacity(positions.len());
        let mut digests = Vec::with_capacity(positions.len());
        for position in positions {
            let input = membership.input(*position)?;
            records.push(self.load_verified_record_envelope(input, super::PayloadCheck::Cached)?);
            digests.push(membership.record_digest(*position)?);
        }
        let sources = self.verify_served_sources_in(connection, membership, &records)?;
        Ok(ServedRecords {
            records,
            digests,
            sources,
        })
    }

    /// Verify the retained sources the served records still require.
    ///
    /// A full load decides availability from the current state of every source;
    /// a partial load reads the current state of the served sources only, so
    /// the work follows the request.
    fn verify_served_sources_in(
        &self,
        connection: &rusqlite::Connection,
        membership: &VerifiedRevision,
        records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<Vec<(mneme_core::ContentDigest, u64)>> {
        let current = if records.len() == membership.members.len() {
            self.source_states_in(connection)?
        } else {
            self.source_states_of_in(connection, records)?
        };
        let wanted = super::required_source_digests(records, &current);
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let keys = wanted
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect::<std::collections::BTreeSet<_>>();
        let lengths = super::publishing::blob_lengths_for(connection, &keys)?;
        self.verify_snapshot_sources(
            &wanted,
            &lengths,
            membership.generation,
            membership.row.revision,
        )?;
        Ok(wanted
            .into_iter()
            .filter_map(|digest| {
                let (_, length, _, _) = lengths.get(digest.as_bytes()).copied()?;
                Some((digest, length))
            })
            .collect())
    }

    /// Whether every payload a cached snapshot served still has the file
    /// identity its bytes were verified with.
    fn snapshot_still_verified(&self, cached: &CachedSnapshot) -> bool {
        let facts = self.facts();
        cached
            .records
            .iter()
            .all(|digest| facts.envelope_identity_holds(&self.root, *digest))
            && cached
                .sources
                .iter()
                .all(|(digest, length)| facts.source_verified(&self.root, *digest, *length))
    }

    /// Serve one full snapshot of `row`, reusing the verified revision state.
    pub(super) fn cached_snapshot_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        generation: u64,
    ) -> crate::error::Result<super::Snapshot> {
        let key = self.revision_key_in(connection, row.revision, generation)?;
        // A barrier committed anywhere drops what this handle decoded under the
        // older generation before any of it can be served.
        let facts = self.facts();
        facts.align(generation);
        if let Some(cached) = facts.cached_snapshot(&key) {
            if self.snapshot_still_verified(&cached) {
                self.count(|trace| trace.snapshot_reuses = trace.snapshot_reuses.saturating_add(1));
                return Ok(cached.snapshot.clone());
            }
            facts.forget_snapshot(&key);
        }
        let membership = self.membership_in(connection, row, key)?;
        let served = self.serve_members_in(connection, &membership, &membership.all_positions())?;
        let snapshot = super::Snapshot {
            revision: row.revision,
            sequence: row.sequence,
            parent: row.parent,
            manifest_digest: row.manifest_digest,
            eligibility_generation: generation,
            records: served.records,
            index: membership.index.clone(),
        };
        self.count(|trace| trace.snapshot_builds = trace.snapshot_builds.saturating_add(1));
        facts.store_snapshot(
            key,
            std::sync::Arc::new(CachedSnapshot {
                snapshot: snapshot.clone(),
                records: served.digests,
                sources: served.sources,
            }),
        );
        Ok(snapshot)
    }

    /// A previously verified full snapshot of the current revision, when one is
    /// cached and every payload it served is unchanged.
    ///
    /// The commit path validates against this instead of loading every record
    /// again; a miss leaves the caller to load as before.
    pub(super) fn reusable_current_snapshot(
        &self,
    ) -> crate::error::Result<Option<super::Snapshot>> {
        let transaction = self.connection.unchecked_transaction()?;
        let revision = super::revision_from_blob(&super::meta_blob(
            &transaction,
            super::META_CURRENT_REVISION,
        )?)?;
        let generation = super::meta_u64(&transaction, super::META_GENERATION)?;
        let key = self.revision_key_in(&transaction, revision, generation)?;
        transaction.commit()?;
        let facts = self.facts();
        facts.align(generation);
        let Some(cached) = facts.cached_snapshot(&key) else {
            return Ok(None);
        };
        if !self.snapshot_still_verified(&cached) {
            facts.forget_snapshot(&key);
            return Ok(None);
        }
        self.count(|trace| trace.snapshot_reuses = trace.snapshot_reuses.saturating_add(1));
        Ok(Some(cached.snapshot.clone()))
    }

    /// Pin the current revision for on-demand reads.
    pub fn current_snapshot_handle(&self) -> crate::error::Result<SnapshotHandle<'_>> {
        let revision = self.current_revision()?;
        self.snapshot_handle(revision, None)
    }

    /// Pin `revision` for on-demand reads, requiring a matching eligibility
    /// generation when one is given.
    ///
    /// Pinning verifies the revision's membership against its committed
    /// manifest without reading any payload; the verified membership is cached
    /// like a full snapshot, so pinning an unchanged revision again reads only
    /// the generation and custody state.
    pub fn snapshot_handle(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
        pinned_generation: Option<u64>,
    ) -> crate::error::Result<SnapshotHandle<'_>> {
        self.require_restore_suppression()?;
        let generation = self.eligibility_generation()?;
        if let Some(pinned) = pinned_generation
            && pinned != generation
        {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned,
                current: generation,
            });
        }
        let transaction = self.connection.unchecked_transaction()?;
        let pinned = self.pin_in(&transaction, revision, generation);
        match pinned {
            Ok((key, membership)) => {
                transaction.commit()?;
                Ok(SnapshotHandle {
                    workspace: self,
                    key,
                    membership,
                })
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }

    fn pin_in(
        &self,
        connection: &rusqlite::Connection,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<(RevisionKey, std::sync::Arc<VerifiedRevision>)> {
        let row = super::require_revision_row(connection, revision)?;
        let key = self.revision_key_in(connection, revision, generation)?;
        self.facts().align(generation);
        let membership = self.membership_in(connection, &row, key)?;
        Ok((key, membership))
    }

    /// Serve the members at `positions` of a pinned revision.
    ///
    /// The generation and custody state are read again inside the read
    /// transaction, and the generation once more after it, so no record is
    /// served across a barrier, a restore marker or a custody change.
    fn serve_pinned(
        &self,
        key: &RevisionKey,
        membership: &VerifiedRevision,
        positions: &[usize],
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        self.require_restore_suppression()?;
        let generation = key.generation;
        let transaction = self.connection.unchecked_transaction()?;
        let served = self.serve_pinned_in(&transaction, key, membership, positions);
        let served = match served {
            Ok(served) => {
                transaction.commit()?;
                served
            }
            Err(error) => {
                drop(transaction);
                return Err(self.explain_barrier(error, generation));
            }
        };
        let after = self.eligibility_generation()?;
        if after != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: after,
            });
        }
        Ok(served.records)
    }

    fn serve_pinned_in(
        &self,
        connection: &rusqlite::Connection,
        key: &RevisionKey,
        membership: &VerifiedRevision,
        positions: &[usize],
    ) -> crate::error::Result<ServedRecords> {
        let current = super::meta_u64(connection, super::META_GENERATION)?;
        if current != key.generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: key.generation,
                current,
            });
        }
        let custody = custody_state_in(connection)?;
        if custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        if custody != key.custody {
            return Err(crate::error::Failure::MissingRetentionState {
                reason: "custody state changed since the snapshot was pinned".to_owned(),
            });
        }
        self.facts().align(key.generation);
        self.serve_members_in(connection, membership, positions)
    }
}

/// An explicit allowance of records a full snapshot scan may load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanBudget {
    remaining: u64,
}

impl ScanBudget {
    /// A budget that allows loading at most `records` records.
    pub const fn new(records: u64) -> Self {
        ScanBudget { remaining: records }
    }

    /// The records this budget still allows.
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Charge `records` loads, refusing without charging when they exceed the
    /// remaining allowance.
    fn charge(&mut self, records: u64) -> crate::error::Result<()> {
        let remaining =
            self.remaining
                .checked_sub(records)
                .ok_or(crate::error::Failure::ValueOutOfRange(
                    "snapshot scan budget",
                ))?;
        self.remaining = remaining;
        Ok(())
    }
}

/// A pinned, verified revision that loads records on demand.
///
/// The handle holds the revision's verified membership (from the same cache a
/// full snapshot uses) and loads only the records a read asks for. Each served
/// record is verified against its membership digest and its blob identity, a
/// missing or corrupted payload fails with the same error a full snapshot
/// reports, and visibility decisions stay with the caller.
pub struct SnapshotHandle<'w> {
    workspace: &'w super::Workspace,
    key: RevisionKey,
    membership: std::sync::Arc<VerifiedRevision>,
}

impl std::fmt::Debug for SnapshotHandle<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotHandle")
            .field("revision", &self.membership.row.revision)
            .field("sequence", &self.membership.row.sequence)
            .field("eligibility_generation", &self.membership.generation)
            .finish_non_exhaustive()
    }
}

impl SnapshotHandle<'_> {
    /// The pinned workspace revision.
    pub fn revision(&self) -> mneme_core::WorkspaceRevisionId {
        self.membership.row.revision
    }

    /// The pinned revision's ledger sequence.
    pub fn sequence(&self) -> u64 {
        self.membership.row.sequence
    }

    /// The pinned revision's parent.
    pub fn parent(&self) -> Option<mneme_core::WorkspaceRevisionId> {
        self.membership.row.parent
    }

    /// The pinned revision's committed manifest digest.
    pub fn manifest_digest(&self) -> mneme_core::ContentDigest {
        self.membership.row.manifest_digest
    }

    /// The eligibility generation the handle is pinned to.
    pub fn eligibility_generation(&self) -> u64 {
        self.membership.generation
    }

    /// The pinned revision's snapshot index.
    pub fn index(&self) -> &mneme_core::SnapshotIndex {
        &self.membership.index
    }

    /// The number of visible record revisions the pinned revision holds.
    pub fn record_count(&self) -> u64 {
        self.membership.member_count
    }

    /// Whether the pinned revision holds a visible revision of `record_id`.
    pub fn contains(&self, record_id: mneme_core::RecordId) -> bool {
        self.membership.by_record.contains_key(&record_id)
    }

    /// The first visible revision of `record_id`, in snapshot order.
    ///
    /// Only that record's payload is loaded and verified.
    pub fn get(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Option<mneme_core::RecordEnvelope>> {
        let Some(first) = self
            .membership
            .by_record
            .get(&record_id)
            .and_then(|positions| positions.first())
        else {
            return Ok(None);
        };
        let mut records = self.serve(std::slice::from_ref(first))?;
        Ok(records.pop())
    }

    /// Every visible revision of `record_id` (more than one on a concurrent
    /// frontier), in snapshot order.
    pub fn revisions_of(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        match self.membership.by_record.get(&record_id) {
            Some(positions) => self.serve(positions),
            None => Ok(Vec::new()),
        }
    }

    /// Every visible record of `kind`, in snapshot order.
    pub fn by_kind(
        &self,
        kind: mneme_core::RecordKind,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        match self.membership.by_kind.get(&kind) {
            Some(positions) => self.serve(positions),
            None => Ok(Vec::new()),
        }
    }

    /// Every visible record whose identity falls in `range`, in snapshot order.
    pub fn range(
        &self,
        range: impl std::ops::RangeBounds<mneme_core::RecordId>,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let positions = self
            .membership
            .by_record
            .range(range)
            .flat_map(|(_, positions)| positions.iter().copied())
            .collect::<Vec<_>>();
        self.serve(&positions)
    }

    /// Every visible record, charged to `budget` before any payload is read.
    pub fn scan(
        &self,
        budget: &mut ScanBudget,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        budget.charge(self.record_count())?;
        self.serve(&self.membership.all_positions())
    }

    fn serve(&self, positions: &[usize]) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        if positions.is_empty() {
            return Ok(Vec::new());
        }
        self.workspace
            .serve_pinned(&self.key, &self.membership, positions)
    }
}

/// A shared workspace lock held while a reader checks and uses one custody
/// state.
///
/// [`super::Workspace::open_restored`], key punctures and eligibility barriers
/// take the exclusive workspace lock, so a reader holding this guard sees no
/// restore marker, barrier or puncture land until it is dropped.
#[must_use = "the lock is released as soon as the guard is dropped"]
pub struct CustodyGuard {
    file: std::fs::File,
    eligibility_generation: u64,
    custody: CustodyState,
}

impl std::fmt::Debug for CustodyGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustodyGuard")
            .field("eligibility_generation", &self.eligibility_generation)
            .field("custody", &self.custody)
            .finish_non_exhaustive()
    }
}

impl Drop for CustodyGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl CustodyGuard {
    /// The eligibility generation the guard was checked against.
    pub fn eligibility_generation(&self) -> u64 {
        self.eligibility_generation
    }

    /// The custody state the guard observed under the lock.
    pub fn custody(&self) -> CustodyState {
        self.custody
    }
}

impl super::Workspace {
    /// Hold the shared workspace lock while checking the live custody state.
    ///
    /// Works on read-only handles: the lock file is opened for reading and no
    /// ledger write is made. Under the lock the ledger is read once, live from
    /// disk, for the restore marker, the eligibility generation, the suppression
    /// and puncture digests and, when `scope` is given, that scope's key
    /// punctures; a read-only handle reads it on a fresh read-only connection, so
    /// a handle whose own connection treats the ledger as immutable still sees a
    /// marker written after it opened. A pending restore, a generation other than
    /// `pinned`, or a punctured scope is refused.
    pub fn custody_guard(
        &self,
        pinned: u64,
        scope: Option<&mneme_core::ScopeId>,
    ) -> crate::error::Result<CustodyGuard> {
        let path = self.root.join(super::LOCK_FILE);
        let file = if self.is_read_only {
            std::fs::File::open(&path).map_err(|error| crate::error::Failure::io(&path, error))?
        } else {
            super::open_lock_file(&self.root)?
        };
        file.lock_shared()
            .map_err(|error| crate::error::Failure::io(&path, error))?;
        let (generation, custody, punctures) = if self.is_read_only {
            live_custody_in(&super::open_read_only_connection(&self.root)?, scope)?
        } else {
            live_custody_in(&self.connection, scope)?
        };
        if custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        if generation != pinned {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned,
                current: generation,
            });
        }
        if let Some(barrier) = punctures.first() {
            return Err(crate::error::Failure::CryptographicallyErased {
                scope: barrier.scope.to_string(),
                key_slot: barrier.key_slot,
                digest: barrier
                    .digest
                    .map(|digest| digest.to_hex())
                    .unwrap_or_default(),
            });
        }
        Ok(CustodyGuard {
            file,
            eligibility_generation: generation,
            custody,
        })
    }
}

/// The generation, custody state and scope punctures one ledger state records.
fn live_custody_in(
    connection: &rusqlite::Connection,
    scope: Option<&mneme_core::ScopeId>,
) -> crate::error::Result<(u64, CustodyState, Vec<crate::keytree::KeyPunctureBarrier>)> {
    let transaction = connection.unchecked_transaction()?;
    let generation = super::meta_u64(&transaction, super::META_GENERATION)?;
    let custody = custody_state_in(&transaction)?;
    let punctures = match scope {
        Some(scope) => super::custody::load_puncture_barriers_in(&transaction, scope)?,
        None => Vec::new(),
    };
    transaction.commit()?;
    Ok((generation, custody, punctures))
}

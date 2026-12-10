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
//! The key also names the workspace by the device and inode of its root and
//! ledger, so a copy that shares the genesis never shares a verified revision,
//! and it carries a digest of the revision row and of every membership row the
//! revision selects, so a ledger row rewritten behind a warm handle is rebuilt
//! and refused instead of reused.
//!
//! What a reuse re-checks: every reuse reads the generation and the custody
//! state live from the ledger, refuses a pending restore, and confirms with one
//! metadata call per payload that every record blob and every required retained
//! source still has the file identity it had when its bytes were hashed. A
//! removed or rewritten payload therefore fails the reuse, and the read falls
//! back to a full load that reports today's exact error. The identity includes
//! the inode change time, which no rewrite can restore. A scrub that finds
//! damage drops every verified fact of the workspace in every handle.
//!
//! Every content-serving read holds the shared workspace lock and reads the
//! restore marker live under it, so a restore, puncture or barrier another
//! handle makes under the exclusive lock either waits for the read or is seen
//! by it.
//!
//! [`SnapshotHandle`] serves reads on demand from the verified membership: one
//! record loads and verifies only that payload, and the records of one kind, a
//! record-identity range or a full scan are charged to an explicit
//! [`ScanBudget`] before any payload is read.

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
    /// Record and retained-source payloads read from disk and hashed, i.e. the
    /// loads no verified fact could answer.
    pub payloads_read: u64,
    /// Read-only ledger connections reopened because the ledger or one of its
    /// write-ahead files changed after the connection was opened.
    pub ledger_reopens: u64,
    /// Manifest map nodes read from the ledger and verified by a commit or a
    /// revision diff.
    pub map_nodes_loaded: u64,
}

/// The custody facts a verified read is bound to.
///
/// Every field is read from the ledger or the key-tree directory, never from a
/// handle, so a marker, a puncture or a key-file change another handle or
/// process made is observed by the next read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyState {
    /// Whether a restore is waiting for its retention ledger to be applied.
    pub is_restore_pending: bool,
    /// Digest of every retention suppression row, in a canonical order.
    pub suppression_digest: [u8; 32],
    /// Digest of every recorded key-puncture barrier, in a canonical order.
    pub puncture_digest: [u8; 32],
    /// Digest of every key-tree file's name, kind, device, inode, length, and
    /// modification and change times.
    pub keytree_digest: [u8; 32],
    /// The durable invalidation epoch, advanced by every key puncture and by
    /// every scrub that finds damage.
    pub invalidation_epoch: u64,
}

/// The identities of a ledger and its two write-ahead files, each `None` while
/// the file is absent.
///
/// A read-only handle records these when it opens its ledger connection. Its
/// connection may treat the ledger as immutable, so before every use the handle
/// takes them again (three `symlink_metadata` calls) and reopens the connection
/// when they differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LedgerFiles {
    ledger: Option<super::FileIdentity>,
    wal: Option<super::FileIdentity>,
    shm: Option<super::FileIdentity>,
}

/// The ledger files of the workspace at `root`, as they are now.
pub(super) fn ledger_files(root: &std::path::Path) -> LedgerFiles {
    let identity = |name: &str| {
        std::fs::symlink_metadata(root.join(name))
            .ok()
            .and_then(|metadata| super::metadata_identity(&metadata))
    };
    LedgerFiles {
        ledger: identity(super::LEDGER_FILE),
        wal: identity(&format!("{}-wal", super::LEDGER_FILE)),
        shm: identity(&format!("{}-shm", super::LEDGER_FILE)),
    }
}

/// Open the ledger at `root` for reading only.
///
/// Without live write-ahead files the ledger is opened immutable; with them it
/// is opened read-only so SQLite reads the log. Either way a symbolic link is
/// never followed.
pub(super) fn open_read_only_connection(
    root: &std::path::Path,
) -> crate::error::Result<rusqlite::Connection> {
    require_regular_ledger_files(root)?;
    let ledger = root.join(super::LEDGER_FILE);
    let wal = root.join(format!("{}-wal", super::LEDGER_FILE));
    let shm = root.join(format!("{}-shm", super::LEDGER_FILE));
    let has_live_wal = wal.metadata().is_ok_and(|meta| meta.len() > 0) || shm.exists();
    let connection = if has_live_wal {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        rusqlite::Connection::open_with_flags(&ledger, flags)?
    } else {
        let uri = super::immutable_sqlite_uri(&ledger)?;
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_URI
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        rusqlite::Connection::open_with_flags(uri, flags)?
    };
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "cache_size", super::SQLITE_CACHE_SIZE_KIB)?;
    connection.busy_timeout(std::time::Duration::from_millis(50))?;
    assert!(connection.is_autocommit());
    Ok(connection)
}

/// Refuse a ledger that is not a regular file, and write-ahead files that
/// exist but are not regular files.
///
/// A read-only handle stamps the ledger files at their own paths, so a
/// symbolic link would let SQLite read, and write its write-ahead files beside,
/// a file the stamp never sees; a directory or other special file is no ledger
/// at all.
fn require_regular_ledger_files(root: &std::path::Path) -> crate::error::Result<()> {
    let ledger = root.join(super::LEDGER_FILE);
    let metadata = std::fs::symlink_metadata(&ledger)
        .map_err(|error| crate::error::Failure::io(&ledger, error))?;
    if !metadata.file_type().is_file() {
        return Err(crate::error::Failure::UnsupportedLayout(format!(
            "{} is not a regular file",
            ledger.display()
        )));
    }
    for suffix in ["-wal", "-shm"] {
        let path = root.join(format!("{}{suffix}", super::LEDGER_FILE));
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(crate::error::Failure::UnsupportedLayout(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(crate::error::Failure::io(&path, error)),
        }
    }
    Ok(())
}

/// Everything one verified fact was verified under.
///
/// A cache whose stamp differs from the live one drops every fact before it
/// serves anything: an eligibility barrier, a custody change, or an
/// invalidation this process announced for the workspace all change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CacheStamp {
    generation: u64,
    custody: CustodyState,
    /// The in-process invalidation epoch of the workspace root.
    process_epoch: u64,
}

/// The identity one verified revision state is cached under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RevisionKey {
    /// Device and inode of the workspace root, then of its ledger file.
    workspace: [(u64, u64); 2],
    genesis: mneme_core::WorkspaceRevisionId,
    revision: mneme_core::WorkspaceRevisionId,
    stamp: CacheStamp,
    /// Digest of the revision row and of every membership row it selects.
    membership: [u8; 32],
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
    hash_rows(connection, &mut hasher, sql, [])?;
    Ok(hasher.finalize().into())
}

/// Feed every row one statement selects into `hasher`.
///
/// Every selected column must be an SQL `quote(...)` literal, so each value
/// hashes as one length-prefixed text that also names its storage type.
fn hash_rows(
    connection: &rusqlite::Connection,
    hasher: &mut sha2::Sha256,
    sql: &str,
    params: impl rusqlite::Params,
) -> crate::error::Result<()> {
    let mut statement = connection.prepare_cached(sql)?;
    let columns = statement.column_count();
    let mut rows = statement.query(params)?;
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
    Ok(())
}

/// The digest of one revision row and of every membership row it selects.
///
/// It is read on every reuse, so a revision or membership row rewritten in the
/// ledger behind a warm handle changes the key: the reuse misses, and the full
/// rebuild refuses the rewritten rows against the committed manifest. Only
/// ledger rows are read, never a payload.
fn membership_digest_in(
    connection: &rusqlite::Connection,
    row: &super::RevisionRow,
) -> crate::error::Result<[u8; 32]> {
    let mut hasher = sha2::Sha256::new();
    let sequence = super::db_i64(row.sequence, "sequence")?;
    hasher.update(b"revision\0");
    // A ledger with v2 columns binds the map roots and profile too, so a root
    // rewritten behind a warm handle misses the cache and is refused.
    let revision_sql = if super::has_column(connection, "revisions", "record_map_root")? {
        "SELECT quote(sequence), quote(revision_id), quote(parent_revision_id),
                quote(manifest_digest), quote(manifest_algorithm),
                quote(eligibility_generation), quote(manifest_profile),
                quote(record_map_root), quote(blob_map_root)
         FROM revisions WHERE sequence = ?1"
    } else {
        "SELECT quote(sequence), quote(revision_id), quote(parent_revision_id),
                quote(manifest_digest), quote(manifest_algorithm),
                quote(eligibility_generation)
         FROM revisions WHERE sequence = ?1"
    };
    hash_rows(connection, &mut hasher, revision_sql, [sequence])?;
    hasher.update(b"membership\0");
    hash_rows(
        connection,
        &mut hasher,
        "SELECT quote(record_id), quote(revision_id), quote(first_sequence),
                quote(last_sequence)
         FROM record_membership
         WHERE first_sequence <= ?1 AND (last_sequence IS NULL OR last_sequence >= ?1)
         ORDER BY record_id, revision_id, first_sequence",
        [sequence],
    )?;
    Ok(hasher.finalize().into())
}

/// Device and inode of `path`, following no link it does not already name.
fn path_identity(path: &std::path::Path) -> crate::error::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata =
        std::fs::metadata(path).map_err(|error| crate::error::Failure::io(path, error))?;
    Ok((metadata.dev(), metadata.ino()))
}

/// Device and inode of a canonical workspace root.
pub(super) fn root_identity(root: &std::path::Path) -> crate::error::Result<(u64, u64)> {
    path_identity(root)
}

/// Process-wide invalidation epochs, keyed by workspace root identity, that
/// every handle of this process consults.
///
/// A scrub that finds damage advances its workspace's epoch here as soon as it
/// sees the damage, so every other handle in the process — read-only ones
/// included, which cannot write the durable epoch — drops its verified facts on
/// its next read.
#[allow(unknown_lints, global_state)] // the one process-wide invalidation fan-out every handle of a workspace must observe
static EPOCH_REGISTRY: std::sync::Mutex<std::collections::BTreeMap<(u64, u64), u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The registry's entries, recovering from a lock a stopped thread poisoned:
/// an epoch only ever grows, so the map is still meaningful.
fn registry_entries() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<(u64, u64), u64>>
{
    EPOCH_REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The in-process invalidation epoch of the workspace rooted at `identity`.
fn process_epoch(identity: (u64, u64)) -> u64 {
    registry_entries().get(&identity).copied().unwrap_or(0)
}

/// Advance the in-process invalidation epoch of the workspace at `identity`.
fn advance_process_epoch(identity: (u64, u64)) {
    let mut entries = registry_entries();
    let epoch = entries.entry(identity).or_insert(0);
    *epoch = epoch.saturating_add(1);
}

/// The durable invalidation epoch the ledger records.
fn invalidation_epoch_in(connection: &rusqlite::Connection) -> crate::error::Result<u64> {
    if super::meta_blob_optional(connection, super::META_INVALIDATION_EPOCH)?.is_none() {
        return Ok(0);
    }
    super::meta_u64(connection, super::META_INVALIDATION_EPOCH)
}

/// Advance the durable invalidation epoch on the caller's (writable)
/// connection or transaction.
pub(super) fn advance_invalidation_epoch_in(
    connection: &rusqlite::Connection,
) -> crate::error::Result<()> {
    let next = invalidation_epoch_in(connection)?.saturating_add(1);
    super::set_meta_u64(connection, super::META_INVALIDATION_EPOCH, next)
}

/// The custody state the ledger and the key-tree directory record, read on
/// the caller's connection.
pub(super) fn custody_state_in(
    connection: &rusqlite::Connection,
    root: &std::path::Path,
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
        keytree_digest: crate::keytree::directory_digest(root),
        invalidation_epoch: invalidation_epoch_in(connection)?,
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

    /// The ledger connection, current with the ledger on disk.
    ///
    /// A read-only handle may have opened its ledger as immutable, which
    /// SQLite never re-reads and which ignores a write-ahead log created later.
    /// So whenever the ledger or its write-ahead files no longer have the
    /// identities the connection was opened against, the connection is reopened
    /// before it is lent out; while they are unchanged nothing is reopened. A
    /// connection already lent out belongs to a read that made this check when
    /// it began, and is left in place.
    pub(super) fn ledger(&self) -> crate::error::Result<std::cell::Ref<'_, rusqlite::Connection>> {
        if let Some(opened) = self.ledger_files.get() {
            self.reopen_changed_ledger(opened)?;
        }
        self.connection.try_borrow().map_err(|_| {
            crate::error::Failure::InvalidCommand("the ledger connection is in use".to_owned())
        })
    }

    /// Reopen a read-only handle's connection when the ledger files changed
    /// since `opened`.
    fn reopen_changed_ledger(&self, opened: LedgerFiles) -> crate::error::Result<()> {
        let current = ledger_files(&self.root);
        if current == opened {
            return Ok(());
        }
        let Ok(mut connection) = self.connection.try_borrow_mut() else {
            return Ok(());
        };
        *connection = open_read_only_connection(&self.root)?;
        self.ledger_files.set(Some(current));
        self.map_cache_data_version.set(None);
        self.facts().clear_map_nodes();
        self.count(|trace| trace.ledger_reopens = trace.ledger_reopens.saturating_add(1));
        Ok(())
    }

    pub(super) fn count(&self, update: impl FnOnce(&mut ReadTrace)) {
        let mut trace = self.trace.get();
        update(&mut trace);
        self.trace.set(trace);
    }

    /// The stamp every fact verified now is bound to, read on the caller's
    /// connection or transaction.
    pub(super) fn cache_stamp_in(
        &self,
        connection: &rusqlite::Connection,
        generation: u64,
    ) -> crate::error::Result<CacheStamp> {
        Ok(CacheStamp {
            generation,
            custody: custody_state_in(connection, &self.root)?,
            process_epoch: process_epoch(self.identity),
        })
    }

    /// Drop every verified fact that was not verified under the live stamp,
    /// before a read serves anything from the cache.
    pub(super) fn align_facts_in(
        &self,
        connection: &rusqlite::Connection,
        generation: u64,
    ) -> crate::error::Result<CacheStamp> {
        let stamp = self.cache_stamp_in(connection, generation)?;
        self.facts().align(stamp);
        Ok(stamp)
    }

    /// Align the cache to the stamp a write just committed.
    ///
    /// Returns `false`, having dropped every fact, when the live stamp cannot be
    /// read; the caller then records nothing new.
    pub(super) fn realign_facts(&self, generation: u64) -> bool {
        let pending = self.pending_map_nodes.borrow_mut().take();
        let Ok(ledger) = self.ledger() else {
            self.facts().forget_all();
            return false;
        };
        let Ok(stamp) = self.cache_stamp_in(&ledger, generation) else {
            self.facts().forget_all();
            return false;
        };
        self.facts().align(stamp);
        if let Some(staged) = pending {
            self.promote_committed_map_nodes(&ledger, staged);
        }
        true
    }

    /// Promote staged Merkle map nodes into `MapNodeCache` only when the
    /// committed ledger head matches the exact sequence and roots they were
    /// planned for.
    fn promote_committed_map_nodes(
        &self,
        connection: &rusqlite::Connection,
        staged: super::PendingMapNodes,
    ) {
        let Ok(current_sequence) = super::meta_u64(connection, super::META_CURRENT_SEQUENCE) else {
            return;
        };
        if current_sequence != staged.expected_sequence {
            return;
        }
        let Ok(revision_blob) = super::meta_blob(connection, super::META_CURRENT_REVISION) else {
            return;
        };
        let Ok(mut statement) = connection.prepare_cached(
            "SELECT record_map_root, blob_map_root FROM revisions WHERE revision_id = ?1",
        ) else {
            return;
        };
        let Ok((Some(record_root), Some(blob_root))) =
            statement.query_row(rusqlite::params![revision_blob.as_slice()], |row| {
                Ok((
                    row.get::<_, Option<Vec<u8>>>(0)?,
                    row.get::<_, Option<Vec<u8>>>(1)?,
                ))
            })
        else {
            return;
        };
        if record_root.as_slice() != staged.expected_roots.record_map_root.as_slice()
            || blob_root.as_slice() != staged.expected_roots.blob_map_root.as_slice()
        {
            return;
        }
        let Ok(cache) = self.map_node_cache_for(connection) else {
            return;
        };
        for (kind, digest, node) in staged.nodes {
            cache.store_map_node(kind, digest, node);
        }
    }

    /// Drop every verified fact of this workspace, in this handle and in every
    /// other handle: the in-process epoch moves at once, and on a writable
    /// handle the durable epoch moves too, so other processes follow.
    pub(super) fn invalidate_verified_facts(&self) -> crate::error::Result<()> {
        self.announce_invalidation();
        if self.is_read_only {
            return Ok(());
        }
        advance_invalidation_epoch_in(&*self.ledger()?)
    }

    /// Drop every verified fact of this workspace held by any handle of this
    /// process, without writing the ledger.
    pub(super) fn announce_invalidation(&self) {
        self.facts().forget_all();
        advance_process_epoch(self.identity);
    }

    /// Whether the ledger records a pending restore, read live.
    ///
    /// [`super::Workspace::ledger`] reopens a read-only handle's connection
    /// whenever the ledger files changed, so a marker another handle wrote after
    /// this one opened is seen.
    pub(super) fn is_restore_pending(&self) -> crate::error::Result<bool> {
        let marker = super::meta_blob_optional(&*self.ledger()?, super::META_RESTORE_PENDING)?;
        Ok(marker.is_some_and(|value| !value.is_empty()))
    }

    /// Take the shared workspace lock for one content-serving read and refuse a
    /// pending restore under it.
    ///
    /// [`super::Workspace::open_restored`], key punctures and eligibility
    /// barriers take the exclusive lock, so a read holding this fence either
    /// finishes before such a change lands or observes it.
    pub(super) fn begin_read(&self) -> crate::error::Result<ReadFence> {
        let fence = self.read_fence()?;
        self.require_restore_suppression()?;
        Ok(fence)
    }

    fn read_fence(&self) -> crate::error::Result<ReadFence> {
        let path = self.root.join(super::LOCK_FILE);
        let file = if self.is_read_only {
            match std::fs::File::open(&path) {
                Ok(file) => file,
                // A read-only workspace without a lock file has no writer that
                // could take the exclusive lock.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(ReadFence { file: None });
                }
                Err(error) => return Err(crate::error::Failure::io(&path, error)),
            }
        } else {
            super::open_lock_file(&self.root)?
        };
        file.lock_shared()
            .map_err(|error| crate::error::Failure::io(&path, error))?;
        Ok(ReadFence { file: Some(file) })
    }

    /// The cache key of one revision, read on the caller's transaction.
    ///
    /// A pending restore is refused here, from the ledger, so a marker another
    /// handle wrote stops this handle's reads too. Every fact the cache holds is
    /// aligned to the key's stamp before the key is used.
    fn revision_key_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        generation: u64,
    ) -> crate::error::Result<RevisionKey> {
        let stamp = self.cache_stamp_in(connection, generation)?;
        if stamp.custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        let key = RevisionKey {
            workspace: [
                self.identity,
                path_identity(&self.root.join(super::LEDGER_FILE))?,
            ],
            genesis: super::read_genesis(connection)?,
            revision: row.revision,
            stamp,
            membership: membership_digest_in(connection, row)?,
        };
        self.facts().align(stamp);
        Ok(key)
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
            std::sync::Arc::new(verified_revision_in(connection, row, key.stamp.generation)?);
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
        // A barrier or custody change committed anywhere drops what this handle
        // decoded before any of it can be served.
        let key = self.revision_key_in(connection, row, generation)?;
        let facts = self.facts();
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
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let revision = super::revision_from_blob(&super::meta_blob(
            &transaction,
            super::META_CURRENT_REVISION,
        )?)?;
        let generation = super::meta_u64(&transaction, super::META_GENERATION)?;
        let row = super::require_revision_row(&transaction, revision)?;
        let key = self.revision_key_in(&transaction, &row, generation)?;
        transaction.commit()?;
        let facts = self.facts();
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
    /// On a v2 revision, pinning verifies the revision row, custody state,
    /// committed v2 manifest digest, and record-map root node in O(1) without
    /// scanning the full membership; point lookups (`get`, `revisions_of`,
    /// `contains`) then walk only the requested record's authenticated Merkle
    /// path in O(log N), while range/kind/scan/count/index operations lazily
    /// build and cache the full verified membership. Legacy v1 revisions verify
    /// and cache full membership on pin.
    pub fn snapshot_handle(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
        pinned_generation: Option<u64>,
    ) -> crate::error::Result<SnapshotHandle<'_>> {
        let _fence = self.begin_read()?;
        let generation = self.eligibility_generation()?;
        if let Some(pinned) = pinned_generation
            && pinned != generation
        {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned,
                current: generation,
            });
        }
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let pinned = self.pin_in(&transaction, revision, generation);
        match pinned {
            Ok((row, stamp, roots, full)) => {
                transaction.commit()?;
                let cell = std::cell::OnceCell::new();
                if let Some(full) = full {
                    let _ = cell.set(full);
                }
                Ok(SnapshotHandle {
                    workspace: self,
                    row,
                    stamp,
                    roots,
                    full: cell,
                })
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }

    #[allow(clippy::type_complexity)] // internal tuple returned only to snapshot_handle
    fn pin_in(
        &self,
        connection: &rusqlite::Connection,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<(
        super::RevisionRow,
        CacheStamp,
        Option<crate::catalog::ManifestMapRoots>,
        Option<(RevisionKey, std::sync::Arc<VerifiedRevision>)>,
    )> {
        let row = super::require_revision_row(connection, revision)?;
        let stamp = self.cache_stamp_in(connection, generation)?;
        if stamp.custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        self.facts().align(stamp);
        if let Some(roots) = super::manifestv2::verified_roots(&row)? {
            let cache = self.map_node_cache_for(connection)?;
            super::manifestv2::record_tree(connection, revision)
                .with_cache(cache)
                .verify_root(roots.record_map_root)?;
            return Ok((row, stamp, Some(roots), None));
        }
        let key = self.revision_key_in(connection, &row, generation)?;
        let membership = self.membership_in(connection, &row, key)?;
        Ok((row, stamp, None, Some((key, membership))))
    }

    /// Materialize and cache full verified membership for a pinned handle.
    fn load_full_pinned(
        &self,
        row: &super::RevisionRow,
        pinned_stamp: &CacheStamp,
    ) -> crate::error::Result<(RevisionKey, std::sync::Arc<VerifiedRevision>)> {
        let _fence = self.begin_read()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let loaded = (|| {
            self.require_stamp_in(&transaction, pinned_stamp)?;
            let live_row = super::require_revision_row(&transaction, row.revision)?;
            let key = self.revision_key_in(&transaction, &live_row, pinned_stamp.generation)?;
            let membership = self.membership_in(&transaction, &live_row, key)?;
            Ok((key, membership))
        })();
        match loaded {
            Ok(pair) => {
                transaction.commit()?;
                Ok(pair)
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }

    /// Serve a single record identity on a v2 revision in O(log N) by walking
    /// its authenticated Merkle map path and checking agreement with
    /// `record_membership`.
    fn serve_v2_record(
        &self,
        row: &super::RevisionRow,
        roots: crate::catalog::ManifestMapRoots,
        pinned_stamp: &CacheStamp,
        record_id: mneme_core::RecordId,
        first_only: bool,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let _fence = self.begin_read()?;
        let generation = pinned_stamp.generation;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let served = self.serve_v2_record_in(
            &transaction,
            row,
            roots,
            pinned_stamp,
            record_id,
            first_only,
        );
        let records = match served {
            Ok(records) => {
                transaction.commit()?;
                drop(db);
                records
            }
            Err(error) => {
                drop(transaction);
                drop(db);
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
        Ok(records)
    }

    fn contains_v2_record(
        &self,
        row: &super::RevisionRow,
        roots: crate::catalog::ManifestMapRoots,
        pinned_stamp: &CacheStamp,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<bool> {
        let _fence = self.begin_read()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let checked = (|| {
            self.require_stamp_in(&transaction, pinned_stamp)?;
            let visible = self.v2_visible_rows_in(&transaction, row, roots, record_id)?;
            Ok(!visible.is_empty())
        })();
        match checked {
            Ok(present) => {
                transaction.commit()?;
                Ok(present)
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }

    fn serve_v2_record_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        roots: crate::catalog::ManifestMapRoots,
        pinned_stamp: &CacheStamp,
        record_id: mneme_core::RecordId,
        first_only: bool,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        self.require_stamp_in(connection, pinned_stamp)?;
        let visible = self.v2_visible_rows_in(connection, row, roots, record_id)?;
        if visible.is_empty() {
            return Ok(Vec::new());
        }
        let selected = if first_only {
            &visible[..1]
        } else {
            visible.as_slice()
        };
        let keys = selected
            .iter()
            .map(|member| super::digest_32(&member.full_digest))
            .collect::<crate::error::Result<std::collections::BTreeSet<_>>>()?;
        let lengths = super::publishing::blob_lengths_for(connection, &keys)?;
        let mut records = Vec::with_capacity(selected.len());
        for member in selected {
            let input = super::VerifiedRecordEnvelopeInput {
                record_id: member.record_id,
                revision_id: member.revision_id,
                kind: member.kind,
                envelope_digest: &member.envelope_digest,
                payload_digest: &member.payload_digest,
                full_digest: &member.full_digest,
                revision: row.revision,
                generation: pinned_stamp.generation,
                lengths: &lengths,
            };
            records.push(self.load_verified_record_envelope(input, super::PayloadCheck::Cached)?);
        }
        self.verify_v2_served_sources_in(
            connection,
            row.revision,
            pinned_stamp.generation,
            &records,
        )?;
        Ok(records)
    }

    fn v2_visible_rows_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        roots: crate::catalog::ManifestMapRoots,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Vec<MemberRow>> {
        let revision = row.revision;
        let live_row = super::require_revision_row(connection, revision)?;
        if live_row.sequence != row.sequence
            || live_row.manifest_digest != row.manifest_digest
            || super::manifestv2::verified_roots(&live_row)? != Some(roots)
        {
            return Err(crate::error::Failure::Integrity {
                revision,
                reason: "pinned revision row changed or no longer matches its v2 map roots"
                    .to_owned(),
            });
        }
        let cache = self.map_node_cache_for(connection)?;
        let mut tree = super::manifestv2::record_tree(connection, revision).with_cache(cache);
        let mapped = tree
            .get(
                roots.record_map_root,
                &super::manifestv2::record_key(record_id),
            )?
            .map(|entry| super::manifestv2::RecordMapEntry::from_payload(&entry.payload))
            .transpose()
            .map_err(|reason| crate::error::Failure::Integrity { revision, reason })?;
        let loaded = tree.nodes_loaded();
        drop(tree);
        self.count(|trace| trace.map_nodes_loaded = trace.map_nodes_loaded.saturating_add(loaded));
        let sequence = super::db_i64(row.sequence, "sequence")?;
        let mut statement = connection.prepare_cached(
            "SELECT r.revision_id, r.kind, r.envelope_digest, r.payload_digest, r.full_digest
             FROM record_membership m
             JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
             WHERE m.record_id = ?1
               AND m.first_sequence <= ?2
               AND (m.last_sequence IS NULL OR m.last_sequence >= ?2)
             ORDER BY r.revision_id",
        )?;
        let rows = statement
            .query_map(
                rusqlite::params![record_id.as_bytes().as_slice(), sequence],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut members = Vec::with_capacity(rows.len());
        let mut membership_ids = std::collections::BTreeSet::new();
        for (revision_bytes, kind_str, envelope_digest, payload_digest, full_digest) in rows {
            let revision_id = super::revision_id_from_blob(&revision_bytes, revision)?;
            let kind = mneme_core::RecordKind::parse(&kind_str).ok_or_else(|| {
                crate::error::Failure::Integrity {
                    revision,
                    reason: format!("unknown record kind {kind_str}"),
                }
            })?;
            if !membership_ids.insert(revision_id) {
                return Err(crate::error::Failure::Integrity {
                    revision,
                    reason: "snapshot membership repeats one record revision".to_owned(),
                });
            }
            members.push(MemberRow {
                record_id,
                revision_id,
                kind,
                envelope_digest,
                payload_digest,
                full_digest,
            });
        }
        let (mapped_kind, mapped_ids): (
            Option<mneme_core::RecordKind>,
            std::collections::BTreeSet<mneme_core::RevisionId>,
        ) = mapped.map_or_else(Default::default, |entry| {
            (Some(entry.kind), entry.revisions.into_keys().collect())
        });
        if mapped_ids != membership_ids
            || members
                .iter()
                .any(|member| Some(member.kind) != mapped_kind)
        {
            return Err(crate::error::Failure::Integrity {
                revision,
                reason: "the record map does not match the revision's snapshot membership"
                    .to_owned(),
            });
        }
        let forgotten = super::sweep::forgotten_suppressions_in(connection)?;
        members.retain(|member| !forgotten.matches(member.record_id, member.revision_id));
        Ok(members)
    }

    fn verify_v2_served_sources_in(
        &self,
        connection: &rusqlite::Connection,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
        records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<()> {
        let current = self.source_states_of_in(connection, records)?;
        let wanted = super::required_source_digests(records, &current);
        if wanted.is_empty() {
            return Ok(());
        }
        let keys = wanted
            .iter()
            .map(|digest| *digest.as_bytes())
            .collect::<std::collections::BTreeSet<_>>();
        let lengths = super::publishing::blob_lengths_for(connection, &keys)?;
        self.verify_snapshot_sources(&wanted, &lengths, generation, revision)
    }

    /// Serve the members at `positions` of a pinned revision.
    ///
    /// The shared workspace lock is held throughout, the generation and custody
    /// state are read again inside the read transaction, and the generation once
    /// more after it, so no record is served across a barrier, a restore marker
    /// or a custody change.
    fn serve_pinned(
        &self,
        key: &RevisionKey,
        membership: &VerifiedRevision,
        positions: &[usize],
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let _fence = self.begin_read()?;
        let generation = key.stamp.generation;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let served = self.serve_pinned_in(&transaction, key, membership, positions);
        let served = match served {
            Ok(served) => {
                transaction.commit()?;
                drop(db);
                served
            }
            Err(error) => {
                drop(transaction);
                drop(db);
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
        self.require_stamp_in(connection, &key.stamp)?;
        self.serve_members_in(connection, membership, positions)
    }

    /// Require the live generation and custody state to be the ones
    /// `pinned_stamp` was pinned under, aligning the cache to them.
    fn require_stamp_in(
        &self,
        connection: &rusqlite::Connection,
        pinned_stamp: &CacheStamp,
    ) -> crate::error::Result<()> {
        let current = super::meta_u64(connection, super::META_GENERATION)?;
        if current != pinned_stamp.generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: pinned_stamp.generation,
                current,
            });
        }
        let stamp = self.cache_stamp_in(connection, current)?;
        if stamp.custody.is_restore_pending {
            return Err(restore_pending_failure());
        }
        if stamp != *pinned_stamp {
            return Err(crate::error::Failure::MissingRetentionState {
                reason: "custody state changed since the snapshot was pinned".to_owned(),
            });
        }
        self.facts().align(stamp);
        Ok(())
    }

    /// Revalidate a pinned revision's custody under the shared workspace lock,
    /// without loading any payload.
    fn revalidate_pinned(&self, key: &RevisionKey) -> crate::error::Result<()> {
        let _fence = self.begin_read()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let checked = self.require_stamp_in(&transaction, &key.stamp);
        match checked {
            Ok(()) => {
                transaction.commit()?;
                Ok(())
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }
}

/// The shared workspace lock one content-serving read holds.
pub(super) struct ReadFence {
    file: Option<std::fs::File>,
}

impl Drop for ReadFence {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = file.unlock();
        }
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
/// On a v2 revision, single-record operations (`get`, `revisions_of`,
/// `contains`) walk only the requested record's authenticated Merkle map path
/// in O(log N) without loading the full membership. Operations that require
/// the complete membership (`index`, `record_count`, `by_kind`, `range`,
/// `scan`) materialize and cache it on first use. Each served record is
/// verified against its membership digest and its blob identity, a missing or
/// corrupted payload fails with the same error a full snapshot reports, and
/// visibility decisions stay with the caller.
pub struct SnapshotHandle<'w> {
    workspace: &'w super::Workspace,
    row: super::RevisionRow,
    stamp: CacheStamp,
    roots: Option<crate::catalog::ManifestMapRoots>,
    full: std::cell::OnceCell<(RevisionKey, std::sync::Arc<VerifiedRevision>)>,
}

impl std::fmt::Debug for SnapshotHandle<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotHandle")
            .field("revision", &self.row.revision)
            .field("sequence", &self.row.sequence)
            .field("eligibility_generation", &self.stamp.generation)
            .finish_non_exhaustive()
    }
}

impl SnapshotHandle<'_> {
    /// The pinned workspace revision.
    pub fn revision(&self) -> mneme_core::WorkspaceRevisionId {
        self.row.revision
    }

    /// The pinned revision's ledger sequence.
    pub fn sequence(&self) -> u64 {
        self.row.sequence
    }

    /// The pinned revision's parent.
    pub fn parent(&self) -> Option<mneme_core::WorkspaceRevisionId> {
        self.row.parent
    }

    /// The pinned revision's committed manifest digest.
    pub fn manifest_digest(&self) -> mneme_core::ContentDigest {
        self.row.manifest_digest
    }

    /// The eligibility generation the handle is pinned to.
    pub fn eligibility_generation(&self) -> u64 {
        self.stamp.generation
    }

    /// Ensure full verified membership is loaded (reusing cache when available)
    /// and revalidate pinned custody state live.
    fn ensure_full(
        &self,
    ) -> crate::error::Result<&(RevisionKey, std::sync::Arc<VerifiedRevision>)> {
        if let Some(pair) = self.full.get() {
            self.workspace.revalidate_pinned(&pair.0)?;
            return Ok(pair);
        }
        let pair = self.workspace.load_full_pinned(&self.row, &self.stamp)?;
        let _ = self.full.set(pair);
        self.full.get().ok_or_else(member_out_of_range)
    }

    /// The pinned revision's snapshot index.
    ///
    /// The custody state the handle was pinned under is revalidated live first,
    /// so no index naming erased or restored records is served across a
    /// barrier, a restore marker or a puncture.
    pub fn index(&self) -> crate::error::Result<&mneme_core::SnapshotIndex> {
        let (_, membership) = self.ensure_full()?;
        Ok(&membership.index)
    }

    /// The number of visible record revisions the pinned revision holds, after
    /// revalidating the pinned custody state live.
    pub fn record_count(&self) -> crate::error::Result<u64> {
        let (_, membership) = self.ensure_full()?;
        Ok(membership.member_count)
    }

    /// Whether the pinned revision holds a visible revision of `record_id`,
    /// after revalidating the pinned custody state live.
    pub fn contains(&self, record_id: mneme_core::RecordId) -> crate::error::Result<bool> {
        if let Some((key, membership)) = self.full.get() {
            self.workspace.revalidate_pinned(key)?;
            return Ok(membership.by_record.contains_key(&record_id));
        }
        if let Some(roots) = self.roots {
            return self
                .workspace
                .contains_v2_record(&self.row, roots, &self.stamp, record_id);
        }
        let (_, membership) = self.ensure_full()?;
        Ok(membership.by_record.contains_key(&record_id))
    }

    /// The first visible revision of `record_id`, in snapshot order.
    ///
    /// Only that record's payload is loaded and verified. An absent record is
    /// reported only after the pinned custody state is revalidated live, so an
    /// empty answer is refused exactly like a served one.
    pub fn get(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Option<mneme_core::RecordEnvelope>> {
        if let Some((key, membership)) = self.full.get() {
            let Some(first) = membership
                .by_record
                .get(&record_id)
                .and_then(|positions| positions.first())
            else {
                self.workspace.revalidate_pinned(key)?;
                return Ok(None);
            };
            let mut records =
                self.workspace
                    .serve_pinned(key, membership, std::slice::from_ref(first))?;
            return Ok(records.pop());
        }
        if let Some(roots) = self.roots {
            let mut records =
                self.workspace
                    .serve_v2_record(&self.row, roots, &self.stamp, record_id, true)?;
            return Ok(records.pop());
        }
        let (key, membership) = self.ensure_full()?;
        let Some(first) = membership
            .by_record
            .get(&record_id)
            .and_then(|positions| positions.first())
        else {
            return Ok(None);
        };
        let mut records =
            self.workspace
                .serve_pinned(key, membership, std::slice::from_ref(first))?;
        Ok(records.pop())
    }

    /// Every visible revision of `record_id` (more than one on a concurrent
    /// frontier), in snapshot order.
    pub fn revisions_of(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        if let Some((key, membership)) = self.full.get() {
            let positions = membership
                .by_record
                .get(&record_id)
                .map_or(&[][..], Vec::as_slice);
            return self.serve_with(key, membership, positions);
        }
        if let Some(roots) = self.roots {
            return self
                .workspace
                .serve_v2_record(&self.row, roots, &self.stamp, record_id, false);
        }
        let (key, membership) = self.ensure_full()?;
        let positions = membership
            .by_record
            .get(&record_id)
            .map_or(&[][..], Vec::as_slice);
        self.serve_with(key, membership, positions)
    }

    /// Every visible record of `kind`, in snapshot order, charged to `budget`
    /// before any payload is read.
    pub fn by_kind(
        &self,
        kind: mneme_core::RecordKind,
        budget: &mut ScanBudget,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let (key, membership) = self.ensure_full()?;
        let positions = membership.by_kind.get(&kind).map_or(&[][..], Vec::as_slice);
        budget.charge(count_of(positions.len())?)?;
        self.serve_with(key, membership, positions)
    }

    /// Every visible record whose identity falls in `range`, in snapshot order,
    /// charged to `budget` before any position is collected or payload read.
    pub fn range(
        &self,
        range: impl std::ops::RangeBounds<mneme_core::RecordId>,
        budget: &mut ScanBudget,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let (key, membership) = self.ensure_full()?;
        let bounds = (range.start_bound().cloned(), range.end_bound().cloned());
        let matched = membership
            .by_record
            .range(bounds)
            .map(|(_, positions)| positions.len())
            .fold(0_usize, usize::saturating_add);
        budget.charge(count_of(matched)?)?;
        let positions = membership
            .by_record
            .range(bounds)
            .flat_map(|(_, positions)| positions.iter().copied())
            .collect::<Vec<_>>();
        self.serve_with(key, membership, &positions)
    }

    /// Every visible record, charged to `budget` before any payload is read.
    pub fn scan(
        &self,
        budget: &mut ScanBudget,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let (key, membership) = self.ensure_full()?;
        budget.charge(membership.member_count)?;
        self.serve_with(key, membership, &membership.all_positions())
    }

    fn serve_with(
        &self,
        key: &RevisionKey,
        membership: &VerifiedRevision,
        positions: &[usize],
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        if positions.is_empty() {
            // Nothing to load, but an empty answer is still refused across a
            // barrier, a restore marker or a custody change.
            self.workspace.revalidate_pinned(key)?;
            return Ok(Vec::new());
        }
        self.workspace.serve_pinned(key, membership, positions)
    }
}

/// A record count as a budget charge.
fn count_of(records: usize) -> crate::error::Result<u64> {
    u64::try_from(records)
        .map_err(|_| crate::error::Failure::ValueOutOfRange("snapshot scan budget"))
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
    /// punctures; [`super::Workspace::ledger`] reopens a read-only handle's
    /// connection whenever the ledger files changed, so a handle opened on an
    /// immutable ledger still sees a marker written after it opened. A pending
    /// restore, a generation other than `pinned`, or a punctured scope is
    /// refused, and so is an encrypted scope whose key file is missing, a
    /// symbolic link or not a regular file. The returned custody state carries
    /// the key-tree digest, so a caller comparing two guards sees a replaced or
    /// modified key file.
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
        let (generation, custody, punctures) =
            live_custody_in(&*self.ledger()?, &self.root, scope)?;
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
///
/// When `scope` is encrypted its key file must be present as a plain regular
/// file.
fn live_custody_in(
    connection: &rusqlite::Connection,
    root: &std::path::Path,
    scope: Option<&mneme_core::ScopeId>,
) -> crate::error::Result<(u64, CustodyState, Vec<crate::keytree::KeyPunctureBarrier>)> {
    let transaction = connection.unchecked_transaction()?;
    let generation = super::meta_u64(&transaction, super::META_GENERATION)?;
    let custody = custody_state_in(&transaction, root)?;
    let punctures = match scope {
        Some(scope) => {
            super::custody::require_key_tree_in(&transaction, root, scope)?;
            super::custody::load_puncture_barriers_in(&transaction, scope)?
        }
        None => Vec::new(),
    };
    transaction.commit()?;
    Ok((generation, custody, punctures))
}

impl super::Workspace {
    /// Read the current committed snapshot, materializing only records
    /// belonging to `scope` (while still verifying the committed manifest
    /// membership and enforcing global retention/erasure barriers).
    ///
    /// Unreadable or corrupted payloads belonging to unrelated foreign scopes
    /// are never opened and cannot block this read; any missing or corrupted
    /// record envelope or retained source blob inside `scope` still fails closed.
    pub fn snapshot_for_scope(
        &self,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<super::Snapshot> {
        let revision = self.current_revision()?;
        self.snapshot_at_for_scope(revision, scope, None)
    }

    /// Read a pinned snapshot at `revision` (current or past), materializing
    /// only records belonging to `scope` and optionally pinning
    /// `pinned_generation`.
    ///
    /// Like [`super::Workspace::snapshot_at`], this holds the shared workspace
    /// read fence, refuses pending restores, verifies the committed revision
    /// manifest against the ledger, enforces all global retention/erasure
    /// barriers, and rechecks the eligibility generation before returning.
    /// Unlike a full snapshot read, only record envelopes and required retained
    /// source blobs belonging to `scope` are read and verified from disk, and
    /// the returned [`super::Snapshot::index`] includes only `scope`'s visible
    /// records.
    pub fn snapshot_at_for_scope(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
        scope: &mneme_core::ScopeId,
        pinned_generation: Option<u64>,
    ) -> crate::error::Result<super::Snapshot> {
        let _fence = self.begin_read()?;
        let row = super::revision_row_by_id(&*self.ledger()?, revision)?.ok_or_else(|| {
            crate::error::Failure::Integrity {
                revision,
                reason: "revision is not present in the ledger".to_owned(),
            }
        })?;
        let generation = self.eligibility_generation()?;
        if let Some(pinned) = pinned_generation
            && pinned != generation
        {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned,
                current: generation,
            });
        }
        let snapshot = self
            .load_scoped_snapshot_checked(row, scope, generation)
            .map_err(|error| self.explain_barrier(error, generation))?;
        let after = self.eligibility_generation()?;
        if after != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: after,
            });
        }
        Ok(snapshot)
    }

    fn load_scoped_snapshot_checked(
        &self,
        row: super::RevisionRow,
        scope: &mneme_core::ScopeId,
        generation: u64,
    ) -> crate::error::Result<super::Snapshot> {
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let loaded = self.load_scoped_snapshot_in(&transaction, &row, scope, generation);
        match loaded {
            Ok(snapshot) => {
                transaction.commit()?;
                Ok(snapshot)
            }
            Err(error) => {
                drop(transaction);
                Err(error)
            }
        }
    }

    fn load_scoped_snapshot_in(
        &self,
        connection: &rusqlite::Connection,
        row: &super::RevisionRow,
        scope: &mneme_core::ScopeId,
        generation: u64,
    ) -> crate::error::Result<super::Snapshot> {
        let key = self.revision_key_in(connection, row, generation)?;
        let membership = self.membership_in(connection, row, key)?;
        let positions = scoped_member_positions_in(connection, &membership, scope)?;
        let records = self.serve_scoped_members_in(connection, &membership, &positions, scope)?;
        let frontier = records
            .iter()
            .map(|record| (record.record_id, record.kind, record.revision_id))
            .collect::<Vec<_>>();
        let forgotten = super::sweep::forgotten_suppressions_in(connection)?;
        let index = super::snapshot_index(
            connection,
            &frontier,
            row.revision,
            row.sequence,
            &forgotten,
        )?;
        Ok(super::Snapshot {
            revision: row.revision,
            sequence: row.sequence,
            parent: row.parent,
            manifest_digest: row.manifest_digest,
            eligibility_generation: generation,
            records,
            index,
        })
    }

    /// Load and verify only the members in `positions`, verifying that each
    /// decoded envelope truly belongs to `scope` and checking only the retained
    /// source blobs required by those records (never inspecting foreign scopes).
    fn serve_scoped_members_in(
        &self,
        connection: &rusqlite::Connection,
        membership: &VerifiedRevision,
        positions: &[usize],
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let mut records = Vec::with_capacity(positions.len());
        for position in positions {
            let input = membership.input(*position)?;
            let record = self.load_verified_record_envelope(input, super::PayloadCheck::Cached)?;
            if record.scope != *scope {
                return Err(crate::error::Failure::Integrity {
                    revision: membership.row.revision,
                    reason: format!(
                        "record {} envelope scope {} does not match ledger scope {scope}",
                        record.record_id, record.scope
                    ),
                });
            }
            records.push(record);
        }
        self.verify_v2_served_sources_in(
            connection,
            membership.row.revision,
            membership.generation,
            &records,
        )?;
        Ok(records)
    }
}

/// Positions within `membership.members` whose ledger `records.scope` equals `scope`.
fn scoped_member_positions_in(
    connection: &rusqlite::Connection,
    membership: &VerifiedRevision,
    scope: &mneme_core::ScopeId,
) -> crate::error::Result<Vec<usize>> {
    let sequence = super::db_i64(membership.row.sequence, "sequence")?;
    let scope_text = scope.to_string();
    let mut statement = connection.prepare_cached(
        "SELECT r.record_id, r.revision_id
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         WHERE m.first_sequence <= ?1
           AND (m.last_sequence IS NULL OR m.last_sequence >= ?1)
           AND r.scope = ?2
         ORDER BY r.record_id",
    )?;
    let mut rows = statement.query(rusqlite::params![sequence, scope_text])?;
    let mut scoped_keys = std::collections::BTreeSet::new();
    while let Some(row) = rows.next()? {
        let record_id =
            super::record_id_from_blob(&row.get::<_, Vec<u8>>(0)?, membership.row.revision)?;
        let revision_id =
            super::revision_id_from_blob(&row.get::<_, Vec<u8>>(1)?, membership.row.revision)?;
        scoped_keys.insert((record_id, revision_id));
    }
    let positions = membership
        .members
        .iter()
        .enumerate()
        .filter(|(_, member)| scoped_keys.contains(&(member.record_id, member.revision_id)))
        .map(|(position, _)| position)
        .collect();
    Ok(positions)
}

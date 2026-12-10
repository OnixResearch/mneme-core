//! What one commit validates against and what it writes.
//!
//! A commit on a head whose v2 maps are current validates its batch against a
//! partial base: the snapshot index entries and envelopes of the records the
//! batch names or references, and the source bindings and retained digests of
//! the paths and digests it claims. Its plan then copies only the record map
//! and blob map paths it changes, closes and opens only the membership rows of
//! the revisions it replaces, adds or drops, and journals only the required
//! blobs that change, so no part of it scales with the vault.
//! A forgotten record still current at the head is dropped exactly as a full
//! commit drops it, by looking each recorded forget up in the record map, so
//! that step costs one lookup per recorded forget rather than one per record.
//!
//! Any other head takes the full path once: the base snapshot is loaded as a
//! v1 commit always did, and both maps and the source facts are built from the
//! new revision's complete record set (see [`super::manifestv2`]).

/// The index an incremental commit reads its base revision's publications
/// through, so that lookup never scans every publication the ledger holds.
pub(super) const BASE_PUBLICATIONS_DDL: &str = "
CREATE INDEX IF NOT EXISTS publication_intents_sequence
    ON publication_intents(revision_sequence);
";

/// Membership rows a commit closes and opens.
#[derive(Debug, Default)]
pub(super) struct MembershipChange {
    pub(super) closed: Vec<(mneme_core::RecordId, mneme_core::RevisionId)>,
    pub(super) opened: Vec<(mneme_core::RecordId, mneme_core::RevisionId)>,
    /// Record ids no current revision remains for.
    pub(super) dropped: Vec<mneme_core::RecordId>,
}

/// The source facts of one current source revision.
#[derive(Clone, Debug)]
pub(super) struct SourceRow {
    pub(super) record_id: mneme_core::RecordId,
    pub(super) revision_id: mneme_core::RevisionId,
    pub(super) scope: String,
    pub(super) binding: Option<(String, mneme_core::RecordId)>,
    pub(super) digest: Option<mneme_core::ContentDigest>,
}

impl SourceRow {
    /// The facts of `record`, when it is a source revision that binds a path or
    /// retains bytes.
    pub(super) fn of(record: &mneme_core::RecordEnvelope) -> crate::error::Result<Option<Self>> {
        let binding = super::validation::source_binding(record)?;
        let digest = super::validation::retained_source_digest(record);
        if binding.is_none() && digest.is_none() {
            return Ok(None);
        }
        Ok(Some(SourceRow {
            record_id: record.record_id,
            revision_id: record.revision_id,
            scope: record.scope.to_string(),
            binding,
            digest,
        }))
    }

    /// The columns the row stores after its record and revision ids.
    pub(super) fn columns(&self) -> SourceColumns {
        SourceColumns {
            scope: self.scope.clone(),
            path: self.binding.as_ref().map(|(path, _)| path.clone()),
            entity: self
                .binding
                .as_ref()
                .map(|(_, entity)| entity.as_bytes().to_vec()),
            digest: self.digest.map(|digest| digest.as_bytes().to_vec()),
            algorithm: self
                .digest
                .map(|digest| digest.algorithm().symbol().to_owned()),
        }
    }
}

/// The stored columns of one `merkle_source_index` row after its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SourceColumns {
    pub(super) scope: String,
    pub(super) path: Option<String>,
    pub(super) entity: Option<Vec<u8>>,
    pub(super) digest: Option<Vec<u8>>,
    pub(super) algorithm: Option<String>,
}

/// Drop the source facts of every revision a recorded `Forgotten` suppression
/// covers, read from `retention_suppressions` itself, so a forgotten source's
/// path, entity binding and digest never outlive the forget whichever path
/// wrote the suppression.
///
/// Every transaction that writes suppressions calls this after writing them.
/// An identity-level suppression stores an empty `target_revision` and covers
/// every revision of its record; a revision-level one covers that revision.
pub(super) fn scrub_forgotten_source_facts(
    transaction: &rusqlite::Transaction<'_>,
) -> crate::error::Result<()> {
    transaction.execute(
        "DELETE FROM merkle_source_index
         WHERE EXISTS (
             SELECT 1 FROM retention_suppressions s
             WHERE s.mode = ?1
               AND s.target_id = merkle_source_index.record_id
               AND (length(s.target_revision) = 0
                    OR s.target_revision = merkle_source_index.revision_id))",
        rusqlite::params![crate::lifecycle::SuppressionMode::Forgotten.as_str()],
    )?;
    Ok(())
}

/// Everything a prepared commit writes beyond its own record and blob rows.
pub(super) struct CommitPlan {
    pub(super) roots: crate::catalog::ManifestMapRoots,
    pub(super) nodes: Vec<(super::searchtree::NodeDigest, Vec<u8>)>,
    pub(super) membership: MembershipChange,
    pub(super) blobs_added: std::collections::BTreeSet<mneme_core::ContentDigest>,
    pub(super) blobs_removed: std::collections::BTreeSet<mneme_core::ContentDigest>,
    /// Blobs that must be present before the revision's rows are written.
    pub(super) required: std::collections::BTreeSet<mneme_core::ContentDigest>,
    /// Records whose retained sources must match their registered lengths.
    pub(super) source_records: Vec<mneme_core::RecordEnvelope>,
    /// Whether the source facts are rebuilt instead of patched.
    pub(super) is_source_rebuild: bool,
    pub(super) sources_removed: Vec<(mneme_core::RecordId, mneme_core::RevisionId)>,
    pub(super) sources_added: Vec<SourceRow>,
}

/// What a commit validates its batch against.
pub(super) struct ValidationBase<'a> {
    pub(super) index: std::borrow::Cow<'a, mneme_core::SnapshotIndex>,
    /// Prior envelopes: every record on the full path, the current revisions of
    /// the batch's records on the incremental one.
    pub(super) records: std::borrow::Cow<'a, [mneme_core::RecordEnvelope]>,
    /// Prior source bindings of every path the batch could conflict with.
    pub(super) bindings: Vec<(String, mneme_core::RecordId)>,
    /// Retained digests prior records of the command's scope already bind.
    pub(super) bound_in_scope: std::collections::BTreeSet<mneme_core::ContentDigest>,
}

impl<'a> ValidationBase<'a> {
    /// The base a full snapshot provides.
    pub(super) fn of_snapshot(
        snapshot: &'a super::Snapshot,
        scope: &mneme_core::ScopeId,
    ) -> crate::error::Result<Self> {
        let bindings = snapshot
            .records
            .iter()
            .map(super::validation::source_binding)
            .collect::<crate::error::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        let bound_in_scope = snapshot
            .records
            .iter()
            .filter(|record| record.scope == *scope)
            .filter_map(super::validation::retained_source_digest)
            .collect();
        Ok(ValidationBase {
            index: std::borrow::Cow::Borrowed(&snapshot.index),
            records: std::borrow::Cow::Borrowed(&snapshot.records),
            bindings,
            bound_in_scope,
        })
    }
}

/// One current revision of a record, as membership and the records table name it.
struct OpenRevision {
    revision_id: mneme_core::RevisionId,
    kind: mneme_core::RecordKind,
    envelope_digest: Vec<u8>,
    payload_digest: Vec<u8>,
    full_digest: Vec<u8>,
}

/// Every record id a batch names or references.
fn touched_records(
    command: &crate::requests::CommitCommand,
) -> std::collections::BTreeSet<mneme_core::RecordId> {
    let mut touched: std::collections::BTreeSet<mneme_core::RecordId> = command
        .records
        .iter()
        .map(|draft| draft.record_id)
        .collect();
    let mut pending: Vec<&mneme_core::Value> = command
        .records
        .iter()
        .flat_map(|draft| draft.payload.as_map().values())
        .collect();
    while let Some(value) = pending.pop() {
        match value {
            mneme_core::Value::Record(record) => {
                if let Ok(reference) =
                    mneme_core::Reference::from_value(value, &mneme_core::Path::root())
                    && let Some(target) = reference.target()
                {
                    touched.insert(target);
                }
                pending.extend(record.fields());
            }
            mneme_core::Value::Sequence(items) => pending.extend(items),
            mneme_core::Value::Set(items) => pending.extend(items),
            mneme_core::Value::Dictionary(entries) => {
                pending.extend(entries.iter().flat_map(|(key, item)| [key, item]));
            }
            mneme_core::Value::Embedded(inner) => pending.push(inner),
            mneme_core::Value::Boolean(_)
            | mneme_core::Value::Double(_)
            | mneme_core::Value::SignedInteger(_)
            | mneme_core::Value::String(_)
            | mneme_core::Value::ByteString(_)
            | mneme_core::Value::Symbol(_) => {}
        }
    }
    touched
}

fn open_revisions(
    connection: &rusqlite::Connection,
    record_id: mneme_core::RecordId,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<OpenRevision>> {
    let mut statement = connection.prepare_cached(
        "SELECT r.revision_id, r.kind, r.envelope_digest, r.payload_digest, r.full_digest
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         WHERE m.record_id = ?1 AND m.last_sequence IS NULL
         ORDER BY r.revision_id",
    )?;
    let rows = statement
        .query_map(rusqlite::params![record_id.as_bytes().as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(
            |(revision_id, kind, envelope_digest, payload_digest, full_digest)| {
                Ok(OpenRevision {
                    revision_id: super::revision_id_from_blob(&revision_id, revision)?,
                    kind: mneme_core::RecordKind::parse(&kind).ok_or_else(|| {
                        crate::error::Failure::Integrity {
                            revision,
                            reason: format!("unknown record kind {kind}"),
                        }
                    })?,
                    envelope_digest,
                    payload_digest,
                    full_digest,
                })
            },
        )
        .collect()
}

/// The open revisions of one record at the head, after requiring membership
/// and the pre-fetched record map entry to name the same revisions.
///
/// The kind the validation base uses is the one the authenticated record map
/// names; the unauthenticated records table must agree with it.
fn verify_mapped_open_revisions(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
    record_id: mneme_core::RecordId,
    mapped_entry: Option<super::searchtree::MapEntry>,
) -> crate::error::Result<Vec<OpenRevision>> {
    let open = open_revisions(connection, record_id, revision)?;
    let mapped = mapped_entry
        .map(|entry| super::manifestv2::RecordMapEntry::from_payload(&entry.payload))
        .transpose()
        .map_err(|reason| crate::error::Failure::Integrity { revision, reason })?;
    let (mapped_kind, mapped_revisions): (
        Option<mneme_core::RecordKind>,
        std::collections::BTreeSet<mneme_core::RevisionId>,
    ) = mapped.map_or_else(Default::default, |entry| {
        (Some(entry.kind), entry.revisions.into_keys().collect())
    });
    let open_ids: std::collections::BTreeSet<mneme_core::RevisionId> =
        open.iter().map(|open| open.revision_id).collect();
    let reason = if mapped_revisions != open_ids {
        "the record map does not match the head's membership"
    } else if open.iter().any(|open| Some(open.kind) != mapped_kind) {
        "the records table names another kind than the record map"
    } else {
        return Ok(open);
    };
    Err(crate::error::Failure::Integrity {
        revision,
        reason: reason.to_owned(),
    })
}

/// The retained revisions of one record committed at or before `sequence`.
fn known_revisions(
    connection: &rusqlite::Connection,
    record_id: mneme_core::RecordId,
    sequence: u64,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<mneme_core::RevisionId>> {
    let mut statement = connection.prepare_cached(
        "SELECT revision_id FROM records WHERE record_id = ?1 AND recorded_order <= ?2",
    )?;
    let rows = statement
        .query_map(
            rusqlite::params![
                record_id.as_bytes().as_slice(),
                super::db_i64(sequence, "revision sequence")?
            ],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|bytes| super::revision_id_from_blob(bytes, revision))
        .collect()
}

/// Source bindings current records hold on `paths`.
fn prior_bindings(
    connection: &rusqlite::Connection,
    paths: &std::collections::BTreeSet<String>,
    forgotten: &super::sweep::ForgottenSuppressions,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<(String, mneme_core::RecordId)>> {
    let mut statement = connection.prepare_cached(
        "SELECT record_id, revision_id, entity FROM merkle_source_index
         WHERE path = ?1 AND entity IS NOT NULL",
    )?;
    let per_path = paths
        .iter()
        .map(|path| {
            let rows = statement
                .query_map(rusqlite::params![path], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let entities = visible_rows(&rows, forgotten, revision)?;
            Ok(entities.into_iter().map(|entity| (path.clone(), entity)))
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    Ok(per_path.into_iter().flatten().collect())
}

/// The third column of every source-fact row whose revision is not forgotten,
/// decoded as a record id.
fn visible_rows(
    rows: &[(Vec<u8>, Vec<u8>, Vec<u8>)],
    forgotten: &super::sweep::ForgottenSuppressions,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<mneme_core::RecordId>> {
    rows.iter()
        .map(|(record_id, revision_id, value)| {
            let record_id = super::record_id_from_blob(record_id, revision)?;
            let revision_id = super::revision_id_from_blob(revision_id, revision)?;
            let is_visible = !forgotten.matches(record_id, revision_id);
            is_visible
                .then(|| super::record_id_from_blob(value, revision))
                .transpose()
        })
        .collect::<crate::error::Result<Vec<_>>>()
        .map(|values| values.into_iter().flatten().collect())
}

/// The digests among `digests` that a current record of `scope` retains.
fn bound_digests(
    connection: &rusqlite::Connection,
    scope: &mneme_core::ScopeId,
    digests: &std::collections::BTreeSet<mneme_core::ContentDigest>,
    forgotten: &super::sweep::ForgottenSuppressions,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<std::collections::BTreeSet<mneme_core::ContentDigest>> {
    let mut statement = connection.prepare_cached(
        "SELECT record_id, revision_id, record_id FROM merkle_source_index
         WHERE scope = ?1 AND digest = ?2 AND algorithm = ?3",
    )?;
    let scope = scope.to_string();
    let bound = digests
        .iter()
        .map(|digest| {
            let rows = statement
                .query_map(
                    rusqlite::params![
                        scope,
                        digest.as_bytes().as_slice(),
                        digest.algorithm().symbol()
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let is_bound = !visible_rows(&rows, forgotten, revision)?.is_empty();
            Ok(is_bound.then_some(*digest))
        })
        .collect::<crate::error::Result<Vec<_>>>()?;
    Ok(bound.into_iter().flatten().collect())
}

/// The paths and retained digests a batch's source drafts claim.
#[allow(clippy::type_complexity)] // the two key sets one batch's sources name
fn claimed_sources(
    command: &crate::requests::CommitCommand,
) -> crate::error::Result<(
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<mneme_core::ContentDigest>,
)> {
    let sources: Vec<&crate::requests::RecordDraft> = command
        .records
        .iter()
        .filter(|draft| draft.kind == mneme_core::RecordKind::SourceRevision)
        .collect();
    let paths = sources
        .iter()
        .filter_map(|draft| {
            draft
                .payload
                .get("path-hint")
                .and_then(mneme_core::Value::as_string)
        })
        .map(str::to_owned)
        .collect();
    let digests = sources
        .iter()
        .map(|draft| super::validation::retained_source_draft(draft))
        .collect::<crate::error::Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .map(|(digest, _, _)| digest)
        .collect();
    Ok((paths, digests))
}

/// The head maps an incremental commit edits, opened once per commit.
pub(super) struct HeadMaps {
    pub(super) row: super::RevisionRow,
    pub(super) roots: crate::catalog::ManifestMapRoots,
}

/// Whether the ledger marks its maps and source facts current for its head,
/// so that the next commit validates against the source facts.
pub(super) fn is_source_index_current(
    connection: &rusqlite::Connection,
) -> crate::error::Result<bool> {
    if !super::table_exists(connection, "merkle_source_index")? {
        return Ok(false);
    }
    let marker = super::meta_blob_optional(connection, super::manifestv2::META_MAP_HEAD)?;
    let head = super::meta_blob_optional(connection, super::META_CURRENT_SEQUENCE)?;
    Ok(marker.is_some() && marker == head)
}

impl super::Workspace {
    /// Drop the source facts and the marker that makes them current, so the
    /// next commit takes the full path and rebuilds them, and both maps, from
    /// its verified base snapshot.
    pub(super) fn reset_source_index(&mut self) -> crate::error::Result<()> {
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM merkle_source_index", [])?;
        transaction.execute(
            "DELETE FROM meta WHERE key = ?1",
            rusqlite::params![super::manifestv2::META_MAP_HEAD],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// The head's maps, when they and the source facts are current for it.
    pub(super) fn incremental_head(
        &self,
        base: mneme_core::WorkspaceRevisionId,
    ) -> crate::error::Result<Option<HeadMaps>> {
        let db = self.ledger()?;
        let row = super::require_revision_row(&db, base)?;
        let Some(roots) = super::manifestv2::verified_roots(&row)? else {
            return Ok(None);
        };
        let marker = super::meta_blob_optional(&db, super::manifestv2::META_MAP_HEAD)?;
        let is_current = marker.is_some_and(|marker| marker == row.sequence.to_string().as_bytes());
        Ok(is_current.then_some(HeadMaps { row, roots }))
    }

    /// The partial base an incremental commit validates its batch against.
    ///
    /// Every record the batch names or references is looked up in the record
    /// map and in membership, which must agree; only the batch's own records
    /// have their current envelopes loaded.
    pub(super) fn incremental_base(
        &self,
        command: &crate::requests::CommitCommand,
        head: &HeadMaps,
        generation: u64,
    ) -> crate::error::Result<ValidationBase<'static>> {
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        self.align_facts_in(&transaction, generation)?;
        let revision = head.row.revision;
        let forgotten = super::sweep::forgotten_suppressions_in(&transaction)?;
        let batch: std::collections::BTreeSet<mneme_core::RecordId> = command
            .records
            .iter()
            .map(|draft| draft.record_id)
            .collect();
        let mut index = mneme_core::SnapshotIndex::new();
        let mut to_load = Vec::with_capacity(batch.len());
        let mut touched: Vec<(super::searchtree::NodeDigest, mneme_core::RecordId)> =
            touched_records(command)
                .into_iter()
                .map(|record_id| (super::manifestv2::record_key(record_id), record_id))
                .collect();
        touched.sort_by_key(|(key, _)| *key);
        let keys: Vec<super::searchtree::NodeDigest> =
            touched.iter().map(|(key, _)| *key).collect();
        let cache = self.map_node_cache_for(&transaction)?;
        let mut records = super::manifestv2::record_tree(&transaction, revision).with_cache(cache);
        let mapped_entries = records.get_batch(head.roots.record_map_root, &keys)?;
        let no_parents = std::collections::BTreeSet::new();
        for ((_, record_id), mapped_entry) in touched.into_iter().zip(mapped_entries) {
            let visible: Vec<OpenRevision> =
                verify_mapped_open_revisions(&transaction, revision, record_id, mapped_entry)?
                    .into_iter()
                    .filter(|open| !forgotten.matches(record_id, open.revision_id))
                    .collect();
            for open in &visible {
                index.add_frontier_revision(record_id, open.kind, open.revision_id, &no_parents);
            }
            if index.get(&record_id).is_some() {
                for known in known_revisions(&transaction, record_id, head.row.sequence, revision)?
                {
                    if !forgotten.matches(record_id, known) {
                        index.record_revision(record_id, known);
                    }
                }
            }
            if batch.contains(&record_id) {
                to_load.extend(visible.into_iter().map(|open| (record_id, open)));
            }
        }
        to_load.sort_by_key(|(record_id, _)| *record_id);
        let prior = self.load_open_envelopes(&transaction, &to_load, revision, generation)?;
        let (paths, digests) = claimed_sources(command)?;
        let bindings = prior_bindings(&transaction, &paths, &forgotten, revision)?;
        let bound_in_scope =
            bound_digests(&transaction, &command.scope, &digests, &forgotten, revision)?;
        let loaded = records.nodes_loaded();
        drop(records);
        transaction.commit()?;
        self.count(|trace| trace.map_nodes_loaded = trace.map_nodes_loaded.saturating_add(loaded));
        Ok(ValidationBase {
            index: std::borrow::Cow::Owned(index),
            records: std::borrow::Cow::Owned(prior),
            bindings,
            bound_in_scope,
        })
    }

    fn load_open_envelopes(
        &self,
        connection: &rusqlite::Connection,
        open: &[(mneme_core::RecordId, OpenRevision)],
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let keys = open
            .iter()
            .map(|(_, open)| super::digest_32(&open.full_digest))
            .collect::<crate::error::Result<std::collections::BTreeSet<_>>>()?;
        let lengths = if keys.is_empty() {
            super::BlobIndex::new()
        } else {
            super::publishing::blob_lengths_for(connection, &keys)?
        };
        open.iter()
            .map(|(record_id, open)| {
                self.load_verified_record_envelope(
                    super::VerifiedRecordEnvelopeInput {
                        record_id: *record_id,
                        revision_id: open.revision_id,
                        kind: open.kind,
                        envelope_digest: &open.envelope_digest,
                        payload_digest: &open.payload_digest,
                        full_digest: &open.full_digest,
                        revision,
                        generation,
                        lengths: &lengths,
                    },
                    super::PayloadCheck::Cached,
                )
            })
            .collect()
    }
}

/// How one commit changes the record map and the reference counts it implies.
#[derive(Default)]
struct RecordChanges {
    membership: MembershipChange,
    /// Reference counts gained and lost, keyed by digest bytes.
    gained: std::collections::BTreeMap<[u8; 32], (mneme_core::ContentDigest, u64)>,
    lost: std::collections::BTreeMap<[u8; 32], (mneme_core::ContentDigest, u64)>,
    /// Blobs the opened revisions require.
    required: std::collections::BTreeSet<mneme_core::ContentDigest>,
    opened_records: Vec<mneme_core::RecordEnvelope>,
}

fn count_digest(
    counts: &mut std::collections::BTreeMap<[u8; 32], (mneme_core::ContentDigest, u64)>,
    digest: mneme_core::ContentDigest,
) {
    let entry = counts.entry(*digest.as_bytes()).or_insert((digest, 0));
    entry.1 = entry.1.saturating_add(1);
}

fn counted(
    counts: &std::collections::BTreeMap<[u8; 32], (mneme_core::ContentDigest, u64)>,
    key: &[u8; 32],
) -> u64 {
    counts.get(key).map_or(0, |(_, count)| *count)
}

/// The blobs one new revision requires: its full-record digest and its
/// retained source digest.
fn new_revision_blobs(record: &mneme_core::RecordEnvelope) -> super::manifestv2::RevisionBlobs {
    super::manifestv2::RevisionBlobs {
        full: record.full_digest(),
        source: super::validation::retained_source_digest(record),
    }
}

/// The publication digests the base revision's own commit requested.
fn base_publications(
    connection: &rusqlite::Connection,
    sequence: u64,
) -> crate::error::Result<std::collections::BTreeSet<[u8; 32]>> {
    let mut statement = connection.prepare_cached(
        "SELECT desired_digest FROM publication_intents WHERE revision_sequence = ?1",
    )?;
    let rows = statement
        .query_map(
            rusqlite::params![super::db_i64(sequence, "sequence")?],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.iter().map(|bytes| super::digest_32(bytes)).collect()
}

/// The record ids every open membership row names, by revision.
fn open_membership(
    connection: &rusqlite::Connection,
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>>
{
    let mut statement = connection.prepare(
        "SELECT record_id, revision_id FROM record_membership WHERE last_sequence IS NULL",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|(record_id, revision_id)| {
            Ok((
                super::record_id_from_blob(record_id, revision)?,
                super::revision_id_from_blob(revision_id, revision)?,
            ))
        })
        .collect()
}

/// A base snapshot and the new state the full path derives from it.
pub(super) struct FullState<'a> {
    pub(super) prior: &'a super::Snapshot,
    pub(super) snapshot_records: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
    /// The full-record digest the manifest names for each record revision.
    pub(super) full_digests: std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::ContentDigest,
    >,
    /// The base revision's required blob set.
    pub(super) prior_blobs: std::collections::BTreeSet<mneme_core::ContentDigest>,
}

impl super::Workspace {
    /// Plan a commit on a head whose maps are current, touching only the map
    /// paths, membership rows and journal rows the batch changes.
    pub(super) fn plan_incremental(
        &self,
        command: &crate::requests::CommitCommand,
        head: &HeadMaps,
        new_records: &[mneme_core::RecordEnvelope],
    ) -> crate::error::Result<CommitPlan> {
        *self.pending_map_nodes.borrow_mut() = None;
        let db = self.ledger()?;
        let revision = head.row.revision;
        let forgotten = super::sweep::forgotten_suppressions_in(&db)?;
        // A stable sort keeps each record's revisions in batch order.
        let mut ordered: Vec<&mneme_core::RecordEnvelope> = new_records.iter().collect();
        ordered.sort_by_key(|record| record.record_id);
        let batch_ids: std::collections::BTreeSet<mneme_core::RecordId> =
            ordered.iter().map(|record| record.record_id).collect();
        let forgotten_ids: std::collections::BTreeSet<mneme_core::RecordId> = forgotten
            .identities
            .iter()
            .copied()
            .chain(forgotten.revisions.iter().map(|(record_id, _)| *record_id))
            .filter(|record_id| !batch_ids.contains(record_id))
            .collect();
        let cache = self.map_node_cache_for(&db)?;
        let mut records = super::manifestv2::record_tree(&db, revision).with_cache(cache);
        let mut changes = RecordChanges::default();
        let batches = ordered
            .chunk_by(|left, right| left.record_id == right.record_id)
            .filter_map(|batch| batch.first().map(|first| (first.record_id, batch)));
        let forgotten_only = forgotten_ids.iter().map(|record_id| (*record_id, &[][..]));
        let mut work: Vec<(
            super::searchtree::NodeDigest,
            mneme_core::RecordId,
            &[&mneme_core::RecordEnvelope],
        )> = batches
            .chain(forgotten_only)
            .map(|(record_id, batch)| (super::manifestv2::record_key(record_id), record_id, batch))
            .collect();
        work.sort_by_key(|(key, _, _)| *key);
        let record_keys: Vec<super::searchtree::NodeDigest> =
            work.iter().map(|(key, _, _)| *key).collect();
        let prior_records = records.get_batch(head.roots.record_map_root, &record_keys)?;
        let mut record_edits = Vec::with_capacity(work.len());
        for ((key, record_id, batch), prior_entry) in work.into_iter().zip(prior_records) {
            let edit = RecordEdit {
                record_id,
                batch,
                forgotten: &forgotten,
            };
            if let Some(batch_edit) =
                plan_record_edit(&records, key, prior_entry, &edit, &mut changes)?
            {
                record_edits.push(batch_edit);
            }
        }
        let record_root = records.apply_batch(head.roots.record_map_root, &record_edits)?;
        let record_written = records.finish(record_root)?;
        let mut staged_cached = records.verified_pending_nodes(&record_written);
        let mut nodes = record_written;
        let published: std::collections::BTreeSet<mneme_core::ContentDigest> = command
            .publications
            .iter()
            .map(crate::requests::PublicationDraft::desired_digest)
            .collect();
        let mut blobs = super::manifestv2::blob_tree(&db, revision).with_cache(cache);
        let previously_published = base_publications(&db, head.row.sequence)?;
        let journal = apply_blobs(
            &mut blobs,
            head.roots.blob_map_root,
            &changes,
            &published,
            &previously_published,
        )?;
        let blob_written = blobs.finish(journal.root)?;
        staged_cached.extend(blobs.verified_pending_nodes(&blob_written));
        nodes.extend(blob_written);
        let roots = crate::catalog::ManifestMapRoots {
            record_map_root: record_root,
            blob_map_root: journal.root,
        };
        *self.pending_map_nodes.borrow_mut() = Some(super::PendingMapNodes {
            expected_sequence: head.row.sequence.saturating_add(1),
            expected_roots: roots,
            nodes: staged_cached,
        });
        let loaded = records.nodes_loaded().saturating_add(blobs.nodes_loaded());
        self.count(|trace| trace.map_nodes_loaded = trace.map_nodes_loaded.saturating_add(loaded));
        let mut required = changes.required;
        required.extend(published);
        let sources_added = source_rows(&changes.opened_records)?;
        Ok(CommitPlan {
            roots,
            nodes,
            sources_removed: changes.membership.closed.clone(),
            membership: changes.membership,
            blobs_added: journal.added,
            blobs_removed: journal.removed,
            required,
            source_records: changes.opened_records,
            is_source_rebuild: false,
            sources_added,
        })
    }

    /// Plan a commit from its complete new record set: the one-time migration
    /// of a head without current maps.
    pub(super) fn plan_full(
        &self,
        command: &crate::requests::CommitCommand,
        state: FullState<'_>,
    ) -> crate::error::Result<CommitPlan> {
        *self.pending_map_nodes.borrow_mut() = None;
        let db = self.ledger()?;
        let revision = state.prior.revision;
        let mut entries: std::collections::BTreeMap<
            mneme_core::RecordId,
            super::manifestv2::RecordMapEntry,
        > = std::collections::BTreeMap::new();
        for (key, record) in &state.snapshot_records {
            let full = state
                .full_digests
                .get(key)
                .copied()
                .unwrap_or_else(|| record.full_digest());
            entries
                .entry(record.record_id)
                .or_insert_with(|| super::manifestv2::RecordMapEntry {
                    record_id: record.record_id,
                    kind: record.kind,
                    revisions: std::collections::BTreeMap::new(),
                })
                .revisions
                .insert(
                    record.revision_id,
                    super::manifestv2::RevisionBlobs {
                        full,
                        source: super::validation::retained_source_digest(record),
                    },
                );
        }
        let published: std::collections::BTreeSet<mneme_core::ContentDigest> = command
            .publications
            .iter()
            .map(crate::requests::PublicationDraft::desired_digest)
            .collect();
        let entries: Vec<super::manifestv2::RecordMapEntry> = entries.into_values().collect();
        let built = super::manifestv2::build_maps(&db, revision, &entries, &published)?;
        let open = open_membership(&db, revision)?;
        let membership = full_membership(&open, &state.snapshot_records);
        let source_records: Vec<mneme_core::RecordEnvelope> =
            state.snapshot_records.into_values().collect();
        let sources_added = source_rows(&source_records)?;
        Ok(CommitPlan {
            roots: built.roots,
            nodes: built.nodes,
            membership,
            blobs_added: built
                .blobs
                .difference(&state.prior_blobs)
                .copied()
                .collect(),
            blobs_removed: state
                .prior_blobs
                .difference(&built.blobs)
                .copied()
                .collect(),
            required: built.blobs,
            source_records,
            is_source_rebuild: true,
            sources_removed: Vec::new(),
            sources_added,
        })
    }
}

/// The membership rows the full path closes and opens: every open row the new
/// record set no longer holds, and every revision it holds that is not open.
fn full_membership(
    open: &std::collections::BTreeSet<(mneme_core::RecordId, mneme_core::RevisionId)>,
    snapshot: &std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
) -> MembershipChange {
    let active: std::collections::BTreeSet<mneme_core::RecordId> =
        snapshot.keys().map(|(record_id, _)| *record_id).collect();
    let closed: Vec<_> = open
        .iter()
        .filter(|key| !snapshot.contains_key(key))
        .copied()
        .collect();
    let dropped: std::collections::BTreeSet<mneme_core::RecordId> = closed
        .iter()
        .map(|(record_id, _)| *record_id)
        .filter(|record_id| !active.contains(record_id))
        .collect();
    MembershipChange {
        opened: snapshot
            .keys()
            .filter(|key| !open.contains(key))
            .copied()
            .collect(),
        closed,
        dropped: dropped.into_iter().collect(),
    }
}

/// The source facts of every source revision among `records`.
fn source_rows(records: &[mneme_core::RecordEnvelope]) -> crate::error::Result<Vec<SourceRow>> {
    records
        .iter()
        .map(SourceRow::of)
        .collect::<crate::error::Result<Vec<_>>>()
        .map(|rows| rows.into_iter().flatten().collect())
}

/// One record's part of a commit: its new revisions, in batch order, and the
/// forgotten revisions to drop.
struct RecordEdit<'a> {
    record_id: mneme_core::RecordId,
    batch: &'a [&'a mneme_core::RecordEnvelope],
    forgotten: &'a super::sweep::ForgottenSuppressions,
}

/// Plan one record's map edit from its pre-fetched prior entry, updating
/// membership and blob reference-count changes.
fn plan_record_edit(
    store: &super::searchtree::MapTree<'_>,
    key: super::searchtree::NodeDigest,
    prior_entry: Option<super::searchtree::MapEntry>,
    edit: &RecordEdit<'_>,
    changes: &mut RecordChanges,
) -> crate::error::Result<Option<super::searchtree::BatchEdit>> {
    let RecordEdit {
        record_id,
        batch,
        forgotten,
    } = *edit;
    let prior = prior_entry
        .map(|entry| super::manifestv2::RecordMapEntry::from_payload(&entry.payload))
        .transpose()
        .map_err(|reason| store.failure(reason))?;
    let Some(kind) = batch
        .first()
        .map(|record| record.kind)
        .or(prior.as_ref().map(|entry| entry.kind))
    else {
        return Ok(None);
    };
    let before = prior.map(|entry| entry.revisions).unwrap_or_default();
    let mut after = before.clone();
    for record in batch {
        after.insert(record.revision_id, new_revision_blobs(record));
    }
    for record in batch {
        for parent in record.parents() {
            after.remove(&parent);
        }
    }
    after.retain(|revision_id, _| {
        !(before.contains_key(revision_id) && forgotten.matches(record_id, *revision_id))
    });
    for (revision_id, blobs) in &before {
        if after.contains_key(revision_id) {
            continue;
        }
        changes.membership.closed.push((record_id, *revision_id));
        blobs
            .digests()
            .for_each(|digest| count_digest(&mut changes.lost, digest));
    }
    for record in batch {
        let Some(blobs) = after.get(&record.revision_id) else {
            continue;
        };
        changes
            .membership
            .opened
            .push((record_id, record.revision_id));
        blobs.digests().for_each(|digest| {
            count_digest(&mut changes.gained, digest);
            changes.required.insert(digest);
        });
        changes.opened_records.push((*record).clone());
    }
    if after == before {
        return Ok(None);
    }
    if after.is_empty() {
        changes.membership.dropped.push(record_id);
        return Ok(Some(super::searchtree::BatchEdit::Remove(key)));
    }
    let entry = super::manifestv2::RecordMapEntry {
        record_id,
        kind,
        revisions: after,
    };
    Ok(Some(super::searchtree::BatchEdit::Upsert(
        entry.to_map_entry(),
    )))
}

/// The blob map after a commit and the required-set changes it journals.
struct BlobJournal {
    root: super::searchtree::NodeDigest,
    added: std::collections::BTreeSet<mneme_core::ContentDigest>,
    removed: std::collections::BTreeSet<mneme_core::ContentDigest>,
}

/// Apply reference-count changes and this commit's publications to the blob
/// map in one sorted batch lookup and one sorted batch tree update.
///
/// The digests touched are those whose count changes, those this commit
/// publishes, and those the base revision published: only those can hold a
/// zero count, which a digest keeps only while a publication requires it.
fn apply_blobs(
    store: &mut super::searchtree::MapTree<'_>,
    root: super::searchtree::NodeDigest,
    changes: &RecordChanges,
    published: &std::collections::BTreeSet<mneme_core::ContentDigest>,
    previously_published: &std::collections::BTreeSet<[u8; 32]>,
) -> crate::error::Result<BlobJournal> {
    let mut candidates: std::collections::BTreeMap<[u8; 32], Option<mneme_core::ContentDigest>> =
        previously_published
            .iter()
            .map(|key| (*key, None))
            .collect();
    let named = changes
        .gained
        .values()
        .chain(changes.lost.values())
        .map(|(digest, _)| *digest)
        .chain(published.iter().copied());
    for digest in named {
        candidates.insert(*digest.as_bytes(), Some(digest));
    }
    let is_published: std::collections::BTreeSet<[u8; 32]> =
        published.iter().map(|digest| *digest.as_bytes()).collect();
    let mut work: Vec<(
        super::searchtree::NodeDigest,
        [u8; 32],
        Option<mneme_core::ContentDigest>,
    )> = candidates
        .into_iter()
        .map(|(bytes, candidate)| (super::manifestv2::blob_key_bytes(&bytes), bytes, candidate))
        .collect();
    work.sort_by_key(|(key, _, _)| *key);
    let blob_keys: Vec<super::searchtree::NodeDigest> =
        work.iter().map(|(key, _, _)| *key).collect();
    let prior_blobs = store.get_batch(root, &blob_keys)?;
    let mut journal = BlobJournal {
        root,
        added: std::collections::BTreeSet::new(),
        removed: std::collections::BTreeSet::new(),
    };
    let mut blob_edits = Vec::with_capacity(work.len());
    for ((key, bytes, candidate), prior_entry) in work.into_iter().zip(prior_blobs) {
        let prior = prior_entry
            .map(|entry| super::manifestv2::BlobMapEntry::from_payload(&entry.payload))
            .transpose()
            .map_err(|reason| store.failure(reason))?;
        let Some(digest) = prior.map(|entry| entry.digest).or(candidate) else {
            continue;
        };
        let prior_refs = prior.map_or(0, |entry| entry.refs);
        let refs = prior_refs
            .checked_add(counted(&changes.gained, &bytes))
            .and_then(|refs| refs.checked_sub(counted(&changes.lost, &bytes)))
            .ok_or(crate::error::Failure::ValueOutOfRange(
                "blob reference count",
            ))?;
        let next = super::manifestv2::BlobMapEntry { digest, refs };
        let is_required = refs > 0 || is_published.contains(&bytes);
        match (prior, is_required) {
            (Some(_), false) => {
                journal.removed.insert(digest);
                blob_edits.push(super::searchtree::BatchEdit::Remove(key));
            }
            (None, true) => {
                journal.added.insert(digest);
                blob_edits.push(super::searchtree::BatchEdit::Upsert(next.to_map_entry()));
            }
            (Some(entry), true) if entry != next => {
                blob_edits.push(super::searchtree::BatchEdit::Upsert(next.to_map_entry()));
            }
            (Some(_), true) | (None, false) => {}
        }
    }
    journal.root = store.apply_batch(root, &blob_edits)?;
    Ok(journal)
}

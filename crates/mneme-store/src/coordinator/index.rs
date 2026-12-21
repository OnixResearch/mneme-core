//! Transactional SQLite metadata projection for entities, relations, and documents.
//!
//! These tables mirror the current committed, non-forgotten records of the
//! workspace so callers can list documents, resolve entities by `external-id`,
//! or traverse relation endpoints in O(log N) without scanning raw Preserves
//! blob files.

/// Maximum number of metadata rows returned by a single bounded query page.
pub const MAX_METADATA_PAGE_SIZE: u32 = 1_000;

/// Schema DDL for the metadata projection tables and their lookup indexes.
pub(super) const METADATA_PROJECTION_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS entities (
    record_id BLOB PRIMARY KEY,
    revision_id BLOB NOT NULL,
    scope TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    label TEXT NOT NULL,
    external_id TEXT
);
CREATE INDEX IF NOT EXISTS entities_scope_type
    ON entities(scope, entity_type, record_id);
CREATE INDEX IF NOT EXISTS entities_type
    ON entities(entity_type, record_id);
CREATE INDEX IF NOT EXISTS entities_external_id
    ON entities(external_id, record_id) WHERE external_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS entities_scope_external_id
    ON entities(scope, external_id, record_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS relations (
    record_id BLOB PRIMARY KEY,
    revision_id BLOB NOT NULL,
    scope TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    from_id BLOB,
    to_id BLOB
);
CREATE INDEX IF NOT EXISTS relations_scope_type
    ON relations(scope, relation_type, record_id);
CREATE INDEX IF NOT EXISTS relations_type
    ON relations(relation_type, record_id);
CREATE INDEX IF NOT EXISTS relations_from
    ON relations(from_id, relation_type, record_id) WHERE from_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS relations_to
    ON relations(to_id, relation_type, record_id) WHERE to_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS documents (
    record_id BLOB PRIMARY KEY,
    revision_id BLOB NOT NULL,
    scope TEXT NOT NULL,
    path TEXT,
    title TEXT NOT NULL,
    source_revision_id BLOB
);
CREATE INDEX IF NOT EXISTS documents_scope_path
    ON documents(scope, path, record_id);
CREATE INDEX IF NOT EXISTS documents_path
    ON documents(path, record_id) WHERE path IS NOT NULL;
CREATE INDEX IF NOT EXISTS documents_source
    ON documents(source_revision_id, record_id) WHERE source_revision_id IS NOT NULL;
"#;

/// Additive SQLite DDL for document path, binding, and anchor head lookups.
pub(super) const DOCUMENT_REF_PROJECTION_DDL: &str = r#"
CREATE INDEX IF NOT EXISTS documents_path
    ON documents(path, record_id) WHERE path IS NOT NULL;
CREATE TABLE IF NOT EXISTS document_bindings (
    record_id BLOB PRIMARY KEY,
    revision_id BLOB NOT NULL,
    document_id BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS document_bindings_document
    ON document_bindings(document_id, record_id);
CREATE TABLE IF NOT EXISTS document_anchors (
    record_id BLOB PRIMARY KEY,
    revision_id BLOB NOT NULL,
    document_id BLOB NOT NULL,
    anchor TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS document_anchors_document
    ON document_anchors(document_id, anchor, record_id);
"#;

/// Indexed metadata row for one active entity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityMetadata {
    pub record_id: mneme_core::RecordId,
    pub revision_id: mneme_core::RevisionId,
    pub scope: mneme_core::ScopeId,
    pub entity_type: String,
    pub label: String,
    pub external_id: Option<String>,
}

/// Indexed metadata row for one active relation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationMetadata {
    pub record_id: mneme_core::RecordId,
    pub revision_id: mneme_core::RevisionId,
    pub scope: mneme_core::ScopeId,
    pub relation_type: String,
    pub from_id: Option<mneme_core::RecordId>,
    pub to_id: Option<mneme_core::RecordId>,
}

/// Indexed metadata row for one active document record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentMetadata {
    pub record_id: mneme_core::RecordId,
    pub revision_id: mneme_core::RevisionId,
    pub scope: mneme_core::ScopeId,
    pub path: Option<String>,
    pub title: String,
    pub source_revision_id: Option<mneme_core::RecordId>,
}

/// Filter and keyset-paging parameters for querying projected entities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntityQuery {
    pub scope: Option<mneme_core::ScopeId>,
    pub entity_type: Option<String>,
    pub external_id: Option<String>,
    pub after: Option<mneme_core::RecordId>,
    pub limit: Option<u32>,
}

/// Filter and keyset-paging parameters for querying projected relations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelationQuery {
    pub scope: Option<mneme_core::ScopeId>,
    pub relation_type: Option<String>,
    pub from_id: Option<mneme_core::RecordId>,
    pub to_id: Option<mneme_core::RecordId>,
    pub after: Option<mneme_core::RecordId>,
    pub limit: Option<u32>,
}

/// Filter and keyset-paging parameters for querying projected documents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DocumentQuery {
    pub scope: Option<mneme_core::ScopeId>,
    pub path: Option<String>,
    pub after: Option<mneme_core::RecordId>,
    pub limit: Option<u32>,
}

/// A bounded page of metadata projection rows ordered by `record_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataPage<T> {
    pub items: Vec<T>,
    pub has_more: bool,
    pub next_after: Option<mneme_core::RecordId>,
}

type ActiveMetadataRow = (Vec<u8>, Vec<u8>, String, Vec<u8>, Vec<u8>, Vec<u8>);
type CurrentRecordRow = (Vec<u8>, String, Vec<u8>, Vec<u8>, Vec<u8>, Option<String>);
type ScopedKindRecordRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<String>,
);

fn check_projection_marker(marker: &[u8]) -> crate::error::Result<()> {
    if marker == b"1".as_slice() {
        return Ok(());
    }
    Err(crate::error::Failure::UnsupportedLayout(format!(
        "ledger metadata projection format {} is not supported",
        String::from_utf8_lossy(marker)
    )))
}

/// Upgrade an existing ledger in place by creating and populating the metadata
/// projection tables from verified active record blobs, and verify that the
/// projection revision pin matches `current_revision`.
pub(super) fn migrate_metadata_projection(
    root: &std::path::Path,
    connection: &mut rusqlite::Connection,
) -> crate::error::Result<()> {
    if let Some(marker) =
        super::meta_blob_optional(connection, super::META_METADATA_PROJECTION_FORMAT)?
    {
        check_projection_marker(&marker)?;
        return ensure_metadata_projection_current(root, connection);
    }
    migrate_projection_in_transaction(root, connection)
}

/// Ensure the SQLite metadata projection tables are pinned to `current_revision`.
///
/// An older or out-of-band writer that advances `current_revision` without
/// updating `metadata_projection_revision` leaves the derived tables stale;
/// this check detects the mismatch in O(1) and repairs the projection from
/// verified blobs inside one immediate transaction.
pub(super) fn ensure_metadata_projection_current(
    root: &std::path::Path,
    connection: &mut rusqlite::Connection,
) -> crate::error::Result<()> {
    let current = super::meta_blob(connection, super::META_CURRENT_REVISION)?;
    if let Some(pinned) =
        super::meta_blob_optional(connection, super::META_METADATA_PROJECTION_REVISION)?
        && pinned == current
    {
        return Ok(());
    }
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let current = super::meta_blob(&transaction, super::META_CURRENT_REVISION)?;
    if let Some(pinned) =
        super::meta_blob_optional(&transaction, super::META_METADATA_PROJECTION_REVISION)?
        && pinned == current
    {
        transaction.commit()?;
        return Ok(());
    }
    rebuild_from_ledger_in(&transaction, root)?;
    transaction.commit()?;
    Ok(())
}

/// Upgrade an existing ledger in place with the `documents_path` index and the
/// `document_bindings` / `document_anchors` projection tables.
pub(super) fn migrate_document_ref_projection(
    root: &std::path::Path,
    connection: &mut rusqlite::Connection,
) -> crate::error::Result<()> {
    if let Some(marker) =
        super::meta_blob_optional(connection, super::META_DOCUMENT_REF_PROJECTION_FORMAT)?
    {
        return check_projection_marker(&marker);
    }
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(marker) =
        super::meta_blob_optional(&transaction, super::META_DOCUMENT_REF_PROJECTION_FORMAT)?
    {
        check_projection_marker(&marker)?;
        transaction.commit()?;
        return Ok(());
    }
    transaction.execute_batch(DOCUMENT_REF_PROJECTION_DDL)?;
    rebuild_document_refs_in(&transaction, root)?;
    super::set_meta(
        &transaction,
        super::META_DOCUMENT_REF_PROJECTION_FORMAT,
        b"1",
    )?;
    transaction.commit()?;
    Ok(())
}

fn rebuild_document_refs_in(
    transaction: &rusqlite::Transaction<'_>,
    root: &std::path::Path,
) -> crate::error::Result<()> {
    transaction.execute_batch("DELETE FROM document_bindings; DELETE FROM document_anchors;")?;
    let stored = super::meta_blob(transaction, super::META_CURRENT_REVISION)?;
    let context = super::revision_from_blob(&stored)?;
    let forgotten = super::sweep::forgotten_suppressions_in(transaction)?;
    let rows = select_active_document_ref_rows(transaction)?;
    for entry in rows {
        verify_and_upsert_active_row(transaction, root, entry, context, &forgotten)?;
    }
    Ok(())
}

fn select_active_document_ref_rows(
    transaction: &rusqlite::Transaction<'_>,
) -> crate::error::Result<Vec<ActiveMetadataRow>> {
    let mut statement = transaction.prepare(
        "SELECT r.record_id, r.revision_id, r.kind, r.envelope_digest, r.payload_digest,
                r.full_digest
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         WHERE m.last_sequence IS NULL AND r.kind IN ('document-binding', 'document-anchor')
         ORDER BY r.record_id, r.revision_id",
    )?;
    statement
        .query_map([], map_active_metadata_row)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn migrate_projection_in_transaction(
    root: &std::path::Path,
    connection: &mut rusqlite::Connection,
) -> crate::error::Result<()> {
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(marker) =
        super::meta_blob_optional(&transaction, super::META_METADATA_PROJECTION_FORMAT)?
    {
        check_projection_marker(&marker)?;
        transaction.commit()?;
        return Ok(());
    }
    transaction.execute_batch(METADATA_PROJECTION_DDL)?;
    rebuild_from_ledger_in(&transaction, root)?;
    super::set_meta(&transaction, super::META_METADATA_PROJECTION_FORMAT, b"1")?;
    transaction.commit()?;
    Ok(())
}

/// Apply one committed batch's record upserts, closed-record removals, and
/// retention suppressions to the metadata projection inside the commit transaction.
pub(super) fn apply_commit(
    transaction: &rusqlite::Transaction<'_>,
    new_records: &[mneme_core::RecordEnvelope],
    dropped_records: &[mneme_core::RecordId],
    retention: Option<&crate::lifecycle::RetentionCommit>,
) -> crate::error::Result<()> {
    for record_id in dropped_records {
        delete_record_id(transaction, *record_id)?;
    }
    for record in new_records {
        upsert_record(transaction, record)?;
    }
    if let Some(retention) = retention {
        apply_suppressions(transaction, &retention.suppressions)?;
    }
    Ok(())
}

/// Remove any projected rows hidden by `Forgotten` retention suppressions.
pub(super) fn apply_suppressions(
    transaction: &rusqlite::Transaction<'_>,
    suppressions: &[crate::lifecycle::RetentionSuppression],
) -> crate::error::Result<()> {
    for suppression in suppressions {
        if suppression.mode != crate::lifecycle::SuppressionMode::Forgotten {
            continue;
        }
        match suppression.revision {
            None => delete_record_id(transaction, suppression.target)?,
            Some(revision) => delete_record_revision(transaction, suppression.target, revision)?,
        }
    }
    Ok(())
}

fn select_active_metadata_rows(
    transaction: &rusqlite::Transaction<'_>,
) -> crate::error::Result<Vec<ActiveMetadataRow>> {
    let mut statement = transaction.prepare(
        "SELECT r.record_id, r.revision_id, r.kind, r.envelope_digest, r.payload_digest,
                r.full_digest
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         WHERE m.last_sequence IS NULL AND r.kind IN ('entity', 'relation', 'document')
         ORDER BY r.record_id, r.revision_id",
    )?;
    statement
        .query_map([], map_active_metadata_row)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn map_active_metadata_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActiveMetadataRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn verify_and_upsert_active_row(
    transaction: &rusqlite::Transaction<'_>,
    root: &std::path::Path,
    entry: ActiveMetadataRow,
    context: mneme_core::WorkspaceRevisionId,
    forgotten: &super::sweep::ForgottenSuppressions,
) -> crate::error::Result<()> {
    let (record_id, revision_id, kind) = super::membership_record(&entry, context)?;
    if forgotten.matches(record_id, revision_id) {
        return Ok(());
    }
    let (_, _, _, envelope_digest, payload_digest, full_digest) = entry;
    let algorithm = super::blob_algorithm(transaction, &full_digest)?;
    let digest = verify_envelope_digest(&envelope_digest, &full_digest, algorithm, context)?;
    let payload_digest = super::digest_with(
        &payload_digest,
        algorithm.symbol(),
        "preserves-canonical-binary-v1",
        "payload",
        context,
    )?;
    let bytes = read_metadata_blob(root, digest, context)?;
    let record = super::decode_envelope(&bytes, digest, context)?;
    let identity = super::EnvelopeIdentity {
        record_id,
        revision_id,
        kind,
        full_digest: &full_digest,
    };
    super::require_envelope_identity(&identity, &record, digest, payload_digest, context)?;
    debug_assert_eq!(record.record_id, record_id);
    debug_assert_eq!(record.revision_id, revision_id);
    upsert_record(transaction, &record)
}

fn verify_envelope_digest(
    envelope_digest: &[u8],
    full_digest: &[u8],
    algorithm: mneme_core::HashAlgorithm,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<mneme_core::ContentDigest> {
    let digest = super::digest_with(
        envelope_digest,
        algorithm.symbol(),
        "preserves-canonical-binary-v1",
        "full-record",
        context,
    )?;
    if digest.as_bytes().as_slice() != full_digest {
        return Err(crate::error::Failure::Integrity {
            revision: context,
            reason: format!("record blob {digest} does not match its ledger identity"),
        });
    }
    Ok(digest)
}

fn read_metadata_blob(
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<u8>> {
    crate::payload::read(root, digest).map_err(|error| crate::error::Failure::Integrity {
        revision: context,
        reason: format!("record blob {digest} is unavailable: {error}"),
    })
}

/// Clear and deterministically rebuild all projection tables from active ledger
/// membership and verified on-disk record blobs.
pub(super) fn rebuild_from_ledger_in(
    transaction: &rusqlite::Transaction<'_>,
    root: &std::path::Path,
) -> crate::error::Result<()> {
    clear_tables(transaction)?;
    let stored = super::meta_blob(transaction, super::META_CURRENT_REVISION)?;
    let context = super::revision_from_blob(&stored)?;
    let forgotten = super::sweep::forgotten_suppressions_in(transaction)?;
    let rows = select_active_metadata_rows(transaction)?;
    for entry in rows {
        verify_and_upsert_active_row(transaction, root, entry, context, &forgotten)?;
    }
    if super::table_exists(transaction, "document_bindings")?
        && super::table_exists(transaction, "document_anchors")?
    {
        rebuild_document_refs_in(transaction, root)?;
    }
    super::set_meta(
        transaction,
        super::META_METADATA_PROJECTION_REVISION,
        &stored,
    )?;
    Ok(())
}

impl super::Workspace {
    /// Rebuild the metadata projection from the active ledger records, verifying
    /// each record blob it reads, inside one immediate transaction.
    pub(super) fn repair_metadata_projection(&mut self) -> crate::error::Result<()> {
        let transaction = self
            .connection
            .get_mut()
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        rebuild_from_ledger_in(&transaction, &self.root)?;
        transaction.commit()?;
        Ok(())
    }

    /// Query indexed entities with optional scope, type, and `external-id`
    /// filters and bounded cursor paging.
    pub fn query_entities(
        &self,
        query: &EntityQuery,
    ) -> crate::error::Result<MetadataPage<EntityMetadata>> {
        let _fence = self.begin_read()?;
        let max_rows = bounded_page_rows(query.limit)?;
        let context = self.current_revision()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let page = query_entities_in(&transaction, query, max_rows, context)?;
        transaction.commit()?;
        Ok(page)
    }

    /// Query indexed relations with optional scope, type, and endpoint filters
    /// and bounded cursor paging.
    pub fn query_relations(
        &self,
        query: &RelationQuery,
    ) -> crate::error::Result<MetadataPage<RelationMetadata>> {
        let _fence = self.begin_read()?;
        let max_rows = bounded_page_rows(query.limit)?;
        let context = self.current_revision()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let page = query_relations_in(&transaction, query, max_rows, context)?;
        transaction.commit()?;
        Ok(page)
    }

    /// Query indexed documents with optional scope and exact path filters and
    /// bounded cursor paging.
    pub fn query_documents(
        &self,
        query: &DocumentQuery,
    ) -> crate::error::Result<MetadataPage<DocumentMetadata>> {
        let _fence = self.begin_read()?;
        let max_rows = bounded_page_rows(query.limit)?;
        let context = self.current_revision()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let page = query_documents_in(&transaction, query, max_rows, context)?;
        transaction.commit()?;
        Ok(page)
    }

    /// Projected current `DocumentBinding` record IDs for one document at the
    /// head revision, or `None` when the document-ref projection is absent.
    pub fn document_binding_ids(
        &self,
        document_id: mneme_core::RecordId,
    ) -> crate::error::Result<Option<Vec<mneme_core::RecordId>>> {
        let _fence = self.begin_read()?;
        let context = self.current_revision()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let ids = query_document_binding_ids_in(&transaction, document_id, context)?;
        transaction.commit()?;
        Ok(ids)
    }

    /// Projected current `DocumentAnchor` record IDs for one document (and
    /// optional anchor name) at the head revision, or `None` when the
    /// document-ref projection is absent.
    pub fn document_anchor_ids(
        &self,
        document_id: mneme_core::RecordId,
        anchor: Option<&str>,
    ) -> crate::error::Result<Option<Vec<mneme_core::RecordId>>> {
        let _fence = self.begin_read()?;
        let context = self.current_revision()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        let ids = query_document_anchor_ids_in(&transaction, document_id, anchor, context)?;
        transaction.commit()?;
        Ok(ids)
    }

    /// Count active, non-forgotten records per scope directly from the ledger
    /// without reading or verifying any record blobs from disk.
    pub fn active_scope_counts(
        &self,
    ) -> crate::error::Result<std::collections::BTreeMap<mneme_core::ScopeId, usize>> {
        let _fence = self.begin_read()?;
        let context = self.current_revision()?;
        let generation = self.eligibility_generation()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        match active_scope_counts_in(&transaction, context) {
            Ok(counts) => {
                transaction.commit()?;
                drop(db);
                self.require_unchanged_generation(generation)?;
                Ok(counts)
            }
            Err(error) => {
                drop(transaction);
                drop(db);
                Err(self.explain_barrier(error, generation))
            }
        }
    }

    /// Load and verify all active, non-forgotten record envelopes in `scope`
    /// with the requested `kind` without reading unrelated workspace blobs.
    pub fn current_records_by_kind(
        &self,
        scope: &mneme_core::ScopeId,
        kind: mneme_core::RecordKind,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        let _fence = self.begin_read()?;
        let context = self.current_revision()?;
        let generation = self.eligibility_generation()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        match self.current_records_by_kind_in(&transaction, scope, kind, context, generation) {
            Ok(records) => {
                transaction.commit()?;
                drop(db);
                self.require_unchanged_generation(generation)?;
                Ok(records)
            }
            Err(error) => {
                drop(transaction);
                drop(db);
                Err(self.explain_barrier(error, generation))
            }
        }
    }

    /// Load and verify the current non-forgotten revision of one record by its
    /// `RecordId` without scanning unrelated workspace blobs.
    pub fn current_record(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::error::Result<Option<mneme_core::RecordEnvelope>> {
        let _fence = self.begin_read()?;
        let context = self.current_revision()?;
        let generation = self.eligibility_generation()?;
        let db = self.ledger()?;
        let transaction = db.unchecked_transaction()?;
        match self.current_record_in(&transaction, record_id, context, generation) {
            Ok(record) => {
                transaction.commit()?;
                drop(db);
                self.require_unchanged_generation(generation)?;
                Ok(record)
            }
            Err(error) => {
                drop(transaction);
                drop(db);
                Err(self.explain_barrier(error, generation))
            }
        }
    }

    fn require_unchanged_generation(&self, generation: u64) -> crate::error::Result<()> {
        let after = self.eligibility_generation()?;
        if after != generation {
            return Err(crate::error::Failure::BarrierAdvanced {
                pinned: generation,
                current: after,
            });
        }
        Ok(())
    }

    fn current_records_by_kind_in(
        &self,
        connection: &rusqlite::Connection,
        scope: &mneme_core::ScopeId,
        kind: mneme_core::RecordKind,
        context: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<Vec<mneme_core::RecordEnvelope>> {
        self.align_facts_in(connection, generation)?;
        let rows = load_open_membership_rows_by_kind(connection, scope, kind)?;
        let mut records = Vec::with_capacity(rows.len());
        for (
            record_bytes,
            rev_bytes,
            kind_str,
            envelope_digest,
            payload_digest,
            full_digest,
            blob_algorithm,
        ) in rows
        {
            let record_id = super::record_id_from_blob(&record_bytes, context)?;
            let revision_id = super::revision_id_from_blob(&rev_bytes, context)?;
            let row = (
                rev_bytes,
                kind_str,
                envelope_digest,
                payload_digest,
                full_digest,
                blob_algorithm,
            );
            let envelope =
                self.load_verified_open_row(row, record_id, revision_id, context, generation)?;
            if envelope.scope != *scope {
                return Err(crate::error::Failure::Integrity {
                    revision: context,
                    reason: format!(
                        "record {} envelope scope {} does not match ledger scope {scope}",
                        envelope.record_id, envelope.scope
                    ),
                });
            }
            records.push(envelope);
        }
        Ok(records)
    }

    fn current_record_in(
        &self,
        connection: &rusqlite::Connection,
        record_id: mneme_core::RecordId,
        context: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<Option<mneme_core::RecordEnvelope>> {
        self.align_facts_in(connection, generation)?;
        let forgotten = super::sweep::forgotten_suppressions_in(connection)?;
        if forgotten.identities.contains(&record_id) {
            return Err(crate::error::Failure::RetentionSuppressed {
                target: record_id.to_string(),
            });
        }
        let Some(row) = load_open_membership_row(connection, record_id)? else {
            return Ok(None);
        };
        let revision_id = super::revision_id_from_blob(&row.0, context)?;
        if forgotten.revisions.contains(&(record_id, revision_id)) {
            return Err(crate::error::Failure::RetentionSuppressed {
                target: record_id.to_string(),
            });
        }
        self.load_verified_open_row(row, record_id, revision_id, context, generation)
            .map(Some)
    }

    fn load_verified_open_row(
        &self,
        row: CurrentRecordRow,
        record_id: mneme_core::RecordId,
        revision_id: mneme_core::RevisionId,
        context: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> crate::error::Result<mneme_core::RecordEnvelope> {
        let (_rev_bytes, kind_str, envelope_digest, payload_digest, full_digest, blob_algorithm) =
            row;
        let kind = mneme_core::RecordKind::parse(&kind_str).ok_or_else(|| {
            crate::error::Failure::Integrity {
                revision: context,
                reason: format!("unknown record kind {kind_str}"),
            }
        })?;
        let mut lengths = super::BlobIndex::new();
        if let Ok(key) = super::digest_32(&full_digest) {
            let algorithm = super::parse_blob_algorithm(blob_algorithm.as_deref())?;
            if let Ok(digest) = mneme_core::ContentDigest::from_parts(
                algorithm,
                mneme_core::EncodingProfile::CanonicalBinaryV1,
                mneme_core::ValueBoundary::FullRecord,
                key,
            ) {
                lengths.insert(
                    key,
                    (
                        digest,
                        0,
                        mneme_core::EncodingProfile::CanonicalBinaryV1,
                        mneme_core::ValueBoundary::FullRecord,
                    ),
                );
            }
        }
        let input = super::VerifiedRecordEnvelopeInput {
            record_id,
            revision_id,
            kind,
            envelope_digest: &envelope_digest,
            payload_digest: &payload_digest,
            full_digest: &full_digest,
            revision: context,
            generation,
            lengths: &lengths,
        };
        let envelope = self.load_verified_record_envelope(input, super::PayloadCheck::Cached)?;
        debug_assert_eq!(envelope.record_id, record_id);
        debug_assert_eq!(envelope.revision_id, revision_id);
        Ok(envelope)
    }
}

fn active_scope_counts_in(
    connection: &rusqlite::Connection,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<std::collections::BTreeMap<mneme_core::ScopeId, usize>> {
    let mut statement = connection.prepare_cached(
        "SELECT r.scope, COUNT(*)
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         WHERE m.last_sequence IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM retention_suppressions s
               WHERE s.mode = ?1
                 AND s.target_id = m.record_id
                 AND (length(s.target_revision) = 0 OR s.target_revision = m.revision_id)
           )
         GROUP BY r.scope
         ORDER BY r.scope",
    )?;
    let rows = statement
        .query_map(
            rusqlite::params![crate::lifecycle::SuppressionMode::Forgotten.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut counts = std::collections::BTreeMap::new();
    for (scope_text, count) in rows {
        let scope = parse_scope(&scope_text, context)?;
        let count = usize::try_from(count)
            .map_err(|_| crate::error::Failure::ValueOutOfRange("active_scope_count"))?;
        counts.insert(scope, count);
    }
    Ok(counts)
}

fn map_current_record_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CurrentRecordRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn map_scoped_kind_record_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScopedKindRecordRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn load_open_membership_rows_by_kind(
    connection: &rusqlite::Connection,
    scope: &mneme_core::ScopeId,
    kind: mneme_core::RecordKind,
) -> crate::error::Result<Vec<ScopedKindRecordRow>> {
    let scope_text = scope.to_string();
    let mut statement = connection.prepare_cached(
        "SELECT r.record_id, r.revision_id, r.kind, r.envelope_digest, r.payload_digest,
                r.full_digest, b.algorithm
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         LEFT JOIN blobs b ON b.digest = r.full_digest
         WHERE m.last_sequence IS NULL
           AND r.scope = ?1
           AND r.kind = ?2
           AND NOT EXISTS (
               SELECT 1 FROM retention_suppressions s
               WHERE s.mode = ?3
                 AND s.target_id = m.record_id
                 AND (length(s.target_revision) = 0 OR s.target_revision = m.revision_id)
           )
         ORDER BY r.record_id ASC, r.revision_id ASC",
    )?;
    statement
        .query_map(
            rusqlite::params![
                scope_text,
                kind.symbol(),
                crate::lifecycle::SuppressionMode::Forgotten.as_str(),
            ],
            map_scoped_kind_record_row,
        )?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn load_open_membership_row(
    connection: &rusqlite::Connection,
    record_id: mneme_core::RecordId,
) -> crate::error::Result<Option<CurrentRecordRow>> {
    use rusqlite::OptionalExtension;
    let mut statement = connection.prepare_cached(
        "SELECT r.revision_id, r.kind, r.envelope_digest, r.payload_digest, r.full_digest,
                b.algorithm
         FROM record_membership m
         JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
         LEFT JOIN blobs b ON b.digest = r.full_digest
         WHERE m.record_id = ?1 AND m.last_sequence IS NULL
         ORDER BY r.revision_id ASC LIMIT 1",
    )?;
    statement
        .query_row(
            rusqlite::params![record_id.as_bytes().as_slice()],
            map_current_record_row,
        )
        .optional()
        .map_err(Into::into)
}

fn bounded_page_rows(requested_rows: Option<u32>) -> crate::error::Result<u32> {
    let row_count = requested_rows.unwrap_or(MAX_METADATA_PAGE_SIZE);
    if row_count == 0 || row_count > MAX_METADATA_PAGE_SIZE {
        return Err(crate::error::Failure::InvalidCommand(format!(
            "metadata page limit must be in 1..={MAX_METADATA_PAGE_SIZE}, got {row_count}"
        )));
    }
    Ok(row_count)
}

fn max_rows_usize(row_count: u32) -> crate::error::Result<usize> {
    usize::try_from(row_count).map_err(|_| crate::error::Failure::ValueOutOfRange("limit"))
}

fn clear_tables(transaction: &rusqlite::Transaction<'_>) -> crate::error::Result<()> {
    transaction
        .execute_batch("DELETE FROM entities; DELETE FROM relations; DELETE FROM documents;")?;
    if super::table_exists(transaction, "document_bindings")? {
        transaction.execute("DELETE FROM document_bindings", [])?;
    }
    if super::table_exists(transaction, "document_anchors")? {
        transaction.execute("DELETE FROM document_anchors", [])?;
    }
    Ok(())
}

fn delete_record_id(
    transaction: &rusqlite::Transaction<'_>,
    record_id: mneme_core::RecordId,
) -> crate::error::Result<()> {
    let bytes = record_id.as_bytes().as_slice();
    transaction.execute(
        "DELETE FROM entities WHERE record_id = ?1",
        rusqlite::params![bytes],
    )?;
    transaction.execute(
        "DELETE FROM relations WHERE record_id = ?1",
        rusqlite::params![bytes],
    )?;
    transaction.execute(
        "DELETE FROM documents WHERE record_id = ?1",
        rusqlite::params![bytes],
    )?;
    if super::table_exists(transaction, "document_bindings")? {
        transaction.execute(
            "DELETE FROM document_bindings WHERE record_id = ?1",
            rusqlite::params![bytes],
        )?;
    }
    if super::table_exists(transaction, "document_anchors")? {
        transaction.execute(
            "DELETE FROM document_anchors WHERE record_id = ?1",
            rusqlite::params![bytes],
        )?;
    }
    Ok(())
}

fn delete_record_revision(
    transaction: &rusqlite::Transaction<'_>,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
) -> crate::error::Result<()> {
    let rid = record_id.as_bytes().as_slice();
    let rev = revision_id.as_bytes().as_slice();
    transaction.execute(
        "DELETE FROM entities WHERE record_id = ?1 AND revision_id = ?2",
        rusqlite::params![rid, rev],
    )?;
    transaction.execute(
        "DELETE FROM relations WHERE record_id = ?1 AND revision_id = ?2",
        rusqlite::params![rid, rev],
    )?;
    transaction.execute(
        "DELETE FROM documents WHERE record_id = ?1 AND revision_id = ?2",
        rusqlite::params![rid, rev],
    )?;
    if super::table_exists(transaction, "document_bindings")? {
        transaction.execute(
            "DELETE FROM document_bindings WHERE record_id = ?1 AND revision_id = ?2",
            rusqlite::params![rid, rev],
        )?;
    }
    if super::table_exists(transaction, "document_anchors")? {
        transaction.execute(
            "DELETE FROM document_anchors WHERE record_id = ?1 AND revision_id = ?2",
            rusqlite::params![rid, rev],
        )?;
    }
    Ok(())
}

fn upsert_record(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    match record.kind {
        mneme_core::RecordKind::Entity => upsert_entity(transaction, record),
        mneme_core::RecordKind::Relation => upsert_relation(transaction, record),
        mneme_core::RecordKind::Document => upsert_document(transaction, record),
        mneme_core::RecordKind::DocumentBinding => upsert_document_binding(transaction, record),
        mneme_core::RecordKind::DocumentAnchor => upsert_document_anchor(transaction, record),
        mneme_core::RecordKind::SourceRevision
        | mneme_core::RecordKind::Episode
        | mneme_core::RecordKind::Assertion
        | mneme_core::RecordKind::Evidence
        | mneme_core::RecordKind::Derivation
        | mneme_core::RecordKind::Checkpoint
        | mneme_core::RecordKind::Proposal
        | mneme_core::RecordKind::Decision
        | mneme_core::RecordKind::RetentionDirective
        | mneme_core::RecordKind::Comment
        | mneme_core::RecordKind::RecognitionRun
        | mneme_core::RecordKind::RecognitionSegment
        | mneme_core::RecordKind::OracleVerdict => Ok(()),
    }
}

fn upsert_document_binding(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    if !super::table_exists(transaction, "document_bindings")? {
        return Ok(());
    }
    let Some(document_id) = record.reference_target("document") else {
        return Ok(());
    };
    transaction.execute(
        "INSERT OR REPLACE INTO document_bindings (record_id, revision_id, document_id)
         VALUES (?1, ?2, ?3)",
        rusqlite::params![
            record.record_id.as_bytes().as_slice(),
            record.revision_id.as_bytes().as_slice(),
            document_id.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

fn upsert_document_anchor(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    if !super::table_exists(transaction, "document_anchors")? {
        return Ok(());
    }
    let Some(document_id) = record.reference_target("document") else {
        return Ok(());
    };
    let anchor = payload_text(&record.payload, "anchor").unwrap_or("");
    transaction.execute(
        "INSERT OR REPLACE INTO document_anchors (record_id, revision_id, document_id, anchor)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            record.record_id.as_bytes().as_slice(),
            record.revision_id.as_bytes().as_slice(),
            document_id.as_bytes().as_slice(),
            anchor,
        ],
    )?;
    Ok(())
}

fn has_document_ref_projection(connection: &rusqlite::Connection) -> crate::error::Result<bool> {
    if !super::table_exists(connection, "document_bindings")?
        || !super::table_exists(connection, "document_anchors")?
    {
        return Ok(false);
    }
    let marker = super::meta_blob_optional(connection, super::META_DOCUMENT_REF_PROJECTION_FORMAT)?;
    Ok(marker.as_deref() == Some(b"1".as_slice()))
}

fn query_document_binding_ids_in(
    connection: &rusqlite::Connection,
    document_id: mneme_core::RecordId,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Option<Vec<mneme_core::RecordId>>> {
    if !has_document_ref_projection(connection)? {
        return Ok(None);
    }
    let mut statement = connection.prepare_cached(
        "SELECT record_id FROM document_bindings WHERE document_id = ?1 ORDER BY record_id",
    )?;
    let rows = statement
        .query_map(
            rusqlite::params![document_id.as_bytes().as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.iter()
        .map(|bytes| super::record_id_from_blob(bytes, context))
        .collect::<crate::error::Result<Vec<_>>>()
        .map(Some)
}

fn query_document_anchor_ids_in(
    connection: &rusqlite::Connection,
    document_id: mneme_core::RecordId,
    anchor: Option<&str>,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Option<Vec<mneme_core::RecordId>>> {
    if !has_document_ref_projection(connection)? {
        return Ok(None);
    }
    let rows: Vec<Vec<u8>> = match anchor {
        Some(name) => {
            let mut statement = connection.prepare_cached(
                "SELECT record_id FROM document_anchors
                 WHERE document_id = ?1 AND anchor = ?2
                 ORDER BY record_id",
            )?;
            statement
                .query_map(
                    rusqlite::params![document_id.as_bytes().as_slice(), name],
                    |row| row.get::<_, Vec<u8>>(0),
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?
        }
        None => {
            let mut statement = connection.prepare_cached(
                "SELECT record_id FROM document_anchors
                 WHERE document_id = ?1
                 ORDER BY record_id",
            )?;
            statement
                .query_map(
                    rusqlite::params![document_id.as_bytes().as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?
        }
    };
    rows.iter()
        .map(|bytes| super::record_id_from_blob(bytes, context))
        .collect::<crate::error::Result<Vec<_>>>()
        .map(Some)
}

pub(super) fn payload_symbol(payload: &mneme_core::Payload, field: &str) -> String {
    payload
        .get(field)
        .and_then(mneme_core::Value::as_symbol)
        .map(|symbol| symbol.as_str().to_owned())
        .unwrap_or_default()
}

fn payload_text<'a>(payload: &'a mneme_core::Payload, field: &str) -> Option<&'a str> {
    payload.get(field).and_then(mneme_core::Value::as_string)
}

fn upsert_entity(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    let entity_type = payload_symbol(&record.payload, "entity-type");
    let label = payload_text(&record.payload, "label").unwrap_or("");
    let external_id = extract_external_id(&record.payload);
    let mut statement = transaction.prepare_cached(
        "INSERT OR REPLACE INTO entities (record_id, revision_id, scope, entity_type, label, external_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    statement.execute(rusqlite::params![
        record.record_id.as_bytes().as_slice(),
        record.revision_id.as_bytes().as_slice(),
        record.scope.to_string(),
        entity_type,
        label,
        external_id,
    ])?;
    Ok(())
}

fn upsert_relation(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    let relation_type = payload_symbol(&record.payload, "relation-type");
    let from_id = extract_reference_target(record.payload.get("from"));
    let to_id = extract_reference_target(record.payload.get("to"));
    let mut statement = transaction.prepare_cached(
        "INSERT OR REPLACE INTO relations (record_id, revision_id, scope, relation_type, from_id, to_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    statement.execute(rusqlite::params![
        record.record_id.as_bytes().as_slice(),
        record.revision_id.as_bytes().as_slice(),
        record.scope.to_string(),
        relation_type,
        from_id.map(|id| id.as_bytes().to_vec()),
        to_id.map(|id| id.as_bytes().to_vec()),
    ])?;
    Ok(())
}

fn upsert_document(
    transaction: &rusqlite::Transaction<'_>,
    record: &mneme_core::RecordEnvelope,
) -> crate::error::Result<()> {
    let path = payload_text(&record.payload, "path");
    let title = payload_text(&record.payload, "title").unwrap_or("");
    let source_revision_id = extract_reference_target(record.payload.get("source-revision"));
    let mut statement = transaction.prepare_cached(
        "INSERT OR REPLACE INTO documents (record_id, revision_id, scope, path, title, source_revision_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    statement.execute(rusqlite::params![
        record.record_id.as_bytes().as_slice(),
        record.revision_id.as_bytes().as_slice(),
        record.scope.to_string(),
        path,
        title,
        source_revision_id.map(|id| id.as_bytes().to_vec()),
    ])?;
    Ok(())
}

pub(super) fn extract_external_id(payload: &mneme_core::Payload) -> Option<String> {
    let properties = payload
        .get("properties")
        .and_then(mneme_core::Value::as_dictionary)?;
    let value = properties
        .get(&mneme_core::Value::symbol("external-id"))
        .or_else(|| properties.get(&mneme_core::Value::string("external-id")))?;
    value
        .as_string()
        .map(str::to_owned)
        .or_else(|| value.as_symbol().map(|symbol| symbol.as_str().to_owned()))
}

pub(super) fn extract_reference_target(
    value: Option<&mneme_core::Value>,
) -> Option<mneme_core::RecordId> {
    value.and_then(mneme_core::Value::reference_target)
}

struct SqlFilterBuilder {
    clauses: Vec<String>,
    params: Vec<rusqlite::types::Value>,
}

impl SqlFilterBuilder {
    fn new() -> Self {
        Self {
            clauses: Vec::new(),
            params: Vec::new(),
        }
    }

    fn push_eq_text(&mut self, column: &str, value: String) {
        let param_idx = self.params.len().saturating_add(1);
        self.clauses.push(format!("{column} = ?{param_idx}"));
        self.params.push(rusqlite::types::Value::Text(value));
    }

    fn push_eq_blob(&mut self, column: &str, value: Vec<u8>) {
        let param_idx = self.params.len().saturating_add(1);
        self.clauses.push(format!("{column} = ?{param_idx}"));
        self.params.push(rusqlite::types::Value::Blob(value));
    }

    fn push_gt_blob(&mut self, column: &str, value: Vec<u8>) {
        let param_idx = self.params.len().saturating_add(1);
        self.clauses.push(format!("{column} > ?{param_idx}"));
        self.params.push(rusqlite::types::Value::Blob(value));
    }

    fn push_row_limit(&mut self, rows_plus_one: u32) -> usize {
        let param_idx = self.params.len().saturating_add(1);
        self.params
            .push(rusqlite::types::Value::Integer(i64::from(rows_plus_one)));
        param_idx
    }

    fn where_sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        }
    }
}

fn collect_bounded_page<R, T, F>(
    rows: Vec<R>,
    max_items: usize,
    id_of: fn(&T) -> mneme_core::RecordId,
    mut map_row: F,
) -> crate::error::Result<MetadataPage<T>>
where
    F: FnMut(R) -> crate::error::Result<T>,
{
    let max_bound = max_rows_usize(MAX_METADATA_PAGE_SIZE)?;
    debug_assert!(max_items <= max_bound);
    let mut items = Vec::with_capacity(rows.len().min(max_items));
    let mut has_more = false;
    for row in rows {
        if items.len() == max_items {
            has_more = true;
            break;
        }
        items.push(map_row(row)?);
    }
    debug_assert!(items.len() <= max_items);
    let next_after = if has_more {
        items.last().map(id_of)
    } else {
        None
    };
    Ok(MetadataPage {
        items,
        has_more,
        next_after,
    })
}

fn query_entities_in(
    connection: &rusqlite::Connection,
    query: &EntityQuery,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<EntityMetadata>> {
    let mut filter = SqlFilterBuilder::new();
    if let Some(scope) = &query.scope {
        filter.push_eq_text("scope", scope.to_string());
    }
    if let Some(entity_type) = &query.entity_type {
        filter.push_eq_text("entity_type", entity_type.clone());
    }
    if let Some(external_id) = &query.external_id {
        filter.push_eq_text("external_id", external_id.clone());
    }
    if let Some(after) = query.after {
        filter.push_gt_blob("record_id", after.as_bytes().to_vec());
    }
    run_entity_query(connection, &mut filter, max_rows, context)
}

type EntityRow = (Vec<u8>, Vec<u8>, String, String, String, Option<String>);

struct QueryTableSpec {
    table: &'static str,
    columns: &'static str,
}

fn query_filter_rows<R>(
    connection: &rusqlite::Connection,
    spec: QueryTableSpec,
    filter: &mut SqlFilterBuilder,
    max_rows: u32,
    map_row: fn(&rusqlite::Row<'_>) -> rusqlite::Result<R>,
) -> crate::error::Result<Vec<R>> {
    let where_sql = filter.where_sql();
    let slot_count = filter.push_row_limit(max_rows.saturating_add(1));
    let sql = format!(
        "SELECT {} FROM {} {where_sql} ORDER BY record_id LIMIT ?{slot_count}",
        spec.columns, spec.table
    );
    let mut statement = connection.prepare(&sql)?;
    statement
        .query_map(rusqlite::params_from_iter(filter.params.iter()), map_row)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

fn run_entity_query(
    connection: &rusqlite::Connection,
    filter: &mut SqlFilterBuilder,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<EntityMetadata>> {
    let rows = query_filter_rows(
        connection,
        QueryTableSpec {
            table: "entities",
            columns: "record_id, revision_id, scope, entity_type, label, external_id",
        },
        filter,
        max_rows,
        map_entity_row,
    )?;
    let max_items = max_rows_usize(max_rows)?;
    collect_bounded_page(
        rows,
        max_items,
        |item| item.record_id,
        |row| decode_entity_row(row, context),
    )
}

fn map_entity_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EntityRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_entity_row(
    row: EntityRow,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<EntityMetadata> {
    let (record_bytes, revision_bytes, scope_text, entity_type, label, external_id) = row;
    Ok(EntityMetadata {
        record_id: super::record_id_from_blob(&record_bytes, context)?,
        revision_id: super::revision_id_from_blob(&revision_bytes, context)?,
        scope: parse_scope(&scope_text, context)?,
        entity_type,
        label,
        external_id,
    })
}

fn query_relations_in(
    connection: &rusqlite::Connection,
    query: &RelationQuery,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<RelationMetadata>> {
    let mut filter = SqlFilterBuilder::new();
    if let Some(scope) = &query.scope {
        filter.push_eq_text("scope", scope.to_string());
    }
    if let Some(relation_type) = &query.relation_type {
        filter.push_eq_text("relation_type", relation_type.clone());
    }
    if let Some(from_id) = query.from_id {
        filter.push_eq_blob("from_id", from_id.as_bytes().to_vec());
    }
    if let Some(to_id) = query.to_id {
        filter.push_eq_blob("to_id", to_id.as_bytes().to_vec());
    }
    if let Some(after) = query.after {
        filter.push_gt_blob("record_id", after.as_bytes().to_vec());
    }
    run_relation_query(connection, &mut filter, max_rows, context)
}

type RelationRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn run_relation_query(
    connection: &rusqlite::Connection,
    filter: &mut SqlFilterBuilder,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<RelationMetadata>> {
    let rows = query_filter_rows(
        connection,
        QueryTableSpec {
            table: "relations",
            columns: "record_id, revision_id, scope, relation_type, from_id, to_id",
        },
        filter,
        max_rows,
        map_relation_row,
    )?;
    let max_items = max_rows_usize(max_rows)?;
    collect_bounded_page(
        rows,
        max_items,
        |item| item.record_id,
        |row| decode_relation_row(row, context),
    )
}

fn map_relation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RelationRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_relation_row(
    row: RelationRow,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<RelationMetadata> {
    let (record_bytes, revision_bytes, scope_text, relation_type, from_bytes, to_bytes) = row;
    Ok(RelationMetadata {
        record_id: super::record_id_from_blob(&record_bytes, context)?,
        revision_id: super::revision_id_from_blob(&revision_bytes, context)?,
        scope: parse_scope(&scope_text, context)?,
        relation_type,
        from_id: opt_record_id(from_bytes.as_deref(), context)?,
        to_id: opt_record_id(to_bytes.as_deref(), context)?,
    })
}

fn query_documents_in(
    connection: &rusqlite::Connection,
    query: &DocumentQuery,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<DocumentMetadata>> {
    let mut filter = SqlFilterBuilder::new();
    if let Some(scope) = &query.scope {
        filter.push_eq_text("scope", scope.to_string());
    }
    if let Some(path) = &query.path {
        filter.push_eq_text("path", path.clone());
    }
    if let Some(after) = query.after {
        filter.push_gt_blob("record_id", after.as_bytes().to_vec());
    }
    run_document_query(connection, &mut filter, max_rows, context)
}

type DocumentRow = (
    Vec<u8>,
    Vec<u8>,
    String,
    Option<String>,
    String,
    Option<Vec<u8>>,
);

fn run_document_query(
    connection: &rusqlite::Connection,
    filter: &mut SqlFilterBuilder,
    max_rows: u32,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<MetadataPage<DocumentMetadata>> {
    let rows = query_filter_rows(
        connection,
        QueryTableSpec {
            table: "documents",
            columns: "record_id, revision_id, scope, path, title, source_revision_id",
        },
        filter,
        max_rows,
        map_document_row,
    )?;
    let max_items = max_rows_usize(max_rows)?;
    collect_bounded_page(
        rows,
        max_items,
        |item| item.record_id,
        |row| decode_document_row(row, context),
    )
}

fn map_document_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DocumentRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn decode_document_row(
    row: DocumentRow,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<DocumentMetadata> {
    let (record_bytes, revision_bytes, scope_text, path, title, source_bytes) = row;
    Ok(DocumentMetadata {
        record_id: super::record_id_from_blob(&record_bytes, context)?,
        revision_id: super::revision_id_from_blob(&revision_bytes, context)?,
        scope: parse_scope(&scope_text, context)?,
        path,
        title,
        source_revision_id: opt_record_id(source_bytes.as_deref(), context)?,
    })
}

fn opt_record_id(
    bytes: Option<&[u8]>,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Option<mneme_core::RecordId>> {
    bytes
        .map(|raw| super::record_id_from_blob(raw, context))
        .transpose()
}

fn parse_scope(
    text: &str,
    context: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<mneme_core::ScopeId> {
    let (class_str, local) =
        text.split_once(':')
            .ok_or_else(|| crate::error::Failure::Integrity {
                revision: context,
                reason: format!("invalid scope {text:?} in metadata projection"),
            })?;
    let class = mneme_core::ScopeClass::parse(class_str).ok_or_else(|| {
        crate::error::Failure::Integrity {
            revision: context,
            reason: format!("unknown scope class {class_str:?} in metadata projection"),
        }
    })?;
    mneme_core::ScopeId::new(class, local).map_err(|reason| crate::error::Failure::Integrity {
        revision: context,
        reason: reason.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> mneme_core::ScopeId {
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
    }

    fn config(at_ns: i64) -> super::super::WorkspaceConfig {
        super::super::WorkspaceConfig {
            clock: Box::new(crate::timekeeper::FixedClock::new(
                mneme_core::Timestamp::from_nanos(at_ns),
            )),
            faults: Box::new(crate::injectors::NoFaults),
        }
    }

    fn query_plan_details(
        connection: &rusqlite::Connection,
        sql: &str,
        params: &[rusqlite::types::Value],
    ) -> Vec<String> {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prepare explain");
        statement
            .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                row.get::<_, String>(3)
            })
            .expect("explain query")
            .map(|row| row.expect("explain row"))
            .collect()
    }

    #[test]
    fn external_id_and_projection_lookups_use_sqlite_indexes() {
        let temp = tempfile::tempdir().expect("temp");
        let workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");

        let plan = query_plan_details(
            &workspace.ledger().expect("ledger"),
            "SELECT record_id FROM entities WHERE external_id = ?1 ORDER BY record_id LIMIT ?2",
            &[
                rusqlite::types::Value::Text("ext-1".to_owned()),
                rusqlite::types::Value::Integer(10),
            ],
        );
        assert!(
            plan.iter()
                .any(|detail| detail.contains("entities_external_id")),
            "expected entities_external_id index, got {plan:?}"
        );
        assert!(
            !plan.iter().any(|detail| detail.contains("SCAN entities")),
            "unexpected table scan for external_id lookup: {plan:?}"
        );

        let scoped_plan = query_plan_details(
            &workspace.ledger().expect("ledger"),
            "SELECT record_id FROM entities WHERE scope = ?1 AND external_id = ?2 ORDER BY record_id LIMIT ?3",
            &[
                rusqlite::types::Value::Text(scope().to_string()),
                rusqlite::types::Value::Text("ext-1".to_owned()),
                rusqlite::types::Value::Integer(10),
            ],
        );
        assert!(
            scoped_plan
                .iter()
                .any(|detail| detail.contains("entities_scope_external_id")),
            "expected entities_scope_external_id index, got {scoped_plan:?}"
        );

        let type_plan = query_plan_details(
            &workspace.ledger().expect("ledger"),
            "SELECT record_id FROM entities WHERE scope = ?1 AND entity_type = ?2 ORDER BY record_id LIMIT ?3",
            &[
                rusqlite::types::Value::Text(scope().to_string()),
                rusqlite::types::Value::Text("bookmark".to_owned()),
                rusqlite::types::Value::Integer(10),
            ],
        );
        assert!(
            type_plan
                .iter()
                .any(|detail| detail.contains("entities_scope_type")),
            "expected entities_scope_type index, got {type_plan:?}"
        );

        let from_plan = query_plan_details(
            &workspace.ledger().expect("ledger"),
            "SELECT record_id FROM relations WHERE from_id = ?1 ORDER BY record_id LIMIT ?2",
            &[
                rusqlite::types::Value::Blob(vec![1_u8; 16]),
                rusqlite::types::Value::Integer(10),
            ],
        );
        assert!(
            from_plan
                .iter()
                .any(|detail| detail.contains("relations_from")),
            "expected relations_from index, got {from_plan:?}"
        );

        let doc_plan = query_plan_details(
            &workspace.ledger().expect("ledger"),
            "SELECT record_id FROM documents WHERE scope = ?1 ORDER BY record_id LIMIT ?2",
            &[
                rusqlite::types::Value::Text(scope().to_string()),
                rusqlite::types::Value::Integer(10),
            ],
        );
        assert!(
            doc_plan
                .iter()
                .any(|detail| detail.contains("documents_scope_path")),
            "expected documents_scope_path index, got {doc_plan:?}"
        );
    }

    #[test]
    fn opening_pre_projection_workspace_migrates_and_populates_tables() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        let base = workspace.current_revision().expect("base");
        let entity_id = mneme_core::RecordId::from_bytes([0x11; 16]);
        let entity_rev = mneme_core::RevisionId::from_bytes([0x12; 16]);
        let doc_id = mneme_core::RecordId::from_bytes([0x21; 16]);
        let doc_rev = mneme_core::RevisionId::from_bytes([0x22; 16]);
        let source_id = mneme_core::fixtures::source_revision_id();
        let source_rev = mneme_core::RevisionId::from_bytes([0x32; 16]);
        let source_bytes = b"= Cedar Note\n\nBody.\n".to_vec();
        let source_digest = mneme_core::ContentDigest::of_source_bytes(&source_bytes);
        let retained = mneme_core::RetainedSource::new(
            source_digest,
            source_bytes.len() as u64,
            "text/asciidoc",
        )
        .expect("retained source");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope(),
                idempotency_key: "seed-migration".to_owned(),
                records: vec![
                    crate::RecordDraft {
                        schema_version: 3,
                        kind: mneme_core::RecordKind::Entity,
                        record_id: entity_id,
                        revision_id: entity_rev,
                        predecessor: None,
                        scope: scope(),
                        payload: mneme_core::Payload::new([
                            (
                                mneme_core::Symbol::from("entity-type"),
                                mneme_core::Value::symbol("bookmark"),
                            ),
                            (
                                mneme_core::Symbol::from("label"),
                                mneme_core::Value::string("Migrated Entity"),
                            ),
                            (
                                mneme_core::Symbol::from("properties"),
                                mneme_core::Value::symbol_dictionary([(
                                    mneme_core::Symbol::from("external-id"),
                                    mneme_core::Value::string("x:42"),
                                )]),
                            ),
                        ]),
                    },
                    crate::RecordDraft {
                        schema_version: 3,
                        kind: mneme_core::RecordKind::SourceRevision,
                        record_id: source_id,
                        revision_id: source_rev,
                        predecessor: None,
                        scope: scope(),
                        payload: mneme_core::Payload::new([
                            (
                                mneme_core::Symbol::from("content"),
                                mneme_core::SourceContent::Retained(retained).to_value(),
                            ),
                            (
                                mneme_core::Symbol::from("acquisition"),
                                mneme_core::Value::symbol("authored"),
                            ),
                        ]),
                    },
                    crate::RecordDraft {
                        schema_version: 3,
                        kind: mneme_core::RecordKind::Document,
                        record_id: doc_id,
                        revision_id: doc_rev,
                        predecessor: None,
                        scope: scope(),
                        payload: mneme_core::Payload::new([
                            (
                                mneme_core::Symbol::from("title"),
                                mneme_core::Value::string("Migrated Doc"),
                            ),
                            (
                                mneme_core::Symbol::from("path"),
                                mneme_core::Value::string("notes/migrated.adoc"),
                            ),
                            (
                                mneme_core::Symbol::from("source-revision"),
                                mneme_core::Reference::pinned(
                                    source_id,
                                    source_rev,
                                    mneme_core::RecordKind::SourceRevision,
                                )
                                .to_value(),
                            ),
                        ]),
                    },
                ],
                source_blobs: vec![crate::SourceBlobDraft::inline(
                    source_bytes,
                    mneme_core::Symbol::from("text/asciidoc"),
                )],
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");

        workspace
            .connection
            .get_mut()
            .execute_batch(
                "DROP TABLE entities;
         DROP TABLE relations;
         DROP TABLE documents;",
            )
            .expect("drop projection tables");
        workspace
            .connection
            .get_mut()
            .execute(
                "DELETE FROM meta WHERE key = ?1",
                rusqlite::params![super::super::META_METADATA_PROJECTION_FORMAT],
            )
            .expect("delete migration marker");
        drop(workspace);

        let reopened = super::super::Workspace::open(temp.path(), config(2_000)).expect("reopen");
        let entities = reopened
            .query_entities(&EntityQuery {
                scope: None,
                entity_type: None,
                external_id: Some("x:42".to_owned()),
                after: None,
                limit: None,
            })
            .expect("query entities");
        assert_eq!(entities.items.len(), 1);
        assert_eq!(entities.items[0].record_id, entity_id);
        assert_eq!(entities.items[0].label, "Migrated Entity");

        let docs = reopened
            .query_documents(&DocumentQuery::default())
            .expect("query documents");
        assert_eq!(docs.items.len(), 1);
        assert_eq!(docs.items[0].record_id, doc_id);
        assert_eq!(docs.items[0].path.as_deref(), Some("notes/migrated.adoc"));
        assert_eq!(docs.items[0].source_revision_id, Some(source_id));
    }

    #[test]
    fn scrub_rebuilds_corrupted_projection_tables_from_ledger() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        let base = workspace.current_revision().expect("base");
        let entity_id = mneme_core::RecordId::from_bytes([0x41; 16]);
        let entity_rev = mneme_core::RevisionId::from_bytes([0x42; 16]);
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope(),
                idempotency_key: "seed-recover".to_owned(),
                records: vec![crate::RecordDraft {
                    schema_version: 3,
                    kind: mneme_core::RecordKind::Entity,
                    record_id: entity_id,
                    revision_id: entity_rev,
                    predecessor: None,
                    scope: scope(),
                    payload: mneme_core::Payload::new([
                        (
                            mneme_core::Symbol::from("entity-type"),
                            mneme_core::Value::symbol("topic"),
                        ),
                        (
                            mneme_core::Symbol::from("label"),
                            mneme_core::Value::string("Recoverable"),
                        ),
                        (
                            mneme_core::Symbol::from("properties"),
                            mneme_core::Value::symbol_dictionary([(
                                mneme_core::Symbol::from("external-id"),
                                mneme_core::Value::string("rec:1"),
                            )]),
                        ),
                    ]),
                }],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");

        workspace
            .connection
            .get_mut()
            .execute_batch("DELETE FROM entities;")
            .expect("corrupt projection");
        assert!(
            workspace
                .query_entities(&EntityQuery::default())
                .expect("empty before recover")
                .items
                .is_empty()
        );

        let report = workspace
            .scrub_workspace(&crate::ScrubControl::new(), &mut |_| {})
            .expect("scrub")
            .into_report()
            .expect("an uncancelled scrub completes");
        assert!(report.is_projection_repaired);
        let entities = workspace
            .query_entities(&EntityQuery {
                scope: None,
                entity_type: None,
                external_id: Some("rec:1".to_owned()),
                after: None,
                limit: None,
            })
            .expect("query after recover");
        assert_eq!(entities.items.len(), 1);
        assert_eq!(entities.items[0].record_id, entity_id);
        assert_eq!(entities.items[0].label, "Recoverable");
    }

    #[test]
    fn open_detects_stale_projection_revision_pin_and_repairs_from_ledger() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        let genesis = workspace.current_revision().expect("genesis");
        let entity_id = mneme_core::RecordId::from_bytes([0x51; 16]);
        let entity_rev = mneme_core::RevisionId::from_bytes([0x52; 16]);
        let committed = workspace
            .commit(crate::CommitCommand {
                base: genesis,
                actor: "tester".to_owned(),
                scope: scope(),
                idempotency_key: "seed-pin".to_owned(),
                records: vec![crate::RecordDraft {
                    schema_version: 3,
                    kind: mneme_core::RecordKind::Entity,
                    record_id: entity_id,
                    revision_id: entity_rev,
                    predecessor: None,
                    scope: scope(),
                    payload: mneme_core::Payload::new([
                        (
                            mneme_core::Symbol::from("entity-type"),
                            mneme_core::Value::symbol("topic"),
                        ),
                        (
                            mneme_core::Symbol::from("label"),
                            mneme_core::Value::string("Pinned"),
                        ),
                        (
                            mneme_core::Symbol::from("properties"),
                            mneme_core::Value::symbol_dictionary([]),
                        ),
                    ]),
                }],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");

        // Simulate an older writer that advanced current_revision without updating
        // the projection tables or metadata_projection_revision.
        workspace
            .connection
            .get_mut()
            .execute_batch("DELETE FROM entities;")
            .expect("clear entities");
        super::super::set_meta(
            workspace.connection.get_mut(),
            super::super::META_METADATA_PROJECTION_REVISION,
            genesis.as_bytes(),
        )
        .expect("regress projection revision pin");
        drop(workspace);

        let before =
            crate::verify_workspace(temp.path(), crate::VerifyMode::Quick).expect("verify");
        assert!(!before.is_healthy());
        assert!(before.issues.iter().any(|issue| {
            issue.kind == crate::IssueKind::ProjectionMismatch
                && issue.detail.contains("metadata_projection_revision")
        }));

        // Opening writable detects the revision mismatch in O(1) and repairs projections.
        let reopened =
            super::super::Workspace::open(temp.path(), config(2_000)).expect("reopen writable");
        let entities = reopened
            .query_entities(&EntityQuery::default())
            .expect("query after reopen");
        assert_eq!(entities.items.len(), 1);
        assert_eq!(entities.items[0].record_id, entity_id);
        let pinned = super::super::meta_blob(
            &reopened.ledger().expect("ledger"),
            super::super::META_METADATA_PROJECTION_REVISION,
        )
        .expect("pinned rev");
        assert_eq!(pinned.as_slice(), committed.revision.as_bytes());
        drop(reopened);

        let after = crate::verify_workspace(temp.path(), crate::VerifyMode::Full).expect("verify");
        assert!(after.is_healthy(), "issues={:?}", after.issues);
    }

    #[test]
    fn min_writer_and_reader_version_markers_fail_closed() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        super::super::set_meta_u64(
            workspace.connection.get_mut(),
            super::super::META_MIN_WRITER_VERSION,
            super::super::WRITER_VERSION + 1,
        )
        .expect("bump min_writer_version");
        drop(workspace);

        let write_err = super::super::Workspace::open(temp.path(), config(2_000))
            .expect_err("higher min_writer_version must fail closed on writable open");
        assert!(matches!(write_err, crate::Failure::UnsupportedLayout(_)));

        // Read-only open still succeeds when only min_writer_version is higher.
        let ro = super::super::Workspace::open_read_only(temp.path(), config(2_000))
            .expect("read-only open allowed when min_reader_version matches");
        drop(ro);

        // Bumping min_reader_version fails closed on BOTH read-only and writable open.
        let conn = rusqlite::Connection::open(temp.path().join(super::super::LEDGER_FILE))
            .expect("sqlite");
        super::super::set_meta_u64(
            &conn,
            super::super::META_MIN_READER_VERSION,
            super::super::READER_VERSION + 1,
        )
        .expect("bump min_reader_version");
        drop(conn);

        let ro_err = super::super::Workspace::open_read_only(temp.path(), config(3_000))
            .expect_err("higher min_reader_version must fail closed on read-only open");
        assert!(matches!(ro_err, crate::Failure::UnsupportedLayout(_)));
    }

    #[test]
    fn mixed_scope_class_guard_fails_closed_when_enabled() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        let proj_scope =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "onix-engineering")
                .expect("project scope");
        let ws_scope =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Workspace, "onix-engineering")
                .expect("workspace scope");

        let make_entity = |byte: u8, s: &mneme_core::ScopeId| crate::RecordDraft {
            schema_version: 3,
            kind: mneme_core::RecordKind::Entity,
            record_id: mneme_core::RecordId::from_bytes([byte; 16]),
            revision_id: mneme_core::RevisionId::from_bytes([byte.wrapping_add(1); 16]),
            predecessor: None,
            scope: s.clone(),
            payload: mneme_core::Payload::new([
                (
                    mneme_core::Symbol::from("entity-type"),
                    mneme_core::Value::symbol("topic"),
                ),
                (
                    mneme_core::Symbol::from("label"),
                    mneme_core::Value::string(format!("Item-{byte}")),
                ),
                (
                    mneme_core::Symbol::from("properties"),
                    mneme_core::Value::symbol_dictionary([]),
                ),
            ]),
        };

        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: proj_scope.clone(),
                idempotency_key: "seed-proj".to_owned(),
                records: vec![make_entity(0x61, &proj_scope)],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit project scope");

        let conflict = workspace
            .check_mixed_scope_class(&ws_scope)
            .expect("check mixed")
            .expect("conflict expected");
        assert_eq!(conflict.local, "onix-engineering");
        assert_eq!(conflict.existing, vec![(proj_scope.clone(), 1)]);

        workspace.set_mixed_scope_class_policy(crate::MixedScopeClassPolicy::Reject);
        let base = workspace.current_revision().expect("base");
        let err = workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: ws_scope.clone(),
                idempotency_key: "seed-ws".to_owned(),
                records: vec![make_entity(0x63, &ws_scope)],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect_err("mixed scope class must be refused when guard is enabled");
        assert!(
            matches!(err, crate::Failure::InvalidCommand(ref msg) if msg.contains("mixed scope class"))
        );

        // Opting out allows the commit explicitly.
        workspace.set_mixed_scope_class_policy(crate::MixedScopeClassPolicy::Allow);
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: ws_scope.clone(),
                idempotency_key: "seed-ws-allowed".to_owned(),
                records: vec![make_entity(0x63, &ws_scope)],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit allowed when guard is disabled");
    }

    #[test]
    fn active_scope_counts_matches_snapshot_and_excludes_forgotten_without_blob_reads() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        assert!(workspace.active_scope_counts().expect("empty").is_empty());

        let scope_a = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "alpha")
            .expect("scope alpha");
        let scope_b = mneme_core::ScopeId::new(mneme_core::ScopeClass::Workspace, "beta")
            .expect("scope beta");
        let scope_c =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Agent, "gamma").expect("scope gamma");

        let make_entity = |id_byte: u8, rev_byte: u8, pred: Option<u8>, s: &mneme_core::ScopeId| {
            crate::RecordDraft {
                schema_version: 3,
                kind: mneme_core::RecordKind::Entity,
                record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
                revision_id: mneme_core::RevisionId::from_bytes([rev_byte; 16]),
                predecessor: pred.map(|b| mneme_core::RevisionId::from_bytes([b; 16])),
                scope: s.clone(),
                payload: mneme_core::Payload::new([
                    (
                        mneme_core::Symbol::from("entity-type"),
                        mneme_core::Value::symbol("topic"),
                    ),
                    (
                        mneme_core::Symbol::from("label"),
                        mneme_core::Value::string(format!("Entity-{id_byte}-{rev_byte}")),
                    ),
                    (
                        mneme_core::Symbol::from("properties"),
                        mneme_core::Value::symbol_dictionary([]),
                    ),
                ]),
            }
        };
        let make_episode =
            |id_byte: u8, rev_byte: u8, s: &mneme_core::ScopeId| crate::RecordDraft {
                schema_version: 3,
                kind: mneme_core::RecordKind::Episode,
                record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
                revision_id: mneme_core::RevisionId::from_bytes([rev_byte; 16]),
                predecessor: None,
                scope: s.clone(),
                payload: mneme_core::Payload::new([
                    (
                        mneme_core::Symbol::from("actor"),
                        mneme_core::Value::string("tester"),
                    ),
                    (
                        mneme_core::Symbol::from("episode-type"),
                        mneme_core::Value::symbol("note"),
                    ),
                    (
                        mneme_core::Symbol::from("occurred"),
                        mneme_core::ValidTime::instant(mneme_core::Timestamp::from_nanos(1_000))
                            .to_value(),
                    ),
                    (
                        mneme_core::Symbol::from("summary"),
                        mneme_core::Value::string(format!("Episode-{id_byte}")),
                    ),
                ]),
            };

        // Commit records across 3 scopes.
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "seed-a".to_owned(),
                records: vec![
                    make_entity(0x10, 0x11, None, &scope_a), // will be superseded
                    make_entity(0x12, 0x13, None, &scope_a), // will be forgotten by identity
                    make_entity(0x14, 0x15, None, &scope_a), // will be forgotten by revision
                    make_entity(0x16, 0x17, None, &scope_a), // will be withdrawn (stays visible)
                    make_episode(0x18, 0x19, &scope_a),
                ],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit a");

        // Supersede entity 0x10 with rev 0x1a (should still count as 1 active record).
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "supersede-a".to_owned(),
                records: vec![make_entity(0x10, 0x1a, Some(0x11), &scope_a)],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("supersede");

        // Seed scope_b and scope_c.
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_b.clone(),
                idempotency_key: "seed-b".to_owned(),
                records: vec![
                    make_entity(0x20, 0x21, None, &scope_b),
                    make_episode(0x22, 0x23, &scope_b),
                ],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit b");

        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_c.clone(),
                idempotency_key: "seed-c".to_owned(),
                records: vec![make_entity(0x30, 0x31, None, &scope_c)], // will be forgotten -> scope_c vanishes
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit c");

        // Apply identity-wide forget, revision-specific forget, withdrawn, and scope_c forget.
        let base = workspace.current_revision().expect("base");
        let generation = workspace.eligibility_generation().expect("gen") + 1;
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "suppress".to_owned(),
                records: Vec::new(),
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: Some(crate::RetentionCommit {
                    operation_id: "op-suppress".to_owned(),
                    operation_kind: "forget".to_owned(),
                    policy_version: "1".to_owned(),
                    selectors: Vec::new(),
                    suppressions: vec![
                        crate::RetentionSuppression {
                            operation_id: "op-suppress".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x12; 16]),
                            revision: None,
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Forgotten,
                            content_digest: None,
                            generation,
                        },
                        crate::RetentionSuppression {
                            operation_id: "op-suppress".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x14; 16]),
                            revision: Some(mneme_core::RevisionId::from_bytes([0x15; 16])),
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Forgotten,
                            content_digest: None,
                            generation,
                        },
                        crate::RetentionSuppression {
                            operation_id: "op-suppress".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x16; 16]),
                            revision: None,
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Withdrawn,
                            content_digest: None,
                            generation,
                        },
                        crate::RetentionSuppression {
                            operation_id: "op-suppress".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x30; 16]),
                            revision: None,
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Forgotten,
                            content_digest: None,
                            generation,
                        },
                    ],
                    locations: Vec::new(),
                    retained_metadata: Vec::new(),
                }),
            })
            .expect("commit suppressions");

        let mut expected = std::collections::BTreeMap::new();
        for record in workspace.snapshot().expect("snapshot").records {
            *expected.entry(record.scope).or_insert(0usize) += 1;
        }
        assert_eq!(expected.get(&scope_a), Some(&3));
        assert_eq!(expected.get(&scope_b), Some(&2));
        assert_eq!(expected.get(&scope_c), None);

        // Fresh writable handle reads zero blobs.
        let reopened = super::super::Workspace::open(temp.path(), config(2_000)).expect("open");
        let counts = reopened.active_scope_counts().expect("counts");
        assert_eq!(counts, expected);
        let trace = reopened.read_trace();
        assert_eq!(trace.records_loaded, 0);
        assert_eq!(trace.payloads_read, 0);
        assert_eq!(trace.snapshot_builds, 0);
        assert_eq!(trace.membership_builds, 0);

        // Read-only handle returns identical counts and reads zero blobs.
        let ro =
            super::super::Workspace::open_read_only(temp.path(), config(2_000)).expect("open ro");
        let ro_counts = ro.active_scope_counts().expect("ro counts");
        assert_eq!(ro_counts, expected);
        let ro_trace = ro.read_trace();
        assert_eq!(ro_trace.records_loaded, 0);
        assert_eq!(ro_trace.payloads_read, 0);
        assert_eq!(ro_trace.snapshot_builds, 0);
        assert_eq!(ro_trace.membership_builds, 0);
    }

    #[test]
    fn current_records_by_kind_filters_scope_kind_superseded_and_forgotten() {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            super::super::Workspace::create(temp.path(), config(1_000)).expect("create");
        let scope_a =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "kind-a").expect("scope a");
        let scope_b =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "kind-b").expect("scope b");

        let make_entity = |id_byte: u8, rev_byte: u8, pred: Option<u8>, s: &mneme_core::ScopeId| {
            crate::RecordDraft {
                schema_version: 3,
                kind: mneme_core::RecordKind::Entity,
                record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
                revision_id: mneme_core::RevisionId::from_bytes([rev_byte; 16]),
                predecessor: pred.map(|b| mneme_core::RevisionId::from_bytes([b; 16])),
                scope: s.clone(),
                payload: mneme_core::Payload::new([
                    (
                        mneme_core::Symbol::from("entity-type"),
                        mneme_core::Value::symbol("topic"),
                    ),
                    (
                        mneme_core::Symbol::from("label"),
                        mneme_core::Value::string(format!("Entity-{id_byte}-{rev_byte}")),
                    ),
                    (
                        mneme_core::Symbol::from("properties"),
                        mneme_core::Value::symbol_dictionary([]),
                    ),
                ]),
            }
        };
        let make_episode =
            |id_byte: u8, rev_byte: u8, s: &mneme_core::ScopeId| crate::RecordDraft {
                schema_version: 3,
                kind: mneme_core::RecordKind::Episode,
                record_id: mneme_core::RecordId::from_bytes([id_byte; 16]),
                revision_id: mneme_core::RevisionId::from_bytes([rev_byte; 16]),
                predecessor: None,
                scope: s.clone(),
                payload: mneme_core::Payload::new([
                    (
                        mneme_core::Symbol::from("actor"),
                        mneme_core::Value::string("tester"),
                    ),
                    (
                        mneme_core::Symbol::from("episode-type"),
                        mneme_core::Value::symbol("note"),
                    ),
                    (
                        mneme_core::Symbol::from("occurred"),
                        mneme_core::ValidTime::instant(mneme_core::Timestamp::from_nanos(1_000))
                            .to_value(),
                    ),
                    (
                        mneme_core::Symbol::from("summary"),
                        mneme_core::Value::string(format!("Episode-{id_byte}")),
                    ),
                ]),
            };

        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "seed-a".to_owned(),
                records: vec![
                    make_entity(0x41, 0x51, None, &scope_a), // superseded later
                    make_entity(0x42, 0x52, None, &scope_a), // active
                    make_entity(0x43, 0x53, None, &scope_a), // forgotten by identity
                    make_entity(0x44, 0x54, None, &scope_a), // forgotten by revision
                    make_entity(0x45, 0x55, None, &scope_a), // withdrawn (still returned)
                    make_episode(0x46, 0x56, &scope_a),      // different kind
                    make_episode(0x47, 0x57, &scope_a),      // different kind
                ],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit a");

        // Supersede 0x41 -> rev 0x61.
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "supersede-41".to_owned(),
                records: vec![make_entity(0x41, 0x61, Some(0x51), &scope_a)],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("supersede");

        // Seed scope_b with entities + episodes (must be ignored for scope_a).
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_b.clone(),
                idempotency_key: "seed-b".to_owned(),
                records: vec![
                    make_entity(0x71, 0x81, None, &scope_b),
                    make_entity(0x72, 0x82, None, &scope_b),
                    make_episode(0x73, 0x83, &scope_b),
                ],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit b");

        // Suppress 0x43 (forgotten id), 0x44@0x54 (forgotten rev), 0x45 (withdrawn).
        let base = workspace.current_revision().expect("base");
        let generation = workspace.eligibility_generation().expect("gen") + 1;
        workspace
            .commit(crate::CommitCommand {
                base,
                actor: "tester".to_owned(),
                scope: scope_a.clone(),
                idempotency_key: "suppress-kind".to_owned(),
                records: Vec::new(),
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: Some(crate::RetentionCommit {
                    operation_id: "op-kind".to_owned(),
                    operation_kind: "forget".to_owned(),
                    policy_version: "1".to_owned(),
                    selectors: Vec::new(),
                    suppressions: vec![
                        crate::RetentionSuppression {
                            operation_id: "op-kind".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x43; 16]),
                            revision: None,
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Forgotten,
                            content_digest: None,
                            generation,
                        },
                        crate::RetentionSuppression {
                            operation_id: "op-kind".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x44; 16]),
                            revision: Some(mneme_core::RevisionId::from_bytes([0x54; 16])),
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Forgotten,
                            content_digest: None,
                            generation,
                        },
                        crate::RetentionSuppression {
                            operation_id: "op-kind".to_owned(),
                            target: mneme_core::RecordId::from_bytes([0x45; 16]),
                            revision: None,
                            target_kind: "entity".to_owned(),
                            mode: crate::SuppressionMode::Withdrawn,
                            content_digest: None,
                            generation,
                        },
                    ],
                    locations: Vec::new(),
                    retained_metadata: Vec::new(),
                }),
            })
            .expect("suppress");

        let expected: Vec<_> = workspace
            .snapshot()
            .expect("snapshot")
            .records
            .into_iter()
            .filter(|r| r.scope == scope_a && r.kind == mneme_core::RecordKind::Entity)
            .collect();
        assert_eq!(expected.len(), 3);
        assert_eq!(
            expected
                .iter()
                .map(|r| (r.record_id, r.revision_id))
                .collect::<Vec<_>>(),
            vec![
                (
                    mneme_core::RecordId::from_bytes([0x41; 16]),
                    mneme_core::RevisionId::from_bytes([0x61; 16]),
                ),
                (
                    mneme_core::RecordId::from_bytes([0x42; 16]),
                    mneme_core::RevisionId::from_bytes([0x52; 16]),
                ),
                (
                    mneme_core::RecordId::from_bytes([0x45; 16]),
                    mneme_core::RevisionId::from_bytes([0x55; 16]),
                ),
            ]
        );

        // Fresh read-only handle loads ONLY the 3 matching blobs and zero unrelated blobs.
        let ro =
            super::super::Workspace::open_read_only(temp.path(), config(2_000)).expect("open ro");
        let loaded = ro
            .current_records_by_kind(&scope_a, mneme_core::RecordKind::Entity)
            .expect("by kind");
        assert_eq!(loaded, expected);
        let trace = ro.read_trace();
        assert_eq!(trace.snapshot_builds, 0);
        assert_eq!(trace.membership_builds, 0);
        assert_eq!(trace.records_loaded, 3);

        // Absent kind loads zero additional records.
        let empty = ro
            .current_records_by_kind(&scope_a, mneme_core::RecordKind::Document)
            .expect("empty kind");
        assert!(empty.is_empty());
        assert_eq!(ro.read_trace().records_loaded, 3);
    }
}

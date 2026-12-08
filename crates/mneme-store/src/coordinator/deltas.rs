//! The membership rows two committed revisions differ by.
//!
//! When both revisions carry v2 manifest maps the difference comes from a
//! subtree-skipping diff of their record maps: every pair of subtrees at the
//! same position whose digests the kernel finds equal is skipped without being
//! read, so the work follows the changed keys, not the vault, and every node
//! the diff does read is verified. Otherwise the membership intervals that
//! opened or closed between the two sequences are read.

struct SequenceWindow {
    earlier: u64,
    later: u64,
}

pub(super) const SQL_MEMBERSHIP_CLOSED_BETWEEN: &str =
    "SELECT r.record_id, r.revision_id, r.kind, r.envelope_digest, r.payload_digest,
        r.full_digest
 FROM record_membership m
 JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
 WHERE m.first_sequence <= ?1
   AND m.last_sequence IS NOT NULL
   AND m.last_sequence >= ?1
   AND m.last_sequence < ?2
 ORDER BY r.record_id";

const SQL_MEMBERSHIP_OPENED_BETWEEN: &str =
    "SELECT r.record_id, r.revision_id, r.kind, r.envelope_digest, r.payload_digest,
        r.full_digest
 FROM record_membership m
 JOIN records r ON r.record_id = m.record_id AND r.revision_id = m.revision_id
 WHERE m.first_sequence > ?1
   AND m.first_sequence <= ?2
   AND (m.last_sequence IS NULL OR m.last_sequence >= ?2)
 ORDER BY r.record_id";

const SQL_RECORD_ROW: &str =
    "SELECT record_id, revision_id, kind, envelope_digest, payload_digest, full_digest
 FROM records WHERE record_id = ?1 AND revision_id = ?2";

/// The membership rows removed and added between two revisions.
type ChangedRows = (Vec<super::MembershipEntry>, Vec<super::MembershipEntry>);

impl super::Workspace {
    /// The membership rows removed from and added to `from` to reach `to`.
    pub(super) fn changed_rows(
        &self,
        connection: &rusqlite::Connection,
        from: &super::RevisionRow,
        to: &super::RevisionRow,
    ) -> crate::error::Result<ChangedRows> {
        let roots = (
            super::manifestv2::verified_roots(from)?,
            super::manifestv2::verified_roots(to)?,
        );
        let (Some(older), Some(newer)) = roots else {
            return differential_membership_entries(
                connection,
                &SequenceWindow {
                    earlier: from.sequence,
                    later: to.sequence,
                },
            );
        };
        let diff = super::manifestv2::diff_records(
            connection,
            to.revision,
            older.record_map_root,
            newer.record_map_root,
        )?;
        self.count(|trace| {
            trace.map_nodes_loaded = trace.map_nodes_loaded.saturating_add(diff.nodes_loaded);
        });
        Ok((
            record_rows(connection, &diff.removed, from.revision)?,
            record_rows(connection, &diff.added, to.revision)?,
        ))
    }
}

/// The ledger rows of the record revisions a map diff named, in record order.
fn record_rows(
    connection: &rusqlite::Connection,
    records: &[crate::catalog::ManifestRecord],
    revision: mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<Vec<super::MembershipEntry>> {
    use rusqlite::OptionalExtension;
    let mut ordered = records.to_vec();
    ordered.sort();
    let mut statement = connection.prepare_cached(SQL_RECORD_ROW)?;
    let mut rows = Vec::with_capacity(ordered.len());
    for record in &ordered {
        let row = statement
            .query_row(
                rusqlite::params![
                    record.record_id.as_bytes().as_slice(),
                    record.revision_id.as_bytes().as_slice()
                ],
                read_entry,
            )
            .optional()?;
        let Some(row) = row else {
            return Err(crate::error::Failure::Integrity {
                revision,
                reason: "the record map names a revision the ledger does not record".to_owned(),
            });
        };
        if row.2 != record.kind.symbol() {
            return Err(crate::error::Failure::Integrity {
                revision,
                reason: "the record map and the ledger disagree on a record's kind".to_owned(),
            });
        }
        rows.push(row);
    }
    Ok(rows)
}

fn read_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<super::MembershipEntry> {
    Ok((
        row.get::<_, Vec<u8>>(0)?,
        row.get::<_, Vec<u8>>(1)?,
        row.get::<_, String>(2)?,
        row.get::<_, Vec<u8>>(3)?,
        row.get::<_, Vec<u8>>(4)?,
        row.get::<_, Vec<u8>>(5)?,
    ))
}

fn differential_membership_entries(
    connection: &rusqlite::Connection,
    window: &SequenceWindow,
) -> crate::error::Result<ChangedRows> {
    if window.earlier == window.later {
        return Ok((Vec::new(), Vec::new()));
    }
    if window.earlier < window.later {
        let removed = query_membership_entries(connection, SQL_MEMBERSHIP_CLOSED_BETWEEN, window)?;
        let added = query_membership_entries(connection, SQL_MEMBERSHIP_OPENED_BETWEEN, window)?;
        debug_assert!(window.earlier < window.later);
        debug_assert!(removed.len().saturating_add(added.len()) < usize::MAX);
        return Ok((removed, added));
    }
    let reverse = SequenceWindow {
        earlier: window.later,
        later: window.earlier,
    };
    let removed = query_membership_entries(connection, SQL_MEMBERSHIP_OPENED_BETWEEN, &reverse)?;
    let added = query_membership_entries(connection, SQL_MEMBERSHIP_CLOSED_BETWEEN, &reverse)?;
    debug_assert!(reverse.earlier < reverse.later);
    debug_assert!(removed.len().saturating_add(added.len()) < usize::MAX);
    Ok((removed, added))
}

fn query_membership_entries(
    connection: &rusqlite::Connection,
    sql: &str,
    window: &SequenceWindow,
) -> crate::error::Result<Vec<super::MembershipEntry>> {
    debug_assert!(window.earlier < window.later);
    let mut statement = connection.prepare(sql)?;
    let rows = statement
        .query_map(
            rusqlite::params![
                super::db_i64(window.earlier, "sequence")?,
                super::db_i64(window.later, "sequence")?,
            ],
            read_entry,
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

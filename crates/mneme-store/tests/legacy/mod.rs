//! Fixtures that rewrite a ledger into the shape a workspace written before v2
//! manifests has, so the tests that need a legacy ledger can make one from a
//! ledger the current code committed.
#![allow(dead_code)] // each test binary uses a subset of the legacy fixtures

fn identity_bytes(bytes: &[u8]) -> [u8; 16] {
    bytes.try_into().expect("sixteen identity bytes")
}

/// A content digest from one ledger row's bytes and metadata columns.
fn ledger_digest(
    bytes: &[u8],
    algorithm: &str,
    profile: &str,
    boundary: &str,
) -> mneme_core::ContentDigest {
    mneme_core::ContentDigest::from_parts(
        mneme_core::HashAlgorithm::parse(algorithm).expect("algorithm"),
        mneme_core::EncodingProfile::parse(profile).expect("profile"),
        mneme_core::ValueBoundary::parse(boundary).expect("boundary"),
        bytes.try_into().expect("32 digest bytes"),
    )
    .expect("digest")
}

/// The record revisions membership holds at one sequence.
pub fn membership_manifest_records(
    connection: &rusqlite::Connection,
    sequence: i64,
) -> std::collections::BTreeSet<mneme_store::ManifestRecord> {
    let mut statement = connection
        .prepare(
            "SELECT r.record_id, r.revision_id, r.kind
             FROM record_membership m
             JOIN records r ON r.record_id = m.record_id
                 AND r.revision_id = m.revision_id
             WHERE m.first_sequence <= ?1
               AND (m.last_sequence IS NULL OR m.last_sequence >= ?1)",
        )
        .expect("membership");
    statement
        .query_map(rusqlite::params![sequence], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .expect("query")
        .map(|row| {
            let (record, revision, kind) = row.expect("row");
            mneme_store::ManifestRecord {
                record_id: mneme_core::RecordId::from_bytes(identity_bytes(&record)),
                revision_id: mneme_core::RevisionId::from_bytes(identity_bytes(&revision)),
                kind: mneme_core::RecordKind::parse(&kind).expect("kind"),
            }
        })
        .collect()
}

/// The digests the blob-set journal requires at one sequence.
pub fn journal_blob_requirements(
    connection: &rusqlite::Connection,
    sequence: i64,
) -> std::collections::BTreeSet<mneme_core::ContentDigest> {
    let mut statement = connection
        .prepare(
            "SELECT c.digest, b.algorithm, b.profile, b.boundary, c.change
             FROM revision_blob_changes c
             JOIN blobs b ON b.digest = c.digest
             WHERE c.revision_sequence <= ?1
             ORDER BY c.revision_sequence, c.digest",
        )
        .expect("journal");
    statement
        .query_map(rusqlite::params![sequence], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .expect("query")
        .map(|row| row.expect("row"))
        .fold(
            std::collections::BTreeSet::new(),
            |mut required, (blob, algorithm, profile, boundary, change)| {
                let blob = ledger_digest(&blob, &algorithm, &profile, &boundary);
                if change == "add" {
                    required.insert(blob);
                } else {
                    assert!(
                        required.remove(&blob),
                        "a recorded removal must name a required digest"
                    );
                }
                required
            },
        )
}

/// Rewrite a closed workspace's ledger into the shape a ledger written before
/// v2 manifests has: every revision carries its flat v1 manifest identity, the
/// v2 columns, tables and marker are absent, and the history tree is left for
/// the next open to rebuild from the rewritten identities.
pub fn downgrade_to_flat_v1(root: &std::path::Path) {
    let connection =
        rusqlite::Connection::open(root.join(mneme_store::LEDGER_FILE)).expect("ledger");
    let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> = connection
        .prepare(
            "SELECT sequence, revision_id, parent_revision_id FROM revisions ORDER BY sequence",
        )
        .expect("revisions")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("query")
        .collect::<std::result::Result<_, _>>()
        .expect("rows");
    for (sequence, revision, parent) in rows {
        let identity =
            |bytes: &[u8]| mneme_core::WorkspaceRevisionId::from_bytes(identity_bytes(bytes));
        let manifest = mneme_store::Manifest {
            revision: identity(&revision),
            parents: parent.as_deref().map(identity).into_iter().collect(),
            records: membership_manifest_records(&connection, sequence),
            blobs: journal_blob_requirements(&connection, sequence),
        };
        let digest = manifest.digest();
        connection
            .execute(
                "UPDATE revisions SET manifest_digest = ?1, manifest_algorithm = ?2
                 WHERE sequence = ?3",
                rusqlite::params![
                    digest.as_bytes().as_slice(),
                    digest.algorithm().symbol(),
                    sequence
                ],
            )
            .expect("flat manifest identity");
    }
    strip_manifest_maps(&connection);
}

/// Remove the v2 manifest columns, tables and marker a ledger written before
/// v2 manifests never had, and leave the history tree for the next open to
/// rebuild from the revision identities the caller rewrote.
pub fn strip_manifest_maps(connection: &rusqlite::Connection) {
    connection
        .execute_batch(
            "ALTER TABLE revisions DROP COLUMN manifest_profile;
             ALTER TABLE revisions DROP COLUMN record_map_root;
             ALTER TABLE revisions DROP COLUMN blob_map_root;
             DROP TABLE merkle_map_nodes;
             DROP TABLE merkle_source_index;
             DROP INDEX publication_intents_sequence;
             DELETE FROM meta WHERE key = 'manifest_map_head';
             DELETE FROM history_tree_nodes;",
        )
        .expect("legacy layout");
}

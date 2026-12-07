//! Verified-fact and warm-handle regressions: the private and shared verified
//! record caches, verified retained-source identities, membership histories,
//! purge barriers and one read transaction per snapshot load.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

// `common` holds the single definition of every shared fixture. These adapters
// let the tests below keep calling a fixture by name: the lint gate rejects
// importing a non-trait item, so the name is bound here instead.
fn scope() -> mneme_core::ScopeId {
    common::scope()
}

fn config(at: i64) -> mneme_store::WorkspaceConfig {
    common::config(at)
}

fn draft(envelope: &mneme_core::RecordEnvelope) -> mneme_store::RecordDraft {
    common::draft(envelope)
}

fn fixture_command(base: mneme_core::WorkspaceRevisionId, key: &str) -> mneme_store::CommitCommand {
    common::fixture_command(base, key)
}

fn open(root: &std::path::Path, at: i64) -> mneme_store::Workspace {
    common::open(root, at)
}

/// Run one uncancelled full scrub and return its report.
fn scrub(workspace: &mut mneme_store::Workspace) -> mneme_store::ScrubReport {
    workspace
        .scrub_workspace(&mneme_store::ScrubControl::new(), &mut |_| {})
        .expect("scrub runs")
        .into_report()
        .expect("an uncancelled scrub completes")
}

fn retained_source_record(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    scope: &mneme_core::ScopeId,
    bytes: &[u8],
    path: Option<&str>,
) -> mneme_store::RecordDraft {
    common::retained_source_record(record_id, revision_id, scope, bytes, path)
}

fn publication_command(
    base: mneme_core::WorkspaceRevisionId,
    scope: &mneme_core::ScopeId,
    key: &str,
    path: &str,
    bytes: &[u8],
) -> mneme_store::CommitCommand {
    common::publication_command(base, scope, key, path, bytes)
}

#[allow(unknown_lints, too_many_parameters)] // every membership fixture passes the three target fields positionally
fn record_command(
    base: mneme_core::WorkspaceRevisionId,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    blobs: Vec<mneme_store::SourceBlobDraft>,
    candidates: Vec<mneme_store::ImportCandidateDraft>,
) -> mneme_store::CommitCommand {
    common::record_command(base, scope, key, records, blobs, candidates)
}

fn source_blob(bytes: &[u8]) -> mneme_store::SourceBlobDraft {
    common::source_blob(bytes)
}

fn forget_content_barrier(
    target: mneme_core::RecordId,
    bytes: &[u8],
    generation: u64,
    operation_id: &str,
) -> mneme_store::RetentionCommit {
    common::forget_content_barrier(target, bytes, generation, operation_id)
}

fn audit_barrier_command(
    base: mneme_core::WorkspaceRevisionId,
    key: &str,
    retention: mneme_store::RetentionCommit,
) -> mneme_store::CommitCommand {
    common::audit_barrier_command(base, key, retention)
}

fn audit_blob_location(
    location_kind: &str,
    digest: mneme_core::ContentDigest,
) -> mneme_store::RetentionLocationPlan {
    common::audit_blob_location(location_kind, digest)
}

/// The ledger a fixed sequence of commands produces in one test.
struct MembershipHistory {
    workspace: mneme_store::Workspace,
    revisions: Vec<mneme_core::WorkspaceRevisionId>,
    entity: mneme_core::RecordId,
    source: mneme_core::RecordId,
}

const ALPHA_DRAFT: &[u8] = b"= Alpha draft\n\nFirst retained bytes.\n";
const BETA_DRAFT: &[u8] = b"= Beta draft\n\nSecond retained bytes.\n";
const PUBLISHED_NOTE: &[u8] = b"= Notes\n\nA committed publication.\n";

fn open_ledger(root: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(root.join(mneme_store::LEDGER_FILE)).expect("ledger")
}

fn workspace_identity(bytes: &[u8]) -> mneme_core::WorkspaceRevisionId {
    let mut identity = [0_u8; 16];
    identity.copy_from_slice(bytes);
    mneme_core::WorkspaceRevisionId::from_bytes(identity)
}

fn record_identity(bytes: &[u8]) -> mneme_core::RecordId {
    let mut identity = [0_u8; 16];
    identity.copy_from_slice(bytes);
    mneme_core::RecordId::from_bytes(identity)
}

fn record_revision(bytes: &[u8]) -> mneme_core::RevisionId {
    let mut identity = [0_u8; 16];
    identity.copy_from_slice(bytes);
    mneme_core::RevisionId::from_bytes(identity)
}

fn content_digest(
    bytes: &[u8],
    algorithm: &str,
    profile: &str,
    boundary: &str,
) -> mneme_core::ContentDigest {
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(bytes);
    mneme_core::ContentDigest::from_parts(
        mneme_core::HashAlgorithm::parse(algorithm).expect("algorithm"),
        mneme_core::EncodingProfile::parse(profile).expect("profile"),
        mneme_core::ValueBoundary::parse(boundary).expect("boundary"),
        digest,
    )
    .expect("digest")
}

fn entity_record(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    label: &str,
) -> mneme_store::RecordDraft {
    let mut envelope = mneme_core::fixtures::entity();
    envelope.record_id = record_id;
    envelope.revision_id = revision_id;
    envelope.predecessor = predecessor;
    envelope.payload.insert(
        mneme_core::Symbol::from("label"),
        mneme_core::Value::string(label),
    );
    draft(&envelope)
}

fn pruned_source_record(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: mneme_core::RevisionId,
    prior: mneme_core::ContentDigest,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 2,
        kind: mneme_core::RecordKind::SourceRevision,
        record_id,
        revision_id,
        predecessor: Some(predecessor),
        scope: scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("content"),
                mneme_core::SourceContent::Unavailable {
                    reason: "pruned by retention".to_owned(),
                }
                .to_value(),
            ),
            (
                mneme_core::Symbol::from("acquisition"),
                mneme_core::Value::symbol("authored"),
            ),
            (
                mneme_core::Symbol::from("availability"),
                mneme_core::Value::symbol("pruned"),
            ),
            (mneme_core::Symbol::from("content-digest"), prior.to_value()),
        ]),
    }
}

fn snapshot_identities(
    snapshot: &mneme_store::Snapshot,
) -> Vec<(mneme_core::RecordId, mneme_core::RevisionId)> {
    let mut identities: Vec<_> = snapshot
        .records
        .iter()
        .map(|record| (record.record_id, record.revision_id))
        .collect();
    identities.sort();
    identities
}

fn membership_spans(
    connection: &rusqlite::Connection,
    record: mneme_core::RecordId,
) -> Vec<(i64, Option<i64>)> {
    let mut statement = connection
        .prepare(
            "SELECT first_sequence, last_sequence FROM record_membership
             WHERE record_id = ?1 ORDER BY first_sequence",
        )
        .expect("spans");
    statement
        .query_map(rusqlite::params![record.as_bytes().as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
        })
        .expect("query")
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("rows")
}

/// The fixed record and revision identities a copied-membership history uses.
struct CopiedHistoryIds {
    entity: mneme_core::RecordId,
    source: mneme_core::RecordId,
    entity_first: mneme_core::RevisionId,
    entity_second: mneme_core::RevisionId,
    source_first: mneme_core::RevisionId,
    source_second: mneme_core::RevisionId,
}

impl CopiedHistoryIds {
    fn fixed() -> Self {
        CopiedHistoryIds {
            entity: mneme_core::RecordId::from_bytes([0x31; 16]),
            source: mneme_core::RecordId::from_bytes([0x32; 16]),
            entity_first: mneme_core::RevisionId::from_bytes([0x41; 16]),
            entity_second: mneme_core::RevisionId::from_bytes([0x42; 16]),
            source_first: mneme_core::RevisionId::from_bytes([0x43; 16]),
            source_second: mneme_core::RevisionId::from_bytes([0x44; 16]),
        }
    }
}

fn build_copied_membership_history(root: &std::path::Path) -> MembershipHistory {
    let ids = CopiedHistoryIds::fixed();
    let mut workspace = mneme_store::Workspace::create(root, config(1_000)).expect("create");
    let revisions = run_copied_history(&mut workspace, &ids);
    MembershipHistory {
        workspace,
        revisions,
        entity: ids.entity,
        source: ids.source,
    }
}

/// Commit the five revisions of a copied-membership history, genesis first.
fn run_copied_history(
    workspace: &mut mneme_store::Workspace,
    ids: &CopiedHistoryIds,
) -> Vec<mneme_core::WorkspaceRevisionId> {
    let mut revisions = vec![workspace.current_revision().expect("genesis")];
    seed_copied_history(workspace, ids, &mut revisions);
    revise_copied_history(workspace, ids, &mut revisions);
    publish_copied_note(workspace, &mut revisions);
    revisions
}

/// Commit the seed revision that writes the entity and the retained source.
fn seed_copied_history(
    workspace: &mut mneme_store::Workspace,
    ids: &CopiedHistoryIds,
    revisions: &mut Vec<mneme_core::WorkspaceRevisionId>,
) {
    let base = workspace.current_revision().expect("base");
    commit_recorded(
        workspace,
        revisions,
        "seed",
        record_command(
            base,
            &scope(),
            "seed",
            vec![
                entity_record(ids.entity, ids.entity_first, None, "Alpha"),
                retained_source_record(
                    ids.source,
                    ids.source_first,
                    &scope(),
                    ALPHA_DRAFT,
                    Some("alpha.adoc"),
                ),
            ],
            vec![source_blob(ALPHA_DRAFT)],
            Vec::new(),
        ),
    );
}

/// Commit the revisions that revise, protect and forget the seed's records.
fn revise_copied_history(
    workspace: &mut mneme_store::Workspace,
    ids: &CopiedHistoryIds,
    revisions: &mut Vec<mneme_core::WorkspaceRevisionId>,
) {
    let mut second =
        retained_source_record(ids.source, ids.source_second, &scope(), BETA_DRAFT, None);
    second.predecessor = Some(ids.source_first);
    let base = workspace.current_revision().expect("base");
    commit_recorded(
        workspace,
        revisions,
        "revise the source",
        record_command(
            base,
            &scope(),
            "revise-source",
            vec![second],
            vec![source_blob(BETA_DRAFT)],
            Vec::new(),
        ),
    );
    let base = workspace.current_revision().expect("base");
    commit_recorded(
        workspace,
        revisions,
        "revise the entity",
        record_command(
            base,
            &scope(),
            "revise-entity",
            vec![entity_record(
                ids.entity,
                ids.entity_second,
                Some(ids.entity_first),
                "Alpha revised",
            )],
            Vec::new(),
            Vec::new(),
        ),
    );
    let generation = workspace.eligibility_generation().expect("generation");
    let base = workspace.current_revision().expect("base");
    commit_recorded(
        workspace,
        revisions,
        "forget the source",
        audit_barrier_command(
            base,
            "forget-source",
            forget_content_barrier(
                ids.source,
                BETA_DRAFT,
                generation.saturating_add(1),
                "forget-source",
            ),
        ),
    );
}

/// Commit the publication of the history's working file.
fn publish_copied_note(
    workspace: &mut mneme_store::Workspace,
    revisions: &mut Vec<mneme_core::WorkspaceRevisionId>,
) {
    let base = workspace.current_revision().expect("base");
    commit_recorded(
        workspace,
        revisions,
        "publish",
        publication_command(base, &scope(), "publish", "project.adoc", PUBLISHED_NOTE),
    );
}

/// Commit one command and record the revision the workspace then serves.
fn commit_recorded(
    workspace: &mut mneme_store::Workspace,
    revisions: &mut Vec<mneme_core::WorkspaceRevisionId>,
    label: &str,
    command: mneme_store::CommitCommand,
) {
    workspace.commit(command).expect(label);
    revisions.push(workspace.current_revision().expect("current"));
}

const COPIED_MEMBERSHIP_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS revision_records (
    revision_sequence INTEGER NOT NULL,
    record_id BLOB NOT NULL,
    revision_id BLOB NOT NULL,
    PRIMARY KEY (revision_sequence, record_id)
);
CREATE TABLE IF NOT EXISTS revision_blobs (
    revision_sequence INTEGER NOT NULL,
    digest BLOB NOT NULL,
    PRIMARY KEY (revision_sequence, digest)
);
"#;

/// Rewrite a new-format ledger into the shape the previous release wrote:
/// one membership row per revision and record, one blob row per revision and
/// digest, and the full manifest bytes on every revision.
fn rewrite_membership_to_copied_rows(root: &std::path::Path) {
    let connection = open_ledger(root);
    let revisions = ledger_revisions(&connection);
    connection
        .execute_batch(COPIED_MEMBERSHIP_DDL)
        .expect("copied tables");
    for (sequence, revision, parent, digest) in revisions {
        rewrite_revision_copied(&connection, sequence, &revision, parent.as_deref(), &digest);
    }
    connection
        .execute_batch(
            "INSERT INTO revision_records (revision_sequence, record_id, revision_id)
             SELECT v.sequence, m.record_id, m.revision_id FROM record_membership m
             JOIN revisions v ON v.sequence >= m.first_sequence
                 AND (m.last_sequence IS NULL OR v.sequence <= m.last_sequence);
             DELETE FROM meta WHERE key = 'membership_format';
             DROP TABLE record_membership;
             DROP TABLE revision_blob_changes;",
        )
        .expect("copied membership");
}

/// One ledger revision row: sequence, identity, parent and manifest digest.
type LedgerRevisionRow = (i64, Vec<u8>, Option<Vec<u8>>, Vec<u8>);

/// The sequence, identity, parent and stored manifest digest of every revision.
fn ledger_revisions(connection: &rusqlite::Connection) -> Vec<LedgerRevisionRow> {
    let mut statement = connection
        .prepare(
            "SELECT sequence, revision_id, parent_revision_id, manifest_digest
             FROM revisions ORDER BY sequence",
        )
        .expect("revisions");
    statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .expect("query")
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("rows")
}

/// The record revisions one sequence's copied membership row names.
fn revision_manifest_records(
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
    let records = statement
        .query_map(rusqlite::params![sequence], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .expect("query")
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("rows");
    let mut manifest_records = std::collections::BTreeSet::new();
    for (record, revision, kind) in records {
        manifest_records.insert(mneme_store::ManifestRecord {
            record_id: record_identity(&record),
            revision_id: record_revision(&revision),
            kind: mneme_core::RecordKind::parse(&kind).expect("kind"),
        });
    }
    manifest_records
}

/// The digests the recorded blob-set changes require at one sequence.
fn revision_blob_requirements(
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
    let changes = statement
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
        .collect::<std::result::Result<Vec<_>, _>>()
        .expect("rows");
    let mut required = std::collections::BTreeSet::new();
    for (blob, algorithm, profile, boundary, change) in changes {
        let blob = content_digest(&blob, &algorithm, &profile, &boundary);
        match change.as_str() {
            "add" => {
                required.insert(blob);
            }
            _ => {
                assert!(
                    required.remove(&blob),
                    "a recorded removal must name a required digest"
                );
            }
        }
    }
    required
}

/// Rewrite one revision into the copied shape: the full manifest bytes and one
/// blob row per required digest.
fn rewrite_revision_copied(
    connection: &rusqlite::Connection,
    sequence: i64,
    revision: &[u8],
    parent: Option<&[u8]>,
    digest: &[u8],
) {
    let manifest = mneme_store::Manifest {
        revision: workspace_identity(revision),
        parents: parent.map(workspace_identity).into_iter().collect(),
        records: revision_manifest_records(connection, sequence),
        blobs: revision_blob_requirements(connection, sequence),
    };
    assert_eq!(
        manifest.digest().as_bytes().as_slice(),
        digest,
        "the reconstructed manifest must match the identity the commit path stored"
    );
    connection
        .execute(
            "UPDATE revisions SET manifest = ?1 WHERE sequence = ?2",
            rusqlite::params![manifest.encode(), sequence],
        )
        .expect("stored manifest");
    for blob in &manifest.blobs {
        connection
            .execute(
                "INSERT INTO revision_blobs (revision_sequence, digest) VALUES (?1, ?2)",
                rusqlite::params![sequence, blob.as_bytes().as_slice()],
            )
            .expect("blob row");
    }
}

#[test]
fn single_record_commits_keep_membership_rows_linear() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let commits = 8_u8;
    for index in 0..commits {
        let draft = entity_record(
            mneme_core::RecordId::from_bytes([0x50 + index; 16]),
            mneme_core::RevisionId::from_bytes([0x60 + index; 16]),
            None,
            "row",
        );
        let base = workspace.current_revision().expect("base");
        workspace
            .commit(record_command(
                base,
                &scope(),
                &format!("row-{index}"),
                vec![draft],
                Vec::new(),
                Vec::new(),
            ))
            .expect("commit one record");
    }
    let ledger = open_ledger(temp.path());
    let membership: i64 = ledger
        .query_row("SELECT COUNT(*) FROM record_membership", [], |row| {
            row.get(0)
        })
        .expect("membership rows");
    assert_eq!(
        membership,
        i64::from(commits),
        "each commit stores only the record it introduced, never the whole snapshot"
    );
    let copied: i64 = ledger
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name IN ('revision_records', 'revision_blobs')",
            [],
            |row| row.get(0),
        )
        .expect("copied tables");
    assert_eq!(copied, 0, "a new ledger carries no per-revision copy");
    let stored: i64 = ledger
        .query_row(
            "SELECT COUNT(*) FROM revisions WHERE length(manifest) > 0",
            [],
            |row| row.get(0),
        )
        .expect("stored manifests");
    assert_eq!(stored, 0, "no revision stores manifest bytes");
    assert_eq!(
        workspace.status().expect("status").record_count,
        usize::from(commits)
    );
}

#[test]
fn snapshot_at_returns_the_exact_membership_of_each_revision() {
    const GAMMA_DRAFT: &[u8] = b"= Gamma draft\n\nThird retained bytes.\n";
    let entity = mneme_core::RecordId::from_bytes([0x71; 16]);
    let source = mneme_core::RecordId::from_bytes([0x72; 16]);
    let entity_first = mneme_core::RevisionId::from_bytes([0x81; 16]);
    let entity_second = mneme_core::RevisionId::from_bytes([0x82; 16]);
    let source_first = mneme_core::RevisionId::from_bytes([0x83; 16]);
    let source_second = mneme_core::RevisionId::from_bytes([0x84; 16]);
    let source_third = mneme_core::RevisionId::from_bytes([0x85; 16]);
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let mut revisions = Vec::new();
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "seed",
            vec![
                entity_record(entity, entity_first, None, "Alpha"),
                retained_source_record(
                    source,
                    source_first,
                    &scope(),
                    ALPHA_DRAFT,
                    Some("alpha.adoc"),
                ),
            ],
            vec![source_blob(ALPHA_DRAFT)],
            Vec::new(),
        ))
        .expect("seed");
    revisions.push(workspace.current_revision().expect("current"));
    let mut second = retained_source_record(source, source_second, &scope(), BETA_DRAFT, None);
    second.predecessor = Some(source_first);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise-source",
            vec![second],
            vec![source_blob(BETA_DRAFT)],
            Vec::new(),
        ))
        .expect("revise the source");
    revisions.push(workspace.current_revision().expect("current"));
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise-entity",
            vec![entity_record(
                entity,
                entity_second,
                Some(entity_first),
                "Alpha revised",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("revise the entity");
    revisions.push(workspace.current_revision().expect("current"));
    let mut third = retained_source_record(source, source_third, &scope(), GAMMA_DRAFT, None);
    third.predecessor = Some(source_second);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise-source-again",
            vec![third],
            vec![source_blob(GAMMA_DRAFT)],
            Vec::new(),
        ))
        .expect("revise the source again");
    revisions.push(workspace.current_revision().expect("current"));

    let early = workspace.snapshot_at(revisions[0], None).expect("early");
    assert_eq!(
        snapshot_identities(&early),
        vec![(entity, entity_first), (source, source_first)]
    );
    let replaced = workspace.snapshot_at(revisions[1], None).expect("middle");
    assert_eq!(
        snapshot_identities(&replaced),
        vec![(entity, entity_first), (source, source_second)]
    );
    let revised = workspace.snapshot_at(revisions[2], None).expect("middle");
    assert_eq!(
        snapshot_identities(&revised),
        vec![(entity, entity_second), (source, source_second)]
    );
    let latest = workspace.snapshot_at(revisions[3], None).expect("latest");
    assert_eq!(
        snapshot_identities(&latest),
        vec![(entity, entity_second), (source, source_third)]
    );

    // A record the ledger drops leaves every later snapshot but keeps the
    // membership of the revisions that contained it.
    let remove_temp = tempfile::tempdir().expect("temp");
    let mut removed =
        mneme_store::Workspace::create(remove_temp.path(), config(1_000)).expect("create");
    let kept = mneme_core::RecordId::from_bytes([0x91; 16]);
    let dropped = mneme_core::RecordId::from_bytes([0x92; 16]);
    let kept_revision = mneme_core::RevisionId::from_bytes([0x93; 16]);
    let dropped_revision = mneme_core::RevisionId::from_bytes([0x94; 16]);
    let base = removed.current_revision().expect("base");
    removed
        .commit(record_command(
            base,
            &scope(),
            "seed",
            vec![
                entity_record(kept, kept_revision, None, "Kept"),
                retained_source_record(
                    dropped,
                    dropped_revision,
                    &scope(),
                    BETA_DRAFT,
                    Some("beta.adoc"),
                ),
            ],
            vec![source_blob(BETA_DRAFT)],
            Vec::new(),
        ))
        .expect("seed");
    let with_record = removed.current_revision().expect("current");
    let generation = removed.eligibility_generation().expect("generation");
    let base = removed.current_revision().expect("base");
    removed
        .commit(audit_barrier_command(
            base,
            "forget-source",
            forget_content_barrier(
                dropped,
                BETA_DRAFT,
                generation.saturating_add(1),
                "forget-source",
            ),
        ))
        .expect("forget the source");
    let forgotten = removed.current_revision().expect("current");
    let base = removed.current_revision().expect("base");
    removed
        .commit(publication_command(
            base,
            &scope(),
            "publish",
            "project.adoc",
            PUBLISHED_NOTE,
        ))
        .expect("publish");
    let without_record = removed.current_revision().expect("current");
    for revision in [with_record, forgotten, without_record] {
        let snapshot = removed.snapshot_at(revision, None).expect("snapshot");
        assert_eq!(snapshot_identities(&snapshot), vec![(kept, kept_revision)]);
    }
    let ledger = open_ledger(remove_temp.path());
    assert_eq!(
        membership_spans(&ledger, dropped),
        vec![(1, Some(2))],
        "the dropped record's interval ends at the revision that still held it"
    );
    assert_eq!(membership_spans(&ledger, kept), vec![(1, None)]);
}

#[test]
fn a_copied_membership_ledger_migrates_to_intervals_with_identical_identities() {
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path().to_path_buf();
    let history = build_copied_membership_history(&root);
    let sequences = history.workspace.revision_sequences().expect("sequences");
    let current = history.workspace.current_revision().expect("current");
    let generation = history
        .workspace
        .eligibility_generation()
        .expect("generation");
    let mut before = Vec::with_capacity(history.revisions.len());
    for revision in &history.revisions {
        let snapshot = history
            .workspace
            .snapshot_at(*revision, None)
            .expect("snapshot");
        before.push((
            snapshot.manifest_digest,
            snapshot.parent,
            snapshot_identities(&snapshot),
        ));
    }
    drop(history.workspace);
    rewrite_membership_to_copied_rows(&root);
    let reopened = open(&root, 2_000);
    assert_eq!(
        reopened.current_revision().expect("current"),
        current,
        "migration keeps the current revision"
    );
    assert_eq!(
        reopened.eligibility_generation().expect("generation"),
        generation,
        "migration keeps the eligibility generation"
    );
    assert_eq!(
        reopened.revision_sequences().expect("sequences"),
        sequences,
        "migration keeps every revision identity and sequence"
    );
    for (index, revision) in history.revisions.iter().enumerate() {
        let snapshot = reopened
            .snapshot_at(*revision, None)
            .expect("snapshot after migration");
        assert_eq!(
            snapshot.manifest_digest, before[index].0,
            "the migrated revision keeps the manifest identity the copied ledger stored"
        );
        assert_eq!(snapshot.parent, before[index].1);
        assert_eq!(&snapshot_identities(&snapshot), &before[index].2);
    }
    let ledger = open_ledger(&root);
    let membership: i64 = ledger
        .query_row("SELECT COUNT(*) FROM record_membership", [], |row| {
            row.get(0)
        })
        .expect("membership rows");
    assert_eq!(
        membership, 4,
        "the copied rows collapse into one interval per record revision"
    );
    assert_eq!(
        membership_spans(&ledger, history.entity),
        vec![(1, Some(2)), (3, None)]
    );
    assert_eq!(
        membership_spans(&ledger, history.source),
        vec![(1, Some(1)), (2, Some(4))]
    );
    let copied: i64 = ledger
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name IN ('revision_records', 'revision_blobs')",
            [],
            |row| row.get(0),
        )
        .expect("copied tables");
    assert_eq!(
        copied, 0,
        "the copied tables are dropped after verification"
    );
    let stored: i64 = ledger
        .query_row(
            "SELECT COUNT(*) FROM revisions WHERE length(manifest) > 0",
            [],
            |row| row.get(0),
        )
        .expect("stored manifests");
    assert_eq!(stored, 0, "stored manifest bytes are cleared");
    let format: Vec<u8> = ledger
        .query_row(
            "SELECT value FROM meta WHERE key = 'membership_format'",
            [],
            |row| row.get(0),
        )
        .expect("membership format");
    assert_eq!(format.as_slice(), b"2".as_slice());
}

#[test]
fn a_corrupt_membership_row_fails_the_snapshot_load() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let entity = mneme_core::RecordId::from_bytes([0xa1; 16]);
    let first = mneme_core::RevisionId::from_bytes([0xa2; 16]);
    let second = mneme_core::RevisionId::from_bytes([0xa3; 16]);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "first",
            vec![entity_record(entity, first, None, "first")],
            Vec::new(),
            Vec::new(),
        ))
        .expect("first");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "second",
            vec![entity_record(entity, second, Some(first), "second")],
            Vec::new(),
            Vec::new(),
        ))
        .expect("second");
    assert!(workspace.snapshot().is_ok());
    let ledger = open_ledger(temp.path());
    let corrupted = ledger
        .execute(
            "UPDATE record_membership SET last_sequence = NULL
             WHERE record_id = ?1 AND last_sequence IS NOT NULL",
            rusqlite::params![entity.as_bytes().as_slice()],
        )
        .expect("corrupt a closed interval");
    assert_eq!(corrupted, 1, "exactly one closed interval is corrupted");
    drop(ledger);
    // The warm handle's verified revision is keyed by the membership rows it
    // was verified from, so the rewritten row misses the cache and the rebuild
    // refuses it, exactly as a handle that has not verified the revision does.
    let warm = workspace
        .snapshot()
        .expect_err("the warm handle refuses too");
    assert!(
        matches!(&warm, mneme_store::Failure::Integrity { .. }),
        "expected an integrity failure, got {warm:?}"
    );
    assert!(matches!(
        workspace
            .current_snapshot_handle()
            .expect_err("pinning rebuilds the membership"),
        mneme_store::Failure::Integrity { .. }
    ));
    let error = open(temp.path(), 2_000)
        .snapshot()
        .expect_err("two revisions of one record");
    assert!(
        matches!(&error, mneme_store::Failure::Integrity { .. }),
        "expected an integrity failure, got {error:?}"
    );
    let report = scrub(&mut workspace);
    assert!(
        !report.verify.is_healthy(),
        "scrub reports the corrupt membership"
    );
}

fn source_record_digest(record: &mneme_core::RecordEnvelope) -> Option<mneme_core::ContentDigest> {
    let content = record.payload.get("content")?;
    let content =
        mneme_core::SourceContent::from_value(content, &mneme_core::Path::root().field("content"))
            .ok()?;
    match content {
        mneme_core::SourceContent::Retained(retained) => Some(retained.digest()),
        mneme_core::SourceContent::Unavailable { .. } => None,
    }
}

#[test]
fn a_pruned_source_allows_every_earlier_digest_to_be_purged() {
    const FIRST: &[u8] = b"= First revision\n\nBody one.\n";
    const SECOND: &[u8] = b"= Second revision\n\nBody two.\n";
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let source = mneme_core::RecordId::from_bytes([0xb1; 16]);
    let first = mneme_core::RevisionId::from_bytes([0xb2; 16]);
    let second = mneme_core::RevisionId::from_bytes([0xb3; 16]);
    let pruned = mneme_core::RevisionId::from_bytes([0xb4; 16]);
    let first_digest = mneme_core::ContentDigest::of_source_bytes(FIRST);
    let second_digest = mneme_core::ContentDigest::of_source_bytes(SECOND);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "seed",
            vec![retained_source_record(
                source,
                first,
                &scope(),
                FIRST,
                Some("plan.adoc"),
            )],
            vec![source_blob(FIRST)],
            Vec::new(),
        ))
        .expect("seed");
    let first_revision = workspace.current_revision().expect("first revision");
    let mut revised = retained_source_record(source, second, &scope(), SECOND, None);
    revised.predecessor = Some(first);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise",
            vec![revised],
            vec![source_blob(SECOND)],
            Vec::new(),
        ))
        .expect("revise the source");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "prune",
            vec![pruned_source_record(source, pruned, second, second_digest)],
            Vec::new(),
            Vec::new(),
        ))
        .expect("prune the source");
    let required = workspace
        .retention_required_digests()
        .expect("requirements");
    assert!(
        !required.contains(first_digest.as_bytes()),
        "an earlier digest of a pruned source is not required"
    );
    assert!(
        !required.contains(second_digest.as_bytes()),
        "the digest the pruned revision names is not required"
    );
    let first_location = audit_blob_location("source-blob", first_digest);
    let second_location = audit_blob_location("source-blob", second_digest);
    let operation_id = "retention-prune-source".to_owned();
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(audit_barrier_command(
            base,
            "prune-locations",
            mneme_store::RetentionCommit {
                operation_id: operation_id.clone(),
                operation_kind: "prune".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: Vec::new(),
                locations: vec![first_location.clone(), second_location.clone()],
                retained_metadata: Vec::new(),
            },
        ))
        .expect("prune locations");
    for (location, digest) in [
        (&first_location, first_digest),
        (&second_location, second_digest),
    ] {
        let outcome = workspace
            .purge_retention_blob(
                &operation_id,
                &location.location_id,
                "source-blob",
                &digest.to_hex(),
            )
            .expect("purge an earlier digest");
        assert_eq!(outcome, mneme_store::BlobPurgeOutcome::Purged);
        assert!(!mneme_store::payload::blob_path(temp.path(), digest).exists());
    }
    let history = workspace
        .snapshot_at(first_revision, None)
        .expect("a pruned source's earlier revision still loads");
    let record = history
        .records
        .iter()
        .find(|record| record.record_id == source)
        .expect("the earlier revision is still visible");
    assert_eq!(record.revision_id, first);
    assert_eq!(source_record_digest(record), Some(first_digest));
    assert!(matches!(
        mneme_store::payload::read(temp.path(), first_digest),
        Err(mneme_store::Failure::MissingBlob { .. })
    ));
    let other = mneme_core::RecordId::from_bytes([0xb5; 16]);
    let other_revision = mneme_core::RevisionId::from_bytes([0xb6; 16]);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "other",
            vec![retained_source_record(
                other,
                other_revision,
                &scope(),
                FIRST,
                Some("other.adoc"),
            )],
            vec![source_blob(FIRST)],
            Vec::new(),
        ))
        .expect("another source binds the same bytes");
    let required = workspace
        .retention_required_digests()
        .expect("requirements");
    assert!(
        required.contains(first_digest.as_bytes()),
        "a different live source keeps the digest required"
    );
    let outcome = workspace
        .purge_retention_blob(
            &operation_id,
            &first_location.location_id,
            "source-blob",
            &first_digest.to_hex(),
        )
        .expect("purge a shared digest");
    assert_eq!(outcome, mneme_store::BlobPurgeOutcome::RetainedShared);
    assert!(mneme_store::payload::blob_path(temp.path(), first_digest).exists());
}

#[cfg(unix)]
#[test]
fn an_untouched_payload_is_served_from_the_cache_without_a_content_read() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(fixture_command(genesis, "first"))
        .expect("first");
    let first = workspace.snapshot().expect("first snapshot");
    let entity = first
        .records
        .iter()
        .find(|record| record.record_id == mneme_core::fixtures::entity_id())
        .expect("entity");
    let path = mneme_store::payload::blob_path(temp.path(), entity.full_digest());
    // A hit needs no content read: the warm read serves the verified envelopes
    // and reads no payload.
    let reads = workspace.read_trace().payloads_read;
    let second = workspace
        .snapshot()
        .expect("the verified decode is served without reading the blob");
    assert_eq!(snapshot_identities(&second), snapshot_identities(&first));
    assert_eq!(workspace.read_trace().payloads_read, reads);

    // Deny reads. Changing the mode moves the blob's change time, so even the
    // warm handle re-reads it from now on. The suite runs as the unprivileged
    // owner of the tempdir.
    let permissions = std::fs::metadata(&path).expect("metadata").permissions();
    let mut denied = permissions.clone();
    denied.set_mode(0o000);
    std::fs::set_permissions(&path, denied).expect("deny reads");

    // A handle that has not decoded the record must read it and fails closed.
    assert!(matches!(
        open(temp.path(), 2_500)
            .snapshot()
            .expect_err("unreadable payload"),
        mneme_store::Failure::Integrity { .. }
    ));
    // The scrub re-reads from disk even though this handle holds a valid hit,
    // names the payload and the record, and drops the warm fact.
    let report = scrub(&mut workspace);
    assert_eq!(report.affected_digests, vec![entity.full_digest().to_hex()]);
    let owner = format!("{}@{}", entity.record_id, entity.revision_id);
    assert!(report.affected_records.contains(&owner));
    assert!(matches!(
        workspace
            .snapshot()
            .expect_err("the scrub dropped the warm fact"),
        mneme_store::Failure::Integrity { .. }
    ));
    std::fs::set_permissions(&path, permissions).expect("restore permissions");
}

#[test]
fn a_forget_that_purges_a_record_blob_stops_the_handle_serving_it() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(fixture_command(genesis, "first"))
        .expect("first");
    let pinned = workspace.snapshot().expect("pinned");
    let assertion = pinned
        .records
        .iter()
        .find(|record| record.record_id == mneme_core::fixtures::assertion_id())
        .expect("assertion");
    let digest = assertion.full_digest();
    let generation = workspace.eligibility_generation().expect("generation");
    let location = audit_blob_location("record-blob", digest);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "test-author".to_owned(),
            scope: scope(),
            idempotency_key: "forget-record".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "forget-record".to_owned(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "forget-record".to_owned(),
                    target: mneme_core::fixtures::assertion_id(),
                    revision: None,
                    target_kind: "assertion".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: None,
                    generation: generation.saturating_add(1),
                }],
                locations: vec![location.clone()],
                retained_metadata: Vec::new(),
            }),
        })
        .expect("forget the assertion");
    let outcome = workspace
        .purge_retention_blob(
            "forget-record",
            &location.location_id,
            "record-blob",
            &digest.to_hex(),
        )
        .expect("purge the forgotten record's payload");
    assert_eq!(outcome, mneme_store::BlobPurgeOutcome::Purged);
    // The same handle must not serve the decoded envelope after the erasure.
    let after = workspace.snapshot().expect("snapshot after the forget");
    assert!(
        after
            .records
            .iter()
            .all(|record| record.record_id != mneme_core::fixtures::assertion_id()),
        "a forgotten record leaves every later snapshot"
    );
    assert!(matches!(
        workspace.record_revisions(mneme_core::fixtures::assertion_id()),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));
}

// Audit remediation regressions: the shared verified-fact cache, verified
// retained-source identities, one read transaction per snapshot load, and the
// write path that must stay available after a failed read.

fn open_shared(
    root: &std::path::Path,
    at: i64,
    cache: &mneme_store::SharedRecordCache,
) -> mneme_store::Workspace {
    mneme_store::Workspace::open_with_cache(root, config(at), cache.clone())
        .expect("open a workspace sharing verified facts")
}

/// One workspace with the fixture batch committed, created and closed privately.
fn committed_root(root: &std::path::Path) {
    let mut creator = mneme_store::Workspace::create(root, config(1_000)).expect("create");
    let genesis = creator.current_revision().expect("genesis");
    creator
        .commit(fixture_command(genesis, "first"))
        .expect("first commit");
    drop(creator);
}

/// A forget plan that erases one record identity and advances the generation.
fn forget_identity_barrier(
    target: mneme_core::RecordId,
    target_kind: &str,
    generation: u64,
) -> mneme_store::RetentionCommit {
    mneme_store::RetentionCommit {
        operation_id: "forget-shared".to_owned(),
        operation_kind: "forget".to_owned(),
        policy_version: "1".to_owned(),
        selectors: Vec::new(),
        suppressions: vec![mneme_store::RetentionSuppression {
            operation_id: "forget-shared".to_owned(),
            target,
            revision: None,
            target_kind: target_kind.to_owned(),
            mode: mneme_store::SuppressionMode::Forgotten,
            content_digest: None,
            generation,
        }],
        locations: Vec::new(),
        retained_metadata: Vec::new(),
    }
}

#[cfg(unix)]
#[test]
fn a_shared_cache_serves_a_second_handle_without_a_content_read() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp");
    let cache = mneme_store::SharedRecordCache::new();
    committed_root(temp.path());
    let first = open_shared(temp.path(), 1_500, &cache);
    let snapshot = first.snapshot().expect("first snapshot");
    let entity = snapshot
        .records
        .iter()
        .find(|record| record.record_id == mneme_core::fixtures::entity_id())
        .expect("entity");
    let path = mneme_store::payload::blob_path(temp.path(), entity.full_digest());
    // A fact the first handle verified needs no content read in the second.
    let second = open_shared(temp.path(), 2_000, &cache);
    let served = second
        .snapshot()
        .expect("a fact the first handle verified needs no content read");
    assert_eq!(snapshot_identities(&served), snapshot_identities(&snapshot));
    assert_eq!(second.read_trace().payloads_read, 0);

    // Deny reads: any handle that must read the bytes now fails.
    let permissions = std::fs::metadata(&path).expect("metadata").permissions();
    let mut denied = permissions.clone();
    denied.set_mode(0o000);
    std::fs::set_permissions(&path, denied).expect("deny reads");

    // A handle with its own cache has verified nothing and must read the blob.
    assert!(matches!(
        open(temp.path(), 2_500)
            .snapshot()
            .expect_err("unreadable payload"),
        mneme_store::Failure::Integrity { .. }
    ));
    std::fs::set_permissions(&path, permissions).expect("restore permissions");
}

#[test]
fn a_shared_cache_detects_a_removed_and_a_rewritten_record_blob() {
    let temp = tempfile::tempdir().expect("temp");
    let cache = mneme_store::SharedRecordCache::new();
    committed_root(temp.path());
    let first = open_shared(temp.path(), 1_500, &cache);
    let second = open_shared(temp.path(), 2_000, &cache);
    let snapshot = first.snapshot().expect("snapshot");
    let assertion = snapshot
        .records
        .iter()
        .find(|record| record.record_id == mneme_core::fixtures::assertion_id())
        .expect("assertion");
    let path = mneme_store::payload::blob_path(temp.path(), assertion.full_digest());
    let length =
        usize::try_from(std::fs::metadata(&path).expect("metadata").len()).expect("length");

    // A removed payload is an integrity failure on every handle that shares the
    // fact, whatever order they read in.
    std::fs::remove_file(&path).expect("remove the committed blob");
    assert!(matches!(
        second.snapshot().expect_err("removed payload"),
        mneme_store::Failure::Integrity { .. }
    ));
    assert!(matches!(
        first.snapshot().expect_err("removed payload"),
        mneme_store::Failure::Integrity { .. }
    ));

    // A rewritten payload has a different identity, so every handle re-reads it
    // and fails its digest check.
    std::fs::write(&path, vec![0x5a_u8; length]).expect("tamper");
    let tampered = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("tampered blob");
    tampered
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .expect("modification time");
    drop(tampered);
    assert!(matches!(
        second.snapshot().expect_err("rewritten payload"),
        mneme_store::Failure::Integrity { .. }
    ));
    assert!(matches!(
        first.snapshot().expect_err("rewritten payload"),
        mneme_store::Failure::Integrity { .. }
    ));
}

#[test]
fn a_shared_cache_refuses_a_second_workspace() {
    let one = tempfile::tempdir().expect("temp");
    let two = tempfile::tempdir().expect("temp");
    let cache = mneme_store::SharedRecordCache::new();
    drop(mneme_store::Workspace::create(one.path(), config(1_000)).expect("create one"));
    drop(mneme_store::Workspace::create(two.path(), config(1_000)).expect("create two"));

    let bound = open_shared(one.path(), 1_500, &cache);
    assert_eq!(
        bound.genesis_revision().expect("genesis"),
        mneme_store::Workspace::open(one.path(), config(1_500))
            .expect("open")
            .genesis_revision()
            .expect("genesis")
    );
    // A cache bound by genesis revision refuses another workspace, opens nothing,
    // and still serves the workspace it is bound to.
    assert!(matches!(
        mneme_store::Workspace::open_with_cache(two.path(), config(1_500), cache.clone()),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));
    drop(open_shared(one.path(), 1_500, &cache));
}

#[test]
fn a_forget_through_one_handle_stops_the_other_serving_a_shared_fact() {
    let temp = tempfile::tempdir().expect("temp");
    let cache = mneme_store::SharedRecordCache::new();
    committed_root(temp.path());
    let reader = open_shared(temp.path(), 1_500, &cache);
    let mut forgetter = open_shared(temp.path(), 2_000, &cache);
    let pinned = reader.snapshot().expect("pinned snapshot");
    assert!(
        pinned
            .records
            .iter()
            .any(|record| record.record_id == mneme_core::fixtures::assertion_id()),
        "the shared fact serves the assertion before the forget"
    );

    let generation = forgetter.eligibility_generation().expect("generation");
    let base = forgetter.current_revision().expect("base");
    forgetter
        .commit(audit_barrier_command(
            base,
            "forget-shared",
            forget_identity_barrier(
                mneme_core::fixtures::assertion_id(),
                "assertion",
                generation.saturating_add(1),
            ),
        ))
        .expect("forget the assertion");

    // The barrier drops every fact the second handle shares, so the reader cannot
    // serve the erased record from the cache either.
    let after = reader.snapshot().expect("snapshot after the forget");
    assert!(
        after
            .records
            .iter()
            .all(|record| record.record_id != mneme_core::fixtures::assertion_id())
    );
    assert!(matches!(
        reader.record_revisions(mneme_core::fixtures::assertion_id()),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));
}

#[cfg(unix)]
#[test]
fn a_verified_source_is_served_from_its_identity_without_a_content_read() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(fixture_command(genesis, "first"))
        .expect("first");
    let source =
        mneme_core::ContentDigest::of_source_bytes(mneme_core::fixtures::SOURCE_TEXT.as_bytes());
    let path = mneme_store::payload::blob_path(temp.path(), source);
    let first = workspace.snapshot().expect("first snapshot");
    // The verified identity replaces the content read of an unchanged source.
    let reads = workspace.read_trace().payloads_read;
    let second = workspace
        .snapshot()
        .expect("an unchanged verified source is not read again");
    assert_eq!(snapshot_identities(&second), snapshot_identities(&first));
    assert_eq!(workspace.read_trace().payloads_read, reads);

    let permissions = std::fs::metadata(&path).expect("metadata").permissions();
    let mut denied = permissions.clone();
    denied.set_mode(0o000);
    std::fs::set_permissions(&path, denied).expect("deny reads");
    // A handle that has not verified the source reads and hashes it.
    assert!(matches!(
        open(temp.path(), 2_000)
            .snapshot()
            .expect_err("unreadable source"),
        mneme_store::Failure::Integrity { .. }
    ));
    std::fs::set_permissions(&path, permissions).expect("restore permissions");

    // A rewritten source has a different identity, so it is read and fails.
    let length =
        usize::try_from(std::fs::metadata(&path).expect("metadata").len()).expect("length");
    std::fs::write(&path, vec![0x5a_u8; length]).expect("tamper");
    let tampered = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("tampered source");
    tampered
        .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(60))
        .expect("modification time");
    drop(tampered);
    assert!(matches!(
        workspace.snapshot().expect_err("rewritten source"),
        mneme_store::Failure::Integrity { .. }
    ));
    // A read that returns the bytes still hashes exactly what it returns.
    assert!(matches!(
        mneme_store::payload::read(temp.path(), source),
        Err(mneme_store::Failure::CorruptBlob { .. })
    ));

    // A deleted source fails too.
    std::fs::remove_file(&path).expect("remove the source");
    assert!(matches!(
        workspace.snapshot().expect_err("deleted source"),
        mneme_store::Failure::Integrity { .. }
    ));
}

#[test]
fn a_failed_history_read_leaves_the_handle_writable() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(fixture_command(genesis, "first"))
        .expect("first");
    let generation = workspace.eligibility_generation().expect("generation");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(audit_barrier_command(
            base,
            "forget-shared",
            forget_identity_barrier(
                mneme_core::fixtures::assertion_id(),
                "assertion",
                generation.saturating_add(1),
            ),
        ))
        .expect("forget the assertion");

    // The history read fails inside its own read transaction.
    assert!(matches!(
        workspace.record_revisions(mneme_core::fixtures::assertion_id()),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));
    // A write on the same handle still succeeds: no read transaction was left
    // open by the failed read.
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(publication_command(
            base,
            &scope(),
            "after-failed-read",
            "after-failed-read.adoc",
            b"committed after a failed read",
        ))
        .expect("a commit after a failed read");
    assert_eq!(workspace.current_sequence().expect("sequence"), 3);
}

// Audit remediation: the set-based history and revision-sequence reads, and the
// streaming blob walk recovery sweeps with.

const PRUNED_ALPHA: &[u8] = b"= Alpha\n\nFirst revision body.\n";
const PRUNED_BETA: &[u8] = b"= Alpha\n\nSecond revision body.\n";

/// The fixed record and revision identities a pruned-history fixture uses.
struct PrunedHistoryIds {
    entity: mneme_core::RecordId,
    kept: mneme_core::RecordId,
    source: mneme_core::RecordId,
    forgotten: mneme_core::RecordId,
    entity_first: mneme_core::RevisionId,
    entity_second: mneme_core::RevisionId,
    kept_first: mneme_core::RevisionId,
    source_first: mneme_core::RevisionId,
    source_second: mneme_core::RevisionId,
    source_pruned: mneme_core::RevisionId,
    forgotten_first: mneme_core::RevisionId,
}

impl PrunedHistoryIds {
    fn fixed() -> Self {
        PrunedHistoryIds {
            entity: record_identity(&[0x51; 16]),
            kept: record_identity(&[0x52; 16]),
            source: record_identity(&[0x53; 16]),
            forgotten: record_identity(&[0x54; 16]),
            entity_first: record_revision(&[0x61; 16]),
            entity_second: record_revision(&[0x62; 16]),
            kept_first: record_revision(&[0x63; 16]),
            source_first: record_revision(&[0x64; 16]),
            source_second: record_revision(&[0x65; 16]),
            source_pruned: record_revision(&[0x66; 16]),
            forgotten_first: record_revision(&[0x67; 16]),
        }
    }
}

/// A workspace with several revisions per record, one forgotten revision of a
/// live record and one forgotten identity, plus its head and an older snapshot.
struct PrunedHistory {
    workspace: mneme_store::Workspace,
    head: mneme_store::Snapshot,
    older: mneme_store::Snapshot,
    ids: PrunedHistoryIds,
}

fn build_pruned_history(root: &std::path::Path) -> PrunedHistory {
    let ids = PrunedHistoryIds::fixed();
    let mut workspace = mneme_store::Workspace::create(root, config(1_000)).expect("create");
    seed_pruned_history(&mut workspace, &ids);
    revise_pruned_entity(&mut workspace, &ids);
    // This revision still holds the source's first revision, so the pinned older
    // read must answer from that membership and not the head.
    let older_revision = workspace.current_revision().expect("older revision");
    revise_and_prune_source(&mut workspace, &ids);
    forget_history_entries(&mut workspace, &ids);
    let older = workspace
        .snapshot_at(older_revision, None)
        .expect("older snapshot");
    let head = workspace.snapshot().expect("head snapshot");
    PrunedHistory {
        workspace,
        head,
        older,
        ids,
    }
}

/// Commit the seed revision: two entities, one retained source and the record a
/// later barrier forgets as a whole.
fn seed_pruned_history(workspace: &mut mneme_store::Workspace, ids: &PrunedHistoryIds) {
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "seed",
            vec![
                entity_record(ids.entity, ids.entity_first, None, "Alpha"),
                entity_record(ids.kept, ids.kept_first, None, "Kept"),
                retained_source_record(
                    ids.source,
                    ids.source_first,
                    &scope(),
                    PRUNED_ALPHA,
                    Some("alpha.adoc"),
                ),
                entity_record(ids.forgotten, ids.forgotten_first, None, "Forgotten"),
            ],
            vec![source_blob(PRUNED_ALPHA)],
            Vec::new(),
        ))
        .expect("seed");
}

/// Revise the entity once, so the head snapshot serves its second revision.
fn revise_pruned_entity(workspace: &mut mneme_store::Workspace, ids: &PrunedHistoryIds) {
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise-entity",
            vec![entity_record(
                ids.entity,
                ids.entity_second,
                Some(ids.entity_first),
                "Alpha revised",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("revise the entity");
}

/// Revise the source once and then record a pruned revision of it.
fn revise_and_prune_source(workspace: &mut mneme_store::Workspace, ids: &PrunedHistoryIds) {
    let mut second =
        retained_source_record(ids.source, ids.source_second, &scope(), PRUNED_BETA, None);
    second.predecessor = Some(ids.source_first);
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "revise-source",
            vec![second],
            vec![source_blob(PRUNED_BETA)],
            Vec::new(),
        ))
        .expect("revise the source");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "prune-source",
            vec![pruned_source_record(
                ids.source,
                ids.source_pruned,
                ids.source_second,
                mneme_core::ContentDigest::of_source_bytes(PRUNED_BETA),
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("prune the source");
}

/// Forget one revision of the live source and one whole record identity.
fn forget_history_entries(workspace: &mut mneme_store::Workspace, ids: &PrunedHistoryIds) {
    let generation = workspace
        .eligibility_generation()
        .expect("generation")
        .saturating_add(1);
    let operation_id = "forget-history".to_owned();
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(audit_barrier_command(
            base,
            "forget-history",
            mneme_store::RetentionCommit {
                operation_id: operation_id.clone(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![
                    mneme_store::RetentionSuppression {
                        operation_id: operation_id.clone(),
                        target: ids.source,
                        revision: Some(ids.source_second),
                        target_kind: "source-revision".to_owned(),
                        mode: mneme_store::SuppressionMode::Forgotten,
                        content_digest: None,
                        generation,
                    },
                    mneme_store::RetentionSuppression {
                        operation_id,
                        target: ids.forgotten,
                        revision: None,
                        target_kind: "entity".to_owned(),
                        mode: mneme_store::SuppressionMode::Forgotten,
                        content_digest: None,
                        generation,
                    },
                ],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            },
        ))
        .expect("forget the history entries");
}

/// The history map one read per snapshot record produces.
fn expected_histories(
    workspace: &mneme_store::Workspace,
    snapshot: &mneme_store::Snapshot,
) -> std::collections::BTreeMap<mneme_core::RecordId, Vec<mneme_core::RecordEnvelope>> {
    snapshot
        .records
        .iter()
        .map(|record| {
            let history = workspace
                .record_revisions(record.record_id)
                .expect("record history");
            (record.record_id, history)
        })
        .collect()
}

/// The revision identities a history serves, in recorded order.
fn history_revisions(history: &[mneme_core::RecordEnvelope]) -> Vec<mneme_core::RevisionId> {
    history
        .iter()
        .map(|record| record.revision_id)
        .collect::<Vec<_>>()
}

#[test]
fn record_histories_matches_record_revisions_for_every_snapshot_record() {
    let temp = tempfile::tempdir().expect("temp");
    let history = build_pruned_history(temp.path());
    for snapshot in [&history.older, &history.head] {
        let histories = history
            .workspace
            .record_histories(snapshot)
            .expect("histories");
        assert_eq!(
            histories,
            expected_histories(&history.workspace, snapshot),
            "each list is exactly what record_revisions returns for that record"
        );
        assert!(
            histories
                .keys()
                .all(|record| *record != history.ids.forgotten),
            "a forgotten identity is never served by a history read"
        );
    }
    let head = history
        .workspace
        .record_histories(&history.head)
        .expect("histories");
    assert_eq!(
        head.len(),
        3,
        "the head snapshot holds the three live records"
    );
    assert_eq!(
        history_revisions(head.get(&history.ids.entity).expect("entity history")),
        vec![history.ids.entity_first, history.ids.entity_second],
        "a revised record keeps every revision in recorded order"
    );
    assert_eq!(
        history_revisions(head.get(&history.ids.source).expect("source history")),
        vec![history.ids.source_first, history.ids.source_pruned],
        "the forgotten revision is skipped and the pruned revision is retained"
    );
    let older = history
        .workspace
        .record_histories(&history.older)
        .expect("histories");
    assert_eq!(
        history_revisions(older.get(&history.ids.source).expect("source history")),
        vec![history.ids.source_first, history.ids.source_pruned],
        "an older snapshot reads the same retained history"
    );
}

#[cfg(unix)]
#[test]
fn record_histories_serves_verified_blobs_without_a_content_read() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp");
    let history = build_pruned_history(temp.path());
    let warmed = history
        .workspace
        .record_histories(&history.head)
        .expect("histories");
    // The entity's first revision is superseded in the head snapshot, so only the
    // history read has verified its blob.
    let superseded = warmed
        .get(&history.ids.entity)
        .expect("entity history")
        .first()
        .expect("first revision");
    let path = mneme_store::payload::blob_path(temp.path(), superseded.full_digest());
    // A verified history needs no content read.
    let reads = history.workspace.read_trace().payloads_read;
    let served = history
        .workspace
        .record_histories(&history.head)
        .expect("a verified history needs no content read");
    assert_eq!(served, warmed);
    assert_eq!(history.workspace.read_trace().payloads_read, reads);

    let permissions = std::fs::metadata(&path).expect("metadata").permissions();
    let mut denied = permissions.clone();
    denied.set_mode(0o000);
    std::fs::set_permissions(&path, denied).expect("deny reads");
    // A handle that has verified nothing must read the revision and fails closed.
    assert!(matches!(
        open(temp.path(), 2_500)
            .record_histories(&history.head)
            .expect_err("unreadable history"),
        mneme_store::Failure::Integrity { .. }
    ));
    std::fs::set_permissions(&path, permissions).expect("restore permissions");

    // A deleted revision blob is an integrity failure even on the warm handle.
    std::fs::remove_file(&path).expect("remove the superseded revision blob");
    assert!(matches!(
        history
            .workspace
            .record_histories(&history.head)
            .expect_err("deleted revision"),
        mneme_store::Failure::Integrity { .. }
    ));
    // The snapshot itself still loads: only the superseded blob is gone.
    assert!(
        history
            .workspace
            .snapshot_at(history.head.revision, None)
            .is_ok()
    );
}

#[test]
fn revision_sequences_for_reads_only_the_named_revisions() {
    let temp = tempfile::tempdir().expect("temp");
    let history = build_copied_membership_history(temp.path());
    let all = history.workspace.revision_sequences().expect("sequences");
    let named = all
        .keys()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        history
            .workspace
            .revision_sequences_for(&named)
            .expect("sequences"),
        all,
        "naming every committed revision answers the same inventory"
    );

    let subset = history
        .revisions
        .iter()
        .copied()
        .take(2)
        .collect::<std::collections::BTreeSet<_>>();
    let expected = all
        .iter()
        .filter(|(revision, _)| subset.contains(*revision))
        .map(|(revision, sequence)| (*revision, *sequence))
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        history
            .workspace
            .revision_sequences_for(&subset)
            .expect("sequences"),
        expected,
        "a named subset answers exactly those sequences"
    );

    // An uncommitted revision is absent, never an error.
    let mut with_unknown = subset;
    with_unknown.insert(workspace_identity(&[0x7e; 16]));
    assert_eq!(
        history
            .workspace
            .revision_sequences_for(&with_unknown)
            .expect("sequences"),
        expected,
        "an unknown revision is omitted"
    );
    assert!(
        history
            .workspace
            .revision_sequences_for(&std::collections::BTreeSet::new())
            .expect("sequences")
            .is_empty(),
        "an empty set reads nothing"
    );
}

#[test]
fn revision_at_sequence_answers_every_committed_sequence() {
    let temp = tempfile::tempdir().expect("temp");
    let history = build_copied_membership_history(temp.path());
    let all = history.workspace.revision_sequences().expect("sequences");
    for (revision, sequence) in &all {
        assert_eq!(
            history
                .workspace
                .revision_at_sequence(*sequence)
                .expect("revision"),
            Some(*revision),
            "sequence {sequence} names its committed revision"
        );
    }
    let head = history.workspace.current_sequence().expect("sequence");
    assert_eq!(
        history
            .workspace
            .revision_at_sequence(head)
            .expect("head revision"),
        Some(history.workspace.current_revision().expect("current"))
    );
    assert_eq!(
        history
            .workspace
            .revision_at_sequence(head.saturating_add(1))
            .expect("past the head"),
        None
    );
}

/// Write one orphan blob file into `shard` and return its path.
///
/// The file name is a real digest, so the walk treats it as a blob file; the
/// shard directory is chosen by the caller, which is how the test shows that the
/// walk enters more than one shard.
fn orphan_blob_in(shard: &std::path::Path, tag: u8) -> std::path::PathBuf {
    let bytes = [b'o', b'r', b'p', b'h', b'a', b'n', tag];
    let digest = mneme_core::ContentDigest::of_source_bytes(&bytes);
    let path = shard.join(digest.to_hex());
    std::fs::create_dir_all(shard).expect("shard directory");
    std::fs::write(&path, b"orphan bytes").expect("orphan blob");
    path
}

#[test]
fn recovery_sweeps_orphan_blobs_through_a_streaming_walk() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(fixture_command(genesis, "first"))
        .expect("first");
    let snapshot = workspace.snapshot().expect("snapshot");
    let retained = snapshot.records.first().expect("retained record");
    let retained_path = mneme_store::payload::blob_path(temp.path(), retained.full_digest());
    let retained_shard = retained_path.parent().expect("shard").to_path_buf();
    let algorithm = retained_shard.parent().expect("algorithm").to_path_buf();
    let blob_root = algorithm.parent().expect("blob root").to_path_buf();

    // One orphan sits among the retained files of the shard a ledger blob uses;
    // another sits in a shard no retained blob occupies. Both directory levels
    // must be walked for the sweep to see them.
    let beside = orphan_blob_in(&retained_shard, 0x11);
    let elsewhere = orphan_blob_in(&algorithm.join("zz"), 0x22);
    // An entry that is not a directory at either level, and a name that is not a
    // digest, are skipped instead of failing the walk.
    let stray_digest = mneme_core::ContentDigest::of_source_bytes(b"not a shard");
    let digest_name = stray_digest.to_hex();
    let not_a_shard = algorithm.join(&digest_name);
    std::fs::write(&not_a_shard, b"not a shard").expect("entry at the shard level");
    let not_an_algorithm = blob_root.join(&digest_name);
    std::fs::write(&not_an_algorithm, b"not an algorithm").expect("entry at the algorithm level");
    let not_a_digest = retained_shard.join("not-a-blob-digest");
    std::fs::write(&not_a_digest, b"not a digest").expect("entry with an unparsable name");

    let report = workspace.recover().expect("recovery");
    assert_eq!(
        report.orphan_blobs_removed, 2,
        "both orphans are swept: {report:?}"
    );
    assert!(
        !beside.exists(),
        "the orphan beside a retained blob is swept"
    );
    assert!(!elsewhere.exists(), "the orphan in another shard is swept");
    assert!(
        retained_path.exists(),
        "a blob the ledger names is retained"
    );
    assert!(not_a_shard.exists(), "a file is not a shard directory");
    assert!(
        not_an_algorithm.exists(),
        "a file is not an algorithm directory"
    );
    assert!(
        not_a_digest.exists(),
        "a name that is not a digest is not a blob file"
    );
}

/// The participant the desktop registers on every workspace open.
fn drafts_participant(storage_role: &str) -> mneme_store::RetentionParticipant {
    mneme_store::RetentionParticipant {
        name: "drafts".to_owned(),
        storage_role: storage_role.to_owned(),
        supports_invalidation: true,
        supports_purge: true,
        checks_generation: true,
        inventory_locator: "drafts/".to_owned(),
    }
}

/// SQLite's count of commits by other connections, as seen from `ledger`.
fn data_version(ledger: &rusqlite::Connection) -> i64 {
    ledger
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .expect("data version")
}

#[test]
fn registering_an_unchanged_participant_does_not_write_the_ledger() {
    // A client registers its participants on every open, and a desktop opens
    // a handle for every periodic revalidation: an unchanged registration must
    // stay a read, or an idle window writes the ledger every few seconds.
    let temp = tempfile::tempdir().expect("temp");
    drop(mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create"));
    let ledger = open_ledger(temp.path());
    let mut first = open(temp.path(), 2_000);
    first
        .register_retention_participant(drafts_participant("document-keyed-files"))
        .expect("first registration");
    let registered = data_version(&ledger);
    let mut again = open(temp.path(), 3_000);
    let stored = again
        .register_retention_participant(drafts_participant("document-keyed-files"))
        .expect("repeated registration");
    assert_eq!(stored, drafts_participant("document-keyed-files"));
    assert_eq!(
        data_version(&ledger),
        registered,
        "an unchanged registration committed a write"
    );
    // A changed declaration is still stored.
    let changed = again
        .register_retention_participant(drafts_participant("note-drafts"))
        .expect("changed registration");
    assert_eq!(changed.storage_role, "note-drafts");
    assert_ne!(data_version(&ledger), registered);
    assert_eq!(
        open(temp.path(), 4_000)
            .retention_participant("drafts")
            .expect("read")
            .expect("registered")
            .storage_role,
        "note-drafts"
    );
}

/// One workspace with `count` new entities committed in one batch, returning
/// their record identities in commit order.
fn many_entities_root(root: &std::path::Path, count: u8) -> Vec<mneme_core::RecordId> {
    let mut workspace = mneme_store::Workspace::create(root, config(1_000)).expect("create");
    let ids = (0..count)
        .map(|index| mneme_core::RecordId::from_bytes([index.saturating_add(0x10); 16]))
        .collect::<Vec<_>>();
    let drafts = ids
        .iter()
        .zip(0_u8..)
        .map(|(record_id, index)| {
            let revision = mneme_core::RevisionId::from_bytes([index.saturating_add(0x80); 16]);
            entity_record(*record_id, revision, None, "row")
        })
        .collect();
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(record_command(
            base,
            &scope(),
            "many",
            drafts,
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit the entities");
    ids
}

#[test]
fn rereading_an_unchanged_revision_reuses_its_verified_state() {
    let temp = tempfile::tempdir().expect("temp");
    let cache = mneme_store::SharedRecordCache::new();
    committed_root(temp.path());
    let first = open_shared(temp.path(), 1_500, &cache);
    let built = first.snapshot().expect("first read");
    assert_eq!(first.read_trace().snapshot_builds, 1);

    let again = first.snapshot().expect("second read");
    assert_eq!(again, built);
    let trace = first.read_trace();
    assert_eq!(trace.snapshot_builds, 1, "the second read builds nothing");
    assert_eq!(trace.snapshot_reuses, 1);

    // A second handle sharing the cache reuses the first handle's build.
    let second = open_shared(temp.path(), 2_000, &cache);
    assert_eq!(second.snapshot().expect("shared read"), built);
    assert_eq!(second.read_trace().snapshot_builds, 0);
    assert_eq!(second.read_trace().snapshot_reuses, 1);
}

#[test]
fn a_barrier_between_two_reads_never_reuses_a_removed_record() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let mut workspace = open(temp.path(), 1_500);
    let pinned = workspace.snapshot().expect("pinned snapshot");
    let assertion = mneme_core::fixtures::assertion_id();
    assert!(
        pinned
            .records
            .iter()
            .any(|record| record.record_id == assertion)
    );

    let generation = workspace.eligibility_generation().expect("generation");
    let barrier = generation.saturating_add(1);
    workspace
        .commit(audit_barrier_command(
            pinned.revision,
            "forget-reuse",
            forget_identity_barrier(assertion, "assertion", barrier),
        ))
        .expect("forget the assertion");

    let reread = workspace
        .snapshot_at(pinned.revision, None)
        .expect("the earlier revision after the barrier");
    assert_eq!(reread.eligibility_generation, barrier);
    assert!(
        reread
            .records
            .iter()
            .all(|record| record.record_id != assertion)
    );
    assert!(matches!(
        workspace.snapshot_at(pinned.revision, Some(generation)),
        Err(mneme_store::Failure::BarrierAdvanced { .. })
    ));
    let handle = workspace
        .snapshot_handle(pinned.revision, None)
        .expect("pin the earlier revision");
    assert!(handle.get(assertion).expect("on-demand read").is_none());
}

#[test]
fn opening_one_record_loads_only_that_record() {
    let temp = tempfile::tempdir().expect("temp");
    let ids = many_entities_root(temp.path(), 24);
    let target = ids.get(3).copied().expect("target");
    let workspace = open(temp.path(), 2_000);
    let handle = workspace.current_snapshot_handle().expect("pin");
    assert_eq!(handle.record_count().expect("count"), 24);
    assert!(handle.contains(target).expect("contains"));
    assert_eq!(
        workspace.read_trace().records_loaded,
        0,
        "pinning reads no payload"
    );

    let one = handle.get(target).expect("read").expect("present");
    assert_eq!(one.record_id, target);
    assert_eq!(workspace.read_trace().records_loaded, 1);
    assert_eq!(workspace.read_trace().snapshot_builds, 0);

    let mut budget = mneme_store::ScanBudget::new(1);
    let in_range = handle.range(target..=target, &mut budget).expect("range");
    assert_eq!(in_range, vec![one]);
    assert_eq!(budget.remaining(), 0, "the range charged its one record");
    let mut budget = mneme_store::ScanBudget::new(24);
    assert_eq!(
        handle
            .by_kind(mneme_core::RecordKind::Entity, &mut budget)
            .expect("kind")
            .len(),
        24
    );
    assert!(
        handle
            .by_kind(mneme_core::RecordKind::Document, &mut budget)
            .expect("kind")
            .is_empty()
    );

    // A budget too small for the request refuses before any payload is read.
    let loaded = workspace.read_trace().records_loaded;
    let mut short = mneme_store::ScanBudget::new(23);
    assert!(matches!(
        handle.by_kind(mneme_core::RecordKind::Entity, &mut short),
        Err(mneme_store::Failure::ValueOutOfRange(_))
    ));
    assert!(matches!(
        handle.range(.., &mut short),
        Err(mneme_store::Failure::ValueOutOfRange(_))
    ));
    assert_eq!(short.remaining(), 23, "a refused read charges nothing");
    assert_eq!(
        workspace.read_trace().records_loaded,
        loaded,
        "a refused read loads no payload"
    );

    let mut short = mneme_store::ScanBudget::new(5);
    assert!(matches!(
        handle.scan(&mut short),
        Err(mneme_store::Failure::ValueOutOfRange(_))
    ));
    assert_eq!(short.remaining(), 5, "a refused scan charges nothing");
    let mut exact = mneme_store::ScanBudget::new(24);
    assert_eq!(handle.scan(&mut exact).expect("scan").len(), 24);
    assert_eq!(exact.remaining(), 0);

    drop(handle);
    let _again = workspace.current_snapshot_handle().expect("pin again");
    assert_eq!(workspace.read_trace().membership_builds, 1);
}

#[test]
fn a_corrupted_payload_fails_its_first_read_and_the_scrub_reports_it() {
    let temp = tempfile::tempdir().expect("temp");
    let ids = many_entities_root(temp.path(), 4);
    let target = ids.get(1).copied().expect("target");
    let healthy = ids.first().copied().expect("healthy");
    let digest = {
        let workspace = open(temp.path(), 1_500);
        let handle = workspace.current_snapshot_handle().expect("pin");
        handle
            .get(target)
            .expect("read")
            .expect("present")
            .full_digest()
    };
    let path = mneme_store::payload::blob_path(temp.path(), digest);
    let mut bytes = std::fs::read(&path).expect("blob");
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
    }
    std::fs::write(&path, &bytes).expect("corrupt one byte");

    let mut reopened = open(temp.path(), 2_000);
    reopened.recover().expect("recovery reads no payload");
    {
        let handle = reopened.current_snapshot_handle().expect("pin");
        assert!(matches!(
            handle.get(target),
            Err(mneme_store::Failure::Integrity { .. })
        ));
        assert!(handle.get(healthy).expect("read").is_some());
    }
    assert!(matches!(
        reopened.snapshot(),
        Err(mneme_store::Failure::Integrity { .. })
    ));
    let report = scrub(&mut reopened);
    assert_eq!(report.affected_digests, vec![digest.to_hex()]);
}

#[test]
fn a_scrub_reports_progress_and_stops_when_cancelled() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let mut workspace = open(temp.path(), 1_500);
    let mut seen = 0_u64;
    let report = workspace
        .scrub_workspace(&mneme_store::ScrubControl::new(), &mut |progress| {
            seen = progress.blobs_checked;
        })
        .expect("scrub")
        .into_report()
        .expect("completed");
    assert!(report.verify.is_healthy());
    assert!(seen > 0);
    assert_eq!(seen, report.verify.blobs_checked);

    let control = mneme_store::ScrubControl::new();
    let canceller = control.clone();
    let outcome = workspace
        .scrub_workspace(&control, &mut |_| canceller.cancel())
        .expect("cancelled scrub");
    let (progress, partial) = outcome.into_cancelled().expect("the scrub was cancelled");
    assert_eq!(progress.blobs_checked, 1);
    assert!(progress.blobs_total > 1, "blobs remained when it stopped");
    assert_eq!(partial.verify.blobs_checked, 1);
    assert_eq!(
        partial.verify.revisions_verified, 0,
        "no later phase ran after the cancellation"
    );
    assert!(partial.verify.is_healthy());
}

/// Whether `action` waits while a reader holds the shared custody fence and
/// completes once the fence is released.
fn waits_for_the_shared_fence(
    root: &std::path::Path,
    scope: Option<&mneme_core::ScopeId>,
    action: impl FnOnce(std::path::PathBuf) -> mneme_store::Result<()> + Send + 'static,
) {
    let reader = open(root, 1_500);
    let generation = reader.eligibility_generation().expect("generation");
    let guard = reader
        .custody_guard(generation, scope)
        .expect("shared fence");
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let owned = root.to_path_buf();
    let writer = std::thread::spawn(move || {
        let outcome = action(owned);
        sender.send(()).expect("report completion");
        outcome
    });
    assert!(
        receiver
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err(),
        "the custody change waits for the reader's shared fence"
    );
    drop(guard);
    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the custody change proceeds once the fence is released");
    writer
        .join()
        .expect("writer thread")
        .expect("custody change");
}

#[test]
fn open_restored_serializes_with_a_reader_fence_and_the_read_only_guard_refuses_it() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let earlier = open(temp.path(), 1_200);
    let generation = earlier.eligibility_generation().expect("generation");
    // Opened before the restore, so its guard must read the marker live.
    let read_only =
        mneme_store::Workspace::open_read_only(temp.path(), config(1_300)).expect("read-only");
    waits_for_the_shared_fence(temp.path(), None, |root| {
        mneme_store::Workspace::open_restored(&root, config(2_000)).map(drop)
    });

    assert!(matches!(
        read_only.custody_guard(generation, None),
        Err(mneme_store::Failure::MissingRetentionState { .. })
    ));
    // The live marker also stops a handle opened before the restore.
    assert!(matches!(
        earlier.snapshot(),
        Err(mneme_store::Failure::MissingRetentionState { .. })
    ));
}

#[test]
fn a_key_puncture_serializes_with_a_reader_fence_and_the_read_only_guard_refuses_its_scope() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let punctured = scope();
    let barrier = mneme_store::KeyPunctureBarrier {
        scope: punctured.clone(),
        key_slot: 3,
        generation: 1,
        digest: None,
        signer_key_id: None,
        signature_hex: None,
    };
    // Opened before the puncture, so its guard must read the barrier live.
    let read_only =
        mneme_store::Workspace::open_read_only(temp.path(), config(1_300)).expect("read-only");
    let generation = read_only.eligibility_generation().expect("generation");
    waits_for_the_shared_fence(temp.path(), Some(&punctured), move |root| {
        let mut workspace = mneme_store::Workspace::open(&root, config(2_000))?;
        workspace.apply_key_puncture_barrier(&barrier).map(drop)
    });

    assert!(matches!(
        read_only.custody_guard(generation, Some(&punctured)),
        Err(mneme_store::Failure::CryptographicallyErased { key_slot: 3, .. })
    ));
    let unscoped = read_only
        .custody_guard(generation, None)
        .expect("a fence without a scope ignores scope punctures");
    assert_eq!(unscoped.eligibility_generation(), generation);
}

// Restore-marker, key-custody, scrub-invalidation and ledger-tamper regressions
// for reads served from another handle's verified state.

fn is_restore_refusal<T: std::fmt::Debug>(result: mneme_store::Result<T>) -> bool {
    matches!(
        result,
        Err(mneme_store::Failure::MissingRetentionState { .. })
    )
}

#[test]
fn a_restore_through_another_handle_stops_every_read_of_an_earlier_handle() {
    let temp = tempfile::tempdir().expect("temp");
    let ids = many_entities_root(temp.path(), 3);
    let target = ids.first().copied().expect("target");
    let earlier = open(temp.path(), 1_500);
    let snapshot = earlier.snapshot().expect("warm read");
    let genesis = earlier.genesis_revision().expect("genesis");
    let head = snapshot.revision;
    let records = ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();

    let restored =
        mneme_store::Workspace::open_restored(temp.path(), config(2_000)).expect("restore");

    assert!(is_restore_refusal(
        earlier.record_histories_of(&snapshot, &records)
    ));
    assert!(is_restore_refusal(earlier.record_histories(&snapshot)));
    assert!(is_restore_refusal(earlier.record_revisions(target)));
    assert!(is_restore_refusal(
        earlier.revision_delta(genesis, head, None)
    ));
    assert!(is_restore_refusal(earlier.revision_at_sequence(1)));
    assert!(is_restore_refusal(earlier.snapshot_at(head, None)));
    assert!(is_restore_refusal(earlier.current_snapshot_handle()));
    assert!(is_restore_refusal(earlier.current_record(target)));
    drop(restored);
}

fn confidential_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "confidential-facts").expect("scope")
}

/// Commit one entity into `scope`, returning the committed revision.
fn commit_scoped_entity(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
    tag: u8,
) -> mneme_store::Result<mneme_core::WorkspaceRevisionId> {
    let mut draft = entity_record(
        record_id,
        mneme_core::RevisionId::from_bytes([tag; 16]),
        None,
        "sealed",
    );
    draft.scope = scope.clone();
    let base = workspace.current_revision()?;
    let key = format!("scoped-{tag}");
    workspace
        .commit(record_command(
            base,
            scope,
            &key,
            vec![draft],
            Vec::new(),
            Vec::new(),
        ))
        .map(|outcome| outcome.revision)
}

/// A workspace holding one entity committed into `scope`.
fn sealed_root(
    root: &std::path::Path,
    scope: &mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
) -> mneme_core::WorkspaceRevisionId {
    let mut creator = mneme_store::Workspace::create(root, config(1_000)).expect("create");
    if !mneme_store::keytree::is_scope_encrypted(root, scope) {
        creator
            .enable_scope_encryption(scope)
            .expect("opt the scope in");
    }
    commit_scoped_entity(&mut creator, scope, record_id, 0x52).expect("commit")
}

#[test]
fn a_key_puncture_through_another_handle_stops_a_warm_handle_serving_plaintext() {
    let temp = tempfile::tempdir().expect("temp");
    let scope = confidential_scope();
    let record = mneme_core::RecordId::from_bytes([0x51; 16]);
    let revision = sealed_root(temp.path(), &scope, record);
    let warm = open(temp.path(), 1_500);
    let before = warm.snapshot_at(revision, None).expect("warm read");
    let digest = before
        .records
        .iter()
        .find(|envelope| envelope.record_id == record)
        .expect("sealed record")
        .full_digest();
    let frame = mneme_store::payload::read_raw_frame(temp.path(), digest).expect("frame");
    assert!(mneme_store::payload::is_encrypted_frame(&frame));
    assert!(
        warm.current_snapshot_handle()
            .expect("pin")
            .get(record)
            .expect("warm on-demand read")
            .is_some()
    );

    let key_slot = mneme_store::PuncturableTree::open_existing(temp.path(), &scope)
        .expect("open key tree")
        .expect("key tree")
        .slot_for_digest(digest)
        .expect("slot lookup")
        .expect("bound slot");
    let mut writer = open(temp.path(), 2_000);
    let generation = writer.eligibility_generation().expect("generation");
    writer
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope.clone(),
            key_slot,
            generation,
            digest: Some(digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture");

    let cold = open(temp.path(), 2_500)
        .snapshot_at(revision, None)
        .expect_err("a cold handle cannot decrypt the punctured record");
    let warm_error = warm
        .snapshot_at(revision, None)
        .expect_err("the warm handle refuses like a cold one");
    assert_eq!(
        std::mem::discriminant(&warm_error),
        std::mem::discriminant(&cold),
        "warm {warm_error:?} and cold {cold:?} refusals differ"
    );
    let pinned = warm
        .current_snapshot_handle()
        .expect("pinning reads no payload");
    assert!(
        pinned.get(record).is_err(),
        "no punctured plaintext on demand"
    );
}

#[test]
fn removing_an_opted_in_key_tree_fails_reads_guards_and_commits_closed() {
    let temp = tempfile::tempdir().expect("temp");
    let scope = mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "journal").expect("scope");
    let record = mneme_core::RecordId::from_bytes([0x61; 16]);
    let _revision = sealed_root(temp.path(), &scope, record);
    let mut warm = open(temp.path(), 1_500);
    assert!(warm.snapshot().is_ok(), "warm read");
    let generation = warm.eligibility_generation().expect("generation");
    drop(
        warm.custody_guard(generation, Some(&scope))
            .expect("guard while the key tree exists"),
    );

    let key_file = mneme_store::keytree::db_path(temp.path(), &scope);
    std::fs::remove_file(&key_file).expect("remove the key tree");

    assert!(
        warm.is_scope_encrypted(&scope).expect("encryption state"),
        "the ledger keeps the scope encrypted"
    );
    assert!(warm.snapshot().is_err(), "no warm plaintext");
    assert!(
        warm.current_snapshot_handle()
            .and_then(|handle| handle.get(record))
            .is_err(),
        "no plaintext on demand"
    );
    assert!(matches!(
        warm.custody_guard(generation, Some(&scope)),
        Err(mneme_store::Failure::MissingRetentionState { .. })
    ));
    let other = mneme_core::RecordId::from_bytes([0x62; 16]);
    assert!(
        commit_scoped_entity(&mut warm, &scope, other, 0x63).is_err(),
        "a commit neither downgrades to plaintext nor starts a new key tree"
    );
    assert!(
        std::fs::symlink_metadata(&key_file).is_err(),
        "no replacement key tree was created"
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_key_tree_is_refused_instead_of_followed() {
    let temp = tempfile::tempdir().expect("temp");
    let scope = confidential_scope();
    let record = mneme_core::RecordId::from_bytes([0x71; 16]);
    let _revision = sealed_root(temp.path(), &scope, record);
    let key_file = mneme_store::keytree::db_path(temp.path(), &scope);
    let elsewhere = temp.path().join("elsewhere.db");
    std::fs::rename(&key_file, &elsewhere).expect("move the key tree");
    std::os::unix::fs::symlink(&elsewhere, &key_file).expect("link the key tree");

    let workspace = open(temp.path(), 1_500);
    let generation = workspace.eligibility_generation().expect("generation");
    assert!(
        workspace.snapshot().is_err(),
        "a linked key tree decrypts nothing"
    );
    assert!(workspace.custody_guard(generation, Some(&scope)).is_err());
}

#[cfg(unix)]
#[test]
fn an_encrypted_scope_reads_from_a_read_only_workspace_without_sidecars() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path().join("vault");
    let scope = confidential_scope();
    let record = mneme_core::RecordId::from_bytes([0x81; 16]);
    let _revision = sealed_root(&root, &scope, record);
    let keytree = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
    let key_file = mneme_store::keytree::db_path(&root, &scope);
    let mode = |path: &std::path::Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("chmod");
    };
    mode(&key_file, 0o444);
    mode(&keytree, 0o555);
    mode(&root, 0o555);
    // A user that bypasses permission checks (root) cannot observe the guard.
    let probe = keytree.join("probe");
    let is_enforced = std::fs::File::create(&probe).is_err();

    let read = mneme_store::Workspace::open_read_only(&root, config(2_000))
        .and_then(|workspace| workspace.snapshot());
    let sidecars = std::fs::read_dir(&keytree)
        .expect("list the key trees")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| !name.to_string_lossy().ends_with(".db"))
        .collect::<Vec<_>>();

    mode(&root, 0o755);
    mode(&keytree, 0o755);
    mode(&key_file, 0o644);
    if !is_enforced {
        std::fs::remove_file(&probe).expect("remove the probe");
        return;
    }
    let snapshot = read.expect("a read-only handle decrypts the scope");
    assert!(
        snapshot
            .records
            .iter()
            .any(|envelope| envelope.record_id == record)
    );
    assert!(sidecars.is_empty(), "the read created {sidecars:?}");
}

#[test]
fn a_scrub_cancelled_at_its_first_damage_still_invalidates_every_handle() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let mut scrubber = open(temp.path(), 1_500);
    let other = open(temp.path(), 1_600);
    let read_only =
        mneme_store::Workspace::open_read_only(temp.path(), config(1_700)).expect("read-only");
    for handle in [&scrubber, &other, &read_only] {
        handle.snapshot().expect("warm");
    }

    // Damage only the ledger's recorded length of the first blob the scrub
    // checks: no blob file changes, so nothing a warm reuse checks moves.
    let ledger = open_ledger(temp.path());
    let damaged: Vec<u8> = ledger
        .query_row(
            "SELECT digest FROM blobs ORDER BY digest LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("first blob");
    ledger
        .execute(
            "UPDATE blobs SET byte_length = byte_length + 1 WHERE digest = ?1",
            rusqlite::params![damaged],
        )
        .expect("damage the recorded length");
    drop(ledger);
    let reuses = other.read_trace().snapshot_reuses;
    other.snapshot().expect("reuse before the scrub");
    assert_eq!(
        other.read_trace().snapshot_reuses,
        reuses.saturating_add(1),
        "before the scrub the warm handle still reuses its snapshot"
    );

    let control = mneme_store::ScrubControl::new();
    let canceller = control.clone();
    let (progress, partial) = scrubber
        .scrub_workspace(&control, &mut |_| canceller.cancel())
        .expect("scrub")
        .into_cancelled()
        .expect("cancelled on the first progress report");
    assert_eq!(progress.blobs_checked, 1);
    let damaged_hex = damaged
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(partial.affected_digests, vec![damaged_hex]);
    assert!(!partial.verify.is_healthy());

    for handle in [&scrubber, &other, &read_only] {
        let before = handle.read_trace().snapshot_reuses;
        let _outcome = handle.snapshot();
        assert_eq!(
            handle.read_trace().snapshot_reuses,
            before,
            "no handle reuses a snapshot verified before the damage was found"
        );
    }
}

#[test]
fn a_copy_that_shares_the_genesis_never_reuses_the_original_verified_revision() {
    let temp = tempfile::tempdir().expect("temp");
    let original = temp.path().join("original");
    let copy = temp.path().join("copy");
    committed_root(&original);
    // A closed workspace's files are its whole state, so a file-by-file copy
    // is a second workspace with the same genesis.
    let mut pending = vec![(original.clone(), copy.clone())];
    while let Some((from, to)) = pending.pop() {
        std::fs::create_dir_all(&to).expect("create a copied directory");
        for entry in std::fs::read_dir(&from).expect("list a directory") {
            let entry = entry.expect("entry");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("file type").is_dir() {
                pending.push((entry.path(), target));
            } else {
                std::fs::copy(entry.path(), target).expect("copy a file");
            }
        }
    }
    let cache = mneme_store::SharedRecordCache::new();
    let first = open_shared(&original, 1_500, &cache);
    let built = first.snapshot().expect("original read");
    let second = open_shared(&copy, 1_600, &cache);
    assert_eq!(second.snapshot().expect("copy read"), built);
    let trace = second.read_trace();
    assert_eq!(trace.snapshot_reuses, 0, "the copy reuses nothing");
    assert_eq!(trace.membership_builds, 1, "the copy verifies its own rows");
}

#[test]
fn recovery_refuses_a_corrupted_head_manifest_before_publishing() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = mneme_store::Workspace::create(temp.path(), config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    let seeded = workspace
        .commit(fixture_command(genesis, "seed"))
        .expect("seed records");
    workspace
        .commit(publication_command(
            seeded.revision,
            &scope(),
            "publish",
            "notes.adoc",
            PUBLISHED_NOTE,
        ))
        .expect("publish");
    drop(workspace);
    let working = temp
        .path()
        .join(mneme_store::payload::WORKING_DIRECTORY)
        .join("notes.adoc");
    if working.exists() {
        std::fs::remove_file(&working).expect("remove the published file");
    }
    let ledger = open_ledger(temp.path());
    let pending = ledger
        .execute("UPDATE publication_intents SET state = 'pending'", [])
        .expect("reopen the intent");
    assert_eq!(pending, 1);
    let removed = ledger
        .execute(
            "DELETE FROM record_membership WHERE rowid =
                 (SELECT MIN(rowid) FROM record_membership WHERE last_sequence IS NULL)",
            [],
        )
        .expect("drop one head membership row");
    assert_eq!(removed, 1);

    let error = open(temp.path(), 2_000)
        .recover()
        .expect_err("a head whose manifest no longer reconstructs");
    assert!(
        matches!(&error, mneme_store::Failure::Integrity { .. }),
        "expected an integrity failure, got {error:?}"
    );
    let state: String = ledger
        .query_row("SELECT state FROM publication_intents", [], |row| {
            row.get(0)
        })
        .expect("intent state");
    assert_eq!(state, "pending", "no publication resumed");
    assert!(!working.exists(), "nothing was published");
}

// Read-only handles whose ledger connection was opened as immutable.

/// The ledger write-ahead files present at `root`.
fn ledger_sidecars(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    ["-wal", "-shm"]
        .iter()
        .map(|suffix| root.join(format!("{}{suffix}", mneme_store::LEDGER_FILE)))
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect()
}

/// A read-only handle opened while no writer holds the ledger, so its
/// connection treats the ledger as immutable, warmed by one snapshot.
fn immutable_read_only(root: &std::path::Path) -> (mneme_store::Workspace, mneme_store::Snapshot) {
    assert!(
        ledger_sidecars(root).is_empty(),
        "the closed writer left no write-ahead files"
    );
    let read_only = mneme_store::Workspace::open_read_only(root, config(1_500)).expect("read-only");
    let warm = read_only.snapshot().expect("warm");
    assert!(
        ledger_sidecars(root).is_empty(),
        "the ledger was opened as immutable, creating no write-ahead files"
    );
    (read_only, warm)
}

#[test]
fn an_immutable_read_only_handle_observes_a_later_forget() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let assertion = mneme_core::fixtures::assertion_id();
    let (read_only, warm) = immutable_read_only(temp.path());
    assert!(
        warm.records
            .iter()
            .any(|record| record.record_id == assertion)
    );
    assert_eq!(read_only.eligibility_generation().expect("generation"), 1);
    let pinned = read_only.current_snapshot_handle().expect("pin");

    let mut writer = open(temp.path(), 2_000);
    writer
        .commit(audit_barrier_command(
            warm.revision,
            "forget-immutable",
            forget_identity_barrier(assertion, "assertion", 2),
        ))
        .expect("forget the assertion");
    drop(writer);

    assert_eq!(read_only.eligibility_generation().expect("generation"), 2);
    let after = read_only.snapshot().expect("snapshot after the forget");
    assert_eq!(after.sequence, 2);
    assert!(
        after
            .records
            .iter()
            .all(|record| record.record_id != assertion)
    );
    assert!(matches!(
        read_only.record_revisions(assertion),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));
    assert!(
        !matches!(read_only.current_record(assertion), Ok(Some(_))),
        "the forgotten record is not served"
    );
    assert!(matches!(
        pinned.get(assertion),
        Err(mneme_store::Failure::BarrierAdvanced { .. })
    ));
    // An empty answer is refused the same way as a served one.
    let absent = mneme_core::RecordId::from_bytes([0xee; 16]);
    assert!(matches!(
        pinned.get(absent),
        Err(mneme_store::Failure::BarrierAdvanced { .. })
    ));
    assert!(matches!(
        pinned.revisions_of(absent),
        Err(mneme_store::Failure::BarrierAdvanced { .. })
    ));
    assert!(matches!(
        read_only.recheck_generation(1),
        Err(mneme_store::Failure::BarrierAdvanced {
            pinned: 1,
            current: 2
        })
    ));
    assert!(read_only.read_trace().ledger_reopens >= 1);
}

#[test]
fn an_immutable_read_only_handle_observes_a_later_commit_and_scrub() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let (read_only, _warm) = immutable_read_only(temp.path());
    let epoch = read_only
        .custody_guard(1, None)
        .expect("guard")
        .custody()
        .invalidation_epoch;

    let mut writer = open(temp.path(), 2_000);
    let added = mneme_core::RecordId::from_bytes([0x91; 16]);
    commit_scoped_entity(&mut writer, &scope(), added, 0x92).expect("commit");
    assert_eq!(read_only.current_sequence().expect("sequence"), 2);
    let after = read_only.snapshot().expect("snapshot after the commit");
    assert_eq!(after.sequence, 2);
    assert!(after.records.iter().any(|record| record.record_id == added));

    // Damage only a recorded blob length, so the scrub reports damage while no
    // file a warm reuse checks moves.
    let ledger = open_ledger(temp.path());
    ledger
        .execute(
            "UPDATE blobs SET byte_length = byte_length + 1
             WHERE digest = (SELECT digest FROM blobs ORDER BY digest LIMIT 1)",
            [],
        )
        .expect("damage the recorded length");
    drop(ledger);
    assert!(!scrub(&mut writer).verify.is_healthy());

    let reuses = read_only.read_trace().snapshot_reuses;
    let _outcome = read_only.snapshot();
    assert_eq!(
        read_only.read_trace().snapshot_reuses,
        reuses,
        "no snapshot verified before the scrub's finding is reused"
    );
    assert!(
        read_only
            .custody_guard(1, None)
            .expect("guard")
            .custody()
            .invalidation_epoch
            > epoch,
        "the durable invalidation epoch the scrub advanced is read"
    );
}

#[cfg(unix)]
#[test]
fn an_unchanged_read_only_vault_never_reopens_its_ledger() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path().join("vault");
    committed_root(&root);
    let ledger = root.join(mneme_store::LEDGER_FILE);
    let mode = |path: &std::path::Path, bits: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("chmod");
    };
    mode(&ledger, 0o444);
    mode(&root, 0o555);

    let read_only = mneme_store::Workspace::open_read_only(&root, config(1_500));
    let reads = read_only.as_ref().map(|workspace| {
        for _ in 0..3 {
            workspace.snapshot().expect("snapshot");
            workspace.eligibility_generation().expect("generation");
            workspace.recheck_generation(1).expect("recheck");
            drop(workspace.custody_guard(1, None).expect("guard"));
            workspace
                .current_snapshot_handle()
                .expect("pin")
                .get(mneme_core::fixtures::assertion_id())
                .expect("on-demand read")
                .expect("assertion");
        }
        workspace.read_trace()
    });

    mode(&root, 0o755);
    mode(&ledger, 0o644);
    let trace = reads.expect("a read-only handle opens the vault");
    assert_eq!(
        trace.ledger_reopens, 0,
        "an unchanged ledger is never reopened"
    );
}

#[test]
fn an_encrypted_scope_read_from_a_writable_vault_creates_no_key_tree_sidecars() {
    let temp = tempfile::tempdir().expect("temp");
    let scope = confidential_scope();
    let record = mneme_core::RecordId::from_bytes([0xa1; 16]);
    let _revision = sealed_root(temp.path(), &scope, record);
    let keytree = temp.path().join(mneme_store::keytree::KEYTREE_DIRECTORY);
    let sidecars = || {
        std::fs::read_dir(&keytree)
            .expect("list the key trees")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| !name.to_string_lossy().ends_with(".db"))
            .collect::<Vec<_>>()
    };
    assert!(sidecars().is_empty(), "the closed writer left no sidecars");

    let snapshot = mneme_store::Workspace::open_read_only(temp.path(), config(2_000))
        .and_then(|workspace| workspace.snapshot())
        .expect("a read-only handle decrypts the scope");
    assert!(
        snapshot
            .records
            .iter()
            .any(|envelope| envelope.record_id == record)
    );
    assert!(sidecars().is_empty(), "the read created {:?}", sidecars());
}

#[test]
fn a_delta_key_puncture_waits_for_a_reader_custody_guard() {
    let temp = tempfile::tempdir().expect("temp");
    let scope = confidential_scope();
    let record = mneme_core::RecordId::from_bytes([0xb1; 16]);
    let _revision = sealed_root(temp.path(), &scope, record);
    let key_file = mneme_store::keytree::db_path(temp.path(), &scope);
    let key_bytes = std::fs::read(&key_file).expect("key tree");
    let reader = open(temp.path(), 1_500);
    let generation = reader.eligibility_generation().expect("generation");
    let guard = reader
        .custody_guard(generation, Some(&scope))
        .expect("shared fence");

    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let owned = temp.path().to_path_buf();
    let delta_scope = scope.clone();
    let writer = std::thread::spawn(move || {
        let outcome = (|| {
            let mut workspace = mneme_store::Workspace::open(&owned, config(2_000))?;
            let delta = mneme_store::portability::PortableDelta {
                scope: delta_scope.clone(),
                remote_revision: workspace.current_revision()?,
                remote_sequence: workspace.current_sequence()?,
                revisions: Vec::new(),
                blobs: Vec::new(),
                retention: Some(mneme_store::portability::PortableRetentionState {
                    generation,
                    suppressions: Vec::new(),
                    prunings: Vec::new(),
                    key_punctures: vec![mneme_store::KeyPunctureBarrier {
                        scope: delta_scope,
                        key_slot: 0xffff_fffe,
                        generation,
                        digest: None,
                        signer_key_id: None,
                        signature_hex: None,
                    }],
                }),
            };
            mneme_store::portability::ingest_delta(&delta, &mut workspace).map(drop)
        })();
        sender.send(()).expect("report completion");
        outcome
    });
    assert!(
        receiver
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_err(),
        "the delta's puncture waits for the reader's shared fence"
    );
    // Nothing the guard vouches for changed while it was held.
    let observer = open(temp.path(), 1_700);
    assert_eq!(
        observer.eligibility_generation().expect("generation"),
        generation
    );
    assert!(
        observer
            .key_puncture_barriers(&scope)
            .expect("barriers")
            .is_empty()
    );
    assert_eq!(
        std::fs::read(&key_file).expect("key tree"),
        key_bytes,
        "no key was erased under the guard"
    );

    drop(guard);
    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the delta proceeds once the fence is released");
    writer
        .join()
        .expect("writer thread")
        .expect("ingest the delta");
    assert_eq!(
        observer
            .key_puncture_barriers(&scope)
            .expect("barriers")
            .len(),
        1
    );
    assert!(matches!(
        reader.custody_guard(generation, Some(&scope)),
        Err(mneme_store::Failure::CryptographicallyErased {
            key_slot: 0xffff_fffe,
            ..
        })
    ));
}

#[cfg(unix)]
#[test]
fn a_symlinked_ledger_is_refused_on_read_only_open() {
    let temp = tempfile::tempdir().expect("temp");
    let vault = temp.path().join("vault");
    let store = temp.path().join("store");
    std::fs::create_dir(&vault).expect("vault");
    std::fs::create_dir(&store).expect("store");
    committed_root(&vault);
    let ledger = vault.join(mneme_store::LEDGER_FILE);
    std::fs::rename(&ledger, store.join("real.sqlite")).expect("move the ledger out");
    std::os::unix::fs::symlink("../store/real.sqlite", &ledger).expect("link the ledger");

    let opened = mneme_store::Workspace::open_read_only(&vault, config(1_300));

    assert!(
        matches!(opened, Err(mneme_store::Failure::UnsupportedLayout(_))),
        "a symlinked ledger must be refused: {:?}",
        opened.err()
    );
}

#[test]
fn replacing_ledger_with_a_directory_after_open_returns_error_not_panic() {
    let temp = tempfile::tempdir().expect("temp");
    committed_root(temp.path());
    let read_only =
        mneme_store::Workspace::open_read_only(temp.path(), config(1_300)).expect("read-only");
    read_only
        .eligibility_generation()
        .expect("generation before the swap");
    let ledger = temp.path().join(mneme_store::LEDGER_FILE);
    std::fs::rename(&ledger, temp.path().join("moved.sqlite")).expect("move the ledger");
    std::fs::create_dir(&ledger).expect("a directory in its place");

    let generation = read_only.eligibility_generation();

    assert!(
        matches!(generation, Err(mneme_store::Failure::UnsupportedLayout(_))),
        "a directory ledger must be refused: {generation:?}"
    );
}

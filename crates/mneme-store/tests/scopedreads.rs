//! Scope-limited snapshot reads (current and historical): foreign-scope
//! payload corruption never blocks scoped reads, while global retention
//! barriers and own-scope integrity failures remain fail-closed.
#![allow(unknown_lints, no_unwrap)] // test inputs are deterministic fixtures
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

const GENESIS_CLOCK: i64 = 1_000;
const ALPHA_ENTITY_BYTE: u8 = 0x11;
const ALPHA_ENTITY_REV_BYTE: u8 = 0x21;
const ALPHA_SOURCE_BYTE: u8 = 0x12;
const ALPHA_SOURCE_REV_BYTE: u8 = 0x22;
const ALPHA_EXTRA_BYTE: u8 = 0x13;
const ALPHA_EXTRA_REV_BYTE: u8 = 0x23;
const BETA_ENTITY_BYTE: u8 = 0x31;
const BETA_ENTITY_REV_BYTE: u8 = 0x41;
const BETA_SOURCE_BYTE: u8 = 0x32;
const BETA_SOURCE_REV_BYTE: u8 = 0x42;

fn scope_alpha() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "alpha").expect("scope alpha")
}

fn scope_beta() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "beta").expect("scope beta")
}

fn entity_draft(
    record_byte: u8,
    revision_byte: u8,
    scope: &mneme_core::ScopeId,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: mneme_core::RecordId::from_bytes([record_byte; 16]),
        revision_id: mneme_core::RevisionId::from_bytes([revision_byte; 16]),
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("note"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn corrupt_blob_on_disk(root: &std::path::Path, digest: mneme_core::ContentDigest) {
    let path = mneme_store::payload::blob_path(root, digest);
    assert!(path.exists(), "expected blob file at {}", path.display());
    std::fs::write(&path, b"corrupted-payload-bytes").expect("overwrite blob");
}

fn record_envelope_digest(
    root: &std::path::Path,
    record_id: mneme_core::RecordId,
) -> mneme_core::ContentDigest {
    let conn = rusqlite::Connection::open(root.join(mneme_store::LEDGER_FILE)).expect("open db");
    let (blob, alg): (Vec<u8>, String) = conn
        .query_row(
            "SELECT r.envelope_digest, b.algorithm
             FROM records r
             JOIN blobs b ON b.digest = r.full_digest
             WHERE r.record_id = ?1",
            rusqlite::params![record_id.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("query envelope digest");
    let algorithm = mneme_core::HashAlgorithm::parse(&alg).expect("hash algorithm");
    let bytes: [u8; 32] = blob.try_into().expect("32-byte digest");
    mneme_core::ContentDigest::from_parts(
        algorithm,
        mneme_core::EncodingProfile::CanonicalBinaryV1,
        mneme_core::ValueBoundary::FullRecord,
        bytes,
    )
    .expect("envelope content digest")
}

#[test]
fn scoped_snapshot_current_and_past_ignore_corrupt_foreign_scope_and_fail_closed_on_own_scope() {
    let temp = tempfile::tempdir().expect("temp dir");
    let mut workspace = mneme_store::Workspace::create(temp.path(), common::config(GENESIS_CLOCK))
        .expect("create workspace");

    let alpha = scope_alpha();
    let beta = scope_beta();
    let alpha_source_bytes = b"alpha retained source bytes";
    let beta_source_bytes = b"beta retained source bytes";
    let alpha_source_id = mneme_core::RecordId::from_bytes([ALPHA_SOURCE_BYTE; 16]);
    let alpha_source_rev = mneme_core::RevisionId::from_bytes([ALPHA_SOURCE_REV_BYTE; 16]);
    let alpha_entity_id = mneme_core::RecordId::from_bytes([ALPHA_ENTITY_BYTE; 16]);
    let alpha_extra_id = mneme_core::RecordId::from_bytes([ALPHA_EXTRA_BYTE; 16]);
    let beta_entity_id = mneme_core::RecordId::from_bytes([BETA_ENTITY_BYTE; 16]);
    let beta_source_id = mneme_core::RecordId::from_bytes([BETA_SOURCE_BYTE; 16]);

    // Rev 1: only scope alpha records (exercises historical single-scope revision).
    let base = workspace.current_revision().expect("genesis rev");
    let rev1 = workspace
        .commit(common::record_command(
            base,
            &alpha,
            "alpha-rev1",
            vec![
                entity_draft(ALPHA_ENTITY_BYTE, ALPHA_ENTITY_REV_BYTE, &alpha, "alpha-1"),
                common::retained_source_record(
                    alpha_source_id,
                    alpha_source_rev,
                    &alpha,
                    alpha_source_bytes,
                    Some("alpha.adoc"),
                ),
            ],
            vec![common::source_blob(alpha_source_bytes)],
            Vec::new(),
        ))
        .expect("commit rev1")
        .revision;

    // Rev 2: add records in foreign scope beta.
    let rev2 = workspace
        .commit(common::record_command(
            rev1,
            &beta,
            "beta-rev2",
            vec![
                entity_draft(BETA_ENTITY_BYTE, BETA_ENTITY_REV_BYTE, &beta, "beta-1"),
                common::retained_source_record(
                    beta_source_id,
                    mneme_core::RevisionId::from_bytes([BETA_SOURCE_REV_BYTE; 16]),
                    &beta,
                    beta_source_bytes,
                    Some("beta.adoc"),
                ),
            ],
            vec![common::source_blob(beta_source_bytes)],
            Vec::new(),
        ))
        .expect("commit rev2")
        .revision;

    // Rev 3: add another entity in scope alpha.
    let rev3 = workspace
        .commit(common::record_command(
            rev2,
            &alpha,
            "alpha-rev3",
            vec![entity_draft(
                ALPHA_EXTRA_BYTE,
                ALPHA_EXTRA_REV_BYTE,
                &alpha,
                "alpha-2",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit rev3")
        .revision;

    // Corrupt BOTH beta's retained source blob and beta's record envelope blob on disk.
    corrupt_blob_on_disk(
        temp.path(),
        mneme_core::ContentDigest::of_source_bytes(beta_source_bytes),
    );
    corrupt_blob_on_disk(
        temp.path(),
        record_envelope_digest(temp.path(), beta_entity_id),
    );

    // Reopen fresh handle so no verified-fact cache hides the corruption.
    let mut fresh = common::open(temp.path(), GENESIS_CLOCK);
    let generation = fresh.eligibility_generation().expect("generation");

    // Full snapshot fails because of corrupt foreign scope beta.
    assert!(fresh.snapshot().is_err());
    assert!(fresh.snapshot_at(rev3, Some(generation)).is_err());

    // Scoped current snapshot for alpha succeeds and excludes beta completely.
    let current_alpha = fresh
        .snapshot_for_scope(&alpha)
        .expect("current scoped snapshot for alpha succeeds");
    assert_eq!(current_alpha.revision, rev3);
    assert_eq!(current_alpha.eligibility_generation, generation);
    let current_ids: std::collections::BTreeSet<_> = current_alpha
        .records
        .iter()
        .map(|record| record.record_id)
        .collect();
    assert!(current_ids.contains(&alpha_entity_id));
    assert!(current_ids.contains(&alpha_source_id));
    assert!(current_ids.contains(&alpha_extra_id));
    assert!(!current_ids.contains(&beta_entity_id));
    assert!(!current_ids.contains(&beta_source_id));
    assert!(current_alpha.index.get(&alpha_entity_id).is_some());
    assert!(current_alpha.index.get(&beta_entity_id).is_none());

    // Scoped historical snapshot for rev1 succeeds even though rev1 contained
    // only alpha and head rev3 contains corrupt beta.
    let past_alpha = fresh
        .snapshot_at_for_scope(rev1, &alpha, Some(generation))
        .expect("past scoped snapshot for alpha succeeds");
    assert_eq!(past_alpha.revision, rev1);
    let past_ids: std::collections::BTreeSet<_> = past_alpha
        .records
        .iter()
        .map(|record| record.record_id)
        .collect();
    assert!(past_ids.contains(&alpha_entity_id));
    assert!(past_ids.contains(&alpha_source_id));
    assert!(!past_ids.contains(&alpha_extra_id));
    assert!(!past_ids.contains(&beta_entity_id));

    // Wrong pinned generation fails closed with BarrierAdvanced.
    let stale = fresh.snapshot_at_for_scope(rev1, &alpha, Some(generation.saturating_add(1)));
    assert!(matches!(
        stale,
        Err(mneme_store::Failure::BarrierAdvanced { .. })
    ));

    // Global retention/erasure barriers are still enforced on both current and past scoped snapshots.
    let forget_rev = fresh
        .commit(mneme_store::CommitCommand {
            base: rev3,
            actor: "retention-test".to_owned(),
            scope: alpha.clone(),
            idempotency_key: "forget-alpha-extra".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: Some(mneme_store::RetentionCommit {
                operation_id: "forget-op-1".to_owned(),
                operation_kind: "forget".to_owned(),
                policy_version: "1".to_owned(),
                selectors: Vec::new(),
                suppressions: vec![mneme_store::RetentionSuppression {
                    operation_id: "forget-op-1".to_owned(),
                    target: alpha_extra_id,
                    revision: None,
                    target_kind: "entity".to_owned(),
                    mode: mneme_store::SuppressionMode::Forgotten,
                    content_digest: None,
                    generation: generation.saturating_add(1),
                }],
                locations: Vec::new(),
                retained_metadata: Vec::new(),
            }),
        })
        .expect("commit forget barrier")
        .revision;
    let after_forget = fresh
        .snapshot_for_scope(&alpha)
        .expect("scoped snapshot after forget");
    assert_eq!(after_forget.revision, forget_rev);
    assert!(
        !after_forget
            .records
            .iter()
            .any(|record| record.record_id == alpha_extra_id)
    );
    assert!(after_forget.index.get(&alpha_extra_id).is_none());

    // Corrupting alpha's own retained source blob MUST fail closed on scoped reads!
    corrupt_blob_on_disk(
        temp.path(),
        mneme_core::ContentDigest::of_source_bytes(alpha_source_bytes),
    );
    let fresh_corrupt = common::open(temp.path(), GENESIS_CLOCK);
    assert!(fresh_corrupt.snapshot_for_scope(&alpha).is_err());
    assert!(
        fresh_corrupt
            .snapshot_at_for_scope(rev1, &alpha, None)
            .is_err()
    );
}

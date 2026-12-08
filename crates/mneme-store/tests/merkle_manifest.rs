//! v2 manifests: history-independent map roots, tamper detection, commits and
//! diffs that touch only the changed map paths, and migration of a workspace
//! committed under the flat v1 manifest.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::unwrap_used, clippy::expect_used)] // test/fixture code fails by panic, not a production path

mod common;
mod legacy;

/// Vault size of the scaling checks.
const VAULT_RECORDS: u16 = 2_048;

/// The most map nodes one single-record commit or diff may write or read on a
/// vault of `VAULT_RECORDS` records: a small multiple of the tree depth.
const LOG_BOUND: i64 = 32;

fn record_id(index: u16) -> mneme_core::RecordId {
    let [high, low] = index.to_be_bytes();
    mneme_core::RecordId::from_bytes([
        high, low, 0xa1, 0xa2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ])
}

fn revision_id(index: u16, generation: u8) -> mneme_core::RevisionId {
    let [high, low] = index.to_be_bytes();
    mneme_core::RevisionId::from_bytes([
        high, low, generation, 0xb2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ])
}

/// One entity revision; `generation` 0 is the first revision.
fn entity(index: u16, generation: u8) -> mneme_store::RecordDraft {
    let mut envelope = mneme_core::fixtures::entity();
    envelope.record_id = record_id(index);
    envelope.revision_id = revision_id(index, generation);
    envelope.predecessor = generation
        .checked_sub(1)
        .map(|previous| revision_id(index, previous));
    envelope.payload.insert(
        mneme_core::Symbol::from("label"),
        mneme_core::Value::string(format!("entity {index} v{generation}")),
    );
    common::draft(&envelope)
}

fn commit(
    workspace: &mut mneme_store::Workspace,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
) -> mneme_store::CommitOutcome {
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(common::record_command(
            base,
            &common::scope(),
            key,
            records,
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit")
}

fn head_roots(workspace: &mneme_store::Workspace) -> mneme_store::ManifestMapRoots {
    let head = workspace.current_revision().expect("head");
    workspace
        .manifest_map_roots(head)
        .expect("roots")
        .expect("a new commit writes a v2 manifest")
}

fn ledger(root: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(root.join(mneme_store::LEDGER_FILE)).expect("ledger")
}

fn node_rows(root: &std::path::Path) -> i64 {
    ledger(root)
        .query_row("SELECT COUNT(*) FROM merkle_map_nodes", [], |row| {
            row.get(0)
        })
        .expect("node count")
}

fn has_manifest_damage(root: &std::path::Path) -> bool {
    let report =
        mneme_store::verify_workspace(root, mneme_store::VerifyMode::Full).expect("verify runs");
    report
        .issues
        .iter()
        .any(|issue| issue.kind == mneme_store::IssueKind::ManifestMismatch)
}

/// Deterministic permutations: ascending, descending and xorshift shuffles.
fn orders(count: usize) -> Vec<Vec<usize>> {
    let ascending: Vec<usize> = (0..count).collect();
    let shuffles = (1..5_u64).map(|seed| {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut order = ascending.clone();
        for index in (1..order.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bound = u64::try_from(index.saturating_add(1)).expect("index");
            let pick = state.checked_rem(bound).expect("a positive bound");
            order.swap(index, usize::try_from(pick).expect("swap"));
        }
        order
    });
    [ascending.clone(), ascending.iter().rev().copied().collect()]
        .into_iter()
        .chain(shuffles)
        .collect()
}

#[test]
fn the_same_record_set_has_the_same_map_roots_in_every_commit_order() {
    let mut records =
        common::fixture_command(mneme_core::WorkspaceRevisionId::from_bytes([0; 16]), "x").records;
    records.extend((0..48).map(|index| entity(index, 0)));
    let roots: Vec<mneme_store::ManifestMapRoots> = orders(records.len())
        .iter()
        .map(|order| {
            let temp = tempfile::tempdir().expect("temp");
            let mut workspace =
                mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
            let mut command =
                common::fixture_command(workspace.current_revision().expect("genesis"), "ordered");
            command.records = order.iter().map(|index| records[*index].clone()).collect();
            workspace.commit(command).expect("commit");
            head_roots(&workspace)
        })
        .collect();
    assert!(roots.len() >= 6);
    assert!(
        roots.windows(2).all(|pair| pair[0] == pair[1]),
        "every commit order reaches one record map root and one blob map root: {roots:?}"
    );
}

/// A vault with two committed revisions over 40 entities and the fixture batch.
fn small_vault(root: &std::path::Path) -> mneme_store::Workspace {
    let mut workspace =
        mneme_store::Workspace::create(root, common::config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(common::fixture_command(genesis, "fixture"))
        .expect("fixture");
    commit(
        &mut workspace,
        "first",
        (0..40).map(|index| entity(index, 0)).collect(),
    );
    commit(&mut workspace, "second", vec![entity(3, 1), entity(40, 0)]);
    workspace
}

#[test]
fn corrupting_any_map_node_fails_verification_and_the_reads_that_reach_it() {
    let temp = tempfile::tempdir().expect("temp");
    let workspace = small_vault(temp.path());
    let revisions: Vec<mneme_core::WorkspaceRevisionId> = workspace
        .revision_sequences()
        .expect("revisions")
        .into_keys()
        .collect();
    drop(workspace);
    assert!(
        !has_manifest_damage(temp.path()),
        "the untouched vault verifies"
    );
    let nodes: Vec<(Vec<u8>, Vec<u8>)> = ledger(temp.path())
        .prepare("SELECT digest, body FROM merkle_map_nodes")
        .expect("nodes")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert!(nodes.len() > 4, "the vault's maps span several nodes");
    for (digest, body) in &nodes {
        let mut corrupted = body.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x40;
        let connection = ledger(temp.path());
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![corrupted, digest],
            )
            .expect("corrupt");
        assert!(
            has_manifest_damage(temp.path()),
            "verify_workspace finds the corrupted node"
        );
        let workspace = common::open(temp.path(), 2_000);
        let failed_reads = revisions
            .iter()
            .filter(|revision| workspace.snapshot_at(**revision, None).is_err())
            .count();
        assert!(failed_reads > 0, "a read that reaches the node fails");
        drop(workspace);
        connection
            .execute(
                "UPDATE merkle_map_nodes SET body = ?1 WHERE digest = ?2",
                rusqlite::params![body, digest],
            )
            .expect("restore");
    }
    assert!(
        !has_manifest_damage(temp.path()),
        "the restored vault verifies"
    );
}

#[test]
fn a_missing_map_node_fails_verification_and_scrub() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = small_vault(temp.path());
    let roots = head_roots(&workspace);
    ledger(temp.path())
        .execute(
            "DELETE FROM merkle_map_nodes WHERE digest = ?1",
            rusqlite::params![roots.blob_map_root.as_slice()],
        )
        .expect("delete");
    assert!(has_manifest_damage(temp.path()));
    let report = workspace
        .scrub_workspace(&mneme_store::ScrubControl::new(), &mut |_| {})
        .expect("scrub")
        .into_report()
        .expect("finished");
    assert!(
        report
            .verify
            .issues
            .iter()
            .any(|issue| issue.kind == mneme_store::IssueKind::ManifestMismatch),
        "scrub reports the missing node"
    );
}

#[test]
fn altered_membership_rows_fail_the_map_check() {
    for tamper in [
        "UPDATE record_membership SET last_sequence = 0
         WHERE rowid = (SELECT MIN(rowid) FROM record_membership WHERE last_sequence IS NULL)",
        "DELETE FROM record_membership
         WHERE rowid = (SELECT MAX(rowid) FROM record_membership WHERE last_sequence IS NULL)",
        "INSERT INTO record_membership (record_id, revision_id, first_sequence, last_sequence)
         SELECT record_id, revision_id, 1, NULL FROM records
         WHERE NOT EXISTS (SELECT 1 FROM record_membership m
             WHERE m.record_id = records.record_id AND m.revision_id = records.revision_id
               AND m.last_sequence IS NULL)
         LIMIT 1",
    ] {
        let temp = tempfile::tempdir().expect("temp");
        drop(small_vault(temp.path()));
        assert_eq!(ledger(temp.path()).execute(tamper, []).expect("tamper"), 1);
        assert!(has_manifest_damage(temp.path()), "verify finds: {tamper}");
        let workspace = common::open(temp.path(), 2_000);
        assert!(
            workspace.snapshot().is_err(),
            "the head read fails: {tamper}"
        );
    }
}

#[test]
fn a_corrupted_head_root_fails_recovery_before_publication() {
    for tamper in [
        "UPDATE merkle_map_nodes SET body = X'00' WHERE digest =
             (SELECT record_map_root FROM revisions ORDER BY sequence DESC LIMIT 1)",
        "UPDATE revisions SET record_map_root = zeroblob(32)
         WHERE sequence = (SELECT MAX(sequence) FROM revisions)",
    ] {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace = mneme_store::Workspace::create(
            temp.path(),
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(
                    mneme_core::Timestamp::from_nanos(1_000),
                )),
                faults: Box::new(mneme_store::FaultAt(mneme_store::FaultPoint::AfterCommit)),
            },
        )
        .expect("create");
        let mut pending = common::publication_command(
            workspace.current_revision().expect("genesis"),
            &common::scope(),
            "pending",
            "notes/pending.adoc",
            b"pending publication",
        );
        pending.records = vec![entity(1, 0)];
        workspace.commit(pending).expect_err("crash after commit");
        drop(workspace);
        assert_eq!(ledger(temp.path()).execute(tamper, []).expect("tamper"), 1);
        let mut workspace = common::open(temp.path(), 2_000);
        let error = workspace.recover().expect_err("recovery refuses the head");
        assert!(
            matches!(error, mneme_store::Failure::Integrity { .. }),
            "{tamper}: {error}"
        );
        assert!(
            mneme_store::payload::read_working_file(temp.path(), "notes/pending.adoc")
                .expect("working file")
                .is_none(),
            "nothing was published: {tamper}"
        );
    }
}

#[test]
fn a_single_record_commit_and_diff_on_a_large_vault_touch_only_its_paths() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    commit(
        &mut workspace,
        "vault",
        (0..VAULT_RECORDS).map(|index| entity(index, 0)).collect(),
    );
    let before = workspace.current_revision().expect("before");
    let nodes_before = node_rows(temp.path());
    let trace_before = workspace.read_trace();
    commit(&mut workspace, "one", vec![entity(777, 1)]);
    let after = workspace.current_revision().expect("after");
    let trace_commit = workspace.read_trace();
    let written = node_rows(temp.path()) - nodes_before;
    assert!(
        (1..=LOG_BOUND).contains(&written),
        "a one-record commit wrote {written} map nodes"
    );
    assert_eq!(
        trace_commit.snapshot_builds, trace_before.snapshot_builds,
        "the commit builds no snapshot of the vault"
    );
    assert_eq!(trace_commit.snapshot_reuses, trace_before.snapshot_reuses);
    let loaded = trace_commit.records_loaded - trace_before.records_loaded;
    assert!(loaded <= 2, "the commit loaded {loaded} records");
    let read = trace_commit.map_nodes_loaded - trace_before.map_nodes_loaded;
    assert!(
        u64::try_from(LOG_BOUND).is_ok_and(|bound| read <= bound),
        "the commit read {read} map nodes"
    );

    let delta = workspace
        .revision_delta(before, after, None)
        .expect("delta");
    let trace_delta = workspace.read_trace();
    let diffed = trace_delta.map_nodes_loaded - trace_commit.map_nodes_loaded;
    assert!(
        u64::try_from(LOG_BOUND).is_ok_and(|bound| diffed <= bound),
        "the diff read {diffed} map nodes"
    );
    assert_eq!(delta.removed.len(), 1);
    assert_eq!(delta.removed[0].revision_id, revision_id(777, 0));
    assert_eq!(delta.added.len(), 1);
    assert_eq!(delta.added[0].revision_id, revision_id(777, 1));
    assert_eq!(
        trace_delta.records_loaded - trace_commit.records_loaded,
        1,
        "the diff loads only the added record"
    );
    drop(workspace);
    assert!(!has_manifest_damage(temp.path()));
}

#[test]
fn a_flat_v1_workspace_reads_verifies_and_migrates_on_its_next_commit() {
    let temp = tempfile::tempdir().expect("temp");
    drop(small_vault(temp.path()));
    legacy::downgrade_to_flat_v1(temp.path());

    let mut workspace = common::open(temp.path(), 2_000);
    let legacy: Vec<mneme_core::WorkspaceRevisionId> = workspace
        .revision_sequences()
        .expect("revisions")
        .into_keys()
        .collect();
    for revision in &legacy {
        assert_eq!(
            workspace.manifest_map_roots(*revision).expect("roots"),
            None
        );
        workspace.snapshot_at(*revision, None).expect("legacy read");
    }
    let legacy_head = workspace.current_revision().expect("head");
    workspace.recover().expect("legacy recovery");
    drop(workspace);
    let report =
        mneme_store::verify_workspace(temp.path(), mneme_store::VerifyMode::Full).expect("verify");
    assert!(report.is_healthy(), "{:?}", report.issues);

    let mut workspace = common::open(temp.path(), 3_000);
    commit(&mut workspace, "migrate", vec![entity(5, 1)]);
    let migrated = head_roots(&workspace);
    let nodes_after_migration = node_rows(temp.path());
    let trace = workspace.read_trace();
    commit(&mut workspace, "incremental", vec![entity(6, 1)]);
    let written = node_rows(temp.path()) - nodes_after_migration;
    assert!((1..=LOG_BOUND).contains(&written), "wrote {written} nodes");
    assert_eq!(
        workspace.read_trace().snapshot_builds,
        trace.snapshot_builds
    );
    assert_ne!(head_roots(&workspace), migrated);
    for revision in &legacy {
        workspace
            .snapshot_at(*revision, None)
            .expect("legacy read after migration");
    }
    let delta = workspace
        .revision_delta(
            legacy_head,
            workspace.current_revision().expect("head"),
            None,
        )
        .expect("delta across the migration");
    assert_eq!(delta.added.len(), 2);
    workspace.recover().expect("recovery after migration");
    drop(workspace);
    let report =
        mneme_store::verify_workspace(temp.path(), mneme_store::VerifyMode::Full).expect("verify");
    assert!(report.is_healthy(), "{:?}", report.issues);
    assert!(report.revisions_verified >= 5);
}

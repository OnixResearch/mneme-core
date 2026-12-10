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

/// Drop the marker that makes the maps current, so the next commit takes the
/// full path and builds both maps from its complete record set.
fn force_full_build(root: &std::path::Path) {
    ledger(root)
        .execute("DELETE FROM meta WHERE key = 'manifest_map_head'", [])
        .expect("drop the map marker");
}

/// Commit the fixture, then `batches` in turn, each on the incremental path or,
/// when `is_full`, on the full path; returns the head's roots.
fn roots_after(
    batches: &[Vec<mneme_store::RecordDraft>],
    is_full: bool,
) -> mneme_store::ManifestMapRoots {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    let genesis = workspace.current_revision().expect("genesis");
    workspace
        .commit(common::fixture_command(genesis, "fixture"))
        .expect("fixture");
    for (index, batch) in batches.iter().enumerate() {
        if is_full {
            force_full_build(temp.path());
        }
        let trace = workspace.read_trace();
        commit(&mut workspace, &format!("batch-{index}"), batch.clone());
        assert_eq!(
            workspace.read_trace().snapshot_builds > trace.snapshot_builds,
            is_full,
            "batch {index} took the intended path"
        );
    }
    drop(workspace);
    let report =
        mneme_store::verify_workspace(temp.path(), mneme_store::VerifyMode::Full).expect("verify");
    assert!(report.is_healthy(), "{:?}", report.issues);
    let workspace = common::open(temp.path(), 2_000);
    head_roots(&workspace)
}

#[test]
fn incremental_commits_in_any_order_reach_the_roots_of_a_full_build() {
    let entities: Vec<mneme_store::RecordDraft> = (0..48).map(|index| entity(index, 0)).collect();
    let updates: Vec<mneme_store::RecordDraft> =
        (0..48).step_by(5).map(|index| entity(index, 1)).collect();
    let single = roots_after(&[entities.clone(), updates.clone()], true);
    for order in orders(entities.len()) {
        let ordered: Vec<mneme_store::RecordDraft> =
            order.iter().map(|at| entities[*at].clone()).collect();
        let mut reordered_updates = updates.clone();
        let shift = order[0]
            .checked_rem(updates.len())
            .expect("a nonempty update batch");
        reordered_updates.rotate_left(shift);
        assert_eq!(
            roots_after(&[ordered.clone(), reordered_updates.clone()], false),
            single,
            "one incremental batch in order {order:?}"
        );
        let mut chunks: Vec<Vec<mneme_store::RecordDraft>> =
            ordered.chunks(11).map(<[_]>::to_vec).collect();
        chunks.push(reordered_updates);
        assert_eq!(
            roots_after(&chunks, false),
            roots_after(&chunks, true),
            "chunked commits in order {order:?}"
        );
    }
}

#[test]
fn publishing_an_already_required_source_leaves_the_blob_map_root_unchanged() {
    let roots = |is_published: bool| {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace =
            mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
        let genesis = workspace.current_revision().expect("genesis");
        workspace
            .commit(common::fixture_command(genesis, "fixture"))
            .expect("fixture");
        let mut command = common::publication_command(
            workspace.current_revision().expect("base"),
            &common::scope(),
            "entities",
            "published/project.adoc",
            mneme_core::fixtures::SOURCE_TEXT.as_bytes(),
        );
        command.records = vec![entity(1, 0), entity(2, 0)];
        if !is_published {
            command.publications.clear();
        }
        workspace.commit(command).expect("entities");
        let published = head_roots(&workspace);
        commit(&mut workspace, "after", vec![entity(3, 0)]);
        drop(workspace);
        let report = mneme_store::verify_workspace(temp.path(), mneme_store::VerifyMode::Full)
            .expect("verify");
        assert!(report.is_healthy(), "{:?}", report.issues);
        let workspace = common::open(temp.path(), 2_000);
        (published, head_roots(&workspace))
    };
    assert_eq!(
        roots(true),
        roots(false),
        "the same record and required blob sets have one pair of roots"
    );
}

fn source_index_issues(root: &std::path::Path) -> usize {
    mneme_store::verify_workspace(root, mneme_store::VerifyMode::Full)
        .expect("verify runs")
        .issues
        .iter()
        .filter(|issue| issue.kind == mneme_store::IssueKind::SourceIndexMismatch)
        .count()
}

fn scrub(workspace: &mut mneme_store::Workspace) -> mneme_store::ScrubReport {
    workspace
        .scrub_workspace(&mneme_store::ScrubControl::new(), &mut |_| {})
        .expect("scrub runs")
        .into_report()
        .expect("an uncancelled scrub completes")
}

fn source_index_rows(root: &std::path::Path) -> i64 {
    ledger(root)
        .query_row("SELECT COUNT(*) FROM merkle_source_index", [], |row| {
            row.get(0)
        })
        .expect("source rows")
}

#[test]
fn a_deleted_or_forged_source_fact_fails_verification_and_scrub_drops_the_facts() {
    let forged_digest = mneme_core::ContentDigest::of_source_bytes(b"never committed");
    let scope = common::scope().to_string();
    for tamper in [
        "DELETE FROM merkle_source_index WHERE path = 'project.adoc'".to_owned(),
        format!(
            "INSERT INTO merkle_source_index
                 (record_id, revision_id, scope, path, entity, digest, algorithm)
             VALUES (zeroblob(16), zeroblob(16), '{scope}', NULL, NULL, X'{}', '{}')",
            forged_digest.to_hex(),
            forged_digest.algorithm().symbol()
        ),
    ] {
        let temp = tempfile::tempdir().expect("temp");
        let mut workspace = small_vault(temp.path());
        assert_eq!(source_index_issues(temp.path()), 0, "the vault verifies");
        let rows = source_index_rows(temp.path());
        assert!(rows > 0, "the fixture source binds project.adoc");
        assert_eq!(ledger(temp.path()).execute(&tamper, []).expect("tamper"), 1);
        assert_eq!(
            source_index_issues(temp.path()),
            1,
            "verify finds: {tamper}"
        );

        let report = scrub(&mut workspace);
        assert!(!report.verify.is_healthy(), "scrub finds: {tamper}");
        assert!(
            report
                .verify
                .issues
                .iter()
                .all(|issue| issue.kind == mneme_store::IssueKind::SourceIndexMismatch),
            "{:?}",
            report.verify.issues
        );
        assert!(report.is_source_index_repaired);
        assert!(!report.is_projection_repaired);
        assert_eq!(source_index_rows(temp.path()), 0, "the facts were dropped");
        assert!(
            mneme_store::verify_workspace(temp.path(), mneme_store::VerifyMode::Full)
                .expect("verify")
                .is_healthy(),
            "facts that are no longer current decide nothing"
        );

        let trace = workspace.read_trace();
        commit(&mut workspace, "rebuild", vec![entity(41, 0)]);
        assert!(
            workspace.read_trace().snapshot_builds > trace.snapshot_builds,
            "the next commit rebuilds from its verified base"
        );
        assert_eq!(source_index_rows(temp.path()), rows, "{tamper}");
        assert_eq!(source_index_issues(temp.path()), 0, "{tamper}");
    }
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    let mut pending = vec![(from.to_path_buf(), to.to_path_buf())];
    while let Some((source, target)) = pending.pop() {
        std::fs::create_dir_all(&target).expect("mkdir");
        for entry in std::fs::read_dir(&source).expect("read dir") {
            let entry = entry.expect("entry");
            let path = target.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                pending.push((entry.path(), path));
            } else {
                std::fs::copy(entry.path(), path).expect("copy");
            }
        }
    }
}

/// The source-fact rows naming `record`, `path` or `digest`.
fn facts_naming(
    root: &std::path::Path,
    record: mneme_core::RecordId,
    path: &str,
    digest: mneme_core::ContentDigest,
) -> i64 {
    ledger(root)
        .query_row(
            "SELECT COUNT(*) FROM merkle_source_index
             WHERE record_id = ?1 OR path = ?2 OR digest = ?3",
            rusqlite::params![
                record.as_bytes().as_slice(),
                path,
                digest.as_bytes().as_slice()
            ],
            |row| row.get(0),
        )
        .expect("source rows")
}

#[test]
fn forgetting_a_source_drops_its_path_binding_and_digest_from_the_source_facts() {
    const PATH: &str = "medical/diagnosis.adoc";
    const BYTES: &[u8] = b"= Diagnosis\n\nPrivate.\n";
    let record = mneme_core::RecordId::from_bytes([0x5d; 16]);
    let digest = mneme_core::ContentDigest::of_source_bytes(BYTES);
    let temp = tempfile::tempdir().expect("temp");
    let restored = tempfile::tempdir().expect("restored");
    let mut workspace = small_vault(temp.path());
    commit_source(
        &mut workspace,
        record,
        mneme_core::RevisionId::from_bytes([0x5e; 16]),
        BYTES,
        PATH,
    );
    assert_eq!(facts_naming(temp.path(), record, PATH, digest), 1);
    copy_tree(temp.path(), restored.path());

    let generation = workspace.eligibility_generation().expect("generation");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(common::audit_barrier_command(
            base,
            "forget",
            common::forget_content_barrier(record, BYTES, generation + 1, "forget-diagnosis"),
        ))
        .expect("forget");
    assert_eq!(
        facts_naming(temp.path(), record, PATH, digest),
        0,
        "the forgetting commit drops the facts"
    );
    assert_eq!(source_index_issues(temp.path()), 0);
    let suppression = workspace
        .export_suppression_ledger()
        .expect("export the suppression ledger");
    commit(&mut workspace, "after", vec![entity(41, 0)]);
    assert_eq!(facts_naming(temp.path(), record, PATH, digest), 0);
    drop(workspace);

    let mut copy = mneme_store::Workspace::open_restored(restored.path(), common::config(3_000))
        .expect("open the restored copy");
    assert_eq!(facts_naming(restored.path(), record, PATH, digest), 1);
    copy.apply_restore_suppression_ledger(&suppression)
        .expect("apply the ledger");
    assert_eq!(
        facts_naming(restored.path(), record, PATH, digest),
        0,
        "applying the ledger drops the facts"
    );
    drop(copy);
    assert_eq!(source_index_issues(restored.path()), 0);
}

/// Commit one retained source revision binding `path` to `bytes`.
fn commit_source(
    workspace: &mut mneme_store::Workspace,
    record: mneme_core::RecordId,
    revision: mneme_core::RevisionId,
    bytes: &[u8],
    path: &str,
) {
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(common::record_command(
            base,
            &common::scope(),
            path,
            vec![common::retained_source_record(
                record,
                revision,
                &common::scope(),
                bytes,
                Some(path),
            )],
            vec![common::source_blob(bytes)],
            Vec::new(),
        ))
        .expect("commit the source");
}

/// The source-fact rows of one exact source revision.
fn revision_facts(
    root: &std::path::Path,
    record: mneme_core::RecordId,
    revision: mneme_core::RevisionId,
) -> i64 {
    ledger(root)
        .query_row(
            "SELECT COUNT(*) FROM merkle_source_index
             WHERE record_id = ?1 AND revision_id = ?2",
            rusqlite::params![record.as_bytes().as_slice(), revision.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .expect("source rows")
}

/// Both verification modes report the workspace healthy.
fn assert_healthy_in_both_modes(root: &std::path::Path) {
    for mode in [
        mneme_store::VerifyMode::Full,
        mneme_store::VerifyMode::Quick,
    ] {
        let report = mneme_store::verify_workspace(root, mode).expect("verify runs");
        assert!(report.is_healthy(), "{mode:?}: {:?}", report.issues);
    }
}

#[test]
fn a_peer_delivered_forget_drops_the_source_facts_without_a_following_commit() {
    const PATH: &str = "medical/peer.adoc";
    const BYTES: &[u8] = b"= Peer\n\nForgotten elsewhere.\n";
    let record = mneme_core::RecordId::from_bytes([0x6d; 16]);
    let revision = mneme_core::RevisionId::from_bytes([0x6e; 16]);
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace = small_vault(temp.path());
    commit_source(&mut workspace, record, revision, BYTES, PATH);
    assert_eq!(revision_facts(temp.path(), record, revision), 1);
    assert_healthy_in_both_modes(temp.path());

    let generation = workspace
        .eligibility_generation()
        .expect("generation")
        .saturating_add(1);
    let delta = mneme_store::portability::PortableDelta {
        scope: common::scope(),
        remote_revision: workspace.current_revision().expect("head"),
        remote_sequence: workspace.current_sequence().expect("sequence"),
        revisions: Vec::new(),
        blobs: Vec::new(),
        retention: Some(mneme_store::portability::PortableRetentionState {
            generation,
            suppressions: vec![mneme_store::portability::PortableSuppression {
                target: record,
                revision: None,
                target_kind: "source-revision".to_owned(),
                mode: mneme_store::SuppressionMode::Forgotten,
                content_digest: Some(mneme_core::ContentDigest::of_source_bytes(BYTES)),
                generation,
            }],
            prunings: Vec::new(),
            key_punctures: Vec::new(),
        }),
    };
    let sequence = workspace.current_sequence().expect("sequence");
    mneme_store::portability::ingest_delta(&delta, &mut workspace).expect("ingest the forget");
    assert_eq!(
        workspace.current_sequence().expect("sequence"),
        sequence,
        "the barrier arrives with no commit"
    );
    drop(workspace);
    assert_eq!(
        revision_facts(temp.path(), record, revision),
        0,
        "the peer-delivered forget drops the facts"
    );
    assert_healthy_in_both_modes(temp.path());
}

#[test]
fn a_restored_pruning_decision_drops_the_pre_prune_source_facts() {
    const PATH: &str = "plan/pruned.adoc";
    const BYTES: &[u8] = b"= Plan\n\nPruned later.\n";
    let record = mneme_core::RecordId::from_bytes([0x7d; 16]);
    let first = mneme_core::RevisionId::from_bytes([0x7e; 16]);
    let pruned = mneme_core::RevisionId::from_bytes([0x7f; 16]);
    let temp = tempfile::tempdir().expect("temp");
    let backup = tempfile::tempdir().expect("backup");
    let mut workspace = small_vault(temp.path());
    commit_source(&mut workspace, record, first, BYTES, PATH);
    copy_tree(temp.path(), backup.path());

    let base = workspace.current_revision().expect("base");
    workspace
        .commit(common::record_command(
            base,
            &common::scope(),
            "prune",
            vec![pruned_source_record(
                record,
                pruned,
                first,
                mneme_core::ContentDigest::of_source_bytes(BYTES),
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("prune the source");
    let suppression = workspace
        .export_suppression_ledger()
        .expect("export the suppression ledger");
    drop(workspace);

    let mut copy = mneme_store::Workspace::open_restored(backup.path(), common::config(3_000))
        .expect("open the pre-prune backup");
    assert_eq!(revision_facts(backup.path(), record, first), 1);
    copy.apply_restore_suppression_ledger(&suppression)
        .expect("apply the ledger");
    drop(copy);
    assert_eq!(
        revision_facts(backup.path(), record, first),
        0,
        "the pruning decision drops the pre-prune revision's facts"
    );
    assert_healthy_in_both_modes(backup.path());
}

/// A source revision whose bytes were pruned at `prior`.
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
        scope: common::scope(),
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

#[test]
fn clean_head_recovery_and_point_handle_reads_are_bounded_and_fail_closed() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    commit(
        &mut workspace,
        "seed",
        (0..VAULT_RECORDS).map(|index| entity(index, 0)).collect(),
    );
    drop(workspace);

    // Cold reopen: clean v2 head recovery does no full-vault snapshot or
    // membership build, and point reads walk only O(log N) Merkle nodes.
    let mut reopened = common::open(temp.path(), 2_000);
    let report = reopened.recover().expect("clean recovery");
    assert_eq!(report.staged_files_removed, 0);
    assert_eq!(report.orphan_blobs_removed, 0);
    assert_eq!(report.working_temporaries_removed, 0);
    assert!(report.publications.is_empty());
    let trace_after_recover = reopened.read_trace();
    assert_eq!(trace_after_recover.snapshot_builds, 0);
    assert_eq!(trace_after_recover.membership_builds, 0);
    assert_eq!(trace_after_recover.records_loaded, 0);

    let target = record_id(777);
    let handle = reopened.current_snapshot_handle().expect("pin");
    assert_eq!(reopened.read_trace().membership_builds, 0);
    assert!(handle.contains(target).expect("contains"));
    let loaded = handle.get(target).expect("get").expect("present");
    assert_eq!(loaded.record_id, target);
    let trace_after_get = reopened.read_trace();
    assert_eq!(trace_after_get.snapshot_builds, 0);
    assert_eq!(trace_after_get.membership_builds, 0);
    assert_eq!(trace_after_get.records_loaded, 1);
    assert!(
        trace_after_get.map_nodes_loaded <= u64::try_from(LOG_BOUND).expect("bound"),
        "point read walked {} map nodes",
        trace_after_get.map_nodes_loaded
    );
    drop(handle);

    // Planting an orphan blob after a clean commit invalidates shard stamps and
    // is still swept by recover().
    let orphan_digest = mneme_core::ContentDigest::of_source_bytes(b"externally-planted-orphan");
    let orphan_path = mneme_store::payload::blob_path(temp.path(), orphan_digest);
    std::fs::create_dir_all(orphan_path.parent().expect("shard")).expect("mkdir");
    std::fs::write(&orphan_path, b"externally-planted-orphan").expect("write orphan");
    let swept = reopened.recover().expect("sweep planted orphan");
    assert_eq!(swept.orphan_blobs_removed, 1);
    assert!(!orphan_path.exists());
    drop(reopened);

    // Tampering with the head record-map root on a clean head (with no pending
    // publications) still fails recovery closed.
    assert_eq!(
        ledger(temp.path())
            .execute(
                "UPDATE merkle_map_nodes SET body = X'00' WHERE digest =
                     (SELECT record_map_root FROM revisions ORDER BY sequence DESC LIMIT 1)",
                [],
            )
            .expect("tamper root"),
        1
    );
    let mut tampered = common::open(temp.path(), 3_000);
    assert!(matches!(
        tampered.recover(),
        Err(mneme_store::Failure::Integrity { .. })
    ));
}

#[test]
fn tampering_merkle_node_behind_a_warm_handle_fails_closed() {
    let temp = tempfile::tempdir().expect("temp");
    let workspace = small_vault(temp.path());
    let target = record_id(7);

    // Warm the Merkle node cache on the open writable handle.
    let handle = workspace.current_snapshot_handle().expect("pin 1");
    assert!(handle.get(target).expect("get 1").is_some());
    drop(handle);
    let loaded_after_warm = workspace.read_trace().map_nodes_loaded;

    // A second point read hits the warm Merkle node cache with zero ledger loads.
    let handle = workspace.current_snapshot_handle().expect("pin 2");
    assert!(handle.get(target).expect("get 2").is_some());
    drop(handle);
    assert_eq!(
        workspace.read_trace().map_nodes_loaded,
        loaded_after_warm,
        "warm point read should reuse cached Merkle nodes"
    );

    // Also warm a read-only handle on the same vault.
    let ro = mneme_store::Workspace::open_read_only(temp.path(), common::config(2_500))
        .expect("open read-only");
    let ro_handle = ro.current_snapshot_handle().expect("ro pin 1");
    assert!(ro_handle.get(target).expect("ro get 1").is_some());
    drop(ro_handle);
    let ro_loaded_after_warm = ro.read_trace().map_nodes_loaded;
    let ro_handle = ro.current_snapshot_handle().expect("ro pin 2");
    assert!(ro_handle.get(target).expect("ro get 2").is_some());
    drop(ro_handle);
    assert_eq!(ro.read_trace().map_nodes_loaded, ro_loaded_after_warm);

    // Externally corrupt the head record-map root behind both warm handles.
    let roots = head_roots(&workspace);
    let updated = ledger(temp.path())
        .execute(
            "UPDATE merkle_map_nodes SET body = X'00' WHERE digest = ?1",
            rusqlite::params![roots.record_map_root.as_slice()],
        )
        .expect("corrupt root");
    assert_eq!(updated, 1);

    // Both the warm writable handle and warm read-only handle must detect the
    // external SQLite modification and fail closed.
    assert!(matches!(
        workspace.current_snapshot_handle(),
        Err(mneme_store::Failure::Integrity { .. })
    ));
    assert!(matches!(
        ro.current_snapshot_handle(),
        Err(mneme_store::Failure::Integrity { .. })
    ));
}

#[test]
fn warm_repeated_commits_and_point_reads_reuse_cached_merkle_nodes() {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    commit(
        &mut workspace,
        "seed",
        (0..512).map(|index| entity(index, 0)).collect(),
    );
    drop(workspace);

    let mut workspace = common::open(temp.path(), 2_000);
    // Warm up the target record's Merkle path.
    commit(&mut workspace, "warm", vec![entity(17, 1)]);
    let handle = workspace.current_snapshot_handle().expect("pin warm");
    assert!(handle.get(record_id(17)).expect("get warm").is_some());
    drop(handle);

    let trace_before = workspace.read_trace();
    for generation in 2..=11_u8 {
        commit(
            &mut workspace,
            &format!("edit-{generation}"),
            vec![entity(17, generation)],
        );
        let handle = workspace.current_snapshot_handle().expect("pin post-edit");
        let loaded = handle
            .get(record_id(17))
            .expect("get post-edit")
            .expect("present");
        assert_eq!(loaded.revision_id, revision_id(17, generation));
    }
    let trace_after = workspace.read_trace();
    let loaded = trace_after.map_nodes_loaded - trace_before.map_nodes_loaded;
    // Newly committed record-map nodes are promoted into the cache; only cold
    // blob-map leaves for fresh content digests ever touch SQLite.
    assert!(
        loaded <= 20,
        "10 warm single-record commits + post-commit gets loaded {loaded} map nodes"
    );
    drop(workspace);
    assert!(!has_manifest_damage(temp.path()));
}

#[allow(unknown_lints, ambient_clock)] // release scaling benchmark measures wall-clock latency
fn measure_tier_scaling(
    total_records: u16,
    batch_size: u16,
) -> (f64, f64, f64, f64, u64, u64, i64, i64) {
    let temp = tempfile::tempdir().expect("temp");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    let import_start = std::time::Instant::now();
    let mut start = 0_u16;
    let mut batch_idx = 0_u32;
    while start < total_records {
        let end = start.saturating_add(batch_size).min(total_records);
        let batch: Vec<mneme_store::RecordDraft> =
            (start..end).map(|index| entity(index, 0)).collect();
        commit(&mut workspace, &format!("seed-{batch_idx}"), batch);
        start = end;
        batch_idx = batch_idx.saturating_add(1);
    }
    let import_ms = import_start.elapsed().as_secs_f64() * 1_000.0;
    let rows = node_rows(temp.path());
    let node_bytes: i64 = ledger(temp.path())
        .query_row(
            "SELECT COALESCE(SUM(length(digest) + length(body)), 0) FROM merkle_map_nodes",
            [],
            |row| row.get(0),
        )
        .expect("node bytes");

    // Reopen fresh handle to mirror realistic post-seed warm usage.
    drop(workspace);
    let mut workspace = common::open(temp.path(), 2_000);

    // Warmup 3 single-record updates on record 42.
    for generation in 1..=3_u8 {
        commit(
            &mut workspace,
            &format!("warm-{generation}"),
            vec![entity(42, generation)],
        );
    }

    // Measure 20 repeated saves to the same record (mirrors Wave 15 save benchmark).
    let mut same_note_ms = Vec::with_capacity(20);
    for generation in 4..=23_u8 {
        let t0 = std::time::Instant::now();
        commit(
            &mut workspace,
            &format!("same-save-{generation}"),
            vec![entity(42, generation)],
        );
        same_note_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }

    // Warm up 20 rotating targets, then measure 20 warm rotating single-record commits.
    for sample in 0..20_u16 {
        let target = sample.saturating_mul(37) % total_records;
        let generation = if target == 42 { 24 } else { 1 };
        commit(
            &mut workspace,
            &format!("warm-rot-{sample}"),
            vec![entity(target, generation)],
        );
    }
    let mut commit_ms = Vec::with_capacity(20);
    let trace_before_commits = workspace.read_trace();
    for sample in 0..20_u16 {
        let target = sample.saturating_mul(37) % total_records;
        let generation = if target == 42 { 25 } else { 2 };
        let t0 = std::time::Instant::now();
        commit(
            &mut workspace,
            &format!("sample-commit-{sample}"),
            vec![entity(target, generation)],
        );
        commit_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }
    let commit_nodes_loaded =
        workspace.read_trace().map_nodes_loaded - trace_before_commits.map_nodes_loaded;

    // Measure 40 SnapshotHandle::get point reads (simulating TargetedContext reads).
    let mut get_ms = Vec::with_capacity(40);
    let trace_before_gets = workspace.read_trace();
    for sample in 0..40_u16 {
        let target = record_id(sample.saturating_mul(19) % total_records);
        let t0 = std::time::Instant::now();
        let handle = workspace.current_snapshot_handle().expect("pin");
        let found = handle.get(target).expect("get");
        assert!(found.is_some());
        get_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
    }
    let get_nodes_loaded =
        workspace.read_trace().map_nodes_loaded - trace_before_gets.map_nodes_loaded;

    same_note_ms.sort_by(f64::total_cmp);
    commit_ms.sort_by(f64::total_cmp);
    get_ms.sort_by(f64::total_cmp);
    let same_p50 = same_note_ms[same_note_ms.len() / 2];
    let commit_p50 = commit_ms[commit_ms.len() / 2];
    let get_p50 = get_ms[get_ms.len() / 2];
    (
        import_ms,
        same_p50,
        commit_p50,
        get_p50,
        commit_nodes_loaded,
        get_nodes_loaded,
        rows,
        node_bytes,
    )
}

#[test]
#[ignore = "run in --release to measure 1k vs 10k Merkle scaling"]
fn release_scaling_1k_vs_10k_merkle_benchmark() {
    let (imp_1k, same_1k, c_1k, g_1k, cn_1k, gn_1k, rows_1k, bytes_1k) =
        measure_tier_scaling(1_000, 500);
    let (imp_10k, same_10k, c_10k, g_10k, cn_10k, gn_10k, rows_10k, bytes_10k) =
        measure_tier_scaling(10_000, 500);
    let same_ratio = same_10k / same_1k;
    let commit_ratio = c_10k / c_1k;
    let get_ratio = g_10k / g_1k;
    eprintln!(
        "1k  (2x500):  import={imp_1k:.1}ms same_save_p50={same_1k:.3}ms commit_p50={c_1k:.3}ms \
         get_p50={g_1k:.3}ms commit_nodes_loaded={cn_1k} get_nodes_loaded={gn_1k} rows={rows_1k} bytes={bytes_1k}"
    );
    eprintln!(
        "10k (20x500): import={imp_10k:.1}ms same_save_p50={same_10k:.3}ms commit_p50={c_10k:.3}ms \
         get_p50={g_10k:.3}ms commit_nodes_loaded={cn_10k} get_nodes_loaded={gn_10k} rows={rows_10k} bytes={bytes_10k}"
    );
    eprintln!(
        "ratios (10k/1k): same_save_p50={same_ratio:.2}x commit_p50={commit_ratio:.2}x get_p50={get_ratio:.2}x"
    );
    assert!(
        same_ratio < 2.0,
        "10k/1k same-note save p50 ratio {same_ratio:.2}x must stay below 2.0x"
    );
    assert!(
        commit_ratio < 2.0,
        "10k/1k rotating commit p50 ratio {commit_ratio:.2}x must stay below 2.0x"
    );
}

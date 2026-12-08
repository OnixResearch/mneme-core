//! Integration tests for `O(1)` copy-on-write epistemic memory branches and
//! typed Memory PR workflows (`diff`, `check_conflicts`, `rebase`, `merge`).
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

fn count_files_recursive(dir: &std::path::Path) -> usize {
    let mut total = 0;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += count_files_recursive(&path);
        } else if path.is_file() {
            total += 1;
        }
    }
    total
}

fn count_blob_files(root: &std::path::Path) -> usize {
    count_files_recursive(&root.join(mneme_store::payload::BLOB_DIRECTORY))
}

fn entity_draft(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    label: &str,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id,
        revision_id,
        predecessor,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("project"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::symbol_dictionary([]),
            ),
        ]),
    }
}

#[allow(clippy::too_many_arguments, unknown_lints, too_many_parameters)] // test fixture builder
fn assertion_draft(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    predecessor: Option<mneme_core::RevisionId>,
    subject: mneme_core::RecordId,
    predicate: &str,
    value: &str,
    lifecycle: mneme_core::Lifecycle,
    asserted_by: &str,
    valid_time: mneme_core::ValidTime,
    evidence_ids: &[mneme_core::RecordId],
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Assertion,
        record_id,
        revision_id,
        predecessor,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("subject"),
                mneme_core::Reference::local(subject, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("predicate"),
                mneme_core::Value::symbol(predicate),
            ),
            (
                mneme_core::Symbol::from("value"),
                mneme_core::Value::string(value),
            ),
            (
                mneme_core::Symbol::from("stance"),
                mneme_core::Value::symbol("affirm"),
            ),
            (
                mneme_core::Symbol::from("lifecycle"),
                mneme_core::Value::symbol(lifecycle.symbol()),
            ),
            (
                mneme_core::Symbol::from("origin"),
                mneme_core::Value::symbol("authored-statement"),
            ),
            (
                mneme_core::Symbol::from("asserted-by"),
                mneme_core::Value::string(asserted_by),
            ),
            (
                mneme_core::Symbol::from("valid-time"),
                valid_time.to_value(),
            ),
            (
                mneme_core::Symbol::from("evidence"),
                mneme_core::Value::set(evidence_ids.iter().map(|id| {
                    mneme_core::Reference::local(*id, mneme_core::RecordKind::Evidence).to_value()
                })),
            ),
        ]),
    }
}

fn evidence_draft(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    assertion_id: mneme_core::RecordId,
    source_id: mneme_core::RecordId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Evidence,
        record_id,
        revision_id,
        predecessor: None,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("assertion"),
                mneme_core::Reference::local(assertion_id, mneme_core::RecordKind::Assertion)
                    .to_value(),
            ),
            (
                mneme_core::Symbol::from("source"),
                mneme_core::Reference::local(source_id, mneme_core::RecordKind::SourceRevision)
                    .to_value(),
            ),
            (
                mneme_core::Symbol::from("span"),
                mneme_core::SourceSpan::new(0, 10).expect("span").to_value(),
            ),
            (
                mneme_core::Symbol::from("relation"),
                mneme_core::Value::symbol("supports"),
            ),
            (
                mneme_core::Symbol::from("origin"),
                mneme_core::Value::symbol("authored-statement"),
            ),
            (
                mneme_core::Symbol::from("ancestry"),
                mneme_core::Value::set([]),
            ),
        ]),
    }
}

fn relation_draft(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id,
        revision_id,
        predecessor: None,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol("depends-on"),
            ),
            (
                mneme_core::Symbol::from("from"),
                mneme_core::Reference::local(from, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("to"),
                mneme_core::Reference::local(to, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::symbol_dictionary([]),
            ),
        ]),
    }
}

fn derivation_draft(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    premise_assertion: mneme_core::RecordId,
    conclusion_entity: mneme_core::RecordId,
    eval_revision: mneme_core::WorkspaceRevisionId,
) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Derivation,
        record_id,
        revision_id,
        predecessor: None,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("conclusion"),
                mneme_core::Reference::local(conclusion_entity, mneme_core::RecordKind::Entity)
                    .to_value(),
            ),
            (
                mneme_core::Symbol::from("premises"),
                mneme_core::Value::set([mneme_core::Reference::local(
                    premise_assertion,
                    mneme_core::RecordKind::Assertion,
                )
                .to_value()]),
            ),
            (
                mneme_core::Symbol::from("rule-id"),
                mneme_core::Value::string("storage-impact"),
            ),
            (
                mneme_core::Symbol::from("rule-version"),
                mneme_core::Value::integer(1),
            ),
            (
                mneme_core::Symbol::from("evaluation-revision"),
                eval_revision.to_value(),
            ),
            (
                mneme_core::Symbol::from("completeness"),
                mneme_core::Value::symbol("complete"),
            ),
        ]),
    }
}

fn setup_workspace(
    root: &std::path::Path,
) -> (mneme_store::Workspace, mneme_core::WorkspaceRevisionId) {
    let mut workspace =
        mneme_store::Workspace::create(root, common::config(1_000)).expect("create workspace");
    let genesis = workspace.current_revision().expect("genesis");
    let first = workspace
        .commit(common::fixture_command(genesis, "base-fixture"))
        .expect("commit base fixture");
    (workspace, first.revision)
}

#[test]
fn o1_zero_copy_branch_creation_and_speculative_isolation() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());

    let status_before = workspace.status().expect("status before");
    let blobs_before = count_blob_files(temp.path());
    let trace_before = workspace.read_trace();

    // O(1) metadata-only branch creation copies zero blobs and reads zero payloads.
    let branch_a = workspace
        .create_branch("feature-a", common::scope(), base_rev)
        .expect("create branch a");
    let branch_b = workspace
        .create_branch("feature-b", common::scope(), base_rev)
        .expect("create branch b");

    assert_eq!(branch_a.base_revision, base_rev);
    assert_eq!(branch_a.base_sequence, status_before.sequence);
    assert_eq!(
        branch_a.base_eligibility_generation,
        status_before.eligibility_generation
    );
    assert_eq!(branch_a.head_sequence, 0);
    assert_eq!(branch_a.state, mneme_store::BranchState::Open);
    assert_eq!(count_blob_files(temp.path()), blobs_before);
    assert_eq!(
        workspace.status().expect("status after create"),
        status_before
    );
    let trace_after = workspace.read_trace();
    assert_eq!(trace_after.payloads_read, trace_before.payloads_read);
    assert_eq!(trace_after.records_loaded, trace_before.records_loaded);
    assert_eq!(workspace.list_branches().expect("list").len(), 2);
    assert_eq!(
        workspace.branch_by_name("feature-a").expect("by name"),
        Some(branch_a.clone())
    );

    // Speculative commit on branch A with a new entity and source blob.
    let spec_entity_id = mneme_core::RecordId::from_bytes([0x40; 16]);
    let spec_source_id = mneme_core::RecordId::from_bytes([0x41; 16]);
    let spec_bytes = b"Speculative branch note content";
    let commit_cmd = mneme_store::BranchCommitCommand {
        actor: "branch-agent".to_owned(),
        idempotency_key: "spec-1".to_owned(),
        records: vec![
            entity_draft(
                spec_entity_id,
                mneme_core::RevisionId::from_bytes([0x42; 16]),
                None,
                "Speculative Entity",
            ),
            common::retained_source_record(
                spec_source_id,
                mneme_core::RevisionId::from_bytes([0x43; 16]),
                &common::scope(),
                spec_bytes,
                Some("spec/note.adoc"),
            ),
        ],
        source_blobs: vec![common::source_blob(spec_bytes)],
    };
    let outcome = workspace
        .commit_on_branch(branch_a.branch_id, commit_cmd.clone())
        .expect("commit on branch a");
    assert_eq!(outcome.branch_sequence, 1);
    assert_eq!(outcome.record_count, 2);

    // Idempotent replay succeeds cleanly; reusing key with different payload fails.
    let replay = workspace
        .commit_on_branch(branch_a.branch_id, commit_cmd)
        .expect("idempotent replay");
    assert_eq!(replay.branch_sequence, 1);
    let conflict = workspace.commit_on_branch(
        branch_a.branch_id,
        mneme_store::BranchCommitCommand {
            actor: "branch-agent".to_owned(),
            idempotency_key: "spec-1".to_owned(),
            records: Vec::new(),
            source_blobs: Vec::new(),
        },
    );
    assert!(matches!(
        conflict,
        Err(mneme_store::Failure::IdempotencyConflict { .. })
    ));

    // Parent head, parent snapshot, parent blobs/, and sibling branch B are completely untouched.
    assert_eq!(workspace.status().expect("parent status"), status_before);
    assert_eq!(count_blob_files(temp.path()), blobs_before);
    let parent_snap = workspace.snapshot().expect("parent snap");
    assert!(
        parent_snap
            .records
            .iter()
            .all(|record| record.record_id != spec_entity_id && record.record_id != spec_source_id)
    );

    let snap_b = workspace
        .branch_snapshot(branch_b.branch_id)
        .expect("branch b snap");
    assert!(snap_b.get(spec_entity_id).is_none());
    assert_eq!(snap_b.records.len(), parent_snap.records.len());

    // Branch A sees base records + speculative records and reads both parent and branch sources.
    let snap_a = workspace
        .branch_snapshot(branch_a.branch_id)
        .expect("branch a snap");
    assert!(snap_a.get(spec_entity_id).is_some());
    assert!(snap_a.get(mneme_core::fixtures::entity_id()).is_some());
    let parent_digest =
        mneme_core::ContentDigest::of_source_bytes(mneme_core::fixtures::SOURCE_TEXT.as_bytes());
    let branch_digest = mneme_core::ContentDigest::of_source_bytes(spec_bytes);
    assert_eq!(
        workspace
            .branch_source_bytes(branch_a.branch_id, parent_digest)
            .expect("zero-copy parent bytes"),
        mneme_core::fixtures::SOURCE_TEXT.as_bytes()
    );
    assert_eq!(
        workspace
            .branch_source_bytes(branch_a.branch_id, branch_digest)
            .expect("branch local bytes"),
        spec_bytes
    );

    // Deleting branch B removes it without affecting branch A or parent integrity.
    assert!(
        workspace
            .delete_branch(branch_b.branch_id)
            .expect("delete b")
    );
    assert!(
        !workspace
            .delete_branch(branch_b.branch_id)
            .expect("delete b again")
    );
    assert_eq!(
        workspace.list_branches().expect("list after delete").len(),
        1
    );
    let report = workspace.verify().expect("verify workspace");
    assert!(report.is_healthy(), "issues: {:?}", report.issues);
    assert!(report.orphans.is_empty(), "orphans: {:?}", report.orphans);
}

#[test]
fn forgetting_parent_source_immediately_suppresses_every_open_branch_on_read_and_merge() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let source_id = mneme_core::fixtures::source_revision_id();
    let source_bytes = mneme_core::fixtures::SOURCE_TEXT.as_bytes();
    let source_digest = mneme_core::ContentDigest::of_source_bytes(source_bytes);

    // Open two branches before the parent forgets the source.
    let clean_branch = workspace
        .create_branch("clean-reader", common::scope(), base_rev)
        .expect("create clean branch");
    let citing_branch = workspace
        .create_branch("cites-forgotten", common::scope(), base_rev)
        .expect("create citing branch");

    // Branch 2 commits:
    // - an assertion + evidence citing the parent source, AND
    // - a speculative source revision holding the exact same content bytes.
    let branch_assertion_id = mneme_core::RecordId::from_bytes([0x51; 16]);
    let branch_evidence_id = mneme_core::RecordId::from_bytes([0x52; 16]);
    let duplicate_source_id = mneme_core::RecordId::from_bytes([0x53; 16]);
    workspace
        .commit_on_branch(
            citing_branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "spec-author".to_owned(),
                idempotency_key: "cite-1".to_owned(),
                records: vec![
                    assertion_draft(
                        branch_assertion_id,
                        mneme_core::RevisionId::from_bytes([0x54; 16]),
                        None,
                        mneme_core::fixtures::entity_id(),
                        "architecture-note",
                        "derived from source",
                        mneme_core::Lifecycle::Proposed,
                        "spec-author",
                        mneme_core::ValidTime::Unknown,
                        &[branch_evidence_id],
                    ),
                    evidence_draft(
                        branch_evidence_id,
                        mneme_core::RevisionId::from_bytes([0x55; 16]),
                        branch_assertion_id,
                        source_id,
                    ),
                    common::retained_source_record(
                        duplicate_source_id,
                        mneme_core::RevisionId::from_bytes([0x56; 16]),
                        &common::scope(),
                        source_bytes,
                        Some("copy/project.adoc"),
                    ),
                ],
                source_blobs: vec![common::source_blob(source_bytes)],
            },
        )
        .expect("commit citing records on branch");

    // Verify both open branches see the source BEFORE forgetting.
    assert!(
        workspace
            .branch_snapshot(clean_branch.branch_id)
            .expect("clean snap before")
            .get(source_id)
            .is_some()
    );
    assert!(
        workspace
            .branch_snapshot(citing_branch.branch_id)
            .expect("citing snap before")
            .get(duplicate_source_id)
            .is_some()
    );

    // Parent forgets the source (advancing eligibility generation) and purges its blob.
    let next_gen = workspace.eligibility_generation().expect("gen") + 1;
    let mut retention =
        common::forget_content_barrier(source_id, source_bytes, next_gen, "forget-s1");
    retention
        .locations
        .push(common::audit_blob_location("source-blob", source_digest));
    workspace
        .commit(common::audit_barrier_command(
            base_rev,
            "forget-barrier",
            retention,
        ))
        .expect("commit forget barrier");
    workspace
        .purge_retention_blob(
            "forget-s1",
            &format!("source-blob:{}", source_digest.to_hex()),
            "source-blob",
            &source_digest.to_hex(),
        )
        .expect("purge forgotten source blob");

    // CRITICAL INVARIANT: BOTH open branches IMMEDIATELY suppress forgotten content on read.
    let clean_after = workspace
        .branch_snapshot(clean_branch.branch_id)
        .expect("clean snap after forget");
    assert_eq!(clean_after.eligibility_generation, next_gen);
    assert!(clean_after.get(source_id).is_none());
    assert!(matches!(
        workspace.branch_source_bytes(clean_branch.branch_id, source_digest),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));

    let citing_after = workspace
        .branch_snapshot(citing_branch.branch_id)
        .expect("citing snap after forget");
    assert_eq!(citing_after.eligibility_generation, next_gen);
    assert!(citing_after.get(source_id).is_none());
    assert!(citing_after.get(duplicate_source_id).is_none());
    assert_eq!(citing_after.suppressed_branch_record_count, 1);
    assert!(matches!(
        workspace.branch_source_bytes(citing_branch.branch_id, source_digest),
        Err(mneme_store::Failure::RetentionSuppressed { .. })
    ));

    // Conflict check detects SuppressedRecord AND InvalidatedReference on both evidence & assertion.
    let conflicts = workspace
        .check_branch_conflicts(citing_branch.branch_id)
        .expect("check conflicts");
    assert!(conflicts.has_erasure_violations());
    assert!(conflicts.conflicts.iter().any(|c| matches!(
        c,
        mneme_store::BranchConflict::SuppressedRecord { record_id, .. }
            if *record_id == duplicate_source_id
    )));
    assert!(conflicts.conflicts.iter().any(|c| matches!(
        c,
        mneme_store::BranchConflict::InvalidatedReference { branch_record_id, referenced_record_id, .. }
            if *branch_record_id == branch_evidence_id && *referenced_record_id == source_id
    )));
    assert!(conflicts.conflicts.iter().any(|c| matches!(
        c,
        mneme_store::BranchConflict::InvalidatedReference { branch_record_id, referenced_record_id, .. }
            if *branch_record_id == branch_assertion_id && *referenced_record_id == branch_evidence_id
    )));

    // Rebase and merge MUST refuse fail-closed under EVERY policy.
    assert!(
        !workspace
            .rebase_branch(citing_branch.branch_id)
            .expect("rebase citing")
            .is_rebased()
    );
    assert!(
        !workspace
            .merge_branch(
                citing_branch.branch_id,
                mneme_store::MergePolicy::FailOnConflict
            )
            .expect("merge fail-on-conflict")
            .is_merged()
    );
    assert!(
        !workspace
            .merge_branch(
                citing_branch.branch_id,
                mneme_store::MergePolicy::MarkDisputed
            )
            .expect("merge mark-disputed")
            .is_merged()
    );

    // The clean branch (which touches nothing forgotten) rebases cleanly onto post-forget head.
    let rebased = workspace
        .rebase_branch(clean_branch.branch_id)
        .expect("rebase clean");
    assert!(rebased.is_rebased());
}

#[test]
fn key_puncture_on_encrypted_parent_immediately_fences_open_branch() {
    let temp = tempfile::tempdir().expect("tempdir");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "vault").expect("encrypted scope");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    workspace
        .enable_scope_encryption(&scope)
        .expect("enable encryption");
    let genesis = workspace.current_revision().expect("genesis");
    let record_id = mneme_core::RecordId::from_bytes([0x61; 16]);
    let mut draft = entity_draft(
        record_id,
        mneme_core::RevisionId::from_bytes([0x62; 16]),
        None,
        "Secret Entity",
    );
    draft.scope = scope.clone();
    let committed = workspace
        .commit(common::record_command(
            genesis,
            &scope,
            "sealed-1",
            vec![draft],
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit sealed entity");

    let branch = workspace
        .create_branch("encrypted-branch", scope.clone(), committed.revision)
        .expect("create branch");
    let before = workspace
        .branch_snapshot(branch.branch_id)
        .expect("read before puncture");
    let sealed_record = before.get(record_id).expect("sealed record visible");
    let sealed_digest = sealed_record.full_digest();

    let key_slot = mneme_store::PuncturableTree::open_existing(temp.path(), &scope)
        .expect("open tree")
        .expect("tree exists")
        .slot_for_digest(sealed_digest)
        .expect("slot lookup")
        .expect("slot bound");
    let generation = workspace.eligibility_generation().expect("gen");
    workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope.clone(),
            key_slot,
            generation,
            digest: Some(sealed_digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture key slot");

    // Open branch IMMEDIATELY fails closed on snapshot read and source read.
    assert!(workspace.branch_snapshot(branch.branch_id).is_err());
    assert!(matches!(
        workspace.branch_source_bytes(branch.branch_id, sealed_digest),
        Err(mneme_store::Failure::CryptographicallyErased { .. })
    ));
}

#[test]
fn diff_branch_classifies_added_updated_and_retracted_records() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let branch = workspace
        .create_branch("diff-test", common::scope(), base_rev)
        .expect("create branch");

    let added_id = mneme_core::RecordId::from_bytes([0x71; 16]);
    let base_entity_rev = mneme_core::fixtures::entity().revision_id;
    let base_assertion_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    // First commit on branch: add entity, update existing entity, retract existing assertion.
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "reviewer".to_owned(),
                idempotency_key: "diff-1".to_owned(),
                records: vec![
                    entity_draft(
                        added_id,
                        mneme_core::RevisionId::from_bytes([0x72; 16]),
                        None,
                        "Added v1",
                    ),
                    entity_draft(
                        mneme_core::fixtures::entity_id(),
                        mneme_core::RevisionId::from_bytes([0x73; 16]),
                        Some(base_entity_rev),
                        "Cedar Notes Updated",
                    ),
                    assertion_draft(
                        mneme_core::fixtures::assertion_id(),
                        mneme_core::RevisionId::from_bytes([0x74; 16]),
                        Some(base_assertion_rev),
                        mneme_core::fixtures::entity_id(),
                        "storage-engine",
                        "SQLite",
                        mneme_core::Lifecycle::Retracted,
                        "reviewer",
                        mneme_core::ValidTime::Unknown,
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit 1");

    // Second commit on branch updates the newly added entity (still classified as added!).
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "reviewer".to_owned(),
                idempotency_key: "diff-2".to_owned(),
                records: vec![entity_draft(
                    added_id,
                    mneme_core::RevisionId::from_bytes([0x75; 16]),
                    Some(mneme_core::RevisionId::from_bytes([0x72; 16])),
                    "Added v2",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit 2");

    let diff = workspace.diff_branch(branch.branch_id).expect("diff");
    assert_eq!(diff.head_sequence, 2);
    assert_eq!(diff.changed_count(), 3);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].record_id, added_id);
    assert_eq!(
        diff.added[0].payload.get("label"),
        Some(&mneme_core::Value::string("Added v2"))
    );
    assert_eq!(diff.updated.len(), 1);
    assert_eq!(diff.updated[0].record_id, mneme_core::fixtures::entity_id());
    assert_eq!(diff.retracted.len(), 1);
    assert_eq!(
        diff.retracted[0].record_id,
        mneme_core::fixtures::assertion_id()
    );
    assert_eq!(
        diff.retracted[0].branch.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Retracted)
    );
}

#[test]
fn competing_assertions_fail_on_conflict_and_mark_disputed_preserves_both_provenances() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());

    // Promote parent assertion to Accepted with bounded valid-time [100, 300].
    let t100 = mneme_core::Timestamp::from_nanos(100);
    let t200 = mneme_core::Timestamp::from_nanos(200);
    let t300 = mneme_core::Timestamp::from_nanos(300);
    let t400 = mneme_core::Timestamp::from_nanos(400);
    let parent_assertion_rev = mneme_core::RevisionId::from_bytes([0x80; 16]);
    let parent_commit = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "accept-parent",
            vec![assertion_draft(
                mneme_core::fixtures::assertion_id(),
                parent_assertion_rev,
                Some(mneme_core::fixtures::proposed_assertion().revision_id),
                mneme_core::fixtures::entity_id(),
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::between(t100, t300).expect("interval"),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit accepted parent assertion");

    // Branch proposes a competing assertion on same (subject, predicate) with overlapping [200, 400].
    let branch = workspace
        .create_branch("postgres-proposal", common::scope(), parent_commit.revision)
        .expect("create branch");
    let branch_assertion_id = mneme_core::RecordId::from_bytes([0x81; 16]);
    let branch_evidence_id = mneme_core::RecordId::from_bytes([0x82; 16]);
    let branch_source_id = mneme_core::RecordId::from_bytes([0x83; 16]);
    let branch_source_bytes = b"Benchmark note arguing for Postgres storage.";
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-researcher".to_owned(),
                idempotency_key: "pg-1".to_owned(),
                records: vec![
                    common::retained_source_record(
                        branch_source_id,
                        mneme_core::RevisionId::from_bytes([0x84; 16]),
                        &common::scope(),
                        branch_source_bytes,
                        Some("notes/pg.adoc"),
                    ),
                    assertion_draft(
                        branch_assertion_id,
                        mneme_core::RevisionId::from_bytes([0x85; 16]),
                        None,
                        mneme_core::fixtures::entity_id(),
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "branch-researcher",
                        mneme_core::ValidTime::between(t200, t400).expect("overlap interval"),
                        &[branch_evidence_id],
                    ),
                    evidence_draft(
                        branch_evidence_id,
                        mneme_core::RevisionId::from_bytes([0x86; 16]),
                        branch_assertion_id,
                        branch_source_id,
                    ),
                ],
                source_blobs: vec![common::source_blob(branch_source_bytes)],
            },
        )
        .expect("commit competing assertion on branch");

    // FailOnConflict MUST refuse with structured CompetingAssertion conflict; parent untouched.
    let fail_outcome = workspace
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
        .expect("merge fail-on-conflict");
    assert!(!fail_outcome.is_merged());
    assert!(fail_outcome.conflicts().iter().any(|conflict| matches!(
        conflict,
        mneme_store::BranchConflict::CompetingAssertion {
            subject,
            predicate,
            parent_record_id,
            branch_record_id,
            ..
        } if *subject == mneme_core::fixtures::entity_id()
            && predicate == "storage-engine"
            && *parent_record_id == mneme_core::fixtures::assertion_id()
            && *branch_record_id == branch_assertion_id
    )));
    assert_eq!(
        workspace.current_revision().expect("rev unchanged"),
        parent_commit.revision
    );

    // MarkDisputed lands BOTH assertions explicitly as Disputed with full preserved provenance!
    let merged = workspace
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::MarkDisputed)
        .expect("merge mark-disputed")
        .into_merged()
        .expect("expected merged outcome");
    assert_eq!(merged.disputed_pairs.len(), 1);
    assert_eq!(
        merged.disputed_pairs[0].parent_record_id,
        mneme_core::fixtures::assertion_id()
    );
    assert_eq!(
        merged.disputed_pairs[0].branch_record_id,
        branch_assertion_id
    );

    let final_snap = workspace.snapshot().expect("final snapshot");
    let parent_side = final_snap
        .records
        .iter()
        .find(|r| r.record_id == mneme_core::fixtures::assertion_id())
        .expect("parent assertion preserved");
    let branch_side = final_snap
        .records
        .iter()
        .find(|r| r.record_id == branch_assertion_id)
        .expect("branch assertion preserved");
    assert_eq!(
        parent_side.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );
    assert_eq!(
        branch_side.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );
    assert_eq!(
        parent_side.payload.get("value"),
        Some(&mneme_core::Value::string("SQLite"))
    );
    assert_eq!(
        parent_side.payload.get("asserted-by"),
        Some(&mneme_core::Value::string("parent-author"))
    );
    assert!(parent_side.payload.contains("disputed-with"));
    assert_eq!(
        branch_side.payload.get("value"),
        Some(&mneme_core::Value::string("Postgres"))
    );
    assert_eq!(
        branch_side.payload.get("asserted-by"),
        Some(&mneme_core::Value::string("branch-researcher"))
    );
    assert!(branch_side.payload.contains("disputed-with"));

    let verify = workspace.verify().expect("verify after disputed merge");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn same_record_id_concurrent_competing_assertions_never_overwrite_parent() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let assertion_id = mneme_core::fixtures::assertion_id();
    let base_assertion_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    let branch = workspace
        .create_branch("concurrent-edit", common::scope(), base_rev)
        .expect("create branch");

    // Parent updates assertion_id to RocksDB.
    workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "parent-rocksdb",
            vec![assertion_draft(
                assertion_id,
                mneme_core::RevisionId::from_bytes([0x90; 16]),
                Some(base_assertion_rev),
                mneme_core::fixtures::entity_id(),
                "storage-engine",
                "RocksDB",
                mneme_core::Lifecycle::Accepted,
                "parent-maintainer",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent commit");

    // Branch concurrently updates the SAME assertion_id to Postgres.
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-maintainer".to_owned(),
                idempotency_key: "branch-pg".to_owned(),
                records: vec![assertion_draft(
                    assertion_id,
                    mneme_core::RevisionId::from_bytes([0x91; 16]),
                    Some(base_assertion_rev),
                    mneme_core::fixtures::entity_id(),
                    "storage-engine",
                    "Postgres",
                    mneme_core::Lifecycle::Proposed,
                    "branch-maintainer",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    // Rebase and FailOnConflict refuse fail-closed.
    assert!(
        !workspace
            .rebase_branch(branch.branch_id)
            .expect("rebase")
            .is_rebased()
    );
    assert!(
        !workspace
            .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
            .expect("merge fail-on-conflict")
            .is_merged()
    );

    // MarkDisputed keeps BOTH claims as Disputed without overwriting parent's RocksDB!
    let merged = workspace
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::MarkDisputed)
        .expect("merge mark-disputed")
        .into_merged()
        .expect("merged");
    assert_eq!(merged.disputed_pairs.len(), 1);
    let pair = &merged.disputed_pairs[0];
    assert_eq!(pair.parent_record_id, assertion_id);
    assert_ne!(pair.branch_record_id, assertion_id);

    let snap = workspace.snapshot().expect("snapshot");
    let parent_side = snap
        .records
        .iter()
        .find(|r| r.record_id == pair.parent_record_id)
        .expect("parent side");
    let branch_side = snap
        .records
        .iter()
        .find(|r| r.record_id == pair.branch_record_id)
        .expect("branch side");
    assert_eq!(
        parent_side.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );
    assert_eq!(
        parent_side.payload.get("value"),
        Some(&mneme_core::Value::string("RocksDB"))
    );
    assert_eq!(
        parent_side.payload.get("asserted-by"),
        Some(&mneme_core::Value::string("parent-maintainer"))
    );
    assert_eq!(
        branch_side.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );
    assert_eq!(
        branch_side.payload.get("value"),
        Some(&mneme_core::Value::string("Postgres"))
    );
    assert_eq!(
        branch_side.payload.get("asserted-by"),
        Some(&mneme_core::Value::string("branch-maintainer"))
    );
    assert_eq!(
        branch_side.payload.get("branch-origin-record"),
        Some(&assertion_id.to_value())
    );

    let verify = workspace.verify().expect("verify");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn disjoint_valid_time_clean_rebase_and_merge_passes_verify() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());

    let t100 = mneme_core::Timestamp::from_nanos(100);
    let t200 = mneme_core::Timestamp::from_nanos(200);
    let t201 = mneme_core::Timestamp::from_nanos(201);
    let t400 = mneme_core::Timestamp::from_nanos(400);

    // Parent rev 2 pins SQLite valid-time to [100, 200].
    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "bounded-sqlite",
            vec![assertion_draft(
                mneme_core::fixtures::assertion_id(),
                mneme_core::RevisionId::from_bytes([0xa0; 16]),
                Some(mneme_core::fixtures::proposed_assertion().revision_id),
                mneme_core::fixtures::entity_id(),
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::between(t100, t200).expect("interval"),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    // Branch anchored at rev 2.
    let branch = workspace
        .create_branch("future-migration", common::scope(), rev2.revision)
        .expect("create branch");

    // Parent advances to rev 3 with an unrelated entity (causing StaleBase).
    let parent_entity_id = mneme_core::RecordId::from_bytes([0xa1; 16]);
    let rev3 = workspace
        .commit(common::record_command(
            rev2.revision,
            &common::scope(),
            "unrelated-parent-entity",
            vec![entity_draft(
                parent_entity_id,
                mneme_core::RevisionId::from_bytes([0xa2; 16]),
                None,
                "Unrelated Parent Entity",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev3");

    // Branch commits a disjoint valid-time assertion [201, 400] + source blob + multi-commit edit.
    let branch_assertion_id = mneme_core::RecordId::from_bytes([0xa3; 16]);
    let branch_evidence_id = mneme_core::RecordId::from_bytes([0xa4; 16]);
    let branch_source_id = mneme_core::RecordId::from_bytes([0xa5; 16]);
    let branch_source_bytes = b"Planned migration to Postgres starting at t201.";
    let first_assertion_rev = mneme_core::RevisionId::from_bytes([0xa6; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "planner".to_owned(),
                idempotency_key: "plan-1".to_owned(),
                records: vec![
                    common::retained_source_record(
                        branch_source_id,
                        mneme_core::RevisionId::from_bytes([0xa7; 16]),
                        &common::scope(),
                        branch_source_bytes,
                        Some("plans/migration.adoc"),
                    ),
                    assertion_draft(
                        branch_assertion_id,
                        first_assertion_rev,
                        None,
                        mneme_core::fixtures::entity_id(),
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "planner",
                        mneme_core::ValidTime::between(t201, t400).expect("disjoint interval"),
                        &[branch_evidence_id],
                    ),
                    evidence_draft(
                        branch_evidence_id,
                        mneme_core::RevisionId::from_bytes([0xa8; 16]),
                        branch_assertion_id,
                        branch_source_id,
                    ),
                ],
                source_blobs: vec![common::source_blob(branch_source_bytes)],
            },
        )
        .expect("branch commit 1");
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "planner".to_owned(),
                idempotency_key: "plan-2".to_owned(),
                records: vec![assertion_draft(
                    branch_assertion_id,
                    mneme_core::RevisionId::from_bytes([0xa9; 16]),
                    Some(first_assertion_rev),
                    mneme_core::fixtures::entity_id(),
                    "storage-engine",
                    "Postgres 17",
                    mneme_core::Lifecycle::Proposed,
                    "planner",
                    mneme_core::ValidTime::between(t201, t400).expect("disjoint interval"),
                    &[branch_evidence_id],
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit 2");

    // Before rebase: ONLY StaleBase conflict (zero competing assertions!).
    let before_rebase = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts before rebase");
    assert_eq!(before_rebase.conflicts.len(), 1);
    assert!(matches!(
        before_rebase.conflicts[0],
        mneme_store::BranchConflict::StaleBase { .. }
    ));
    assert!(
        !workspace
            .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
            .expect("stale merge refused")
            .is_merged()
    );

    // Rebase cleanly onto rev 3.
    let rebase = workspace
        .rebase_branch(branch.branch_id)
        .expect("rebase branch");
    assert!(rebase.is_rebased());
    let after_rebase = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts after rebase");
    assert!(!after_rebase.has_conflicts());

    // Merge cleanly under FailOnConflict and verify workspace integrity!
    let merged = workspace
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
        .expect("clean merge")
        .into_merged()
        .expect("merged");
    assert_eq!(merged.commit.sequence, rev3.sequence + 1);
    assert!(merged.disputed_pairs.is_empty());
    assert_eq!(
        workspace
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Merged
    );

    let snap = workspace.snapshot().expect("final snapshot");
    assert!(snap.records.iter().any(|r| r.record_id == parent_entity_id));
    let merged_assertion = snap
        .records
        .iter()
        .find(|r| r.record_id == branch_assertion_id)
        .expect("merged branch assertion");
    assert_eq!(
        merged_assertion.payload.get("value"),
        Some(&mneme_core::Value::string("Postgres 17"))
    );

    let verify = workspace.verify().expect("workspace.verify()");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn downstream_blast_radius_reports_direct_and_transitive_dependents() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());

    let peer_entity_id = mneme_core::RecordId::from_bytes([0xb0; 16]);
    let relation_id = mneme_core::RecordId::from_bytes([0xb1; 16]);
    let derivation_id = mneme_core::RecordId::from_bytes([0xb2; 16]);
    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "graph-dependents",
            vec![
                entity_draft(
                    peer_entity_id,
                    mneme_core::RevisionId::from_bytes([0xb3; 16]),
                    None,
                    "Downstream Service",
                ),
                relation_draft(
                    relation_id,
                    mneme_core::RevisionId::from_bytes([0xb4; 16]),
                    mneme_core::fixtures::entity_id(),
                    peer_entity_id,
                ),
                derivation_draft(
                    derivation_id,
                    mneme_core::RevisionId::from_bytes([0xb5; 16]),
                    mneme_core::fixtures::assertion_id(),
                    peer_entity_id,
                    base_rev,
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .expect("commit graph dependents");

    let branch = workspace
        .create_branch("entity-rename", common::scope(), rev2.revision)
        .expect("create branch");
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "editor".to_owned(),
                idempotency_key: "rename-1".to_owned(),
                records: vec![entity_draft(
                    mneme_core::fixtures::entity_id(),
                    mneme_core::RevisionId::from_bytes([0xb6; 16]),
                    Some(mneme_core::fixtures::entity().revision_id),
                    "Cedar Notes Renamed",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("commit rename on branch");

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("check conflicts");
    assert!(!report.has_conflicts());

    // Direct dependents of entity_id (depth 1): relation_id (via "from") and assertion_id (via "subject").
    assert!(report.blast_radius.iter().any(|entry| {
        entry.dependent_record_id == relation_id
            && entry.depth == 1
            && entry.via_field == "from"
            && entry.caused_by == mneme_core::fixtures::entity_id()
    }));
    assert!(report.blast_radius.iter().any(|entry| {
        entry.dependent_record_id == mneme_core::fixtures::assertion_id()
            && entry.depth == 1
            && entry.via_field == "subject"
    }));
    // Transitive dependent (depth 2): derivation_id (via "premises" from assertion_id).
    assert!(report.blast_radius.iter().any(|entry| {
        entry.dependent_record_id == derivation_id
            && entry.depth == 2
            && entry.via_field == "premises"
            && entry.caused_by == mneme_core::fixtures::assertion_id()
    }));
}

#[test]
fn historical_base_branch_sees_pinned_revision_and_rebases_cleanly_to_head() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, rev1) = setup_workspace(temp.path());

    let rev2_entity_id = mneme_core::RecordId::from_bytes([0xc0; 16]);
    let rev2 = workspace
        .commit(common::record_command(
            rev1,
            &common::scope(),
            "rev2-entity",
            vec![entity_draft(
                rev2_entity_id,
                mneme_core::RevisionId::from_bytes([0xc1; 16]),
                None,
                "Added in rev2",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    // Anchor branch at historical rev1 (before rev2).
    let branch = workspace
        .create_branch("from-rev1", common::scope(), rev1)
        .expect("create historical branch");
    let branch_entity_id = mneme_core::RecordId::from_bytes([0xc2; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "historian".to_owned(),
                idempotency_key: "hist-1".to_owned(),
                records: vec![entity_draft(
                    branch_entity_id,
                    mneme_core::RevisionId::from_bytes([0xc3; 16]),
                    None,
                    "Branch Historical Entity",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    // Before rebase: branch sees rev1 + branch entity, NOT rev2 entity.
    let before = workspace
        .branch_snapshot(branch.branch_id)
        .expect("before rebase");
    assert!(before.get(branch_entity_id).is_some());
    assert!(before.get(rev2_entity_id).is_none());

    // Rebase advances anchor from rev1 to rev2 cleanly.
    let rebased = workspace
        .rebase_branch(branch.branch_id)
        .expect("rebase historical");
    assert!(matches!(
        rebased,
        mneme_store::RebaseOutcome::Rebased {
            ref branch,
            previous_base_revision,
            ..
        } if branch.base_revision == rev2.revision && previous_base_revision == rev1
    ));

    let after = workspace
        .branch_snapshot(branch.branch_id)
        .expect("after rebase");
    assert!(after.get(branch_entity_id).is_some());
    assert!(after.get(rev2_entity_id).is_some());
}

#[test]
fn concurrent_non_assertion_entity_edit_refuses_under_both_merge_policies() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let base_entity_rev = mneme_core::fixtures::entity().revision_id;

    let branch = workspace
        .create_branch("entity-conflict", common::scope(), base_rev)
        .expect("create branch");

    workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "parent-rename",
            vec![entity_draft(
                entity_id,
                mneme_core::RevisionId::from_bytes([0xd0; 16]),
                Some(base_entity_rev),
                "Parent Label",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent rename");

    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-editor".to_owned(),
                idempotency_key: "branch-rename".to_owned(),
                records: vec![entity_draft(
                    entity_id,
                    mneme_core::RevisionId::from_bytes([0xd1; 16]),
                    Some(base_entity_rev),
                    "Branch Label",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch rename");

    let conflicts = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts");
    assert!(conflicts.conflicts.iter().any(|c| matches!(
        c,
        mneme_store::BranchConflict::ConcurrentRecordEdit {
            record_id,
            kind: mneme_core::RecordKind::Entity,
            ..
        } if *record_id == entity_id
    )));

    assert!(
        !workspace
            .rebase_branch(branch.branch_id)
            .expect("rebase")
            .is_rebased()
    );
    assert!(
        !workspace
            .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
            .expect("merge fail-on-conflict")
            .is_merged()
    );
    assert!(
        !workspace
            .merge_branch(branch.branch_id, mneme_store::MergePolicy::MarkDisputed)
            .expect("merge mark-disputed")
            .is_merged()
    );
}

#[test]
fn branch_source_bytes_refuses_foreign_scope_live_forgotten_and_punctured_digests() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, rev1) = setup_workspace(temp.path());
    let scope_a = common::scope();
    let scope_b =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("scope b");
    let scope_c =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "secret-c").expect("scope c");

    // Commit a live source in Scope B.
    let scope_b_source_id = mneme_core::RecordId::from_bytes([0xe0; 16]);
    let scope_b_bytes = b"Scope B private document bytes";
    let scope_b_digest = mneme_core::ContentDigest::of_source_bytes(scope_b_bytes);
    let rev2 = workspace
        .commit(common::record_command(
            rev1,
            &scope_b,
            "scope-b-src",
            vec![common::retained_source_record(
                scope_b_source_id,
                mneme_core::RevisionId::from_bytes([0xe1; 16]),
                &scope_b,
                scope_b_bytes,
                Some("birch/note.adoc"),
            )],
            vec![common::source_blob(scope_b_bytes)],
            Vec::new(),
        ))
        .expect("commit scope b source");

    // Commit an encrypted source in Scope C.
    workspace
        .enable_scope_encryption(&scope_c)
        .expect("enable scope c encryption");
    let scope_c_source_id = mneme_core::RecordId::from_bytes([0xe2; 16]);
    let scope_c_bytes = b"Scope C encrypted document bytes";
    let scope_c_digest = mneme_core::ContentDigest::of_source_bytes(scope_c_bytes);
    let rev3 = workspace
        .commit(common::record_command(
            rev2.revision,
            &scope_c,
            "scope-c-src",
            vec![common::retained_source_record(
                scope_c_source_id,
                mneme_core::RevisionId::from_bytes([0xe3; 16]),
                &scope_c,
                scope_c_bytes,
                Some("secret/note.adoc"),
            )],
            vec![common::source_blob(scope_c_bytes)],
            Vec::new(),
        ))
        .expect("commit scope c source");

    // Open a branch in Scope A at rev3.
    let branch_a = workspace
        .create_branch("scope-a-branch", scope_a, rev3.revision)
        .expect("create scope a branch");

    // Scope A branch can read its own Scope A source digest.
    let scope_a_digest =
        mneme_core::ContentDigest::of_source_bytes(mneme_core::fixtures::SOURCE_TEXT.as_bytes());
    assert_eq!(
        workspace
            .branch_source_bytes(branch_a.branch_id, scope_a_digest)
            .expect("own scope digest"),
        mneme_core::fixtures::SOURCE_TEXT.as_bytes()
    );

    // Scope A branch MUST NOT read Scope B's live digest.
    assert!(matches!(
        workspace.branch_source_bytes(branch_a.branch_id, scope_b_digest),
        Err(mneme_store::Failure::MissingSource { .. })
    ));

    // Scope B forgets its source (blob still on disk prior to purge); Scope A still MUST NOT read it.
    let next_gen = workspace.eligibility_generation().expect("gen") + 1;
    let retention =
        common::forget_content_barrier(scope_b_source_id, scope_b_bytes, next_gen, "forget-b");
    let mut forget_cmd = common::audit_barrier_command(rev3.revision, "forget-b-cmd", retention);
    forget_cmd.scope = scope_b.clone();
    workspace.commit(forget_cmd).expect("commit scope b forget");
    assert!(matches!(
        workspace.branch_source_bytes(branch_a.branch_id, scope_b_digest),
        Err(mneme_store::Failure::MissingSource { .. })
    ));

    // Scope C punctures its source blob; Scope A MUST NOT read Scope C's digest either.
    let key_slot = mneme_store::PuncturableTree::open_existing(temp.path(), &scope_c)
        .expect("open tree")
        .expect("tree")
        .slot_for_digest(scope_c_digest)
        .expect("slot lookup")
        .expect("bound slot");
    let cur_gen = workspace.eligibility_generation().expect("gen");
    workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope_c.clone(),
            key_slot,
            generation: cur_gen,
            digest: Some(scope_c_digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture scope c");
    assert!(
        workspace
            .branch_source_bytes(branch_a.branch_id, scope_c_digest)
            .is_err()
    );
}

#[test]
fn merge_branch_is_atomic_across_fault_and_prevents_double_merge_or_post_merge_commit() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let branch = workspace
        .create_branch("atomic-merge", common::scope(), base_rev)
        .expect("create branch");
    let entity_id = mneme_core::RecordId::from_bytes([0xe8; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "merger".to_owned(),
                idempotency_key: "atomic-1".to_owned(),
                records: vec![entity_draft(
                    entity_id,
                    mneme_core::RevisionId::from_bytes([0xe9; 16]),
                    None,
                    "Atomic Entity",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");
    drop(workspace);

    // Inject a fault right before the single atomic SQLite commit transaction.
    let mut faulty = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(2_000),
            )),
            faults: Box::new(mneme_store::FaultAt(
                mneme_store::FaultPoint::BeforeCommitTransaction,
            )),
        },
    )
    .expect("open faulty workspace");
    let failed = faulty.merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict);
    assert!(matches!(
        failed,
        Err(mneme_store::Failure::InjectedFault(
            mneme_store::FaultPoint::BeforeCommitTransaction
        ))
    ));
    assert_eq!(faulty.current_revision().expect("rev"), base_rev);
    assert_eq!(
        faulty
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );
    drop(faulty);

    // Retry with FaultPoint::AfterCommit: the single IMMEDIATE transaction commits BOTH parent
    // revision AND `state = merged` atomically, so crash/retry can never double-merge.
    let mut after_commit_faulty = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(3_000),
            )),
            faults: Box::new(mneme_store::FaultAt(mneme_store::FaultPoint::AfterCommit)),
        },
    )
    .expect("open after-commit faulty workspace");
    let after_fault = after_commit_faulty
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict);
    assert!(matches!(
        after_fault,
        Err(mneme_store::Failure::InjectedFault(
            mneme_store::FaultPoint::AfterCommit
        ))
    ));
    drop(after_commit_faulty);

    // Reopen cleanly and recover staged orphan blobs from the simulated crash:
    // parent head advanced AND `branches.state` is ALREADY `Merged` atomically!
    let mut clean = common::open(temp.path(), 4_000);
    clean.recover().expect("recover after simulated crash");
    assert_ne!(clean.current_revision().expect("rev"), base_rev);
    assert_eq!(
        clean
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Merged
    );

    // Double-merge, post-merge branch commit, and post-merge rebase are all refused.
    assert!(
        clean
            .merge_branch(branch.branch_id, mneme_store::MergePolicy::FailOnConflict)
            .is_err()
    );
    assert!(
        clean
            .commit_on_branch(
                branch.branch_id,
                mneme_store::BranchCommitCommand {
                    actor: "merger".to_owned(),
                    idempotency_key: "post-merge".to_owned(),
                    records: Vec::new(),
                    source_blobs: Vec::new(),
                },
            )
            .is_err()
    );
    assert!(clean.rebase_branch(branch.branch_id).is_err());

    let verify = clean.verify().expect("verify");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn commit_on_branch_refuses_punctured_digest_with_cryptographically_erased() {
    let temp = tempfile::tempdir().expect("tempdir");
    let scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "puncture-commit").expect("scope");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), common::config(1_000)).expect("create");
    workspace
        .enable_scope_encryption(&scope)
        .expect("enable encryption");
    let genesis = workspace.current_revision().expect("genesis");
    let source_bytes = b"Punctured secret bytes that must never be staged on branch";
    let source_digest = mneme_core::ContentDigest::of_source_bytes(source_bytes);
    let committed = workspace
        .commit(common::record_command(
            genesis,
            &scope,
            "sealed-src",
            vec![common::retained_source_record(
                mneme_core::RecordId::from_bytes([0xee; 16]),
                mneme_core::RevisionId::from_bytes([0xef; 16]),
                &scope,
                source_bytes,
                Some("secret/punctured.adoc"),
            )],
            vec![common::source_blob(source_bytes)],
            Vec::new(),
        ))
        .expect("commit sealed source");

    let key_slot = mneme_store::PuncturableTree::open_existing(temp.path(), &scope)
        .expect("open tree")
        .expect("tree")
        .slot_for_digest(source_digest)
        .expect("slot lookup")
        .expect("bound slot");
    let generation = workspace.eligibility_generation().expect("gen");
    workspace
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: scope.clone(),
            key_slot,
            generation,
            digest: Some(source_digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture source digest");

    // Branch anchored at genesis attempts to commit the punctured digest.
    let branch = workspace
        .create_branch("try-punctured", scope.clone(), genesis)
        .expect("create branch");
    let result = workspace.commit_on_branch(
        branch.branch_id,
        mneme_store::BranchCommitCommand {
            actor: "attacker".to_owned(),
            idempotency_key: "restage-punctured".to_owned(),
            records: vec![common::retained_source_record(
                mneme_core::RecordId::from_bytes([0xf0; 16]),
                mneme_core::RevisionId::from_bytes([0xf1; 16]),
                &scope,
                source_bytes,
                Some("secret/replay.adoc"),
            )],
            source_blobs: vec![common::source_blob(source_bytes)],
        },
    );
    assert!(matches!(
        result,
        Err(mneme_store::Failure::CryptographicallyErased { .. })
    ));
    let _ = committed;
}

#[test]
fn mark_disputed_same_id_split_retargets_all_branch_record_kinds() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let assertion_id = mneme_core::fixtures::assertion_id();
    let base_assertion_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    let branch = workspace
        .create_branch("split-retarget", common::scope(), base_rev)
        .expect("create branch");

    // Parent concurrently updates assertion_id to RocksDB.
    workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "parent-rocksdb-split",
            vec![assertion_draft(
                assertion_id,
                mneme_core::RevisionId::from_bytes([0xf2; 16]),
                Some(base_assertion_rev),
                mneme_core::fixtures::entity_id(),
                "storage-engine",
                "RocksDB",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent commit");

    // Branch concurrently updates assertion_id to Postgres AND adds BOTH a branch Evidence
    // and a branch Derivation referencing assertion_id.
    let branch_evidence_id = mneme_core::RecordId::from_bytes([0xf3; 16]);
    let branch_derivation_id = mneme_core::RecordId::from_bytes([0xf4; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-author".to_owned(),
                idempotency_key: "split-retarget-1".to_owned(),
                records: vec![
                    assertion_draft(
                        assertion_id,
                        mneme_core::RevisionId::from_bytes([0xf5; 16]),
                        Some(base_assertion_rev),
                        mneme_core::fixtures::entity_id(),
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "branch-author",
                        mneme_core::ValidTime::always(),
                        &[branch_evidence_id],
                    ),
                    evidence_draft(
                        branch_evidence_id,
                        mneme_core::RevisionId::from_bytes([0xf6; 16]),
                        assertion_id,
                        mneme_core::fixtures::source_revision_id(),
                    ),
                    derivation_draft(
                        branch_derivation_id,
                        mneme_core::RevisionId::from_bytes([0xf7; 16]),
                        assertion_id,
                        mneme_core::fixtures::entity_id(),
                        base_rev,
                    ),
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    let merged = workspace
        .merge_branch(branch.branch_id, mneme_store::MergePolicy::MarkDisputed)
        .expect("merge mark-disputed")
        .into_merged()
        .expect("merged");
    let split_id = merged.disputed_pairs[0].branch_record_id;
    assert_ne!(split_id, assertion_id);

    let snap = workspace.snapshot().expect("snapshot");
    let expected_ref =
        mneme_core::Reference::local(split_id, mneme_core::RecordKind::Assertion).to_value();

    let ev = snap
        .records
        .iter()
        .find(|r| r.record_id == branch_evidence_id)
        .expect("branch evidence");
    assert_eq!(ev.payload.get("assertion"), Some(&expected_ref));

    let deriv = snap
        .records
        .iter()
        .find(|r| r.record_id == branch_derivation_id)
        .expect("branch derivation");
    assert_eq!(
        deriv.payload.get("premises"),
        Some(&mneme_core::Value::set([expected_ref]))
    );

    let verify = workspace.verify().expect("verify");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn per_scope_branch_name_uniqueness_and_legacy_schema_migration() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let scope_a = common::scope();
    let scope_b =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("scope b");
    let scope_c =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "aspen").expect("scope c");

    // Scope A and Scope B can independently create branches with the exact same name.
    let branch_a = workspace
        .create_branch("feature-x", scope_a.clone(), base_rev)
        .expect("create feature-x in scope A");
    let branch_b = workspace
        .create_branch("feature-x", scope_b.clone(), base_rev)
        .expect("create feature-x in scope B");
    assert_ne!(branch_a.branch_id, branch_b.branch_id);
    assert_eq!(branch_a.scope, scope_a);
    assert_eq!(branch_b.scope, scope_b);

    // Duplicate within the same scope is still rejected.
    assert!(matches!(
        workspace.create_branch("feature-x", scope_a.clone(), base_rev),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // branch_by_name_in_scope strictly isolates scopes.
    assert_eq!(
        workspace
            .branch_by_name_in_scope(&scope_a, "feature-x")
            .expect("lookup scope A"),
        Some(branch_a.clone())
    );
    assert_eq!(
        workspace
            .branch_by_name_in_scope(&scope_b, "feature-x")
            .expect("lookup scope B"),
        Some(branch_b.clone())
    );
    assert_eq!(
        workspace
            .branch_by_name_in_scope(&scope_c, "feature-x")
            .expect("lookup scope C"),
        None
    );

    // Commit on branch_a so child tables (branch_commits, branch_records) have FK rows.
    let spec_entity_id = mneme_core::RecordId::from_bytes([0x1a; 16]);
    workspace
        .commit_on_branch(
            branch_a.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "scope-a-author".to_owned(),
                idempotency_key: "mig-1".to_owned(),
                records: vec![entity_draft(
                    spec_entity_id,
                    mneme_core::RevisionId::from_bytes([0x1b; 16]),
                    None,
                    "Survives Schema Migration",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("commit on branch_a");
    assert!(
        workspace
            .delete_branch(branch_b.branch_id)
            .expect("delete b")
    );
    drop(workspace);

    // Simulate a legacy database that had global `name TEXT NOT NULL UNIQUE` on `branches`.
    let ledger_path = temp.path().join(mneme_store::LEDGER_FILE);
    {
        let conn = rusqlite::Connection::open(&ledger_path).expect("open raw sqlite");
        conn.pragma_update(None, "foreign_keys", "OFF")
            .expect("fk off");
        conn.execute_batch(
            "CREATE TABLE branches_legacy (
                 branch_id BLOB PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 scope TEXT NOT NULL,
                 base_revision BLOB NOT NULL,
                 base_sequence INTEGER NOT NULL,
                 base_eligibility_generation INTEGER NOT NULL,
                 head_sequence INTEGER NOT NULL,
                 created_at_ns INTEGER NOT NULL,
                 updated_at_ns INTEGER NOT NULL,
                 state TEXT NOT NULL
             );
             INSERT INTO branches_legacy SELECT * FROM branches;
             DROP TABLE branches;
             ALTER TABLE branches_legacy RENAME TO branches;",
        )
        .expect("rewrite to legacy schema");
        conn.pragma_update(None, "foreign_keys", "ON")
            .expect("fk on");
    }

    // Reopening migrates transparently while preserving existing branch & speculative records.
    let mut reopened = common::open(temp.path(), 2_000);
    let preserved = reopened
        .branch_by_name_in_scope(&scope_a, "feature-x")
        .expect("lookup after migration")
        .expect("branch_a preserved");
    assert_eq!(preserved.branch_id, branch_a.branch_id);
    assert_eq!(preserved.head_sequence, 1);
    let snap = reopened
        .branch_snapshot(branch_a.branch_id)
        .expect("snapshot after migration");
    assert!(snap.get(spec_entity_id).is_some());

    // After migration, Scope B can create its own `"feature-x"` cleanly.
    let branch_b2 = reopened
        .create_branch("feature-x", scope_b.clone(), base_rev)
        .expect("scope B creates feature-x after migration");
    assert_eq!(
        reopened
            .branch_by_name_in_scope(&scope_b, "feature-x")
            .expect("lookup B after migration"),
        Some(branch_b2)
    );
    let verify = reopened.verify().expect("verify after migration");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
}

#[test]
fn merge_with_resolutions_keep_parent_and_take_branch_for_same_and_distinct_ids() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let base_entity_rev = mneme_core::fixtures::entity().revision_id;
    let parent_assertion_id = mneme_core::fixtures::assertion_id();
    let base_assertion_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    // 1. Distinct-ID CompetingAssertion resolved as KeepParent: omits competing branch
    //    assertion + its supporting branch-only evidence/source, while keeping unrelated records.
    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "accept-sqlite",
            vec![assertion_draft(
                parent_assertion_id,
                mneme_core::RevisionId::from_bytes([0x20; 16]),
                Some(base_assertion_rev),
                entity_id,
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    let keep_branch = workspace
        .create_branch("keep-parent-branch", common::scope(), rev2.revision)
        .expect("create keep branch");
    let keep_branch_assertion = mneme_core::RecordId::from_bytes([0x21; 16]);
    let keep_branch_evidence = mneme_core::RecordId::from_bytes([0x22; 16]);
    let keep_branch_source = mneme_core::RecordId::from_bytes([0x23; 16]);
    let keep_unrelated_entity = mneme_core::RecordId::from_bytes([0x24; 16]);
    let keep_source_bytes = b"Omitted branch source supporting rejected Postgres claim";
    workspace
        .commit_on_branch(
            keep_branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-author".to_owned(),
                idempotency_key: "kp-1".to_owned(),
                records: vec![
                    common::retained_source_record(
                        keep_branch_source,
                        mneme_core::RevisionId::from_bytes([0x25; 16]),
                        &common::scope(),
                        keep_source_bytes,
                        Some("notes/rejected.adoc"),
                    ),
                    assertion_draft(
                        keep_branch_assertion,
                        mneme_core::RevisionId::from_bytes([0x26; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "branch-author",
                        mneme_core::ValidTime::always(),
                        &[keep_branch_evidence],
                    ),
                    evidence_draft(
                        keep_branch_evidence,
                        mneme_core::RevisionId::from_bytes([0x27; 16]),
                        keep_branch_assertion,
                        keep_branch_source,
                    ),
                    entity_draft(
                        keep_unrelated_entity,
                        mneme_core::RevisionId::from_bytes([0x28; 16]),
                        None,
                        "Unrelated Survivor",
                    ),
                ],
                source_blobs: vec![common::source_blob(keep_source_bytes)],
            },
        )
        .expect("commit on keep branch");

    let report = workspace
        .check_branch_conflicts(keep_branch.branch_id)
        .expect("conflicts");
    let competing_cid = report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing conflict")
        .conflict_id();
    let mut resolutions = std::collections::BTreeMap::new();
    resolutions.insert(competing_cid, mneme_store::ConflictChoice::KeepParent);

    let seq_before = workspace.status().expect("status").sequence;
    let merged_keep = workspace
        .merge_branch_with_resolutions(
            keep_branch.branch_id,
            "resolver",
            &resolutions,
            Some("merge-kp-1".to_owned()),
        )
        .expect("merge keep-parent")
        .into_merged()
        .expect("expected merged");
    assert_eq!(merged_keep.commit.sequence, seq_before + 1);
    assert_eq!(merged_keep.merged_record_count, 1);
    let snap = workspace.snapshot().expect("snap after keep-parent");
    assert!(
        snap.records
            .iter()
            .any(|r| r.record_id == keep_unrelated_entity)
    );
    assert!(
        snap.records
            .iter()
            .all(|r| r.record_id != keep_branch_assertion)
    );
    assert!(
        snap.records
            .iter()
            .all(|r| r.record_id != keep_branch_evidence)
    );
    assert!(
        snap.records
            .iter()
            .all(|r| r.record_id != keep_branch_source)
    );
    let parent_after_keep = snap
        .records
        .iter()
        .find(|r| r.record_id == parent_assertion_id)
        .expect("parent assertion intact");
    assert_eq!(
        parent_after_keep.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Accepted)
    );
    assert_eq!(
        parent_after_keep.payload.get("value"),
        Some(&mneme_core::Value::string("SQLite"))
    );

    // 2. Distinct-ID CompetingAssertion resolved as TakeBranch: promotes branch assertion AND
    //    emits attributed Lifecycle::Retracted + RecordKind::Decision in ONE atomic commit.
    let take_base = workspace.current_revision().expect("take base");
    let take_branch = workspace
        .create_branch("take-branch-distinct", common::scope(), take_base)
        .expect("create take branch");
    let take_branch_assertion = mneme_core::RecordId::from_bytes([0x29; 16]);
    let take_branch_evidence = mneme_core::RecordId::from_bytes([0x2a; 16]);
    let take_branch_source = mneme_core::RecordId::from_bytes([0x2b; 16]);
    let take_source_bytes = b"Evidence backing DuckDB replacement";
    workspace
        .commit_on_branch(
            take_branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "duckdb-author".to_owned(),
                idempotency_key: "tb-1".to_owned(),
                records: vec![
                    common::retained_source_record(
                        take_branch_source,
                        mneme_core::RevisionId::from_bytes([0x2c; 16]),
                        &common::scope(),
                        take_source_bytes,
                        Some("notes/duckdb.adoc"),
                    ),
                    assertion_draft(
                        take_branch_assertion,
                        mneme_core::RevisionId::from_bytes([0x2d; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "DuckDB",
                        mneme_core::Lifecycle::Proposed,
                        "duckdb-author",
                        mneme_core::ValidTime::always(),
                        &[take_branch_evidence],
                    ),
                    evidence_draft(
                        take_branch_evidence,
                        mneme_core::RevisionId::from_bytes([0x2e; 16]),
                        take_branch_assertion,
                        take_branch_source,
                    ),
                ],
                source_blobs: vec![common::source_blob(take_source_bytes)],
            },
        )
        .expect("commit on take branch");

    let take_report = workspace
        .check_branch_conflicts(take_branch.branch_id)
        .expect("take conflicts");
    let take_cid = take_report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing conflict")
        .conflict_id();
    let mut take_resolutions = std::collections::BTreeMap::new();
    take_resolutions.insert(take_cid, mneme_store::ConflictChoice::TakeBranch);

    let seq_before_take = workspace.status().expect("status").sequence;
    let merged_take = workspace
        .merge_branch_with_resolutions(
            take_branch.branch_id,
            "release-manager",
            &take_resolutions,
            Some("merge-tb-1".to_owned()),
        )
        .expect("merge take-branch")
        .into_merged()
        .expect("merged take");
    assert_eq!(merged_take.commit.sequence, seq_before_take + 1);
    assert_eq!(
        workspace
            .branch(take_branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Merged
    );

    let snap_after_take = workspace.snapshot().expect("snap after take");
    let retracted_parent = snap_after_take
        .records
        .iter()
        .find(|r| r.record_id == parent_assertion_id)
        .expect("parent assertion retracted");
    assert_eq!(
        retracted_parent.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Retracted)
    );
    let decision_ref = retracted_parent
        .payload
        .get("decision")
        .expect("retraction decision reference");
    let decision_id = mneme_core::Reference::from_value(decision_ref, &mneme_core::Path::root())
        .expect("parse decision ref")
        .target()
        .expect("decision target");
    let decision_record = snap_after_take
        .records
        .iter()
        .find(|r| r.record_id == decision_id)
        .expect("decision record committed atomically");
    assert_eq!(decision_record.kind, mneme_core::RecordKind::Decision);
    assert_eq!(
        decision_record.payload.get("actor"),
        Some(&mneme_core::Value::string("release-manager"))
    );
    assert_eq!(
        decision_record.payload.get("outcome"),
        Some(&mneme_core::Value::symbol("retracted"))
    );
    let promoted = snap_after_take
        .records
        .iter()
        .find(|r| r.record_id == take_branch_assertion)
        .expect("branch assertion promoted");
    assert_eq!(
        promoted.payload.get("value"),
        Some(&mneme_core::Value::string("DuckDB"))
    );
    assert_eq!(
        promoted.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Proposed)
    );

    // 3. Same-ID ConcurrentRecordEdit resolved as TakeBranch updates predecessor cleanly.
    let same_base = workspace.current_revision().expect("same base");
    let same_branch = workspace
        .create_branch("same-id-take", common::scope(), same_base)
        .expect("create same-id branch");
    let parent_entity_rev = mneme_core::RevisionId::from_bytes([0x2f; 16]);
    workspace
        .commit(common::record_command(
            same_base,
            &common::scope(),
            "parent-entity-edit",
            vec![entity_draft(
                entity_id,
                parent_entity_rev,
                Some(base_entity_rev),
                "Parent Entity Name",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent entity edit");
    workspace
        .commit_on_branch(
            same_branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-editor".to_owned(),
                idempotency_key: "same-1".to_owned(),
                records: vec![entity_draft(
                    entity_id,
                    mneme_core::RevisionId::from_bytes([0x30; 16]),
                    Some(base_entity_rev),
                    "Branch Entity Name",
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch entity edit");

    let same_report = workspace
        .check_branch_conflicts(same_branch.branch_id)
        .expect("same conflicts");
    let concurrent_cid = same_report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::ConcurrentRecordEdit { .. }))
        .expect("concurrent edit")
        .conflict_id();
    let mut same_resolutions = std::collections::BTreeMap::new();
    same_resolutions.insert(concurrent_cid, mneme_store::ConflictChoice::TakeBranch);
    let merged_same = workspace
        .merge_branch_with_resolutions(
            same_branch.branch_id,
            "branch-editor",
            &same_resolutions,
            None,
        )
        .expect("merge same-id take-branch")
        .into_merged()
        .expect("merged same-id");
    assert_eq!(merged_same.merged_record_count, 1);
    let updated_entity = workspace
        .current_record(entity_id)
        .expect("current entity")
        .expect("entity exists");
    assert_eq!(updated_entity.predecessor, Some(parent_entity_rev));
    assert_eq!(
        updated_entity.payload.get("label"),
        Some(&mneme_core::Value::string("Branch Entity Name"))
    );

    let verify = workspace.verify().expect("verify");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn merge_with_resolutions_mixed_concurrent_and_competing_in_one_atomic_tx() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());

    // Seed parent with two entities and four assertions to exercise EVERY resolution mode together.
    let entity_take = mneme_core::RecordId::from_bytes([0x31; 16]);
    let entity_keep = mneme_core::RecordId::from_bytes([0x32; 16]);
    let entity_take_base_rev = mneme_core::RevisionId::from_bytes([0x33; 16]);
    let entity_keep_base_rev = mneme_core::RevisionId::from_bytes([0x34; 16]);

    let p_storage = mneme_core::RecordId::from_bytes([0x35; 16]);
    let p_cache = mneme_core::RecordId::from_bytes([0x36; 16]);
    let p_query = mneme_core::RecordId::from_bytes([0x37; 16]);
    let p_repl = mneme_core::RecordId::from_bytes([0x38; 16]);
    let p_repl_base_rev = mneme_core::RevisionId::from_bytes([0x39; 16]);

    let seed = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "mixed-seed",
            vec![
                entity_draft(entity_take, entity_take_base_rev, None, "Entity Take v0"),
                entity_draft(entity_keep, entity_keep_base_rev, None, "Entity Keep v0"),
                assertion_draft(
                    p_storage,
                    mneme_core::RevisionId::from_bytes([0x3a; 16]),
                    None,
                    entity_take,
                    "storage-engine",
                    "SQLite",
                    mneme_core::Lifecycle::Accepted,
                    "parent-author",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                ),
                assertion_draft(
                    p_cache,
                    mneme_core::RevisionId::from_bytes([0x3b; 16]),
                    None,
                    entity_take,
                    "cache-layer",
                    "Redis",
                    mneme_core::Lifecycle::Accepted,
                    "parent-author",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                ),
                assertion_draft(
                    p_query,
                    mneme_core::RevisionId::from_bytes([0x3c; 16]),
                    None,
                    entity_take,
                    "query-lang",
                    "Datalog",
                    mneme_core::Lifecycle::Accepted,
                    "parent-author",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                ),
                assertion_draft(
                    p_repl,
                    p_repl_base_rev,
                    None,
                    entity_take,
                    "replication-mode",
                    "SingleLeader",
                    mneme_core::Lifecycle::Accepted,
                    "parent-author",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .expect("seed commit");

    let branch = workspace
        .create_branch("mixed-pr", common::scope(), seed.revision)
        .expect("create mixed branch");

    // Parent concurrently updates entity_take, entity_keep, and p_repl.
    let entity_take_parent_rev = mneme_core::RevisionId::from_bytes([0x3d; 16]);
    let parent_advance = workspace
        .commit(common::record_command(
            seed.revision,
            &common::scope(),
            "mixed-parent-concurrent",
            vec![
                entity_draft(
                    entity_take,
                    entity_take_parent_rev,
                    Some(entity_take_base_rev),
                    "Entity Take Parent",
                ),
                entity_draft(
                    entity_keep,
                    mneme_core::RevisionId::from_bytes([0x3e; 16]),
                    Some(entity_keep_base_rev),
                    "Entity Keep Parent",
                ),
                assertion_draft(
                    p_repl,
                    mneme_core::RevisionId::from_bytes([0x3f; 16]),
                    Some(p_repl_base_rev),
                    entity_take,
                    "replication-mode",
                    "Raft",
                    mneme_core::Lifecycle::Accepted,
                    "parent-ops",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                ),
            ],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent concurrent commit");

    // Branch commits:
    // - Concurrent edit on entity_take (-> TakeBranch)
    // - Concurrent edit on entity_keep (-> KeepParent)
    // - Distinct competing assertion b_storage (-> TakeBranch)
    // - Distinct competing assertion b_cache + evidence + source (-> KeepParent)
    // - Distinct competing assertion b_query (-> MarkDisputed)
    // - Same-ID competing assertion p_repl + branch evidence + branch derivation (-> MarkDisputed + retarget)
    let b_storage = mneme_core::RecordId::from_bytes([0x40; 16]);
    let b_cache = mneme_core::RecordId::from_bytes([0x41; 16]);
    let b_cache_ev = mneme_core::RecordId::from_bytes([0x42; 16]);
    let b_cache_src = mneme_core::RecordId::from_bytes([0x43; 16]);
    let b_cache_bytes = b"Memcached benchmark omitted on keep-parent";
    let b_query = mneme_core::RecordId::from_bytes([0x44; 16]);
    let b_repl_ev = mneme_core::RecordId::from_bytes([0x45; 16]);
    let b_repl_deriv = mneme_core::RecordId::from_bytes([0x46; 16]);

    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "mixed-author".to_owned(),
                idempotency_key: "mixed-b1".to_owned(),
                records: vec![
                    entity_draft(
                        entity_take,
                        mneme_core::RevisionId::from_bytes([0x47; 16]),
                        Some(entity_take_base_rev),
                        "Entity Take Branch",
                    ),
                    entity_draft(
                        entity_keep,
                        mneme_core::RevisionId::from_bytes([0x48; 16]),
                        Some(entity_keep_base_rev),
                        "Entity Keep Branch",
                    ),
                    assertion_draft(
                        b_storage,
                        mneme_core::RevisionId::from_bytes([0x49; 16]),
                        None,
                        entity_take,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "mixed-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    common::retained_source_record(
                        b_cache_src,
                        mneme_core::RevisionId::from_bytes([0x4a; 16]),
                        &common::scope(),
                        b_cache_bytes,
                        Some("notes/memcached.adoc"),
                    ),
                    assertion_draft(
                        b_cache,
                        mneme_core::RevisionId::from_bytes([0x4b; 16]),
                        None,
                        entity_take,
                        "cache-layer",
                        "Memcached",
                        mneme_core::Lifecycle::Proposed,
                        "mixed-author",
                        mneme_core::ValidTime::always(),
                        &[b_cache_ev],
                    ),
                    evidence_draft(
                        b_cache_ev,
                        mneme_core::RevisionId::from_bytes([0x4c; 16]),
                        b_cache,
                        b_cache_src,
                    ),
                    assertion_draft(
                        b_query,
                        mneme_core::RevisionId::from_bytes([0x4d; 16]),
                        None,
                        entity_take,
                        "query-lang",
                        "Prolog",
                        mneme_core::Lifecycle::Proposed,
                        "mixed-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    assertion_draft(
                        p_repl,
                        mneme_core::RevisionId::from_bytes([0x4e; 16]),
                        Some(p_repl_base_rev),
                        entity_take,
                        "replication-mode",
                        "MerkleCRDT",
                        mneme_core::Lifecycle::Proposed,
                        "mixed-author",
                        mneme_core::ValidTime::always(),
                        &[b_repl_ev],
                    ),
                    evidence_draft(
                        b_repl_ev,
                        mneme_core::RevisionId::from_bytes([0x4f; 16]),
                        p_repl,
                        mneme_core::fixtures::source_revision_id(),
                    ),
                    derivation_draft(
                        b_repl_deriv,
                        mneme_core::RevisionId::from_bytes([0x50; 16]),
                        p_repl,
                        entity_take,
                        seed.revision,
                    ),
                ],
                source_blobs: vec![common::source_blob(b_cache_bytes)],
            },
        )
        .expect("mixed branch commit");

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("mixed conflicts");
    let mut resolutions = std::collections::BTreeMap::new();
    for conflict in &report.conflicts {
        if !conflict.is_semantic() {
            continue;
        }
        let choice = match conflict {
            mneme_store::BranchConflict::ConcurrentRecordEdit { record_id, .. }
                if *record_id == entity_take =>
            {
                Some(mneme_store::ConflictChoice::TakeBranch)
            }
            mneme_store::BranchConflict::ConcurrentRecordEdit { record_id, .. }
                if *record_id == entity_keep =>
            {
                Some(mneme_store::ConflictChoice::KeepParent)
            }
            mneme_store::BranchConflict::CompetingAssertion {
                branch_record_id, ..
            } if *branch_record_id == b_storage => Some(mneme_store::ConflictChoice::TakeBranch),
            mneme_store::BranchConflict::CompetingAssertion {
                branch_record_id, ..
            } if *branch_record_id == b_cache => Some(mneme_store::ConflictChoice::KeepParent),
            mneme_store::BranchConflict::CompetingAssertion {
                branch_record_id, ..
            } if *branch_record_id == b_query || *branch_record_id == p_repl => {
                Some(mneme_store::ConflictChoice::MarkDisputed)
            }
            _ => None,
        };
        let choice = choice.expect("unexpected semantic conflict");
        resolutions.insert(conflict.conflict_id(), choice);
    }
    assert_eq!(resolutions.len(), 6);

    let merged = workspace
        .merge_branch_with_resolutions(
            branch.branch_id,
            "mixed-merger",
            &resolutions,
            Some("mixed-atomic-merge".to_owned()),
        )
        .expect("mixed atomic merge")
        .into_merged()
        .expect("expected merged");

    // ONE single atomic parent commit!
    assert_eq!(merged.commit.sequence, parent_advance.sequence + 1);
    assert_eq!(merged.policy, mneme_store::MergePolicy::MarkDisputed);
    assert_eq!(merged.disputed_pairs.len(), 2);
    assert_eq!(
        workspace
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Merged
    );

    let snap = workspace.snapshot().expect("final snap");
    // entity_take took branch with predecessor = parent's rev.
    let e_take = snap
        .records
        .iter()
        .find(|r| r.record_id == entity_take)
        .expect("entity_take");
    assert_eq!(
        e_take.payload.get("label"),
        Some(&mneme_core::Value::string("Entity Take Branch"))
    );
    assert_eq!(e_take.predecessor, Some(entity_take_parent_rev));

    // entity_keep stayed parent's version.
    let e_keep = snap
        .records
        .iter()
        .find(|r| r.record_id == entity_keep)
        .expect("entity_keep");
    assert_eq!(
        e_keep.payload.get("label"),
        Some(&mneme_core::Value::string("Entity Keep Parent"))
    );

    // storage-engine: p_storage retracted with Decision, b_storage promoted active.
    let p_storage_rec = snap
        .records
        .iter()
        .find(|r| r.record_id == p_storage)
        .expect("p_storage");
    assert_eq!(
        p_storage_rec.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Retracted)
    );
    assert!(p_storage_rec.payload.contains("decision"));
    let b_storage_rec = snap
        .records
        .iter()
        .find(|r| r.record_id == b_storage)
        .expect("b_storage");
    assert_eq!(
        b_storage_rec.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Proposed)
    );

    // cache-layer: p_cache untouched, b_cache + evidence + source omitted.
    let p_cache_rec = snap
        .records
        .iter()
        .find(|r| r.record_id == p_cache)
        .expect("p_cache");
    assert_eq!(
        p_cache_rec.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Accepted)
    );
    assert!(snap.records.iter().all(|r| r.record_id != b_cache));
    assert!(snap.records.iter().all(|r| r.record_id != b_cache_ev));
    assert!(snap.records.iter().all(|r| r.record_id != b_cache_src));

    // query-lang: both p_query and b_query marked Disputed.
    let p_query_rec = snap
        .records
        .iter()
        .find(|r| r.record_id == p_query)
        .expect("p_query");
    let b_query_rec = snap
        .records
        .iter()
        .find(|r| r.record_id == b_query)
        .expect("b_query");
    assert_eq!(
        p_query_rec.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );
    assert_eq!(
        b_query_rec.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Disputed)
    );

    // replication-mode: same-ID split + retargeted branch Evidence and Derivation!
    let split_pair = merged
        .disputed_pairs
        .iter()
        .find(|pair| pair.parent_record_id == p_repl)
        .expect("p_repl disputed pair");
    assert_ne!(split_pair.branch_record_id, p_repl);
    let expected_split_ref = mneme_core::Reference::local(
        split_pair.branch_record_id,
        mneme_core::RecordKind::Assertion,
    )
    .to_value();
    let repl_ev = snap
        .records
        .iter()
        .find(|r| r.record_id == b_repl_ev)
        .expect("retargeted evidence");
    assert_eq!(repl_ev.payload.get("assertion"), Some(&expected_split_ref));
    let repl_deriv = snap
        .records
        .iter()
        .find(|r| r.record_id == b_repl_deriv)
        .expect("retargeted derivation");
    assert_eq!(
        repl_deriv.payload.get("premises"),
        Some(&mneme_core::Value::set([expected_split_ref]))
    );

    let verify = workspace.verify().expect("verify mixed atomic merge");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn merge_with_resolutions_rejects_unknown_non_semantic_invalid_and_unresolved_conflicts() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let base_entity_rev = mneme_core::fixtures::entity().revision_id;
    let parent_assertion_id = mneme_core::fixtures::assertion_id();

    let branch = workspace
        .create_branch("validation-branch", common::scope(), base_rev)
        .expect("create branch");

    // Parent edits entity_id concurrently (creating StaleBase + ConcurrentRecordEdit).
    let parent_rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "val-parent-1",
            vec![entity_draft(
                entity_id,
                mneme_core::RevisionId::from_bytes([0x60; 16]),
                Some(base_entity_rev),
                "Parent Edited Entity",
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent commit");

    // Branch edits entity_id AND adds two competing assertions against parent_assertion_id.
    let comp_b1 = mneme_core::RecordId::from_bytes([0x61; 16]);
    let comp_b2 = mneme_core::RecordId::from_bytes([0x62; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "editor".to_owned(),
                idempotency_key: "val-b1".to_owned(),
                records: vec![
                    entity_draft(
                        entity_id,
                        mneme_core::RevisionId::from_bytes([0x63; 16]),
                        Some(base_entity_rev),
                        "Branch Edited Entity",
                    ),
                    assertion_draft(
                        comp_b1,
                        mneme_core::RevisionId::from_bytes([0x64; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "editor",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    assertion_draft(
                        comp_b2,
                        mneme_core::RevisionId::from_bytes([0x65; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "RocksDB",
                        mneme_core::Lifecycle::Proposed,
                        "editor",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts");
    let concurrent_cid = report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::ConcurrentRecordEdit { .. }))
        .expect("concurrent")
        .conflict_id();
    let comp1_cid = report
        .conflicts
        .iter()
        .find(|c| {
            matches!(
                c,
                mneme_store::BranchConflict::CompetingAssertion {
                    branch_record_id,
                    ..
                } if *branch_record_id == comp_b1
            )
        })
        .expect("comp1")
        .conflict_id();
    let comp2_cid = report
        .conflicts
        .iter()
        .find(|c| {
            matches!(
                c,
                mneme_store::BranchConflict::CompetingAssertion {
                    branch_record_id,
                    ..
                } if *branch_record_id == comp_b2
            )
        })
        .expect("comp2")
        .conflict_id();

    // 1. Unknown conflict ID is rejected with InvalidCommand.
    let mut bad_unknown = std::collections::BTreeMap::new();
    bad_unknown.insert(
        "competing-does-not-exist".to_owned(),
        mneme_store::ConflictChoice::TakeBranch,
    );
    assert!(matches!(
        workspace.merge_branch_with_resolutions(branch.branch_id, "editor", &bad_unknown, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // 2. Non-semantic conflict ID (`stale-base`) is rejected with InvalidCommand.
    let mut bad_non_semantic = std::collections::BTreeMap::new();
    bad_non_semantic.insert(
        "stale-base".to_owned(),
        mneme_store::ConflictChoice::TakeBranch,
    );
    assert!(matches!(
        workspace.merge_branch_with_resolutions(
            branch.branch_id,
            "editor",
            &bad_non_semantic,
            None
        ),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // 3. MarkDisputed on ConcurrentRecordEdit is rejected with InvalidCommand.
    let mut bad_mark_disputed = std::collections::BTreeMap::new();
    bad_mark_disputed.insert(
        concurrent_cid.clone(),
        mneme_store::ConflictChoice::MarkDisputed,
    );
    assert!(matches!(
        workspace.merge_branch_with_resolutions(
            branch.branch_id,
            "editor",
            &bad_mark_disputed,
            None
        ),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // 4. Contradictory parent actions on parent_assertion_id (TakeBranch vs MarkDisputed) rejected.
    let mut contradictory = std::collections::BTreeMap::new();
    contradictory.insert(
        concurrent_cid.clone(),
        mneme_store::ConflictChoice::KeepParent,
    );
    contradictory.insert(comp1_cid.clone(), mneme_store::ConflictChoice::TakeBranch);
    contradictory.insert(comp2_cid, mneme_store::ConflictChoice::MarkDisputed);
    assert!(matches!(
        workspace.merge_branch_with_resolutions(branch.branch_id, "editor", &contradictory, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // 5. Partial resolutions (missing comp2_cid) fail closed with Conflicted (no silent LWW!).
    let mut partial = std::collections::BTreeMap::new();
    partial.insert(concurrent_cid, mneme_store::ConflictChoice::TakeBranch);
    partial.insert(comp1_cid, mneme_store::ConflictChoice::TakeBranch);
    let refused = workspace
        .merge_branch_with_resolutions(branch.branch_id, "editor", &partial, None)
        .expect("partial returns Conflicted");
    assert!(!refused.is_merged());
    assert_eq!(
        workspace.current_revision().expect("rev unchanged"),
        parent_rev2.revision
    );
    let parent_assertion = workspace
        .current_record(parent_assertion_id)
        .expect("parent assertion")
        .expect("exists");
    assert_eq!(
        parent_assertion.assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Proposed)
    );
    assert_eq!(
        workspace
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );
}

#[test]
fn merge_with_resolutions_erasure_puncture_and_fault_leave_parent_untouched() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let parent_assertion_id = mneme_core::fixtures::assertion_id();
    let source_id = mneme_core::fixtures::source_revision_id();
    let source_bytes = mneme_core::fixtures::SOURCE_TEXT.as_bytes();
    let source_digest = mneme_core::ContentDigest::of_source_bytes(source_bytes);

    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "accept-for-erasure-test",
            vec![assertion_draft(
                parent_assertion_id,
                mneme_core::RevisionId::from_bytes([0x68; 16]),
                Some(mneme_core::fixtures::proposed_assertion().revision_id),
                entity_id,
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    // Branch has a competing assertion AND a duplicate copy of the parent source.
    let branch = workspace
        .create_branch("erasure-and-compete", common::scope(), rev2.revision)
        .expect("create branch");
    let comp_assertion_id = mneme_core::RecordId::from_bytes([0x69; 16]);
    let dup_source_id = mneme_core::RecordId::from_bytes([0x6a; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "branch-author".to_owned(),
                idempotency_key: "ec-1".to_owned(),
                records: vec![
                    assertion_draft(
                        comp_assertion_id,
                        mneme_core::RevisionId::from_bytes([0x6b; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "branch-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    common::retained_source_record(
                        dup_source_id,
                        mneme_core::RevisionId::from_bytes([0x6c; 16]),
                        &common::scope(),
                        source_bytes,
                        Some("copy/erased.adoc"),
                    ),
                ],
                source_blobs: vec![common::source_blob(source_bytes)],
            },
        )
        .expect("branch commit");

    // 1. Fault injection right before commit transaction on TakeBranch leaves parent
    //    completely untouched (zero partial parent retraction!).
    let report_before_forget = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts before forget");
    let competing_cid = report_before_forget
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing")
        .conflict_id();
    let mut take_resolutions = std::collections::BTreeMap::new();
    take_resolutions.insert(
        competing_cid.clone(),
        mneme_store::ConflictChoice::TakeBranch,
    );
    drop(workspace);

    let mut faulty = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(2_500),
            )),
            faults: Box::new(mneme_store::FaultAt(
                mneme_store::FaultPoint::BeforeCommitTransaction,
            )),
        },
    )
    .expect("open faulty");
    let fault_res = faulty.merge_branch_with_resolutions(
        branch.branch_id,
        "resolver",
        &take_resolutions,
        Some("fault-key".to_owned()),
    );
    assert!(matches!(
        fault_res,
        Err(mneme_store::Failure::InjectedFault(
            mneme_store::FaultPoint::BeforeCommitTransaction
        ))
    ));
    assert_eq!(faulty.current_revision().expect("rev"), rev2.revision);
    assert_eq!(
        faulty
            .current_record(parent_assertion_id)
            .expect("parent")
            .unwrap()
            .assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Accepted)
    );
    assert_eq!(
        faulty
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );
    drop(faulty);

    // 2. Parent forgets the source: TakeBranch / KeepParent CANNOT override erasure barriers,
    //    and parent competing assertion MUST stay Accepted (zero partial parent retraction!).
    let mut workspace = common::open(temp.path(), 3_000);
    let next_gen = workspace.eligibility_generation().expect("gen") + 1;
    let mut retention =
        common::forget_content_barrier(source_id, source_bytes, next_gen, "forget-erasure-merge");
    retention
        .locations
        .push(common::audit_blob_location("source-blob", source_digest));
    let rev_forget = workspace
        .commit(common::audit_barrier_command(
            rev2.revision,
            "forget-merge-barrier",
            retention,
        ))
        .expect("commit forget barrier");

    let erasure_report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("erasure conflicts");
    assert!(erasure_report.has_erasure_violations());
    let suppressed_cid = erasure_report
        .conflicts
        .iter()
        .find(|c| c.is_erasure_violation())
        .expect("erasure violation")
        .conflict_id();

    let mut override_attempt = take_resolutions.clone();
    override_attempt.insert(
        suppressed_cid.clone(),
        mneme_store::ConflictChoice::TakeBranch,
    );
    let refused_take = workspace
        .merge_branch_with_resolutions(branch.branch_id, "resolver", &override_attempt, None)
        .expect("erasure returns Conflicted");
    assert!(!refused_take.is_merged());
    assert!(
        refused_take
            .conflicts()
            .iter()
            .any(|c| c.is_erasure_violation())
    );

    let mut override_keep = take_resolutions;
    override_keep.insert(suppressed_cid, mneme_store::ConflictChoice::KeepParent);
    let refused_keep = workspace
        .merge_branch_with_resolutions(branch.branch_id, "resolver", &override_keep, None)
        .expect("erasure keep returns Conflicted");
    assert!(!refused_keep.is_merged());

    // Parent head and parent competing assertion remain completely untouched!
    assert_eq!(
        workspace.current_revision().expect("rev"),
        rev_forget.revision
    );
    assert_eq!(
        workspace
            .current_record(parent_assertion_id)
            .expect("parent")
            .unwrap()
            .assertion_lifecycle(),
        Some(mneme_core::Lifecycle::Accepted)
    );
    assert_eq!(
        workspace
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );

    // 3. Key puncture on encrypted scope also blocks merge_branch_with_resolutions fail-closed.
    let enc_temp = tempfile::tempdir().expect("enc tempdir");
    let enc_scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "vault-merge").expect("enc scope");
    let mut enc_ws =
        mneme_store::Workspace::create(enc_temp.path(), common::config(1_000)).expect("create");
    enc_ws
        .enable_scope_encryption(&enc_scope)
        .expect("enable encryption");
    let genesis = enc_ws.current_revision().expect("genesis");
    let secret_bytes = b"Encrypted source punctured before merge";
    let secret_digest = mneme_core::ContentDigest::of_source_bytes(secret_bytes);
    let enc_rev1 = enc_ws
        .commit(common::record_command(
            genesis,
            &enc_scope,
            "enc-src-1",
            vec![common::retained_source_record(
                mneme_core::RecordId::from_bytes([0x6d; 16]),
                mneme_core::RevisionId::from_bytes([0x6e; 16]),
                &enc_scope,
                secret_bytes,
                Some("vault/secret.adoc"),
            )],
            vec![common::source_blob(secret_bytes)],
            Vec::new(),
        ))
        .expect("commit encrypted source");
    let enc_branch = enc_ws
        .create_branch("enc-branch", enc_scope.clone(), enc_rev1.revision)
        .expect("create enc branch");
    enc_ws
        .commit_on_branch(
            enc_branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "vault-user".to_owned(),
                idempotency_key: "enc-b1".to_owned(),
                records: vec![common::retained_source_record(
                    mneme_core::RecordId::from_bytes([0x6f; 16]),
                    mneme_core::RevisionId::from_bytes([0x70; 16]),
                    &enc_scope,
                    secret_bytes,
                    Some("vault/secret-copy.adoc"),
                )],
                source_blobs: vec![common::source_blob(secret_bytes)],
            },
        )
        .expect("commit enc branch");

    let key_slot = mneme_store::PuncturableTree::open_existing(enc_temp.path(), &enc_scope)
        .expect("open tree")
        .expect("tree")
        .slot_for_digest(secret_digest)
        .expect("slot lookup")
        .expect("bound slot");
    let cur_gen = enc_ws.eligibility_generation().expect("gen");
    enc_ws
        .apply_key_puncture_barrier(&mneme_store::KeyPunctureBarrier {
            scope: enc_scope,
            key_slot,
            generation: cur_gen,
            digest: Some(secret_digest),
            signer_key_id: None,
            signature_hex: None,
        })
        .expect("puncture slot");

    let enc_merge = enc_ws.merge_branch_with_resolutions(
        enc_branch.branch_id,
        "vault-user",
        &std::collections::BTreeMap::new(),
        None,
    );
    let refused_puncture = match enc_merge {
        Ok(outcome) => !outcome.is_merged(),
        Err(mneme_store::Failure::CryptographicallyErased { .. }) => true,
        Err(mneme_store::Failure::Integrity { reason, .. }) => {
            reason.contains("cryptographically erased")
        }
        Err(_) => false,
    };
    assert!(refused_puncture);
    assert_eq!(
        enc_ws.current_revision().expect("enc rev"),
        enc_rev1.revision
    );
    assert_eq!(
        enc_ws
            .branch(enc_branch.branch_id)
            .expect("enc branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );

    // 4. Encrypted scope forget+puncture (parent head advances past the erased source,
    //    so parent snapshot is readable while the branch still holds a copy of the
    //    punctured/forgotten digest): merge_branch_with_resolutions refuses fail-closed
    //    with Conflicted + has_erasure_violations(), even if caller attempts TakeBranch.
    let enc_gen = enc_ws.eligibility_generation().expect("enc gen") + 1;
    let enc_retention = common::forget_content_barrier(
        mneme_core::RecordId::from_bytes([0x6d; 16]),
        secret_bytes,
        enc_gen,
        "forget-enc-src",
    );
    let mut enc_forget_cmd =
        common::audit_barrier_command(enc_rev1.revision, "forget-enc-cmd", enc_retention);
    enc_forget_cmd.scope =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "vault-merge").expect("enc scope");
    let enc_rev2 = enc_ws.commit(enc_forget_cmd).expect("commit enc forget");
    let enc_conflicts = enc_ws
        .check_branch_conflicts(enc_branch.branch_id)
        .expect("enc conflicts after forget");
    assert!(enc_conflicts.has_erasure_violations());
    let enc_erasure_cid = enc_conflicts
        .conflicts
        .iter()
        .find(|c| c.is_erasure_violation())
        .expect("enc erasure violation")
        .conflict_id();
    let mut enc_override = std::collections::BTreeMap::new();
    enc_override.insert(enc_erasure_cid, mneme_store::ConflictChoice::TakeBranch);
    let enc_refused = enc_ws
        .merge_branch_with_resolutions(enc_branch.branch_id, "vault-user", &enc_override, None)
        .expect("enc merge after forget returns Conflicted");
    assert!(!enc_refused.is_merged());
    assert!(
        enc_refused
            .conflicts()
            .iter()
            .any(|c| c.is_erasure_violation())
    );
    assert_eq!(
        enc_ws.current_revision().expect("enc rev after forget"),
        enc_rev2.revision
    );
}

#[test]
fn merge_with_resolutions_idempotent_retry_and_after_commit_recovery() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let parent_assertion_id = mneme_core::fixtures::assertion_id();

    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "idem-accept",
            vec![assertion_draft(
                parent_assertion_id,
                mneme_core::RevisionId::from_bytes([0x7a; 16]),
                Some(mneme_core::fixtures::proposed_assertion().revision_id),
                entity_id,
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    let branch = workspace
        .create_branch("idem-branch", common::scope(), rev2.revision)
        .expect("create branch");
    let branch_assertion_id = mneme_core::RecordId::from_bytes([0x7b; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "idem-author".to_owned(),
                idempotency_key: "idem-b1".to_owned(),
                records: vec![assertion_draft(
                    branch_assertion_id,
                    mneme_core::RevisionId::from_bytes([0x7c; 16]),
                    None,
                    entity_id,
                    "storage-engine",
                    "Postgres",
                    mneme_core::Lifecycle::Proposed,
                    "idem-author",
                    mneme_core::ValidTime::always(),
                    &[mneme_core::fixtures::evidence_id()],
                )],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts");
    let cid = report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing")
        .conflict_id();
    let mut resolutions = std::collections::BTreeMap::new();
    resolutions.insert(cid.clone(), mneme_store::ConflictChoice::MarkDisputed);
    drop(workspace);

    // First call hits FaultPoint::AfterCommit AFTER atomic commit + branch state transition.
    let mut after_fault = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(2_000),
            )),
            faults: Box::new(mneme_store::FaultAt(mneme_store::FaultPoint::AfterCommit)),
        },
    )
    .expect("open after_fault");
    let faulted = after_fault.merge_branch_with_resolutions(
        branch.branch_id,
        "idem-merger",
        &resolutions,
        Some("merge-idem-key".to_owned()),
    );
    assert!(matches!(
        faulted,
        Err(mneme_store::Failure::InjectedFault(
            mneme_store::FaultPoint::AfterCommit
        ))
    ));
    drop(after_fault);

    // Clean retry with the SAME idempotency_key replays the committed merge cleanly!
    let mut clean = common::open(temp.path(), 3_000);
    let first_replay = clean
        .merge_branch_with_resolutions(
            branch.branch_id,
            "idem-merger",
            &resolutions,
            Some("merge-idem-key".to_owned()),
        )
        .expect("replay after crash")
        .into_merged()
        .expect("expected merged replay");
    assert_eq!(first_replay.commit.sequence, rev2.sequence + 1);
    assert_eq!(first_replay.merged_record_count, 2);
    assert_eq!(first_replay.policy, mneme_store::MergePolicy::MarkDisputed);
    assert_eq!(first_replay.disputed_pairs.len(), 1);
    assert_eq!(
        first_replay.disputed_pairs[0].parent_record_id,
        parent_assertion_id
    );
    assert_eq!(
        first_replay.disputed_pairs[0].branch_record_id,
        branch_assertion_id
    );

    // Calling again with the exact same key and resolutions returns the identical MergedBranch.
    let second_replay = clean
        .merge_branch_with_resolutions(
            branch.branch_id,
            "idem-merger",
            &resolutions,
            Some("merge-idem-key".to_owned()),
        )
        .expect("second replay")
        .into_merged()
        .expect("expected merged");
    assert_eq!(second_replay, first_replay);
    assert_eq!(clean.status().expect("status").sequence, rev2.sequence + 1);

    // Reusing the SAME key with DIFFERENT resolutions fails with IdempotencyConflict.
    let mut different_resolutions = std::collections::BTreeMap::new();
    different_resolutions.insert(cid, mneme_store::ConflictChoice::TakeBranch);
    assert!(matches!(
        clean.merge_branch_with_resolutions(
            branch.branch_id,
            "idem-merger",
            &different_resolutions,
            Some("merge-idem-key".to_owned()),
        ),
        Err(mneme_store::Failure::IdempotencyConflict { .. })
    ));

    // A new key (or None) on the already-merged branch fails closed.
    assert!(matches!(
        clean.merge_branch_with_resolutions(
            branch.branch_id,
            "idem-merger",
            &resolutions,
            Some("merge-new-key".to_owned()),
        ),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));
    assert!(matches!(
        clean.merge_branch_with_resolutions(branch.branch_id, "idem-merger", &resolutions, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    let verify = clean.verify().expect("verify after idempotent retry");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn audit_m7_branch_by_name_fails_closed_when_ambiguous_across_scopes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let scope_a = common::scope();
    let scope_b =
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("scope b");

    let branch_a = workspace
        .create_branch("shared-name", scope_a.clone(), base_rev)
        .expect("create in scope a");
    assert_eq!(
        workspace
            .branch_by_name("shared-name")
            .expect("unambiguous"),
        Some(branch_a.clone())
    );

    let branch_b = workspace
        .create_branch("shared-name", scope_b.clone(), base_rev)
        .expect("create in scope b");
    // Ambiguous across scopes -> legacy branch_by_name MUST fail closed!
    let ambiguous = workspace.branch_by_name("shared-name");
    assert!(matches!(
        ambiguous,
        Err(mneme_store::Failure::InvalidCommand(ref msg)) if msg.contains("ambiguous")
    ));
    // Scope-isolated lookups succeed cleanly.
    assert_eq!(
        workspace
            .branch_by_name_in_scope(&scope_a, "shared-name")
            .expect("scope a"),
        Some(branch_a.clone())
    );
    assert_eq!(
        workspace
            .branch_by_name_in_scope(&scope_b, "shared-name")
            .expect("scope b"),
        Some(branch_b.clone())
    );

    // Once ambiguity is removed, branch_by_name resolves cleanly again.
    assert!(
        workspace
            .delete_branch(branch_b.branch_id)
            .expect("delete b")
    );
    assert_eq!(
        workspace
            .branch_by_name("shared-name")
            .expect("unambiguous again"),
        Some(branch_a)
    );
}

#[test]
fn audit_m8_unconflicted_branch_edit_to_parent_assertion_is_never_silently_overwritten() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let parent_assertion_id = mneme_core::fixtures::assertion_id();
    let parent_assertion_base_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    // Branch is anchored at base_rev (parent does NOT modify parent_assertion_id).
    let branch = workspace
        .create_branch("m8-branch", common::scope(), base_rev)
        .expect("create branch");

    // Branch makes:
    // 1. A non-conflicting active edit to parent_assertion_id (changing asserted-by/value), AND
    // 2. A distinct-ID assertion B competing with parent_assertion_id!
    let branch_competing_id = mneme_core::RecordId::from_bytes([0x9a; 16]);
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "m8-author".to_owned(),
                idempotency_key: "m8-1".to_owned(),
                records: vec![
                    assertion_draft(
                        parent_assertion_id,
                        mneme_core::RevisionId::from_bytes([0x9b; 16]),
                        Some(parent_assertion_base_rev),
                        entity_id,
                        "storage-engine",
                        "SQLite",
                        mneme_core::Lifecycle::Accepted,
                        "m8-promoted-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    assertion_draft(
                        branch_competing_id,
                        mneme_core::RevisionId::from_bytes([0x9c; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "m8-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("branch commit");

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts");
    let cid = report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing conflict")
        .conflict_id();

    // Resolving as TakeBranch or MarkDisputed MUST fail closed instead of silently
    // overwriting the branch's non-conflicting edit to parent_assertion_id.
    let mut take_map = std::collections::BTreeMap::new();
    take_map.insert(cid.clone(), mneme_store::ConflictChoice::TakeBranch);
    assert!(matches!(
        workspace.merge_branch_with_resolutions(branch.branch_id, "m8-merger", &take_map, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    let mut disputed_map = std::collections::BTreeMap::new();
    disputed_map.insert(cid, mneme_store::ConflictChoice::MarkDisputed);
    assert!(matches!(
        workspace.merge_branch_with_resolutions(branch.branch_id, "m8-merger", &disputed_map, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));
    assert!(matches!(
        workspace.merge_branch(branch.branch_id, mneme_store::MergePolicy::MarkDisputed),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    // Parent and branch remain completely untouched.
    assert_eq!(workspace.current_revision().expect("rev"), base_rev);
    assert_eq!(
        workspace
            .branch(branch.branch_id)
            .expect("branch")
            .unwrap()
            .state,
        mneme_store::BranchState::Open
    );
}

#[test]
fn audit_m9_default_none_idempotency_key_replays_cleanly_after_after_commit_fault() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let parent_assertion_id = mneme_core::fixtures::assertion_id();

    let rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "m9-accept",
            vec![assertion_draft(
                parent_assertion_id,
                mneme_core::RevisionId::from_bytes([0xa0; 16]),
                Some(mneme_core::fixtures::proposed_assertion().revision_id),
                entity_id,
                "storage-engine",
                "SQLite",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("rev2");

    let branch = workspace
        .create_branch("m9-default-replay", common::scope(), rev2.revision)
        .expect("create branch");
    let branch_assertion_id = mneme_core::RecordId::from_bytes([0xa1; 16]);
    let branch_evidence_id = mneme_core::RecordId::from_bytes([0xa2; 16]);
    let branch_source_id = mneme_core::RecordId::from_bytes([0xa3; 16]);
    let branch_source_bytes = b"Source blob whose branch dir must be cleaned up on None replay";
    workspace
        .commit_on_branch(
            branch.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "m9-author".to_owned(),
                idempotency_key: "m9-b1".to_owned(),
                records: vec![
                    common::retained_source_record(
                        branch_source_id,
                        mneme_core::RevisionId::from_bytes([0xa4; 16]),
                        &common::scope(),
                        branch_source_bytes,
                        Some("notes/m9.adoc"),
                    ),
                    assertion_draft(
                        branch_assertion_id,
                        mneme_core::RevisionId::from_bytes([0xa5; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "DuckDB",
                        mneme_core::Lifecycle::Proposed,
                        "m9-author",
                        mneme_core::ValidTime::always(),
                        &[branch_evidence_id],
                    ),
                    evidence_draft(
                        branch_evidence_id,
                        mneme_core::RevisionId::from_bytes([0xa6; 16]),
                        branch_assertion_id,
                        branch_source_id,
                    ),
                ],
                source_blobs: vec![common::source_blob(branch_source_bytes)],
            },
        )
        .expect("branch commit");

    let branch_dir = temp
        .path()
        .join(mneme_store::payload::BRANCH_DIRECTORY)
        .join(branch.branch_id.to_hex());
    assert!(branch_dir.exists());

    let report = workspace
        .check_branch_conflicts(branch.branch_id)
        .expect("conflicts");
    let cid = report
        .conflicts
        .iter()
        .find(|c| matches!(c, mneme_store::BranchConflict::CompetingAssertion { .. }))
        .expect("competing")
        .conflict_id();
    let mut resolutions = std::collections::BTreeMap::new();
    resolutions.insert(cid.clone(), mneme_store::ConflictChoice::MarkDisputed);
    drop(workspace);

    // First attempt with idempotency_key: None hits FaultPoint::AfterCommit.
    let mut after_fault = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(2_000),
            )),
            faults: Box::new(mneme_store::FaultAt(mneme_store::FaultPoint::AfterCommit)),
        },
    )
    .expect("open after_fault");
    let faulted = after_fault.merge_branch_with_resolutions(
        branch.branch_id,
        "m9-merger",
        &resolutions,
        None,
    );
    assert!(matches!(
        faulted,
        Err(mneme_store::Failure::InjectedFault(
            mneme_store::FaultPoint::AfterCommit
        ))
    ));
    assert!(branch_dir.exists());
    drop(after_fault);

    // Retry with idempotency_key: None (same actor + same resolutions) MUST replay cleanly
    // AND clean up the branch blob directory!
    let mut clean = common::open(temp.path(), 3_000);
    let replayed = clean
        .merge_branch_with_resolutions(branch.branch_id, "m9-merger", &resolutions, None)
        .expect("default None retry replays")
        .into_merged()
        .expect("expected merged");
    assert_eq!(replayed.commit.sequence, rev2.sequence + 1);
    assert_eq!(replayed.disputed_pairs.len(), 1);
    assert!(!branch_dir.exists());

    // Retrying with idempotency_key: None and DIFFERENT resolutions fails closed.
    let mut different = std::collections::BTreeMap::new();
    different.insert(cid, mneme_store::ConflictChoice::TakeBranch);
    assert!(matches!(
        clean.merge_branch_with_resolutions(branch.branch_id, "m9-merger", &different, None),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));

    let verify = clean.verify().expect("verify after m9 replay");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
    assert!(verify.orphans.is_empty(), "orphans: {:?}", verify.orphans);
}

#[test]
fn audit_m11_pinned_omitted_branch_rev_pruned_and_modified_parent_ref_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (mut workspace, base_rev) = setup_workspace(temp.path());
    let entity_id = mneme_core::fixtures::entity_id();
    let base_entity_rev = mneme_core::fixtures::entity().revision_id;
    let parent_assertion_id = mneme_core::fixtures::assertion_id();
    let base_assertion_rev = mneme_core::fixtures::proposed_assertion().revision_id;

    // 1. Pinned reference to an omitted branch revision of a same-ID parent record is pruned!
    let branch_pin = workspace
        .create_branch("m11-pinned", common::scope(), base_rev)
        .expect("create pinned branch");
    let parent_rev2 = workspace
        .commit(common::record_command(
            base_rev,
            &common::scope(),
            "m11-parent-edit",
            vec![assertion_draft(
                parent_assertion_id,
                mneme_core::RevisionId::from_bytes([0xb0; 16]),
                Some(base_assertion_rev),
                entity_id,
                "storage-engine",
                "RocksDB",
                mneme_core::Lifecycle::Accepted,
                "parent-author",
                mneme_core::ValidTime::always(),
                &[mneme_core::fixtures::evidence_id()],
            )],
            Vec::new(),
            Vec::new(),
        ))
        .expect("parent edit");

    let branch_assertion_rev = mneme_core::RevisionId::from_bytes([0xb1; 16]);
    let pinned_deriv_id = mneme_core::RecordId::from_bytes([0xb2; 16]);
    let pinned_deriv = mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Derivation,
        record_id: pinned_deriv_id,
        revision_id: mneme_core::RevisionId::from_bytes([0xb3; 16]),
        predecessor: None,
        scope: common::scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("conclusion"),
                mneme_core::Reference::local(entity_id, mneme_core::RecordKind::Entity).to_value(),
            ),
            (
                mneme_core::Symbol::from("premises"),
                mneme_core::Value::set([mneme_core::Reference::pinned(
                    parent_assertion_id,
                    branch_assertion_rev,
                    mneme_core::RecordKind::Assertion,
                )
                .to_value()]),
            ),
            (
                mneme_core::Symbol::from("rule-id"),
                mneme_core::Value::string("pinned-impact"),
            ),
            (
                mneme_core::Symbol::from("rule-version"),
                mneme_core::Value::integer(1),
            ),
            (
                mneme_core::Symbol::from("evaluation-revision"),
                base_rev.to_value(),
            ),
            (
                mneme_core::Symbol::from("completeness"),
                mneme_core::Value::symbol("complete"),
            ),
        ]),
    };
    workspace
        .commit_on_branch(
            branch_pin.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "m11-author".to_owned(),
                idempotency_key: "m11-p1".to_owned(),
                records: vec![
                    assertion_draft(
                        parent_assertion_id,
                        branch_assertion_rev,
                        Some(base_assertion_rev),
                        entity_id,
                        "storage-engine",
                        "Postgres",
                        mneme_core::Lifecycle::Proposed,
                        "m11-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    pinned_deriv,
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("commit pinned branch");

    let pin_report = workspace
        .check_branch_conflicts(branch_pin.branch_id)
        .expect("pin conflicts");
    let pin_cid = pin_report
        .conflicts
        .iter()
        .find(|c| c.is_semantic())
        .expect("semantic conflict")
        .conflict_id();
    let mut pin_resolutions = std::collections::BTreeMap::new();
    pin_resolutions.insert(pin_cid, mneme_store::ConflictChoice::KeepParent);
    let merged_pin = workspace
        .merge_branch_with_resolutions(branch_pin.branch_id, "m11-merger", &pin_resolutions, None)
        .expect("pinned deriv pruned cleanly")
        .into_merged()
        .expect("merged");
    assert_eq!(merged_pin.merged_record_count, 0);
    assert!(
        workspace
            .current_record(pinned_deriv_id)
            .expect("pinned deriv absent")
            .is_none()
    );

    // 2. Branch-modified parent record referencing an omitted branch-only record fails closed
    //    with InvalidCommand instead of silently dropping the parent edit.
    let head_rev = workspace.current_revision().expect("head");
    let branch_mod = workspace
        .create_branch("m11-modified-parent", common::scope(), head_rev)
        .expect("create mod branch");
    let omitted_competing_id = mneme_core::RecordId::from_bytes([0xb4; 16]);
    let mut modified_parent_entity = entity_draft(
        entity_id,
        mneme_core::RevisionId::from_bytes([0xb5; 16]),
        Some(base_entity_rev),
        "Updated Parent Entity Citing Omitted",
    );
    modified_parent_entity.payload.insert(
        mneme_core::Symbol::from("properties"),
        mneme_core::Value::symbol_dictionary([(
            mneme_core::Symbol::from("featured-claim"),
            mneme_core::Reference::local(omitted_competing_id, mneme_core::RecordKind::Assertion)
                .to_value(),
        )]),
    );
    workspace
        .commit_on_branch(
            branch_mod.branch_id,
            mneme_store::BranchCommitCommand {
                actor: "m11-author".to_owned(),
                idempotency_key: "m11-m1".to_owned(),
                records: vec![
                    assertion_draft(
                        omitted_competing_id,
                        mneme_core::RevisionId::from_bytes([0xb6; 16]),
                        None,
                        entity_id,
                        "storage-engine",
                        "DuckDB",
                        mneme_core::Lifecycle::Proposed,
                        "m11-author",
                        mneme_core::ValidTime::always(),
                        &[mneme_core::fixtures::evidence_id()],
                    ),
                    modified_parent_entity,
                ],
                source_blobs: Vec::new(),
            },
        )
        .expect("commit modified parent branch");

    let mod_report = workspace
        .check_branch_conflicts(branch_mod.branch_id)
        .expect("mod conflicts");
    let mod_cid = mod_report
        .conflicts
        .iter()
        .find(|c| c.is_semantic())
        .expect("mod semantic conflict")
        .conflict_id();
    let mut mod_resolutions = std::collections::BTreeMap::new();
    mod_resolutions.insert(mod_cid, mneme_store::ConflictChoice::KeepParent);
    assert!(matches!(
        workspace.merge_branch_with_resolutions(
            branch_mod.branch_id,
            "m11-merger",
            &mod_resolutions,
            None,
        ),
        Err(mneme_store::Failure::InvalidCommand(_))
    ));
    let _ = parent_rev2;
    let verify = workspace.verify().expect("verify after m11");
    assert!(verify.is_healthy(), "issues: {:?}", verify.issues);
}

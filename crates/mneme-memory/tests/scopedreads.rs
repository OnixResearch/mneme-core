//! Scope-limited memory views (`View::from_scoped_snapshot`,
//! `scoped_view_for_scope`, `scoped_view_at_for_scope`, and
//! `Engine::view_for_scope` / `view_at_for_scope`).
#![allow(unknown_lints, no_unwrap)] // test inputs are deterministic fixtures
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod common;

const OAK_SOURCE_BYTE: u8 = 0x91;
const OAK_SOURCE_REV_BYTE: u8 = 0x92;
const OAK_ENTITY_BYTE: u8 = 0x93;
const OAK_ENTITY_REV_BYTE: u8 = 0x94;
const CEDAR_EVIDENCE_BYTE: u8 = 0x80;
const CEDAR_EVIDENCE_REV_BYTE: u8 = 0x81;
const CEDAR_ASSERTION_BYTE: u8 = 0x82;
const CEDAR_ASSERTION_REV_BYTE: u8 = 0x83;
const REOPEN_CLOCK: i64 = 1_000;

fn scope_oak() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "oak").expect("oak scope")
}

#[test]
fn scoped_view_reads_authorized_scope_despite_corrupt_foreign_scope_and_refuses_unauthorized_scope()
{
    let (temp, mut workspace) = common::setup();
    let cedar = common::scope();
    let oak = scope_oak();

    // Commit an assertion in scope cedar (rev_cedar).
    let assertion_id = common::propose(
        &mut workspace,
        "cedar-proposal",
        &cedar,
        common::ProposalInput {
            evidence_id: common::rid(CEDAR_EVIDENCE_BYTE),
            evidence_revision: common::rev(CEDAR_EVIDENCE_REV_BYTE),
            assertion_id: common::rid(CEDAR_ASSERTION_BYTE),
            assertion_revision: common::rev(CEDAR_ASSERTION_REV_BYTE),
            predicate: "scoped-read-check",
            value: mneme_core::Value::string("cedar-value"),
            stance: mneme_memory::Stance::Affirm,
            valid_time: mneme_core::ValidTime::always(),
            span: None,
            ancestry: &[],
            extraction: None,
        },
    );
    let rev_cedar = workspace.current_revision().expect("cedar revision");

    // Commit a source and entity in foreign scope oak (rev_oak).
    let oak_bytes = b"foreign oak retained bytes";
    let (oak_source, oak_blob) = mneme_memory::build_source(
        common::rid(OAK_SOURCE_BYTE),
        common::rev(OAK_SOURCE_REV_BYTE),
        &oak,
        mneme_memory::SourceOptions {
            bytes: oak_bytes,
            media_type: "text/plain; charset=utf-8",
            entity: None,
            path_hint: Some("oak.txt"),
        },
    )
    .expect("oak source");
    let oak_entity = mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: common::rid(OAK_ENTITY_BYTE),
        revision_id: common::rev(OAK_ENTITY_REV_BYTE),
        predecessor: None,
        scope: oak.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("note"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string("oak-entity"),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    };
    common::engine(&mut workspace)
        .commit(common::batch_in(
            &oak,
            "oak-commit",
            vec![oak_entity, oak_source],
            vec![oak_blob],
        ))
        .expect("commit oak");
    let rev_head = workspace.current_revision().expect("head revision");

    // Corrupt oak's retained source blob on disk.
    let oak_blob_path = mneme_store::payload::blob_path(
        temp.path(),
        mneme_core::ContentDigest::of_source_bytes(oak_bytes),
    );
    std::fs::write(&oak_blob_path, b"corrupted-oak-bytes").expect("corrupt oak blob");

    // Reopen fresh handle so no cached payloads mask the corruption.
    let mut fresh = mneme_store::Workspace::open(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(REOPEN_CLOCK),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("reopen workspace");
    let generation = fresh.eligibility_generation().expect("generation");

    // Full view fails because oak is corrupted.
    assert!(common::engine(&mut fresh).view().is_err());

    // Scoped view for cedar succeeds (both current and historical).
    let cedar_access =
        mneme_memory::Access::Scopes(std::collections::BTreeSet::from([cedar.clone()]));
    let current_view = mneme_memory::scoped_view_for_scope(&fresh, &cedar, &cedar_access)
        .expect("scoped view for cedar succeeds");
    assert_eq!(current_view.revision(), rev_head);
    assert_eq!(
        current_view
            .assertion(assertion_id)
            .expect("cedar assertion")
            .value,
        mneme_core::Value::string("cedar-value")
    );
    assert_eq!(
        current_view
            .source_status(common::SOURCE_ID)
            .expect("cedar source retained"),
        mneme_memory::SourceStatus::Retained(mneme_core::fixtures::SOURCE_TEXT.as_bytes().to_vec())
    );

    let past_view = mneme_memory::scoped_view_at_for_scope(
        &fresh,
        rev_cedar,
        &cedar,
        Some(generation),
        &cedar_access,
    )
    .expect("past scoped view for cedar succeeds");
    assert_eq!(past_view.revision(), rev_cedar);
    assert!(past_view.assertion(assertion_id).is_ok());

    // Engine methods delegate cleanly.
    let engine = mneme_memory::Engine::new(&mut fresh, cedar_access.clone());
    assert!(engine.view_for_scope(&cedar).is_ok());
    assert!(
        engine
            .view_at_for_scope(rev_cedar, &cedar, Some(generation))
            .is_ok()
    );
    assert!(engine.view_for_scope(&oak).is_err());

    // Unauthorized access fails closed.
    let oak_only = mneme_memory::Access::Scopes(std::collections::BTreeSet::from([oak.clone()]));
    assert!(mneme_memory::scoped_view_for_scope(&fresh, &cedar, &oak_only).is_err());
    assert!(
        mneme_memory::scoped_view_at_for_scope(&fresh, rev_cedar, &cedar, None, &oak_only).is_err()
    );

    // View::from_scoped_snapshot fails closed if handed a snapshot carrying another scope's record.
    let cedar_snap = fresh.snapshot_for_scope(&cedar).expect("cedar snapshot");
    assert!(mneme_memory::View::from_scoped_snapshot(&fresh, cedar_snap, &oak).is_err());
}

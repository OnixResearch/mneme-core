//! `#96` Ephyra-style structured property-based test suite for `mneme-retention`.
//!
//! Verifies with custom structural generators and shrinking:
//! - Retention suppression idempotence (replay & non-resurrection under `Forget`)
//! - Cross-scope isolation and non-leakage (forgetting in scope A never touches scope B;
//!   cross-scope probes fail closed as `PolicyError::NotFound`)
//! - Spaced-repetition `retrievability` monotonicity (`R(t1) >= R(t2)` for `t1 <= t2`),
//!   exact fixed-point bounds (`0..=1_000_000`), and opt-in custody non-bypass across all
//!   three models (`RecencyBaseline`, `FsrsBaseline`, `RwkvRecurrentPredictor`).
#![allow(
    unknown_lints,
    no_unwrap,
    magic_number,
    function_length,
    non_trait_imports,
    explicit_defaults
)] // property test harness
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;

use mneme_retention::{
    AdvisoryTag, CustodyDisposition, DEFAULT_TARGET_RETRIEVABILITY_PPM, Engine, FsrsBaseline,
    MAX_INTERVAL_HOURS, MIN_INTERVAL_HOURS, OperationKind, PPM_SCALE, Policy, PolicyError,
    RecencyBaseline, Request, RetrievabilityConfig, RetrievabilityMode, RetrievabilityModelKind,
    ReviewEvent, ReviewRating, ReviewSequence, RwkvRecurrentPredictor, Selector,
    compute_salience_hint,
};
use proptest::prelude::*;

fn rid(tag: u8, slot: u8) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[1] = slot;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u8, slot: u8) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag.wrapping_add(0x80);
    bytes[1] = slot;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn arb_review_rating() -> impl Strategy<Value = ReviewRating> {
    prop_oneof![
        Just(ReviewRating::Again),
        Just(ReviewRating::Hard),
        Just(ReviewRating::Good),
        Just(ReviewRating::Easy),
    ]
}

fn arb_review_event() -> impl Strategy<Value = ReviewEvent> {
    (0_u64..=2_400_u64, arb_review_rating())
        .prop_map(|(elapsed_hours, rating)| ReviewEvent::new(elapsed_hours, rating))
}

fn arb_review_sequence() -> impl Strategy<Value = ReviewSequence> {
    (
        any::<[u8; 16]>(),
        prop::collection::vec(arb_review_event(), 0..=16),
    )
        .prop_map(|(raw_id, events)| ReviewSequence {
            record_id: mneme_core::RecordId::from_bytes(raw_id),
            events,
        })
}

fn arb_model_kind() -> impl Strategy<Value = RetrievabilityModelKind> {
    prop_oneof![
        Just(RetrievabilityModelKind::Recency),
        Just(RetrievabilityModelKind::Fsrs),
        Just(RetrievabilityModelKind::Rwkv),
    ]
}

fn create_workspace() -> (tempfile::TempDir, mneme_store::Workspace) {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(10_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create workspace");
    (temp, workspace)
}

fn add_source(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    tag: u8,
    slot: u8,
    body: &str,
) -> mneme_core::RecordId {
    let id = rid(tag, slot);
    let (draft, blob) = mneme_memory::build_source(
        id,
        rev(tag, slot),
        scope,
        mneme_memory::SourceOptions {
            bytes: body.as_bytes(),
            media_type: "text/asciidoc",
            entity: None,
            path_hint: None,
        },
    )
    .expect("build source");
    let base = workspace.current_revision().expect("base");
    workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "ephyra-retention".to_owned(),
            scope: scope.clone(),
            idempotency_key: format!("add-{tag}-{slot}"),
            records: vec![draft],
            source_blobs: vec![blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit source");
    id
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn retention_suppression_is_idempotent(
        source_count in 1_u8..=4_u8,
        target_offset in 0_u8..4_u8,
        content_seed in "[a-z0-9]{4,16}",
    ) {
        let (_temp, mut workspace) = create_workspace();
        let scope = mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "idem-scope")
            .expect("scope");
        let mut ids = Vec::new();
        for slot in 0..source_count {
            let body = format!("= Doc {slot}\n\nPayload {content_seed}-{slot}.\n");
            ids.push(add_source(&mut workspace, &scope, 0x10, slot, &body));
        }
        let target_idx = usize::from(target_offset % source_count);
        let target_id = ids[target_idx];

        let base_rev = workspace.current_revision().expect("base rev");
        let req = Request {
            actor: "custodian".to_owned(),
            scope: scope.clone(),
            base_revision: base_rev,
            idempotency_key: "forget-idem-key".to_owned(),
            operation: OperationKind::Forget,
            selector: Selector::Source(target_id),
            effective: None,
            policy: Policy::default(),
        };

        let first_outcome = {
            let mut engine = Engine::new(&mut workspace);
            engine.execute(req.clone()).expect("first forget")
        };
        prop_assert!(first_outcome.logical_withdrawal);

        let suppressions_after_first: BTreeSet<mneme_core::RecordId> = workspace
            .active_suppressions()
            .expect("suppressions 1")
            .into_iter()
            .map(|s| s.target)
            .collect();
        prop_assert!(suppressions_after_first.contains(&target_id));

        // Exact replay with same idempotency key is strictly idempotent.
        let second_outcome = {
            let mut engine = Engine::new(&mut workspace);
            engine.execute(req).expect("replayed forget")
        };
        prop_assert_eq!(second_outcome.operation_id, first_outcome.operation_id);
        prop_assert_eq!(second_outcome.generation, first_outcome.generation);
        prop_assert_eq!(second_outcome.logical_withdrawal, first_outcome.logical_withdrawal);

        let suppressions_after_replay: BTreeSet<mneme_core::RecordId> = workspace
            .active_suppressions()
            .expect("suppressions 2")
            .into_iter()
            .map(|s| s.target)
            .collect();
        prop_assert_eq!(&suppressions_after_first, &suppressions_after_replay);

        // Fresh forget on an already-forgotten target never resurrects it and leaves
        // the active suppression set unchanged.
        let fresh_rev = workspace.current_revision().expect("fresh rev");
        let fresh_res = {
            let mut engine = Engine::new(&mut workspace);
            engine.execute(Request {
                actor: "custodian".to_owned(),
                scope: scope.clone(),
                base_revision: fresh_rev,
                idempotency_key: "forget-second-key".to_owned(),
                operation: OperationKind::Forget,
                selector: Selector::Source(target_id),
                effective: None,
                policy: Policy::default(),
            })
        };
        prop_assert!(matches!(fresh_res, Err(PolicyError::NotFound)));

        let suppressions_final: BTreeSet<mneme_core::RecordId> = workspace
            .active_suppressions()
            .expect("suppressions 3")
            .into_iter()
            .map(|s| s.target)
            .collect();
        prop_assert_eq!(suppressions_final, suppressions_after_first);

        // Non-targeted sibling sources remain unsuppressed.
        for &other_id in &ids {
            if other_id != target_id {
                prop_assert!(!suppressions_after_replay.contains(&other_id));
            }
        }
    }

    #[test]
    fn scope_isolation_prevents_cross_scope_suppression_and_leakage(
        suffix_a in "[a-z]{3,8}",
        suffix_b in "[a-z]{3,8}",
        payload_a in "[a-z0-9]{6,14}",
        payload_b in "[a-z0-9]{6,14}",
    ) {
        let scope_a = mneme_core::ScopeId::new(
            mneme_core::ScopeClass::Project,
            format!("alpha-{suffix_a}"),
        )
        .expect("scope a");
        let scope_b = mneme_core::ScopeId::new(
            mneme_core::ScopeClass::Project,
            format!("beta-{suffix_b}"),
        )
        .expect("scope b");

        let (_temp, mut workspace) = create_workspace();
        let a_forget = add_source(&mut workspace, &scope_a, 0x20, 1, &format!("= A1\n\n{payload_a}-1\n"));
        let a_keep = add_source(&mut workspace, &scope_a, 0x20, 2, &format!("= A2\n\n{payload_a}-2\n"));
        let b_keep = add_source(&mut workspace, &scope_b, 0x30, 1, &format!("= B1\n\n{payload_b}-1\n"));

        // 1. Forgetting a_forget in scope_a must never suppress b_keep in scope_b.
        let base_rev = workspace.current_revision().expect("base rev");
        let outcome = {
            let mut engine = Engine::new(&mut workspace);
            engine
                .execute(Request {
                    actor: "custodian-a".to_owned(),
                    scope: scope_a.clone(),
                    base_revision: base_rev,
                    idempotency_key: "forget-a1".to_owned(),
                    operation: OperationKind::Forget,
                    selector: Selector::Source(a_forget),
                    effective: None,
                    policy: Policy::default(),
                })
                .expect("forget a1")
        };
        prop_assert!(outcome.logical_withdrawal);

        let suppressed: BTreeSet<mneme_core::RecordId> = workspace
            .active_suppressions()
            .expect("active suppressions")
            .into_iter()
            .map(|s| s.target)
            .collect();
        prop_assert!(suppressed.contains(&a_forget));
        prop_assert!(!suppressed.contains(&b_keep));
        prop_assert!(!suppressed.contains(&a_keep));

        // 2. Cross-scope probe from scope_b targeting live record a_keep in scope_a
        //    must fail closed as NotFound without revealing or touching a_keep.
        let probe_rev = workspace.current_revision().expect("probe rev");
        let cross_res = {
            let mut engine = Engine::new(&mut workspace);
            engine.execute(Request {
                actor: "custodian-b".to_owned(),
                scope: scope_b.clone(),
                base_revision: probe_rev,
                idempotency_key: "cross-probe".to_owned(),
                operation: OperationKind::Forget,
                selector: Selector::Source(a_keep),
                effective: None,
                policy: Policy::default(),
            })
        };
        prop_assert!(matches!(cross_res, Err(PolicyError::NotFound)));

        // Re-verify a_keep and b_keep remain completely unsuppressed.
        let suppressed_after: BTreeSet<mneme_core::RecordId> = workspace
            .active_suppressions()
            .expect("suppressions after probe")
            .into_iter()
            .map(|s| s.target)
            .collect();
        prop_assert_eq!(suppressed_after, suppressed);

        // And advisory salience hints respect suppression without leaking forgotten records.
        let cfg = RetrievabilityConfig::enabled(RetrievabilityModelKind::Rwkv);
        let forgotten_seq = ReviewSequence {
            record_id: a_forget,
            events: vec![ReviewEvent::new(0, ReviewRating::Good)],
        };
        let live_seq = ReviewSequence {
            record_id: b_keep,
            events: vec![ReviewEvent::new(0, ReviewRating::Good)],
        };
        let engine = Engine::new(&mut workspace);
        prop_assert_eq!(
            engine.advisory_salience_hint(&cfg, &forgotten_seq, 24).expect("forgotten hint"),
            None
        );
        prop_assert!(
            engine
                .advisory_salience_hint(&cfg, &live_seq, 24)
                .expect("live hint")
                .is_some()
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn retrievability_models_are_bounded_and_monotonically_non_increasing(
        sequence in arb_review_sequence(),
        half_life_hours in 1_u64..=2_000_u64,
        t1 in 0_u64..=50_000_u64,
        dt in 0_u64..=50_000_u64,
        target_ppm in 100_000_u64..=990_000_u64,
    ) {
        let t2 = t1.saturating_add(dt);

        // 1. RecencyBaseline
        let recency = RecencyBaseline::new(half_life_hours);
        let r0 = recency.predict(&sequence.events, 0, target_ppm);
        let r1 = recency.predict(&sequence.events, t1, target_ppm);
        let r2 = recency.predict(&sequence.events, t2, target_ppm);
        prop_assert_eq!(r0.retrievability_ppm, PPM_SCALE);
        prop_assert!(r1.retrievability_ppm <= PPM_SCALE);
        prop_assert!(r2.retrievability_ppm <= PPM_SCALE);
        prop_assert!(r1.retrievability_ppm >= r2.retrievability_ppm);
        prop_assert!(r1.next_interval_hours >= MIN_INTERVAL_HOURS);
        prop_assert!(r1.next_interval_hours <= MAX_INTERVAL_HOURS);

        // 2. FsrsBaseline
        let fsrs = FsrsBaseline::new();
        let f0 = fsrs.predict(&sequence.events, 0, target_ppm);
        let f1 = fsrs.predict(&sequence.events, t1, target_ppm);
        let f2 = fsrs.predict(&sequence.events, t2, target_ppm);
        prop_assert_eq!(f0.retrievability_ppm, PPM_SCALE);
        prop_assert!(f1.retrievability_ppm <= PPM_SCALE);
        prop_assert!(f2.retrievability_ppm <= PPM_SCALE);
        prop_assert!(f1.retrievability_ppm >= f2.retrievability_ppm);
        prop_assert!(f1.next_interval_hours >= MIN_INTERVAL_HOURS);
        prop_assert!(f1.next_interval_hours <= MAX_INTERVAL_HOURS);

        // 3. RwkvRecurrentPredictor
        let rwkv = RwkvRecurrentPredictor::new();
        let w0 = rwkv.predict(&sequence.events, 0, target_ppm);
        let w1 = rwkv.predict(&sequence.events, t1, target_ppm);
        let w2 = rwkv.predict(&sequence.events, t2, target_ppm);
        prop_assert_eq!(w0.retrievability_ppm, PPM_SCALE);
        prop_assert!(w1.retrievability_ppm <= PPM_SCALE);
        prop_assert!(w2.retrievability_ppm <= PPM_SCALE);
        prop_assert!(w1.retrievability_ppm >= w2.retrievability_ppm);
        prop_assert!(w1.next_interval_hours >= MIN_INTERVAL_HOURS);
        prop_assert!(w1.next_interval_hours <= MAX_INTERVAL_HOURS);
    }

    #[test]
    fn salience_hint_respects_opt_in_and_custody_invariants(
        sequence in arb_review_sequence(),
        model in arb_model_kind(),
        elapsed in 0_u64..=10_000_u64,
    ) {
        let disabled = RetrievabilityConfig::default();
        prop_assert_eq!(disabled.mode, RetrievabilityMode::Disabled);
        prop_assert_eq!(
            compute_salience_hint(&disabled, CustodyDisposition::Eligible, &sequence, elapsed),
            None
        );

        let enabled = RetrievabilityConfig {
            target_retrievability_ppm: DEFAULT_TARGET_RETRIEVABILITY_PPM,
            ..RetrievabilityConfig::enabled(model)
        };
        prop_assert_eq!(
            compute_salience_hint(&enabled, CustodyDisposition::Suppressed, &sequence, elapsed),
            None
        );

        let hint = compute_salience_hint(&enabled, CustodyDisposition::Eligible, &sequence, elapsed)
            .expect("eligible enabled hint");
        prop_assert_eq!(hint.record_id, sequence.record_id);
        prop_assert_eq!(hint.model, model);
        prop_assert_eq!(hint.advisory, AdvisoryTag::ReadOnlyAdvisory);
        prop_assert!(hint.retrievability_ppm <= PPM_SCALE);
        prop_assert_eq!(hint.retrievability_ppm + hint.review_urgency_ppm, PPM_SCALE);
    }
}

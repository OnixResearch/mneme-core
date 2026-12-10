//! Integration tests for `#75` opt-in spaced-repetition retrievability scoring
//! and read-only retention salience hints over real workspaces.
#![allow(unknown_lints, no_unwrap, magic_number)] // integration test fixture
#![allow(clippy::expect_used, clippy::unwrap_used)]

use mneme_retention::{
    AdvisoryTag, DEFAULT_TARGET_RETRIEVABILITY_PPM, FsrsBaseline, OperationKind, PPM_SCALE, Policy,
    RecencyBaseline, Request, RetrievabilityConfig, RetrievabilityMode, RetrievabilityModelKind,
    ReviewEvent, ReviewRating, ReviewSequence, RwkvRecurrentPredictor, RwkvState, Selector,
    compare_retrievability_models,
};

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "retrievability-suite")
        .expect("scope")
}

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

fn frozen_multi_cohort_fixture() -> Vec<ReviewSequence> {
    vec![
        // Cohort A: rapidly mastered concepts recalled cleanly across long spacing intervals.
        ReviewSequence {
            record_id: rid(0x11),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Good),
                ReviewEvent::new(24, ReviewRating::Good),
                ReviewEvent::new(72, ReviewRating::Easy),
                ReviewEvent::new(216, ReviewRating::Good),
                ReviewEvent::new(504, ReviewRating::Easy),
                ReviewEvent::new(960, ReviewRating::Good),
            ],
        },
        ReviewSequence {
            record_id: rid(0x12),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Easy),
                ReviewEvent::new(48, ReviewRating::Good),
                ReviewEvent::new(144, ReviewRating::Good),
                ReviewEvent::new(360, ReviewRating::Good),
                ReviewEvent::new(720, ReviewRating::Good),
            ],
        },
        ReviewSequence {
            record_id: rid(0x13),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Good),
                ReviewEvent::new(36, ReviewRating::Good),
                ReviewEvent::new(120, ReviewRating::Good),
                ReviewEvent::new(288, ReviewRating::Easy),
                ReviewEvent::new(648, ReviewRating::Good),
            ],
        },
        // Cohort B: high-difficulty / leech items that repeatedly lapse after moderate delays.
        ReviewSequence {
            record_id: rid(0x21),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Again),
                ReviewEvent::new(24, ReviewRating::Again),
                ReviewEvent::new(16, ReviewRating::Hard),
                ReviewEvent::new(64, ReviewRating::Again),
                ReviewEvent::new(12, ReviewRating::Hard),
                ReviewEvent::new(96, ReviewRating::Again),
            ],
        },
        ReviewSequence {
            record_id: rid(0x22),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Hard),
                ReviewEvent::new(72, ReviewRating::Again),
                ReviewEvent::new(36, ReviewRating::Again),
                ReviewEvent::new(12, ReviewRating::Good),
                ReviewEvent::new(120, ReviewRating::Again),
            ],
        },
        // Cohort C: items that lapse after neglect and then stabilize on tighter spacing.
        ReviewSequence {
            record_id: rid(0x31),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Good),
                ReviewEvent::new(48, ReviewRating::Good),
                ReviewEvent::new(600, ReviewRating::Again),
                ReviewEvent::new(12, ReviewRating::Good),
                ReviewEvent::new(36, ReviewRating::Good),
                ReviewEvent::new(96, ReviewRating::Good),
            ],
        },
        ReviewSequence {
            record_id: rid(0x32),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Hard),
                ReviewEvent::new(24, ReviewRating::Hard),
                ReviewEvent::new(240, ReviewRating::Again),
                ReviewEvent::new(8, ReviewRating::Good),
                ReviewEvent::new(24, ReviewRating::Good),
            ],
        },
    ]
}

#[test]
fn frozen_fixture_benchmark_evaluates_all_three_models_deterministically() {
    let fixture = frozen_multi_cohort_fixture();
    let report = compare_retrievability_models(&fixture);
    let replay = compare_retrievability_models(&fixture);
    assert_eq!(report, replay);
    assert_eq!(report.sequence_count, 7);
    assert_eq!(report.evaluated_transitions, 31);

    assert_eq!(report.recency.evaluated_transitions, 31);
    assert_eq!(report.fsrs.evaluated_transitions, 31);
    assert_eq!(report.rwkv.evaluated_transitions, 31);

    // Every metric stays strictly within exact fixed-point bounds.
    for metrics in [report.recency, report.fsrs, report.rwkv] {
        assert!(metrics.brier_score_ppm <= PPM_SCALE);
        assert!(metrics.ranking_accuracy_ppm <= PPM_SCALE);
        assert!(metrics.ranking_pairs > 0);
        assert!(metrics.log_loss_micro > 0);
    }

    // Both FSRS and RWKV significantly improve over pure recency decay on mixed cohorts.
    assert!(report.rwkv.brier_score_ppm < report.recency.brier_score_ppm);
    assert!(report.fsrs.brier_score_ppm < report.recency.brier_score_ppm);
    assert!(report.rwkv.log_loss_micro < report.recency.log_loss_micro);
    assert!(report.fsrs.log_loss_micro < report.recency.log_loss_micro);
    assert!(report.rwkv.ranking_accuracy_ppm > report.recency.ranking_accuracy_ppm);
    assert!(report.fsrs.ranking_accuracy_ppm > report.recency.ranking_accuracy_ppm);
}

#[test]
fn rwkv_streaming_step_matches_batch_history_and_interval_schedule_is_consistent() {
    let rwkv = RwkvRecurrentPredictor::new();
    let events = vec![
        ReviewEvent::new(0, ReviewRating::Good),
        ReviewEvent::new(24, ReviewRating::Good),
        ReviewEvent::new(72, ReviewRating::Easy),
        ReviewEvent::new(192, ReviewRating::Good),
    ];

    let mut streamed = RwkvState::default();
    for &event in &events {
        streamed = rwkv.step(&streamed, event);
    }
    let batched = rwkv.evaluate_history(&events);
    assert_eq!(streamed, batched);
    assert_eq!(streamed.review_count, 4);
    assert_eq!(streamed.recall_streak, 4);
    assert_eq!(streamed.lapse_count, 0);

    let pred = rwkv.predict(&events, 96, DEFAULT_TARGET_RETRIEVABILITY_PPM);
    assert_eq!(
        pred.retrievability_ppm,
        rwkv.retrievability_ppm(&streamed, 96)
    );
    // Scheduled interval satisfies R(interval) >= target (unless clipped at MIN_INTERVAL_HOURS).
    if pred.next_interval_hours > 1 {
        assert!(
            rwkv.retrievability_ppm(&streamed, pred.next_interval_hours)
                >= DEFAULT_TARGET_RETRIEVABILITY_PPM
        );
    }
}

#[test]
fn engine_advisory_salience_hint_is_opt_in_read_only_and_respects_forget_suppression() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(10_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("create workspace");

    let source_id = rid(0x41);
    let (source_draft, source_blob) = mneme_memory::build_source(
        source_id,
        rev(0x41),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"= Spaced Repetition Note\n\nFixed-point recall test.\n",
            media_type: "text/asciidoc",
            entity: None,
            path_hint: None,
        },
    )
    .expect("build source");

    let base_rev = workspace.current_revision().expect("base rev");
    workspace
        .commit(mneme_store::CommitCommand {
            base: base_rev,
            actor: "tester".to_owned(),
            scope: scope(),
            idempotency_key: "seed-source".to_owned(),
            records: vec![source_draft],
            source_blobs: vec![source_blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit source");

    let rev_before = workspace.current_revision().expect("rev before");
    let sequence = ReviewSequence {
        record_id: source_id,
        events: vec![
            ReviewEvent::new(0, ReviewRating::Good),
            ReviewEvent::new(24, ReviewRating::Good),
            ReviewEvent::new(72, ReviewRating::Easy),
        ],
    };

    // 1. Default-off returns None and does not mutate workspace revision.
    {
        let engine = mneme_retention::Engine::new(&mut workspace);
        let default_cfg = RetrievabilityConfig::default();
        assert_eq!(default_cfg.mode, RetrievabilityMode::Disabled);
        let hint = engine
            .advisory_salience_hint(&default_cfg, &sequence, 48)
            .expect("disabled hint");
        assert_eq!(hint, None);
    }
    assert_eq!(
        workspace.current_revision().expect("rev after disabled"),
        rev_before
    );

    // 2. Opt-in returns advisory hint for every model without mutating workspace revision.
    for model in [
        RetrievabilityModelKind::Recency,
        RetrievabilityModelKind::Fsrs,
        RetrievabilityModelKind::Rwkv,
    ] {
        let engine = mneme_retention::Engine::new(&mut workspace);
        let cfg = RetrievabilityConfig::enabled(model);
        let hint = engine
            .advisory_salience_hint(&cfg, &sequence, 48)
            .expect("enabled hint")
            .expect("eligible record produces hint");
        assert_eq!(hint.record_id, source_id);
        assert_eq!(hint.model, model);
        assert_eq!(hint.advisory, AdvisoryTag::ReadOnlyAdvisory);
        assert!(hint.retrievability_ppm <= PPM_SCALE);
        assert_eq!(hint.retrievability_ppm + hint.review_urgency_ppm, PPM_SCALE);
    }
    assert_eq!(
        workspace.current_revision().expect("rev after enabled"),
        rev_before
    );

    // 3. After Forget commits a suppression barrier, advisory hints MUST return None (no bypass!).
    let base_for_forget = workspace.current_revision().expect("rev for forget");
    let mut engine = mneme_retention::Engine::new(&mut workspace);
    let outcome = engine
        .execute(Request {
            actor: "custodian".to_owned(),
            scope: scope(),
            base_revision: base_for_forget,
            idempotency_key: "forget-source".to_owned(),
            operation: OperationKind::Forget,
            selector: Selector::Source(source_id),
            effective: None,
            policy: Policy::default(),
        })
        .expect("forget executes");
    assert!(outcome.logical_withdrawal);

    for model in [
        RetrievabilityModelKind::Recency,
        RetrievabilityModelKind::Fsrs,
        RetrievabilityModelKind::Rwkv,
    ] {
        let cfg = RetrievabilityConfig::enabled(model);
        let suppressed_hint = engine
            .advisory_salience_hint(&cfg, &sequence, 48)
            .expect("suppressed hint check");
        assert_eq!(suppressed_hint, None);
    }

    // Sanity check direct baseline structs compile cleanly from public crate root.
    let recency = RecencyBaseline::default();
    let fsrs = FsrsBaseline::new();
    assert!(recency.retrievability_ppm(0) == PPM_SCALE);
    assert!(fsrs.retrievability_ppm(0, 72_000) == PPM_SCALE);
}

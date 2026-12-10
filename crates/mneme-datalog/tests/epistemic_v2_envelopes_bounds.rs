//! Integration tests for Wave 16 Epistemic Cairns #3 (Typed Validity Envelopes &
//! O(Delta) DBSP Regime-Drift Detection) and #4 (Quantitative MetricBound Contradiction
//! & Attack Synthesizer).
#![allow(unknown_lints)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

const RECORD_ID_BYTES: usize = 16;

fn rec_id(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; RECORD_ID_BYTES])
}

fn rev_id(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; RECORD_ID_BYTES])
}

fn ws_rev(byte: u8) -> mneme_core::WorkspaceRevisionId {
    mneme_core::WorkspaceRevisionId::from_bytes([byte; RECORD_ID_BYTES])
}

fn test_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "epistemic-v2").expect("valid scope")
}

fn make_envelope(
    id_byte: u8,
    kind: mneme_core::RecordKind,
    scope: &mneme_core::ScopeId,
    payload: mneme_core::Payload,
) -> mneme_core::RecordEnvelope {
    mneme_core::RecordEnvelope {
        schema_version: 1,
        kind,
        record_id: rec_id(id_byte),
        revision_id: rev_id(id_byte),
        predecessor: None,
        scope: scope.clone(),
        recorded: mneme_core::RecordedTime::new(mneme_core::Timestamp::from_nanos(1), 1),
        payload,
    }
}

fn make_view(
    records: Vec<mneme_core::RecordEnvelope>,
    scope: &mneme_core::ScopeId,
) -> mneme_memory::View {
    let snapshot = mneme_store::Snapshot {
        revision: ws_rev(1),
        sequence: 1,
        parent: None,
        manifest_digest: mneme_core::ContentDigest::of_payload(&mneme_core::Value::string(
            "epistemic-v2-test",
        )),
        eligibility_generation: 0,
        records,
        index: mneme_core::SnapshotIndex::new(),
    };
    mneme_memory::View::new(snapshot, std::path::PathBuf::from("/tmp/mneme-test-view"))
        .with_access(mneme_memory::Access::scopes([scope.clone()]))
}

#[test]
fn envelope_evaluation_all_ops_scaled_decimals_and_unverifiable() {
    let envelope = mneme_datalog::ValidityEnvelope::new(vec![
        mneme_datalog::RegimePredicate::new(
            "os",
            mneme_datalog::RegimeOp::Eq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::text("linux")),
        ),
        mneme_datalog::RegimePredicate::new(
            "mode",
            mneme_datalog::RegimeOp::Neq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::text("debug")),
        ),
        mneme_datalog::RegimePredicate::new(
            "vault_size",
            mneme_datalog::RegimeOp::Lte,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
        ),
        mneme_datalog::RegimePredicate::new(
            "load_factor",
            mneme_datalog::RegimeOp::Lt,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::scaled_decimal(
                75, 2,
            )),
        ),
        mneme_datalog::RegimePredicate::new(
            "workers",
            mneme_datalog::RegimeOp::Gt,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1)),
        ),
        mneme_datalog::RegimePredicate::new(
            "min_ratio",
            mneme_datalog::RegimeOp::Gte,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::scaled_decimal(
                15, 1,
            )),
        ),
        mneme_datalog::RegimePredicate::new(
            "arch",
            mneme_datalog::RegimeOp::InSet,
            mneme_datalog::RegimeExpected::set(vec![
                mneme_datalog::RegimeValue::text("x86_64"),
                mneme_datalog::RegimeValue::text("aarch64"),
            ]),
        ),
        mneme_datalog::RegimePredicate::new(
            "toolchain_digest",
            mneme_datalog::RegimeOp::MatchesDigest,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::digest(
                "blake3:abcdef0123",
            )),
        ),
        mneme_datalog::RegimePredicate::new(
            "deterministic",
            mneme_datalog::RegimeOp::Eq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::Bool(true)),
        ),
    ]);

    let mut world = std::collections::BTreeMap::from([
        ("os".to_owned(), mneme_datalog::RegimeValue::text("linux")),
        (
            "mode".to_owned(),
            mneme_datalog::RegimeValue::text("release"),
        ),
        (
            "vault_size".to_owned(),
            mneme_datalog::RegimeValue::integer(1_000),
        ),
        // 0.749 < 0.75 (exact scaled comparison across differing scales)
        (
            "load_factor".to_owned(),
            mneme_datalog::RegimeValue::scaled_decimal(749, 3),
        ),
        ("workers".to_owned(), mneme_datalog::RegimeValue::integer(4)),
        // 1.500 >= 1.5 (exact scaled equality across differing scales)
        (
            "min_ratio".to_owned(),
            mneme_datalog::RegimeValue::scaled_decimal(1_500, 3),
        ),
        (
            "arch".to_owned(),
            mneme_datalog::RegimeValue::text("x86_64"),
        ),
        (
            "toolchain_digest".to_owned(),
            mneme_datalog::RegimeValue::digest("blake3:ABCDEF0123"),
        ),
        (
            "deterministic".to_owned(),
            mneme_datalog::RegimeValue::Bool(true),
        ),
    ]);

    assert_eq!(
        mneme_datalog::evaluate_envelope(&envelope, &world),
        mneme_datalog::RegimeStatus::Current
    );

    // Missing fact -> Unverifiable with sorted missing_keys.
    world.remove("arch");
    world.remove("os");
    assert_eq!(
        mneme_datalog::evaluate_envelope(&envelope, &world),
        mneme_datalog::RegimeStatus::Unverifiable {
            missing_keys: vec!["arch".to_owned(), "os".to_owned()],
        }
    );

    // Violation takes precedence over missing facts.
    world.insert(
        "vault_size".to_owned(),
        mneme_datalog::RegimeValue::integer(1_001),
    );
    let drifted = mneme_datalog::evaluate_envelope(&envelope, &world);
    assert!(matches!(
        drifted,
        mneme_datalog::RegimeStatus::RegimeDrifted { .. }
    ));
    if let mneme_datalog::RegimeStatus::RegimeDrifted { violated } = drifted {
        assert_eq!(violated.len(), 1);
        assert_eq!(violated[0].fact_key, "vault_size");
        assert_eq!(violated[0].op, mneme_datalog::RegimeOp::Lte);
    }
}

#[test]
fn exact_scaled_decimal_extreme_scales_and_signs() {
    // 1.5 == 1.5000
    assert_eq!(
        mneme_datalog::cmp_scaled_decimal(15, 1, 15_000, 4),
        std::cmp::Ordering::Equal
    );
    // Negative numbers: -1.5 < -1.25
    assert_eq!(
        mneme_datalog::cmp_scaled_decimal(-15, 1, -125, 2),
        std::cmp::Ordering::Less
    );
    // Extreme scale difference (no overflow): 1 * 10^(-50) < 1 * 10^0
    assert_eq!(
        mneme_datalog::cmp_scaled_decimal(1, 50, 1, 0),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        mneme_datalog::cmp_scaled_decimal(1, 0, 1, 50),
        std::cmp::Ordering::Greater
    );
    // Zero across any scale is equal.
    assert_eq!(
        mneme_datalog::cmp_scaled_decimal(0, 0, 0, 42),
        std::cmp::Ordering::Equal
    );
}

#[test]
fn envelope_json_preserves_roundtrip_and_legacy_boundary_compat() {
    let envelope = mneme_datalog::ValidityEnvelope::new(vec![
        mneme_datalog::RegimePredicate::new(
            "vault_size",
            mneme_datalog::RegimeOp::Lte,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
        ),
        mneme_datalog::RegimePredicate::new(
            "ratio",
            mneme_datalog::RegimeOp::Gte,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::scaled_decimal(
                95, 2,
            )),
        ),
    ]);

    let json = envelope
        .to_canonical_json()
        .expect("canonical json serialization");
    let from_json = mneme_datalog::ValidityEnvelope::from_json(&json).expect("json parse");
    assert_eq!(from_json.predicates.len(), 2);

    let preserves = envelope.to_preserves_value();
    let from_preserves = mneme_datalog::ValidityEnvelope::from_preserves_value(&preserves)
        .expect("preserves decode");
    assert_eq!(from_preserves, from_json);

    // Structured JSON in boundary-conditions parses cleanly.
    let parsed_structured = mneme_datalog::ValidityEnvelope::from_boundary_conditions_text(&json);
    assert_eq!(parsed_structured, Some(from_json));

    // Legacy free-text boundary-conditions returns None cleanly (100% backward compatible).
    let legacy = mneme_datalog::ValidityEnvelope::from_boundary_conditions_text(
        "Measured on aspen3 with 1,000 records under warm page cache.",
    );
    assert_eq!(legacy, None);
}

#[test]
fn regime_drift_tracker_o_delta_transitions_and_isolation() {
    let initial_world = std::collections::BTreeMap::from([
        (
            "vault_size".to_owned(),
            mneme_datalog::RegimeValue::integer(500),
        ),
        (
            "toolchain_digest".to_owned(),
            mneme_datalog::RegimeValue::digest("blake3:aaa"),
        ),
        ("os".to_owned(), mneme_datalog::RegimeValue::text("linux")),
    ]);
    let mut tracker = mneme_datalog::RegimeDriftTracker::with_world_state(initial_world);

    let r_vault = rec_id(1);
    let r_toolchain = rec_id(2);
    let r_os = rec_id(3);

    let status_vault = tracker.register_envelope(
        r_vault,
        mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
            "vault_size",
            mneme_datalog::RegimeOp::Lte,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
        )]),
    );
    let status_toolchain = tracker.register_envelope(
        r_toolchain,
        mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
            "toolchain_digest",
            mneme_datalog::RegimeOp::MatchesDigest,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::digest("blake3:aaa")),
        )]),
    );
    let status_os = tracker.register_envelope(
        r_os,
        mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
            "os",
            mneme_datalog::RegimeOp::Eq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::text("linux")),
        )]),
    );
    assert_eq!(status_vault, mneme_datalog::RegimeStatus::Current);
    assert_eq!(status_toolchain, mneme_datalog::RegimeStatus::Current);
    assert_eq!(status_os, mneme_datalog::RegimeStatus::Current);

    // Mutate an unrelated key: O(Delta) evaluates 0 envelopes and emits 0 transitions.
    let no_op_delta = std::collections::BTreeMap::from([(
        "unrelated_key".to_owned(),
        Some(mneme_datalog::RegimeValue::integer(999)),
    )]);
    let t0 = tracker.apply_world_state_delta(&no_op_delta);
    assert!(t0.is_empty());
    assert_eq!(tracker.last_evaluated_count(), 0);

    // Mutate vault_size beyond bound: ONLY r_vault is re-evaluated (count == 1).
    let drift_delta = std::collections::BTreeMap::from([(
        "vault_size".to_owned(),
        Some(mneme_datalog::RegimeValue::integer(5_000)),
    )]);
    let t1 = tracker.apply_world_state_delta(&drift_delta);
    assert_eq!(tracker.last_evaluated_count(), 1);
    assert_eq!(t1.len(), 1);
    assert_eq!(t1[0].record_id, r_vault);
    assert_eq!(t1[0].previous, mneme_datalog::RegimeStatus::Current);
    assert!(matches!(
        t1[0].current,
        mneme_datalog::RegimeStatus::RegimeDrifted { .. }
    ));

    // Restore vault_size within bound: RegimeDrifted -> Current.
    let recover_delta = std::collections::BTreeMap::from([(
        "vault_size".to_owned(),
        Some(mneme_datalog::RegimeValue::integer(750)),
    )]);
    let t2 = tracker.apply_world_state_delta(&recover_delta);
    assert_eq!(tracker.last_evaluated_count(), 1);
    assert_eq!(t2.len(), 1);
    assert_eq!(t2[0].record_id, r_vault);
    assert!(matches!(
        t2[0].previous,
        mneme_datalog::RegimeStatus::RegimeDrifted { .. }
    ));
    assert_eq!(t2[0].current, mneme_datalog::RegimeStatus::Current);

    // Retract vault_size: Current -> Unverifiable.
    let retract_delta = std::collections::BTreeMap::from([("vault_size".to_owned(), None)]);
    let t3 = tracker.apply_world_state_delta(&retract_delta);
    assert_eq!(tracker.last_evaluated_count(), 1);
    assert_eq!(t3.len(), 1);
    assert_eq!(
        t3[0].current,
        mneme_datalog::RegimeStatus::Unverifiable {
            missing_keys: vec!["vault_size".to_owned()],
        }
    );
}

#[test]
fn quantitative_attacks_cross_unit_pairwise_disjoint_and_incompatible_units() {
    let bound_save = mneme_datalog::MetricBound {
        record_id: rec_id(10),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Le,
        threshold: mneme_datalog::ScaledQuantity::integer(50, "ms"),
        regime: None,
    };

    // 2.502 s == 2502 ms > 50 ms -> RebutsQuantitativeBound (cross-unit!).
    let obs_slow = mneme_datalog::MetricObservation {
        record_id: rec_id(11),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::new(2_502, 3, "s"),
        regime: None,
        from_oracle_verdict: true,
    };

    // 49_500 us == 49.5 ms <= 50 ms -> satisfies bound, no attack.
    let obs_fast = mneme_datalog::MetricObservation {
        record_id: rec_id(12),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::integer(49_500, "us"),
        regime: None,
        from_oracle_verdict: true,
    };

    // Incompatible unit (MiB vs ms) -> fails closed, NO false attack!
    let obs_wrong_unit = mneme_datalog::MetricObservation {
        record_id: rec_id(13),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::integer(512, "MiB"),
        regime: None,
        from_oracle_verdict: false,
    };

    assert!(matches!(
        mneme_datalog::normalize_compatible_units(&bound_save.threshold, &obs_wrong_unit.observed),
        Err(mneme_datalog::UnitError::IncompatibleUnits { .. })
    ));

    let attacks = mneme_datalog::synthesize_quantitative_attacks(
        std::slice::from_ref(&bound_save),
        &[obs_slow.clone(), obs_fast, obs_wrong_unit],
    );
    assert_eq!(attacks.len(), 1);
    assert_eq!(attacks[0].attacker, obs_slow.record_id);
    assert_eq!(attacks[0].target, bound_save.record_id);
    assert_eq!(
        attacks[0].kind,
        mneme_datalog::SynthesizedAttackKind::RebutsQuantitativeBound
    );

    // Pairwise incompatible bounds: x <= 50 ms vs x >= 0.1 s (100 ms).
    let bound_high = mneme_datalog::MetricBound {
        record_id: rec_id(14),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Ge,
        threshold: mneme_datalog::ScaledQuantity::new(1, 1, "s"),
        regime: None,
    };
    let pairwise = mneme_datalog::synthesize_quantitative_attacks(&[bound_save, bound_high], &[]);
    assert_eq!(pairwise.len(), 1);
    assert_eq!(
        pairwise[0].kind,
        mneme_datalog::SynthesizedAttackKind::PairwiseIncompatibleBounds
    );
    assert_eq!(pairwise[0].attacker, rec_id(10));
    assert_eq!(pairwise[0].target, rec_id(14));
}

#[test]
fn disjoint_regimes_do_not_falsely_conflict() {
    let env_small =
        mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
            "vault_size",
            mneme_datalog::RegimeOp::Eq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
        )]);
    let env_large =
        mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
            "vault_size",
            mneme_datalog::RegimeOp::Eq,
            mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(10_000)),
        )]);
    assert_eq!(
        mneme_datalog::check_envelopes_overlap(Some(&env_small), Some(&env_large)),
        mneme_datalog::EnvelopeOverlap::Disjoint
    );

    // Inequality disjoint regimes: vault_size <= 1000 vs vault_size >= 10000.
    let env_le = mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
        "vault_size",
        mneme_datalog::RegimeOp::Lte,
        mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
    )]);
    let env_ge = mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
        "vault_size",
        mneme_datalog::RegimeOp::Gte,
        mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(10_000)),
    )]);
    assert_eq!(
        mneme_datalog::check_envelopes_overlap(Some(&env_le), Some(&env_ge)),
        mneme_datalog::EnvelopeOverlap::Disjoint
    );

    let b_small = mneme_datalog::MetricBound {
        record_id: rec_id(20),
        entity: "vault".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Le,
        threshold: mneme_datalog::ScaledQuantity::integer(50, "ms"),
        regime: Some(env_small),
    };
    let b_large = mneme_datalog::MetricBound {
        record_id: rec_id(21),
        entity: "vault".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Ge,
        threshold: mneme_datalog::ScaledQuantity::integer(2_000, "ms"),
        regime: Some(env_large),
    };
    let obs_large = mneme_datalog::MetricObservation {
        record_id: rec_id(22),
        entity: "vault".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::integer(2_502, "ms"),
        regime: Some(env_ge),
        from_oracle_verdict: true,
    };

    // Disjoint regimes produce ZERO attacks.
    let attacks = mneme_datalog::synthesize_quantitative_attacks(&[b_small, b_large], &[obs_large]);
    assert!(attacks.is_empty());
}

#[test]
fn byte_percent_ratio_and_between_bounds() {
    // 1 GiB == 1024 MiB
    assert_eq!(
        mneme_datalog::compare_quantities(
            &mneme_datalog::ScaledQuantity::integer(1, "GiB"),
            &mneme_datalog::ScaledQuantity::integer(1_024, "MiB"),
        ),
        Ok(std::cmp::Ordering::Equal)
    );
    // 50 bps == 0.5% == 0.005 ratio
    assert_eq!(
        mneme_datalog::compare_quantities(
            &mneme_datalog::ScaledQuantity::integer(50, "bps"),
            &mneme_datalog::ScaledQuantity::new(5, 3, "ratio"),
        ),
        Ok(std::cmp::Ordering::Equal)
    );
    // 1% < 0.025 ratio
    assert_eq!(
        mneme_datalog::compare_quantities(
            &mneme_datalog::ScaledQuantity::integer(1, "%"),
            &mneme_datalog::ScaledQuantity::new(25, 3, "ratio"),
        ),
        Ok(std::cmp::Ordering::Less)
    );

    let between = mneme_datalog::MetricBound {
        record_id: rec_id(30),
        entity: "cache".to_owned(),
        metric: "hit_rate".to_owned(),
        op: mneme_datalog::BoundOp::Between {
            low: mneme_datalog::ScaledQuantity::integer(80, "%"),
            high: mneme_datalog::ScaledQuantity::integer(99, "%"),
        },
        threshold: mneme_datalog::ScaledQuantity::integer(80, "%"),
        regime: None,
    };
    let obs_inside = mneme_datalog::MetricObservation {
        record_id: rec_id(31),
        entity: "cache".to_owned(),
        metric: "hit_rate".to_owned(),
        observed: mneme_datalog::ScaledQuantity::new(90, 2, "ratio"),
        regime: None,
        from_oracle_verdict: false,
    };
    let obs_outside = mneme_datalog::MetricObservation {
        record_id: rec_id(32),
        entity: "cache".to_owned(),
        metric: "hit_rate".to_owned(),
        observed: mneme_datalog::ScaledQuantity::new(75, 2, "ratio"),
        regime: None,
        from_oracle_verdict: false,
    };

    let attacks =
        mneme_datalog::synthesize_quantitative_attacks(&[between], &[obs_inside, obs_outside]);
    assert_eq!(attacks.len(), 1);
    assert_eq!(attacks[0].attacker, rec_id(32));
    assert_eq!(attacks[0].target, rec_id(30));
}

#[test]
fn view_extraction_envelopes_bounds_and_watch_bundle() {
    let scope = test_scope();

    let world_assertion = make_envelope(
        40,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("predicate"),
                mneme_core::Value::symbol("vault_size"),
            ),
            (
                mneme_core::Symbol::from("value"),
                mneme_core::Value::integer(5_000),
            ),
            (
                mneme_core::Symbol::from("polarity"),
                mneme_core::Value::symbol("affirm"),
            ),
        ]),
    );

    let env = mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
        "vault_size",
        mneme_datalog::RegimeOp::Lte,
        mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
    )]);

    let bound = mneme_datalog::MetricBound {
        record_id: rec_id(41),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Le,
        threshold: mneme_datalog::ScaledQuantity::integer(50, "ms"),
        regime: None,
    };
    let bound_record = make_envelope(
        41,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("validity-envelope"),
                env.to_preserves_value(),
            ),
            (
                mneme_core::Symbol::from("metric-bound"),
                mneme_core::Value::string(serde_json::to_string(&bound).expect("serialize bound")),
            ),
        ]),
    );

    let obs = mneme_datalog::MetricObservation {
        record_id: rec_id(42),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::integer(250, "ms"),
        regime: None,
        from_oracle_verdict: false,
    };
    let obs_record = make_envelope(
        42,
        mneme_core::RecordKind::OracleVerdict,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("boundary-conditions"),
                mneme_core::Value::string("legacy free text ignored safely"),
            ),
            (
                mneme_core::Symbol::from("metric-observation"),
                mneme_core::Value::string(serde_json::to_string(&obs).expect("serialize obs")),
            ),
        ]),
    );

    let view = make_view(vec![world_assertion, bound_record, obs_record], &scope);

    // World state extracted cleanly.
    let ws = mneme_datalog::extract_world_state_from_view(&view);
    assert_eq!(
        ws.get("vault_size"),
        Some(&mneme_datalog::RegimeValue::integer(5_000))
    );

    // View envelopes evaluated: rec_id(41) has drifted; rec_id(42) legacy text is skipped.
    let statuses = mneme_datalog::evaluate_view_envelopes(&view);
    assert_eq!(statuses.len(), 1);
    assert!(matches!(
        statuses.get(&rec_id(41)),
        Some(mneme_datalog::RegimeStatus::RegimeDrifted { .. })
    ));

    // RegimeDriftWatch syncs with view.
    let mut watch = mneme_datalog::RegimeDriftWatch::new();
    let _initial = watch.sync_view(&view);
    assert!(matches!(
        watch.tracker().status(rec_id(41)),
        Some(mneme_datalog::RegimeStatus::RegimeDrifted { .. })
    ));

    // View bounds check finds BOTH RebutsQuantitativeBound (42 -> 41) AND UndercutsStaleRegime (40 -> 41).
    let attacks = mneme_datalog::extract_and_check_view_bounds(&view);
    assert_eq!(attacks.len(), 2);
    let has_rebut = attacks.iter().any(|a| {
        a.kind == mneme_datalog::SynthesizedAttackKind::RebutsQuantitativeBound
            && a.attacker == rec_id(42)
            && a.target == rec_id(41)
    });
    let has_undercut = attacks.iter().any(|a| {
        a.kind == mneme_datalog::SynthesizedAttackKind::UndercutsStaleRegime
            && a.attacker == rec_id(40)
            && a.target == rec_id(41)
    });
    assert!(has_rebut);
    assert!(has_undercut);

    // Canonical watch bundle validates cleanly.
    let bundle = mneme_datalog::regime_drift_watch_bundle("w16-regime-drift");
    assert!(bundle.validate().is_ok());
}

#[test]
fn retracted_and_superseded_assertions_are_excluded_from_envelopes_and_bounds() {
    let scope = test_scope();

    let retracted_world = make_envelope(
        50,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("predicate"),
                mneme_core::Value::symbol("vault_size"),
            ),
            (
                mneme_core::Symbol::from("value"),
                mneme_core::Value::integer(99_999),
            ),
            (
                mneme_core::Symbol::from("polarity"),
                mneme_core::Value::symbol("affirm"),
            ),
            (
                mneme_core::Symbol::from("lifecycle"),
                mneme_core::Value::symbol("retracted"),
            ),
        ]),
    );

    let env = mneme_datalog::ValidityEnvelope::new(vec![mneme_datalog::RegimePredicate::new(
        "vault_size",
        mneme_datalog::RegimeOp::Lte,
        mneme_datalog::RegimeExpected::single(mneme_datalog::RegimeValue::integer(1_000)),
    )]);

    let superseded_bound = mneme_datalog::MetricBound {
        record_id: rec_id(51),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Le,
        threshold: mneme_datalog::ScaledQuantity::integer(10, "ms"),
        regime: None,
    };
    let superseded_record = make_envelope(
        51,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("lifecycle"),
                mneme_core::Value::symbol("superseded"),
            ),
            (
                mneme_core::Symbol::from("validity-envelope"),
                env.to_preserves_value(),
            ),
            (
                mneme_core::Symbol::from("metric-bound"),
                mneme_core::Value::string(
                    serde_json::to_string(&superseded_bound).expect("serialize bound"),
                ),
            ),
        ]),
    );

    let active_world = make_envelope(
        52,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("predicate"),
                mneme_core::Value::symbol("vault_size"),
            ),
            (
                mneme_core::Symbol::from("value"),
                mneme_core::Value::integer(500),
            ),
            (
                mneme_core::Symbol::from("polarity"),
                mneme_core::Value::symbol("affirm"),
            ),
            (
                mneme_core::Symbol::from("lifecycle"),
                mneme_core::Value::symbol("accepted"),
            ),
        ]),
    );

    let active_bound = mneme_datalog::MetricBound {
        record_id: rec_id(53),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        op: mneme_datalog::BoundOp::Le,
        threshold: mneme_datalog::ScaledQuantity::integer(50, "ms"),
        regime: None,
    };
    let active_record = make_envelope(
        53,
        mneme_core::RecordKind::Assertion,
        &scope,
        mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("lifecycle"),
                mneme_core::Value::symbol("accepted"),
            ),
            (
                mneme_core::Symbol::from("validity-envelope"),
                env.to_preserves_value(),
            ),
            (
                mneme_core::Symbol::from("metric-bound"),
                mneme_core::Value::string(
                    serde_json::to_string(&active_bound).expect("serialize bound"),
                ),
            ),
        ]),
    );

    let obs = mneme_datalog::MetricObservation {
        record_id: rec_id(54),
        entity: "mneme-store".to_owned(),
        metric: "save_p95".to_owned(),
        observed: mneme_datalog::ScaledQuantity::integer(25, "ms"),
        regime: None,
        from_oracle_verdict: false,
    };
    let obs_record = make_envelope(
        54,
        mneme_core::RecordKind::OracleVerdict,
        &scope,
        mneme_core::Payload::new([(
            mneme_core::Symbol::from("metric-observation"),
            mneme_core::Value::string(serde_json::to_string(&obs).expect("serialize obs")),
        )]),
    );

    let view = make_view(
        vec![
            retracted_world,
            superseded_record,
            active_world,
            active_record,
            obs_record,
        ],
        &scope,
    );

    let ws = mneme_datalog::extract_world_state_from_view(&view);
    assert_eq!(
        ws.get("vault_size"),
        Some(&mneme_datalog::RegimeValue::integer(500)),
        "retracted world-state assertion must not pollute world_state"
    );

    let statuses = mneme_datalog::evaluate_view_envelopes(&view);
    assert_eq!(statuses.len(), 1);
    assert_eq!(
        statuses.get(&rec_id(53)),
        Some(&mneme_datalog::RegimeStatus::Current)
    );
    assert!(!statuses.contains_key(&rec_id(51)));

    let mut watch = mneme_datalog::RegimeDriftWatch::new();
    let _ = watch.sync_view(&view);
    assert!(watch.tracker().status(rec_id(51)).is_none());
    assert_eq!(
        watch.tracker().status(rec_id(53)),
        Some(&mneme_datalog::RegimeStatus::Current)
    );

    // 25ms satisfies active bound (<= 50ms) and must NOT synthesize an attack against superseded (<= 10ms).
    let attacks = mneme_datalog::extract_and_check_view_bounds(&view);
    assert!(
        attacks.is_empty(),
        "superseded bound must not produce quantitative attacks: {attacks:?}"
    );
}

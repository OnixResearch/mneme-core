//! `#96` Ephyra-style structured property-based test suite for `mneme-datalog`.
//!
//! Verifies with custom structural generators and shrinking:
//! - Datalog positive-stratum monotonicity (`F1 ⊆ F2 => eval(F1) ⊆ eval(F2)`)
//! - Stratified negation determinism under arbitrary permutation of input facts
//! - `ValidityEnvelope` Preserves and canonical JSON roundtrip exactness + evaluation parity
//! - `ScaledQuantity` unit-normalization reflexivity, antisymmetry, transitivity, and idempotence
#![allow(
    unknown_lints,
    no_unwrap,
    magic_number,
    function_length,
    non_trait_imports,
    explicit_defaults,
    too_many_parameters
)] // property test harness
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use mneme_datalog::{
    Atom, BuildRequest, EpistemicStatus, Limits, Literal, Query, RegimeExpected, RegimeOp,
    RegimePredicate, RegimeValue, Rule, RuleBundle, RuleBundleOptions, ScaledQuantity, Service,
    Term, ValidityEnvelope, compare_quantities, evaluate_envelope, normalize_compatible_units,
};
use proptest::prelude::*;

fn test_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "ephyra-datalog").expect("scope")
}

fn entity_id(index: u8) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x10;
    bytes[1] = index;
    mneme_core::RecordId::from_bytes(bytes)
}

fn entity_rev(index: u8) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x11;
    bytes[1] = index;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn relation_id(tag: u8, from: u8, to: u8) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[1] = from;
    bytes[2] = to;
    mneme_core::RecordId::from_bytes(bytes)
}

fn relation_rev(tag: u8, from: u8, to: u8) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag.wrapping_add(0x40);
    bytes[1] = from;
    bytes[2] = to;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn make_entity_draft(index: u8) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: entity_id(index),
        revision_id: entity_rev(index),
        predecessor: None,
        scope: test_scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("concept"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(format!("node-{index}")),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn make_relation_draft(tag: u8, kind: &str, from: u8, to: u8) -> mneme_store::RecordDraft {
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: relation_id(tag, from, to),
        revision_id: relation_rev(tag, from, to),
        predecessor: None,
        scope: test_scope(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(kind),
            ),
            (
                mneme_core::Symbol::from("from"),
                mneme_core::Reference::local(entity_id(from), mneme_core::RecordKind::Entity)
                    .to_value(),
            ),
            (
                mneme_core::Symbol::from("to"),
                mneme_core::Reference::local(entity_id(to), mneme_core::RecordKind::Entity)
                    .to_value(),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]),
    }
}

fn build_and_query(
    records: Vec<mneme_store::RecordDraft>,
    bundle: RuleBundle,
    predicates: &[&str],
) -> BTreeMap<String, BTreeSet<(Vec<mneme_core::Value>, EpistemicStatus)>> {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace = mneme_store::Workspace::create(
        temp.path(),
        mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        },
    )
    .expect("workspace");

    let base = workspace.current_revision().expect("base");
    let rev = workspace
        .commit(mneme_store::CommitCommand {
            base,
            actor: "ephyra-pbt".to_owned(),
            scope: test_scope(),
            idempotency_key: "seed".to_owned(),
            records,
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit")
        .revision;

    let mut service = Service::new(&mut workspace);
    let build = service
        .build(BuildRequest {
            actor: "ephyra-pbt".to_owned(),
            scope: test_scope(),
            revision: rev,
            bundle,
            limits: Limits::default(),
            publish: false,
            incomplete_extents: BTreeSet::new(),
            cancellation: None,
            access: mneme_memory::Access::scopes([test_scope()]),
            at: None,
        })
        .expect("build");

    let mut out = BTreeMap::new();
    for &pred in predicates {
        let result = service
            .query_build(&build, Query::all(pred, 512))
            .expect("query");
        let rows: BTreeSet<(Vec<mneme_core::Value>, EpistemicStatus)> = result
            .rows
            .into_iter()
            .map(|row| (row.values, row.epistemic))
            .collect();
        out.insert(pred.to_owned(), rows);
    }
    out
}

fn positive_reachability_bundle() -> RuleBundle {
    let mut base_predicates = BTreeMap::new();
    base_predicates.insert("entity".to_owned(), 3);
    base_predicates.insert("relation".to_owned(), 3);
    RuleBundle::new(RuleBundleOptions {
        id: "ephyra-positive-reach".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates: BTreeSet::new(),
        rules: vec![
            Rule::new(
                "reach-base",
                Atom::new("reach", vec![Term::var("X"), Term::var("Y")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![
                        Term::constant(mneme_core::Value::symbol("edge")),
                        Term::var("X"),
                        Term::var("Y"),
                    ],
                ))],
            ),
            Rule::new(
                "reach-step",
                Atom::new("reach", vec![Term::var("X"), Term::var("Z")]),
                vec![
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![
                            Term::constant(mneme_core::Value::symbol("edge")),
                            Term::var("X"),
                            Term::var("Y"),
                        ],
                    )),
                    Literal::Positive(Atom::new("reach", vec![Term::var("Y"), Term::var("Z")])),
                ],
            ),
        ],
    })
}

fn stratified_negation_bundle() -> RuleBundle {
    let mut base_predicates = BTreeMap::new();
    base_predicates.insert("entity".to_owned(), 3);
    base_predicates.insert("relation".to_owned(), 3);
    let mut complete_predicates = BTreeSet::new();
    complete_predicates.insert("entity".to_owned());
    complete_predicates.insert("relation".to_owned());
    complete_predicates.insert("blocked".to_owned());
    RuleBundle::new(RuleBundleOptions {
        id: "ephyra-stratified-neg".to_owned(),
        version: "1".to_owned(),
        schema_version: 1,
        base_predicates,
        complete_predicates,
        rules: vec![
            Rule::new(
                "blocked-node",
                Atom::new("blocked", vec![Term::var("X")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![
                        Term::constant(mneme_core::Value::symbol("blocks")),
                        Term::var("X"),
                        Term::var("Y"),
                    ],
                ))],
            ),
            Rule::new(
                "unblocked-node",
                Atom::new("unblocked", vec![Term::var("X")]),
                vec![
                    Literal::Positive(Atom::new(
                        "entity",
                        vec![
                            Term::var("X"),
                            Term::constant(mneme_core::Value::symbol("concept")),
                            Term::var("L"),
                        ],
                    )),
                    Literal::Negative(Atom::new("blocked", vec![Term::var("X")])),
                ],
            ),
            Rule::new(
                "reach-base",
                Atom::new("reach", vec![Term::var("X"), Term::var("Y")]),
                vec![Literal::Positive(Atom::new(
                    "relation",
                    vec![
                        Term::constant(mneme_core::Value::symbol("edge")),
                        Term::var("X"),
                        Term::var("Y"),
                    ],
                ))],
            ),
            Rule::new(
                "reach-step",
                Atom::new("reach", vec![Term::var("X"), Term::var("Z")]),
                vec![
                    Literal::Positive(Atom::new(
                        "relation",
                        vec![
                            Term::constant(mneme_core::Value::symbol("edge")),
                            Term::var("X"),
                            Term::var("Y"),
                        ],
                    )),
                    Literal::Positive(Atom::new("reach", vec![Term::var("Y"), Term::var("Z")])),
                ],
            ),
            Rule::new(
                "clear-reach",
                Atom::new("clear_reach", vec![Term::var("X"), Term::var("Y")]),
                vec![
                    Literal::Positive(Atom::new("reach", vec![Term::var("X"), Term::var("Y")])),
                    Literal::Positive(Atom::new("unblocked", vec![Term::var("X")])),
                    Literal::Positive(Atom::new("unblocked", vec![Term::var("Y")])),
                ],
            ),
        ],
    })
}

fn arb_regime_value() -> impl Strategy<Value = RegimeValue> {
    prop_oneof![
        "[a-z0-9_-]{1,12}".prop_map(RegimeValue::text),
        (-100_000_i128..=100_000_i128).prop_map(RegimeValue::integer),
        (-100_000_i128..=100_000_i128, 0_u32..=9_u32)
            .prop_map(|(value, scale)| RegimeValue::scaled_decimal(value, scale)),
        "[a-f0-9]{8,16}".prop_map(|hex| RegimeValue::digest(format!("blake3:{hex}"))),
        any::<bool>().prop_map(RegimeValue::Bool),
    ]
}

fn arb_regime_op() -> impl Strategy<Value = RegimeOp> {
    prop_oneof![
        Just(RegimeOp::Eq),
        Just(RegimeOp::Neq),
        Just(RegimeOp::Lt),
        Just(RegimeOp::Lte),
        Just(RegimeOp::Gt),
        Just(RegimeOp::Gte),
        Just(RegimeOp::InSet),
        Just(RegimeOp::MatchesDigest),
    ]
}

fn arb_regime_predicate() -> impl Strategy<Value = RegimePredicate> {
    (
        prop_oneof![
            Just("vault_size".to_owned()),
            Just("load_factor".to_owned()),
            Just("toolchain_digest".to_owned()),
            Just("env".to_owned()),
            Just("strict_mode".to_owned()),
        ],
        arb_regime_op(),
        arb_regime_value(),
        prop::collection::vec(arb_regime_value(), 0..=4),
    )
        .prop_map(|(key, op, single, set_vals)| {
            let expected = if op == RegimeOp::InSet {
                RegimeExpected::set(set_vals)
            } else {
                RegimeExpected::single(single)
            };
            RegimePredicate::new(key, op, expected)
        })
}

fn arb_validity_envelope() -> impl Strategy<Value = ValidityEnvelope> {
    prop::collection::vec(arb_regime_predicate(), 0..=6).prop_map(ValidityEnvelope::new)
}

fn arb_world_state() -> impl Strategy<Value = BTreeMap<String, RegimeValue>> {
    prop::collection::btree_map(
        prop_oneof![
            Just("vault_size".to_owned()),
            Just("load_factor".to_owned()),
            Just("toolchain_digest".to_owned()),
            Just("env".to_owned()),
            Just("strict_mode".to_owned()),
        ],
        arb_regime_value(),
        0..=5,
    )
}

fn arb_compatible_quantity_triple()
-> impl Strategy<Value = (ScaledQuantity, ScaledQuantity, ScaledQuantity)> {
    let time_unit = prop_oneof![
        Just("ns"),
        Just("us"),
        Just("ms"),
        Just("s"),
        Just("min"),
        Just("h"),
    ];
    let byte_unit = prop_oneof![
        Just("B"),
        Just("KiB"),
        Just("MiB"),
        Just("GiB"),
        Just("KB"),
        Just("MB"),
        Just("GB"),
    ];
    let ratio_unit = prop_oneof![Just("ratio"), Just("%"), Just("bps"), Just("ppm")];

    let mk_triple = |unit_strat: BoxedStrategy<&'static str>| {
        (
            (
                -10_000_000_i128..=10_000_000_i128,
                0_u32..=6_u32,
                unit_strat.clone(),
            ),
            (
                -10_000_000_i128..=10_000_000_i128,
                0_u32..=6_u32,
                unit_strat.clone(),
            ),
            (
                -10_000_000_i128..=10_000_000_i128,
                0_u32..=6_u32,
                unit_strat,
            ),
        )
            .prop_map(|((ma, sa, ua), (mb, sb, ub), (mc, sc, uc))| {
                (
                    ScaledQuantity::new(ma, sa, ua),
                    ScaledQuantity::new(mb, sb, ub),
                    ScaledQuantity::new(mc, sc, uc),
                )
            })
    };

    prop_oneof![
        mk_triple(time_unit.boxed()),
        mk_triple(byte_unit.boxed()),
        mk_triple(ratio_unit.boxed()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn datalog_positive_stratum_monotonicity(
        base_edges in prop::collection::btree_set((0_u8..5_u8, 0_u8..5_u8), 0..=6),
        extra_edges in prop::collection::btree_set((0_u8..5_u8, 0_u8..5_u8), 0..=4),
    ) {
        let mut records_small = Vec::new();
        for n in 0_u8..5_u8 {
            records_small.push(make_entity_draft(n));
        }
        for &(from, to) in &base_edges {
            records_small.push(make_relation_draft(0x20, "edge", from, to));
        }

        let mut union_edges = base_edges.clone();
        union_edges.extend(extra_edges.iter().copied());
        let mut records_large = Vec::new();
        for n in 0_u8..5_u8 {
            records_large.push(make_entity_draft(n));
        }
        for &(from, to) in &union_edges {
            records_large.push(make_relation_draft(0x20, "edge", from, to));
        }

        let small_out = build_and_query(records_small, positive_reachability_bundle(), &["reach"]);
        let large_out = build_and_query(records_large, positive_reachability_bundle(), &["reach"]);

        let small_rows = &small_out["reach"];
        let large_rows = &large_out["reach"];
        for row in small_rows {
            prop_assert!(
                large_rows.contains(row),
                "monotonicity violated: row {:?} derived in subset missing from superset",
                row
            );
        }
    }

    #[test]
    fn datalog_stratified_negation_deterministic_under_fact_permutation(
        edges in prop::collection::btree_set((0_u8..5_u8, 0_u8..5_u8), 0..=6),
        blocks in prop::collection::btree_set((0_u8..5_u8, 0_u8..5_u8), 0..=4),
        perm_seed in any::<u64>(),
    ) {
        let mut records_a = Vec::new();
        for n in 0_u8..5_u8 {
            records_a.push(make_entity_draft(n));
        }
        for &(from, to) in &edges {
            records_a.push(make_relation_draft(0x20, "edge", from, to));
        }
        for &(from, to) in &blocks {
            records_a.push(make_relation_draft(0x21, "blocks", from, to));
        }

        // Build a deterministic permutation of all records (keeping entities and relations shuffled).
        let mut indexed: Vec<(u64, mneme_store::RecordDraft)> = records_a
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, rec)| {
                let mix = perm_seed
                    .wrapping_mul(6364136223846793005_u64)
                    .wrapping_add((i as u64).wrapping_mul(1442695040888963407_u64))
                    ^ u64::from(rec.record_id.as_bytes()[0])
                    ^ (u64::from(rec.record_id.as_bytes()[1]) << 8)
                    ^ (u64::from(rec.record_id.as_bytes()[2]) << 16);
                (mix, rec)
            })
            .collect();
        indexed.sort_by_key(|(k, _)| *k);
        let records_b: Vec<mneme_store::RecordDraft> =
            indexed.into_iter().map(|(_, rec)| rec).collect();

        let preds = &["unblocked", "reach", "clear_reach"];
        let out_a = build_and_query(records_a, stratified_negation_bundle(), preds);
        let out_b = build_and_query(records_b, stratified_negation_bundle(), preds);
        prop_assert_eq!(out_a, out_b);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn validity_envelope_preserves_and_json_roundtrip_exactness(
        envelope in arb_validity_envelope(),
        world in arb_world_state(),
    ) {
        let mut expected_canonical = envelope.clone();
        expected_canonical.predicates.sort();

        // Preserves binary/value roundtrip.
        let preserves_val = envelope.to_preserves_value();
        let bytes = mneme_core::encode(&preserves_val);
        let decoded_val = mneme_core::decode_canonical(&bytes).expect("canonical preserves decode");
        let from_preserves =
            ValidityEnvelope::from_preserves_value(&decoded_val).expect("envelope from preserves");
        prop_assert_eq!(&from_preserves, &expected_canonical);

        // Canonical JSON roundtrip.
        let json = envelope.to_canonical_json().expect("canonical json");
        let from_json = ValidityEnvelope::from_json(&json).expect("envelope from json");
        prop_assert_eq!(&from_json, &expected_canonical);

        // Semantic evaluation parity across original, Preserves, and JSON roundtrips.
        let status_orig = evaluate_envelope(&envelope, &world);
        let status_preserves = evaluate_envelope(&from_preserves, &world);
        let status_json = evaluate_envelope(&from_json, &world);
        prop_assert_eq!(&status_orig, &status_preserves);
        prop_assert_eq!(&status_orig, &status_json);
    }

    #[test]
    fn scaled_quantity_unit_normalization_antisymmetry_and_transitivity(
        (a, b, c) in arb_compatible_quantity_triple(),
    ) {
        // Reflexivity.
        prop_assert_eq!(compare_quantities(&a, &a).expect("self cmp"), Ordering::Equal);

        // Antisymmetry.
        let ab = compare_quantities(&a, &b).expect("a vs b");
        let ba = compare_quantities(&b, &a).expect("b vs a");
        prop_assert_eq!(ab, ba.reverse());

        // Normalization preserves ordering and is idempotent.
        let (na, nb) = normalize_compatible_units(&a, &b).expect("normalize a,b");
        prop_assert_eq!(&na.unit, &nb.unit);
        prop_assert_eq!(compare_quantities(&na, &nb).expect("norm cmp"), ab);
        let (na2, nb2) = normalize_compatible_units(&na, &nb).expect("idempotent normalize");
        prop_assert_eq!(compare_quantities(&na2, &nb2).expect("norm2 cmp"), ab);
        prop_assert_eq!(compare_quantities(&na, &na2).expect("self norm eq"), Ordering::Equal);

        // Transitivity across all three compatible quantities.
        let mut triple = [a, b, c];
        triple.sort_by(|left, right| compare_quantities(left, right).expect("compatible sort"));
        let ord_01 = compare_quantities(&triple[0], &triple[1]).expect("0 vs 1");
        let ord_12 = compare_quantities(&triple[1], &triple[2]).expect("1 vs 2");
        let ord_02 = compare_quantities(&triple[0], &triple[2]).expect("0 vs 2");
        prop_assert_ne!(ord_01, Ordering::Greater);
        prop_assert_ne!(ord_12, Ordering::Greater);
        prop_assert_ne!(ord_02, Ordering::Greater);
    }
}

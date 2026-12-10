//! `#96` Ephyra-style structured property-based test suite for `mneme-core`.
//!
//! Verifies with custom recursive structural generators and shrinking:
//! - Preserves canonical binary `encode`/`decode`/`decode_canonical` roundtrip
//! - Canonical byte determinism and injectivity across arbitrary nested `Value` trees
//! - Total ordering reflexivity, antisymmetry, and transitivity (`Ord` on `Value`)
//! - `RecordId` roundtrip and BLAKE3 `ContentDigest` / `kernel_digest` stability
#![allow(
    unknown_lints,
    no_unwrap,
    magic_number,
    function_length,
    non_trait_imports,
    explicit_defaults
)] // property test harness
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cmp::Ordering;

use mneme_core::{
    ContentDigest, Double, HashAlgorithm, Path, RecordId, Value, decode, decode_canonical, encode,
    kernel_digest,
};
use proptest::prelude::*;

fn arb_double() -> impl Strategy<Value = Double> {
    prop_oneof![
        Just(Double::new(0.0)),
        Just(Double::new(-0.0)),
        Just(Double::new(1.0)),
        Just(Double::new(-1.0)),
        Just(Double::new(f64::INFINITY)),
        Just(Double::new(f64::NEG_INFINITY)),
        Just(Double::from_bits(0x7ff8_0000_0000_0000)),
        any::<u64>().prop_map(Double::from_bits),
    ]
}

fn arb_signed_integer() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<i64>().prop_map(Value::integer),
        any::<i128>().prop_map(Value::integer),
        (any::<bool>(), prop::collection::vec(any::<u8>(), 1..=24)).prop_map(|(neg, bytes)| {
            let sign = if neg {
                num_bigint::Sign::Minus
            } else {
                num_bigint::Sign::Plus
            };
            Value::integer(num_bigint::BigInt::from_bytes_be(sign, &bytes))
        }),
    ]
}

fn arb_leaf_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<bool>().prop_map(Value::Boolean),
        arb_double().prop_map(Value::Double),
        arb_signed_integer(),
        "[-a-zA-Z0-9_ :/αβγ]{0,24}".prop_map(Value::string),
        prop::collection::vec(any::<u8>(), 0..=24).prop_map(Value::bytes),
        "[a-z][a-z0-9_-]{0,16}".prop_map(Value::symbol),
    ]
}

fn arb_value() -> impl Strategy<Value = Value> {
    arb_leaf_value().prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=5).prop_map(Value::sequence),
            prop::collection::vec(inner.clone(), 0..=5).prop_map(Value::set),
            prop::collection::vec((inner.clone(), inner.clone()), 0..=5)
                .prop_map(Value::dictionary),
            (inner.clone(), prop::collection::vec(inner.clone(), 0..=4))
                .prop_map(|(label, fields)| Value::record(label, fields)),
            inner.prop_map(|embedded| Value::Embedded(Box::new(embedded))),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn preserves_canonical_encode_decode_roundtrip(value in arb_value()) {
        let bytes = encode(&value);
        let decoded = decode(&bytes).expect("decode canonical bytes");
        let decoded_canonical = decode_canonical(&bytes).expect("decode_canonical bytes");
        prop_assert_eq!(&decoded, &value);
        prop_assert_eq!(&decoded_canonical, &value);
        // Re-encoding a decoded value produces byte-identical canonical output.
        prop_assert_eq!(encode(&decoded_canonical), bytes);
    }

    #[test]
    fn preserves_canonical_byte_determinism_and_injectivity(
        left in arb_value(),
        right in arb_value(),
    ) {
        let left_bytes_a = encode(&left);
        let left_bytes_b = encode(&left);
        prop_assert_eq!(&left_bytes_a, &left_bytes_b);

        let right_bytes = encode(&right);
        prop_assert_eq!(left_bytes_a == right_bytes, left == right);
    }

    #[test]
    fn preserves_total_ordering_antisymmetry_and_transitivity(
        a in arb_value(),
        b in arb_value(),
        c in arb_value(),
    ) {
        // Reflexivity.
        prop_assert_eq!(a.cmp(&a), Ordering::Equal);

        // Antisymmetry.
        let ab = a.cmp(&b);
        let ba = b.cmp(&a);
        prop_assert_eq!(ab, ba.reverse());
        if ab == Ordering::Equal {
            prop_assert_eq!(&a, &b);
        }

        // Transitivity across all sorted permutations of (a, b, c).
        let mut triple = [a, b, c];
        triple.sort();
        prop_assert!(triple[0] <= triple[1]);
        prop_assert!(triple[1] <= triple[2]);
        prop_assert!(triple[0] <= triple[2]);
    }

    #[test]
    fn record_id_and_blake3_digest_stability(
        raw_id in any::<[u8; 16]>(),
        value in arb_value(),
        other in arb_value(),
    ) {
        // RecordId hex and Preserves Value roundtrip stability.
        let id = RecordId::from_bytes(raw_id);
        let hex = id.to_hex();
        let parsed = RecordId::from_hex(&hex).expect("canonical hex roundtrip");
        prop_assert_eq!(parsed, id);
        let id_value = id.to_value();
        let id_bytes = encode(&id_value);
        let decoded_val = decode_canonical(&id_bytes).expect("canonical id value");
        let parsed_val = RecordId::from_value(&decoded_val, &Path::root()).expect("id from value");
        prop_assert_eq!(parsed_val, id);

        // BLAKE3 ContentDigest stability across repeated encoding/decoding.
        let digest_a = ContentDigest::of_payload(&value);
        let roundtripped = decode_canonical(&encode(&value)).expect("roundtrip");
        let digest_b = ContentDigest::of_payload(&roundtripped);
        prop_assert_eq!(&digest_a, &digest_b);
        prop_assert_eq!(digest_a.algorithm(), HashAlgorithm::Blake3);
        prop_assert_eq!(
            *digest_a.as_bytes(),
            HashAlgorithm::Blake3.hash_bytes(&encode(&value))
        );

        // Kernel two-word digest matches ContentDigest injectively.
        let kd_a = kernel_digest(digest_a.as_bytes());
        let kd_b = kernel_digest(digest_b.as_bytes());
        prop_assert_eq!(kd_a, kd_b);

        // Distinct canonical values yield distinct BLAKE3 digests.
        let other_digest = ContentDigest::of_payload(&other);
        if value == other {
            prop_assert_eq!(digest_a, other_digest);
        } else {
            prop_assert_ne!(digest_a.as_bytes(), other_digest.as_bytes());
        }
    }
}

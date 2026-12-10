//! Integration tests for `#104` ALBI iterative Prolog rule induction seam:
//! - Multi-rule disjunctive covers with strict zero-falsification on negatives.
//! - Cyclic graph positive recursion verified through SLG tabling.
//! - End-to-end validation that every induced rule satisfies `CapabilityMetadata::ensure_request`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

const MAX_TIME_MS: u64 = 500;
const MAX_SOLUTIONS: usize = 16;
const MAX_OUTPUT_BYTES: usize = 8_192;
const MAX_TERM_DEPTH: usize = 8;
const MAX_RULE_COUNT: usize = 16;
const MAX_COLLECTION: usize = 16;

fn sym(name: &str) -> mneme_prolog::Term {
    mneme_prolog::Term::Symbol(name.to_owned())
}

fn atom(pred: &str, args: &[&str]) -> mneme_prolog::Atom {
    mneme_prolog::Atom {
        predicate: pred.to_owned(),
        terms: args.iter().map(|arg| sym(arg)).collect(),
    }
}

fn enabled_metadata(predicates: &[&str]) -> mneme_prolog::CapabilityMetadata {
    mneme_prolog::CapabilityMetadata {
        adapter_version: "1".to_owned(),
        profile: "albi-test-v1".to_owned(),
        engine: Some(mneme_prolog::EngineIdentity {
            name: "mneme-slg".to_owned(),
            version: "0.1.0".to_owned(),
            source_revision: "w17".to_owned(),
        }),
        state: mneme_prolog::CapabilityState::Enabled,
        features: BTreeSet::from([mneme_prolog::Feature::PositiveQuery]),
        allowed_predicates: predicates.iter().map(|&p| p.to_owned()).collect(),
        limits: mneme_prolog::ProfileLimits {
            max_time_ms: MAX_TIME_MS,
            max_solutions: MAX_SOLUTIONS,
            max_output_bytes: MAX_OUTPUT_BYTES,
            max_term_depth: MAX_TERM_DEPTH,
            max_rule_count: MAX_RULE_COUNT,
        },
        terms: mneme_prolog::TermProfile {
            max_depth: MAX_TERM_DEPTH,
            max_collection: MAX_COLLECTION,
            references_allowed: false,
        },
    }
}

#[test]
fn induces_disjunctive_multi_rule_cover_admissible_by_capability_metadata() {
    let background = vec![
        atom("verified_key", &["alice"]),
        atom("verified_key", &["bob"]),
        atom("endorsed_by", &["carol", "root_ca"]),
        atom("endorsed_by", &["dave", "root_ca"]),
        atom("endorsed_by", &["mallory", "untrusted_ca"]),
    ];
    let positives = vec![
        atom("trusted", &["alice"]),
        atom("trusted", &["bob"]),
        atom("trusted", &["carol"]),
        atom("trusted", &["dave"]),
    ];
    let negatives = vec![atom("trusted", &["mallory"]), atom("trusted", &["eve"])];

    let report = mneme_prolog::induce_horn_rules(
        &background,
        &positives,
        &negatives,
        mneme_prolog::InductionBudget::default(),
    )
    .expect("induction succeeds");

    assert_eq!(report.status, mneme_prolog::InductionStatus::Complete);
    assert_eq!(
        report.total_positive_coverage_ppm,
        mneme_prolog::INDUCTION_SCORE_SCALE
    );
    assert_eq!(report.total_negative_falsified, 0);
    assert_eq!(report.proposed_rules.len(), 2);

    let rules: Vec<mneme_prolog::Rule> = report
        .proposed_rules
        .iter()
        .map(|proposed| {
            assert_eq!(proposed.status, mneme_datalog::EpistemicStatus::Proposed);
            assert_eq!(proposed.receipt.negative_falsified, 0);
            proposed.rule.clone()
        })
        .collect();

    // Every induced rule must pass strict CapabilityMetadata::ensure_request validation.
    let metadata = enabled_metadata(&["trusted", "verified_key", "endorsed_by"]);
    metadata.validate().expect("valid metadata");
    let request = mneme_prolog::Request {
        actor: "w17-induce-test".to_owned(),
        scope: mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "albi")
            .expect("valid scope"),
        revision: mneme_core::WorkspaceRevisionId::from_bytes([1_u8; 16]),
        eligibility_generation: 1,
        image_digest: "blake3:test-digest".to_owned(),
        mode: mneme_prolog::QueryMode::Collect,
        goal: mneme_prolog::Atom {
            predicate: "trusted".to_owned(),
            terms: vec![mneme_prolog::Term::Variable("Who".to_owned())],
        },
        variables: vec![mneme_prolog::QueryVariable {
            name: "Who".to_owned(),
            role: mneme_prolog::VariableRole::Output,
        }],
        rules,
        assumptions: Vec::new(),
        features: BTreeSet::from([mneme_prolog::Feature::PositiveQuery]),
        limits: mneme_prolog::RequestLimits {
            max_time_ms: MAX_TIME_MS,
            max_solutions: MAX_SOLUTIONS,
            max_output_bytes: MAX_OUTPUT_BYTES,
        },
    };
    metadata
        .ensure_request(&request)
        .expect("induced rules must pass mneme-prolog request admission");
}

#[test]
fn recursive_induction_terminates_cleanly_over_cyclic_background_graph() {
    // Cyclic component a -> b -> c -> a plus isolated node z.
    let background = vec![
        atom("edge", &["a", "b"]),
        atom("edge", &["b", "c"]),
        atom("edge", &["c", "a"]),
        atom("edge", &["z", "z"]),
    ];
    let positives = vec![
        atom("reach", &["a", "b"]),
        atom("reach", &["b", "c"]),
        atom("reach", &["a", "c"]),
        atom("reach", &["a", "a"]),
    ];
    let negatives = vec![atom("reach", &["a", "z"]), atom("reach", &["z", "a"])];

    let report = mneme_prolog::induce_horn_rules(
        &background,
        &positives,
        &negatives,
        mneme_prolog::InductionBudget::default(),
    )
    .expect("cyclic recursive induction terminates cleanly");

    assert_eq!(report.status, mneme_prolog::InductionStatus::Complete);
    assert_eq!(report.total_negative_falsified, 0);
    assert_eq!(report.proposed_rules.len(), 2);
    for proposed in &report.proposed_rules {
        assert_eq!(proposed.status, mneme_datalog::EpistemicStatus::Proposed);
    }
}

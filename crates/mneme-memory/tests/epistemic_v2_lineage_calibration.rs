//! Comprehensive tests for Wave 16 Epistemic Cairns #1 (Read-Set Lineage &
//! `N_eff`), #2 (Proper-Scoring Calibration Ledger & Trust Discounting), and
//! #8 (Conservation of Epistemic Warrant & Anti-Laundering Gate).
#![allow(unknown_lints, no_unwrap)] // test assertions panic on failure
#![allow(clippy::unwrap_used, clippy::expect_used)] // test assertions panic on failure

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

fn engine(workspace: &mut mneme_store::Workspace) -> mneme_memory::Engine<'_> {
    mneme_memory::Engine::new(workspace, mneme_memory::Access::Operator)
}

fn current_view(workspace: &mut mneme_store::Workspace) -> mneme_memory::View {
    engine(workspace).view().expect("view")
}

fn batch(
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    sources: Vec<mneme_store::SourceBlobDraft>,
) -> mneme_memory::Batch {
    mneme_memory::Batch {
        actor: "w16-test-author".to_owned(),
        scope: scope(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs: sources,
        publications: Vec::new(),
    }
}

fn setup_workspace() -> (tempfile::TempDir, mneme_store::Workspace) {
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
    .expect("workspace create");
    let ent = mneme_core::fixtures::entity();
    let ent_draft = mneme_store::RecordDraft {
        schema_version: ent.schema_version,
        kind: ent.kind,
        record_id: ent.record_id,
        revision_id: ent.revision_id,
        predecessor: ent.predecessor,
        scope: ent.scope,
        payload: ent.payload,
    };
    {
        let mut memory = engine(&mut workspace);
        memory
            .commit(batch("init-ent", vec![ent_draft], Vec::new()))
            .expect("commit entity");
    }
    (temp, workspace)
}

fn build_unit_opinion(supports: u64, challenges: u64) -> mneme_memory::Opinion {
    let ev = mneme_kernel::opinion::averaging_cluster(
        supports,
        challenges,
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    mneme_memory::Opinion::from_evidence(ev)
}

#[test]
fn echo_chamber_paraphrase_chain_collapses_to_n_eff_one_despite_distinct_digests() {
    let (_temp, mut workspace) = setup_workspace();

    // Create 3 distinct sources with 3 completely distinct content digests
    // (simulating A -> B -> C paraphrase chain where B and C rephrase A).
    let (src_a, blob_a) = mneme_memory::build_source(
        rid(0x11),
        rev(0x11),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"Original observation: latency spiked to 420ms at 02:00 UTC.",
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("obs_a.txt"),
        },
    )
    .expect("src_a");
    let (mut src_b, blob_b) = mneme_memory::build_source(
        rid(0x12),
        rev(0x12),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"Paraphrase B: at 2am UTC we saw 420ms p99 latency.",
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("obs_b.txt"),
        },
    )
    .expect("src_b");
    let (mut src_c, blob_c) = mneme_memory::build_source(
        rid(0x13),
        rev(0x13),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"Summary C: latency regression confirmed (~420ms).",
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("obs_c.txt"),
        },
    )
    .expect("src_c");

    // Attach causal read-set metadata: B read A, C read B.
    src_b.payload.insert(
        mneme_memory::READ_SET_FIELD.to_owned(),
        mneme_core::Value::Sequence(vec![
            mneme_core::Reference::local(rid(0x11), mneme_core::RecordKind::SourceRevision)
                .to_value(),
        ]),
    );
    src_c.payload.insert(
        mneme_memory::READ_SET_FIELD.to_owned(),
        mneme_core::Value::Sequence(vec![
            mneme_core::Reference::local(rid(0x12), mneme_core::RecordKind::SourceRevision)
                .to_value(),
        ]),
    );

    let ev_refs = [
        mneme_core::Reference::local(rid(0x31), mneme_core::RecordKind::Evidence),
        mneme_core::Reference::local(rid(0x32), mneme_core::RecordKind::Evidence),
        mneme_core::Reference::local(rid(0x33), mneme_core::RecordKind::Evidence),
    ];
    let assertion = mneme_memory::build_proposed_assertion(
        rid(0x20),
        rev(0x20),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "latency-regression",
            value: mneme_core::Value::String("420ms".to_owned()),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "agent-alpha",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &ev_refs,
            extraction: None,
            superseded_by: None,
        },
    );

    let ev_a = mneme_memory::build_evidence(
        rid(0x31),
        rev(0x31),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: rid(0x20),
            source: rid(0x11),
            source_revision: rev(0x11),
            span: None,
            anchor: Some("claim-excerpt"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_b = mneme_memory::build_evidence(
        rid(0x32),
        rev(0x32),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: rid(0x20),
            source: rid(0x12),
            source_revision: rev(0x12),
            span: None,
            anchor: Some("claim-excerpt"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );
    let ev_c = mneme_memory::build_evidence(
        rid(0x33),
        rev(0x33),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: rid(0x20),
            source: rid(0x13),
            source_revision: rev(0x13),
            span: None,
            anchor: Some("claim-excerpt"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );

    {
        let mut memory = engine(&mut workspace);
        memory
            .commit(batch(
                "paraphrase-chain",
                vec![src_a, src_b, src_c, assertion, ev_a, ev_b, ev_c],
                vec![blob_a, blob_b, blob_c],
            ))
            .expect("commit chain");
    }

    let view = current_view(&mut workspace);
    let assertion_view = view.assertion(rid(0x20)).expect("assertion view");

    // Standard RootIdentity opinion sees 3 distinct digests; lineage-adjusted
    // opinion MUST collapse A -> B -> C to N_eff = 1!
    let (lineage_op, eff) =
        mneme_memory::project_assertion_lineage_opinion(&view, &assertion_view, &[])
            .expect("lineage opinion");

    assert_eq!(eff.raw_count, 3);
    assert_eq!(eff.independent_roots, 1);
    assert_eq!(eff.n_eff_num, 1);
    assert_eq!(eff.n_eff_denom, 1);
    assert_eq!(eff.collapsed_chains.len(), 1);
    assert_eq!(eff.collapsed_chains[0].root, rid(0x11));

    // Exact unit opinion: r=1, s=0, w=2 => b=1/3, d=0, u=2/3 (NOT inflated to 3/5!).
    let single_root_op = build_unit_opinion(1, 0);
    assert_eq!(lineage_op, single_root_op);
    assert_eq!(lineage_op.b_num, 1);
    assert_eq!(lineage_op.u_num, 2);
    assert_eq!(lineage_op.denom, 3);
}

#[test]
fn lineage_independent_sources_increase_n_eff_and_cycles_terminate_safely() {
    let mut graph = mneme_memory::ReadSetGraph::new();
    // Cycle: X <-> Y
    graph.record_read_set(rid(0x41), None, vec![rid(0x42)]);
    graph.record_read_set(rid(0x42), None, vec![rid(0x41)]);
    // Independent root Z
    let trav = graph.ancestors(rid(0x41));
    assert!(trav.has_cycle);
    assert!(!trav.truncated);
    assert_eq!(trav.ancestors.len(), 2);

    let items = vec![
        mneme_memory::LineageEvidenceItem {
            record_id: rid(0x41),
            relation: mneme_memory::SupportRelation::Supports,
        },
        mneme_memory::LineageEvidenceItem {
            record_id: rid(0x42),
            relation: mneme_memory::SupportRelation::Supports,
        },
        mneme_memory::LineageEvidenceItem {
            record_id: rid(0x43),
            relation: mneme_memory::SupportRelation::Supports,
        },
    ];
    let (op, eff) = mneme_memory::project_lineage_adjusted_opinion(
        &graph,
        &items,
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    // {0x41, 0x42} collapse to 1 component; 0x43 is independent => N_eff = 2.
    assert_eq!(eff.raw_count, 3);
    assert_eq!(eff.independent_roots, 2);
    assert_eq!(eff.n_eff_num, 2);
    assert_eq!(eff.n_eff_denom, 1);
    // Cumulative fusion of 2 unit supports: r=2, s=0, w=2 => reduced b=1/2, u=1/2.
    assert_eq!(op.b_num, 1);
    assert_eq!(op.u_num, 1);
    assert_eq!(op.denom, 2);
}

#[test]
fn brier_score_exact_rational_math_and_hallucinating_vs_reliable_producer() {
    let outcomes = vec![
        // Reliable oracle: predicts 0.8 -> Verified (diff=0.2, sq=0.04)
        //                  predicts 0.9 -> Verified (diff=0.1, sq=0.01)
        // Mean Brier = (0.04 + 0.01) / 2 = 0.025 = 1 / 40 = 25_000 ppm.
        mneme_memory::CalibrationOutcome {
            producer_id: "reliable-oracle".to_owned(),
            target_record: Some(rid(0x51)),
            predicted_prob_ppm: 800_000,
            truth: mneme_memory::OutcomeTruth::Verified,
            source: mneme_memory::CalibrationSource::Explicit,
        },
        mneme_memory::CalibrationOutcome {
            producer_id: "reliable-oracle".to_owned(),
            target_record: Some(rid(0x52)),
            predicted_prob_ppm: 900_000,
            truth: mneme_memory::OutcomeTruth::Verified,
            source: mneme_memory::CalibrationSource::Explicit,
        },
        // Overconfident hallucinating agent: predicts 0.95 -> Falsified twice
        // Mean Brier = 0.95^2 = 0.9025 = 361 / 400 = 902_500 ppm.
        mneme_memory::CalibrationOutcome {
            producer_id: "hallucinating-agent".to_owned(),
            target_record: Some(rid(0x53)),
            predicted_prob_ppm: 950_000,
            truth: mneme_memory::OutcomeTruth::Falsified,
            source: mneme_memory::CalibrationSource::Explicit,
        },
        mneme_memory::CalibrationOutcome {
            producer_id: "hallucinating-agent".to_owned(),
            target_record: Some(rid(0x54)),
            predicted_prob_ppm: 950_000,
            truth: mneme_memory::OutcomeTruth::Falsified,
            source: mneme_memory::CalibrationSource::Explicit,
        },
    ];

    let ledger = mneme_memory::CalibrationLedger::from_outcomes(&outcomes);
    let reliable = ledger.get("reliable-oracle").expect("reliable");
    let hallucinator = ledger.get("hallucinating-agent").expect("hallucinator");

    // Exact rational Brier scores
    assert_eq!(reliable.sample_count, 2);
    assert_eq!(reliable.brier_num, 1);
    assert_eq!(reliable.brier_denom, 40);
    assert_eq!(reliable.brier_scaled_ppm(), 25_000);
    assert_eq!(reliable.false_positive_num, 0);
    assert_eq!(reliable.false_positive_denom, 2);

    assert_eq!(hallucinator.sample_count, 2);
    assert_eq!(hallucinator.brier_num, 361);
    assert_eq!(hallucinator.brier_denom, 400);
    assert_eq!(hallucinator.brier_scaled_ppm(), 902_500);
    assert_eq!(hallucinator.false_positive_num, 2);
    assert_eq!(hallucinator.false_positive_denom, 2);
    assert!(hallucinator.log_loss_milli > reliable.log_loss_milli);

    // Cold-start producer starts vacuous
    let cold_trust = ledger.trust_opinion("never-seen-agent");
    assert_eq!(cold_trust, mneme_memory::Opinion::vacuous());

    // Reliable oracle gets strictly higher trust and discounted claim belief
    // than the overconfident hallucinating agent.
    let claim = build_unit_opinion(1, 0);
    let discounted_reliable = mneme_memory::discount_opinion(reliable.trust_opinion, claim);
    let discounted_hallucinator = mneme_memory::discount_opinion(hallucinator.trust_opinion, claim);

    assert_eq!(
        discounted_reliable
            .b_num
            .saturating_add(discounted_reliable.d_num)
            .saturating_add(discounted_reliable.u_num),
        discounted_reliable.denom
    );
    assert_eq!(
        discounted_hallucinator
            .b_num
            .saturating_add(discounted_hallucinator.d_num)
            .saturating_add(discounted_hallucinator.u_num),
        discounted_hallucinator.denom
    );
    assert!(
        discounted_reliable.b_num * discounted_hallucinator.denom
            > discounted_hallucinator.b_num * discounted_reliable.denom
    );

    // Combined lineage + calibration projection
    let graph = mneme_memory::ReadSetGraph::new();
    let (cal_reliable_op, eff_r) = mneme_memory::project_calibrated_opinion(
        &graph,
        &ledger,
        &[mneme_memory::CalibratedEvidenceItem {
            record_id: rid(0x61),
            producer_id: "reliable-oracle".to_owned(),
            relation: mneme_memory::SupportRelation::Supports,
        }],
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    let (cal_halluc_op, eff_h) = mneme_memory::project_calibrated_opinion(
        &graph,
        &ledger,
        &[mneme_memory::CalibratedEvidenceItem {
            record_id: rid(0x62),
            producer_id: "hallucinating-agent".to_owned(),
            relation: mneme_memory::SupportRelation::Supports,
        }],
        mneme_kernel::opinion::DEFAULT_BASE_RATE,
    );
    assert_eq!(eff_r.independent_roots, 1);
    assert_eq!(eff_h.independent_roots, 1);
    assert!(
        cal_reliable_op.b_num * cal_halluc_op.denom > cal_halluc_op.b_num * cal_reliable_op.denom
    );
}

#[test]
fn discount_opinion_simplex_monotonicity_identity_and_vacuous_boundaries() {
    let claim = mneme_memory::Opinion {
        b_num: 3,
        d_num: 1,
        u_num: 2,
        denom: 6,
        conflict_num: 2,
        base_rate: 600_000,
    };

    // Vacuous trust (0, 0, 1) -> vacuous result preserving claim base_rate
    let vacuous_trust = mneme_memory::Opinion::vacuous();
    let disc_vac = mneme_memory::discount_opinion(vacuous_trust, claim);
    assert_eq!(disc_vac.b_num, 0);
    assert_eq!(disc_vac.d_num, 0);
    assert_eq!(disc_vac.u_num, disc_vac.denom);
    assert_eq!(disc_vac.base_rate, claim.base_rate);

    // Full trust (1, 0, 0) -> exact identity (reduced)
    let full_trust = mneme_memory::Opinion {
        b_num: 1,
        d_num: 0,
        u_num: 0,
        denom: 1,
        conflict_num: 0,
        base_rate: mneme_kernel::opinion::DEFAULT_BASE_RATE,
    };
    let disc_full = mneme_memory::discount_opinion(full_trust, claim);
    assert_eq!(disc_full.b_num * claim.denom, claim.b_num * disc_full.denom);
    assert_eq!(disc_full.d_num * claim.denom, claim.d_num * disc_full.denom);
    assert_eq!(disc_full.u_num * claim.denom, claim.u_num * disc_full.denom);
    assert_eq!(disc_full.base_rate, claim.base_rate);

    // Monotonicity in b_t and non-inflation
    let low_trust = mneme_memory::Opinion {
        b_num: 1,
        d_num: 2,
        u_num: 1,
        denom: 4,
        conflict_num: 2,
        base_rate: mneme_kernel::opinion::DEFAULT_BASE_RATE,
    };
    let high_trust = mneme_memory::Opinion {
        b_num: 3,
        d_num: 0,
        u_num: 1,
        denom: 4,
        conflict_num: 0,
        base_rate: mneme_kernel::opinion::DEFAULT_BASE_RATE,
    };
    let disc_low = mneme_memory::discount_opinion(low_trust, claim);
    let disc_high = mneme_memory::discount_opinion(high_trust, claim);

    // Simplex invariant
    assert_eq!(
        disc_low.b_num + disc_low.d_num + disc_low.u_num,
        disc_low.denom
    );
    assert_eq!(
        disc_high.b_num + disc_high.d_num + disc_high.u_num,
        disc_high.denom
    );
    // Strict monotonicity: 0 < b(low) < b(high) < b(claim)
    assert!(disc_low.b_num > 0);
    assert!(disc_low.b_num * disc_high.denom < disc_high.b_num * disc_low.denom);
    assert!(disc_high.b_num * claim.denom < claim.b_num * disc_high.denom);
    // Uncertainty never shrinks
    assert!(disc_high.u_num * claim.denom >= claim.u_num * disc_high.denom);
}

#[test]
fn calibration_ledger_from_view_scores_oracle_verdicts_and_retracted_assertions() {
    let (_temp, mut workspace) = setup_workspace();

    let mut good_assertion = mneme_memory::build_proposed_assertion(
        rid(0x71),
        rev(0x71),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "build-passes",
            value: mneme_core::Value::Boolean(true),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "ci-bot",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &[],
            extraction: None,
            superseded_by: None,
        },
    );
    good_assertion.payload.insert(
        "confidence".to_owned(),
        mneme_core::Value::String("0.9".to_owned()),
    );

    let mut bad_assertion = mneme_memory::build_proposed_assertion(
        rid(0x72),
        rev(0x72),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "memory-safe",
            value: mneme_core::Value::Boolean(true),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "reckless-llm",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &[],
            extraction: None,
            superseded_by: None,
        },
    );
    bad_assertion.payload.insert(
        "confidence".to_owned(),
        mneme_core::Value::String("0.95".to_owned()),
    );

    let verdict_ok = mneme_memory::build_oracle_verdict(mneme_memory::OracleVerdictOptions {
        record_id: rid(0x73),
        revision_id: rev(0x73),
        scope: &scope(),
        oracle_kind: "cargo-test",
        artifact_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        outcome: mneme_core::OracleVerdictOutcome::Verified,
        hypothesis: mneme_core::Reference::local(rid(0x71), mneme_core::RecordKind::Assertion),
        boundary_conditions: None,
        artifact_sources: Vec::new(),
        receipt: None,
        status: mneme_core::OracleVerdictStatus::Accepted,
    });
    let verdict_fail = mneme_memory::build_oracle_verdict(mneme_memory::OracleVerdictOptions {
        record_id: rid(0x74),
        revision_id: rev(0x74),
        scope: &scope(),
        oracle_kind: "miri",
        artifact_digest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        outcome: mneme_core::OracleVerdictOutcome::Falsified,
        hypothesis: mneme_core::Reference::local(rid(0x72), mneme_core::RecordKind::Assertion),
        boundary_conditions: None,
        artifact_sources: Vec::new(),
        receipt: None,
        status: mneme_core::OracleVerdictStatus::Accepted,
    });

    {
        let mut memory = engine(&mut workspace);
        memory
            .commit(batch(
                "oracle-cal",
                vec![good_assertion, bad_assertion, verdict_ok, verdict_fail],
                Vec::new(),
            ))
            .expect("commit verdicts");
    }

    let view = current_view(&mut workspace);
    let ledger = mneme_memory::CalibrationLedger::from_view(&view);

    let ci = ledger.get("ci-bot").expect("ci-bot");
    let llm = ledger.get("reckless-llm").expect("reckless-llm");
    assert_eq!(ci.sample_count, 1);
    assert_eq!(ci.brier_scaled_ppm(), 10_000);
    assert_eq!(llm.sample_count, 1);
    assert_eq!(llm.brier_scaled_ppm(), 902_500);
    assert!(
        ci.trust_opinion.b_num * llm.trust_opinion.denom
            > llm.trust_opinion.b_num * ci.trust_opinion.denom
    );
}

#[test]
fn warrant_conservation_blocks_epistemic_laundering_and_admits_hedged_summaries() {
    let premise_proposed = mneme_memory::PremiseWarrant {
        record_id: rid(0x81),
        posture: mneme_memory::EpistemicPosture::UnverifiedProposal,
        opinion: build_unit_opinion(1, 0), // b = 1/3
        is_disputed: false,
        is_regime_drifted: false,
    };
    let premise_disputed = mneme_memory::PremiseWarrant {
        record_id: rid(0x82),
        posture: mneme_memory::EpistemicPosture::Disputed,
        opinion: build_unit_opinion(1, 1), // b = 1/6
        is_disputed: true,
        is_regime_drifted: false,
    };
    let premise_drifted = mneme_memory::PremiseWarrant {
        record_id: rid(0x83),
        posture: mneme_memory::EpistemicPosture::RegimeDrifted,
        opinion: build_unit_opinion(1, 0), // b = 1/3
        is_disputed: false,
        is_regime_drifted: true,
    };

    // 1. LLM summary attempts to upgrade UnverifiedProposal to Accepted & inflate belief to 9/10
    let laundering_candidate = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0x90)),
        claimed_posture: mneme_memory::EpistemicPosture::Accepted,
        claimed_belief_num: 9,
        claimed_belief_denom: 10,
        read_set: vec![rid(0x81)],
    };
    let decision = mneme_memory::check_warrant_conservation(
        std::slice::from_ref(&premise_proposed),
        &laundering_candidate,
    );
    assert!(matches!(
        decision,
        mneme_memory::WarrantDecision::DowngradedToProposed { .. }
    ));
    if let mneme_memory::WarrantDecision::DowngradedToProposed { violations } = decision {
        assert!(violations.iter().any(|v| matches!(
            v,
            mneme_memory::WarrantViolation::PostureEscalation {
                claimed: mneme_memory::EpistemicPosture::Accepted,
                max_allowed: mneme_memory::EpistemicPosture::UnverifiedProposal,
            }
        )));
        assert!(violations.iter().any(|v| matches!(
            v,
            mneme_memory::WarrantViolation::BeliefExceedsPremiseBound { .. }
        )));
    }

    // 2. Disputed premise taints unqualified Accepted summary
    let disputed_candidate = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0x91)),
        claimed_posture: mneme_memory::EpistemicPosture::Accepted,
        claimed_belief_num: 1,
        claimed_belief_denom: 10,
        read_set: vec![rid(0x82)],
    };
    let dec_disputed =
        mneme_memory::check_warrant_conservation(&[premise_disputed], &disputed_candidate);
    assert!(matches!(
        dec_disputed,
        mneme_memory::WarrantDecision::DowngradedToProposed { .. }
    ));
    if let mneme_memory::WarrantDecision::DowngradedToProposed { violations } = dec_disputed {
        assert!(violations.iter().any(|v| matches!(
            v,
            mneme_memory::WarrantViolation::TaintedByDisputedPremise { premise }
            if *premise == rid(0x82)
        )));
    }

    // 3. Regime-drifted premise taints unqualified Accepted summary
    let drifted_candidate = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0x92)),
        claimed_posture: mneme_memory::EpistemicPosture::Accepted,
        claimed_belief_num: 1,
        claimed_belief_denom: 4,
        read_set: vec![rid(0x83)],
    };
    let dec_drifted =
        mneme_memory::check_warrant_conservation(&[premise_drifted], &drifted_candidate);
    assert!(matches!(
        dec_drifted,
        mneme_memory::WarrantDecision::DowngradedToProposed { .. }
    ));
    if let mneme_memory::WarrantDecision::DowngradedToProposed { violations } = dec_drifted {
        assert!(violations.iter().any(|v| matches!(
            v,
            mneme_memory::WarrantViolation::TaintedByRegimeDrift { premise }
            if *premise == rid(0x83)
        )));
    }

    // 4. Self-citation loop is strictly Refused
    let self_cite = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0x81)),
        claimed_posture: mneme_memory::EpistemicPosture::UnverifiedProposal,
        claimed_belief_num: 1,
        claimed_belief_denom: 4,
        read_set: vec![rid(0x81)],
    };
    let dec_self = mneme_memory::check_warrant_conservation(
        std::slice::from_ref(&premise_proposed),
        &self_cite,
    );
    assert!(matches!(
        dec_self,
        mneme_memory::WarrantDecision::Refused { .. }
    ));

    // 5. Faithful hedged summary respecting posture and belief bound is Admitted
    let hedged_candidate = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0x93)),
        claimed_posture: mneme_memory::EpistemicPosture::UnverifiedProposal,
        claimed_belief_num: 1,
        claimed_belief_denom: 3,
        read_set: vec![rid(0x81)],
    };
    let dec_ok = mneme_memory::check_warrant_conservation(&[premise_proposed], &hedged_candidate);
    assert_eq!(dec_ok, mneme_memory::WarrantDecision::Admitted);
}

#[test]
fn audit_epistemic_warrant_against_pinned_view_detects_drift_and_proposed_upgrade() {
    let (_temp, mut workspace) = setup_workspace();

    let (src, blob) = mneme_memory::build_source(
        rid(0xa1),
        rev(0xa1),
        &scope(),
        mneme_memory::SourceOptions {
            bytes: b"Benchmark snapshot from old kernel.",
            media_type: "text/plain",
            entity: Some(mneme_core::fixtures::entity_id()),
            path_hint: Some("bench.txt"),
        },
    )
    .expect("source");
    let ev_refs = [mneme_core::Reference::local(
        rid(0xa3),
        mneme_core::RecordKind::Evidence,
    )];
    let assertion = mneme_memory::build_proposed_assertion(
        rid(0xa2),
        rev(0xa2),
        &scope(),
        mneme_memory::ProposedAssertionOptions {
            subject: mneme_core::fixtures::entity_id(),
            predicate: "throughput",
            value: mneme_core::Value::String("10k/s".to_owned()),
            stance: mneme_memory::Stance::Affirm,
            origin: mneme_core::Origin::AuthoredStatement,
            asserted_by: "bench-agent",
            valid_time: mneme_core::ValidTime::Unknown,
            evidence: &ev_refs,
            extraction: None,
            superseded_by: None,
        },
    );
    let ev = mneme_memory::build_evidence(
        rid(0xa3),
        rev(0xa3),
        &scope(),
        mneme_memory::EvidenceOptions {
            assertion: rid(0xa2),
            source: rid(0xa1),
            source_revision: rev(0xa1),
            span: None,
            anchor: Some("claim-excerpt"),
            relation: mneme_memory::SupportRelation::Supports,
            origin: mneme_core::Origin::AuthoredStatement,
            ancestry: &[],
        },
    );

    {
        let mut memory = engine(&mut workspace);
        memory
            .commit(batch("warrant-view", vec![src, assertion, ev], vec![blob]))
            .expect("commit");
    }

    let view = current_view(&mut workspace);

    let drifted = std::collections::BTreeSet::from([rid(0xa1)]);
    let bad_summary = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0xaa)),
        claimed_posture: mneme_memory::EpistemicPosture::Accepted,
        claimed_belief_num: 1,
        claimed_belief_denom: 4,
        read_set: vec![rid(0xa1), rid(0xa2)],
    };
    let dec = mneme_memory::audit_epistemic_warrant(
        &view,
        &[rid(0xa1), rid(0xa2)],
        &bad_summary,
        &drifted,
    );
    assert!(matches!(
        dec,
        mneme_memory::WarrantDecision::DowngradedToProposed { .. }
    ));

    let good_summary = mneme_memory::DerivedClaimCandidate {
        candidate_id: Some(rid(0xab)),
        claimed_posture: mneme_memory::EpistemicPosture::UnverifiedProposal,
        claimed_belief_num: 1,
        claimed_belief_denom: 3,
        read_set: vec![rid(0xa2)],
    };
    let dec_ok = mneme_memory::audit_epistemic_warrant(
        &view,
        &[rid(0xa2)],
        &good_summary,
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(dec_ok, mneme_memory::WarrantDecision::Admitted);
}

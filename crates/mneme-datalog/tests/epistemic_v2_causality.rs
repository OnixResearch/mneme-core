//! Integration tests for Wave 16 Epistemic Cairn #6:
//! Pearl Rung 2-3 Causal Backdoor & d-Separation Identifiability Engine.

use std::collections::BTreeSet;

use mneme_datalog::{
    ADJUSTED_FOR_RELATION, CAUSES_RELATION, CausalError, CausalGraph, DEFAULT_MAX_ADJUSTMENT_SETS,
    DEFAULT_MAX_BACKDOOR_PATHS, EvidenceRegime, INTERVENES_ON_RELATION, IdentifiabilityStatus,
    UNOBSERVED_CONFOUNDER_RELATION,
};

const FIXED_CLOCK_NANOS: i64 = 1_700_000_000_000_000_000;
const EXPECTED_ONE: usize = 1;
const EXPECTED_TWO: usize = 2;

fn set_of(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn project_scope(name: &str) -> Result<mneme_core::ScopeId, Box<dyn std::error::Error>> {
    Ok(mneme_core::ScopeId::new(
        mneme_core::ScopeClass::Project,
        name,
    )?)
}

fn fixed_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::FixedClock::new(
            mneme_core::Timestamp::from_nanos(FIXED_CLOCK_NANOS),
        )),
        Box::new(mneme_store::NoFaults),
    )
}

fn rid(tag: u8, slot: u8) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[15] = slot;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u8, slot: u8, version: u8) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = tag;
    bytes[1] = version;
    bytes[15] = slot;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn make_entity_draft(
    id: mneme_core::RecordId,
    rev_id: mneme_core::RevisionId,
    kind: &str,
    label: &str,
    status: Option<&str>,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    let properties = match status {
        Some(status_name) => mneme_core::Value::symbol_dictionary([(
            mneme_core::Symbol::from("status"),
            mneme_core::Value::symbol(status_name),
        )]),
        None => mneme_core::Value::dictionary([]),
    };
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: id,
        revision_id: rev_id,
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol(kind),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label),
            ),
            (mneme_core::Symbol::from("properties"), properties),
        ]),
    }
}

fn make_relation_draft(
    id: mneme_core::RecordId,
    rev_id: mneme_core::RevisionId,
    rel_type: &str,
    from: mneme_core::RecordId,
    to: mneme_core::RecordId,
    status: Option<&str>,
    scope: &mneme_core::ScopeId,
) -> mneme_store::RecordDraft {
    let from_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![from.to_value(), mneme_core::Value::symbol("entity")],
    );
    let to_ref = mneme_core::Value::record_named(
        "local-ref",
        vec![to.to_value(), mneme_core::Value::symbol("entity")],
    );
    let properties = match status {
        Some(status_name) => mneme_core::Value::symbol_dictionary([(
            mneme_core::Symbol::from("status"),
            mneme_core::Value::symbol(status_name),
        )]),
        None => mneme_core::Value::dictionary([]),
    };
    mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Relation,
        record_id: id,
        revision_id: rev_id,
        predecessor: None,
        scope: scope.clone(),
        payload: mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("relation-type"),
                mneme_core::Value::symbol(rel_type),
            ),
            (mneme_core::Symbol::from("from"), from_ref),
            (mneme_core::Symbol::from("to"), to_ref),
            (mneme_core::Symbol::from("properties"), properties),
        ]),
    }
}

fn commit_records(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
) -> Result<mneme_core::WorkspaceRevisionId, Box<dyn std::error::Error>> {
    let base = ws.current_revision()?;
    let receipt = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "causality-test".to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: None,
    })?;
    Ok(receipt.revision)
}

fn suppress_record(
    ws: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    target: mneme_core::RecordId,
    target_kind: &str,
    mode: mneme_store::SuppressionMode,
) -> Result<(), Box<dyn std::error::Error>> {
    let base = ws.current_revision()?;
    let next_generation = ws.eligibility_generation()?.saturating_add(1);
    let op_kind = if mode == mneme_store::SuppressionMode::Forgotten {
        "forget"
    } else {
        "assertion-retraction"
    };
    let _ = ws.commit(mneme_store::CommitCommand {
        base,
        actor: "causality-test".to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records: Vec::new(),
        source_blobs: Vec::new(),
        publications: Vec::new(),
        import_candidates: Vec::new(),
        retention: Some(mneme_store::RetentionCommit {
            operation_id: format!("op-{key}"),
            operation_kind: op_kind.to_owned(),
            policy_version: "mneme-retention-policy/v1".to_owned(),
            selectors: vec![mneme_store::RetentionSelector {
                ordinal: 0,
                kind: target_kind.to_owned(),
                target: Some(target),
                revision: None,
                digest: None,
            }],
            suppressions: vec![mneme_store::RetentionSuppression {
                operation_id: format!("op-{key}"),
                target,
                revision: None,
                target_kind: target_kind.to_owned(),
                mode,
                content_digest: None,
                generation: next_generation,
            }],
            locations: Vec::new(),
            retained_metadata: Vec::new(),
        }),
    })?;
    Ok(())
}

#[test]
fn bayes_ball_d_separation_handles_chains_forks_colliders_and_descendants() {
    // Chain: A -> M -> B
    let mut chain = CausalGraph::new();
    chain.add_causes("A", "M");
    chain.add_causes("M", "B");
    assert!(!chain.is_d_separated("A", "B", &set_of(&[])));
    assert!(chain.is_d_separated("A", "B", &set_of(&["M"])));

    // Fork: A <- Z -> B
    let mut fork = CausalGraph::new();
    fork.add_confounds("Z", "A", "B");
    assert!(!fork.is_d_separated("A", "B", &set_of(&[])));
    assert!(fork.is_d_separated("A", "B", &set_of(&["Z"])));

    // Collider with descendant: A -> C <- B, C -> D
    let mut collider = CausalGraph::new();
    collider.add_causes("A", "C");
    collider.add_causes("B", "C");
    collider.add_causes("C", "D");
    assert!(collider.is_d_separated("A", "B", &set_of(&[])));
    assert!(!collider.is_d_separated("A", "B", &set_of(&["C"])));
    assert!(!collider.is_d_separated("A", "B", &set_of(&["D"])));

    // Bidirected collider: A <-> C <-> B
    let mut bidirected = CausalGraph::new();
    bidirected.add_unobserved_confounder("A", "C");
    bidirected.add_unobserved_confounder("C", "B");
    assert!(bidirected.is_d_separated("A", "B", &set_of(&[])));
    assert!(!bidirected.is_d_separated("A", "B", &set_of(&["C"])));
}

#[test]
fn simpsons_paradox_fork_confounder_identifiability() -> Result<(), CausalError> {
    let mut g = CausalGraph::new();
    g.add_causes("HostLoad", "CommitTime");
    g.add_causes("HostLoad", "BenchFlag");
    g.add_causes("BenchFlag", "CommitTime");

    // Observational unadjusted -> Confounded with minimal adjustment set {"HostLoad"}
    let unadjusted = g.assess_causal_claim(
        "BenchFlag",
        "CommitTime",
        EvidenceRegime::Observational,
        &set_of(&[]),
    )?;
    assert!(matches!(
        unadjusted.status,
        IdentifiabilityStatus::Confounded { .. }
    ));
    if let IdentifiabilityStatus::Confounded {
        open_backdoor_paths,
        minimal_adjustment_sets,
    } = unadjusted.status
    {
        assert_eq!(open_backdoor_paths.len(), EXPECTED_ONE);
        assert_eq!(
            open_backdoor_paths[0].render(),
            "BenchFlag <- HostLoad -> CommitTime"
        );
        assert_eq!(minimal_adjustment_sets, vec![set_of(&["HostLoad"])]);
    }

    // Observational adjusted on HostLoad -> IdentifiedBackdoorAdjusted
    let adjusted = g.assess_causal_claim(
        "BenchFlag",
        "CommitTime",
        EvidenceRegime::Observational,
        &set_of(&["HostLoad"]),
    )?;
    assert_eq!(
        adjusted.status,
        IdentifiabilityStatus::IdentifiedBackdoorAdjusted {
            adjusted_set: set_of(&["HostLoad"]),
        }
    );

    // Interventional do(BenchFlag) -> IdentifiedInterventional
    let interventional = g.assess_causal_claim(
        "BenchFlag",
        "CommitTime",
        EvidenceRegime::Interventional,
        &set_of(&[]),
    )?;
    assert_eq!(
        interventional.status,
        IdentifiabilityStatus::IdentifiedInterventional
    );
    Ok(())
}

#[test]
fn m_bias_collider_and_collider_descendant_selection_bias() -> Result<(), CausalError> {
    let mut g = CausalGraph::new();
    g.add_causes("U1", "X");
    g.add_causes("U1", "M");
    g.add_causes("U2", "M");
    g.add_causes("U2", "Y");
    g.add_causes("X", "Y");
    g.add_causes("M", "M_child");

    // Unadjusted: collider M is closed -> IdentifiedBackdoorAdjusted({})
    let unadjusted =
        g.assess_causal_claim("X", "Y", EvidenceRegime::Observational, &set_of(&[]))?;
    assert_eq!(
        unadjusted.status,
        IdentifiabilityStatus::IdentifiedBackdoorAdjusted {
            adjusted_set: set_of(&[]),
        }
    );

    // Conditioning on collider M opens X <- U1 -> M <- U2 -> Y -> SelectionBiased
    let cond_m = g.assess_causal_claim("X", "Y", EvidenceRegime::Observational, &set_of(&["M"]))?;
    assert_eq!(
        cond_m.status,
        IdentifiabilityStatus::SelectionBiased {
            opened_colliders: vec!["M".to_owned()],
            descendant_violations: Vec::new(),
        }
    );

    // Conditioning on collider descendant M_child also opens collider M -> SelectionBiased
    let cond_desc = g.assess_causal_claim(
        "X",
        "Y",
        EvidenceRegime::Observational,
        &set_of(&["M_child"]),
    )?;
    assert_eq!(
        cond_desc.status,
        IdentifiabilityStatus::SelectionBiased {
            opened_colliders: vec!["M".to_owned()],
            descendant_violations: Vec::new(),
        }
    );
    Ok(())
}

#[test]
fn post_treatment_mediator_bias_flagged_as_descendant_violation() -> Result<(), CausalError> {
    let mut g = CausalGraph::new();
    g.add_causes("X", "Med");
    g.add_causes("Med", "Y");
    g.add_causes("Med", "MedLeaf");

    let cond_med =
        g.assess_causal_claim("X", "Y", EvidenceRegime::Observational, &set_of(&["Med"]))?;
    assert_eq!(
        cond_med.status,
        IdentifiabilityStatus::SelectionBiased {
            opened_colliders: Vec::new(),
            descendant_violations: vec!["Med".to_owned()],
        }
    );

    let cond_leaf = g.assess_causal_claim(
        "X",
        "Y",
        EvidenceRegime::Observational,
        &set_of(&["MedLeaf"]),
    )?;
    assert_eq!(
        cond_leaf.status,
        IdentifiabilityStatus::SelectionBiased {
            opened_colliders: Vec::new(),
            descendant_violations: vec!["MedLeaf".to_owned()],
        }
    );
    Ok(())
}

#[test]
fn latent_unobserved_confounder_is_unidentifiable_observationally_but_identified_by_do()
-> Result<(), CausalError> {
    // Explicit unobserved node U_hidden
    let mut g = CausalGraph::new();
    g.add_unobserved_node("U_hidden");
    g.add_causes("U_hidden", "X");
    g.add_causes("U_hidden", "Y");
    g.add_causes("X", "Y");

    let min_sets = g.minimal_backdoor_adjustment_sets("X", "Y", DEFAULT_MAX_ADJUSTMENT_SETS);
    assert!(min_sets.is_empty());

    let obs = g.assess_causal_claim("X", "Y", EvidenceRegime::Observational, &set_of(&[]))?;
    assert!(matches!(
        obs.status,
        IdentifiabilityStatus::UnidentifiableLatentConfounding { .. }
    ));
    if let IdentifiabilityStatus::UnidentifiableLatentConfounding {
        open_backdoor_paths,
    } = obs.status
    {
        assert_eq!(open_backdoor_paths.len(), EXPECTED_ONE);
        assert_eq!(open_backdoor_paths[0].render(), "X <- U_hidden -> Y");
    }

    let do_x = g.assess_causal_claim("X", "Y", EvidenceRegime::Interventional, &set_of(&[]))?;
    assert_eq!(do_x.status, IdentifiabilityStatus::IdentifiedInterventional);

    // Direct bidirected latent confounder X <-> Y
    let mut g_bi = CausalGraph::new();
    g_bi.add_unobserved_confounder("X", "Y");
    g_bi.add_causes("X", "Y");
    let obs_bi = g_bi.assess_causal_claim("X", "Y", EvidenceRegime::Observational, &set_of(&[]))?;
    assert!(matches!(
        obs_bi.status,
        IdentifiabilityStatus::UnidentifiableLatentConfounding { .. }
    ));
    if let IdentifiabilityStatus::UnidentifiableLatentConfounding {
        open_backdoor_paths,
    } = obs_bi.status
    {
        assert_eq!(open_backdoor_paths.len(), EXPECTED_ONE);
        assert_eq!(open_backdoor_paths[0].render(), "X <-> Y");
    }

    // Identifiable via observed proxy on bidirected chain: X <- U_obs <-> V_obs -> Y
    let mut g_proxy = CausalGraph::new();
    g_proxy.add_causes("U_obs", "X");
    g_proxy.add_unobserved_confounder("U_obs", "V_obs");
    g_proxy.add_causes("V_obs", "Y");
    g_proxy.add_causes("X", "Y");
    let proxy_sets =
        g_proxy.minimal_backdoor_adjustment_sets("X", "Y", DEFAULT_MAX_ADJUSTMENT_SETS);
    assert_eq!(proxy_sets.len(), EXPECTED_TWO);
    assert!(proxy_sets.contains(&set_of(&["U_obs"])));
    assert!(proxy_sets.contains(&set_of(&["V_obs"])));
    Ok(())
}

#[test]
fn directed_cycle_detection_fails_closed() {
    let mut g = CausalGraph::new();
    g.add_causes("A", "B");
    g.add_causes("B", "C");
    g.add_causes("C", "A");

    assert!(matches!(
        g.validate_acyclic(),
        Err(CausalError::CycleDetected { .. })
    ));

    assert!(matches!(
        g.assess_causal_claim("A", "C", EvidenceRegime::Observational, &set_of(&[])),
        Err(CausalError::CycleDetected { .. })
    ));

    let mut self_loop = CausalGraph::new();
    self_loop.add_causes("Loop", "Loop");
    assert!(matches!(
        self_loop.validate_acyclic(),
        Err(CausalError::CycleDetected { .. })
    ));
}

#[test]
fn from_view_projects_causal_relations_and_respects_suppression_and_rejection()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut ws = mneme_store::Workspace::create(dir.path(), fixed_config())?;
    let scope = project_scope("causality-view")?;

    let host_load = rid(1, 1);
    let bench_flag = rid(1, 2);
    let commit_time = rid(1, 3);
    let experiment = rid(1, 4);
    let latent_u = rid(1, 5);

    let r_hl_bf = rid(2, 1);
    let r_hl_ct = rid(2, 2);
    let r_bf_ct = rid(2, 3);
    let r_exp_do = rid(2, 4);
    let r_exp_adj = rid(2, 5);
    let r_rejected_cycle = rid(2, 6);
    let r_latent_edge = rid(2, 7);

    commit_records(
        &mut ws,
        &scope,
        "seed-causal-graph",
        vec![
            make_entity_draft(
                host_load,
                rev(1, 1, 1),
                "variable",
                "HostLoad",
                None,
                &scope,
            ),
            make_entity_draft(
                bench_flag,
                rev(1, 2, 1),
                "variable",
                "BenchFlag",
                None,
                &scope,
            ),
            make_entity_draft(
                commit_time,
                rev(1, 3, 1),
                "variable",
                "CommitTime",
                None,
                &scope,
            ),
            make_entity_draft(experiment, rev(1, 4, 1), "experiment", "Exp1", None, &scope),
            make_entity_draft(latent_u, rev(1, 5, 1), "latent", "HiddenLoad", None, &scope),
            make_relation_draft(
                r_hl_bf,
                rev(2, 1, 1),
                CAUSES_RELATION,
                host_load,
                bench_flag,
                None,
                &scope,
            ),
            make_relation_draft(
                r_hl_ct,
                rev(2, 2, 1),
                CAUSES_RELATION,
                host_load,
                commit_time,
                None,
                &scope,
            ),
            make_relation_draft(
                r_bf_ct,
                rev(2, 3, 1),
                CAUSES_RELATION,
                bench_flag,
                commit_time,
                Some("proposed"),
                &scope,
            ),
            make_relation_draft(
                r_exp_do,
                rev(2, 4, 1),
                INTERVENES_ON_RELATION,
                experiment,
                bench_flag,
                None,
                &scope,
            ),
            make_relation_draft(
                r_exp_adj,
                rev(2, 5, 1),
                ADJUSTED_FOR_RELATION,
                experiment,
                host_load,
                None,
                &scope,
            ),
            // Rejected reverse edge would create a cycle if not filtered out!
            make_relation_draft(
                r_rejected_cycle,
                rev(2, 6, 1),
                CAUSES_RELATION,
                commit_time,
                bench_flag,
                Some("rejected"),
                &scope,
            ),
            make_relation_draft(
                r_latent_edge,
                rev(2, 7, 1),
                UNOBSERVED_CONFOUNDER_RELATION,
                host_load,
                latent_u,
                None,
                &scope,
            ),
        ],
    )?;

    let view = mneme_memory::View::with_retention(
        ws.snapshot()?,
        ws.root(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        ws.active_suppressions()?,
    );
    let graph = CausalGraph::from_view(&view)?;

    let bf_s = bench_flag.to_string();
    let ct_s = commit_time.to_string();
    let hl_s = host_load.to_string();
    let exp_s = experiment.to_string();
    let lu_s = latent_u.to_string();

    assert!(graph.unobserved_nodes().contains(&lu_s));
    assert!(
        graph
            .interventions()
            .get(&exp_s)
            .is_some_and(|set| set.contains(&bf_s))
    );
    assert!(
        graph
            .adjustments()
            .get(&exp_s)
            .is_some_and(|set| set.contains(&hl_s))
    );

    // Before withdrawal, BenchFlag -> CommitTime is confounded by HostLoad.
    let before = graph.assess_causal_claim(
        &bf_s,
        &ct_s,
        EvidenceRegime::Observational,
        &BTreeSet::new(),
    )?;
    assert!(matches!(
        before.status,
        IdentifiabilityStatus::Confounded { .. }
    ));

    // Withdraw the confounding relation HostLoad -> BenchFlag.
    suppress_record(
        &mut ws,
        &scope,
        "withdraw-confounder-edge",
        r_hl_bf,
        "relation",
        mneme_store::SuppressionMode::Withdrawn,
    )?;

    let view_after = mneme_memory::View::with_retention(
        ws.snapshot()?,
        ws.root(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        ws.active_suppressions()?,
    );
    let graph_after = CausalGraph::from_view(&view_after)?;
    let paths_after =
        graph_after.open_backdoor_paths(&bf_s, &ct_s, &BTreeSet::new(), DEFAULT_MAX_BACKDOOR_PATHS);
    assert!(paths_after.is_empty());

    let after = graph_after.assess_causal_claim(
        &bf_s,
        &ct_s,
        EvidenceRegime::Observational,
        &BTreeSet::new(),
    )?;
    assert_eq!(
        after.status,
        IdentifiabilityStatus::IdentifiedBackdoorAdjusted {
            adjusted_set: BTreeSet::new(),
        }
    );
    Ok(())
}

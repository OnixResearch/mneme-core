//! Integration tests for Track 2: `add-constrained-model-extraction`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//!
//! Proves:
//! - Canonical `mneme.extractor-schema.v1` JSON Schema + GBNF grammar with BLAKE3 `grammar_digest`
//! - Fail-closed `WorkerUnavailable` when a constrained profile targets an unsupported backend
//! - 0 / 28 malformed admissions on the 28-case extraction regression set
//! - Strict duplicate-key rejection (`UniqueJson`), including Unicode-escaped duplicate keys
//! - Exact `SourceRevision` UTF-8 byte-span + quote verification (0 hallucinated citations)
//! - Wave 16 `check_warrant_conservation` anti-laundering enforcement
//! - Strict `Proposed`-only non-promotion, `read_set` lineage (`ReadSetGraph`), and
//!   `extractor:<model_digest>:<grammar_digest>` tracking in `CalibrationLedger`.

use std::time::Duration;

use mneme_consolidation::contract::validate_gbnf_grammar;
use mneme_consolidation::model_extractor::{
    EXTRACTOR_SCHEMA_V1_VERSION, ExtractionFailureKind, ExtractorSchemaV1, ModelExtractor,
    SourceVerificationContext, build_proposed_drafts_for_admitted_claim, extractor_producer_id,
    verify_and_admit_schema_v1,
};
use mneme_core::{
    Lifecycle, OracleVerdictOutcome, OracleVerdictStatus, Payload, RecordId, RecordKind,
    RevisionId, ScopeClass, ScopeId, Symbol, Value,
};
use mneme_memory::{
    Access, CalibrationLedger, Engine, EpistemicPosture, Opinion, OracleVerdictOptions,
    PremiseWarrant, ReadSetGraph, SourceOptions, build_oracle_verdict, build_source,
};
use mneme_recall::inference::{
    ConstrainedInvocationError, InvocationConfig, InvocationControl, InvocationLimits,
    ModelDescriptor, WorkerCapabilities, WorkerCommand, invoke_constrained_json,
    validate_unique_json,
};
use mneme_store::{CommitCommand, NoFaults, RecordDraft, SystemClock, Workspace, WorkspaceConfig};

fn rid(seed: u128) -> RecordId {
    RecordId::from_bytes(seed.to_be_bytes())
}

fn rev_id(seed: u128) -> RevisionId {
    RevisionId::from_bytes(seed.to_be_bytes())
}

fn scope(name: &str) -> ScopeId {
    ScopeId::new(ScopeClass::Project, name).expect("scope")
}

fn accepted_premise(id: RecordId) -> PremiseWarrant {
    PremiseWarrant {
        record_id: id,
        posture: EpistemicPosture::Accepted,
        opinion: Opinion::from_evidence(mneme_kernel::opinion::Evidence {
            r: 9,
            s: 0,
            w: 2,
            base_rate: 500_000,
        }),
        is_disputed: false,
        is_regime_drifted: false,
    }
}

fn test_invocation_config(executable: &str, args: &[&str]) -> InvocationConfig {
    InvocationConfig {
        descriptor: ModelDescriptor {
            adapter_id: "llama-cpp-server".to_owned(),
            adapter_version: "b4500".to_owned(),
            model_id: "qwen3-8b-extract".to_owned(),
            model_revision: "q4_k_m".to_owned(),
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            tokenizer_id: "qwen3-tok".to_owned(),
            tokenizer_digest: format!("sha256:{}", "b".repeat(64)),
            prompt_template_digest: ModelExtractor::prompt_template_digest(),
            output_schema_digest: ModelExtractor::output_schema_digest(),
            settings_digest: ModelExtractor::settings_digest(),
        },
        worker: WorkerCommand {
            executable: std::path::PathBuf::from(executable),
            args: args.iter().map(std::ffi::OsString::from).collect(),
        },
    }
}

#[test]
fn extractor_schema_v1_canonical_json_schema_gbnf_and_blake3_digest() {
    let first = ExtractorSchemaV1::canonical();
    let second = ExtractorSchemaV1::canonical();
    assert_eq!(first, second);
    assert_eq!(first.schema_version, EXTRACTOR_SCHEMA_V1_VERSION);
    assert!(first.grammar_digest.starts_with("blake3:"));
    assert_eq!(first.grammar_digest.len(), "blake3:".len() + 64);
    assert!(first.schema_digest.starts_with("blake3:"));
    assert_eq!(first.schema_digest.len(), "blake3:".len() + 64);

    validate_gbnf_grammar(&first.gbnf_grammar).expect("valid llama.cpp GBNF grammar");
    assert!(!first.gbnf_grammar.contains("```"));
    assert_eq!(
        first.json_schema["additionalProperties"],
        serde_json::json!(false)
    );
    assert!(first.json_schema["properties"].get("claims").is_some());
    assert!(first.json_schema["properties"].get("entities").is_some());
    assert!(
        first.json_schema["properties"]
            .get("metric_bounds")
            .is_some()
    );
}

#[test]
fn worker_lacking_grammar_capabilities_fails_closed_with_worker_unavailable() {
    let schema = ExtractorSchemaV1::canonical();
    let constraint = schema.grammar_constraint();
    let tmp = tempfile::tempdir().expect("tempdir");
    let marker = tmp.path().join("worker_was_spawned");

    // If the worker ever ran, it would create `marker`. It MUST NOT run!
    let config = test_invocation_config(
        "/bin/sh",
        &[
            "-c",
            "printf ran > \"$1\"",
            "worker",
            marker.to_str().expect("utf8 path"),
        ],
    );
    let limits = InvocationLimits {
        max_input_bytes: 64 * 1024,
        max_output_bytes: 64 * 1024,
        max_wall_time: Duration::from_secs(2),
    };

    for unsupported in [
        WorkerCapabilities::unconstrained(),
        WorkerCapabilities::json_schema_only(),
        WorkerCapabilities::gbnf_only(),
    ] {
        let err = invoke_constrained_json(
            &config,
            unsupported,
            &constraint,
            serde_json::json!({"model": "qwen3-8b-extract", "messages": []}),
            limits,
            &InvocationControl::new(),
        )
        .expect_err("unsupported worker must fail closed with WorkerUnavailable");
        assert!(
            matches!(err, ConstrainedInvocationError::WorkerUnavailable { .. }),
            "expected WorkerUnavailable, got {err:?}"
        );
        assert!(
            !marker.exists(),
            "fail-closed capability refusal must never spawn the worker process"
        );

        let extractor_err = ModelExtractor::with_capabilities(config.clone(), limits, unsupported)
            .expect_err("ModelExtractor must fail closed on unsupported backend");
        assert!(extractor_err.contains("unavailable"));
    }

    // Profile manifest parsing defaults missing flags fail-closed to false.
    let parsed_empty = WorkerCapabilities::from_manifest_json(b"{}").expect("parse manifest");
    assert_eq!(parsed_empty, WorkerCapabilities::unconstrained());
    let parsed_full = WorkerCapabilities::from_manifest_json(
        br#"{"supports_json_schema": true, "supports_gbnf": true}"#,
    )
    .expect("parse full manifest");
    assert_eq!(parsed_full, WorkerCapabilities::full_constrained());
}

#[test]
fn regression_28_case_constrained_extraction_zero_malformed_admissions() {
    let schema = ExtractorSchemaV1::canonical();
    let model_digest = format!("blake3:{}", "d".repeat(64));
    let expected_producer = extractor_producer_id(&model_digest, &schema.grammar_digest);

    type MetricBoundSpec<'a> = (&'a str, &'a str, &'a str, i64, u32);
    type RegressionCase<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        Option<MetricBoundSpec<'a>>,
    );
    let cases: Vec<RegressionCase<'_>> = (0..28)
        .map(|idx| match idx % 4 {
            0 => (
                "Cedar Café (日本語) uses SQLite WAL mode with p50 latency 4.2 ms.",
                "SQLite WAL mode",
                "storage-mode",
                "Cedar Café",
                "SQLite WAL mode",
                Some(("recall_p50", "ms", "le", 42, 10)),
            ),
            1 => (
                "OnixResearch builds Mneme in pure Rust 🚀 forbidding unsafe_code.",
                "pure Rust 🚀",
                "implementation-language",
                "Mneme",
                "Rust",
                None,
            ),
            2 => (
                "Cluster quorum requires at least 3 replicas across 2 failure domains.",
                "at least 3 replicas",
                "quorum-minimum",
                "Cluster",
                "3 replicas",
                Some(("replicas", "nodes", "ge", 3, 1)),
            ),
            _ => (
                "Retention erasure advances eligibility_generation and purges scope shards.",
                "advances eligibility_generation",
                "erasure-invariant",
                "Retention",
                "advances eligibility_generation",
                None,
            ),
        })
        .collect();

    assert_eq!(cases.len(), 28);
    let mut total_malformed = 0_u64;
    let mut total_admitted = 0_usize;

    for (idx, (source_text, quote, pred, subj, obj, metric)) in cases.into_iter().enumerate() {
        let start_byte = source_text.find(quote).expect("quote in source") as u64;
        let end_byte = start_byte + (quote.len() as u64);
        let metric_bounds = match metric {
            Some((m, unit, op, val, scale)) => serde_json::json!([{
                "metric": m,
                "unit": unit,
                "op": op,
                "lower_scaled": if op == "ge" { serde_json::json!(val) } else { serde_json::Value::Null },
                "upper_scaled": if op == "le" { serde_json::json!(val) } else { serde_json::Value::Null },
                "scale": scale
            }]),
            None => serde_json::json!([]),
        };
        let payload = serde_json::json!({
            "claims": [{
                "predicate": pred,
                "subject": subj,
                "object": obj,
                "posture": "unverified_proposal",
                "source_span": { "start_byte": start_byte, "end_byte": end_byte },
                "quote": quote,
                "confidence_milli": 750
            }],
            "entities": [{
                "canonical_name": subj,
                "kind": "system",
                "aliases": [format!("{subj}-alias-{idx}")]
            }],
            "metric_bounds": metric_bounds
        });
        let raw = serde_json::to_vec(&payload).expect("serialize");
        let src_id = rid(5000 + idx as u128);
        let ctx = SourceVerificationContext {
            source_id: src_id,
            source_revision: rev_id(5000 + idx as u128),
            source_bytes: source_text.as_bytes(),
            premise_warrants: vec![accepted_premise(src_id)],
            model_digest: model_digest.clone(),
            refuse_warrant_laundering: true,
        };
        let report = verify_and_admit_schema_v1(&raw, &schema, &ctx);
        total_malformed += report.malformed_count;
        assert_eq!(report.malformed_count, 0, "case {idx} malformed");
        assert_eq!(report.hallucinated_citation_count, 0);
        assert_eq!(report.warrant_violation_count, 0);
        assert_eq!(report.admitted_claims.len(), 1);
        assert_eq!(report.admitted_claims[0].lifecycle, Lifecycle::Proposed);
        assert_eq!(report.admitted_claims[0].producer_id, expected_producer);
        assert_eq!(report.admitted_claims[0].read_set, vec![src_id]);
        total_admitted += report.admitted_claims.len();
    }

    assert_eq!(total_malformed, 0);
    assert_eq!(total_admitted, 28);
}

#[test]
fn duplicate_keys_markdown_fences_and_malformed_numbers_rejected_fail_closed() {
    let schema = ExtractorSchemaV1::canonical();
    let src_id = rid(6001);
    let source = "Mneme uses SQLite.";
    let ctx = SourceVerificationContext {
        source_id: src_id,
        source_revision: rev_id(6001),
        source_bytes: source.as_bytes(),
        premise_warrants: vec![accepted_premise(src_id)],
        model_digest: format!("blake3:{}", "1".repeat(64)),
        refuse_warrant_laundering: true,
    };

    // 1. Direct duplicate key in object.
    let dup = br#"{"claims":[],"claims":[],"entities":[]}"#;
    let r1 = verify_and_admit_schema_v1(dup, &schema, &ctx);
    assert_eq!(r1.admitted_claims.len(), 0);
    assert_eq!(r1.malformed_count, 1);
    assert_eq!(r1.rejections[0].kind, ExtractionFailureKind::DuplicateKey);

    // 2. Unicode-escaped duplicate key ("quote" and "\u0071uote").
    let escaped_dup = br#"{"claims":[{"predicate":"db","subject":"Mneme","object":"SQLite","posture":"proposed","source_span":{"start_byte":11,"end_byte":17},"quote":"SQLite","\u0071uote":"Postgres","confidence_milli":500}],"entities":[]}"#;
    assert!(validate_unique_json(escaped_dup).is_err());
    let r2 = verify_and_admit_schema_v1(escaped_dup, &schema, &ctx);
    assert_eq!(r2.admitted_claims.len(), 0);
    assert_eq!(r2.rejections[0].kind, ExtractionFailureKind::DuplicateKey);

    // 3. Markdown code fence rejected.
    let fenced = b"```json\n{\"claims\":[],\"entities\":[]}\n```";
    let r3 = verify_and_admit_schema_v1(fenced, &schema, &ctx);
    assert_eq!(r3.admitted_claims.len(), 0);
    assert_eq!(r3.rejections[0].kind, ExtractionFailureKind::MalformedJson);

    // 4. Out-of-range integer rejected by UniqueJson.
    let huge_int = br#"{"claims":[],"entities":[],"metric_bounds":[{"metric":"m","unit":"u","op":"eq","lower_scaled":999999999999999999999999999,"upper_scaled":null,"scale":1}]}"#;
    let r4 = verify_and_admit_schema_v1(huge_int, &schema, &ctx);
    assert_eq!(r4.admitted_claims.len(), 0);
    assert_eq!(
        r4.rejections[0].kind,
        ExtractionFailureKind::SchemaViolation
    );
}

#[test]
fn hallucinated_citations_and_mid_utf8_spans_rejected() {
    let schema = ExtractorSchemaV1::canonical();
    let src_id = rid(7001);
    let source = "Café 🚀 uses SQLite."; // 'é' is bytes 3..5, '🚀' is bytes 6..10
    let ctx = SourceVerificationContext {
        source_id: src_id,
        source_revision: rev_id(7001),
        source_bytes: source.as_bytes(),
        premise_warrants: vec![accepted_premise(src_id)],
        model_digest: format!("blake3:{}", "2".repeat(64)),
        refuse_warrant_laundering: true,
    };

    let payload = serde_json::json!({
        "claims": [
            {
                // Hallucinated quote that doesn't match the slice at [16..22].
                "predicate": "db",
                "subject": "Café",
                "object": "Postgres",
                "posture": "proposed",
                "source_span": { "start_byte": 16, "end_byte": 22 },
                "quote": "Postgres",
                "confidence_milli": 500
            },
            {
                // Mid-UTF-8 codepoint boundary inside 'é' (byte 4 is mid-char).
                "predicate": "name",
                "subject": "Café",
                "object": "Café",
                "posture": "proposed",
                "source_span": { "start_byte": 0, "end_byte": 4 },
                "quote": "Caf",
                "confidence_milli": 500
            },
            {
                // Out-of-bounds byte span.
                "predicate": "db",
                "subject": "Café",
                "object": "SQLite",
                "posture": "proposed",
                "source_span": { "start_byte": 10, "end_byte": 999 },
                "quote": "SQLite",
                "confidence_milli": 500
            }
        ],
        "entities": []
    });
    let report =
        verify_and_admit_schema_v1(&serde_json::to_vec(&payload).expect("json"), &schema, &ctx);
    assert_eq!(report.admitted_claims.len(), 0);
    assert_eq!(report.hallucinated_citation_count, 3);
    assert!(
        report
            .rejections
            .iter()
            .all(|r| r.kind == ExtractionFailureKind::HallucinatedCitation)
    );
}

#[test]
fn warrant_laundering_refused_and_strict_proposed_non_promotion_enforced() {
    let schema = ExtractorSchemaV1::canonical();
    let src_id = rid(8001);
    let source = "Unverified rumor claims the server runs on Mars.";
    let quote = "server runs on Mars";
    let start = source.find(quote).expect("start") as u64;
    let end = start + quote.len() as u64;

    // 1. Disputed + low-belief UnverifiedProposal premise: claiming "accepted" or 990 milli-confidence is laundering!
    let weak_premise = PremiseWarrant {
        record_id: src_id,
        posture: EpistemicPosture::UnverifiedProposal,
        opinion: Opinion::from_evidence(mneme_kernel::opinion::Evidence {
            r: 1,
            s: 1,
            w: 2,
            base_rate: 500_000,
        }), // belief = 1/4 = 0.25
        is_disputed: true,
        is_regime_drifted: false,
    };
    let laundering_payload = serde_json::json!({
        "claims": [
            {
                // Posture escalation + disputed taint + belief inflation
                "predicate": "location",
                "subject": "server",
                "object": "Mars",
                "posture": "accepted",
                "source_span": { "start_byte": start, "end_byte": end },
                "quote": quote,
                "confidence_milli": 950
            },
            {
                // Belief inflation even under "proposed" posture (0.90 > 0.25 premise bound)
                "predicate": "location",
                "subject": "server",
                "object": "Mars",
                "posture": "proposed",
                "source_span": { "start_byte": start, "end_byte": end },
                "quote": quote,
                "confidence_milli": 900
            },
            {
                // Honest hedged claim: posture <= UnverifiedProposal AND belief 0.20 <= 0.25
                "predicate": "location",
                "subject": "server",
                "object": "Mars",
                "posture": "unverified_proposal",
                "source_span": { "start_byte": start, "end_byte": end },
                "quote": quote,
                "confidence_milli": 200
            }
        ],
        "entities": []
    });
    let ctx = SourceVerificationContext {
        source_id: src_id,
        source_revision: rev_id(8001),
        source_bytes: source.as_bytes(),
        premise_warrants: vec![weak_premise],
        model_digest: format!("blake3:{}", "3".repeat(64)),
        refuse_warrant_laundering: true,
    };
    let report = verify_and_admit_schema_v1(
        &serde_json::to_vec(&laundering_payload).expect("json"),
        &schema,
        &ctx,
    );
    assert_eq!(report.warrant_violation_count, 2);
    assert_eq!(report.admitted_claims.len(), 1);
    assert_eq!(report.admitted_claims[0].confidence_milli, 200);
    assert_eq!(report.admitted_claims[0].lifecycle, Lifecycle::Proposed);

    // 2. Even over an Accepted premise, an extractor attempting to claim "accepted" is refused (non-promotion).
    let auto_promote_payload = serde_json::json!({
        "claims": [{
            "predicate": "location",
            "subject": "server",
            "object": "Mars",
            "posture": "accepted",
            "source_span": { "start_byte": start, "end_byte": end },
            "quote": quote,
            "confidence_milli": 500
        }],
        "entities": []
    });
    let accepted_ctx = SourceVerificationContext {
        source_id: src_id,
        source_revision: rev_id(8001),
        source_bytes: source.as_bytes(),
        premise_warrants: vec![accepted_premise(src_id)],
        model_digest: format!("blake3:{}", "3".repeat(64)),
        refuse_warrant_laundering: true,
    };
    let r_auto = verify_and_admit_schema_v1(
        &serde_json::to_vec(&auto_promote_payload).expect("json"),
        &schema,
        &accepted_ctx,
    );
    assert_eq!(r_auto.admitted_claims.len(), 0);
    assert_eq!(r_auto.warrant_violation_count, 1);
}

#[test]
fn workspace_commit_preserves_read_set_lineage_proposed_only_and_calibration_ledger_producer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut workspace = Workspace::create(
        tmp.path(),
        WorkspaceConfig::new(Box::new(SystemClock), Box::new(NoFaults)),
    )
    .expect("create workspace");
    let sc = scope("calibration-lineage");
    let schema = ExtractorSchemaV1::canonical();
    let model_digest = format!("blake3:{}", "e".repeat(64));
    let expected_producer = extractor_producer_id(&model_digest, &schema.grammar_digest);

    // Commit Entity + SourceRevision.
    let entity_id = rid(9001);
    let source_id = rid(9002);
    let source_rev = rev_id(9002);
    let source_text = "Mneme uses BLAKE3 content addressing for every recall index.";
    let head0 = workspace.current_revision().expect("head0");
    let ent_payload = Payload::new([
        (Symbol::from("label"), Value::string("Mneme")),
        (Symbol::from("entity-type"), Value::symbol("project")),
        (Symbol::from("properties"), Value::dictionary([])),
    ]);
    let entity_draft = RecordDraft {
        schema_version: 1,
        record_id: entity_id,
        revision_id: rev_id(9001),
        predecessor: None,
        kind: RecordKind::Entity,
        scope: sc.clone(),
        payload: ent_payload,
    };
    let (src_draft, src_blob) = build_source(
        source_id,
        source_rev,
        &sc,
        SourceOptions {
            bytes: source_text.as_bytes(),
            media_type: "text/markdown",
            entity: Some(entity_id),
            path_hint: Some("notes/arch.md"),
        },
    )
    .expect("build source");
    let head1 = workspace
        .commit(CommitCommand {
            base: head0,
            idempotency_key: "init-9001".to_owned(),
            scope: sc.clone(),
            actor: "tester".to_owned(),
            records: vec![entity_draft, src_draft],
            source_blobs: vec![src_blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit init")
        .revision;

    // Run 4-gate pipeline on constrained model response.
    let quote = "BLAKE3 content addressing";
    let start = source_text.find(quote).expect("quote") as u64;
    let end = start + quote.len() as u64;
    let payload = serde_json::json!({
        "claims": [{
            "predicate": "hash-algorithm",
            "subject": "Mneme",
            "object": "BLAKE3",
            "posture": "unverified_proposal",
            "source_span": { "start_byte": start, "end_byte": end },
            "quote": quote,
            "confidence_milli": 800
        }],
        "entities": [{
            "canonical_name": "Mneme",
            "kind": "project",
            "aliases": ["mneme-core"]
        }]
    });
    let ctx = SourceVerificationContext {
        source_id,
        source_revision: source_rev,
        source_bytes: source_text.as_bytes(),
        premise_warrants: vec![accepted_premise(source_id)],
        model_digest: model_digest.clone(),
        refuse_warrant_laundering: true,
    };
    let report =
        verify_and_admit_schema_v1(&serde_json::to_vec(&payload).expect("json"), &schema, &ctx);
    assert_eq!(report.admitted_claims.len(), 1);
    let admitted = &report.admitted_claims[0];

    let assertion_id = rid(9003);
    let evidence_id = rid(9004);
    let (ev_draft, as_draft) = build_proposed_drafts_for_admitted_claim(
        &mneme_consolidation::model_extractor::ProposedClaimDraftContext {
            scope: &sc,
            subject: entity_id,
            source_id,
            source_revision: source_rev,
            assertion_id,
            assertion_revision: rev_id(9003),
            evidence_id,
            evidence_revision: rev_id(9004),
        },
        admitted,
        &schema,
    );
    let head2 = workspace
        .commit(CommitCommand {
            base: head1,
            idempotency_key: "prop-9003".to_owned(),
            scope: sc.clone(),
            actor: "extractor-commit".to_owned(),
            records: vec![ev_draft, as_draft],
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit proposed")
        .revision;

    // Attach an OracleVerdict verifying the proposed claim so CalibrationLedger scores it!
    let verdict_draft = build_oracle_verdict(OracleVerdictOptions {
        record_id: rid(9005),
        revision_id: rev_id(9005),
        scope: &sc,
        oracle_kind: "unit-oracle-v1",
        artifact_digest: &format!("blake3:{}", "f".repeat(64)),
        outcome: OracleVerdictOutcome::Verified,
        hypothesis: mneme_core::Reference::local(assertion_id, RecordKind::Assertion),
        boundary_conditions: None,
        artifact_sources: Vec::new(),
        receipt: None,
        status: OracleVerdictStatus::Accepted,
    });
    workspace
        .commit(CommitCommand {
            base: head2,
            idempotency_key: "verdict-9005".to_owned(),
            scope: sc.clone(),
            actor: "oracle".to_owned(),
            records: vec![verdict_draft],
            source_blobs: Vec::new(),
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit verdict");

    // Inspect pinned memory View: verify strict Proposed lifecycle, ReadSetGraph, and CalibrationLedger!
    let view = Engine::new(&mut workspace, Access::Operator)
        .view()
        .expect("view");
    let committed_assertion = view.assertion(assertion_id).expect("assertion");
    assert_eq!(committed_assertion.lifecycle, Lifecycle::Proposed);
    assert_eq!(committed_assertion.asserted_by, expected_producer);

    let lineage = ReadSetGraph::from_view(&view);
    let traversal = lineage.ancestors(assertion_id);
    assert!(
        traversal.roots.contains(&source_id),
        "ReadSetGraph must trace extracted proposal back to exact SourceRevision root"
    );

    let ledger = CalibrationLedger::from_view(&view);
    let producer_cal = ledger
        .get(&expected_producer)
        .expect("CalibrationLedger must track extractor:<model_digest>:<grammar_digest>");
    assert_eq!(producer_cal.sample_count, 1);
    assert_eq!(producer_cal.false_positive_num, 0);
}

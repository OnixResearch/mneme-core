//! End-to-end integration tests for grammar-constrained (CFG/GBNF) extraction
//! with deterministic Rust quote-to-span pinning over committed workspaces.
#![allow(unknown_lints, no_unwrap)] // test/fixture code fails by panic, not a production path
#![allow(clippy::unwrap_used, clippy::expect_used)]

const ACTOR: &str = "cfg-extractor-test";
const WORKER_SCRIPT: &str = "exec > \"$2\"; while IFS= read -r line || [ -n \"$line\" ]; do printf '%s\\n' \"$line\" >> \"$1\"; done; printf 'call\\n' >> \"$3\"; while IFS= read -r resp || [ -n \"$resp\" ]; do printf '%s\\n' \"$resp\"; done < \"$4\"";

fn cedar_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("cedar scope")
}

fn foreign_scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("birch scope")
}

fn at() -> mneme_core::Timestamp {
    mneme_core::Timestamp::parse("2026-11-10T00:00:00Z").expect("timestamp")
}

fn workspace_config() -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig {
        clock: Box::new(mneme_store::FixedClock::new(at())),
        faults: Box::new(mneme_store::NoFaults),
    }
}

fn commit_records(
    workspace: &mut mneme_store::Workspace,
    scope: &mneme_core::ScopeId,
    key: &str,
    records: Vec<mneme_store::RecordDraft>,
    source_blobs: Vec<mneme_store::SourceBlobDraft>,
) {
    let batch = mneme_memory::Batch {
        actor: ACTOR.to_owned(),
        scope: scope.clone(),
        idempotency_key: key.to_owned(),
        records,
        source_blobs,
        publications: Vec::new(),
    };
    mneme_memory::Engine::new(workspace, mneme_memory::Access::Operator)
        .commit(batch)
        .expect("commit");
}

fn entity_draft(
    scope: &mneme_core::ScopeId,
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    name: &str,
) -> mneme_store::RecordDraft {
    let mut envelope = mneme_core::fixtures::entity();
    envelope.record_id = record_id;
    envelope.revision_id = revision_id;
    envelope.scope = scope.clone();
    envelope.payload.insert(
        mneme_core::Symbol::from("name"),
        mneme_core::Value::string(name),
    );
    mneme_store::RecordDraft {
        schema_version: envelope.schema_version,
        kind: envelope.kind,
        record_id: envelope.record_id,
        revision_id: envelope.revision_id,
        predecessor: envelope.predecessor,
        scope: envelope.scope,
        payload: envelope.payload,
    }
}

fn opaque_handle_for(entity: mneme_core::RecordId) -> String {
    let digest = mneme_recall::inference::input_digest(entity.to_hex().as_bytes());
    let hex = digest.strip_prefix("sha256:").expect("canonical sha256");
    format!("entity-{hex}")
}

fn build_mock_extractor(
    dir: &std::path::Path,
    response_json: &str,
) -> (
    mneme_consolidation::model_extractor::ModelExtractor,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let request_log = dir.join("worker-request.jsonl");
    let call_log = dir.join("worker-calls.log");
    let response_file = dir.join("worker-response.json");
    std::fs::write(&response_file, response_json).expect("write mock worker response");

    let descriptor = mneme_recall::inference::ModelDescriptor {
        adapter_id: "llama-cpp-gbnf".to_owned(),
        adapter_version: "b4200".to_owned(),
        model_id: "qwen3-8b-extract".to_owned(),
        model_revision: "rev-2026-12".to_owned(),
        artifact_digest: mneme_recall::inference::input_digest(b"qwen3-8b-gguf"),
        tokenizer_id: "qwen3-tokenizer".to_owned(),
        tokenizer_digest: mneme_recall::inference::input_digest(b"qwen3-tok"),
        prompt_template_digest:
            mneme_consolidation::model_extractor::ModelExtractor::prompt_template_digest(),
        output_schema_digest:
            mneme_consolidation::model_extractor::ModelExtractor::output_schema_digest(),
        settings_digest: mneme_consolidation::model_extractor::ModelExtractor::settings_digest(),
    };
    // /bin/sh reads stdin, logs it to request_log, increments call_log, and echoes response_file.
    let worker = mneme_recall::inference::WorkerCommand {
        executable: std::path::PathBuf::from("/bin/sh"),
        args: vec![
            "-c".into(),
            WORKER_SCRIPT.into(),
            "mock-worker".into(),
            request_log.as_os_str().to_owned(),
            "/dev/stdout".into(),
            call_log.as_os_str().to_owned(),
            response_file.as_os_str().to_owned(),
        ],
    };
    let limits = mneme_recall::inference::InvocationLimits {
        max_input_bytes: 128 * 1_024,
        max_output_bytes: 64 * 1_024,
        max_wall_time: std::time::Duration::from_secs(5),
    };
    let extractor = mneme_consolidation::model_extractor::ModelExtractor::new(
        mneme_recall::inference::InvocationConfig { descriptor, worker },
        limits,
    )
    .expect("construct grammar-constrained extractor");
    (extractor, request_log, call_log)
}

fn model_request(
    scope: mneme_core::ScopeId,
    access: mneme_memory::Access,
    extractor: &mneme_consolidation::model_extractor::ModelExtractor,
    job_id: &str,
    idempotency_key: &str,
    query: &str,
) -> mneme_consolidation::adapter::WorkspaceJob {
    let mut request = mneme_consolidation::adapter::WorkspaceJob::new(
        scope,
        access,
        mneme_consolidation::adapter::JobRequest {
            actor: ACTOR,
            job_id,
            idempotency_key,
            query,
            at: at(),
            recorded_at: at(),
        },
    );
    request.extractor = Some(extractor.extractor_descriptor().clone());
    request.limits.max_model_calls = 4;
    request.limits.max_proposals = 16;
    request.limits.max_time_ms = 10_000;
    request
}

fn latest(
    workspace: &mneme_store::Workspace,
    record: mneme_core::RecordId,
) -> mneme_core::RecordEnvelope {
    let mut revisions = workspace.record_revisions(record).expect("history");
    revisions.pop().expect("latest revision")
}

struct ReadOnlyRunbookValidator;

impl mneme_consolidation::flow::ProcedureValidator for ReadOnlyRunbookValidator {
    fn identity(&self) -> &str {
        "runbook-policy/v1"
    }

    fn supports(&self, kind: mneme_consolidation::ProcedureKind) -> bool {
        kind == mneme_consolidation::ProcedureKind::Runbook
    }

    fn validate(
        &self,
        procedure: &mneme_consolidation::ProcedureProposal,
        _privileges: &mneme_consolidation::flow::WorkerPrivileges,
    ) -> Result<mneme_consolidation::flow::ProcedureValidation, String> {
        Ok(mneme_consolidation::flow::ProcedureValidation {
            validator: self.identity().to_owned(),
            approved: procedure.content.contains("integrity_check"),
            rationale: "inspected static runbook text without executing it".to_owned(),
            embedded_instructions_are_data: true,
            executed: false,
        })
    }
}

#[test]
fn end_to_end_cfg_extraction_pins_unicode_and_context_disambiguated_spans_with_provenance() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), workspace_config()).expect("workspace");
    let scope = cedar_scope();
    let entity_id = mneme_core::RecordId::from_bytes([0x11; 16]);
    let source_id = mneme_core::RecordId::from_bytes([0x22; 16]);
    let source_rev = mneme_core::RevisionId::from_bytes([0x33; 16]);
    let source_text = "Header: Cedar Café (日本語) uses SQLite (primary) and SQLite (mirror) since 2026-01-01T00:00:00Z. Team prefers SQLite 🚀. Run sqlite3 integrity_check before backup.";

    commit_records(
        &mut workspace,
        &scope,
        "seed-entity",
        vec![entity_draft(
            &scope,
            entity_id,
            mneme_core::RevisionId::from_bytes([0x12; 16]),
            "Cedar",
        )],
        Vec::new(),
    );
    let (source_draft, source_blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        &scope,
        mneme_memory::SourceOptions {
            bytes: source_text.as_bytes(),
            media_type: "text/plain",
            entity: Some(entity_id),
            path_hint: Some("cedar-notes.txt"),
        },
    )
    .expect("build source");
    commit_records(
        &mut workspace,
        &scope,
        "seed-source",
        vec![source_draft],
        vec![source_blob],
    );

    let handle = opaque_handle_for(entity_id);
    let wire_payload = serde_json::json!({
        "schema": mneme_consolidation::contract::EXTRACTION_CONTRACT_VERSION,
        "entities": [{
            "item_id": "ent-cedar",
            "entity_handle": handle,
            "name": "Cedar Café (日本語)",
            "entity_type": "project",
            "quote": "Cedar Café (日本語)"
        }],
        "relations": [{
            "item_id": "rel-mirror",
            "subject_handle": handle,
            "predicate": "replicates-to",
            "object": "SQLite",
            "stance": "affirm",
            "valid_time": {"start": "2026-01-01T00:00:00Z", "end": null},
            "quote": "SQLite",
            "context_before": "and ",
            "context_after": " (mirror)"
        }],
        "assertions": [
            {
                "item_id": "assert-primary-db",
                "entity_handle": handle,
                "predicate": "storage-engine",
                "value": "SQLite",
                "stance": "affirm",
                "valid_time": {"start": "2026-01-01T00:00:00Z", "end": "2026-12-31T23:59:59Z"},
                "quote": "SQLite",
                "context_before": "uses ",
                "context_after": " (primary)"
            },
            {
                "item_id": "assert-hallucinated",
                "entity_handle": handle,
                "predicate": "storage-engine",
                "value": "PostgreSQL",
                "stance": "affirm",
                "quote": "PostgreSQL"
            },
            {
                "item_id": "assert-ambiguous",
                "entity_handle": handle,
                "predicate": "storage-engine",
                "value": "SQLite",
                "stance": "affirm",
                "quote": "SQLite"
            }
        ],
        "preferences": [{
            "item_id": "pref-db",
            "entity_handle": handle,
            "topic": "database",
            "preference": "SQLite 🚀",
            "polarity": "prefer",
            "stance": "affirm",
            "quote": "prefers SQLite 🚀"
        }],
        "procedures": [{
            "item_id": "proc-backup",
            "kind": "runbook",
            "content": "Run sqlite3 integrity_check before backup.",
            "validator": "runbook-policy/v1",
            "quote": "Run sqlite3 integrity_check before backup."
        }]
    });
    let worker_response = serde_json::json!({
        "model": "qwen3-8b-extract",
        "choices": [{"message": {"content": wire_payload.to_string()}}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 95, "total_tokens": 215}
    })
    .to_string();

    let (extractor, request_log, call_log) = build_mock_extractor(temp.path(), &worker_response);
    let request = model_request(
        scope.clone(),
        mneme_memory::Access::Operator,
        &extractor,
        "cfg-job-1",
        "cfg-key-1",
        "Cedar",
    );
    let progress_store =
        mneme_consolidation::runner::ProgressStore::new(temp.path().join("progress.json"));
    let control = mneme_recall::inference::InvocationControl::default();

    let receipt = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &request,
        &extractor,
        &progress_store,
        &control,
    )
    .expect("supervised extraction succeeds");

    // Verify request sent to the worker included deterministic GBNF grammar + strict JSON Schema.
    let captured_request_text = std::fs::read_to_string(&request_log).expect("captured request");
    let captured_request: serde_json::Value =
        serde_json::from_str(captured_request_text.trim()).expect("request json");
    assert_eq!(
        captured_request["grammar"],
        serde_json::json!(mneme_consolidation::model_extractor::ModelExtractor::gbnf_grammar())
    );
    assert_eq!(
        captured_request["response_format"]["json_schema"]["strict"],
        serde_json::json!(true)
    );
    assert!(!captured_request_text.contains(&entity_id.to_hex()));
    assert!(!captured_request_text.contains(&source_id.to_hex()));
    assert!(!captured_request_text.contains(&source_rev.to_hex()));

    // 4 grounded claims committed (entity, relation, primary assertion, preference).
    // 2 invalid quotes (hallucinated + ambiguous) rejected cleanly in diagnostics without committing.
    assert_eq!(
        receipt.committed.len(),
        4,
        "committed={:?} skipped={:?} diagnostics={:?}",
        receipt.committed,
        receipt.skipped,
        receipt.diagnostics
    );
    assert_eq!(receipt.procedures.len(), 1);
    assert_eq!(receipt.diagnostics.len(), 2);

    assert_eq!(receipt.diagnostics[0].item_id, "assert-hallucinated");
    assert_eq!(
        receipt.diagnostics[0].diagnostic,
        mneme_consolidation::spanpin::SpanPinDiagnostic::QuoteNotFound
    );
    assert_eq!(receipt.diagnostics[1].item_id, "assert-ambiguous");
    assert!(matches!(
        receipt.diagnostics[1].diagnostic,
        mneme_consolidation::spanpin::SpanPinDiagnostic::QuoteAmbiguous {
            total_matches: 3,
            context_matches: 3,
        }
    ));

    // Verify generation provenance digests on receipt.
    let attempts = match &receipt.generation {
        mneme_consolidation::adapter::GenerationMode::Model { attempts } => Some(attempts),
        _ => None,
    }
    .expect("expected model generation receipt");
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].contract_version.as_deref(),
        Some(mneme_consolidation::contract::EXTRACTION_CONTRACT_VERSION)
    );
    assert_eq!(
        attempts[0].grammar_digest.as_deref(),
        Some(mneme_consolidation::model_extractor::ModelExtractor::grammar_digest().as_str())
    );
    assert_eq!(attempts[0].rejected_citations, 2);

    // Every committed record MUST be strictly Lifecycle::Proposed with exact verified (source_revision, start, end)
    // and full x-model-provenance (model, prompt, contract_version, grammar_digest, runtime digest).
    let expected_quotes = [
        ("ent-cedar", "Cedar Café (日本語)"),
        ("rel-mirror", "SQLite"),
        ("assert-primary-db", "SQLite"),
        ("pref-db", "prefers SQLite 🚀"),
    ];
    let pinned_view = mneme_memory::Engine::new(&mut workspace, mneme_memory::Access::Operator)
        .view()
        .expect("view");
    let source_view = pinned_view
        .source_at(source_id, source_rev)
        .expect("pinned source");
    let committed_bytes = match pinned_view
        .source_status_for(&source_view)
        .expect("source status")
    {
        mneme_memory::SourceStatus::Retained(bytes) => Some(bytes),
        _ => None,
    }
    .expect("expected retained source bytes");

    for (committed, (expected_suffix, expected_quote)) in
        receipt.committed.iter().zip(expected_quotes)
    {
        assert!(committed.proposal_id.ends_with(expected_suffix));

        let assertion = latest(&workspace, committed.assertion);
        assert_eq!(
            assertion.assertion_lifecycle(),
            Some(mneme_core::Lifecycle::Proposed)
        );
        let provenance = assertion
            .payload
            .get("x-model-provenance")
            .expect("x-model-provenance recorded")
            .as_record()
            .expect("model-provenance record");
        assert_eq!(
            provenance.fields()[0],
            mneme_core::Value::string("qwen3-8b-extract")
        );
        assert_eq!(
            provenance.fields()[2],
            mneme_core::Value::string(
                mneme_consolidation::model_extractor::ModelExtractor::prompt_template_digest()
            )
        );
        assert_eq!(
            provenance.fields()[3],
            mneme_core::Value::string(mneme_consolidation::contract::EXTRACTION_CONTRACT_VERSION)
        );
        assert_eq!(
            provenance.fields()[4],
            mneme_core::Value::string(
                mneme_consolidation::model_extractor::ModelExtractor::grammar_digest()
            )
        );

        let evidence = latest(&workspace, committed.evidence);
        let evidence_view = mneme_memory::EvidenceView::parse(evidence).expect("evidence view");
        assert_eq!(evidence_view.source, source_id);
        assert_eq!(
            evidence_view.source_reference,
            mneme_core::Reference::pinned(
                source_id,
                source_rev,
                mneme_core::RecordKind::SourceRevision,
            )
        );
        let span = evidence_view.span.expect("verified byte span");
        let start = usize::try_from(span.start()).expect("start");
        let end = usize::try_from(span.end()).expect("end");
        assert_eq!(&committed_bytes[start..=end], expected_quote.as_bytes());
    }

    // Verify the primary and mirror SQLite spans pinned to DIFFERENT exact byte offsets!
    let mirror_ev =
        mneme_memory::EvidenceView::parse(latest(&workspace, receipt.committed[1].evidence))
            .expect("mirror evidence");
    let primary_ev =
        mneme_memory::EvidenceView::parse(latest(&workspace, receipt.committed[2].evidence))
            .expect("primary evidence");
    assert_ne!(mirror_ev.span, primary_ev.span);
    assert!(primary_ev.span.expect("primary").start() < mirror_ev.span.expect("mirror").start());

    // Procedural lesson remains strictly Blocked and non-executable; passes read-only ProcedureValidator.
    let procedure_proposal = &receipt.procedures[0];
    assert!(matches!(
        procedure_proposal.disposition,
        mneme_consolidation::ProposalDisposition::Blocked { .. }
    ));
    let proc_span = procedure_proposal.premises[0].span.expect("procedure span");
    let proc_start = usize::try_from(proc_span.start()).expect("proc start");
    let proc_end = usize::try_from(proc_span.end()).expect("proc end");
    assert_eq!(
        &committed_bytes[proc_start..=proc_end],
        b"Run sqlite3 integrity_check before backup."
    );
    let validation = mneme_consolidation::flow::validate_procedure(
        procedure_proposal,
        &ReadOnlyRunbookValidator,
        &mneme_consolidation::flow::WorkerPrivileges {
            allowed_tools: std::collections::BTreeSet::new(),
            may_install_procedures: false,
        },
    )
    .expect("read-only procedural validation");
    assert!(validation.approved);
    assert!(!validation.executed);

    // Progress file on disk must remain strictly content-free.
    let progress_json =
        std::fs::read_to_string(progress_store.path()).expect("durable progress json");
    assert!(!progress_json.contains("Cedar Café"));
    assert!(!progress_json.contains("integrity_check"));

    // Replay returns the recorded run without calling the worker a second time.
    let head = workspace.current_revision().expect("head");
    let replay = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &request,
        &extractor,
        &progress_store,
        &control,
    )
    .expect("replay succeeds");
    assert!(replay.replayed);
    assert_eq!(replay.committed, receipt.committed);
    assert_eq!(workspace.current_revision().expect("unchanged head"), head);
    let call_count = std::fs::read_to_string(&call_log)
        .expect("call log")
        .lines()
        .count();
    assert_eq!(call_count, 1);
}

#[test]
fn all_invalid_quotes_commit_nothing_and_record_deterministic_diagnostics() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), workspace_config()).expect("workspace");
    let scope = cedar_scope();
    let entity_id = mneme_core::RecordId::from_bytes([0x41; 16]);
    let source_id = mneme_core::RecordId::from_bytes([0x42; 16]);
    let source_rev = mneme_core::RevisionId::from_bytes([0x43; 16]);

    commit_records(
        &mut workspace,
        &scope,
        "entity",
        vec![entity_draft(
            &scope,
            entity_id,
            mneme_core::RevisionId::from_bytes([0x44; 16]),
            "Cedar",
        )],
        Vec::new(),
    );
    let (source_draft, source_blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        &scope,
        mneme_memory::SourceOptions {
            bytes: b"Cedar uses SQLite and SQLite.",
            media_type: "text/plain",
            entity: Some(entity_id),
            path_hint: Some("notes.txt"),
        },
    )
    .expect("source");
    commit_records(
        &mut workspace,
        &scope,
        "source",
        vec![source_draft],
        vec![source_blob],
    );

    let handle = opaque_handle_for(entity_id);
    let wire_payload = serde_json::json!({
        "schema": mneme_consolidation::contract::EXTRACTION_CONTRACT_VERSION,
        "entities": [],
        "relations": [],
        "assertions": [
            {
                "item_id": "missing",
                "entity_handle": handle,
                "predicate": "engine",
                "value": "MySQL",
                "stance": "affirm",
                "quote": "MySQL"
            },
            {
                "item_id": "ambiguous",
                "entity_handle": handle,
                "predicate": "engine",
                "value": "SQLite",
                "stance": "affirm",
                "quote": "SQLite"
            },
            {
                "item_id": "empty",
                "entity_handle": handle,
                "predicate": "engine",
                "value": "SQLite",
                "stance": "affirm",
                "quote": "   "
            }
        ],
        "preferences": [],
        "procedures": []
    });
    let worker_response = serde_json::json!({
        "model": "qwen3-8b-extract",
        "choices": [{"message": {"content": wire_payload.to_string()}}]
    })
    .to_string();

    let (extractor, _, _) = build_mock_extractor(temp.path(), &worker_response);
    let request = model_request(
        scope,
        mneme_memory::Access::Operator,
        &extractor,
        "reject-all-job",
        "reject-all-key",
        "Cedar",
    );
    let progress_store =
        mneme_consolidation::runner::ProgressStore::new(temp.path().join("reject-progress.json"));
    let base = workspace.current_revision().expect("base");

    let receipt = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &request,
        &extractor,
        &progress_store,
        &mneme_recall::inference::InvocationControl::default(),
    )
    .expect("completes with zero fabricated citations");

    assert!(receipt.committed.is_empty());
    assert_eq!(workspace.current_revision().expect("head unchanged"), base);
    assert_eq!(receipt.diagnostics.len(), 3);
    assert_eq!(
        receipt.diagnostics[0].diagnostic,
        mneme_consolidation::spanpin::SpanPinDiagnostic::QuoteNotFound
    );
    assert!(matches!(
        receipt.diagnostics[1].diagnostic,
        mneme_consolidation::spanpin::SpanPinDiagnostic::QuoteAmbiguous { .. }
    ));
    assert_eq!(
        receipt.diagnostics[2].diagnostic,
        mneme_consolidation::spanpin::SpanPinDiagnostic::EmptyQuote
    );
}

#[test]
fn supervised_cfg_extraction_obeys_scope_isolation_and_forgetting_barriers() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut workspace =
        mneme_store::Workspace::create(temp.path(), workspace_config()).expect("workspace");
    let cedar = cedar_scope();
    let birch = foreign_scope();

    let cedar_entity = mneme_core::RecordId::from_bytes([0x51; 16]);
    let cedar_source = mneme_core::RecordId::from_bytes([0x52; 16]);
    let cedar_rev = mneme_core::RevisionId::from_bytes([0x53; 16]);
    let cedar_bytes = b"Cedar uses SQLite.";

    let birch_entity = mneme_core::RecordId::from_bytes([0x61; 16]);
    let birch_source = mneme_core::RecordId::from_bytes([0x62; 16]);
    let birch_rev = mneme_core::RevisionId::from_bytes([0x63; 16]);
    let birch_secret = b"Birch Cedar secret-token-9999.";

    commit_records(
        &mut workspace,
        &cedar,
        "cedar-entity",
        vec![entity_draft(
            &cedar,
            cedar_entity,
            mneme_core::RevisionId::from_bytes([0x54; 16]),
            "Cedar",
        )],
        Vec::new(),
    );
    let (cedar_draft, cedar_blob) = mneme_memory::build_source(
        cedar_source,
        cedar_rev,
        &cedar,
        mneme_memory::SourceOptions {
            bytes: cedar_bytes,
            media_type: "text/plain",
            entity: Some(cedar_entity),
            path_hint: Some("cedar.txt"),
        },
    )
    .expect("cedar source");
    commit_records(
        &mut workspace,
        &cedar,
        "cedar-source",
        vec![cedar_draft],
        vec![cedar_blob],
    );

    commit_records(
        &mut workspace,
        &birch,
        "birch-entity",
        vec![entity_draft(
            &birch,
            birch_entity,
            mneme_core::RevisionId::from_bytes([0x64; 16]),
            "Birch",
        )],
        Vec::new(),
    );
    let (birch_draft, birch_blob) = mneme_memory::build_source(
        birch_source,
        birch_rev,
        &birch,
        mneme_memory::SourceOptions {
            bytes: birch_secret,
            media_type: "text/plain",
            entity: Some(birch_entity),
            path_hint: Some("birch.txt"),
        },
    )
    .expect("birch source");
    commit_records(
        &mut workspace,
        &birch,
        "birch-source",
        vec![birch_draft],
        vec![birch_blob],
    );

    let handle = opaque_handle_for(cedar_entity);
    let wire_payload = serde_json::json!({
        "schema": mneme_consolidation::contract::EXTRACTION_CONTRACT_VERSION,
        "entities": [],
        "relations": [],
        "assertions": [{
            "item_id": "cedar-db",
            "entity_handle": handle,
            "predicate": "storage-engine",
            "value": "SQLite",
            "stance": "affirm",
            "quote": "SQLite"
        }],
        "preferences": [],
        "procedures": []
    });
    let worker_response = serde_json::json!({
        "model": "qwen3-8b-extract",
        "choices": [{"message": {"content": wire_payload.to_string()}}]
    })
    .to_string();

    let (extractor, request_log, call_log) = build_mock_extractor(temp.path(), &worker_response);

    // Scope authorization barrier: caller restricted to birch cannot consolidate cedar.
    let unauthorized = model_request(
        cedar.clone(),
        mneme_memory::Access::scopes([birch]),
        &extractor,
        "unauth-job",
        "unauth-key",
        "Cedar",
    );
    let unauth_progress =
        mneme_consolidation::runner::ProgressStore::new(temp.path().join("unauth-progress.json"));
    let err = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &unauthorized,
        &extractor,
        &unauth_progress,
        &mneme_recall::inference::InvocationControl::default(),
    )
    .expect_err("unauthorized scope access must be refused");
    assert!(matches!(
        err,
        mneme_consolidation::adapter::Failure::Invalid(_)
    ));
    assert!(!call_log.exists());

    // Authorized extraction over cedar must never disclose birch source bytes or entities.
    let cedar_request = model_request(
        cedar.clone(),
        mneme_memory::Access::scopes([cedar.clone()]),
        &extractor,
        "cedar-job",
        "cedar-key",
        "Cedar",
    );
    let cedar_progress =
        mneme_consolidation::runner::ProgressStore::new(temp.path().join("cedar-progress.json"));
    let first = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &cedar_request,
        &extractor,
        &cedar_progress,
        &mneme_recall::inference::InvocationControl::default(),
    )
    .expect("authorized cedar extraction");
    assert_eq!(first.committed.len(), 1);
    let request_text = std::fs::read_to_string(&request_log).expect("request log");
    assert!(!request_text.contains("secret-token-9999"));
    assert!(!request_text.contains(&birch_entity.to_hex()));

    // Forget cedar_source via committed retention barrier.
    let digest = mneme_core::ContentDigest::of_source_bytes(cedar_bytes);
    let generation = workspace.eligibility_generation().expect("generation");
    let retention = mneme_store::RetentionCommit {
        operation_id: "forget-cedar".to_owned(),
        operation_kind: "forget".to_owned(),
        policy_version: "retention-policy/v1".to_owned(),
        selectors: vec![mneme_store::RetentionSelector {
            ordinal: 1,
            kind: "source".to_owned(),
            target: Some(cedar_source),
            revision: Some(cedar_rev),
            digest: Some(digest),
        }],
        suppressions: vec![mneme_store::RetentionSuppression {
            operation_id: "forget-cedar".to_owned(),
            target: cedar_source,
            revision: None,
            target_kind: "source-revision".to_owned(),
            mode: mneme_store::SuppressionMode::Forgotten,
            content_digest: Some(digest),
            generation: generation.saturating_add(1),
        }],
        locations: Vec::new(),
        retained_metadata: Vec::new(),
    };
    let fingerprint = mneme_core::request_fingerprint(&mneme_core::Value::record_named(
        "forget-request",
        vec![
            mneme_core::Value::string("forget-cedar"),
            cedar_source.to_value(),
            cedar_rev.to_value(),
            digest.to_value(),
        ],
    ));
    let base = workspace.current_revision().expect("base");
    workspace
        .commit_bound(
            mneme_store::CommitCommand {
                base,
                actor: ACTOR.to_owned(),
                scope: cedar.clone(),
                idempotency_key: "forget-cedar".to_owned(),
                records: Vec::new(),
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: Some(retention),
            },
            fingerprint,
        )
        .expect("forget commit");

    // Subsequent extraction job must NEVER invoke the worker or emit any proposal for forgotten source.
    let calls_before = std::fs::read_to_string(&call_log)
        .expect("call log")
        .lines()
        .count();
    let head_before = workspace.current_revision().expect("head before");
    let after_forget = model_request(
        cedar,
        mneme_memory::Access::Operator,
        &extractor,
        "after-forget-job",
        "after-forget-key",
        "Cedar",
    );
    let after_progress =
        mneme_consolidation::runner::ProgressStore::new(temp.path().join("after-progress.json"));
    let second = mneme_consolidation::adapter::consolidate_workspace_with_model(
        &mut workspace,
        &after_forget,
        &extractor,
        &after_progress,
        &mneme_recall::inference::InvocationControl::default(),
    )
    .expect("post-forget job completes cleanly with no output");

    assert!(second.committed.is_empty());
    assert!(second.procedures.is_empty());
    assert_eq!(
        workspace.current_revision().expect("head unchanged"),
        head_before
    );
    let calls_after = std::fs::read_to_string(&call_log)
        .expect("call log")
        .lines()
        .count();
    assert_eq!(calls_after, calls_before);
}

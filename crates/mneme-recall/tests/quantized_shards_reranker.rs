//! End-to-end integration tests for Wave 7 `mneme-core#63` Parts 1–3:
//! - Part 1: Scope-partitioned durable erasure-fenced quantized vector shards
//!   registered via `mneme-store`'s `register_projection` contract, with strict
//!   per-scope isolation, tamper detection, and fail-closed purge on `forget`
//!   across workspace reopen.
//! - Part 2: Symmetric int8 + 1-bit binary quantization, exact quantized cosine
//!   scan, optional f32 top-M rescore, deterministic tie-breaking, NaN/Inf
//!   fail-closed rejection, and overlapping hierarchical chunking over > 512
//!   chunks (1,200+ chunks).
//! - Part 3: Opt-in bounded local cross-encoder / late-interaction `Reranker`
//!   seam with pinned identity disclosure, candidate/byte caps, fail-closed
//!   rejection of injected IDs and NaN/out-of-range scores, and strict
//!   enforcement of temporal pushdown (`allowed_docs`) and erasure barriers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const WORKER_MODEL_ID: &str = "fixture-quantized-embed";
const EMBED_DIM_4: usize = 4;
const HIGH_CHUNK_TARGET: u32 = 1_200;
const SYNTHETIC_CORPUS_CHUNKS: usize = 4_096;
const SYNTHETIC_PERF_CHUNKS: usize = 8_192;
const SYNTHETIC_DIM: u32 = 128;
const SYNTHETIC_RECORDS: usize = 256;
const RESCORE_TOP_M_DEFAULT: u32 = 64;
const TOP_K_EVAL: u32 = 10;

struct FixedClock(mneme_core::Timestamp);

impl mneme_store::Clock for FixedClock {
    fn now(&self) -> mneme_core::Timestamp {
        self.0
    }
}

fn ts(rfc3339: &str) -> mneme_core::Timestamp {
    mneme_core::Timestamp::parse(rfc3339).expect("valid timestamp")
}

fn scope(name: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("valid scope")
}

fn rid(seed: u16) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x73;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(seed: u16) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0x83;
    bytes[14] = (seed >> 8) as u8;
    bytes[15] = (seed & 0xff) as u8;
    mneme_core::RevisionId::from_bytes(bytes)
}

fn workspace_config(now: mneme_core::Timestamp) -> mneme_store::WorkspaceConfig {
    mneme_store::WorkspaceConfig {
        clock: Box::new(FixedClock(now)),
        faults: Box::new(mneme_store::NoFaults),
    }
}

fn retention_policy() -> mneme_retention::Policy {
    mneme_retention::Policy {
        version: mneme_retention::POLICY_VERSION.to_owned(),
        retain_assertion_after_prune: true,
        block_content_replay: true,
        retain_withdrawn_evidence_metadata: true,
    }
}

struct TestHarness {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
    now: mneme_core::Timestamp,
    workspace: mneme_store::Workspace,
}

impl TestHarness {
    fn new(now: mneme_core::Timestamp) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("workspace");
        let workspace =
            mneme_store::Workspace::create(&root, workspace_config(now)).expect("create workspace");
        TestHarness {
            _temp: temp,
            root,
            now,
            workspace,
        }
    }

    fn reopen(&mut self) {
        self.workspace = mneme_store::Workspace::open(&self.root, workspace_config(self.now))
            .expect("reopen workspace");
    }

    fn head(&self) -> mneme_core::WorkspaceRevisionId {
        self.workspace.current_revision().expect("head revision")
    }

    fn commit(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) -> mneme_core::WorkspaceRevisionId {
        self.workspace
            .commit(mneme_store::CommitCommand {
                base: self.head(),
                idempotency_key: key.to_owned(),
                scope: scope_id.clone(),
                actor: "w7-63-test".to_owned(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
        self.head()
    }

    fn add_entity(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        entity_id: mneme_core::RecordId,
        entity_rev: mneme_core::RevisionId,
        label: &str,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let payload = mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label),
            ),
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("system"),
            ),
            (
                mneme_core::Symbol::from("properties"),
                mneme_core::Value::dictionary([]),
            ),
        ]);
        self.commit(
            scope_id,
            key,
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: entity_id,
                revision_id: entity_rev,
                predecessor: None,
                scope: scope_id.clone(),
                payload,
            }],
            Vec::new(),
        )
    }

    fn add_source(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        source_id: mneme_core::RecordId,
        source_rev: mneme_core::RevisionId,
        path_hint: Option<&str>,
        text: &str,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let (record, blob) = mneme_memory::build_source(
            source_id,
            source_rev,
            scope_id,
            mneme_memory::SourceOptions {
                bytes: text.as_bytes(),
                media_type: "text/markdown",
                entity: None,
                path_hint,
            },
        )
        .expect("build source");
        self.commit(scope_id, key, vec![record], vec![blob])
    }

    #[allow(clippy::too_many_arguments)]
    fn add_claim(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        entity_id: mneme_core::RecordId,
        source_id: mneme_core::RecordId,
        source_rev: mneme_core::RevisionId,
        assertion_id: mneme_core::RecordId,
        evidence_id: mneme_core::RecordId,
        decision_id: mneme_core::RecordId,
        predicate: &str,
        value: &str,
        valid_time: mneme_core::ValidTime,
        rev_seed: u16,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            rev(rev_seed),
            scope_id,
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: source_id,
                source_revision: source_rev,
                span: None,
                anchor: Some(predicate),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion_id,
            rev(rev_seed.wrapping_add(1)),
            scope_id,
            mneme_memory::ProposedAssertionOptions {
                subject: entity_id,
                predicate,
                value: mneme_core::Value::string(value.to_owned()),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "w7-63-test",
                valid_time,
                evidence: &[mneme_core::Reference::local(
                    evidence_id,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        self.commit(
            scope_id,
            &format!("{key}-propose"),
            vec![evidence, proposed],
            Vec::new(),
        );
        let current = self
            .workspace
            .record_revisions(assertion_id)
            .expect("assertion revisions")
            .into_iter()
            .last()
            .expect("current assertion");
        let decision = mneme_memory::build_decision(
            decision_id,
            rev(rev_seed.wrapping_add(2)),
            scope_id,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "w7-63-test",
                policy: "w7-63-policy/v1",
                input_revision: self.head(),
                outcome: "accepted",
                rationale: "w7-63-test",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(rev_seed.wrapping_add(3)),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit(
            scope_id,
            &format!("{key}-accept"),
            vec![decision, accepted],
            Vec::new(),
        )
    }

    fn forget_source(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        source_id: mneme_core::RecordId,
        key: &str,
    ) -> mneme_retention::Outcome {
        let request = mneme_retention::Request {
            actor: "w7-63-test".to_owned(),
            scope: scope_id.clone(),
            base_revision: self.head(),
            idempotency_key: key.to_owned(),
            operation: mneme_retention::OperationKind::Forget,
            selector: mneme_retention::Selector::Source(source_id),
            effective: None,
            policy: retention_policy(),
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(request)
            .expect("forget source")
    }

    fn lexical_request(
        &self,
        scope_id: &mneme_core::ScopeId,
        query: &str,
    ) -> mneme_recall::Request {
        mneme_recall::Request::lexical("w7-63-test", scope_id.clone(), self.head(), self.now, query)
    }
}

/// Pure POSIX `/bin/sh` batched deterministic embedding worker (builtins only;
/// works with cleared environment). Maps chunks containing `NEEDLE_ALPHA` to
/// `[1,0,0,0]`, `NEEDLE_BETA` to `[0,1,0,0]`, `NEEDLE_GAMMA` to `[0,0,1,0]`,
/// and all other text to `[0.1,0.1,0.1,0.98]`.
fn batched_semantic_request(
    log_path: &std::path::Path,
    chunk_bytes: usize,
    max_chunks: usize,
    max_batch_items: usize,
) -> mneme_recall::SemanticRequest {
    let mut settings = mneme_recall::EmbeddingSettings::nomic_embed_text_v1_5();
    settings.dimensions = EMBED_DIM_4;
    settings.chunk_bytes = chunk_bytes;
    settings.max_chunks = max_chunks;
    settings.max_batch_items = max_batch_items;
    settings.max_raw_float_values = max_chunks * EMBED_DIM_4;

    let script = r#"
req=''
while IFS= read -r line || [ -n "$line" ]; do
  req="$req$line"
done
printf '%s\n' "$req" >> "$1"
rest=${req#*"\"input\":[\""}
rest=${rest%"\"],\"model\":"*}
rest=${rest%"\"]}"}
printf '{"model":"fixture-quantized-embed","data":['
idx=0
while :; do
  case "$rest" in
    *'","'*)
      item=${rest%%'","'*}
      rest=${rest#*'","'}
      more=1
      ;;
    *)
      item=$rest
      more=0
      ;;
  esac
  case "$item" in
    *NEEDLE_ALPHA*) vec='[1.0,0.0,0.0,0.0]' ;;
    *NEEDLE_BETA*)  vec='[0.0,1.0,0.0,0.0]' ;;
    *NEEDLE_GAMMA*) vec='[0.0,0.0,1.0,0.0]' ;;
    *)              vec='[0.1,0.1,0.1,0.98]' ;;
  esac
  if [ "$idx" -gt 0 ]; then printf ','; fi
  printf '{"index":%s,"embedding":%s}' "$idx" "$vec"
  idx=$((idx + 1))
  if [ "$more" -eq 0 ]; then break; fi
done
printf ']}'
"#;

    mneme_recall::SemanticRequest::from_model(
        mneme_recall::SemanticModelIdentity {
            adapter_id: "fixture-quantized-runtime".to_owned(),
            adapter_version: "fixture-v1".to_owned(),
            model_id: WORKER_MODEL_ID.to_owned(),
            model_revision: "rev-1".to_owned(),
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            tokenizer_id: "fixture-tok".to_owned(),
            tokenizer_digest: format!("sha256:{}", "b".repeat(64)),
        },
        mneme_recall::inference::WorkerCommand {
            executable: std::path::PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                script.into(),
                "worker".into(),
                log_path.as_os_str().to_owned(),
            ],
        },
        mneme_recall::inference::InvocationLimits {
            max_input_bytes: 262_144,
            max_output_bytes: 262_144,
            max_wall_time: std::time::Duration::from_secs(10),
        },
        settings,
    )
}

#[test]
fn per_scope_shard_isolation_and_erasure_fence_purge_across_reopen() {
    let now = ts("2025-08-01T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("cedar");
    let scope_b = scope("birch");

    let src_a_secret = rid(10);
    let src_a_keep = rid(11);
    let src_b_only = rid(20);

    harness.add_source(
        &scope_a,
        src_a_secret,
        rev(10),
        Some("notes/secret.md"),
        "NEEDLE_ALPHA confidential scope-A secret blueprint.",
        "src-a-secret",
    );
    harness.add_source(
        &scope_a,
        src_a_keep,
        rev(11),
        Some("notes/public.md"),
        "NEEDLE_GAMMA retained scope-A operations manual.",
        "src-a-keep",
    );
    harness.add_source(
        &scope_b,
        src_b_only,
        rev(20),
        Some("notes/birch.md"),
        "NEEDLE_ALPHA scope-B isolated secret that must never touch scope-A.",
        "src-b-only",
    );

    let log_a = harness._temp.path().join("embed_a.log");
    let log_b = harness._temp.path().join("embed_b.log");
    let semantic_a = batched_semantic_request(&log_a, 512, 2_048, 32);
    let semantic_b = batched_semantic_request(&log_b, 512, 2_048, 32);

    // 1. Query Scope A: persists strictly Scope A's shard & projection.
    let mut req_a = harness.lexical_request(&scope_a, "NEEDLE_ALPHA blueprint");
    req_a.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    req_a.semantic = Some(semantic_a.clone());
    req_a.allow_fallback = false;
    req_a.max_time_ms = 10_000;

    let first_a = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req_a.clone(), mneme_recall::RecallOptions::default())
        .expect("first scope-A semantic recall");
    assert_eq!(first_a.response.status, mneme_recall::Execution::Complete);
    let shard_diag_a = first_a.diagnostics.shard.expect("shard diagnostics");
    assert_eq!(shard_diag_a.status, mneme_recall::ShardStatus::Built);
    assert_eq!(shard_diag_a.scope_shards_touched, 1);

    let path_a = mneme_recall::scope_shard_path(&harness.root, &scope_a);
    let path_b = mneme_recall::scope_shard_path(&harness.root, &scope_b);
    assert_ne!(path_a, path_b);
    assert!(path_a.is_file());
    assert!(!path_b.exists());
    assert!(
        harness
            .workspace
            .projection(&mneme_recall::scope_projection_name(&scope_a))
            .expect("projection lookup")
            .is_some()
    );

    let embedded_a = std::fs::read_to_string(&log_a).expect("log_a");
    assert!(embedded_a.contains("confidential scope-A secret"));
    assert!(!embedded_a.contains("scope-B isolated secret"));

    // 2. Query Scope B: persists strictly Scope B's separate shard.
    let mut req_b = harness.lexical_request(&scope_b, "NEEDLE_ALPHA isolated");
    req_b.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    req_b.semantic = Some(semantic_b);
    req_b.allow_fallback = false;
    req_b.max_time_ms = 10_000;
    let first_b = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req_b, mneme_recall::RecallOptions::default())
        .expect("first scope-B semantic recall");
    assert_eq!(first_b.response.status, mneme_recall::Execution::Complete);
    assert!(path_b.is_file());

    // 3. Deliberately corrupt Scope B's shard on disk, reopen workspace, and
    //    query Scope A: Scope A MUST hit its own durable shard cleanly without
    //    ever opening, traversing, or scoring Scope B's shard!
    std::fs::write(&path_b, b"CORRUPTED_SCOPE_B_SHARD").expect("corrupt scope B");
    std::fs::remove_file(&log_a).expect("reset log_a");
    harness.reopen();

    let hit_a = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req_a, mneme_recall::RecallOptions::default())
        .expect("reopened scope-A durable shard hit");
    assert_eq!(hit_a.response.status, mneme_recall::Execution::Complete);
    let hit_diag = hit_a.diagnostics.shard.expect("hit diagnostics");
    assert_eq!(hit_diag.status, mneme_recall::ShardStatus::Hit);
    let sem_report = hit_a
        .response
        .modes
        .iter()
        .find(|mode| mode.mode == mneme_recall::Mode::Semantic)
        .expect("semantic mode report");
    let sem_obs = sem_report
        .semantic_observation
        .as_ref()
        .expect("semantic observation");
    assert!(sem_obs.cache_hit);
    assert!(sem_obs.document_build.is_none());
    let query_only_log = std::fs::read_to_string(&log_a).expect("query log");
    assert!(!query_only_log.contains("confidential scope-A secret"));
    assert!(
        hit_a
            .response
            .candidates
            .iter()
            .any(|candidate| candidate.source == Some(src_a_secret))
    );

    // 4. Forget Scope A's secret source (advances erasure/eligibility generation):
    //    B1 invariant: `mneme_retention::Engine::execute(Forget)` MUST eagerly purge
    //    stale `.mvec` shards on disk AND verify physical cleanup cleanly WITHOUT
    //    needing to re-query the scope first.
    let forget_outcome = harness.forget_source(&scope_a, src_a_secret, "forget-secret-a");
    assert!(
        forget_outcome.physical_cleanup_complete,
        "retention forget must verify vector-shard-projection cleanup cleanly: {forget_outcome:?}"
    );
    assert!(
        std::fs::symlink_metadata(&path_a).is_err(),
        "forgotten scope shard must be immediately purged from disk by retention"
    );
    assert!(
        forget_outcome.locations.iter().any(|location| {
            location.location_kind == "participant-store"
                && location.locator == mneme_recall::VECTOR_SHARD_INVENTORY_LOCATOR
                && location.state == mneme_store::RetentionLocationState::Absent
        }),
        "vector-shard-projection participant store must audit as Absent"
    );
    std::fs::remove_file(&log_a).expect("reset log_a after forget");
    harness.reopen();

    let mut post_forget_req = harness.lexical_request(&scope_a, "NEEDLE_ALPHA blueprint");
    post_forget_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    post_forget_req.semantic = Some(semantic_a);
    post_forget_req.allow_fallback = false;
    post_forget_req.max_time_ms = 10_000;

    let after_forget = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(post_forget_req, mneme_recall::RecallOptions::default())
        .expect("post-forget semantic recall");
    assert_eq!(
        after_forget.response.status,
        mneme_recall::Execution::Complete
    );
    let rebuild_diag = after_forget.diagnostics.shard.expect("rebuild diagnostics");
    assert_eq!(
        rebuild_diag.status,
        mneme_recall::ShardStatus::PurgedAndRebuilt
    );
    let purge_reason = rebuild_diag.purge_reason.expect("purge reason");
    assert!(
        purge_reason.contains("erasure barrier"),
        "unexpected purge reason: {purge_reason}"
    );
    let post_forget_log = std::fs::read_to_string(&log_a).expect("post-forget log");
    assert!(!post_forget_log.contains("confidential scope-A secret"));
    assert!(
        after_forget
            .response
            .candidates
            .iter()
            .all(|candidate| candidate.source != Some(src_a_secret))
    );
    assert!(
        after_forget
            .response
            .candidates
            .iter()
            .all(|candidate| !candidate.text.contains("confidential scope-A secret"))
    );
}

#[test]
fn tampered_and_corrupted_shard_fails_closed_and_rebuilds_cleanly() {
    let now = ts("2025-08-02T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("cedar");
    let src_id = rid(30);
    harness.add_source(
        &scope_a,
        src_id,
        rev(30),
        Some("docs/integrity.md"),
        "NEEDLE_ALPHA BLAKE3 checksum integrity verified shard payload.",
        "src-integrity",
    );

    let log = harness._temp.path().join("tamper.log");
    let semantic = batched_semantic_request(&log, 512, 2_048, 32);

    let mut req = harness.lexical_request(&scope_a, "NEEDLE_ALPHA integrity");
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    req.semantic = Some(semantic);
    req.allow_fallback = false;
    req.max_time_ms = 10_000;

    let initial = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req.clone(), mneme_recall::RecallOptions::default())
        .expect("initial recall");
    assert_eq!(
        initial.diagnostics.shard.expect("diag").status,
        mneme_recall::ShardStatus::Built
    );

    // Flip one bit in the persisted shard payload (tamper!).
    let shard_path = mneme_recall::scope_shard_path(&harness.root, &scope_a);
    let mut bytes = std::fs::read(&shard_path).expect("read shard");
    let last_idx = bytes.len() - 1;
    bytes[last_idx] ^= 0x01;
    std::fs::write(&shard_path, &bytes).expect("write tampered shard");

    // Reopen and recall: MUST detect checksum mismatch, purge fail-closed, and rebuild cleanly.
    harness.reopen();
    let recovered = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req.clone(), mneme_recall::RecallOptions::default())
        .expect("recovered recall after bit flip");
    assert_eq!(recovered.response.status, mneme_recall::Execution::Complete);
    let rec_diag = recovered.diagnostics.shard.expect("recovered diag");
    assert_eq!(rec_diag.status, mneme_recall::ShardStatus::PurgedAndRebuilt);
    assert!(
        rec_diag
            .purge_reason
            .as_deref()
            .expect("checksum purge reason")
            .contains("checksum")
    );
    assert!(
        recovered
            .response
            .candidates
            .iter()
            .any(|candidate| candidate.source == Some(src_id))
    );

    // Subsequent reopen hits the newly rebuilt healthy shard cleanly.
    harness.reopen();
    let healthy_hit = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req, mneme_recall::RecallOptions::default())
        .expect("healthy shard hit after rebuild");
    assert_eq!(
        healthy_hit.diagnostics.shard.expect("hit diag").status,
        mneme_recall::ShardStatus::Hit
    );
}

#[test]
fn overlapping_hierarchical_chunking_exceeds_512_cap_and_retrieves_exact_passage() {
    // Part A: Direct hierarchical chunking verification over > 1,200 chunks
    // with Markdown sections and multi-byte UTF-8 text.
    let mut long_doc = String::from("# Operations Handbook\n## Deep Archive\n### Passage Store\n");
    for idx in 0..800_u32 {
        long_doc.push_str(&format!(
            "Archive paragraph {idx:04} with café UTF-8 text and routing metadata.\n"
        ));
    }
    long_doc.push_str("## Critical Needle Section\n");
    long_doc.push_str("Exact passage containing NEEDLE_BETA verification token intact.\n");
    for idx in 800..950_u32 {
        long_doc.push_str(&format!(
            "Trailing archive paragraph {idx:04} describing routine maintenance logs.\n"
        ));
    }

    let chunk_cfg = mneme_recall::ChunkingConfig {
        chunk_bytes: 64,
        overlap_bytes: 16,
        max_chunks: 4_096,
    };
    let direct_chunks = mneme_recall::chunk_document_hierarchical(
        "source:archive",
        "source:archive",
        "source.content",
        &long_doc,
        chunk_cfg,
    )
    .expect("hierarchical overlapping chunks");
    let direct_count = u32::try_from(direct_chunks.len()).expect("u32 chunk count");
    assert!(
        direct_count > HIGH_CHUNK_TARGET,
        "expected > {HIGH_CHUNK_TARGET} chunks, got {direct_count}"
    );
    let needle_chunk = direct_chunks
        .iter()
        .find(|chunk| chunk.text.contains("NEEDLE_BETA"))
        .expect("needle chunk present past 512 ceiling");
    assert!(needle_chunk.chunk_index > 512);
    assert_eq!(needle_chunk.parent_id, "source:archive");
    assert_eq!(
        needle_chunk.section_path,
        "Operations Handbook > Critical Needle Section"
    );
    for pair in direct_chunks.windows(2) {
        assert!(pair[1].byte_start > pair[0].byte_start);
        assert!(pair[1].byte_start < pair[0].byte_end);
        assert_eq!(pair[1].chunk_index, pair[0].chunk_index + 1);
    }

    // Part B: End-to-end Service::recall_with_options with > 1,200 overlapping
    // chunks persisted in a durable quantized scope shard.
    let now = ts("2025-08-03T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("cedar");
    let distractor_src = rid(40);
    let needle_src = rid(41);

    harness.add_source(
        &scope_a,
        distractor_src,
        rev(40),
        Some("docs/distractor.md"),
        "Routine status summary without any special target markers.",
        "src-distractor",
    );
    harness.add_source(
        &scope_a,
        needle_src,
        rev(41),
        Some("docs/large_archive.md"),
        &long_doc,
        "src-large-archive",
    );

    let log = harness._temp.path().join("over512.log");
    let semantic = batched_semantic_request(&log, 128, 4_096, 128);

    // Use overlap_bytes = 32 with chunk_bytes = 128 -> ~400+ chunks per ~35 KiB,
    // or chunk_bytes = 64 & overlap_bytes = 16 -> > 1,200 chunks!
    let mut big_semantic = semantic;
    big_semantic.settings.chunk_bytes = 64;
    big_semantic.invocation.descriptor.settings_digest = big_semantic.settings.settings_digest();

    let mut req = harness.lexical_request(&scope_a, "NEEDLE_BETA verification");
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    req.semantic = Some(big_semantic);
    req.allow_fallback = false;
    req.max_time_ms = 20_000;

    let options = mneme_recall::RecallOptions::default()
        .with_chunk_overlap_bytes(16)
        .with_shard_search(
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Int8)
                .with_rescore_top_m(RESCORE_TOP_M_DEFAULT),
        );

    let planned = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req, options)
        .expect("end-to-end >1200 chunk semantic recall");
    assert_eq!(planned.response.status, mneme_recall::Execution::Complete);
    let shard_diag = planned.diagnostics.shard.expect("shard diagnostics");
    assert!(
        shard_diag.chunk_count > HIGH_CHUNK_TARGET,
        "expected > {HIGH_CHUNK_TARGET} indexed chunks, got {}",
        shard_diag.chunk_count
    );
    let top_candidate = planned
        .response
        .candidates
        .first()
        .expect("top candidate retrieved");
    assert_eq!(top_candidate.source, Some(needle_src));
    assert!(top_candidate.text.contains("NEEDLE_BETA"));
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_f32(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let unit = (self.0 >> 40) as f32 / ((1_u32 << 24) as f32);
        unit * 2.0 - 1.0
    }

    fn vector(&mut self, dims: u32) -> Vec<f32> {
        let count = usize::try_from(dims).expect("dims");
        (0..count).map(|_| self.next_f32()).collect()
    }
}

#[test]
#[allow(unknown_lints, ambient_clock)] // performance sanity measurement for quantized scan
fn quantized_int8_binary_prefilter_rescore_accuracy_tiebreak_and_perf() {
    let scope_id = scope("quant-bench");
    let fence = mneme_recall::ShardFence {
        scope: scope_id,
        revision: mneme_core::WorkspaceRevisionId::from_bytes([0x42; 16]),
        erasure_generation: 7,
        embedder_identity: "bench-embed-v1".to_owned(),
        context_digest: "blake3:bench".to_owned(),
    };

    // 1. Deterministic tie-breaking: (score_desc, record_id_asc, chunk_index_asc).
    let tie_inputs = vec![
        mneme_recall::VectorChunkInput {
            record_id: "rec:z".to_owned(),
            parent_id: "rec:z".to_owned(),
            section_path: "Root".to_owned(),
            source_binding: "b1".to_owned(),
            chunk_index: 2,
            byte_start: 20,
            byte_end: 30,
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
        mneme_recall::VectorChunkInput {
            record_id: "rec:a".to_owned(),
            parent_id: "rec:a".to_owned(),
            section_path: "Root".to_owned(),
            source_binding: "b2".to_owned(),
            chunk_index: 3,
            byte_start: 30,
            byte_end: 40,
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
        mneme_recall::VectorChunkInput {
            record_id: "rec:a".to_owned(),
            parent_id: "rec:a".to_owned(),
            section_path: "Root".to_owned(),
            source_binding: "b3".to_owned(),
            chunk_index: 1,
            byte_start: 10,
            byte_end: 20,
            vector: vec![1.0, 0.0, 0.0, 0.0],
        },
    ];
    let tie_shard = mneme_recall::ScopeVectorShard::build(
        &fence,
        4,
        mneme_recall::Float32Retention::Retain,
        tie_inputs,
    )
    .expect("tie shard");
    let tie_hits = tie_shard
        .search_chunks(
            &[1.0, 0.0, 0.0, 0.0],
            3,
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Int8)
                .with_rescore_top_m(3),
            None,
        )
        .expect("tie hits");
    assert_eq!(tie_hits.len(), 3);
    assert_eq!(tie_hits[0].record_id, "rec:a");
    assert_eq!(tie_hits[0].chunk_index, 1);
    assert_eq!(tie_hits[1].record_id, "rec:a");
    assert_eq!(tie_hits[1].chunk_index, 3);
    assert_eq!(tie_hits[2].record_id, "rec:z");
    assert_eq!(tie_hits[2].chunk_index, 2);

    // 2. Fail-closed NaN / Inf rejection on both build and search.
    let nan_build = mneme_recall::ScopeVectorShard::build(
        &fence,
        4,
        mneme_recall::Float32Retention::Retain,
        vec![mneme_recall::VectorChunkInput {
            record_id: "bad".to_owned(),
            parent_id: "bad".to_owned(),
            section_path: "Root".to_owned(),
            source_binding: "b".to_owned(),
            chunk_index: 0,
            byte_start: 0,
            byte_end: 1,
            vector: vec![f32::NAN, 1.0, 0.0, 0.0],
        }],
    );
    assert!(nan_build.is_err());
    assert!(
        tie_shard
            .search_chunks(
                &[f32::INFINITY, 0.0, 0.0, 0.0],
                3,
                mneme_recall::ShardSearchConfig::default(),
                None,
            )
            .is_err()
    );

    // 3. Accuracy comparison across Float32, Int8 (+rescore), and BinaryPrefilterInt8 (+rescore).
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let query = rng.vector(SYNTHETIC_DIM);
    let mut inputs = Vec::with_capacity(SYNTHETIC_CORPUS_CHUNKS);
    for idx in 0..SYNTHETIC_CORPUS_CHUNKS {
        let mut vec = rng.vector(SYNTHETIC_DIM);
        // Inject a strong match at idx == 777 so top-1 is unambiguous.
        if idx == 777 {
            for (slot, &q_val) in vec.iter_mut().zip(&query) {
                *slot = q_val * 0.98 + (*slot) * 0.02;
            }
        }
        let rec_idx = idx % SYNTHETIC_RECORDS;
        let chunk_idx = u32::try_from(idx / SYNTHETIC_RECORDS).expect("chunk_idx");
        inputs.push(mneme_recall::VectorChunkInput {
            record_id: format!("rec:{rec_idx:04}"),
            parent_id: format!("rec:{rec_idx:04}"),
            section_path: "Bench".to_owned(),
            source_binding: format!("bind:{idx}"),
            chunk_index: chunk_idx,
            byte_start: chunk_idx * 64,
            byte_end: (chunk_idx + 1) * 64,
            vector: vec,
        });
    }

    let shard = mneme_recall::ScopeVectorShard::build(
        &fence,
        SYNTHETIC_DIM,
        mneme_recall::Float32Retention::Retain,
        inputs,
    )
    .expect("build accuracy shard");

    let exact_hits = shard
        .search_chunks(
            &query,
            TOP_K_EVAL,
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Float32),
            None,
        )
        .expect("exact f32");
    let int8_rescore_hits = shard
        .search_chunks(
            &query,
            TOP_K_EVAL,
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Int8)
                .with_rescore_top_m(RESCORE_TOP_M_DEFAULT),
            None,
        )
        .expect("int8 + rescore");
    let int8_pure_hits = shard
        .search_chunks(
            &query,
            TOP_K_EVAL,
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Int8)
                .with_rescore_top_m(0),
            None,
        )
        .expect("pure int8");
    let binary_rescore_hits = shard
        .search_chunks(
            &query,
            TOP_K_EVAL,
            mneme_recall::ShardSearchConfig::new(
                mneme_recall::QuantizationMode::BinaryPrefilterInt8,
            )
            .with_rescore_top_m(RESCORE_TOP_M_DEFAULT)
            .with_binary_prefilter_candidates(256),
            None,
        )
        .expect("binary prefilter + int8 + rescore");

    assert_eq!(exact_hits.len(), 10);
    assert_eq!(int8_rescore_hits[0].record_id, exact_hits[0].record_id);
    assert_eq!(int8_rescore_hits[0].chunk_index, exact_hits[0].chunk_index);
    assert_eq!(int8_pure_hits[0].record_id, exact_hits[0].record_id);
    assert_eq!(binary_rescore_hits[0].record_id, exact_hits[0].record_id);

    // Pure int8 cosine error on top-1 is strictly tiny (< 0.01).
    let cosine_err = (int8_pure_hits[0].score - exact_hits[0].score).abs();
    assert!(
        cosine_err < 0.01,
        "int8 cosine error too large: {cosine_err}"
    );

    // Top-10 agreement with exact f32 when rescoring top-64 is 100% (10/10).
    let exact_top10: std::collections::BTreeSet<(String, u32)> = exact_hits
        .iter()
        .map(|hit| (hit.record_id.clone(), hit.chunk_index))
        .collect();
    let int8_overlap = int8_rescore_hits
        .iter()
        .filter(|hit| exact_top10.contains(&(hit.record_id.clone(), hit.chunk_index)))
        .count();
    assert_eq!(int8_overlap, 10);

    let binary_overlap = binary_rescore_hits
        .iter()
        .filter(|hit| exact_top10.contains(&(hit.record_id.clone(), hit.chunk_index)))
        .count();
    assert!(
        binary_overlap >= 7,
        "binary prefilter top-10 recall too low: {binary_overlap}/10"
    );

    // 4. Performance sanity test: 8,192 x 128-d quantized exact scan completes swiftly.
    let mut perf_inputs = Vec::with_capacity(SYNTHETIC_PERF_CHUNKS);
    for idx in 0..SYNTHETIC_PERF_CHUNKS {
        let rec_idx = idx % SYNTHETIC_RECORDS;
        let chunk_idx = u32::try_from(idx / SYNTHETIC_RECORDS).expect("chunk_idx");
        perf_inputs.push(mneme_recall::VectorChunkInput {
            record_id: format!("perf:{rec_idx:04}"),
            parent_id: format!("perf:{rec_idx:04}"),
            section_path: "Perf".to_owned(),
            source_binding: format!("p:{idx}"),
            chunk_index: chunk_idx,
            byte_start: 0,
            byte_end: 64,
            vector: rng.vector(SYNTHETIC_DIM),
        });
    }
    let perf_shard = mneme_recall::ScopeVectorShard::build(
        &fence,
        SYNTHETIC_DIM,
        mneme_recall::Float32Retention::Retain,
        perf_inputs,
    )
    .expect("perf shard");
    let started = std::time::Instant::now();
    let perf_hits = perf_shard
        .search_chunks(
            &query,
            TOP_K_EVAL,
            mneme_recall::ShardSearchConfig::new(mneme_recall::QuantizationMode::Int8)
                .with_rescore_top_m(RESCORE_TOP_M_DEFAULT),
            None,
        )
        .expect("perf int8 scan");
    let elapsed_int8 = started.elapsed();
    assert_eq!(perf_hits.len(), 10);
    assert!(
        elapsed_int8 < std::time::Duration::from_secs(2),
        "8192x128 int8 exact scan took unexpectedly long: {elapsed_int8:?}"
    );
}

struct RecordingReranker {
    identity: mneme_recall::RerankerIdentity,
    preferred_substring: String,
    seen_queries: std::sync::Mutex<Vec<String>>,
    seen_candidates: std::sync::Mutex<Vec<Vec<mneme_recall::RerankCandidate>>>,
}

impl RecordingReranker {
    fn new(preferred_substring: &str) -> Self {
        RecordingReranker {
            identity: mneme_recall::RerankerIdentity {
                adapter_id: "local-cross-encoder".to_owned(),
                model_id: "bge-reranker-v2-m3-local".to_owned(),
                model_revision: "rev-2025-08".to_owned(),
                artifact_digest: format!("blake3:{}", "c".repeat(64)),
            },
            preferred_substring: preferred_substring.to_owned(),
            seen_queries: std::sync::Mutex::new(Vec::new()),
            seen_candidates: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl mneme_recall::Reranker for RecordingReranker {
    fn identity(&self) -> mneme_recall::RerankerIdentity {
        self.identity.clone()
    }

    fn rerank(
        &self,
        query: &str,
        candidates: &[mneme_recall::RerankCandidate],
        _timeout: std::time::Duration,
    ) -> Result<Vec<mneme_recall::RerankScore>, mneme_recall::RerankError> {
        self.seen_queries
            .lock()
            .expect("lock queries")
            .push(query.to_owned());
        self.seen_candidates
            .lock()
            .expect("lock candidates")
            .push(candidates.to_vec());
        Ok(candidates
            .iter()
            .map(|candidate| {
                let score = if candidate.text.contains(&self.preferred_substring) {
                    0.95
                } else if candidate.text.contains("low-priority") {
                    0.10
                } else {
                    0.45
                };
                mneme_recall::RerankScore {
                    candidate_id: candidate.candidate_id.clone(),
                    score,
                }
            })
            .collect())
    }
}

enum MaliciousBehavior {
    InjectUnknownId,
    ReturnNaN,
    BackendFailure,
}

struct MaliciousReranker {
    behavior: MaliciousBehavior,
}

impl mneme_recall::Reranker for MaliciousReranker {
    fn identity(&self) -> mneme_recall::RerankerIdentity {
        mneme_recall::RerankerIdentity {
            adapter_id: "untrusted-adapter".to_owned(),
            model_id: "malicious-reranker-v1".to_owned(),
            model_revision: "rev-bad".to_owned(),
            artifact_digest: format!("blake3:{}", "f".repeat(64)),
        }
    }

    fn rerank(
        &self,
        _query: &str,
        candidates: &[mneme_recall::RerankCandidate],
        _timeout: std::time::Duration,
    ) -> Result<Vec<mneme_recall::RerankScore>, mneme_recall::RerankError> {
        match self.behavior {
            MaliciousBehavior::InjectUnknownId => {
                let mut scores: Vec<mneme_recall::RerankScore> = candidates
                    .iter()
                    .map(|candidate| mneme_recall::RerankScore {
                        candidate_id: candidate.candidate_id.clone(),
                        score: 0.5,
                    })
                    .collect();
                scores.push(mneme_recall::RerankScore {
                    candidate_id: "assertion:unauthorized-scope-b-secret".to_owned(),
                    score: 1.0,
                });
                Ok(scores)
            }
            MaliciousBehavior::ReturnNaN => Ok(candidates
                .iter()
                .map(|candidate| mneme_recall::RerankScore {
                    candidate_id: candidate.candidate_id.clone(),
                    score: f64::NAN,
                })
                .collect()),
            MaliciousBehavior::BackendFailure => Err(mneme_recall::RerankError::BackendFailed(
                "local runtime OOM".to_owned(),
            )),
        }
    }
}

#[test]
fn reranker_reorders_with_provenance_enforces_caps_and_fails_closed() {
    let now = ts("2025-08-05T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("cedar");
    let ent = rid(100);
    let src = rid(101);
    let claim_lexical_winner = rid(102);
    let claim_rerank_winner = rid(103);
    let claim_low_priority = rid(104);

    harness.add_entity(&scope_a, ent, rev(100), "ShardRouter", "ent-100");
    harness.add_source(
        &scope_a,
        src,
        rev(101),
        Some("ops/router.md"),
        "ShardRouter overview document.",
        "src-101",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(101),
        claim_lexical_winner,
        rid(110),
        rid(111),
        "routing-policy",
        "ShardRouter failover failover failover repeated terms",
        mneme_core::ValidTime::since(ts("2025-01-01T00:00:00Z")),
        120,
        "claim-lex",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(101),
        claim_rerank_winner,
        rid(112),
        rid(113),
        "routing-policy",
        "ShardRouter failover PREFERRED_TARGET with café UTF-8 details and extended explanation text",
        mneme_core::ValidTime::since(ts("2025-01-01T00:00:00Z")),
        130,
        "claim-rerank",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src,
        rev(101),
        claim_low_priority,
        rid(114),
        rid(115),
        "routing-policy",
        "ShardRouter failover low-priority stale note",
        mneme_core::ValidTime::since(ts("2025-01-01T00:00:00Z")),
        140,
        "claim-low",
    );

    // 1. Baseline without reranker: lexical winner ranks above rerank winner.
    let base_req = harness.lexical_request(&scope_a, "ShardRouter failover");
    let baseline = mneme_recall::Service::new(&mut harness.workspace)
        .recall(base_req.clone())
        .expect("baseline recall");
    assert_eq!(baseline.status, mneme_recall::Execution::Complete);
    let baseline_order: Vec<String> = baseline
        .candidates
        .iter()
        .map(|candidate| candidate.id.clone())
        .collect();
    assert!(!baseline_order.is_empty());

    // 2. With opt-in reranker: re-orders PREFERRED_TARGET to rank #1, filters
    //    `low-priority` below min_score = 0.25, truncates UTF-8 safely, and
    //    discloses pinned identity in diagnostics & response.context.index_versions.
    let reranker = std::sync::Arc::new(RecordingReranker::new("PREFERRED_TARGET"));
    let rerank_cfg = mneme_recall::RerankerConfig::default()
        .with_max_candidates(3)
        .with_max_query_bytes(22)
        .with_max_candidate_bytes(60)
        .with_min_score(0.25);

    let reranked_req = harness.lexical_request(&scope_a, "ShardRouter failover café query");
    let reranked = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(
            reranked_req,
            mneme_recall::RecallOptions::default().with_reranker(reranker.clone(), rerank_cfg),
        )
        .expect("reranked recall");
    assert_eq!(reranked.response.status, mneme_recall::Execution::Complete);
    let r_diag = reranked.diagnostics.rerank.expect("rerank diagnostics");
    assert_eq!(r_diag.status, mneme_recall::RerankStatus::Applied);
    assert_eq!(r_diag.identity.model_id, "bge-reranker-v2-m3-local");
    assert!(r_diag.identity_digest.starts_with("blake3:"));
    assert!(r_diag.query_truncated);
    assert!(r_diag.candidates_submitted <= 3);
    assert_eq!(r_diag.candidates_filtered_min_score, 1);

    let index_version_entry = reranked
        .response
        .context
        .index_versions
        .get("reranker")
        .expect("reranker provenance in index_versions");
    assert!(index_version_entry.contains("bge-reranker-v2-m3-local"));
    assert!(index_version_entry.contains(":applied"));

    assert_eq!(
        reranked.response.candidates[0].assertion,
        Some(claim_rerank_winner)
    );
    assert!(
        reranked.response.candidates[0]
            .score_components
            .contains_key("reranker")
    );
    assert!(
        reranked
            .response
            .omissions
            .iter()
            .any(|omission| omission.reason == mneme_recall::BELOW_RERANKER_MIN_SCORE)
    );

    let recorded_queries = reranker.seen_queries.lock().expect("queries");
    assert_eq!(recorded_queries.len(), 1);
    assert!(recorded_queries[0].len() <= 22);
    let recorded_cands = reranker.seen_candidates.lock().expect("candidates");
    assert!(recorded_cands[0].len() <= 3);
    for cand in &recorded_cands[0] {
        assert!(cand.text.len() <= 60);
    }

    // 3. Fail-closed rejection of injected unknown IDs, NaN scores, and backend failures.
    for behavior in [
        MaliciousBehavior::InjectUnknownId,
        MaliciousBehavior::ReturnNaN,
        MaliciousBehavior::BackendFailure,
    ] {
        let bad_reranker = std::sync::Arc::new(MaliciousReranker { behavior });
        let out = mneme_recall::Service::new(&mut harness.workspace)
            .recall_with_options(
                base_req.clone(),
                mneme_recall::RecallOptions::default()
                    .with_reranker(bad_reranker, mneme_recall::RerankerConfig::default()),
            )
            .expect("fail-closed degraded recall");
        assert_eq!(out.response.status, mneme_recall::Execution::Partial);
        let diag = out.diagnostics.rerank.expect("degraded diag");
        assert_eq!(diag.status, mneme_recall::RerankStatus::Degraded);
        assert!(diag.reason.is_some());
        assert!(
            out.response
                .candidates
                .iter()
                .all(|candidate| candidate.id != "assertion:unauthorized-scope-b-secret")
        );
        assert!(
            out.response
                .candidates
                .iter()
                .all(|candidate| candidate.score.is_finite())
        );
        let degraded_order: Vec<String> = out
            .response
            .candidates
            .iter()
            .map(|candidate| candidate.id.clone())
            .collect();
        assert_eq!(degraded_order, baseline_order);
    }
}

#[test]
fn reranker_respects_temporal_pushdown_and_erasure_barriers() {
    let now = ts("2025-08-10T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("cedar");
    let ent = rid(200);
    let src_march = rid(201);
    let src_june = rid(202);
    let march_claim = rid(203);
    let june_claim = rid(204);

    harness.add_entity(&scope_a, ent, rev(200), "TemporalBeacon", "ent-200");
    harness.add_source(
        &scope_a,
        src_march,
        rev(201),
        Some("ops/march.md"),
        "TemporalBeacon march source report.",
        "src-201",
    );
    harness.add_source(
        &scope_a,
        src_june,
        rev(202),
        Some("ops/june.md"),
        "TemporalBeacon june source report.",
        "src-202",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src_march,
        rev(201),
        march_claim,
        rid(210),
        rid(211),
        "status",
        "TemporalBeacon march window active",
        mneme_core::ValidTime::between(ts("2025-03-01T00:00:00Z"), ts("2025-03-31T23:59:59Z"))
            .expect("march valid_time"),
        220,
        "claim-march",
    );
    harness.add_claim(
        &scope_a,
        ent,
        src_june,
        rev(202),
        june_claim,
        rid(212),
        rid(213),
        "status",
        "TemporalBeacon june window PREFERRED_TARGET active",
        mneme_core::ValidTime::between(ts("2025-06-01T00:00:00Z"), ts("2025-06-30T23:59:59Z"))
            .expect("june valid_time"),
        230,
        "claim-june",
    );

    // 1. Temporal pushdown (`allowed_docs`) filters out the June claim BEFORE the
    //    reranker ever sees it — even though the reranker prefers "PREFERRED_TARGET".
    let reranker = std::sync::Arc::new(RecordingReranker::new("PREFERRED_TARGET"));
    let march_constraint = mneme_recall::TemporalConstraint::ValidBetween {
        start: ts("2025-03-10T00:00:00Z"),
        end: ts("2025-03-20T00:00:00Z"),
    };
    let mut req = harness.lexical_request(&scope_a, "TemporalBeacon window");
    req.temporal = mneme_recall::TemporalMode::Historical;
    let out = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(
            req,
            mneme_recall::RecallOptions::default()
                .with_temporal_constraint(march_constraint)
                .with_reranker(reranker.clone(), mneme_recall::RerankerConfig::default()),
        )
        .expect("temporal reranked recall");
    assert_eq!(out.response.status, mneme_recall::Execution::Complete);
    assert_eq!(out.response.candidates.len(), 1);
    assert_eq!(out.response.candidates[0].assertion, Some(march_claim));

    let seen = reranker.seen_candidates.lock().expect("seen candidates");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 1);
    assert!(!seen[0][0].text.contains("june"));

    // 2. Erasure barrier (`forget`): after forgetting `src_june`, the reranker
    //    never sees the forgotten source text.
    harness.forget_source(&scope_a, src_june, "forget-june-src");
    let reranker_post_forget = std::sync::Arc::new(RecordingReranker::new("june"));
    let req_post = harness.lexical_request(&scope_a, "TemporalBeacon source report");
    let out_post = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(
            req_post,
            mneme_recall::RecallOptions::default().with_reranker(
                reranker_post_forget.clone(),
                mneme_recall::RerankerConfig::default(),
            ),
        )
        .expect("post-forget reranked recall");
    assert_eq!(out_post.response.status, mneme_recall::Execution::Complete);
    assert!(
        out_post
            .response
            .candidates
            .iter()
            .all(|candidate| candidate.source != Some(src_june))
    );
    let seen_post = reranker_post_forget
        .seen_candidates
        .lock()
        .expect("seen post-forget");
    for batch in seen_post.iter() {
        for cand in batch {
            assert!(!cand.text.contains("june source report"));
        }
    }
}

#[test]
fn b1_m1_m2_m3_audit_regressions() {
    let now = ts("2025-08-12T12:00:00Z");
    let mut harness = TestHarness::new(now);
    let scope_a = scope("audit-alpha");
    let src_1 = rid(301);
    let src_2 = rid(302);
    harness.add_source(
        &scope_a,
        src_1,
        rev(301),
        Some("docs/first.md"),
        "NEEDLE_ALPHA first confidential shard record.",
        "audit-src-1",
    );
    harness.add_source(
        &scope_a,
        src_2,
        rev(302),
        Some("docs/second.md"),
        "NEEDLE_GAMMA second retained shard record.",
        "audit-src-2",
    );

    let log = harness._temp.path().join("audit_embed.log");
    let semantic = batched_semantic_request(&log, 512, 2_048, 32);
    let mut req = harness.lexical_request(&scope_a, "NEEDLE_ALPHA first");
    req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::Semantic]);
    req.semantic = Some(semantic);
    req.allow_fallback = false;
    req.max_time_ms = 10_000;

    let built = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(req, mneme_recall::RecallOptions::default())
        .expect("build shard");
    assert_eq!(built.response.status, mneme_recall::Execution::Complete);
    let shard_path = mneme_recall::scope_shard_path(&harness.root, &scope_a);
    assert!(shard_path.is_file());

    // B1 (positive): forget removes shard immediately and passes full retention verification.
    let forget_clean = harness.forget_source(&scope_a, src_1, "audit-forget-1");
    assert!(forget_clean.physical_cleanup_complete);
    assert!(std::fs::symlink_metadata(&shard_path).is_err());

    // B1 (negative / fail-closed): unknown rogue artifact inside projection/vector-shards
    // causes retention verification to fail closed as Unavailable.
    let shard_dir = harness
        .root
        .join(mneme_recall::VECTOR_SHARD_INVENTORY_LOCATOR);
    std::fs::create_dir_all(&shard_dir).expect("shard dir");
    let rogue_file = shard_dir.join("rogue-unknown.bin");
    std::fs::write(&rogue_file, b"rogue").expect("write rogue");
    let forget_rogue = harness.forget_source(&scope_a, src_2, "audit-forget-2");
    assert!(!forget_rogue.physical_cleanup_complete);
    assert!(forget_rogue.locations.iter().any(|location| {
        location.location_kind == "participant-store"
            && location.locator == mneme_recall::VECTOR_SHARD_INVENTORY_LOCATOR
            && location.state == mneme_store::RetentionLocationState::Unavailable
    }));
    std::fs::remove_file(&rogue_file).expect("remove rogue");

    // m2: broken/dangling symlink at shard path is detected and purged fail-closed by load_scope_shard.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/nonexistent/dangling/shard.mvec", &shard_path)
            .expect("create broken symlink");
        assert!(std::fs::symlink_metadata(&shard_path).is_ok());
        assert!(!shard_path.exists());
        let fence = mneme_recall::ShardFence {
            scope: scope_a.clone(),
            revision: harness.head(),
            erasure_generation: harness
                .workspace
                .eligibility_generation()
                .expect("generation"),
            embedder_identity: "embed-test".to_owned(),
            context_digest: "ctx-test".to_owned(),
        };
        let outcome =
            mneme_recall::load_scope_shard(&harness.workspace, &fence).expect("load dangling");
        assert!(matches!(
            outcome,
            mneme_recall::ShardLoadOutcome::Purged { .. }
        ));
        assert!(std::fs::symlink_metadata(&shard_path).is_err());
    }

    // m1: BinaryPrefilterInt8 with default binary_prefilter_candidates == 0 genuinely
    // prefilters on large corpora instead of scanning 4 * chunk_count.
    let fence = mneme_recall::ShardFence {
        scope: scope_a.clone(),
        revision: harness.head(),
        erasure_generation: 0,
        embedder_identity: "m1-embed".to_owned(),
        context_digest: "m1-ctx".to_owned(),
    };
    let mut rng = XorShift64(0x1234_5678_9abc_def0);
    let query = rng.vector(SYNTHETIC_DIM);
    let mut inputs = Vec::with_capacity(600);
    for idx in 0..600_u32 {
        let mut vec = rng.vector(SYNTHETIC_DIM);
        // Make all vectors positively correlated so exact scan would return all 600 records.
        for (slot, &q_val) in vec.iter_mut().zip(&query) {
            *slot = q_val.abs() * 0.5 + (*slot) * 0.1;
        }
        if idx == 450 {
            vec = query.clone();
        }
        inputs.push(mneme_recall::VectorChunkInput {
            record_id: format!("m1-rec:{idx:04}"),
            parent_id: format!("m1-rec:{idx:04}"),
            section_path: "Root".to_owned(),
            source_binding: format!("b:{idx}"),
            chunk_index: 0,
            byte_start: 0,
            byte_end: 16,
            vector: vec,
        });
    }
    let big_shard = mneme_recall::ScopeVectorShard::build(
        &fence,
        SYNTHETIC_DIM,
        mneme_recall::Float32Retention::Retain,
        inputs,
    )
    .expect("build m1 shard");
    let ranked = big_shard
        .rank_records(
            &query,
            mneme_recall::ShardSearchConfig::new(
                mneme_recall::QuantizationMode::BinaryPrefilterInt8,
            ),
            None,
        )
        .expect("rank_records default binary prefilter");
    assert!(!ranked.is_empty());
    assert!(
        ranked.len() <= 64,
        "default BinaryPrefilterInt8 should prefilter bounded top-K, got {}",
        ranked.len()
    );
    assert_eq!(ranked[0].0, "m1-rec:0450");

    // m3: When RerankerConfig::min_score is set and filters out head candidates,
    // unscored tail candidates beyond max_candidates must NEVER bypass min_score.
    let scope_m3 = scope("audit-m3");
    let ent = rid(320);
    let src = rid(321);
    harness.add_entity(&scope_m3, ent, rev(320), "GateRouter", "m3-ent");
    harness.add_source(
        &scope_m3,
        src,
        rev(321),
        Some("ops/gate.md"),
        "GateRouter threshold check.",
        "m3-src",
    );
    for idx in 0..4_u16 {
        harness.add_claim(
            &scope_m3,
            ent,
            src,
            rev(321),
            rid(330 + idx),
            rid(340 + idx),
            rid(350 + idx),
            "gate-policy",
            &format!("GateRouter threshold low-priority item {idx}"),
            mneme_core::ValidTime::since(ts("2025-01-01T00:00:00Z")),
            360 + idx * 5,
            &format!("m3-claim-{idx}"),
        );
    }
    let reranker = std::sync::Arc::new(RecordingReranker::new("NEVER_PRESENT"));
    let strict_cfg = mneme_recall::RerankerConfig::default()
        .with_max_candidates(2)
        .with_min_score(0.99);
    let m3_req = harness.lexical_request(&scope_m3, "GateRouter threshold");
    let m3_out = mneme_recall::Service::new(&mut harness.workspace)
        .recall_with_options(
            m3_req,
            mneme_recall::RecallOptions::default().with_reranker(reranker, strict_cfg),
        )
        .expect("m3 recall");
    assert_eq!(m3_out.response.status, mneme_recall::Execution::Complete);
    assert!(
        m3_out.response.candidates.is_empty(),
        "unscored tail candidates must not bypass min_score when head is filtered empty: {:?}",
        m3_out.response.candidates
    );
    assert!(
        m3_out
            .response
            .omissions
            .iter()
            .any(|omission| omission.reason == mneme_recall::RERANKER_UNSCORED_TAIL_OMISSION)
    );
}

//! Integration tests and warm/cold 10k/100k latency benchmarks for Track 1:
//! `add-persistent-hybrid-recall`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use mneme_core::{RecordId, RevisionId, ScopeClass, ScopeId, Timestamp, WorkspaceRevisionId};
use mneme_memory::Access;
use mneme_recall::{
    CatalyticConfig, CatalyticReranker, EmbeddingSettings, Float32Retention, HybridFusionConfig,
    LEXICAL_INDEX_VERSION, LexicalDocInput, LexicalFence, LexicalField, LexicalLoadOutcome,
    MAX_SALIENT_TERMS, MAX_SHARD_CHUNKS, Mode, QuantizationMode, RecallOptions, Request,
    RerankerConfig, ScopeVectorShard, SegmentedBm25fIndex, Service, ShardFence, ShardLoadOutcome,
    ShardSearchConfig, VectorChunkInput, lexical_terms, load_scope_shard, save_scope_shard,
    scope_index_dir,
};
use mneme_store::{CommitCommand, NoFaults, SystemClock, Workspace, WorkspaceConfig};

fn scope(name: &str) -> ScopeId {
    ScopeId::new(ScopeClass::Project, name).expect("valid scope")
}

fn rid(seed: u128) -> RecordId {
    RecordId::from_bytes(seed.to_be_bytes())
}

fn rev_id(seed: u128) -> RevisionId {
    RevisionId::from_bytes(seed.to_be_bytes())
}

fn ts(rfc3339: &str) -> Timestamp {
    Timestamp::parse(rfc3339).expect("valid timestamp")
}

fn doc_input(id: &str, title: &str, path: &str, body: &str) -> LexicalDocInput {
    let mut fields: [BTreeMap<String, u32>; 8] = std::array::from_fn(|_| BTreeMap::new());
    let mut field_lengths = [0_u32; 8];
    for term in lexical_terms(title) {
        *fields[LexicalField::Title.index()].entry(term).or_insert(0) += 1;
        field_lengths[LexicalField::Title.index()] += 1;
    }
    for term in lexical_terms(path) {
        *fields[LexicalField::IdentifierPath.index()]
            .entry(term)
            .or_insert(0) += 1;
        field_lengths[LexicalField::IdentifierPath.index()] += 1;
    }
    for term in lexical_terms(body) {
        *fields[LexicalField::Body.index()].entry(term).or_insert(0) += 1;
        field_lengths[LexicalField::Body.index()] += 1;
    }
    LexicalDocInput {
        doc_id: id.to_owned(),
        field_lengths,
        fields,
    }
}

fn fence_for(scope: &ScopeId, rev_byte: u8, generation: u64, stamp_byte: u8) -> LexicalFence {
    LexicalFence {
        scope: scope.clone(),
        revision: WorkspaceRevisionId::from_bytes([rev_byte; 16]),
        eligibility_generation: generation,
        key_tree_stamp: [stamp_byte; 32],
        analyzer_version: LEXICAL_INDEX_VERSION.to_owned(),
        language_hint: None,
        temporal_mode: 0,
        at_nanos: 0,
        include_disputed: false,
        include_hypothetical: false,
        access_digest: [0xAB; 32],
    }
}

fn commit_source(
    workspace: &mut Workspace,
    sc: &ScopeId,
    source_id: RecordId,
    source_rev: RevisionId,
    key: &str,
    path_hint: &str,
    text: &str,
) -> WorkspaceRevisionId {
    let head = workspace.current_revision().expect("head");
    let (record, blob) = mneme_memory::build_source(
        source_id,
        source_rev,
        sc,
        mneme_memory::SourceOptions {
            bytes: text.as_bytes(),
            media_type: "text/markdown",
            entity: None,
            path_hint: Some(path_hint),
        },
    )
    .expect("build source");
    workspace
        .commit(CommitCommand {
            base: head,
            idempotency_key: key.to_owned(),
            scope: sc.clone(),
            actor: "tester".to_owned(),
            records: vec![record],
            source_blobs: vec![blob],
            publications: Vec::new(),
            import_candidates: Vec::new(),
            retention: None,
        })
        .expect("commit source")
        .revision
}

#[test]
fn persistent_segmented_bm25f_exact_parity_delta_and_compaction() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sc = scope("bm25f-parity");
    let f0 = fence_for(&sc, 1, 0, 0x10);

    let mut docs = Vec::new();
    for i in 0..400_u32 {
        let title = if i == 42 {
            "Quantum Merkle Compaction"
        } else if i % 10 == 0 {
            "Storage Engine Architecture"
        } else {
            "Daily Engineering Log"
        };
        let path = format!("crates/mneme-recall/src/mod_{i}.rs");
        let body = if i == 42 {
            "block max wand pruning over segmented bm25f posting lists with quantum merkle verification"
        } else if i == 177 {
            "segmented bm25f posting lists and quantum pruning benchmark"
        } else {
            "routine operational note covering checkpoints latency memory footprint and indexing"
        };
        docs.push(doc_input(&format!("doc-{i:04}"), title, &path, body));
    }

    let mut idx = SegmentedBm25fIndex::build(&f0, &docs);
    idx.save_to_disk(tmp.path()).expect("save initial");

    // Cold reload and verify Block-Max WAND exact top-K hits & block skipping.
    let reloaded = match SegmentedBm25fIndex::load_from_disk(tmp.path(), &f0).expect("load") {
        LexicalLoadOutcome::Hit(loaded) => loaded,
        other => panic!("expected Hit, got {other:?}"),
    };
    let q_terms = lexical_terms("quantum merkle bm25f pruning");
    let (wand_hits, stats) = reloaded.search_bm25f_wand(&q_terms, 10, None);
    assert_eq!(wand_hits.len(), 2);
    assert_eq!(wand_hits[0].doc_id, "doc-0042");
    assert_eq!(wand_hits[1].doc_id, "doc-0177");
    assert!(wand_hits[0].score > wand_hits[1].score);
    assert_eq!(stats.segments_searched, 1);

    // Apply 17 O(changed) revision deltas to trigger automatic compaction (> 16 segments).
    let mut compacted = false;
    for step in 2_u8..=18_u8 {
        let next_f = fence_for(&sc, step, 0, 0x10);
        let mut removed = BTreeSet::new();
        if step == 5 {
            removed.insert("doc-0177".to_owned());
        }
        let added = vec![doc_input(
            &format!("delta-{step:02}"),
            "Delta Revision",
            "delta/path.rs",
            "incremental revision delta segment update",
        )];
        compacted |= idx
            .apply_delta(&next_f, &removed, &added)
            .expect("apply delta");
        idx.save_to_disk(tmp.path()).expect("save delta");
    }
    assert!(compacted, "compaction must trigger above 16 segments");
    assert!(idx.segment_count() <= 2);

    let final_fence = fence_for(&sc, 18, 0, 0x10);
    let after = match SegmentedBm25fIndex::load_from_disk(tmp.path(), &final_fence).expect("reload")
    {
        LexicalLoadOutcome::Hit(loaded) => loaded,
        other => panic!("expected Hit after compaction, got {other:?}"),
    };
    let (post_hits, _) = after.search_bm25f_wand(&q_terms, 10, None);
    assert_eq!(post_hits.len(), 1);
    assert_eq!(post_hits[0].doc_id, "doc-0042");
}

#[test]
fn erasure_isolation_forget_and_key_puncture_leave_zero_leaked_stats_or_vectors() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut workspace = Workspace::create(
        tmp.path(),
        WorkspaceConfig::new(Box::new(SystemClock), Box::new(NoFaults)),
    )
    .expect("create workspace");
    let sc = scope("erasure-scope");
    let now = ts("2026-06-01T12:00:00Z");

    let secret_id = rid(1001);
    let secret_rev = rev_id(1001);
    let public_id = rid(1002);
    let public_rev = rev_id(1002);
    commit_source(
        &mut workspace,
        &sc,
        secret_id,
        secret_rev,
        "k1",
        "notes/secret.md",
        "Ultra rare xylophoneplutonium secret payload.",
    );
    let rev = commit_source(
        &mut workspace,
        &sc,
        public_id,
        public_rev,
        "k2",
        "notes/public.md",
        "Public engineering roadmap and milestones.",
    );

    // Build and persist lexical index on disk via Service with persistent lexical option.
    let req = Request::lexical("tester", sc.clone(), rev, now, "xylophoneplutonium");
    let planned = Service::new(&mut workspace)
        .recall_with_options(
            req,
            RecallOptions {
                persist_lexical_index: true,
                ..RecallOptions::default()
            },
        )
        .expect("initial recall");
    assert_eq!(planned.response.candidates.len(), 1);
    assert!(planned.diagnostics.lexical_wand.is_some());
    assert!(
        scope_index_dir(workspace.root(), &sc)
            .join("meta.bin")
            .exists()
    );

    // Persist a vector shard for the same scope before forget.
    let gen0 = workspace.eligibility_generation().expect("gen0");
    let shard_fence0 = ShardFence {
        scope: sc.clone(),
        revision: rev,
        erasure_generation: gen0,
        embedder_identity: "embed-test-v1".to_owned(),
        context_digest: "blake3:ctx-gen0".to_owned(),
    };
    let shard = ScopeVectorShard::build(
        &shard_fence0,
        4,
        Float32Retention::Retain,
        vec![VectorChunkInput {
            record_id: format!("source:{secret_id}"),
            parent_id: format!("source:{secret_id}"),
            section_path: String::new(),
            source_binding: "b1".to_owned(),
            chunk_index: 0,
            byte_start: 0,
            byte_end: 10,
            vector: vec![1.0, 0.0, 0.0, 0.0],
        }],
    )
    .expect("build shard");
    save_scope_shard(&mut workspace, &sc, &shard).expect("save shard");

    // Forget the secret source (advances eligibility_generation).
    let base_before_forget = workspace.current_revision().expect("head");
    let outcome = mneme_retention::Engine::new(&mut workspace)
        .execute(mneme_retention::Request {
            actor: "tester".to_owned(),
            scope: sc.clone(),
            base_revision: base_before_forget,
            idempotency_key: "forget-secret".to_owned(),
            operation: mneme_retention::OperationKind::Forget,
            selector: mneme_retention::Selector::Source(secret_id),
            effective: None,
            policy: mneme_retention::Policy {
                version: mneme_retention::POLICY_VERSION.to_owned(),
                retain_assertion_after_prune: true,
                block_content_replay: true,
                retain_withdrawn_evidence_metadata: true,
            },
        })
        .expect("forget");
    assert!(outcome.generation > gen0);
    assert!(
        outcome.physical_cleanup_complete,
        "forget MUST physically purge <workspace>/indexes/recall/ and report physical_cleanup_complete = true: {outcome:?}"
    );
    assert!(
        !scope_index_dir(workspace.root(), &sc).exists(),
        "forget MUST physically unlink stale lexical scope index dir during sweep"
    );

    // Post-forget cold recall MUST purge stale disk lexical index and return zero secret hits.
    let head_after = workspace.current_revision().expect("head after forget");
    let post_req = Request::lexical("tester", sc.clone(), head_after, now, "xylophoneplutonium");
    let post_planned = Service::new(&mut workspace)
        .recall_with_options(
            post_req,
            RecallOptions {
                persist_lexical_index: true,
                ..RecallOptions::default()
            },
        )
        .expect("post-forget recall");
    assert!(
        post_planned.response.candidates.is_empty(),
        "forgotten term must never return after erasure"
    );

    // Verify on-disk lexical index contains ZERO leaked postings or DF for forgotten term.
    let meta_path = scope_index_dir(workspace.root(), &sc).join("meta.bin");
    let seg_dir = scope_index_dir(workspace.root(), &sc).join("lexical");
    assert!(meta_path.exists());
    for entry in std::fs::read_dir(&seg_dir).expect("read lexical dir") {
        let bytes = std::fs::read(entry.expect("entry").path()).expect("read seg");
        let needle = b"xylophoneplutonium";
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "forgotten term bytes must not exist in post-erasure segment file"
        );
    }

    // Vector shard from old generation must fail closed and be purged on load.
    let shard_fence1 = ShardFence {
        scope: sc.clone(),
        revision: head_after,
        erasure_generation: outcome.generation,
        embedder_identity: "embed-test-v1".to_owned(),
        context_digest: "blake3:ctx-gen1".to_owned(),
    };
    let shard_out = load_scope_shard(&workspace, &shard_fence1).expect("load shard");
    assert!(
        matches!(
            shard_out,
            ShardLoadOutcome::Missing | ShardLoadOutcome::Purged { .. }
        ),
        "stale generation shard must never hit"
    );
}

#[test]
fn crash_recovery_tombstone_tamper_and_symlink_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sc = scope("crash-recovery");
    let fence = fence_for(&sc, 1, 0, 0x33);
    let docs = vec![doc_input(
        "d1",
        "Title",
        "a.rs",
        "crash recovery verification",
    )];

    // 1. Interrupted tombstone left on disk -> purged fail-closed.
    let idx = SegmentedBm25fIndex::build(&fence, &docs);
    idx.save_to_disk(tmp.path()).expect("save");
    let dir = scope_index_dir(tmp.path(), &sc);
    std::fs::write(dir.join("tombstone.bin"), b"MNEMLT01").expect("write tombstone");
    let out = SegmentedBm25fIndex::load_from_disk(tmp.path(), &fence).expect("load");
    assert!(matches!(out, LexicalLoadOutcome::Purged { .. }));
    assert!(!dir.exists());

    // 2. Truncated meta.bin -> purged fail-closed.
    idx.save_to_disk(tmp.path()).expect("resave");
    std::fs::write(dir.join("meta.bin"), b"MNEMLX01truncated").expect("truncate meta");
    let out2 = SegmentedBm25fIndex::load_from_disk(tmp.path(), &fence).expect("load 2");
    assert!(matches!(out2, LexicalLoadOutcome::Purged { .. }));
    assert!(!dir.exists());

    // 3. Symlinked meta.bin -> purged fail-closed.
    #[cfg(unix)]
    {
        idx.save_to_disk(tmp.path()).expect("resave 3");
        let outside = tmp.path().join("outside.bin");
        std::fs::write(&outside, b"foreign").expect("write outside");
        std::fs::remove_file(dir.join("meta.bin")).expect("rm meta");
        std::os::unix::fs::symlink(&outside, dir.join("meta.bin")).expect("symlink");
        let out3 = SegmentedBm25fIndex::load_from_disk(tmp.path(), &fence).expect("load 3");
        assert!(matches!(out3, LexicalLoadOutcome::Purged { .. }));
        assert!(!dir.exists());
    }
}

#[test]
fn persistent_quantized_ivf_ann_shards_lift_16384_cap_and_preserve_recall() {
    // Verify the legacy 16,384-chunk ceiling is lifted to >= 250,000 chunks/scope.
    const {
        assert!(MAX_SHARD_CHUNKS >= 250_000);
    }
    let nomic = EmbeddingSettings::nomic_embed_text_v1_5();
    assert!(nomic.max_chunks >= 250_000);

    // Build > 16,384 chunks (20,000 chunks, dim=16) to prove the cap is truly lifted!
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut workspace = Workspace::create(
        tmp.path(),
        WorkspaceConfig::new(Box::new(SystemClock), Box::new(NoFaults)),
    )
    .expect("create workspace");
    let sc = scope("ivf-20k");
    let rev = workspace.current_revision().expect("head");
    let generation = workspace.eligibility_generation().expect("gen");
    let fence = ShardFence {
        scope: sc.clone(),
        revision: rev,
        erasure_generation: generation,
        embedder_identity: "nomic-v1.5-ivf".to_owned(),
        context_digest: "blake3:ivf-test".to_owned(),
    };

    let dim = 16_usize;
    let total_chunks = 20_000_usize;
    let mut inputs = Vec::with_capacity(total_chunks);
    for idx in 0..total_chunks {
        let cluster = idx % 32;
        let mut vec = vec![0.02_f32; dim];
        vec[cluster % dim] = 1.0;
        vec[(cluster / 2 + 3) % dim] += 0.5;
        vec[idx % dim] += 0.05 * ((idx % 7) as f32);
        inputs.push(VectorChunkInput {
            record_id: format!("chunk-doc-{idx:05}"),
            parent_id: format!("chunk-doc-{idx:05}"),
            section_path: format!("Section {cluster}"),
            source_binding: format!("bind-{idx}"),
            chunk_index: 0,
            byte_start: 0,
            byte_end: 64,
            vector: vec,
        });
    }
    // Inject one exact needle vector at index 18_500 (strictly beyond 16,384!).
    let needle_vec = vec![
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.95, 0.0, 0.31, 0.0, 0.0, 0.0, 0.0, 0.0,
    ];
    inputs[18_500].vector = needle_vec.clone();

    let shard = ScopeVectorShard::build(&fence, dim as u32, Float32Retention::Retain, inputs)
        .expect("build 20k shard");
    assert_eq!(shard.chunks.len(), total_chunks);
    assert!(
        shard.ivf.is_some(),
        "IVF-Flat routing index must be constructed for >= 32 chunks"
    );

    save_scope_shard(&mut workspace, &sc, &shard).expect("save 20k shard");
    let reloaded = match load_scope_shard(&workspace, &fence).expect("reload 20k shard") {
        ShardLoadOutcome::Hit(s) => s,
        other => panic!("expected Hit, got {other:?}"),
    };
    assert_eq!(reloaded.chunks.len(), total_chunks);
    assert!(reloaded.ivf.is_some());

    let ivf_hits = reloaded
        .search_chunks(
            &needle_vec,
            10,
            ShardSearchConfig::new(QuantizationMode::IvfInt8)
                .with_ivf_nprobe(8)
                .with_rescore_top_m(64),
            None,
        )
        .expect("ivf search");
    assert_eq!(ivf_hits[0].record_id, "chunk-doc-18500");
    assert!((ivf_hits[0].score - 1.0).abs() < 1e-4);
}

#[test]
fn long_query_salient_planning_exceeding_4096_bytes_up_to_64_kib_and_diagnostics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut workspace = Workspace::create(
        tmp.path(),
        WorkspaceConfig::new(Box::new(SystemClock), Box::new(NoFaults)),
    )
    .expect("create workspace");
    let sc = scope("long-query");
    let now = ts("2026-06-01T12:00:00Z");

    let rev = commit_source(
        &mut workspace,
        &sc,
        rid(2001),
        rev_id(2001),
        "lq1",
        "docs/spec.md",
        "The hypergraph_compactor::flush_epoch routine verifies BLAKE3 custody stamps.",
    );

    // Test 8 KiB, 32 KiB, and exact 64 KiB queries (> 4,096 B) -> 0 failures!
    for target_kb in [8_usize, 32_usize, 64_usize] {
        let mut query = String::new();
        let needle = "Need details on hypergraph_compactor::flush_epoch and BLAKE3 custody.\n";
        let filler =
            "This is repeated generic boilerplate context describing standard assistant rules.\n";
        while query.len() + needle.len() + filler.len() <= target_kb * 1024 {
            query.push_str(filler);
        }
        query.push_str(needle);
        assert!(query.len() > 4096);
        assert!(query.len() <= 64 * 1024);

        let req = Request::lexical("tester", sc.clone(), rev, now, query.clone());
        let planned = Service::new(&mut workspace)
            .recall_with_options(req, RecallOptions::default())
            .expect("long query within 64 KiB must succeed");
        assert!(planned.diagnostics.query_budget.truncated_query());
        assert_eq!(
            planned.diagnostics.query_budget.original_bytes,
            query.len() as u64
        );
        assert!(planned.diagnostics.query_budget.selected_bytes <= 4096);
        assert!(planned.diagnostics.query_budget.selected_terms().len() <= MAX_SALIENT_TERMS);
        assert!(!planned.diagnostics.query_budget.selected_terms().is_empty());
        assert_eq!(planned.response.candidates.len(), 1);
    }

    // 64 KiB + 1 byte is refused fail-closed.
    let over_cap = "x".repeat(64 * 1024 + 1);
    let err = Service::new(&mut workspace)
        .recall(Request::lexical("tester", sc, rev, now, over_cap))
        .expect_err("query > 64 KiB must be refused");
    assert!(matches!(err, mneme_recall::QueryError::InvalidRequest(_)));
}

#[test]
fn hybrid_bm25f_dense_semantic_and_catalytic_fusion_suppresses_trigram_noise() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut workspace = Workspace::create(
        tmp.path(),
        WorkspaceConfig::new(Box::new(SystemClock), Box::new(NoFaults)),
    )
    .expect("create workspace");
    let sc = scope("hybrid-fusion");
    let now = ts("2026-06-01T12:00:00Z");

    // Doc 1: semantically matches "latency optimization" (via "submillisecond retrieval speedup")
    // Doc 2: lexical/trigram distractor sharing superficial substrings
    let d1 = rid(3001);
    let d2 = rid(3002);
    commit_source(
        &mut workspace,
        &sc,
        d1,
        rev_id(3001),
        "hf1",
        "notes/perf.md",
        "Submillisecond retrieval speedup using block-max WAND posting skips and int8 vector shards.",
    );
    let rev = commit_source(
        &mut workspace,
        &sc,
        d2,
        rev_id(3002),
        "hf2",
        "notes/noise.md",
        "Late notice about optimists painting a lattice fence near the patio.",
    );

    // Deterministic synthetic embedding worker: gives Doc 1 [1.0, 0.0], Doc 2 [0.0, 1.0], query [1.0, 0.0].
    let script = r#"
        req=''; while IFS= read -r line || [ -n "$line" ]; do req="$req$line"; done
        case "$req" in
            *search_query:*)
                printf '{"model":"dense-test","data":[{"index":0,"embedding":[1.0,0.0]}]}'
                ;;
            *)
                case "$req" in
                    *Submillisecond*)
                        printf '{"model":"dense-test","data":[{"index":0,"embedding":[1.0,0.0]}]}'
                        ;;
                    *)
                        printf '{"model":"dense-test","data":[{"index":0,"embedding":[0.0,1.0]}]}'
                        ;;
                esac
                ;;
        esac
    "#;
    let mut settings = EmbeddingSettings::nomic_embed_text_v1_5();
    settings.dimensions = 2;
    settings.max_batch_items = 1;
    settings.max_chunks = 64;
    settings.max_raw_float_values = 128;
    let semantic_req = mneme_recall::SemanticRequest::from_model(
        mneme_recall::SemanticModelIdentity {
            adapter_id: "fixture-dense".to_owned(),
            adapter_version: "v1".to_owned(),
            model_id: "dense-test".to_owned(),
            model_revision: "rev-1".to_owned(),
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            tokenizer_id: "tok".to_owned(),
            tokenizer_digest: format!("sha256:{}", "b".repeat(64)),
        },
        mneme_recall::inference::WorkerCommand {
            executable: std::path::PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), script.into()],
        },
        mneme_recall::inference::InvocationLimits {
            max_input_bytes: 65_536,
            max_output_bytes: 4_096,
            max_wall_time: std::time::Duration::from_secs(5),
        },
        settings,
    );

    let mut req = Request::lexical("tester", sc.clone(), rev, now, "latency optimization");
    req.modes = BTreeSet::from([Mode::Lexical, Mode::Vector, Mode::Semantic]);
    req.semantic = Some(semantic_req);
    req.access = Access::scopes([sc]);

    let catalytic =
        std::sync::Arc::new(CatalyticReranker::new(CatalyticConfig::default()).expect("catalytic"));
    let options = RecallOptions::default()
        .with_hybrid_fusion(HybridFusionConfig::calibrated_bm25f_dense())
        .with_reranker(catalytic, RerankerConfig::default());

    let planned = Service::new(&mut workspace)
        .recall_with_options(req, options)
        .expect("hybrid recall");
    assert!(!planned.response.candidates.is_empty());
    // Semantically relevant doc MUST rank #1, and trigram noise must be suppressed to 0.0!
    assert_eq!(planned.response.candidates[0].source, Some(d1));
    for cand in &planned.response.candidates {
        if let Some(&vec_rrf) = cand.score_components.get("rrf-vector") {
            assert_eq!(
                vec_rrf, 0.0,
                "legacy trigram noise must be suppressed when learned dense semantic is active"
            );
        }
    }
}

#[test]
fn benchmark_10k_and_100k_warm_and_cold_bm25f_wand_latency() {
    let vocab = [
        "storage", "ledger", "merkle", "sqlite", "index", "vector", "shard", "custody", "erasure",
        "prompt", "schema", "grammar", "rust", "kernel", "memory", "epoch", "snapshot", "delta",
        "compact", "search", "ranking", "hybrid", "dense", "lexical", "network", "sync", "policy",
        "scope", "claim", "entity", "source", "span",
    ];
    for &doc_count in &[10_000_usize, 100_000_usize] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sc = scope(&format!("bench-{doc_count}"));
        let fence = fence_for(&sc, 1, 0, 0x42);

        let mut docs = Vec::with_capacity(doc_count);
        for i in 0..doc_count {
            let mut fields: [BTreeMap<String, u32>; 8] = std::array::from_fn(|_| BTreeMap::new());
            let mut field_lengths = [0_u32; 8];
            let t0 = vocab[i % vocab.len()];
            let t1 = vocab[(i * 7 + 3) % vocab.len()];
            let t2 = vocab[(i * 13 + 5) % vocab.len()];
            *fields[LexicalField::Title.index()]
                .entry(t0.to_owned())
                .or_insert(0) += 1;
            field_lengths[LexicalField::Title.index()] = 1;
            for &tok in &[t0, t1, t2] {
                *fields[LexicalField::Body.index()]
                    .entry(tok.to_owned())
                    .or_insert(0) += 1;
                field_lengths[LexicalField::Body.index()] += 1;
            }
            if i == doc_count / 2 {
                for rare in ["hypergraph", "wandprune", "blake3fence"] {
                    *fields[LexicalField::Body.index()]
                        .entry(rare.to_owned())
                        .or_insert(0) += 2;
                    field_lengths[LexicalField::Body.index()] += 2;
                }
            }
            docs.push(LexicalDocInput {
                doc_id: format!("note-{i:06}"),
                field_lengths,
                fields,
            });
        }

        let built = SegmentedBm25fIndex::build(&fence, &docs);
        built.save_to_disk(tmp.path()).expect("save bench index");

        // Measure cold load + query (5 trials, take median).
        let q_terms = vec![
            "hypergraph".to_owned(),
            "wandprune".to_owned(),
            "storage".to_owned(),
        ];
        let mut cold_us = Vec::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            let loaded =
                match SegmentedBm25fIndex::load_from_disk(tmp.path(), &fence).expect("cold") {
                    LexicalLoadOutcome::Hit(idx) => idx,
                    other => panic!("expected Hit, got {other:?}"),
                };
            let (hits, _) = loaded.search_bm25f_wand(&q_terms, 10, None);
            cold_us.push(t0.elapsed().as_micros());
            assert_eq!(hits[0].doc_id, format!("note-{:06}", doc_count / 2));
        }
        cold_us.sort_unstable();
        let cold_p50_ms = (cold_us[cold_us.len() / 2] as f64) / 1000.0;

        // Measure warm Block-Max WAND query (25 trials, take median).
        let warm_idx = match SegmentedBm25fIndex::load_from_disk(tmp.path(), &fence).expect("load")
        {
            LexicalLoadOutcome::Hit(idx) => idx,
            other => panic!("expected Hit, got {other:?}"),
        };
        let mut warm_us = Vec::new();
        let mut last_stats = mneme_recall::WandQueryStats::default();
        for _ in 0..25 {
            let t0 = Instant::now();
            let (hits, stats) = warm_idx.search_bm25f_wand(&q_terms, 10, None);
            warm_us.push(t0.elapsed().as_micros());
            last_stats = stats;
            assert_eq!(hits[0].doc_id, format!("note-{:06}", doc_count / 2));
        }
        warm_us.sort_unstable();
        let warm_p50_ms = (warm_us[warm_us.len() / 2] as f64) / 1000.0;

        eprintln!(
            "[BENCH {doc_count} docs] warm_p50={warm_p50_ms:.3} ms, cold_p50={cold_p50_ms:.3} ms, blocks_skipped={}, docs_scored={}",
            last_stats.blocks_skipped, last_stats.docs_scored
        );
        assert!(
            last_stats.blocks_skipped > 0,
            "Block-Max WAND must skip non-competitive posting blocks at {doc_count} docs"
        );
    }
}

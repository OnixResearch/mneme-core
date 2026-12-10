//! Release-mode scaling profile mirroring `first-journey-stages` (1k / 10k / 100k).
#![allow(
    unknown_lints,
    no_unwrap,
    function_length,
    allocation_in_loop,
    unbounded_collection_growth,
    platform_dependent_cast,
    raw_arithmetic_overflow,
    magic_number,
    explicit_defaults,
    non_trait_imports,
    ambient_clock
)] // ignored benchmark test measures wall-clock latency across vault tiers
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
enum ProbeEvent {
    Clock,
    Fault(mneme_store::FaultPoint),
}

#[derive(Clone, Default)]
struct Probe(Arc<Mutex<Vec<(ProbeEvent, Instant)>>>);

impl Probe {
    fn mark(&self, event: ProbeEvent) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((event, Instant::now()));
    }

    fn take(&self) -> Vec<(ProbeEvent, Instant)> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

struct ProbeClock(Probe);

impl mneme_store::Clock for ProbeClock {
    fn now(&self) -> mneme_core::Timestamp {
        self.0.mark(ProbeEvent::Clock);
        mneme_store::Clock::now(&mneme_store::SystemClock)
    }
}

struct ProbeFaults(Probe);

impl mneme_store::FaultInjector for ProbeFaults {
    fn inject(&self, point: mneme_store::FaultPoint) -> bool {
        self.0.mark(ProbeEvent::Fault(point));
        false
    }
}

fn scope() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::User, "first-journey").expect("scope")
}

fn note_path(index: usize) -> String {
    format!("notes/{:03}/note-{index:06}.md", index / 1_000)
}

fn note_body(index: usize, rev: usize) -> String {
    format!(
        "# Synthetic Note {index:06}\n\n\
         This note belongs to scaling tier validation revision {rev}.\n\n\
         - index: {index}\n\
         - revision: {rev}\n\
         - body: alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu\n\
         - detail: deterministic payload text to mirror first-journey note size.\n"
    )
}

#[derive(Clone, Copy, Default)]
struct SaveBreakdown {
    open_ms: f64,
    doc_ms: f64,
    prepare_ms: f64,
    manifest_ms: f64,
    tx_ms: f64,
    finish_ms: f64,
    total_ms: f64,
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn p95(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    let idx = ((values.len() * 95).div_ceil(100)).saturating_sub(1);
    values[idx.min(values.len() - 1)]
}

fn run_tier(note_count: usize, batch_size: usize, samples: usize) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sc = scope();
    let shared = mneme_store::SharedRecordCache::new();
    let mut ws = mneme_store::Workspace::create(
        root,
        mneme_store::WorkspaceConfig::new(
            Box::new(mneme_store::SystemClock),
            Box::new(mneme_store::NoFaults),
        ),
    )
    .expect("create");
    drop(ws);
    ws = mneme_store::Workspace::open_with_cache(
        root,
        mneme_store::WorkspaceConfig::new(
            Box::new(mneme_store::SystemClock),
            Box::new(mneme_store::NoFaults),
        ),
        shared.clone(),
    )
    .expect("open");

    // 1. Seed notes in batches of `batch_size`.
    let seed_start = Instant::now();
    let mut doc_ids: Vec<(String, mneme_core::RecordId)> = Vec::with_capacity(note_count);
    let mut idx = 0_usize;
    let mut batch_num = 0_usize;
    while idx < note_count {
        let end = (idx + batch_size).min(note_count);
        let mut members = Vec::with_capacity(end - idx);
        for i in idx..end {
            let rel = note_path(i);
            let abs = root.join("working").join(&rel);
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent).expect("mkdir");
            }
            std::fs::write(&abs, note_body(i, 0)).expect("write");
            members.push(mneme_doc::BatchDocument {
                document_id: None,
                path: rel,
                title: None,
            });
        }
        let base = ws.current_revision().expect("head");
        let receipts = mneme_doc::Documents::new(&mut ws)
            .import_working_files(mneme_doc::BatchImportRequest {
                actor: "bench".to_owned(),
                scope: sc.clone(),
                base_revision: base,
                idempotency_key: format!("seed-batch-{batch_num}"),
                documents: members,
                policy: mneme_doc::DocumentPolicy::default(),
                render_config: mneme_doc::RenderConfig::default(),
            })
            .expect("import batch");
        for receipt in receipts {
            doc_ids.push((receipt.path, receipt.document_id));
        }
        idx = end;
        batch_num += 1;
    }
    let import_s = seed_start.elapsed().as_secs_f64();

    // 2. Seed 5 extra history edits on the sampled targets (mirrors first-journey).
    let history_start = Instant::now();
    let stride = (note_count / samples.max(1)).max(1);
    let targets: Vec<usize> = (0..samples).map(|s| (s * stride) % note_count).collect();
    for rev in 1..=5_usize {
        let mut members = Vec::with_capacity(targets.len());
        for &t in &targets {
            let (rel, doc_id) = &doc_ids[t];
            std::fs::write(root.join("working").join(rel), note_body(t, rev)).expect("write hist");
            members.push(mneme_doc::BatchDocument {
                document_id: Some(*doc_id),
                path: rel.clone(),
                title: None,
            });
        }
        let base = ws.current_revision().expect("head");
        mneme_doc::Documents::new(&mut ws)
            .import_working_files(mneme_doc::BatchImportRequest {
                actor: "bench".to_owned(),
                scope: sc.clone(),
                base_revision: base,
                idempotency_key: format!("hist-round-{rev}"),
                documents: members,
                policy: mneme_doc::DocumentPolicy::default(),
                render_config: mneme_doc::RenderConfig::default(),
            })
            .expect("history batch");
    }
    let history_s = history_start.elapsed().as_secs_f64();
    drop(ws);

    let ledger_bytes = std::fs::metadata(root.join(mneme_store::LEDGER_FILE))
        .expect("ledger stat")
        .len();
    let wal_bytes = std::fs::metadata(root.join(format!("{}-wal", mneme_store::LEDGER_FILE)))
        .map(|m| m.len())
        .unwrap_or(0);

    // 3. Measure rotating saves with shared cache (mirrors Journey::run) AND cold unshared (mirrors HookedSave).
    let mut shared_saves = Vec::with_capacity(samples);
    let mut cold_saves = Vec::with_capacity(samples);
    let mut history_ms = Vec::with_capacity(samples);
    let mut history_open_ms = Vec::with_capacity(samples);

    let run_one_save = |use_shared: bool, target_idx: usize, edit_tag: &str| -> SaveBreakdown {
        let (rel, doc_id) = &doc_ids[target_idx];
        let probe = Probe::default();
        let config = mneme_store::WorkspaceConfig::new(
            Box::new(ProbeClock(probe.clone())),
            Box::new(ProbeFaults(probe.clone())),
        );
        let t_total = Instant::now();
        let mut handle = if use_shared {
            mneme_store::Workspace::open_with_cache(root, config, shared.clone()).expect("open")
        } else {
            mneme_store::Workspace::open(root, config).expect("open cold")
        };
        let t_after_open = Instant::now();
        let base = handle.current_revision().expect("head");
        drop(probe.take());
        let body = format!("{}\nEdit {edit_tag}.\n", note_body(target_idx, 99));
        let receipt = mneme_doc::Documents::new(&mut handle)
            .save_source(
                mneme_doc::ImportRequest {
                    actor: "bench".to_owned(),
                    scope: sc.clone(),
                    base_revision: base,
                    idempotency_key: format!("save-{edit_tag}"),
                    document_id: Some(*doc_id),
                    path: rel.clone(),
                    title: None,
                    policy: mneme_doc::DocumentPolicy::default(),
                    render_config: mneme_doc::RenderConfig::default(),
                },
                body.as_bytes(),
            )
            .expect("save");
        assert_eq!(receipt.path, *rel);
        let t_end = Instant::now();
        let events = probe.take();
        let mut bd = SaveBreakdown {
            open_ms: (t_after_open - t_total).as_secs_f64() * 1_000.0,
            total_ms: (t_end - t_total).as_secs_f64() * 1_000.0,
            ..SaveBreakdown::default()
        };
        let mut prev = t_after_open;
        let mut seen_clock = false;
        for (ev, at) in events {
            match ev {
                ProbeEvent::Clock if !seen_clock => {
                    bd.doc_ms = (at - prev).as_secs_f64() * 1_000.0;
                    prev = at;
                    seen_clock = true;
                }
                ProbeEvent::Fault(mneme_store::FaultPoint::AfterBlobStaging) => {
                    bd.prepare_ms = (at - prev).as_secs_f64() * 1_000.0;
                    prev = at;
                }
                ProbeEvent::Fault(mneme_store::FaultPoint::BeforeCommitTransaction) => {
                    bd.manifest_ms = (at - prev).as_secs_f64() * 1_000.0;
                    prev = at;
                }
                ProbeEvent::Fault(mneme_store::FaultPoint::AfterCommit) => {
                    bd.tx_ms = (at - prev).as_secs_f64() * 1_000.0;
                    prev = at;
                }
                _ => {}
            }
        }
        bd.finish_ms = (t_end - prev).as_secs_f64() * 1_000.0;
        bd
    };

    // Warmup 3 saves
    for w in 0..3_usize {
        let _ = run_one_save(true, targets[w % targets.len()], &format!("warm-{w}"));
    }

    for (s, &t) in targets.iter().enumerate() {
        shared_saves.push(run_one_save(true, t, &format!("shared-{s}")));
        cold_saves.push(run_one_save(false, t, &format!("cold-{s}")));

        // Measure history_page (mirrors Vault::history_page in mneme-desktop).
        let doc_id = doc_ids[t].1;
        let h_start = Instant::now();
        let h_ws = mneme_store::Workspace::open_with_cache(
            root,
            mneme_store::WorkspaceConfig::new(
                Box::new(mneme_store::SystemClock),
                Box::new(mneme_store::NoFaults),
            ),
            shared.clone(),
        )
        .expect("open hist");
        let h_after_open = Instant::now();
        let seq = h_ws.current_sequence().expect("seq");
        let rev = h_ws.revision_at_sequence(seq).expect("rev").expect("some");
        let generation = h_ws.eligibility_generation().expect("gen");
        let _digest = h_ws.head_revision_digest().expect("digest");
        let _supps = h_ws.active_suppressions().expect("supps");
        let cur = h_ws.current_record(doc_id).expect("cur").expect("doc");
        let view = mneme_doc::DocumentView::parse(cur).expect("parse");
        let page = h_ws
            .record_revision_commits(doc_id, seq.checked_add(1))
            .expect("doc hist");
        assert!(page.entries.len() >= 5);
        let _src_cur = h_ws.current_record(view.source.source).expect("src cur");
        let _src_page = h_ws
            .record_revision_commits(view.source.source, seq.checked_add(1))
            .expect("src hist");
        h_ws.recheck_generation(generation).expect("recheck");
        assert_eq!(h_ws.current_revision().expect("cur rev"), rev);
        history_open_ms.push((h_after_open - h_start).as_secs_f64() * 1_000.0);
        history_ms.push(h_start.elapsed().as_secs_f64() * 1_000.0);
    }

    let report_saves = |label: &str, data: &[SaveBreakdown]| {
        eprintln!(
            "  {label}: total_p50={:.3}ms total_p95={:.3}ms | open={:.3} doc={:.3} prep={:.3} man={:.3} tx={:.3} fin={:.3}",
            median(data.iter().map(|b| b.total_ms).collect()),
            p95(data.iter().map(|b| b.total_ms).collect()),
            median(data.iter().map(|b| b.open_ms).collect()),
            median(data.iter().map(|b| b.doc_ms).collect()),
            median(data.iter().map(|b| b.prepare_ms).collect()),
            median(data.iter().map(|b| b.manifest_ms).collect()),
            median(data.iter().map(|b| b.tx_ms).collect()),
            median(data.iter().map(|b| b.finish_ms).collect()),
        );
    };

    eprintln!(
        "=== TIER {note_count} notes (batch {batch_size}) === import={import_s:.2}s history={history_s:.2}s ledger={:.2}MiB wal={:.2}MiB",
        ledger_bytes as f64 / (1024.0 * 1024.0),
        wal_bytes as f64 / (1024.0 * 1024.0),
    );
    report_saves("save(shared)", &shared_saves);
    report_saves("save(cold)  ", &cold_saves);
    eprintln!(
        "  history_page: total_p50={:.3}ms total_p95={:.3}ms (open_p50={:.3}ms)",
        median(history_ms.clone()),
        p95(history_ms),
        median(history_open_ms),
    );
}

#[test]
#[ignore = "run in --release to profile 1k vs 10k scaling stages"]
fn profile_1k_vs_10k_stages() {
    run_tier(1_000, 500, 15);
    run_tier(10_000, 500, 15);
}

#[test]
#[ignore = "run in --release to profile 1k vs 10k vs 100k scaling stages"]
fn profile_1k_10k_100k_stages() {
    run_tier(1_000, 500, 15);
    run_tier(10_000, 500, 15);
    run_tier(100_000, 500, 15);
}

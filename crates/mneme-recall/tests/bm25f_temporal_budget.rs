//! End-to-end integration tests for Wave 6 Lane `mneme-core#64/#65/#63`:
//! - `#65`: Field-weighted BM25F (`mneme-lexical-bm25f-v3`) with code-identifier
//!   splitting, script-aware tokenization, `mneme-lexical-bm25-v2` selection,
//!   and strict per-scope / erasure-fenced IDF isolation.
//! - `#64`: Scope-isolated, erasure-fenced bitemporal interval index (`O(log N + k)`)
//!   and deterministic temporal constraint planner (explicit `valid_at` /
//!   `valid_between` / `recorded_between`, relative offsets anchored to
//!   `context.at`, temporal-proximity provenance, and forgetting barriers on
//!   historical queries).
//! - `#63` (Part 4): Budgeted long-query selector lifting the 4 KiB rejection
//!   cap deterministically with disclosed query-budget metadata and a hard DoS
//!   ceiling.
#![allow(unknown_lints, no_unwrap)] // integration test code fails by panic, not a production path
#![allow(clippy::expect_used, clippy::too_many_arguments)]

struct TestClock {
    nanos: std::sync::Arc<std::sync::atomic::AtomicI64>,
}

impl TestClock {
    fn new(initial: mneme_core::Timestamp) -> (Self, std::sync::Arc<std::sync::atomic::AtomicI64>) {
        let nanos = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(initial.nanos()));
        (
            TestClock {
                nanos: std::sync::Arc::clone(&nanos),
            },
            nanos,
        )
    }
}

impl mneme_store::Clock for TestClock {
    fn now(&self) -> mneme_core::Timestamp {
        mneme_core::Timestamp::from_nanos(self.nanos.load(std::sync::atomic::Ordering::SeqCst))
    }
}

fn ts(rfc3339: &str) -> mneme_core::Timestamp {
    mneme_core::Timestamp::parse(rfc3339).expect("valid RFC 3339 timestamp")
}

fn scope(name: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, name).expect("scope")
}

fn rid(tag: u16) -> mneme_core::RecordId {
    let mut bytes = [0_u8; 16];
    bytes[0] = (tag >> 8) as u8;
    bytes[1] = (tag & 0xff) as u8;
    bytes[15] = 0xaa;
    mneme_core::RecordId::from_bytes(bytes)
}

fn rev(tag: u16) -> mneme_core::RevisionId {
    let mut bytes = [0_u8; 16];
    bytes[0] = (tag >> 8) as u8;
    bytes[1] = (tag & 0xff) as u8;
    bytes[15] = 0xbb;
    mneme_core::RevisionId::from_bytes(bytes)
}

struct WorkspaceHarness {
    _temp: tempfile::TempDir,
    clock: std::sync::Arc<std::sync::atomic::AtomicI64>,
    workspace: mneme_store::Workspace,
}

impl WorkspaceHarness {
    fn new(initial: mneme_core::Timestamp) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let (clock_impl, clock) = TestClock::new(initial);
        let config = mneme_store::WorkspaceConfig {
            clock: Box::new(clock_impl),
            faults: Box::new(mneme_store::NoFaults),
        };
        let workspace = mneme_store::Workspace::create(temp.path(), config).expect("workspace");
        WorkspaceHarness {
            _temp: temp,
            clock,
            workspace,
        }
    }

    fn set_clock(&self, at: mneme_core::Timestamp) {
        self.clock
            .store(at.nanos(), std::sync::atomic::Ordering::SeqCst);
    }

    fn commit(
        &mut self,
        scope_id: mneme_core::ScopeId,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        source_blobs: Vec<mneme_store::SourceBlobDraft>,
    ) -> mneme_core::WorkspaceRevisionId {
        let base = self.workspace.current_revision().expect("base");
        self.workspace
            .commit(mneme_store::CommitCommand {
                base,
                actor: "w6-test".to_owned(),
                scope: scope_id,
                idempotency_key: key.to_owned(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
        self.workspace.current_revision().expect("head")
    }

    fn add_source(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        id: mneme_core::RecordId,
        rev_id: mneme_core::RevisionId,
        path_hint: Option<&str>,
        media_type: &str,
        body: &str,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let (record, blob) = mneme_memory::build_source(
            id,
            rev_id,
            scope_id,
            mneme_memory::SourceOptions {
                bytes: body.as_bytes(),
                media_type,
                entity: None,
                path_hint,
            },
        )
        .expect("source draft");
        self.commit(scope_id.clone(), key, vec![record], vec![blob])
    }

    fn add_entity_with_metadata(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        id: mneme_core::RecordId,
        rev_id: mneme_core::RevisionId,
        label: &str,
        aliases: &[&str],
        tags: &[&str],
        key: &str,
    ) {
        let alias_vals: Vec<mneme_core::Value> = aliases
            .iter()
            .map(|a| mneme_core::Value::string((*a).to_owned()))
            .collect();
        let tag_vals: Vec<mneme_core::Value> = tags
            .iter()
            .map(|t| mneme_core::Value::string((*t).to_owned()))
            .collect();
        let props = mneme_core::Value::dictionary([
            (
                mneme_core::Value::symbol("aliases"),
                mneme_core::Value::sequence(alias_vals),
            ),
            (
                mneme_core::Value::symbol("tags"),
                mneme_core::Value::sequence(tag_vals),
            ),
        ]);
        let payload = mneme_core::Payload::new([
            (
                mneme_core::Symbol::from("entity-type"),
                mneme_core::Value::symbol("component"),
            ),
            (
                mneme_core::Symbol::from("label"),
                mneme_core::Value::string(label.to_owned()),
            ),
            (mneme_core::Symbol::from("properties"), props),
        ]);
        self.commit(
            scope_id.clone(),
            key,
            vec![mneme_store::RecordDraft {
                schema_version: 1,
                kind: mneme_core::RecordKind::Entity,
                record_id: id,
                revision_id: rev_id,
                predecessor: None,
                scope: scope_id.clone(),
                payload,
            }],
            Vec::new(),
        );
    }

    fn add_episode(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        id: mneme_core::RecordId,
        rev_id: mneme_core::RevisionId,
        occurred: mneme_core::ValidTime,
        summary: &str,
        key: &str,
    ) {
        let ep = mneme_memory::build_episode(
            id,
            rev_id,
            scope_id,
            mneme_memory::EpisodeOptions {
                actor: "operator",
                episode_type: "observation",
                occurred,
                summary,
                source: None,
                related: &[],
            },
        );
        self.commit(scope_id.clone(), key, vec![ep], Vec::new());
    }

    fn add_accepted_claim(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        subject: mneme_core::RecordId,
        source_id: mneme_core::RecordId,
        source_rev: mneme_core::RevisionId,
        assertion_id: mneme_core::RecordId,
        evidence_id: mneme_core::RecordId,
        decision_id: mneme_core::RecordId,
        predicate: &str,
        value: &str,
        valid_time: mneme_core::ValidTime,
        rev_base: u16,
        key_prefix: &str,
    ) {
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            rev(rev_base),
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
        let prop_rev = rev(rev_base.wrapping_add(1));
        let proposed = mneme_memory::build_proposed_assertion(
            assertion_id,
            prop_rev,
            scope_id,
            mneme_memory::ProposedAssertionOptions {
                subject,
                predicate,
                value: mneme_core::Value::string(value.to_owned()),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "author",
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
            scope_id.clone(),
            &format!("{key_prefix}-propose"),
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
            rev(rev_base.wrapping_add(2)),
            scope_id,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "w6-test",
                policy: "w6-policy/v1",
                input_revision: self.workspace.current_revision().expect("base"),
                outcome: "accepted",
                rationale: "verified",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(rev_base.wrapping_add(3)),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit(
            scope_id.clone(),
            &format!("{key_prefix}-accept"),
            vec![decision, accepted],
            Vec::new(),
        );
    }

    fn prune_source(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        source_id: mneme_core::RecordId,
        key: &str,
    ) {
        let request = mneme_retention::Request {
            actor: "w6-test".to_owned(),
            scope: scope_id.clone(),
            base_revision: self.workspace.current_revision().expect("base"),
            idempotency_key: key.to_owned(),
            operation: mneme_retention::OperationKind::SourcePruning,
            selector: mneme_retention::Selector::Source(source_id),
            effective: None,
            policy: mneme_retention::Policy {
                version: mneme_retention::POLICY_VERSION.to_owned(),
                retain_assertion_after_prune: true,
                block_content_replay: true,
                retain_withdrawn_evidence_metadata: true,
            },
        };
        mneme_retention::Engine::new(&mut self.workspace)
            .execute(request)
            .expect("prune source");
    }

    fn recall(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        at: mneme_core::Timestamp,
        query: &str,
    ) -> mneme_recall::Response {
        let req = self.request(scope_id, at, query);
        mneme_recall::Service::new(&mut self.workspace)
            .recall(req)
            .expect("recall")
    }

    fn recall_with_options(
        &mut self,
        scope_id: &mneme_core::ScopeId,
        at: mneme_core::Timestamp,
        query: &str,
        options: mneme_recall::RecallOptions,
    ) -> mneme_recall::PlannedResponse {
        let req = self.request(scope_id, at, query);
        mneme_recall::Service::new(&mut self.workspace)
            .recall_with_options(req, options)
            .expect("recall_with_options")
    }

    fn request(
        &self,
        scope_id: &mneme_core::ScopeId,
        at: mneme_core::Timestamp,
        query: &str,
    ) -> mneme_recall::Request {
        mneme_recall::Request::lexical(
            "reader",
            scope_id.clone(),
            self.workspace.current_revision().expect("head"),
            at,
            query,
        )
    }
}

#[test]
fn bm25f_code_identifiers_paths_non_latin_scripts_and_field_boosting() {
    let cedar = scope("cedar");
    let now = ts("2025-07-01T12:00:00Z");
    let mut h = WorkspaceHarness::new(now);

    let sym_src = rid(1);
    let path_src = rid(2);
    let body_src = rid(3);
    let cjk_src = rid(4);
    let multi_script_src = rid(5);
    let title_src = rid(6);
    let tag_src = rid(7);
    let alias_entity = rid(8);

    h.add_source(
        &cedar,
        sym_src,
        rev(1),
        Some("crates/sync/src/doctor.rs"),
        "text/x-rust",
        "pub fn parseCapabilityToken(raw: &[u8]) -> bool { sync_doctor::run(raw) }\n",
        "s1",
    );
    h.add_source(
        &cedar,
        path_src,
        rev(2),
        Some("mneme-cli/src/foo.rs"),
        "text/x-rust",
        "pub fn entrypoint() { /* handle cli command */ }\n",
        "s2",
    );
    h.add_source(
        &cedar,
        body_src,
        rev(3),
        Some("notes/plain.txt"),
        "text/plain",
        "General memo mentioning capability token parsing, sync doctor notes, and zephyr tuning in body prose.",
        "s3",
    );
    h.add_source(
        &cedar,
        cjk_src,
        rev(4),
        Some("notes/jp.md"),
        "text/markdown",
        "# 東京研究\n\n日本語検索エンジンの設計メモです。\n",
        "s4",
    );
    h.add_source(
        &cedar,
        multi_script_src,
        rev(5),
        Some("notes/intl.md"),
        "text/markdown",
        "Cyrillic программа, Greek αλγόριθμος, Arabic الذاكرة, and German laufen.\n",
        "s5",
    );
    h.add_source(
        &cedar,
        title_src,
        rev(6),
        Some("notes/zephyr_title.md"),
        "text/markdown",
        "---\ntitle: Zephyr Tuning\n---\n\nStandard operational handbook paragraph.\n",
        "s6",
    );
    h.add_source(
        &cedar,
        tag_src,
        rev(7),
        Some("notes/zephyr_tag.md"),
        "text/markdown",
        "---\ntags: [zephyr, tuning]\n---\n\nStandard operational handbook paragraph.\n",
        "s7",
    );
    h.add_entity_with_metadata(
        &cedar,
        alias_entity,
        rev(8),
        "Zephyr Controller",
        &["zephyr-tuning-alias"],
        &["zephyr"],
        "e8",
    );

    // 1. Code identifier & qualified path searches rank symbol/path sources first.
    let cap_resp = h.recall(&cedar, now, "parseCapabilityToken");
    assert_eq!(cap_resp.candidates[0].source, Some(sym_src));

    let mod_resp = h.recall(&cedar, now, "sync_doctor::run");
    assert_eq!(mod_resp.candidates[0].source, Some(sym_src));

    let path_resp = h.recall(&cedar, now, "mneme-cli/src/foo.rs");
    assert_eq!(path_resp.candidates[0].source, Some(path_src));

    // 2. Non-Latin scripts (CJK, Cyrillic, Greek, Arabic) retrieve verbatim without corruption.
    for (q, expected) in [
        ("日本語検索", cjk_src),
        ("東京", cjk_src),
        ("программа", multi_script_src),
        ("αλγόριθμος", multi_script_src),
        ("الذاكرة", multi_script_src),
    ] {
        let resp = h.recall(&cedar, now, q);
        assert_eq!(
            resp.candidates.first().and_then(|c| c.source),
            Some(expected),
            "query={q}"
        );
    }

    // 3. Field boosting: Title / Tag / EntityLabel outrank Body-only matches.
    let field_resp = h.recall(&cedar, now, "tuning zephyr");
    let pos = |pred: &dyn Fn(&mneme_recall::Candidate) -> bool| -> usize {
        field_resp
            .candidates
            .iter()
            .position(pred)
            .expect("candidate present")
    };
    let title_pos = pos(&|c| c.source == Some(title_src));
    let tag_pos = pos(&|c| c.source == Some(tag_src));
    let body_pos = pos(&|c| c.source == Some(body_src));
    assert!(
        title_pos < body_pos,
        "title ({title_pos}) should outrank body ({body_pos})"
    );
    assert!(
        tag_pos < body_pos,
        "tag ({tag_pos}) should outrank body ({body_pos})"
    );

    // 4. Entity alias field matches via Alias boost.
    let alias_resp = h.recall(&cedar, now, "zephyr-tuning-alias");
    assert_eq!(alias_resp.candidates[0].entity, Some(alias_entity));

    // 5. Selectable legacy `mneme-lexical-bm25-v2` version works alongside `mneme-lexical-bm25f-v3`.
    let v2 = h.recall_with_options(
        &cedar,
        now,
        "tuning zephyr",
        mneme_recall::RecallOptions::default()
            .with_lexical_version(mneme_recall::LexicalVersion::Bm25V2),
    );
    assert_eq!(
        v2.response.modes[0].index_version.as_deref(),
        Some(mneme_recall::LEXICAL_INDEX_VERSION_V2)
    );
    assert!(!v2.response.candidates.is_empty());
}

#[test]
fn bm25f_idf_is_strictly_isolated_per_scope_and_unaffected_by_forgotten_records() {
    let cedar = scope("cedar");
    let birch = scope("birch");
    let now = ts("2025-07-01T12:00:00Z");
    let mut h = WorkspaceHarness::new(now);

    let target_src = rid(10);
    let baseline_filler = rid(11);
    h.add_source(
        &cedar,
        target_src,
        rev(10),
        Some("cedar/target.txt"),
        "text/plain",
        "Quasar telemetry calibration report for mirror alignment.",
        "c-target",
    );
    h.add_source(
        &cedar,
        baseline_filler,
        rev(11),
        Some("cedar/filler.txt"),
        "text/plain",
        "Unrelated laboratory safety checklist for daily operations.",
        "c-filler",
    );

    let measure_score = |harness: &mut WorkspaceHarness| -> f64 {
        // Two-term query where `target_src` matches only `quasar` (not `zenith`),
        // so the normalized BM25F score depends directly on `idf("quasar") / idf("zenith")`.
        let resp = harness.recall(&cedar, now, "quasar zenith");
        resp.candidates
            .iter()
            .find(|c| c.source == Some(target_src))
            .expect("target candidate")
            .score_components["lexical"]
    };

    let initial_score = measure_score(&mut h);

    // Add 15 documents containing the exact same terms in another scope (`birch`).
    for idx in 0_u16..15_u16 {
        h.add_source(
            &birch,
            rid(100 + idx),
            rev(100 + idx),
            Some("birch/noise.txt"),
            "text/plain",
            "Quasar telemetry calibration noise document in isolated foreign scope.",
            &format!("birch-noise-{idx}"),
        );
    }
    let after_foreign_score = measure_score(&mut h);
    assert_eq!(
        initial_score.to_bits(),
        after_foreign_score.to_bits(),
        "foreign-scope documents must have EXACTLY zero effect on IDF/score"
    );

    // Add a second document with `quasar` in the SAME scope (`cedar`), verify IDF changes,
    // then forget/prune it and verify the forgotten record has zero effect on IDF!
    let transient_src = rid(12);
    h.add_source(
        &cedar,
        transient_src,
        rev(12),
        Some("cedar/transient.txt"),
        "text/plain",
        "Second quasar note that will be pruned.",
        "c-transient",
    );
    let with_transient_score = measure_score(&mut h);
    assert_ne!(
        initial_score.to_bits(),
        with_transient_score.to_bits(),
        "in-scope retained document should affect IDF"
    );

    h.prune_source(&cedar, transient_src, "prune-transient");
    let after_forget_score = measure_score(&mut h);
    assert_eq!(
        initial_score.to_bits(),
        after_forget_score.to_bits(),
        "forgotten/pruned document must have EXACTLY zero effect on IDF/score"
    );
}

#[test]
fn bitemporal_index_planner_proximity_and_forgetting_barriers_on_historical_queries() {
    let cedar = scope("cedar");
    let birch = scope("birch");
    let anchor = ts("2025-07-01T12:00:00Z"); // 167 days ago = 2025-01-15
    let day_167_ago = ts("2025-01-15T10:00:00Z");
    let day_2_ago = ts("2025-06-29T10:00:00Z");
    let mut h = WorkspaceHarness::new(day_167_ago);

    // Commit historical episode & source at 167 days ago.
    let ep_old = rid(201);
    let src_old = rid(202);
    let birch_ep = rid(203);
    h.add_episode(
        &cedar,
        ep_old,
        rev(201),
        mneme_core::ValidTime::instant(day_167_ago),
        "Cluster failover drill completed cleanly on primary shard.",
        "ep-old",
    );
    let pre_forget_rev = h.add_source(
        &cedar,
        src_old,
        rev(202),
        Some("ops/jan_failover.md"),
        "text/markdown",
        "Primary shard cluster failover runbook from January.",
        "src-old",
    );
    h.add_episode(
        &birch,
        birch_ep,
        rev(203),
        mneme_core::ValidTime::instant(day_167_ago),
        "Secret birch cluster failover drill on same date.",
        "birch-ep",
    );

    // Commit a claim valid only in March 2025, plus an identically-worded recent episode.
    let ent = rid(204);
    h.add_entity_with_metadata(&cedar, ent, rev(204), "PrimaryShard", &[], &[], "ent-204");
    h.set_clock(day_2_ago);
    let ep_recent = rid(205);
    h.add_episode(
        &cedar,
        ep_recent,
        rev(205),
        mneme_core::ValidTime::instant(day_2_ago),
        "Cluster failover drill completed cleanly on primary shard.",
        "ep-recent",
    );
    let march_claim = rid(206);
    h.add_accepted_claim(
        &cedar,
        ent,
        src_old,
        rev(202),
        march_claim,
        rid(207),
        rid(208),
        "failover-window",
        "Cluster failover drill scheduled in March",
        mneme_core::ValidTime::between(ts("2025-03-01T00:00:00Z"), ts("2025-03-31T23:59:59Z"))
            .expect("valid range"),
        501,
        "march",
    );

    // 1. Relative offset "167 days ago" anchored to `anchor` boosts ep_old above ep_recent
    // and exposes inspectable `temporal-proximity` & `rrf-temporal` provenance!
    let mut rel_req = h.request(&cedar, anchor, "cluster failover drill 167 days ago");
    rel_req.temporal = mneme_recall::TemporalMode::Historical;
    let rel_planned = mneme_recall::Service::new(&mut h.workspace)
        .recall_with_options(rel_req, mneme_recall::RecallOptions::default())
        .expect("relative recall");
    assert_eq!(
        rel_planned.response.status,
        mneme_recall::Execution::Complete
    );
    assert_eq!(rel_planned.response.candidates[0].episode, Some(ep_old));
    assert_eq!(
        rel_planned.response.candidates[0]
            .score_components
            .get("temporal-proximity")
            .copied(),
        Some(1.0)
    );
    let recent_cand = rel_planned
        .response
        .candidates
        .iter()
        .find(|c| c.episode == Some(ep_recent))
        .expect("recent episode present");
    let recent_prox = recent_cand.score_components["temporal-proximity"];
    assert!(
        recent_prox < 0.1,
        "expected low proximity for 165d gap, got {recent_prox}"
    );
    assert!(
        rel_planned
            .response
            .context
            .index_versions
            .contains_key("temporal-planner")
    );
    // Foreign scope episode on the exact same date must NEVER leak!
    assert!(
        rel_planned
            .response
            .candidates
            .iter()
            .all(|c| c.episode != Some(birch_ep))
    );

    // 2. Explicit `valid_between` pushdown via RecallOptions filters BEFORE scoring.
    let mut vb_req = h.request(&cedar, anchor, "cluster failover");
    vb_req.temporal = mneme_recall::TemporalMode::Historical;
    let vb_planned = mneme_recall::Service::new(&mut h.workspace)
        .recall_with_options(
            vb_req,
            mneme_recall::RecallOptions::default().with_temporal_constraint(
                mneme_recall::TemporalConstraint::ValidBetween {
                    start: ts("2025-03-10T00:00:00Z"),
                    end: ts("2025-03-20T00:00:00Z"),
                },
            ),
        )
        .expect("valid_between recall");
    assert_eq!(vb_planned.diagnostics.temporal_filtered_docs, Some(1));
    assert!(vb_planned.diagnostics.temporal_nodes_visited.is_some());
    assert_eq!(vb_planned.response.candidates.len(), 1);
    assert_eq!(
        vb_planned.response.candidates[0].assertion,
        Some(march_claim)
    );

    // 3. Explicit inline `recorded_between:` directive pushes down to January records only.
    let mut rb_req = h.request(
        &cedar,
        anchor,
        "recorded_between:2025-01-14..2025-01-16 cluster failover",
    );
    rb_req.temporal = mneme_recall::TemporalMode::Historical;
    let rb_planned = mneme_recall::Service::new(&mut h.workspace)
        .recall_with_options(rb_req, mneme_recall::RecallOptions::default())
        .expect("recorded_between recall");
    assert!(
        rb_planned
            .response
            .candidates
            .iter()
            .any(|c| c.source == Some(src_old))
    );
    assert!(
        rb_planned
            .response
            .candidates
            .iter()
            .any(|c| c.episode == Some(ep_old))
    );
    assert!(
        rb_planned
            .response
            .candidates
            .iter()
            .all(|c| c.episode != Some(ep_recent) && c.assertion != Some(march_claim))
    );

    // 4. Forgetting barrier strictly enforced on historical & pinned point-in-time queries!
    h.prune_source(&cedar, src_old, "prune-jan-runbook");
    let mut hist_after_prune = mneme_recall::Request::lexical(
        "reader",
        cedar.clone(),
        pre_forget_rev,
        anchor,
        "recorded_between:2025-01-14..2025-01-16 cluster failover runbook",
    );
    hist_after_prune.allow_stale = true;
    hist_after_prune.temporal = mneme_recall::TemporalMode::Historical;
    let after_prune = mneme_recall::Service::new(&mut h.workspace)
        .recall(hist_after_prune)
        .expect("historical recall after prune");
    assert!(
        after_prune
            .candidates
            .iter()
            .all(|c| c.source != Some(src_old)),
        "forgotten source must NEVER be returned even on pinned historical point-in-time queries"
    );
}

#[test]
fn long_16kib_obliq_prompt_succeeds_deterministically_with_disclosed_query_budget() {
    let cedar = scope("cedar");
    let now = ts("2025-07-01T12:00:00Z");
    let mut h = WorkspaceHarness::new(now);

    let target_src = rid(301);
    let decoy_src = rid(302);
    h.add_source(
        &cedar,
        target_src,
        rev(301),
        Some("mneme-cli/src/doctor.rs"),
        "text/x-rust",
        "pub fn parseCapabilityToken() { sync_doctor::run(); /* obsidian-merkle-fence */ }\n",
        "long-target",
    );
    h.add_source(
        &cedar,
        decoy_src,
        rev(302),
        Some("notes/general.txt"),
        "text/plain",
        "Generic assistant response formatting rules and standard instructions.\n",
        "long-decoy",
    );

    // Build a > 16 KiB OBLIQ-style prompt with repetitive system framing and high-signal question at the tail.
    let mut long_query = String::from("Benchmark evaluation context header.\n");
    for idx in 0..240 {
        long_query.push_str(&format!(
            "Standard boilerplate guidance line {idx}: please follow the standard formatting rules for the assistant response.\n"
        ));
    }
    long_query.push_str(
        "Question: Locate parseCapabilityToken and sync_doctor::run for obsidian-merkle-fence.\n",
    );
    assert!(
        long_query.len() > 16_384,
        "expected > 16 KiB prompt, got {} bytes",
        long_query.len()
    );

    let first = h.recall_with_options(
        &cedar,
        now,
        &long_query,
        mneme_recall::RecallOptions::default(),
    );
    let second = h.recall_with_options(
        &cedar,
        now,
        &long_query,
        mneme_recall::RecallOptions::default(),
    );

    assert_eq!(first.response.status, mneme_recall::Execution::Complete);
    assert_eq!(first.response.candidates[0].source, Some(target_src));
    assert!(first.diagnostics.query_budget.truncated);
    assert_eq!(
        first.diagnostics.query_budget.strategy,
        mneme_recall::QUERY_BUDGET_STRATEGY
    );
    assert!(
        first.diagnostics.query_budget.selected_bytes <= mneme_recall::DEFAULT_QUERY_BUDGET_BYTES
    );
    assert_eq!(
        first.diagnostics.query_budget.original_bytes,
        long_query.len() as u64
    );

    // Transparently disclosed in response metadata & diagnostics.
    let reason = first.response.reason.as_deref().expect("disclosed reason");
    assert!(
        reason.contains("query exceeded 4096-byte budget"),
        "reason={reason}"
    );
    let qb_diag = first
        .response
        .context
        .index_versions
        .get("query-budget")
        .expect("query-budget diagnostic in context.index_versions");
    assert!(qb_diag.contains("signal-window-v1"), "qb_diag={qb_diag}");
    assert!(
        first.response.modes[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("signal-window-v1"))
    );

    // Strictly deterministic across calls.
    assert_eq!(
        first.diagnostics.query_budget,
        second.diagnostics.query_budget
    );
    assert_eq!(
        first
            .response
            .candidates
            .iter()
            .map(|c| (&c.id, c.score.to_bits()))
            .collect::<Vec<_>>(),
        second
            .response
            .candidates
            .iter()
            .map(|c| (&c.id, c.score.to_bits()))
            .collect::<Vec<_>>(),
    );

    // Hard outer DoS ceiling (> 256 KiB) is still rejected fail-closed.
    let dos_query = "a".repeat((mneme_recall::HARD_MAX_QUERY_BYTES + 1) as usize);
    let dos_req = h.request(&cedar, now, &dos_query);
    let dos_result = mneme_recall::Service::new(&mut h.workspace).recall(dos_req);
    assert!(matches!(
        dos_result,
        Err(mneme_recall::QueryError::InvalidRequest(_))
    ));
}

fn logging_semantic_profile(log: &std::path::Path) -> mneme_recall::semantic::SemanticRequest {
    let mut settings = mneme_recall::semantic::EmbeddingSettings::nomic_embed_text_v1_5();
    settings.dimensions = 2;
    settings.max_batch_items = 1;
    settings.max_query_bytes = 4096;
    settings.max_raw_float_values = settings.max_chunks * settings.dimensions;
    let script = "request=''; while IFS= read -r line || [ -n \"$line\" ]; do request=\"$request$line\"; done; \
                  printf '%s\\n' \"$request\" >> \"$1\"; \
                  printf '{\"model\":\"fixture-nomic-embed\",\"data\":[{\"index\":0,\"embedding\":[0.6,0.8]}]}'";
    mneme_recall::semantic::SemanticRequest::from_model(
        mneme_recall::semantic::SemanticModelIdentity {
            adapter_id: "fixture-runtime".to_owned(),
            adapter_version: "fixture-runtime-v1".to_owned(),
            model_id: "fixture-nomic-embed".to_owned(),
            model_revision: "fixture-revision".to_owned(),
            artifact_digest: format!("sha256:{}", "a".repeat(64)),
            tokenizer_id: "fixture-tokenizer".to_owned(),
            tokenizer_digest: format!("sha256:{}", "b".repeat(64)),
        },
        mneme_recall::inference::WorkerCommand {
            executable: std::path::PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                script.into(),
                "worker".into(),
                log.as_os_str().to_owned(),
            ],
        },
        mneme_recall::inference::InvocationLimits {
            max_input_bytes: 65_536,
            max_output_bytes: 4_096,
            max_wall_time: std::time::Duration::from_secs(10),
        },
        settings,
    )
}

#[test]
fn semantic_and_graph_ppr_enforce_temporal_pushdown_and_budgeted_queries() {
    let cedar = scope("cedar");
    let now = ts("2025-07-01T12:00:00Z");
    let mut h = WorkspaceHarness::new(now);

    let ent = rid(400);
    let src = rid(401);
    let march_claim = rid(402);
    let june_claim = rid(403);
    h.add_entity_with_metadata(&cedar, ent, rev(400), "BeaconShard", &[], &[], "ent-400");
    h.add_source(
        &cedar,
        src,
        rev(401),
        Some("ops/beacon.md"),
        "text/markdown",
        "BeaconShard failover schedule documentation.",
        "src-401",
    );
    // Both claims attach to the exact same entity `ent` and source `src` in the graph,
    // differing only in valid_time (March vs June).
    h.add_accepted_claim(
        &cedar,
        ent,
        src,
        rev(401),
        march_claim,
        rid(404),
        rid(405),
        "failover-state",
        "BeaconShard march failover window active",
        mneme_core::ValidTime::between(ts("2025-03-01T00:00:00Z"), ts("2025-03-31T23:59:59Z"))
            .expect("march"),
        601,
        "ppr-march",
    );
    h.add_accepted_claim(
        &cedar,
        ent,
        src,
        rev(401),
        june_claim,
        rid(406),
        rid(407),
        "failover-state",
        "BeaconShard june failover window active",
        mneme_core::ValidTime::between(ts("2025-06-01T00:00:00Z"), ts("2025-06-30T23:59:59Z"))
            .expect("june"),
        611,
        "ppr-june",
    );

    let march_constraint = mneme_recall::TemporalConstraint::ValidBetween {
        start: ts("2025-03-10T00:00:00Z"),
        end: ts("2025-03-20T00:00:00Z"),
    };

    // 1. Standalone Mode::GraphPpr with explicit RecallOptions::temporal_constraint
    // must NOT leak the graph-adjacent June claim or source.
    let mut ppr_req = h.request(&cedar, now, "BeaconShard failover");
    ppr_req.temporal = mneme_recall::TemporalMode::Historical;
    ppr_req.modes = std::collections::BTreeSet::from([mneme_recall::Mode::GraphPpr]);
    ppr_req.graph_ppr = Some(mneme_recall::ppr::Config::new());
    let ppr_out = mneme_recall::Service::new(&mut h.workspace)
        .recall_with_options(
            ppr_req,
            mneme_recall::RecallOptions::default().with_temporal_constraint(march_constraint),
        )
        .expect("graph-ppr temporal recall");
    assert_eq!(ppr_out.response.status, mneme_recall::Execution::Complete);
    assert_eq!(ppr_out.response.candidates.len(), 1);
    assert_eq!(ppr_out.response.candidates[0].assertion, Some(march_claim));

    // 2. Hybrid Mode::Lexical | Mode::Semantic | Mode::GraphPpr with inline directive
    // inside a >4 KiB budgeted query:
    // - semantic embedder receives cleaned, budgeted query (no raw `valid_between:` and <= 4096 bytes)
    // - ONLY the March claim survives fusion across all three modes!
    let log = h._temp.path().join("semantic_temporal.log");
    let mut long_query =
        String::from("valid_between:2025-03-10..2025-03-20 BeaconShard failover window\n");
    for idx in 0..120 {
        long_query.push_str(&format!(
            "Repeated long-prompt boilerplate paragraph {idx} describing standard formatting guidance.\n"
        ));
    }
    assert!(long_query.len() > 8_192);

    let mut hybrid_req = h.request(&cedar, now, &long_query);
    hybrid_req.temporal = mneme_recall::TemporalMode::Historical;
    hybrid_req.modes = std::collections::BTreeSet::from([
        mneme_recall::Mode::Lexical,
        mneme_recall::Mode::Semantic,
        mneme_recall::Mode::GraphPpr,
    ]);
    hybrid_req.semantic = Some(logging_semantic_profile(&log));
    hybrid_req.graph_ppr = Some(mneme_recall::ppr::Config::new());
    hybrid_req.allow_fallback = false;
    let hybrid_out = mneme_recall::Service::new(&mut h.workspace)
        .recall_with_options(hybrid_req, mneme_recall::RecallOptions::default())
        .expect("hybrid semantic+ppr+lexical temporal recall");

    assert_eq!(
        hybrid_out.response.status,
        mneme_recall::Execution::Complete
    );
    assert!(hybrid_out.diagnostics.query_budget.truncated);
    assert_eq!(hybrid_out.response.candidates.len(), 1);
    assert_eq!(
        hybrid_out.response.candidates[0].assertion,
        Some(march_claim)
    );
    assert!(
        hybrid_out.response.candidates[0]
            .origins
            .contains(&mneme_recall::Mode::Semantic)
    );
    assert!(
        hybrid_out.response.candidates[0]
            .origins
            .contains(&mneme_recall::Mode::GraphPpr)
    );

    let embed_log = std::fs::read_to_string(&log).expect("semantic log");
    let query_line = embed_log.lines().last().expect("query embed request");
    assert!(
        !query_line.contains("valid_between:"),
        "inline temporal directive must be stripped before semantic embedding: {query_line}"
    );
    assert!(
        query_line.contains("BeaconShard"),
        "high-signal query term must survive budgeting into semantic embedding"
    );
    assert!(
        query_line.len() <= 5_000,
        "embedded query payload must reflect budgeted query, got {} bytes",
        query_line.len()
    );
}

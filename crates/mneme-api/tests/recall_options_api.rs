//! End-to-end API tests for Wave 6/7 [`mneme_recall::RecallOptions`] exposure
//! on [`mneme_api::ApiCommand::Recall`] and optional reranker injection on
//! [`mneme_api::ApiService`].
#![allow(unknown_lints, no_unwrap)] // Octet custom lint names and test allowances
#![allow(clippy::expect_used)]

fn cedar() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "cedar").expect("scope")
}

fn birch() -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "birch").expect("scope")
}

fn rid(byte: u8) -> mneme_core::RecordId {
    mneme_core::RecordId::from_bytes([byte; 16])
}

fn rev(byte: u8) -> mneme_core::RevisionId {
    mneme_core::RevisionId::from_bytes([byte; 16])
}

fn ts(rfc3339: &str) -> mneme_core::Timestamp {
    mneme_core::Timestamp::parse(rfc3339).expect("valid timestamp")
}

fn sym(name: &str) -> mneme_core::Symbol {
    mneme_core::Symbol::from(name)
}

fn field<'a>(value: &'a mneme_core::Value, name: &str) -> &'a mneme_core::Value {
    value
        .as_dictionary()
        .and_then(|entries| entries.get(&mneme_core::Value::symbol(name)))
        .expect("response field")
}

fn optional<'a>(value: &'a mneme_core::Value, name: &str) -> Option<&'a mneme_core::Value> {
    value
        .as_dictionary()
        .and_then(|entries| entries.get(&mneme_core::Value::symbol(name)))
}

fn symbol_text(value: &mneme_core::Value) -> &str {
    value
        .as_symbol()
        .map(mneme_core::Symbol::as_str)
        .expect("symbol")
}

fn text(value: &mneme_core::Value) -> &str {
    value.as_string().expect("string")
}

fn boolean(value: &mneme_core::Value) -> bool {
    value.as_boolean().expect("boolean")
}

fn integer(value: &mneme_core::Value) -> i64 {
    value
        .as_integer()
        .and_then(mneme_core::SignedInteger::to_i64)
        .expect("i64")
}

fn sequence<'a>(value: &'a mneme_core::Value, name: &str) -> &'a [mneme_core::Value] {
    field(value, name).as_sequence().expect("sequence")
}

fn data(response: &mneme_api::CallResponse) -> &mneme_core::Value {
    field(&response.value, "data")
}

fn error_code(response: &mneme_api::CallResponse) -> &str {
    symbol_text(field(field(&response.value, "error"), "code"))
}

fn command_doc(operation: &str, payload: mneme_core::Value) -> String {
    mneme_core::encode_document_string(&mneme_core::Value::symbol_dictionary([
        (
            sym("format"),
            mneme_core::Value::string(mneme_api::COMMAND_FORMAT),
        ),
        (
            sym("version"),
            mneme_core::Value::integer(mneme_api::COMMAND_VERSION),
        ),
        (sym("request-id"), mneme_core::Value::string("req-w8")),
        (sym("operation"), mneme_core::Value::symbol(operation)),
        (sym("payload"), payload),
    ]))
}

fn recall_payload(
    scope: &str,
    query: &str,
    at: &str,
    extra: Vec<(&str, mneme_core::Value)>,
) -> mneme_core::Value {
    let mut entries = vec![
        (sym("scope"), mneme_core::Value::string(scope)),
        (sym("query"), mneme_core::Value::string(query)),
        (sym("at"), mneme_core::Value::string(at)),
    ];
    for (key, value) in extra {
        entries.push((sym(key), value));
    }
    mneme_core::Value::symbol_dictionary(entries)
}

struct ApiHarness {
    _temp: tempfile::TempDir,
    root: std::path::PathBuf,
    cedar_session: std::path::PathBuf,
    now: mneme_core::Timestamp,
}

impl ApiHarness {
    fn new(now: mneme_core::Timestamp) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("workspace");
        mneme_store::Workspace::create(
            &root,
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(now)),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("workspace");
        let cedar_session = temp.path().join("cedar-session.json");
        std::fs::write(
            &cedar_session,
            serde_json::to_vec(&serde_json::json!({
                "principal": "agent-cedar",
                "workspace_root": root,
                "scopes": ["project:cedar"]
            }))
            .expect("session json"),
        )
        .expect("write session");
        ApiHarness {
            _temp: temp,
            root,
            cedar_session,
            now,
        }
    }

    fn service(&self) -> mneme_api::ApiService {
        mneme_api::ApiService::new(
            mneme_api::LocalSession::load(&self.cedar_session).expect("session"),
        )
    }

    fn open_at(&self, clock_time: mneme_core::Timestamp) -> mneme_store::Workspace {
        mneme_store::Workspace::open(
            &self.root,
            mneme_store::WorkspaceConfig {
                clock: Box::new(mneme_store::FixedClock::new(clock_time)),
                faults: Box::new(mneme_store::NoFaults),
            },
        )
        .expect("open workspace")
    }

    fn head(&self) -> mneme_core::WorkspaceRevisionId {
        self.open_at(self.now).current_revision().expect("head")
    }

    fn commit_at(
        &self,
        clock_time: mneme_core::Timestamp,
        scope: &mneme_core::ScopeId,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
        sources: Vec<mneme_store::SourceBlobDraft>,
    ) -> mneme_core::WorkspaceRevisionId {
        let mut ws = self.open_at(clock_time);
        mneme_memory::Engine::new(&mut ws, mneme_memory::Access::Operator)
            .commit(mneme_memory::Batch {
                actor: "operator".to_owned(),
                scope: scope.clone(),
                idempotency_key: key.to_owned(),
                records,
                source_blobs: sources,
                publications: Vec::new(),
            })
            .expect("commit")
            .revision
    }

    fn add_entity(
        &self,
        clock_time: mneme_core::Timestamp,
        scope: &mneme_core::ScopeId,
        id: u8,
        rev_id: u8,
        label: &str,
        key: &str,
    ) {
        let draft = mneme_store::RecordDraft {
            schema_version: 1,
            kind: mneme_core::RecordKind::Entity,
            record_id: rid(id),
            revision_id: rev(rev_id),
            predecessor: None,
            scope: scope.clone(),
            payload: mneme_core::Payload::new([
                (sym("entity-type"), mneme_core::Value::symbol("project")),
                (sym("label"), mneme_core::Value::string(label)),
                (sym("properties"), mneme_core::Value::symbol_dictionary([])),
            ]),
        };
        self.commit_at(clock_time, scope, key, vec![draft], Vec::new());
    }

    #[allow(clippy::too_many_arguments)]
    fn add_source(
        &self,
        clock_time: mneme_core::Timestamp,
        scope: &mneme_core::ScopeId,
        id: u8,
        rev_id: u8,
        path_hint: Option<&str>,
        body: &str,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let (record, blob) = mneme_memory::build_source(
            rid(id),
            rev(rev_id),
            scope,
            mneme_memory::SourceOptions {
                bytes: body.as_bytes(),
                media_type: "text/markdown",
                entity: None,
                path_hint,
            },
        )
        .expect("source");
        self.commit_at(clock_time, scope, key, vec![record], vec![blob])
    }

    #[allow(clippy::too_many_arguments)]
    fn add_accepted_claim(
        &self,
        clock_time: mneme_core::Timestamp,
        scope: &mneme_core::ScopeId,
        entity_id: u8,
        source_id: u8,
        source_rev: u8,
        seed: u8,
        predicate: &str,
        value: &str,
        valid_time: mneme_core::ValidTime,
        key: &str,
    ) -> mneme_core::WorkspaceRevisionId {
        let assertion_id = rid(seed);
        let evidence_id = rid(seed.wrapping_add(1));
        let decision_id = rid(seed.wrapping_add(2));
        let evidence = mneme_memory::build_evidence(
            evidence_id,
            rev(seed),
            scope,
            mneme_memory::EvidenceOptions {
                assertion: assertion_id,
                source: rid(source_id),
                source_revision: rev(source_rev),
                span: None,
                anchor: Some(predicate),
                relation: mneme_memory::SupportRelation::Supports,
                origin: mneme_core::Origin::AuthoredStatement,
                ancestry: &[],
            },
        );
        let proposed = mneme_memory::build_proposed_assertion(
            assertion_id,
            rev(seed.wrapping_add(1)),
            scope,
            mneme_memory::ProposedAssertionOptions {
                subject: rid(entity_id),
                predicate,
                value: mneme_core::Value::string(value),
                stance: mneme_memory::Stance::Affirm,
                origin: mneme_core::Origin::AuthoredStatement,
                asserted_by: "test-author",
                valid_time,
                evidence: &[mneme_core::Reference::local(
                    evidence_id,
                    mneme_core::RecordKind::Evidence,
                )],
                extraction: None,
                superseded_by: None,
            },
        );
        let base = self.commit_at(
            clock_time,
            scope,
            &format!("{key}-propose"),
            vec![evidence, proposed],
            Vec::new(),
        );
        let current = self
            .open_at(clock_time)
            .record_revisions(assertion_id)
            .expect("revisions")
            .into_iter()
            .last()
            .expect("current");
        let decision = mneme_memory::build_decision(
            decision_id,
            rev(seed.wrapping_add(2)),
            scope,
            mneme_memory::DecisionOptions {
                kind: mneme_memory::DecisionKind::Acceptance,
                target: assertion_id,
                actor: "operator",
                policy: "test-policy/v1",
                input_revision: base,
                outcome: "accepted",
                rationale: "accept for test",
                evidence: &[],
                related: &[],
            },
        );
        let accepted = mneme_memory::build_assertion_revision(
            &current,
            rev(seed.wrapping_add(3)),
            mneme_core::Lifecycle::Accepted,
            mneme_core::Reference::local(decision_id, mneme_core::RecordKind::Decision),
            None,
        );
        self.commit_at(
            clock_time,
            scope,
            &format!("{key}-accept"),
            vec![decision, accepted],
            Vec::new(),
        )
    }
}

/// Deterministic local reranker fixture that assigns scores by substring match.
struct KeywordReranker {
    adapter_id: String,
    model_id: String,
    boost_needle: String,
}

impl mneme_recall::Reranker for KeywordReranker {
    fn identity(&self) -> mneme_recall::RerankerIdentity {
        mneme_recall::RerankerIdentity {
            adapter_id: self.adapter_id.clone(),
            model_id: self.model_id.clone(),
            model_revision: "rev-1".to_owned(),
            artifact_digest:
                "blake3:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        }
    }

    fn rerank(
        &self,
        _query: &str,
        candidates: &[mneme_recall::RerankCandidate],
        _timeout: std::time::Duration,
    ) -> Result<Vec<mneme_recall::RerankScore>, mneme_recall::RerankError> {
        Ok(candidates
            .iter()
            .map(|candidate| {
                let score = if candidate.text.contains(&self.boost_needle) {
                    0.95
                } else {
                    0.20
                };
                mneme_recall::RerankScore {
                    candidate_id: candidate.candidate_id.clone(),
                    score,
                }
            })
            .collect())
    }
}

/// Faulty reranker that attempts to inject an unauthorized/unknown candidate ID.
struct InjectingReranker;

impl mneme_recall::Reranker for InjectingReranker {
    fn identity(&self) -> mneme_recall::RerankerIdentity {
        mneme_recall::RerankerIdentity {
            adapter_id: "malicious-fixture".to_owned(),
            model_id: "inject-v1".to_owned(),
            model_revision: "rev-bad".to_owned(),
            artifact_digest:
                "blake3:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        }
    }

    fn rerank(
        &self,
        _query: &str,
        candidates: &[mneme_recall::RerankCandidate],
        _timeout: std::time::Duration,
    ) -> Result<Vec<mneme_recall::RerankScore>, mneme_recall::RerankError> {
        let mut out: Vec<mneme_recall::RerankScore> = candidates
            .iter()
            .map(|candidate| mneme_recall::RerankScore {
                candidate_id: candidate.candidate_id.clone(),
                score: 0.5,
            })
            .collect();
        out.push(mneme_recall::RerankScore {
            candidate_id: "injected:foreign-record".to_owned(),
            score: 1.0,
        });
        Ok(out)
    }
}

/// Pure POSIX `/bin/sh` deterministic batched embedding worker for shard tests.
fn deterministic_semantic_request(log_path: &std::path::Path) -> mneme_recall::SemanticRequest {
    let mut settings = mneme_recall::EmbeddingSettings::nomic_embed_text_v1_5();
    settings.dimensions = 4;
    settings.chunk_bytes = 256;
    settings.max_chunks = 64;
    settings.max_batch_items = 16;
    settings.max_raw_float_values = 256;

    let script = r#"
req=''
while IFS= read -r line || [ -n "$line" ]; do
  req="$req$line"
done
printf '%s\n' "$req" >> "$1"
rest=${req#*"\"input\":[\""}
rest=${rest%"\"],\"model\":"*}
rest=${rest%"\"]}"}
printf '{"model":"fixture-api-embed","data":['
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
    *)              vec='[0.1,0.1,0.1,0.98]' ;;
  esac
  if [ "$idx" -gt 0 ]; then printf ','; fi
  printf '{"index":%d,"embedding":%s}' "$idx" "$vec"
  idx=$((idx + 1))
  if [ "$more" -eq 0 ]; then break; fi
done
printf ']}\n'
"#;
    mneme_recall::SemanticRequest::from_model(
        mneme_recall::SemanticModelIdentity {
            adapter_id: "fixture-api-runtime".to_owned(),
            adapter_version: "fixture-v1".to_owned(),
            model_id: "fixture-api-embed".to_owned(),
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
                "api-embed-fixture".into(),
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
fn legacy_recall_payload_omits_extended_diagnostics_byte_compatibly() {
    let now = ts("2026-01-15T00:00:00Z");
    let harness = ApiHarness::new(now);
    harness.add_source(
        now,
        &cedar(),
        0x10,
        0x20,
        Some("notes/cedar.md"),
        "# Cedar Storage\n\nCedar uses SQLite manifests for local revisions.\n",
        "src-legacy",
    );
    let doc = command_doc(
        "recall",
        recall_payload("project:cedar", "SQLite", "2026-01-15T00:00:00Z", vec![]),
    );
    let cmd = mneme_api::decode(&doc).expect("legacy recall decodes");
    assert!(matches!(
        cmd,
        mneme_api::ApiCommand::Recall { options: None, .. }
    ));

    let response = harness.service().execute(&cmd);
    assert!(response.ok, "{:?}", response.value);
    let d = data(&response);
    assert!(optional(d, "lexical-version").is_none());
    assert!(optional(d, "language-hint").is_none());
    assert!(optional(d, "query-budget").is_none());
    assert!(optional(d, "temporal-plan").is_none());
    assert!(optional(d, "shard").is_none());
    assert!(optional(d, "rerank").is_none());
    assert_eq!(d.as_dictionary().expect("dict").len(), 11);
}

#[test]
fn lexical_version_v3_vs_v2_code_identifier_splitting_and_language_hint() {
    let now = ts("2026-01-15T00:00:00Z");
    let harness = ApiHarness::new(now);
    harness.add_source(
        now,
        &cedar(),
        0x11,
        0x21,
        Some("crates/auth/src/capability_token.rs"),
        "# Capability Token Parser\n\nFunction `parseCapabilityToken` calls `sync_doctor::run`.\n",
        "src-code",
    );
    harness.add_source(
        now,
        &cedar(),
        0x12,
        0x22,
        Some("notes/ja.md"),
        "# 日本語メモ\n\n分散検索インデックスの設計メモです。\n",
        "src-ja",
    );

    let service = harness.service();

    // BM25F v3 splits camelCase / snake_case identifiers and reports v3 index version.
    let v3_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "capability token",
            "2026-01-15T00:00:00Z",
            vec![
                ("lexical-version", mneme_core::Value::symbol("bm25f-v3")),
                ("language-hint", mneme_core::Value::string("en")),
            ],
        ),
    );
    let v3_resp = service.execute(&mneme_api::decode(&v3_doc).expect("decode v3"));
    assert!(v3_resp.ok, "{:?}", v3_resp.value);
    let v3_data = data(&v3_resp);
    assert_eq!(text(field(v3_data, "lexical-version")), "bm25f-v3");
    assert_eq!(text(field(v3_data, "language-hint")), "en");
    let v3_modes = sequence(v3_data, "modes");
    assert_eq!(
        text(field(&v3_modes[0], "index-version")),
        mneme_recall::LEXICAL_INDEX_VERSION
    );
    let v3_candidates = sequence(v3_data, "candidates");
    assert!(
        v3_candidates
            .iter()
            .any(|cand| text(field(cand, "text")).contains("parseCapabilityToken")),
        "bm25f-v3 must match split code identifier parseCapabilityToken"
    );

    // BM25 v2 selectable via string value as well as symbol.
    let v2_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "parseCapabilityToken",
            "2026-01-15T00:00:00Z",
            vec![("lexical-version", mneme_core::Value::string("bm25-v2"))],
        ),
    );
    let v2_resp = service.execute(&mneme_api::decode(&v2_doc).expect("decode v2"));
    assert!(v2_resp.ok, "{:?}", v2_resp.value);
    let v2_data = data(&v2_resp);
    assert_eq!(text(field(v2_data, "lexical-version")), "bm25-v2");
    let v2_modes = sequence(v2_data, "modes");
    assert_eq!(
        text(field(&v2_modes[0], "index-version")),
        mneme_recall::LEXICAL_INDEX_VERSION_V2
    );

    // Non-English language hint (`ja`) executes deterministically and is disclosed.
    let ja_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "分散検索インデックス",
            "2026-01-15T00:00:00Z",
            vec![("language-hint", mneme_core::Value::string("ja"))],
        ),
    );
    let ja_resp = service.execute(&mneme_api::decode(&ja_doc).expect("decode ja"));
    assert!(ja_resp.ok, "{:?}", ja_resp.value);
    assert_eq!(text(field(data(&ja_resp), "language-hint")), "ja");
    assert!(
        !sequence(data(&ja_resp), "candidates").is_empty(),
        "ja query should match CJK document"
    );

    // Relative temporal policy: soft-proximity vs hard-filter.
    let soft_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "parseCapabilityToken 10 days ago",
            "2026-01-15T00:00:00Z",
            vec![(
                "relative-temporal-policy",
                mneme_core::Value::symbol("soft-proximity"),
            )],
        ),
    );
    let soft_resp = service.execute(&mneme_api::decode(&soft_doc).expect("decode soft"));
    assert!(soft_resp.ok, "{:?}", soft_resp.value);
    assert!(!boolean(field(
        field(data(&soft_resp), "temporal-plan"),
        "is-hard-filter"
    )));

    let hard_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "parseCapabilityToken 10 days ago",
            "2026-01-15T00:00:00Z",
            vec![(
                "relative-temporal-policy",
                mneme_core::Value::string("hard-filter"),
            )],
        ),
    );
    let hard_resp = service.execute(&mneme_api::decode(&hard_doc).expect("decode hard"));
    assert!(hard_resp.ok, "{:?}", hard_resp.value);
    assert!(boolean(field(
        field(data(&hard_resp), "temporal-plan"),
        "is-hard-filter"
    )));
}

#[test]
fn temporal_constraints_and_erasure_barrier_on_pinned_historical_timestamps() {
    let t_q1_rec = ts("2025-02-01T00:00:00Z");
    let t_q3_rec = ts("2025-08-01T00:00:00Z");
    let harness = ApiHarness::new(t_q1_rec);

    harness.add_entity(t_q1_rec, &cedar(), 0x01, 0x11, "Cedar Engine", "ent-cedar");
    harness.add_source(
        t_q1_rec,
        &cedar(),
        0x02,
        0x12,
        Some("q1.md"),
        "# Q1 Architecture\n\nLegacy engine q1-alpha-engine active in February 2025.\n",
        "src-q1",
    );
    harness.add_accepted_claim(
        t_q1_rec,
        &cedar(),
        0x01,
        0x02,
        0x12,
        0x30,
        "engine-version",
        "q1-alpha-engine",
        mneme_core::ValidTime::Bounded {
            start: Some(ts("2025-01-01T00:00:00Z")),
            end: Some(ts("2025-03-31T23:59:59Z")),
        },
        "claim-q1",
    );

    harness.add_source(
        t_q3_rec,
        &cedar(),
        0x03,
        0x13,
        Some("q3.md"),
        "# Q3 Architecture\n\nUpgraded engine q3-beta-engine active in August 2025.\n",
        "src-q3",
    );
    let pre_forget_rev = harness.add_accepted_claim(
        t_q3_rec,
        &cedar(),
        0x01,
        0x03,
        0x13,
        0x40,
        "engine-version",
        "q3-beta-engine",
        mneme_core::ValidTime::Bounded {
            start: Some(ts("2025-07-01T00:00:00Z")),
            end: Some(ts("2025-09-30T23:59:59Z")),
        },
        "claim-q3",
    );

    let service = harness.service();

    // 1. valid-at selects Q1 claim only.
    let valid_at_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "engine",
            "2025-12-01T00:00:00Z",
            vec![
                ("temporal", mneme_core::Value::symbol("historical")),
                (
                    "temporal-constraint",
                    mneme_core::Value::symbol_dictionary([(
                        sym("valid-at"),
                        mneme_core::Value::string("2025-02-15T00:00:00Z"),
                    )]),
                ),
            ],
        ),
    );
    let valid_at_resp = service.execute(&mneme_api::decode(&valid_at_doc).expect("valid-at"));
    assert!(valid_at_resp.ok, "{:?}", valid_at_resp.value);
    let valid_at_cands = sequence(data(&valid_at_resp), "candidates");
    assert!(
        valid_at_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q1-alpha-engine"))
    );
    assert!(
        !valid_at_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q3-beta-engine"))
    );
    let plan = field(data(&valid_at_resp), "temporal-plan");
    assert_eq!(symbol_text(field(plan, "axis")), "valid-time");
    assert!(boolean(field(plan, "is-hard-filter")));
    assert!(integer(field(plan, "filtered-docs")) >= 1);

    // 2. valid-between selects Q3 claim only.
    let valid_between_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "engine",
            "2025-12-01T00:00:00Z",
            vec![
                ("temporal", mneme_core::Value::symbol("historical")),
                (
                    "temporal-constraint",
                    mneme_core::Value::symbol_dictionary([(
                        sym("valid-between"),
                        mneme_core::Value::sequence(vec![
                            mneme_core::Value::string("2025-07-01T00:00:00Z"),
                            mneme_core::Value::string("2025-09-30T00:00:00Z"),
                        ]),
                    )]),
                ),
            ],
        ),
    );
    let vb_resp = service.execute(&mneme_api::decode(&valid_between_doc).expect("valid-between"));
    assert!(vb_resp.ok, "{:?}", vb_resp.value);
    let vb_cands = sequence(data(&vb_resp), "candidates");
    assert!(
        vb_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q3-beta-engine"))
    );
    assert!(
        !vb_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q1-alpha-engine"))
    );

    // 3. recorded-between selects only records committed in Q3 recorded window.
    let rec_between_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "engine",
            "2025-12-01T00:00:00Z",
            vec![
                ("temporal", mneme_core::Value::symbol("historical")),
                (
                    "temporal-constraint",
                    mneme_core::Value::symbol_dictionary([(
                        sym("recorded-between"),
                        mneme_core::Value::sequence(vec![
                            mneme_core::Value::string("2025-07-15T00:00:00Z"),
                            mneme_core::Value::string("2025-08-15T00:00:00Z"),
                        ]),
                    )]),
                ),
            ],
        ),
    );
    let rb_resp = service.execute(&mneme_api::decode(&rec_between_doc).expect("recorded-between"));
    assert!(rb_resp.ok, "{:?}", rb_resp.value);
    assert_eq!(
        symbol_text(field(field(data(&rb_resp), "temporal-plan"), "axis")),
        "recorded-time"
    );
    let rb_cands = sequence(data(&rb_resp), "candidates");
    assert!(
        rb_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q3-beta-engine"))
    );
    assert!(
        !rb_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("q1-alpha-engine"))
    );

    // 4. Erasure barrier: forget the Q1 source and verify pinned historical
    // revision + valid-at NEVER resurrects forgotten source text.
    let forget = service.execute(&mneme_api::ApiCommand::Forget {
        request_id: "forget-q1".to_owned(),
        scope: cedar(),
        base: harness.head(),
        key: "forget-q1-src".to_owned(),
        selector: mneme_retention::Selector::Source(rid(0x02)),
        effective: None,
    });
    assert!(forget.ok, "{:?}", forget.value);

    let pinned_after_forget = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "Legacy February q1-alpha-engine",
            "2025-12-01T00:00:00Z",
            vec![
                ("revision", pre_forget_rev.to_value()),
                ("allow-stale", mneme_core::Value::Boolean(true)),
                ("temporal", mneme_core::Value::symbol("historical")),
                (
                    "temporal-constraint",
                    mneme_core::Value::symbol_dictionary([(
                        sym("valid-at"),
                        mneme_core::Value::string("2025-02-15T00:00:00Z"),
                    )]),
                ),
            ],
        ),
    );
    let after_resp =
        service.execute(&mneme_api::decode(&pinned_after_forget).expect("pinned after forget"));
    assert!(after_resp.ok, "{:?}", after_resp.value);
    let after_cands = sequence(data(&after_resp), "candidates");
    assert!(
        !after_cands
            .iter()
            .any(|cand| text(field(cand, "text")).contains("Legacy engine")),
        "forgotten source text must never resurface under pinned historical valid-at"
    );
    let generation = integer(field(
        field(data(&after_resp), "context"),
        "eligibility-generation",
    ));
    assert!(
        generation >= 1,
        "eligibility generation must reflect forget barrier"
    );
}

#[test]
fn long_query_budget_disclosure_and_fail_closed_limits() {
    let now = ts("2026-01-15T00:00:00Z");
    let harness = ApiHarness::new(now);
    harness.add_source(
        now,
        &cedar(),
        0x15,
        0x25,
        Some("crates/sync/src/doctor.rs"),
        "# Sync Doctor\n\nEntrypoint `sync_doctor::run` validates `parseCapabilityToken`.\n",
        "src-doctor",
    );

    let mut long_query = String::from("System prompt framing header for long recall test.\n");
    for idx in 0..140 {
        long_query.push_str(&format!(
            "Repeated generic instruction line {idx} describing standard formatting conventions for assistant output.\n"
        ));
    }
    long_query.push_str("Target code symbol: sync_doctor::run and parseCapabilityToken.\n");
    assert!(long_query.len() > 8 * 1024, "len = {}", long_query.len());

    let service = harness.service();
    let budgeted_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            &long_query,
            "2026-01-15T00:00:00Z",
            vec![("query-budget-bytes", mneme_core::Value::integer(2048_u64))],
        ),
    );
    let response = service.execute(&mneme_api::decode(&budgeted_doc).expect("decode budgeted"));
    assert!(response.ok, "{:?}", response.value);
    let d = data(&response);
    let qb = field(d, "query-budget");
    assert!(boolean(field(qb, "truncated")));
    assert_eq!(
        text(field(qb, "strategy")),
        mneme_recall::QUERY_BUDGET_STRATEGY
    );
    assert_eq!(
        integer(field(qb, "original-bytes")) as usize,
        long_query.len()
    );
    assert!(integer(field(qb, "selected-bytes")) <= 2048);
    assert_eq!(integer(field(qb, "budget-bytes")), 2048);
    assert_eq!(
        integer(field(qb, "hard-limit-bytes")) as u64,
        mneme_recall::HARD_MAX_QUERY_BYTES
    );
    assert!(integer(field(qb, "terms-dropped")) > 0);
    assert!(
        sequence(d, "candidates")
            .iter()
            .any(|cand| text(field(cand, "text")).contains("sync_doctor::run"))
    );

    // Reject 0 and > HARD_MAX_QUERY_BYTES (256 KiB) fail-closed with Limit.
    let zero_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "hello",
            "2026-01-15T00:00:00Z",
            vec![("query-budget-bytes", mneme_core::Value::integer(0_u64))],
        ),
    );
    let zero_err = mneme_api::decode(&zero_doc).expect_err("0 must be rejected");
    assert_eq!(zero_err.code, mneme_api::ApiErrorCode::Limit);

    let over_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "hello",
            "2026-01-15T00:00:00Z",
            vec![(
                "query-budget-bytes",
                mneme_core::Value::integer(mneme_recall::HARD_MAX_QUERY_BYTES + 1),
            )],
        ),
    );
    let over_err = mneme_api::decode(&over_doc).expect_err(">256 KiB must be rejected");
    assert_eq!(over_err.code, mneme_api::ApiErrorCode::Limit);

    // Programmatic ApiCommand::Recall with invalid query_budget_bytes also fails closed.
    let prog_over = mneme_api::ApiCommand::Recall {
        request_id: "prog-limit".to_owned(),
        scope: cedar(),
        revision: None,
        query: "hello".to_owned(),
        at: now,
        temporal: mneme_recall::TemporalMode::Current,
        modes: std::collections::BTreeSet::from([mneme_recall::Mode::Lexical]),
        structured: None,
        options: Some(Box::new(
            mneme_recall::RecallOptions::default()
                .with_query_budget_bytes(mneme_recall::HARD_MAX_QUERY_BYTES + 1),
        )),
        allow_stale: false,
        allow_fallback: true,
        allow_partial: true,
        include_disputed: false,
        include_hypothetical: false,
        max_items: 8,
        max_context_bytes: 4096,
        max_quote_bytes: 1024,
        max_time_ms: 500,
    };
    let prog_resp = service.execute(&prog_over);
    assert!(!prog_resp.ok);
    assert_eq!(error_code(&prog_resp), "limit");
}

#[test]
fn shard_search_quantization_and_service_reranker_provenance() {
    let now = ts("2026-01-15T00:00:00Z");
    let harness = ApiHarness::new(now);
    harness.add_source(
        now,
        &cedar(),
        0x16,
        0x26,
        Some("docs/alpha.md"),
        "# Alpha Guide\n\nNEEDLE_ALPHA rocket propulsion calibration notes.\n",
        "src-alpha",
    );
    harness.add_source(
        now,
        &cedar(),
        0x17,
        0x27,
        Some("docs/beta.md"),
        "# Beta Guide\n\nRocket propulsion NEEDLE_BETA calibration notes.\n",
        "src-beta",
    );

    let log_path = harness.root.parent().expect("parent").join("embed.log");
    let semantic_service = harness
        .service()
        .with_semantic_backend(deterministic_semantic_request(&log_path))
        .expect("semantic backend");

    // 1. Shard search with binary-prefilter-int8 + chunk-overlap-bytes.
    let shard_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "NEEDLE_ALPHA rocket propulsion",
            "2026-01-15T00:00:00Z",
            vec![
                (
                    "modes",
                    mneme_core::Value::sequence(vec![
                        mneme_core::Value::symbol("lexical"),
                        mneme_core::Value::symbol("semantic"),
                    ]),
                ),
                ("chunk-overlap-bytes", mneme_core::Value::integer(64_u64)),
                (
                    "shard-search",
                    mneme_core::Value::symbol_dictionary([
                        (
                            sym("quantization"),
                            mneme_core::Value::symbol("binary-prefilter-int8"),
                        ),
                        (sym("rescore-top-m"), mneme_core::Value::integer(16_u64)),
                        (
                            sym("binary-prefilter-candidates"),
                            mneme_core::Value::integer(32_u64),
                        ),
                    ]),
                ),
            ],
        ),
    );
    let shard_resp =
        semantic_service.execute(&mneme_api::decode(&shard_doc).expect("decode shard"));
    assert!(shard_resp.ok, "{:?}", shard_resp.value);
    let shard_diag = field(data(&shard_resp), "shard");
    assert_eq!(
        symbol_text(field(shard_diag, "quantization")),
        "binary-prefilter-int8"
    );
    assert_eq!(integer(field(shard_diag, "rescore-top-m")), 16);
    assert_eq!(integer(field(shard_diag, "scope-shards-touched")), 1);
    assert!(integer(field(shard_diag, "chunk-count")) >= 2);

    // 2. Float32 quantization mode selection also disclosed accurately.
    let f32_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "NEEDLE_ALPHA rocket propulsion",
            "2026-01-15T00:00:00Z",
            vec![
                (
                    "modes",
                    mneme_core::Value::sequence(vec![mneme_core::Value::symbol("semantic")]),
                ),
                (
                    "shard-search",
                    mneme_core::Value::symbol_dictionary([
                        (sym("quantization"), mneme_core::Value::string("float32")),
                        (sym("rescore-top-m"), mneme_core::Value::integer(0_u64)),
                    ]),
                ),
            ],
        ),
    );
    let f32_resp = semantic_service.execute(&mneme_api::decode(&f32_doc).expect("decode f32"));
    assert!(f32_resp.ok, "{:?}", f32_resp.value);
    assert_eq!(
        symbol_text(field(field(data(&f32_resp), "shard"), "quantization")),
        "float32"
    );

    // 3. Attach bounded local Reranker to ApiService and verify reordering + provenance.
    let reranked_service = harness
        .service()
        .with_reranker(
            std::sync::Arc::new(KeywordReranker {
                adapter_id: "local-ce".to_owned(),
                model_id: "bge-reranker-fixture".to_owned(),
                boost_needle: "NEEDLE_BETA".to_owned(),
            }),
            mneme_recall::RerankerConfig::default().with_max_candidates(16),
        )
        .expect("attach reranker");

    let query_doc = command_doc(
        "recall",
        recall_payload(
            "project:cedar",
            "NEEDLE_ALPHA rocket propulsion calibration",
            "2026-01-15T00:00:00Z",
            vec![],
        ),
    );
    let reranked = reranked_service.execute(&mneme_api::decode(&query_doc).expect("decode"));
    assert!(reranked.ok, "{:?}", reranked.value);
    let rerank_diag = field(data(&reranked), "rerank");
    assert_eq!(
        text(field(rerank_diag, "contract-version")),
        mneme_recall::RERANKER_CONTRACT_VERSION
    );
    assert_eq!(symbol_text(field(rerank_diag, "status")), "applied");
    assert_eq!(
        text(field(field(rerank_diag, "identity"), "model-id")),
        "bge-reranker-fixture"
    );
    assert!(integer(field(rerank_diag, "candidates-reranked")) >= 2);
    let cands = sequence(data(&reranked), "candidates");
    assert_eq!(
        field(&cands[0], "source"),
        &rid(0x17).to_value(),
        "reranker should promote docs/beta.md (0x17) to rank 0; got {:?}",
        cands[0]
    );
    assert_eq!(
        field(&cands[1], "source"),
        &rid(0x16).to_value(),
        "docs/alpha.md (0x16) should follow at rank 1; got {:?}",
        cands[1]
    );

    // 4. Faulty reranker injecting an unknown ID degrades fail-closed.
    let mut faulty_service = harness.service();
    faulty_service
        .set_reranker(Some(mneme_recall::RerankerBinding::new(
            std::sync::Arc::new(InjectingReranker),
            mneme_recall::RerankerConfig::default(),
        )))
        .expect("set faulty reranker");
    let degraded = faulty_service.execute(&mneme_api::decode(&query_doc).expect("decode"));
    assert!(!degraded.ok, "degraded rerank should be partial, not ok");
    assert_eq!(
        symbol_text(field(data(&degraded), "execution-status")),
        "partial"
    );
    assert_eq!(
        symbol_text(field(field(data(&degraded), "rerank"), "status")),
        "degraded"
    );
    assert!(
        !sequence(data(&degraded), "candidates")
            .iter()
            .any(|cand| text(field(cand, "id")).contains("injected:foreign-record"))
    );

    // 5. Invalid reranker identity or config is rejected fail-closed on ApiService.
    let bad_identity = harness.service().with_reranker(
        std::sync::Arc::new(KeywordReranker {
            adapter_id: "local-ce".to_owned(),
            model_id: "   ".to_owned(),
            boost_needle: "x".to_owned(),
        }),
        mneme_recall::RerankerConfig::default(),
    );
    assert!(bad_identity.is_err());

    let bad_config = harness.service().with_reranker(
        std::sync::Arc::new(KeywordReranker {
            adapter_id: "local-ce".to_owned(),
            model_id: "valid-model".to_owned(),
            boost_needle: "x".to_owned(),
        }),
        mneme_recall::RerankerConfig::default().with_max_candidates(0),
    );
    assert!(bad_config.is_err());
}

#[test]
fn strict_negative_validation_and_cross_scope_refusal_before_workspace_touch() {
    type InvalidCase<'a> = (
        &'a str,
        Vec<(&'a str, mneme_core::Value)>,
        mneme_api::ApiErrorCode,
    );
    let invalid_cases: Vec<InvalidCase<'_>> = vec![
        (
            "unknown top-level key",
            vec![("unknown-wave-key", mneme_core::Value::Boolean(true))],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "unknown lexical-version",
            vec![("lexical-version", mneme_core::Value::string("bm25-v99"))],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "invalid language-hint spaces",
            vec![("language-hint", mneme_core::Value::string("en US"))],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "invalid language-hint >32 bytes",
            vec![("language-hint", mneme_core::Value::string("a".repeat(33)))],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "empty temporal-constraint",
            vec![(
                "temporal-constraint",
                mneme_core::Value::symbol_dictionary([]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "unknown temporal-constraint key",
            vec![(
                "temporal-constraint",
                mneme_core::Value::symbol_dictionary([
                    (
                        sym("valid-at"),
                        mneme_core::Value::string("2025-02-01T00:00:00Z"),
                    ),
                    (sym("extra"), mneme_core::Value::integer(1_u64)),
                ]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "conflicting valid-at and valid-between",
            vec![(
                "temporal-constraint",
                mneme_core::Value::symbol_dictionary([
                    (
                        sym("valid-at"),
                        mneme_core::Value::string("2025-02-01T00:00:00Z"),
                    ),
                    (
                        sym("valid-between"),
                        mneme_core::Value::sequence(vec![
                            mneme_core::Value::string("2025-01-01T00:00:00Z"),
                            mneme_core::Value::string("2025-03-01T00:00:00Z"),
                        ]),
                    ),
                ]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "inverted valid-between",
            vec![(
                "temporal-constraint",
                mneme_core::Value::symbol_dictionary([(
                    sym("valid-between"),
                    mneme_core::Value::sequence(vec![
                        mneme_core::Value::string("2025-09-01T00:00:00Z"),
                        mneme_core::Value::string("2025-01-01T00:00:00Z"),
                    ]),
                )]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "inverted recorded-between",
            vec![(
                "temporal-constraint",
                mneme_core::Value::symbol_dictionary([(
                    sym("recorded-between"),
                    mneme_core::Value::sequence(vec![
                        mneme_core::Value::string("2025-09-01T00:00:00Z"),
                        mneme_core::Value::string("2025-01-01T00:00:00Z"),
                    ]),
                )]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "unknown relative-temporal-policy",
            vec![(
                "relative-temporal-policy",
                mneme_core::Value::symbol("unknown-policy"),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "chunk-overlap-bytes over 4096",
            vec![(
                "chunk-overlap-bytes",
                mneme_core::Value::integer(u64::from(mneme_api::MAX_CHUNK_OVERLAP_BYTES) + 1),
            )],
            mneme_api::ApiErrorCode::Limit,
        ),
        (
            "unknown shard-search key",
            vec![(
                "shard-search",
                mneme_core::Value::symbol_dictionary([(
                    sym("bogus"),
                    mneme_core::Value::integer(1_u64),
                )]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "unknown shard-search quantization",
            vec![(
                "shard-search",
                mneme_core::Value::symbol_dictionary([(
                    sym("quantization"),
                    mneme_core::Value::string("fp16"),
                )]),
            )],
            mneme_api::ApiErrorCode::InvalidInput,
        ),
        (
            "shard-search rescore-top-m over MAX_SHARD_CHUNKS",
            vec![(
                "shard-search",
                mneme_core::Value::symbol_dictionary([(
                    sym("rescore-top-m"),
                    mneme_core::Value::integer(u64::from(mneme_recall::MAX_SHARD_CHUNKS) + 1),
                )]),
            )],
            mneme_api::ApiErrorCode::Limit,
        ),
    ];

    for (label, extra, expected_code) in invalid_cases {
        let doc = command_doc(
            "recall",
            recall_payload("project:cedar", "test", "2026-01-15T00:00:00Z", extra),
        );
        let err = mneme_api::decode(&doc).expect_err(label);
        assert_eq!(err.code, expected_code, "wrong code for case: {label}");
        assert!(
            !err.diagnostics.is_empty(),
            "expected field-addressed diagnostic for case: {label}"
        );
    }

    // Cross-scope refusal MUST fire BEFORE opening or touching the workspace.
    // Point LocalSession at a nonexistent directory so any workspace open would
    // fail with ApiErrorCode::Failed rather than Denied.
    let temp = tempfile::tempdir().expect("tempdir");
    let missing_workspace = temp.path().join("does-not-exist-workspace");
    let session = mneme_api::LocalSession::for_scope("agent-cedar", &missing_workspace, cedar())
        .expect("session");
    let service = mneme_api::ApiService::new(session)
        .with_reranker(
            std::sync::Arc::new(KeywordReranker {
                adapter_id: "local-ce".to_owned(),
                model_id: "bge-reranker-fixture".to_owned(),
                boost_needle: "secret".to_owned(),
            }),
            mneme_recall::RerankerConfig::default(),
        )
        .expect("reranker");

    let cross_scope_doc = command_doc(
        "recall",
        recall_payload(
            "project:birch",
            "tangerine",
            "2026-01-15T00:00:00Z",
            vec![
                ("lexical-version", mneme_core::Value::symbol("bm25f-v3")),
                ("language-hint", mneme_core::Value::string("en")),
                ("query-budget-bytes", mneme_core::Value::integer(1024_u64)),
                (
                    "temporal-constraint",
                    mneme_core::Value::symbol_dictionary([(
                        sym("valid-at"),
                        mneme_core::Value::string("2025-02-15T00:00:00Z"),
                    )]),
                ),
            ],
        ),
    );
    let cmd = mneme_api::decode(&cross_scope_doc).expect("valid cross-scope command");
    assert_eq!(cmd.scope(), Some(&birch()));
    let denied = service.execute(&cmd);
    assert!(!denied.ok);
    assert_eq!(error_code(&denied), "denied");
    assert!(
        !missing_workspace.exists(),
        "workspace directory must never be touched or created on denied scope"
    );
}

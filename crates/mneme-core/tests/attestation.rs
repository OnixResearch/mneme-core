//! Unit and cross-format tests for typed Preserves reproducibility receipts,
//! oracle verdicts, signed receipt envelopes, erasure compliance receipts,
//! and BLAKE3 source-tree Merkle roots.

#[test]
fn reproducibility_receipt_and_oracle_verdict_round_trip() -> Result<(), Box<dyn std::error::Error>>
{
    let receipt = mneme_core::ReproducibilityReceipt {
        subject_digest: "aa".repeat(32),
        git_rev: "6a6c0bf8".to_owned(),
        flake_lock_digest: "bb".repeat(32),
        command_spec_digest: "cc".repeat(32),
        seed_class: "deterministic".to_owned(),
        boundary_conditions: vec!["no-std".to_owned(), "lean-4.35.0".to_owned()],
        outcome: "verified".to_owned(),
        metrics_digest: "dd".repeat(32),
    };
    let encoded_receipt = receipt.to_value();
    let decoded_receipt = mneme_core::ReproducibilityReceipt::from_value(&encoded_receipt)?;
    assert_eq!(decoded_receipt, receipt);
    let canonical = receipt.canonical_bytes();
    let decoded_canonical = mneme_core::binary::decode_canonical(&canonical)?;
    assert_eq!(
        mneme_core::ReproducibilityReceipt::from_value(&decoded_canonical)?,
        receipt
    );

    let verdict = mneme_core::OracleVerdict {
        tool: "just-proofs".to_owned(),
        target: "crates/mneme-kernel".to_owned(),
        outcome: "verified".to_owned(),
        artifact_digest: "aa".repeat(32),
        toolchain_digest: "bb".repeat(32),
        eval_rev: "6a6c0bf8".to_owned(),
        receipt: Some(receipt),
    };
    let encoded_verdict = verdict.to_value();
    let decoded_verdict = mneme_core::OracleVerdict::from_value(&encoded_verdict)?;
    assert_eq!(decoded_verdict, verdict);
    Ok(())
}

#[test]
fn signed_receipt_envelope_and_erasure_receipt_round_trip() -> Result<(), Box<dyn std::error::Error>>
{
    let erasure = mneme_core::ErasureComplianceReceipt {
        operation_id: "ret-op-42".to_owned(),
        eligibility_generation: 7,
        erased_count: 19,
        manifest_digest: "11".repeat(32),
        workspace_revision: "22".repeat(16),
    };
    let payload_bytes = erasure.canonical_bytes();
    let envelope = mneme_core::SignedReceiptEnvelope {
        schema: mneme_core::ERASURE_COMPLIANCE_RECEIPT_FORMAT.to_owned(),
        canonical_payload: payload_bytes,
        public_key: [0x33; 32],
        signature: [0x44; 64],
    };
    let encoded = envelope.to_value();
    let decoded = mneme_core::SignedReceiptEnvelope::from_value(&encoded)?;
    assert_eq!(decoded, envelope);
    let inner = decoded.decode_payload()?;
    let decoded_erasure = mneme_core::ErasureComplianceReceipt::from_value(&inner)?;
    assert_eq!(decoded_erasure, erasure);
    Ok(())
}

#[test]
fn source_tree_merkle_root_is_order_independent_and_tamper_sensitive()
-> Result<(), Box<dyn std::error::Error>> {
    let a = ("crates/mneme-kernel/src/a.rs", b"pub fn a() {}".as_slice());
    let b = ("crates/mneme-kernel/src/b.rs", b"pub fn b() {}".as_slice());
    let c = ("proofs/kernel/inventory.json", b"{}".as_slice());

    let root_abc = mneme_core::compute_source_tree_merkle_root(&[a, b, c]);
    let root_cba = mneme_core::compute_source_tree_merkle_root(&[c, b, a]);
    assert_eq!(root_abc, root_cba);

    let tampered_b = ("crates/mneme-kernel/src/b.rs", b"pub fn b() { }".as_slice());
    let root_tampered = mneme_core::compute_source_tree_merkle_root(&[a, tampered_b, c]);
    assert_ne!(root_abc, root_tampered);

    let hex = mneme_core::encode_hex_bytes(&root_abc);
    let roundtrip = mneme_core::decode_hex_32(&hex)?;
    assert_eq!(roundtrip, root_abc);
    Ok(())
}

#[test]
fn oracle_verdict_record_binary_preserves_and_transport_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = mneme_core::SchemaRegistry::production();
    let entity = mneme_core::fixtures::entity();
    let source = mneme_core::fixtures::source_revision();
    let verdict = mneme_core::fixtures::oracle_verdict();

    let mut index = mneme_core::SnapshotIndex::new();
    index.insert(entity.record_id, entity.kind, entity.revision_id);
    index.insert(source.record_id, source.kind, source.revision_id);

    // Preserves value + schema v7 validation with snapshot index.
    let value = verdict.to_value();
    let validated = mneme_core::validate_record_value(&value, &registry, Some(&index))
        .map_err(|diags| format!("unexpected validation failure: {diags:?}"))?;
    assert_eq!(validated, verdict);
    assert_eq!(
        validated.schema_version,
        mneme_core::ORACLE_VERDICT_SCHEMA_VERSION
    );
    assert_eq!(validated.kind, mneme_core::RecordKind::OracleVerdict);
    assert_eq!(
        validated.oracle_verdict_status(),
        Some(mneme_core::OracleVerdictStatus::Proposed)
    );

    // Canonical binary Preserves roundtrip.
    let binary_bytes = mneme_core::binary::encode(&value);
    let decoded_val = mneme_core::binary::decode_canonical(&binary_bytes)?;
    let decoded_env = mneme_core::RecordEnvelope::from_value_with_registry(&decoded_val, &registry)
        .map_err(|diags| format!("binary decode failed: {diags:?}"))?;
    assert_eq!(decoded_env, verdict);
    let parsed = mneme_core::OracleVerdictPayload::from_envelope(&decoded_env)?;
    assert_eq!(parsed.oracle_kind, "cargo-test");
    assert_eq!(parsed.outcome, mneme_core::OracleVerdictOutcome::Verified);
    assert_eq!(parsed.status, mneme_core::OracleVerdictStatus::Proposed);
    assert_eq!(parsed.artifact_sources.len(), 1);
    assert!(parsed.receipt.is_some());

    // Tagged JSON wire transport roundtrip.
    let json = mneme_core::encode_document_string(&value);
    let transport_val = mneme_core::decode_document(&json)?;
    let transport_env =
        mneme_core::RecordEnvelope::from_value_with_registry(&transport_val, &registry)
            .map_err(|diags| format!("transport decode failed: {diags:?}"))?;
    assert_eq!(transport_env, verdict);
    assert_eq!(transport_env.full_digest(), verdict.full_digest());

    // Minimal valid oracle-verdict without optional boundary-conditions or receipt.
    let minimal = mneme_core::OracleVerdictPayload {
        oracle_kind: "lean4.kernel_check-v2".to_owned(),
        artifact_digest: format!("sha256:{}", "ab".repeat(32)),
        outcome: mneme_core::OracleVerdictOutcome::Falsified,
        hypothesis: mneme_core::Reference::local(entity.record_id, mneme_core::RecordKind::Entity),
        boundary_conditions: None,
        artifact_sources: Vec::new(),
        receipt: None,
        status: mneme_core::OracleVerdictStatus::Accepted,
    }
    .to_envelope(
        mneme_core::RecordId::from_bytes([0x66; 16]),
        mneme_core::RevisionId::from_bytes([0x67; 16]),
        None,
        entity.scope.clone(),
        verdict.recorded,
    );
    let minimal_decoded =
        mneme_core::validate_record_value(&minimal.to_value(), &registry, Some(&index))
            .map_err(|diags| format!("minimal validation failed: {diags:?}"))?;
    assert_eq!(minimal_decoded, minimal);
    let minimal_parsed = mneme_core::OracleVerdictPayload::from_envelope(&minimal_decoded)?;
    assert_eq!(minimal_parsed.boundary_conditions, None);
    assert_eq!(minimal_parsed.receipt, None);
    assert!(minimal_parsed.artifact_sources.is_empty());
    Ok(())
}

#[test]
fn oracle_verdict_schema_v7_validation_rejects_malformed_and_preserves_legacy_v1_to_v6()
-> Result<(), Box<dyn std::error::Error>> {
    let registry = mneme_core::SchemaRegistry::production();
    let base = mneme_core::fixtures::oracle_verdict();

    // Schema v6 must reject RecordKind::OracleVerdict as UnknownRecordKind.
    let mut v6_verdict = base.clone();
    v6_verdict.schema_version = 6;
    let Err(err) = mneme_core::validate_record_value(&v6_verdict.to_value(), &registry, None)
    else {
        return Err("v6 must refuse oracle-verdict".into());
    };
    assert_eq!(err[0].code, mneme_core::ErrorCode::UnknownRecordKind);

    // Missing required fields each produce MissingField.
    for field in [
        "oracle-kind",
        "artifact-digest",
        "outcome",
        "hypothesis",
        "artifact-sources",
        "status",
    ] {
        let mut missing = base.clone();
        missing.payload.remove(field);
        let Err(diags) = mneme_core::validate_record_value(&missing.to_value(), &registry, None)
        else {
            return Err(format!("missing {field} must fail").into());
        };
        assert!(
            diags
                .iter()
                .any(|d| d.code == mneme_core::ErrorCode::MissingField),
            "missing {field}: {diags:?}"
        );
    }

    // Invalid oracle-kind syntax.
    for bad_kind in [
        "",
        "UpperCase",
        "-leading-dash",
        "has space",
        &"a".repeat(65),
    ] {
        let mut rec = base.clone();
        rec.payload
            .insert("oracle-kind", mneme_core::Value::symbol(bad_kind));
        assert!(
            mneme_core::validate_record_value(&rec.to_value(), &registry, None).is_err(),
            "bad oracle-kind {bad_kind:?} must fail"
        );
    }

    // Invalid artifact-digest syntax.
    for bad_digest in [
        "",
        "md5:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "sha256:0123",
        "blake3:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        let mut rec = base.clone();
        rec.payload
            .insert("artifact-digest", mneme_core::Value::string(bad_digest));
        assert!(
            mneme_core::validate_record_value(&rec.to_value(), &registry, None).is_err(),
            "bad artifact-digest {bad_digest:?} must fail"
        );
    }

    // Invalid outcome & status symbols.
    let mut bad_outcome = base.clone();
    bad_outcome
        .payload
        .insert("outcome", mneme_core::Value::symbol("passed"));
    assert!(mneme_core::validate_record_value(&bad_outcome.to_value(), &registry, None).is_err());

    let mut bad_status = base.clone();
    bad_status
        .payload
        .insert("status", mneme_core::Value::symbol("open"));
    assert!(mneme_core::validate_record_value(&bad_status.to_value(), &registry, None).is_err());

    // Oversized boundary-conditions rejected.
    let mut big_bc = base.clone();
    big_bc.payload.insert(
        "boundary-conditions",
        mneme_core::Value::string(
            "x".repeat(mneme_core::MAX_BOUNDARY_CONDITIONS_BYTES as usize + 1),
        ),
    );
    assert!(mneme_core::validate_record_value(&big_bc.to_value(), &registry, None).is_err());

    // Malformed receipt rejected by FieldType::ReproducibilityReceipt.
    let mut bad_receipt = base.clone();
    bad_receipt.payload.insert(
        "receipt",
        mneme_core::Value::string("not-a-reproducibility-receipt"),
    );
    assert!(mneme_core::validate_record_value(&bad_receipt.to_value(), &registry, None).is_err());

    // Wrong reference kind in artifact-sources rejected with ReferenceKindMismatch.
    let mut wrong_source_kind = base.clone();
    wrong_source_kind.payload.insert(
        "artifact-sources",
        mneme_core::Value::set([mneme_core::Reference::local(
            mneme_core::fixtures::entity_id(),
            mneme_core::RecordKind::Entity,
        )
        .to_value()]),
    );
    let Err(diags) =
        mneme_core::validate_record_value(&wrong_source_kind.to_value(), &registry, None)
    else {
        return Err("entity in artifact-sources must fail".into());
    };
    assert_eq!(diags[0].code, mneme_core::ErrorCode::ReferenceKindMismatch);

    // Legacy v1 batch still validates cleanly under production v7 registry.
    let legacy_values: Vec<mneme_core::Value> = mneme_core::fixtures::fixture_batch()
        .iter()
        .map(mneme_core::RecordEnvelope::to_value)
        .collect();
    let legacy_validated = mneme_core::validate_batch(&legacy_values, &registry, None)
        .map_err(|diags| format!("legacy v1 batch failed under v7 registry: {diags:?}"))?;
    assert_eq!(
        legacy_validated.records.len(),
        mneme_core::fixtures::fixture_batch().len()
    );
    Ok(())
}

#[test]
fn miner_allows_proposed_oracle_verdict_and_refuses_accepted()
-> Result<(), Box<dyn std::error::Error>> {
    let proposed = mneme_core::fixtures::oracle_verdict();
    let scope = proposed.scope.clone();
    let base_rev = mneme_core::WorkspaceRevisionId::from_bytes([0x0a; 16]);

    let make_proposal_json =
        |record: &mneme_core::RecordEnvelope| -> Result<String, Box<dyn std::error::Error>> {
            let doc = mneme_core::miner::ProposalDocument {
                format: mneme_core::miner::PROPOSAL_FORMAT.to_owned(),
                version: mneme_core::miner::PROPOSAL_VERSION,
                miner_id: "oracle-miner".to_owned(),
                miner_version: "1.0.0".to_owned(),
                base_revision: base_rev.to_hex(),
                new_cursor: None,
                records: vec![mneme_core::encode_value(&record.to_value())],
                source_blobs: Vec::new(),
                diagnostics: Vec::new(),
            };
            Ok(serde_json::to_string(&doc)?)
        };

    let validated = mneme_core::miner::parse_and_validate_proposal(
        &make_proposal_json(&proposed)?,
        &scope,
        base_rev,
        &mneme_core::miner::Limits::default(),
    )
    .map_err(|diags| format!("proposed oracle-verdict rejected by miner: {diags:?}"))?;
    assert_eq!(validated.records.len(), 1);
    assert_eq!(
        validated.records[0].kind,
        mneme_core::RecordKind::OracleVerdict
    );

    let mut accepted = proposed;
    accepted.payload.insert(
        "status",
        mneme_core::OracleVerdictStatus::Accepted.to_value(),
    );
    let Err(err) = mneme_core::miner::parse_and_validate_proposal(
        &make_proposal_json(&accepted)?,
        &scope,
        base_rev,
        &mneme_core::miner::Limits::default(),
    ) else {
        return Err("accepted oracle-verdict must be refused by miner".into());
    };
    assert!(
        err.iter()
            .any(|d| d.message.contains("must have status `proposed`")),
        "{err:?}"
    );
    Ok(())
}

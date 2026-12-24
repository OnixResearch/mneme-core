//! Fail-closed Noble `.npkg` v3 + Noble Store v2 attestation parser and
//! deterministic `ModelDescriptor` binder for Mneme recall & consolidation.
//!
//! Connects `mneme-recall`'s bounded stdin/stdout JSON worker contract
//! ([`crate::inference`]) to live Lean-4.35-admitted `onix-noble-qwen3-serve`
//! nodes without adding network dependencies to the pure recall core.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::inference::{InvocationConfig, ModelDescriptor, WorkerCommand};

/// Canonical `adapter_id` recorded in `ModelDescriptor` for Noble nodes.
pub const NOBLE_ADAPTER_ID: &str = "onix-noble-qwen3-serve";

/// Minimum Wave 20 universal triple-target shader contract count (`65 x 3 = 195`).
pub const NOBLE_MIN_FN_NODES: u64 = 195;

/// Minimum Wave 20 verified Noble Store v2 castore envelope count.
pub const NOBLE_MIN_CASTORE_ENVELOPES: u64 = 253;

/// Minimum Wave 20 composed hash-chained function DAG count.
pub const NOBLE_MIN_FN_CHAINS: u64 = 12;

/// Minimum Wave 20 fused NSSA-GPU stage count.
pub const NOBLE_MIN_FN_FUSIONS: u64 = 6;

/// Verified `/health` attestation extracted from a live Noble inference node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NobleHealthAttestation {
    pub engine: String,
    pub model_id: String,
    pub vulkan_device: String,
    pub manifest_blake3: String,
    pub npkg_v3_blake3: String,
    pub nfat_v3_blake3: String,
    pub metal_nfat_v3_blake3: String,
    pub ptx_nfat_v3_blake3: String,
    pub gpu_vcgen_lean_cert_blake3: String,
    pub castore_envelopes_verified: u64,
    pub fn_nodes_bound_to_nfat: u64,
    pub composed_fn_chains_admitted: u64,
    pub fn_fusions_admitted: u64,
    pub lean4_axioms_standard_only: bool,
    pub lms_pinned_nfat_match: bool,
    pub lms_pinned_metal_nfat_match: bool,
    pub lms_pinned_ptx_nfat_match: bool,
    pub lms_pinned_gpu_vc_cert_match: bool,
    pub tamper_self_test_rejected: bool,
    pub fn_chain_tamper_self_test_rejected: bool,
    pub amx_wx_rx_executed: bool,
    pub amx_wx_int4_lut_max_abs_err: i64,
    pub amx_wx_xnor_1bit_max_abs_err: i64,
    pub kv_quant_q4: bool,
    pub is_moe: bool,
    pub is_mla: bool,
}

/// Per-completion cryptographic proof returned in `noble_proof` by Noble nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NobleCompletionProof {
    pub model_id: String,
    pub npkg_v3_blake3: String,
    pub nfat_v3_blake3: String,
    pub kv_quant: String,
    pub batch_size: u64,
    pub noble_shader_dispatches: u64,
}

/// Caller-supplied canonical digests for tokenizer, prompt template, output
/// schema, and decoding settings that combine with `/health` attestation to
/// form a pinned [`ModelDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NobleDescriptorInputs {
    pub adapter_version: String,
    pub tokenizer_id: String,
    pub tokenizer_digest: String,
    pub prompt_template_digest: String,
    pub output_schema_digest: String,
    pub settings_digest: String,
}

/// Parse and fail-closed verify a Noble `/health` JSON document.
pub fn parse_and_verify_noble_health(raw: &[u8]) -> Result<NobleHealthAttestation, String> {
    let root: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("malformed Noble /health JSON: {err}"))?;
    let status = req_str(&root, "status")?;
    if status != "ok" {
        return Err(format!("Noble /health status is `{status}`, expected `ok`"));
    }
    let engine = req_str(&root, "engine")?;
    let model_id = req_str(&root, "model_id")?;
    let vulkan_device = root
        .get("vulkan_device")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| "unknown-device".to_owned());

    let att = root
        .get("attestation")
        .and_then(Value::as_object)
        .ok_or_else(|| "Noble /health missing `attestation` object".to_owned())?;
    let att_val = Value::Object(att.clone());

    let manifest_blake3 = find_hex64(&root, "manifest_blake3")
        .or_else(|| find_hex64(&att_val, "noble_store_manifest_blake3"))
        .ok_or_else(|| "Noble /health missing valid 64-hex `manifest_blake3`".to_owned())?;
    let npkg_v3_blake3 = find_hex64(&att_val, "npkg_v3_blake3")
        .or_else(|| find_hex64(&root, "npkg_v3_blake3"))
        .ok_or_else(|| "Noble /health missing valid 64-hex `npkg_v3_blake3`".to_owned())?;
    let nfat_v3_blake3 = find_hex64(&att_val, "nfat_v3_blake3")
        .or_else(|| find_hex64(&root, "nfat_v3_blake3"))
        .ok_or_else(|| "Noble /health missing valid 64-hex `nfat_v3_blake3`".to_owned())?;
    let metal_nfat_v3_blake3 = find_hex64(&att_val, "metal_nfat_v3_blake3")
        .ok_or_else(|| "Noble /health missing valid 64-hex `metal_nfat_v3_blake3`".to_owned())?;
    let ptx_nfat_v3_blake3 = find_hex64(&att_val, "ptx_nfat_v3_blake3")
        .ok_or_else(|| "Noble /health missing valid 64-hex `ptx_nfat_v3_blake3`".to_owned())?;
    let gpu_vcgen_lean_cert_blake3 = find_hex64(&att_val, "gpu_vcgen_lean_cert_blake3")
        .ok_or_else(|| {
            "Noble /health missing valid 64-hex `gpu_vcgen_lean_cert_blake3`".to_owned()
        })?;

    let castore_envelopes_verified = find_u64(&root, "castore_envelopes_verified")
        .ok_or_else(|| "Noble /health missing `castore_envelopes_verified`".to_owned())?;
    let fn_nodes_bound_to_nfat = req_u64(&att_val, "fn_nodes_bound_to_nfat")?;
    let composed_fn_chains_admitted = req_u64(&att_val, "composed_fn_chains_admitted")?;
    let fn_fusions_admitted = req_u64(&att_val, "fn_fusions_admitted")?;

    let lean4_axioms_standard_only = req_bool(&att_val, "lean4_axioms_standard_only")?;
    let lms_pinned_nfat_match = req_bool(&att_val, "lms_pinned_nfat_match")?;
    let lms_pinned_metal_nfat_match = req_bool(&att_val, "lms_pinned_metal_nfat_match")?;
    let lms_pinned_ptx_nfat_match = req_bool(&att_val, "lms_pinned_ptx_nfat_match")?;
    let lms_pinned_gpu_vc_cert_match = req_bool(&att_val, "lms_pinned_gpu_vc_cert_match")?;
    let tamper_self_test_rejected = req_bool(&att_val, "tamper_self_test_rejected")?;
    let fn_chain_tamper_self_test_rejected =
        req_bool(&att_val, "fn_chain_tamper_self_test_rejected")?;
    let amx_wx_rx_executed = req_bool(&att_val, "amx_wx_rx_executed")?;
    let amx_wx_int4_lut_max_abs_err = req_i64(&att_val, "amx_wx_int4_lut_max_abs_err")?;
    let amx_wx_xnor_1bit_max_abs_err = req_i64(&att_val, "amx_wx_xnor_1bit_max_abs_err")?;

    let model_cfg = root.get("model_config");
    let kv_quant_q4 = model_cfg
        .and_then(|c| c.get("kv_quant_q4"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_moe = model_cfg
        .and_then(|c| c.get("is_moe"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_mla = model_cfg
        .and_then(|c| c.get("is_mla"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let parsed = NobleHealthAttestation {
        engine,
        model_id,
        vulkan_device,
        manifest_blake3,
        npkg_v3_blake3,
        nfat_v3_blake3,
        metal_nfat_v3_blake3,
        ptx_nfat_v3_blake3,
        gpu_vcgen_lean_cert_blake3,
        castore_envelopes_verified,
        fn_nodes_bound_to_nfat,
        composed_fn_chains_admitted,
        fn_fusions_admitted,
        lean4_axioms_standard_only,
        lms_pinned_nfat_match,
        lms_pinned_metal_nfat_match,
        lms_pinned_ptx_nfat_match,
        lms_pinned_gpu_vc_cert_match,
        tamper_self_test_rejected,
        fn_chain_tamper_self_test_rejected,
        amx_wx_rx_executed,
        amx_wx_int4_lut_max_abs_err,
        amx_wx_xnor_1bit_max_abs_err,
        kv_quant_q4,
        is_moe,
        is_mla,
    };

    verify_noble_health(&parsed)?;
    Ok(parsed)
}

/// Fail-closed gate verifying Lean 4.35, LMS pins, tamper rejection, AMX bit
/// accuracy, and Wave 20 universal triple-target contract minimums.
pub fn verify_noble_health(att: &NobleHealthAttestation) -> Result<(), String> {
    if !att.lean4_axioms_standard_only {
        return Err("Noble attestation rejected: non-standard Lean 4 axioms detected".to_owned());
    }
    if !(att.lms_pinned_nfat_match
        && att.lms_pinned_metal_nfat_match
        && att.lms_pinned_ptx_nfat_match
        && att.lms_pinned_gpu_vc_cert_match)
    {
        return Err("Noble attestation rejected: LMS pin verification failed".to_owned());
    }
    if !(att.tamper_self_test_rejected && att.fn_chain_tamper_self_test_rejected) {
        return Err("Noble attestation rejected: tamper self-test did not fail closed".to_owned());
    }
    if !att.amx_wx_rx_executed
        || att.amx_wx_int4_lut_max_abs_err != 0
        || att.amx_wx_xnor_1bit_max_abs_err != 0
    {
        return Err("Noble attestation rejected: W^X RX AMX bit-exact check failed".to_owned());
    }
    if att.castore_envelopes_verified < NOBLE_MIN_CASTORE_ENVELOPES {
        return Err(format!(
            "Noble attestation rejected: castore_envelopes_verified={} < {}",
            att.castore_envelopes_verified, NOBLE_MIN_CASTORE_ENVELOPES
        ));
    }
    if att.fn_nodes_bound_to_nfat < NOBLE_MIN_FN_NODES {
        return Err(format!(
            "Noble attestation rejected: fn_nodes_bound_to_nfat={} < {}",
            att.fn_nodes_bound_to_nfat, NOBLE_MIN_FN_NODES
        ));
    }
    if att.composed_fn_chains_admitted < NOBLE_MIN_FN_CHAINS {
        return Err(format!(
            "Noble attestation rejected: composed_fn_chains_admitted={} < {}",
            att.composed_fn_chains_admitted, NOBLE_MIN_FN_CHAINS
        ));
    }
    if att.fn_fusions_admitted < NOBLE_MIN_FN_FUSIONS {
        return Err(format!(
            "Noble attestation rejected: fn_fusions_admitted={} < {}",
            att.fn_fusions_admitted, NOBLE_MIN_FN_FUSIONS
        ));
    }
    Ok(())
}

/// Parse the `noble_proof` section from an OpenAI-compatible Noble completion response.
pub fn parse_noble_completion_proof(raw: &[u8]) -> Result<NobleCompletionProof, String> {
    let root: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("malformed Noble completion JSON: {err}"))?;
    let model_id = req_str(&root, "model")?;
    let proof = root
        .get("noble_proof")
        .and_then(Value::as_object)
        .ok_or_else(|| "Noble completion response missing `noble_proof` object".to_owned())?;
    let proof_val = Value::Object(proof.clone());
    let npkg_v3_blake3 = find_hex64(&proof_val, "npkg_v3_blake3")
        .ok_or_else(|| "noble_proof missing valid 64-hex `npkg_v3_blake3`".to_owned())?;
    let nfat_v3_blake3 = find_hex64(&proof_val, "nfat_v3_blake3")
        .ok_or_else(|| "noble_proof missing valid 64-hex `nfat_v3_blake3`".to_owned())?;
    let kv_quant = req_str(&proof_val, "kv_quant")?;
    let batch_size = req_u64(&proof_val, "batch_size")?;
    let noble_shader_dispatches = req_u64(&proof_val, "noble_shader_dispatches")?;
    if batch_size == 0 || noble_shader_dispatches == 0 {
        return Err(
            "noble_proof rejected: zero batch_size or zero noble_shader_dispatches".to_owned(),
        );
    }
    Ok(NobleCompletionProof {
        model_id,
        npkg_v3_blake3,
        nfat_v3_blake3,
        kv_quant,
        batch_size,
        noble_shader_dispatches,
    })
}

/// Cross-check that a completion's `noble_proof` matches the admitted `/health`
/// attestation so neither model nor `.npkg`/`NFAT` bundle can drift mid-run.
pub fn verify_completion_matches_health(
    health: &NobleHealthAttestation,
    proof: &NobleCompletionProof,
) -> Result<(), String> {
    if proof.model_id != health.model_id {
        return Err(format!(
            "Noble model drift: completion reported `{}` but /health attested `{}`",
            proof.model_id, health.model_id
        ));
    }
    if proof.npkg_v3_blake3 != health.npkg_v3_blake3 {
        return Err(format!(
            "Noble .npkg v3 drift: completion `{}` != /health `{}`",
            proof.npkg_v3_blake3, health.npkg_v3_blake3
        ));
    }
    if proof.nfat_v3_blake3 != health.nfat_v3_blake3 {
        return Err(format!(
            "Noble NFAT v3 drift: completion `{}` != /health `{}`",
            proof.nfat_v3_blake3, health.nfat_v3_blake3
        ));
    }
    Ok(())
}

/// Derive a canonical SHA-256 `artifact_digest` binding all cryptographic Noble
/// Store v2 + Lean 4.35 + triple-target NFAT identities together.
pub fn noble_artifact_sha256(att: &NobleHealthAttestation) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mneme.noble.artifact.v1\0");
    for part in [
        att.model_id.as_str(),
        att.manifest_blake3.as_str(),
        att.npkg_v3_blake3.as_str(),
        att.nfat_v3_blake3.as_str(),
        att.metal_nfat_v3_blake3.as_str(),
        att.ptx_nfat_v3_blake3.as_str(),
        att.gpu_vcgen_lean_cert_blake3.as_str(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    format!("sha256:{}", hex_lower(&hasher.finalize()))
}

/// Build a canonical [`ModelDescriptor`] from a verified [`NobleHealthAttestation`]
/// and caller-pinned tokenizer/prompt/schema/settings digests.
pub fn derive_noble_model_descriptor(
    att: &NobleHealthAttestation,
    inputs: &NobleDescriptorInputs,
) -> Result<ModelDescriptor, String> {
    verify_noble_health(att)?;
    let revision_prefix: String = att.manifest_blake3.chars().take(16).collect();
    let descriptor = ModelDescriptor {
        adapter_id: NOBLE_ADAPTER_ID.to_owned(),
        adapter_version: inputs.adapter_version.clone(),
        model_id: att.model_id.clone(),
        model_revision: format!("noble-store-v2:{revision_prefix}"),
        artifact_digest: noble_artifact_sha256(att),
        tokenizer_id: inputs.tokenizer_id.clone(),
        tokenizer_digest: inputs.tokenizer_digest.clone(),
        prompt_template_digest: inputs.prompt_template_digest.clone(),
        output_schema_digest: inputs.output_schema_digest.clone(),
        settings_digest: inputs.settings_digest.clone(),
    };
    let probe = InvocationConfig {
        descriptor: descriptor.clone(),
        worker: WorkerCommand {
            executable: std::path::PathBuf::from("/usr/bin/true"),
            args: Vec::new(),
        },
    };
    probe.validate()?;
    Ok(descriptor)
}

/// Format a SHA-256 digest of arbitrary canonical bytes as `sha256:<64 hex>`.
pub fn canonical_sha256(domain: &str, bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0]);
    hasher.update(bytes);
    format!("sha256:{}", hex_lower(&hasher.finalize()))
}

/// Normalize and validate a Noble `host:port` (or `http://host:port`) endpoint.
pub fn normalize_noble_endpoint(raw: &str) -> Result<String, String> {
    let stripped = raw
        .trim()
        .strip_prefix("http://")
        .unwrap_or_else(|| raw.trim())
        .trim_end_matches('/');
    if stripped.is_empty()
        || stripped.contains('/')
        || stripped.contains(char::is_whitespace)
        || !stripped.contains(':')
    {
        return Err(format!(
            "invalid Noble endpoint `{raw}` (expected HOST:PORT or http://HOST:PORT)"
        ));
    }
    Ok(stripped.to_owned())
}

/// Construct a validated [`WorkerCommand`] targeting a Noble JSON worker binary
/// with fixed operator-owned flags (`--endpoint`, `--timeout-secs`).
pub fn noble_worker_command(
    executable: std::path::PathBuf,
    endpoint: &str,
    timeout_secs: u64,
) -> Result<WorkerCommand, String> {
    if timeout_secs == 0 || timeout_secs > 300 {
        return Err("timeout_secs must be within 1..=300".to_owned());
    }
    let normalized = normalize_noble_endpoint(endpoint)?;
    let cmd = WorkerCommand {
        executable,
        args: vec![
            std::ffi::OsString::from("--endpoint"),
            std::ffi::OsString::from(normalized),
            std::ffi::OsString::from("--timeout-secs"),
            std::ffi::OsString::from(timeout_secs.to_string()),
        ],
    };
    cmd.validate()?;
    Ok(cmd)
}

/// Prepare a deterministic (`temperature: 0.0` default) OpenAI-compatible
/// chat-completions request JSON bound to the attested `model_id`.
pub fn prepare_deterministic_chat_request(
    raw_request: &[u8],
    attested_model_id: &str,
) -> Result<Vec<u8>, String> {
    let mut val: Value = serde_json::from_slice(raw_request)
        .map_err(|err| format!("malformed JSON request: {err}"))?;
    let Some(obj) = val.as_object_mut() else {
        return Err("JSON request must be a JSON object".to_owned());
    };
    if !obj.contains_key("model") {
        obj.insert(
            "model".to_owned(),
            Value::String(attested_model_id.to_owned()),
        );
    }
    if !obj.contains_key("temperature") {
        obj.insert("temperature".to_owned(), serde_json::json!(0.0));
    }
    serde_json::to_vec(&val).map_err(|err| format!("serialize request failed: {err}"))
}

/// Parse an HTTP/1.1 response wire buffer into `(status_code, body_slice)`.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, &[u8]), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP/1.1 response: missing header separator".to_owned())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|err| format!("non-UTF8 HTTP headers: {err}"))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP status line".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("unparseable HTTP status `{status_line}`"))?;
    Ok((status, &raw[split + 4..]))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn parse_blake3_hex(s: &str) -> Option<String> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(s.to_owned())
    } else {
        None
    }
}

fn req_str(obj: &Value, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing or empty string field `{key}`"))
}

fn req_bool(obj: &Value, key: &str) -> Result<bool, String> {
    obj.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing boolean field `{key}`"))
}

fn req_u64(obj: &Value, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing unsigned integer field `{key}`"))
}

fn req_i64(obj: &Value, key: &str) -> Result<i64, String> {
    obj.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing signed integer field `{key}`"))
}

fn find_hex64(val: &Value, key: &str) -> Option<String> {
    match val {
        Value::Object(map) => {
            if let Some(hex) = map.get(key).and_then(Value::as_str).and_then(parse_blake3_hex) {
                return Some(hex);
            }
            for child in map.values() {
                if let Some(found) = find_hex64(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_u64(val: &Value, key: &str) -> Option<u64> {
    match val {
        Value::Object(map) => {
            if let Some(n) = map.get(key).and_then(Value::as_u64) {
                return Some(n);
            }
            for child in map.values() {
                if let Some(found) = find_u64(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_health_json() -> Vec<u8> {
        serde_json::json!({
            "status": "ok",
            "model_id": "noble/qwen3-4b-4bit",
            "vulkan_device": "Apple M2 Ultra (G14D B1)",
            "engine": "onix-noble-qwen3-serve (Wave 20 65x3=195 Universal GPU Shaders)",
            "noble_store": {
                "castore_envelopes_verified": 253,
                "manifest_blake3": "b73234aeaaf67d894a5c477cd6e6a589c228338d50946f1f54b11bce27b7d257"
            },
            "model_config": {
                "kv_quant_q4": true,
                "is_moe": false,
                "is_mla": false
            },
            "attestation": {
                "npkg_v3_blake3": "72997b68464ca80483e935458461ca8b2432dd614e6c6c6a65fa7005b7aaaaaa",
                "nfat_v3_blake3": "555627c67b7c424c03a0c4cbada6ca6929a379440bb8e9919faf21d55fcfede5",
                "metal_nfat_v3_blake3": "08f0af876707a74c44e2270ea5ae0ddd54de618be30e80120da2ea32f6e7e99c",
                "ptx_nfat_v3_blake3": "1111111111111111111111111111111111111111111111111111111111111111",
                "gpu_vcgen_lean_cert_blake3": "7cc4abc512e778b409f9ad60a3cba005e341542bd930e3eacb3a5ab054ba9c25",
                "fn_nodes_bound_to_nfat": 195,
                "composed_fn_chains_admitted": 12,
                "fn_fusions_admitted": 6,
                "lean4_axioms_standard_only": true,
                "lms_pinned_nfat_match": true,
                "lms_pinned_metal_nfat_match": true,
                "lms_pinned_ptx_nfat_match": true,
                "lms_pinned_gpu_vc_cert_match": true,
                "tamper_self_test_rejected": true,
                "fn_chain_tamper_self_test_rejected": true,
                "amx_wx_rx_executed": true,
                "amx_wx_int4_lut_max_abs_err": 0,
                "amx_wx_xnor_1bit_max_abs_err": 0
            }
        })
        .to_string()
        .into_bytes()
    }

    fn sample_inputs() -> NobleDescriptorInputs {
        NobleDescriptorInputs {
            adapter_version: "wave20-gen68".to_owned(),
            tokenizer_id: "qwen3-bpe".to_owned(),
            tokenizer_digest: canonical_sha256("tokenizer", b"qwen3-bpe"),
            prompt_template_digest: canonical_sha256("prompt", b"mneme-consolidation-v1"),
            output_schema_digest: canonical_sha256("schema", b"mneme-proposals-v1"),
            settings_digest: canonical_sha256("settings", b"temp=0.0"),
        }
    }

    #[test]
    fn verifies_wave20_health_and_derives_pinned_descriptor() {
        let att = parse_and_verify_noble_health(&sample_health_json()).expect("valid health");
        assert_eq!(att.castore_envelopes_verified, 253);
        assert_eq!(att.fn_nodes_bound_to_nfat, 195);
        let desc = derive_noble_model_descriptor(&att, &sample_inputs()).expect("valid descriptor");
        assert_eq!(desc.adapter_id, NOBLE_ADAPTER_ID);
        assert_eq!(desc.model_id, "noble/qwen3-4b-4bit");
        assert_eq!(desc.model_revision, "noble-store-v2:b73234aeaaf67d89");
        assert!(desc.artifact_digest.starts_with("sha256:"));
        assert_eq!(desc.artifact_digest.len(), 71);
    }

    #[test]
    fn rejects_non_standard_axioms_and_mid_run_bundle_drift() {
        let mut att = parse_and_verify_noble_health(&sample_health_json()).expect("valid health");
        att.lean4_axioms_standard_only = false;
        assert!(verify_noble_health(&att).is_err());

        let valid = parse_and_verify_noble_health(&sample_health_json()).expect("valid health");
        let matching = NobleCompletionProof {
            model_id: valid.model_id.clone(),
            npkg_v3_blake3: valid.npkg_v3_blake3.clone(),
            nfat_v3_blake3: valid.nfat_v3_blake3.clone(),
            kv_quant: "q4".to_owned(),
            batch_size: 1,
            noble_shader_dispatches: 25_000,
        };
        assert!(verify_completion_matches_health(&valid, &matching).is_ok());

        let mut drifted = matching;
        drifted.nfat_v3_blake3 = "0".repeat(64);
        assert!(verify_completion_matches_health(&valid, &drifted).is_err());
    }
}

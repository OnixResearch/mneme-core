//! Round-trip and negative security tests for the fail-closed Mneme RCAN wire
//! bridge codec (`mneme.rcan-bridge/v1`).

#![allow(clippy::expect_used, clippy::unwrap_used)] // integration test assertions fail via expect

use std::collections::BTreeSet;

const TEST_VAULT: &str = "vault-rcan-bridge-1";
const OTHER_VAULT: &str = "vault-rcan-bridge-2";
const BASE_TIME_SECS: u64 = 1_700_000_000;
const VERIFY_TIME_SECS: u64 = BASE_TIME_SECS + 30;
const ROOT_TTL_SECS: u64 = 3_600;
const MID_TTL_SECS: u64 = 2_400;
const LEAF_TTL_SECS: u64 = 1_200;
const CHILD_ISSUED_OFFSET_SECS: u64 = 10;
const GRANDCHILD_ISSUED_OFFSET_SECS: u64 = 20;
const REVOKED_OFFSET_SECS: u64 = 25;
const ROOT_DEPTH_BUDGET: u8 = 4;
const MID_DEPTH_BUDGET: u8 = 3;
const LEAF_DEPTH_BUDGET: u8 = 2;
const KEY_SEED_ROOT: u8 = 0x11;
const KEY_SEED_MID: u8 = 0x22;
const KEY_SEED_LEAF: u8 = 0x33;
const KEY_SEED_OUTSIDER: u8 = 0x44;
const FORGED_LINK_BYTE: u8 = 0x99;
const LINK_SIGNING_DOMAIN: &[u8] = b"mneme.sync.cap.link.v1\0";
const RANK_READ_ONLY: u8 = 1;
const RANK_SYNC_PULL: u8 = 2;
const RANK_SYNC_PUSH: u8 = 3;
const OVERSIZED_PAD_EXTRA_BYTES: usize = 64;
const DIGEST_HEX_LEN: usize = 64;
const SCOPE_TAG_WILDCARD: u8 = 0;
const SCOPE_TAG_EXPLICIT: u8 = 1;
const PARENT_TAG_NONE: u8 = 0;
const PARENT_TAG_SOME: u8 = 1;
const EXPECTED_TWO_PROOFS: usize = 2;
const EXPECTED_THREE_HOPS: u8 = 3;

fn secret_key(seed: u8) -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[seed; 32])
}

fn scope(local: &str) -> mneme_core::ScopeId {
    mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, local).expect("valid scope")
}

fn single_scope(local: &str) -> mneme_sync::CapabilityScope {
    mneme_sync::CapabilityScope::from_scopes([scope(local)]).expect("single scope")
}

fn roots_of(key: &iroh::SecretKey) -> BTreeSet<iroh::EndpointId> {
    BTreeSet::from([key.public()])
}

struct RawLinkSpec<'a> {
    token_id: mneme_sync::TokenId,
    parent_id: Option<mneme_sync::TokenId>,
    vault_id: &'a str,
    subject: iroh::EndpointId,
    link_scope: mneme_sync::CapabilityScope,
    authority: mneme_sync::CapabilityAuthority,
    issued_at_secs: u64,
    expires_at_secs: u64,
    remaining_depth: u8,
}

fn sign_raw_link(signer: &iroh::SecretKey, spec: RawLinkSpec<'_>) -> mneme_sync::CapabilityLink {
    let issuer = signer.public();
    let mut message = Vec::new();
    message.extend_from_slice(LINK_SIGNING_DOMAIN);
    message.extend_from_slice(spec.token_id.as_bytes());
    match spec.parent_id {
        None => message.push(PARENT_TAG_NONE),
        Some(parent) => {
            message.push(PARENT_TAG_SOME);
            message.extend_from_slice(parent.as_bytes());
        }
    }
    let vault_len = u32::try_from(spec.vault_id.len()).expect("vault len");
    message.extend_from_slice(&vault_len.to_le_bytes());
    message.extend_from_slice(spec.vault_id.as_bytes());
    message.extend_from_slice(issuer.as_bytes());
    message.extend_from_slice(spec.subject.as_bytes());
    match &spec.link_scope {
        mneme_sync::CapabilityScope::Wildcard => message.push(SCOPE_TAG_WILDCARD),
        mneme_sync::CapabilityScope::Scopes(scopes) => {
            message.push(SCOPE_TAG_EXPLICIT);
            let count = u32::try_from(scopes.len()).expect("scope count");
            message.extend_from_slice(&count.to_le_bytes());
            for item in scopes {
                let len = u32::try_from(item.len()).expect("scope len");
                message.extend_from_slice(&len.to_le_bytes());
                message.extend_from_slice(item.as_bytes());
            }
        }
    }
    let rank = match spec.authority {
        mneme_sync::CapabilityAuthority::ReadOnly => RANK_READ_ONLY,
        mneme_sync::CapabilityAuthority::SyncPull => RANK_SYNC_PULL,
        mneme_sync::CapabilityAuthority::SyncPush => RANK_SYNC_PUSH,
    };
    message.push(rank);
    message.extend_from_slice(&spec.issued_at_secs.to_le_bytes());
    message.extend_from_slice(&spec.expires_at_secs.to_le_bytes());
    message.push(spec.remaining_depth);

    let signature = mneme_sync::CapabilitySignature::from_iroh(signer.sign(&message));
    mneme_sync::CapabilityLink {
        token_id: spec.token_id,
        parent_id: spec.parent_id,
        vault_id: spec.vault_id.to_owned(),
        issuer,
        subject: spec.subject,
        scope: spec.link_scope,
        authority: spec.authority,
        issued_at_secs: spec.issued_at_secs,
        expires_at_secs: spec.expires_at_secs,
        remaining_depth: spec.remaining_depth,
        signature,
    }
}

#[test]
fn round_trip_single_hop_all_authorities_and_scopes() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let peer_key = secret_key(KEY_SEED_LEAF);
    let roots = roots_of(&root_key);
    let revocations = mneme_sync::RevocationSet::new();
    let alpha = scope("alpha");

    let cases = [
        (
            mneme_sync::CapabilityAuthority::ReadOnly,
            mneme_sync::RCAN_ABILITY_READ_ONLY,
            single_scope("alpha"),
        ),
        (
            mneme_sync::CapabilityAuthority::SyncPull,
            mneme_sync::RCAN_ABILITY_SYNC_PULL,
            mneme_sync::CapabilityScope::from_scopes([scope("alpha"), scope("beta")])
                .expect("two scopes"),
        ),
        (
            mneme_sync::CapabilityAuthority::SyncPush,
            mneme_sync::RCAN_ABILITY_SYNC_PUSH,
            mneme_sync::CapabilityScope::wildcard(),
        ),
    ];

    for (authority, expected_ability, cap_scope) in cases {
        let token = mneme_sync::CapabilityToken::grant(
            &root_key,
            mneme_sync::GrantRequest {
                vault_id: TEST_VAULT.to_owned(),
                subject: peer_key.public(),
                scope: cap_scope.clone(),
                authority,
                issued_at_secs: BASE_TIME_SECS,
                expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
                max_delegation_depth: ROOT_DEPTH_BUDGET,
            },
        )
        .expect("grant root token");

        let env_first = mneme_sync::encode_to_rcan_bridge(&token).expect("encode first");
        let env_second = mneme_sync::encode_to_rcan_bridge(&token).expect("encode second");
        assert_eq!(env_first, env_second);
        assert_eq!(
            env_first.format_version,
            mneme_sync::RCAN_BRIDGE_FORMAT_VERSION
        );
        assert_eq!(env_first.issuer, root_key.public());
        assert_eq!(env_first.audience, peer_key.public());
        assert_eq!(env_first.not_before_secs, BASE_TIME_SECS);
        assert_eq!(env_first.expires_at_secs, BASE_TIME_SECS + ROOT_TTL_SECS);
        assert!(env_first.proofs.is_empty());
        assert!(
            env_first
                .abilities
                .iter()
                .all(|item| item.ability == expected_ability)
        );

        let wire_bytes_a = env_first.encode_json().expect("encode json a");
        let wire_bytes_b = env_second.encode_json().expect("encode json b");
        assert_eq!(wire_bytes_a, wire_bytes_b);

        let decoded_env =
            mneme_sync::RcanBridgeEnvelope::decode_json(&wire_bytes_a).expect("decode json");
        assert_eq!(decoded_env, env_first);

        let verified =
            mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
                envelope: &decoded_env,
                presenter: peer_key.public(),
                expected_vault: TEST_VAULT,
                expected_scope: &alpha,
                required_authority: authority,
                now_secs: VERIFY_TIME_SECS,
                trusted_roots: &roots,
                revocations: &revocations,
            })
            .expect("verify single-hop bridge envelope");
        assert_eq!(verified.authority, authority);
        assert_eq!(verified.scope, cap_scope);
        assert_eq!(verified.subject, peer_key.public());
        assert_eq!(verified.chain_depth, 1);
    }
}

#[test]
fn round_trip_multi_hop_delegated_chain_preserves_proofs_and_attenuation() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let mid_key = secret_key(KEY_SEED_MID);
    let leaf_key = secret_key(KEY_SEED_LEAF);
    let roots = roots_of(&root_key);
    let revocations = mneme_sync::RevocationSet::new();
    let alpha = scope("alpha");
    let beta = scope("beta");

    let root = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: mid_key.public(),
            scope: mneme_sync::CapabilityScope::wildcard(),
            authority: mneme_sync::CapabilityAuthority::SyncPush,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant root");

    let mid = root
        .delegate(
            &mid_key,
            mneme_sync::DelegateRequest {
                subject: leaf_key.public(),
                scope: mneme_sync::CapabilityScope::from_scopes([alpha.clone(), beta.clone()])
                    .expect("mid scopes"),
                authority: mneme_sync::CapabilityAuthority::SyncPull,
                issued_at_secs: BASE_TIME_SECS + CHILD_ISSUED_OFFSET_SECS,
                expires_at_secs: BASE_TIME_SECS + MID_TTL_SECS,
                remaining_depth: Some(MID_DEPTH_BUDGET),
            },
        )
        .expect("delegate mid");

    let outsider_delegatee = secret_key(KEY_SEED_OUTSIDER);
    let leaf = mid
        .delegate(
            &leaf_key,
            mneme_sync::DelegateRequest {
                subject: outsider_delegatee.public(),
                scope: single_scope("alpha"),
                authority: mneme_sync::CapabilityAuthority::ReadOnly,
                issued_at_secs: BASE_TIME_SECS + GRANDCHILD_ISSUED_OFFSET_SECS,
                expires_at_secs: BASE_TIME_SECS + LEAF_TTL_SECS,
                remaining_depth: Some(LEAF_DEPTH_BUDGET),
            },
        )
        .expect("delegate leaf");

    let envelope = mneme_sync::encode_to_rcan_bridge(&leaf).expect("encode 3-hop chain");
    assert_eq!(envelope.proofs.len(), EXPECTED_TWO_PROOFS);
    assert_eq!(envelope.issuer, leaf_key.public());
    assert_eq!(envelope.audience, outsider_delegatee.public());
    assert_eq!(envelope.abilities.len(), 1);
    assert_eq!(
        envelope.abilities[0].ability,
        mneme_sync::RCAN_ABILITY_READ_ONLY
    );

    let wire = envelope.encode_json().expect("json encode");
    let decoded = mneme_sync::RcanBridgeEnvelope::decode_json(&wire).expect("json decode");
    let verified =
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &decoded,
            presenter: outsider_delegatee.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .expect("verify 3-hop chain");
    assert_eq!(verified.chain_depth, EXPECTED_THREE_HOPS);
    assert_eq!(
        verified.authority,
        mneme_sync::CapabilityAuthority::ReadOnly
    );

    // Tampering an intermediate proof link fails closed.
    let mut tampered_proof = decoded.clone();
    tampered_proof.proofs[1].abilities[0].ability = mneme_sync::RCAN_ABILITY_SYNC_PUSH.to_owned();
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &tampered_proof,
            presenter: outsider_delegatee.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // Leaf attenuated away SyncPull and project:beta; both must fail closed.
    let pull_attempt =
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &decoded,
            presenter: outsider_delegatee.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        });
    assert!(pull_attempt.is_err());

    let beta_attempt =
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &decoded,
            presenter: outsider_delegatee.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &beta,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        });
    assert!(beta_attempt.is_err());
}

#[test]
fn tampered_rcan_envelope_fields_fail_closed() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let peer_key = secret_key(KEY_SEED_LEAF);
    let outsider_key = secret_key(KEY_SEED_OUTSIDER);
    let roots = roots_of(&root_key);
    let revocations = mneme_sync::RevocationSet::new();
    let alpha = scope("alpha");

    let token = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: peer_key.public(),
            scope: single_scope("alpha"),
            authority: mneme_sync::CapabilityAuthority::ReadOnly,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant token");
    let valid_env = mneme_sync::encode_to_rcan_bridge(&token).expect("encode valid");

    // 1. Tampered abilities (escalate read-only -> sync-push).
    let mut env_abilities = valid_env.clone();
    env_abilities.abilities[0].ability = mneme_sync::RCAN_ABILITY_SYNC_PUSH.to_owned();
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_abilities,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 2. Tampered abilities + mutated mneme_token + recomputed digest (signature must still reject).
    let mut env_double_tamper = valid_env.clone();
    env_double_tamper.abilities[0].ability = mneme_sync::RCAN_ABILITY_SYNC_PUSH.to_owned();
    env_double_tamper.mneme_token.links[0].authority = mneme_sync::CapabilityAuthority::SyncPush;
    env_double_tamper.token_digest =
        mneme_sync::canonical_token_digest(&env_double_tamper.mneme_token)
            .expect("recompute digest");
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_double_tamper,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPush,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 3. Tampered exp.
    let mut env_exp = valid_env.clone();
    env_exp.expires_at_secs = env_exp.expires_at_secs.saturating_add(ROOT_TTL_SECS);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_exp,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 4. Tampered nbf.
    let mut env_nbf = valid_env.clone();
    env_nbf.not_before_secs = env_nbf.not_before_secs.saturating_sub(1);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_nbf,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 5. Tampered issuer (iss).
    let mut env_iss = valid_env.clone();
    env_iss.issuer = outsider_key.public();
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_iss,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 6. Tampered audience (aud).
    let mut env_aud = valid_env.clone();
    env_aud.audience = outsider_key.public();
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_aud,
            presenter: outsider_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 7. Tampered subject (sub).
    let mut env_sub = valid_env.clone();
    let other_vault_hex: String = OTHER_VAULT
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    env_sub.subject = format!("mneme:vault/{other_vault_hex}");
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_sub,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 8. Tampered token_digest and uppercase token_digest.
    let mut env_digest = valid_env.clone();
    env_digest.token_digest = "0".repeat(DIGEST_HEX_LEN);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_digest,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );
    let mut env_upper_digest = valid_env.clone();
    env_upper_digest.token_digest = valid_env.token_digest.to_ascii_uppercase();
    if env_upper_digest.token_digest != valid_env.token_digest {
        assert!(mneme_sync::decode_rcan_bridge_token(&env_upper_digest).is_err());
    }

    // 9. Tampered leaf token_id, parent_id, remaining_depth, and signature.
    let mut env_token_id = valid_env.clone();
    env_token_id.token_id = mneme_sync::TokenId::from_bytes([FORGED_LINK_BYTE; 16]);
    assert!(mneme_sync::decode_rcan_bridge_token(&env_token_id).is_err());

    let mut env_parent_id = valid_env.clone();
    env_parent_id.parent_id = Some(mneme_sync::TokenId::from_bytes([FORGED_LINK_BYTE; 16]));
    assert!(mneme_sync::decode_rcan_bridge_token(&env_parent_id).is_err());

    let mut env_depth = valid_env.clone();
    env_depth.remaining_depth = env_depth.remaining_depth.saturating_sub(1);
    assert!(mneme_sync::decode_rcan_bridge_token(&env_depth).is_err());

    let mut env_sig = valid_env.clone();
    env_sig.signature =
        mneme_sync::CapabilitySignature::from_iroh(iroh::Signature::from_bytes(&[0_u8; 64]));
    assert!(mneme_sync::decode_rcan_bridge_token(&env_sig).is_err());

    // 10. Uppercase subject vault hex, duplicate abilities, and unsorted abilities.
    let mut env_upper_sub = valid_env.clone();
    let test_vault_upper_hex: String = TEST_VAULT
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    env_upper_sub.subject = format!("mneme:vault/{test_vault_upper_hex}");
    assert!(mneme_sync::decode_rcan_bridge_token(&env_upper_sub).is_err());

    let mut env_dup_abilities = valid_env.clone();
    let first_ability = env_dup_abilities.abilities[0].clone();
    env_dup_abilities.abilities.push(first_ability);
    assert!(mneme_sync::decode_rcan_bridge_token(&env_dup_abilities).is_err());

    let two_scope_token = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: peer_key.public(),
            scope: mneme_sync::CapabilityScope::from_scopes([scope("alpha"), scope("beta")])
                .expect("two scopes"),
            authority: mneme_sync::CapabilityAuthority::ReadOnly,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant two-scope token");
    let mut env_unsorted_abilities =
        mneme_sync::encode_to_rcan_bridge(&two_scope_token).expect("encode two-scope");
    env_unsorted_abilities.abilities.reverse();
    assert!(mneme_sync::decode_rcan_bridge_token(&env_unsorted_abilities).is_err());

    // 11. Non-canonical wire JSON (trailing whitespace, uppercase hex, explicit null parentId,
    // and duplicate scope entries in mnemeToken) fails closed in decode_json.
    let canonical_wire = valid_env.encode_json().expect("encode canonical wire");
    let mut trailing_ws = canonical_wire.clone();
    trailing_ws.push(b' ');
    assert!(mneme_sync::RcanBridgeEnvelope::decode_json(&trailing_ws).is_err());

    let canonical_text = String::from_utf8(canonical_wire.clone()).expect("utf8 json");
    let sig_hex = valid_env.signature.to_hex();
    let upper_sig_text = canonical_text.replacen(&sig_hex, &sig_hex.to_ascii_uppercase(), 1);
    if upper_sig_text != canonical_text {
        assert!(mneme_sync::RcanBridgeEnvelope::decode_json(upper_sig_text.as_bytes()).is_err());
    }

    let mut null_parent_val = serde_json::to_value(&valid_env).expect("envelope json value");
    null_parent_val
        .as_object_mut()
        .expect("root json object")
        .insert("parentId".to_owned(), serde_json::Value::Null);
    let null_parent_bytes = serde_json::to_vec(&null_parent_val).expect("serialize null parentId");
    assert!(mneme_sync::RcanBridgeEnvelope::decode_json(&null_parent_bytes).is_err());

    let dup_scope_text = canonical_text.replacen(
        "\"scopes\":[\"project:alpha\"]",
        "\"scopes\":[\"project:alpha\",\"project:alpha\"]",
        1,
    );
    assert_ne!(dup_scope_text, canonical_text);
    assert!(mneme_sync::RcanBridgeEnvelope::decode_json(dup_scope_text.as_bytes()).is_err());
}

#[test]
fn wildcard_unknown_abilities_unsupported_version_and_oversized_envelopes_fail_closed() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let peer_key = secret_key(KEY_SEED_LEAF);
    let token = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: peer_key.public(),
            scope: single_scope("alpha"),
            authority: mneme_sync::CapabilityAuthority::ReadOnly,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant token");
    let valid_env = mneme_sync::encode_to_rcan_bridge(&token).expect("encode valid");

    for bad_ability in [
        "*",
        "mneme/*",
        "mneme/sync-*",
        "mneme/admin",
        "read-only",
        "",
    ] {
        let mut env = valid_env.clone();
        env.abilities[0].ability = bad_ability.to_owned();
        assert!(mneme_sync::decode_rcan_bridge_token(&env).is_err());
    }

    for bad_resource in [
        "*",
        "mneme:*",
        "mneme:vault/*/scope/project:alpha",
        &format!("{}/scope/*", valid_env.subject),
        "https://example.com/vault",
    ] {
        let mut env = valid_env.clone();
        env.abilities[0].resource = bad_resource.to_owned();
        assert!(mneme_sync::decode_rcan_bridge_token(&env).is_err());
    }

    for bad_version in ["mneme.rcan-bridge/v2", "rcan/0.4.1", ""] {
        let mut env = valid_env.clone();
        env.format_version = bad_version.to_owned();
        assert!(mneme_sync::decode_rcan_bridge_token(&env).is_err());
    }

    // Unknown JSON fields rejected fail-closed.
    let mut json_value = serde_json::to_value(&valid_env).expect("to json value");
    json_value
        .as_object_mut()
        .expect("json object")
        .insert("extra".to_owned(), serde_json::json!(true));
    let unknown_field_bytes = serde_json::to_vec(&json_value).expect("serialize extra");
    assert!(mneme_sync::RcanBridgeEnvelope::decode_json(&unknown_field_bytes).is_err());

    // Oversized wire JSON payload fails closed before deserialization.
    let oversized_len = usize::try_from(mneme_sync::MAX_RCAN_BRIDGE_ENVELOPE_BYTES)
        .expect("limit fits usize")
        .saturating_add(OVERSIZED_PAD_EXTRA_BYTES);
    let oversized_bytes = vec![b' '; oversized_len];
    let decode_err = mneme_sync::RcanBridgeEnvelope::decode_json(&oversized_bytes)
        .expect_err("oversized envelope must fail");
    assert!(matches!(
        decode_err,
        mneme_sync::Failure::SizeLimitExceeded { .. }
    ));

    // Oversized in-memory envelope fails closed in decode_rcan_bridge_token.
    let mut huge_env = valid_env;
    huge_env.abilities = vec![
        mneme_sync::RcanBridgeAbility {
            resource: format!("{}/scope/project:alpha", huge_env.subject),
            ability: mneme_sync::RCAN_ABILITY_READ_ONLY.to_owned(),
        };
        usize::try_from(mneme_sync::MAX_RCAN_BRIDGE_ABILITIES)
            .expect("abilities cap fits usize")
            .saturating_add(1)
    ];
    assert!(mneme_sync::decode_rcan_bridge_token(&huge_env).is_err());
}

#[test]
fn revoked_root_or_intermediate_delegator_dominates_via_gset_revocation() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let mid_key = secret_key(KEY_SEED_MID);
    let leaf_key = secret_key(KEY_SEED_LEAF);
    let outsider_key = secret_key(KEY_SEED_OUTSIDER);
    let roots = roots_of(&root_key);
    let alpha = scope("alpha");

    let root = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: mid_key.public(),
            scope: mneme_sync::CapabilityScope::wildcard(),
            authority: mneme_sync::CapabilityAuthority::SyncPush,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant root");

    let leaf = root
        .delegate(
            &mid_key,
            mneme_sync::DelegateRequest {
                subject: leaf_key.public(),
                scope: single_scope("alpha"),
                authority: mneme_sync::CapabilityAuthority::SyncPull,
                issued_at_secs: BASE_TIME_SECS + CHILD_ISSUED_OFFSET_SECS,
                expires_at_secs: BASE_TIME_SECS + MID_TTL_SECS,
                remaining_depth: Some(MID_DEPTH_BUDGET),
            },
        )
        .expect("delegate leaf");

    let envelope = mneme_sync::encode_to_rcan_bridge(&leaf).expect("encode chain");

    // Outsider revocation must NOT revoke the chain.
    let outsider_tomb = mneme_sync::RevocationTombstone::issue(
        &outsider_key,
        TEST_VAULT,
        leaf.root_id().expect("root id"),
        BASE_TIME_SECS + REVOKED_OFFSET_SECS,
        Some("forged-revocation"),
    )
    .expect("outsider tombstone");
    let mut outsider_set = mneme_sync::RevocationSet::new();
    let _ = outsider_set.insert(outsider_tomb).expect("insert outsider");
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: leaf_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &outsider_set,
        })
        .is_ok()
    );

    // Revoking root link dominates regardless of G-Set merge order.
    let root_tomb = mneme_sync::RevocationTombstone::issue(
        &root_key,
        TEST_VAULT,
        leaf.root_id().expect("root id"),
        BASE_TIME_SECS + REVOKED_OFFSET_SECS,
        Some("root-compromised"),
    )
    .expect("root tombstone");
    let mut root_rev_set = mneme_sync::RevocationSet::new();
    let _ = root_rev_set.insert(root_tomb).expect("insert root tomb");

    let mut merged_ab = outsider_set.clone();
    let _ = merged_ab.merge(&root_rev_set).expect("merge ab");
    let mut merged_ba = root_rev_set;
    let _ = merged_ba.merge(&outsider_set).expect("merge ba");
    assert_eq!(merged_ab, merged_ba);

    for rev_set in [&merged_ab, &merged_ba] {
        let err =
            mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
                envelope: &envelope,
                presenter: leaf_key.public(),
                expected_vault: TEST_VAULT,
                expected_scope: &alpha,
                required_authority: mneme_sync::CapabilityAuthority::SyncPull,
                now_secs: VERIFY_TIME_SECS,
                trusted_roots: &roots,
                revocations: rev_set,
            })
            .expect_err("root revocation must dominate");
        assert!(matches!(err, mneme_sync::Failure::CapabilityRevoked { .. }));
    }

    // Revoking the intermediate/leaf link by its delegator (`mid_key`) also dominates.
    let leaf_id = leaf.leaf().expect("leaf link").token_id;
    let mid_tomb = mneme_sync::RevocationTombstone::issue(
        &mid_key,
        TEST_VAULT,
        leaf_id,
        BASE_TIME_SECS + REVOKED_OFFSET_SECS,
        Some("leaf-revoked-by-delegator"),
    )
    .expect("mid tombstone");
    let mut mid_rev_set = mneme_sync::RevocationSet::new();
    let _ = mid_rev_set.insert(mid_tomb).expect("insert mid tomb");
    let err =
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: leaf_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &mid_rev_set,
        })
        .expect_err("intermediate delegator revocation must dominate");
    assert!(matches!(err, mneme_sync::Failure::CapabilityRevoked { .. }));
}

#[test]
fn signed_privilege_escalation_and_depth_violations_fail_closed() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let mid_key = secret_key(KEY_SEED_MID);
    let leaf_key = secret_key(KEY_SEED_LEAF);
    let roots = roots_of(&root_key);
    let revocations = mneme_sync::RevocationSet::new();
    let alpha = scope("alpha");
    let beta = scope("beta");

    let root = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: mid_key.public(),
            scope: single_scope("alpha"),
            authority: mneme_sync::CapabilityAuthority::ReadOnly,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant readonly root");
    let root_link = root.links[0].clone();

    // 1. ReadOnly delegating SyncPush with a real Ed25519 signature must fail kernel attenuation.
    let escalated_auth = mneme_sync::CapabilityToken {
        schema: mneme_sync::CAPABILITY_SCHEMA.to_owned(),
        links: vec![
            root_link.clone(),
            sign_raw_link(
                &mid_key,
                RawLinkSpec {
                    token_id: mneme_sync::TokenId::from_bytes([FORGED_LINK_BYTE; 16]),
                    parent_id: Some(root_link.token_id),
                    vault_id: TEST_VAULT,
                    subject: leaf_key.public(),
                    link_scope: single_scope("alpha"),
                    authority: mneme_sync::CapabilityAuthority::SyncPush,
                    issued_at_secs: BASE_TIME_SECS + CHILD_ISSUED_OFFSET_SECS,
                    expires_at_secs: BASE_TIME_SECS + MID_TTL_SECS,
                    remaining_depth: MID_DEPTH_BUDGET,
                },
            ),
        ],
    };
    let env_auth = mneme_sync::encode_to_rcan_bridge(&escalated_auth).expect("encode forged auth");
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_auth,
            presenter: leaf_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 2. Widening scope (Explicit(alpha) -> Wildcard and Explicit(alpha) -> Explicit(beta)).
    for widened_scope in [
        mneme_sync::CapabilityScope::wildcard(),
        single_scope("beta"),
    ] {
        let escalated_scope = mneme_sync::CapabilityToken {
            schema: mneme_sync::CAPABILITY_SCHEMA.to_owned(),
            links: vec![
                root_link.clone(),
                sign_raw_link(
                    &mid_key,
                    RawLinkSpec {
                        token_id: mneme_sync::TokenId::from_bytes([FORGED_LINK_BYTE; 16]),
                        parent_id: Some(root_link.token_id),
                        vault_id: TEST_VAULT,
                        subject: leaf_key.public(),
                        link_scope: widened_scope,
                        authority: mneme_sync::CapabilityAuthority::ReadOnly,
                        issued_at_secs: BASE_TIME_SECS + CHILD_ISSUED_OFFSET_SECS,
                        expires_at_secs: BASE_TIME_SECS + MID_TTL_SECS,
                        remaining_depth: MID_DEPTH_BUDGET,
                    },
                ),
            ],
        };
        let env_scope =
            mneme_sync::encode_to_rcan_bridge(&escalated_scope).expect("encode forged scope");
        assert!(
            mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
                envelope: &env_scope,
                presenter: leaf_key.public(),
                expected_vault: TEST_VAULT,
                expected_scope: &beta,
                required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
                now_secs: VERIFY_TIME_SECS,
                trusted_roots: &roots,
                revocations: &revocations,
            })
            .is_err()
        );
    }

    // 3. Cross-vault escalation inside delegated chain.
    let escalated_vault = mneme_sync::CapabilityToken {
        schema: mneme_sync::CAPABILITY_SCHEMA.to_owned(),
        links: vec![
            root_link.clone(),
            sign_raw_link(
                &mid_key,
                RawLinkSpec {
                    token_id: mneme_sync::TokenId::from_bytes([FORGED_LINK_BYTE; 16]),
                    parent_id: Some(root_link.token_id),
                    vault_id: OTHER_VAULT,
                    subject: leaf_key.public(),
                    link_scope: single_scope("alpha"),
                    authority: mneme_sync::CapabilityAuthority::ReadOnly,
                    issued_at_secs: BASE_TIME_SECS + CHILD_ISSUED_OFFSET_SECS,
                    expires_at_secs: BASE_TIME_SECS + MID_TTL_SECS,
                    remaining_depth: MID_DEPTH_BUDGET,
                },
            ),
        ],
    };
    let env_vault =
        mneme_sync::encode_to_rcan_bridge(&escalated_vault).expect("encode forged vault");
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &env_vault,
            presenter: leaf_key.public(),
            expected_vault: OTHER_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::ReadOnly,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // 4. Exceeding MAX_DELEGATION_DEPTH (9 links) fails closed on both encode and decode.
    let mut keys = Vec::new();
    let chain_len = usize::from(mneme_sync::MAX_DELEGATION_DEPTH).saturating_add(1);
    for idx in 0..=chain_len {
        let seed = u8::try_from(idx).expect("seed fits u8").saturating_add(1);
        keys.push(secret_key(seed));
    }
    let mut links = Vec::with_capacity(chain_len);
    let mut prev_id: Option<mneme_sync::TokenId> = None;
    for hop in 0..chain_len {
        let hop_byte = u8::try_from(hop).expect("hop fits u8").saturating_add(1);
        let token_id = mneme_sync::TokenId::from_bytes([hop_byte; 16]);
        let remaining = mneme_sync::MAX_DELEGATION_DEPTH.saturating_sub(hop_byte);
        let link = sign_raw_link(
            &keys[hop],
            RawLinkSpec {
                token_id,
                parent_id: prev_id,
                vault_id: TEST_VAULT,
                subject: keys[hop.saturating_add(1)].public(),
                link_scope: single_scope("alpha"),
                authority: mneme_sync::CapabilityAuthority::ReadOnly,
                issued_at_secs: BASE_TIME_SECS,
                expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
                remaining_depth: remaining,
            },
        );
        prev_id = Some(token_id);
        links.push(link);
    }
    let over_deep_token = mneme_sync::CapabilityToken {
        schema: mneme_sync::CAPABILITY_SCHEMA.to_owned(),
        links,
    };
    assert!(mneme_sync::encode_to_rcan_bridge(&over_deep_token).is_err());

    // Also prove decode rejects an envelope crafted with MAX_DELEGATION_DEPTH proofs (9 total).
    let valid_env = mneme_sync::encode_to_rcan_bridge(&root).expect("encode root");
    let mut over_deep_env = valid_env;
    let fake_proof = mneme_sync::RcanBridgeProofLink {
        token_id: over_deep_env.token_id,
        parent_id: over_deep_env.parent_id,
        issuer: over_deep_env.issuer,
        audience: over_deep_env.audience,
        subject: over_deep_env.subject.clone(),
        abilities: over_deep_env.abilities.clone(),
        not_before_secs: over_deep_env.not_before_secs,
        expires_at_secs: over_deep_env.expires_at_secs,
        remaining_depth: over_deep_env.remaining_depth,
        signature: over_deep_env.signature,
    };
    over_deep_env.proofs = vec![fake_proof; usize::from(mneme_sync::MAX_DELEGATION_DEPTH)];
    over_deep_env.mneme_token = over_deep_token;
    assert!(mneme_sync::decode_rcan_bridge_token(&over_deep_env).is_err());
}

#[test]
fn cross_vault_cross_scope_expiry_and_clock_skew_fail_closed() {
    let root_key = secret_key(KEY_SEED_ROOT);
    let peer_key = secret_key(KEY_SEED_LEAF);
    let outsider_key = secret_key(KEY_SEED_OUTSIDER);
    let roots = roots_of(&root_key);
    let revocations = mneme_sync::RevocationSet::new();
    let alpha = scope("alpha");
    let beta = scope("beta");

    let token = mneme_sync::CapabilityToken::grant(
        &root_key,
        mneme_sync::GrantRequest {
            vault_id: TEST_VAULT.to_owned(),
            subject: peer_key.public(),
            scope: single_scope("alpha"),
            authority: mneme_sync::CapabilityAuthority::SyncPull,
            issued_at_secs: BASE_TIME_SECS,
            expires_at_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            max_delegation_depth: ROOT_DEPTH_BUDGET,
        },
    )
    .expect("grant token");
    let envelope = mneme_sync::encode_to_rcan_bridge(&token).expect("encode envelope");

    // Cross-vault mismatch fails closed.
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: OTHER_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // Cross-scope mismatch fails closed with ScopeDenied.
    let scope_err =
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &beta,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .expect_err("wrong scope must fail");
    assert!(matches!(scope_err, mneme_sync::Failure::ScopeDenied { .. }));

    // Presenter impersonation fails closed.
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: outsider_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // Untrusted root fails closed.
    let untrusted_roots = roots_of(&outsider_key);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: VERIFY_TIME_SECS,
            trusted_roots: &untrusted_roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // Expired at exact boundary (`now_secs == expires_at_secs`) fails closed.
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: BASE_TIME_SECS + ROOT_TTL_SECS,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );

    // Future issuance within MAX_CLOCK_SKEW_SECS is accepted; beyond MAX_CLOCK_SKEW_SECS fails closed.
    let exact_skew_now = BASE_TIME_SECS.saturating_sub(mneme_sync::MAX_CLOCK_SKEW_SECS);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: exact_skew_now,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_ok()
    );
    let over_skew_now = exact_skew_now.saturating_sub(1);
    assert!(
        mneme_sync::decode_and_verify_rcan_bridge(&mneme_sync::RcanBridgeVerificationRequest {
            envelope: &envelope,
            presenter: peer_key.public(),
            expected_vault: TEST_VAULT,
            expected_scope: &alpha,
            required_authority: mneme_sync::CapabilityAuthority::SyncPull,
            now_secs: over_skew_now,
            trusted_roots: &roots,
            revocations: &revocations,
        })
        .is_err()
    );
}

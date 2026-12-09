//! Versioned fail-closed RCAN-shaped wire bridge codec for Mneme capabilities.
//!
//! Keeps [`super::CapabilityToken`] and `mneme_kernel::capability` as the sole
//! security authority while projecting delegation chains into a deterministic,
//! bounded RCAN-style envelope (`mneme.rcan-bridge/v1`). Every field of
//! [`RcanBridgeEnvelope`] is verified strictly equal to the Ed25519-signed
//! canonical Mneme token bytes before [`super::verify_capability`] executes.

/// Wire format version tag for the fail-closed Mneme RCAN bridge envelope.
pub const RCAN_BRIDGE_FORMAT_VERSION: &str = "mneme.rcan-bridge/v1";
/// Maximum serialized byte size of one [`RcanBridgeEnvelope`] (128 KiB).
pub const MAX_RCAN_BRIDGE_ENVELOPE_BYTES: u64 = 128 * 1024;
/// Maximum explicit ability entries permitted in one link of a bridge envelope.
pub const MAX_RCAN_BRIDGE_ABILITIES: u64 = 256;
/// Canonical RCAN ability string for [`super::CapabilityAuthority::ReadOnly`].
pub const RCAN_ABILITY_READ_ONLY: &str = "mneme/read-only";
/// Canonical RCAN ability string for [`super::CapabilityAuthority::SyncPull`].
pub const RCAN_ABILITY_SYNC_PULL: &str = "mneme/sync-pull";
/// Canonical RCAN ability string for [`super::CapabilityAuthority::SyncPush`].
pub const RCAN_ABILITY_SYNC_PUSH: &str = "mneme/sync-push";

const RCAN_VAULT_URI_PREFIX: &str = "mneme:vault/";
const RCAN_SCOPE_URI_INFIX: &str = "/scope/";
const RCAN_SCOPE_ALL_SEGMENT: &str = "all";
const TOKEN_DIGEST_DOMAIN: &[u8] = b"mneme.rcan-bridge.token-digest.v1\0";
const HEX_CHARS_PER_BYTE: usize = 2;
const HIGH_NIBBLE_SHIFT: u8 = 4;
const HEX_ALPHA_OFFSET: u8 = 10;

/// Canonical RCAN-style `(resource, ability)` descriptor mapped from Mneme
/// vault, scope, and authority fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RcanBridgeAbility {
    /// Canonical resource URI (`mneme:vault/<vault-hex>/scope/<scope-id>` or
    /// `mneme:vault/<vault-hex>/scope/all` for vault-bound wildcard scope).
    pub resource: String,
    /// Closed Mneme ability descriptor (`mneme/read-only`, `mneme/sync-pull`,
    /// or `mneme/sync-push`). Wildcards and unknown abilities fail closed.
    pub ability: String,
}

/// Canonical RCAN-style projection of one ancestor delegation proof link.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RcanBridgeProofLink {
    pub token_id: super::TokenId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<super::TokenId>,
    #[serde(rename = "iss")]
    pub issuer: iroh::EndpointId,
    #[serde(rename = "aud")]
    pub audience: iroh::EndpointId,
    #[serde(rename = "sub")]
    pub subject: String,
    pub abilities: Vec<RcanBridgeAbility>,
    #[serde(rename = "nbf")]
    pub not_before_secs: u64,
    #[serde(rename = "exp")]
    pub expires_at_secs: u64,
    pub remaining_depth: u8,
    pub signature: super::CapabilitySignature,
}

/// Versioned, bounded, fail-closed RCAN-shaped wire envelope wrapping a signed
/// Mneme [`super::CapabilityToken`] delegation chain.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RcanBridgeEnvelope {
    pub format_version: String,
    pub token_id: super::TokenId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<super::TokenId>,
    #[serde(rename = "iss")]
    pub issuer: iroh::EndpointId,
    #[serde(rename = "aud")]
    pub audience: iroh::EndpointId,
    #[serde(rename = "sub")]
    pub subject: String,
    pub abilities: Vec<RcanBridgeAbility>,
    #[serde(rename = "nbf")]
    pub not_before_secs: u64,
    #[serde(rename = "exp")]
    pub expires_at_secs: u64,
    pub remaining_depth: u8,
    pub signature: super::CapabilitySignature,
    /// Ancestor delegation links in root-to-parent order (empty for root grants).
    pub proofs: Vec<RcanBridgeProofLink>,
    /// Hex-encoded BLAKE3 digest of the canonical signed Mneme token bytes.
    pub token_digest: String,
    /// Authoritative signed Mneme capability chain cryptographically bound to
    /// every envelope field above.
    pub mneme_token: super::CapabilityToken,
}

impl RcanBridgeEnvelope {
    /// Deterministically serialize this envelope to canonical compact JSON,
    /// failing closed if it exceeds [`MAX_RCAN_BRIDGE_ENVELOPE_BYTES`].
    pub fn encode_json(&self) -> crate::error::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|error| {
            crate::error::Failure::CapabilityDenied(format!("encode RCAN bridge envelope: {error}"))
        })?;
        check_envelope_byte_bound(bytes.len() as u64)?;
        Ok(bytes)
    }

    /// Deserialize an [`RcanBridgeEnvelope`] from canonical compact JSON bytes,
    /// enforcing [`MAX_RCAN_BRIDGE_ENVELOPE_BYTES`], `deny_unknown_fields`, and
    /// exact canonical byte round-trip equality fail-closed.
    pub fn decode_json(bytes: &[u8]) -> crate::error::Result<Self> {
        check_envelope_byte_bound(bytes.len() as u64)?;
        let envelope: Self = serde_json::from_slice(bytes).map_err(|error| {
            crate::error::Failure::CapabilityDenied(format!("decode RCAN bridge envelope: {error}"))
        })?;
        if envelope.encode_json()? != bytes {
            return Err(crate::error::Failure::CapabilityDenied(
                "non-canonical RCAN bridge JSON encoding".to_owned(),
            ));
        }
        Ok(envelope)
    }
}

/// Inputs for fail-closed decoding and verification of an [`RcanBridgeEnvelope`].
pub struct RcanBridgeVerificationRequest<'a> {
    pub envelope: &'a RcanBridgeEnvelope,
    pub presenter: iroh::EndpointId,
    pub expected_vault: &'a str,
    pub expected_scope: &'a mneme_core::ScopeId,
    pub required_authority: super::CapabilityAuthority,
    pub now_secs: u64,
    pub trusted_roots: &'a std::collections::BTreeSet<iroh::EndpointId>,
    pub revocations: &'a super::RevocationSet,
}

/// Compute the deterministic domain-separated BLAKE3 digest (64 lowercase hex
/// chars) over every link's canonical signed bytes and Ed25519 signature.
pub fn canonical_token_digest(token: &super::CapabilityToken) -> crate::error::Result<String> {
    super::validate_token_envelope(token)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOKEN_DIGEST_DOMAIN);
    let link_count = u32::try_from(token.links.len()).map_err(|_| {
        crate::error::Failure::CapabilityDenied("capability link count overflow".to_owned())
    })?;
    hasher.update(&link_count.to_le_bytes());
    for link in &token.links {
        let link_bytes = super::canonical_link_bytes(link)?;
        let len = u32::try_from(link_bytes.len()).map_err(|_| {
            crate::error::Failure::CapabilityDenied(
                "canonical link payload exceeds u32 length".to_owned(),
            )
        })?;
        hasher.update(&len.to_le_bytes());
        hasher.update(&link_bytes);
        hasher.update(&link.signature.as_iroh().to_bytes());
    }
    let digest = hasher.finalize();
    Ok(super::encode_hex(digest.as_bytes()))
}

/// Project a Mneme [`super::CapabilityToken`] chain into a deterministic,
/// bounded [`RcanBridgeEnvelope`].
pub fn encode_to_rcan_bridge(
    token: &super::CapabilityToken,
) -> crate::error::Result<RcanBridgeEnvelope> {
    super::validate_token_envelope(token)?;
    check_mneme_token_byte_bound(token)?;
    let mut projected = Vec::with_capacity(token.links.len());
    for link in &token.links {
        projected.push(project_link_to_rcan(link)?);
    }
    let leaf = projected.pop().ok_or_else(|| {
        crate::error::Failure::CapabilityDenied("capability token has no leaf link".to_owned())
    })?;
    let token_digest = canonical_token_digest(token)?;
    let envelope = RcanBridgeEnvelope {
        format_version: RCAN_BRIDGE_FORMAT_VERSION.to_owned(),
        token_id: leaf.token_id,
        parent_id: leaf.parent_id,
        issuer: leaf.issuer,
        audience: leaf.audience,
        subject: leaf.subject,
        abilities: leaf.abilities,
        not_before_secs: leaf.not_before_secs,
        expires_at_secs: leaf.expires_at_secs,
        remaining_depth: leaf.remaining_depth,
        signature: leaf.signature,
        proofs: projected,
        token_digest,
        mneme_token: token.clone(),
    };
    let _encoded = envelope.encode_json()?;
    Ok(envelope)
}

/// Strictly decode an [`RcanBridgeEnvelope`] back into its authoritative
/// [`super::CapabilityToken`], failing closed on version mismatch, size
/// overflow, wildcard/unknown abilities, digest mismatch, or any divergence
/// between envelope fields and the signed Mneme payload.
pub fn decode_rcan_bridge_token(
    envelope: &RcanBridgeEnvelope,
) -> crate::error::Result<super::CapabilityToken> {
    if envelope.format_version != RCAN_BRIDGE_FORMAT_VERSION {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "unsupported RCAN bridge format version '{}'",
            envelope.format_version
        )));
    }
    let _encoded = envelope.encode_json()?;
    let max_proofs = usize::from(super::MAX_DELEGATION_DEPTH).saturating_sub(1);
    if envelope.proofs.len() > max_proofs {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "RCAN bridge proof count {} exceeds maximum {max_proofs}",
            envelope.proofs.len()
        )));
    }
    validate_rcan_subject_and_abilities(&envelope.subject, &envelope.abilities)?;
    for proof in &envelope.proofs {
        validate_rcan_subject_and_abilities(&proof.subject, &proof.abilities)?;
    }

    super::validate_token_envelope(&envelope.mneme_token)?;
    check_mneme_token_byte_bound(&envelope.mneme_token)?;

    let expected_chain_len = envelope.proofs.len().saturating_add(1);
    if envelope.mneme_token.links.len() != expected_chain_len {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "RCAN bridge chain length {} does not match signed token links {}",
            expected_chain_len,
            envelope.mneme_token.links.len()
        )));
    }

    let expected_digest = canonical_token_digest(&envelope.mneme_token)?;
    if envelope.token_digest != expected_digest {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge token_digest does not match canonical Mneme token".to_owned(),
        ));
    }

    for (index, (proof, signed_link)) in envelope
        .proofs
        .iter()
        .zip(envelope.mneme_token.links.iter())
        .enumerate()
    {
        let expected_proof = project_link_to_rcan(signed_link)?;
        if proof != &expected_proof {
            return Err(crate::error::Failure::CapabilityDenied(format!(
                "RCAN bridge proof link {index} does not match signed Mneme link {}",
                signed_link.token_id
            )));
        }
    }

    let signed_leaf = envelope.mneme_token.leaf().ok_or_else(|| {
        crate::error::Failure::CapabilityDenied("signed Mneme token has no leaf link".to_owned())
    })?;
    let expected_leaf = project_link_to_rcan(signed_leaf)?;
    verify_leaf_projection_match(envelope, &expected_leaf)?;
    Ok(envelope.mneme_token.clone())
}

/// Decode an [`RcanBridgeEnvelope`] and run the authoritative Mneme offline
/// capability verification (Ed25519 signatures, `mneme_kernel::capability`
/// attenuation non-escalation, delegation depth & clock-skew bounds, G-Set
/// [`super::RevocationSet`] tombstone dominance, and vault/scope containment).
pub fn decode_and_verify_rcan_bridge(
    request: &RcanBridgeVerificationRequest<'_>,
) -> crate::error::Result<super::VerifiedCapability> {
    let token = decode_rcan_bridge_token(request.envelope)?;
    super::verify_capability(&super::VerificationRequest {
        token: &token,
        presenter: request.presenter,
        vault_id: request.expected_vault,
        scope: request.expected_scope,
        required_authority: request.required_authority,
        now_secs: request.now_secs,
        trusted_roots: request.trusted_roots,
        revocations: request.revocations,
    })
}

fn verify_leaf_projection_match(
    envelope: &RcanBridgeEnvelope,
    expected: &RcanBridgeProofLink,
) -> crate::error::Result<()> {
    if envelope.token_id != expected.token_id {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge token_id does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.parent_id != expected.parent_id {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge parent_id does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.issuer != expected.issuer {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge issuer (iss) does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.audience != expected.audience {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge audience (aud) does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.subject != expected.subject {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge subject (sub) does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.abilities != expected.abilities {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge abilities do not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.not_before_secs != expected.not_before_secs {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge not-before (nbf) does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.expires_at_secs != expected.expires_at_secs {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge expiration (exp) does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.remaining_depth != expected.remaining_depth {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge remaining_depth does not match signed Mneme leaf".to_owned(),
        ));
    }
    if envelope.signature != expected.signature {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge signature does not match signed Mneme leaf".to_owned(),
        ));
    }
    Ok(())
}

fn project_link_to_rcan(link: &super::CapabilityLink) -> crate::error::Result<RcanBridgeProofLink> {
    super::validate_vault_id(&link.vault_id)?;
    link.scope.validate()?;
    let vault_hex = super::encode_hex(link.vault_id.as_bytes());
    let subject = format!("{RCAN_VAULT_URI_PREFIX}{vault_hex}");
    let ability_name = authority_to_rcan_ability(link.authority).to_owned();
    let abilities = match &link.scope {
        super::CapabilityScope::Wildcard => vec![RcanBridgeAbility {
            resource: format!(
                "{RCAN_VAULT_URI_PREFIX}{vault_hex}{RCAN_SCOPE_URI_INFIX}{RCAN_SCOPE_ALL_SEGMENT}"
            ),
            ability: ability_name,
        }],
        super::CapabilityScope::Scopes(scopes) => {
            if (scopes.len() as u64) > MAX_RCAN_BRIDGE_ABILITIES {
                return Err(crate::error::Failure::CapabilityDenied(format!(
                    "capability scope count {} exceeds RCAN bridge bound {MAX_RCAN_BRIDGE_ABILITIES}",
                    scopes.len()
                )));
            }
            scopes
                .iter()
                .map(|scope| RcanBridgeAbility {
                    resource: format!(
                        "{RCAN_VAULT_URI_PREFIX}{vault_hex}{RCAN_SCOPE_URI_INFIX}{scope}"
                    ),
                    ability: ability_name.clone(),
                })
                .collect()
        }
    };
    Ok(RcanBridgeProofLink {
        token_id: link.token_id,
        parent_id: link.parent_id,
        issuer: link.issuer,
        audience: link.subject,
        subject,
        abilities,
        not_before_secs: link.issued_at_secs,
        expires_at_secs: link.expires_at_secs,
        remaining_depth: link.remaining_depth,
        signature: link.signature,
    })
}

fn authority_to_rcan_ability(authority: super::CapabilityAuthority) -> &'static str {
    match authority {
        super::CapabilityAuthority::ReadOnly => RCAN_ABILITY_READ_ONLY,
        super::CapabilityAuthority::SyncPull => RCAN_ABILITY_SYNC_PULL,
        super::CapabilityAuthority::SyncPush => RCAN_ABILITY_SYNC_PUSH,
    }
}

fn parse_rcan_ability(text: &str) -> crate::error::Result<super::CapabilityAuthority> {
    if text.contains('*') {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "wildcard RCAN ability '{text}' is forbidden"
        )));
    }
    match text {
        RCAN_ABILITY_READ_ONLY => Ok(super::CapabilityAuthority::ReadOnly),
        RCAN_ABILITY_SYNC_PULL => Ok(super::CapabilityAuthority::SyncPull),
        RCAN_ABILITY_SYNC_PUSH => Ok(super::CapabilityAuthority::SyncPush),
        other => Err(crate::error::Failure::CapabilityDenied(format!(
            "unknown RCAN ability '{other}'"
        ))),
    }
}

fn parse_rcan_subject_vault_id(subject: &str) -> crate::error::Result<String> {
    if subject.contains('*') {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "wildcard RCAN subject '{subject}' is forbidden"
        )));
    }
    let vault_hex = subject.strip_prefix(RCAN_VAULT_URI_PREFIX).ok_or_else(|| {
        crate::error::Failure::CapabilityDenied(format!(
            "invalid RCAN subject URI '{subject}' (expected {RCAN_VAULT_URI_PREFIX}<vault-hex>)"
        ))
    })?;
    decode_canonical_vault_hex(vault_hex)
}

fn validate_rcan_subject_and_abilities(
    subject: &str,
    abilities: &[RcanBridgeAbility],
) -> crate::error::Result<()> {
    let expected_vault = parse_rcan_subject_vault_id(subject)?;
    if abilities.is_empty() {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge abilities list must not be empty".to_owned(),
        ));
    }
    if (abilities.len() as u64) > MAX_RCAN_BRIDGE_ABILITIES {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "RCAN bridge abilities count {} exceeds maximum {MAX_RCAN_BRIDGE_ABILITIES}",
            abilities.len()
        )));
    }

    let mut seen_authority: Option<super::CapabilityAuthority> = None;
    let mut seen_scopes = std::collections::BTreeSet::new();
    let mut saw_all_scope = false;
    let mut previous_resource: Option<&str> = None;

    for entry in abilities {
        let authority = parse_rcan_ability(&entry.ability)?;
        match seen_authority {
            None => seen_authority = Some(authority),
            Some(existing) if existing != authority => {
                return Err(crate::error::Failure::CapabilityDenied(
                    "RCAN bridge link mixes distinct capability authorities".to_owned(),
                ));
            }
            Some(_) => {}
        }
        let (resource_vault, scope_segment) = parse_rcan_resource(&entry.resource)?;
        if resource_vault != expected_vault {
            return Err(crate::error::Failure::CapabilityDenied(
                "RCAN bridge ability resource vault does not match subject".to_owned(),
            ));
        }
        if let Some(prev) = previous_resource
            && entry.resource.as_str() <= prev
        {
            return Err(crate::error::Failure::CapabilityDenied(
                "RCAN bridge abilities must be strictly sorted and deduplicated".to_owned(),
            ));
        }
        previous_resource = Some(entry.resource.as_str());

        if scope_segment == RCAN_SCOPE_ALL_SEGMENT {
            saw_all_scope = true;
        } else {
            let parsed = crate::protocol::parse_scope_id(scope_segment).map_err(|error| {
                crate::error::Failure::CapabilityDenied(format!(
                    "invalid RCAN resource scope '{scope_segment}': {error}"
                ))
            })?;
            if parsed.to_string() != scope_segment {
                return Err(crate::error::Failure::CapabilityDenied(format!(
                    "non-canonical RCAN resource scope '{scope_segment}'"
                )));
            }
            seen_scopes.insert(scope_segment.to_owned());
        }
    }

    if saw_all_scope && !seen_scopes.is_empty() {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN bridge link cannot combine vault-all scope with explicit scopes".to_owned(),
        ));
    }
    Ok(())
}

fn parse_rcan_resource(resource: &str) -> crate::error::Result<(String, &str)> {
    if resource.contains('*') {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "wildcard RCAN resource '{resource}' is forbidden"
        )));
    }
    let rest = resource
        .strip_prefix(RCAN_VAULT_URI_PREFIX)
        .ok_or_else(|| {
            crate::error::Failure::CapabilityDenied(format!(
                "invalid RCAN resource URI '{resource}'"
            ))
        })?;
    let (vault_hex, scope_segment) = rest.split_once(RCAN_SCOPE_URI_INFIX).ok_or_else(|| {
        crate::error::Failure::CapabilityDenied(format!(
            "RCAN resource URI '{resource}' missing '{RCAN_SCOPE_URI_INFIX}'"
        ))
    })?;
    let vault_id = decode_canonical_vault_hex(vault_hex)?;
    if scope_segment.is_empty() || scope_segment.contains('/') {
        return Err(crate::error::Failure::CapabilityDenied(format!(
            "invalid RCAN resource scope segment '{scope_segment}'"
        )));
    }
    Ok((vault_id, scope_segment))
}

fn decode_canonical_vault_hex(hex: &str) -> crate::error::Result<String> {
    let raw = hex.as_bytes();
    let (pairs, remainder) = raw.as_chunks::<HEX_CHARS_PER_BYTE>();
    if pairs.is_empty() || !remainder.is_empty() {
        return Err(crate::error::Failure::CapabilityDenied(
            "RCAN vault hex identifier must be non-empty even-length lowercase hex".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[high_char, low_char] in pairs {
        let (Some(hi), Some(lo)) = (
            lowercase_hex_nibble(high_char),
            lowercase_hex_nibble(low_char),
        ) else {
            return Err(crate::error::Failure::CapabilityDenied(
                "RCAN vault hex identifier must contain only lowercase hex digits".to_owned(),
            ));
        };
        out.push((hi << HIGH_NIBBLE_SHIFT) | lo);
    }
    let vault_id = String::from_utf8(out).map_err(|_| {
        crate::error::Failure::CapabilityDenied(
            "RCAN vault hex identifier is not valid UTF-8".to_owned(),
        )
    })?;
    super::validate_vault_id(&vault_id).map_err(|error| {
        crate::error::Failure::CapabilityDenied(format!("invalid RCAN vault id: {error}"))
    })?;
    Ok(vault_id)
}

const fn lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => match byte.checked_sub(b'a') {
            Some(offset) => offset.checked_add(HEX_ALPHA_OFFSET),
            None => None,
        },
        _ => None,
    }
}

fn check_envelope_byte_bound(actual_bytes: u64) -> crate::error::Result<()> {
    if actual_bytes > MAX_RCAN_BRIDGE_ENVELOPE_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes,
            limit_bytes: MAX_RCAN_BRIDGE_ENVELOPE_BYTES,
        });
    }
    Ok(())
}

fn check_mneme_token_byte_bound(token: &super::CapabilityToken) -> crate::error::Result<()> {
    let encoded = serde_json::to_vec(token).map_err(|error| {
        crate::error::Failure::CapabilityDenied(format!("encode Mneme capability token: {error}"))
    })?;
    if encoded.len() as u64 > super::MAX_CAPABILITY_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: encoded.len() as u64,
            limit_bytes: super::MAX_CAPABILITY_BYTES,
        });
    }
    Ok(())
}

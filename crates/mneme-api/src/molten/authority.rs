//! Fail-closed Basalt/UCAN capability verification and mapping onto Mneme
//! [`mneme_memory::Access`] and [`mneme_memory::ScopeAdmissionRegistry`].
//!
//! Every check runs BEFORE any workspace store read or write executes:
//! - Expired, not-yet-valid, or revoked UCAN grants are refused.
//! - Local UID (`SO_PEERCRED`) mismatches are refused.
//! - Over-scoped requests (any scope outside the grant's allowlist) are refused.
//! - Under-authorized operations (insufficient capability class or unlisted
//!   operation) are refused.
//! - Strict non-promotion is enforced: `record` on `mneme.epistemic.v1` can only
//!   land `Proposed` records unless an explicit `mutate(scope)` grant invokes
//!   `accept` / `revise`.
//! - Policy overrides are validated through `mneme_memory::ScopeAdmissionRegistry`
//!   (`mneme_kernel::scope_policy`), so `HumanGated` scopes can never be bypassed.

use std::collections::{BTreeMap, BTreeSet};

use super::descriptors::{
    MnemeFabricPortRegistry, PORT_DATALOG_V1, PORT_DOC_V1, PORT_EPISTEMIC_V1, PORT_RECALL_V1,
    PORT_RETENTION_V1, is_valid_blake3_ref,
};

/// Capability class carried by a Basalt/UCAN grant for Mneme fabric ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UcanCapabilityClass {
    /// Read-only access (`read-only(scope)`).
    ReadOnly,
    /// Candidate proposal authority (`propose(scope)`): strictly non-promoting.
    Propose,
    /// Direct mutation / human-reviewed acceptance authority (`mutate(scope)`).
    Mutate,
    /// Hard-forgetting and retention-barrier authority (`retain(scope)`).
    Retain,
}

impl UcanCapabilityClass {
    /// Canonical Preserves token string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only(scope)",
            Self::Propose => "propose(scope)",
            Self::Mutate => "mutate(scope)",
            Self::Retain => "retain(scope)",
        }
    }

    /// Whether `self` satisfies a required minimum capability class.
    ///
    /// Notice `Retain` is NOT a superset of `Mutate` and `Mutate` is NOT a
    /// superset of `Retain`: destructive retention authority is strictly
    /// separated from regular document/belief mutation.
    pub const fn satisfies(self, required: Self) -> bool {
        match required {
            Self::ReadOnly => matches!(self, Self::ReadOnly | Self::Propose | Self::Mutate),
            Self::Propose => matches!(self, Self::Propose | Self::Mutate),
            Self::Mutate => matches!(self, Self::Mutate),
            Self::Retain => matches!(self, Self::Retain),
        }
    }
}

/// Verified Basalt/UCAN capability grant presented to `mneme-memory-ext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasaltUcanGrant {
    /// Canonical BLAKE3 reference (`blake3:<64-hex>`) of the signed UCAN token.
    pub grant_ref: String,
    /// Issuer principal DID or key reference.
    pub issuer: String,
    /// Audience / principal invoking the port.
    pub audience: String,
    /// Optional kernel `SO_PEERCRED` UID bound by `LocalPersonalNode` delegation.
    pub bound_uid: Option<u32>,
    /// Target fabric port ID (`mneme.*.v1`).
    pub port_id: String,
    /// Exact admitted port version (`1.0.0`).
    pub port_version: String,
    /// Exact admitted implementation profile.
    pub implementation_profile: String,
    /// Explicit set of allowed operations on `port_id`.
    pub operations: BTreeSet<String>,
    /// Explicit set of authorized scopes (never wildcard).
    pub scopes: BTreeSet<mneme_core::ScopeId>,
    /// Capability class granted by this UCAN token.
    pub capability_class: UcanCapabilityClass,
    /// Inclusive start logical tick.
    pub not_before_tick: u64,
    /// Exclusive expiry logical tick (`now_tick >= expires_at_tick` is expired).
    pub expires_at_tick: u64,
    /// Optional per-scope opt-in admission policy overrides (strictly validated
    /// through `mneme_memory::ScopeAdmissionRegistry` / `mneme_kernel`).
    pub scope_policy_overrides:
        BTreeMap<mneme_core::ScopeId, mneme_kernel::scope_policy::AdmissionPolicy>,
}

/// Set of revoked UCAN grants and revoked issuers checked fail-closed on every call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationSet {
    revoked_grants: BTreeSet<String>,
    revoked_issuers: BTreeSet<String>,
}

impl RevocationSet {
    /// Empty revocation set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Revoke one exact UCAN grant reference.
    pub fn revoke_grant(&mut self, grant_ref: impl Into<String>) {
        self.revoked_grants.insert(grant_ref.into());
    }

    /// Revoke all grants issued by `issuer`.
    pub fn revoke_issuer(&mut self, issuer: impl Into<String>) {
        self.revoked_issuers.insert(issuer.into());
    }

    /// Whether `grant` is revoked directly or via its issuer.
    pub fn is_revoked(&self, grant: &BasaltUcanGrant) -> bool {
        self.revoked_grants.contains(&grant.grant_ref)
            || self.revoked_issuers.contains(&grant.issuer)
    }
}

/// Caller invocation envelope validated before touching the workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortInvocationRequest {
    pub port_id: String,
    pub port_version: String,
    pub implementation_profile: String,
    pub operation: String,
    pub requested_scopes: BTreeSet<mneme_core::ScopeId>,
    /// When `true` on `mneme.epistemic.v1::record`, requests direct promotion
    /// beyond `Proposed` — always refused fail-closed by strict non-promotion.
    pub requests_direct_promotion: bool,
}

/// Fail-closed refusal reasons for Basalt/UCAN authorization.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    #[error("malformed UCAN grant reference `{0}`")]
    MalformedGrantRef(String),
    #[error("UCAN issuer and audience must be non-empty")]
    EmptyPrincipal,
    #[error("UCAN grant `{0}` has been revoked")]
    Revoked(String),
    #[error("UCAN grant is not valid before logical tick {not_before_tick} (current: {now_tick})")]
    NotYetValid { now_tick: u64, not_before_tick: u64 },
    #[error("UCAN grant expired at logical tick {expires_at_tick} (current: {now_tick})")]
    Expired { now_tick: u64, expires_at_tick: u64 },
    #[error("SO_PEERCRED UID mismatch: grant bound to {expected}, observed {observed:?}")]
    UidMismatch {
        expected: u32,
        observed: Option<u32>,
    },
    #[error("request targets port `{requested}`, but UCAN grant covers `{granted}`")]
    PortMismatch { requested: String, granted: String },
    #[error("port descriptor validation failed: {0}")]
    Descriptor(#[from] super::descriptors::DescriptorError),
    #[error("operation `{operation}` is not permitted by UCAN grant on `{port_id}`")]
    OperationDenied { port_id: String, operation: String },
    #[error("operation `{operation}` requires `{required}`, but UCAN grant provides `{granted}`")]
    InsufficientCapability {
        operation: String,
        required: &'static str,
        granted: &'static str,
    },
    #[error(
        "strict non-promotion violation: `mneme.epistemic.v1::record` may only emit Proposed records"
    )]
    NonPromotionViolation,
    #[error("request or UCAN grant must specify at least one explicit scope")]
    EmptyScopes,
    #[error("requested scope `{0}` is outside the UCAN grant allowlist")]
    OverScoped(String),
    #[error("scope policy override for `{scope}` rejected by kernel policy: {detail}")]
    ScopePolicyRejected { scope: String, detail: String },
}

/// Verified, fail-closed authorization context ready to construct a scoped
/// Mneme engine invocation.
///
/// Notice `access` is ALWAYS [`mneme_memory::Access::Scopes`] (never `Operator`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedInvocation {
    pub grant_ref: String,
    pub principal: String,
    pub port_id: String,
    pub operation: String,
    pub capability_class: UcanCapabilityClass,
    pub granted_scopes: BTreeSet<mneme_core::ScopeId>,
    pub access: mneme_memory::Access,
    pub scope_policies: mneme_memory::ScopeAdmissionRegistry,
}

/// Minimum capability class required by each `(port_id, operation)` pair.
pub fn required_capability_for(port_id: &str, operation: &str) -> Option<UcanCapabilityClass> {
    match (port_id, operation) {
        (PORT_RECALL_V1, "recall" | "compile_context" | "explain" | "resume") => {
            Some(UcanCapabilityClass::ReadOnly)
        }
        (
            PORT_EPISTEMIC_V1,
            "audit_warrant"
            | "lineage"
            | "calibration"
            | "regime_status"
            | "check_bounds"
            | "plan_experiments"
            | "causal_audit"
            | "decompose_disagreement"
            | "direction_context",
        ) => Some(UcanCapabilityClass::ReadOnly),
        (PORT_EPISTEMIC_V1, "record") => Some(UcanCapabilityClass::Propose),
        (PORT_EPISTEMIC_V1, "accept" | "revise") => Some(UcanCapabilityClass::Mutate),
        (PORT_DATALOG_V1, "query" | "blast_radius" | "repl_eval" | "reason_prolog") => {
            Some(UcanCapabilityClass::ReadOnly)
        }
        (PORT_DOC_V1, "open" | "history_page") => Some(UcanCapabilityClass::ReadOnly),
        (PORT_DOC_V1, "save_draft" | "commit_doc" | "rename" | "import") => {
            Some(UcanCapabilityClass::Mutate)
        }
        (PORT_RETENTION_V1, "retract" | "forget" | "barrier_status" | "cleanup_resume") => {
            Some(UcanCapabilityClass::Retain)
        }
        _ => None,
    }
}

/// Verify a Basalt/UCAN grant and map it fail-closed onto Mneme's
/// [`mneme_memory::Access`] and [`mneme_memory::ScopeAdmissionRegistry`].
pub fn authorize_invocation(
    registry: &MnemeFabricPortRegistry,
    revocations: &RevocationSet,
    grant: &BasaltUcanGrant,
    request: &PortInvocationRequest,
    now_tick: u64,
    peer_uid: Option<u32>,
) -> Result<AuthorizedInvocation, AuthorityError> {
    if !is_valid_blake3_ref(&grant.grant_ref) {
        return Err(AuthorityError::MalformedGrantRef(grant.grant_ref.clone()));
    }
    if grant.issuer.trim().is_empty() || grant.audience.trim().is_empty() {
        return Err(AuthorityError::EmptyPrincipal);
    }
    if revocations.is_revoked(grant) {
        return Err(AuthorityError::Revoked(grant.grant_ref.clone()));
    }
    if grant.expires_at_tick <= grant.not_before_tick || now_tick >= grant.expires_at_tick {
        return Err(AuthorityError::Expired {
            now_tick,
            expires_at_tick: grant.expires_at_tick,
        });
    }
    if now_tick < grant.not_before_tick {
        return Err(AuthorityError::NotYetValid {
            now_tick,
            not_before_tick: grant.not_before_tick,
        });
    }
    if let Some(expected_uid) = grant.bound_uid
        && peer_uid != Some(expected_uid)
    {
        return Err(AuthorityError::UidMismatch {
            expected: expected_uid,
            observed: peer_uid,
        });
    }
    if grant.port_id != request.port_id
        || grant.port_version != request.port_version
        || grant.implementation_profile != request.implementation_profile
    {
        return Err(AuthorityError::PortMismatch {
            requested: format!(
                "{}@{}/{}",
                request.port_id, request.port_version, request.implementation_profile
            ),
            granted: format!(
                "{}@{}/{}",
                grant.port_id, grant.port_version, grant.implementation_profile
            ),
        });
    }

    // Validate against the canonical fabric-port-descriptor-v1 registry.
    let _descriptor = registry.resolve_operation(
        &request.port_id,
        &request.port_version,
        &request.implementation_profile,
        &request.operation,
    )?;

    if !grant.operations.contains(&request.operation) {
        return Err(AuthorityError::OperationDenied {
            port_id: request.port_id.clone(),
            operation: request.operation.clone(),
        });
    }

    let required =
        required_capability_for(&request.port_id, &request.operation).ok_or_else(|| {
            AuthorityError::OperationDenied {
                port_id: request.port_id.clone(),
                operation: request.operation.clone(),
            }
        })?;
    if !grant.capability_class.satisfies(required) {
        return Err(AuthorityError::InsufficientCapability {
            operation: request.operation.clone(),
            required: required.as_str(),
            granted: grant.capability_class.as_str(),
        });
    }

    if request.port_id == PORT_EPISTEMIC_V1
        && request.operation == "record"
        && request.requests_direct_promotion
    {
        return Err(AuthorityError::NonPromotionViolation);
    }

    if grant.scopes.is_empty() || request.requested_scopes.is_empty() {
        return Err(AuthorityError::EmptyScopes);
    }
    for scope in &request.requested_scopes {
        if !grant.scopes.contains(scope) {
            return Err(AuthorityError::OverScoped(scope.to_string()));
        }
    }

    let mut scope_policies = mneme_memory::ScopeAdmissionRegistry::new();
    for (scope, policy) in &grant.scope_policy_overrides {
        if !grant.scopes.contains(scope) {
            return Err(AuthorityError::OverScoped(scope.to_string()));
        }
        if request.requested_scopes.contains(scope) {
            scope_policies
                .set_policy(scope.clone(), *policy)
                .map_err(|error| AuthorityError::ScopePolicyRejected {
                    scope: scope.to_string(),
                    detail: error.to_string(),
                })?;
        }
    }

    let access = mneme_memory::Access::scopes(request.requested_scopes.iter().cloned());
    Ok(AuthorizedInvocation {
        grant_ref: grant.grant_ref.clone(),
        principal: grant.audience.clone(),
        port_id: request.port_id.clone(),
        operation: request.operation.clone(),
        capability_class: grant.capability_class,
        granted_scopes: request.requested_scopes.clone(),
        access,
        scope_policies,
    })
}

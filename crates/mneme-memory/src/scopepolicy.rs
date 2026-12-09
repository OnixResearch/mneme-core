//! Policy-tiered scope admission for `working:`/`agent:` vs `human-gated` scopes.
//!
//! Canonical scopes (`ScopeTier::HumanGated`) ALWAYS require explicit human
//! review. Opt-in `working:` and `agent:` scopes (`ScopeTier::WorkingAgent`)
//! may configure an [`mneme_kernel::scope_policy::AdmissionPolicy`] through
//! [`ScopeAdmissionRegistry`] and admit eligible candidate claims with an
//! attributed policy [`crate::model::DecisionView`] carrying explicit
//! `policy-admitted`, `policy-version`, and `policy-criteria` provenance.
//!
//! Every policy decision and cross-tier promotion check delegates directly to
//! the formally verified kernel functions in [`mneme_kernel::scope_policy`].

/// Payload key marking an attributed decision as automated policy admission.
pub const POLICY_ADMITTED_KEY: &str = "policy-admitted";

/// Payload key recording the positive policy version bound to a policy decision.
pub const POLICY_VERSION_KEY: &str = "policy-version";

/// Payload key recording the matched admission criteria symbols on a policy decision.
pub const POLICY_CRITERIA_KEY: &str = "policy-criteria";

/// Payload key identifying a verified deterministic extractor on a candidate assertion.
pub const DETERMINISTIC_EXTRACTOR_KEY: &str = "deterministic-extractor";

/// Payload key linking a cross-tier promoted assertion to its source assertion record.
pub const PROMOTED_FROM_KEY: &str = "promoted-from";

const WORKING_PREFIX: &str = "working:";
const AGENT_PREFIX: &str = "agent:";
const TASK_WORKING_PREFIX: &str = "task:working:";
const WORKSPACE_WORKING_PREFIX: &str = "workspace:working:";

/// One satisfied criterion that authorized policy-tiered admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyCriterion {
    /// Candidate was produced by a verified deterministic extractor.
    DeterministicExtractor,
    /// Candidate is backed by an observed, verified tool outcome episode.
    VerifiedToolOutcome,
    /// Candidate met the minimum independent root-source count.
    IndependentRoots,
}

impl PolicyCriterion {
    /// Stable Preserves symbol for this criterion.
    pub const fn symbol(self) -> &'static str {
        match self {
            PolicyCriterion::DeterministicExtractor => "deterministic-extractor",
            PolicyCriterion::VerifiedToolOutcome => "verified-tool-outcome",
            PolicyCriterion::IndependentRoots => "independent-roots",
        }
    }

    /// Parse a criterion symbol stored in a decision payload.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "deterministic-extractor" => Some(PolicyCriterion::DeterministicExtractor),
            "verified-tool-outcome" => Some(PolicyCriterion::VerifiedToolOutcome),
            "independent-roots" => Some(PolicyCriterion::IndependentRoots),
            _ => None,
        }
    }
}

/// Explicit provenance metadata carried by a policy-admitted acceptance decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAdmissionProvenance {
    /// Positive version of the active policy that authorized admission.
    pub policy_version: u32,
    /// Non-empty set of criteria satisfied at admission time.
    pub criteria: Vec<PolicyCriterion>,
}

/// Deterministically classify a typed [`mneme_core::ScopeId`] into its governance tier.
///
/// Only explicit `agent:` scopes (`ScopeClass::Agent`) and `working:`-prefixed
/// task/workspace scopes (`task:working:<id>`, `workspace:working:<id>`) classify as
/// [`mneme_kernel::scope_policy::ScopeTier::WorkingAgent`]. All canonical project,
/// user, hypothesis, and unprefixed workspace/task scopes default to
/// [`mneme_kernel::scope_policy::ScopeTier::HumanGated`].
pub fn scope_tier_for(scope: &mneme_core::ScopeId) -> mneme_kernel::scope_policy::ScopeTier {
    match scope.class() {
        mneme_core::ScopeClass::Agent => mneme_kernel::scope_policy::ScopeTier::WorkingAgent,
        mneme_core::ScopeClass::Task | mneme_core::ScopeClass::Workspace => {
            if has_non_empty_prefix(scope.local(), WORKING_PREFIX) {
                mneme_kernel::scope_policy::ScopeTier::WorkingAgent
            } else {
                mneme_kernel::scope_policy::ScopeTier::HumanGated
            }
        }
        mneme_core::ScopeClass::Project
        | mneme_core::ScopeClass::User
        | mneme_core::ScopeClass::Hypothesis => mneme_kernel::scope_policy::ScopeTier::HumanGated,
    }
}

/// Deterministically classify a raw scope name string into its governance tier.
///
/// Returns [`mneme_kernel::scope_policy::ScopeTier::WorkingAgent`] ONLY for explicit
/// `working:<id>`, `agent:<id>`, `task:working:<id>`, or `workspace:working:<id>`
/// scope names with a non-empty suffix; every other name defaults to
/// [`mneme_kernel::scope_policy::ScopeTier::HumanGated`].
pub fn scope_tier_for_name(scope_name: &str) -> mneme_kernel::scope_policy::ScopeTier {
    if has_non_empty_prefix(scope_name, WORKING_PREFIX)
        || has_non_empty_prefix(scope_name, AGENT_PREFIX)
        || has_non_empty_prefix(scope_name, TASK_WORKING_PREFIX)
        || has_non_empty_prefix(scope_name, WORKSPACE_WORKING_PREFIX)
    {
        mneme_kernel::scope_policy::ScopeTier::WorkingAgent
    } else {
        mneme_kernel::scope_policy::ScopeTier::HumanGated
    }
}

fn has_non_empty_prefix(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix)
        .is_some_and(|rest| !rest.trim().is_empty())
}

/// Per-scope opt-in admission policy registry.
///
/// This registry is ephemeral per [`crate::service::Engine`] instance and is not
/// persisted across workspace reopens: reopening a workspace or constructing a new
/// [`crate::service::Engine::new`] resets every scope fail-closed to
/// [`mneme_kernel::scope_policy::AdmissionPolicy::HumanGatedOnly`].
/// Attempting to register [`mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted`]
/// on any [`mneme_kernel::scope_policy::ScopeTier::HumanGated`] scope (or with
/// `policy_version == 0`) is refused fail-closed via
/// [`mneme_kernel::scope_policy::decide_scope_admission`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeAdmissionRegistry {
    policies: std::collections::BTreeMap<
        mneme_core::ScopeId,
        mneme_kernel::scope_policy::AdmissionPolicy,
    >,
}

impl ScopeAdmissionRegistry {
    /// Construct an empty registry where every scope defaults to `HumanGatedOnly`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the configured policy for `scope`, defaulting to `HumanGatedOnly`.
    pub fn policy_for(
        &self,
        scope: &mneme_core::ScopeId,
    ) -> mneme_kernel::scope_policy::AdmissionPolicy {
        self.policies
            .get(scope)
            .copied()
            .unwrap_or(mneme_kernel::scope_policy::AdmissionPolicy::HumanGatedOnly)
    }

    /// Register an opt-in admission policy for `scope`, validated fail-closed by the kernel.
    pub fn set_policy(
        &mut self,
        scope: mneme_core::ScopeId,
        policy: mneme_kernel::scope_policy::AdmissionPolicy,
    ) -> crate::failure::Result<()> {
        let tier = scope_tier_for(&scope);
        let probe = mneme_kernel::scope_policy::AdmissionEvidence {
            is_deterministic_extractor: true,
            is_verified_tool_outcome: true,
            independent_root_count: u32::MAX,
            is_erasure_clean: true,
            is_conflicted: false,
            policy_version_matches: true,
        };
        let outcome = mneme_kernel::scope_policy::decide_scope_admission(tier, policy, probe);
        if matches!(
            outcome,
            mneme_kernel::scope_policy::ScopeAdmissionOutcome::RefusePolicyViolation
        ) {
            return Err(crate::failure::EvidenceError::policy(format!(
                "scope {scope} cannot be configured with policy-admitted mode (tier={tier:?})"
            )));
        }
        match policy {
            mneme_kernel::scope_policy::AdmissionPolicy::HumanGatedOnly => {
                self.policies.remove(&scope);
            }
            mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted { .. } => {
                self.policies.insert(scope, policy);
            }
        }
        Ok(())
    }

    /// Reset `scope` back to the default `HumanGatedOnly` policy.
    pub fn clear_policy(&mut self, scope: &mneme_core::ScopeId) {
        self.policies.remove(scope);
    }

    /// Iterate over all scopes with an explicitly configured opt-in policy.
    pub fn configured_scopes(
        &self,
    ) -> impl Iterator<
        Item = (
            &mneme_core::ScopeId,
            &mneme_kernel::scope_policy::AdmissionPolicy,
        ),
    > {
        self.policies.iter()
    }
}

/// Request to evaluate and, if admissible, commit policy-tiered admission for a
/// proposed candidate assertion in a `working:`/`agent:` scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAdmissionRequest {
    /// Identifier of the proposed candidate assertion to evaluate.
    pub assertion: mneme_core::RecordId,
    /// Record id for the attributed policy acceptance decision.
    pub decision_id: mneme_core::RecordId,
    /// Revision id for the attributed policy acceptance decision.
    pub decision_revision: mneme_core::RevisionId,
    /// Next revision id for the accepted assertion revision.
    pub assertion_revision: mneme_core::RevisionId,
    /// Committing principal attributed on the policy decision.
    pub actor: String,
    /// Idempotency key for the admission commit.
    pub idempotency_key: String,
    /// Expected active policy version on the target scope.
    pub expected_policy_version: u32,
    /// Optional human-readable rationale appended to the policy decision.
    pub rationale: Option<String>,
}

/// Outcome returned by [`crate::service::Engine::admit_by_policy`] and
/// [`crate::service::Engine::commit_candidate_with_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAdmissionReport {
    /// Kernel decision returned by `decide_scope_admission`.
    pub outcome: mneme_kernel::scope_policy::ScopeAdmissionOutcome,
    /// Verified evidence facts supplied to the kernel.
    pub evidence: mneme_kernel::scope_policy::AdmissionEvidence,
    /// Criteria that matched under the active policy.
    pub matched_criteria: Vec<PolicyCriterion>,
    /// Commit outcome when `outcome == AdmitByPolicy { .. }`; `None` when left proposed.
    pub commit: Option<mneme_store::CommitOutcome>,
}

/// Explicit non-automated human promotion decision authorizing a cross-tier
/// escalation from `WorkingAgent` into a `HumanGated` scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanPromotionDecision {
    /// Record id for the explicit human acceptance decision in the target scope.
    pub decision_id: mneme_core::RecordId,
    /// Revision id for the explicit human acceptance decision.
    pub decision_revision: mneme_core::RevisionId,
    /// Revision id for the accepted target assertion revision.
    pub accepted_revision: mneme_core::RevisionId,
    /// Governance policy label naming the human review policy.
    pub policy: String,
    /// Explicit human rationale recorded on the decision.
    pub rationale: String,
}

/// Request to promote an assertion from one scope into another across scope tiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossTierPromotionRequest {
    /// Source assertion record to promote.
    pub source_assertion: mneme_core::RecordId,
    /// Target scope receiving the promoted assertion.
    pub target_scope: mneme_core::ScopeId,
    /// Record id for the promoted assertion in `target_scope`.
    pub target_assertion_id: mneme_core::RecordId,
    /// Initial proposed revision id for the promoted assertion in `target_scope`.
    pub target_assertion_revision: mneme_core::RevisionId,
    /// Committing actor principal.
    pub actor: String,
    /// Base idempotency key for the promotion operation.
    pub idempotency_key: String,
    /// Explicit human promotion decision (mandatory for `WorkingAgent -> HumanGated`).
    pub human_decision: Option<HumanPromotionDecision>,
}

/// Attach verified deterministic-extractor provenance to a proposed assertion draft.
///
/// Refuses empty extractor identifiers and refuses `Origin::ModelExtraction` drafts
/// so LLM extractions can never masquerade as deterministic extractors.
pub fn attach_deterministic_extractor(
    draft: &mut mneme_store::RecordDraft,
    extractor_id: &str,
) -> crate::failure::Result<()> {
    if draft.kind != mneme_core::RecordKind::Assertion {
        return Err(crate::failure::EvidenceError::policy(
            "deterministic-extractor metadata is valid only on assertion drafts",
        ));
    }
    if extractor_id.trim().is_empty() {
        return Err(crate::failure::EvidenceError::policy(
            "deterministic-extractor identifier must be non-empty",
        ));
    }
    let origin_text = draft
        .payload
        .get("origin")
        .and_then(mneme_core::Value::as_symbol)
        .map(mneme_core::Symbol::as_str);
    if origin_text == Some(mneme_core::Origin::ModelExtraction.symbol()) {
        return Err(crate::failure::EvidenceError::policy(
            "model-extraction assertions cannot declare deterministic-extractor provenance",
        ));
    }
    draft.payload.insert(
        mneme_core::Symbol::from(DETERMINISTIC_EXTRACTOR_KEY),
        mneme_core::Value::string(extractor_id),
    );
    Ok(())
}

/// Build an attributed acceptance decision carrying explicit policy-admission provenance.
pub fn build_policy_decision(
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
    scope: &mneme_core::ScopeId,
    options: crate::service::DecisionOptions<'_>,
    policy_version: u32,
    criteria: &[PolicyCriterion],
) -> mneme_store::RecordDraft {
    let mut draft = crate::service::build_decision(record_id, revision_id, scope, options);
    draft.payload.insert(
        mneme_core::Symbol::from(POLICY_ADMITTED_KEY),
        mneme_core::Value::Boolean(true),
    );
    draft.payload.insert(
        mneme_core::Symbol::from(POLICY_VERSION_KEY),
        mneme_core::Value::integer(i64::from(policy_version)),
    );
    draft.payload.insert(
        mneme_core::Symbol::from(POLICY_CRITERIA_KEY),
        mneme_core::Value::sequence(
            criteria
                .iter()
                .map(|criterion| mneme_core::Value::symbol(criterion.symbol()))
                .collect(),
        ),
    );
    draft
}

/// Whether `record` declares `policy-admitted = true`.
pub fn is_policy_admitted_decision(record: &mneme_core::RecordEnvelope) -> bool {
    matches!(
        record.payload.get(POLICY_ADMITTED_KEY),
        Some(mneme_core::Value::Boolean(true))
    )
}

/// Parse explicit policy-admission provenance from a decision envelope, if present.
pub fn parse_policy_admission_provenance(
    record: &mneme_core::RecordEnvelope,
) -> Option<PolicyAdmissionProvenance> {
    if !is_policy_admitted_decision(record) {
        return None;
    }
    let version_i64 = record
        .payload
        .get(POLICY_VERSION_KEY)
        .and_then(mneme_core::Value::as_integer)
        .and_then(|integer| integer.to_i64())?;
    let policy_version = u32::try_from(version_i64).ok()?;
    if policy_version == 0 {
        return None;
    }
    let items = record
        .payload
        .get(POLICY_CRITERIA_KEY)
        .and_then(mneme_core::Value::as_sequence)?;
    let mut criteria = Vec::with_capacity(items.len());
    let mut seen = std::collections::BTreeSet::new();
    for item in items {
        let symbol = item.as_symbol()?;
        let parsed = PolicyCriterion::parse(symbol.as_str())?;
        if !seen.insert(parsed) {
            return None;
        }
        criteria.push(parsed);
    }
    if criteria.is_empty() {
        return None;
    }
    Some(PolicyAdmissionProvenance {
        policy_version,
        criteria,
    })
}

/// Evaluate verified [`mneme_kernel::scope_policy::AdmissionEvidence`] and matched
/// criteria for a candidate `assertion` against a live pinned [`crate::beliefs::View`].
pub fn evaluate_admission_evidence(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
    policy: mneme_kernel::scope_policy::AdmissionPolicy,
    expected_policy_version: u32,
) -> crate::failure::Result<(
    mneme_kernel::scope_policy::AdmissionEvidence,
    Vec<PolicyCriterion>,
)> {
    let policy_version_matches = match policy {
        mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted { policy_version, .. } => {
            policy_version > 0 && policy_version == expected_policy_version
        }
        mneme_kernel::scope_policy::AdmissionPolicy::HumanGatedOnly => false,
    };
    let is_erasure_clean = assertion_erasure_clean(view, assertion);
    let is_conflicted = assertion_is_conflicted(view, assertion)?;
    let (independent_root_count, corroboration_clean) = match view
        .corroboration_checked(assertion.record_id())
    {
        Ok((corroboration, is_complete)) => {
            let count = u32::try_from(corroboration.independent_supports).map_err(|_| {
                crate::failure::EvidenceError::policy("independent root count exceeds u32 bound")
            })?;
            (count, is_complete)
        }
        Err(_) => (0, false),
    };
    let is_erasure_clean = is_erasure_clean && corroboration_clean;
    let is_deterministic_extractor = is_erasure_clean
        && assertion_has_deterministic_extractor(view, assertion, independent_root_count);
    let is_verified_tool_outcome =
        is_erasure_clean && assertion_has_verified_tool_outcome(view, assertion);
    let evidence = mneme_kernel::scope_policy::AdmissionEvidence {
        is_deterministic_extractor,
        is_verified_tool_outcome,
        independent_root_count,
        is_erasure_clean,
        is_conflicted,
        policy_version_matches,
    };
    let matched_criteria = matched_criteria_for(policy, &evidence);
    Ok((evidence, matched_criteria))
}

fn matched_criteria_for(
    policy: mneme_kernel::scope_policy::AdmissionPolicy,
    evidence: &mneme_kernel::scope_policy::AdmissionEvidence,
) -> Vec<PolicyCriterion> {
    let mut matched = Vec::new();
    if let mneme_kernel::scope_policy::AdmissionPolicy::PolicyAdmitted {
        min_independent_roots,
        allow_deterministic_extractor,
        allow_verified_tool_outcome,
        ..
    } = policy
    {
        if allow_deterministic_extractor && evidence.is_deterministic_extractor {
            matched.push(PolicyCriterion::DeterministicExtractor);
        }
        if allow_verified_tool_outcome && evidence.is_verified_tool_outcome {
            matched.push(PolicyCriterion::VerifiedToolOutcome);
        }
        if min_independent_roots > 0 && evidence.independent_root_count >= min_independent_roots {
            matched.push(PolicyCriterion::IndependentRoots);
        }
    }
    matched
}

/// Check whether `assertion` and all of its cited evidence, sources, derivations,
/// and full transitive ancestry are completely free of retention suppressions,
/// withdrawals, and erasures.
pub fn assertion_erasure_clean(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> bool {
    let mut visited_assertions = std::collections::BTreeSet::new();
    let mut visited_evidence = std::collections::BTreeSet::new();
    assertion_erasure_clean_visited(
        view,
        assertion,
        &mut visited_assertions,
        &mut visited_evidence,
    )
}

fn assertion_erasure_clean_visited(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
    visited_assertions: &mut std::collections::BTreeSet<mneme_core::RecordId>,
    visited_evidence: &mut std::collections::BTreeSet<mneme_core::RecordId>,
) -> bool {
    if visited_assertions.len() as u64 >= crate::beliefs::MAX_ANCESTRY_NODES {
        return false;
    }
    if !visited_assertions.insert(assertion.record_id()) {
        return true;
    }
    if is_envelope_suppressed(view, &assertion.record)
        || is_target_suppressed(view, assertion.record_id())
    {
        return false;
    }
    for evidence_id in &assertion.evidence {
        if !view.evidence_ancestry_clean(*evidence_id) {
            return false;
        }
        if !evidence_erasure_clean_visited(view, *evidence_id, visited_assertions, visited_evidence)
        {
            return false;
        }
    }
    let Ok(derivations) = view.derivations_for(assertion.record_id()) else {
        return false;
    };
    for derivation in derivations {
        if is_envelope_suppressed(view, &derivation.record)
            || is_target_suppressed(view, derivation.record.record_id)
        {
            return false;
        }
        for premise_id in &derivation.premises {
            if is_target_suppressed(view, *premise_id) {
                return false;
            }
            let Ok(premise_envelope) = view.envelope(*premise_id) else {
                return false;
            };
            if is_envelope_suppressed(view, premise_envelope) {
                return false;
            }
            match premise_envelope.kind {
                mneme_core::RecordKind::Assertion => {
                    let Ok(premise_assertion) =
                        crate::model::AssertionView::parse(premise_envelope.clone())
                    else {
                        return false;
                    };
                    if !assertion_erasure_clean_visited(
                        view,
                        &premise_assertion,
                        visited_assertions,
                        visited_evidence,
                    ) {
                        return false;
                    }
                }
                mneme_core::RecordKind::Evidence
                    if !view.evidence_ancestry_clean(*premise_id)
                        || !evidence_erasure_clean_visited(
                            view,
                            *premise_id,
                            visited_assertions,
                            visited_evidence,
                        ) =>
                {
                    return false;
                }
                _ => {}
            }
        }
    }
    true
}

fn evidence_erasure_clean_visited(
    view: &crate::beliefs::View,
    evidence_id: mneme_core::RecordId,
    visited_assertions: &mut std::collections::BTreeSet<mneme_core::RecordId>,
    visited_evidence: &mut std::collections::BTreeSet<mneme_core::RecordId>,
) -> bool {
    if visited_evidence.len() as u64 >= crate::beliefs::MAX_ANCESTRY_NODES {
        return false;
    }
    if !visited_evidence.insert(evidence_id) {
        return true;
    }
    if is_target_suppressed(view, evidence_id) {
        return false;
    }
    let Ok(evidence) = view.evidence(evidence_id) else {
        return false;
    };
    if is_envelope_suppressed(view, &evidence.record) || is_target_suppressed(view, evidence.source)
    {
        return false;
    }
    let Ok(source) = view.evidence_source(&evidence) else {
        return false;
    };
    if !source_view_erasure_clean(view, &source) {
        return false;
    }
    for ancestor_id in &evidence.ancestry {
        if is_target_suppressed(view, *ancestor_id) {
            return false;
        }
        let Ok(ancestor_envelope) = view.envelope(*ancestor_id) else {
            return false;
        };
        if is_envelope_suppressed(view, ancestor_envelope) {
            return false;
        }
        match ancestor_envelope.kind {
            mneme_core::RecordKind::Evidence
                if !evidence_erasure_clean_visited(
                    view,
                    *ancestor_id,
                    visited_assertions,
                    visited_evidence,
                ) =>
            {
                return false;
            }
            mneme_core::RecordKind::Assertion => {
                let Ok(ancestor_assertion) =
                    crate::model::AssertionView::parse(ancestor_envelope.clone())
                else {
                    return false;
                };
                if !assertion_erasure_clean_visited(
                    view,
                    &ancestor_assertion,
                    visited_assertions,
                    visited_evidence,
                ) {
                    return false;
                }
            }
            mneme_core::RecordKind::SourceRevision => {
                let Ok(ancestor_source) =
                    crate::model::SourceView::parse(ancestor_envelope.clone())
                else {
                    return false;
                };
                if !source_view_erasure_clean(view, &ancestor_source) {
                    return false;
                }
            }
            mneme_core::RecordKind::Episode => {
                let Ok(episode) = crate::model::EpisodeView::parse(ancestor_envelope.clone())
                else {
                    return false;
                };
                if let Some(ep_source_id) = episode.source {
                    if is_target_suppressed(view, ep_source_id) {
                        return false;
                    }
                    let Ok(ep_source) = view.source(ep_source_id) else {
                        return false;
                    };
                    if !source_view_erasure_clean(view, &ep_source) {
                        return false;
                    }
                }
                for related_id in &episode.related {
                    if is_target_suppressed(view, *related_id) {
                        return false;
                    }
                }
            }
            _ => {}
        }
    }
    true
}

fn source_view_erasure_clean(
    view: &crate::beliefs::View,
    source: &crate::model::SourceView,
) -> bool {
    if is_envelope_suppressed(view, &source.record)
        || is_target_suppressed(view, source.record.record_id)
    {
        return false;
    }
    if let Some(digest) = source.digest()
        && is_digest_forgotten(view, digest)
    {
        return false;
    }
    if let Some(prior_digest) = source.prior_digest
        && is_digest_forgotten(view, prior_digest)
    {
        return false;
    }
    if view
        .source_roots(mneme_core::SourcePin::new(
            source.record.record_id,
            source.record.revision_id,
        ))
        .is_err()
    {
        return false;
    }
    matches!(
        view.source_status_for(source),
        Ok(crate::beliefs::SourceStatus::Retained(_))
    )
}

/// Check whether `assertion` conflicts with any existing accepted/disputed belief
/// in the same scope over an overlapping valid-time interval, or is challenged by
/// retained challenge evidence.
pub fn assertion_is_conflicted(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> crate::failure::Result<bool> {
    for evidence in view.evidence_for(assertion.record_id())? {
        if evidence.relation == crate::model::SupportRelation::Challenges
            && !is_envelope_suppressed(view, &evidence.record)
        {
            return Ok(true);
        }
    }
    for other in view.assertions()? {
        if other.record.record_id == assertion.record.record_id
            || other.record.scope != assertion.record.scope
            || is_envelope_suppressed(view, &other.record)
        {
            continue;
        }
        let is_active_rival = match other.lifecycle {
            mneme_core::Lifecycle::Accepted => {
                view.accepted_decision(&other).unwrap_or(false)
                    && view.assertion_has_current_basis(&other)
            }
            mneme_core::Lifecycle::Disputed => {
                view.lifecycle_decision_valid(&other).unwrap_or(false)
            }
            mneme_core::Lifecycle::Proposed
            | mneme_core::Lifecycle::Superseded
            | mneme_core::Lifecycle::Retracted => false,
        };
        if !is_active_rival {
            continue;
        }
        if valid_times_overlap(assertion.valid_time, other.valid_time)
            && crate::beliefs::aspic::assertions_incompatible(assertion, &other)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn valid_times_overlap(left: mneme_core::ValidTime, right: mneme_core::ValidTime) -> bool {
    match (
        crate::beliefs::valid_time_to_kernel(left),
        crate::beliefs::valid_time_to_kernel(right),
    ) {
        (
            mneme_kernel::temporal::Validity::Known(left_period),
            mneme_kernel::temporal::Validity::Known(right_period),
        ) => mneme_kernel::temporal::intersect(left_period, right_period).is_some(),
        _ => true,
    }
}

fn assertion_has_deterministic_extractor(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
    independent_root_count: u32,
) -> bool {
    if assertion.origin == mneme_core::Origin::ModelExtraction {
        return false;
    }
    let has_marker = assertion
        .record
        .payload
        .get(DETERMINISTIC_EXTRACTOR_KEY)
        .and_then(mneme_core::Value::as_string)
        .is_some_and(|extractor| !extractor.trim().is_empty());
    if has_marker && !assertion.evidence.is_empty() && independent_root_count > 0 {
        return true;
    }
    if assertion.origin == mneme_core::Origin::Inference
        && let Ok(alternatives) = view.derivation_alternatives(assertion.record_id())
    {
        return alternatives.iter().any(|alternative| alternative.eligible);
    }
    false
}

fn assertion_has_verified_tool_outcome(
    view: &crate::beliefs::View,
    assertion: &crate::model::AssertionView,
) -> bool {
    for evidence_id in &assertion.evidence {
        let Ok(evidence) = view.evidence(*evidence_id) else {
            continue;
        };
        if evidence.relation != crate::model::SupportRelation::Supports
            || is_envelope_suppressed(view, &evidence.record)
        {
            continue;
        }
        for ancestor_id in &evidence.ancestry {
            if is_target_suppressed(view, *ancestor_id) {
                continue;
            }
            let Ok(episode) = view.episode(*ancestor_id) else {
                continue;
            };
            if episode.episode_type != crate::model::EpisodeType::Outcome {
                continue;
            }
            let links_action = episode.related.iter().any(|related_id| {
                !is_target_suppressed(view, *related_id)
                    && view.episode(*related_id).is_ok_and(|related| {
                        matches!(
                            related.episode_type,
                            crate::model::EpisodeType::Intent | crate::model::EpisodeType::Attempt
                        )
                    })
            });
            if links_action {
                return true;
            }
        }
    }
    false
}

fn is_envelope_suppressed(
    view: &crate::beliefs::View,
    record: &mneme_core::RecordEnvelope,
) -> bool {
    view.suppression_for(record).is_some()
}

fn is_target_suppressed(view: &crate::beliefs::View, target: mneme_core::RecordId) -> bool {
    view.suppressions()
        .iter()
        .any(|suppression| suppression.target == target)
}

fn is_digest_forgotten(view: &crate::beliefs::View, digest: mneme_core::ContentDigest) -> bool {
    view.suppressions().iter().any(|suppression| {
        suppression.mode == mneme_store::SuppressionMode::Forgotten
            && suppression.content_digest == Some(digest)
    })
}

/// Optional `promoted-from` source assertion reference carried on an assertion envelope.
pub fn promoted_from_assertion(
    record: &mneme_core::RecordEnvelope,
) -> crate::failure::Result<Option<mneme_core::RecordId>> {
    crate::model::optional_reference_target(record, PROMOTED_FROM_KEY)
}

/// Validate a policy-admitted decision record during batch commit.
///
/// Enforces fail-closed policy admission on every commit path (including raw
/// `Engine::commit` and `Engine::commit_at_base`):
/// 1. Only `DecisionKind::Acceptance` with outcome `"accepted"` may declare
///    `policy-admitted = true`.
/// 2. `policy-version` must be positive and `policy-criteria` must be non-empty,
///    valid, and duplicate-free.
/// 3. The scope's real active policy from `scope_policies` and the target
///    assertion's real evidence, erasure cleanliness, and conflict state must
///    produce `ScopeAdmissionOutcome::AdmitByPolicy { policy_version }` from
///    [`mneme_kernel::scope_policy::decide_scope_admission`].
/// 4. Every declared criterion in `policy-criteria` must actually have matched.
pub(crate) fn validate_policy_decision_record(
    decision: &crate::model::DecisionView,
    target: &crate::model::AssertionView,
    pre_batch_view: &crate::beliefs::View,
    combined_view: &crate::beliefs::View,
    scope_policies: &ScopeAdmissionRegistry,
) -> crate::failure::Result<()> {
    if !is_policy_admitted_decision(&decision.record) {
        return Ok(());
    }
    if decision.decision_kind != crate::model::DecisionKind::Acceptance
        || decision.outcome != "accepted"
    {
        return Err(crate::failure::EvidenceError::policy(
            "policy-admitted metadata is valid only on accepted acceptance decisions",
        ));
    }
    let Some(provenance) = parse_policy_admission_provenance(&decision.record) else {
        return Err(crate::failure::EvidenceError::policy(
            "policy-admitted decision must carry a positive policy-version and unique valid policy-criteria",
        ));
    };
    let tier = scope_tier_for(&decision.record.scope);
    if !matches!(tier, mneme_kernel::scope_policy::ScopeTier::WorkingAgent) {
        return Err(crate::failure::EvidenceError::policy(format!(
            "policy-admitted decision is forbidden in human-gated scope {}",
            decision.record.scope
        )));
    }
    let policy = scope_policies.policy_for(&decision.record.scope);
    if let Ok(prior_target) = pre_batch_view.assertion(target.record_id())
        && !assertion_erasure_clean(pre_batch_view, &prior_target)
    {
        return Err(crate::failure::EvidenceError::policy(
            "policy-admitted decision refused: prior assertion ancestry is not erasure-clean",
        ));
    }
    let (evidence, matched_criteria) =
        evaluate_admission_evidence(combined_view, target, policy, provenance.policy_version)?;
    let outcome = mneme_kernel::scope_policy::decide_scope_admission(tier, policy, evidence);
    if outcome
        != (mneme_kernel::scope_policy::ScopeAdmissionOutcome::AdmitByPolicy {
            policy_version: provenance.policy_version,
        })
    {
        return Err(crate::failure::EvidenceError::policy(format!(
            "policy-admitted decision in scope {} does not satisfy active scope admission policy",
            decision.record.scope
        )));
    }
    if !provenance
        .criteria
        .iter()
        .all(|criterion| matched_criteria.contains(criterion))
    {
        return Err(crate::failure::EvidenceError::policy(
            "policy-admitted decision declares criteria not established by verified evidence",
        ));
    }
    Ok(())
}

//! Versioned procedural playbooks with deterministic dependency invalidation.
//!
//! A [`ProceduralPlaybook`] is stored as an ordinary [`mneme_core::RecordKind::Entity`]
//! record with `entity-type = 'procedural-playbook` and structured Preserves
//! properties, requiring no store schema changes. Prior revisions remain
//! preserved in record history so invalidation (`NeedsReverification`) and
//! subsequent re-verification never erase the historical audit trail.
// Octet structural exception: domain-qualified names are intentional

/// Entity type symbol identifying a procedural playbook record.
pub const PLAYBOOK_ENTITY_TYPE: &str = "procedural-playbook";

/// Stored playbook profile version.
pub const PLAYBOOK_PROFILE_VERSION: u32 = 1;

/// Maximum UTF-8 byte length of a playbook title.
pub const MAX_PLAYBOOK_TITLE_BYTES: u32 = 512;

/// Maximum entity IDs in a trigger pattern.
pub const MAX_TRIGGER_ENTITIES: u32 = 64;

/// Maximum file tags in a trigger pattern.
pub const MAX_TRIGGER_FILE_TAGS: u32 = 64;

/// Maximum predicate tags in a trigger pattern.
pub const MAX_TRIGGER_PREDICATES: u32 = 64;

/// Maximum UTF-8 byte length of one trigger tag.
pub const MAX_TAG_BYTES: u32 = 256;

/// Maximum preconditions on one playbook.
pub const MAX_PLAYBOOK_PRECONDITIONS: u32 = 64;

/// Maximum UTF-8 byte length of one precondition string.
pub const MAX_PLAYBOOK_PRECONDITION_BYTES: u32 = 1_024;

/// Maximum ordered steps on one playbook.
pub const MAX_PLAYBOOK_STEPS: u32 = 128;

/// Maximum UTF-8 byte length of one step instruction or verification check.
pub const MAX_PLAYBOOK_STEP_BYTES: u32 = 4_096;

/// Maximum pinned dependencies on one playbook.
pub const MAX_PLAYBOOK_DEPENDENCIES: u32 = 128;

/// Maximum supporting outcome observations on one playbook.
pub const MAX_PLAYBOOK_OUTCOMES: u32 = 128;

const PROP_PROFILE_VERSION: &str = "playbook-profile-version";
const PROP_VERSION: &str = "version";
const PROP_LIFECYCLE: &str = "lifecycle";
const PROP_SUPERSEDED_BY: &str = "superseded-by";
const PROP_TRIGGER_PATTERN: &str = "trigger-pattern";
const PROP_ENTITIES: &str = "entities";
const PROP_FILE_TAGS: &str = "file-tags";
const PROP_PREDICATES: &str = "predicates";
const PROP_PRECONDITIONS: &str = "preconditions";
const PROP_STEPS: &str = "steps";
const PROP_INSTRUCTION: &str = "instruction";
const PROP_VERIFICATION: &str = "verification";
const PROP_PINNED_DEPENDENCIES: &str = "pinned-dependencies";
const PROP_RECORD_ID: &str = "record-id";
const PROP_EXPECTED_REVISION: &str = "expected-revision";
const PROP_EXPECTED_DIGEST: &str = "expected-digest";
const PROP_OUTCOME_EVIDENCE: &str = "outcome-evidence";
const UNAVAILABLE_PLAYBOOK_REFERENCE: &str =
    "referenced record is missing or unavailable in the playbook scope";

/// Structured bounded pattern describing when a procedural playbook applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriggerPattern {
    pub entities: Vec<mneme_core::RecordId>,
    pub file_tags: Vec<String>,
    pub predicates: Vec<String>,
}

/// One ordered executable step in a procedural playbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookStep {
    pub instruction: String,
    pub verification: Option<String>,
}

/// A dependency record pinned to an expected revision and/or content digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedDependency {
    pub record_id: mneme_core::RecordId,
    pub expected_revision: Option<mneme_core::RevisionId>,
    pub expected_digest: Option<mneme_core::ContentDigest>,
}

/// Explicit stored lifecycle state of a procedural playbook revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaybookLifecycle {
    Active,
    Superseded,
    Retracted,
}

impl PlaybookLifecycle {
    /// Stable schema symbol for this lifecycle.
    pub const fn symbol(self) -> &'static str {
        match self {
            PlaybookLifecycle::Active => "active",
            PlaybookLifecycle::Superseded => "superseded",
            PlaybookLifecycle::Retracted => "retracted",
        }
    }

    /// Parse a stored lifecycle symbol.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(PlaybookLifecycle::Active),
            "superseded" => Some(PlaybookLifecycle::Superseded),
            "retracted" => Some(PlaybookLifecycle::Retracted),
            _ => None,
        }
    }
}

/// Deterministic reason a procedural playbook requires re-verification.
///
/// Reasons carry only non-sensitive identifiers and digests so erased or
/// foreign-scope dependency content and titles are never leaked.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InvalidationReason {
    /// A pinned dependency's current revision or content digest changed.
    DependencyRevisionChanged {
        record_id: mneme_core::RecordId,
        expected_revision: Option<mneme_core::RevisionId>,
        actual_revision: mneme_core::RevisionId,
        expected_digest: Option<mneme_core::ContentDigest>,
        actual_digest: Option<mneme_core::ContentDigest>,
    },
    /// A pinned dependency was retracted, withdrawn, or superseded.
    DependencyRetracted { record_id: mneme_core::RecordId },
    /// A pinned dependency was forgotten, erased, or is absent from scope.
    DependencyErased { record_id: mneme_core::RecordId },
    /// A supporting outcome observation was retracted, superseded, or forgotten.
    OutcomeEvidenceLost { record_id: mneme_core::RecordId },
}

/// Deterministic eligibility of a procedural playbook evaluated against a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaybookEligibility {
    Active,
    NeedsReverification { reasons: Vec<InvalidationReason> },
    Superseded,
    Retracted,
}

impl PlaybookEligibility {
    /// Stable symbol for Datalog projections and reports.
    pub const fn name(&self) -> &'static str {
        match self {
            PlaybookEligibility::Active => "active",
            PlaybookEligibility::NeedsReverification { .. } => "needs-reverification",
            PlaybookEligibility::Superseded => "superseded",
            PlaybookEligibility::Retracted => "retracted",
        }
    }
}

/// A parsed versioned procedural playbook record.
#[derive(Clone, Debug, PartialEq)]
pub struct ProceduralPlaybook {
    pub record: mneme_core::RecordEnvelope,
    pub playbook_id: mneme_core::RecordId,
    pub version: u64,
    pub title: String,
    pub trigger_pattern: TriggerPattern,
    pub preconditions: Vec<String>,
    pub steps: Vec<PlaybookStep>,
    pub pinned_dependencies: Vec<PinnedDependency>,
    pub outcome_evidence: Vec<mneme_core::RecordId>,
    pub lifecycle: PlaybookLifecycle,
    pub superseded_by: Option<mneme_core::RecordId>,
}

/// A procedural playbook paired with its live evaluated eligibility.
#[derive(Clone, Debug, PartialEq)]
pub struct PlaybookView {
    pub playbook: ProceduralPlaybook,
    pub eligibility: PlaybookEligibility,
}

/// Inputs for constructing a procedural playbook record draft.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookOptions {
    pub playbook_id: mneme_core::RecordId,
    pub revision_id: mneme_core::RevisionId,
    pub predecessor: Option<mneme_core::RevisionId>,
    pub scope: mneme_core::ScopeId,
    pub version: u64,
    pub title: String,
    pub trigger_pattern: TriggerPattern,
    pub preconditions: Vec<String>,
    pub steps: Vec<PlaybookStep>,
    pub pinned_dependencies: Vec<PinnedDependency>,
    pub outcome_evidence: Vec<mneme_core::RecordId>,
    pub lifecycle: PlaybookLifecycle,
    pub superseded_by: Option<mneme_core::RecordId>,
}

/// Inputs for re-verifying an existing playbook into its next version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverifyPlaybookOptions {
    pub revision_id: mneme_core::RevisionId,
    pub pinned_dependencies: Vec<PinnedDependency>,
    pub outcome_evidence: Vec<mneme_core::RecordId>,
    pub title: Option<String>,
    pub trigger_pattern: Option<TriggerPattern>,
    pub preconditions: Option<Vec<String>>,
    pub steps: Option<Vec<PlaybookStep>>,
}

/// Whether an envelope carries a procedural playbook profile.
pub fn is_playbook_record(record: &mneme_core::RecordEnvelope) -> bool {
    record.kind == mneme_core::RecordKind::Entity
        && record
            .payload
            .get("entity-type")
            .and_then(mneme_core::Value::as_symbol)
            .is_some_and(|symbol| symbol.as_str() == PLAYBOOK_ENTITY_TYPE)
}

impl ProceduralPlaybook {
    /// Parse a committed or draft [`mneme_core::RecordEnvelope`] into a [`ProceduralPlaybook`].
    pub fn parse(record: mneme_core::RecordEnvelope) -> crate::failure::Result<Self> {
        if record.kind != mneme_core::RecordKind::Entity {
            return Err(crate::failure::EvidenceError::invalid(
                record.record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("expected entity record, got {}", record.kind.symbol()),
            ));
        }
        let entity_type = record
            .payload
            .get("entity-type")
            .and_then(mneme_core::Value::as_symbol)
            .map(mneme_core::Symbol::as_str);
        if entity_type != Some(PLAYBOOK_ENTITY_TYPE) {
            return Err(crate::failure::EvidenceError::invalid(
                record.record_id,
                PLAYBOOK_ENTITY_TYPE,
                "entity-type must be procedural-playbook",
            ));
        }
        let title = record
            .payload
            .get("label")
            .and_then(mneme_core::Value::as_string)
            .ok_or_else(|| {
                crate::failure::EvidenceError::invalid(
                    record.record_id,
                    PLAYBOOK_ENTITY_TYPE,
                    "missing string label",
                )
            })?
            .to_owned();
        let properties = record
            .payload
            .get("properties")
            .and_then(mneme_core::Value::as_dictionary)
            .ok_or_else(|| {
                crate::failure::EvidenceError::invalid(
                    record.record_id,
                    PLAYBOOK_ENTITY_TYPE,
                    "missing properties dictionary",
                )
            })?;
        let profile_version =
            parse_positive_u64(record.record_id, properties, PROP_PROFILE_VERSION)?;
        if profile_version != u64::from(PLAYBOOK_PROFILE_VERSION) {
            return Err(crate::failure::EvidenceError::invalid(
                record.record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("unsupported playbook profile version {profile_version}"),
            ));
        }
        let version = parse_positive_u64(record.record_id, properties, PROP_VERSION)?;
        let lifecycle = parse_lifecycle(record.record_id, properties)?;
        let superseded_by =
            parse_optional_record_id(record.record_id, properties, PROP_SUPERSEDED_BY)?;
        let trigger_pattern = parse_trigger_pattern(record.record_id, properties)?;
        let preconditions = parse_string_list(
            record.record_id,
            properties,
            PROP_PRECONDITIONS,
            MAX_PLAYBOOK_PRECONDITIONS,
            MAX_PLAYBOOK_PRECONDITION_BYTES,
        )?;
        let steps = parse_steps(record.record_id, properties)?;
        let pinned_dependencies = parse_pinned_dependencies(record.record_id, properties)?;
        let outcome_evidence = parse_record_id_list(
            record.record_id,
            properties,
            PROP_OUTCOME_EVIDENCE,
            MAX_PLAYBOOK_OUTCOMES,
        )?;
        validate_playbook_fields(
            record.record_id,
            &PlaybookFieldSlice {
                version,
                title: &title,
                trigger_pattern: &trigger_pattern,
                preconditions: &preconditions,
                steps: &steps,
                pinned_dependencies: &pinned_dependencies,
                outcome_evidence: &outcome_evidence,
                lifecycle,
                superseded_by,
            },
        )?;
        Ok(ProceduralPlaybook {
            playbook_id: record.record_id,
            record,
            version,
            title,
            trigger_pattern,
            preconditions,
            steps,
            pinned_dependencies,
            outcome_evidence,
            lifecycle,
            superseded_by,
        })
    }
}

struct PlaybookFieldSlice<'a> {
    version: u64,
    title: &'a str,
    trigger_pattern: &'a TriggerPattern,
    preconditions: &'a [String],
    steps: &'a [PlaybookStep],
    pinned_dependencies: &'a [PinnedDependency],
    outcome_evidence: &'a [mneme_core::RecordId],
    lifecycle: PlaybookLifecycle,
    superseded_by: Option<mneme_core::RecordId>,
}

/// Construct a validated [`mneme_store::RecordDraft`] for a procedural playbook.
pub fn build_playbook(
    options: PlaybookOptions,
) -> crate::failure::Result<mneme_store::RecordDraft> {
    validate_playbook_fields(
        options.playbook_id,
        &PlaybookFieldSlice {
            version: options.version,
            title: &options.title,
            trigger_pattern: &options.trigger_pattern,
            preconditions: &options.preconditions,
            steps: &options.steps,
            pinned_dependencies: &options.pinned_dependencies,
            outcome_evidence: &options.outcome_evidence,
            lifecycle: options.lifecycle,
            superseded_by: options.superseded_by,
        },
    )?;
    let version_i64 = i64::try_from(options.version).map_err(|_| {
        crate::failure::EvidenceError::invalid(
            options.playbook_id,
            PLAYBOOK_ENTITY_TYPE,
            "playbook version exceeds i64 range",
        )
    })?;
    let mut props = vec![
        (
            mneme_core::Symbol::from(PROP_PROFILE_VERSION),
            mneme_core::Value::integer(i64::from(PLAYBOOK_PROFILE_VERSION)),
        ),
        (
            mneme_core::Symbol::from(PROP_VERSION),
            mneme_core::Value::integer(version_i64),
        ),
        (
            mneme_core::Symbol::from(PROP_LIFECYCLE),
            mneme_core::Value::symbol(options.lifecycle.symbol()),
        ),
        (
            mneme_core::Symbol::from(PROP_TRIGGER_PATTERN),
            encode_trigger_pattern(&options.trigger_pattern),
        ),
        (
            mneme_core::Symbol::from(PROP_PRECONDITIONS),
            mneme_core::Value::sequence(
                options
                    .preconditions
                    .into_iter()
                    .map(mneme_core::Value::string)
                    .collect(),
            ),
        ),
        (
            mneme_core::Symbol::from(PROP_STEPS),
            encode_steps(options.steps),
        ),
        (
            mneme_core::Symbol::from(PROP_PINNED_DEPENDENCIES),
            encode_pinned_dependencies(options.pinned_dependencies),
        ),
        (
            mneme_core::Symbol::from(PROP_OUTCOME_EVIDENCE),
            mneme_core::Value::sequence(
                options
                    .outcome_evidence
                    .into_iter()
                    .map(|id| id.to_value())
                    .collect(),
            ),
        ),
    ];
    if let Some(superseded_by) = options.superseded_by {
        props.push((
            mneme_core::Symbol::from(PROP_SUPERSEDED_BY),
            superseded_by.to_value(),
        ));
    }
    let payload = mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("entity-type"),
            mneme_core::Value::symbol(PLAYBOOK_ENTITY_TYPE),
        ),
        (
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(options.title),
        ),
        (
            mneme_core::Symbol::from("properties"),
            mneme_core::Value::symbol_dictionary(props),
        ),
    ]);
    Ok(mneme_store::RecordDraft {
        schema_version: 1,
        kind: mneme_core::RecordKind::Entity,
        record_id: options.playbook_id,
        revision_id: options.revision_id,
        predecessor: options.predecessor,
        scope: options.scope,
        payload,
    })
}

/// Build the next version of a playbook with freshly re-pinned dependencies and outcome evidence.
///
/// The resulting draft chains onto `prior.record.revision_id` as `predecessor` so
/// prior versions remain intact in the store's revision history.
pub fn build_reverified_playbook(
    prior: &ProceduralPlaybook,
    options: ReverifyPlaybookOptions,
) -> crate::failure::Result<mneme_store::RecordDraft> {
    let next_version = prior.version.checked_add(1).ok_or_else(|| {
        crate::failure::EvidenceError::invalid(
            prior.playbook_id,
            PLAYBOOK_ENTITY_TYPE,
            "playbook version overflow",
        )
    })?;
    build_playbook(PlaybookOptions {
        playbook_id: prior.playbook_id,
        revision_id: options.revision_id,
        predecessor: Some(prior.record.revision_id),
        scope: prior.record.scope.clone(),
        version: next_version,
        title: options.title.unwrap_or_else(|| prior.title.clone()),
        trigger_pattern: options
            .trigger_pattern
            .unwrap_or_else(|| prior.trigger_pattern.clone()),
        preconditions: options
            .preconditions
            .unwrap_or_else(|| prior.preconditions.clone()),
        steps: options.steps.unwrap_or_else(|| prior.steps.clone()),
        pinned_dependencies: options.pinned_dependencies,
        outcome_evidence: options.outcome_evidence,
        lifecycle: PlaybookLifecycle::Active,
        superseded_by: None,
    })
}

/// Build a retracted revision of an existing playbook while preserving prior versions.
///
/// Clears `trigger_pattern.entities`, `pinned_dependencies`, and `outcome_evidence`
/// on the retracted revision so retraction succeeds even after referenced dependencies,
/// trigger entities, or outcome evidence have been withdrawn or cryptographically erased.
/// Historical versions retain the full prior references for auditability.
pub fn build_retracted_playbook(
    prior: &ProceduralPlaybook,
    revision_id: mneme_core::RevisionId,
) -> crate::failure::Result<mneme_store::RecordDraft> {
    let next_version = prior.version.checked_add(1).ok_or_else(|| {
        crate::failure::EvidenceError::invalid(
            prior.playbook_id,
            PLAYBOOK_ENTITY_TYPE,
            "playbook version overflow",
        )
    })?;
    build_playbook(PlaybookOptions {
        playbook_id: prior.playbook_id,
        revision_id,
        predecessor: Some(prior.record.revision_id),
        scope: prior.record.scope.clone(),
        version: next_version,
        title: prior.title.clone(),
        trigger_pattern: TriggerPattern {
            entities: Vec::new(),
            predicates: prior.trigger_pattern.predicates.clone(),
            file_tags: prior.trigger_pattern.file_tags.clone(),
        },
        preconditions: prior.preconditions.clone(),
        steps: prior.steps.clone(),
        pinned_dependencies: Vec::new(),
        outcome_evidence: Vec::new(),
        lifecycle: PlaybookLifecycle::Retracted,
        superseded_by: None,
    })
}

/// Build a superseded revision of an existing playbook pointing at its replacement.
pub fn build_superseded_playbook(
    prior: &ProceduralPlaybook,
    revision_id: mneme_core::RevisionId,
    superseded_by: mneme_core::RecordId,
) -> crate::failure::Result<mneme_store::RecordDraft> {
    let next_version = prior.version.checked_add(1).ok_or_else(|| {
        crate::failure::EvidenceError::invalid(
            prior.playbook_id,
            PLAYBOOK_ENTITY_TYPE,
            "playbook version overflow",
        )
    })?;
    build_playbook(PlaybookOptions {
        playbook_id: prior.playbook_id,
        revision_id,
        predecessor: Some(prior.record.revision_id),
        scope: prior.record.scope.clone(),
        version: next_version,
        title: prior.title.clone(),
        trigger_pattern: prior.trigger_pattern.clone(),
        preconditions: prior.preconditions.clone(),
        steps: prior.steps.clone(),
        pinned_dependencies: prior.pinned_dependencies.clone(),
        outcome_evidence: prior.outcome_evidence.clone(),
        lifecycle: PlaybookLifecycle::Superseded,
        superseded_by: Some(superseded_by),
    })
}

/// Evaluate deterministic [`PlaybookEligibility`] against a live snapshot and scope.
///
/// Strict scope isolation is enforced: only records residing in `scope` (when
/// `access` authorizes `scope`) are consulted. Foreign-scope records are never
/// read, and forgotten dependencies produce [`InvalidationReason::DependencyErased`]
/// without leaking forgotten content or titles.
pub fn evaluate_playbook_eligibility(
    playbook: &ProceduralPlaybook,
    scope: &mneme_core::ScopeId,
    snapshot: &mneme_store::Snapshot,
    suppressions: &[mneme_store::RetentionSuppression],
    access: &crate::authorization::Access,
) -> crate::failure::Result<PlaybookEligibility> {
    let same_scope_records: std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    > = snapshot
        .records
        .iter()
        .filter(|record| record.scope == *scope)
        .map(|record| (record.record_id, record))
        .collect();
    evaluate_playbook_against_map(
        playbook,
        scope,
        &same_scope_records,
        suppressions,
        access,
        None,
    )
}

pub(crate) fn evaluate_playbook_against_map(
    playbook: &ProceduralPlaybook,
    scope: &mneme_core::ScopeId,
    same_scope_records: &std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    >,
    suppressions: &[mneme_store::RetentionSuppression],
    access: &crate::authorization::Access,
    source_overlay: Option<
        &std::collections::BTreeMap<mneme_core::RecordId, crate::model::SourceAvailability>,
    >,
) -> crate::failure::Result<PlaybookEligibility> {
    if !access.allows(scope) || playbook.record.scope != *scope {
        return Err(crate::failure::EvidenceError::policy(
            "caller is not authorized for this playbook scope",
        ));
    }
    if is_record_forgotten(
        suppressions,
        playbook.playbook_id,
        playbook.record.revision_id,
    ) {
        return Err(crate::failure::EvidenceError::Missing {
            record: playbook.playbook_id,
        });
    }
    if playbook.lifecycle == PlaybookLifecycle::Retracted
        || is_record_withdrawn(
            suppressions,
            playbook.playbook_id,
            playbook.record.revision_id,
        )
    {
        return Ok(PlaybookEligibility::Retracted);
    }
    if playbook.lifecycle == PlaybookLifecycle::Superseded || playbook.superseded_by.is_some() {
        return Ok(PlaybookEligibility::Superseded);
    }
    if let Some(current) = same_scope_records.get(&playbook.playbook_id)
        && current.revision_id != playbook.record.revision_id
    {
        return Ok(PlaybookEligibility::Superseded);
    }

    let mut reasons = Vec::new();
    for dep in &playbook.pinned_dependencies {
        if let Some(reason) =
            check_pinned_dependency(dep, same_scope_records, suppressions, source_overlay)
        {
            reasons.push(reason);
        }
    }
    for outcome_id in &playbook.outcome_evidence {
        if outcome_evidence_is_lost(
            *outcome_id,
            same_scope_records,
            suppressions,
            source_overlay,
        ) {
            reasons.push(InvalidationReason::OutcomeEvidenceLost {
                record_id: *outcome_id,
            });
        }
    }
    reasons.sort();
    reasons.dedup();
    if reasons.is_empty() {
        Ok(PlaybookEligibility::Active)
    } else {
        Ok(PlaybookEligibility::NeedsReverification { reasons })
    }
}

/// Targeted record lookups required while validating a playbook commit.
pub(crate) trait PlaybookCommitLookup {
    fn committed(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::failure::Result<Option<std::rc::Rc<mneme_core::RecordEnvelope>>>;

    fn combined(
        &self,
        record_id: mneme_core::RecordId,
    ) -> crate::failure::Result<Option<std::rc::Rc<mneme_core::RecordEnvelope>>>;
}

/// Validate a playbook record during [`crate::Engine::commit`].
///
/// Enforces bounded fields, monotonically increasing versions across predecessors,
/// strict same-scope ownership for every pinned dependency, outcome observation,
/// trigger entity, and superseding target, and rejects suppressed/forgotten refs.
pub(crate) fn validate_playbook_commit(
    envelope: &mneme_core::RecordEnvelope,
    lookup: &dyn PlaybookCommitLookup,
    suppressions: &[mneme_store::RetentionSuppression],
    access: &crate::authorization::Access,
) -> crate::failure::Result<()> {
    let playbook = ProceduralPlaybook::parse(envelope.clone())?;
    if !access.allows(&envelope.scope) {
        return Err(crate::failure::EvidenceError::policy(
            "caller is not authorized for the playbook scope",
        ));
    }
    let prior_playbook = validate_predecessor_version(&playbook, lookup)?;
    let is_retraction_of_existing =
        playbook.lifecycle == PlaybookLifecycle::Retracted && prior_playbook.is_some();
    for entity_id in &playbook.trigger_pattern.entities {
        let carried_over = is_retraction_of_existing
            && prior_playbook
                .as_ref()
                .is_some_and(|prior| prior.trigger_pattern.entities.contains(entity_id));
        if !carried_over {
            validate_same_scope_reference(
                *entity_id,
                &envelope.scope,
                lookup,
                suppressions,
                access,
            )?;
        }
    }
    for dep in &playbook.pinned_dependencies {
        if dep.record_id == playbook.playbook_id {
            return Err(crate::failure::EvidenceError::policy(
                "a playbook cannot pin itself as a dependency",
            ));
        }
        let carried_over = is_retraction_of_existing
            && prior_playbook.as_ref().is_some_and(|prior| {
                prior
                    .pinned_dependencies
                    .iter()
                    .any(|prior_dep| prior_dep.record_id == dep.record_id)
            });
        if !carried_over {
            validate_same_scope_reference(
                dep.record_id,
                &envelope.scope,
                lookup,
                suppressions,
                access,
            )?;
        }
    }
    for outcome_id in &playbook.outcome_evidence {
        if *outcome_id == playbook.playbook_id {
            return Err(crate::failure::EvidenceError::policy(
                "a playbook cannot cite itself as outcome evidence",
            ));
        }
        let carried_over = is_retraction_of_existing
            && prior_playbook
                .as_ref()
                .is_some_and(|prior| prior.outcome_evidence.contains(outcome_id));
        if !carried_over {
            validate_same_scope_reference(
                *outcome_id,
                &envelope.scope,
                lookup,
                suppressions,
                access,
            )?;
        }
    }
    if let Some(superseded_by) = playbook.superseded_by {
        if superseded_by == playbook.playbook_id {
            return Err(crate::failure::EvidenceError::policy(
                "a playbook cannot supersede itself",
            ));
        }
        validate_same_scope_reference(
            superseded_by,
            &envelope.scope,
            lookup,
            suppressions,
            access,
        )?;
    }
    Ok(())
}

fn validate_predecessor_version(
    playbook: &ProceduralPlaybook,
    lookup: &dyn PlaybookCommitLookup,
) -> crate::failure::Result<Option<ProceduralPlaybook>> {
    if let Some(predecessor_rev) = playbook.record.predecessor {
        let prior = lookup
            .committed(playbook.playbook_id)?
            .filter(|rec| rec.revision_id == predecessor_rev)
            .ok_or_else(|| {
                crate::failure::EvidenceError::policy(
                    "playbook predecessor revision is missing from the base snapshot",
                )
            })?;
        let prior_playbook = ProceduralPlaybook::parse(prior.as_ref().clone())?;
        if playbook.version <= prior_playbook.version {
            return Err(crate::failure::EvidenceError::policy(format!(
                "playbook version {} must exceed predecessor version {}",
                playbook.version, prior_playbook.version
            )));
        }
        return Ok(Some(prior_playbook));
    }
    Ok(None)
}

fn validate_same_scope_reference(
    target_id: mneme_core::RecordId,
    playbook_scope: &mneme_core::ScopeId,
    lookup: &dyn PlaybookCommitLookup,
    suppressions: &[mneme_store::RetentionSuppression],
    access: &crate::authorization::Access,
) -> crate::failure::Result<()> {
    let Some(target) = lookup.combined(target_id)? else {
        return Err(crate::failure::EvidenceError::policy(
            UNAVAILABLE_PLAYBOOK_REFERENCE,
        ));
    };
    if target.scope != *playbook_scope
        || !access.allows(&target.scope)
        || is_record_forgotten(suppressions, target.record_id, target.revision_id)
        || is_record_withdrawn(suppressions, target.record_id, target.revision_id)
    {
        return Err(crate::failure::EvidenceError::policy(
            UNAVAILABLE_PLAYBOOK_REFERENCE,
        ));
    }
    Ok(())
}

fn check_pinned_dependency(
    dep: &PinnedDependency,
    same_scope_records: &std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    >,
    suppressions: &[mneme_store::RetentionSuppression],
    source_overlay: Option<
        &std::collections::BTreeMap<mneme_core::RecordId, crate::model::SourceAvailability>,
    >,
) -> Option<InvalidationReason> {
    let Some(record) = same_scope_records.get(&dep.record_id).copied() else {
        // Same-scope withdrawn records remain metadata-visible in `same_scope_records`.
        // An absent record is either forgotten/erased from this scope or belongs to a
        // foreign scope; never consult workspace-wide suppressions for absent IDs.
        return Some(InvalidationReason::DependencyErased {
            record_id: dep.record_id,
        });
    };
    if is_record_forgotten(suppressions, record.record_id, record.revision_id) {
        return Some(InvalidationReason::DependencyErased {
            record_id: dep.record_id,
        });
    }
    if is_source_erased_or_pruned(record, source_overlay) {
        return Some(InvalidationReason::DependencyErased {
            record_id: dep.record_id,
        });
    }
    if is_record_withdrawn(suppressions, record.record_id, record.revision_id)
        || is_record_retracted_or_superseded(record)
    {
        return Some(InvalidationReason::DependencyRetracted {
            record_id: dep.record_id,
        });
    }
    let rev_changed = dep
        .expected_revision
        .is_some_and(|expected| record.revision_id != expected);
    let (digest_changed, actual_digest) = match dep.expected_digest {
        Some(expected) => {
            let actual = digest_for_boundary(record, expected.boundary(), expected.algorithm());
            (actual != Some(expected), actual)
        }
        None => (false, None),
    };
    if rev_changed || digest_changed {
        return Some(InvalidationReason::DependencyRevisionChanged {
            record_id: dep.record_id,
            expected_revision: dep.expected_revision,
            actual_revision: record.revision_id,
            expected_digest: dep.expected_digest,
            actual_digest,
        });
    }
    None
}

fn outcome_evidence_is_lost(
    outcome_id: mneme_core::RecordId,
    same_scope_records: &std::collections::BTreeMap<
        mneme_core::RecordId,
        &mneme_core::RecordEnvelope,
    >,
    suppressions: &[mneme_store::RetentionSuppression],
    source_overlay: Option<
        &std::collections::BTreeMap<mneme_core::RecordId, crate::model::SourceAvailability>,
    >,
) -> bool {
    let Some(record) = same_scope_records.get(&outcome_id).copied() else {
        return true;
    };
    is_record_forgotten(suppressions, record.record_id, record.revision_id)
        || is_record_withdrawn(suppressions, record.record_id, record.revision_id)
        || is_source_erased_or_pruned(record, source_overlay)
        || is_record_retracted_or_superseded(record)
}

fn is_source_erased_or_pruned(
    record: &mneme_core::RecordEnvelope,
    source_overlay: Option<
        &std::collections::BTreeMap<mneme_core::RecordId, crate::model::SourceAvailability>,
    >,
) -> bool {
    if record.kind != mneme_core::RecordKind::SourceRevision {
        return false;
    }
    if let Some(overlay) = source_overlay
        && let Some(avail) = overlay.get(&record.record_id)
        && matches!(
            avail,
            crate::model::SourceAvailability::Erased | crate::model::SourceAvailability::Pruned
        )
    {
        return true;
    }
    crate::model::SourceView::parse(record.clone())
        .ok()
        .is_some_and(|source| {
            matches!(
                source.availability,
                crate::model::SourceAvailability::Erased | crate::model::SourceAvailability::Pruned
            )
        })
}

fn is_record_retracted_or_superseded(record: &mneme_core::RecordEnvelope) -> bool {
    match record.kind {
        mneme_core::RecordKind::Assertion => {
            let lifecycle = record
                .payload
                .get("lifecycle")
                .and_then(mneme_core::Value::as_symbol)
                .and_then(|sym| mneme_core::Lifecycle::parse(sym.as_str()));
            matches!(
                lifecycle,
                Some(mneme_core::Lifecycle::Retracted | mneme_core::Lifecycle::Superseded)
            ) || record.payload.get("superseded-by").is_some()
        }
        mneme_core::RecordKind::Entity if is_playbook_record(record) => {
            ProceduralPlaybook::parse(record.clone())
                .ok()
                .is_some_and(|other| {
                    matches!(
                        other.lifecycle,
                        PlaybookLifecycle::Retracted | PlaybookLifecycle::Superseded
                    ) || other.superseded_by.is_some()
                })
        }
        _ => false,
    }
}

fn digest_for_boundary(
    record: &mneme_core::RecordEnvelope,
    boundary: mneme_core::ValueBoundary,
    algorithm: mneme_core::HashAlgorithm,
) -> Option<mneme_core::ContentDigest> {
    match boundary {
        mneme_core::ValueBoundary::Payload => Some(record.payload_digest_with(algorithm)),
        mneme_core::ValueBoundary::FullRecord => Some(record.full_digest_with(algorithm)),
        mneme_core::ValueBoundary::SourceBytes => {
            if record.kind != mneme_core::RecordKind::SourceRevision {
                return None;
            }
            crate::model::SourceView::parse(record.clone())
                .ok()
                .and_then(|source| source.digest())
                .filter(|digest| digest.algorithm() == algorithm)
        }
    }
}

pub(crate) fn is_record_forgotten(
    suppressions: &[mneme_store::RetentionSuppression],
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
) -> bool {
    suppressions.iter().any(|suppression| {
        suppression.target == record_id
            && suppression.mode == mneme_store::SuppressionMode::Forgotten
            && suppression.revision.is_none_or(|rev| rev == revision_id)
    })
}

fn is_record_withdrawn(
    suppressions: &[mneme_store::RetentionSuppression],
    record_id: mneme_core::RecordId,
    revision_id: mneme_core::RevisionId,
) -> bool {
    suppressions.iter().any(|suppression| {
        suppression.target == record_id
            && suppression.mode == mneme_store::SuppressionMode::Withdrawn
            && suppression.revision.is_none_or(|rev| rev == revision_id)
    })
}

fn validate_playbook_fields(
    record_id: mneme_core::RecordId,
    fields: &PlaybookFieldSlice<'_>,
) -> crate::failure::Result<()> {
    if fields.version == 0 {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            "playbook version must be at least 1",
        ));
    }
    if fields.title.trim().is_empty() || fields.title.len() > MAX_PLAYBOOK_TITLE_BYTES as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!(
                "playbook title must be non-empty and at most {MAX_PLAYBOOK_TITLE_BYTES} bytes"
            ),
        ));
    }
    validate_trigger_pattern(record_id, fields.trigger_pattern)?;
    validate_bounded_strings(
        record_id,
        "preconditions",
        fields.preconditions,
        MAX_PLAYBOOK_PRECONDITIONS,
        MAX_PLAYBOOK_PRECONDITION_BYTES,
    )?;
    validate_steps(record_id, fields.steps)?;
    validate_dependencies(record_id, fields.pinned_dependencies)?;
    if fields.outcome_evidence.len() > MAX_PLAYBOOK_OUTCOMES as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("outcome_evidence exceeds bound of {MAX_PLAYBOOK_OUTCOMES}"),
        ));
    }
    if fields.lifecycle == PlaybookLifecycle::Superseded && fields.superseded_by.is_none() {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            "superseded playbook must declare superseded_by",
        ));
    }
    if fields.lifecycle != PlaybookLifecycle::Superseded && fields.superseded_by.is_some() {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            "only a superseded playbook may declare superseded_by",
        ));
    }
    Ok(())
}

fn validate_trigger_pattern(
    record_id: mneme_core::RecordId,
    pattern: &TriggerPattern,
) -> crate::failure::Result<()> {
    if pattern.entities.len() > MAX_TRIGGER_ENTITIES as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("trigger entities exceed bound of {MAX_TRIGGER_ENTITIES}"),
        ));
    }
    validate_bounded_strings(
        record_id,
        "trigger file_tags",
        &pattern.file_tags,
        MAX_TRIGGER_FILE_TAGS,
        MAX_TAG_BYTES,
    )?;
    validate_bounded_strings(
        record_id,
        "trigger predicates",
        &pattern.predicates,
        MAX_TRIGGER_PREDICATES,
        MAX_TAG_BYTES,
    )?;
    Ok(())
}

fn validate_bounded_strings(
    record_id: mneme_core::RecordId,
    field: &'static str,
    values: &[String],
    max_items: u32,
    max_bytes: u32,
) -> crate::failure::Result<()> {
    if values.len() > max_items as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("{field} exceeds bound of {max_items}"),
        ));
    }
    for entry in values {
        if entry.trim().is_empty() || entry.len() > max_bytes as usize {
            return Err(crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("{field} entries must be non-empty and at most {max_bytes} bytes"),
            ));
        }
    }
    Ok(())
}

fn validate_steps(
    record_id: mneme_core::RecordId,
    steps: &[PlaybookStep],
) -> crate::failure::Result<()> {
    if steps.is_empty() || steps.len() > MAX_PLAYBOOK_STEPS as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("playbook must have between 1 and {MAX_PLAYBOOK_STEPS} steps"),
        ));
    }
    for step in steps {
        if step.instruction.trim().is_empty()
            || step.instruction.len() > MAX_PLAYBOOK_STEP_BYTES as usize
        {
            return Err(crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!(
                    "step instruction must be non-empty and at most {MAX_PLAYBOOK_STEP_BYTES} bytes"
                ),
            ));
        }
        if let Some(check) = &step.verification
            && (check.trim().is_empty() || check.len() > MAX_PLAYBOOK_STEP_BYTES as usize)
        {
            return Err(crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!(
                    "step verification must be non-empty and at most {MAX_PLAYBOOK_STEP_BYTES} bytes"
                ),
            ));
        }
    }
    Ok(())
}

fn validate_dependencies(
    record_id: mneme_core::RecordId,
    deps: &[PinnedDependency],
) -> crate::failure::Result<()> {
    if deps.len() > MAX_PLAYBOOK_DEPENDENCIES as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("pinned_dependencies exceeds bound of {MAX_PLAYBOOK_DEPENDENCIES}"),
        ));
    }
    for dep in deps {
        if dep.expected_revision.is_none() && dep.expected_digest.is_none() {
            return Err(crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "each pinned dependency must specify expected_revision and/or expected_digest",
            ));
        }
    }
    Ok(())
}

fn encode_trigger_pattern(pattern: &TriggerPattern) -> mneme_core::Value {
    mneme_core::Value::symbol_dictionary([
        (
            mneme_core::Symbol::from(PROP_ENTITIES),
            mneme_core::Value::sequence(pattern.entities.iter().map(|id| id.to_value()).collect()),
        ),
        (
            mneme_core::Symbol::from(PROP_FILE_TAGS),
            mneme_core::Value::sequence(
                pattern
                    .file_tags
                    .iter()
                    .cloned()
                    .map(mneme_core::Value::string)
                    .collect(),
            ),
        ),
        (
            mneme_core::Symbol::from(PROP_PREDICATES),
            mneme_core::Value::sequence(
                pattern
                    .predicates
                    .iter()
                    .cloned()
                    .map(mneme_core::Value::string)
                    .collect(),
            ),
        ),
    ])
}

fn encode_steps(steps: Vec<PlaybookStep>) -> mneme_core::Value {
    mneme_core::Value::sequence(
        steps
            .into_iter()
            .map(|step| {
                let mut entries = vec![(
                    mneme_core::Symbol::from(PROP_INSTRUCTION),
                    mneme_core::Value::string(step.instruction),
                )];
                if let Some(verification) = step.verification {
                    entries.push((
                        mneme_core::Symbol::from(PROP_VERIFICATION),
                        mneme_core::Value::string(verification),
                    ));
                }
                mneme_core::Value::symbol_dictionary(entries)
            })
            .collect(),
    )
}

fn encode_pinned_dependencies(deps: Vec<PinnedDependency>) -> mneme_core::Value {
    mneme_core::Value::sequence(
        deps.into_iter()
            .map(|dep| {
                let mut entries = vec![(
                    mneme_core::Symbol::from(PROP_RECORD_ID),
                    dep.record_id.to_value(),
                )];
                if let Some(revision) = dep.expected_revision {
                    entries.push((
                        mneme_core::Symbol::from(PROP_EXPECTED_REVISION),
                        revision.to_value(),
                    ));
                }
                if let Some(digest) = dep.expected_digest {
                    entries.push((
                        mneme_core::Symbol::from(PROP_EXPECTED_DIGEST),
                        digest.to_value(),
                    ));
                }
                mneme_core::Value::symbol_dictionary(entries)
            })
            .collect(),
    )
}

fn dict_get<'a>(
    dict: &'a std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    key: &str,
) -> Option<&'a mneme_core::Value> {
    dict.get(&mneme_core::Value::symbol(key))
}

fn parse_positive_u64(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    key: &'static str,
) -> crate::failure::Result<u64> {
    let raw = dict_get(dict, key)
        .and_then(mneme_core::Value::as_integer)
        .and_then(mneme_core::SignedInteger::to_i64)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("missing integer property {key}"),
            )
        })?;
    u64::try_from(raw).map_err(|_| {
        crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("property {key} must be non-negative"),
        )
    })
}

fn parse_lifecycle(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
) -> crate::failure::Result<PlaybookLifecycle> {
    let sym = dict_get(dict, PROP_LIFECYCLE)
        .and_then(mneme_core::Value::as_symbol)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "missing lifecycle symbol",
            )
        })?;
    PlaybookLifecycle::parse(sym.as_str()).ok_or_else(|| {
        crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("unknown playbook lifecycle {}", sym.as_str()),
        )
    })
}

fn parse_optional_record_id(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    key: &'static str,
) -> crate::failure::Result<Option<mneme_core::RecordId>> {
    match dict_get(dict, key) {
        Some(value) => {
            mneme_core::RecordId::from_value(value, &mneme_core::Path::root().field(key))
                .map(Some)
                .map_err(|diag| {
                    crate::failure::EvidenceError::invalid(
                        record_id,
                        PLAYBOOK_ENTITY_TYPE,
                        diag.to_string(),
                    )
                })
        }
        None => Ok(None),
    }
}

fn parse_trigger_pattern(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
) -> crate::failure::Result<TriggerPattern> {
    let pattern_dict = dict_get(dict, PROP_TRIGGER_PATTERN)
        .and_then(mneme_core::Value::as_dictionary)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "missing trigger-pattern dictionary",
            )
        })?;
    let entities =
        parse_record_id_list(record_id, pattern_dict, PROP_ENTITIES, MAX_TRIGGER_ENTITIES)?;
    let file_tags = parse_string_list(
        record_id,
        pattern_dict,
        PROP_FILE_TAGS,
        MAX_TRIGGER_FILE_TAGS,
        MAX_TAG_BYTES,
    )?;
    let predicates = parse_string_list(
        record_id,
        pattern_dict,
        PROP_PREDICATES,
        MAX_TRIGGER_PREDICATES,
        MAX_TAG_BYTES,
    )?;
    Ok(TriggerPattern {
        entities,
        file_tags,
        predicates,
    })
}

fn parse_string_list(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    key: &'static str,
    max_items: u32,
    max_bytes: u32,
) -> crate::failure::Result<Vec<String>> {
    let seq = dict_get(dict, key)
        .and_then(mneme_core::Value::as_sequence)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("missing sequence property {key}"),
            )
        })?;
    if seq.len() > max_items as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("{key} exceeds bound of {max_items}"),
        ));
    }
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let text = item.as_string().ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("{key} entries must be strings"),
            )
        })?;
        if text.len() > max_bytes as usize {
            return Err(crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("{key} entry exceeds {max_bytes} bytes"),
            ));
        }
        out.push(text.to_owned());
    }
    Ok(out)
}

fn parse_record_id_list(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
    key: &'static str,
    max_items: u32,
) -> crate::failure::Result<Vec<mneme_core::RecordId>> {
    let seq = dict_get(dict, key)
        .and_then(mneme_core::Value::as_sequence)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                format!("missing sequence property {key}"),
            )
        })?;
    if seq.len() > max_items as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("{key} exceeds bound of {max_items}"),
        ));
    }
    let path = mneme_core::Path::root().field(key);
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let id = mneme_core::RecordId::from_value(item, &path).map_err(|diag| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                diag.to_string(),
            )
        })?;
        out.push(id);
    }
    Ok(out)
}

fn parse_steps(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
) -> crate::failure::Result<Vec<PlaybookStep>> {
    let seq = dict_get(dict, PROP_STEPS)
        .and_then(mneme_core::Value::as_sequence)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "missing steps sequence",
            )
        })?;
    if seq.len() > MAX_PLAYBOOK_STEPS as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("steps exceed bound of {MAX_PLAYBOOK_STEPS}"),
        ));
    }
    let mut steps = Vec::with_capacity(seq.len());
    for item in seq {
        let step_dict = item.as_dictionary().ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "step entry must be a dictionary",
            )
        })?;
        let instruction = dict_get(step_dict, PROP_INSTRUCTION)
            .and_then(mneme_core::Value::as_string)
            .ok_or_else(|| {
                crate::failure::EvidenceError::invalid(
                    record_id,
                    PLAYBOOK_ENTITY_TYPE,
                    "step missing instruction string",
                )
            })?
            .to_owned();
        let verification = match dict_get(step_dict, PROP_VERIFICATION) {
            Some(value) => Some(
                value
                    .as_string()
                    .ok_or_else(|| {
                        crate::failure::EvidenceError::invalid(
                            record_id,
                            PLAYBOOK_ENTITY_TYPE,
                            "step verification must be a string",
                        )
                    })?
                    .to_owned(),
            ),
            None => None,
        };
        steps.push(PlaybookStep {
            instruction,
            verification,
        });
    }
    Ok(steps)
}

fn parse_pinned_dependencies(
    record_id: mneme_core::RecordId,
    dict: &std::collections::BTreeMap<mneme_core::Value, mneme_core::Value>,
) -> crate::failure::Result<Vec<PinnedDependency>> {
    let seq = dict_get(dict, PROP_PINNED_DEPENDENCIES)
        .and_then(mneme_core::Value::as_sequence)
        .ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "missing pinned-dependencies sequence",
            )
        })?;
    if seq.len() > MAX_PLAYBOOK_DEPENDENCIES as usize {
        return Err(crate::failure::EvidenceError::invalid(
            record_id,
            PLAYBOOK_ENTITY_TYPE,
            format!("pinned-dependencies exceeds bound of {MAX_PLAYBOOK_DEPENDENCIES}"),
        ));
    }
    let mut deps = Vec::with_capacity(seq.len());
    for item in seq {
        let dep_dict = item.as_dictionary().ok_or_else(|| {
            crate::failure::EvidenceError::invalid(
                record_id,
                PLAYBOOK_ENTITY_TYPE,
                "pinned dependency must be a dictionary",
            )
        })?;
        let dep_id = dict_get(dep_dict, PROP_RECORD_ID)
            .ok_or_else(|| {
                crate::failure::EvidenceError::invalid(
                    record_id,
                    PLAYBOOK_ENTITY_TYPE,
                    "pinned dependency missing record-id",
                )
            })
            .and_then(|val| {
                mneme_core::RecordId::from_value(
                    val,
                    &mneme_core::Path::root().field(PROP_RECORD_ID),
                )
                .map_err(|diag| {
                    crate::failure::EvidenceError::invalid(
                        record_id,
                        PLAYBOOK_ENTITY_TYPE,
                        diag.to_string(),
                    )
                })
            })?;
        let expected_revision = match dict_get(dep_dict, PROP_EXPECTED_REVISION) {
            Some(val) => Some(
                mneme_core::RevisionId::from_value(
                    val,
                    &mneme_core::Path::root().field(PROP_EXPECTED_REVISION),
                )
                .map_err(|diag| {
                    crate::failure::EvidenceError::invalid(
                        record_id,
                        PLAYBOOK_ENTITY_TYPE,
                        diag.to_string(),
                    )
                })?,
            ),
            None => None,
        };
        let expected_digest = match dict_get(dep_dict, PROP_EXPECTED_DIGEST) {
            Some(val) => Some(
                mneme_core::ContentDigest::from_value(
                    val,
                    &mneme_core::Path::root().field(PROP_EXPECTED_DIGEST),
                )
                .map_err(|diag| {
                    crate::failure::EvidenceError::invalid(
                        record_id,
                        PLAYBOOK_ENTITY_TYPE,
                        diag.to_string(),
                    )
                })?,
            ),
            None => None,
        };
        deps.push(PinnedDependency {
            record_id: dep_id,
            expected_revision,
            expected_digest,
        });
    }
    Ok(deps)
}

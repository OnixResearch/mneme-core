//! Copy-on-write epistemic memory branches and typed Memory PR workflows.
//!
//! A branch anchors at one committed parent `(base_revision, base_sequence,
//! eligibility_generation)` with zero blob copying and appends speculative
//! records in isolation from the parent head and sibling branches. Every branch
//! read, conflict check, rebase, and merge strictly enforces the parent
//! workspace's live erasure barriers, suppressions, and key punctures.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Stable 128-bit identity for a copy-on-write memory branch.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchId([u8; 16]);

impl BranchId {
    /// Construct from 16 raw bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        BranchId(bytes)
    }

    /// Borrow the raw 16 bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Encode as 32 lowercase hexadecimal characters.
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// Decode 32 hexadecimal characters into a branch identity.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0_u8; 16];
        for (index, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[index * 2])?;
            let lo = hex_nibble(bytes[index * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(BranchId(out))
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl std::fmt::Debug for BranchId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "BranchId({})", self.to_hex())
    }
}

impl std::fmt::Display for BranchId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Lifecycle state of a persisted memory branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BranchState {
    /// Active branch accepting speculative commits, rebases, and merge checks.
    Open,
    /// Branch whose records have been merged into the parent workspace.
    Merged,
}

impl BranchState {
    /// Stable lowercase persistence symbol.
    pub const fn as_str(self) -> &'static str {
        match self {
            BranchState::Open => "open",
            BranchState::Merged => "merged",
        }
    }

    /// Parse a persisted state symbol.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(BranchState::Open),
            "merged" => Some(BranchState::Merged),
            _ => None,
        }
    }
}

/// Metadata anchor for one copy-on-write memory branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchMetadata {
    pub branch_id: BranchId,
    pub name: String,
    pub scope: mneme_core::ScopeId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub base_sequence: u64,
    pub base_eligibility_generation: u64,
    pub head_sequence: u64,
    pub state: BranchState,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
}

/// A speculative mutation batch submitted to one open branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchCommitCommand {
    pub actor: String,
    pub idempotency_key: String,
    pub records: Vec<crate::requests::RecordDraft>,
    pub source_blobs: Vec<crate::requests::SourceBlobDraft>,
}

impl BranchCommitCommand {
    /// Canonical request digest binding actor, records, and source blobs.
    pub fn request_digest(&self) -> mneme_core::ContentDigest {
        let value = mneme_core::Value::record_named(
            "branch-commit-request",
            vec![
                mneme_core::Value::string(self.actor.clone()),
                mneme_core::Value::set(self.records.iter().map(draft_request_value)),
                mneme_core::Value::set(
                    self.source_blobs
                        .iter()
                        .map(|blob| blob.digest().to_value()),
                ),
            ],
        );
        mneme_core::ContentDigest::of_payload(&value)
    }
}

fn draft_request_value(draft: &crate::requests::RecordDraft) -> mneme_core::Value {
    let parents = draft.parents();
    let parent_value = if parents.is_empty() {
        mneme_core::Value::symbol("none")
    } else if parents.len() == 1 {
        parents
            .iter()
            .next()
            .map_or_else(|| mneme_core::Value::symbol("none"), |rev| rev.to_value())
    } else {
        mneme_core::Value::set(parents.iter().map(|rev| rev.to_value()))
    };
    mneme_core::Value::record_named(
        "branch-draft-record",
        vec![
            mneme_core::Value::integer(i64::from(draft.schema_version)),
            draft.kind.to_value(),
            draft.record_id.to_value(),
            draft.revision_id.to_value(),
            parent_value,
            draft.scope.to_value(),
            draft.payload.to_value(),
        ],
    )
}

/// Outcome of one speculative commit appended to a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchCommitOutcome {
    pub branch_id: BranchId,
    pub branch_sequence: u64,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
    pub record_count: u64,
}

/// Merged view of a branch (`base_revision` overlayed with branch delta) with
/// all live parent erasure barriers, suppressions, and key punctures applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchSnapshot {
    pub branch: BranchMetadata,
    /// Live parent eligibility generation observed when assembling this view.
    pub eligibility_generation: u64,
    /// Visible records after overlaying branch commits and applying live
    /// parent suppressions.
    pub records: Vec<mneme_core::RecordEnvelope>,
    /// Snapshot index over the visible merged records.
    pub index: mneme_core::SnapshotIndex,
    /// Count of branch-delta records hidden by live parent erasure barriers.
    pub suppressed_branch_record_count: u64,
}

impl BranchSnapshot {
    /// Look up one visible record by identity.
    pub fn get(&self, record_id: mneme_core::RecordId) -> Option<&mneme_core::RecordEnvelope> {
        self.records
            .iter()
            .find(|record| record.record_id == record_id)
    }

    /// Return every visible record of `kind`.
    pub fn records_by_kind(
        &self,
        kind: mneme_core::RecordKind,
    ) -> Vec<&mneme_core::RecordEnvelope> {
        self.records
            .iter()
            .filter(|record| record.kind == kind)
            .collect()
    }

    /// Return every visible assertion record.
    pub fn assertions(&self) -> Vec<&mneme_core::RecordEnvelope> {
        self.records_by_kind(mneme_core::RecordKind::Assertion)
    }
}

/// Pair of base and branch revisions for a record modified on a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatedRecord {
    pub record_id: mneme_core::RecordId,
    pub base: mneme_core::RecordEnvelope,
    pub branch: mneme_core::RecordEnvelope,
}

/// Typed diff of a branch relative to its base anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchDiff {
    pub branch_id: BranchId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub head_sequence: u64,
    pub eligibility_generation: u64,
    /// Records introduced on the branch that did not exist at `base_revision`.
    pub added: Vec<mneme_core::RecordEnvelope>,
    /// Existing records updated on the branch (excluding assertion retractions).
    pub updated: Vec<UpdatedRecord>,
    /// Existing assertions transitioned to `Lifecycle::Retracted` on the branch.
    pub retracted: Vec<UpdatedRecord>,
}

impl BranchDiff {
    /// Whether the branch introduces no visible record changes.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.updated.is_empty() && self.retracted.is_empty()
    }

    /// Total number of added, updated, and retracted records in this diff.
    pub fn changed_count(&self) -> u64 {
        let mut count = 0_u64;
        for _ in &self.added {
            count = count.saturating_add(1);
        }
        for _ in &self.updated {
            count = count.saturating_add(1);
        }
        for _ in &self.retracted {
            count = count.saturating_add(1);
        }
        count
    }
}

/// One structured conflict detected between a branch and the live parent head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchConflict {
    /// Parent workspace head moved since the branch was anchored.
    StaleBase {
        base_revision: mneme_core::WorkspaceRevisionId,
        base_sequence: u64,
        current_revision: mneme_core::WorkspaceRevisionId,
        current_sequence: u64,
    },
    /// Parent eligibility/erasure generation advanced since the branch anchor.
    BarrierAdvanced {
        base_generation: u64,
        current_generation: u64,
    },
    /// Active parent and branch assertions compete on the same
    /// `(subject, predicate)` with overlapping `valid_time` intervals.
    CompetingAssertion {
        subject: mneme_core::RecordId,
        predicate: String,
        parent_record_id: mneme_core::RecordId,
        parent_revision_id: mneme_core::RevisionId,
        branch_record_id: mneme_core::RecordId,
        branch_revision_id: mneme_core::RevisionId,
        parent_valid_time: mneme_core::ValidTime,
        branch_valid_time: mneme_core::ValidTime,
    },
    /// Parent and branch both modified the same record identity concurrently.
    ConcurrentRecordEdit {
        record_id: mneme_core::RecordId,
        kind: mneme_core::RecordKind,
        base_revision_id: Option<mneme_core::RevisionId>,
        parent_revision_id: mneme_core::RevisionId,
        branch_revision_id: mneme_core::RevisionId,
    },
    /// A branch record or its retained content is suppressed or punctured by
    /// the parent workspace's live retention barriers.
    SuppressedRecord {
        record_id: mneme_core::RecordId,
        revision_id: mneme_core::RevisionId,
        reason: String,
    },
    /// A branch record references a parent ancestor, source, or evidence record
    /// that has been forgotten, suppressed, pruned, or retracted.
    InvalidatedReference {
        branch_record_id: mneme_core::RecordId,
        branch_revision_id: mneme_core::RevisionId,
        referenced_record_id: mneme_core::RecordId,
        field: String,
        reason: String,
    },
}

impl BranchConflict {
    /// Deterministic, canonical identifier for this conflict.
    pub fn conflict_id(&self) -> String {
        match self {
            BranchConflict::StaleBase { .. } => "stale-base".to_owned(),
            BranchConflict::BarrierAdvanced { .. } => "barrier-advanced".to_owned(),
            BranchConflict::CompetingAssertion {
                parent_record_id,
                branch_record_id,
                ..
            } => format!(
                "competing-{}-{}",
                parent_record_id.to_hex(),
                branch_record_id.to_hex()
            ),
            BranchConflict::ConcurrentRecordEdit { record_id, .. } => {
                format!("concurrent-{}", record_id.to_hex())
            }
            BranchConflict::SuppressedRecord { record_id, .. } => {
                format!("suppressed-{}", record_id.to_hex())
            }
            BranchConflict::InvalidatedReference {
                branch_record_id,
                referenced_record_id,
                field,
                ..
            } => format!(
                "invalidated-{}-{}-{}",
                branch_record_id.to_hex(),
                referenced_record_id.to_hex(),
                field
            ),
        }
    }

    /// Whether this conflict is a semantic data conflict that can be resolved
    /// explicitly with a [`ConflictChoice`].
    pub fn is_semantic(&self) -> bool {
        matches!(
            self,
            BranchConflict::CompetingAssertion { .. } | BranchConflict::ConcurrentRecordEdit { .. }
        )
    }

    /// Whether this conflict represents a retention/erasure violation that can
    /// never be overridden by any merge policy or conflict choice.
    pub fn is_erasure_violation(&self) -> bool {
        matches!(
            self,
            BranchConflict::SuppressedRecord { .. } | BranchConflict::InvalidatedReference { .. }
        )
    }

    /// Whether this conflict blocks a clean rebase (anything beyond stale base
    /// or an unrelated barrier advance).
    pub fn blocks_rebase(&self) -> bool {
        !matches!(
            self,
            BranchConflict::StaleBase { .. } | BranchConflict::BarrierAdvanced { .. }
        )
    }
}

/// Explicit per-conflict resolution choice for atomic branch merges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConflictChoice {
    /// Keep the parent workspace's record and omit the conflicting branch
    /// record (and branch-only records supporting only that edit).
    KeepParent,
    /// Promote the branch's record, updating its predecessor to parent head
    /// for same-ID edits or retracting the competing parent assertion with an
    /// attributed decision in the same atomic commit for distinct-ID competing
    /// assertions.
    TakeBranch,
    /// Land both competing assertions as `Lifecycle::Disputed` with full
    /// preserved provenance (valid only for `CompetingAssertion` conflicts).
    MarkDisputed,
}

impl ConflictChoice {
    /// Stable lowercase symbol for serialization and audit logging.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConflictChoice::KeepParent => "keep-parent",
            ConflictChoice::TakeBranch => "take-branch",
            ConflictChoice::MarkDisputed => "mark-disputed",
        }
    }

    /// Parse a canonical conflict choice symbol.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "keep-parent" => Some(ConflictChoice::KeepParent),
            "take-branch" => Some(ConflictChoice::TakeBranch),
            "mark-disputed" => Some(ConflictChoice::MarkDisputed),
            _ => None,
        }
    }
}

/// One downstream record in the parent head affected by records changed on a
/// branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlastRadiusEntry {
    pub dependent_record_id: mneme_core::RecordId,
    pub dependent_revision_id: mneme_core::RevisionId,
    pub dependent_kind: mneme_core::RecordKind,
    pub caused_by: mneme_core::RecordId,
    pub via_field: String,
    pub depth: u32,
}

/// Full conflict and blast-radius analysis for one branch against parent head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictReport {
    pub branch_id: BranchId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub current_revision: mneme_core::WorkspaceRevisionId,
    pub base_eligibility_generation: u64,
    pub current_eligibility_generation: u64,
    pub conflicts: Vec<BranchConflict>,
    pub blast_radius: Vec<BlastRadiusEntry>,
}

impl ConflictReport {
    /// Whether any conflict (including stale base or barrier advance) exists.
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    /// Whether any semantic or retention conflict blocks a rebase.
    pub fn has_rebase_blockers(&self) -> bool {
        self.conflicts.iter().any(BranchConflict::blocks_rebase)
    }

    /// Whether any live erasure/suppression violation exists.
    pub fn has_erasure_violations(&self) -> bool {
        self.conflicts
            .iter()
            .any(BranchConflict::is_erasure_violation)
    }
}

/// Outcome of attempting to rebase a branch onto the parent's current head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebaseOutcome {
    /// The branch was conflict-free and its anchor advanced to parent head.
    Rebased {
        branch: BranchMetadata,
        previous_base_revision: mneme_core::WorkspaceRevisionId,
        previous_eligibility_generation: u64,
    },
    /// Rebase was refused fail-closed due to conflicts.
    Conflicted(ConflictReport),
}

impl RebaseOutcome {
    /// Whether the rebase succeeded.
    pub fn is_rebased(&self) -> bool {
        matches!(self, RebaseOutcome::Rebased { .. })
    }

    /// Conflicts when the rebase was refused; empty on success.
    pub fn conflicts(&self) -> &[BranchConflict] {
        match self {
            RebaseOutcome::Rebased { .. } => &[],
            RebaseOutcome::Conflicted(report) => &report.conflicts,
        }
    }
}

/// Policy governing how `merge_branch` handles competing assertions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergePolicy {
    /// Refuse the merge with a structured conflict report if any conflict
    /// (including competing assertions or a stale base) exists.
    FailOnConflict,
    /// Land competing assertions explicitly as `Lifecycle::Disputed` with full
    /// preserved provenance from both sides, never silently dropping or
    /// overwriting the parent assertion. Live erasure barriers still refuse
    /// fail-closed.
    MarkDisputed,
}

/// Record identities paired as `Lifecycle::Disputed` during a `MarkDisputed`
/// merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputedMergePair {
    pub subject: mneme_core::RecordId,
    pub predicate: String,
    pub parent_record_id: mneme_core::RecordId,
    pub parent_revision_id: mneme_core::RevisionId,
    pub branch_record_id: mneme_core::RecordId,
    pub branch_revision_id: mneme_core::RevisionId,
}

/// Successful merge attribution and summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedBranch {
    pub branch_id: BranchId,
    pub commit: crate::coordinator::CommitOutcome,
    pub policy: MergePolicy,
    pub merged_record_count: u64,
    pub disputed_pairs: Vec<DisputedMergePair>,
}

/// Outcome of attempting to merge a branch into its parent workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Accepted branch records landed as an ordinary attributed parent commit.
    Merged(MergedBranch),
    /// Merge was refused fail-closed with structured conflicts.
    Conflicted(ConflictReport),
}

/// Alias for [`MergeOutcome`] used by explicit resolution merges.
pub type BranchMergeOutcome = MergeOutcome;

impl MergeOutcome {
    /// Whether the merge landed on parent.
    pub fn is_merged(&self) -> bool {
        matches!(self, MergeOutcome::Merged(_))
    }

    /// Extract the merged details when `MergeOutcome::Merged`.
    pub fn into_merged(self) -> Option<MergedBranch> {
        match self {
            MergeOutcome::Merged(merged) => Some(merged),
            MergeOutcome::Conflicted(_) => None,
        }
    }

    /// Structured conflicts when refused; empty when merged.
    pub fn conflicts(&self) -> &[BranchConflict] {
        match self {
            MergeOutcome::Merged(_) => &[],
            MergeOutcome::Conflicted(report) => &report.conflicts,
        }
    }
}

/// Extracted epistemic key for an assertion record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssertionFacts {
    pub(crate) subject: mneme_core::RecordId,
    pub(crate) predicate: String,
    pub(crate) value: mneme_core::Value,
    pub(crate) stance: String,
    pub(crate) lifecycle: mneme_core::Lifecycle,
    pub(crate) valid_time: mneme_core::ValidTime,
}

/// One typed reference extracted from a record payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordReference {
    pub(crate) field: String,
    pub(crate) target: mneme_core::RecordId,
    pub(crate) pinned_revision: Option<mneme_core::RevisionId>,
}

/// Whether two `ValidTime` intervals overlap.
///
/// `ValidTime::Unknown` conservatively overlaps every interval so claims with
/// unknown temporal bounds never silently bypass conflict detection.
pub fn valid_time_overlaps(left: mneme_core::ValidTime, right: mneme_core::ValidTime) -> bool {
    match (left, right) {
        (mneme_core::ValidTime::Unknown, _) | (_, mneme_core::ValidTime::Unknown) => true,
        (
            mneme_core::ValidTime::Bounded {
                start: left_start,
                end: left_end,
            },
            mneme_core::ValidTime::Bounded {
                start: right_start,
                end: right_end,
            },
        ) => {
            let left_before_right = match (left_end, right_start) {
                (Some(end), Some(start)) => end < start,
                _ => false,
            };
            let right_before_left = match (right_end, left_start) {
                (Some(end), Some(start)) => end < start,
                _ => false,
            };
            !left_before_right && !right_before_left
        }
    }
}

/// Extract the epistemic facts of an assertion envelope, if well-formed.
pub(crate) fn assertion_facts(record: &mneme_core::RecordEnvelope) -> Option<AssertionFacts> {
    if record.kind != mneme_core::RecordKind::Assertion {
        return None;
    }
    let path = mneme_core::Path::root();
    let subject = record
        .payload
        .get("subject")
        .and_then(|value| mneme_core::Reference::from_value(value, &path).ok())
        .and_then(|reference| reference.target())?;
    let predicate = record
        .payload
        .get("predicate")
        .and_then(mneme_core::Value::as_symbol)?
        .as_str()
        .to_owned();
    let value = record.payload.get("value")?.clone();
    let stance = record
        .payload
        .get("stance")
        .and_then(mneme_core::Value::as_symbol)?
        .as_str()
        .to_owned();
    let lifecycle = record.assertion_lifecycle()?;
    let valid_time = record
        .payload
        .get("valid-time")
        .and_then(|value| mneme_core::ValidTime::from_value(value, &path).ok())
        .unwrap_or(mneme_core::ValidTime::Unknown);
    Some(AssertionFacts {
        subject,
        predicate,
        value,
        stance,
        lifecycle,
        valid_time,
    })
}

/// Whether an assertion lifecycle is active for conflict detection.
pub(crate) const fn is_active_lifecycle(lifecycle: mneme_core::Lifecycle) -> bool {
    matches!(
        lifecycle,
        mneme_core::Lifecycle::Proposed
            | mneme_core::Lifecycle::Accepted
            | mneme_core::Lifecycle::Disputed
    )
}

/// Check whether `parent` and `branch` are competing assertions on the same
/// `(subject, predicate)` with overlapping `valid_time` and conflicting claim.
pub(crate) fn competing_assertion_conflict(
    parent: &mneme_core::RecordEnvelope,
    branch: &mneme_core::RecordEnvelope,
) -> Option<BranchConflict> {
    let parent_facts = assertion_facts(parent)?;
    let branch_facts = assertion_facts(branch)?;
    if !is_active_lifecycle(parent_facts.lifecycle) || !is_active_lifecycle(branch_facts.lifecycle)
    {
        return None;
    }
    if parent_facts.subject != branch_facts.subject
        || parent_facts.predicate != branch_facts.predicate
    {
        return None;
    }
    if !valid_time_overlaps(parent_facts.valid_time, branch_facts.valid_time) {
        return None;
    }
    let claims_differ =
        parent_facts.value != branch_facts.value || parent_facts.stance != branch_facts.stance;
    if !claims_differ {
        return None;
    }
    Some(BranchConflict::CompetingAssertion {
        subject: parent_facts.subject,
        predicate: parent_facts.predicate,
        parent_record_id: parent.record_id,
        parent_revision_id: parent.revision_id,
        branch_record_id: branch.record_id,
        branch_revision_id: branch.revision_id,
        parent_valid_time: parent_facts.valid_time,
        branch_valid_time: branch_facts.valid_time,
    })
}

/// Extract every local or pinned record reference carried in `record.payload`.
pub(crate) fn extract_record_references(
    record: &mneme_core::RecordEnvelope,
) -> Vec<RecordReference> {
    let mut references = Vec::new();
    let path = mneme_core::Path::root();
    for (field, value) in record.payload.as_map() {
        collect_value_references(field.as_str(), value, &path, &mut references);
    }
    references
}

fn collect_value_references(
    field: &str,
    value: &mneme_core::Value,
    path: &mneme_core::Path,
    out: &mut Vec<RecordReference>,
) {
    if let Ok(reference) = mneme_core::Reference::from_value(value, path) {
        if let Some(target) = reference.target() {
            let pinned_revision = match reference {
                mneme_core::Reference::Pinned { revision, .. } => Some(revision),
                _ => None,
            };
            out.push(RecordReference {
                field: field.to_owned(),
                target,
                pinned_revision,
            });
        }
        return;
    }
    match value {
        mneme_core::Value::Set(items) => {
            for item in items {
                collect_value_references(field, item, path, out);
            }
        }
        mneme_core::Value::Sequence(items) => {
            for item in items {
                collect_value_references(field, item, path, out);
            }
        }
        mneme_core::Value::Dictionary(entries) => {
            for item in entries.values() {
                collect_value_references(field, item, path, out);
            }
        }
        _ => {}
    }
}

/// Compute the transitive downstream blast radius of `changed_ids` across
/// `parent_records` using a bounded breadth-first traversal.
pub(crate) fn compute_blast_radius(
    parent_records: &[mneme_core::RecordEnvelope],
    changed_ids: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> Vec<BlastRadiusEntry> {
    if changed_ids.is_empty() || parent_records.is_empty() {
        return Vec::new();
    }
    let mut dependents_of: std::collections::BTreeMap<mneme_core::RecordId, Vec<(usize, String)>> =
        std::collections::BTreeMap::new();
    for (index, record) in parent_records.iter().enumerate() {
        for reference in extract_record_references(record) {
            if reference.target != record.record_id {
                dependents_of
                    .entry(reference.target)
                    .or_default()
                    .push((index, reference.field));
            }
        }
    }
    let mut visited: std::collections::BTreeSet<mneme_core::RecordId> = changed_ids.clone();
    let mut queue: std::collections::VecDeque<(mneme_core::RecordId, u32)> = changed_ids
        .iter()
        .map(|record_id| (*record_id, 0_u32))
        .collect();
    let mut entries = Vec::new();
    while let Some((source_id, depth)) = queue.pop_front() {
        let Some(dependents) = dependents_of.get(&source_id) else {
            continue;
        };
        let next_depth = depth.saturating_add(1);
        for (index, field) in dependents {
            let dependent = &parent_records[*index];
            if !visited.insert(dependent.record_id) {
                continue;
            }
            entries.push(BlastRadiusEntry {
                dependent_record_id: dependent.record_id,
                dependent_revision_id: dependent.revision_id,
                dependent_kind: dependent.kind,
                caused_by: source_id,
                via_field: field.clone(),
                depth: next_depth,
            });
            queue.push_back((dependent.record_id, next_depth));
        }
    }
    entries.sort_by(|left, right| {
        left.depth
            .cmp(&right.depth)
            .then_with(|| left.dependent_record_id.cmp(&right.dependent_record_id))
            .then_with(|| left.via_field.cmp(&right.via_field))
    });
    entries
}

/// Build a `Lifecycle::Disputed` draft from `source`, preserving every original
/// payload field and attaching explicit dispute provenance naming the competing
/// assertion and branch.
pub(crate) struct DisputedDraftInput<'a> {
    pub(crate) source: &'a mneme_core::RecordEnvelope,
    pub(crate) origin_record_id: mneme_core::RecordId,
    pub(crate) origin_revision_id: mneme_core::RevisionId,
    pub(crate) record_id: mneme_core::RecordId,
    pub(crate) revision_id: mneme_core::RevisionId,
    pub(crate) predecessor: Option<mneme_core::RevisionId>,
    pub(crate) competing_record_id: mneme_core::RecordId,
    pub(crate) competing_revision_id: mneme_core::RevisionId,
    pub(crate) branch_id: BranchId,
    pub(crate) branch_name: &'a str,
    pub(crate) side: &'static str,
}

pub(crate) fn build_disputed_assertion_draft(
    input: DisputedDraftInput<'_>,
) -> crate::requests::RecordDraft {
    debug_assert_eq!(input.source.kind, mneme_core::RecordKind::Assertion);
    let mut payload = input.source.payload.clone();
    payload.insert(
        mneme_core::Symbol::from("lifecycle"),
        mneme_core::Value::symbol(mneme_core::Lifecycle::Disputed.symbol()),
    );
    let dispute_entry = mneme_core::Value::record_named(
        "branch-dispute",
        vec![
            mneme_core::Value::string(input.branch_id.to_hex()),
            mneme_core::Value::string(input.branch_name.to_owned()),
            mneme_core::Value::symbol(input.side),
            input.competing_record_id.to_value(),
            input.competing_revision_id.to_value(),
            input.origin_record_id.to_value(),
            input.origin_revision_id.to_value(),
        ],
    );
    let mut existing_disputes = match payload.get("disputed-with") {
        Some(mneme_core::Value::Set(items)) => items.clone(),
        _ => std::collections::BTreeSet::new(),
    };
    existing_disputes.insert(dispute_entry);
    payload.insert(
        mneme_core::Symbol::from("disputed-with"),
        mneme_core::Value::Set(existing_disputes),
    );
    crate::requests::RecordDraft {
        schema_version: input.source.schema_version,
        kind: input.source.kind,
        record_id: input.record_id,
        revision_id: input.revision_id,
        predecessor: input.predecessor,
        scope: input.source.scope.clone(),
        payload,
    }
}

/// Policy label recorded on attributed merge-resolution decisions.
pub(crate) const MERGE_RESOLUTION_POLICY: &str = "branch-merge-resolution/v1";

/// Minimum schema version carrying `RecordKind::Decision` and `Assertion.decision`.
const EVIDENCE_SCHEMA_VERSION: u32 = 2;

/// Inputs for building an attributed `Lifecycle::Retracted` parent transition
/// plus its backing `RecordKind::Decision` in one atomic commit.
pub(crate) struct ParentRetractionInput<'a> {
    pub(crate) parent: &'a mneme_core::RecordEnvelope,
    pub(crate) decision_id: mneme_core::RecordId,
    pub(crate) decision_revision_id: mneme_core::RevisionId,
    pub(crate) retracted_revision_id: mneme_core::RevisionId,
    pub(crate) actor: &'a str,
    pub(crate) input_revision: mneme_core::WorkspaceRevisionId,
    pub(crate) branch_name: &'a str,
    pub(crate) replacing_branch_ids: &'a [mneme_core::RecordId],
}

/// Build the attributed retraction decision and retracted parent assertion
/// revision emitted atomically when a distinct-ID `CompetingAssertion` is
/// resolved with [`ConflictChoice::TakeBranch`].
pub(crate) fn build_parent_retraction_drafts(
    input: ParentRetractionInput<'_>,
) -> (crate::requests::RecordDraft, crate::requests::RecordDraft) {
    debug_assert_eq!(input.parent.kind, mneme_core::RecordKind::Assertion);
    let rationale = format!(
        "explicit take-branch resolution while merging branch {}",
        input.branch_name
    );
    let mut decision_entries = vec![
        (
            mneme_core::Symbol::from("decision-kind"),
            mneme_core::Value::symbol("retraction"),
        ),
        (
            mneme_core::Symbol::from("target"),
            mneme_core::Reference::local(input.parent.record_id, mneme_core::RecordKind::Assertion)
                .to_value(),
        ),
        (
            mneme_core::Symbol::from("actor"),
            mneme_core::Value::string(input.actor.to_owned()),
        ),
        (
            mneme_core::Symbol::from("policy"),
            mneme_core::Value::string(MERGE_RESOLUTION_POLICY.to_owned()),
        ),
        (
            mneme_core::Symbol::from("input-revision"),
            input.input_revision.to_value(),
        ),
        (
            mneme_core::Symbol::from("outcome"),
            mneme_core::Value::symbol("retracted"),
        ),
        (
            mneme_core::Symbol::from("rationale"),
            mneme_core::Value::string(rationale),
        ),
        (
            mneme_core::Symbol::from("evidence"),
            mneme_core::Value::set([]),
        ),
    ];
    if !input.replacing_branch_ids.is_empty() {
        decision_entries.push((
            mneme_core::Symbol::from("related"),
            mneme_core::Value::set(input.replacing_branch_ids.iter().map(|id| {
                mneme_core::Reference::local(*id, mneme_core::RecordKind::Assertion).to_value()
            })),
        ));
    }
    let decision = crate::requests::RecordDraft {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        kind: mneme_core::RecordKind::Decision,
        record_id: input.decision_id,
        revision_id: input.decision_revision_id,
        predecessor: None,
        scope: input.parent.scope.clone(),
        payload: mneme_core::Payload::new(decision_entries),
    };

    let mut assertion_payload = input.parent.payload.clone();
    assertion_payload.set_envelope_extra_parents(std::collections::BTreeSet::new());
    assertion_payload.insert(
        mneme_core::Symbol::from("lifecycle"),
        mneme_core::Value::symbol(mneme_core::Lifecycle::Retracted.symbol()),
    );
    assertion_payload.insert(
        mneme_core::Symbol::from("decision"),
        mneme_core::Reference::local(input.decision_id, mneme_core::RecordKind::Decision)
            .to_value(),
    );
    let retracted_assertion = crate::requests::RecordDraft {
        schema_version: input.parent.schema_version.max(EVIDENCE_SCHEMA_VERSION),
        kind: mneme_core::RecordKind::Assertion,
        record_id: input.parent.record_id,
        revision_id: input.retracted_revision_id,
        predecessor: Some(input.parent.revision_id),
        scope: input.parent.scope.clone(),
        payload: assertion_payload,
    };
    (decision, retracted_assertion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_id_hex_roundtrips_and_rejects_malformed() {
        let id = BranchId::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        let hex = id.to_hex();
        assert_eq!(hex, "0123456789abcdeffedcba9876543210");
        assert_eq!(BranchId::from_hex(&hex), Some(id));
        assert_eq!(BranchId::from_hex("short"), None);
        assert_eq!(BranchId::from_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"), None);
    }

    #[test]
    fn valid_time_overlap_distinguishes_disjoint_and_overlapping_intervals() {
        let t1 = mneme_core::Timestamp::from_nanos(100);
        let t2 = mneme_core::Timestamp::from_nanos(200);
        let t3 = mneme_core::Timestamp::from_nanos(201);
        let t4 = mneme_core::Timestamp::from_nanos(300);

        let first = mneme_core::ValidTime::between(t1, t2).expect("first");
        let touching = mneme_core::ValidTime::between(t2, t4).expect("touching");
        let disjoint = mneme_core::ValidTime::between(t3, t4).expect("disjoint");
        let open_after = mneme_core::ValidTime::since(t3);
        let open_before = mneme_core::ValidTime::until(t2);

        assert!(valid_time_overlaps(first, touching));
        assert!(!valid_time_overlaps(first, disjoint));
        assert!(!valid_time_overlaps(open_before, open_after));
        assert!(valid_time_overlaps(first, mneme_core::ValidTime::Unknown));
        assert!(valid_time_overlaps(
            mneme_core::ValidTime::Unknown,
            disjoint
        ));
        assert!(valid_time_overlaps(
            mneme_core::ValidTime::always(),
            disjoint
        ));
    }

    #[test]
    fn competing_assertion_detects_overlap_and_ignores_disjoint_or_retracted() {
        let parent = mneme_core::fixtures::accepted_assertion();
        let mut competing = parent.clone();
        competing.record_id = mneme_core::RecordId::from_bytes([0x99; 16]);
        competing.revision_id = mneme_core::RevisionId::from_bytes([0x98; 16]);
        competing.predecessor = None;
        competing.payload.insert(
            mneme_core::Symbol::from("value"),
            mneme_core::Value::string("Postgres"),
        );
        assert!(competing_assertion_conflict(&parent, &competing).is_some());

        let mut retracted = competing.clone();
        retracted.payload.insert(
            mneme_core::Symbol::from("lifecycle"),
            mneme_core::Value::symbol("retracted"),
        );
        assert!(competing_assertion_conflict(&parent, &retracted).is_none());

        let mut bounded_parent = parent.clone();
        bounded_parent.payload.insert(
            mneme_core::Symbol::from("valid-time"),
            mneme_core::ValidTime::between(
                mneme_core::Timestamp::from_nanos(10),
                mneme_core::Timestamp::from_nanos(20),
            )
            .expect("interval")
            .to_value(),
        );
        let mut disjoint_branch = competing.clone();
        disjoint_branch.payload.insert(
            mneme_core::Symbol::from("valid-time"),
            mneme_core::ValidTime::between(
                mneme_core::Timestamp::from_nanos(21),
                mneme_core::Timestamp::from_nanos(30),
            )
            .expect("interval")
            .to_value(),
        );
        assert!(competing_assertion_conflict(&bounded_parent, &disjoint_branch).is_none());
    }

    #[test]
    fn conflict_id_and_semantic_classification_are_deterministic() {
        let parent_id = mneme_core::RecordId::from_bytes([0x11; 16]);
        let branch_id = mneme_core::RecordId::from_bytes([0x22; 16]);
        let rev_a = mneme_core::RevisionId::from_bytes([0x33; 16]);
        let rev_b = mneme_core::RevisionId::from_bytes([0x44; 16]);
        let ws_rev = mneme_core::WorkspaceRevisionId::from_bytes([0x55; 16]);

        let stale = BranchConflict::StaleBase {
            base_revision: ws_rev,
            base_sequence: 1,
            current_revision: ws_rev,
            current_sequence: 2,
        };
        assert_eq!(stale.conflict_id(), "stale-base");
        assert!(!stale.is_semantic());

        let barrier = BranchConflict::BarrierAdvanced {
            base_generation: 1,
            current_generation: 2,
        };
        assert_eq!(barrier.conflict_id(), "barrier-advanced");
        assert!(!barrier.is_semantic());

        let competing = BranchConflict::CompetingAssertion {
            subject: parent_id,
            predicate: "storage-engine".to_owned(),
            parent_record_id: parent_id,
            parent_revision_id: rev_a,
            branch_record_id: branch_id,
            branch_revision_id: rev_b,
            parent_valid_time: mneme_core::ValidTime::Unknown,
            branch_valid_time: mneme_core::ValidTime::Unknown,
        };
        assert_eq!(
            competing.conflict_id(),
            format!("competing-{}-{}", parent_id.to_hex(), branch_id.to_hex())
        );
        assert!(competing.is_semantic());

        let concurrent = BranchConflict::ConcurrentRecordEdit {
            record_id: parent_id,
            kind: mneme_core::RecordKind::Entity,
            base_revision_id: None,
            parent_revision_id: rev_a,
            branch_revision_id: rev_b,
        };
        assert_eq!(
            concurrent.conflict_id(),
            format!("concurrent-{}", parent_id.to_hex())
        );
        assert!(concurrent.is_semantic());

        let suppressed = BranchConflict::SuppressedRecord {
            record_id: branch_id,
            revision_id: rev_b,
            reason: "forgotten".to_owned(),
        };
        assert_eq!(
            suppressed.conflict_id(),
            format!("suppressed-{}", branch_id.to_hex())
        );
        assert!(!suppressed.is_semantic());
        assert!(suppressed.is_erasure_violation());

        let invalidated = BranchConflict::InvalidatedReference {
            branch_record_id: branch_id,
            branch_revision_id: rev_b,
            referenced_record_id: parent_id,
            field: "source".to_owned(),
            reason: "forgotten".to_owned(),
        };
        assert_eq!(
            invalidated.conflict_id(),
            format!(
                "invalidated-{}-{}-source",
                branch_id.to_hex(),
                parent_id.to_hex()
            )
        );
        assert!(!invalidated.is_semantic());
        assert!(invalidated.is_erasure_violation());
    }

    #[test]
    fn conflict_choice_symbols_roundtrip() {
        for choice in [
            ConflictChoice::KeepParent,
            ConflictChoice::TakeBranch,
            ConflictChoice::MarkDisputed,
        ] {
            assert_eq!(ConflictChoice::parse(choice.as_str()), Some(choice));
        }
        assert_eq!(ConflictChoice::parse("unknown"), None);
    }
}

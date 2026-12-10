//! Source-first AsciiDoc and Markdown documents over the committed workspace.
//!
//! Exact source bytes are authoritative. Documents have stable identities,
//! optional literal entity bindings, pinned include closures, explicit anchors,
//! a restricted sanitized preview, and revision-bound extraction candidates.
//! A `.md` or `.markdown` path selects Markdown: front matter carries the title
//! and binding, and there are no includes or anchors (see [`markdown`]).
#![allow(unknown_lints)] // Octet structural exception: domain-qualified names and macro-only imports are intentional
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod asciidoc;
pub mod datalog;
pub mod fenced;
pub mod images;
pub mod markdown;

pub use asciidoc::{AnchorSpec, Diagnostic, Header, IncludeDirective};
pub use fenced::{DslSection, extract_dsl_sections, is_dsl_attribute};

/// The document schema version emitted by this build.
pub const DOCUMENT_SCHEMA_VERSION: u32 = 3;
/// The preview processor version. Version 0.3 renders Markdown sources as
/// Markdown instead of AsciiDoc, so earlier previews of them are stale.
pub const PROCESSOR_VERSION: &str = "mneme-doc/0.3";
/// The preview configuration version.
pub const RENDER_CONFIG_VERSION: &str = "mneme-preview/v1";
const MAX_INCLUDE_ENTRIES: usize = 1_000_000;

/// Bounded include and import policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentPolicy {
    /// Authorized logical path prefixes. An empty list denies every include.
    pub allowed_roots: Vec<String>,
    pub max_depth: usize,
    pub max_inputs: usize,
    pub max_total_source_bytes: usize,
    pub max_expanded_bytes: usize,
    pub max_time_ms: u128,
}

impl Default for DocumentPolicy {
    fn default() -> Self {
        DocumentPolicy {
            allowed_roots: vec![String::new()],
            max_depth: 8,
            max_inputs: 64,
            max_total_source_bytes: 4 * 1024 * 1024,
            max_expanded_bytes: 8 * 1024 * 1024,
            max_time_ms: 1_000,
        }
    }
}

/// Versioned preview rendering configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderConfig {
    pub version: String,
    pub include_entity_metadata: bool,
    pub max_output_bytes: usize,
    pub max_time_ms: u128,
}

impl Default for RenderConfig {
    fn default() -> Self {
        RenderConfig {
            version: RENDER_CONFIG_VERSION.to_owned(),
            include_entity_metadata: true,
            max_output_bytes: 8 * 1024 * 1024,
            max_time_ms: 1_000,
        }
    }
}

/// A pinned source record and exact revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourcePin {
    pub source: mneme_core::RecordId,
    pub revision: mneme_core::RevisionId,
}

/// A parsed current or historical Document record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentView {
    pub record: mneme_core::RecordEnvelope,
    pub title: String,
    pub entity: Option<mneme_core::RecordId>,
    pub source: SourcePin,
    /// Version-one documents may use a snapshot-local source reference.
    pub source_is_pinned: bool,
    pub path: Option<String>,
    pub binding: Option<mneme_core::RecordId>,
    pub includes: std::collections::BTreeMap<String, SourcePin>,
    pub render_config: String,
}

/// A bounded inventory entry for one current document.
///
/// The summary is a read-only query value. It carries the canonical document
/// identity and revision so a client can open the document without resolving a
/// title or path again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSummary {
    pub document_id: mneme_core::RecordId,
    pub revision: mneme_core::RevisionId,
    pub scope: mneme_core::ScopeId,
    pub title: String,
    pub path: Option<String>,
    pub entity: Option<mneme_core::RecordId>,
}

/// The retained current source of one document.
///
/// `source` is `None` when retention currently suppresses the source. A caller
/// that scans notes must treat that as a skipped note, not as empty content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSource {
    pub document_id: mneme_core::RecordId,
    pub scope: mneme_core::ScopeId,
    pub title: String,
    pub path: Option<String>,
    pub source: Option<Vec<u8>>,
}

/// One include occurrence observed while scanning a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludeOccurrence {
    pub including_path: String,
    pub target_path: String,
    pub directive_span: mneme_core::SourceSpan,
    pub source: SourcePin,
}

/// One included source in a preview closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludedSource {
    pub path: String,
    pub pin: SourcePin,
    pub digest: Option<mneme_core::ContentDigest>,
}

/// A bounded preview artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewArtifact {
    pub document: mneme_core::RecordId,
    pub document_revision: mneme_core::RevisionId,
    pub workspace_revision: mneme_core::WorkspaceRevisionId,
    pub generation: u64,
    pub path: String,
    pub title: String,
    pub entity: Option<mneme_core::RecordId>,
    pub source: SourcePin,
    pub source_digest: Option<mneme_core::ContentDigest>,
    pub config_version: String,
    pub config_fingerprint: String,
    pub processor_version: String,
    pub html: String,
    pub included: Vec<IncludedSource>,
    pub occurrences: Vec<IncludeOccurrence>,
    pub diagnostics: Vec<Diagnostic>,
    pub source_available: bool,
    /// Whether a limit stopped the render, so the result is explicitly partial.
    pub truncated: bool,
}

/// The identity of a preview in a bounded cache.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreviewKey {
    pub document: mneme_core::RecordId,
    pub document_revision: mneme_core::RevisionId,
    pub generation: u64,
    pub config_version: String,
    pub config_fingerprint: String,
    pub processor_version: String,
    pub includes: Vec<(String, mneme_core::RecordId, mneme_core::RevisionId)>,
}

impl PreviewArtifact {
    /// The cache identity derived from this artifact.
    pub fn key(&self) -> PreviewKey {
        let mut includes = self
            .included
            .iter()
            .map(|included| {
                (
                    included.path.clone(),
                    included.pin.source,
                    included.pin.revision,
                )
            })
            .collect::<Vec<_>>();
        includes.sort();
        PreviewKey {
            document: self.document,
            document_revision: self.document_revision,
            generation: self.generation,
            config_version: self.config_version.clone(),
            config_fingerprint: self.config_fingerprint.clone(),
            processor_version: self.processor_version.clone(),
            includes,
        }
    }
}

/// A bounded preview cache. Entries are reusable only under an exact key.
#[derive(Clone, Debug, Default)]
pub struct PreviewCache {
    entries: std::collections::BTreeMap<PreviewKey, PreviewArtifact>,
}

impl PreviewCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        PreviewCache::default()
    }

    /// Read a matching artifact.
    pub fn get(&self, key: &PreviewKey) -> Option<&PreviewArtifact> {
        self.entries.get(key)
    }

    /// Store an artifact under its exact key.
    pub fn insert(&mut self, artifact: PreviewArtifact) -> PreviewKey {
        let key = artifact.key();
        self.entries.insert(key.clone(), artifact);
        key
    }

    /// Drop every cached artifact for one document.
    pub fn invalidate_document(&mut self, document: mneme_core::RecordId) {
        self.entries.retain(|key, _| key.document != document);
    }
}

/// A validated but uncommitted document candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedDocument {
    pub candidate_id: String,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub document_id: Option<mneme_core::RecordId>,
    pub path: String,
    pub title: String,
    pub entity: Option<mneme_core::RecordId>,
    pub source_digest: mneme_core::ContentDigest,
    pub anchors: Vec<AnchorSpec>,
    pub includes: Vec<IncludedSource>,
    pub diagnostics: Vec<Diagnostic>,
    pub preview_diagnostics: Vec<Diagnostic>,
    pub valid: bool,
    pub preview_html: String,
}

/// A committed document revision and its separately observed publication result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentRevision {
    pub document_id: mneme_core::RecordId,
    pub document_revision: mneme_core::RevisionId,
    pub source: SourcePin,
    pub source_digest: mneme_core::ContentDigest,
    pub workspace_revision: mneme_core::WorkspaceRevisionId,
    pub sequence: u64,
    pub path: String,
    pub entity: Option<mneme_core::RecordId>,
    pub anchors: Vec<mneme_core::RecordId>,
    pub includes: Vec<IncludedSource>,
    pub publications: Vec<mneme_store::PublicationOutcome>,
    /// The outcome of retiring the managed working copy a move left behind.
    ///
    /// `None` for every operation that does not change the logical path. The
    /// destination write is reported through `publications`; this field reports
    /// only what became of the file at the old path.
    pub retired_working_copy: Option<WorkingCopyRetirement>,
}

/// What became of the managed working copy at a move's old path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkingCopyRetirement {
    /// The old path held exactly the committed bytes and was removed.
    Removed,
    /// Nothing was at the old path.
    Absent,
    /// The old path no longer held the committed bytes, so it was kept.
    Diverged,
    /// The old path was not a regular file, so it was kept.
    Unsupported,
    /// The retirement step failed; the copy may still be at the old path.
    Failed,
}

/// A revision-bound extraction candidate. It is not an accepted assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionCandidate {
    pub document: mneme_core::RecordId,
    pub origin_path: String,
    pub source: SourcePin,
    pub span: mneme_core::SourceSpan,
    pub text: String,
    pub occurrences: Vec<IncludeOccurrence>,
}

/// A request to import, save or create a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRequest {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub idempotency_key: String,
    /// Existing identity for an update; omitted for a new document.
    pub document_id: Option<mneme_core::RecordId>,
    pub path: String,
    pub title: Option<String>,
    pub policy: DocumentPolicy,
    pub render_config: RenderConfig,
}

/// The most documents one batch import commits.
pub const MAX_BATCH_DOCUMENTS: usize = 10_000;

/// One managed working file of a batch import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchDocument {
    pub path: String,
    pub title: Option<String>,
    /// Existing identity for an update; omitted for a new document.
    pub document_id: Option<mneme_core::RecordId>,
}

/// A request to import several managed working files as one revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchImportRequest {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub idempotency_key: String,
    pub documents: Vec<BatchDocument>,
    pub policy: DocumentPolicy,
    pub render_config: RenderConfig,
}

impl BatchImportRequest {
    /// The single-document request one batch member is prepared as.
    fn member(&self, document: &BatchDocument) -> ImportRequest {
        ImportRequest {
            actor: self.actor.clone(),
            scope: self.scope.clone(),
            base_revision: self.base_revision,
            idempotency_key: self.idempotency_key.clone(),
            document_id: document.document_id,
            path: document.path.clone(),
            title: document.title.clone(),
            policy: self.policy.clone(),
            render_config: self.render_config.clone(),
        }
    }
}

/// A binding patch request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingRequest {
    pub import: ImportRequest,
    pub entity: Option<mneme_core::RecordId>,
    pub publish: bool,
}

/// A document move request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveRequest {
    pub actor: String,
    pub scope: mneme_core::ScopeId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub idempotency_key: String,
    pub document_id: mneme_core::RecordId,
    pub path: String,
    /// Optional new title committed in the same revision as the path.
    pub title: Option<String>,
}

/// New source bytes for other documents, committed in the same revision as a
/// move: typically links whose target the move renames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceUpdates {
    pub policy: DocumentPolicy,
    pub render_config: RenderConfig,
    pub documents: Vec<SourceUpdate>,
}

/// New source bytes for one existing document at its current path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceUpdate {
    pub document_id: mneme_core::RecordId,
    pub bytes: Vec<u8>,
}

/// A structured entity-property edit request.
pub struct EntityPropertyEditRequest<'a> {
    pub actor: &'a str,
    pub scope: &'a mneme_core::ScopeId,
    pub base_revision: mneme_core::WorkspaceRevisionId,
    pub idempotency_key: &'a str,
    pub entity_id: mneme_core::RecordId,
    pub property: &'a str,
    pub value: Option<mneme_core::Value>,
}

/// Failure of a document operation.
#[derive(Debug, thiserror::Error)]
pub enum DocumentError {
    #[error(transparent)]
    Store(#[from] mneme_store::Failure),
    #[error(transparent)]
    Engine(#[from] mneme_memory::EvidenceError),
    #[error("document validation failed")]
    Diagnostics(Vec<Diagnostic>),
    #[error("invalid document request: {0}")]
    Invalid(&'static str),
    #[error("document {0} is missing")]
    Missing(mneme_core::RecordId),
    #[error("operation conflicts with committed document state: {0}")]
    Conflict(&'static str),
    #[error("document I/O failed: {0}")]
    Io(String),
}

/// A document result.
pub type Result<T, E = DocumentError> = std::result::Result<T, E>;

/// One mutating document request as the adapter binds it to its idempotency key.
///
/// The store records this fingerprint with the command row, so a retry replays
/// only when it repeats the same operation, target, path, bytes and options. A
/// reused key with any other content is an idempotency conflict instead of a
/// silent reuse of an unrelated outcome.
///
/// The caller's base revision is deliberately absent. Every document caller
/// derives it from the workspace immediately before the call, so a retry after
/// a lost response presents a newer base while the request it repeats is
/// unchanged; the base still governs the commit's compare-and-swap whenever the
/// request is fresh.
struct BoundDocumentRequest<'a> {
    operation: &'a str,
    scope: &'a mneme_core::ScopeId,
    target: Option<mneme_core::RecordId>,
    path: Option<&'a str>,
    source_digest: Option<mneme_core::ContentDigest>,
    options: Vec<mneme_core::Value>,
}

fn document_request_fingerprint(request: &BoundDocumentRequest<'_>) -> mneme_core::ContentDigest {
    document_request_fingerprint_with(request, mneme_core::HashAlgorithm::default())
}

fn document_request_fingerprint_with(
    request: &BoundDocumentRequest<'_>,
    algorithm: mneme_core::HashAlgorithm,
) -> mneme_core::ContentDigest {
    let mut fields = Vec::with_capacity(request.options.len().saturating_add(5));
    fields.push(mneme_core::Value::symbol(request.operation));
    fields.push(request.scope.to_value());
    fields.push(match request.target {
        Some(target) => target.to_value(),
        None => mneme_core::Value::symbol("none"),
    });
    fields.push(match request.path {
        Some(path) => mneme_core::Value::string(path),
        None => mneme_core::Value::symbol("none"),
    });
    fields.push(match request.source_digest {
        Some(digest) => digest.to_value(),
        None => mneme_core::Value::symbol("none"),
    });
    fields.extend(request.options.iter().cloned());
    mneme_core::ContentDigest::of_payload_with(
        &mneme_core::Value::record_named(format!("{}-request", request.operation), fields),
        algorithm,
    )
}

/// The options of an import or save request, as a fingerprint field.
fn import_request_options(request: &ImportRequest) -> Result<Vec<mneme_core::Value>> {
    Ok(vec![
        match &request.title {
            Some(title) => mneme_core::Value::string(title.clone()),
            None => mneme_core::Value::symbol("none"),
        },
        document_policy_value(&request.policy)?,
        render_config_value(&request.render_config)?,
    ])
}

fn document_policy_value(policy: &DocumentPolicy) -> Result<mneme_core::Value> {
    Ok(mneme_core::Value::record_named(
        "document-policy",
        vec![
            mneme_core::Value::set(
                policy
                    .allowed_roots
                    .iter()
                    .cloned()
                    .map(mneme_core::Value::string),
            ),
            mneme_core::Value::integer(u64_field(policy.max_depth)?),
            mneme_core::Value::integer(u64_field(policy.max_inputs)?),
            mneme_core::Value::integer(u64_field(policy.max_total_source_bytes)?),
            mneme_core::Value::integer(u64_field(policy.max_expanded_bytes)?),
            mneme_core::Value::integer(u64_field(policy.max_time_ms)?),
        ],
    ))
}

fn render_config_value(config: &RenderConfig) -> Result<mneme_core::Value> {
    let metadata = if config.include_entity_metadata {
        "true"
    } else {
        "false"
    };
    Ok(mneme_core::Value::record_named(
        "render-config",
        vec![
            mneme_core::Value::string(config.version.clone()),
            mneme_core::Value::symbol(metadata),
            mneme_core::Value::integer(u64_field(config.max_output_bytes)?),
            mneme_core::Value::integer(u64_field(config.max_time_ms)?),
        ],
    ))
}

/// A bounded platform count as a fingerprint integer.
///
/// A limit this platform cannot represent as a fingerprint integer is refused
/// instead of being replaced by an extreme value, which would make two distinct
/// policies share one request fingerprint.
fn u64_field(value: impl TryInto<u64>) -> Result<u64> {
    value
        .try_into()
        .map_err(|_| DocumentError::Invalid("document limit exceeds the fingerprint integer width"))
}

/// The fingerprint of one move request.
///
/// It names only what the caller supplied. The document's current path is
/// workspace state that the first move changes, so including it would make
/// every retry of a committed move a conflict.
/// The identity of a move. A move without updates keeps the identity it has
/// always had; updates add their policy and every member's exact bytes.
fn move_request_fingerprint(
    request: &MoveRequest,
    updates: &SourceUpdates,
) -> Result<mneme_core::ContentDigest> {
    let mut options = Vec::with_capacity(updates.documents.len().saturating_add(3));
    options.push(match &request.title {
        Some(title) => mneme_core::Value::string(title.clone()),
        None => mneme_core::Value::symbol("none"),
    });
    if !updates.documents.is_empty() {
        options.push(document_policy_value(&updates.policy)?);
        options.push(render_config_value(&updates.render_config)?);
        for update in &updates.documents {
            options.push(mneme_core::Value::record_named(
                "move-update",
                vec![
                    update.document_id.to_value(),
                    mneme_core::ContentDigest::of_source_bytes(&update.bytes).to_value(),
                ],
            ));
        }
    }
    Ok(document_request_fingerprint(&BoundDocumentRequest {
        operation: "document-move",
        scope: &request.scope,
        target: Some(request.document_id),
        path: Some(&request.path),
        source_digest: None,
        options,
    }))
}

/// The records, sources and publications of the updates a move commits.
struct PreparedUpdates {
    records: Vec<mneme_store::RecordDraft>,
    source_blobs: Vec<mneme_store::SourceBlobDraft>,
    publications: Vec<mneme_store::PublicationDraft>,
}

/// The committed side of a move: what the commit retires or publishes besides
/// the record itself.
struct MovePreparation {
    old_path: String,
    source_digest: mneme_core::ContentDigest,
    publications: Vec<mneme_store::PublicationDraft>,
    draft: mneme_store::RecordDraft,
}

/// Build the moved document record and the publication that follows it.
///
/// The working file follows the record through a publication intent in the
/// same commit, so a crash after the commit is resumed by `Workspace::recover`
/// / `publish_pending` instead of leaving no file at the new path.
fn prepare_move(
    workspace_root: &std::path::Path,
    context: &TargetedContext<'_>,
    document: &DocumentView,
    request: &MoveRequest,
    title: Option<String>,
) -> Result<MovePreparation> {
    let old_path = document
        .path
        .clone()
        .ok_or(DocumentError::Conflict("document has no logical path"))?;
    let (_, source_bytes) = context.require_retained_source(document.source)?;
    let source_digest = mneme_core::ContentDigest::of_source_bytes(&source_bytes);
    let expected_previous = destination_expectation(workspace_root, &request.path, source_digest)?;
    let publications = vec![mneme_store::PublicationDraft {
        path: request.path.clone(),
        expected_previous,
        bytes: source_bytes,
    }];
    let mut payload = document.record.payload.clone();
    payload.insert(
        mneme_core::Symbol::from("path"),
        mneme_core::Value::string(request.path.clone()),
    );
    if let Some(title) = title {
        payload.insert(
            mneme_core::Symbol::from("title"),
            mneme_core::Value::string(title),
        );
    }
    let draft = mneme_store::RecordDraft {
        schema_version: DOCUMENT_SCHEMA_VERSION,
        kind: mneme_core::RecordKind::Document,
        record_id: document.record.record_id,
        revision_id: fresh_revision()?,
        predecessor: Some(document.record.revision_id),
        scope: document.record.scope.clone(),
        payload,
    };
    Ok(MovePreparation {
        old_path,
        source_digest,
        publications,
        draft,
    })
}

struct DocumentContext {
    view: mneme_memory::View,
    documents: std::collections::BTreeMap<mneme_core::RecordId, DocumentView>,
    paths: std::collections::BTreeMap<String, mneme_core::RecordId>,
    generation: u64,
}

impl DocumentContext {
    /// Load the documents of one committed revision.
    ///
    /// A document view only consults retained history to resolve a source
    /// pinned at a revision that is no longer the source record's current one,
    /// and to explain a removed payload of such a revision. The history read is
    /// therefore limited to those source records: every answer is the one the
    /// full retained history would give, and a read of current documents does
    /// not cost every revision every record ever had.
    fn load(
        workspace: &mneme_store::Workspace,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<Self> {
        let revision = revision.unwrap_or(workspace.current_revision()?);
        let snapshot = workspace.snapshot_at(revision, None)?;
        Self::from_snapshot(workspace, snapshot.into())
    }

    /// Build document indices over a snapshot already checked by this workspace.
    fn from_snapshot(
        workspace: &mneme_store::Workspace,
        snapshot: mneme_memory::beliefs::ViewSnapshot,
    ) -> Result<Self> {
        let base = snapshot.as_ref();
        let max_context_records = 1_000_000;
        if base.records.len() > max_context_records {
            return Err(DocumentError::Invalid(
                "document context exceeds the 1M record bound",
            ));
        }
        let (documents, paths) = index_documents(base, max_context_records)?;
        let history = document_history(workspace, base, &documents, max_context_records)?;
        if history.len() > max_context_records {
            return Err(DocumentError::Invalid(
                "document history exceeds the 1M revision bound",
            ));
        }
        let suppressions = workspace.active_suppressions()?;
        let sequences = std::collections::BTreeMap::from([(base.revision, base.sequence)]);
        let generation = base.eligibility_generation;
        let view = mneme_memory::View::with_retention(
            snapshot,
            workspace.root(),
            history,
            sequences,
            suppressions,
        )
        // Document commands are local operator work: every mutating call names
        // its scope and each operation re-checks it, while preview, anchor and
        // extraction reads address one already-authorized document identity.
        .with_access(mneme_memory::Access::Operator);
        Ok(DocumentContext {
            generation,
            view,
            documents,
            paths,
        })
    }

    fn source(&self, pin: SourcePin) -> Result<mneme_memory::SourceView> {
        Ok(self.view.source_at(pin.source, pin.revision)?)
    }

    fn source_bytes(&self, pin: SourcePin) -> Result<Option<Vec<u8>>> {
        let source = self.source(pin)?;
        match self.view.source_status_for(&source)? {
            mneme_memory::SourceStatus::Retained(bytes) => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }

    fn require_retained_source(
        &self,
        pin: SourcePin,
    ) -> Result<(mneme_memory::SourceView, Vec<u8>)> {
        let source = self.source(pin)?;
        match self.view.source_status_for(&source)? {
            mneme_memory::SourceStatus::Retained(bytes) => Ok((source, bytes)),
            status => Err(DocumentError::Diagnostics(vec![Diagnostic {
                code: "source-unavailable",
                message: format!("document source is {}", status.availability().name()),
                line: 1,
                column: 1,
                span: None,
                fatal: true,
            }])),
        }
    }
}

/// Maximum ancestry steps walked when checking a source's `derived-from` roots.
const MAX_SOURCE_ANCESTRY_NODES: usize = 1_000_000;

/// Targeted, revision-pinned document lookup context over a [`mneme_store::SnapshotHandle`].
///
/// Single-document open, validation, save, move, preview, extraction, and
/// history-receipt paths use this context to load only the records they touch
/// in O(log N) instead of materializing a full-vault [`DocumentContext`].
struct TargetedContext<'w> {
    workspace: &'w mneme_store::Workspace,
    handle: mneme_store::SnapshotHandle<'w>,
    /// Whether `handle.revision()` matched the workspace head when opened, so
    /// head metadata projections (`documents`, `document_bindings`,
    /// `document_anchors`) describe this revision while the head stays equal.
    is_head: bool,
    /// Active retention suppressions, loaded lazily only when source status is
    /// inspected.
    suppressions: std::cell::OnceCell<Vec<mneme_store::RetentionSuppression>>,
    /// Full-snapshot fallback, populated lazily only for non-head historical
    /// revisions that require a path, binding, or anchor scan.
    fallback: std::cell::OnceCell<DocumentContext>,
}

impl<'w> TargetedContext<'w> {
    fn open(
        workspace: &'w mneme_store::Workspace,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<Self> {
        let head = workspace.current_revision()?;
        let target = revision.unwrap_or(head);
        let handle = workspace.snapshot_handle(target, None)?;
        let is_head = target == head;
        Ok(TargetedContext {
            workspace,
            handle,
            is_head,
            suppressions: std::cell::OnceCell::new(),
            fallback: std::cell::OnceCell::new(),
        })
    }

    fn revision(&self) -> mneme_core::WorkspaceRevisionId {
        self.handle.revision()
    }

    fn sequence(&self) -> u64 {
        self.handle.sequence()
    }

    fn eligibility_generation(&self) -> u64 {
        self.handle.eligibility_generation()
    }

    /// Whether the workspace head and erasure generation still match this
    /// pinned handle, so transactional head projections are authoritative.
    fn is_live_head(&self) -> Result<bool> {
        if !self.is_head {
            return Ok(false);
        }
        self.workspace
            .recheck_generation(self.handle.eligibility_generation())?;
        Ok(self.workspace.current_revision()? == self.handle.revision())
    }

    fn fallback(&self) -> Result<&DocumentContext> {
        if let Some(context) = self.fallback.get() {
            return Ok(context);
        }
        let loaded = DocumentContext::load(self.workspace, Some(self.handle.revision()))?;
        let _ = self.fallback.set(loaded);
        self.fallback
            .get()
            .ok_or(DocumentError::Invalid("fallback context unavailable"))
    }

    fn suppressions(&self) -> Result<&[mneme_store::RetentionSuppression]> {
        if let Some(suppressions) = self.suppressions.get() {
            return Ok(suppressions.as_slice());
        }
        let loaded = self.workspace.active_suppressions()?;
        self.workspace
            .recheck_generation(self.handle.eligibility_generation())?;
        let _ = self.suppressions.set(loaded);
        Ok(self.suppressions.get().map_or(&[][..], Vec::as_slice))
    }

    fn suppression_for(
        &self,
        record: &mneme_core::RecordEnvelope,
    ) -> Result<Option<mneme_store::RetentionSuppression>> {
        let suppressions = self.suppressions()?;
        Ok(suppressions
            .iter()
            .find(|suppression| {
                suppression.target == record.record_id
                    && suppression
                        .revision
                        .is_none_or(|revision| revision == record.revision_id)
            })
            .cloned())
    }

    fn document(&self, document_id: mneme_core::RecordId) -> Result<Option<DocumentView>> {
        let Some(record) = self.handle.get(document_id)? else {
            return Ok(None);
        };
        if record.kind != mneme_core::RecordKind::Document {
            return Ok(None);
        }
        let mut document = DocumentView::parse(record)?;
        if !document.source_is_pinned {
            let source = self
                .handle
                .get(document.source.source)?
                .filter(|candidate| candidate.kind == mneme_core::RecordKind::SourceRevision)
                .ok_or(DocumentError::Missing(document.source.source))?;
            document.source.revision = source.revision_id;
            document.source_is_pinned = true;
        }
        Ok(Some(document))
    }

    fn document_id_by_path(&self, path: &str) -> Result<Option<mneme_core::RecordId>> {
        self.document_id_by_path_expecting(path, None)
    }

    /// Resolve `path` to its committed document id, reusing `verified` without
    /// a second Merkle map walk when the live head projection already names
    /// that exact document and path.
    fn document_id_by_path_expecting(
        &self,
        path: &str,
        verified: Option<&DocumentView>,
    ) -> Result<Option<mneme_core::RecordId>> {
        if self.is_live_head()? {
            let page = self
                .workspace
                .query_documents(&mneme_store::DocumentQuery {
                    scope: None,
                    path: Some(path.to_owned()),
                    after: None,
                    limit: Some(2),
                })?;
            if self.is_live_head()? {
                if page.items.len() > 1 {
                    return Err(DocumentError::Conflict(
                        "two committed documents share one logical path",
                    ));
                }
                if let Some(meta) = page.items.first() {
                    if let Some(doc) = verified
                        && doc.record.record_id == meta.record_id
                        && doc.path.as_deref() == Some(path)
                    {
                        return Ok(Some(meta.record_id));
                    }
                    if let Some(doc) = self.document(meta.record_id)?
                        && doc.path.as_deref() == Some(path)
                    {
                        return Ok(Some(doc.record.record_id));
                    }
                    let fallback = self.fallback()?;
                    return Ok(fallback.paths.get(path).copied());
                }
                return Ok(None);
            }
        }
        let fallback = self.fallback()?;
        Ok(fallback.paths.get(path).copied())
    }

    fn document_by_path(&self, path: &str) -> Result<Option<DocumentView>> {
        if self.is_live_head()? {
            let page = self
                .workspace
                .query_documents(&mneme_store::DocumentQuery {
                    scope: None,
                    path: Some(path.to_owned()),
                    after: None,
                    limit: Some(2),
                })?;
            if self.is_live_head()? {
                if page.items.len() > 1 {
                    return Err(DocumentError::Conflict(
                        "two committed documents share one logical path",
                    ));
                }
                if let Some(meta) = page.items.first() {
                    if let Some(doc) = self.document(meta.record_id)?
                        && doc.path.as_deref() == Some(path)
                    {
                        return Ok(Some(doc));
                    }
                    // Projection disagreed with authenticated head: fail over to full snapshot.
                    let fallback = self.fallback()?;
                    return Ok(fallback
                        .paths
                        .get(path)
                        .and_then(|id| fallback.documents.get(id))
                        .cloned());
                }
                return Ok(None);
            }
        }
        let fallback = self.fallback()?;
        Ok(fallback
            .paths
            .get(path)
            .and_then(|id| fallback.documents.get(id))
            .cloned())
    }

    fn entity(
        &self,
        entity_id: mneme_core::RecordId,
    ) -> Result<Option<mneme_core::RecordEnvelope>> {
        let Some(record) = self.handle.get(entity_id)? else {
            return Ok(None);
        };
        Ok((record.kind == mneme_core::RecordKind::Entity).then_some(record))
    }

    fn binding_record(
        &self,
        document_id: mneme_core::RecordId,
    ) -> Result<Option<mneme_core::RecordEnvelope>> {
        if self.is_live_head()?
            && let Some(ids) = self.workspace.document_binding_ids(document_id)?
            && self.is_live_head()?
        {
            for id in ids {
                if let Some(record) = self.handle.get(id)?
                    && record.kind == mneme_core::RecordKind::DocumentBinding
                    && record.reference_target("document") == Some(document_id)
                {
                    return Ok(Some(record));
                }
            }
            return Ok(None);
        }
        Ok(current_binding_record(self.fallback()?.view.snapshot(), document_id).cloned())
    }

    fn anchor_record_by_name(
        &self,
        document_id: mneme_core::RecordId,
        anchor: &str,
    ) -> Result<Option<mneme_core::RecordEnvelope>> {
        if self.is_live_head()?
            && let Some(ids) = self
                .workspace
                .document_anchor_ids(document_id, Some(anchor))?
            && self.is_live_head()?
        {
            for id in ids {
                if let Some(record) = self.handle.get(id)?
                    && record.kind == mneme_core::RecordKind::DocumentAnchor
                    && record.reference_target("document") == Some(document_id)
                    && record
                        .payload
                        .get("anchor")
                        .and_then(mneme_core::Value::as_string)
                        == Some(anchor)
                {
                    return Ok(Some(record));
                }
            }
            return Ok(None);
        }
        Ok(current_anchor_record(self.fallback()?.view.snapshot(), document_id, anchor).cloned())
    }

    fn anchors_for(&self, document: &DocumentView) -> Result<Vec<AnchorRecord>> {
        let document_id = document.record.record_id;
        if self.is_live_head()?
            && let Some(ids) = self.workspace.document_anchor_ids(document_id, None)?
            && self.is_live_head()?
        {
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if let Some(record) = self.handle.get(id)?
                    && record.kind == mneme_core::RecordKind::DocumentAnchor
                    && record.reference_target("document") == Some(document_id)
                    && reference_is_pinned_to(&record, "source-revision", document.source)
                {
                    out.push(anchor_record(&record, document.source));
                }
            }
            return Ok(out);
        }
        let fallback = self.fallback()?;
        Ok(fallback
            .view
            .snapshot()
            .records
            .iter()
            .filter(|record| {
                record.kind == mneme_core::RecordKind::DocumentAnchor
                    && record.reference_target("document") == Some(document_id)
                    && reference_is_pinned_to(record, "source-revision", document.source)
            })
            .map(|record| anchor_record(record, document.source))
            .collect())
    }

    fn source(&self, pin: SourcePin) -> Result<mneme_memory::SourceView> {
        let current = self
            .handle
            .get(pin.source)?
            .filter(|record| record.kind == mneme_core::RecordKind::SourceRevision)
            .map(mneme_memory::SourceView::parse)
            .transpose()?;
        let Some(current) = current else {
            return Err(mneme_memory::EvidenceError::Missing { record: pin.source }.into());
        };
        if current.record.revision_id == pin.revision {
            return Ok(current);
        }
        let revisions = self.workspace.record_revisions(pin.source)?;
        self.workspace
            .recheck_generation(self.handle.eligibility_generation())?;
        let found = revisions
            .into_iter()
            .find(|record| record.revision_id == pin.revision)
            .ok_or(mneme_memory::EvidenceError::Missing { record: pin.source })?;
        let mut resolved = mneme_memory::SourceView::parse(found)?;
        if current.availability != mneme_memory::SourceAvailability::Retained {
            resolved.availability = current.availability;
        }
        Ok(resolved)
    }

    /// Verify that `source`'s `derived-from` ancestry is acyclic, bounded,
    /// resolvable, and contains no forgotten ancestor (matching
    /// `mneme_memory::View::source_roots`).
    fn has_valid_source_roots(&self, source: &mneme_memory::SourceView) -> Result<bool> {
        let mut pending = vec![SourcePin {
            source: source.record.record_id,
            revision: source.record.revision_id,
        }];
        let mut visited = std::collections::BTreeSet::new();
        let mut has_root = false;
        while let Some(pin) = pending.pop() {
            if visited.contains(&pin) || visited.len() >= MAX_SOURCE_ANCESTRY_NODES {
                return Ok(false);
            }
            visited.insert(pin);
            let node = if pin.source == source.record.record_id
                && pin.revision == source.record.revision_id
            {
                source.clone()
            } else {
                let Ok(node) = self.source(pin) else {
                    return Ok(false);
                };
                node
            };
            if self
                .suppression_for(&node.record)?
                .is_some_and(|suppression| {
                    suppression.mode == mneme_store::SuppressionMode::Forgotten
                })
            {
                return Ok(false);
            }
            match node.derived_from {
                Some(parent) => pending.push(SourcePin {
                    source: parent.source(),
                    revision: parent.revision(),
                }),
                None => has_root = true,
            }
        }
        Ok(has_root)
    }

    fn retention_status_for(
        &self,
        source: mneme_core::RecordId,
        digest: mneme_core::ContentDigest,
    ) -> Result<Option<mneme_memory::SourceStatus>> {
        let mut newest: Option<(u64, mneme_memory::SourceStatus)> = None;
        let mut candidates = self.workspace.record_revisions(source)?;
        self.workspace
            .recheck_generation(self.handle.eligibility_generation())?;
        if let Some(current) = self.handle.get(source)? {
            candidates.push(current);
        }
        for envelope in candidates {
            let Ok(view) = mneme_memory::SourceView::parse(envelope.clone()) else {
                continue;
            };
            if view.prior_digest != Some(digest) {
                continue;
            }
            let status = match view.availability {
                mneme_memory::SourceAvailability::Pruned => mneme_memory::SourceStatus::Pruned,
                mneme_memory::SourceAvailability::Erased => mneme_memory::SourceStatus::Erased,
                _ => continue,
            };
            let order = envelope.recorded.revision_order();
            if newest
                .as_ref()
                .is_none_or(|(newest_order, _)| order >= *newest_order)
            {
                newest = Some((order, status));
            }
        }
        Ok(newest.map(|(_, status)| status))
    }

    fn source_status_for(
        &self,
        view: &mneme_memory::SourceView,
    ) -> Result<mneme_memory::SourceStatus> {
        if !self.has_valid_source_roots(view)? {
            return Ok(mneme_memory::SourceStatus::Erased);
        }
        match &view.availability {
            mneme_memory::SourceAvailability::Retained => {
                let Some(digest) = view.digest() else {
                    return Ok(mneme_memory::SourceStatus::Corrupt(
                        "retained source has no digest".to_owned(),
                    ));
                };
                match mneme_store::payload::read(self.workspace.root(), digest) {
                    Ok(bytes) => {
                        self.workspace
                            .recheck_generation(self.handle.eligibility_generation())?;
                        Ok(mneme_memory::SourceStatus::Retained(bytes))
                    }
                    Err(mneme_store::Failure::MissingBlob { .. }) => Ok(self
                        .retention_status_for(view.record.record_id, digest)?
                        .unwrap_or_else(|| {
                            mneme_memory::SourceStatus::Corrupt(
                                "committed source blob is missing".to_owned(),
                            )
                        })),
                    Err(mneme_store::Failure::CorruptBlob { reason, .. }) => {
                        Ok(mneme_memory::SourceStatus::Corrupt(reason))
                    }
                    Err(error) => Err(error.into()),
                }
            }
            mneme_memory::SourceAvailability::Pruned => Ok(mneme_memory::SourceStatus::Pruned),
            mneme_memory::SourceAvailability::Erased => Ok(mneme_memory::SourceStatus::Erased),
            mneme_memory::SourceAvailability::Inaccessible => {
                Ok(mneme_memory::SourceStatus::Inaccessible(
                    "source is marked inaccessible".to_owned(),
                ))
            }
            mneme_memory::SourceAvailability::Corrupt { reason } => {
                Ok(mneme_memory::SourceStatus::Corrupt(reason.clone()))
            }
            mneme_memory::SourceAvailability::Unavailable { reason } => {
                Ok(mneme_memory::SourceStatus::Inaccessible(reason.clone()))
            }
        }
    }

    fn source_bytes(&self, pin: SourcePin) -> Result<Option<Vec<u8>>> {
        let source = self.source(pin)?;
        match self.source_status_for(&source)? {
            mneme_memory::SourceStatus::Retained(bytes) => Ok(Some(bytes)),
            _ => Ok(None),
        }
    }

    fn require_retained_source(
        &self,
        pin: SourcePin,
    ) -> Result<(mneme_memory::SourceView, Vec<u8>)> {
        let source = self.source(pin)?;
        match self.source_status_for(&source)? {
            mneme_memory::SourceStatus::Retained(bytes) => Ok((source, bytes)),
            status => Err(DocumentError::Diagnostics(vec![Diagnostic {
                code: "source-unavailable",
                message: format!("document source is {}", status.availability().name()),
                line: 1,
                column: 1,
                span: None,
                fatal: true,
            }])),
        }
    }
}

/// Revision-pinned targeted document reads backed by [`mneme_store::SnapshotHandle`].
///
/// Unlike [`DocumentReads`], opening a `DocumentHandle` does not materialize
/// the vault's full snapshot: each call loads only the requested document,
/// source, entity, or anchor records in O(log N) under the pinned revision and
/// erasure generation.
pub struct DocumentHandle<'w> {
    context: TargetedContext<'w>,
}

impl DocumentHandle<'_> {
    /// The committed revision every read of this handle describes.
    pub fn revision(&self) -> mneme_core::WorkspaceRevisionId {
        self.context.revision()
    }

    /// The pinned revision's ledger sequence.
    pub fn sequence(&self) -> u64 {
        self.context.sequence()
    }

    /// The erasure generation the handle is pinned under.
    pub fn eligibility_generation(&self) -> u64 {
        self.context.eligibility_generation()
    }

    /// Read the exact source bytes of one document at the pinned revision.
    pub fn source_bytes(&self, document_id: mneme_core::RecordId) -> Result<Vec<u8>> {
        let document = self.document(document_id)?;
        Ok(self.context.require_retained_source(document.source)?.1)
    }

    /// Resolve one pinned source revision at the pinned workspace revision.
    pub fn source_view(&self, pin: SourcePin) -> Result<mneme_memory::SourceView> {
        self.context.source(pin)
    }

    /// The document at one logical path at the pinned revision.
    pub fn document_by_path(&self, path: &str) -> Result<Option<DocumentView>> {
        self.context.document_by_path(path)
    }

    /// The document with one stable identity at the pinned revision.
    pub fn document(&self, document_id: mneme_core::RecordId) -> Result<DocumentView> {
        self.context
            .document(document_id)?
            .ok_or(DocumentError::Missing(document_id))
    }

    /// The committed entity record with `entity_id` at the pinned revision.
    pub fn entity(
        &self,
        entity_id: mneme_core::RecordId,
    ) -> Result<Option<mneme_core::RecordEnvelope>> {
        self.context.entity(entity_id)
    }

    /// Explicit anchors of one document at the pinned revision.
    pub fn anchors(&self, document_id: mneme_core::RecordId) -> Result<Vec<AnchorRecord>> {
        let document = self.document(document_id)?;
        self.context.anchors_for(&document)
    }
}

/// Document reads served from one context loaded at one committed revision.
///
/// Every answer describes [`DocumentReads::revision`] at
/// [`DocumentReads::eligibility_generation`]. A caller that keeps a session
/// while other work runs must compare both labels with the workspace before
/// presenting an answer as current: a later commit or erasure barrier makes
/// the session's answers historical, and a moved generation means content it
/// read may since have been forgotten.
pub struct DocumentReads {
    context: DocumentContext,
}

impl DocumentReads {
    /// The committed revision every read of this session describes.
    pub fn revision(&self) -> mneme_core::WorkspaceRevisionId {
        self.context.view.revision()
    }

    /// The erasure generation the session's snapshot was read under.
    pub fn eligibility_generation(&self) -> u64 {
        self.context.generation
    }

    /// The committed snapshot the session reads.
    pub fn snapshot(&self) -> &mneme_store::Snapshot {
        self.context.view.snapshot()
    }

    /// The memory view the session reads, for reads beside the documents at
    /// the same revision, such as the recognized text of media a note
    /// references.
    pub fn view(&self) -> &mneme_memory::View {
        &self.context.view
    }

    /// Read the exact source bytes of one current document.
    pub fn source_bytes(&self, document_id: mneme_core::RecordId) -> Result<Vec<u8>> {
        let document = self
            .context
            .documents
            .get(&document_id)
            .ok_or(DocumentError::Missing(document_id))?;
        Ok(self.context.require_retained_source(document.source)?.1)
    }

    /// The current document at one logical path.
    pub fn document_by_path(&self, path: &str) -> Option<DocumentView> {
        self.context
            .paths
            .get(path)
            .and_then(|document| self.context.documents.get(document))
            .cloned()
    }

    /// The current document with one stable identity.
    pub fn document(&self, document_id: mneme_core::RecordId) -> Result<DocumentView> {
        self.context
            .documents
            .get(&document_id)
            .cloned()
            .ok_or(DocumentError::Missing(document_id))
    }

    /// Current documents in deterministic title, path, and identity order.
    pub fn list_documents(&self) -> Vec<DocumentSummary> {
        let mut summaries: Vec<DocumentSummary> = self
            .context
            .documents
            .values()
            .map(|view| DocumentSummary {
                document_id: view.record.record_id,
                revision: view.record.revision_id,
                scope: view.record.scope.clone(),
                title: view.title.clone(),
                path: view.path.clone(),
                entity: view.entity,
            })
            .collect();
        summaries.sort_by(|left, right| {
            listing_order(
                (&left.title, left.path.as_deref(), left.document_id),
                (&right.title, right.path.as_deref(), right.document_id),
            )
        });
        summaries
    }

    /// Current documents of every scope with their retained sources.
    ///
    /// Suppressed or unavailable sources are `None` rather than empty bytes or
    /// an error for the whole listing.
    pub fn list_sources(&self) -> Vec<DocumentSource> {
        self.sources_where(|_| true)
    }

    /// Current documents of one scope with their retained sources.
    ///
    /// The scope filter runs before any source is read: a document of another
    /// scope is neither read nor returned.
    pub fn list_sources_in(&self, scope: &mneme_core::ScopeId) -> Vec<DocumentSource> {
        self.sources_where(|view| view.record.scope == *scope)
    }

    fn sources_where(&self, is_selected: impl Fn(&DocumentView) -> bool) -> Vec<DocumentSource> {
        let mut sources: Vec<DocumentSource> = self
            .context
            .documents
            .values()
            .filter(|view| is_selected(view))
            .map(|view| DocumentSource {
                document_id: view.record.record_id,
                scope: view.record.scope.clone(),
                title: view.title.clone(),
                path: view.path.clone(),
                source: self.context.source_bytes(view.source).ok().flatten(),
            })
            .collect();
        sources.sort_by(|left, right| {
            listing_order(
                (&left.title, left.path.as_deref(), left.document_id),
                (&right.title, right.path.as_deref(), right.document_id),
            )
        });
        sources
    }

    /// Explicit anchors of one current document revision.
    pub fn anchors(&self, document_id: mneme_core::RecordId) -> Result<Vec<AnchorRecord>> {
        let document = self
            .context
            .documents
            .get(&document_id)
            .ok_or(DocumentError::Missing(document_id))?;
        Ok(self
            .context
            .view
            .snapshot()
            .records
            .iter()
            .filter(|record| {
                record.kind == mneme_core::RecordKind::DocumentAnchor
                    && record.reference_target("document") == Some(document_id)
                    && reference_is_pinned_to(record, "source-revision", document.source)
            })
            .map(|record| anchor_record(record, document.source))
            .collect())
    }
}

/// One anchor record of a document revision.
fn anchor_record(record: &mneme_core::RecordEnvelope, source: SourcePin) -> AnchorRecord {
    AnchorRecord {
        record_id: record.record_id,
        source,
        span: record.payload.get("span").and_then(|value| {
            mneme_core::SourceSpan::from_value(value, &mneme_core::Path::root()).ok()
        }),
        anchor: record
            .payload
            .get("anchor")
            .and_then(mneme_core::Value::as_string)
            .unwrap_or_default()
            .to_owned(),
        label: record
            .payload
            .get("label")
            .and_then(mneme_core::Value::as_string)
            .map(str::to_owned),
    }
}

/// The document listing order: normalized title, then path, then identity.
fn listing_order(
    left: (&str, Option<&str>, mneme_core::RecordId),
    right: (&str, Option<&str>, mneme_core::RecordId),
) -> std::cmp::Ordering {
    normalized_listing_key(left.0)
        .cmp(&normalized_listing_key(right.0))
        .then_with(|| left.1.unwrap_or_default().cmp(right.1.unwrap_or_default()))
        .then_with(|| left.2.to_hex().cmp(&right.2.to_hex()))
}

impl DocumentView {
    /// Parse a Document record.
    pub fn parse(record: mneme_core::RecordEnvelope) -> Result<Self> {
        if record.kind != mneme_core::RecordKind::Document {
            return Err(DocumentError::Invalid("record is not a document"));
        }
        let title = required_text(&record, "title")?;
        let source_reference = mneme_core::Reference::from_value(
            required(&record, "source-revision")?,
            &mneme_core::Path::root().field("source-revision"),
        )
        .map_err(|diagnostic| DocumentError::Io(diagnostic.to_string()))?;
        let (source, revision, source_is_pinned) = match source_reference {
            mneme_core::Reference::Pinned {
                target, revision, ..
            } => (target, revision, true),
            mneme_core::Reference::Local { target, .. } => {
                (target, mneme_core::RevisionId::from_bytes([0; 16]), false)
            }
            _ => {
                return Err(DocumentError::Invalid(
                    "document source-revision must be local or pinned",
                ));
            }
        };
        let entity = record.reference_target("entity");
        let binding = record.reference_target("binding");
        let path = record
            .payload
            .get("path")
            .and_then(mneme_core::Value::as_string)
            .map(str::to_owned);
        let render_config = record
            .payload
            .get("render-config")
            .and_then(mneme_core::Value::as_string)
            .unwrap_or(RENDER_CONFIG_VERSION)
            .to_owned();
        let includes = parse_include_map(&record)?;
        Ok(DocumentView {
            record,
            title,
            entity,
            source: SourcePin { source, revision },
            source_is_pinned,
            path,
            binding,
            includes,
            render_config,
        })
    }
}

#[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
fn parse_include_map(
    record: &mneme_core::RecordEnvelope,
) -> Result<std::collections::BTreeMap<String, SourcePin>> {
    let Some(value) = record.payload.get("includes") else {
        return Ok(std::collections::BTreeMap::new());
    };
    let dictionary = value
        .as_dictionary()
        .ok_or(DocumentError::Invalid("includes must be a dictionary"))?;
    let mut includes = std::collections::BTreeMap::new();
    for (path, reference_value) in dictionary {
        let Some(path) = path.as_string() else {
            return Err(DocumentError::Invalid("include path must be text"));
        };
        let reference = mneme_core::Reference::from_value(
            reference_value,
            &mneme_core::Path::root().field("includes"),
        )
        .map_err(|diagnostic| DocumentError::Io(diagnostic.to_string()))?;
        let mneme_core::Reference::Pinned {
            target, revision, ..
        } = reference
        else {
            return Err(DocumentError::Invalid(
                "include closure entries must be pinned",
            ));
        };
        if includes.len() >= MAX_INCLUDE_ENTRIES {
            return Err(DocumentError::Invalid(
                "document include closure exceeds the 1M entry bound",
            ));
        }
        includes.insert(
            path.to_owned(),
            SourcePin {
                source: target,
                revision,
            },
        );
    }
    Ok(includes)
}

fn required<'a>(
    record: &'a mneme_core::RecordEnvelope,
    name: &str,
) -> Result<&'a mneme_core::Value> {
    record.payload.get(name).ok_or(DocumentError::Invalid(
        "document record is missing a required field",
    ))
}

fn required_text(record: &mneme_core::RecordEnvelope, name: &str) -> Result<String> {
    required(record, name)?
        .as_string()
        .map(str::to_owned)
        .ok_or(DocumentError::Invalid(
            "document record text field is malformed",
        ))
}

fn normalized_listing_key(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn reference_is_pinned_to(record: &mneme_core::RecordEnvelope, name: &str, pin: SourcePin) -> bool {
    record
        .payload
        .get(name)
        .and_then(|value| mneme_core::Reference::from_value(value, &mneme_core::Path::root()).ok())
        .is_some_and(|reference| {
            matches!(
                reference,
                mneme_core::Reference::Pinned {
                    target,
                    revision,
                    ..
                } if target == pin.source && revision == pin.revision
            )
        })
}

fn fresh_id() -> Result<mneme_core::RecordId> {
    Ok(mneme_core::RecordId::from_bytes(
        mneme_store::payload::random_bytes()?,
    ))
}

fn fresh_revision() -> Result<mneme_core::RevisionId> {
    Ok(mneme_core::RevisionId::from_bytes(
        mneme_store::payload::random_bytes()?,
    ))
}

fn source_pin(source: mneme_core::RecordId, revision: mneme_core::RevisionId) -> SourcePin {
    SourcePin { source, revision }
}

mod preview;

struct ResolvedIncludes {
    closure: std::collections::BTreeMap<String, SourcePin>,
    sources: std::collections::BTreeMap<String, preview::RenderSource>,
    diagnostics: Vec<Diagnostic>,
    /// Source bytes resolved so far, charged before each read.
    used_bytes: u64,
}

struct IncludeResolutionRequest<'a, 'w> {
    context: &'a TargetedContext<'w>,
    scope: &'a mneme_core::ScopeId,
    root_path: &'a str,
    root_bytes: &'a [u8],
    policy: &'a DocumentPolicy,
    deadline: std::time::Instant,
}

#[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
fn resolve_import_includes(request: IncludeResolutionRequest<'_, '_>) -> Result<ResolvedIncludes> {
    let limit = budget_count(request.policy.max_total_source_bytes);
    let root_bytes = budget_count(request.root_bytes.len());
    let Some(used_bytes) = mneme_kernel::budget::charge(0, root_bytes, limit) else {
        // The root document is part of the same byte budget as everything it
        // includes, and is charged before any include is resolved.
        return Err(DocumentError::Diagnostics(vec![Diagnostic::new(
            "source-byte-limit",
            "document source exceeds the configured byte limit",
            1,
            1,
            None,
        )]));
    };
    let mut resolved = ResolvedIncludes {
        closure: std::collections::BTreeMap::new(),
        sources: std::collections::BTreeMap::new(),
        diagnostics: Vec::new(),
        used_bytes,
    };
    let mut stack = std::collections::BTreeSet::new();
    stack.insert(request.root_path.to_owned());
    {
        let mut resolver = IncludeResolver {
            context: request.context,
            scope: request.scope,
            policy: request.policy,
            deadline: request.deadline,
            stack: &mut stack,
            resolved: &mut resolved,
        };
        resolve_include_bytes(&mut resolver, request.root_path, request.root_bytes, 0)?;
    }
    Ok(resolved)
}

/// A size or limit as the byte budget's counter type.
///
/// `usize` is at most 64 bits on every supported target, so widening a length
/// to the counter type is exact.
fn budget_count(value: usize) -> u64 {
    value as u64
}

#[allow(unknown_lints)] // include deadline is the import shell
fn resolve_include_bytes(
    resolver: &mut IncludeResolver<'_, '_>,
    origin_path: &str,
    bytes: &[u8],
    depth: usize,
) -> Result<()> {
    resolver.resolve_bytes(origin_path, bytes, depth)
}

struct IncludeResolver<'a, 'w> {
    context: &'a TargetedContext<'w>,
    scope: &'a mneme_core::ScopeId,
    policy: &'a DocumentPolicy,
    deadline: std::time::Instant,
    stack: &'a mut std::collections::BTreeSet<String>,
    resolved: &'a mut ResolvedIncludes,
}

impl IncludeResolver<'_, '_> {
    fn resolve_bytes(&mut self, origin_path: &str, bytes: &[u8], depth: usize) -> Result<()> {
        self.check_limits(depth)?;
        let text = std::str::from_utf8(bytes).map_err(|error| {
            DocumentError::Diagnostics(vec![Diagnostic::new(
                "invalid-utf8",
                "included source is not valid UTF-8",
                1,
                error.valid_up_to(),
                None,
            )])
        })?;
        if markdown::is_note_path(origin_path) {
            // Markdown has no include syntax: `include::` lines are text.
            return Ok(());
        }
        // An include attribute the supported subset cannot honour is a fatal
        // source-local diagnostic: rendering or extracting the whole file
        // instead would include content the directive excluded.
        let (directives, diagnostic_errors) = asciidoc::scan_includes_checked(text);
        if !diagnostic_errors.is_empty() {
            return Err(DocumentError::Diagnostics(diagnostic_errors));
        }
        for directive in &directives {
            self.resolve_directive(origin_path, directive, depth)?;
        }
        Ok(())
    }

    fn check_limits(&self, depth: usize) -> Result<()> {
        if depth > self.policy.max_depth {
            return Err(DocumentError::Diagnostics(vec![Diagnostic::new(
                "include-depth-limit",
                "include depth exceeds the configured policy",
                1,
                1,
                None,
            )]));
        }
        if self.resolved.closure.len() > self.policy.max_inputs {
            return Err(DocumentError::Diagnostics(vec![Diagnostic::new(
                "include-input-limit",
                "include input count exceeds the configured policy",
                1,
                1,
                None,
            )]));
        }
        Ok(())
    }

    /// Charge the elapsed limit before resolving one directive.
    ///
    /// The deadline is checked at every directive, not once per source, so a
    /// file full of directives cannot run past the policy between two checks.
    #[allow(unknown_lints, ambient_clock)] // include deadline is the import shell
    fn check_deadline(&self, directive: &asciidoc::IncludeDirective) -> Result<()> {
        if std::time::Instant::now() <= self.deadline {
            return Ok(());
        }
        Err(include_error(
            "include-time-limit",
            "include resolution exceeded the configured time limit",
            directive,
        ))
    }

    fn resolve_directive(
        &mut self,
        origin_path: &str,
        directive: &asciidoc::IncludeDirective,
        depth: usize,
    ) -> Result<()> {
        self.check_deadline(directive)?;
        let Some((path, source_pin)) = self.resolve_target(origin_path, directive)? else {
            return Ok(());
        };
        let included = self.load_source(source_pin, directive)?;
        let included_bytes = budget_count(included.len());
        let charged = mneme_kernel::budget::charge(
            self.resolved.used_bytes,
            included_bytes,
            budget_count(self.policy.max_total_source_bytes),
        );
        let Some(used_bytes) = charged else {
            return Err(include_error(
                "include-byte-limit",
                "include closure exceeds the configured byte limit",
                directive,
            ));
        };
        self.resolved.used_bytes = used_bytes;
        if self
            .resolved
            .closure
            .insert(path.clone(), source_pin)
            .is_none()
        {
            self.recurse_include(path, source_pin, included, directive, depth)?;
        }
        Ok(())
    }

    fn resolve_target(
        &mut self,
        origin_path: &str,
        directive: &asciidoc::IncludeDirective,
    ) -> Result<Option<(String, SourcePin)>> {
        let path = match asciidoc::normalize_include_path(origin_path, &directive.target) {
            Ok(path) => path,
            Err(mut diagnostic) => {
                diagnostic.line = directive.line;
                diagnostic.column = directive.column;
                diagnostic.span = Some(directive.span);
                return Err(DocumentError::Diagnostics(vec![diagnostic]));
            }
        };
        if !asciidoc::allowed_path(&path, &self.policy.allowed_roots) {
            let mut diagnostic = include_diagnostic(
                "include-not-allowed",
                "include target is outside the authorized document roots",
                directive,
            );
            diagnostic.fatal = true;
            return Err(DocumentError::Diagnostics(vec![diagnostic]));
        }
        if self.stack.contains(&path) {
            let mut diagnostic =
                include_diagnostic("include-cycle", "include graph contains a cycle", directive);
            diagnostic.fatal = true;
            return Err(DocumentError::Diagnostics(vec![diagnostic]));
        }
        let Some(document_id) = self.context.document_id_by_path(&path)? else {
            let diagnostic = if directive.optional {
                Diagnostic::warning(
                    "include-optional-missing",
                    format!("optional include {path:?} is absent"),
                    directive.line,
                    directive.column,
                    Some(directive.span),
                )
            } else {
                Diagnostic::new(
                    "include-missing",
                    format!("required include {path:?} is absent"),
                    directive.line,
                    directive.column,
                    Some(directive.span),
                )
            };
            if diagnostic.fatal {
                return Err(DocumentError::Diagnostics(vec![diagnostic]));
            }
            self.resolved.diagnostics.push(diagnostic);
            return Ok(None);
        };
        let document = self
            .context
            .document(document_id)?
            .ok_or(DocumentError::Missing(document_id))?;
        if document.record.scope != *self.scope {
            return Err(DocumentError::Diagnostics(vec![include_diagnostic(
                "include-unauthorized",
                "include target is outside the caller's scope",
                directive,
            )]));
        }
        Ok(Some((path, document.source)))
    }

    fn load_source(
        &self,
        source: SourcePin,
        directive: &asciidoc::IncludeDirective,
    ) -> Result<Vec<u8>> {
        self.context
            .require_retained_source(source)
            .map(|(_, bytes)| bytes)
            .map_err(|error| match error {
                DocumentError::Diagnostics(mut diagnostics) => {
                    for diagnostic in &mut diagnostics {
                        diagnostic.line = directive.line;
                        diagnostic.column = directive.column;
                        diagnostic.span = Some(directive.span);
                    }
                    DocumentError::Diagnostics(diagnostics)
                }
                other => other,
            })
    }

    fn recurse_include(
        &mut self,
        path: String,
        source_pin: SourcePin,
        included: Vec<u8>,
        directive: &asciidoc::IncludeDirective,
        depth: usize,
    ) -> Result<()> {
        if self.resolved.closure.len() > self.policy.max_inputs {
            return Err(include_error(
                "include-input-limit",
                "include input count exceeds the configured policy",
                directive,
            ));
        }
        self.resolved.sources.insert(
            path.clone(),
            preview::RenderSource {
                path: path.clone(),
                pin: source_pin,
                scope: self.scope.clone(),
                bytes: included.clone(),
            },
        );
        self.stack.insert(path.clone());
        self.resolve_bytes(&path, &included, depth + 1)?;
        self.stack.remove(&path);
        Ok(())
    }
}

fn include_error(
    code: &'static str,
    message: &'static str,
    directive: &asciidoc::IncludeDirective,
) -> DocumentError {
    DocumentError::Diagnostics(vec![include_diagnostic(code, message, directive)])
}

fn include_diagnostic(
    code: &'static str,
    message: &'static str,
    directive: &asciidoc::IncludeDirective,
) -> Diagnostic {
    Diagnostic::new(
        code,
        message,
        directive.line,
        directive.column,
        Some(directive.span),
    )
}

struct PreparedDocument {
    validated: ValidatedDocument,
    records: Vec<mneme_store::RecordDraft>,
    source_blob: mneme_store::SourceBlobDraft,
    document_id: mneme_core::RecordId,
    /// The committed source the candidate replaces, if it is an update.
    ///
    /// A publication must find the working file still holding these exact
    /// committed bytes, never whatever happens to be on disk when the command
    /// runs; `None` means a new document, whose file is expected only when one
    /// is already present.
    existing_source: Option<SourcePin>,
    /// The digest of the committed bytes at `existing_source`, resolved from
    /// the same context the candidate was prepared from, so a commit does not
    /// load the base revision a second time.
    existing_digest: Option<Result<mneme_core::ContentDigest>>,
}

struct SourcePreparation<'a, 'w> {
    request: &'a ImportRequest,
    bytes: &'a [u8],
    text: &'a str,
    context: &'a TargetedContext<'w>,
    existing: Option<DocumentView>,
    document_id: mneme_core::RecordId,
    /// The identity a candidate reports; `None` for a new document.
    reported_document_id: Option<mneme_core::RecordId>,
    source_id: mneme_core::RecordId,
    source_revision: mneme_core::RevisionId,
    document_revision: mneme_core::RevisionId,
    source: SourcePin,
    digest: mneme_core::ContentDigest,
    candidate_id: String,
    derivation: Option<&'a mneme_core::DerivedAcquisition>,
}

struct SourceAnalysis {
    title: String,
    entity: Option<mneme_core::RecordId>,
    diagnostics: Vec<Diagnostic>,
    deadline: std::time::Instant,
    resolved: ResolvedIncludes,
    anchors: Vec<asciidoc::AnchorSpec>,
}

struct SourceRender {
    html: String,
    diagnostics: Vec<Diagnostic>,
    includes: Vec<IncludedSource>,
}

/// A source-first document service over one mutable workspace.
pub struct Documents<'w> {
    workspace: &'w mut mneme_store::Workspace,
}

enum SourceEffect {
    CommitOnly,
    Import,
    Save,
    Create,
}

impl<'w> Documents<'w> {
    /// Wrap a workspace.
    pub fn new(workspace: &'w mut mneme_store::Workspace) -> Self {
        Documents { workspace }
    }

    /// Validate the current managed working file as an import candidate.
    pub fn validate_working_file(&self, request: ImportRequest) -> Result<ValidatedDocument> {
        validate_import_request(&request)?;
        let bytes = mneme_store::payload::read_working_file(self.workspace.root(), &request.path)?
            .ok_or_else(|| DocumentError::Io("working file does not exist".to_owned()))?;
        self.prepare_source(&request, &bytes)
            .map(|prepared| prepared.validated)
    }

    /// Validate supplied bytes as a draft candidate without committing.
    pub fn validate_source(
        &self,
        request: ImportRequest,
        bytes: &[u8],
    ) -> Result<ValidatedDocument> {
        validate_import_request(&request)?;
        self.prepare_source(&request, bytes)
            .map(|prepared| prepared.validated)
    }

    /// Check for an idempotent replay under `fingerprint`, falling back to the
    /// exact legacy SHA-256 request fingerprint on conflict so identical retries
    /// across the SHA-256 -> BLAKE3 content-addressing transition replay cleanly
    /// without weakening conflict detection for any changed request.
    fn replay_with_legacy_sha256(
        &self,
        actor: &str,
        scope: &mneme_core::ScopeId,
        idempotency_key: &str,
        fingerprint: &mneme_core::ContentDigest,
        legacy_sha256: impl FnOnce() -> Result<mneme_core::ContentDigest>,
    ) -> Result<Option<mneme_store::CommitOutcome>> {
        match self
            .workspace
            .replay_outcome(actor, scope, idempotency_key, fingerprint)
        {
            Ok(outcome) => Ok(outcome),
            Err(mneme_store::Failure::IdempotencyConflict { key }) => {
                let legacy = legacy_sha256()?;
                match self
                    .workspace
                    .replay_outcome(actor, scope, idempotency_key, &legacy)
                {
                    Ok(Some(outcome)) => Ok(Some(outcome)),
                    Ok(None) | Err(mneme_store::Failure::IdempotencyConflict { .. }) => Err(
                        DocumentError::Store(mneme_store::Failure::IdempotencyConflict { key }),
                    ),
                    Err(other) => Err(DocumentError::Store(other)),
                }
            }
            Err(other) => Err(DocumentError::Store(other)),
        }
    }

    /// Import the exact current bytes of a managed working file.
    pub fn import_working_file(&mut self, request: ImportRequest) -> Result<DocumentRevision> {
        validate_import_request(&request)?;
        let bytes = mneme_store::payload::read_working_file(self.workspace.root(), &request.path)?
            .ok_or_else(|| DocumentError::Io("working file does not exist".to_owned()))?;
        let options = import_request_options(&request)?;
        let fingerprint = document_request_fingerprint(&BoundDocumentRequest {
            operation: "document-import",
            scope: &request.scope,
            target: request.document_id,
            path: Some(&request.path),
            source_digest: Some(mneme_core::ContentDigest::of_source_bytes(&bytes)),
            options: options.clone(),
        });
        if let Some(outcome) = self.replay_with_legacy_sha256(
            &request.actor,
            &request.scope,
            &request.idempotency_key,
            &fingerprint,
            || {
                Ok(document_request_fingerprint_with(
                    &BoundDocumentRequest {
                        operation: "document-import",
                        scope: &request.scope,
                        target: request.document_id,
                        path: Some(&request.path),
                        source_digest: Some(mneme_core::ContentDigest::of_source_bytes_with(
                            &bytes,
                            mneme_core::HashAlgorithm::Sha256,
                        )),
                        options,
                    },
                    mneme_core::HashAlgorithm::Sha256,
                ))
            },
        )? {
            return self.revision_from_outcome(
                &request.scope,
                request.document_id,
                &request.path,
                outcome,
            );
        }
        let prepared = self.prepare_source(&request, &bytes)?;
        self.require_valid(&prepared)?;
        self.commit_prepared(request, prepared, SourceEffect::Import, fingerprint)
    }

    /// Import several managed working files as one committed revision.
    ///
    /// Every member is prepared against the same base revision and the batch
    /// commits atomically: one invalid member refuses the whole batch and
    /// nothing is committed. Paths must be distinct and a batch holds at most
    /// [`MAX_BATCH_DOCUMENTS`] members. Includes resolve against committed
    /// documents only, so a member cannot include another member of the same
    /// batch. A repeated request replays the committed outcome, and the
    /// receipts are read once from the revision the batch committed.
    pub fn import_working_files(
        &mut self,
        request: BatchImportRequest,
    ) -> Result<Vec<DocumentRevision>> {
        validate_batch_request(&request)?;
        let files = request
            .documents
            .iter()
            .map(|document| {
                mneme_store::payload::read_working_file(self.workspace.root(), &document.path)?
                    .ok_or_else(|| DocumentError::Io("working file does not exist".to_owned()))
            })
            .collect::<Result<Vec<_>>>()?;
        let fingerprint = batch_fingerprint(&request, &files)?;
        let (outcome, committed_ids) = match self.replay_with_legacy_sha256(
            &request.actor,
            &request.scope,
            &request.idempotency_key,
            &fingerprint,
            || batch_fingerprint_with(&request, &files, mneme_core::HashAlgorithm::Sha256),
        )? {
            Some(outcome) => (outcome, None),
            None => {
                let (outcome, ids) = self.commit_batch(&request, &files, fingerprint)?;
                (outcome, Some(ids))
            }
        };
        let context = TargetedContext::open(self.workspace, Some(outcome.revision))?;
        request
            .documents
            .iter()
            .enumerate()
            .map(|(index, document)| {
                let document_id = document.document_id.or_else(|| {
                    committed_ids
                        .as_ref()
                        .and_then(|ids| ids.get(index).copied())
                });
                revision_from_context(
                    &context,
                    &request.scope,
                    document_id,
                    &document.path,
                    &outcome,
                )
            })
            .collect()
    }

    /// Prepare every batch member against one base context and commit them.
    fn commit_batch(
        &mut self,
        request: &BatchImportRequest,
        files: &[Vec<u8>],
        fingerprint: mneme_core::ContentDigest,
    ) -> Result<(mneme_store::CommitOutcome, Vec<mneme_core::RecordId>)> {
        // A member commits its source, document and anchor records; reserve for
        // the first two and let anchors extend past the reservation.
        let mut records = Vec::with_capacity(files.len().saturating_mul(2));
        let mut source_blobs = Vec::with_capacity(files.len());
        let mut import_candidates = Vec::with_capacity(files.len());
        let mut document_ids = Vec::with_capacity(files.len());
        let pinned_generation = {
            let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
            let generation = context.eligibility_generation();
            for (document, bytes) in request.documents.iter().zip(files) {
                let prepared =
                    self.prepare_source_with(&context, &request.member(document), bytes)?;
                self.require_valid(&prepared)?;
                document_ids.push(prepared.document_id);
                records.extend(prepared.records);
                source_blobs.push(prepared.source_blob);
                import_candidates.push(mneme_store::ImportCandidateDraft {
                    path: document.path.clone(),
                    bytes: bytes.clone(),
                });
            }
            generation
        };
        self.workspace.recheck_generation(pinned_generation)?;
        let outcome = self.workspace.commit_bound(
            mneme_store::CommitCommand {
                base: request.base_revision,
                actor: request.actor.clone(),
                scope: request.scope.clone(),
                idempotency_key: request.idempotency_key.clone(),
                records,
                source_blobs,
                publications: Vec::new(),
                import_candidates,
                retention: None,
            },
            fingerprint,
        )?;
        Ok((outcome, document_ids))
    }

    /// Create a document from exact supplied bytes, without updating a document
    /// at the given path or replacing an existing working file.
    ///
    /// The document ID must be omitted and the path must be unused in both the
    /// base revision and the working tree. Publication never replaces a file
    /// that appears after the absence check. A same-key retry returns the
    /// original revision and its recorded publication state.
    pub fn create_source(
        &mut self,
        request: ImportRequest,
        bytes: &[u8],
    ) -> Result<DocumentRevision> {
        validate_import_request(&request)?;
        if request.document_id.is_some() {
            return Err(DocumentError::Invalid("creation cannot name a document id"));
        }
        if u64_field(bytes.len())? > mneme_store::payload::MAX_WORKING_FILE_BYTES {
            return Err(DocumentError::Invalid(
                "source is larger than a note may be",
            ));
        }
        let fingerprint = document_request_fingerprint(&BoundDocumentRequest {
            operation: "document-create",
            scope: &request.scope,
            target: None,
            path: Some(&request.path),
            source_digest: Some(mneme_core::ContentDigest::of_source_bytes(bytes)),
            options: import_request_options(&request)?,
        });
        if let Some(outcome) = self.workspace.replay_outcome(
            &request.actor,
            &request.scope,
            &request.idempotency_key,
            &fingerprint,
        )? {
            return self.revision_from_outcome(&request.scope, None, &request.path, outcome);
        }
        let (prepared, pinned_generation) = {
            let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
            if context.document_id_by_path(&request.path)?.is_some() {
                return Err(DocumentError::Conflict("a note already exists"));
            }
            self.require_absent_working_file(&request.path)?;
            let generation = context.eligibility_generation();
            let prepared = self.prepare_source_with(&context, &request, bytes)?;
            (prepared, generation)
        };
        self.workspace.recheck_generation(pinned_generation)?;
        self.commit_prepared(request, prepared, SourceEffect::Create, fingerprint)
    }

    fn require_absent_working_file(&self, path: &str) -> Result<()> {
        let root = self.workspace.root();
        let tree = mneme_store::payload::WorkingTree::of(root)?;
        let relative = std::path::Path::new(path);
        if !tree.admits(relative) {
            return Err(mneme_store::Failure::PathEscapes(path.to_owned()).into());
        }
        let mut target = tree.directory(root);
        target.push(relative);
        match std::fs::symlink_metadata(&target) {
            Ok(_) => Err(DocumentError::Conflict("a working file already exists")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(mneme_store::Failure::io(target, error).into()),
        }
    }

    /// Save supplied derived source bytes and publish them to the managed working file,
    /// recording `acquisition: derived(source, backend, backend-version)` and `derived-from`.
    pub fn save_derived_source(
        &mut self,
        request: ImportRequest,
        bytes: &[u8],
        derivation: &mneme_core::DerivedAcquisition,
    ) -> Result<DocumentRevision> {
        derivation.validate().map_err(DocumentError::Invalid)?;
        self.save_source_with_derivation(request, bytes, Some(derivation))
    }

    /// Save supplied source bytes and publish them to the managed working file.
    pub fn save_source(
        &mut self,
        request: ImportRequest,
        bytes: &[u8],
    ) -> Result<DocumentRevision> {
        self.save_source_with_derivation(request, bytes, None)
    }

    fn save_source_with_derivation(
        &mut self,
        request: ImportRequest,
        bytes: &[u8],
        derivation: Option<&mneme_core::DerivedAcquisition>,
    ) -> Result<DocumentRevision> {
        validate_import_request(&request)?;
        debug_assert!(!request.path.is_empty());
        debug_assert!(!request.actor.is_empty());
        let mut options = import_request_options(&request)?;
        let operation = match derivation {
            Some(derivation) => {
                options.push(derivation.to_value());
                "document-save-derived"
            }
            None => "document-save",
        };
        let fingerprint = document_request_fingerprint(&BoundDocumentRequest {
            operation,
            scope: &request.scope,
            target: request.document_id,
            path: Some(&request.path),
            source_digest: Some(mneme_core::ContentDigest::of_source_bytes(bytes)),
            options,
        });
        if let Some(outcome) = self.workspace.replay_outcome(
            &request.actor,
            &request.scope,
            &request.idempotency_key,
            &fingerprint,
        )? {
            return self.revision_from_outcome(
                &request.scope,
                request.document_id,
                &request.path,
                outcome,
            );
        }
        self.commit_new_save(request, bytes, derivation, fingerprint)
    }

    /// Prepare against a targeted handle pinned to `request.base_revision`,
    /// recheck the erasure barrier, and commit incrementally without
    /// materializing a full-vault snapshot.
    fn commit_new_save(
        &mut self,
        request: ImportRequest,
        bytes: &[u8],
        derivation: Option<&mneme_core::DerivedAcquisition>,
        fingerprint: mneme_core::ContentDigest,
    ) -> Result<DocumentRevision> {
        let scope = request.scope.clone();
        let (prepared, pinned_generation) = {
            let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
            let generation = context.eligibility_generation();
            let prepared =
                Self::prepare_source_with_derivation(&context, &request, bytes, derivation)?;
            (prepared, generation)
        };
        self.workspace.recheck_generation(pinned_generation)?;
        let commit = source_commit(self.workspace, request, prepared, SourceEffect::Save)?;
        let outcome = self.workspace.commit_bound(commit.command, fingerprint)?;
        self.revision_from_outcome(&scope, Some(commit.document_id), &commit.path, outcome)
    }

    /// Move a document to a new logical path without changing identity or source.
    pub fn move_document(&mut self, request: MoveRequest) -> Result<DocumentRevision> {
        self.move_with_updates(
            request,
            SourceUpdates {
                policy: DocumentPolicy::default(),
                render_config: RenderConfig::default(),
                documents: Vec::new(),
            },
        )
    }

    /// Move a document and replace other documents' sources in one revision.
    ///
    /// Each update replaces one other document's source at its current path,
    /// keeping its title, and publishes the new bytes like a save: a working
    /// file changed outside Mneme since the base revision diverges instead of
    /// being overwritten. The moved document's own source is never updated
    /// here. Either the move and every update commit together or nothing does.
    pub fn move_with_updates(
        &mut self,
        request: MoveRequest,
        updates: SourceUpdates,
    ) -> Result<DocumentRevision> {
        validate_move_request(&request)?;
        if updates.documents.len() > MAX_BATCH_DOCUMENTS {
            return Err(DocumentError::Invalid(
                "a move updates more documents than the batch bound",
            ));
        }
        let fingerprint = move_request_fingerprint(&request, &updates)?;
        if let Some(outcome) = self.workspace.replay_outcome(
            &request.actor,
            &request.scope,
            &request.idempotency_key,
            &fingerprint,
        )? {
            return self.revision_from_outcome(
                &request.scope,
                Some(request.document_id),
                &request.path,
                outcome,
            );
        }
        let (prepared, updated, pinned_generation) = {
            let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
            let document = context
                .document(request.document_id)?
                .ok_or(DocumentError::Missing(request.document_id))?;
            if document.record.scope != request.scope {
                return Err(DocumentError::Invalid("document scope is not authorized"));
            }
            let title = Self::move_destination_title(&context, &request)?;
            let prepared =
                prepare_move(self.workspace.root(), &context, &document, &request, title)?;
            let updated = self.prepare_updates(&context, &request, &updates)?;
            let generation = context.eligibility_generation();
            (prepared, updated, generation)
        };
        self.workspace.recheck_generation(pinned_generation)?;
        let mut records = Vec::with_capacity(updated.records.len().saturating_add(1));
        records.push(prepared.draft);
        records.extend(updated.records);
        let mut publications = prepared.publications;
        publications.extend(updated.publications);
        let scope = request.scope.clone();
        let outcome = self.workspace.commit_bound(
            mneme_store::CommitCommand {
                base: request.base_revision,
                actor: request.actor,
                scope: scope.clone(),
                idempotency_key: request.idempotency_key,
                records,
                source_blobs: updated.source_blobs,
                publications,
                import_candidates: Vec::new(),
                retention: None,
            },
            fingerprint,
        )?;
        let mut receipt =
            self.revision_from_outcome(&scope, Some(request.document_id), &request.path, outcome)?;
        if prepared.old_path != request.path {
            // The old copy is retired only after the record and the destination
            // file are committed, and only while it still holds exactly the
            // committed bytes: an edit made outside Mneme is kept and reported.
            receipt.retired_working_copy =
                Some(self.retire_old_working_copy(&prepared.old_path, prepared.source_digest));
        }
        Ok(receipt)
    }

    /// Prepare the source updates that commit with a move, against the move's
    /// base context.
    fn prepare_updates(
        &self,
        context: &TargetedContext<'_>,
        request: &MoveRequest,
        updates: &SourceUpdates,
    ) -> Result<PreparedUpdates> {
        let count = updates.documents.len();
        let mut prepared_updates = PreparedUpdates {
            records: Vec::with_capacity(count.saturating_mul(2)),
            source_blobs: Vec::with_capacity(count),
            publications: Vec::with_capacity(count),
        };
        for update in &updates.documents {
            if update.document_id == request.document_id {
                return Err(DocumentError::Invalid(
                    "a move cannot replace the moved document's own source",
                ));
            }
            let document = context
                .document(update.document_id)?
                .ok_or(DocumentError::Missing(update.document_id))?;
            if document.record.scope != request.scope {
                return Err(DocumentError::Invalid("document scope is not authorized"));
            }
            let path = document
                .path
                .clone()
                .ok_or(DocumentError::Conflict("document has no logical path"))?;
            let member = ImportRequest {
                actor: request.actor.clone(),
                scope: request.scope.clone(),
                base_revision: request.base_revision,
                idempotency_key: request.idempotency_key.clone(),
                document_id: Some(update.document_id),
                path: path.clone(),
                title: Some(document.title.clone()),
                policy: updates.policy.clone(),
                render_config: updates.render_config.clone(),
            };
            let prepared = self.prepare_source_with(context, &member, &update.bytes)?;
            self.require_valid(&prepared)?;
            let working = mneme_store::payload::read_working_file(self.workspace.root(), &path)?;
            let expected_previous = match working {
                Some(_) => Some(prepared.existing_digest.ok_or(DocumentError::Conflict(
                    "committed document source digest is unavailable",
                ))??),
                None => None,
            };
            prepared_updates
                .publications
                .push(mneme_store::PublicationDraft {
                    path,
                    expected_previous,
                    bytes: prepared.source_blob.bytes.clone(),
                });
            prepared_updates.records.extend(prepared.records);
            prepared_updates.source_blobs.push(prepared.source_blob);
        }
        Ok(prepared_updates)
    }

    /// Retire the old managed copy of a moved document, reporting the outcome.
    ///
    /// The move itself already committed, so a filesystem failure here is
    /// reported in the receipt instead of turning a committed move into an
    /// error.
    fn retire_old_working_copy(
        &self,
        path: &str,
        digest: mneme_core::ContentDigest,
    ) -> WorkingCopyRetirement {
        match retire_managed_working_copy(self.workspace.root(), path, digest) {
            Ok(retirement) => retirement,
            Err(_) => WorkingCopyRetirement::Failed,
        }
    }

    fn move_destination_title(
        context: &TargetedContext<'_>,
        request: &MoveRequest,
    ) -> Result<Option<String>> {
        if let Some(existing) = context.document_id_by_path(&request.path)?
            && existing != request.document_id
        {
            return Err(DocumentError::Conflict(
                "destination path is already in use",
            ));
        }
        match request.title.as_deref() {
            Some(title) => {
                let title = title.trim();
                if title.is_empty() {
                    return Err(DocumentError::Invalid("document title is required"));
                }
                Ok(Some(title.to_owned()))
            }
            None => Ok(None),
        }
    }

    /// Apply a localized entity-id header patch and import the result.
    pub fn patch_binding(&mut self, request: BindingRequest) -> Result<DocumentRevision> {
        let document_id = request.import.document_id.ok_or(DocumentError::Invalid(
            "binding changes require an existing document",
        ))?;
        validate_import_request(&request.import)?;
        // The fingerprint names only what the caller supplied. The source the
        // patch is computed from is workspace state: a retry after the first
        // patch already committed would otherwise present different bytes.
        let fingerprint = document_request_fingerprint(&BoundDocumentRequest {
            operation: "document-bind",
            scope: &request.import.scope,
            target: Some(document_id),
            path: Some(&request.import.path),
            source_digest: None,
            options: vec![
                match request.entity {
                    Some(entity) => entity.to_value(),
                    None => mneme_core::Value::symbol("none"),
                },
                mneme_core::Value::symbol(if request.publish {
                    "publish"
                } else {
                    "commit-only"
                }),
            ],
        });
        if let Some(outcome) = self.workspace.replay_outcome(
            &request.import.actor,
            &request.import.scope,
            &request.import.idempotency_key,
            &fingerprint,
        )? {
            return self.revision_from_outcome(
                &request.import.scope,
                Some(document_id),
                &request.import.path,
                outcome,
            );
        }
        let bytes = self.document_source_at(
            document_id,
            &request.import.scope,
            Some(request.import.base_revision),
        )?;
        let patched = patch_entity_header(&request.import.path, &bytes, request.entity)?;
        let effect = if request.publish {
            SourceEffect::Save
        } else {
            SourceEffect::CommitOnly
        };
        let import = request.import;
        let prepared = self.prepare_source(&import, &patched)?;
        self.require_valid(&prepared)?;
        self.commit_prepared(import, prepared, effect, fingerprint)
    }

    /// Change one structured entity property without touching document bytes.
    pub fn edit_entity_property(
        &mut self,
        request: EntityPropertyEditRequest<'_>,
    ) -> Result<mneme_core::WorkspaceRevisionId> {
        let fingerprint = document_request_fingerprint(&BoundDocumentRequest {
            operation: "entity-property-edit",
            scope: request.scope,
            target: Some(request.entity_id),
            path: None,
            source_digest: None,
            options: vec![
                mneme_core::Value::string(request.property),
                match &request.value {
                    Some(value) => value.clone(),
                    None => mneme_core::Value::symbol("none"),
                },
            ],
        });
        if let Some(outcome) = self.workspace.replay_outcome(
            request.actor,
            request.scope,
            request.idempotency_key,
            &fingerprint,
        )? {
            return Ok(outcome.revision);
        }
        let (entity, pinned_generation) = {
            let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
            let entity = context
                .entity(request.entity_id)?
                .ok_or(DocumentError::Missing(request.entity_id))?;
            let generation = context.eligibility_generation();
            (entity, generation)
        };
        if entity.scope != *request.scope {
            return Err(DocumentError::Invalid("entity scope is not authorized"));
        }
        let payload = edited_entity_payload(&entity, request.property, request.value)?;
        let draft = mneme_store::RecordDraft {
            schema_version: entity.schema_version,
            kind: mneme_core::RecordKind::Entity,
            record_id: entity.record_id,
            revision_id: fresh_revision()?,
            predecessor: Some(entity.revision_id),
            scope: entity.scope.clone(),
            payload,
        };
        self.workspace.recheck_generation(pinned_generation)?;
        let outcome = self.workspace.commit_bound(
            mneme_store::CommitCommand {
                base: request.base_revision,
                actor: request.actor.to_owned(),
                scope: request.scope.clone(),
                idempotency_key: request.idempotency_key.to_owned(),
                records: vec![draft],
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            },
            fingerprint,
        )?;
        Ok(outcome.revision)
    }

    #[allow(unknown_lints)] // include deadline is the import shell
    fn prepare_source(&self, request: &ImportRequest, bytes: &[u8]) -> Result<PreparedDocument> {
        validate_import_request(request)?;
        let context = TargetedContext::open(self.workspace, Some(request.base_revision))?;
        self.prepare_source_with(&context, request, bytes)
    }

    /// Prepare one candidate against an already loaded base context.
    fn prepare_source_with(
        &self,
        context: &TargetedContext<'_>,
        request: &ImportRequest,
        bytes: &[u8],
    ) -> Result<PreparedDocument> {
        Self::prepare_source_with_derivation(context, request, bytes, None)
    }

    /// Prepare one candidate against an already loaded base context, with optional derivation.
    fn prepare_source_with_derivation(
        context: &TargetedContext<'_>,
        request: &ImportRequest,
        bytes: &[u8],
        derivation: Option<&mneme_core::DerivedAcquisition>,
    ) -> Result<PreparedDocument> {
        let existing = load_existing_document(request, context)?;
        // A dry run must name the identity a real run would use, and for a new
        // document that identity does not exist until the commit assigns it.
        let reported_document_id = existing
            .as_ref()
            .map(|document| document.record.record_id)
            .or(request.document_id);
        let document_id = existing
            .as_ref()
            .map(|document| document.record.record_id)
            .or(request.document_id)
            .unwrap_or(fresh_id()?);
        let source_id = existing
            .as_ref()
            .map(|document| document.source.source)
            .unwrap_or(fresh_id()?);
        let source_revision = fresh_revision()?;
        let document_revision = fresh_revision()?;
        let source = source_pin(source_id, source_revision);
        let digest = mneme_core::ContentDigest::of_source_bytes(bytes);
        let candidate_id = digest.to_hex();
        let existing_source = existing.as_ref().map(|document| document.source);
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                return Ok(invalid_utf8_document(InvalidUtf8DocumentInput {
                    request,
                    bytes,
                    document_id,
                    reported_document_id,
                    digest,
                    candidate_id,
                    existing_source,
                    valid_up_to: error.valid_up_to(),
                }));
            }
        };
        Self::prepare_valid_source(SourcePreparation {
            request,
            bytes,
            text,
            context,
            existing,
            document_id,
            reported_document_id,
            source_id,
            source_revision,
            document_revision,
            source,
            digest,
            candidate_id,
            derivation,
        })
    }

    fn prepare_valid_source(preparation: SourcePreparation<'_, '_>) -> Result<PreparedDocument> {
        let (title, entity, diagnostics) = source_header(&preparation)?;
        let (deadline, resolved, anchors, diagnostics) =
            source_dependencies(&preparation, diagnostics)?;
        let analysis = SourceAnalysis {
            title,
            entity,
            diagnostics,
            deadline,
            resolved,
            anchors,
        };
        let rendered = render_prepared_source(&preparation, &analysis)?;
        let is_valid = !analysis
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.fatal);
        let records = if is_valid {
            build_source_records(&preparation, &analysis)?
        } else {
            Vec::new()
        };
        let validated = ValidatedDocument {
            candidate_id: preparation.candidate_id,
            base_revision: preparation.request.base_revision,
            document_id: preparation.reported_document_id,
            path: preparation.request.path.clone(),
            title: analysis.title,
            entity: analysis.entity,
            source_digest: preparation.digest,
            anchors: analysis.anchors,
            includes: rendered.includes,
            diagnostics: analysis.diagnostics,
            preview_diagnostics: rendered.diagnostics,
            valid: is_valid,
            preview_html: rendered.html,
        };
        Ok(PreparedDocument {
            validated,
            records,
            source_blob: build_document_source(
                preparation.source_id,
                preparation.source_revision,
                &preparation.request.scope,
                mneme_memory::SourceOptions {
                    bytes: preparation.bytes,
                    media_type: source_media_type(&preparation.request.path),
                    entity: analysis.entity,
                    path_hint: Some(&preparation.request.path),
                },
                preparation.derivation,
            )?
            .1,
            document_id: preparation.document_id,
            existing_source: preparation
                .existing
                .as_ref()
                .map(|document| document.source),
            existing_digest: preparation
                .existing
                .as_ref()
                .map(|document| committed_source_digest(preparation.context, document.source)),
        })
    }
}

/// The receipt of one document a commit wrote, read from a targeted context
/// pinned to exactly the committed revision.
fn revision_from_context(
    context: &TargetedContext<'_>,
    scope: &mneme_core::ScopeId,
    document_id: Option<mneme_core::RecordId>,
    path: &str,
    outcome: &mneme_store::CommitOutcome,
) -> Result<DocumentRevision> {
    let document = match document_id {
        Some(document_id) => context
            .document(document_id)?
            .ok_or(DocumentError::Missing(document_id))?,
        None => context
            .document_by_path(path)?
            .ok_or_else(|| DocumentError::Io("committed document path is missing".to_owned()))?,
    };
    if document.record.scope != *scope {
        return Err(DocumentError::Invalid("document scope is not authorized"));
    }
    let source_view = context.source(document.source)?;
    let source_digest =
        source_view
            .digest()
            .or(source_view.prior_digest)
            .ok_or(DocumentError::Conflict(
                "document source digest is unavailable",
            ))?;
    let includes = document
        .includes
        .iter()
        .map(|(path, pin)| IncludedSource {
            path: path.clone(),
            pin: *pin,
            digest: context
                .source(*pin)
                .ok()
                .and_then(|source| source.digest().or(source.prior_digest)),
        })
        .collect();
    let anchors = context
        .anchors_for(&document)?
        .into_iter()
        .map(|anchor| anchor.record_id)
        .collect();
    Ok(DocumentRevision {
        document_id: document.record.record_id,
        document_revision: document.record.revision_id,
        source: document.source,
        source_digest,
        workspace_revision: outcome.revision,
        sequence: outcome.sequence,
        path: document.path.unwrap_or_else(|| path.to_owned()),
        entity: document.entity,
        anchors,
        includes,
        publications: outcome.publications.clone(),
        retired_working_copy: None,
    })
}

/// Refuse a batch without an actor or key, with no members, with more than
/// [`MAX_BATCH_DOCUMENTS`] members, or with a non-canonical or repeated path.
fn validate_batch_request(request: &BatchImportRequest) -> Result<()> {
    if request.actor.trim().is_empty() || request.idempotency_key.trim().is_empty() {
        return Err(DocumentError::Invalid(
            "actor and idempotency key are required",
        ));
    }
    if request.documents.is_empty() {
        return Err(DocumentError::Invalid("a batch import needs a document"));
    }
    if request.documents.len() > MAX_BATCH_DOCUMENTS {
        return Err(DocumentError::Invalid(
            "a batch import exceeds the document bound",
        ));
    }
    let mut paths = std::collections::BTreeSet::new();
    for document in &request.documents {
        validate_logical_path(&document.path)?;
        if !paths.insert(document.path.as_str()) {
            return Err(DocumentError::Invalid(
                "a batch import names one path twice",
            ));
        }
    }
    Ok(())
}

/// The identity of a batch import: every member's path, options and exact
/// working-file bytes, in order.
fn batch_fingerprint(
    request: &BatchImportRequest,
    files: &[Vec<u8>],
) -> Result<mneme_core::ContentDigest> {
    batch_fingerprint_with(request, files, mneme_core::HashAlgorithm::default())
}

fn batch_fingerprint_with(
    request: &BatchImportRequest,
    files: &[Vec<u8>],
    algorithm: mneme_core::HashAlgorithm,
) -> Result<mneme_core::ContentDigest> {
    let mut options = Vec::with_capacity(request.documents.len().saturating_add(2));
    options.push(document_policy_value(&request.policy)?);
    options.push(render_config_value(&request.render_config)?);
    for (document, bytes) in request.documents.iter().zip(files) {
        options.push(mneme_core::Value::record_named(
            "batch-member",
            vec![
                mneme_core::Value::string(document.path.clone()),
                match &document.title {
                    Some(title) => mneme_core::Value::string(title.clone()),
                    None => mneme_core::Value::symbol("none"),
                },
                match document.document_id {
                    Some(document_id) => document_id.to_value(),
                    None => mneme_core::Value::symbol("none"),
                },
                mneme_core::ContentDigest::of_source_bytes_with(bytes, algorithm).to_value(),
            ],
        ));
    }
    Ok(document_request_fingerprint_with(
        &BoundDocumentRequest {
            operation: "document-batch-import",
            scope: &request.scope,
            target: None,
            path: None,
            source_digest: None,
            options,
        },
        algorithm,
    ))
}

/// The exact digest of the source bytes a document revision commits.
fn committed_source_digest(
    context: &TargetedContext<'_>,
    pin: SourcePin,
) -> Result<mneme_core::ContentDigest> {
    let source = context.source(pin)?;
    if let Some(digest) = source.digest().or(source.prior_digest) {
        return Ok(digest);
    }
    Err(DocumentError::Conflict(
        "committed document source digest is unavailable",
    ))
}

/// The working bytes a move's destination publication expects to replace.
///
/// Nothing at the destination expects nothing, so the file is created. An
/// entry that is already there may only be replaced when it holds the
/// document's committed bytes; any other content diverges and is kept.
fn destination_expectation(
    root: &std::path::Path,
    path: &str,
    committed: mneme_core::ContentDigest,
) -> Result<Option<mneme_core::ContentDigest>> {
    match mneme_store::payload::inspect_working_file(root, path)? {
        mneme_store::payload::WorkingEntry::Absent => Ok(None),
        mneme_store::payload::WorkingEntry::Regular(_)
        | mneme_store::payload::WorkingEntry::NotRegular => Ok(Some(committed)),
    }
}

/// Remove the managed working copy at `path` when it still holds `digest`.
///
/// The entry is displaced first and the kernel decides over the displaced
/// bytes, so an edit made between the check and the removal is kept rather
/// than deleted, and a symbolic link or other non-regular entry is never
/// followed or removed.
fn retire_managed_working_copy(
    root: &std::path::Path,
    path: &str,
    digest: mneme_core::ContentDigest,
) -> Result<WorkingCopyRetirement> {
    let mut guard = mneme_store::payload::quarantine_working_file(root, path)?;
    let mut kind = mneme_kernel::purge::EntryKind::Absent;
    let mut observed = None;
    if let Some(file) = guard.entry() {
        match file.read()? {
            mneme_store::payload::WorkingEntry::Absent => {}
            mneme_store::payload::WorkingEntry::NotRegular => {
                kind = mneme_kernel::purge::EntryKind::Other;
            }
            mneme_store::payload::WorkingEntry::Regular(bytes) => {
                kind = mneme_kernel::purge::EntryKind::Regular;
                observed = Some(mneme_core::ContentDigest::of_source_bytes(&bytes));
            }
        }
    }
    let facts = mneme_kernel::purge::WorkingFacts {
        kind,
        observed: observed.map(|observed| observed.to_kernel()),
        planned: digest.to_kernel(),
    };
    match mneme_kernel::purge::decide_working(&facts) {
        mneme_kernel::purge::WorkingDecision::Purge => {
            guard.discard()?;
            Ok(WorkingCopyRetirement::Removed)
        }
        mneme_kernel::purge::WorkingDecision::AlreadyAbsent => {
            guard.restore()?;
            Ok(WorkingCopyRetirement::Absent)
        }
        mneme_kernel::purge::WorkingDecision::ExternalEdit => {
            guard.restore()?;
            Ok(WorkingCopyRetirement::Diverged)
        }
        mneme_kernel::purge::WorkingDecision::Unsupported => {
            guard.restore()?;
            Ok(WorkingCopyRetirement::Unsupported)
        }
    }
}

fn validate_import_request(request: &ImportRequest) -> Result<()> {
    if request.actor.trim().is_empty() || request.idempotency_key.trim().is_empty() {
        return Err(DocumentError::Invalid(
            "actor and idempotency key are required",
        ));
    }
    validate_logical_path(&request.path)
}

fn validate_move_request(request: &MoveRequest) -> Result<()> {
    if request.actor.trim().is_empty() || request.idempotency_key.trim().is_empty() {
        return Err(DocumentError::Invalid(
            "actor and idempotency key are required",
        ));
    }
    validate_logical_path(&request.path)
}

/// Reject a logical path that is not in canonical relative form.
///
/// One working file has one document identity, so no two spellings may reach a
/// command: `a//b`, `a/./b`, a leading or trailing separator, a `..` segment, a
/// backslash or a NUL byte is refused before anything is stored or read.
fn validate_logical_path(path: &str) -> Result<()> {
    if !mneme_kernel::text::is_canonical_relative_path(path.as_bytes()) {
        return Err(DocumentError::Invalid(
            "logical path is not a canonical relative path",
        ));
    }
    Ok(())
}

fn load_existing_document(
    request: &ImportRequest,
    context: &TargetedContext<'_>,
) -> Result<Option<DocumentView>> {
    let existing = match request.document_id {
        Some(id) => Some(context.document(id)?.ok_or(DocumentError::Missing(id))?),
        None => context.document_by_path(&request.path)?,
    };
    if let Some(existing) = &existing {
        if existing.record.scope != request.scope {
            return Err(DocumentError::Invalid("document scope is not authorized"));
        }
        if existing
            .path
            .as_deref()
            .is_some_and(|path| path != request.path)
        {
            return Err(DocumentError::Conflict(
                "use move_document for a path change",
            ));
        }
    }
    if let Some(document_id) = request.document_id
        && let Some(existing_id) =
            context.document_id_by_path_expecting(&request.path, existing.as_ref())?
        && document_id != existing_id
    {
        return Err(DocumentError::Conflict("document path is already in use"));
    }
    Ok(existing)
}

struct InvalidUtf8DocumentInput<'a> {
    request: &'a ImportRequest,
    bytes: &'a [u8],
    document_id: mneme_core::RecordId,
    reported_document_id: Option<mneme_core::RecordId>,
    digest: mneme_core::ContentDigest,
    candidate_id: String,
    existing_source: Option<SourcePin>,
    valid_up_to: usize,
}

fn invalid_utf8_document(input: InvalidUtf8DocumentInput<'_>) -> PreparedDocument {
    PreparedDocument {
        validated: ValidatedDocument {
            candidate_id: input.candidate_id,
            base_revision: input.request.base_revision,
            document_id: input.reported_document_id,
            path: input.request.path.clone(),
            title: input.request.title.clone().unwrap_or_default(),
            entity: None,
            source_digest: input.digest,
            anchors: Vec::new(),
            includes: Vec::new(),
            diagnostics: vec![Diagnostic::new(
                "invalid-utf8",
                "document source is not valid UTF-8",
                1,
                input.valid_up_to,
                None,
            )],
            preview_diagnostics: Vec::new(),
            valid: false,
            preview_html: String::new(),
        },
        records: Vec::new(),
        source_blob: mneme_store::SourceBlobDraft::inline(
            input.bytes.to_vec(),
            mneme_core::Symbol::from(source_media_type(&input.request.path)),
        ),
        document_id: input.document_id,
        existing_source: input.existing_source,
        existing_digest: None,
    }
}

fn source_header(
    preparation: &SourcePreparation<'_, '_>,
) -> Result<(String, Option<mneme_core::RecordId>, Vec<Diagnostic>)> {
    let mut diagnostics = Vec::new();
    let parsed = if markdown::is_note_path(&preparation.request.path) {
        markdown::parse_header(preparation.text)
    } else {
        asciidoc::parse_header(preparation.text)
    };
    let header = match parsed {
        Ok(header) => header,
        Err(errors) => {
            diagnostics.extend(errors);
            Header::default()
        }
    };
    let title = preparation
        .request
        .title
        .clone()
        .or(header.title.clone())
        .unwrap_or_else(|| {
            std::path::Path::new(&preparation.request.path)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("Untitled")
                .to_owned()
        });
    let mut entity = header.entity_id;
    if let Some(entity_id) = entity {
        match preparation.context.entity(entity_id)? {
            None => {
                diagnostics.push(Diagnostic::new(
                    "binding-missing",
                    "entity-id does not name a committed entity",
                    1,
                    1,
                    None,
                ));
                entity = None;
            }
            Some(record) if record.scope != preparation.request.scope => {
                diagnostics.push(Diagnostic::new(
                    "binding-unauthorized",
                    "entity-id is outside the caller's scope",
                    1,
                    1,
                    None,
                ));
                entity = None;
            }
            Some(_) => {}
        }
    }
    Ok((title, entity, diagnostics))
}

/// The media type a source at `path` is stored with.
fn source_media_type(path: &str) -> &'static str {
    if markdown::is_note_path(path) {
        "text/markdown"
    } else {
        "text/asciidoc"
    }
}

#[allow(unknown_lints, ambient_clock)] // include deadline is the import shell
fn source_dependencies(
    preparation: &SourcePreparation<'_, '_>,
    mut diagnostics: Vec<Diagnostic>,
) -> Result<(
    std::time::Instant,
    ResolvedIncludes,
    Vec<asciidoc::AnchorSpec>,
    Vec<Diagnostic>,
)> {
    let include_start = std::time::Instant::now();
    let max_time_ms = u64::try_from(preparation.request.policy.max_time_ms)
        .map_err(|_| DocumentError::Invalid("include time budget exceeds u64 milliseconds"))?;
    let deadline = include_start + std::time::Duration::from_millis(max_time_ms);
    let resolved = match resolve_import_includes(IncludeResolutionRequest {
        context: preparation.context,
        scope: &preparation.request.scope,
        root_path: &preparation.request.path,
        root_bytes: preparation.bytes,
        policy: &preparation.request.policy,
        deadline,
    }) {
        Ok(resolved) => resolved,
        Err(DocumentError::Diagnostics(errors)) => {
            diagnostics.extend(errors);
            ResolvedIncludes {
                closure: std::collections::BTreeMap::new(),
                sources: std::collections::BTreeMap::new(),
                diagnostics: Vec::new(),
                used_bytes: 0,
            }
        }
        Err(error) => return Err(error),
    };
    diagnostics.extend(resolved.diagnostics.clone());
    // Markdown has no anchor syntax: `[[...]]` there is a wiki link.
    let mut anchors = if markdown::is_note_path(&preparation.request.path) {
        Vec::new()
    } else {
        asciidoc::scan_anchors(preparation.text)
    };
    let mut seen_anchors = std::collections::BTreeSet::new();
    anchors.retain(|anchor| {
        if seen_anchors.insert(anchor.anchor.clone()) {
            true
        } else {
            diagnostics.push(Diagnostic::new(
                "anchor-conflict",
                format!("duplicate anchor {}", anchor.anchor),
                anchor.line,
                anchor.column,
                Some(anchor.span),
            ));
            false
        }
    });
    Ok((deadline, resolved, anchors, diagnostics))
}

fn render_prepared_source(
    preparation: &SourcePreparation<'_, '_>,
    analysis: &SourceAnalysis,
) -> Result<SourceRender> {
    let mut render_sources = analysis.resolved.sources.clone();
    render_sources.insert(
        preparation.request.path.clone(),
        preview::RenderSource {
            path: preparation.request.path.clone(),
            pin: preparation.source,
            scope: preparation.request.scope.clone(),
            bytes: preparation.bytes.to_vec(),
        },
    );
    let metadata = match analysis.entity {
        Some(id) => preparation.context.entity(id)?,
        None => None,
    };
    let root_render = render_sources
        .get(&preparation.request.path)
        .cloned()
        .ok_or(DocumentError::Invalid("root preview source is missing"))?;
    // The import validation render is bounded by both the render configuration
    // and the document policy's expanded-byte budget; the lower limit governs.
    let render_config = RenderConfig {
        max_output_bytes: preparation
            .request
            .render_config
            .max_output_bytes
            .min(preparation.request.policy.max_expanded_bytes),
        ..preparation.request.render_config.clone()
    };
    // Candidate bytes are not yet committed. Do not expose pinned image data
    // in this dry-run rendering; committed previews resolve through the shared
    // authorized image service below.
    let mut unavailable_image_loader = |_: &mneme_core::ScopeId, _: SourcePin| None;
    let rendered = preview::Renderer::new_with_images(
        &render_sources,
        &render_config,
        Some(analysis.deadline),
        &mut unavailable_image_loader,
    )
    .render(&root_render, metadata.as_ref());
    let includes = analysis
        .resolved
        .closure
        .iter()
        .filter_map(|(path, pin)| {
            analysis
                .resolved
                .sources
                .get(path)
                .map(|source| IncludedSource {
                    path: path.clone(),
                    pin: *pin,
                    digest: Some(mneme_core::ContentDigest::of_source_bytes(&source.bytes)),
                })
        })
        .collect();
    Ok(SourceRender {
        html: rendered.html,
        diagnostics: rendered.diagnostics,
        includes,
    })
}

fn build_document_source(
    source_id: mneme_core::RecordId,
    source_revision: mneme_core::RevisionId,
    scope: &mneme_core::ScopeId,
    options: mneme_memory::SourceOptions<'_>,
    derivation: Option<&mneme_core::DerivedAcquisition>,
) -> Result<(mneme_store::RecordDraft, mneme_store::SourceBlobDraft)> {
    match derivation {
        Some(derivation) => Ok(mneme_memory::build_derived_source(
            source_id,
            source_revision,
            scope,
            options,
            derivation,
        )?),
        None => Ok(mneme_memory::build_source(
            source_id,
            source_revision,
            scope,
            options,
        )?),
    }
}

fn build_source_records(
    preparation: &SourcePreparation<'_, '_>,
    analysis: &SourceAnalysis,
) -> Result<Vec<mneme_store::RecordDraft>> {
    let request = preparation.request;
    let mut source_draft = build_document_source(
        preparation.source_id,
        preparation.source_revision,
        &request.scope,
        mneme_memory::SourceOptions {
            bytes: preparation.bytes,
            media_type: source_media_type(&request.path),
            entity: analysis.entity,
            path_hint: Some(&request.path),
        },
        preparation.derivation,
    )?
    .0;
    if let Some(existing) = &preparation.existing {
        source_draft.predecessor = Some(existing.source.revision);
    }
    let mut records = vec![source_draft];
    let binding = append_binding_record(&mut records, preparation, analysis)?;
    let payload = document_payload(preparation, analysis, binding)?;
    records.push(mneme_store::RecordDraft {
        schema_version: DOCUMENT_SCHEMA_VERSION,
        kind: mneme_core::RecordKind::Document,
        record_id: preparation.document_id,
        revision_id: preparation.document_revision,
        predecessor: preparation
            .existing
            .as_ref()
            .map(|document| document.record.revision_id),
        scope: request.scope.clone(),
        payload,
    });
    append_anchor_records(&mut records, preparation, analysis)?;
    Ok(records)
}

/// Append the document's current binding record and return its identity.
///
/// One document has one current binding and one current record per anchor
/// name. A re-import supersedes those records so a document that is saved
/// repeatedly does not accumulate a live record per save.
fn append_binding_record(
    records: &mut Vec<mneme_store::RecordDraft>,
    preparation: &SourcePreparation<'_, '_>,
    analysis: &SourceAnalysis,
) -> Result<Option<mneme_core::RecordId>> {
    let request = preparation.request;
    let current_binding = preparation
        .context
        .binding_record(preparation.document_id)?;
    if let Some(entity_id) = analysis.entity {
        let (binding_id, predecessor) = match &current_binding {
            Some(record) => (record.record_id, Some(record.revision_id)),
            None => (fresh_id()?, None),
        };
        records.push(mneme_store::RecordDraft {
            schema_version: DOCUMENT_SCHEMA_VERSION,
            kind: mneme_core::RecordKind::DocumentBinding,
            record_id: binding_id,
            revision_id: fresh_revision()?,
            predecessor,
            scope: request.scope.clone(),
            payload: document_binding_payload(
                preparation.document_id,
                entity_id,
                preparation.source,
                "bound",
            )?,
        });
        return Ok(Some(binding_id));
    }
    let Some(record) = &current_binding else {
        return Ok(None);
    };
    if record
        .payload
        .get("status")
        .and_then(mneme_core::Value::as_symbol)
        .is_some_and(|status| status.as_str() == "unbound")
    {
        return Ok(None);
    }
    // The source no longer declares a binding. Record that state so the last
    // committed binding does not stay current after the document dropped it;
    // the record keeps the entity it was bound to as metadata.
    if let Some(previous) = record.reference_target("entity") {
        records.push(mneme_store::RecordDraft {
            schema_version: DOCUMENT_SCHEMA_VERSION,
            kind: mneme_core::RecordKind::DocumentBinding,
            record_id: record.record_id,
            revision_id: fresh_revision()?,
            predecessor: Some(record.revision_id),
            scope: request.scope.clone(),
            payload: document_binding_payload(
                preparation.document_id,
                previous,
                preparation.source,
                "unbound",
            )?,
        });
    }
    Ok(None)
}

fn document_payload(
    preparation: &SourcePreparation<'_, '_>,
    analysis: &SourceAnalysis,
    binding: Option<mneme_core::RecordId>,
) -> Result<mneme_core::Payload> {
    let request = preparation.request;
    let mut includes_dictionary = std::collections::BTreeMap::new();
    for (path, pin) in &analysis.resolved.closure {
        let key = mneme_core::Value::string(path.clone());
        if includes_dictionary.len() >= MAX_INCLUDE_ENTRIES {
            return Err(DocumentError::Invalid(
                "document include closure exceeds the 1M entry bound",
            ));
        }
        includes_dictionary.insert(
            key,
            mneme_core::Reference::pinned(
                pin.source,
                pin.revision,
                mneme_core::RecordKind::SourceRevision,
            )
            .to_value(),
        );
    }
    let mut payload = vec![
        (
            mneme_core::Symbol::from("title"),
            mneme_core::Value::string(analysis.title.clone()),
        ),
        (
            mneme_core::Symbol::from("source-revision"),
            mneme_core::Reference::pinned(
                preparation.source_id,
                preparation.source_revision,
                mneme_core::RecordKind::SourceRevision,
            )
            .to_value(),
        ),
        (
            mneme_core::Symbol::from("path"),
            mneme_core::Value::string(request.path.clone()),
        ),
        (
            mneme_core::Symbol::from("render-config"),
            mneme_core::Value::string(request.render_config.version.clone()),
        ),
    ];
    if let Some(entity_id) = analysis.entity {
        payload.push((
            mneme_core::Symbol::from("entity"),
            mneme_core::Reference::local(entity_id, mneme_core::RecordKind::Entity).to_value(),
        ));
    }
    if let Some(binding_id) = binding {
        payload.push((
            mneme_core::Symbol::from("binding"),
            mneme_core::Reference::local(binding_id, mneme_core::RecordKind::DocumentBinding)
                .to_value(),
        ));
    }
    if !includes_dictionary.is_empty() {
        payload.push((
            mneme_core::Symbol::from("includes"),
            mneme_core::Value::Dictionary(includes_dictionary),
        ));
    }
    let replacement = mneme_core::Payload::new(payload);
    // An existing revision may carry extension fields this editor does not
    // declare. They must survive the edit or the edit must be refused; a
    // production editor never discards what it cannot interpret.
    let Some(existing) = &preparation.existing else {
        return Ok(replacement);
    };
    kind_editor(mneme_core::RecordKind::Document)?
        .edit(&existing.record, replacement)
        .map_err(editor_refusal)
}

/// The editor view over one declared record kind.
fn kind_editor(kind: mneme_core::RecordKind) -> Result<mneme_core::editing::EditorView> {
    let schema = mneme_core::fields::RecordSchema::documents_v3();
    let kind_schema = match schema.kind(kind) {
        Some(kind_schema) => kind_schema,
        None => return Err(DocumentError::Invalid("schema lacks the record kind")),
    };
    Ok(mneme_core::editing::EditorView::declared(kind_schema))
}

fn editor_refusal(diagnostics: Vec<mneme_core::problem::Diagnostic>) -> DocumentError {
    let mut reported = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics {
        reported.push(refusal_diagnostic(diagnostic));
    }
    DocumentError::Diagnostics(reported)
}

fn refusal_diagnostic(diagnostic: mneme_core::problem::Diagnostic) -> Diagnostic {
    Diagnostic::new("editor-refused", diagnostic.to_string(), 1, 1, None)
}

/// Build the replacement payload of one entity property edit.
///
/// Every field this editor does not understand is carried from the current
/// revision verbatim; the edit is refused if it would change or drop one.
fn edited_entity_payload(
    entity: &mneme_core::RecordEnvelope,
    property: &str,
    value: Option<mneme_core::Value>,
) -> Result<mneme_core::Payload> {
    let mut properties = entity
        .payload
        .get("properties")
        .and_then(mneme_core::Value::as_dictionary)
        .cloned()
        .unwrap_or_default();
    let key = mneme_core::Value::symbol(property);
    match value {
        Some(value) => {
            properties.insert(key, value);
        }
        None => {
            properties.remove(&key);
        }
    }
    let mut payload = entity.payload.clone();
    payload.insert(
        mneme_core::Symbol::from("properties"),
        mneme_core::Value::Dictionary(properties),
    );
    kind_editor(mneme_core::RecordKind::Entity)?
        .replace_payload(entity, payload)
        .map_err(editor_refusal)
}

fn append_anchor_records(
    records: &mut Vec<mneme_store::RecordDraft>,
    preparation: &SourcePreparation<'_, '_>,
    analysis: &SourceAnalysis,
) -> Result<()> {
    for anchor in &analysis.anchors {
        let existing = preparation
            .context
            .anchor_record_by_name(preparation.document_id, &anchor.anchor)?;
        let (anchor_id, predecessor) = match existing {
            Some(record) => (record.record_id, Some(record.revision_id)),
            None => (fresh_id()?, None),
        };
        records.push(mneme_store::RecordDraft {
            schema_version: DOCUMENT_SCHEMA_VERSION,
            kind: mneme_core::RecordKind::DocumentAnchor,
            record_id: anchor_id,
            revision_id: fresh_revision()?,
            predecessor,
            scope: preparation.request.scope.clone(),
            payload: document_anchor_payload(preparation.document_id, preparation.source, anchor),
        });
    }
    Ok(())
}

/// The current binding record of one document, if it has one.
fn current_binding_record(
    snapshot: &mneme_store::Snapshot,
    document: mneme_core::RecordId,
) -> Option<&mneme_core::RecordEnvelope> {
    snapshot.records.iter().find(|record| {
        record.kind == mneme_core::RecordKind::DocumentBinding
            && record.reference_target("document") == Some(document)
    })
}

/// The current record of one named anchor of one document, if it has one.
fn current_anchor_record<'a>(
    snapshot: &'a mneme_store::Snapshot,
    document: mneme_core::RecordId,
    anchor: &str,
) -> Option<&'a mneme_core::RecordEnvelope> {
    snapshot.records.iter().find(|record| {
        record.kind == mneme_core::RecordKind::DocumentAnchor
            && record.reference_target("document") == Some(document)
            && record
                .payload
                .get("anchor")
                .and_then(mneme_core::Value::as_string)
                == Some(anchor)
    })
}

fn document_binding_payload(
    document: mneme_core::RecordId,
    entity: mneme_core::RecordId,
    source: SourcePin,
    status: &str,
) -> Result<mneme_core::Payload> {
    Ok(mneme_core::Payload::new([
        (
            mneme_core::Symbol::from("document"),
            mneme_core::Reference::local(document, mneme_core::RecordKind::Document).to_value(),
        ),
        (
            mneme_core::Symbol::from("entity"),
            mneme_core::Reference::local(entity, mneme_core::RecordKind::Entity).to_value(),
        ),
        (
            mneme_core::Symbol::from("status"),
            mneme_core::Value::symbol(status),
        ),
        (
            mneme_core::Symbol::from("basis"),
            mneme_core::Value::string("source-header"),
        ),
        (
            mneme_core::Symbol::from("source-revision"),
            mneme_core::Reference::pinned(
                source.source,
                source.revision,
                mneme_core::RecordKind::SourceRevision,
            )
            .to_value(),
        ),
    ]))
}

#[allow(unknown_lints, fallible_int_fallback, sentinel_fallback)] // positions are bounded by source length
fn document_anchor_payload(
    document: mneme_core::RecordId,
    source: SourcePin,
    anchor: &AnchorSpec,
) -> mneme_core::Payload {
    let mut entries = vec![
        (
            mneme_core::Symbol::from("document"),
            mneme_core::Reference::local(document, mneme_core::RecordKind::Document).to_value(),
        ),
        (
            mneme_core::Symbol::from("source-revision"),
            mneme_core::Reference::pinned(
                source.source,
                source.revision,
                mneme_core::RecordKind::SourceRevision,
            )
            .to_value(),
        ),
        (mneme_core::Symbol::from("span"), anchor.span.to_value()),
        (
            mneme_core::Symbol::from("anchor"),
            mneme_core::Value::string(anchor.anchor.clone()),
        ),
    ];
    if let Some(label) = &anchor.label {
        entries.push((
            mneme_core::Symbol::from("label"),
            mneme_core::Value::string(label.clone()),
        ));
    }
    entries.push((
        mneme_core::Symbol::from("line"),
        mneme_core::Value::integer(i64::try_from(anchor.line).unwrap_or(i64::MAX)),
    ));
    entries.push((
        mneme_core::Symbol::from("column"),
        mneme_core::Value::integer(i64::try_from(anchor.column).unwrap_or(i64::MAX)),
    ));
    mneme_core::Payload::new(entries)
}

struct SourceCommit {
    command: mneme_store::CommitCommand,
    document_id: mneme_core::RecordId,
    path: String,
}

fn source_commit(
    workspace: &mneme_store::Workspace,
    request: ImportRequest,
    mut prepared: PreparedDocument,
    effect: SourceEffect,
) -> Result<SourceCommit> {
    if !prepared.validated.valid {
        return Err(DocumentError::Diagnostics(prepared.validated.diagnostics));
    }
    let publications = source_publications(workspace, &request.path, &mut prepared, &effect)?;
    let import_candidates = if matches!(effect, SourceEffect::Import) {
        vec![mneme_store::ImportCandidateDraft {
            path: request.path.clone(),
            bytes: prepared.source_blob.bytes.clone(),
        }]
    } else {
        Vec::new()
    };
    Ok(SourceCommit {
        command: mneme_store::CommitCommand {
            base: request.base_revision,
            actor: request.actor,
            scope: request.scope,
            idempotency_key: request.idempotency_key,
            records: prepared.records,
            source_blobs: vec![prepared.source_blob],
            publications,
            import_candidates,
            retention: None,
        },
        document_id: prepared.document_id,
        path: request.path,
    })
}

fn source_publications(
    workspace: &mneme_store::Workspace,
    path: &str,
    prepared: &mut PreparedDocument,
    effect: &SourceEffect,
) -> Result<Vec<mneme_store::PublicationDraft>> {
    if !matches!(effect, SourceEffect::Create | SourceEffect::Save) {
        return Ok(Vec::new());
    }
    let expected_previous = if matches!(effect, SourceEffect::Save) {
        save_expected_previous(
            workspace,
            path,
            prepared.existing_source,
            prepared.existing_digest.take(),
        )?
    } else {
        None
    };
    Ok(vec![mneme_store::PublicationDraft {
        path: path.to_owned(),
        expected_previous,
        bytes: prepared.source_blob.bytes.clone(),
    }])
}

/// Compare an update with the committed source, not an external edit. An
/// ordinary save without a prior document uses the working file it saw.
fn save_expected_previous(
    workspace: &mneme_store::Workspace,
    path: &str,
    existing_source: Option<SourcePin>,
    existing_digest: Option<Result<mneme_core::ContentDigest>>,
) -> Result<Option<mneme_core::ContentDigest>> {
    let working = mneme_store::payload::read_working_file(workspace.root(), path)?;
    match (existing_source, working) {
        (_, None) => Ok(None),
        (Some(_), Some(_)) => Ok(Some(existing_digest.ok_or(DocumentError::Conflict(
            "committed document source digest is unavailable",
        ))??)),
        (None, Some(bytes)) => Ok(Some(mneme_core::ContentDigest::of_source_bytes(&bytes))),
    }
}

impl Documents<'_> {
    fn require_valid(&self, prepared: &PreparedDocument) -> Result<()> {
        if prepared.validated.valid {
            Ok(())
        } else {
            Err(DocumentError::Diagnostics(
                prepared.validated.diagnostics.clone(),
            ))
        }
    }

    /// Read one document's committed source bytes at a pinned revision.
    fn document_source_at(
        &self,
        document_id: mneme_core::RecordId,
        scope: &mneme_core::ScopeId,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<Vec<u8>> {
        let context = TargetedContext::open(self.workspace, revision)?;
        let document = context
            .document(document_id)?
            .ok_or(DocumentError::Missing(document_id))?;
        if document.record.scope != *scope {
            return Err(DocumentError::Invalid("document scope is not authorized"));
        }
        let (_, bytes) = context.require_retained_source(document.source)?;
        Ok(bytes)
    }

    fn commit_prepared(
        &mut self,
        request: ImportRequest,
        prepared: PreparedDocument,
        effect: SourceEffect,
        fingerprint: mneme_core::ContentDigest,
    ) -> Result<DocumentRevision> {
        let scope = request.scope.clone();
        let commit = source_commit(self.workspace, request, prepared, effect)?;
        let outcome = self.workspace.commit_bound(commit.command, fingerprint)?;
        self.revision_from_outcome(&scope, Some(commit.document_id), &commit.path, outcome)
    }

    fn revision_from_outcome(
        &self,
        scope: &mneme_core::ScopeId,
        document_id: Option<mneme_core::RecordId>,
        path: &str,
        outcome: mneme_store::CommitOutcome,
    ) -> Result<DocumentRevision> {
        // A receipt must describe the one revision it names. Reading the
        // document from the current revision would pair an old workspace
        // revision and sequence with a newer document revision, digest and
        // anchor set.
        let context = TargetedContext::open(self.workspace, Some(outcome.revision))?;
        revision_from_context(&context, scope, document_id, path, &outcome)
    }

    /// Pin the current revision for targeted O(log N) document reads without
    /// materializing a full-vault snapshot.
    pub fn current_handle(&self) -> Result<DocumentHandle<'_>> {
        Ok(DocumentHandle {
            context: TargetedContext::open(self.workspace, None)?,
        })
    }

    /// Pin one committed revision for targeted O(log N) document reads without
    /// materializing a full-vault snapshot.
    pub fn handle_at(
        &self,
        revision: mneme_core::WorkspaceRevisionId,
    ) -> Result<DocumentHandle<'_>> {
        Ok(DocumentHandle {
            context: TargetedContext::open(self.workspace, Some(revision))?,
        })
    }

    /// Load the current revision once for several document reads.
    ///
    /// Every read of the returned session answers from that one revision; see
    /// [`DocumentReads`] for what a caller must check before reusing it.
    pub fn current_reads(&self) -> Result<DocumentReads> {
        Ok(DocumentReads {
            context: DocumentContext::load(self.workspace, None)?,
        })
    }

    /// Read the exact latest source bytes for a document.
    pub fn source_bytes(&self, document_id: mneme_core::RecordId) -> Result<Vec<u8>> {
        self.current_handle()?.source_bytes(document_id)
    }

    /// Resolve the current document at one logical path.
    pub fn document_by_path(&self, path: &str) -> Result<Option<DocumentView>> {
        self.current_handle()?.document_by_path(path)
    }

    /// Read the current document with one stable identity.
    pub fn document(&self, document_id: mneme_core::RecordId) -> Result<DocumentView> {
        self.current_handle()?.document(document_id)
    }

    /// List current documents in deterministic title, path, and identity order.
    ///
    /// The result is a bounded inventory of one committed snapshot, not a
    /// search index. Callers that need authorization filter on `scope`.
    pub fn list_documents(&self) -> Result<Vec<DocumentSummary>> {
        Ok(self.current_reads()?.list_documents())
    }

    /// List current documents with their retained sources in one snapshot.
    ///
    /// Suppressed or unavailable sources are returned as `None` rather than as
    /// empty bytes or an error for the whole listing.
    pub fn list_sources(&self) -> Result<Vec<DocumentSource>> {
        Ok(self.current_reads()?.list_sources())
    }

    /// List explicit anchors for the current document revision.
    pub fn anchors(&self, document_id: mneme_core::RecordId) -> Result<Vec<AnchorRecord>> {
        self.current_handle()?.anchors(document_id)
    }

    /// Render a current or historical document preview.
    #[allow(unknown_lints)] // preview deadline is the render shell
    pub fn preview(
        &mut self,
        document_id: mneme_core::RecordId,
        revision: Option<mneme_core::WorkspaceRevisionId>,
        config: RenderConfig,
    ) -> Result<PreviewArtifact> {
        let (document, sources, source_digest, metadata, pinned_revision, generation) = {
            let context = TargetedContext::open(self.workspace, revision)?;
            let document = context
                .document(document_id)?
                .ok_or(DocumentError::Missing(document_id))?;
            let sources = load_preview_sources(&context, &document)?;
            let source_digest = context
                .source(document.source)
                .ok()
                .and_then(|source| source.digest().or(source.prior_digest));
            let metadata = match document.entity {
                Some(entity) => context.entity(entity)?,
                None => None,
            };
            let pinned_revision = context.revision();
            let generation = context.eligibility_generation();
            (
                document,
                sources,
                source_digest,
                metadata,
                pinned_revision,
                generation,
            )
        };
        render_preview_artifact(
            self.workspace,
            PreviewRenderInput {
                revision: pinned_revision,
                generation,
                document: &document,
                source_digest,
                metadata: metadata.as_ref(),
                config: &config,
            },
            sources,
        )
    }

    /// Extract revision-bound authored paragraphs without accepting assertions.
    #[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
    pub fn extract_proposals(
        &mut self,
        document_id: mneme_core::RecordId,
    ) -> Result<Vec<ExtractionCandidate>> {
        let context = TargetedContext::open(self.workspace, None)?;
        let document = context
            .document(document_id)?
            .ok_or(DocumentError::Missing(document_id))?;
        let sources = load_extraction_sources(&context, &document)?;
        let occurrences = extraction_include_occurrences(&sources)?;
        let candidates = extraction_candidates(document_id, &sources, &occurrences)?;
        let mut proposals = Vec::with_capacity(candidates.len());
        proposals.extend(candidates.into_values());
        Ok(proposals)
    }
}

struct PreviewSources {
    root: Option<preview::RenderSource>,
    sources: std::collections::BTreeMap<String, preview::RenderSource>,
    included: Vec<IncludedSource>,
    diagnostics: Vec<Diagnostic>,
}

struct PreviewRenderInput<'a> {
    revision: mneme_core::WorkspaceRevisionId,
    generation: u64,
    document: &'a DocumentView,
    source_digest: Option<mneme_core::ContentDigest>,
    metadata: Option<&'a mneme_core::RecordEnvelope>,
    config: &'a RenderConfig,
}

fn load_preview_sources(
    context: &TargetedContext<'_>,
    document: &DocumentView,
) -> Result<PreviewSources> {
    if document.includes.len() > MAX_INCLUDE_ENTRIES {
        return Err(DocumentError::Invalid(
            "document include closure exceeds the 1M entry bound",
        ));
    }
    let mut diagnostics = Vec::with_capacity(document.includes.len().saturating_add(1));
    // The root's directives are interpreted against the path its pinned source
    // was committed under. A later move changes the document's logical path but
    // not the relative targets already written into the source, so resolving
    // against the new path would substitute a different document or drop the
    // include entirely.
    let root = load_root_preview(context, document, &mut diagnostics);
    let mut sources = std::collections::BTreeMap::new();
    let mut included = Vec::with_capacity(document.includes.len());
    for (path, pin) in &document.includes {
        let source = context.source(*pin).ok();
        let digest = source
            .as_ref()
            .and_then(|source| source.digest().or(source.prior_digest));
        included.push(IncludedSource {
            path: path.clone(),
            pin: *pin,
            digest,
        });
        match context.source_bytes(*pin) {
            Ok(Some(bytes)) => {
                if sources.len() >= MAX_INCLUDE_ENTRIES {
                    return Err(DocumentError::Invalid(
                        "document preview source index exceeds the 1M entry bound",
                    ));
                }
                sources.insert(
                    path.clone(),
                    preview::RenderSource {
                        path: path.clone(),
                        pin: *pin,
                        scope: source
                            .as_ref()
                            .map(|source| source.record.scope.clone())
                            .unwrap_or_else(|| document.record.scope.clone()),
                        bytes,
                    },
                );
            }
            Ok(None) | Err(_) => diagnostics.push(Diagnostic::warning(
                "include-unavailable",
                format!("include source {path:?} is unavailable"),
                1,
                1,
                None,
            )),
        }
    }
    Ok(PreviewSources {
        root,
        sources,
        included,
        diagnostics,
    })
}

fn load_root_preview(
    context: &TargetedContext<'_>,
    document: &DocumentView,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<preview::RenderSource> {
    let origin = source_origin_path(context, document.source, document.path.as_deref());
    match context.source_bytes(document.source) {
        Ok(Some(bytes)) => Some(preview::RenderSource {
            path: origin,
            pin: document.source,
            scope: context
                .source(document.source)
                .map(|source| source.record.scope)
                .unwrap_or_else(|_| document.record.scope.clone()),
            bytes,
        }),
        Ok(None) | Err(_) => {
            diagnostics.push(Diagnostic::warning(
                "source-unavailable",
                "document source bytes are unavailable",
                1,
                1,
                None,
            ));
            None
        }
    }
}

/// The logical path one pinned source was committed under.
///
/// Relative include targets are resolved against the path recorded on the
/// source revision that contains them, so a document's pinned closure stays
/// resolvable after the document itself moves.
fn source_origin_path(
    context: &TargetedContext<'_>,
    pin: SourcePin,
    fallback: Option<&str>,
) -> String {
    context
        .source(pin)
        .ok()
        .and_then(|source| source.path_hint)
        .or_else(|| fallback.map(str::to_owned))
        .unwrap_or_else(|| "<document>".to_owned())
}

#[allow(unknown_lints, ambient_clock)] // preview deadline is the render shell
fn render_preview_artifact(
    workspace: &mut mneme_store::Workspace,
    input: PreviewRenderInput<'_>,
    mut sources: PreviewSources,
) -> Result<PreviewArtifact> {
    let document = input.document;
    let config = input.config;
    let source_digest = input.source_digest;
    let metadata = input.metadata;
    let max_time_ms = u64::try_from(config.max_time_ms)
        .map_err(|_| DocumentError::Invalid("preview time budget exceeds u64 milliseconds"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_time_ms);
    let generation = input.generation;
    let revision = input.revision;
    let scope = document.record.scope.clone();
    struct Host<'a> {
        workspace: &'a mut mneme_store::Workspace,
        generation: u64,
        revision: mneme_core::WorkspaceRevisionId,
        scope: mneme_core::ScopeId,
    }
    impl preview::PreviewHost for Host<'_> {
        fn load_image(
            &mut self,
            scope: &mneme_core::ScopeId,
            pin: SourcePin,
        ) -> Option<(images::Loaded, images::Decoded)> {
            let (loaded, decoded) =
                images::load_decoded(self.workspace, scope, pin, Some(self.revision)).ok()?;
            (loaded.generation == self.generation).then_some((loaded, decoded))
        }

        fn run_query(&mut self, prepared: &datalog::PreparedQuery) -> datalog::QueryOutcome {
            datalog::evaluate(
                self.workspace,
                &datalog::EvaluationContext {
                    revision: self.revision,
                    scope: self.scope.clone(),
                    allow_stale: true,
                },
                prepared,
            )
        }
    }
    let mut host = Host {
        workspace,
        generation,
        revision,
        scope,
    };
    let rendered = sources.root.as_ref().map(|root| {
        preview::Renderer::new_with_host(&sources.sources, config, Some(deadline), &mut host)
            .render(root, metadata)
    });
    host.workspace.recheck_generation(generation)?;
    if let Some(rendered) = &rendered {
        sources.diagnostics.extend(rendered.diagnostics.clone());
    }
    let is_truncated = match &rendered {
        Some(rendered) => rendered.truncated,
        None => false,
    };
    let config_fingerprint = render_config_fingerprint(config);
    Ok(PreviewArtifact {
        document: document.record.record_id,
        document_revision: document.record.revision_id,
        workspace_revision: revision,
        generation,
        path: document.path.clone().unwrap_or_default(),
        title: document.title.clone(),
        entity: document.entity,
        source: document.source,
        source_digest,
        config_version: config.version.clone(),
        config_fingerprint,
        processor_version: PROCESSOR_VERSION.to_owned(),
        html: rendered
            .as_ref()
            .map(|rendered| rendered.html.clone())
            .unwrap_or_default(),
        included: sources.included,
        occurrences: rendered
            .map(|rendered| rendered.occurrences)
            .unwrap_or_default(),
        diagnostics: sources.diagnostics,
        source_available: sources.root.is_some(),
        truncated: is_truncated,
    })
}

fn load_extraction_sources(
    context: &TargetedContext<'_>,
    document: &DocumentView,
) -> Result<std::collections::BTreeMap<String, preview::RenderSource>> {
    if document.includes.len() > MAX_INCLUDE_ENTRIES {
        return Err(DocumentError::Invalid(
            "document include closure exceeds the 1M entry bound",
        ));
    }
    let root_bytes = context.require_retained_source(document.source)?.1;
    let mut sources = std::collections::BTreeMap::new();
    // Extraction attributes included text through the same pinned paths the
    // preview uses, so a moved document keeps reading its own closure.
    let root_path = source_origin_path(context, document.source, document.path.as_deref());
    sources.insert(
        root_path.clone(),
        preview::RenderSource {
            path: root_path.clone(),
            pin: document.source,
            scope: context
                .source(document.source)
                .map(|source| source.record.scope)
                .unwrap_or_else(|_| document.record.scope.clone()),
            bytes: root_bytes,
        },
    );
    let max_sources = MAX_INCLUDE_ENTRIES.saturating_add(1);
    for (path, pin) in &document.includes {
        let (_, bytes) = context.require_retained_source(*pin)?;
        if sources.len() >= max_sources {
            return Err(DocumentError::Invalid(
                "document extraction source index exceeds the 1M entry bound",
            ));
        }
        sources.insert(
            path.clone(),
            preview::RenderSource {
                path: path.clone(),
                pin: *pin,
                scope: context
                    .source(*pin)
                    .map(|source| source.record.scope)
                    .unwrap_or_else(|_| document.record.scope.clone()),
                bytes,
            },
        );
    }
    Ok(sources)
}

fn extraction_include_occurrences(
    sources: &std::collections::BTreeMap<String, preview::RenderSource>,
) -> Result<std::collections::BTreeMap<String, Vec<IncludeOccurrence>>> {
    let mut occurrences_by_path: std::collections::BTreeMap<String, Vec<IncludeOccurrence>> =
        std::collections::BTreeMap::new();
    for source in sources.values() {
        let text = std::str::from_utf8(&source.bytes)
            .map_err(|_| DocumentError::Invalid("document source is not UTF-8"))?;
        if markdown::is_note_path(&source.path) {
            continue;
        }
        for directive in asciidoc::scan_includes(text) {
            let path = asciidoc::normalize_include_path(&source.path, &directive.target)
                .map_err(|diagnostic| DocumentError::Diagnostics(vec![diagnostic]))?;
            let Some(target) = sources.get(&path) else {
                continue;
            };
            occurrences_by_path
                .entry(path.clone())
                .or_default()
                .push(IncludeOccurrence {
                    including_path: source.path.clone(),
                    target_path: path,
                    directive_span: directive.span,
                    source: target.pin,
                });
        }
    }
    Ok(occurrences_by_path)
}

fn extraction_candidates(
    document_id: mneme_core::RecordId,
    sources: &std::collections::BTreeMap<String, preview::RenderSource>,
    occurrences_by_path: &std::collections::BTreeMap<String, Vec<IncludeOccurrence>>,
) -> Result<
    std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId, u64, u64),
        ExtractionCandidate,
    >,
> {
    let mut candidates = std::collections::BTreeMap::new();
    for source in sources.values() {
        let text = std::str::from_utf8(&source.bytes)
            .map_err(|_| DocumentError::Invalid("document source is not UTF-8"))?;
        let paragraphs = if markdown::is_note_path(&source.path) {
            markdown::scan_paragraphs(text)
        } else {
            asciidoc::scan_paragraphs(text)
        };
        for paragraph in paragraphs {
            insert_extraction_candidate(
                &mut candidates,
                document_id,
                source,
                paragraph,
                occurrences_by_path,
            )?;
        }
    }
    Ok(candidates)
}

fn insert_extraction_candidate(
    candidates: &mut std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId, u64, u64),
        ExtractionCandidate,
    >,
    document_id: mneme_core::RecordId,
    source: &preview::RenderSource,
    paragraph: asciidoc::Paragraph,
    occurrences_by_path: &std::collections::BTreeMap<String, Vec<IncludeOccurrence>>,
) -> Result<()> {
    let start = usize::try_from(paragraph.span.start())
        .map_err(|_| DocumentError::Invalid("span position exceeds the platform limit"))?;
    let end = usize::try_from(paragraph.span.end())
        .map_err(|_| DocumentError::Invalid("span position exceeds the platform limit"))?;
    if start > end || end >= source.bytes.len() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&source.bytes[start..=end]).into_owned();
    let key = (
        source.pin.source,
        source.pin.revision,
        paragraph.span.start(),
        paragraph.span.end(),
    );
    let occurrences = occurrences_by_path
        .get(&source.path)
        .cloned()
        .unwrap_or_default();
    candidates.entry(key).or_insert(ExtractionCandidate {
        document: document_id,
        origin_path: source.path.clone(),
        source: source.pin,
        span: paragraph.span,
        text,
        occurrences,
    });
    Ok(())
}

/// One committed explicit anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorRecord {
    pub record_id: mneme_core::RecordId,
    pub source: SourcePin,
    pub span: Option<mneme_core::SourceSpan>,
    pub anchor: String,
    pub label: Option<String>,
}

/// One source line with the byte range it occupies, terminator included.
struct HeaderLine<'a> {
    text: &'a str,
    start: usize,
    line_end: usize,
}

impl HeaderLine<'_> {
    /// The terminator exactly as written: `\r\n`, `\n`, or nothing at EOF.
    fn terminator<'a>(&self, source: &'a str) -> &'a str {
        &source[self.start + self.text.len()..self.line_end]
    }
}

/// Split source text into lines with byte ranges, treating only `\n` as a
/// terminator and a preceding `\r` as part of it.
fn header_lines(text: &str) -> Vec<HeaderLine<'_>> {
    let mut lines = Vec::with_capacity(text.split_inclusive('\n').count());
    let mut offset = 0;
    for chunk in text.split_inclusive('\n') {
        let start = offset;
        offset += chunk.len();
        let content = chunk.strip_suffix('\n').unwrap_or(chunk);
        let content = content.strip_suffix('\r').unwrap_or(content);
        lines.push(HeaderLine {
            text: content,
            start,
            line_end: offset,
        });
    }
    lines
}

/// Rewrite only the literal entity binding: the `:entity-id:` header entry of
/// an AsciiDoc source, or the `entity-id` front matter entry of a Markdown one.
///
/// The header ends at the first blank line, exactly as the header parser reads
/// it, so prose or a listing that happens to start with `:entity-id:` is never
/// touched. The patched bytes are re-parsed and must bind exactly the requested
/// entity (or nothing, when clearing); otherwise the patch is refused instead
/// of reporting a binding the document does not carry.
fn patch_entity_header(
    path: &str,
    bytes: &[u8],
    entity: Option<mneme_core::RecordId>,
) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| DocumentError::Invalid("document source is not UTF-8"))?;
    if markdown::is_note_path(path) {
        return verify_binding_patch(
            markdown::patch_entity(text, entity),
            entity,
            markdown::parse_header,
        );
    }
    let lines = header_lines(text);
    let mut entity_line: Option<&HeaderLine<'_>> = None;
    let mut insert_at = 0;
    for line in &lines {
        if line.text.trim().is_empty() {
            break;
        }
        if line.start == 0 && line.text.starts_with("= ") {
            insert_at = line.line_end;
            continue;
        }
        if line.text.trim_start().starts_with(":entity-id:") {
            entity_line = Some(line);
            break;
        }
    }
    let patched = match (entity, entity_line) {
        (Some(entity), Some(line)) => replace_entity_line(text, line, &entity.to_hex()),
        (Some(entity), None) => insert_entity_line(text, insert_at, &entity.to_hex()),
        (None, Some(line)) => remove_entity_line(text, line),
        (None, None) => return Ok(bytes.to_vec()),
    };
    verify_binding_patch(patched, entity, asciidoc::parse_header)
}

/// Refuse a patched source whose header does not bind exactly `entity`.
fn verify_binding_patch(
    patched: Vec<u8>,
    entity: Option<mneme_core::RecordId>,
    parse: fn(&str) -> std::result::Result<Header, Vec<Diagnostic>>,
) -> Result<Vec<u8>> {
    let patched_text = std::str::from_utf8(&patched)
        .map_err(|_| DocumentError::Invalid("document source is not UTF-8"))?;
    let header = parse(patched_text).map_err(DocumentError::Diagnostics)?;
    if header.entity_id != entity {
        return Err(DocumentError::Diagnostics(vec![Diagnostic::new(
            "binding-patch",
            "the binding patch did not bind the requested entity",
            1,
            1,
            None,
        )]));
    }
    Ok(patched)
}

fn replace_entity_line(text: &str, line: &HeaderLine<'_>, value: &str) -> Vec<u8> {
    let indent = line.text.len() - line.text.trim_start().len();
    let terminator = line.terminator(text);
    let replacement = format!("{}:entity-id: {value}{terminator}", &line.text[..indent]);
    let mut patched = String::with_capacity(text.len().saturating_add(replacement.len()));
    patched.push_str(&text[..line.start]);
    patched.push_str(&replacement);
    patched.push_str(&text[line.line_end..]);
    patched.into_bytes()
}

fn remove_entity_line(text: &str, line: &HeaderLine<'_>) -> Vec<u8> {
    let mut patched = String::with_capacity(text.len());
    patched.push_str(&text[..line.start]);
    patched.push_str(&text[line.line_end..]);
    patched.into_bytes()
}

/// Insert the binding entry after the title line, or at the top when there is
/// no title. A title without a terminator gains one so the entry starts on its
/// own line.
fn insert_entity_line(text: &str, insert_at: usize, value: &str) -> Vec<u8> {
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut insertion = String::new();
    if insert_at > 0 && !text[..insert_at].ends_with('\n') {
        insertion.push_str(newline);
    }
    insertion.push_str(&format!(":entity-id: {value}{newline}"));
    let mut patched = String::with_capacity(text.len().saturating_add(insertion.len()));
    patched.push_str(&text[..insert_at]);
    patched.push_str(&insertion);
    patched.push_str(&text[insert_at..]);
    patched.into_bytes()
}

fn render_config_fingerprint(config: &RenderConfig) -> String {
    format!(
        "{}|entity-metadata={}|output={}|time={}",
        config.version, config.include_entity_metadata, config.max_output_bytes, config.max_time_ms
    )
}

type DocumentIndexes = (
    std::collections::BTreeMap<mneme_core::RecordId, DocumentView>,
    std::collections::BTreeMap<String, mneme_core::RecordId>,
);

/// The retained history a document context needs: the earlier revisions its
/// pins name, and every revision along each pinned source's `derived-from`
/// ancestry, so a corrected or derived source's roots resolve instead of
/// reading as erased. A record's history is read only when one of these pins
/// names a revision other than its current one; a source absent from the
/// snapshot is not requested.
fn document_history(
    workspace: &mneme_store::Workspace,
    snapshot: &mneme_store::Snapshot,
    documents: &std::collections::BTreeMap<mneme_core::RecordId, DocumentView>,
    max_records: usize,
) -> Result<
    std::collections::BTreeMap<
        (mneme_core::RecordId, mneme_core::RevisionId),
        mneme_core::RecordEnvelope,
    >,
> {
    let current: std::collections::BTreeMap<mneme_core::RecordId, &mneme_core::RecordEnvelope> =
        snapshot
            .records
            .iter()
            .filter(|record| record.kind == mneme_core::RecordKind::SourceRevision)
            .map(|record| (record.record_id, record))
            .collect();
    let mut history = std::collections::BTreeMap::new();
    let mut loaded = std::collections::BTreeSet::new();
    let mut visited = std::collections::BTreeSet::new();
    let mut pending: Vec<SourcePin> = documents
        .values()
        .flat_map(|document| {
            std::iter::once(document.source).chain(document.includes.values().copied())
        })
        .collect();
    while let Some(pin) = pending.pop() {
        if !visited.insert((pin.source, pin.revision)) {
            continue;
        }
        if visited.len() > max_records {
            return Err(DocumentError::Invalid(
                "document source ancestry exceeds the 1M revision bound",
            ));
        }
        let Some(record) = current.get(&pin.source) else {
            continue;
        };
        if record.revision_id != pin.revision && loaded.insert(pin.source) {
            if history.len() >= max_records {
                return Err(DocumentError::Invalid(
                    "document source ancestry exceeds the 1M revision bound",
                ));
            }
            history.extend(
                workspace
                    .record_histories_of(snapshot, &std::collections::BTreeSet::from([pin.source]))?
                    .into_values()
                    .flatten()
                    .map(|record| ((record.record_id, record.revision_id), record)),
            );
        }
        let pinned = if record.revision_id == pin.revision {
            Some(*record)
        } else {
            history.get(&(pin.source, pin.revision))
        };
        let parent = pinned
            .and_then(|record| mneme_memory::SourceView::parse(record.clone()).ok())
            .and_then(|source| source.derived_from);
        if let Some(parent) = parent {
            pending.push(SourcePin {
                source: parent.source(),
                revision: parent.revision(),
            });
        }
    }
    Ok(history)
}

fn index_documents(
    snapshot: &mneme_store::Snapshot,
    max_context_records: usize,
) -> Result<DocumentIndexes> {
    let mut documents = std::collections::BTreeMap::new();
    let mut paths = std::collections::BTreeMap::new();
    for record in &snapshot.records {
        if record.kind == mneme_core::RecordKind::Document {
            let mut document = DocumentView::parse(record.clone())?;
            if !document.source_is_pinned {
                let source = snapshot
                    .records
                    .iter()
                    .find(|candidate| {
                        candidate.record_id == document.source.source
                            && candidate.kind == mneme_core::RecordKind::SourceRevision
                    })
                    .ok_or(DocumentError::Missing(document.source.source))?;
                document.source.revision = source.revision_id;
                document.source_is_pinned = true;
            }
            if let Some(path) = &document.path
                && !paths.contains_key(path)
                && paths.len() >= max_context_records
            {
                return Err(DocumentError::Invalid(
                    "document path index exceeds the 1M record bound",
                ));
            }
            if let Some(path) = &document.path
                && let Some(existing) = paths.insert(path.clone(), record.record_id)
                && existing != record.record_id
            {
                return Err(DocumentError::Conflict(
                    "two committed documents share one logical path",
                ));
            }
            if documents.len() >= max_context_records {
                return Err(DocumentError::Invalid(
                    "document index exceeds the 1M record bound",
                ));
            }
            documents.insert(record.record_id, document);
        }
    }
    Ok((documents, paths))
}

#[cfg(test)]
mod legacy_idempotency_tests {
    use super::*;

    #[test]
    fn import_replays_identical_content_committed_with_legacy_sha256_fingerprint() {
        let temp = tempfile::tempdir().expect("temp");
        let config = mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        };
        let mut workspace = mneme_store::Workspace::create(temp.path(), config).expect("create");
        let scope =
            mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "noble").expect("scope");
        let path = "noble/00-overview.adoc";
        let bytes = b"= Overview\n:scope: noble\n\nBody.\n";
        let working = temp.path().join("working").join(path);
        std::fs::create_dir_all(working.parent().expect("parent")).expect("mkdir");
        std::fs::write(&working, bytes).expect("write");

        let make_req = |ws: &mneme_store::Workspace| ImportRequest {
            actor: "noble-vault-sync".to_owned(),
            scope: scope.clone(),
            base_revision: ws.current_revision().expect("rev"),
            idempotency_key: "noble-vault:00-overview:abcd".to_owned(),
            path: path.to_owned(),
            document_id: None,
            title: None,
            policy: DocumentPolicy::default(),
            render_config: RenderConfig::default(),
        };

        let req = make_req(&workspace);
        let legacy_fp = document_request_fingerprint_with(
            &BoundDocumentRequest {
                operation: "document-import",
                scope: &req.scope,
                target: req.document_id,
                path: Some(&req.path),
                source_digest: Some(mneme_core::ContentDigest::of_source_bytes_with(
                    bytes,
                    mneme_core::HashAlgorithm::Sha256,
                )),
                options: import_request_options(&req).expect("options"),
            },
            mneme_core::HashAlgorithm::Sha256,
        );

        // Commit the first import bound to the legacy SHA-256 fingerprint,
        // matching a pre-BLAKE3 binary.
        let first = {
            let mut docs = Documents::new(&mut workspace);
            let prepared = docs.prepare_source(&req, bytes).expect("prepare");
            docs.commit_prepared(req, prepared, SourceEffect::Import, legacy_fp)
                .expect("legacy commit")
        };

        // Retrying with identical bytes must replay cleanly rather than false-conflict.
        let req_replay = make_req(&workspace);
        let replay = Documents::new(&mut workspace)
            .import_working_file(req_replay)
            .expect("legacy SHA-256 identical retry must replay");
        assert_eq!(replay.workspace_revision, first.workspace_revision);
        assert_eq!(replay.document_id, first.document_id);

        // Retrying with modified bytes must still fail closed with IdempotencyConflict.
        std::fs::write(&working, b"= Overview\n:scope: noble\n\nChanged body.\n").expect("write");
        let req_conflict = make_req(&workspace);
        let err = Documents::new(&mut workspace)
            .import_working_file(req_conflict)
            .expect_err("changed bytes must still conflict");
        assert!(matches!(
            err,
            DocumentError::Store(mneme_store::Failure::IdempotencyConflict { .. })
        ));
    }
}

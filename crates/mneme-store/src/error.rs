//! Store-level failures.
//!
//! Integrity failures are distinct from policy unavailability: a missing or
//! hash-invalid committed payload is an error, never an empty document. Stale
//! bases, idempotency conflicts, validation refusals, publication divergence,
//! and injected faults are separate variants so callers can react truthfully.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// A workspace operation failure.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("unsupported workspace layout: {0}")]
    UnsupportedLayout(String),

    #[error("invalid command: {0}")]
    InvalidCommand(String),

    #[error("stale base revision: requested {base}, current {current}")]
    StaleBase {
        base: mneme_core::WorkspaceRevisionId,
        current: mneme_core::WorkspaceRevisionId,
    },

    #[error("idempotency key {key:?} was reused with different command content")]
    IdempotencyConflict { key: String },

    /// Another runner holds the claim on this job.
    #[error("another runner owns this job")]
    JobBusy,

    /// The job was claimed for a different progress destination.
    #[error("this job's progress is bound to another destination")]
    JobBound,

    #[error("record validation failed")]
    Validation(Vec<mneme_core::Diagnostic>),

    #[error("integrity failure for revision {revision}: {reason}")]
    Integrity {
        revision: mneme_core::WorkspaceRevisionId,
        reason: String,
    },

    #[error("missing committed blob {digest}")]
    MissingBlob { digest: String },

    #[error("corrupt committed blob {digest}: {reason}")]
    CorruptBlob { digest: String, reason: String },

    #[error("database value is out of range for {0}")]
    ValueOutOfRange(&'static str),

    #[error("retained workspace history exceeds its admitted revision bound")]
    HistoryLimitExceeded,

    #[error("record scope {record_scope} does not match command scope {command_scope}")]
    ScopeMismatch {
        record_scope: String,
        command_scope: String,
    },

    #[error("retained source bytes for {digest} were not supplied")]
    MissingSource { digest: String },

    #[error("source byte length mismatch for {digest}: declared {declared}, supplied {supplied}")]
    SourceLengthMismatch {
        digest: String,
        declared: u64,
        supplied: u64,
    },

    #[error("source binding conflict: {0}")]
    BindingConflict(String),

    #[error("working-file path {0:?} escapes the workspace working directory")]
    PathEscapes(String),

    #[error("import candidate {path:?} does not match its committed record or current bytes")]
    InvalidCandidate { path: String },

    #[error("fault injected at {0:?}")]
    InjectedFault(crate::injectors::FaultPoint),

    #[error("eligibility generation advanced from {pinned} to {current}")]
    BarrierAdvanced { pinned: u64, current: u64 },

    #[error("record {target} is suppressed by current retention state")]
    RetentionSuppressed { target: String },

    #[error("publication requires current retention suppression state: {reason}")]
    MissingRetentionState { reason: String },

    #[error("projection {name} is not registered as a retention participant")]
    MissingRetentionParticipant { name: String },

    #[error("system randomness unavailable: {0}")]
    Random(String),

    #[error("portable vault archive is invalid: {0}")]
    PortableArchive(String),

    #[error("hybrid logical clock skew exceeded: {0}")]
    ClockSkewExceeded(String),

    #[error("blob {digest} in scope {scope} (key slot {key_slot}) was cryptographically erased")]
    CryptographicallyErased {
        scope: String,
        key_slot: u32,
        digest: String,
    },
}

impl Failure {
    /// Wrap an I/O error with its path.
    pub fn io(path: impl Into<std::path::PathBuf>, source: std::io::Error) -> Self {
        Failure::Io {
            path: path.into(),
            source,
        }
    }

    pub(crate) fn corrupt_blob(
        digest: mneme_core::ContentDigest,
        reason: impl Into<String>,
    ) -> Self {
        Failure::CorruptBlob {
            digest: digest.to_hex(),
            reason: reason.into(),
        }
    }
}

/// A store result.
pub type Result<T, E = Failure> = std::result::Result<T, E>;

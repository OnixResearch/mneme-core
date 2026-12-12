//! `mneme-memory-ext`: supervised `origin/molten` system-extension host for Mneme.
//!
//! Owns:
//! - One canonical 5-port [`MnemeFabricPortRegistry`] (`mneme.{recall,epistemic,datalog,doc,retention}.v1`)
//! - `checkpoint` / `recover` supervision callbacks bound to
//!   `(workspace_head_digest, head_sequence, eligibility_generation, key_tree_stamp, schema_version)`
//! - Fail-closed Basalt/UCAN authorization mapped onto [`mneme_memory::Access`] and
//!   [`mneme_memory::ScopeAdmissionRegistry`] BEFORE any store read or write executes
//! - Erasure-safe [`super::pinned::Fence`] capture and post-operation live verification
//! - One [`DataspaceHub`] projecting heads, proposals, regime drift, and sync conflicts

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::authority::{
    AuthorityError, AuthorizedInvocation, BasaltUcanGrant, PortInvocationRequest, RevocationSet,
    authorize_invocation,
};
use super::dataspace::{
    DataspaceAssertion, DataspaceEvent, DataspaceHub, HeadAssertion, ObserveKind,
    ProposalAssertion, RegimeDriftAssertion, SyncConflictAssertion,
};
use super::descriptors::{
    DescriptorError, MnemeFabricPortRegistry, blake3_ref, field, is_valid_blake3_ref,
};
use super::pinned::{Fence, FenceError};

/// Canonical extension identifier under `molten-node-host`.
pub const MNEME_EXTENSION_ID: &str = "mneme-memory-ext";

/// Schema identifier for canonical Preserves checkpoint receipts.
pub const CHECKPOINT_RECEIPT_SCHEMA: &str = "mneme.extension.checkpoint.v1";

/// Schema version bound into every checkpoint receipt.
pub const EXTENSION_SCHEMA_VERSION: u32 = 1;

/// Canonical Preserves checkpoint receipt produced by [`MnemeMemoryExtension::checkpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointReceipt {
    pub extension_id: String,
    pub schema_version: u32,
    pub workspace_head_digest: mneme_core::ContentDigest,
    pub head_sequence: u64,
    pub eligibility_generation: u64,
    pub key_tree_stamp: String,
    pub registry_ref: String,
    pub receipt_ref: String,
    pub value: mneme_core::Value,
    pub canonical_bytes: Vec<u8>,
}

impl CheckpointReceipt {
    /// Construct and sign-hash a canonical Preserves checkpoint receipt from a live [`Fence`].
    pub fn from_fence(
        extension_id: &str,
        schema_version: u32,
        registry_ref: &str,
        fence: &Fence,
    ) -> Self {
        let head_digest_str = format!("blake3:{}", fence.workspace_head_digest.to_hex());
        let value = mneme_core::Value::record_named(
            "mneme-extension-checkpoint-v1",
            vec![
                mneme_core::Value::string(CHECKPOINT_RECEIPT_SCHEMA),
                field("extension-id", mneme_core::Value::string(extension_id)),
                field(
                    "schema-version",
                    mneme_core::Value::integer(u64::from(schema_version)),
                ),
                field(
                    "workspace-head-digest",
                    mneme_core::Value::string(&head_digest_str),
                ),
                field(
                    "head-sequence",
                    mneme_core::Value::integer(fence.head_sequence),
                ),
                field(
                    "eligibility-generation",
                    mneme_core::Value::integer(fence.eligibility_generation),
                ),
                field(
                    "key-tree-stamp",
                    mneme_core::Value::string(fence.key_tree_stamp.as_str()),
                ),
                field("registry-ref", mneme_core::Value::string(registry_ref)),
            ],
        );
        let canonical_bytes = mneme_core::binary::encode(&value);
        let receipt_ref = blake3_ref(&canonical_bytes);
        Self {
            extension_id: extension_id.to_owned(),
            schema_version,
            workspace_head_digest: fence.workspace_head_digest,
            head_sequence: fence.head_sequence,
            eligibility_generation: fence.eligibility_generation,
            key_tree_stamp: fence.key_tree_stamp.as_str().to_owned(),
            registry_ref: registry_ref.to_owned(),
            receipt_ref,
            value,
            canonical_bytes,
        }
    }

    /// Re-derive canonical bytes and verify this receipt was not tampered with.
    pub fn verify_integrity(&self) -> Result<(), ExtensionError> {
        if !is_valid_blake3_ref(&self.receipt_ref) || !is_valid_blake3_ref(&self.key_tree_stamp) {
            return Err(ExtensionError::TamperedCheckpoint(
                "checkpoint receipt or key-tree stamp is not a valid blake3 ref".to_owned(),
            ));
        }
        let expected_bytes = mneme_core::binary::encode(&self.value);
        let expected_ref = blake3_ref(&expected_bytes);
        if expected_bytes != self.canonical_bytes || expected_ref != self.receipt_ref {
            return Err(ExtensionError::TamperedCheckpoint(format!(
                "expected receipt ref {expected_ref}, found {}",
                self.receipt_ref
            )));
        }
        Ok(())
    }
}

/// Summary returned by [`MnemeMemoryExtension::recover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub live_fence: Fence,
    pub verified_checkpoint_ref: Option<String>,
    /// True when `eligibility_generation` advanced or `key_tree_stamp` changed
    /// since the prior checkpoint, causing derived-index artifacts to be marked
    /// invalidated before publishing readiness.
    pub stale_artifacts_invalidated: bool,
    pub ready: bool,
}

/// Fail-closed lifecycle and authorization errors for [`MnemeMemoryExtension`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExtensionError {
    #[error("fabric port registry error: {0}")]
    Descriptor(#[from] DescriptorError),
    #[error("authorization refused: {0}")]
    Authority(#[from] AuthorityError),
    #[error("pinned fence verification failed: {0}")]
    Fence(#[from] FenceError),
    #[error("workspace store error: {0}")]
    Workspace(String),
    #[error("extension is not ready; recover() must pass fail-closed checks first")]
    NotReady,
    #[error("checkpoint receipt failed integrity verification: {0}")]
    TamperedCheckpoint(String),
    #[error("checkpoint schema version {found} is incompatible with supported {expected}")]
    SchemaVersionMismatch { expected: u32, found: u32 },
    #[error("checkpoint extension id `{found}` does not match `{expected}`")]
    ExtensionIdMismatch { expected: String, found: String },
    #[error("checkpoint registry ref `{found}` does not match admitted `{expected}`")]
    RegistryRefMismatch { expected: String, found: String },
    #[error("rollback detected: live eligibility generation {live} < checkpoint {checkpoint}")]
    EligibilityRollback { live: u64, checkpoint: u64 },
    #[error("rollback detected: live head sequence {live} < checkpoint {checkpoint}")]
    HeadSequenceRollback { live: u64, checkpoint: u64 },
    #[error(
        "head digest divergence at sequence {sequence}: live {live} != checkpoint {checkpoint}"
    )]
    HeadDigestDivergence {
        sequence: u64,
        live: String,
        checkpoint: String,
    },
}

/// Supervised Mneme system extension (`mneme-memory-ext`).
pub struct MnemeMemoryExtension {
    extension_id: String,
    workspace_root: PathBuf,
    registry: MnemeFabricPortRegistry,
    record_cache: mneme_store::SharedRecordCache,
    revocations: RevocationSet,
    dataspace: DataspaceHub,
    last_checkpoint: Option<CheckpointReceipt>,
    ready: bool,
}

impl std::fmt::Debug for MnemeMemoryExtension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MnemeMemoryExtension")
            .field("extension_id", &self.extension_id)
            .field("workspace_root", &self.workspace_root)
            .field("registry_ref", &self.registry.registry_ref())
            .field("ready", &self.ready)
            .field("has_last_checkpoint", &self.last_checkpoint.is_some())
            .finish()
    }
}

impl MnemeMemoryExtension {
    /// Construct a new unready `mneme-memory-ext` bound to `workspace_root`.
    ///
    /// Readiness stays `false` until [`Self::recover`] completes fail-closed checks.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Result<Self, ExtensionError> {
        let registry = MnemeFabricPortRegistry::mneme_v1()?;
        Ok(Self {
            extension_id: MNEME_EXTENSION_ID.to_owned(),
            workspace_root: workspace_root.into(),
            registry,
            record_cache: mneme_store::SharedRecordCache::new(),
            revocations: RevocationSet::new(),
            dataspace: DataspaceHub::new(),
            last_checkpoint: None,
            ready: false,
        })
    }

    /// Extension identifier (`"mneme-memory-ext"`).
    pub fn extension_id(&self) -> &str {
        &self.extension_id
    }

    /// Bound workspace root path.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Canonical 5-port fabric descriptor registry.
    pub fn registry(&self) -> &MnemeFabricPortRegistry {
        &self.registry
    }

    /// Whether [`Self::recover`] has passed all fail-closed checks.
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// Last emitted checkpoint receipt, if any.
    pub fn last_checkpoint(&self) -> Option<&CheckpointReceipt> {
        self.last_checkpoint.as_ref()
    }

    /// Mutable access to the revocation set; revoking a grant immediately
    /// retracts any SAM dataspace subscriptions tied to that grant.
    pub fn revoke_grant(&mut self, grant_ref: &str) -> BTreeMap<String, Vec<DataspaceEvent>> {
        self.revocations.revoke_grant(grant_ref);
        self.dataspace.revoke_grant(grant_ref)
    }

    /// Revoke all future invocations from `issuer`.
    pub fn revoke_issuer(&mut self, issuer: impl Into<String>) {
        self.revocations.revoke_issuer(issuer);
    }

    /// Read-only access to the dataspace hub.
    pub fn dataspace(&self) -> &DataspaceHub {
        &self.dataspace
    }

    /// Emit a canonical Preserves checkpoint receipt bound to
    /// `(workspace_head_digest, head_sequence, eligibility_generation, key_tree_stamp)`
    /// and project updated `<mneme-head-v1 ...>` assertions into the dataspace.
    pub fn checkpoint(
        &mut self,
        watched_scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<CheckpointReceipt, ExtensionError> {
        let workspace = self.open_workspace()?;
        let status = workspace
            .status()
            .map_err(|error| ExtensionError::Workspace(error.to_string()))?;
        let fence = Fence::capture(&workspace, watched_scopes)?;
        let receipt = CheckpointReceipt::from_fence(
            &self.extension_id,
            EXTENSION_SCHEMA_VERSION,
            self.registry.registry_ref(),
            &fence,
        );
        for scope in watched_scopes {
            let _ = self.dataspace.publish_head(HeadAssertion {
                scope: scope.clone(),
                rev_id: status.revision.to_string(),
                seq: status.sequence,
                eligibility_gen: status.eligibility_generation,
            });
        }
        self.last_checkpoint = Some(receipt.clone());
        Ok(receipt)
    }

    /// Validate live `ledger.sqlite3` against an optional prior checkpoint receipt,
    /// detect rollback or tampering fail-closed, invalidate stale post-erasure
    /// derived artifacts if `eligibility_generation` or `key_tree_stamp` changed,
    /// and publish readiness ONLY after all checks pass.
    pub fn recover(
        &mut self,
        prior_checkpoint: Option<&CheckpointReceipt>,
        watched_scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<RecoveryOutcome, ExtensionError> {
        self.ready = false;
        let workspace = self.open_workspace()?;
        let live_fence = Fence::capture(&workspace, watched_scopes)?;

        let mut stale_artifacts_invalidated = false;
        let mut verified_checkpoint_ref = None;

        if let Some(checkpoint) = prior_checkpoint {
            checkpoint.verify_integrity()?;
            if checkpoint.extension_id != self.extension_id {
                return Err(ExtensionError::ExtensionIdMismatch {
                    expected: self.extension_id.clone(),
                    found: checkpoint.extension_id.clone(),
                });
            }
            if checkpoint.schema_version != EXTENSION_SCHEMA_VERSION {
                return Err(ExtensionError::SchemaVersionMismatch {
                    expected: EXTENSION_SCHEMA_VERSION,
                    found: checkpoint.schema_version,
                });
            }
            if checkpoint.registry_ref != self.registry.registry_ref() {
                return Err(ExtensionError::RegistryRefMismatch {
                    expected: self.registry.registry_ref().to_owned(),
                    found: checkpoint.registry_ref.clone(),
                });
            }
            if live_fence.eligibility_generation < checkpoint.eligibility_generation {
                return Err(ExtensionError::EligibilityRollback {
                    live: live_fence.eligibility_generation,
                    checkpoint: checkpoint.eligibility_generation,
                });
            }
            if live_fence.head_sequence < checkpoint.head_sequence {
                return Err(ExtensionError::HeadSequenceRollback {
                    live: live_fence.head_sequence,
                    checkpoint: checkpoint.head_sequence,
                });
            }
            if live_fence.head_sequence == checkpoint.head_sequence
                && live_fence.workspace_head_digest != checkpoint.workspace_head_digest
            {
                return Err(ExtensionError::HeadDigestDivergence {
                    sequence: live_fence.head_sequence,
                    live: live_fence.workspace_head_digest.to_hex(),
                    checkpoint: checkpoint.workspace_head_digest.to_hex(),
                });
            }
            if live_fence.eligibility_generation > checkpoint.eligibility_generation
                || live_fence.key_tree_stamp.as_str() != checkpoint.key_tree_stamp
            {
                // Drop warm shared record cache so zero post-erasure cached facts survive.
                self.record_cache = mneme_store::SharedRecordCache::new();
                stale_artifacts_invalidated = true;
            }
            verified_checkpoint_ref = Some(checkpoint.receipt_ref.clone());
        }

        let status = workspace
            .status()
            .map_err(|error| ExtensionError::Workspace(error.to_string()))?;
        for scope in watched_scopes {
            let _ = self.dataspace.publish_head(HeadAssertion {
                scope: scope.clone(),
                rev_id: status.revision.to_string(),
                seq: status.sequence,
                eligibility_gen: status.eligibility_generation,
            });
        }

        self.ready = true;
        Ok(RecoveryOutcome {
            live_fence,
            verified_checkpoint_ref,
            stale_artifacts_invalidated,
            ready: true,
        })
    }

    /// Authorize an incoming port invocation fail-closed BEFORE opening the
    /// workspace, then capture a fresh [`Fence`] covering the authorized scopes.
    pub fn authorize_and_fence(
        &self,
        grant: &BasaltUcanGrant,
        request: &PortInvocationRequest,
        now_tick: u64,
        peer_uid: Option<u32>,
    ) -> Result<(AuthorizedInvocation, Fence), ExtensionError> {
        if !self.ready {
            return Err(ExtensionError::NotReady);
        }
        // Fail-closed authorization MUST complete before opening or reading storage.
        let authorized = authorize_invocation(
            &self.registry,
            &self.revocations,
            grant,
            request,
            now_tick,
            peer_uid,
        )?;
        let workspace = self.open_workspace()?;
        let fence = Fence::capture(&workspace, &authorized.granted_scopes)?;
        Ok((authorized, fence))
    }

    /// Re-verify a previously captured [`Fence`] after an operation completes to
    /// guarantee no concurrent erasure or key puncture invalidated the read/write.
    pub fn verify_fence(
        &self,
        fence: &Fence,
        scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<(), ExtensionError> {
        let workspace = self.open_workspace()?;
        fence.verify_live(&workspace, scopes)?;
        Ok(())
    }

    /// Register a UCAN-authorized SAM dataspace `Observe` subscription.
    pub fn observe(
        &mut self,
        subscription_id: impl Into<String>,
        grant: &BasaltUcanGrant,
        request: &PortInvocationRequest,
        kinds: BTreeSet<ObserveKind>,
        now_tick: u64,
        peer_uid: Option<u32>,
    ) -> Result<Vec<DataspaceEvent>, ExtensionError> {
        if !self.ready {
            return Err(ExtensionError::NotReady);
        }
        let authorized = authorize_invocation(
            &self.registry,
            &self.revocations,
            grant,
            request,
            now_tick,
            peer_uid,
        )?;
        Ok(self.dataspace.observe(
            subscription_id,
            authorized.grant_ref,
            authorized.access,
            kinds,
        ))
    }

    /// Disconnect a SAM dataspace observer and return its retracted assertions.
    pub fn disconnect_observer(&mut self, subscription_id: &str) -> Vec<DataspaceEvent> {
        self.dataspace.disconnect(subscription_id)
    }

    /// Project a newly proposed record into the SAM dataspace.
    pub fn project_proposal(
        &mut self,
        proposal: ProposalAssertion,
    ) -> BTreeMap<String, Vec<DataspaceEvent>> {
        self.dataspace
            .assert_fact(DataspaceAssertion::Proposal(proposal))
    }

    /// Retract a proposal assertion when accepted, dismissed, or forgotten.
    pub fn retract_assertion(
        &mut self,
        assertion_ref: &str,
    ) -> BTreeMap<String, Vec<DataspaceEvent>> {
        self.dataspace.retract_fact(assertion_ref)
    }

    /// Project a DBSP regime-drift alert into the SAM dataspace.
    pub fn project_regime_drift(
        &mut self,
        drift: RegimeDriftAssertion,
    ) -> BTreeMap<String, Vec<DataspaceEvent>> {
        self.dataspace
            .assert_fact(DataspaceAssertion::RegimeDrift(drift))
    }

    /// Project a multi-head sync conflict into the SAM dataspace.
    pub fn project_sync_conflict(
        &mut self,
        conflict: SyncConflictAssertion,
    ) -> BTreeMap<String, Vec<DataspaceEvent>> {
        self.dataspace
            .assert_fact(DataspaceAssertion::SyncConflict(conflict))
    }

    fn open_workspace(&self) -> Result<mneme_store::Workspace, ExtensionError> {
        mneme_store::Workspace::open_with_cache(
            &self.workspace_root,
            mneme_store::WorkspaceConfig::default(),
            self.record_cache.clone(),
        )
        .map_err(|error| ExtensionError::Workspace(error.to_string()))
    }
}

//! `origin/molten` system-extension integration (`mneme-memory-ext`).
//!
//! Provides:
//! - Canonical Preserves `fabric-port-descriptor-v1` descriptors for
//!   `mneme.{recall,epistemic,datalog,doc,retention}.v1`
//! - Fail-closed Basalt/UCAN grant verification mapped onto
//!   [`mneme_memory::Access`] and [`mneme_memory::ScopeAdmissionRegistry`]
//! - Erasure-safe [`pinned::Fence`] bound to
//!   `(workspace_head_digest, head_sequence, eligibility_generation, key_tree_stamp)`
//! - Synit/SAM dataspace assertion projection types and UCAN-scoped `Observe` hub
//! - Supervised `checkpoint` / `recover` lifecycle host ([`MnemeMemoryExtension`])

pub mod authority;
pub mod dataspace;
pub mod descriptors;
pub mod extension;
#[path = "fence.rs"]
pub mod pinned;

pub use authority::{
    AuthorityError, AuthorizedInvocation, BasaltUcanGrant, PortInvocationRequest, RevocationSet,
    UcanCapabilityClass, authorize_invocation, required_capability_for,
};
pub use dataspace::{
    DataspaceAssertion, DataspaceEvent, DataspaceHub, HeadAssertion, ObserveKind,
    ProposalAssertion, RegimeDriftAssertion, SyncConflictAssertion,
};
pub use descriptors::{
    CanonicalPortDescriptor, DescriptorError, DeterminismClass, FABRIC_PORT_DESCRIPTOR_SCHEMA,
    FABRIC_PORT_REGISTRY_SCHEMA, FabricPortClass, FabricPortDescriptor, FabricPortKey,
    FabricResource, MNEME_NATIVE_EXTENSION_PROFILE, MNEME_PORT_VERSION_V1, MnemeFabricPortRegistry,
    PORT_DATALOG_V1, PORT_DOC_V1, PORT_EPISTEMIC_V1, PORT_RECALL_V1, PORT_RETENTION_V1,
    ReplayClass, canonical_mneme_port_descriptors,
};
pub use extension::{
    CHECKPOINT_RECEIPT_SCHEMA, CheckpointReceipt, EXTENSION_SCHEMA_VERSION, ExtensionError,
    MNEME_EXTENSION_ID, MnemeMemoryExtension, RecoveryOutcome,
};
pub use pinned::{Fence, FenceError, KeyTreeStamp};

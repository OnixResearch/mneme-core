//! Mneme Iroh peer-to-peer verified blob & revision-bundle sync.
//!
//! Iroh is used strictly for transport (`iroh`), verified BLAKE3 blob/bundle
//! replication (`iroh-blobs`), local-first LAN/DHT address discovery
//! (`iroh-mdns-address-lookup` / `iroh-mainline-address-lookup`), Range-Based
//! Set Reconciliation over `/mneme/sync/1` (`rbsr`), and lightweight
//! head-revision gossip (`iroh-gossip`). Mneme's SQLite ledger, portable
//! restore/commit pipeline, and `verify_workspace` remain the sole source of
//! truth.

#![allow(unknown_lints, type_accumulation)] // intentional crate-root convenience re-exports
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))] // tests fail via panic rather than Result

pub mod blobstore;
pub mod bundle;
pub mod capability;
pub mod derivation_bundle;
pub mod discovery;
pub mod error;
pub mod node;
pub mod ping;
pub mod protocol;
pub mod rbsr;
pub mod remote;
pub mod sim;
pub mod state;
pub mod ticket;
pub mod transparency;
pub mod transport;
pub mod trust;
pub mod watch;

pub use blobstore::{DiskBlobEntry, DiskBlobStore, DiskBlobsProtocol, DownloadedBlob};
pub use bundle::{
    ExportedSyncBundle, IngestedWorkspace, PullDisposition, collect_local_rbsr_set,
    export_scope_to_store, ingest_delta_to_workspace, ingest_downloaded_archive,
};
pub use derivation_bundle::{
    DerivationBundleError, MAXIMUM_SYNC_BUNDLE_CHUNKS, MAXIMUM_SYNC_DERIVATION_CHAIN,
    SYNC_BUNDLE_ROOT_DOMAIN_V1, SyncBundleChunkRef, SyncDerivationBundleV1,
    SyncDerivationRecordV1, SyncFodProvenanceV1, compute_bundle_root_blake3,
};
pub use capability::{
    CAPABILITY_SCHEMA, CAPABILITY_STORE_SCHEMA, CapabilityAuthority, CapabilityLink,
    CapabilityScope, CapabilitySignature, CapabilityStore, CapabilityToken, DelegateRequest,
    GrantRequest, LeaseEvictionContext, LeaseScopeQuery, LeaseVaultScopeQuery,
    MAX_AUTHORIZED_ISSUERS, MAX_CAPABILITY_BYTES, MAX_CLOCK_SKEW_SECS, MAX_DELEGATION_DEPTH,
    MAX_LEASED_PEERS, MAX_LEASES_PER_PEER, MAX_RCAN_BRIDGE_ABILITIES,
    MAX_RCAN_BRIDGE_ENVELOPE_BYTES, MAX_REVOCATION_REASON_BYTES, MAX_REVOCATION_SET_BYTES,
    MAX_REVOCATION_TOMBSTONES, MAX_REVOCATIONS_PER_PAGE, RCAN_ABILITY_READ_ONLY,
    RCAN_ABILITY_SYNC_PULL, RCAN_ABILITY_SYNC_PUSH, RCAN_BRIDGE_FORMAT_VERSION,
    REVOCATION_SET_SCHEMA, RcanBridgeAbility, RcanBridgeEnvelope, RcanBridgeProofLink,
    RcanBridgeVerificationRequest, RevocationInsertOutcome, RevocationSet, RevocationTombstone,
    RootTrustPolicy, SharedAuthorizedIssuers, SharedCapabilityLeases, SharedRevocationSet,
    StoredCapability, TokenId, TombstoneId, VerificationRequest, VerifiedCapability, VerifiedLease,
    canonical_token_digest, decode_and_verify_rcan_bridge, decode_rcan_bridge_token,
    encode_to_rcan_bridge, generate_token_id, generate_tombstone_id, timestamp_to_epoch_secs,
    verify_capability, verify_capability_with_policy,
};
pub use discovery::{
    BLINDED_ANNOUNCEMENT_VERSION, BlindedAnnouncement, BlindedDhtConfig, BlindedDiscoveryStore,
    BlindedReplayGuard, BlindedSlotKey, DEFAULT_BLINDED_CLOCK_SKEW_SECS,
    DEFAULT_BLINDED_EPOCH_SECS, DEFAULT_BLINDED_MAX_PEERS_PER_QUERY, DEFAULT_BLINDED_TTL_SECS,
    DEFAULT_RENDEZVOUS_CLOCK_SKEW_SECS, DEFAULT_RENDEZVOUS_MAX_PEERS,
    DEFAULT_RENDEZVOUS_TIMEOUT_SECS, DEFAULT_RENDEZVOUS_TTL_SECS, InMemoryBlindedStore,
    MAX_BLINDED_ADDRS_PER_ANNOUNCEMENT, MAX_BLINDED_CLOCK_SKEW_SECS, MAX_BLINDED_ENVELOPE_BYTES,
    MAX_BLINDED_EPOCH_SECS, MAX_BLINDED_PEERS_PER_QUERY, MAX_BLINDED_REPLAY_CACHE_ENTRIES,
    MAX_BLINDED_STORE_ENTRIES, MAX_BLINDED_TTL_SECS, MAX_BLINDED_TTL_TO_EPOCH_RATIO,
    MAX_RENDEZVOUS_ADDRS_PER_PEER, MAX_RENDEZVOUS_ANNOUNCEMENT_BYTES,
    MAX_RENDEZVOUS_CLOCK_SKEW_SECS, MAX_RENDEZVOUS_MESSAGE_BYTES,
    MAX_RENDEZVOUS_PEERS_PER_RESPONSE, MAX_RENDEZVOUS_PEERS_PER_TOPIC,
    MAX_RENDEZVOUS_REPLAY_NONCES, MAX_RENDEZVOUS_SERVERS, MAX_RENDEZVOUS_TIMEOUT_SECS,
    MAX_RENDEZVOUS_TOPICS, MAX_RENDEZVOUS_TTL_SECS, MAX_REPLAY_NONCES_PER_PEER,
    MIN_BLINDED_EPOCH_SECS, MIN_BLINDED_TTL_SECS, MIN_RENDEZVOUS_TTL_SECS, PrivateRendezvousConfig,
    RENDEZVOUS_ALPN, RENDEZVOUS_ANNOUNCEMENT_VERSION, RendezvousAnnouncement, RendezvousClient,
    RendezvousProtocolHandler, RendezvousReplayGuard, RendezvousRequest, RendezvousResponse,
    RendezvousServer, RendezvousServerConfig, SharedBlindedReplayGuard,
    SharedRendezvousReplayGuard, VerifiedBlindedAnnouncement, VerifiedRendezvousPeer,
    derive_blinded_slot_key, derive_rendezvous_topic_tag,
};
pub use error::{Failure, Result, SyncError};
pub use node::{
    PullOutcome, PullRequest, SyncNode, SyncNodeConfig, SyncTransferStats, VaultGossipTopic,
    WorkspaceConfigFactory,
};
pub use ping::{
    AllowlistedPingProtocol, DEFAULT_PING_TIMEOUT_SECS, MAX_CONCURRENT_PING_CONNECTIONS, PING_ALPN,
    PeerPingReport,
};
pub use protocol::{
    AllowlistedProtocol, BlobDigestRef, CONTROL_STREAM_TIMEOUT_SECS, DiscoveryMode,
    HeadAnnouncement, MAX_CONCURRENT_CONTROL_CONNECTIONS, MAX_CONCURRENT_TRANSPORT_CONNECTIONS,
    MAX_CONTROL_MESSAGE_BYTES, MAX_DELTA_ITEMS_PER_REQUEST, MAX_GOSSIP_MESSAGE_BYTES,
    MAX_PRIVATE_RELAYS, MAX_SYNC_BUNDLE_BYTES, MAX_UNAUTHENTICATED_CONTROL_BYTES,
    PrivateRelayAllowlist, RelayPreference, SYNC_CONTROL_ALPN, VaultSnapshotInfo, WireDigest,
    WireHlc, parse_scope_id,
};
pub use rbsr::{
    MAX_RBSR_BRANCHING, MAX_RBSR_DEPTH, MAX_RBSR_FRAME_BYTES, MAX_RBSR_ITEMS_PER_LEAF,
    MAX_RBSR_RANGES_PER_FRAME, MAX_RBSR_ROUNDS, PendingRange, RBSR_LEAF_THRESHOLD, RangeBound,
    RbsrFingerprint, RbsrItemKind, RbsrKey, RbsrOutcome, RbsrProbe, RbsrQueryRange, RbsrRequest,
    RbsrResolution, RbsrResponse, RbsrSession, RbsrSet, RbsrSubrange, reconcile_in_memory,
};
pub use remote::{
    ArchivePushReport, ArchivePushRequest, ArchiveRestoreReport, ArchiveRestoreRequest,
    BlobTransformConfig, BoxRemoteFuture, COMPRESSED_BLOB_MAGIC, CaRemote,
    DEFAULT_MAX_DECOMPRESSED_BYTES, ENCRYPTED_BLOB_MAGIC, HydratedBlob, HydratedBlobSource,
    MAX_REMOTE_KEY_BYTES, MAX_REMOTE_MANIFEST_BLOBS, MAX_REMOTE_MANIFEST_BYTES,
    MAX_REMOTE_MANIFEST_LIST, MAX_REMOTE_VAULT_ID_BYTES, PutBlobDisposition,
    REMOTE_MANIFEST_SCHEMA, RemoteBlobEntry, RemoteEncryptionKey, RemoteManifestSummary,
    SignedRemoteManifest, blob_object_key, decode_remote_blob, encode_remote_blob,
    hydrate_blob_with_fallback, manifest_object_key, parse_manifest_summary_key,
    push_workspace_archive, restore_workspace_archive, validate_remote_key, validate_vault_id,
};
#[cfg(feature = "s3")]
pub use remote::{DEFAULT_S3_TIMEOUT_SECS, S3CaRemote, S3Credentials, S3RemoteConfig};
#[cfg(feature = "iroh-blobs-remote")]
pub use remote::{DigestMappingTable, IrohBlobsRemote};
pub use state::{SyncPaths, SyncReceipt, SyncState, resolve_vault_id, topic_id_for_vault};
pub use ticket::{
    MAX_PAIRING_ENDPOINT_ADDRS, MAX_PAIRING_SCOPES, MAX_PAIRING_TICKET_BYTES,
    MAX_PAIRING_VAULT_ID_BYTES, PAIRING_TICKET_KIND, PAIRING_TICKET_VERSION, PairingDiscoveryMode,
    VaultPairingTicket, decode_for_vault,
};
pub use transparency::{
    EQUIVOCATION_PROOF_SCHEMA, EquivocationProof, SharedTreeHeadTracker, SignedTreeHead,
    WireConsistencyProof, WireInclusionProof,
};
pub use transport::{BlobFetchRequest, BoxTransportFuture, IrohTransport, SyncTransport};
pub use trust::{
    AllowedPeer, PeerAllowlist, ScopeAllowance, SharedAllowlist, generate_secret_key,
    load_or_create_secret_key, parse_endpoint_id,
};
pub use watch::{SyncHeadState, SyncNodeStatus};

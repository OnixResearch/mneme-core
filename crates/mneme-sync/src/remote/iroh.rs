//! Content-addressed `iroh-blobs` [`super::CaRemote`] adapter backed by
//! [`crate::blobstore::DiskBlobStore`], optional live peer [`crate::node::SyncNode`]
//! QUIC fetches, a deterministic `sha256 <-> blake3` [`DigestMappingTable`],
//! and a signed manifest store.

use std::io::Write;

const BLAKE3_BYTES_LEN: usize = 32;
const MAX_STAGED_BLOB_BYTES: u64 = crate::protocol::MAX_SYNC_BUNDLE_BYTES;

/// Thread-safe bidirectional mapping table between legacy SHA-256 content
/// digests and their `iroh-blobs` BLAKE3 transport hashes.
///
/// Native BLAKE3 [`mneme_core::ContentDigest`]s require zero translation and
/// map 1:1 directly without consulting this table.
#[derive(Clone, Default)]
pub struct DigestMappingTable {
    inner: std::sync::Arc<std::sync::RwLock<DigestMappingInner>>,
}

#[derive(Default)]
struct DigestMappingInner {
    sha256_to_blake3: std::collections::BTreeMap<[u8; BLAKE3_BYTES_LEN], iroh_blobs::Hash>,
    blake3_to_sha256: std::collections::BTreeMap<iroh_blobs::Hash, [u8; BLAKE3_BYTES_LEN]>,
}

impl std::fmt::Debug for DigestMappingTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entries = self
            .inner
            .read()
            .map_or(0, |guard| guard.sha256_to_blake3.len());
        formatter
            .debug_struct("DigestMappingTable")
            .field("sha256_mappings", &entries)
            .finish()
    }
}

impl DigestMappingTable {
    /// Construct an empty mapping table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a `sha256 <-> blake3` transport-hash mapping.
    pub fn insert_sha256_mapping(
        &self,
        sha256_bytes: [u8; BLAKE3_BYTES_LEN],
        blake3_hash: iroh_blobs::Hash,
    ) -> crate::error::Result<()> {
        let mut guard = self.inner.write().map_err(|_| {
            crate::error::Failure::InvalidConfig("digest mapping table lock poisoned".to_owned())
        })?;
        guard.sha256_to_blake3.insert(sha256_bytes, blake3_hash);
        guard.blake3_to_sha256.insert(blake3_hash, sha256_bytes);
        Ok(())
    }

    /// Resolve the `iroh-blobs` BLAKE3 transport hash for `digest`.
    ///
    /// BLAKE3 digests map 1:1 with zero translation; SHA-256 digests consult
    /// the recorded mapping table.
    pub fn resolve_transport_hash(
        &self,
        digest: &mneme_core::ContentDigest,
    ) -> crate::error::Result<Option<iroh_blobs::Hash>> {
        match digest.algorithm() {
            mneme_core::HashAlgorithm::Blake3 => {
                Ok(Some(iroh_blobs::Hash::from_bytes(*digest.as_bytes())))
            }
            mneme_core::HashAlgorithm::Sha256 => {
                let guard = self.inner.read().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "digest mapping table lock poisoned".to_owned(),
                    )
                })?;
                Ok(guard.sha256_to_blake3.get(digest.as_bytes()).copied())
            }
        }
    }

    /// Reverse-lookup a legacy SHA-256 digest from its `iroh-blobs` BLAKE3 hash.
    pub fn lookup_sha256(
        &self,
        blake3_hash: iroh_blobs::Hash,
    ) -> crate::error::Result<Option<[u8; BLAKE3_BYTES_LEN]>> {
        let guard = self.inner.read().map_err(|_| {
            crate::error::Failure::InvalidConfig("digest mapping table lock poisoned".to_owned())
        })?;
        Ok(guard.blake3_to_sha256.get(&blake3_hash).copied())
    }

    /// Populate legacy `sha256 <-> blake3` mappings from `manifest.blob_entries`.
    pub fn register_from_manifest(
        &self,
        manifest: &super::SignedRemoteManifest,
    ) -> crate::error::Result<()> {
        for entry in &manifest.blob_entries {
            if entry.digest.algorithm() == mneme_core::HashAlgorithm::Sha256
                && let Some(blake3_hex) = &entry.blake3_digest
            {
                let b3_bytes = super::decode_hex_fixed::<BLAKE3_BYTES_LEN>(blake3_hex)?;
                self.insert_sha256_mapping(
                    *entry.digest.as_bytes(),
                    iroh_blobs::Hash::from_bytes(b3_bytes),
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct IrohPeerSource {
    node: crate::node::SyncNode,
    peer: iroh::EndpointId,
}

struct IrohRemoteState {
    /// Maps canonical `blobs/<alg>/<ab>/<hex>` keys to stored `iroh-blobs`
    /// transport hashes (handles encrypted/compressed blobs whose ciphertext
    /// BLAKE3 hash differs from the plaintext ContentDigest, as well as legacy
    /// SHA-256 blobs). Untransformed BLAKE3 blobs remain 1:1 zero-translation.
    key_to_transport: std::collections::BTreeMap<String, iroh_blobs::Hash>,
    manifests: std::collections::BTreeMap<String, super::SignedRemoteManifest>,
}

/// Content-addressed [`super::CaRemote`] adapter backed by [`crate::blobstore::DiskBlobStore`]
/// and optional live peer [`crate::node::SyncNode`] `iroh-blobs` downloads.
#[derive(Clone)]
pub struct IrohBlobsRemote {
    store: crate::blobstore::DiskBlobStore,
    digest_map: DigestMappingTable,
    peer_source: Option<IrohPeerSource>,
    manifest_dir: Option<std::path::PathBuf>,
    staging_root: std::sync::Arc<tempfile::TempDir>,
    next_file_id: std::sync::Arc<std::sync::atomic::AtomicU64>,
    state: std::sync::Arc<std::sync::RwLock<IrohRemoteState>>,
}

impl std::fmt::Debug for IrohBlobsRemote {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let manifest_count = self.state.read().map_or(0, |guard| guard.manifests.len());
        formatter
            .debug_struct("IrohBlobsRemote")
            .field("store", &self.store)
            .field("digest_map", &self.digest_map)
            .field("has_peer_source", &self.peer_source.is_some())
            .field("manifest_count", &manifest_count)
            .finish()
    }
}

impl IrohBlobsRemote {
    /// Construct an `iroh-blobs` remote backed by `store` with in-memory manifest tracking.
    pub fn new(store: crate::blobstore::DiskBlobStore) -> crate::error::Result<Self> {
        let staging_root = tempfile::tempdir().map_err(|error| {
            crate::error::Failure::Io(format!("create iroh remote staging dir: {error}"))
        })?;
        Ok(Self {
            store,
            digest_map: DigestMappingTable::new(),
            peer_source: None,
            manifest_dir: None,
            staging_root: std::sync::Arc::new(staging_root),
            next_file_id: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            state: std::sync::Arc::new(std::sync::RwLock::new(IrohRemoteState {
                key_to_transport: std::collections::BTreeMap::new(),
                manifests: std::collections::BTreeMap::new(),
            })),
        })
    }

    /// Construct an `iroh-blobs` remote persisting signed manifests under `manifest_root`.
    pub fn with_manifest_dir(
        store: crate::blobstore::DiskBlobStore,
        manifest_root: std::path::PathBuf,
    ) -> crate::error::Result<Self> {
        std::fs::create_dir_all(&manifest_root).map_err(|error| {
            crate::error::Failure::Io(format!(
                "create iroh remote manifest dir {}: {error}",
                manifest_root.display()
            ))
        })?;
        let mut remote = Self::new(store)?;
        remote.manifest_dir = Some(manifest_root);
        Ok(remote)
    }

    /// Configure a peer [`crate::node::SyncNode`] target so missing blobs can
    /// be fetched on demand over `iroh_blobs::ALPN` with full Bao verification.
    pub fn with_peer(mut self, node: crate::node::SyncNode, peer: iroh::EndpointId) -> Self {
        self.peer_source = Some(IrohPeerSource { node, peer });
        self
    }

    /// Access the underlying [`crate::blobstore::DiskBlobStore`].
    pub const fn blob_store(&self) -> &crate::blobstore::DiskBlobStore {
        &self.store
    }

    /// Access the `sha256 <-> blake3` [`DigestMappingTable`].
    pub const fn digest_map(&self) -> &DigestMappingTable {
        &self.digest_map
    }

    fn allocate_blob_path(&self) -> std::path::PathBuf {
        let id = self
            .next_file_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.staging_root.path().join(format!("ca-blob-{id}.bin"))
    }

    fn resolve_stored_hash(
        &self,
        digest: &mneme_core::ContentDigest,
    ) -> crate::error::Result<Option<iroh_blobs::Hash>> {
        let key = super::blob_object_key(digest);
        {
            let guard = self.state.read().map_err(|_| {
                crate::error::Failure::InvalidConfig("iroh remote state lock poisoned".to_owned())
            })?;
            if let Some(hash) = guard.key_to_transport.get(&key) {
                return Ok(Some(*hash));
            }
        }
        self.digest_map.resolve_transport_hash(digest)
    }

    fn persist_manifest_to_disk(
        &self,
        key: &str,
        manifest: &super::SignedRemoteManifest,
    ) -> crate::error::Result<()> {
        let Some(root) = &self.manifest_dir else {
            return Ok(());
        };
        super::validate_remote_key(key)?;
        let path = root.join(key);
        let encoded = serde_json::to_vec_pretty(manifest).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode manifest for disk store: {error}"))
        })?;
        crate::trust::write_atomic(&path, &encoded)
    }
}

impl super::CaRemote for IrohBlobsRemote {
    fn has_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
    ) -> super::BoxRemoteFuture<'a, bool> {
        Box::pin(async move {
            let Some(hash) = self.resolve_stored_hash(digest)? else {
                return Ok(false);
            };
            Ok(self.store.lookup(hash).is_some())
        })
    }

    fn put_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        bytes: &'a [u8],
    ) -> super::BoxRemoteFuture<'a, super::PutBlobDisposition> {
        Box::pin(async move {
            let key = super::blob_object_key(digest);
            super::validate_remote_key(&key)?;
            let transport_hash = iroh_blobs::Hash::from_bytes(*blake3::hash(bytes).as_bytes());
            let already_mapped = {
                let guard = self.state.read().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                guard.key_to_transport.contains_key(&key)
            };
            let is_zero_translation_blake3 = digest.algorithm()
                == mneme_core::HashAlgorithm::Blake3
                && transport_hash.as_bytes() == digest.as_bytes();
            if (already_mapped || is_zero_translation_blake3)
                && self.store.lookup(transport_hash).is_some()
            {
                return Ok(super::PutBlobDisposition::AlreadyPresent);
            }

            let staged_path = self.allocate_blob_path();
            write_synced_blob(&staged_path, bytes)?;
            let (registered_hash, _) = self
                .store
                .register_staged_file(staged_path, MAX_STAGED_BLOB_BYTES)?;
            if digest.algorithm() == mneme_core::HashAlgorithm::Sha256 {
                self.digest_map
                    .insert_sha256_mapping(*digest.as_bytes(), registered_hash)?;
            }
            if !is_zero_translation_blake3 {
                let mut guard = self.state.write().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                guard.key_to_transport.insert(key, registered_hash);
            }
            Ok(super::PutBlobDisposition::Uploaded)
        })
    }

    fn get_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        max_bytes: u64,
    ) -> super::BoxRemoteFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let Some(hash) = self.resolve_stored_hash(digest)? else {
                return Err(crate::error::Failure::Protocol(format!(
                    "blob {} has no known transport hash in iroh-blobs remote",
                    digest.to_hex()
                )));
            };
            if let Some(entry) = self.store.lookup(hash) {
                if entry.size_bytes > max_bytes {
                    return Err(crate::error::Failure::SizeLimitExceeded {
                        actual_bytes: entry.size_bytes,
                        limit_bytes: max_bytes,
                    });
                }
                let bytes = std::fs::read(&entry.data_path).map_err(|error| {
                    crate::error::Failure::Io(format!("read local iroh-blobs file: {error}"))
                })?;
                if bytes.len() as u64 > max_bytes {
                    return Err(crate::error::Failure::SizeLimitExceeded {
                        actual_bytes: bytes.len() as u64,
                        limit_bytes: max_bytes,
                    });
                }
                return Ok(bytes);
            }
            if let Some(peer_source) = &self.peer_source {
                let conn = peer_source
                    .node
                    .connect(peer_source.peer, iroh_blobs::ALPN)
                    .await
                    .map_err(|error| {
                        crate::error::Failure::Transport(format!(
                            "connect to iroh-blobs peer {}: {error}",
                            peer_source.peer
                        ))
                    })?;
                let target_path = self.allocate_blob_path();
                let downloaded = crate::blobstore::download_blob_to_file(
                    &conn,
                    hash,
                    max_bytes,
                    &target_path,
                    None,
                )
                .await?;
                let bytes = std::fs::read(&target_path).map_err(|error| {
                    crate::error::Failure::Io(format!("read downloaded iroh blob: {error}"))
                })?;
                let _ = self
                    .store
                    .register_staged_file(target_path, downloaded.byte_length)?;
                return Ok(bytes);
            }
            Err(crate::error::Failure::Protocol(format!(
                "blob {} not present in iroh-blobs remote",
                digest.to_hex()
            )))
        })
    }

    fn list_manifests<'a>(
        &'a self,
        vault_id: &'a str,
    ) -> super::BoxRemoteFuture<'a, Vec<super::RemoteManifestSummary>> {
        Box::pin(async move {
            super::validate_vault_id(vault_id)?;
            let prefix = format!("manifests/{vault_id}/");
            let guard = self.state.read().map_err(|_| {
                crate::error::Failure::InvalidConfig("iroh remote state lock poisoned".to_owned())
            })?;
            let mut summaries = Vec::new();
            for key in guard.manifests.keys() {
                if key.starts_with(&prefix) {
                    summaries.push(super::parse_manifest_summary_key(vault_id, key)?);
                }
            }
            summaries.sort();
            Ok(summaries)
        })
    }

    fn put_manifest<'a>(
        &'a self,
        manifest: &'a super::SignedRemoteManifest,
    ) -> super::BoxRemoteFuture<'a, ()> {
        Box::pin(async move {
            let key = manifest.object_key()?;
            self.digest_map.register_from_manifest(manifest)?;
            {
                let mut guard = self.state.write().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                if let Some(existing) = guard.manifests.get(&key) {
                    if existing == manifest {
                        return Ok(());
                    }
                    return Err(crate::error::Failure::Protocol(format!(
                        "conflicting manifest already exists at {key}"
                    )));
                }
                guard.manifests.insert(key.clone(), manifest.clone());
            }
            self.persist_manifest_to_disk(&key, manifest)?;
            Ok(())
        })
    }

    fn get_manifest<'a>(
        &'a self,
        vault_id: &'a str,
        key: &'a str,
    ) -> super::BoxRemoteFuture<'a, super::SignedRemoteManifest> {
        Box::pin(async move {
            let _ = super::parse_manifest_summary_key(vault_id, key)?;
            let manifest = {
                let guard = self.state.read().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                guard.manifests.get(key).cloned().ok_or_else(|| {
                    crate::error::Failure::Protocol(format!(
                        "manifest {key} not found in iroh-blobs remote"
                    ))
                })?
            };
            self.digest_map.register_from_manifest(&manifest)?;
            Ok(manifest)
        })
    }
}

fn write_synced_blob(path: &std::path::Path, bytes: &[u8]) -> crate::error::Result<()> {
    let mut file = std::fs::File::create(path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "create staged iroh blob {}: {error}",
            path.display()
        ))
    })?;
    file.write_all(bytes).map_err(|error| {
        crate::error::Failure::Io(format!(
            "write staged iroh blob {}: {error}",
            path.display()
        ))
    })?;
    file.sync_all().map_err(|error| {
        crate::error::Failure::Io(format!("sync staged iroh blob {}: {error}", path.display()))
    })
}

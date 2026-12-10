//! Content-addressed `iroh-blobs` [`super::CaRemote`] adapter backed by
//! [`crate::blobstore::DiskBlobStore`], allowlisted peer [`crate::node::SyncNode`]
//! QUIC fetches, a bounded bidirectional `sha256 <-> blake3` [`DigestMappingTable`],
//! and a bounded signed manifest store with optional on-disk blob and manifest
//! persistence.

use std::io::{Read, Write};

use sha2::Digest;

/// Maximum number of blob transport-hash entries tracked by one [`IrohBlobsRemote`].
pub const MAX_IROH_REMOTE_BLOBS: u64 = 100_000;
/// Maximum number of legacy `sha256 <-> blake3` entries tracked by one [`DigestMappingTable`].
pub const MAX_IROH_DIGEST_MAPPINGS: u64 = 100_000;

const BLAKE3_BYTES_LEN: usize = 32;
const DIGEST_HEX_LEN: usize = 64;
const SHARD_PREFIX_LEN: usize = 2;
const CODEC_MAGIC_LEN: usize = 8;
const STREAM_HASH_BUF_BYTES: usize = 64 * 1024;
const MAX_STAGED_BLOB_BYTES: u64 = crate::protocol::MAX_SYNC_BUNDLE_BYTES;

/// Thread-safe bounded bidirectional mapping table between legacy SHA-256
/// plaintext content digests and their `iroh-blobs` BLAKE3 transport hashes.
///
/// Native BLAKE3 [`mneme_core::ContentDigest`]s require zero translation and
/// map 1:1 directly without consulting this table. Transformed (encrypted or
/// compressed) blobs are tracked separately by object key and never pollute
/// this plaintext digest table.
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

    /// Record a plaintext `sha256 <-> blake3` transport-hash mapping, evicting
    /// any stale reverse entry and enforcing [`MAX_IROH_DIGEST_MAPPINGS`].
    pub fn insert_sha256_mapping(
        &self,
        sha256_bytes: [u8; BLAKE3_BYTES_LEN],
        blake3_hash: iroh_blobs::Hash,
    ) -> crate::error::Result<()> {
        let mut guard = self.inner.write().map_err(|_| {
            crate::error::Failure::InvalidConfig("digest mapping table lock poisoned".to_owned())
        })?;
        let is_new_entry = !guard.sha256_to_blake3.contains_key(&sha256_bytes);
        if is_new_entry && guard.sha256_to_blake3.len() as u64 >= MAX_IROH_DIGEST_MAPPINGS {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: (guard.sha256_to_blake3.len() as u64).saturating_add(1),
                limit_bytes: MAX_IROH_DIGEST_MAPPINGS,
            });
        }
        if let Some(prev_b3) = guard.sha256_to_blake3.insert(sha256_bytes, blake3_hash)
            && prev_b3 != blake3_hash
        {
            guard.blake3_to_sha256.remove(&prev_b3);
        }
        if let Some(prev_sha) = guard.blake3_to_sha256.insert(blake3_hash, sha256_bytes)
            && prev_sha != sha256_bytes
        {
            guard.sha256_to_blake3.remove(&prev_sha);
        }
        Ok(())
    }

    /// Resolve the `iroh-blobs` BLAKE3 transport hash for `digest`.
    ///
    /// BLAKE3 digests map 1:1 with zero translation; SHA-256 digests consult
    /// the recorded plaintext mapping table.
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

    /// Populate untransformed legacy `sha256 <-> blake3` mappings from a
    /// verified `manifest.blob_entries`.
    pub fn register_from_manifest(
        &self,
        manifest: &super::SignedRemoteManifest,
    ) -> crate::error::Result<()> {
        for entry in &manifest.blob_entries {
            if !entry.transformed
                && entry.digest.algorithm() == mneme_core::HashAlgorithm::Sha256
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredBlobMeta {
    transport_hash: iroh_blobs::Hash,
    is_transformed: bool,
}

struct IrohRemoteState {
    /// Maps canonical `blobs/<alg>/<ab>/<hex>` keys to stored `iroh-blobs`
    /// transport hashes (kept strictly separate from plaintext `DigestMappingTable`).
    key_to_transport: std::collections::BTreeMap<String, StoredBlobMeta>,
    manifests: std::collections::BTreeMap<String, super::SignedRemoteManifest>,
}

/// Content-addressed [`super::CaRemote`] adapter backed by [`crate::blobstore::DiskBlobStore`]
/// and optional allowlisted peer [`crate::node::SyncNode`] `iroh-blobs` downloads.
#[derive(Clone)]
pub struct IrohBlobsRemote {
    store: crate::blobstore::DiskBlobStore,
    digest_map: DigestMappingTable,
    peer_source: Option<IrohPeerSource>,
    manifest_dir: Option<std::path::PathBuf>,
    blob_dir: Option<std::path::PathBuf>,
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
            .field("has_manifest_dir", &self.manifest_dir.is_some())
            .field("has_blob_dir", &self.blob_dir.is_some())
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
            blob_dir: None,
            staging_root: std::sync::Arc::new(staging_root),
            next_file_id: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(1)),
            state: std::sync::Arc::new(std::sync::RwLock::new(IrohRemoteState {
                key_to_transport: std::collections::BTreeMap::new(),
                manifests: std::collections::BTreeMap::new(),
            })),
        })
    }

    /// Construct an `iroh-blobs` remote persisting and loading signed manifests
    /// under `manifest_root`. Existing manifests are loaded and structurally
    /// validated on startup under [`super::MAX_REMOTE_MANIFEST_BYTES`] and
    /// [`super::MAX_REMOTE_MANIFEST_LIST`].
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
        let loaded = load_manifests_from_dir(&manifest_root)?;
        let mut remote = Self::new(store)?;
        for manifest in loaded.values() {
            remote.digest_map.register_from_manifest(manifest)?;
        }
        {
            let mut guard = remote.state.write().map_err(|_| {
                crate::error::Failure::InvalidConfig("iroh remote state lock poisoned".to_owned())
            })?;
            guard.manifests = loaded;
        }
        remote.manifest_dir = Some(manifest_root);
        Ok(remote)
    }

    /// Construct a fully persistent `iroh-blobs` remote rooted at `root`,
    /// persisting signed manifests under `<root>/manifests/` and write-once
    /// blobs under `<root>/blobs/` with full BLAKE3/SHA-256 verification on
    /// reopen.
    pub fn with_persistent_dir(root: impl Into<std::path::PathBuf>) -> crate::error::Result<Self> {
        let store = crate::blobstore::DiskBlobStore::new()?;
        Self::with_persistent_store(store, root)
    }

    /// Construct a fully persistent `iroh-blobs` remote backed by `store` and
    /// rooted at `root`, persisting signed manifests under `<root>/manifests/`
    /// and write-once blobs under `<root>/blobs/` with full BLAKE3/SHA-256
    /// verification on reopen.
    pub fn with_persistent_store(
        store: crate::blobstore::DiskBlobStore,
        root: impl Into<std::path::PathBuf>,
    ) -> crate::error::Result<Self> {
        let root = root.into();
        let mut remote = Self::with_manifest_dir(store, root.clone())?;
        remote.load_blobs_from_dir(&root)?;
        remote.blob_dir = Some(root);
        Ok(remote)
    }

    /// Configure a peer [`crate::node::SyncNode`] target so missing blobs can
    /// be fetched on demand over `iroh_blobs::ALPN` with allowlist enforcement
    /// and full Bao Merkle verification.
    pub fn with_peer(mut self, node: crate::node::SyncNode, peer: iroh::EndpointId) -> Self {
        self.peer_source = Some(IrohPeerSource { node, peer });
        self
    }

    /// Access the underlying [`crate::blobstore::DiskBlobStore`].
    pub const fn blob_store(&self) -> &crate::blobstore::DiskBlobStore {
        &self.store
    }

    /// Access the plaintext `sha256 <-> blake3` [`DigestMappingTable`].
    pub const fn digest_map(&self) -> &DigestMappingTable {
        &self.digest_map
    }

    /// Persistent root directory when opened with [`Self::with_persistent_dir`]
    /// or [`Self::with_persistent_store`].
    pub fn persistent_dir(&self) -> Option<&std::path::Path> {
        self.blob_dir.as_deref()
    }

    fn allocate_blob_path(&self) -> std::path::PathBuf {
        let id = self
            .next_file_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.staging_root.path().join(format!("ca-blob-{id}.bin"))
    }

    fn resolve_stored_meta(
        &self,
        digest: &mneme_core::ContentDigest,
    ) -> crate::error::Result<Option<StoredBlobMeta>> {
        let key = super::blob_object_key(digest);
        {
            let guard = self.state.read().map_err(|_| {
                crate::error::Failure::InvalidConfig("iroh remote state lock poisoned".to_owned())
            })?;
            if let Some(meta) = guard.key_to_transport.get(&key) {
                return Ok(Some(*meta));
            }
        }
        Ok(self
            .digest_map
            .resolve_transport_hash(digest)?
            .map(|transport_hash| StoredBlobMeta {
                transport_hash,
                is_transformed: false,
            }))
    }

    fn persist_manifest_to_disk(
        &self,
        key: &str,
        encoded: &[u8],
    ) -> crate::error::Result<WriteOnceOutcome> {
        let Some(root) = &self.manifest_dir else {
            return Ok(WriteOnceOutcome::Created);
        };
        super::validate_remote_key(key)?;
        let path = root.join(key);
        write_atomic_write_once(&path, encoded)
    }

    fn load_blobs_from_dir(&self, root: &std::path::Path) -> crate::error::Result<()> {
        let blobs_dir = root.join("blobs");
        let blobs_meta = match std::fs::symlink_metadata(&blobs_dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(crate::error::Failure::Io(format!(
                    "stat persisted blob dir {}: {error}",
                    blobs_dir.display()
                )));
            }
        };
        if blobs_meta.file_type().is_symlink() || !blobs_meta.file_type().is_dir() {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "persisted blob root {} is not a regular directory",
                blobs_dir.display()
            )));
        }

        let mut loaded_count = 0_u64;
        for (alg_name, alg) in [
            ("blake3", mneme_core::HashAlgorithm::Blake3),
            ("sha256", mneme_core::HashAlgorithm::Sha256),
        ] {
            let alg_dir = blobs_dir.join(alg_name);
            let alg_meta = match std::fs::symlink_metadata(&alg_dir) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(crate::error::Failure::Io(format!(
                        "stat persisted blob alg dir {}: {error}",
                        alg_dir.display()
                    )));
                }
            };
            if alg_meta.file_type().is_symlink() || !alg_meta.file_type().is_dir() {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "persisted blob algorithm dir {} is not a regular directory",
                    alg_dir.display()
                )));
            }
            self.load_alg_blobs(&alg_dir, alg_name, alg, &mut loaded_count)?;
        }
        Ok(())
    }

    fn load_alg_blobs(
        &self,
        alg_dir: &std::path::Path,
        alg_name: &str,
        alg: mneme_core::HashAlgorithm,
        loaded_count: &mut u64,
    ) -> crate::error::Result<()> {
        let shard_entries = std::fs::read_dir(alg_dir).map_err(|error| {
            crate::error::Failure::Io(format!(
                "read persisted blob dir {}: {error}",
                alg_dir.display()
            ))
        })?;
        for shard_entry in shard_entries {
            let shard_entry = shard_entry.map_err(|error| {
                crate::error::Failure::Io(format!("iterate persisted blob shards: {error}"))
            })?;
            let shard_path = shard_entry.path();
            let shard_meta = std::fs::symlink_metadata(&shard_path).map_err(|error| {
                crate::error::Failure::Io(format!(
                    "stat persisted blob shard {}: {error}",
                    shard_path.display()
                ))
            })?;
            if shard_meta.file_type().is_symlink() {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "persisted blob shard {} is a symlink",
                    shard_path.display()
                )));
            }
            if !shard_meta.file_type().is_dir() {
                continue;
            }
            let shard_name = shard_entry
                .file_name()
                .to_str()
                .ok_or_else(|| {
                    crate::error::Failure::InvalidConfig(
                        "non-UTF-8 blob shard directory in persistent dir".to_owned(),
                    )
                })?
                .to_owned();
            super::validate_lower_hex(&shard_name, SHARD_PREFIX_LEN, "blob shard directory")?;
            self.load_shard_blobs(&shard_path, alg_name, alg, &shard_name, loaded_count)?;
        }
        Ok(())
    }

    fn load_shard_blobs(
        &self,
        shard_path: &std::path::Path,
        alg_name: &str,
        alg: mneme_core::HashAlgorithm,
        shard_name: &str,
        loaded_count: &mut u64,
    ) -> crate::error::Result<()> {
        let files = std::fs::read_dir(shard_path).map_err(|error| {
            crate::error::Failure::Io(format!(
                "read persisted blob shard {}: {error}",
                shard_path.display()
            ))
        })?;
        for file_entry in files {
            let file_entry = file_entry.map_err(|error| {
                crate::error::Failure::Io(format!("iterate persisted blob files: {error}"))
            })?;
            let file_path = file_entry.path();
            let file_meta = std::fs::symlink_metadata(&file_path).map_err(|error| {
                crate::error::Failure::Io(format!(
                    "stat persisted blob {}: {error}",
                    file_path.display()
                ))
            })?;
            if file_meta.file_type().is_symlink() {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "persisted blob {} is a symlink",
                    file_path.display()
                )));
            }
            if !file_meta.file_type().is_file() {
                continue;
            }
            let hex = file_entry
                .file_name()
                .to_str()
                .ok_or_else(|| {
                    crate::error::Failure::InvalidConfig(
                        "non-UTF-8 blob filename in persistent dir".to_owned(),
                    )
                })?
                .to_owned();
            if hex.starts_with('.') {
                continue;
            }
            super::validate_lower_hex(&hex, DIGEST_HEX_LEN, "persisted blob filename")?;
            if !hex.starts_with(shard_name) {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "persisted blob {} disagrees with shard directory {shard_name}",
                    file_path.display()
                )));
            }
            *loaded_count = loaded_count.saturating_add(1);
            if *loaded_count > MAX_IROH_REMOTE_BLOBS {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: *loaded_count,
                    limit_bytes: MAX_IROH_REMOTE_BLOBS,
                });
            }
            let key = format!("blobs/{alg_name}/{shard_name}/{hex}");
            super::validate_remote_key(&key)?;
            let digest_bytes = super::decode_hex_fixed::<BLAKE3_BYTES_LEN>(&hex)?;
            let digest = mneme_core::ContentDigest::from_parts(
                alg,
                mneme_core::EncodingProfile::RawBytesV1,
                mneme_core::ValueBoundary::SourceBytes,
                digest_bytes,
            )
            .map_err(|reason| {
                crate::error::Failure::Protocol(format!(
                    "construct content digest for persisted blob {key}: {reason}"
                ))
            })?;
            self.verify_and_register_persisted_blob(&digest, &key, &file_path)?;
        }
        Ok(())
    }

    fn verify_and_register_persisted_blob(
        &self,
        digest: &mneme_core::ContentDigest,
        key: &str,
        file_path: &std::path::Path,
    ) -> crate::error::Result<()> {
        let probed = probe_persisted_blob(digest, file_path)?;
        let (registered_hash, registered_size) = self
            .store
            .register_staged_file(file_path.to_path_buf(), MAX_STAGED_BLOB_BYTES)?;
        if registered_hash.as_bytes() != &probed.blake3_bytes
            || registered_size != probed.total_bytes
        {
            return Err(crate::error::Failure::VerificationFailed(format!(
                "persisted blob {} changed concurrently during verification",
                digest.to_hex()
            )));
        }
        if probed.content_matches && digest.algorithm() == mneme_core::HashAlgorithm::Sha256 {
            self.digest_map
                .insert_sha256_mapping(*digest.as_bytes(), registered_hash)?;
        }
        let is_zero_translation_blake3 =
            digest.algorithm() == mneme_core::HashAlgorithm::Blake3 && probed.content_matches;
        if !is_zero_translation_blake3 {
            let mut guard = self.state.write().map_err(|_| {
                crate::error::Failure::InvalidConfig("iroh remote state lock poisoned".to_owned())
            })?;
            let is_new_key = !guard.key_to_transport.contains_key(key);
            if is_new_key && guard.key_to_transport.len() as u64 >= MAX_IROH_REMOTE_BLOBS {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: (guard.key_to_transport.len() as u64).saturating_add(1),
                    limit_bytes: MAX_IROH_REMOTE_BLOBS,
                });
            }
            guard.key_to_transport.insert(
                key.to_owned(),
                StoredBlobMeta {
                    transport_hash: registered_hash,
                    is_transformed: !probed.content_matches,
                },
            );
        }
        Ok(())
    }
}

impl super::CaRemote for IrohBlobsRemote {
    fn has_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
    ) -> super::BoxRemoteFuture<'a, bool> {
        Box::pin(async move {
            let Some(meta) = self.resolve_stored_meta(digest)? else {
                return Ok(false);
            };
            Ok(self.store.lookup(meta.transport_hash).is_some())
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
            let actual_bytes = bytes.len() as u64;
            if actual_bytes > MAX_STAGED_BLOB_BYTES {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes,
                    limit_bytes: MAX_STAGED_BLOB_BYTES,
                });
            }

            let existing_meta = {
                let guard = self.state.read().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                guard.key_to_transport.get(&key).copied()
            };
            if let Some(meta) = existing_meta
                && self.store.lookup(meta.transport_hash).is_some()
            {
                return Ok(super::PutBlobDisposition::AlreadyPresent);
            }

            let transport_hash = iroh_blobs::Hash::from_bytes(*blake3::hash(bytes).as_bytes());
            let is_untransformed = digest.algorithm().hash_bytes(bytes) == *digest.as_bytes();
            let is_zero_translation_blake3 =
                digest.algorithm() == mneme_core::HashAlgorithm::Blake3 && is_untransformed;
            if is_zero_translation_blake3 && self.store.lookup(transport_hash).is_some() {
                return Ok(super::PutBlobDisposition::AlreadyPresent);
            }

            if !is_zero_translation_blake3 {
                let guard = self.state.read().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                let is_new_key = !guard.key_to_transport.contains_key(&key);
                if is_new_key && guard.key_to_transport.len() as u64 >= MAX_IROH_REMOTE_BLOBS {
                    return Err(crate::error::Failure::SizeLimitExceeded {
                        actual_bytes: (guard.key_to_transport.len() as u64).saturating_add(1),
                        limit_bytes: MAX_IROH_REMOTE_BLOBS,
                    });
                }
            }

            let staged_path = if let Some(blob_root) = &self.blob_dir {
                let persistent_path = blob_root.join(&key);
                match write_atomic_write_once(&persistent_path, bytes)? {
                    WriteOnceOutcome::AlreadyExists => {
                        self.verify_and_register_persisted_blob(digest, &key, &persistent_path)?;
                        return Ok(super::PutBlobDisposition::AlreadyPresent);
                    }
                    WriteOnceOutcome::Created => persistent_path,
                }
            } else {
                let ephemeral_path = self.allocate_blob_path();
                if let Err(error) = write_synced_blob(&ephemeral_path, bytes) {
                    let _removed = std::fs::remove_file(&ephemeral_path).is_ok();
                    return Err(error);
                }
                ephemeral_path
            };
            let registered_hash = match self
                .store
                .register_staged_file(staged_path.clone(), MAX_STAGED_BLOB_BYTES)
            {
                Ok((hash, _)) => hash,
                Err(error) => {
                    let _removed = std::fs::remove_file(&staged_path).is_ok();
                    return Err(error);
                }
            };

            if is_untransformed && digest.algorithm() == mneme_core::HashAlgorithm::Sha256 {
                self.digest_map
                    .insert_sha256_mapping(*digest.as_bytes(), registered_hash)?;
            }
            if !is_zero_translation_blake3 {
                let mut guard = self.state.write().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                guard.key_to_transport.insert(
                    key,
                    StoredBlobMeta {
                        transport_hash: registered_hash,
                        is_transformed: !is_untransformed,
                    },
                );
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
            let Some(meta) = self.resolve_stored_meta(digest)? else {
                return Err(crate::error::Failure::Protocol(format!(
                    "blob {} has no known transport hash in iroh-blobs remote",
                    digest.to_hex()
                )));
            };
            if let Some(entry) = self.store.lookup(meta.transport_hash) {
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
                verify_fetched_blob_hashes(digest, meta, &bytes)?;
                return Ok(bytes);
            }
            if let Some(peer_source) = &self.peer_source {
                if !peer_source.node.allowlist().is_allowed(peer_source.peer) {
                    return Err(crate::error::Failure::UnauthorizedPeer(
                        peer_source.peer.to_string(),
                    ));
                }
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
                let extra_hash_alg = if !meta.is_transformed
                    && digest.algorithm() == mneme_core::HashAlgorithm::Sha256
                {
                    Some(mneme_core::HashAlgorithm::Sha256)
                } else {
                    None
                };
                let downloaded = crate::blobstore::download_blob_to_file(
                    &conn,
                    meta.transport_hash,
                    max_bytes,
                    &target_path,
                    extra_hash_alg,
                )
                .await?;
                if extra_hash_alg.is_some()
                    && downloaded.extra_digest.as_ref() != Some(digest.as_bytes())
                {
                    let _removed = std::fs::remove_file(&target_path).is_ok();
                    return Err(crate::error::Failure::VerificationFailed(format!(
                        "downloaded legacy SHA-256 blob {} failed SHA-256 verification",
                        digest.to_hex()
                    )));
                }
                let bytes = match std::fs::read(&target_path) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let _removed = std::fs::remove_file(&target_path).is_ok();
                        return Err(crate::error::Failure::Io(format!(
                            "read downloaded iroh blob: {error}"
                        )));
                    }
                };
                if let Err(error) = verify_fetched_blob_hashes(digest, meta, &bytes) {
                    let _removed = std::fs::remove_file(&target_path).is_ok();
                    return Err(error);
                }
                if let Some(blob_root) = &self.blob_dir {
                    let key = super::blob_object_key(digest);
                    super::validate_remote_key(&key)?;
                    let persistent_path = blob_root.join(&key);
                    let write_result = write_atomic_write_once(&persistent_path, &bytes);
                    let _removed = std::fs::remove_file(&target_path).is_ok();
                    match write_result? {
                        WriteOnceOutcome::AlreadyExists => {
                            self.verify_and_register_persisted_blob(
                                digest,
                                &key,
                                &persistent_path,
                            )?;
                        }
                        WriteOnceOutcome::Created => {
                            let (registered_hash, _) = match self.store.register_staged_file(
                                persistent_path.clone(),
                                downloaded.byte_length,
                            ) {
                                Ok(pair) => pair,
                                Err(error) => {
                                    let _removed = std::fs::remove_file(&persistent_path).is_ok();
                                    return Err(error);
                                }
                            };
                            let is_untransformed =
                                digest.algorithm().hash_bytes(&bytes) == *digest.as_bytes();
                            let is_zero_translation_blake3 = digest.algorithm()
                                == mneme_core::HashAlgorithm::Blake3
                                && is_untransformed;
                            if is_untransformed
                                && digest.algorithm() == mneme_core::HashAlgorithm::Sha256
                            {
                                self.digest_map
                                    .insert_sha256_mapping(*digest.as_bytes(), registered_hash)?;
                            }
                            if !is_zero_translation_blake3 {
                                let mut guard = self.state.write().map_err(|_| {
                                    crate::error::Failure::InvalidConfig(
                                        "iroh remote state lock poisoned".to_owned(),
                                    )
                                })?;
                                let is_new_key = !guard.key_to_transport.contains_key(&key);
                                if is_new_key
                                    && guard.key_to_transport.len() as u64 >= MAX_IROH_REMOTE_BLOBS
                                {
                                    return Err(crate::error::Failure::SizeLimitExceeded {
                                        actual_bytes: (guard.key_to_transport.len() as u64)
                                            .saturating_add(1),
                                        limit_bytes: MAX_IROH_REMOTE_BLOBS,
                                    });
                                }
                                guard.key_to_transport.insert(
                                    key,
                                    StoredBlobMeta {
                                        transport_hash: registered_hash,
                                        is_transformed: !is_untransformed,
                                    },
                                );
                            }
                        }
                    }
                } else if let Err(error) = self
                    .store
                    .register_staged_file(target_path.clone(), downloaded.byte_length)
                {
                    let _removed = std::fs::remove_file(&target_path).is_ok();
                    return Err(error);
                }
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
            let encoded = serde_json::to_vec_pretty(manifest).map_err(|error| {
                crate::error::Failure::Protocol(format!("encode remote manifest: {error}"))
            })?;
            if encoded.len() as u64 > super::MAX_REMOTE_MANIFEST_BYTES {
                return Err(crate::error::Failure::SizeLimitExceeded {
                    actual_bytes: encoded.len() as u64,
                    limit_bytes: super::MAX_REMOTE_MANIFEST_BYTES,
                });
            }
            {
                let mut guard = self.state.write().map_err(|_| {
                    crate::error::Failure::InvalidConfig(
                        "iroh remote state lock poisoned".to_owned(),
                    )
                })?;
                if let Some(existing) = guard.manifests.get(&key) {
                    return manifest.verify_idempotent_match(existing);
                }
                if guard.manifests.len() as u64 >= super::MAX_REMOTE_MANIFEST_LIST {
                    return Err(crate::error::Failure::SizeLimitExceeded {
                        actual_bytes: (guard.manifests.len() as u64).saturating_add(1),
                        limit_bytes: super::MAX_REMOTE_MANIFEST_LIST,
                    });
                }
                match self.persist_manifest_to_disk(&key, &encoded)? {
                    WriteOnceOutcome::Created => {
                        guard.manifests.insert(key, manifest.clone());
                    }
                    WriteOnceOutcome::AlreadyExists => {
                        let root = self.manifest_dir.as_ref().ok_or_else(|| {
                            crate::error::Failure::InvalidConfig(
                                "manifest write-once conflict without manifest_dir".to_owned(),
                            )
                        })?;
                        let existing = read_persisted_manifest_file(
                            &root.join(&key),
                            &manifest.vault_id,
                            &key,
                        )?;
                        manifest.verify_idempotent_match(&existing)?;
                        guard.manifests.insert(key, existing);
                    }
                }
            }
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
            if manifest.vault_id != vault_id || manifest.object_key()? != key {
                return Err(crate::error::Failure::VerificationFailed(format!(
                    "iroh-blobs manifest payload identity disagrees with requested key {key}"
                )));
            }
            Ok(manifest)
        })
    }
}

fn verify_fetched_blob_hashes(
    digest: &mneme_core::ContentDigest,
    meta: StoredBlobMeta,
    bytes: &[u8],
) -> crate::error::Result<()> {
    let actual_blake3 = blake3::hash(bytes);
    if actual_blake3.as_bytes() != meta.transport_hash.as_bytes() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "iroh-blobs payload BLAKE3 mismatch for {}",
            digest.to_hex()
        )));
    }
    if !meta.is_transformed
        && digest.algorithm() == mneme_core::HashAlgorithm::Sha256
        && digest.algorithm().hash_bytes(bytes) != *digest.as_bytes()
    {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "iroh-blobs legacy SHA-256 payload mismatch for {}",
            digest.to_hex()
        )));
    }
    Ok(())
}

fn load_manifests_from_dir(
    manifest_root: &std::path::Path,
) -> crate::error::Result<std::collections::BTreeMap<String, super::SignedRemoteManifest>> {
    let mut manifests = std::collections::BTreeMap::new();
    let manifests_dir = manifest_root.join("manifests");
    if !manifests_dir.exists() {
        return Ok(manifests);
    }
    let vault_entries = std::fs::read_dir(&manifests_dir).map_err(|error| {
        crate::error::Failure::Io(format!(
            "read manifest directory {}: {error}",
            manifests_dir.display()
        ))
    })?;
    for vault_entry in vault_entries {
        let vault_entry = vault_entry.map_err(|error| {
            crate::error::Failure::Io(format!("iterate manifest vault dir: {error}"))
        })?;
        let vault_path = vault_entry.path();
        if !vault_path.is_dir() {
            continue;
        }
        let vault_name = vault_entry.file_name();
        let vault_id = vault_name.to_str().ok_or_else(|| {
            crate::error::Failure::InvalidConfig(
                "non-UTF-8 vault directory under manifest_root".to_owned(),
            )
        })?;
        super::validate_vault_id(vault_id)?;
        load_vault_manifests(&vault_path, vault_id, &mut manifests)?;
    }
    Ok(manifests)
}

fn load_vault_manifests(
    vault_path: &std::path::Path,
    vault_id: &str,
    manifests: &mut std::collections::BTreeMap<String, super::SignedRemoteManifest>,
) -> crate::error::Result<()> {
    let file_entries = std::fs::read_dir(vault_path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "read vault manifest dir {}: {error}",
            vault_path.display()
        ))
    })?;
    for file_entry in file_entries {
        let file_entry = file_entry.map_err(|error| {
            crate::error::Failure::Io(format!("iterate vault manifest files: {error}"))
        })?;
        let file_path = file_entry.path();
        let metadata = std::fs::symlink_metadata(&file_path).map_err(|error| {
            crate::error::Failure::Io(format!(
                "stat manifest file {}: {error}",
                file_path.display()
            ))
        })?;
        if !metadata.is_file() {
            continue;
        }
        let file_name = file_entry.file_name();
        let name_str = file_name.to_str().ok_or_else(|| {
            crate::error::Failure::InvalidConfig("non-UTF-8 manifest filename".to_owned())
        })?;
        if !name_str.ends_with(".json") {
            continue;
        }
        if metadata.len() > super::MAX_REMOTE_MANIFEST_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: metadata.len(),
                limit_bytes: super::MAX_REMOTE_MANIFEST_BYTES,
            });
        }
        if manifests.len() as u64 >= super::MAX_REMOTE_MANIFEST_LIST {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: (manifests.len() as u64).saturating_add(1),
                limit_bytes: super::MAX_REMOTE_MANIFEST_LIST,
            });
        }
        let key = format!("manifests/{vault_id}/{name_str}");
        let _ = super::parse_manifest_summary_key(vault_id, &key)?;
        let manifest = read_persisted_manifest_file(&file_path, vault_id, &key)?;
        manifests.insert(key, manifest);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteOnceOutcome {
    Created,
    AlreadyExists,
}

struct ProbedBlob {
    blake3_bytes: [u8; BLAKE3_BYTES_LEN],
    total_bytes: u64,
    content_matches: bool,
}

fn read_persisted_manifest_file(
    file_path: &std::path::Path,
    vault_id: &str,
    key: &str,
) -> crate::error::Result<super::SignedRemoteManifest> {
    let metadata = std::fs::symlink_metadata(file_path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "stat persisted manifest {}: {error}",
            file_path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "persisted manifest {} is not a regular file",
            file_path.display()
        )));
    }
    if metadata.len() > super::MAX_REMOTE_MANIFEST_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: metadata.len(),
            limit_bytes: super::MAX_REMOTE_MANIFEST_BYTES,
        });
    }
    let raw = std::fs::read(file_path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "read persisted manifest {}: {error}",
            file_path.display()
        ))
    })?;
    if raw.len() as u64 > super::MAX_REMOTE_MANIFEST_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: raw.len() as u64,
            limit_bytes: super::MAX_REMOTE_MANIFEST_BYTES,
        });
    }
    let manifest: super::SignedRemoteManifest = serde_json::from_slice(&raw).map_err(|error| {
        crate::error::Failure::Protocol(format!("parse persisted manifest {key}: {error}"))
    })?;
    if manifest.vault_id != vault_id || manifest.object_key()? != key {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "persisted manifest {key} disagrees with its vault/key identity"
        )));
    }
    Ok(manifest)
}

fn probe_persisted_blob(
    digest: &mneme_core::ContentDigest,
    file_path: &std::path::Path,
) -> crate::error::Result<ProbedBlob> {
    let symlink_meta = std::fs::symlink_metadata(file_path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "stat persisted blob {}: {error}",
            file_path.display()
        ))
    })?;
    if symlink_meta.file_type().is_symlink() || !symlink_meta.file_type().is_file() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "persisted blob {} is not a regular file",
            file_path.display()
        )));
    }
    if symlink_meta.len() > MAX_STAGED_BLOB_BYTES {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes: symlink_meta.len(),
            limit_bytes: MAX_STAGED_BLOB_BYTES,
        });
    }

    let mut file = std::fs::File::open(file_path).map_err(|error| {
        crate::error::Failure::Io(format!(
            "open persisted blob {}: {error}",
            file_path.display()
        ))
    })?;
    let opened_meta = file.metadata().map_err(|error| {
        crate::error::Failure::Io(format!(
            "fstat persisted blob {}: {error}",
            file_path.display()
        ))
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "persisted blob {} is not a regular file",
            file_path.display()
        )));
    }

    let mut buf = vec![0_u8; STREAM_HASH_BUF_BYTES];
    let mut prefix = [0_u8; CODEC_MAGIC_LEN];
    let mut prefix_len = 0_usize;
    let mut total_bytes = 0_u64;
    let mut blake3_hasher = blake3::Hasher::new();
    let mut sha256_hasher =
        (digest.algorithm() == mneme_core::HashAlgorithm::Sha256).then(sha2::Sha256::new);

    loop {
        let read = file.read(&mut buf).map_err(|error| {
            crate::error::Failure::Io(format!(
                "read persisted blob {}: {error}",
                file_path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read as u64);
        if total_bytes > MAX_STAGED_BLOB_BYTES {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: total_bytes,
                limit_bytes: MAX_STAGED_BLOB_BYTES,
            });
        }
        let chunk = &buf[..read];
        if prefix_len < CODEC_MAGIC_LEN {
            let take = (CODEC_MAGIC_LEN - prefix_len).min(read);
            prefix[prefix_len..prefix_len + take].copy_from_slice(&chunk[..take]);
            prefix_len += take;
        }
        blake3_hasher.update(chunk);
        if let Some(hasher) = &mut sha256_hasher {
            hasher.update(chunk);
        }
    }

    let blake3_bytes = *blake3_hasher.finalize().as_bytes();
    let is_transformed_frame = prefix_len == CODEC_MAGIC_LEN
        && (&prefix == super::codec::ENCRYPTED_BLOB_MAGIC
            || &prefix == super::codec::COMPRESSED_BLOB_MAGIC);
    let content_matches = match digest.algorithm() {
        mneme_core::HashAlgorithm::Blake3 => blake3_bytes == *digest.as_bytes(),
        mneme_core::HashAlgorithm::Sha256 => sha256_hasher
            .map(|hasher| hasher.finalize().as_slice() == digest.as_bytes())
            .unwrap_or(false),
    };
    if !is_transformed_frame && !content_matches {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "persisted {} blob {} failed content digest verification",
            digest.algorithm().symbol(),
            digest.to_hex()
        )));
    }
    Ok(ProbedBlob {
        blake3_bytes,
        total_bytes,
        content_matches,
    })
}

fn write_atomic_write_once(
    path: &std::path::Path,
    bytes: &[u8],
) -> crate::error::Result<WriteOnceOutcome> {
    let parent = path.parent().ok_or_else(|| {
        crate::error::Failure::InvalidConfig(format!(
            "persisted path {} has no parent directory",
            path.display()
        ))
    })?;
    std::fs::create_dir_all(parent).map_err(|error| {
        crate::error::Failure::Io(format!(
            "create persisted dir {}: {error}",
            parent.display()
        ))
    })?;
    let mut temp = tempfile::Builder::new()
        .prefix(".mneme-iroh-tmp-")
        .tempfile_in(parent)
        .map_err(|error| {
            crate::error::Failure::Io(format!("create tempfile in {}: {error}", parent.display()))
        })?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|error| {
            crate::error::Failure::Io(format!("write persisted file {}: {error}", path.display()))
        })?;
    match temp.persist_noclobber(path) {
        Ok(_) => {
            #[cfg(unix)]
            std::fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|error| {
                    crate::error::Failure::Io(format!(
                        "sync persisted directory {}: {error}",
                        parent.display()
                    ))
                })?;
            Ok(WriteOnceOutcome::Created)
        }
        Err(persist_error) if persist_error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(WriteOnceOutcome::AlreadyExists)
        }
        Err(persist_error) => Err(crate::error::Failure::Io(format!(
            "persist write-once {}: {}",
            path.display(),
            persist_error.error
        ))),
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

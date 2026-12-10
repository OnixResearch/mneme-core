//! Pluggable content-addressed remote (`CaRemote`) abstraction, canonical CA
//! object layout, signed remote manifests, client-side AEAD/Zstd blob
//! transforms, archival push/restore, and lazy hydration.
//!
//! Remotes store ONLY immutable content-addressed blobs (`blobs/<alg>/<ab>/<hex>`)
//! and versioned Ed25519-signed manifests (`manifests/<vault_id>/<seq>-<rev>.json`).
//! Live SQLite ledgers (`ledger.sqlite3`, `-wal`, `-shm`) are explicitly
//! forbidden at the key-validation boundary and are never uploaded or copied.

pub mod archive;
pub mod codec;
#[cfg(feature = "iroh-blobs-remote")]
pub mod iroh;
#[cfg(feature = "s3")]
pub mod s3;

pub use archive::{
    ArchivePushReport, ArchivePushRequest, ArchiveRestoreReport, ArchiveRestoreRequest,
    HydratedBlob, HydratedBlobSource, hydrate_blob_with_fallback, push_workspace_archive,
    restore_workspace_archive,
};
pub use codec::{
    BlobTransformConfig, COMPRESSED_BLOB_MAGIC, DEFAULT_MAX_DECOMPRESSED_BYTES,
    ENCRYPTED_BLOB_MAGIC, RemoteEncryptionKey, decode_remote_blob, encode_remote_blob,
};
#[cfg(feature = "iroh-blobs-remote")]
pub use iroh::{DigestMappingTable, IrohBlobsRemote};
#[cfg(feature = "s3")]
pub use s3::{DEFAULT_S3_TIMEOUT_SECS, S3CaRemote, S3Credentials, S3RemoteConfig};

/// Schema identifier for versioned [`SignedRemoteManifest`] documents.
pub const REMOTE_MANIFEST_SCHEMA: &str = "mneme.ca-remote-manifest/v1";
/// Maximum serialized byte length accepted for one [`SignedRemoteManifest`] (4 MiB).
pub const MAX_REMOTE_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum byte length for one `vault_id` segment.
pub const MAX_REMOTE_VAULT_ID_BYTES: u64 = 128;
/// Maximum byte length for one canonical CA remote object key.
pub const MAX_REMOTE_KEY_BYTES: u64 = 512;
/// Maximum number of blob entries permitted inside one [`SignedRemoteManifest`].
pub const MAX_REMOTE_MANIFEST_BLOBS: u64 = 100_000;
/// Maximum number of manifest summaries returned by one `list_manifests` scan.
pub const MAX_REMOTE_MANIFEST_LIST: u64 = 10_000;

const REMOTE_MANIFEST_SIGNING_DOMAIN: &[u8] = b"mneme.ca-remote-manifest.v1\0";
const BLAKE3_HEX_LEN: usize = 64;
const SIGNATURE_BYTES_LEN: usize = 64;
const SHARD_PREFIX_LEN: usize = 2;
const SEQUENCE_DIGITS_LEN: usize = 20;
const REVISION_HEX_LEN: usize = 32;
const ASCII_CONTROL_LIMIT: u8 = 0x20;
const ASCII_DEL: u8 = 0x7f;
const HEX_NIBBLE_SHIFT: u8 = 4;
const HEX_RADIX: u32 = 16;

/// Boxed `Send` future returned by [`CaRemote`] asynchronous operations.
pub type BoxRemoteFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<T>> + Send + 'a>>;

/// Outcome of a write-once [`CaRemote::put_blob`] upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutBlobDisposition {
    /// The blob did not exist on the remote and was newly written.
    Uploaded,
    /// The remote already held an immutable object at that content-addressed key.
    AlreadyPresent,
}

impl PutBlobDisposition {
    /// Stable lowercase label for telemetry and CLI output.
    pub const fn symbol(self) -> &'static str {
        match self {
            PutBlobDisposition::Uploaded => "uploaded",
            PutBlobDisposition::AlreadyPresent => "already-present",
        }
    }
}

/// Summary of one manifest object discovered by [`CaRemote::list_manifests`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RemoteManifestSummary {
    pub sequence: u64,
    pub revision_hex: String,
    pub vault_id: String,
    pub key: String,
}

/// One content-addressed blob descriptor embedded inside [`SignedRemoteManifest`].
///
/// Legacy SHA-256 blobs record their companion `blake3_digest` so `iroh-blobs`
/// adapters can map `sha256 <-> blake3` deterministically, whereas native
/// BLAKE3 blobs remain zero-translation (`blake3_digest == None`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RemoteBlobEntry {
    #[serde(with = "content_digest_serde")]
    pub digest: mneme_core::ContentDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3_digest: Option<String>,
    pub media_type: String,
    pub size_bytes: u64,
    pub transformed: bool,
}

/// Versioned, Ed25519-signed remote manifest binding one archived workspace
/// snapshot, its portable `mneme exchange` bundle, its suppression ledger, and
/// every referenced source blob.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedRemoteManifest {
    pub schema: String,
    pub vault_id: String,
    pub scope: String,
    pub sequence: u64,
    #[serde(with = "workspace_revision_serde")]
    pub revision: mneme_core::WorkspaceRevisionId,
    pub eligibility_generation: u64,
    pub manifest_digest: String,
    #[serde(with = "content_digest_serde")]
    pub exchange_bundle_digest: mneme_core::ContentDigest,
    #[serde(with = "content_digest_serde")]
    pub suppression_ledger_digest: mneme_core::ContentDigest,
    pub blob_entries: Vec<RemoteBlobEntry>,
    pub signer: ::iroh::EndpointId,
    pub issued_at_unix_secs: u64,
    pub signature_hex: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalManifestPayload<'a> {
    schema: &'a str,
    vault_id: &'a str,
    scope: &'a str,
    sequence: u64,
    revision: String,
    eligibility_generation: u64,
    exchange_bundle_digest: crate::protocol::WireDigest,
    suppression_ledger_digest: crate::protocol::WireDigest,
    blob_entries: &'a [RemoteBlobEntry],
    signer: ::iroh::EndpointId,
    issued_at_unix_secs: u64,
}

impl SignedRemoteManifest {
    /// Compute the canonical remote object key for this manifest:
    /// `manifests/<vault_id>/<seq:020>-<rev-hex>.json`.
    pub fn object_key(&self) -> crate::error::Result<String> {
        manifest_object_key(&self.vault_id, self.sequence, &self.revision)
    }

    /// Populate `schema`, `signer`, `manifest_digest`, and Ed25519 `signature_hex`
    /// over the domain-separated canonical JSON payload.
    pub fn sign(&mut self, key: &::iroh::SecretKey) -> crate::error::Result<()> {
        self.schema = REMOTE_MANIFEST_SCHEMA.to_owned();
        self.signer = key.public();
        self.validate_structure()?;
        let canonical = self.canonical_payload_bytes()?;
        self.manifest_digest = blake3::hash(&canonical).to_hex().to_string();
        let signing_input = manifest_signing_input(&canonical);
        let signature = key.sign(&signing_input);
        self.signature_hex = encode_hex(&signature.to_bytes());
        Ok(())
    }

    /// Fail-closed verification of schema, fields, trusted signer membership,
    /// `manifest_digest`, and Ed25519 signature.
    pub fn verify(
        &self,
        trusted_signers: &std::collections::BTreeSet<::iroh::EndpointId>,
    ) -> crate::error::Result<()> {
        if self.schema != REMOTE_MANIFEST_SCHEMA {
            return Err(crate::error::Failure::Protocol(format!(
                "unsupported remote manifest schema {}",
                self.schema
            )));
        }
        self.validate_structure()?;
        if !trusted_signers.contains(&self.signer) {
            return Err(crate::error::Failure::UnauthorizedPeer(
                self.signer.to_string(),
            ));
        }
        let canonical = self.canonical_payload_bytes()?;
        let expected_digest = blake3::hash(&canonical).to_hex().to_string();
        if self.manifest_digest != expected_digest {
            return Err(crate::error::Failure::VerificationFailed(
                "remote manifest digest does not match canonical signed payload".to_owned(),
            ));
        }
        let sig_bytes = decode_hex_fixed::<SIGNATURE_BYTES_LEN>(&self.signature_hex)?;
        let signature = ::iroh::Signature::from_bytes(&sig_bytes);
        let signing_input = manifest_signing_input(&canonical);
        self.signer
            .verify(&signing_input, &signature)
            .map_err(|_| {
                crate::error::Failure::CapabilityDenied(format!(
                    "invalid Ed25519 signature on remote manifest from {}",
                    self.signer
                ))
            })?;
        Ok(())
    }

    /// Whether `self` and `other` describe the exact same logical archived
    /// revision from the same signer, ignoring `issued_at_unix_secs` and the
    /// `manifest_digest` / `signature_hex` derived from it.
    pub fn matches_logical_revision(&self, other: &Self) -> bool {
        self.schema == other.schema
            && self.vault_id == other.vault_id
            && self.scope == other.scope
            && self.sequence == other.sequence
            && self.revision == other.revision
            && self.eligibility_generation == other.eligibility_generation
            && self.exchange_bundle_digest == other.exchange_bundle_digest
            && self.suppression_ledger_digest == other.suppression_ledger_digest
            && self.blob_entries == other.blob_entries
            && self.signer == other.signer
    }

    /// Verify that `existing` (already stored on a remote) and `self` are both
    /// cryptographically valid for `self.signer` and describe the exact same
    /// logical revision.
    ///
    /// Fails closed on different/untrusted signers, tampered digests or
    /// signatures, or any conflicting logical field (`vault_id`, `scope`,
    /// `sequence`, `revision`, `eligibility_generation`,
    /// `exchange_bundle_digest`, `suppression_ledger_digest`, or
    /// `blob_entries`).
    pub fn verify_idempotent_match(&self, existing: &Self) -> crate::error::Result<()> {
        let mut expected_signer = std::collections::BTreeSet::new();
        expected_signer.insert(self.signer);
        self.verify(&expected_signer)?;
        existing.verify(&expected_signer)?;
        if !self.matches_logical_revision(existing) {
            return Err(crate::error::Failure::Protocol(format!(
                "conflicting manifest already exists at {}",
                self.object_key()?
            )));
        }
        Ok(())
    }

    fn validate_structure(&self) -> crate::error::Result<()> {
        validate_vault_id(&self.vault_id)?;
        let _ = crate::protocol::parse_scope_id(&self.scope)?;
        let _ = self.object_key()?;
        if self.eligibility_generation == 0 {
            return Err(crate::error::Failure::Protocol(
                "remote manifest eligibility_generation must be >= 1".to_owned(),
            ));
        }
        if self.blob_entries.len() as u64 > MAX_REMOTE_MANIFEST_BLOBS {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes: self.blob_entries.len() as u64,
                limit_bytes: MAX_REMOTE_MANIFEST_BLOBS,
            });
        }
        for entry in &self.blob_entries {
            if entry.media_type.is_empty()
                || entry
                    .media_type
                    .bytes()
                    .any(|byte| byte < ASCII_CONTROL_LIMIT || byte == ASCII_DEL)
            {
                return Err(crate::error::Failure::Protocol(
                    "remote manifest blob entry has invalid media_type".to_owned(),
                ));
            }
            if let Some(blake3_hex) = &entry.blake3_digest {
                validate_lower_hex(blake3_hex, BLAKE3_HEX_LEN, "blake3_digest")?;
            }
        }
        Ok(())
    }

    fn canonical_payload_bytes(&self) -> crate::error::Result<Vec<u8>> {
        let payload = CanonicalManifestPayload {
            schema: &self.schema,
            vault_id: &self.vault_id,
            scope: &self.scope,
            sequence: self.sequence,
            revision: self.revision.to_hex(),
            eligibility_generation: self.eligibility_generation,
            exchange_bundle_digest: crate::protocol::WireDigest::from_digest(
                self.exchange_bundle_digest,
            ),
            suppression_ledger_digest: crate::protocol::WireDigest::from_digest(
                self.suppression_ledger_digest,
            ),
            blob_entries: &self.blob_entries,
            signer: self.signer,
            issued_at_unix_secs: self.issued_at_unix_secs,
        };
        serde_json::to_vec(&payload).map_err(|error| {
            crate::error::Failure::Protocol(format!("encode canonical remote manifest: {error}"))
        })
    }
}

/// Pluggable content-addressed remote storage boundary for encrypted S3,
/// `iroh-blobs`, and future CA backends.
pub trait CaRemote: Send + Sync {
    /// Check whether the content-addressed blob for `digest` is present on the remote.
    fn has_blob<'a>(&'a self, digest: &'a mneme_core::ContentDigest) -> BoxRemoteFuture<'a, bool>;

    /// Upload `bytes` under the canonical key for `digest` with write-once semantics.
    fn put_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        bytes: &'a [u8],
    ) -> BoxRemoteFuture<'a, PutBlobDisposition>;

    /// Download raw stored bytes for `digest`, failing closed if the payload exceeds `max_bytes`.
    fn get_blob<'a>(
        &'a self,
        digest: &'a mneme_core::ContentDigest,
        max_bytes: u64,
    ) -> BoxRemoteFuture<'a, Vec<u8>>;

    /// List all remote manifests stored for `vault_id`, ordered deterministically.
    fn list_manifests<'a>(
        &'a self,
        vault_id: &'a str,
    ) -> BoxRemoteFuture<'a, Vec<RemoteManifestSummary>>;

    /// Upload a signed remote manifest under its canonical manifest key.
    fn put_manifest<'a>(&'a self, manifest: &'a SignedRemoteManifest) -> BoxRemoteFuture<'a, ()>;

    /// Fetch one signed remote manifest for `vault_id` at `key`.
    fn get_manifest<'a>(
        &'a self,
        vault_id: &'a str,
        key: &'a str,
    ) -> BoxRemoteFuture<'a, SignedRemoteManifest>;
}

/// Canonical content-addressed object key for `digest`:
/// `blobs/blake3/<ab>/<hex>` or `blobs/sha256/<ab>/<hex>`.
pub fn blob_object_key(digest: &mneme_core::ContentDigest) -> String {
    let hex = digest.to_hex();
    let shard = &hex[..SHARD_PREFIX_LEN];
    let algorithm = match digest.algorithm() {
        mneme_core::HashAlgorithm::Blake3 => "blake3",
        mneme_core::HashAlgorithm::Sha256 => "sha256",
    };
    format!("blobs/{algorithm}/{shard}/{hex}")
}

/// Validate a `vault_id` segment for safe canonical CA remote key construction.
pub fn validate_vault_id(vault_id: &str) -> crate::error::Result<()> {
    if vault_id.is_empty() || vault_id.len() as u64 > MAX_REMOTE_VAULT_ID_BYTES {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "vault_id must be 1..={MAX_REMOTE_VAULT_ID_BYTES} ASCII characters"
        )));
    }
    if vault_id == "." || vault_id == ".." || vault_id.contains("..") {
        return Err(crate::error::Failure::InvalidConfig(
            "vault_id must not contain path traversal segments".to_owned(),
        ));
    }
    if !vault_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(crate::error::Failure::InvalidConfig(
            "vault_id may only contain ASCII [a-zA-Z0-9._-]".to_owned(),
        ));
    }
    reject_forbidden_sqlite_name(vault_id)?;
    Ok(())
}

/// Canonical remote object key for a signed manifest:
/// `manifests/<vault_id>/<seq:020>-<rev-hex>.json`.
pub fn manifest_object_key(
    vault_id: &str,
    sequence: u64,
    revision: &mneme_core::WorkspaceRevisionId,
) -> crate::error::Result<String> {
    validate_vault_id(vault_id)?;
    let key = format!(
        "manifests/{vault_id}/{sequence:020}-{}.json",
        revision.to_hex()
    );
    validate_remote_key(&key)?;
    Ok(key)
}

/// Strictly validate any remote object key, rejecting path traversal, control
/// characters, backslashes, leading/trailing slashes, and any SQLite ledger,
/// WAL, or SHM path.
pub fn validate_remote_key(key: &str) -> crate::error::Result<()> {
    if key.is_empty() || key.len() as u64 > MAX_REMOTE_KEY_BYTES {
        return Err(crate::error::Failure::InvalidConfig(format!(
            "remote key must be 1..={MAX_REMOTE_KEY_BYTES} bytes"
        )));
    }
    if key.starts_with('/') || key.ends_with('/') || key.contains("//") {
        return Err(crate::error::Failure::InvalidConfig(
            "remote key must not contain leading, trailing, or empty path segments".to_owned(),
        ));
    }
    if key.contains('\\') || key.contains("..") {
        return Err(crate::error::Failure::InvalidConfig(
            "remote key must not contain backslashes or '..' traversal".to_owned(),
        ));
    }
    if key.bytes().any(|byte| {
        byte <= ASCII_CONTROL_LIMIT || byte == ASCII_DEL || matches!(byte, b'?' | b'#' | b'%')
    }) {
        return Err(crate::error::Failure::InvalidConfig(
            "remote key contains forbidden control, whitespace, or URL-special characters"
                .to_owned(),
        ));
    }
    reject_forbidden_sqlite_name(key)?;
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(crate::error::Failure::InvalidConfig(
                "remote key contains invalid path segment".to_owned(),
            ));
        }
        reject_forbidden_sqlite_name(segment)?;
    }
    Ok(())
}

/// Parse a canonical `manifests/<vault_id>/<seq:020>-<rev-hex>.json` key into a
/// [`RemoteManifestSummary`], verifying it belongs to `expected_vault_id`.
pub fn parse_manifest_summary_key(
    expected_vault_id: &str,
    key: &str,
) -> crate::error::Result<RemoteManifestSummary> {
    validate_vault_id(expected_vault_id)?;
    validate_remote_key(key)?;
    let prefix = format!("manifests/{expected_vault_id}/");
    let filename = key.strip_prefix(&prefix).ok_or_else(|| {
        crate::error::Failure::Protocol(format!(
            "manifest key does not belong to vault {expected_vault_id}"
        ))
    })?;
    if filename.contains('/') {
        return Err(crate::error::Failure::Protocol(
            "manifest key must not contain nested subdirectories".to_owned(),
        ));
    }
    let stem = filename.strip_suffix(".json").ok_or_else(|| {
        crate::error::Failure::Protocol("manifest key must end with .json".to_owned())
    })?;
    let (seq_text, rev_hex) = stem.split_once('-').ok_or_else(|| {
        crate::error::Failure::Protocol(
            "manifest filename must follow <seq:020>-<rev-hex>.json".to_owned(),
        )
    })?;
    if seq_text.len() != SEQUENCE_DIGITS_LEN || !seq_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::error::Failure::Protocol(
            "manifest sequence prefix must be 20 ASCII digits".to_owned(),
        ));
    }
    let sequence = seq_text.parse::<u64>().map_err(|_| {
        crate::error::Failure::Protocol("manifest sequence overflows u64".to_owned())
    })?;
    validate_lower_hex(rev_hex, REVISION_HEX_LEN, "revision_hex")?;
    let _ = mneme_core::WorkspaceRevisionId::from_hex(rev_hex).map_err(|reason| {
        crate::error::Failure::Protocol(format!("invalid manifest revision hex: {reason}"))
    })?;
    Ok(RemoteManifestSummary {
        sequence,
        revision_hex: rev_hex.to_owned(),
        vault_id: expected_vault_id.to_owned(),
        key: key.to_owned(),
    })
}

fn reject_forbidden_sqlite_name(value: &str) -> crate::error::Result<()> {
    let lower = value.to_ascii_lowercase();
    let is_forbidden = lower.contains("ledger.sqlite")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".sqlite-wal")
        || lower.ends_with(".sqlite-shm")
        || lower.ends_with(".sqlite3-wal")
        || lower.ends_with(".sqlite3-shm")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm");
    if is_forbidden {
        return Err(crate::error::Failure::InvalidConfig(
            "SQLite ledger, WAL, and SHM files are strictly forbidden on CA remotes".to_owned(),
        ));
    }
    Ok(())
}

fn manifest_signing_input(canonical_payload: &[u8]) -> Vec<u8> {
    let mut input =
        Vec::with_capacity(REMOTE_MANIFEST_SIGNING_DOMAIN.len() + canonical_payload.len());
    input.extend_from_slice(REMOTE_MANIFEST_SIGNING_DOMAIN);
    input.extend_from_slice(canonical_payload);
    input
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(HEX_DIGITS[usize::from(byte >> HEX_NIBBLE_SHIFT)] as char);
        out.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

pub(crate) fn decode_hex_fixed<const N: usize>(hex: &str) -> crate::error::Result<[u8; N]> {
    let expected_len = N.saturating_mul(2);
    validate_lower_hex(hex, expected_len, "hex field")?;
    let mut out = [0_u8; N];
    let raw = hex.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let pos = idx.saturating_mul(2);
        let hi = hex_nibble(raw[pos])?;
        let lo = hex_nibble(raw[pos + 1])?;
        *slot = (hi << HEX_NIBBLE_SHIFT) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> crate::error::Result<u8> {
    let ch = char::from(byte);
    let digit = ch.to_digit(HEX_RADIX).ok_or_else(|| {
        crate::error::Failure::Protocol("invalid hexadecimal character".to_owned())
    })?;
    u8::try_from(digit)
        .map_err(|_| crate::error::Failure::Protocol("hex digit out of range".to_owned()))
}

pub(crate) fn validate_lower_hex(
    hex: &str,
    expected_len: usize,
    label: &str,
) -> crate::error::Result<()> {
    if hex.len() != expected_len
        || !hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(crate::error::Failure::Protocol(format!(
            "{label} must be {expected_len} lowercase hex characters"
        )));
    }
    Ok(())
}

mod content_digest_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(
        digest: &mneme_core::ContentDigest,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde::Serialize::serialize(
            &crate::protocol::WireDigest::from_digest(*digest),
            serializer,
        )
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<mneme_core::ContentDigest, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = crate::protocol::WireDigest::deserialize(deserializer)?;
        wire.to_digest().map_err(serde::de::Error::custom)
    }
}

mod workspace_revision_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S>(
        revision: &mneme_core::WorkspaceRevisionId,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&revision.to_hex())
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<mneme_core::WorkspaceRevisionId, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex = String::deserialize(deserializer)?;
        mneme_core::WorkspaceRevisionId::from_hex(&hex).map_err(serde::de::Error::custom)
    }
}

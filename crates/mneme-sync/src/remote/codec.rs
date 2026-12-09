//! Client-side AEAD encryption (`XChaCha20Poly1305`) and optional bounded Zstd
//! text compression for content-addressed remote blobs.
//!
//! Wire formats:
//! - Encrypted (`MNCAENC1`): `b"MNCAENC1"` (8B) || `flags: u8` (1B) ||
//!   `nonce: [u8; 24]` (24B) || `ciphertext_and_tag` (>= 16B).
//!   AAD = `b"mneme.ca-blob.v1\0" || vault_id || b"\0" || "<alg>:<hex>" || b"\0" || [flags]`.
//! - Plaintext Zstd (`MNCAZST1`): `b"MNCAZST1"` (8B) || `zstd_bytes`.
//! - Untransformed plaintext: raw bytes.

use std::io::Read;

use chacha20poly1305::KeyInit;
use chacha20poly1305::aead::Aead;
use zeroize::Zeroize;

/// 8-byte wire magic prefix for client-side `XChaCha20Poly1305`-encrypted blobs.
pub const ENCRYPTED_BLOB_MAGIC: &[u8; 8] = b"MNCAENC1";
/// 8-byte wire magic prefix for plaintext Zstd-compressed blobs.
pub const COMPRESSED_BLOB_MAGIC: &[u8; 8] = b"MNCAZST1";
/// Default upper bound for bounded Zstd decompression (64 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

const BLOB_AAD_DOMAIN: &[u8] = b"mneme.ca-blob.v1\0";
const MAGIC_LEN: usize = 8;
const FLAGS_LEN: usize = 1;
const XCHACHA_NONCE_LEN: usize = 24;
const POLY1305_TAG_LEN: usize = 16;
const ENCRYPTED_HEADER_LEN: usize = MAGIC_LEN + FLAGS_LEN + XCHACHA_NONCE_LEN;
const MIN_ENCRYPTED_FRAME_LEN: usize = ENCRYPTED_HEADER_LEN + POLY1305_TAG_LEN;
const ENCRYPTION_KEY_LEN: usize = 32;
const FLAG_NONE: u8 = 0x00;
const FLAG_ZSTD_COMPRESSED: u8 = 0x01;
const ZSTD_LEVEL: i32 = 3;
const ZSTD_MIN_WINDOW_LOG: u32 = 10;
const ZSTD_MAX_WINDOW_LOG: u32 = 27;

/// 32-byte client-side AEAD key (`XChaCha20Poly1305`) zeroized on drop and
/// strictly redacted in `Debug` output.
#[derive(Clone)]
pub struct RemoteEncryptionKey {
    bytes: [u8; ENCRYPTION_KEY_LEN],
}

impl Drop for RemoteEncryptionKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for RemoteEncryptionKey {}

impl std::fmt::Debug for RemoteEncryptionKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RemoteEncryptionKey([REDACTED])")
    }
}

impl RemoteEncryptionKey {
    /// Construct a key from 32 raw bytes, rejecting the all-zero key.
    pub fn from_bytes(bytes: [u8; ENCRYPTION_KEY_LEN]) -> crate::error::Result<Self> {
        if bytes.iter().all(|&byte| byte == 0) {
            return Err(crate::error::Failure::InvalidConfig(
                "remote encryption key must not be all-zero".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Generate a fresh 32-byte key from the OS CSPRNG.
    pub fn generate() -> crate::error::Result<Self> {
        let mut bytes = [0_u8; ENCRYPTION_KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|error| {
            crate::error::Failure::CsprngUnavailable(format!(
                "generate remote encryption key: {error}"
            ))
        })?;
        Self::from_bytes(bytes)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; ENCRYPTION_KEY_LEN] {
        &self.bytes
    }
}

/// Transform policy governing client-side AEAD encryption and bounded Zstd
/// compression for remote CA blobs.
#[derive(Clone, Debug)]
pub struct BlobTransformConfig {
    pub encryption_key: Option<RemoteEncryptionKey>,
    pub zstd_for_text: bool,
    pub max_decompressed_bytes: u64,
}

impl Default for BlobTransformConfig {
    fn default() -> Self {
        Self {
            encryption_key: None,
            zstd_for_text: true,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }
}

impl BlobTransformConfig {
    /// Plaintext (unencrypted) transform config with optional text Zstd compression.
    pub fn plaintext() -> Self {
        Self::default()
    }

    /// Encrypted transform config using `XChaCha20Poly1305` plus text Zstd compression.
    pub fn encrypted(key: RemoteEncryptionKey) -> Self {
        Self {
            encryption_key: Some(key),
            zstd_for_text: true,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }
}

/// Verify `plaintext` matches `digest`, optionally compress `text/*` payloads
/// with Zstd when smaller, and optionally seal with `XChaCha20Poly1305`.
pub fn encode_remote_blob(
    vault_id: &str,
    digest: &mneme_core::ContentDigest,
    media_type: &str,
    plaintext: &[u8],
    config: &BlobTransformConfig,
) -> crate::error::Result<Vec<u8>> {
    super::validate_vault_id(vault_id)?;
    verify_plaintext_digest(digest, plaintext)?;

    let mut payload_is_compressed = false;
    let body: std::borrow::Cow<'_, [u8]> =
        if config.zstd_for_text && media_type.starts_with("text/") {
            let compressed = zstd::stream::encode_all(plaintext, ZSTD_LEVEL).map_err(|error| {
                crate::error::Failure::Io(format!("zstd compress remote blob: {error}"))
            })?;
            if compressed.len() < plaintext.len() {
                payload_is_compressed = true;
                std::borrow::Cow::Owned(compressed)
            } else {
                std::borrow::Cow::Borrowed(plaintext)
            }
        } else {
            std::borrow::Cow::Borrowed(plaintext)
        };

    if let Some(key) = &config.encryption_key {
        let flags = if payload_is_compressed {
            FLAG_ZSTD_COMPRESSED
        } else {
            FLAG_NONE
        };
        let mut nonce_bytes = [0_u8; XCHACHA_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|error| {
            crate::error::Failure::CsprngUnavailable(format!("generate XChaCha20 nonce: {error}"))
        })?;
        let aad = build_blob_aad(vault_id, digest, flags);
        let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.as_bytes().into());
        let ciphertext = cipher
            .encrypt(
                (&nonce_bytes).into(),
                chacha20poly1305::aead::Payload {
                    msg: body.as_ref(),
                    aad: &aad,
                },
            )
            .map_err(|_| {
                crate::error::Failure::VerificationFailed(
                    "AEAD encryption failed for remote blob".to_owned(),
                )
            })?;
        let mut framed = Vec::with_capacity(ENCRYPTED_HEADER_LEN.saturating_add(ciphertext.len()));
        framed.extend_from_slice(ENCRYPTED_BLOB_MAGIC);
        framed.push(flags);
        framed.extend_from_slice(&nonce_bytes);
        framed.extend_from_slice(&ciphertext);
        return Ok(framed);
    }

    if payload_is_compressed {
        return Ok(frame_plaintext_zstd(body.as_ref()));
    }
    if plaintext.starts_with(ENCRYPTED_BLOB_MAGIC) || plaintext.starts_with(COMPRESSED_BLOB_MAGIC) {
        let compressed = zstd::stream::encode_all(plaintext, ZSTD_LEVEL).map_err(|error| {
            crate::error::Failure::Io(format!("zstd escape magic-prefixed remote blob: {error}"))
        })?;
        return Ok(frame_plaintext_zstd(&compressed));
    }
    Ok(plaintext.to_vec())
}

/// Decode, authenticate, bounded-decompress, and digest-verify a remote blob.
///
/// When `config.encryption_key` is configured, plaintext or compressed-only
/// payloads are refused fail-closed to prevent downgrade attacks.
pub fn decode_remote_blob(
    vault_id: &str,
    expected_digest: &mneme_core::ContentDigest,
    stored_bytes: &[u8],
    config: &BlobTransformConfig,
) -> crate::error::Result<Vec<u8>> {
    super::validate_vault_id(vault_id)?;

    let plaintext = if let Some(key) = &config.encryption_key {
        decode_encrypted_frame(vault_id, expected_digest, stored_bytes, key, config)?
    } else if stored_bytes.starts_with(ENCRYPTED_BLOB_MAGIC) {
        return Err(crate::error::Failure::VerificationFailed(
            "remote blob is encrypted (MNCAENC1) but no encryption key is configured".to_owned(),
        ));
    } else if stored_bytes.starts_with(COMPRESSED_BLOB_MAGIC) {
        bounded_zstd_decompress(&stored_bytes[MAGIC_LEN..], config.max_decompressed_bytes)?
    } else {
        let actual_bytes = stored_bytes.len() as u64;
        if actual_bytes > config.max_decompressed_bytes {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes,
                limit_bytes: config.max_decompressed_bytes,
            });
        }
        stored_bytes.to_vec()
    };

    verify_plaintext_digest(expected_digest, &plaintext)?;
    Ok(plaintext)
}

fn decode_encrypted_frame(
    vault_id: &str,
    expected_digest: &mneme_core::ContentDigest,
    stored_bytes: &[u8],
    key: &RemoteEncryptionKey,
    config: &BlobTransformConfig,
) -> crate::error::Result<Vec<u8>> {
    if !stored_bytes.starts_with(ENCRYPTED_BLOB_MAGIC) {
        return Err(crate::error::Failure::VerificationFailed(
            "remote blob missing MNCAENC1 header; refusing plaintext downgrade".to_owned(),
        ));
    }
    if stored_bytes.len() < MIN_ENCRYPTED_FRAME_LEN {
        return Err(crate::error::Failure::VerificationFailed(
            "truncated MNCAENC1 encrypted remote blob".to_owned(),
        ));
    }
    let flags = stored_bytes[MAGIC_LEN];
    if (flags & !FLAG_ZSTD_COMPRESSED) != 0 {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "unsupported MNCAENC1 flags byte 0x{flags:02x}"
        )));
    }
    let nonce_start = MAGIC_LEN + FLAGS_LEN;
    let nonce_slice = &stored_bytes[nonce_start..ENCRYPTED_HEADER_LEN];
    let nonce_bytes: [u8; XCHACHA_NONCE_LEN] = nonce_slice.try_into().map_err(|_| {
        crate::error::Failure::VerificationFailed("invalid XChaCha20 nonce length".to_owned())
    })?;
    let ciphertext = &stored_bytes[ENCRYPTED_HEADER_LEN..];
    let aad = build_blob_aad(vault_id, expected_digest, flags);
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.as_bytes().into());
    let decrypted = cipher
        .decrypt(
            (&nonce_bytes).into(),
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            crate::error::Failure::VerificationFailed(
                "AEAD authentication failed for remote blob".to_owned(),
            )
        })?;
    if (flags & FLAG_ZSTD_COMPRESSED) != 0 {
        bounded_zstd_decompress(&decrypted, config.max_decompressed_bytes)
    } else {
        let actual_bytes = decrypted.len() as u64;
        if actual_bytes > config.max_decompressed_bytes {
            return Err(crate::error::Failure::SizeLimitExceeded {
                actual_bytes,
                limit_bytes: config.max_decompressed_bytes,
            });
        }
        Ok(decrypted)
    }
}

fn frame_plaintext_zstd(compressed: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(MAGIC_LEN.saturating_add(compressed.len()));
    framed.extend_from_slice(COMPRESSED_BLOB_MAGIC);
    framed.extend_from_slice(compressed);
    framed
}

fn bounded_zstd_decompress(compressed: &[u8], max_bytes: u64) -> crate::error::Result<Vec<u8>> {
    let mut decoder = zstd::stream::read::Decoder::new(compressed).map_err(|error| {
        crate::error::Failure::VerificationFailed(format!(
            "invalid zstd header in remote blob: {error}"
        ))
    })?;
    let window_log = zstd_window_log_for_limit(max_bytes);
    decoder.window_log_max(window_log).map_err(|error| {
        crate::error::Failure::VerificationFailed(format!(
            "configure zstd window_log_max({window_log}): {error}"
        ))
    })?;
    let limit_plus_one = max_bytes.saturating_add(1);
    let mut limited = decoder.take(limit_plus_one);
    let mut output = Vec::new();
    limited.read_to_end(&mut output).map_err(|error| {
        if error.to_string().contains("too much memory") {
            crate::error::Failure::SizeLimitExceeded {
                actual_bytes: limit_plus_one,
                limit_bytes: max_bytes,
            }
        } else {
            crate::error::Failure::VerificationFailed(format!(
                "zstd decompression failed for remote blob: {error}"
            ))
        }
    })?;
    let actual_bytes = output.len() as u64;
    if actual_bytes > max_bytes {
        return Err(crate::error::Failure::SizeLimitExceeded {
            actual_bytes,
            limit_bytes: max_bytes,
        });
    }
    Ok(output)
}

fn zstd_window_log_for_limit(max_bytes: u64) -> u32 {
    if max_bytes <= (1_u64 << ZSTD_MIN_WINDOW_LOG) {
        return ZSTD_MIN_WINDOW_LOG;
    }
    let ceil_log2 = u64::BITS.saturating_sub(max_bytes.saturating_sub(1).leading_zeros());
    ceil_log2.clamp(ZSTD_MIN_WINDOW_LOG, ZSTD_MAX_WINDOW_LOG)
}

fn build_blob_aad(vault_id: &str, digest: &mneme_core::ContentDigest, flags: u8) -> Vec<u8> {
    let digest_string = format!("{}:{}", digest.algorithm().symbol(), digest.to_hex());
    let cap = BLOB_AAD_DOMAIN.len() + vault_id.len() + digest_string.len() + 3;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(BLOB_AAD_DOMAIN);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(digest_string.as_bytes());
    aad.push(0);
    aad.push(flags);
    aad
}

fn verify_plaintext_digest(
    expected: &mneme_core::ContentDigest,
    plaintext: &[u8],
) -> crate::error::Result<()> {
    let actual = expected.algorithm().hash_bytes(plaintext);
    if &actual != expected.as_bytes() {
        return Err(crate::error::Failure::VerificationFailed(format!(
            "remote blob digest mismatch for {} ({})",
            expected.to_hex(),
            expected.algorithm().symbol()
        )));
    }
    Ok(())
}

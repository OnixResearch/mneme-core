//! Erasure-safe `pinned::Fence` bound to
//! `(workspace_head_digest, head_sequence, eligibility_generation, key_tree_stamp)`.
//!
//! Any advance in `eligibility_generation`, mutation of `keytree/` files (such as
//! a GGM key puncture), or head drift causes [`Fence::verify_live`] to fail closed.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use super::descriptors::blake3_ref;

const KEY_HASH_CHUNK_BYTES: usize = 64 * 1024;
const MAX_KEY_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// Deterministic cryptographic stamp over a workspace's `keytree/` directory
/// and per-scope `.db` / `-wal` key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTreeStamp {
    digest: String,
    scope_count: usize,
    keyed_scope_count: usize,
}

impl KeyTreeStamp {
    /// Capture the current key-tree stamp for `scopes` under `workspace_root`.
    ///
    /// Refuses symlinks or non-regular files in `keytree/` fail-closed.
    pub fn capture(
        workspace_root: &Path,
        scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<Self, FenceError> {
        let keytree_dir = workspace_root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
        let dir_present = match std::fs::symlink_metadata(&keytree_dir) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(FenceError::ForeignKeyTreeEntry(
                    keytree_dir.display().to_string(),
                ));
            }
            Ok(metadata) if metadata.is_dir() => true,
            Ok(_) => {
                return Err(FenceError::ForeignKeyTreeEntry(
                    keytree_dir.display().to_string(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(FenceError::Io(error.to_string())),
        };

        let mut hasher =
            mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
        hasher.update(b"onixresearch.mneme.keytree-stamp.v1\0");
        hasher.update(&[u8::from(dir_present)]);

        let mut keyed_scope_count: usize = 0;
        for scope in scopes {
            let scope_text = scope.to_string();
            update_len_prefixed(&mut hasher, scope_text.as_bytes())?;
            if !dir_present {
                hasher.update(&[0u8]);
                continue;
            }
            let db_path = mneme_store::keytree::db_path(workspace_root, scope);
            let db_present = hash_regular_file(&mut hasher, &db_path)?;
            let wal_path = sibling_wal_path(&db_path);
            let wal_present = hash_regular_file(&mut hasher, &wal_path)?;
            if db_present || wal_present {
                keyed_scope_count = keyed_scope_count.saturating_add(1);
            }
        }

        let digest_bytes = hasher.finish();
        Ok(Self {
            digest: format!("blake3:{}", mneme_core::encode_hex_bytes(&digest_bytes)),
            scope_count: scopes.len(),
            keyed_scope_count,
        })
    }

    /// Canonical `blake3:<64-hex>` stamp string.
    pub fn as_str(&self) -> &str {
        &self.digest
    }

    /// Number of watched scopes covered by this stamp.
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn scope_count(&self) -> usize {
        self.scope_count
    }

    /// Number of watched scopes that currently hold key-tree material on disk.
    #[allow(unknown_lints, usize_in_public_api)] // counts a subset of the same scope collection
    pub fn keyed_scope_count(&self) -> usize {
        self.keyed_scope_count
    }
}

/// Errors reported by [`Fence`] capture or fail-closed verification.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FenceError {
    #[error("workspace error while checking fence: {0}")]
    Workspace(String),
    #[error("keytree I/O failure: {0}")]
    Io(String),
    #[error("foreign or symlinked keytree entry refused: {0}")]
    ForeignKeyTreeEntry(String),
    #[error("keytree file exceeded safety bound ({bytes} > {MAX_KEY_LOG_BYTES})")]
    KeyFileTooLarge { bytes: u64 },
    #[error("workspace head digest drifted: expected {expected}, live {live}")]
    HeadDigestDrift { expected: String, live: String },
    #[error("workspace head sequence drifted: expected {expected}, live {live}")]
    HeadSequenceDrift { expected: u64, live: u64 },
    #[error("eligibility generation advanced past fence: pinned {pinned}, live {live}")]
    EligibilityGenerationAdvanced { pinned: u64, live: u64 },
    #[error("key-tree stamp changed (key punctured or modified): pinned {pinned}, live {live}")]
    KeyTreeChanged { pinned: String, live: String },
}

/// Pinned workspace & erasure fence bound to
/// `(workspace_head_digest, head_sequence, eligibility_generation, key_tree_stamp)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fence {
    pub workspace_head_digest: mneme_core::ContentDigest,
    pub head_sequence: u64,
    pub eligibility_generation: u64,
    pub key_tree_stamp: KeyTreeStamp,
}

impl Fence {
    /// Capture a fresh fence from a live workspace handle and watched scope set.
    pub fn capture(
        workspace: &mneme_store::Workspace,
        scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<Self, FenceError> {
        let status = workspace
            .status()
            .map_err(|error| FenceError::Workspace(error.to_string()))?;
        let workspace_head_digest = workspace
            .head_revision_digest()
            .map_err(|error| FenceError::Workspace(error.to_string()))?;
        let key_tree_stamp = KeyTreeStamp::capture(workspace.root(), scopes)?;
        Ok(Self {
            workspace_head_digest,
            head_sequence: status.sequence,
            eligibility_generation: status.eligibility_generation,
            key_tree_stamp,
        })
    }

    /// Re-check this fence against live workspace state.
    ///
    /// Fails closed on ANY eligibility generation advance, key-tree mutation,
    /// or workspace head change.
    pub fn verify_live(
        &self,
        workspace: &mneme_store::Workspace,
        scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<(), FenceError> {
        let live = Self::capture(workspace, scopes)?;
        if live.eligibility_generation != self.eligibility_generation {
            return Err(FenceError::EligibilityGenerationAdvanced {
                pinned: self.eligibility_generation,
                live: live.eligibility_generation,
            });
        }
        if live.key_tree_stamp != self.key_tree_stamp {
            return Err(FenceError::KeyTreeChanged {
                pinned: self.key_tree_stamp.as_str().to_owned(),
                live: live.key_tree_stamp.as_str().to_owned(),
            });
        }
        if live.head_sequence != self.head_sequence {
            return Err(FenceError::HeadSequenceDrift {
                expected: self.head_sequence,
                live: live.head_sequence,
            });
        }
        if live.workspace_head_digest != self.workspace_head_digest {
            return Err(FenceError::HeadDigestDrift {
                expected: self.workspace_head_digest.to_hex(),
                live: live.workspace_head_digest.to_hex(),
            });
        }
        Ok(())
    }

    /// Verify only the erasure invariants (`eligibility_generation` and
    /// `key_tree_stamp`) — useful when checking whether cached derived artifacts
    /// can advance monotonically across non-erasure commits.
    pub fn verify_erasure_invariants(
        &self,
        workspace: &mneme_store::Workspace,
        scopes: &BTreeSet<mneme_core::ScopeId>,
    ) -> Result<(), FenceError> {
        let live = Self::capture(workspace, scopes)?;
        if live.eligibility_generation != self.eligibility_generation {
            return Err(FenceError::EligibilityGenerationAdvanced {
                pinned: self.eligibility_generation,
                live: live.eligibility_generation,
            });
        }
        if live.key_tree_stamp != self.key_tree_stamp {
            return Err(FenceError::KeyTreeChanged {
                pinned: self.key_tree_stamp.as_str().to_owned(),
                live: live.key_tree_stamp.as_str().to_owned(),
            });
        }
        Ok(())
    }

    /// Canonical Preserves value `<mneme-pinned-fence-v1 ...>`.
    pub fn to_preserves(&self) -> mneme_core::Value {
        mneme_core::Value::record_named(
            "mneme-pinned-fence-v1",
            vec![
                mneme_core::Value::string(format!(
                    "blake3:{}",
                    self.workspace_head_digest.to_hex()
                )),
                mneme_core::Value::integer(self.head_sequence),
                mneme_core::Value::integer(self.eligibility_generation),
                mneme_core::Value::string(self.key_tree_stamp.as_str()),
            ],
        )
    }

    /// Canonical BLAKE3 digest of this fence's Preserves representation.
    pub fn fence_ref(&self) -> String {
        blake3_ref(&mneme_core::binary::encode(&self.to_preserves()))
    }
}

fn sibling_wal_path(db_path: &Path) -> std::path::PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push("-wal");
    std::path::PathBuf::from(os)
}

fn hash_regular_file(
    hasher: &mut mneme_core::hashing::StreamingHasher,
    path: &Path,
) -> Result<bool, FenceError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            hasher.update(&[0u8]);
            return Ok(false);
        }
        Err(error) => return Err(FenceError::Io(error.to_string())),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(FenceError::ForeignKeyTreeEntry(path.display().to_string()));
    }
    if metadata.len() > MAX_KEY_LOG_BYTES {
        return Err(FenceError::KeyFileTooLarge {
            bytes: metadata.len(),
        });
    }
    hasher.update(&[1u8]);
    hasher.update(&metadata.len().to_be_bytes());
    let mut file = std::fs::File::open(path).map_err(|error| FenceError::Io(error.to_string()))?;
    let mut buffer = [0u8; KEY_HASH_CHUNK_BYTES];
    let mut remaining = metadata.len();
    while remaining > 0 {
        let read = file
            .read(&mut buffer)
            .map_err(|error| FenceError::Io(error.to_string()))?;
        if read == 0 {
            break;
        }
        let slice = buffer.get(..read).unwrap_or(&[]);
        hasher.update(slice);
        let read_bytes = u64::try_from(read)
            .map_err(|_| FenceError::Io("keytree read length exceeds u64".to_owned()))?;
        remaining = remaining.saturating_sub(read_bytes);
    }
    Ok(true)
}

fn update_len_prefixed(
    hasher: &mut mneme_core::hashing::StreamingHasher,
    bytes: &[u8],
) -> Result<(), FenceError> {
    let len = u64::try_from(bytes.len())
        .map_err(|_| FenceError::Io("keytree stamp field length exceeds u64".to_owned()))?;
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

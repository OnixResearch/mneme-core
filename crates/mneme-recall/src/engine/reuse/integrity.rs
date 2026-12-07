//! The on-disk identities of the retained source blobs a cached view requires.
//!
//! A fresh snapshot load verifies every retained source blob a visible record
//! still requires. A cached view skips that load, so it carries the identity
//! each required blob file had when its bytes were last verified, and it is
//! served only while every file still has that identity. A removed, replaced or
//! rewritten blob changes its identity, which drops the view so a fresh load
//! reports the integrity failure itself.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// The retained source digests a view requires, with each declared length.
pub(crate) type Required = std::collections::BTreeMap<mneme_core::ContentDigest, u64>;

/// The identity of one blob file: its length, modification time, device and inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    byte_length: u64,
    modified: std::time::SystemTime,
    device: u64,
    inode: u64,
}

/// The required source blobs of one cached view and the identity each had when
/// it was verified. `None` is a blob whose file could not be identified, which
/// never confirms a reuse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceSeal {
    stamps: std::collections::BTreeMap<mneme_core::ContentDigest, Option<Stamp>>,
    lengths: Required,
}

/// The retained source blobs `snapshot`'s records require, exactly as a fresh
/// load selects them: every retained source revision, except one whose newest
/// revision records that its bytes are no longer available.
pub(crate) fn required(
    snapshot: &mneme_store::Snapshot,
    sources: &crate::lookup::SourceStates,
) -> Required {
    snapshot
        .records
        .iter()
        .filter(|record| {
            let is_pruned = sources
                .get(&record.record_id)
                .is_some_and(|state| *state != mneme_memory::SourceAvailability::Retained);
            record.kind == mneme_core::RecordKind::SourceRevision && !is_pruned
        })
        .filter_map(|record| {
            let content = record.payload.get("content")?;
            let parsed = mneme_core::SourceContent::from_value(content, &mneme_core::Path::root());
            match parsed {
                Ok(mneme_core::SourceContent::Retained(retained)) => {
                    Some((retained.digest(), retained.byte_length()))
                }
                Ok(mneme_core::SourceContent::Unavailable { .. }) | Err(_) => None,
            }
        })
        .collect()
}

/// The identity of the blob file at `digest`'s path, when it is a regular file.
fn stamp(root: &std::path::Path, digest: mneme_core::ContentDigest) -> Option<Stamp> {
    let metadata = std::fs::symlink_metadata(mneme_store::payload::blob_path(root, digest)).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let (device, inode) = device_and_inode(&metadata);
    Some(Stamp {
        byte_length: metadata.len(),
        modified: metadata.modified().ok()?,
        device,
        inode,
    })
}

#[cfg(unix)]
fn device_and_inode(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(not(unix))]
fn device_and_inode(_metadata: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

impl SourceSeal {
    /// Seal the blobs a snapshot load just verified.
    pub(crate) fn verified(root: &std::path::Path, required: Required) -> Self {
        let stamps = required
            .keys()
            .map(|digest| (*digest, stamp(root, *digest)))
            .collect();
        SourceSeal {
            stamps,
            lengths: required,
        }
    }

    /// Whether every required blob file still has the identity it was sealed with.
    pub(crate) fn is_intact(&self, root: &std::path::Path) -> bool {
        self.stamps
            .iter()
            .all(|(digest, sealed)| sealed.is_some() && stamp(root, *digest) == *sealed)
    }

    /// Seal the blobs a delta-advanced view requires.
    ///
    /// A blob this seal already holds must keep its sealed identity. A blob the
    /// advance newly requires was never verified by this view, so its bytes are
    /// read and checked exactly as a fresh load checks them, and its identity is
    /// kept only when the file was the same before and after the read. `None`
    /// means the view must not be served, so a fresh load reports the failure.
    pub(crate) fn carry(&self, root: &std::path::Path, required: Required) -> Option<Self> {
        let stamps = required
            .iter()
            .map(|(digest, length)| {
                let sealed = match self.stamps.get(digest) {
                    Some(sealed) if self.lengths.get(digest) == Some(length) => {
                        let current = stamp(root, *digest);
                        (sealed.is_some() && current == *sealed).then_some(current)?
                    }
                    Some(_) | None => verify(root, *digest, *length)?,
                };
                Some((*digest, sealed))
            })
            .collect::<Option<_>>()?;
        Some(SourceSeal {
            stamps,
            lengths: required,
        })
    }
}

/// Read and check one blob, returning its identity when the file did not change
/// under the read; `None` when the bytes fail verification.
fn verify(
    root: &std::path::Path,
    digest: mneme_core::ContentDigest,
    length: u64,
) -> Option<Option<Stamp>> {
    let before = stamp(root, digest);
    mneme_store::payload::verify(root, digest, length).ok()?;
    let after = stamp(root, digest);
    Some(after.filter(|_| before == after))
}

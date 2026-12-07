//! The on-disk identities of the retained source blobs a cached view requires.
//!
//! A fresh snapshot load verifies every retained source blob a visible record
//! still requires. A cached view skips that load, so it carries the identity
//! each required blob file had when its bytes were last verified, and it is
//! served only while every file still has that identity. A removed, replaced or
//! rewritten blob changes its identity, which drops the view so a fresh load
//! reports the integrity failure itself. The identity includes the change time,
//! which every write and every timestamp reset advances, so an in-place rewrite
//! that keeps the length and restores the modification time is still seen.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// The retained source digests a view requires, with each declared length.
pub(crate) type Required = std::collections::BTreeMap<mneme_core::ContentDigest, u64>;

/// The identity of one blob file: its length, modification time, device,
/// inode and change time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    byte_length: u64,
    modified: std::time::SystemTime,
    device: u64,
    inode: u64,
    changed_seconds: i64,
    changed_nanos: i64,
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
    let (changed_seconds, changed_nanos) = change_time(&metadata);
    Some(Stamp {
        byte_length: metadata.len(),
        modified: metadata.modified().ok()?,
        device,
        inode,
        changed_seconds,
        changed_nanos,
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

#[cfg(unix)]
fn change_time(metadata: &std::fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.ctime(), metadata.ctime_nsec())
}

#[cfg(not(unix))]
fn change_time(_metadata: &std::fs::Metadata) -> (i64, i64) {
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
                    Some(_) | None => Some(verify(root, *digest, *length)?),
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

/// Read and check one blob, returning its identity only when the bytes verify
/// and the file had that same identity before and after the read; `None`
/// refuses the carry.
fn verify(root: &std::path::Path, digest: mneme_core::ContentDigest, length: u64) -> Option<Stamp> {
    let before = stamp(root, digest);
    mneme_store::payload::verify(root, digest, length).ok()?;
    settled(before, stamp(root, digest))
}

/// The identity a verified read establishes: present both before and after
/// the read, and unchanged between them.
fn settled(before: Option<Stamp>, after: Option<Stamp>) -> Option<Stamp> {
    let after = after?;
    (before == Some(after)).then_some(after)
}

#[cfg(test)]
mod tests {
    fn stamp(inode: u64) -> super::Stamp {
        super::Stamp {
            byte_length: 7,
            modified: std::time::SystemTime::UNIX_EPOCH,
            device: 1,
            inode,
            changed_seconds: 3,
            changed_nanos: 4,
        }
    }

    #[test]
    fn only_an_identity_held_across_the_read_is_settled() {
        let held = stamp(9);
        let mut touched = held;
        touched.changed_nanos = 5;
        assert_eq!(super::settled(Some(held), Some(held)), Some(held));
        assert_eq!(super::settled(Some(held), None), None);
        assert_eq!(super::settled(None, Some(held)), None);
        assert_eq!(super::settled(None, None), None);
        assert_eq!(super::settled(Some(held), Some(touched)), None);
        assert_eq!(super::settled(Some(held), Some(stamp(10))), None);
    }
}

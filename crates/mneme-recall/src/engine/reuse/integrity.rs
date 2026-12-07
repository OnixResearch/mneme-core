//! The on-disk identities a cached view depends on: the retained source blobs
//! it requires and the scope key trees that decrypt them.
//!
//! A fresh snapshot load verifies every retained source blob a visible record
//! still requires. A cached view skips that load, so it carries the identity
//! each required blob file had when its bytes were last verified, and it is
//! served only while every file still has that identity. A removed, replaced or
//! rewritten blob changes its identity, which drops the view so a fresh load
//! reports the integrity failure itself. The identity includes the change time,
//! which every write and every timestamp reset advances, so an in-place rewrite
//! that keeps the length and restores the modification time is still seen.
//!
//! A key puncture destroys key material in `keytree/` without touching any
//! ciphertext blob, and it may land without a recorded barrier row (a crash
//! between the two, or a direct tree puncture). A view therefore also carries
//! the identity of the key-tree directory and of every file in it, which covers
//! each scope's key file and its `-wal` and `-journal` siblings, and it is
//! served only while that identity is unchanged.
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
/// it was verified, and the key-tree identity the view was loaded under.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceSeal {
    stamps: std::collections::BTreeMap<mneme_core::ContentDigest, Stamp>,
    lengths: Required,
    keys: KeyTreeStamp,
}

/// The identity of the `keytree/` directory and of every file in it. An absent
/// directory is `None`; a file that is absent is simply not listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyTreeStamp {
    directory: Option<(u64, u64)>,
    files: std::collections::BTreeMap<std::ffi::OsString, Stamp>,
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
    file_stamp(&metadata)
}

/// The identity `metadata` describes, when it is a regular file.
fn file_stamp(metadata: &std::fs::Metadata) -> Option<Stamp> {
    if !metadata.is_file() {
        return None;
    }
    let (device, inode) = device_and_inode(metadata);
    let (changed_seconds, changed_nanos) = change_time(metadata);
    Some(Stamp {
        byte_length: metadata.len(),
        modified: metadata.modified().ok()?,
        device,
        inode,
        changed_seconds,
        changed_nanos,
    })
}

/// A key-tree entry that is not what the store writes there: recall refuses
/// rather than trusting a symlink, a directory or an unreadable entry.
fn foreign_key_entry(path: &std::path::Path, what: &str) -> mneme_store::Failure {
    let refusal = std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    mneme_store::Failure::io(path, refusal)
}

/// The identity of the key-tree directory under `root` and of every file in
/// it. A symlinked or non-directory `keytree/`, or any entry in it that is not
/// a regular file, refuses.
pub(crate) fn key_tree_stamp(root: &std::path::Path) -> mneme_store::Result<KeyTreeStamp> {
    let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
    let metadata = match std::fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(KeyTreeStamp::default());
        }
        Err(error) => return Err(mneme_store::Failure::io(&directory, error)),
    };
    if !metadata.is_dir() {
        return Err(foreign_key_entry(&directory, "key tree is not a directory"));
    }
    let entries = std::fs::read_dir(&directory)
        .map_err(|error| mneme_store::Failure::io(&directory, error))?;
    let files = entries
        .map(|entry| {
            let entry = entry.map_err(|error| mneme_store::Failure::io(&directory, error))?;
            let path = entry.path();
            let entry_metadata = std::fs::symlink_metadata(&path)
                .map_err(|error| mneme_store::Failure::io(&path, error))?;
            let stamp = file_stamp(&entry_metadata)
                .ok_or_else(|| foreign_key_entry(&path, "key tree entry is not a regular file"))?;
            Ok((entry.file_name(), stamp))
        })
        .collect::<mneme_store::Result<_>>()?;
    Ok(KeyTreeStamp {
        directory: Some(device_and_inode(&metadata)),
        files,
    })
}

#[cfg(unix)]
pub(crate) fn device_and_inode(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(not(unix))]
pub(crate) fn device_and_inode(_metadata: &std::fs::Metadata) -> (u64, u64) {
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
    /// Seal the blobs a snapshot load required under the key-tree identity
    /// `keys` the load started from.
    ///
    /// The store may confirm a blob it verified before by a file identity that
    /// lacks the change time, so every required blob is read and checked here
    /// again, and its identity is kept only when it held across that read.
    /// `Ok(None)` is a blob that moved during the read, so the load is not
    /// settled; a blob that fails its check refuses exactly as a fresh load.
    pub(crate) fn verified(
        root: &std::path::Path,
        required: Required,
        keys: KeyTreeStamp,
        revision: mneme_core::WorkspaceRevisionId,
    ) -> mneme_store::Result<Option<Self>> {
        let checked = required
            .iter()
            .map(|(digest, length)| {
                let before = stamp(root, *digest);
                mneme_store::payload::verify(root, *digest, *length).map_err(|error| {
                    let reason =
                        format!("required source blob {digest} failed verification: {error}");
                    mneme_store::Failure::Integrity { revision, reason }
                })?;
                Ok(settled(before, stamp(root, *digest)).map(|held| (*digest, held)))
            })
            .collect::<mneme_store::Result<Vec<_>>>()?;
        let Some(stamps) = checked.into_iter().collect() else {
            return Ok(None);
        };
        Ok(Some(SourceSeal {
            stamps,
            lengths: required,
            keys,
        }))
    }

    /// The key-tree identity this seal was made under.
    pub(crate) fn keys(&self) -> &KeyTreeStamp {
        &self.keys
    }

    /// Whether every required blob file still has the identity it was sealed
    /// with and the key tree still has the identity `keys` observed now.
    pub(crate) fn is_intact(&self, root: &std::path::Path, keys: &KeyTreeStamp) -> bool {
        let is_blob_intact = self
            .stamps
            .iter()
            .all(|(digest, sealed)| stamp(root, *digest).as_ref() == Some(sealed));
        is_blob_intact && self.keys == *keys
    }

    /// Seal the blobs a delta-advanced view requires.
    ///
    /// A blob this seal already holds must keep its sealed identity. A blob the
    /// advance newly requires was never verified by this view, so its bytes are
    /// read and checked exactly as a fresh load checks them, and its identity is
    /// kept only when the file was the same before and after the read. The key
    /// tree must still have the identity this seal was made under. `None` means
    /// the view must not be served, so a fresh load reports the failure.
    pub(crate) fn carry(
        &self,
        root: &std::path::Path,
        required: Required,
        keys: &KeyTreeStamp,
    ) -> Option<Self> {
        if self.keys != *keys {
            return None;
        }
        let stamps = required
            .iter()
            .map(|(digest, length)| {
                let sealed = match self.stamps.get(digest) {
                    Some(sealed) if self.lengths.get(digest) == Some(length) => {
                        let current = stamp(root, *digest)?;
                        (current == *sealed).then_some(current)?
                    }
                    Some(_) | None => verify(root, *digest, *length)?,
                };
                Some((*digest, sealed))
            })
            .collect::<Option<_>>()?;
        Some(SourceSeal {
            stamps,
            lengths: required,
            keys: self.keys.clone(),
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

    #[test]
    fn every_key_tree_change_moves_its_stamp() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let absent = super::key_tree_stamp(root).expect("absent key tree");
        let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
        std::fs::create_dir(&directory).expect("key tree");
        let empty = super::key_tree_stamp(root).expect("empty key tree");
        assert_ne!(empty, absent);
        let key_file = directory.join("scope.db");
        std::fs::write(&key_file, b"keys").expect("key file");
        let keyed = super::key_tree_stamp(root).expect("key file");
        assert_ne!(keyed, empty);
        std::fs::write(&key_file, b"KEYS").expect("rewrite key file");
        let rewritten = super::key_tree_stamp(root).expect("rewritten key file");
        assert_ne!(rewritten, keyed);
        std::fs::write(directory.join("scope.db-wal"), b"").expect("wal");
        let logged = super::key_tree_stamp(root).expect("wal sibling");
        assert_ne!(logged, rewritten);
        assert_eq!(super::key_tree_stamp(root).expect("unchanged"), logged);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_key_tree_entry_refuses() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
        std::fs::create_dir(&directory).expect("key tree");
        let elsewhere = root.join("elsewhere.db");
        std::fs::write(&elsewhere, b"keys").expect("target");
        std::os::unix::fs::symlink(&elsewhere, directory.join("scope.db")).expect("symlink");
        assert!(super::key_tree_stamp(root).is_err());
        std::fs::remove_file(directory.join("scope.db")).expect("unlink");
        std::fs::remove_dir(&directory).expect("remove key tree");
        std::os::unix::fs::symlink(root.join("elsewhere"), &directory).expect("symlinked tree");
        assert!(super::key_tree_stamp(root).is_err());
    }
}

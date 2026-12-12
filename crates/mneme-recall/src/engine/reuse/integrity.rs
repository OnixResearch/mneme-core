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
//! that keeps the length and restores the modification time is still seen. File
//! times advance in the filesystem's timestamp ticks, which are coarse where it
//! has no fine-grained timestamps (ZFS among them), so a same-length rewrite
//! within the tick of the write before it keeps the identity.
//!
//! A key puncture destroys key material in `keytree/` without touching any
//! ciphertext blob, and it may land without a recorded barrier row (a crash
//! between the two, or a direct tree puncture). A view therefore also carries
//! the identity of the key-tree directory and, for every scope it watches, the
//! identity of that scope's key file and the content of its write-ahead log,
//! and it is served only while that identity is unchanged.
//!
//! A view watches every scope present in its snapshot, whatever its caller is
//! authorized for. The store addresses blobs by plaintext digest, so identical
//! bytes committed first in an encrypted scope and then in a plaintext one
//! leave the plaintext record backed by the encrypted scope's frame; a
//! puncture in a scope the caller cannot see then erases text it is served.
//! The snapshot is also verified whole when it is loaded, so an erased blob in
//! any of its scopes changes what a fresh load answers.
//!
//! A load cannot know which scopes its snapshot reveals until it has read it,
//! so the stamp taken before a load is a census of every key file in
//! `keytree/`, found by its `.db` name alone; a revealed scope whose key file
//! existed then is compared with its own earlier identity, and a key file
//! removed during the load is seen.
//!
//! Each key file is a write-ahead-logged SQLite database. A puncture either
//! rewrites the key file or leaves its frames in the `-wal` sibling, so the
//! log is identified by a digest of its bytes. Every reader creates, touches
//! and removes an empty `-wal` and a `-shm` sibling as it opens and closes the
//! file, so an absent and an empty log are the same empty log, and `-shm`,
//! which holds only the readers' lock index and no key data, is never read;
//! the census never lists either sibling, so a reader's transient sidecars
//! never move it. A served view is checked against the key files of its
//! snapshot's scopes alone, so a scope outside its snapshot never moves it.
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

/// The identity of the `keytree/` directory and of the key file and log of
/// every watched key file, by its path. An absent directory is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyTreeStamp {
    directory: Option<(u64, u64)>,
    files: std::collections::BTreeMap<std::path::PathBuf, ScopeKeys>,
}

/// One scope's key file identity, `None` when the scope has no key file, and
/// the content of its write-ahead log.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ScopeKeys {
    tree: Option<Stamp>,
    log: LogContent,
}

/// The content of one key file's write-ahead log. An absent log and an empty
/// one hold no frames, so both are `Empty`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LogContent {
    Empty,
    Frames { byte_length: u64, digest: [u8; 32] },
}

/// How many times a log that is replaced or removed while it is read is read
/// again before the stamp refuses.
const LOG_READS: usize = 4;

/// The bytes one read of a key log hashes at a time.
const LOG_CHUNK_BYTES: usize = 64 * 1024;

/// The file-name extension of a key file in `keytree/`.
const KEY_FILE_EXTENSION: &str = "db";

impl ScopeKeys {
    /// Whether this scope holds no key material at all.
    fn is_unkeyed(&self) -> bool {
        self.tree.is_none() && self.log == LogContent::Empty
    }
}

impl KeyTreeStamp {
    /// Whether `after`, read once a load finished, shows that no key material
    /// changed while it ran under `self`, read before it.
    ///
    /// The directory must be unchanged, and so must every key file read
    /// before the load. A key file absent from `self` did not exist when it
    /// was read, so only a scope still without key material proves that no
    /// key changed while its content was read; a scope the view no longer
    /// holds no longer guards it.
    pub(crate) fn is_held_by(&self, after: &KeyTreeStamp) -> bool {
        let is_held = |(file, keys): (&std::path::PathBuf, &ScopeKeys)| match self.files.get(file) {
            Some(before) => before == keys,
            None => keys.is_unkeyed(),
        };
        self.directory == after.directory && after.files.iter().all(is_held)
    }

    /// Canonical 32-byte BLAKE3 digest of this key-tree stamp for fail-closed
    /// persistent index fencing.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hasher =
            mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
        hasher.update(b"mneme.recall.key-tree-stamp.v1\0");
        match self.directory {
            Some((dev, ino)) => {
                hasher.update(&[1_u8]);
                hasher.update(&dev.to_le_bytes());
                hasher.update(&ino.to_le_bytes());
            }
            None => hasher.update(&[0_u8]),
        }
        hasher.update(&(self.files.len() as u64).to_le_bytes());
        for (path, keys) in &self.files {
            let encoded = path.as_os_str().as_encoded_bytes();
            hasher.update(&(encoded.len() as u64).to_le_bytes());
            hasher.update(encoded);
            match keys.tree {
                Some(stamp) => {
                    hasher.update(&[1_u8]);
                    hasher.update(&stamp.byte_length.to_le_bytes());
                    hasher.update(&stamp.device.to_le_bytes());
                    hasher.update(&stamp.inode.to_le_bytes());
                    hasher.update(&stamp.changed_seconds.to_le_bytes());
                    hasher.update(&stamp.changed_nanos.to_le_bytes());
                }
                None => hasher.update(&[0_u8]),
            }
            match keys.log {
                LogContent::Empty => hasher.update(&[0_u8]),
                LogContent::Frames {
                    byte_length,
                    digest,
                } => {
                    hasher.update(&[1_u8]);
                    hasher.update(&byte_length.to_le_bytes());
                    hasher.update(&digest);
                }
            }
        }
        hasher.finish()
    }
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

/// The identity of the key-tree directory under `root` and of the key file and
/// log of every scope in `scopes`. A symlinked or non-directory `keytree/`, or
/// a key file or log that is not a regular file, refuses.
pub(crate) fn key_tree_stamp(
    root: &std::path::Path,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
) -> mneme_store::Result<KeyTreeStamp> {
    let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
    let identity = match std::fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.is_dir() => Some(device_and_inode(&metadata)),
        Ok(_) => return Err(foreign_key_entry(&directory, "key tree is not a directory")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(mneme_store::Failure::io(&directory, error)),
    };
    let files = scopes
        .iter()
        .map(|scope| {
            let tree = mneme_store::keytree::db_path(root, scope);
            let keys = file_keys(&tree)?;
            Ok((tree, keys))
        })
        .collect::<mneme_store::Result<_>>()?;
    Ok(KeyTreeStamp {
        directory: identity,
        files,
    })
}

/// [`key_tree_stamp`] of `scopes` and of every other key file in `keytree/`,
/// the stamp a load is read under before it knows which scopes it reveals.
///
/// Entries are chosen by their `.db` name alone, so no `-wal`, `-shm` or
/// `-journal` sibling is ever examined by the listing; each key file found is
/// stamped exactly as a watched one is, and one that is not a regular file
/// refuses.
pub(crate) fn key_tree_census(
    root: &std::path::Path,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
) -> mneme_store::Result<KeyTreeStamp> {
    let mut stamp = key_tree_stamp(root, scopes)?;
    if stamp.directory.is_none() {
        return Ok(stamp);
    }
    let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        // A directory removed since it was stamped no longer matches the
        // identity read after the load, which refuses that load.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(stamp),
        Err(error) => return Err(mneme_store::Failure::io(&directory, error)),
    };
    for entry in entries {
        let tree = entry
            .map_err(|error| mneme_store::Failure::io(&directory, error))?
            .path();
        let is_key_file = tree.extension() == Some(std::ffi::OsStr::new(KEY_FILE_EXTENSION));
        if is_key_file && !stamp.files.contains_key(&tree) {
            let keys = file_keys(&tree)?;
            stamp.files.insert(tree, keys);
        }
    }
    Ok(stamp)
}

/// The identity and log content of the key file at `tree`.
fn file_keys(tree: &std::path::Path) -> mneme_store::Result<ScopeKeys> {
    let stamp = match std::fs::symlink_metadata(tree) {
        Ok(metadata) => Some(
            file_stamp(&metadata)
                .ok_or_else(|| foreign_key_entry(tree, "key file is not a regular file"))?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(mneme_store::Failure::io(tree, error)),
    };
    let mut log = tree.as_os_str().to_os_string();
    log.push("-wal");
    Ok(ScopeKeys {
        tree: stamp,
        log: log_content(std::path::Path::new(&log))?,
    })
}

/// The content of the write-ahead log at `path`. A log removed or replaced
/// while it is read is read again; one that keeps moving refuses.
fn log_content(path: &std::path::Path) -> mneme_store::Result<LogContent> {
    for _ in 0..LOG_READS {
        let linked = match std::fs::symlink_metadata(path) {
            Ok(linked) => linked,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LogContent::Empty);
            }
            Err(error) => return Err(mneme_store::Failure::io(path, error)),
        };
        if !linked.is_file() {
            return Err(foreign_key_entry(path, "key log is not a regular file"));
        }
        if linked.len() == 0 {
            return Ok(LogContent::Empty);
        }
        let read =
            read_linked(path, &linked).map_err(|error| mneme_store::Failure::io(path, error))?;
        if let Some(content) = read {
            return Ok(content);
        }
    }
    Err(foreign_key_entry(
        path,
        "key log kept changing while it was read",
    ))
}

/// The log content of the file at `path` when it is still the file `linked`
/// describes, hashed [`LOG_CHUNK_BYTES`] at a time; `None` is a file removed
/// or replaced since.
fn read_linked(
    path: &std::path::Path,
    linked: &std::fs::Metadata,
) -> std::io::Result<Option<LogContent>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if device_and_inode(&file.metadata()?) != device_and_inode(linked) {
        return Ok(None);
    }
    let mut hasher = mneme_core::hashing::StreamingHasher::new(mneme_core::HashAlgorithm::Blake3);
    let mut chunk = [0_u8; LOG_CHUNK_BYTES];
    let mut byte_length = 0_u64;
    loop {
        let read = match std::io::Read::read(&mut file, &mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let bytes = chunk.get(..read).unwrap_or_default();
        hasher.update(bytes);
        byte_length = byte_length.saturating_add(bytes.len() as u64);
    }
    if byte_length == 0 {
        return Ok(Some(LogContent::Empty));
    }
    Ok(Some(LogContent::Frames {
        byte_length,
        digest: hasher.finish(),
    }))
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
    /// Seal the blobs a snapshot load required; [`SourceSeal::under`] then
    /// binds the key-tree identity the settled load observed.
    ///
    /// The store may confirm a blob it verified before by a file identity that
    /// lacks the change time, so every required blob is read and checked here
    /// again, and its identity is kept only when it held across that read.
    /// `Ok(None)` is a blob that moved during the read, so the load is not
    /// settled; a blob that fails its check refuses exactly as a fresh load.
    pub(crate) fn verified(
        root: &std::path::Path,
        required: Required,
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
            keys: KeyTreeStamp::default(),
        }))
    }

    /// This seal bound to the key-tree identity `keys`.
    pub(crate) fn under(self, keys: KeyTreeStamp) -> Self {
        SourceSeal { keys, ..self }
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
    /// kept only when the file was the same before and after the read. `keys`,
    /// read after the advance, must show that the key tree held the identity
    /// this seal was made under, and the carried seal is bound to `keys`.
    /// `None` means the view must not be served, so a fresh load reports the
    /// failure.
    pub(crate) fn carry(
        &self,
        root: &std::path::Path,
        required: Required,
        keys: KeyTreeStamp,
    ) -> Option<Self> {
        if !self.keys.is_held_by(&keys) {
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
            keys,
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

    fn scope(local: &str) -> mneme_core::ScopeId {
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, local).expect("scope")
    }

    fn watching(scope: &mneme_core::ScopeId) -> std::collections::BTreeSet<mneme_core::ScopeId> {
        std::collections::BTreeSet::from([scope.clone()])
    }

    /// The key file of `scope` under `root` and its sibling with `suffix`.
    fn sibling(
        root: &std::path::Path,
        scope: &mneme_core::ScopeId,
        suffix: &str,
    ) -> std::path::PathBuf {
        let mut path = mneme_store::keytree::db_path(root, scope).into_os_string();
        path.push(suffix);
        std::path::PathBuf::from(path)
    }

    /// Rewrite `path` with `bytes` in a later filesystem timestamp tick than its
    /// last write, as any write that lands after a stamp was read does.
    fn rewrite_in_a_later_tick(path: &std::path::Path, bytes: &[u8]) {
        let modified = |path: &std::path::Path| {
            std::fs::metadata(path)
                .and_then(|metadata| metadata.modified())
                .expect("modification time")
        };
        let before = modified(path);
        loop {
            std::fs::write(path, bytes).expect("rewrite");
            if modified(path) != before {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn every_key_material_change_moves_its_stamp_and_reader_sidecars_do_not() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        let other = scope("other");
        let stamp_now = || super::key_tree_stamp(root, &watching(&watched)).expect("stamp");
        let absent = stamp_now();
        std::fs::create_dir(root.join(mneme_store::keytree::KEYTREE_DIRECTORY)).expect("tree");
        let empty = stamp_now();
        assert_ne!(empty, absent);
        let key_file = sibling(root, &watched, "");
        std::fs::write(&key_file, b"keys").expect("key file");
        let keyed = stamp_now();
        assert_ne!(keyed, empty);
        rewrite_in_a_later_tick(&key_file, b"KEYS");
        let rewritten = stamp_now();
        assert_ne!(rewritten, keyed);

        // A reader's empty log and lock index leave the stamp unchanged.
        let log = sibling(root, &watched, "-wal");
        std::fs::write(&log, b"").expect("empty log");
        std::fs::write(sibling(root, &watched, "-shm"), b"index").expect("lock index");
        assert_eq!(stamp_now(), rewritten);
        std::fs::remove_file(&log).expect("remove empty log");
        assert_eq!(stamp_now(), rewritten);

        // Frames left in the log move it, and so does every rewrite of them.
        std::fs::write(&log, b"frames-1").expect("log frames");
        let logged = stamp_now();
        assert_ne!(logged, rewritten);
        std::fs::write(&log, b"frames-2").expect("same-length frames");
        let relogged = stamp_now();
        assert_ne!(relogged, logged);
        assert_eq!(stamp_now(), relogged);
        std::fs::remove_file(&log).expect("checkpointed log");
        assert_ne!(stamp_now(), relogged);

        // Another scope's key material is never read.
        let before = stamp_now();
        std::fs::write(sibling(root, &other, ""), b"keys").expect("other key file");
        std::fs::write(sibling(root, &other, "-wal"), b"frames").expect("other log");
        assert_eq!(stamp_now(), before);
    }

    #[test]
    fn only_an_unkeyed_revealed_scope_holds() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        let revealed = scope("revealed");
        std::fs::create_dir(root.join(mneme_store::keytree::KEYTREE_DIRECTORY)).expect("tree");
        std::fs::write(sibling(root, &watched, ""), b"keys").expect("key file");
        let both = std::collections::BTreeSet::from([watched.clone(), revealed.clone()]);
        let before = super::key_tree_stamp(root, &watching(&watched)).expect("before");
        let unkeyed = super::key_tree_stamp(root, &both).expect("unkeyed reveal");
        assert!(before.is_held_by(&unkeyed));
        // A scope the view no longer holds no longer guards it.
        let dropped = super::key_tree_stamp(root, &watching(&revealed)).expect("dropped");
        assert!(before.is_held_by(&dropped));
        std::fs::write(sibling(root, &revealed, ""), b"keys").expect("revealed key file");
        let keyed = super::key_tree_stamp(root, &both).expect("keyed reveal");
        assert!(!before.is_held_by(&keyed));
        let rewatched = super::key_tree_stamp(root, &both).expect("rewatched");
        assert!(keyed.is_held_by(&rewatched));
        rewrite_in_a_later_tick(&sibling(root, &watched, ""), b"KEYS");
        let moved = super::key_tree_stamp(root, &both).expect("moved");
        assert!(!keyed.is_held_by(&moved));
    }

    #[test]
    fn a_census_settles_an_unchanged_revealed_scope_and_sees_its_removal() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        let revealed = scope("revealed");
        let fresh = scope("fresh");
        std::fs::create_dir(root.join(mneme_store::keytree::KEYTREE_DIRECTORY)).expect("tree");
        std::fs::write(sibling(root, &revealed, ""), b"keys").expect("key file");
        std::fs::write(sibling(root, &revealed, "-wal"), b"frames").expect("log");
        let census = super::key_tree_census(root, &watching(&watched)).expect("census");
        let held = std::collections::BTreeSet::from([watched.clone(), revealed.clone()]);
        // A revealed scope whose key material is unchanged holds at once.
        let after = super::key_tree_stamp(root, &held).expect("after");
        assert!(census.is_held_by(&after));
        // Its key file or log removed while the load ran is seen.
        std::fs::remove_file(sibling(root, &revealed, "-wal")).expect("checkpoint log");
        let checkpointed = super::key_tree_stamp(root, &held).expect("checkpointed");
        assert!(!census.is_held_by(&checkpointed));
        std::fs::remove_file(sibling(root, &revealed, "")).expect("remove key file");
        let removed = super::key_tree_stamp(root, &held).expect("removed");
        assert!(!census.is_held_by(&removed));
        // A key file created while the load ran was not in the census.
        std::fs::write(sibling(root, &fresh, ""), b"keys").expect("fresh key file");
        let created = super::key_tree_stamp(root, &watching(&fresh)).expect("created");
        assert!(!census.is_held_by(&created));
    }

    #[cfg(unix)]
    #[test]
    fn a_census_lists_only_key_files_and_refuses_a_foreign_one() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        let other = scope("other");
        let scopes = watching(&watched);
        std::fs::create_dir(root.join(mneme_store::keytree::KEYTREE_DIRECTORY)).expect("tree");
        let census_now = || super::key_tree_census(root, &scopes).expect("census");
        let empty = census_now();
        std::fs::write(sibling(root, &other, ""), b"keys").expect("other key file");
        let listed = census_now();
        assert_ne!(listed, empty);
        // The listing never examines a sibling: neither a dangling symlink nor
        // a directory in place of a lock index, a journal or a log without
        // its key file refuses or moves the census.
        let dangling = root.join("nowhere");
        let orphan = scope("orphan");
        let siblings = [
            sibling(root, &other, "-shm"),
            sibling(root, &other, "-journal"),
            sibling(root, &orphan, "-wal"),
        ];
        for path in &siblings {
            std::os::unix::fs::symlink(&dangling, path).expect("dangling sibling");
        }
        assert_eq!(census_now(), listed);
        for path in &siblings {
            std::fs::remove_file(path).expect("unlink sibling");
            std::fs::create_dir(path).expect("directory sibling");
        }
        assert_eq!(census_now(), listed);
        // A `.db` entry that is not a regular file refuses.
        let foreign = sibling(root, &scope("foreign"), "");
        std::os::unix::fs::symlink(sibling(root, &other, ""), &foreign).expect("symlink");
        assert!(super::key_tree_census(root, &scopes).is_err());
        std::fs::remove_file(&foreign).expect("unlink");
        std::fs::create_dir(&foreign).expect("directory entry");
        assert!(super::key_tree_census(root, &scopes).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_or_foreign_key_entry_refuses() {
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        let scopes = watching(&watched);
        let directory = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
        std::fs::create_dir(&directory).expect("key tree");
        let elsewhere = root.join("elsewhere.db");
        std::fs::write(&elsewhere, b"keys").expect("target");
        for suffix in ["", "-wal"] {
            let linked = sibling(root, &watched, suffix);
            std::os::unix::fs::symlink(&elsewhere, &linked).expect("symlink");
            assert!(super::key_tree_stamp(root, &scopes).is_err(), "{suffix}");
            std::fs::remove_file(&linked).expect("unlink");
            std::fs::create_dir(&linked).expect("directory entry");
            assert!(super::key_tree_stamp(root, &scopes).is_err(), "{suffix}");
            std::fs::remove_dir(&linked).expect("remove directory entry");
        }
        std::fs::remove_dir(&directory).expect("remove key tree");
        std::os::unix::fs::symlink(root.join("elsewhere"), &directory).expect("symlinked tree");
        assert!(super::key_tree_stamp(root, &scopes).is_err());
    }
}

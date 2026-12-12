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
//!
//! A write stamps a file's change time from the current tick of the kernel's
//! clock, cut to the filesystem's precision, so a rewrite of a key file at the
//! same length within the tick of the write before it would keep its whole
//! identity. A key file is therefore stamped only once its change time has
//! settled: it is read again, after waiting out the tick, until that time
//! lies before the clock's current tick, so any later write moves it. The
//! precision is taken from the change time itself, since a time on a whole
//! second may come from a filesystem that keeps whole or even seconds. A key
//! file that does not settle within a few short waits (coarse filesystem
//! times, a change time ahead of the clock, or a file that keeps changing) is
//! identified by a digest of its content as well. That identity never equals
//! a settled one, so a view made under it is dropped rather than trusted once
//! the file settles.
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
    tree: Option<KeyFile>,
    log: LogContent,
}

/// The identity of one key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyFile {
    /// Read once its change time had settled, so any later write moves it.
    Settled(Stamp),
    /// Read before its change time settled, so a write in the same tick could
    /// leave `stamp` unchanged; the digest of its content identifies it too.
    Unsettled { stamp: Stamp, digest: [u8; 32] },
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

/// How many times a key file is read, each read after the first waiting for its
/// change time to settle, before an unsettled one is identified by its content.
const SETTLE_READS: usize = 4;

/// The longest wait for a key file's change time to settle; a file that needs
/// longer is identified by its content at once.
const SETTLE_WAIT_LIMIT_NANOS: i128 = 50_000_000;

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// The precision of a filesystem that keeps even seconds (FAT).
const EVEN_SECONDS_NANOS: i128 = 2_000_000_000;

const DECIMAL_BASE: i128 = 10;

/// How far behind the clock [`file_clock_now`] reads a write's change time can
/// fall. That clock is the coarse one the kernel stamps file times from, so
/// any later tick moves them.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CLOCK_TICK_NANOS: i128 = 1;

/// How far behind the clock [`file_clock_now`] reads a write's change time can
/// fall: one kernel tick, at most 10 ms.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const CLOCK_TICK_NANOS: i128 = 10_000_000;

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
                Some(KeyFile::Settled(stamp)) => {
                    hasher.update(&[1_u8]);
                    update_with_stamp(&mut hasher, &stamp);
                }
                Some(KeyFile::Unsettled { stamp, digest }) => {
                    hasher.update(&[2_u8]);
                    update_with_stamp(&mut hasher, &stamp);
                    hasher.update(&digest);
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

/// Feed the identity fields of a key file's `stamp` to `hasher`.
fn update_with_stamp(hasher: &mut mneme_core::hashing::StreamingHasher, stamp: &Stamp) {
    hasher.update(&stamp.byte_length.to_le_bytes());
    hasher.update(&stamp.device.to_le_bytes());
    hasher.update(&stamp.inode.to_le_bytes());
    hasher.update(&stamp.changed_seconds.to_le_bytes());
    hasher.update(&stamp.changed_nanos.to_le_bytes());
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
    let file = key_file(tree, file_clock_now)?;
    let mut log = tree.as_os_str().to_os_string();
    log.push("-wal");
    Ok(ScopeKeys {
        tree: file,
        log: log_content(std::path::Path::new(&log))?,
    })
}

/// The identity of the key file at `tree`, `None` when there is none, read once
/// its change time has settled by the clock `now` reads. A file that has not
/// settled in [`SETTLE_READS`] reads, or that would need a wait longer than
/// [`SETTLE_WAIT_LIMIT_NANOS`], is identified by its content as well.
fn key_file(tree: &std::path::Path, now: fn() -> i128) -> mneme_store::Result<Option<KeyFile>> {
    for read in 1..=SETTLE_READS {
        let Some(stamp) = key_file_stamp(tree)? else {
            return Ok(None);
        };
        let unsettled = unsettled_nanos(changed_nanos(&stamp), now());
        if unsettled <= 0 {
            return Ok(Some(KeyFile::Settled(stamp)));
        }
        if read == SETTLE_READS || unsettled > SETTLE_WAIT_LIMIT_NANOS {
            break;
        }
        // The coarse clock only reads a later time once it next steps.
        let Ok(wait) = u64::try_from(unsettled.max(file_clock_resolution())) else {
            break;
        };
        std::thread::sleep(std::time::Duration::from_nanos(wait));
    }
    key_file_content(tree)
}

/// The identity of the key file at `tree` with a digest of its content, read
/// while the file kept that identity throughout; `None` when there is none.
fn key_file_content(tree: &std::path::Path) -> mneme_store::Result<Option<KeyFile>> {
    for _ in 0..LOG_READS {
        let Some(stamp) = key_file_stamp(tree)? else {
            return Ok(None);
        };
        let read = hash_linked(tree, (stamp.device, stamp.inode))
            .map_err(|error| mneme_store::Failure::io(tree, error))?;
        let Some((_, digest)) = read else {
            continue;
        };
        if key_file_stamp(tree)? == Some(stamp) {
            return Ok(Some(KeyFile::Unsettled { stamp, digest }));
        }
    }
    Err(foreign_key_entry(
        tree,
        "key file kept changing while it was read",
    ))
}

/// The file identity of the key file at `tree`, `None` when there is none; an
/// entry that is not a regular file refuses.
fn key_file_stamp(tree: &std::path::Path) -> mneme_store::Result<Option<Stamp>> {
    match std::fs::symlink_metadata(tree) {
        Ok(metadata) => file_stamp(&metadata)
            .map(Some)
            .ok_or_else(|| foreign_key_entry(tree, "key file is not a regular file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(mneme_store::Failure::io(tree, error)),
    }
}

/// The nanoseconds from `now` until a file last changed at `changed` has
/// settled, both in nanoseconds since the epoch: until a write landing then
/// must give the file a later change time. Zero or less is settled.
///
/// A write stamps the clock's current tick cut to the filesystem's precision,
/// which `changed` shows: see [`time_precision_nanos`].
fn unsettled_nanos(changed: i128, now: i128) -> i128 {
    let precision = time_precision_nanos(changed.rem_euclid(NANOS_PER_SECOND));
    changed
        .saturating_add(precision.max(CLOCK_TICK_NANOS))
        .saturating_sub(now)
}

/// The coarsest precision a filesystem may keep a time to that lies `fraction`
/// nanoseconds past its second: a whole second may come from one that keeps
/// even seconds, and any other time is kept to at least the largest power of
/// ten its fraction is a multiple of.
fn time_precision_nanos(fraction: i128) -> i128 {
    if fraction == 0 {
        return EVEN_SECONDS_NANOS;
    }
    let mut precision = 1_i128;
    loop {
        let coarser = precision.saturating_mul(DECIMAL_BASE);
        if fraction.checked_rem(coarser) != Some(0) {
            return precision;
        }
        precision = coarser;
    }
}

/// When the file `stamp` identifies last changed, in nanoseconds since the
/// epoch: its change time, which every write and every timestamp reset sets
/// from the clock and which no caller can set.
#[cfg(unix)]
fn changed_nanos(stamp: &Stamp) -> i128 {
    i128::from(stamp.changed_seconds)
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(i128::from(stamp.changed_nanos))
}

/// When the file `stamp` identifies last changed, in nanoseconds since the
/// epoch: without a change time, its modification time.
#[cfg(not(unix))]
fn changed_nanos(stamp: &Stamp) -> i128 {
    match stamp.modified.duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => duration_nanos(since),
        Err(before) => duration_nanos(before.duration()).saturating_neg(),
    }
}

/// The current tick of the coarse real-time clock the kernel stamps file times
/// from, in nanoseconds since the epoch.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unknown_lints, ambient_clock)] // file times come from this kernel clock; no injected clock can settle them
fn file_clock_now() -> i128 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::RealtimeCoarse);
    i128::from(now.tv_sec)
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(i128::from(now.tv_nsec))
}

/// How long [`file_clock_now`]'s clock takes to step to a later time, in
/// nanoseconds: one kernel tick.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_clock_resolution() -> i128 {
    let step = rustix::time::clock_getres(rustix::time::ClockId::RealtimeCoarse);
    i128::from(step.tv_sec)
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(i128::from(step.tv_nsec))
}

/// The current real time, in nanoseconds since the epoch; file times may fall
/// behind it by up to [`CLOCK_TICK_NANOS`].
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(unknown_lints, ambient_clock)] // file times come from the system clock; no injected clock can settle them
fn file_clock_now() -> i128 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(since) => duration_nanos(since),
        Err(before) => duration_nanos(before.duration()).saturating_neg(),
    }
}

/// How long [`file_clock_now`]'s clock takes to step to a later time, in
/// nanoseconds: the real-time clock reads finer than the waits it settles.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const fn file_clock_resolution() -> i128 {
    1
}

/// `duration` in nanoseconds.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn duration_nanos(duration: std::time::Duration) -> i128 {
    i128::from(duration.as_secs())
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(i128::from(duration.subsec_nanos()))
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
        let read = hash_linked(path, device_and_inode(&linked))
            .map_err(|error| mneme_store::Failure::io(path, error))?;
        match read {
            Some((0, _)) => return Ok(LogContent::Empty),
            Some((byte_length, digest)) => {
                return Ok(LogContent::Frames {
                    byte_length,
                    digest,
                });
            }
            None => {}
        }
    }
    Err(foreign_key_entry(
        path,
        "key log kept changing while it was read",
    ))
}

/// The length and digest of the file at `path` when it is still the file with
/// `identity` (its device and inode), hashed [`LOG_CHUNK_BYTES`] at a time;
/// `None` is a file removed or replaced since.
fn hash_linked(
    path: &std::path::Path,
    identity: (u64, u64),
) -> std::io::Result<Option<(u64, [u8; 32])>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if device_and_inode(&file.metadata()?) != identity {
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
    Ok(Some((byte_length, hasher.finish())))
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
        std::fs::write(&key_file, b"KEYS").expect("same-length rewrite");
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
        std::fs::write(sibling(root, &watched, ""), b"KEYS").expect("same-length rewrite");
        let moved = super::key_tree_stamp(root, &both).expect("moved");
        assert!(!keyed.is_held_by(&moved));
    }

    /// Rewrites, each straight after a stamp, that a stamp must see.
    const REWRITES: usize = 8;

    #[test]
    fn a_same_length_rewrite_straight_after_a_stamp_moves_it() {
        // File times advance in coarse ticks on many filesystems (ZFS among
        // them), so without settling, a rewrite landing in the same tick as
        // the write before it would keep the key file's whole identity.
        let temp = tempfile::tempdir().expect("temp");
        let root = temp.path();
        let watched = scope("watched");
        std::fs::create_dir(root.join(mneme_store::keytree::KEYTREE_DIRECTORY)).expect("tree");
        let key_file = sibling(root, &watched, "");
        let stamp_now = || super::key_tree_stamp(root, &watching(&watched)).expect("stamp");
        for round in 0..REWRITES {
            std::fs::write(&key_file, b"seed").expect("key file");
            let stamped = stamp_now();
            std::fs::write(&key_file, b"keys").expect("same-length rewrite");
            assert_ne!(stamp_now(), stamped, "rewrite {round}");
        }
    }

    #[test]
    fn a_change_time_settles_once_a_later_write_must_move_it() {
        let second = super::NANOS_PER_SECOND;
        let tick = super::CLOCK_TICK_NANOS;
        // A fine change time settles one clock tick on.
        let fine = 7 * second + 123_456_789;
        assert_eq!(super::time_precision_nanos(123_456_789), 1);
        assert_eq!(super::unsettled_nanos(fine, fine), tick);
        assert_eq!(super::unsettled_nanos(fine, fine + tick), 0);
        // One on a multiple of 10 ms may come from a filesystem that keeps
        // 10 ms (exFAT), so it settles 10 ms on.
        let centi = 7 * second + 120_000_000;
        assert_eq!(super::time_precision_nanos(120_000_000), 10_000_000);
        assert_eq!(super::unsettled_nanos(centi, centi), tick.max(10_000_000));
        // One on a whole second may come from one that keeps even seconds.
        assert_eq!(super::time_precision_nanos(0), 2 * second);
        assert_eq!(super::unsettled_nanos(7 * second, 8 * second), second);
        assert!(super::unsettled_nanos(7 * second, 9 * second) <= 0);
        // A change time ahead of the clock outlasts any wait.
        assert!(super::unsettled_nanos(fine + second, fine) > super::SETTLE_WAIT_LIMIT_NANOS);
    }

    /// A clock behind every change time, under which no key file settles.
    fn epoch() -> i128 {
        0
    }

    #[test]
    fn a_key_file_that_cannot_settle_is_identified_by_its_content() {
        let temp = tempfile::tempdir().expect("temp");
        let tree = temp.path().join("scope.db");
        let unsettled = |tree: &std::path::Path| match super::key_file(tree, epoch).expect("read") {
            Some(super::KeyFile::Unsettled { stamp, digest }) => Some((stamp, digest)),
            Some(super::KeyFile::Settled(_)) | None => None,
        };
        std::fs::write(&tree, b"keys").expect("key file");
        let (stamp, digest) = unsettled(&tree).expect("an unsettled key file");
        // An unchanged file keeps the same content identity.
        assert_eq!(unsettled(&tree), Some((stamp, digest)));
        std::fs::write(&tree, b"KEYS").expect("same-length rewrite");
        let (_, rewritten) = unsettled(&tree).expect("an unsettled rewrite");
        assert_ne!(rewritten, digest);
        // Under the real clock the same file settles once its tick has passed.
        let settled = super::key_file(&tree, super::file_clock_now).expect("settled");
        assert!(
            matches!(settled, Some(super::KeyFile::Settled(_))),
            "{settled:?}"
        );
        std::fs::remove_file(&tree).expect("remove key file");
        assert_eq!(super::key_file(&tree, epoch).expect("absent"), None);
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

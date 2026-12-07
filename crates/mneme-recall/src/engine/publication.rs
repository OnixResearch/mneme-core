//! The shared workspace lock and the fresh handle a recall reads live custody
//! through.
//!
//! A key puncture leaves the eligibility generation unchanged, so a generation
//! check alone cannot see one. Erasure barriers, key punctures and restores
//! hold [`mneme_store::coordinator::LOCK_FILE`] exclusively while they change
//! custody. A recall reads custody and generation while holding that lock
//! shared, so every such change either completed before the read, which
//! observes it, or starts only after the read is done.
//!
//! The recall's own handle may be a read-only handle whose ledger connection
//! was opened `immutable=1` and never observes a later write, and the restore
//! gate it applies is the one it read when it was opened. Custody is therefore
//! always read through a fresh read-only handle opened under the shared lock.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Tries to take the shared lock before the recall refuses to publish.
const LOCK_TRIES: u32 = 400;
/// The longest pause between two tries; with [`LOCK_TRIES`], a two-second wait.
const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(5);

/// A shared hold on the workspace lock.
pub(crate) struct SharedHold {
    /// The lock file, held shared until this is dropped. `None` is a
    /// workspace no custody writer has ever locked; the hold is then confirmed
    /// only if the lock file is still absent once the read is done.
    file: Option<std::fs::File>,
}

fn refusal(path: &std::path::Path, what: &str) -> mneme_store::Failure {
    let error = std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    mneme_store::Failure::io(path, error)
}

/// Open the workspace lock file under `root`; `None` is no lock file.
///
/// A symlinked or non-regular lock file refuses, and so does a file replaced
/// between the check and the open. Every custody writer creates the lock file
/// before it takes the lock, so an absent one means no barrier, puncture or
/// restore ever held it; that is accepted only while no scope key tree exists,
/// because an encrypted scope is never confirmed without the lock.
pub(crate) fn open_lock(root: &std::path::Path) -> mneme_store::Result<Option<std::fs::File>> {
    let path = root.join(mneme_store::coordinator::LOCK_FILE);
    let linked = match std::fs::symlink_metadata(&path) {
        Ok(linked) => linked,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let keys = root.join(mneme_store::keytree::KEYTREE_DIRECTORY);
            return match std::fs::symlink_metadata(&keys) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Ok(_) => Err(refusal(
                    &path,
                    "workspace lock is missing beside a key tree",
                )),
                Err(error) => Err(mneme_store::Failure::io(&keys, error)),
            };
        }
        Err(error) => return Err(mneme_store::Failure::io(&path, error)),
    };
    if !linked.is_file() {
        return Err(refusal(&path, "workspace lock is not a regular file"));
    }
    let file =
        std::fs::File::open(&path).map_err(|error| mneme_store::Failure::io(&path, error))?;
    let opened = file
        .metadata()
        .map_err(|error| mneme_store::Failure::io(&path, error))?;
    let identity = crate::engine::reuse::integrity::device_and_inode;
    if identity(&opened) != identity(&linked) {
        return Err(refusal(&path, "workspace lock changed while it was opened"));
    }
    Ok(Some(file))
}

/// Take the workspace lock shared, waiting for an exclusive holder no longer
/// than the request's remaining time and never past a two-second bound.
///
/// Running out of request time or observing cancellation stops the attempt;
/// a lock that stays exclusively held past the bound refuses.
pub(crate) fn hold_shared(
    root: &std::path::Path,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<SharedHold> {
    let path = root.join(mneme_store::coordinator::LOCK_FILE);
    let Some(file) = open_lock(root)? else {
        return Ok(SharedHold { file: None });
    };
    for _ in 0..LOCK_TRIES {
        match file.try_lock_shared() {
            Ok(()) => return Ok(SharedHold { file: Some(file) }),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(mneme_store::Failure::io(&path, error).into());
            }
        }
        let remaining = budget.remaining_time()?;
        std::thread::sleep(LOCK_RETRY.min(remaining));
    }
    let held = std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "workspace stayed exclusively locked",
    );
    Err(mneme_store::Failure::io(&path, held).into())
}

impl SharedHold {
    /// End the hold. An unlocked read is confirmed only when the lock file is
    /// still absent, so no custody writer started while it ran; otherwise the
    /// attempt is retried as a barrier advance under `generation`.
    pub(crate) fn release(
        self,
        root: &std::path::Path,
        generation: u64,
    ) -> crate::engine::AttemptResult<()> {
        if let Some(file) = self.file {
            drop(file);
            return Ok(());
        }
        if open_lock(root)?.is_none() {
            return Ok(());
        }
        let started = crate::failure::QueryError::BarrierAdvanced {
            pinned: generation,
            current: generation,
        };
        Err(started.into())
    }
}

/// Run `read` against a fresh read-only handle on the workspace at `root`,
/// opened and read while the workspace lock is held shared.
pub(crate) fn read_live<T>(
    root: &std::path::Path,
    generation: u64,
    budget: &mut crate::engine::WorkBudget,
    read: impl FnOnce(&mneme_store::Workspace) -> crate::engine::AttemptResult<T>,
) -> crate::engine::AttemptResult<T> {
    let hold = hold_shared(root, budget)?;
    let config = mneme_store::WorkspaceConfig::new(
        Box::new(mneme_store::SystemClock),
        Box::new(mneme_store::NoFaults),
    );
    let live = mneme_store::Workspace::open_read_only(root, config)
        .map_err(crate::failure::QueryError::from)?;
    let value = read(&live)?;
    drop(live);
    hold.release(root, generation)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    fn lock_path(root: &std::path::Path) -> std::path::PathBuf {
        root.join(mneme_store::coordinator::LOCK_FILE)
    }

    #[test]
    fn an_absent_lock_is_accepted_only_without_a_key_tree() {
        let temp = tempfile::tempdir().expect("temp");
        assert!(matches!(super::open_lock(temp.path()), Ok(None)));
        std::fs::create_dir(temp.path().join(mneme_store::keytree::KEYTREE_DIRECTORY))
            .expect("key tree");
        assert!(super::open_lock(temp.path()).is_err());
        std::fs::write(lock_path(temp.path()), b"").expect("lock file");
        assert!(matches!(super::open_lock(temp.path()), Ok(Some(_))));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_or_non_regular_lock_is_refused() {
        let temp = tempfile::tempdir().expect("temp");
        let target = temp.path().join("elsewhere.lock");
        std::fs::write(&target, b"").expect("target");
        std::os::unix::fs::symlink(&target, lock_path(temp.path())).expect("symlink");
        assert!(super::open_lock(temp.path()).is_err());
        std::fs::remove_file(lock_path(temp.path())).expect("unlink");
        std::fs::create_dir(lock_path(temp.path())).expect("directory");
        assert!(super::open_lock(temp.path()).is_err());
    }
}

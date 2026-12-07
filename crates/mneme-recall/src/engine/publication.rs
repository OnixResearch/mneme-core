//! The shared workspace lock a recall holds while it confirms an answer.
//!
//! A key puncture leaves the eligibility generation unchanged, so a generation
//! check alone cannot see one. Erasure barriers, key punctures and restores
//! hold [`mneme_store::coordinator::LOCK_FILE`] exclusively while they change
//! custody. A recall rechecks custody and generation while holding that lock
//! shared, so every such change either completed before the recheck, which
//! observes it, or starts only after the answer is published.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Tries to take the shared lock before the recall refuses to publish.
const LOCK_TRIES: u32 = 400;
/// The pause between two tries; with [`LOCK_TRIES`], a two-second wait.
const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(5);

/// A shared hold on the workspace lock, released when dropped.
pub(crate) struct SharedHold {
    _file: std::fs::File,
}

/// Take the workspace lock shared, waiting a bounded time for an exclusive
/// holder to finish. A missing lock file or a lock that stays exclusively held
/// refuses, so custody is never confirmed without it.
pub(crate) fn hold_shared(root: &std::path::Path) -> mneme_store::Result<SharedHold> {
    let path = root.join(mneme_store::coordinator::LOCK_FILE);
    let file =
        std::fs::File::open(&path).map_err(|error| mneme_store::Failure::io(&path, error))?;
    for _ in 1..LOCK_TRIES {
        match file.try_lock_shared() {
            Ok(()) => return Ok(SharedHold { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY),
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(mneme_store::Failure::io(&path, error));
            }
        }
    }
    match file.try_lock_shared() {
        Ok(()) => Ok(SharedHold { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(mneme_store::Failure::io(
            &path,
            std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "workspace stayed exclusively locked",
            ),
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(mneme_store::Failure::io(&path, error)),
    }
}

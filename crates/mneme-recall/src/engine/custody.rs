//! Custody state read through a fresh read-only handle.
//!
//! Every function here reads `live`, a handle [`crate::engine::publication::read_live`]
//! opened under the shared workspace lock, never the recall's own handle, whose
//! connection may be pinned to the ledger as it was when it was opened.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Translate a live store read so a barrier refusal joins the retried path.
pub(crate) fn live_barrier<T>(
    live: &mneme_store::Workspace,
    result: mneme_store::Result<T>,
    generation: u64,
) -> crate::engine::AttemptResult<T> {
    result.map_err(|error| {
        crate::engine::AttemptFailure::Error(crate::engine::barrier_failure(
            live, error, generation,
        ))
    })
}

/// The recorded key puncture barriers of every scope in `scopes`.
pub(crate) fn punctures_of(
    live: &mneme_store::Workspace,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    generation: u64,
) -> crate::engine::AttemptResult<crate::engine::reuse::PunctureMark> {
    scopes
        .iter()
        .map(|scope| {
            let barriers = live_barrier(live, live.key_puncture_barriers(scope), generation)?;
            Ok((scope.clone(), barriers))
        })
        .collect()
}

/// The custody state a view guarded by `scopes` holds now.
pub(crate) fn mark_of(
    live: &mneme_store::Workspace,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    generation: u64,
) -> crate::engine::AttemptResult<crate::engine::reuse::CustodyMark> {
    let suppressions = live_barrier(live, live.active_suppressions(), generation)?;
    Ok(crate::engine::reuse::CustodyMark {
        suppressions,
        punctures: punctures_of(live, scopes, generation)?,
    })
}

/// The custody state of `scopes` and the key-tree identity of `scopes` under
/// `root`, read together through a fresh handle under the shared workspace
/// lock.
pub(crate) fn observe(
    root: &std::path::Path,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    generation: u64,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<(
    crate::engine::reuse::CustodyMark,
    crate::engine::reuse::integrity::KeyTreeStamp,
)> {
    observe_with(
        root,
        scopes,
        generation,
        budget,
        crate::engine::reuse::integrity::key_tree_stamp,
    )
}

/// [`observe`], with the key-tree identity of `scopes` and of every other key
/// file under `root`: the state a load is read under before it knows which
/// scopes its snapshot reveals.
pub(crate) fn observe_census(
    root: &std::path::Path,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    generation: u64,
    budget: &mut crate::engine::WorkBudget,
) -> crate::engine::AttemptResult<(
    crate::engine::reuse::CustodyMark,
    crate::engine::reuse::integrity::KeyTreeStamp,
)> {
    observe_with(
        root,
        scopes,
        generation,
        budget,
        crate::engine::reuse::integrity::key_tree_census,
    )
}

/// The custody state of `scopes` and the key-tree identity `stamp` reads,
/// together through a fresh handle under the shared workspace lock.
fn observe_with(
    root: &std::path::Path,
    scopes: &std::collections::BTreeSet<mneme_core::ScopeId>,
    generation: u64,
    budget: &mut crate::engine::WorkBudget,
    stamp: fn(
        &std::path::Path,
        &std::collections::BTreeSet<mneme_core::ScopeId>,
    ) -> mneme_store::Result<crate::engine::reuse::integrity::KeyTreeStamp>,
) -> crate::engine::AttemptResult<(
    crate::engine::reuse::CustodyMark,
    crate::engine::reuse::integrity::KeyTreeStamp,
)> {
    crate::engine::publication::read_live(root, generation, budget, |live| {
        let mark = mark_of(live, scopes, generation)?;
        let keys = stamp(root, scopes)?;
        Ok((mark, keys))
    })
}

/// Confirm that an answer read from `served` under `generation` may be
/// published: the restore gate is open, the served revision still sits at its
/// sequence, and the generation, the custody of every scope the view holds and
/// the key-tree identity are unchanged. A change refuses as a barrier advance.
pub(crate) fn confirm_live(
    live: &mneme_store::Workspace,
    served: &crate::engine::reuse::Served,
    generation: u64,
) -> crate::engine::AttemptResult<()> {
    let current = live_barrier(live, live.eligibility_generation(), generation)?;
    let snapshot = served.pinned.view.snapshot();
    let at_sequence = live_barrier(
        live,
        live.revision_at_sequence(snapshot.sequence),
        generation,
    )?;
    let scopes = served.custody.scopes();
    let custody = mark_of(live, &scopes, generation)?;
    let keys = crate::engine::reuse::integrity::key_tree_stamp(live.root(), &scopes)?;
    let is_pinned = at_sequence == Some(snapshot.revision);
    let is_unchanged = custody == served.custody && keys == served.keys;
    if current == generation && is_pinned && is_unchanged {
        return Ok(());
    }
    let moved = crate::failure::QueryError::BarrierAdvanced {
        pinned: generation,
        current,
    };
    Err(moved.into())
}

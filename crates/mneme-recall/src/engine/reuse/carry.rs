//! Carrying a cached view's snapshot, history and revision sequences forward by
//! committed revision deltas.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// Most committed revisions one delta advance walks before a fresh load is cheaper.
const MAX_ADVANCE_STEPS: u64 = 64;

/// The snapshot and retained state a delta advance produced.
pub(crate) struct Advanced {
    pub(crate) snapshot: mneme_store::Snapshot,
    pub(crate) history: super::RecordHistory,
    pub(crate) sequences: super::RevisionSequences,
}

/// Records keyed by identity and revision, as a snapshot orders them.
type RecordSet = std::collections::BTreeMap<
    (mneme_core::RecordId, mneme_core::RevisionId),
    mneme_core::RecordEnvelope,
>;

/// Carry a view pinned at `from` to the committed revision `target`.
///
/// Every committed revision between the two is walked one delta at a time, so
/// each record whose retained history could have grown is reloaded, including a
/// revision that was committed and replaced inside the window. `None` means a
/// fresh load must answer instead.
pub(crate) fn advance(
    workspace: &mneme_store::Workspace,
    from: &mneme_store::Snapshot,
    base: super::ViewBase,
    target: mneme_core::WorkspaceRevisionId,
    generation: u64,
) -> Option<Advanced> {
    let walked = walk_deltas(workspace, from, target, generation)?;
    let snapshot = mneme_store::Snapshot {
        revision: target,
        sequence: walked.last.to_sequence,
        parent: walked.last.to_parent,
        manifest_digest: walked.last.to_manifest_digest,
        eligibility_generation: walked.last.eligibility_generation,
        records: walked.records.into_values().collect(),
        index: mneme_core::SnapshotIndex::new(),
    };
    let history = advance_history(workspace, &snapshot, base.history, &walked.touched)?;
    let sequences = advance_sequences(workspace, &snapshot, &history, base.sequences)?;
    let index = snapshot_index(&snapshot, &history);
    Some(Advanced {
        snapshot: mneme_store::Snapshot { index, ..snapshot },
        history,
        sequences,
    })
}

/// The record set at the end of a delta walk and every identity it touched.
struct Walked {
    records: RecordSet,
    touched: std::collections::BTreeSet<mneme_core::RecordId>,
    last: mneme_store::RevisionDelta,
}

fn walk_deltas(
    workspace: &mneme_store::Workspace,
    from: &mneme_store::Snapshot,
    target: mneme_core::WorkspaceRevisionId,
    generation: u64,
) -> Option<Walked> {
    let wanted = std::collections::BTreeSet::from([target]);
    let target_sequence = *workspace
        .revision_sequences_for(&wanted)
        .ok()?
        .get(&target)?;
    let steps = target_sequence.checked_sub(from.sequence)?;
    if steps == 0 || steps > MAX_ADVANCE_STEPS {
        return None;
    }
    let mut records: RecordSet = from
        .records
        .iter()
        .map(|record| ((record.record_id, record.revision_id), record.clone()))
        .collect();
    let mut touched = std::collections::BTreeSet::new();
    let mut previous = from.revision;
    let mut last = None;
    let mut sequence = from.sequence;
    while sequence < target_sequence {
        sequence = sequence.saturating_add(1);
        let next = workspace.revision_at_sequence(sequence).ok()??;
        let delta = workspace
            .revision_delta(previous, next, Some(generation))
            .ok()?;
        apply_delta(&mut records, &delta, &mut touched)?;
        previous = next;
        last = Some(delta);
    }
    if previous != target {
        return None;
    }
    Some(Walked {
        records,
        touched,
        last: last?,
    })
}

/// Apply one committed step, refusing a step that does not match the records
/// it is applied to.
fn apply_delta(
    records: &mut RecordSet,
    delta: &mneme_store::RevisionDelta,
    touched: &mut std::collections::BTreeSet<mneme_core::RecordId>,
) -> Option<()> {
    for removed in &delta.removed {
        records.remove(&(removed.record_id, removed.revision_id))?;
        touched.insert(removed.record_id);
    }
    for added in &delta.added {
        let key = (added.record_id, added.revision_id);
        if records.insert(key, added.clone()).is_some() {
            return None;
        }
        touched.insert(added.record_id);
    }
    Some(())
}

/// The retained history of the advanced snapshot: untouched records keep their
/// loaded history, touched records that are still present are reloaded, and
/// records that left the snapshot are dropped.
fn advance_history(
    workspace: &mneme_store::Workspace,
    snapshot: &mneme_store::Snapshot,
    mut history: super::RecordHistory,
    touched: &std::collections::BTreeSet<mneme_core::RecordId>,
) -> Option<super::RecordHistory> {
    let live: std::collections::BTreeSet<mneme_core::RecordId> = snapshot
        .records
        .iter()
        .map(|record| record.record_id)
        .collect();
    history.retain(|(record, _), _| live.contains(record) && !touched.contains(record));
    let reload: std::collections::BTreeSet<mneme_core::RecordId> =
        touched.intersection(&live).copied().collect();
    if reload.is_empty() {
        return Some(history);
    }
    let loaded = workspace.record_histories_of(snapshot, &reload).ok()?;
    history.extend(
        loaded
            .into_values()
            .flatten()
            .map(|record| ((record.record_id, record.revision_id), record)),
    );
    Some(history)
}

/// The sequences of exactly the revisions a view over `snapshot` looks up:
/// the pinned revision and every decision input or derivation evaluation
/// revision named in the snapshot or its history. Known sequences are kept and
/// only newly named revisions are read.
fn advance_sequences(
    workspace: &mneme_store::Workspace,
    snapshot: &mneme_store::Snapshot,
    history: &super::RecordHistory,
    known: super::RevisionSequences,
) -> Option<super::RevisionSequences> {
    let mut wanted = std::collections::BTreeSet::from([snapshot.revision]);
    let unhistoried = snapshot
        .records
        .iter()
        .filter(|record| !history.contains_key(&(record.record_id, record.revision_id)));
    for record in history.values().chain(unhistoried) {
        if let Some(revision) = named_revision(record)? {
            wanted.insert(revision);
        }
    }
    let missing: std::collections::BTreeSet<mneme_core::WorkspaceRevisionId> = wanted
        .iter()
        .filter(|revision| !known.contains_key(revision))
        .copied()
        .collect();
    let fetched = if missing.is_empty() {
        super::RevisionSequences::new()
    } else {
        workspace.revision_sequences_for(&missing).ok()?
    };
    Some(
        wanted
            .into_iter()
            .filter_map(|revision| {
                let sequence = known.get(&revision).or_else(|| fetched.get(&revision));
                sequence.map(|sequence| (revision, *sequence))
            })
            .collect(),
    )
}

/// The workspace revision a decision or derivation record names, if any.
///
/// `None` is a record that does not parse, which a fresh load refuses too.
fn named_revision(
    record: &mneme_core::RecordEnvelope,
) -> Option<Option<mneme_core::WorkspaceRevisionId>> {
    if record.kind == mneme_core::RecordKind::Decision {
        let decision = mneme_memory::DecisionView::parse(record.clone()).ok()?;
        return Some(Some(decision.input_revision));
    }
    if record.kind == mneme_core::RecordKind::Derivation {
        let derivation = mneme_memory::DerivationView::parse(record.clone()).ok()?;
        return Some(Some(derivation.evaluation_revision));
    }
    Some(None)
}

/// The index a snapshot load builds: every record is a current frontier head,
/// and every retained, unforgotten revision of a contained record that was
/// recorded at or before the snapshot sequence may serve as a pin.
fn snapshot_index(
    snapshot: &mneme_store::Snapshot,
    history: &super::RecordHistory,
) -> mneme_core::SnapshotIndex {
    let mut index = mneme_core::SnapshotIndex::new();
    for record in &snapshot.records {
        index.add_frontier_revision(
            record.record_id,
            record.kind,
            record.revision_id,
            &std::collections::BTreeSet::new(),
        );
    }
    for ((record, revision), envelope) in history {
        let is_recorded = envelope.recorded.revision_order() <= snapshot.sequence;
        if is_recorded && index.get(record).is_some() {
            index.record_revision(*record, *revision);
        }
    }
    index
}

#[cfg(test)]
mod tests {
    fn scope() -> mneme_core::ScopeId {
        mneme_core::ScopeId::new(mneme_core::ScopeClass::Project, "pinned").expect("scope")
    }

    fn revision_id(record: u8, revision: u8) -> mneme_core::RevisionId {
        mneme_core::RevisionId::from_bytes([record.wrapping_mul(16).wrapping_add(revision); 16])
    }

    fn entity(
        record: u8,
        revision: u8,
        predecessor: Option<u8>,
        label: &str,
    ) -> mneme_store::RecordDraft {
        mneme_store::RecordDraft {
            schema_version: 1,
            kind: mneme_core::RecordKind::Entity,
            record_id: mneme_core::RecordId::from_bytes([record; 16]),
            revision_id: revision_id(record, revision),
            predecessor: predecessor.map(|previous| revision_id(record, previous)),
            scope: scope(),
            payload: mneme_core::Payload::new([
                (
                    mneme_core::Symbol::from("entity-type"),
                    mneme_core::Value::symbol("project"),
                ),
                (
                    mneme_core::Symbol::from("label"),
                    mneme_core::Value::string(label.to_owned()),
                ),
                (
                    mneme_core::Symbol::from("properties"),
                    mneme_core::Value::dictionary([]),
                ),
            ]),
        }
    }

    fn commit(
        workspace: &mut mneme_store::Workspace,
        key: &str,
        records: Vec<mneme_store::RecordDraft>,
    ) {
        workspace
            .commit(mneme_store::CommitCommand {
                base: workspace.current_revision().expect("base"),
                actor: "pinned-test".to_owned(),
                scope: scope(),
                idempotency_key: key.to_owned(),
                records,
                source_blobs: Vec::new(),
                publications: Vec::new(),
                import_candidates: Vec::new(),
                retention: None,
            })
            .expect("commit");
    }

    /// What a fresh load reads for a view pinned at `revision`.
    fn fresh_load(
        workspace: &mneme_store::Workspace,
        revision: mneme_core::WorkspaceRevisionId,
        generation: u64,
    ) -> (mneme_store::Snapshot, mneme_memory::ViewContext) {
        let snapshot = workspace
            .snapshot_at(revision, Some(generation))
            .expect("snapshot");
        let context = mneme_memory::view_context(workspace, &snapshot).expect("context");
        (snapshot, context)
    }

    #[test]
    fn an_advanced_view_equals_a_fresh_load() {
        let temp = tempfile::tempdir().expect("temp");
        let config = mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        };
        let mut workspace = mneme_store::Workspace::create(temp.path(), config).expect("workspace");
        commit(
            &mut workspace,
            "base",
            vec![entity(1, 1, None, "Cedar"), entity(2, 1, None, "Birch")],
        );
        let generation = workspace.eligibility_generation().expect("generation");
        let from = workspace.current_revision().expect("from");
        let (snapshot, context) = fresh_load(&workspace, from, generation);

        // A replacement, an insert, and a revision committed and replaced
        // inside the advanced window.
        commit(
            &mut workspace,
            "replace",
            vec![entity(1, 2, Some(1), "Cedar two")],
        );
        commit(&mut workspace, "insert", vec![entity(3, 1, None, "Oak")]);
        commit(
            &mut workspace,
            "replace-insert",
            vec![entity(3, 2, Some(1), "Oak two")],
        );
        let head = workspace.current_revision().expect("head");
        let base = crate::engine::reuse::ViewBase {
            history: context.history,
            sequences: context.revision_sequences,
        };
        let advanced =
            super::advance(&workspace, &snapshot, base, head, generation).expect("advance");

        let (expected, expected_context) = fresh_load(&workspace, head, generation);
        // The snapshot comparison includes the index and its retained pins.
        assert_eq!(advanced.snapshot, expected);
        assert_eq!(advanced.history, expected_context.history);
        assert_eq!(advanced.sequences, expected_context.revision_sequences);
    }

    #[test]
    fn an_advance_refuses_a_moved_generation_and_a_long_window() {
        let temp = tempfile::tempdir().expect("temp");
        let config = mneme_store::WorkspaceConfig {
            clock: Box::new(mneme_store::FixedClock::new(
                mneme_core::Timestamp::from_nanos(1_000),
            )),
            faults: Box::new(mneme_store::NoFaults),
        };
        let mut workspace = mneme_store::Workspace::create(temp.path(), config).expect("workspace");
        commit(&mut workspace, "base", vec![entity(1, 1, None, "Cedar")]);
        let generation = workspace.eligibility_generation().expect("generation");
        let from = workspace.current_revision().expect("from");
        let (snapshot, context) = fresh_load(&workspace, from, generation);
        for step in 0..=super::MAX_ADVANCE_STEPS {
            let label = format!("Cedar {step}");
            let previous = u8::try_from(step.saturating_add(1)).expect("revision");
            let next = previous.wrapping_add(1);
            commit(
                &mut workspace,
                &label,
                vec![entity(1, next, Some(previous), &label)],
            );
        }
        let head = workspace.current_revision().expect("head");
        let base = || crate::engine::reuse::ViewBase {
            history: context.history.clone(),
            sequences: context.revision_sequences.clone(),
        };
        assert!(super::advance(&workspace, &snapshot, base(), head, generation).is_none());
        let stale_generation = generation.saturating_add(1);
        let one_step = workspace.revision_at_sequence(snapshot.sequence.saturating_add(1));
        let one_step = one_step.expect("sequence").expect("revision");
        assert!(
            super::advance(&workspace, &snapshot, base(), one_step, stale_generation).is_none()
        );
        assert!(super::advance(&workspace, &snapshot, base(), one_step, generation).is_some());
    }
}

//! Synit/SAM dataspace assertion projection types for `mneme-memory-ext`.
//!
//! Maps Mneme state transitions into canonical Preserves dataspace assertions:
//! - `<mneme-head-v1 scope rev_id seq eligibility_gen>`
//! - `<mneme-proposal-v1 scope record_id kind actor>`
//! - `<mneme-regime-drift-v1 scope assertion_id violated_clause>`
//! - `<mneme-sync-conflict-v1 scope doc_id competing_heads>`
//!
//! Subscriptions (`Observe`) are strictly gated by the session's UCAN-derived
//! [`mneme_memory::Access`], and disconnect or UCAN revocation retracts all
//! session-held assertions per Synit/SAM turn semantics.

use std::collections::{BTreeMap, BTreeSet};

use super::descriptors::blake3_ref;

/// `<mneme-head-v1 scope rev_id seq eligibility_gen>`
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HeadAssertion {
    pub scope: mneme_core::ScopeId,
    pub rev_id: String,
    pub seq: u64,
    pub eligibility_gen: u64,
}

/// `<mneme-proposal-v1 scope record_id kind actor>`
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProposalAssertion {
    pub scope: mneme_core::ScopeId,
    pub record_id: String,
    pub kind: String,
    pub actor: String,
}

/// `<mneme-regime-drift-v1 scope assertion_id violated_clause>`
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegimeDriftAssertion {
    pub scope: mneme_core::ScopeId,
    pub assertion_id: String,
    pub violated_clause: String,
}

/// `<mneme-sync-conflict-v1 scope doc_id competing_heads>`
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SyncConflictAssertion {
    pub scope: mneme_core::ScopeId,
    pub doc_id: String,
    pub competing_heads: Vec<String>,
}

/// Canonical SAM dataspace assertion emitted by `mneme-memory-ext`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataspaceAssertion {
    Head(HeadAssertion),
    Proposal(ProposalAssertion),
    RegimeDrift(RegimeDriftAssertion),
    SyncConflict(SyncConflictAssertion),
}

impl DataspaceAssertion {
    /// Scope owning this assertion.
    pub fn scope(&self) -> &mneme_core::ScopeId {
        match self {
            Self::Head(item) => &item.scope,
            Self::Proposal(item) => &item.scope,
            Self::RegimeDrift(item) => &item.scope,
            Self::SyncConflict(item) => &item.scope,
        }
    }

    /// Canonical Preserves record label.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Head(_) => "mneme-head-v1",
            Self::Proposal(_) => "mneme-proposal-v1",
            Self::RegimeDrift(_) => "mneme-regime-drift-v1",
            Self::SyncConflict(_) => "mneme-sync-conflict-v1",
        }
    }

    /// Project this assertion into its canonical Preserves [`mneme_core::Value`].
    pub fn to_preserves(&self) -> mneme_core::Value {
        match self {
            Self::Head(item) => mneme_core::Value::record_named(
                "mneme-head-v1",
                vec![
                    mneme_core::Value::string(item.scope.to_string()),
                    mneme_core::Value::string(&item.rev_id),
                    mneme_core::Value::integer(item.seq),
                    mneme_core::Value::integer(item.eligibility_gen),
                ],
            ),
            Self::Proposal(item) => mneme_core::Value::record_named(
                "mneme-proposal-v1",
                vec![
                    mneme_core::Value::string(item.scope.to_string()),
                    mneme_core::Value::string(&item.record_id),
                    mneme_core::Value::string(&item.kind),
                    mneme_core::Value::string(&item.actor),
                ],
            ),
            Self::RegimeDrift(item) => mneme_core::Value::record_named(
                "mneme-regime-drift-v1",
                vec![
                    mneme_core::Value::string(item.scope.to_string()),
                    mneme_core::Value::string(&item.assertion_id),
                    mneme_core::Value::string(&item.violated_clause),
                ],
            ),
            Self::SyncConflict(item) => {
                let mut heads = item.competing_heads.clone();
                heads.sort();
                heads.dedup();
                mneme_core::Value::record_named(
                    "mneme-sync-conflict-v1",
                    vec![
                        mneme_core::Value::string(item.scope.to_string()),
                        mneme_core::Value::string(&item.doc_id),
                        mneme_core::Value::sequence(
                            heads.into_iter().map(mneme_core::Value::string).collect(),
                        ),
                    ],
                )
            }
        }
    }

    /// Canonical BLAKE3 assertion handle computed over canonical Preserves bytes.
    pub fn assertion_ref(&self) -> String {
        blake3_ref(&mneme_core::binary::encode(&self.to_preserves()))
    }
}

/// Kind filter used in an `Observe` subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObserveKind {
    Head,
    Proposal,
    RegimeDrift,
    SyncConflict,
}

impl ObserveKind {
    fn matches(self, assertion: &DataspaceAssertion) -> bool {
        matches!(
            (self, assertion),
            (Self::Head, DataspaceAssertion::Head(_))
                | (Self::Proposal, DataspaceAssertion::Proposal(_))
                | (Self::RegimeDrift, DataspaceAssertion::RegimeDrift(_))
                | (Self::SyncConflict, DataspaceAssertion::SyncConflict(_))
        )
    }
}

/// Turn-level SAM dataspace event delivered to an authorized observer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataspaceEvent {
    Asserted {
        assertion_ref: String,
        assertion: DataspaceAssertion,
    },
    Retracted {
        assertion_ref: String,
    },
}

/// One active `Observe` subscription bound to a UCAN grant reference and
/// [`mneme_memory::Access`].
#[derive(Clone, Debug)]
struct ObserverSubscription {
    grant_ref: String,
    access: mneme_memory::Access,
    kinds: BTreeSet<ObserveKind>,
    delivered: BTreeSet<String>,
}

/// In-extension Synit/SAM dataspace coordinator managing assertions and
/// UCAN-scoped `Observe` subscriptions.
#[derive(Clone, Debug, Default)]
pub struct DataspaceHub {
    active: BTreeMap<String, DataspaceAssertion>,
    subscriptions: BTreeMap<String, ObserverSubscription>,
}

impl DataspaceHub {
    /// Create an empty dataspace hub.
    pub fn new() -> Self {
        Self::default()
    }

    /// Assert a state projection into the dataspace and return the per-subscriber
    /// assertion events (filtered by each subscriber's UCAN `Access`).
    pub fn assert_fact(
        &mut self,
        assertion: DataspaceAssertion,
    ) -> BTreeMap<String, Vec<DataspaceEvent>> {
        let assertion_ref = assertion.assertion_ref();
        if self.active.contains_key(&assertion_ref) {
            return BTreeMap::new();
        }
        self.active.insert(assertion_ref.clone(), assertion.clone());
        let mut deliveries = BTreeMap::new();
        for (sub_id, sub) in &mut self.subscriptions {
            if sub.access.allows(assertion.scope())
                && sub.kinds.iter().any(|kind| kind.matches(&assertion))
            {
                sub.delivered.insert(assertion_ref.clone());
                deliveries.insert(
                    sub_id.clone(),
                    vec![DataspaceEvent::Asserted {
                        assertion_ref: assertion_ref.clone(),
                        assertion: assertion.clone(),
                    }],
                );
            }
        }
        deliveries
    }

    /// Retract an existing assertion by reference and notify subscribed observers.
    pub fn retract_fact(&mut self, assertion_ref: &str) -> BTreeMap<String, Vec<DataspaceEvent>> {
        if self.active.remove(assertion_ref).is_none() {
            return BTreeMap::new();
        }
        let mut deliveries = BTreeMap::new();
        for (sub_id, sub) in &mut self.subscriptions {
            if sub.delivered.remove(assertion_ref) {
                deliveries.insert(
                    sub_id.clone(),
                    vec![DataspaceEvent::Retracted {
                        assertion_ref: assertion_ref.to_owned(),
                    }],
                );
            }
        }
        deliveries
    }

    /// Atomically replace the head assertion for `head.scope` with `head`.
    pub fn publish_head(&mut self, head: HeadAssertion) -> BTreeMap<String, Vec<DataspaceEvent>> {
        let stale: Vec<String> = self
            .active
            .iter()
            .filter_map(|(key, value)| match value {
                DataspaceAssertion::Head(existing) if existing.scope == head.scope => {
                    Some(key.clone())
                }
                _ => None,
            })
            .collect();
        let mut combined: BTreeMap<String, Vec<DataspaceEvent>> = BTreeMap::new();
        for key in stale {
            for (sub, events) in self.retract_fact(&key) {
                combined.entry(sub).or_default().extend(events);
            }
        }
        for (sub, events) in self.assert_fact(DataspaceAssertion::Head(head)) {
            combined.entry(sub).or_default().extend(events);
        }
        combined
    }

    /// Register a UCAN-scoped `Observe` subscription and return the initial
    /// snapshot of authorized matching assertions.
    pub fn observe(
        &mut self,
        subscription_id: impl Into<String>,
        grant_ref: impl Into<String>,
        access: mneme_memory::Access,
        kinds: BTreeSet<ObserveKind>,
    ) -> Vec<DataspaceEvent> {
        let mut initial = Vec::new();
        let mut delivered = BTreeSet::new();
        for (assertion_ref, assertion) in &self.active {
            if access.allows(assertion.scope()) && kinds.iter().any(|kind| kind.matches(assertion))
            {
                delivered.insert(assertion_ref.clone());
                initial.push(DataspaceEvent::Asserted {
                    assertion_ref: assertion_ref.clone(),
                    assertion: assertion.clone(),
                });
            }
        }
        self.subscriptions.insert(
            subscription_id.into(),
            ObserverSubscription {
                grant_ref: grant_ref.into(),
                access,
                kinds,
                delivered,
            },
        );
        initial
    }

    /// Disconnect a session subscription and emit retractions for every
    /// assertion it held.
    pub fn disconnect(&mut self, subscription_id: &str) -> Vec<DataspaceEvent> {
        let Some(sub) = self.subscriptions.remove(subscription_id) else {
            return Vec::new();
        };
        sub.delivered
            .into_iter()
            .map(|assertion_ref| DataspaceEvent::Retracted { assertion_ref })
            .collect()
    }

    /// Revoke a UCAN grant reference, tearing down every bound subscription and
    /// emitting retractions per Synit/SAM turn semantics.
    pub fn revoke_grant(&mut self, grant_ref: &str) -> BTreeMap<String, Vec<DataspaceEvent>> {
        let doomed: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|&(_, sub)| sub.grant_ref == grant_ref)
            .map(|(sub_id, _)| sub_id.clone())
            .collect();
        let mut retractions = BTreeMap::new();
        for sub_id in doomed {
            let events = self.disconnect(&sub_id);
            retractions.insert(sub_id, events);
        }
        retractions
    }

    /// Current active assertion count.
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Active subscriber count.
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn subscriber_count(&self) -> usize {
        self.subscriptions.len()
    }
}

//! Prospective memory watch subscriptions backed by standing DBSP/Z-set IVM views (issue #68).
//!
//! Callers register bounded, scope-authorized Datalog watch subscriptions in a
//! [`WatchRegistry`] (also aliased as [`WatchService`]). Each subscription owns
//! a single-scope [`crate::StandingViews`] instance narrowed strictly to its
//! registered scope, so even callers holding multi-scope or operator access
//! never observe cross-scope tuples, entities, or commits through a watch.
//!
//! - Same custody, new revision: advances the standing view in `O(Delta)` and
//!   emits deterministic [`WatchNotification`] records only when the watched
//!   `target_relation` actually changes.
//! - Custody or erasure barrier advance (forgetting, suppression, key puncture):
//!   drops the standing view and rebuilds from scratch over the live post-erasure
//!   snapshot. Forgotten records never fire positive triggers, and previously
//!   active tuples retracted across an erasure barrier are fenced via one-way
//!   BLAKE3 tuple digests (`erasure_fenced = true`, `fenced_retractions > 0`)
//!   without retaining or leaking forgotten plaintext values.
// Octet structural exception: domain-qualified names are intentional

/// Default maximum subscriptions allowed in one scope.
pub const DEFAULT_MAX_SUBSCRIPTIONS_PER_SCOPE: u32 = 32;

/// Default maximum total subscriptions allowed in one registry.
pub const DEFAULT_MAX_TOTAL_SUBSCRIPTIONS: u32 = 256;

/// Default maximum rules allowed in one watch subscription bundle.
pub const DEFAULT_MAX_RULES_PER_WATCH: u32 = 32;

/// Default maximum distinct predicates (base + derived) allowed in one watch.
pub const DEFAULT_MAX_PREDICATES_PER_WATCH: u32 = 32;

/// Default maximum work/fuel charged per advancement step.
pub const DEFAULT_MAX_FUEL_PER_STEP: u64 = 100_000;

/// Default maximum materialized rows allowed per watch view.
pub const DEFAULT_MAX_ROWS_PER_WATCH: u64 = 10_000;

/// Default maximum emitted delta tuples (added + removed) per notification.
pub const DEFAULT_MAX_DELTA_TUPLES_PER_NOTIFICATION: u32 = 512;

/// Maximum UTF-8 byte length of a watch subscription identifier.
pub const MAX_WATCH_ID_BYTES: u32 = 128;

/// Maximum UTF-8 byte length of a watch subscription display name.
pub const MAX_WATCH_NAME_BYTES: u32 = 256;

const WATCH_TUPLE_DIGEST_DOMAIN: &[u8] = b"mneme.datalog.watch.tuple-digest.v1\0";
const WATCH_SCHEMA_VERSION: u32 = 3;

/// Hard resource bounds enforced across a [`WatchRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchRegistryLimits {
    pub max_subscriptions_per_scope: u32,
    pub max_total_subscriptions: u32,
    pub max_rules_per_watch: u32,
    pub max_predicates_per_watch: u32,
    pub max_fuel_per_step: u64,
    pub max_rows_per_watch: u64,
    pub max_delta_tuples_per_notification: u32,
}

impl Default for WatchRegistryLimits {
    fn default() -> Self {
        WatchRegistryLimits {
            max_subscriptions_per_scope: DEFAULT_MAX_SUBSCRIPTIONS_PER_SCOPE,
            max_total_subscriptions: DEFAULT_MAX_TOTAL_SUBSCRIPTIONS,
            max_rules_per_watch: DEFAULT_MAX_RULES_PER_WATCH,
            max_predicates_per_watch: DEFAULT_MAX_PREDICATES_PER_WATCH,
            max_fuel_per_step: DEFAULT_MAX_FUEL_PER_STEP,
            max_rows_per_watch: DEFAULT_MAX_ROWS_PER_WATCH,
            max_delta_tuples_per_notification: DEFAULT_MAX_DELTA_TUPLES_PER_NOTIFICATION,
        }
    }
}

/// One bounded, scope-authorized Datalog watch subscription.
#[derive(Clone, Debug)]
pub struct WatchSubscription {
    pub id: String,
    pub scope: mneme_core::ScopeId,
    pub name: String,
    pub bundle: crate::RuleBundle,
    pub target_relation: String,
    pub max_rows: u64,
    pub max_fuel: u64,
    pub max_delta_tuples: u32,
}

/// Initial state reported after registering and priming one watch subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchSubscriptionState {
    pub subscription_id: String,
    pub scope: mneme_core::ScopeId,
    pub target_relation: String,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub erasure_generation: u64,
    pub active_tuples: u64,
}

/// Tuple-level delta emitted for one watch subscription at one revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchDelta {
    pub added: Vec<Vec<mneme_core::Value>>,
    pub removed: Vec<Vec<mneme_core::Value>>,
    /// True when `added` or `removed` was bounded by `max_delta_tuples`.
    pub truncated: bool,
    /// Number of added tuples omitted due to truncation.
    pub omitted_added: u64,
    /// Number of removed tuples omitted due to truncation.
    pub omitted_removed: u64,
    /// True when an erasure/forgetting or custody barrier triggered a clean
    /// rebuild; forgotten values are never emitted in `added` or `removed`.
    pub erasure_fenced: bool,
    /// Number of previously-active tuples retracted across an erasure/custody
    /// barrier (reported as a count only, never leaking forgotten values).
    pub fenced_retractions: u64,
}

impl WatchDelta {
    /// Whether this delta carries no observable tuple changes or fenced retractions.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.fenced_retractions == 0
            && !self.truncated
    }
}

/// Deterministic prospective-memory notification produced by advancing a watch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchNotification {
    pub subscription_id: String,
    pub subscription_name: String,
    pub scope: mneme_core::ScopeId,
    pub target_relation: String,
    pub revision: mneme_core::WorkspaceRevisionId,
    pub erasure_generation: u64,
    pub refresh: crate::StandingViewRefresh,
    pub work: u64,
    pub delta: WatchDelta,
}

/// Typed fail-closed errors for watch registration and advancement.
#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("watch id must be non-empty and at most {max_bytes} bytes")]
    InvalidId { max_bytes: u32 },

    #[error("watch name must be non-empty and at most {max_bytes} bytes")]
    InvalidName { max_bytes: u32 },

    #[error("duplicate watch subscription id '{id}'")]
    DuplicateSubscription { id: String },

    #[error("watch subscription '{id}' not found")]
    UnknownSubscription { id: String },

    #[error("caller is not authorized for watch scope {scope}")]
    UnauthorizedScope { scope: mneme_core::ScopeId },

    #[error("target relation '{relation}' is not declared in the watch rule bundle")]
    UnknownTargetRelation { relation: String },

    #[error("watch subscription limit exceeded: {message}")]
    SubscriptionLimitExceeded { message: String },

    #[error("watch program limit exceeded: {message}")]
    ProgramLimitExceeded { message: String },

    #[error("watch resource limit exceeded: {message}")]
    ResourceLimitExceeded { message: String },

    #[error(transparent)]
    Datalog(#[from] crate::Error),

    #[error(transparent)]
    Store(#[from] mneme_store::Failure),
}

struct RegisteredWatch {
    subscription: WatchSubscription,
    views: crate::StandingViews,
    /// One-way BLAKE3 digests of currently active tuples in `target_relation`.
    /// Storing digests instead of raw tuples guarantees forgotten values are
    /// never retained in memory or leaked across an erasure barrier.
    seen_digests: std::collections::BTreeSet<[u8; 32]>,
    last_revision: mneme_core::WorkspaceRevisionId,
    last_generation: u64,
}

/// Prospective memory registry maintaining bounded, scope-isolated Datalog watches
/// directly on [`crate::StandingViews`] DBSP/Z-set IVM views.
pub struct WatchRegistry {
    limits: WatchRegistryLimits,
    watches: std::collections::BTreeMap<String, RegisteredWatch>,
}

/// Service alias for [`WatchRegistry`].
pub type WatchService = WatchRegistry;

impl WatchRegistry {
    /// Create an empty registry bounded by `limits`.
    pub fn new(limits: WatchRegistryLimits) -> Self {
        WatchRegistry {
            limits,
            watches: std::collections::BTreeMap::new(),
        }
    }

    /// Configured hard resource limits of this registry.
    pub fn limits(&self) -> &WatchRegistryLimits {
        &self.limits
    }

    /// Number of currently registered subscriptions across all scopes.
    pub fn subscription_count(&self) -> u32 {
        self.watches
            .keys()
            .fold(0_u32, |count, _| count.saturating_add(1))
    }

    /// Number of currently registered subscriptions in `scope`.
    pub fn scope_subscription_count(&self, scope: &mneme_core::ScopeId) -> u32 {
        self.watches
            .values()
            .filter(|entry| entry.subscription.scope == *scope)
            .fold(0_u32, |count, _| count.saturating_add(1))
    }

    /// Look up one registered subscription by identifier.
    pub fn subscription(&self, id: &str) -> Option<&WatchSubscription> {
        self.watches.get(id).map(|entry| &entry.subscription)
    }

    /// List registered subscriptions in deterministic identifier order.
    pub fn subscriptions(&self) -> Vec<&WatchSubscription> {
        self.watches
            .values()
            .map(|entry| &entry.subscription)
            .collect()
    }

    /// Validate, authorize, register, and prime a new bounded watch subscription.
    ///
    /// The underlying standing view is narrowed strictly to `subscription.scope`
    /// so it can never observe foreign scopes even if the caller holds multi-scope
    /// or operator access.
    pub fn register(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        access: &mneme_memory::Access,
        subscription: WatchSubscription,
    ) -> Result<WatchSubscriptionState, WatchError> {
        self.validate_subscription(&subscription, access)?;
        let mut views = crate::StandingViews::new(crate::StandingViewLimits {
            max_views: 1,
            max_total_rows: subscription.max_rows,
        });
        let request = standing_view_request(&subscription, None)?;
        let (outcome, initial_delta) = views.refresh_with_relation_delta(
            workspace,
            &request,
            &subscription.target_relation,
        )?;
        let seen_digests = match initial_delta {
            crate::maintained::StandingRelationDelta::Snapshot { tuples, .. } => tuples
                .iter()
                .map(|tuple| tuple_digest(&subscription.target_relation, tuple))
                .collect(),
            crate::maintained::StandingRelationDelta::Empty
            | crate::maintained::StandingRelationDelta::Incremental(_) => {
                std::collections::BTreeSet::new()
            }
        };
        let active_tuples =
            u64::try_from(seen_digests.len()).map_err(|_| WatchError::ResourceLimitExceeded {
                message: "active watch tuple count overflow".to_owned(),
            })?;
        let state = WatchSubscriptionState {
            subscription_id: subscription.id.clone(),
            scope: subscription.scope.clone(),
            target_relation: subscription.target_relation.clone(),
            revision: outcome.context.served_revision,
            erasure_generation: outcome.context.eligibility_generation,
            active_tuples,
        };
        let id = subscription.id.clone();
        self.watches.insert(
            id,
            RegisteredWatch {
                subscription,
                views,
                seen_digests,
                last_revision: outcome.context.served_revision,
                last_generation: outcome.context.eligibility_generation,
            },
        );
        Ok(state)
    }

    /// Remove a registered watch subscription and drop its standing view state.
    pub fn unregister(&mut self, id: &str) -> Result<WatchSubscription, WatchError> {
        self.watches
            .remove(id)
            .map(|entry| entry.subscription)
            .ok_or_else(|| WatchError::UnknownSubscription { id: id.to_owned() })
    }

    /// Advance all subscriptions authorized by `access` to `revision` (or head
    /// when `None`) in `O(Delta)` and emit deterministic notifications for those
    /// with observable changes or fenced erasure retractions.
    pub fn advance_to_revision(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        access: &mneme_memory::Access,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<Vec<WatchNotification>, WatchError> {
        let mut notifications = Vec::new();
        for entry in self.watches.values_mut() {
            if !access.allows(&entry.subscription.scope) {
                continue;
            }
            if let Some(notification) = advance_registered_watch(entry, workspace, revision)? {
                notifications.push(notification);
            }
        }
        Ok(notifications)
    }

    /// Advance all authorized subscriptions to the workspace head and return
    /// emitted notifications.
    pub fn poll_deltas(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        access: &mneme_memory::Access,
    ) -> Result<Vec<WatchNotification>, WatchError> {
        self.advance_to_revision(workspace, access, None)
    }

    /// Advance one named watch subscription to `revision` (or head when `None`).
    ///
    /// Fails closed with [`WatchError::UnknownSubscription`] if the subscription
    /// does not exist or `access` does not authorize its scope, preventing
    /// cross-tenant existence and scope-name oracles on a shared registry.
    pub fn advance_subscription(
        &mut self,
        workspace: &mut mneme_store::Workspace,
        access: &mneme_memory::Access,
        id: &str,
        revision: Option<mneme_core::WorkspaceRevisionId>,
    ) -> Result<Option<WatchNotification>, WatchError> {
        let Some(entry) = self.watches.get_mut(id) else {
            return Err(WatchError::UnknownSubscription { id: id.to_owned() });
        };
        if !access.allows(&entry.subscription.scope) {
            return Err(WatchError::UnknownSubscription { id: id.to_owned() });
        }
        advance_registered_watch(entry, workspace, revision)
    }

    fn validate_subscription(
        &self,
        subscription: &WatchSubscription,
        access: &mneme_memory::Access,
    ) -> Result<(), WatchError> {
        if subscription.id.trim().is_empty() || subscription.id.len() > MAX_WATCH_ID_BYTES as usize
        {
            return Err(WatchError::InvalidId {
                max_bytes: MAX_WATCH_ID_BYTES,
            });
        }
        if subscription.name.trim().is_empty()
            || subscription.name.len() > MAX_WATCH_NAME_BYTES as usize
        {
            return Err(WatchError::InvalidName {
                max_bytes: MAX_WATCH_NAME_BYTES,
            });
        }
        if self.watches.contains_key(&subscription.id) {
            return Err(WatchError::DuplicateSubscription {
                id: subscription.id.clone(),
            });
        }
        if !access.allows(&subscription.scope) {
            return Err(WatchError::UnauthorizedScope {
                scope: subscription.scope.clone(),
            });
        }
        if self.subscription_count() >= self.limits.max_total_subscriptions {
            return Err(WatchError::SubscriptionLimitExceeded {
                message: format!(
                    "total subscription limit ({}) reached",
                    self.limits.max_total_subscriptions
                ),
            });
        }
        if self.scope_subscription_count(&subscription.scope)
            >= self.limits.max_subscriptions_per_scope
        {
            return Err(WatchError::SubscriptionLimitExceeded {
                message: format!(
                    "per-scope subscription limit ({}) reached for {}",
                    self.limits.max_subscriptions_per_scope, subscription.scope
                ),
            });
        }
        validate_program_bounds(subscription, &self.limits)?;
        validate_resource_bounds(subscription, &self.limits)?;
        Ok(())
    }
}

/// Build a canonical watch bundle tracking playbooks that require re-verification
/// (`stale_playbook(PlaybookId, Version)`).
pub fn playbook_invalidation_watch_bundle(id: impl Into<String>) -> crate::RuleBundle {
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: id.into(),
        version: "1".to_owned(),
        schema_version: WATCH_SCHEMA_VERSION,
        base_predicates: std::collections::BTreeMap::from([("playbook".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["playbook".to_owned()]),
        rules: vec![crate::Rule::new(
            "watch_playbook_needs_reverification",
            crate::Atom::new(
                "stale_playbook",
                vec![crate::Term::var("p"), crate::Term::var("v")],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "playbook",
                vec![
                    crate::Term::var("p"),
                    crate::Term::var("v"),
                    crate::Term::constant(mneme_core::Value::symbol("needs-reverification")),
                ],
            ))],
        )],
    })
}

/// Build a canonical watch bundle detecting epistemic conflicts where two
/// accepted assertions affirm different values for the same `(Subject, Predicate)`
/// or an assertion and a denial directly contradict each other
/// (`epistemic_conflict(Subject, Predicate, Value)`).
pub fn conflict_watch_bundle(id: impl Into<String>) -> crate::RuleBundle {
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: id.into(),
        version: "1".to_owned(),
        schema_version: WATCH_SCHEMA_VERSION,
        base_predicates: std::collections::BTreeMap::from([
            ("assertion".to_owned(), 4),
            ("denial".to_owned(), 4),
        ]),
        complete_predicates: std::collections::BTreeSet::from([
            "assertion".to_owned(),
            "denial".to_owned(),
        ]),
        rules: vec![
            crate::Rule::new(
                "watch_disagreeing_values",
                crate::Atom::new(
                    "epistemic_conflict",
                    vec![
                        crate::Term::var("s"),
                        crate::Term::var("p"),
                        crate::Term::var("v1"),
                    ],
                ),
                vec![
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("s"),
                            crate::Term::var("p"),
                            crate::Term::var("v1"),
                            crate::Term::var("a1"),
                        ],
                    )),
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("s"),
                            crate::Term::var("p"),
                            crate::Term::var("v2"),
                            crate::Term::var("a2"),
                        ],
                    )),
                    crate::Literal::Compare {
                        op: crate::CompareOp::Ne,
                        left: crate::Term::var("v1"),
                        right: crate::Term::var("v2"),
                    },
                ],
            ),
            crate::Rule::new(
                "watch_direct_contradiction",
                crate::Atom::new(
                    "epistemic_conflict",
                    vec![
                        crate::Term::var("s"),
                        crate::Term::var("p"),
                        crate::Term::var("v"),
                    ],
                ),
                vec![
                    crate::Literal::Positive(crate::Atom::new(
                        "assertion",
                        vec![
                            crate::Term::var("s"),
                            crate::Term::var("p"),
                            crate::Term::var("v"),
                            crate::Term::var("a1"),
                        ],
                    )),
                    crate::Literal::Positive(crate::Atom::new(
                        "denial",
                        vec![
                            crate::Term::var("s"),
                            crate::Term::var("p"),
                            crate::Term::var("v"),
                            crate::Term::var("a2"),
                        ],
                    )),
                ],
            ),
        ],
    })
}

/// Build a canonical watch bundle tracking entities of a specific `entity_type`
/// (`watched_entity(EntityId, Label)`).
pub fn entity_touch_watch_bundle(
    id: impl Into<String>,
    entity_type: impl Into<String>,
) -> crate::RuleBundle {
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: id.into(),
        version: "1".to_owned(),
        schema_version: WATCH_SCHEMA_VERSION,
        base_predicates: std::collections::BTreeMap::from([("entity".to_owned(), 3)]),
        complete_predicates: std::collections::BTreeSet::from(["entity".to_owned()]),
        rules: vec![crate::Rule::new(
            "watch_entity_touch",
            crate::Atom::new(
                "watched_entity",
                vec![crate::Term::var("e"), crate::Term::var("label")],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "entity",
                vec![
                    crate::Term::var("e"),
                    crate::Term::constant(mneme_core::Value::symbol(entity_type.into())),
                    crate::Term::var("label"),
                ],
            ))],
        )],
    })
}

/// Build a canonical watch bundle tracking world-state facts (`regime_fact(FactKey, Value)`)
/// backed by standing DBSP views, suitable for driving a [`crate::envelopes::RegimeDriftWatch`]
/// in `O(Delta)` as assertions change.
pub fn regime_drift_watch_bundle(id: impl Into<String>) -> crate::RuleBundle {
    const ASSERTION_ARITY: usize = 4;
    crate::RuleBundle::new(crate::RuleBundleOptions {
        id: id.into(),
        version: "1".to_owned(),
        schema_version: WATCH_SCHEMA_VERSION,
        base_predicates: std::collections::BTreeMap::from([(
            "assertion".to_owned(),
            ASSERTION_ARITY,
        )]),
        complete_predicates: std::collections::BTreeSet::from(["assertion".to_owned()]),
        rules: vec![crate::Rule::new(
            "watch_regime_fact",
            crate::Atom::new(
                "regime_fact",
                vec![crate::Term::var("p"), crate::Term::var("v")],
            ),
            vec![crate::Literal::Positive(crate::Atom::new(
                "assertion",
                vec![
                    crate::Term::var("s"),
                    crate::Term::var("p"),
                    crate::Term::var("v"),
                    crate::Term::var("a"),
                ],
            ))],
        )],
    })
}

fn validate_program_bounds(
    subscription: &WatchSubscription,
    limits: &WatchRegistryLimits,
) -> Result<(), WatchError> {
    let rule_count = u32::try_from(subscription.bundle.rules.len()).map_err(|_| {
        WatchError::ProgramLimitExceeded {
            message: "watch rule count exceeds u32 range".to_owned(),
        }
    })?;
    if rule_count > limits.max_rules_per_watch {
        return Err(WatchError::ProgramLimitExceeded {
            message: format!(
                "watch rule count ({rule_count}) exceeds limit ({})",
                limits.max_rules_per_watch
            ),
        });
    }
    let program = subscription
        .bundle
        .validate()
        .map_err(crate::Error::InvalidBundle)?;
    let predicate_count =
        u32::try_from(program.arities.len()).map_err(|_| WatchError::ProgramLimitExceeded {
            message: "watch predicate count exceeds u32 range".to_owned(),
        })?;
    if predicate_count > limits.max_predicates_per_watch {
        return Err(WatchError::ProgramLimitExceeded {
            message: format!(
                "watch predicate count ({predicate_count}) exceeds limit ({})",
                limits.max_predicates_per_watch
            ),
        });
    }
    if !program.arities.contains_key(&subscription.target_relation) {
        return Err(WatchError::UnknownTargetRelation {
            relation: subscription.target_relation.clone(),
        });
    }
    Ok(())
}

fn validate_resource_bounds(
    subscription: &WatchSubscription,
    limits: &WatchRegistryLimits,
) -> Result<(), WatchError> {
    if subscription.max_rows == 0 || subscription.max_rows > limits.max_rows_per_watch {
        return Err(WatchError::ResourceLimitExceeded {
            message: format!(
                "watch max_rows ({}) must be in 1..={}",
                subscription.max_rows, limits.max_rows_per_watch
            ),
        });
    }
    if subscription.max_fuel == 0 || subscription.max_fuel > limits.max_fuel_per_step {
        return Err(WatchError::ResourceLimitExceeded {
            message: format!(
                "watch max_fuel ({}) must be in 1..={}",
                subscription.max_fuel, limits.max_fuel_per_step
            ),
        });
    }
    if subscription.max_delta_tuples == 0
        || subscription.max_delta_tuples > limits.max_delta_tuples_per_notification
    {
        return Err(WatchError::ResourceLimitExceeded {
            message: format!(
                "watch max_delta_tuples ({}) must be in 1..={}",
                subscription.max_delta_tuples, limits.max_delta_tuples_per_notification
            ),
        });
    }
    Ok(())
}

fn standing_view_request(
    subscription: &WatchSubscription,
    revision: Option<mneme_core::WorkspaceRevisionId>,
) -> Result<crate::StandingViewRequest, WatchError> {
    let max_result_rows =
        usize::try_from(subscription.max_rows).map_err(|_| WatchError::ResourceLimitExceeded {
            message: "watch max_rows exceeds platform range".to_owned(),
        })?;
    let limits = crate::Limits {
        max_work: subscription.max_fuel,
        max_result_rows,
        ..crate::Limits::default()
    };
    Ok(crate::StandingViewRequest {
        actor: format!("watch:{}", subscription.id),
        scope: subscription.scope.clone(),
        revision,
        bundle: subscription.bundle.clone(),
        limits,
        incomplete_extents: std::collections::BTreeSet::new(),
        // Strict single-scope isolation: never widen watch visibility beyond its own scope.
        access: mneme_memory::Access::scopes([subscription.scope.clone()]),
        at: None,
    })
}

fn advance_registered_watch(
    entry: &mut RegisteredWatch,
    workspace: &mut mneme_store::Workspace,
    revision: Option<mneme_core::WorkspaceRevisionId>,
) -> Result<Option<WatchNotification>, WatchError> {
    let request = standing_view_request(&entry.subscription, revision)?;
    let (outcome, relation_delta) = entry.views.refresh_with_relation_delta(
        workspace,
        &request,
        &entry.subscription.target_relation,
    )?;
    let generation = outcome.context.eligibility_generation;
    let served = outcome.context.served_revision;
    let generation_advanced = generation != entry.last_generation;

    let delta = match relation_delta {
        crate::maintained::StandingRelationDelta::Empty => WatchDelta {
            added: Vec::new(),
            removed: Vec::new(),
            truncated: false,
            omitted_added: 0,
            omitted_removed: 0,
            erasure_fenced: false,
            fenced_retractions: 0,
        },
        crate::maintained::StandingRelationDelta::Incremental(mut tuple_delta) => {
            tuple_delta.added.sort();
            tuple_delta.removed.sort();
            for tuple in &tuple_delta.added {
                entry
                    .seen_digests
                    .insert(tuple_digest(&entry.subscription.target_relation, tuple));
            }
            for tuple in &tuple_delta.removed {
                entry
                    .seen_digests
                    .remove(&tuple_digest(&entry.subscription.target_relation, tuple));
            }
            bound_delta_tuples(
                tuple_delta.added,
                tuple_delta.removed,
                entry.subscription.max_delta_tuples,
                ErasureFence::None,
            )?
        }
        crate::maintained::StandingRelationDelta::Snapshot {
            tuples,
            custody_changed,
        } => {
            let mut new_digests = std::collections::BTreeSet::new();
            let mut newly_added = Vec::new();
            for tuple in tuples {
                let digest = tuple_digest(&entry.subscription.target_relation, &tuple);
                if !entry.seen_digests.contains(&digest) {
                    newly_added.push(tuple);
                }
                new_digests.insert(digest);
            }
            let fenced_retractions = entry
                .seen_digests
                .iter()
                .filter(|digest| !new_digests.contains(*digest))
                .count();
            let fenced_count = u64::try_from(fenced_retractions).map_err(|_| {
                WatchError::ResourceLimitExceeded {
                    message: "fenced retraction count overflow".to_owned(),
                }
            })?;
            entry.seen_digests = new_digests;
            newly_added.sort();
            let fence = if generation_advanced || custody_changed {
                ErasureFence::Fenced {
                    retractions: fenced_count,
                }
            } else {
                ErasureFence::NonErasureRebuild {
                    retractions: fenced_count,
                }
            };
            // Across a snapshot rebuild, never emit raw removed tuples from memory.
            bound_delta_tuples(
                newly_added,
                Vec::new(),
                entry.subscription.max_delta_tuples,
                fence,
            )?
        }
    };

    entry.last_revision = served;
    entry.last_generation = generation;

    if delta.is_empty() {
        return Ok(None);
    }
    Ok(Some(WatchNotification {
        subscription_id: entry.subscription.id.clone(),
        subscription_name: entry.subscription.name.clone(),
        scope: entry.subscription.scope.clone(),
        target_relation: entry.subscription.target_relation.clone(),
        revision: served,
        erasure_generation: generation,
        refresh: outcome.refresh,
        work: outcome.work,
        delta,
    }))
}

#[derive(Clone, Copy)]
enum ErasureFence {
    None,
    Fenced { retractions: u64 },
    NonErasureRebuild { retractions: u64 },
}

fn bound_delta_tuples(
    mut added: Vec<Vec<mneme_core::Value>>,
    mut removed: Vec<Vec<mneme_core::Value>>,
    max_delta_tuples: u32,
    fence: ErasureFence,
) -> Result<WatchDelta, WatchError> {
    let budget = max_delta_tuples as usize;
    let total_added = added.len();
    let total_removed = removed.len();
    let keep_added = total_added.min(budget);
    let remaining_budget = budget.saturating_sub(keep_added);
    let keep_removed = total_removed.min(remaining_budget);

    added.truncate(keep_added);
    removed.truncate(keep_removed);

    let omitted_added = u64::try_from(total_added.saturating_sub(keep_added)).map_err(|_| {
        WatchError::ResourceLimitExceeded {
            message: "omitted added tuple count overflow".to_owned(),
        }
    })?;
    let omitted_removed =
        u64::try_from(total_removed.saturating_sub(keep_removed)).map_err(|_| {
            WatchError::ResourceLimitExceeded {
                message: "omitted removed tuple count overflow".to_owned(),
            }
        })?;
    let truncated = omitted_added > 0 || omitted_removed > 0;
    let (erasure_fenced, fenced_retractions) = match fence {
        ErasureFence::None => (false, 0),
        ErasureFence::Fenced { retractions } => (true, retractions),
        ErasureFence::NonErasureRebuild { retractions } => (false, retractions),
    };
    Ok(WatchDelta {
        added,
        removed,
        truncated,
        omitted_added,
        omitted_removed,
        erasure_fenced,
        fenced_retractions,
    })
}

fn tuple_digest(predicate: &str, tuple: &[mneme_core::Value]) -> [u8; 32] {
    let value = mneme_core::Value::record_named(predicate, tuple.to_vec());
    let payload_digest = mneme_core::ContentDigest::of_payload(&value);
    let mut framed = WATCH_TUPLE_DIGEST_DOMAIN.to_vec();
    framed.extend_from_slice(payload_digest.as_bytes());
    mneme_core::HashAlgorithm::Blake3.hash_bytes(&framed)
}

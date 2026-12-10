//! Versioned record envelopes, payloads, and validation.
//!
//! An envelope identifies the schema version, kind, stable record identity,
//! immutable revision, optional predecessor, scope, recorded transaction time,
//! and typed payload. Validation has distinct syntax, envelope, and domain
//! stages, reports field-addressed diagnostics, and never changes an assertion's
//! epistemic lifecycle.
// Octet structural exception: domain-qualified names and macro-only imports are intentional

/// The label of a durable Mneme record envelope.
pub const RECORD_LABEL: &str = "mneme-record";
/// The production schema version this build writes.
pub const PRODUCTION_SCHEMA_VERSION: u32 = 1;

/// A typed payload: an ordinary dictionary keyed by declared field symbols.
#[derive(Clone, Debug, Default)]
pub struct Payload {
    fields: std::collections::BTreeMap<crate::typed::Symbol, crate::typed::Value>,
    extra_parents: std::collections::BTreeSet<crate::ids::RevisionId>,
}

impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        self.fields == other.fields
    }
}

impl Eq for Payload {}

impl Payload {
    /// Construct from symbol-keyed entries.
    pub fn new(
        entries: impl IntoIterator<Item = (crate::typed::Symbol, crate::typed::Value)>,
    ) -> Self {
        Payload {
            fields: entries.into_iter().collect(),
            extra_parents: std::collections::BTreeSet::new(),
        }
    }

    /// Additional causal parents carried alongside [`RecordEnvelope::predecessor`].
    #[doc(hidden)]
    pub fn envelope_extra_parents(&self) -> &std::collections::BTreeSet<crate::ids::RevisionId> {
        &self.extra_parents
    }

    /// Replace the additional causal parents carried alongside [`RecordEnvelope::predecessor`].
    #[doc(hidden)]
    pub fn set_envelope_extra_parents(
        &mut self,
        parents: std::collections::BTreeSet<crate::ids::RevisionId>,
    ) {
        self.extra_parents = parents;
    }

    /// A payload field by name.
    pub fn get(&self, name: &str) -> Option<&crate::typed::Value> {
        self.fields.get(&crate::typed::Symbol::from(name))
    }

    /// Whether a field is present.
    pub fn contains(&self, name: &str) -> bool {
        self.fields.contains_key(&crate::typed::Symbol::from(name))
    }

    /// Insert or replace a field.
    pub fn insert(
        &mut self,
        name: impl Into<crate::typed::Symbol>,
        value: crate::typed::Value,
    ) -> Option<crate::typed::Value> {
        self.fields.insert(name.into(), value)
    }

    /// Remove a field.
    pub fn remove(&mut self, name: &str) -> Option<crate::typed::Value> {
        self.fields.remove(&crate::typed::Symbol::from(name))
    }

    /// The number of fields.
    #[must_use]
    #[allow(unknown_lints, usize_in_public_api)] // std-shaped collection length
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether the payload has no fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// The sorted fields.
    pub fn as_map(&self) -> &std::collections::BTreeMap<crate::typed::Symbol, crate::typed::Value> {
        &self.fields
    }

    /// Field names in canonical order.
    pub fn names(&self) -> impl Iterator<Item = &crate::typed::Symbol> {
        self.fields.keys()
    }

    /// Encode as a symbol-keyed dictionary.
    pub fn to_value(&self) -> crate::typed::Value {
        crate::typed::Value::dictionary(
            self.fields
                .iter()
                .map(|(key, value)| (crate::typed::Value::Symbol(key.clone()), value.clone())),
        )
    }

    /// Decode a symbol-keyed dictionary.
    #[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
    pub fn from_value(
        value: &crate::typed::Value,
        path: &crate::problem::Path,
    ) -> Result<Self, crate::problem::Diagnostic> {
        let type_error = || {
            crate::problem::Diagnostic::new(
                crate::problem::Stage::Envelope,
                crate::problem::ErrorCode::TypeMismatch,
                path.clone(),
                "payload must be a dictionary with symbol field names",
            )
        };
        let entries = value.as_dictionary().ok_or_else(type_error)?;
        let mut fields = std::collections::BTreeMap::new();
        let max_payload_fields = entries.len();
        for (key, item) in entries {
            let Some(symbol) = key.as_symbol() else {
                return Err(crate::problem::Diagnostic::new(
                    crate::problem::Stage::Envelope,
                    crate::problem::ErrorCode::TypeMismatch,
                    path.clone(),
                    "payload field names must be declared symbols",
                ));
            };
            if let Some(field) = fields.get_mut(symbol) {
                *field = item.clone();
                continue;
            }
            if fields.len() >= max_payload_fields {
                return Err(crate::problem::Diagnostic::new(
                    crate::problem::Stage::Envelope,
                    crate::problem::ErrorCode::TypeMismatch,
                    path.clone(),
                    "payload field count exceeds its input bound",
                ));
            }
            fields.insert(symbol.clone(), item.clone());
        }
        Ok(Payload {
            fields,
            extra_parents: std::collections::BTreeSet::new(),
        })
    }
}

/// A durable record envelope.
#[derive(Clone, Debug)]
pub struct RecordEnvelope {
    pub schema_version: u32,
    pub kind: crate::fields::RecordKind,
    pub record_id: crate::ids::RecordId,
    pub revision_id: crate::ids::RevisionId,
    pub predecessor: Option<crate::ids::RevisionId>,
    pub scope: crate::tenancy::ScopeId,
    pub recorded: crate::clock::RecordedTime,
    pub payload: Payload,
}

impl PartialEq for RecordEnvelope {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.kind == other.kind
            && self.record_id == other.record_id
            && self.revision_id == other.revision_id
            && self.parents() == other.parents()
            && self.scope == other.scope
            && self.recorded == other.recorded
            && self.payload == other.payload
    }
}

impl Eq for RecordEnvelope {}

impl RecordEnvelope {
    /// Canonical sorted causal parent set for this revision.
    ///
    /// Returns the union of [`Self::predecessor`] and any multi-parent merge
    /// edges carried by this envelope.
    pub fn parents(&self) -> std::collections::BTreeSet<crate::ids::RevisionId> {
        let mut set = self.payload.envelope_extra_parents().clone();
        if let Some(predecessor) = self.predecessor {
            set.insert(predecessor);
        }
        set
    }

    /// Replace the causal parent set on this revision.
    /// Return this envelope with its causal parent set replaced by `parents`.
    ///
    /// Sets [`Self::predecessor`] to the canonical minimum parent (or `None`
    /// for root revisions) and stores all remaining parents as v2 multi-parent
    /// edges.
    #[must_use]
    pub fn with_parents(
        mut self,
        parents: std::collections::BTreeSet<crate::ids::RevisionId>,
    ) -> Self {
        let mut iter = parents.into_iter();
        self.predecessor = iter.next();
        self.payload.set_envelope_extra_parents(iter.collect());
        self
    }

    /// Whether this revision cites more than one causal parent (a DAG merge).
    pub fn has_multiple_parents(&self) -> bool {
        match u32::try_from(self.parents().len()) {
            Ok(count) => mneme_kernel::lattice::is_concurrent_frontier(count),
            Err(_) => true,
        }
    }

    /// Return the target [`crate::ids::RecordId`] of a reference payload field,
    /// if the field is present and holds a resolvable reference.
    pub fn reference_target(&self, field: &str) -> Option<crate::ids::RecordId> {
        self.payload
            .get(field)
            .and_then(crate::typed::Value::reference_target)
    }

    /// Encode the envelope as `<mneme-record …>`.
    ///
    /// Single-parent and root revisions encode field 4 identically to v1
    /// (`none` or `<revision-id>`); multi-parent Merkle-CRDT merge revisions
    /// encode field 4 as a canonical sorted Preserves set of `<revision-id>`s.
    pub fn to_value(&self) -> crate::typed::Value {
        let parents = self.parents();
        let predecessor = if parents.is_empty() {
            crate::typed::Value::symbol("none")
        } else if parents.len() == 1 {
            match parents.iter().next() {
                Some(revision) => revision.to_value(),
                None => crate::typed::Value::symbol("none"),
            }
        } else {
            crate::typed::Value::set(parents.iter().map(|revision| revision.to_value()))
        };
        crate::typed::Value::record_named(
            RECORD_LABEL,
            vec![
                crate::typed::Value::integer(i64::from(self.schema_version)),
                self.kind.to_value(),
                self.record_id.to_value(),
                self.revision_id.to_value(),
                predecessor,
                self.scope.to_value(),
                self.recorded.to_value(),
                self.payload.to_value(),
            ],
        )
    }

    /// Decode envelope structure without a schema registry. Schema and domain
    /// validation follow in [`validate_record`].
    ///
    /// A caller that knows which versions it supports should use
    /// [`RecordEnvelope::from_value_with_registry`] instead: only that form
    /// refuses an unsupported version before reading the fields under a layout
    /// the version does not have.
    pub fn from_value(
        value: &crate::typed::Value,
    ) -> Result<Self, Vec<crate::problem::Diagnostic>> {
        Self::decode(value, None)
    }

    /// Decode envelope structure against a registry of supported versions.
    ///
    /// The declared version is read and checked before any other positional
    /// field, so a record written by a newer build is reported as an
    /// unsupported version instead of being reinterpreted under the version 1
    /// layout and reported as malformed.
    pub fn from_value_with_registry(
        value: &crate::typed::Value,
        registry: &crate::fields::SchemaRegistry,
    ) -> Result<Self, Vec<crate::problem::Diagnostic>> {
        Self::decode(value, Some(registry))
    }

    #[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
    fn decode(
        value: &crate::typed::Value,
        registry: Option<&crate::fields::SchemaRegistry>,
    ) -> Result<Self, Vec<crate::problem::Diagnostic>> {
        let (record, schema_version) = envelope_record(value, registry)?;
        let mut diagnostics = Vec::new();
        let (kind, record_id, revision_id, parents) =
            parse_envelope_identity(record, &mut diagnostics);
        let (scope, recorded, payload) = parse_envelope_contents(record, &mut diagnostics);
        match (
            kind,
            record_id,
            revision_id,
            parents,
            scope,
            recorded,
            payload,
        ) {
            (
                Some(kind),
                Some(record_id),
                Some(revision_id),
                Some(parents),
                Some(scope),
                Some(recorded),
                Some(payload),
            ) if diagnostics.is_empty() => {
                let envelope = RecordEnvelope {
                    schema_version,
                    kind,
                    record_id,
                    revision_id,
                    predecessor: None,
                    scope,
                    recorded,
                    payload,
                }
                .with_parents(parents);
                Ok(envelope)
            }
            _ => Err(diagnostics),
        }
    }

    /// The assertion lifecycle, when this is an assertion carrying one.
    pub fn assertion_lifecycle(&self) -> Option<crate::fields::Lifecycle> {
        if self.kind != crate::fields::RecordKind::Assertion {
            return None;
        }
        self.payload
            .get("lifecycle")
            .and_then(crate::typed::Value::as_symbol)
            .and_then(|symbol| crate::fields::Lifecycle::parse(symbol.as_str()))
    }

    /// The oracle-verdict lifecycle status, when this is a typed oracle-verdict carrying one.
    pub fn oracle_verdict_status(&self) -> Option<crate::fields::OracleVerdictStatus> {
        if self.kind != crate::fields::RecordKind::OracleVerdict {
            return None;
        }
        self.payload
            .get("status")
            .and_then(crate::typed::Value::as_symbol)
            .and_then(|symbol| crate::fields::OracleVerdictStatus::parse(symbol.as_str()))
    }

    /// Digest of the complete envelope, including identity and provenance.
    pub fn full_digest(&self) -> crate::hashing::ContentDigest {
        self.full_digest_with(crate::hashing::HashAlgorithm::default())
    }

    /// Digest of the complete record envelope with an explicit hash algorithm.
    pub fn full_digest_with(
        &self,
        algorithm: crate::hashing::HashAlgorithm,
    ) -> crate::hashing::ContentDigest {
        crate::hashing::ContentDigest::of_full_record_with(&self.to_value(), algorithm)
    }

    /// Digest of only the payload.
    pub fn payload_digest(&self) -> crate::hashing::ContentDigest {
        self.payload_digest_with(crate::hashing::HashAlgorithm::default())
    }

    /// Digest of only the payload with an explicit hash algorithm.
    pub fn payload_digest_with(
        &self,
        algorithm: crate::hashing::HashAlgorithm,
    ) -> crate::hashing::ContentDigest {
        crate::hashing::ContentDigest::of_payload_with(&self.payload.to_value(), algorithm)
    }
}

/// Decode the record structure and the schema version it declares.
///
/// Everything after field 0 is interpreted under the declared version, so the
/// version is read and checked first: a future layout may put any value in any
/// later position, and reporting a v1 diagnostic for it would tell a caller its
/// data is corrupt when the real answer is that this build is too old.
fn envelope_record<'a>(
    value: &'a crate::typed::Value,
    registry: Option<&crate::fields::SchemaRegistry>,
) -> Result<(&'a crate::typed::Record, u32), Vec<crate::problem::Diagnostic>> {
    let Some(record) = value.as_record() else {
        return Err(vec![expected_record_error()]);
    };
    if record.label() != &crate::typed::Value::symbol(RECORD_LABEL) {
        return Err(vec![expected_record_error()]);
    }
    let Some(declared) = record
        .fields()
        .first()
        .and_then(crate::typed::Value::as_u64)
    else {
        let message = "schema version must be a non-negative integer";
        return Err(vec![schema_version_error(message)]);
    };
    let Ok(schema_version) = u32::try_from(declared) else {
        let message = "schema version exceeds the supported integer range";
        return Err(vec![schema_version_error(message)]);
    };
    if let Some(registry) = registry
        && registry.schema(schema_version).is_none()
    {
        return Err(vec![crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::UnsupportedSchemaVersion,
            crate::problem::Path::root().field("schema-version"),
            format!(
                "schema version {schema_version} is not registered; supported versions: {:?}",
                registry.supported_versions()
            ),
        )]);
    }
    if value.contains_embedded() {
        return Err(vec![crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::EmbeddedValueNotDurable,
            crate::problem::Path::root(),
            "durable records must not contain live embedded values",
        )]);
    }
    if record.fields().len() != 8 {
        return Err(vec![crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::MalformedEncoding,
            crate::problem::Path::root(),
            format!(
                "envelope must have 8 fields, found {}",
                record.fields().len()
            ),
        )]);
    }
    Ok((record, schema_version))
}

fn expected_record_error() -> crate::problem::Diagnostic {
    crate::problem::Diagnostic::new(
        crate::problem::Stage::Envelope,
        crate::problem::ErrorCode::TypeMismatch,
        crate::problem::Path::root(),
        format!("expected <{RECORD_LABEL} …>"),
    )
}

fn schema_version_error(message: &'static str) -> crate::problem::Diagnostic {
    crate::problem::Diagnostic::new(
        crate::problem::Stage::Envelope,
        crate::problem::ErrorCode::UnsupportedSchemaVersion,
        crate::problem::Path::root().field("schema-version"),
        message,
    )
}

type EnvelopeIdentity = (
    Option<crate::fields::RecordKind>,
    Option<crate::ids::RecordId>,
    Option<crate::ids::RevisionId>,
    Option<std::collections::BTreeSet<crate::ids::RevisionId>>,
);

fn parse_envelope_parents(
    value: &crate::typed::Value,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) -> Option<std::collections::BTreeSet<crate::ids::RevisionId>> {
    match value {
        crate::typed::Value::Symbol(symbol) if symbol.as_str() == "none" => {
            Some(std::collections::BTreeSet::new())
        }
        crate::typed::Value::Set(items) => {
            let mut parents = std::collections::BTreeSet::new();
            let path = crate::problem::Path::root().field("predecessor");
            let max_parents = items.len();
            let mut has_error = false;
            for item in items {
                if parents.len() >= max_parents {
                    break;
                }
                match crate::ids::RevisionId::from_value(item, &path) {
                    Ok(revision) => {
                        parents.insert(revision);
                    }
                    Err(diagnostic) => {
                        diagnostics.push(diagnostic);
                        has_error = true;
                    }
                }
            }
            if has_error { None } else { Some(parents) }
        }
        other => match crate::ids::RevisionId::from_value(
            other,
            &crate::problem::Path::root().field("predecessor"),
        ) {
            Ok(revision) => Some(std::collections::BTreeSet::from([revision])),
            Err(diagnostic) => {
                diagnostics.push(diagnostic);
                None
            }
        },
    }
}

fn parse_envelope_identity(
    record: &crate::typed::Record,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) -> EnvelopeIdentity {
    // Field 0 was read and checked by `envelope_record`; the remaining fields
    // are only interpreted because that version is one this build knows.
    let kind = match crate::fields::RecordKind::from_value(
        &record.fields()[1],
        &crate::problem::Path::root().field("kind"),
    ) {
        Ok(kind) => Some(kind),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    };
    let record_id = push_id(
        crate::ids::RecordId::from_value(
            &record.fields()[2],
            &crate::problem::Path::root().field("record-id"),
        ),
        diagnostics,
    );
    let revision_id = push_id(
        crate::ids::RevisionId::from_value(
            &record.fields()[3],
            &crate::problem::Path::root().field("revision-id"),
        ),
        diagnostics,
    );
    let parents = parse_envelope_parents(&record.fields()[4], diagnostics);
    (kind, record_id, revision_id, parents)
}

fn parse_envelope_contents(
    record: &crate::typed::Record,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) -> (
    Option<crate::tenancy::ScopeId>,
    Option<crate::clock::RecordedTime>,
    Option<Payload>,
) {
    let scope = push_id(
        crate::tenancy::ScopeId::from_value(
            &record.fields()[5],
            &crate::problem::Path::root().field("scope"),
        ),
        diagnostics,
    );
    let recorded = push_id(
        crate::clock::RecordedTime::from_value(
            &record.fields()[6],
            &crate::problem::Path::root().field("recorded-time"),
        ),
        diagnostics,
    );
    let payload = push_id(
        Payload::from_value(
            &record.fields()[7],
            &crate::problem::Path::root().field("payload"),
        ),
        diagnostics,
    );
    (scope, recorded, payload)
}

fn push_id<T>(
    result: Result<T, crate::problem::Diagnostic>,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(diagnostic) => {
            diagnostics.push(diagnostic);
            None
        }
    }
}

/// The indexes and schema used to validate one record.
///
/// `resolution` supplies targets for references, including the batch's own
/// records. `prior` describes the snapshot before this batch and decides
/// replacement lineage. Both are absent when only structure is checked.
#[derive(Clone, Copy, Debug)]
pub struct RecordContext<'a> {
    pub registry: &'a crate::fields::SchemaRegistry,
    pub resolution: Option<&'a crate::pointer::SnapshotIndex>,
    pub prior: Option<&'a crate::pointer::SnapshotIndex>,
}

impl<'a> RecordContext<'a> {
    /// Context for validating one record in isolation.
    pub fn isolated(registry: &'a crate::fields::SchemaRegistry) -> Self {
        RecordContext {
            registry,
            resolution: None,
            prior: None,
        }
    }

    /// Context for validating one record against an existing snapshot.
    pub fn against(
        registry: &'a crate::fields::SchemaRegistry,
        snapshot: &'a crate::pointer::SnapshotIndex,
    ) -> Self {
        RecordContext {
            registry,
            resolution: Some(snapshot),
            prior: Some(snapshot),
        }
    }
}

/// Validate one envelope against a schema registry and snapshot contexts.
#[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
pub fn validate_record(
    envelope: &RecordEnvelope,
    context: &RecordContext<'_>,
    path: &crate::problem::Path,
) -> Vec<crate::problem::Diagnostic> {
    // An unsupported version is decided before anything else is interpreted:
    // a future layout is not a defective version 1 record.
    let Some(schema) = context.registry.schema(envelope.schema_version) else {
        return vec![crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::UnsupportedSchemaVersion,
            path.field("schema-version"),
            format!(
                "schema version {} is not registered; supported versions: {:?}",
                envelope.schema_version,
                context.registry.supported_versions()
            ),
        )];
    };
    // The durable no-embedded rule is a property of every record, not of the
    // decode path: a constructed envelope (a migration target, for example)
    // must be refused here too, or validation would certify a record the
    // decoder refuses to read back.
    if envelope_contains_embedded(envelope) {
        return vec![crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::EmbeddedValueNotDurable,
            path.clone(),
            "durable records must not contain live embedded values",
        )];
    }
    let mut diagnostics = Vec::new();
    validate_predecessor(envelope, context.prior, path, &mut diagnostics);
    let Some(kind_schema) = schema.kind(envelope.kind) else {
        diagnostics.push(crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::UnknownRecordKind,
            path.field("kind"),
            format!(
                "record kind {} is not declared by schema version {}",
                envelope.kind.symbol(),
                schema.version()
            ),
        ));
        return diagnostics;
    };
    validate_payload_fields(envelope, kind_schema, context, path, &mut diagnostics);
    diagnostics.extend(crate::fields::validate_domain(
        envelope.kind,
        envelope.schema_version,
        envelope.payload.as_map(),
        &path.field("payload"),
    ));
    diagnostics
}

/// Whether any payload field holds a live embedded value.
///
/// The other envelope fields are typed identifiers, scope and time values, so
/// only the payload can carry one.
fn envelope_contains_embedded(envelope: &RecordEnvelope) -> bool {
    envelope
        .payload
        .as_map()
        .values()
        .any(crate::typed::Value::contains_embedded)
}

fn validate_predecessor(
    envelope: &RecordEnvelope,
    prior: Option<&crate::pointer::SnapshotIndex>,
    path: &crate::problem::Path,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) {
    let parents = envelope.parents();
    if parents.contains(&envelope.revision_id) {
        diagnostics.push(crate::problem::Diagnostic::new(
            crate::problem::Stage::Envelope,
            crate::problem::ErrorCode::InvalidPredecessor,
            path.field("predecessor"),
            "a revision cannot be its own predecessor",
        ));
    }
    if let Some(prior) = prior {
        match prior.get(&envelope.record_id) {
            Some(entry) => {
                if entry.kind != envelope.kind {
                    diagnostics.push(crate::problem::Diagnostic::new(
                        crate::problem::Stage::Envelope,
                        crate::problem::ErrorCode::InvalidPredecessor,
                        path.field("kind"),
                        format!(
                            "record kind cannot change between revisions ({} became {})",
                            entry.kind.symbol(),
                            envelope.kind.symbol()
                        ),
                    ));
                }
                let frontier = prior.frontier(&envelope.record_id);
                let has_valid_parents =
                    !parents.is_empty() && parents.iter().all(|parent| frontier.contains(parent));
                if !has_valid_parents {
                    // The message names no revision: the offered predecessor is
                    // wrong, and the record's current revision may belong to a
                    // scope the caller is not authorized for.
                    diagnostics.push(crate::problem::Diagnostic::new(
                        crate::problem::Stage::Envelope,
                        crate::problem::ErrorCode::InvalidPredecessor,
                        path.field("predecessor"),
                        "replacement must name the current revision of the record as its predecessor",
                    ));
                }
            }
            None => {
                if !parents.is_empty() {
                    diagnostics.push(crate::problem::Diagnostic::new(
                        crate::problem::Stage::Envelope,
                        crate::problem::ErrorCode::InvalidPredecessor,
                        path.field("predecessor"),
                        "a new record cannot name a predecessor revision",
                    ));
                }
            }
        }
    }
}

fn validate_payload_fields(
    envelope: &RecordEnvelope,
    kind_schema: &crate::fields::KindSchema,
    context: &RecordContext<'_>,
    path: &crate::problem::Path,
    diagnostics: &mut Vec<crate::problem::Diagnostic>,
) {
    for field in kind_schema.fields() {
        let field_path = path.field("payload").field(field.name);
        match envelope.payload.get(field.name) {
            None if field.required => diagnostics.push(crate::problem::Diagnostic::new(
                crate::problem::Stage::Domain,
                crate::problem::ErrorCode::MissingField,
                field_path,
                format!("required field {} is absent", field.name),
            )),
            None => {}
            Some(value) => diagnostics.extend(crate::fields::validate_field(
                field.ty,
                value,
                &field_path,
                context.resolution,
            )),
        }
    }
    for name in envelope.payload.names() {
        if kind_schema.field(name.as_str()).is_some() {
            continue;
        }
        match kind_schema.extensions() {
            crate::fields::ExtensionPolicy::Refuse => {
                diagnostics.push(crate::problem::Diagnostic::new(
                    crate::problem::Stage::Domain,
                    crate::problem::ErrorCode::UnsupportedExtension,
                    path.field("payload").named(name.as_str()),
                    format!("field {} is not declared and extensions are refused", name),
                ));
            }
            crate::fields::ExtensionPolicy::Retain => {
                // Retaining an extension must not be a way around schema
                // validation: when a later version declares this name
                // authoritative for the kind, the type it declares applies
                // even to a record written under an earlier version.
                let Some(field) = context.registry.later_field(
                    envelope.kind,
                    name.as_str(),
                    envelope.schema_version,
                ) else {
                    continue;
                };
                let Some(value) = envelope.payload.get(name.as_str()) else {
                    continue;
                };
                // The declaring version's static field name addresses the
                // diagnostic exactly as it would for a record of that version.
                let declared = path.field("payload").field(field.name);
                diagnostics.extend(crate::fields::validate_field(
                    field.ty,
                    value,
                    &declared,
                    context.resolution,
                ));
            }
        }
    }
}

/// Validate one encoded envelope value.
pub fn validate_record_value(
    value: &crate::typed::Value,
    registry: &crate::fields::SchemaRegistry,
    index: Option<&crate::pointer::SnapshotIndex>,
) -> Result<RecordEnvelope, Vec<crate::problem::Diagnostic>> {
    // A record that the durable reader would refuse is never admitted.
    crate::binary::check_profile(value).map_err(|diagnostic| vec![diagnostic])?;
    let envelope = RecordEnvelope::from_value_with_registry(value, registry)?;
    let context = match index {
        Some(snapshot) => RecordContext::against(registry, snapshot),
        None => RecordContext::isolated(registry),
    };
    let diagnostics = validate_record(&envelope, &context, &crate::problem::Path::root());
    if diagnostics.is_empty() {
        Ok(envelope)
    } else {
        Err(diagnostics)
    }
}

/// A validated set of records and the snapshot index they establish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedBatch {
    pub records: Vec<RecordEnvelope>,
    pub index: crate::pointer::SnapshotIndex,
}

/// Validate a batch as one committed snapshot.
///
/// Every record is structurally parsed first so references may resolve within
/// the batch. Records already present in the optional external index are
/// replacements: they must name the indexed revision as their predecessor.
#[allow(unknown_lints)] // Octet structural exception: cohesive state-machine code; split tracked separately
pub fn validate_batch(
    values: &[crate::typed::Value],
    registry: &crate::fields::SchemaRegistry,
    external_index: Option<&crate::pointer::SnapshotIndex>,
) -> Result<ValidatedBatch, Vec<crate::problem::Diagnostic>> {
    let envelopes = decode_batch_envelopes(values, registry)?;
    validate_unique_batch_ids(&envelopes)?;

    let mut index = external_index.cloned().unwrap_or_default();
    let max_index_entries = index.len().saturating_add(envelopes.len());
    for envelope in &envelopes {
        if index.get(&envelope.record_id).is_none() && index.len() >= max_index_entries {
            return Err(vec![crate::problem::Diagnostic::new(
                crate::problem::Stage::Envelope,
                crate::problem::ErrorCode::TypeMismatch,
                crate::problem::Path::root(),
                "record index exceeds its batch input bound",
            )]);
        }
        if index.get(&envelope.record_id).is_some() {
            index.add_frontier_revision(
                envelope.record_id,
                envelope.kind,
                envelope.revision_id,
                &envelope.parents(),
            );
        } else {
            index.insert(envelope.record_id, envelope.kind, envelope.revision_id);
        }
    }
    let context = RecordContext {
        registry,
        resolution: Some(&index),
        prior: external_index,
    };
    let diagnostics = validate_batch_records(&envelopes, &context);
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(ValidatedBatch {
        records: envelopes,
        index,
    })
}

fn decode_batch_envelopes(
    values: &[crate::typed::Value],
    registry: &crate::fields::SchemaRegistry,
) -> Result<Vec<RecordEnvelope>, Vec<crate::problem::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let mut envelopes = Vec::with_capacity(values.len());
    for (position, value) in values.iter().enumerate() {
        // Checked on the complete envelope value, before parsing: a record the
        // durable reader would refuse is never admitted.
        if let Err(mut diagnostic) = crate::binary::check_profile(value) {
            diagnostic.path = rebase(
                diagnostic.path,
                &crate::problem::Path::root().index(position),
            );
            diagnostics.reserve(1);
            diagnostics.push(diagnostic);
            continue;
        }
        match RecordEnvelope::from_value_with_registry(value, registry) {
            Ok(envelope) => envelopes.push(envelope),
            Err(record_diagnostics) => {
                let prefix = crate::problem::Path::root().index(position);
                diagnostics.reserve(record_diagnostics.len());
                diagnostics.extend(record_diagnostics.into_iter().map(|mut diagnostic| {
                    diagnostic.path = rebase(diagnostic.path, &prefix);
                    diagnostic
                }));
            }
        }
    }
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(envelopes)
}

fn validate_unique_batch_ids(
    envelopes: &[RecordEnvelope],
) -> Result<(), Vec<crate::problem::Diagnostic>> {
    let mut diagnostics = Vec::with_capacity(envelopes.len().saturating_mul(2));
    let mut revision_ids = std::collections::BTreeSet::new();
    let mut seen_records = std::collections::BTreeSet::new();
    for (position, envelope) in envelopes.iter().enumerate() {
        let prefix = crate::problem::Path::root().index(position);
        if !seen_records.insert(envelope.record_id) {
            diagnostics.push(crate::problem::Diagnostic::new(
                crate::problem::Stage::Envelope,
                crate::problem::ErrorCode::DuplicateRecordId,
                prefix.clone().field("record-id"),
                format!(
                    "record {} appears more than once in one batch",
                    envelope.record_id
                ),
            ));
        }
        if !revision_ids.insert(envelope.revision_id) {
            diagnostics.push(crate::problem::Diagnostic::new(
                crate::problem::Stage::Envelope,
                crate::problem::ErrorCode::DuplicateRevisionId,
                prefix.clone().field("revision-id"),
                format!(
                    "revision {} appears more than once in one batch",
                    envelope.revision_id
                ),
            ));
        }
    }
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(())
}

fn validate_batch_records(
    envelopes: &[RecordEnvelope],
    context: &RecordContext<'_>,
) -> Vec<crate::problem::Diagnostic> {
    let mut diagnostics = Vec::new();
    for (position, envelope) in envelopes.iter().enumerate() {
        let prefix = crate::problem::Path::root().index(position);
        let record_diagnostics = validate_record(envelope, context, &prefix);
        diagnostics.reserve(record_diagnostics.len());
        diagnostics.extend(record_diagnostics);
    }
    diagnostics
}

fn rebase(path: crate::problem::Path, prefix: &crate::problem::Path) -> crate::problem::Path {
    let mut segments = prefix.segments().to_vec();
    segments.extend_from_slice(path.segments());
    crate::problem::Path::from_segments(segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture entity carrying `extension` as a retained, undeclared field.
    fn entity_with_extension(extension: crate::typed::Value) -> RecordEnvelope {
        let mut entity = crate::fixtures::fixture_batch()
            .into_iter()
            .find(|record| record.kind == crate::fields::RecordKind::Entity)
            .expect("fixture entity");
        entity
            .payload
            .insert(crate::typed::Symbol::from("codec-profile-probe"), extension);
        entity
    }

    #[test]
    fn record_validation_admits_exactly_the_envelopes_the_reader_decodes() {
        let registry = crate::fields::SchemaRegistry::production();
        let mut extension = crate::typed::Value::Boolean(true);
        let mut admitted = None;
        // Measured on the complete envelope: the payload dictionary and the
        // envelope record consume levels before the extension starts.
        for _ in 0..=crate::binary::MAX_DEPTH {
            let deeper = crate::typed::Value::sequence(vec![extension.clone()]);
            let value = entity_with_extension(deeper.clone()).to_value();
            if crate::binary::check_profile(&value).is_err() {
                break;
            }
            extension = deeper;
            admitted = Some(value);
        }
        let admitted = admitted.expect("some extension depth fits");
        assert!(validate_record_value(&admitted, &registry, None).is_ok());
        assert!(crate::binary::decode(&crate::binary::encode(&admitted)).is_ok());
        let refused =
            entity_with_extension(crate::typed::Value::sequence(vec![extension])).to_value();
        let diagnostics =
            validate_record_value(&refused, &registry, None).expect_err("one level deeper");
        assert_eq!(
            diagnostics[0].code,
            crate::problem::ErrorCode::DepthLimitExceeded
        );
        assert!(crate::binary::decode(&crate::binary::encode(&refused)).is_err());
        let single = crate::binary::check_profile(&refused).expect_err("too deep");
        let batch = validate_batch(&[admitted, refused], &registry, None)
            .expect_err("batch refuses it too");
        assert_eq!(batch[0].code, crate::problem::ErrorCode::DepthLimitExceeded);
        // The diagnostic names the refused compound inside the second record.
        assert_eq!(
            batch[0].path,
            rebase(single.path, &crate::problem::Path::root().index(1))
        );
    }

    fn record_id(byte: u8) -> crate::ids::RecordId {
        crate::ids::RecordId::from_bytes([byte; 16])
    }

    fn revision_id(byte: u8) -> crate::ids::RevisionId {
        crate::ids::RevisionId::from_bytes([byte; 16])
    }

    fn scope() -> crate::tenancy::ScopeId {
        crate::tenancy::ScopeId::new(crate::tenancy::ScopeClass::Project, "cedar").expect("scope")
    }

    fn recorded() -> crate::clock::RecordedTime {
        crate::clock::RecordedTime::new(crate::clock::Timestamp::from_nanos(1_000), 1)
    }

    fn entity() -> RecordEnvelope {
        RecordEnvelope {
            schema_version: 1,
            kind: crate::fields::RecordKind::Entity,
            record_id: record_id(1),
            revision_id: revision_id(1),
            predecessor: None,
            scope: scope(),
            recorded: recorded(),
            payload: Payload::new([
                (
                    crate::typed::Symbol::from("entity-type"),
                    crate::typed::Value::symbol("project"),
                ),
                (
                    crate::typed::Symbol::from("label"),
                    crate::typed::Value::string("Cedar Notes"),
                ),
                (
                    crate::typed::Symbol::from("properties"),
                    crate::typed::Value::dictionary([]),
                ),
            ]),
        }
    }

    fn source_revision() -> RecordEnvelope {
        RecordEnvelope {
            schema_version: 1,
            kind: crate::fields::RecordKind::SourceRevision,
            record_id: record_id(2),
            revision_id: revision_id(2),
            predecessor: None,
            scope: scope(),
            recorded: recorded(),
            payload: Payload::new([
                (
                    crate::typed::Symbol::from("content"),
                    crate::payload::SourceContent::Retained(
                        crate::payload::RetainedSource::new(
                            crate::hashing::ContentDigest::of_source_bytes(b"= Cedar Notes\n"),
                            14,
                            "text/asciidoc",
                        )
                        .expect("retained"),
                    )
                    .to_value(),
                ),
                (
                    crate::typed::Symbol::from("acquisition"),
                    crate::typed::Value::symbol("authored"),
                ),
            ]),
        }
    }

    fn assertion(lifecycle: &str) -> RecordEnvelope {
        RecordEnvelope {
            schema_version: 1,
            kind: crate::fields::RecordKind::Assertion,
            record_id: record_id(3),
            revision_id: revision_id(3),
            predecessor: None,
            scope: scope(),
            recorded: recorded(),
            payload: Payload::new([
                (
                    crate::typed::Symbol::from("subject"),
                    crate::pointer::Reference::local(
                        record_id(1),
                        crate::fields::RecordKind::Entity,
                    )
                    .to_value(),
                ),
                (
                    crate::typed::Symbol::from("predicate"),
                    crate::typed::Value::symbol("storage-engine"),
                ),
                (
                    crate::typed::Symbol::from("value"),
                    crate::typed::Value::string("SQLite"),
                ),
                (
                    crate::typed::Symbol::from("stance"),
                    crate::typed::Value::symbol("affirm"),
                ),
                (
                    crate::typed::Symbol::from("lifecycle"),
                    crate::typed::Value::symbol(lifecycle),
                ),
                (
                    crate::typed::Symbol::from("origin"),
                    crate::typed::Value::symbol("authored-statement"),
                ),
                (
                    crate::typed::Symbol::from("asserted-by"),
                    crate::typed::Value::string("synthetic author"),
                ),
                (
                    crate::typed::Symbol::from("valid-time"),
                    crate::clock::ValidTime::Unknown.to_value(),
                ),
                (
                    crate::typed::Symbol::from("evidence"),
                    crate::typed::Value::set([]),
                ),
            ]),
        }
    }

    fn batch(records: &[RecordEnvelope]) -> Vec<crate::typed::Value> {
        records.iter().map(RecordEnvelope::to_value).collect()
    }

    #[test]
    fn valid_batch_resolves_references_and_keeps_proposed_lifecycle() {
        let values = batch(&[entity(), source_revision(), assertion("proposed")]);
        let validated = validate_batch(&values, &crate::fields::SchemaRegistry::v1(), None)
            .expect("valid batch");
        let assertion = &validated.records[2];
        assert_eq!(
            assertion.assertion_lifecycle(),
            Some(crate::fields::Lifecycle::Proposed)
        );
        assert!(!validated.index.is_empty());
    }

    #[test]
    fn accepted_lifecycle_is_preserved_but_never_inferred() {
        let proposed = assertion("proposed");
        let accepted = assertion("accepted");
        assert_eq!(
            proposed.assertion_lifecycle(),
            Some(crate::fields::Lifecycle::Proposed)
        );
        assert_eq!(
            accepted.assertion_lifecycle(),
            Some(crate::fields::Lifecycle::Accepted)
        );
        assert_ne!(proposed.full_digest(), accepted.full_digest());
    }

    #[test]
    fn unknown_schema_version_is_refused_at_the_version_field() {
        let mut record = entity();
        record.schema_version = 99;
        let error = validate_record_value(
            &record.to_value(),
            &crate::fields::SchemaRegistry::v1(),
            None,
        )
        .expect_err("unsupported version");
        assert_eq!(
            error[0].code,
            crate::problem::ErrorCode::UnsupportedSchemaVersion
        );
        assert_eq!(error[0].path.to_string(), "$.schema-version");
    }

    #[test]
    fn unknown_kind_is_refused_at_the_kind_field() {
        let value = crate::typed::Value::record_named(
            RECORD_LABEL,
            vec![
                crate::typed::Value::integer(1_i64),
                crate::typed::Value::symbol("tenant"),
                record_id(1).to_value(),
                revision_id(1).to_value(),
                crate::typed::Value::symbol("none"),
                scope().to_value(),
                recorded().to_value(),
                Payload::default().to_value(),
            ],
        );
        let error = RecordEnvelope::from_value(&value).expect_err("unknown kind");
        assert_eq!(error[0].code, crate::problem::ErrorCode::UnknownRecordKind);
        assert_eq!(error[0].path.to_string(), "$.kind");
    }

    #[test]
    fn invalid_reference_kind_fails_the_batch() {
        let mut record = assertion("proposed");
        record.payload.insert(
            crate::typed::Symbol::from("subject"),
            crate::pointer::Reference::local(record_id(1), crate::fields::RecordKind::Document)
                .to_value(),
        );
        let error = validate_batch(
            &batch(&[entity(), record]),
            &crate::fields::SchemaRegistry::v1(),
            None,
        )
        .expect_err("kind mismatch");
        assert!(
            error
                .iter()
                .any(|diagnostic| diagnostic.code
                    == crate::problem::ErrorCode::ReferenceKindMismatch)
        );
    }

    #[test]
    fn unresolved_reference_fails_the_batch() {
        let mut record = assertion("proposed");
        record.payload.insert(
            crate::typed::Symbol::from("subject"),
            crate::pointer::Reference::local(record_id(9), crate::fields::RecordKind::Entity)
                .to_value(),
        );
        let error = validate_batch(
            &batch(&[record]),
            &crate::fields::SchemaRegistry::v1(),
            None,
        )
        .expect_err("unresolved");
        assert!(
            error
                .iter()
                .any(|diagnostic| diagnostic.code
                    == crate::problem::ErrorCode::UnresolvedReference)
        );
    }

    #[test]
    fn embedded_values_are_refused_in_durable_records() {
        let mut record = entity();
        record.payload.insert(
            crate::typed::Symbol::from("properties"),
            crate::typed::Value::embedded(crate::typed::Value::string("live object")),
        );
        let error = validate_record_value(
            &record.to_value(),
            &crate::fields::SchemaRegistry::v1(),
            None,
        )
        .expect_err("embedded");
        assert_eq!(
            error[0].code,
            crate::problem::ErrorCode::EmbeddedValueNotDurable
        );
    }

    #[test]
    fn replacement_requires_the_indexed_predecessor() {
        let original = entity();
        let mut index = crate::pointer::SnapshotIndex::new();
        assert!(index.insert(original.record_id, original.kind, original.revision_id));
        let mut replacement = entity();
        replacement.revision_id = revision_id(7);
        replacement.predecessor = None;
        let registry = crate::fields::SchemaRegistry::v1();
        let context = RecordContext::against(&registry, &index);
        let error = validate_record(&replacement, &context, &crate::problem::Path::root());
        assert!(
            error
                .iter()
                .any(|diagnostic| diagnostic.code == crate::problem::ErrorCode::InvalidPredecessor)
        );
        replacement.predecessor = Some(original.revision_id);
        let validated = validate_record(&replacement, &context, &crate::problem::Path::root());
        assert!(validated.is_empty(), "{validated:?}");
    }

    #[test]
    fn full_record_digest_covers_identity_and_provenance() {
        let original = entity();
        let mut renamed = original.clone();
        renamed.payload.insert(
            crate::typed::Symbol::from("label"),
            crate::typed::Value::string("Cedar Notes v2"),
        );
        assert_ne!(original.payload_digest(), renamed.payload_digest());
        assert_ne!(original.full_digest(), renamed.full_digest());

        let mut equal_payload_other_identity = original.clone();
        equal_payload_other_identity.record_id = record_id(8);
        equal_payload_other_identity.revision_id = revision_id(8);
        assert_eq!(
            original.payload_digest(),
            equal_payload_other_identity.payload_digest()
        );
        assert_ne!(
            original.full_digest(),
            equal_payload_other_identity.full_digest()
        );
        assert_eq!(
            crate::hashing::ContentDigest::of_full_record(&original.to_value()),
            original.full_digest()
        );
    }

    #[test]
    fn extension_fields_are_retained_by_version_one() {
        let mut record = entity();
        record.payload.insert(
            crate::typed::Symbol::from("unrecognized-extension"),
            crate::typed::Value::set([crate::typed::Value::integer(1_i64)]),
        );
        let validated = validate_record_value(
            &record.to_value(),
            &crate::fields::SchemaRegistry::v1(),
            None,
        )
        .expect("retained");
        assert!(validated.payload.contains("unrecognized-extension"));
    }

    #[test]
    fn provenance_changes_alter_the_digest_while_the_claim_text_stays_equal() {
        let base = assertion("proposed");
        let mut other_author = base.clone();
        other_author.payload.insert(
            crate::typed::Symbol::from("asserted-by"),
            crate::typed::Value::string("different attributed author"),
        );
        assert_eq!(
            base.payload.get("value"),
            other_author.payload.get("value"),
            "the asserted text is unchanged"
        );
        assert_ne!(base.payload_digest(), other_author.payload_digest());
        assert_ne!(base.full_digest(), other_author.full_digest());

        let mut later_recording = base.clone();
        later_recording.recorded =
            crate::clock::RecordedTime::new(crate::clock::Timestamp::from_nanos(9_999), 42);
        assert_eq!(
            base.payload_digest(),
            later_recording.payload_digest(),
            "recorded time is envelope provenance, not payload text"
        );
        assert_ne!(base.full_digest(), later_recording.full_digest());
        // The prior revision remains separately identifiable through lineage.
        let mut corrected = base.clone();
        corrected.revision_id = revision_id(99);
        corrected.predecessor = Some(base.revision_id);
        assert_eq!(corrected.predecessor, Some(base.revision_id));
        assert_ne!(base.full_digest(), corrected.full_digest());
    }

    #[test]
    fn synthetic_version_two_requires_the_new_field() {
        let registry = crate::fields::SchemaRegistry::v1()
            .with_version(crate::fields::RecordSchema::synthetic_migration_v2());
        let mut v2 = assertion("proposed");
        v2.schema_version = 2;
        let error = validate_record_value(&v2.to_value(), &registry, None)
            .expect_err("missing synthetic v2 field");
        assert!(error.iter().any(|diagnostic| diagnostic.code
            == crate::problem::ErrorCode::MissingField
            && diagnostic.path.to_string() == "$.payload.extraction"));
        v2.payload.insert(
            crate::typed::Symbol::from("extraction"),
            crate::typed::Value::string("synthetic"),
        );
        validate_record_value(&v2.to_value(), &registry, None).expect("v2 assertion");

        // Version 1 records stay interpreted by version 1 even when a later
        // version is registered; the envelope version is the authority.
        validate_record_value(&assertion("proposed").to_value(), &registry, None)
            .expect("v1 record remains valid");
    }

    fn document_v3() -> RecordEnvelope {
        let key = crate::typed::Value::string("chapters/one.adoc");
        let includes = crate::typed::Value::dictionary([(key, source_pin())]);
        RecordEnvelope {
            schema_version: 3,
            kind: crate::fields::RecordKind::Document,
            record_id: record_id(6),
            revision_id: revision_id(6),
            predecessor: None,
            scope: scope(),
            recorded: recorded(),
            payload: Payload::new([
                (
                    crate::typed::Symbol::from("title"),
                    crate::typed::Value::string("Cedar Notes"),
                ),
                (
                    crate::typed::Symbol::from("source-revision"),
                    crate::pointer::Reference::local(
                        record_id(2),
                        crate::fields::RecordKind::SourceRevision,
                    )
                    .to_value(),
                ),
                (crate::typed::Symbol::from("includes"), includes),
            ]),
        }
    }

    fn source_pin() -> crate::typed::Value {
        let reference = crate::pointer::Reference::pinned(
            record_id(2),
            revision_id(2),
            crate::fields::RecordKind::SourceRevision,
        );
        reference.to_value()
    }

    #[test]
    fn unsupported_version_is_refused_before_the_version_one_layout() {
        let registry = crate::fields::SchemaRegistry::v1();
        // A future layout may have another field count, unknown kind, scope and
        // time symbols, and payloads that are not dictionaries. None of those
        // may be read as a v1-layout defect.
        let extra_field = crate::typed::Value::record_named(
            RECORD_LABEL,
            vec![
                crate::typed::Value::integer(99_i64),
                crate::typed::Value::symbol("future-kind"),
                record_id(1).to_value(),
                revision_id(1).to_value(),
                crate::typed::Value::symbol("none"),
                scope().to_value(),
                recorded().to_value(),
                Payload::default().to_value(),
                crate::typed::Value::symbol("future-field"),
            ],
        );
        let future_layout = crate::typed::Value::record_named(
            RECORD_LABEL,
            vec![
                crate::typed::Value::integer(99_i64),
                crate::typed::Value::symbol("future-kind"),
                crate::typed::Value::string("future-record"),
                crate::typed::Value::symbol("future-revision"),
                crate::typed::Value::symbol("future-predecessor"),
                crate::typed::Value::symbol("future-scope"),
                crate::typed::Value::symbol("future-time"),
                crate::typed::Value::symbol("future-payload"),
            ],
        );
        for value in [extra_field.clone(), future_layout] {
            let error = RecordEnvelope::from_value_with_registry(&value, &registry)
                .expect_err("unsupported version");
            assert_eq!(error.len(), 1, "{error:?}");
            assert_eq!(
                error[0].code,
                crate::problem::ErrorCode::UnsupportedSchemaVersion
            );
            assert_eq!(error[0].path.to_string(), "$.schema-version");
        }
        // The batch path takes the same decision, so `record validate` reports
        // an unsupported version rather than a malformed envelope.
        let values = [extra_field];
        let error = validate_batch(&values, &registry, None).expect_err("unsupported version");
        assert_eq!(
            error[0].code,
            crate::problem::ErrorCode::UnsupportedSchemaVersion
        );
        assert_eq!(error[0].path.to_string(), "$[0].schema-version");
    }

    #[test]
    fn uppercase_identifier_is_refused_at_its_field() {
        let uppercase = "0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A";
        let revision = crate::typed::Value::record_named(
            "revision-id",
            vec![crate::typed::Value::string(uppercase)],
        );
        let value = crate::typed::Value::record_named(
            RECORD_LABEL,
            vec![
                crate::typed::Value::integer(1_i64),
                crate::typed::Value::symbol("entity"),
                record_id(1).to_value(),
                revision,
                crate::typed::Value::symbol("none"),
                scope().to_value(),
                recorded().to_value(),
                Payload::default().to_value(),
            ],
        );
        let registry = crate::fields::SchemaRegistry::v1();
        let decoded = RecordEnvelope::from_value_with_registry(&value, &registry);
        let error = decoded.expect_err("uppercase revision id");
        assert_eq!(error[0].code, crate::problem::ErrorCode::InvalidIdentifier);
        assert_eq!(error[0].path.to_string(), "$.revision-id");
        assert!(
            !error[0].message.contains("0A0A"),
            "the refused bytes must not be echoed: {}",
            error[0].message
        );
    }

    #[test]
    fn wrong_predecessor_diagnostic_does_not_disclose_the_current_revision() {
        let original = entity();
        let mut index = crate::pointer::SnapshotIndex::new();
        assert!(index.insert(original.record_id, original.kind, original.revision_id));
        let mut replacement = entity();
        replacement.revision_id = revision_id(7);
        replacement.predecessor = Some(revision_id(6));
        let registry = crate::fields::SchemaRegistry::v1();
        let context = RecordContext::against(&registry, &index);
        let error = validate_record(&replacement, &context, &crate::problem::Path::root());
        let predecessor = error
            .iter()
            .find(|diagnostic| diagnostic.code == crate::problem::ErrorCode::InvalidPredecessor)
            .expect("predecessor diagnostic");
        let current = original.revision_id.to_hex();
        let next = replacement.revision_id.to_hex();
        let offered = revision_id(6).to_hex();
        for revision in [current, next, offered] {
            assert!(
                !predecessor.message.contains(&revision),
                "the diagnostic names a revision: {}",
                predecessor.message
            );
        }
    }

    #[test]
    fn constructed_envelopes_are_held_to_the_durable_rule() {
        let mut record = entity();
        record.payload.insert(
            crate::typed::Symbol::from("unretained-extension"),
            crate::typed::Value::embedded(crate::typed::Value::string("live object")),
        );
        let registry = crate::fields::SchemaRegistry::v1();
        let context = RecordContext::isolated(&registry);
        let error = validate_record(&record, &context, &crate::problem::Path::root());
        assert_eq!(error.len(), 1, "{error:?}");
        assert_eq!(
            error[0].code,
            crate::problem::ErrorCode::EmbeddedValueNotDurable
        );
    }

    #[test]
    fn a_later_version_governs_a_retained_authoritative_field() {
        let registry = crate::fields::SchemaRegistry::production();
        let mut record = assertion("proposed");
        record.payload.insert(
            crate::typed::Symbol::from("extraction"),
            crate::typed::Value::string("free-text model note"),
        );
        let error = validate_record_value(&record.to_value(), &registry, None)
            .expect_err("malformed extraction");
        assert!(error.iter().any(|diagnostic| diagnostic.code
            == crate::problem::ErrorCode::TypeMismatch
            && diagnostic.path.to_string() == "$.payload.extraction"));

        // The shape the memory adapter writes stays valid and keeps its digest.
        record.payload.insert(
            crate::typed::Symbol::from("extraction"),
            crate::typed::Value::record_named(
                "extraction",
                vec![
                    crate::typed::Value::string("model"),
                    crate::typed::Value::string("prompt"),
                ],
            ),
        );
        let validated = validate_record_value(&record.to_value(), &registry, None)
            .expect("well-formed extraction");
        assert_eq!(validated.full_digest(), record.full_digest());

        // The same rule covers a version 1 document's retained include map.
        let document = document_v3();
        validate_record_value(&document.to_value(), &registry, None).expect("well-formed includes");
        let mut malformed = document.clone();
        malformed.schema_version = 1;
        let key = crate::typed::Value::string("x.adoc");
        let untyped = crate::typed::Value::dictionary([(key, crate::typed::Value::integer(1_i64))]);
        malformed
            .payload
            .insert(crate::typed::Symbol::from("includes"), untyped);
        let error = validate_record_value(&malformed.to_value(), &registry, None)
            .expect_err("malformed includes");
        assert!(error.iter().any(|diagnostic| diagnostic.code
            == crate::problem::ErrorCode::TypeMismatch
            && diagnostic.path.to_string() == "$.payload.includes[\"x.adoc\"]"));
    }

    #[test]
    fn v2_multi_parent_record_envelope_roundtrips_and_preserves_v1_compatibility() {
        let registry = crate::fields::SchemaRegistry::production();
        let base = assertion("accepted");
        let p1 = crate::ids::RevisionId::from_bytes([1_u8; 16]);
        let p2 = crate::ids::RevisionId::from_bytes([2_u8; 16]);

        // Single-parent record encodes identically to v1 scalar predecessor.
        let mut single = base.clone();
        single.predecessor = Some(p1);
        let single_val = single.to_value();
        let single_decoded =
            validate_record_value(&single_val, &registry, None).expect("v1 single parent");
        assert_eq!(single_decoded.predecessor, Some(p1));
        assert_eq!(
            single_decoded.parents(),
            std::collections::BTreeSet::from([p1])
        );
        assert!(!single_decoded.has_multiple_parents());

        // Multi-parent merge record encodes a canonical Preserves Set<RevisionId>
        // independent of insertion order, while keeping payload_digest identical.
        let merge_ab = base
            .clone()
            .with_parents(std::collections::BTreeSet::from([p1, p2]));
        let merge_ba = base
            .clone()
            .with_parents(std::collections::BTreeSet::from([p2, p1]));
        assert_eq!(merge_ab, merge_ba);
        assert!(merge_ab.has_multiple_parents());
        assert_eq!(
            merge_ab.parents(),
            std::collections::BTreeSet::from([p1, p2])
        );
        assert_eq!(merge_ab.payload_digest(), base.payload_digest());
        assert_eq!(merge_ab.full_digest(), merge_ba.full_digest());
        assert_ne!(merge_ab.full_digest(), single.full_digest());

        let encoded = merge_ab.to_value();
        let decoded =
            validate_record_value(&encoded, &registry, None).expect("v2 multi-parent roundtrip");
        assert_eq!(decoded, merge_ab);
        assert_eq!(
            decoded.parents(),
            std::collections::BTreeSet::from([p1, p2])
        );
        assert_eq!(decoded.full_digest(), merge_ab.full_digest());

        // Frontier validation accepts a multi-parent merge when every parent is
        // in the record's active frontier, and rejects unknown parents.
        let mut snapshot = crate::pointer::SnapshotIndex::default();
        snapshot.insert(
            record_id(1),
            crate::fields::RecordKind::Entity,
            revision_id(1),
        );
        let empty = std::collections::BTreeSet::new();
        snapshot.add_frontier_revision(base.record_id, base.kind, p1, &empty);
        snapshot.add_frontier_revision(base.record_id, base.kind, p2, &empty);
        assert!(snapshot.is_concurrent(&base.record_id));
        validate_record_value(&encoded, &registry, Some(&snapshot))
            .expect("multi-parent merge validates against concurrent frontier");

        let p3 = crate::ids::RevisionId::from_bytes([3_u8; 16]);
        let bad_merge = base
            .clone()
            .with_parents(std::collections::BTreeSet::from([p1, p3]));
        let err = validate_record_value(&bad_merge.to_value(), &registry, Some(&snapshot))
            .expect_err("unknown parent in multi-parent merge must be rejected");
        assert!(
            err.iter()
                .any(|d| d.code == crate::problem::ErrorCode::InvalidPredecessor)
        );
    }
}

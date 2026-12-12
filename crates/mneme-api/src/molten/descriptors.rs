//! Canonical Preserves `fabric-port-descriptor-v1` contracts for Mneme's
//! `origin/molten` system-extension ports.
//!
//! Every descriptor matches `brittonr/aspen` (`origin/molten`) field-for-field:
//! `<fabric-port-descriptor-v1 "molten.fabric.port-descriptor.v1" ...>`
//! with canonical BLAKE3 identity computed over canonical Preserves binary bytes.

use std::collections::{BTreeMap, BTreeSet};

/// Schema identifier shared with `brittonr/aspen` (`origin/molten`).
pub const FABRIC_PORT_DESCRIPTOR_SCHEMA: &str = "molten.fabric.port-descriptor.v1";

/// Registry schema identifier shared with `brittonr/aspen` (`origin/molten`).
pub const FABRIC_PORT_REGISTRY_SCHEMA: &str = "molten.fabric.port-registry.v1";

/// Canonical port IDs exported by `mneme-memory-ext`.
pub const PORT_RECALL_V1: &str = "mneme.recall.v1";
pub const PORT_EPISTEMIC_V1: &str = "mneme.epistemic.v1";
pub const PORT_DATALOG_V1: &str = "mneme.datalog.v1";
pub const PORT_DOC_V1: &str = "mneme.doc.v1";
pub const PORT_RETENTION_V1: &str = "mneme.retention.v1";

/// Exact port version token for the v1 Mneme fabric contract.
pub const MNEME_PORT_VERSION_V1: &str = "1.0.0";

/// Selected implementation profile name for the native supervised extension.
pub const MNEME_NATIVE_EXTENSION_PROFILE: &str = "mneme-memory-ext-native-v1";

/// Canonical Preserves checks emitted on every port descriptor, matching
/// `brittonr/aspen` `src/fabric/parts/mod/p000/body.rs`.
const DESCRIPTOR_CHECKS: [&str; 4] = [
    "canonical-port-key",
    "profile-explicit",
    "authority-is-requirement-not-grant",
    "adapter-types-excluded",
];

/// Canonical Preserves checks emitted on every port registry.
const REGISTRY_CHECKS: [&str; 3] = [
    "keys-unique",
    "versions-exact",
    "silent-substitution-denied",
];

/// Explicit non-claims required on every Molten fabric port descriptor,
/// matching `brittonr/aspen` (`origin/molten`) `FabricNonClaim::as_str`.
const REQUIRED_NON_CLAIMS: [&str; 9] = [
    "does-not-prove-database-correctness",
    "does-not-prove-global-ordering",
    "does-not-prove-global-consensus",
    "does-not-prove-transport-delivery",
    "does-not-prove-durable-persistence",
    "does-not-prove-byzantine-tolerance",
    "does-not-prove-protocol-compatibility",
    "does-not-prove-production-readiness",
    "does-not-prove-extension-semantic-correctness",
];

/// Mechanism class in `origin/molten`'s fabric-port taxonomy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FabricPortClass {
    DurableState,
    Execution,
    Policy,
}

impl FabricPortClass {
    /// Canonical Preserves token string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DurableState => "durable-state",
            Self::Execution => "execution",
            Self::Policy => "policy",
        }
    }
}

/// Determinism classification matching `molten-core::fabric::DeterminismClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeterminismClass {
    Pure,
    DeterministicWithRecordedInputs,
    ExternalEffect,
}

impl DeterminismClass {
    /// Canonical Preserves token string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::DeterministicWithRecordedInputs => "deterministic-with-recorded-inputs",
            Self::ExternalEffect => "external-effect",
        }
    }
}

/// Replay classification matching `molten-core::fabric::ReplayClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplayClass {
    Recompute,
    RecordedEffectRequired,
    EvidenceOnly,
}

impl ReplayClass {
    /// Canonical Preserves token string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recompute => "recompute",
            Self::RecordedEffectRequired => "recorded-effect-required",
            Self::EvidenceOnly => "evidence-only",
        }
    }
}

/// Resource budgets declared by a port descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FabricResource {
    Memory,
    StorageBytes,
    ExecutionMillis,
    InputBytes,
    OutputBytes,
    Concurrency,
    LogicalTime,
}

impl FabricResource {
    /// Canonical Preserves token string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::StorageBytes => "storage-bytes",
            Self::ExecutionMillis => "execution-millis",
            Self::InputBytes => "input-bytes",
            Self::OutputBytes => "output-bytes",
            Self::Concurrency => "concurrency",
            Self::LogicalTime => "logical-time",
        }
    }
}

/// Canonical `(port_id, version)` key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FabricPortKey {
    pub port_id: String,
    pub version: String,
}

/// In-memory representation of a `fabric-port-descriptor-v1` contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricPortDescriptor {
    pub schema: String,
    pub port_id: String,
    pub version: String,
    pub class: FabricPortClass,
    pub operation_classes: Vec<String>,
    pub input_schema_refs: Vec<String>,
    pub output_schema_refs: Vec<String>,
    pub authority_requirements: Vec<String>,
    pub resource_requirements: Vec<FabricResource>,
    pub determinism: DeterminismClass,
    pub replay: ReplayClass,
    pub implementation_profile: String,
    pub conformance_refs: Vec<String>,
    pub non_claims: Vec<String>,
    pub enabled: bool,
}

/// Canonical Preserves projection and BLAKE3 identity of a validated descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalPortDescriptor {
    pub descriptor: FabricPortDescriptor,
    pub descriptor_ref: String,
    pub value: mneme_core::Value,
    pub canonical_bytes: Vec<u8>,
}

/// Errors returned by fail-closed descriptor validation or registry lookup.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DescriptorError {
    #[error("descriptor schema mismatch: expected {expected}, got {actual}")]
    SchemaMismatch { expected: String, actual: String },
    #[error("descriptor field `{0}` must not be empty")]
    EmptyField(&'static str),
    #[error("duplicate port descriptor ({port_id}, {version})")]
    DuplicatePort { port_id: String, version: String },
    #[error("port `{0}` is not registered")]
    UnknownPort(String),
    #[error("port `{port_id}` version `{requested}` does not match admitted version `{available}`")]
    VersionMismatch {
        port_id: String,
        requested: String,
        available: String,
    },
    #[error("port `{port_id}` profile `{requested}` does not match admitted profile `{available}`")]
    ProfileMismatch {
        port_id: String,
        requested: String,
        available: String,
    },
    #[error("port `{0}` is disabled")]
    DisabledPort(String),
    #[error("operation `{operation}` is not declared on port `{port_id}`")]
    UnknownOperation { port_id: String, operation: String },
    #[error("conformance ref `{0}` must be a lowercase blake3:<64-hex> digest")]
    MalformedConformanceRef(String),
    #[error("required non-claim `{0}` is missing")]
    MissingNonClaim(&'static str),
}

impl FabricPortDescriptor {
    /// Canonical `(port_id, version)` key.
    pub fn key(&self) -> FabricPortKey {
        FabricPortKey {
            port_id: self.port_id.clone(),
            version: self.version.clone(),
        }
    }

    /// Validate invariants fail-closed and normalize list ordering for canonical identity.
    pub fn validate(&self) -> Result<(), DescriptorError> {
        if self.schema != FABRIC_PORT_DESCRIPTOR_SCHEMA {
            return Err(DescriptorError::SchemaMismatch {
                expected: FABRIC_PORT_DESCRIPTOR_SCHEMA.to_owned(),
                actual: self.schema.clone(),
            });
        }
        if self.port_id.trim().is_empty() {
            return Err(DescriptorError::EmptyField("port_id"));
        }
        if self.version.trim().is_empty() {
            return Err(DescriptorError::EmptyField("version"));
        }
        if self.operation_classes.is_empty() {
            return Err(DescriptorError::EmptyField("operation_classes"));
        }
        if self.input_schema_refs.is_empty() {
            return Err(DescriptorError::EmptyField("input_schema_refs"));
        }
        if self.output_schema_refs.is_empty() {
            return Err(DescriptorError::EmptyField("output_schema_refs"));
        }
        if self.authority_requirements.is_empty() {
            return Err(DescriptorError::EmptyField("authority_requirements"));
        }
        if self.resource_requirements.is_empty() {
            return Err(DescriptorError::EmptyField("resource_requirements"));
        }
        if self.implementation_profile.trim().is_empty() {
            return Err(DescriptorError::EmptyField("implementation_profile"));
        }
        if self.conformance_refs.is_empty() {
            return Err(DescriptorError::EmptyField("conformance_refs"));
        }
        for reference in &self.conformance_refs {
            if !is_valid_blake3_ref(reference) {
                return Err(DescriptorError::MalformedConformanceRef(reference.clone()));
            }
        }
        for required in REQUIRED_NON_CLAIMS {
            if !self.non_claims.iter().any(|claim| claim == required) {
                return Err(DescriptorError::MissingNonClaim(required));
            }
        }
        Ok(())
    }

    /// Project this descriptor into its exact canonical Preserves `fabric-port-descriptor-v1` value
    /// and compute its BLAKE3 content identity over canonical Preserves binary bytes.
    pub fn to_canonical(&self) -> Result<CanonicalPortDescriptor, DescriptorError> {
        self.validate()?;
        let normalized = self.normalized();
        let value = mneme_core::Value::record_named(
            "fabric-port-descriptor-v1",
            vec![
                mneme_core::Value::string(FABRIC_PORT_DESCRIPTOR_SCHEMA),
                field("port-id", mneme_core::Value::string(&normalized.port_id)),
                field("version", mneme_core::Value::string(&normalized.version)),
                field(
                    "class",
                    mneme_core::Value::string(normalized.class.as_str()),
                ),
                field(
                    "operations",
                    strings_value(normalized.operation_classes.iter().map(String::as_str)),
                ),
                field(
                    "input-schemas",
                    strings_value(normalized.input_schema_refs.iter().map(String::as_str)),
                ),
                field(
                    "output-schemas",
                    strings_value(normalized.output_schema_refs.iter().map(String::as_str)),
                ),
                field(
                    "authorities",
                    strings_value(normalized.authority_requirements.iter().map(String::as_str)),
                ),
                field(
                    "resources",
                    strings_value(
                        normalized
                            .resource_requirements
                            .iter()
                            .map(|resource| resource.as_str()),
                    ),
                ),
                field(
                    "determinism",
                    mneme_core::Value::string(normalized.determinism.as_str()),
                ),
                field(
                    "replay",
                    mneme_core::Value::string(normalized.replay.as_str()),
                ),
                field(
                    "implementation-profile",
                    mneme_core::Value::string(&normalized.implementation_profile),
                ),
                field(
                    "conformance-refs",
                    strings_value(normalized.conformance_refs.iter().map(String::as_str)),
                ),
                field(
                    "non-claims",
                    strings_value(normalized.non_claims.iter().map(String::as_str)),
                ),
                field("enabled", mneme_core::Value::Boolean(normalized.enabled)),
                field("checks", strings_value(DESCRIPTOR_CHECKS.into_iter())),
            ],
        );
        let canonical_bytes = mneme_core::binary::encode(&value);
        let descriptor_ref = blake3_ref(&canonical_bytes);
        Ok(CanonicalPortDescriptor {
            descriptor: normalized,
            descriptor_ref,
            value,
            canonical_bytes,
        })
    }

    fn normalized(&self) -> Self {
        let mut copy = self.clone();
        sort_dedup(&mut copy.operation_classes);
        sort_dedup(&mut copy.input_schema_refs);
        sort_dedup(&mut copy.output_schema_refs);
        sort_dedup(&mut copy.authority_requirements);
        copy.resource_requirements.sort();
        copy.resource_requirements.dedup();
        sort_dedup(&mut copy.conformance_refs);
        sort_dedup(&mut copy.non_claims);
        copy
    }
}

/// Fail-closed registry of canonical Mneme fabric ports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MnemeFabricPortRegistry {
    descriptors: BTreeMap<FabricPortKey, CanonicalPortDescriptor>,
    registry_ref: String,
    registry_value: mneme_core::Value,
}

impl MnemeFabricPortRegistry {
    /// Build a validated canonical registry from descriptors, refusing duplicates
    /// or malformed descriptors fail-closed.
    pub fn build(descriptors: &[FabricPortDescriptor]) -> Result<Self, DescriptorError> {
        if descriptors.is_empty() {
            return Err(DescriptorError::EmptyField("descriptors"));
        }
        let mut map = BTreeMap::new();
        for descriptor in descriptors {
            let canonical = descriptor.to_canonical()?;
            let key = canonical.descriptor.key();
            if map.insert(key.clone(), canonical).is_some() {
                return Err(DescriptorError::DuplicatePort {
                    port_id: key.port_id,
                    version: key.version,
                });
            }
        }
        let descriptor_refs = map
            .values()
            .map(|entry| entry.descriptor_ref.as_str())
            .collect::<Vec<_>>();
        let registry_value = mneme_core::Value::record_named(
            "fabric-port-registry-v1",
            vec![
                mneme_core::Value::string(FABRIC_PORT_REGISTRY_SCHEMA),
                field(
                    "descriptor-refs",
                    strings_value(descriptor_refs.into_iter()),
                ),
                field("checks", strings_value(REGISTRY_CHECKS.into_iter())),
            ],
        );
        let registry_ref = blake3_ref(&mneme_core::binary::encode(&registry_value));
        Ok(Self {
            descriptors: map,
            registry_ref,
            registry_value,
        })
    }

    /// Construct the canonical 5-port Mneme system-extension registry.
    pub fn mneme_v1() -> Result<Self, DescriptorError> {
        Self::build(&canonical_mneme_port_descriptors())
    }

    /// BLAKE3 identity of the canonical Preserves `fabric-port-registry-v1`.
    pub fn registry_ref(&self) -> &str {
        &self.registry_ref
    }

    /// Canonical Preserves value of the registry.
    pub fn registry_value(&self) -> &mneme_core::Value {
        &self.registry_value
    }

    /// All canonical descriptors in deterministic key order.
    pub fn descriptors(&self) -> impl Iterator<Item = &CanonicalPortDescriptor> {
        self.descriptors.values()
    }

    /// Resolve one exact `(port_id, version, profile, operation)` tuple fail-closed.
    /// Never falls back to another version or implementation profile.
    pub fn resolve_operation(
        &self,
        port_id: &str,
        version: &str,
        profile: &str,
        operation: &str,
    ) -> Result<&CanonicalPortDescriptor, DescriptorError> {
        let mut available_versions = Vec::new();
        let mut exact = None;
        for (key, entry) in &self.descriptors {
            if key.port_id == port_id {
                available_versions.push(key.version.clone());
                if key.version == version {
                    exact = Some(entry);
                }
            }
        }
        if available_versions.is_empty() {
            return Err(DescriptorError::UnknownPort(port_id.to_owned()));
        }
        let Some(entry) = exact else {
            return Err(DescriptorError::VersionMismatch {
                port_id: port_id.to_owned(),
                requested: version.to_owned(),
                available: available_versions.join(","),
            });
        };
        if !entry.descriptor.enabled {
            return Err(DescriptorError::DisabledPort(port_id.to_owned()));
        }
        if entry.descriptor.implementation_profile != profile {
            return Err(DescriptorError::ProfileMismatch {
                port_id: port_id.to_owned(),
                requested: profile.to_owned(),
                available: entry.descriptor.implementation_profile.clone(),
            });
        }
        if !entry
            .descriptor
            .operation_classes
            .iter()
            .any(|candidate| candidate == operation)
        {
            return Err(DescriptorError::UnknownOperation {
                port_id: port_id.to_owned(),
                operation: operation.to_owned(),
            });
        }
        Ok(entry)
    }
}

/// Construct the 5 canonical Mneme `fabric-port-descriptor-v1` descriptors:
/// `mneme.recall.v1`, `mneme.epistemic.v1`, `mneme.datalog.v1`, `mneme.doc.v1`,
/// and `mneme.retention.v1`.
pub fn canonical_mneme_port_descriptors() -> Vec<FabricPortDescriptor> {
    vec![
        build_port(
            PORT_RECALL_V1,
            FabricPortClass::Execution,
            &["recall", "compile_context", "explain", "resume"],
            &["mneme.recall.request.v1"],
            &["mneme.recall.response.v1"],
            &["read-only(scope)"],
            &[
                FabricResource::Memory,
                FabricResource::ExecutionMillis,
                FabricResource::InputBytes,
                FabricResource::OutputBytes,
                FabricResource::LogicalTime,
            ],
            DeterminismClass::DeterministicWithRecordedInputs,
            ReplayClass::Recompute,
        ),
        build_port(
            PORT_EPISTEMIC_V1,
            FabricPortClass::DurableState,
            &[
                "record",
                "accept",
                "revise",
                "audit_warrant",
                "lineage",
                "calibration",
                "regime_status",
                "check_bounds",
                "plan_experiments",
                "causal_audit",
                "decompose_disagreement",
                "direction_context",
            ],
            &["mneme.epistemic.request.v1"],
            &["mneme.epistemic.response.v1"],
            &["read-only(scope)", "propose(scope)", "mutate(scope)"],
            &[
                FabricResource::Memory,
                FabricResource::StorageBytes,
                FabricResource::ExecutionMillis,
                FabricResource::InputBytes,
                FabricResource::OutputBytes,
                FabricResource::Concurrency,
                FabricResource::LogicalTime,
            ],
            DeterminismClass::DeterministicWithRecordedInputs,
            ReplayClass::RecordedEffectRequired,
        ),
        build_port(
            PORT_DATALOG_V1,
            FabricPortClass::Execution,
            &["query", "blast_radius", "repl_eval", "reason_prolog"],
            &["mneme.datalog.request.v1"],
            &["mneme.datalog.response.v1"],
            &["read-only(scope)"],
            &[
                FabricResource::Memory,
                FabricResource::ExecutionMillis,
                FabricResource::InputBytes,
                FabricResource::OutputBytes,
                FabricResource::LogicalTime,
            ],
            DeterminismClass::Pure,
            ReplayClass::Recompute,
        ),
        build_port(
            PORT_DOC_V1,
            FabricPortClass::DurableState,
            &[
                "open",
                "save_draft",
                "commit_doc",
                "rename",
                "history_page",
                "import",
            ],
            &["mneme.doc.request.v1"],
            &["mneme.doc.response.v1"],
            &["read-only(scope)", "mutate(scope)"],
            &[
                FabricResource::Memory,
                FabricResource::StorageBytes,
                FabricResource::ExecutionMillis,
                FabricResource::InputBytes,
                FabricResource::OutputBytes,
                FabricResource::Concurrency,
            ],
            DeterminismClass::DeterministicWithRecordedInputs,
            ReplayClass::RecordedEffectRequired,
        ),
        build_port(
            PORT_RETENTION_V1,
            FabricPortClass::Policy,
            &["retract", "forget", "barrier_status", "cleanup_resume"],
            &["mneme.retention.request.v1"],
            &["mneme.retention.response.v1"],
            &["retain(scope)"],
            &[
                FabricResource::Memory,
                FabricResource::StorageBytes,
                FabricResource::ExecutionMillis,
                FabricResource::Concurrency,
                FabricResource::LogicalTime,
            ],
            DeterminismClass::ExternalEffect,
            ReplayClass::EvidenceOnly,
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn build_port(
    port_id: &str,
    class: FabricPortClass,
    operations: &[&str],
    input_schemas: &[&str],
    output_schemas: &[&str],
    authorities: &[&str],
    resources: &[FabricResource],
    determinism: DeterminismClass,
    replay: ReplayClass,
) -> FabricPortDescriptor {
    let conformance_input =
        format!("onixresearch.mneme.fabric-port-conformance.v1:{port_id}:{MNEME_PORT_VERSION_V1}");
    let conformance_ref = blake3_ref(conformance_input.as_bytes());
    FabricPortDescriptor {
        schema: FABRIC_PORT_DESCRIPTOR_SCHEMA.to_owned(),
        port_id: port_id.to_owned(),
        version: MNEME_PORT_VERSION_V1.to_owned(),
        class,
        operation_classes: operations.iter().map(|s| (*s).to_owned()).collect(),
        input_schema_refs: input_schemas.iter().map(|s| (*s).to_owned()).collect(),
        output_schema_refs: output_schemas.iter().map(|s| (*s).to_owned()).collect(),
        authority_requirements: authorities.iter().map(|s| (*s).to_owned()).collect(),
        resource_requirements: resources.to_vec(),
        determinism,
        replay,
        implementation_profile: MNEME_NATIVE_EXTENSION_PROFILE.to_owned(),
        conformance_refs: vec![conformance_ref],
        non_claims: REQUIRED_NON_CLAIMS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        enabled: true,
    }
}

pub(crate) fn field(label: &'static str, value: mneme_core::Value) -> mneme_core::Value {
    mneme_core::Value::record_named(label, vec![value])
}

pub(crate) fn strings_value<'a>(items: impl Iterator<Item = &'a str>) -> mneme_core::Value {
    mneme_core::Value::sequence(items.map(mneme_core::Value::string).collect())
}

pub(crate) fn blake3_ref(bytes: &[u8]) -> String {
    let digest = mneme_core::HashAlgorithm::Blake3.hash_bytes(bytes);
    format!("blake3:{}", mneme_core::encode_hex_bytes(&digest))
}

pub(crate) fn is_valid_blake3_ref(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("blake3:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn sort_dedup(values: &mut Vec<String>) {
    let set: BTreeSet<String> = values.drain(..).collect();
    values.extend(set);
}

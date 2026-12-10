//! Typed validity envelopes and `O(Delta)` DBSP regime-drift detection (Wave 16 Cairn #3).
//!
//! Claims, playbooks, and oracle verdicts may carry a [`ValidityEnvelope`] specifying
//! the exact world-state regime predicates under which they hold (for example,
//! `vault_size <= 1000` or `toolchain_digest matches_digest "blake3:..."`).
//!
//! - All numeric comparisons use exact fixed-point `i128`/`u128` scaled rationals
//!   with zero floating-point arithmetic.
//! - Parsing structured `validity-envelope` / `boundary-conditions` properties is
//!   100% backward-compatible with legacy free-text `boundary-conditions`.
//! - [`RegimeDriftTracker`] maintains an inverted index `fact_key -> affected_record_ids`
//!   so applying a world-state delta re-evaluates only envelopes referencing changed keys
//!   in `O(Delta)` and emits deterministic [`RegimeDriftTransition`] events.

const DECIMAL_BASE: u128 = 10;
const SCALED_DECIMAL_FIELD_COUNT: usize = 2;
const PREDICATE_FIELD_COUNT: usize = 3;
const ENVELOPE_RECORD_LABEL: &str = "validity-envelope";
const PREDICATE_RECORD_LABEL: &str = "regime-predicate";
const SCALED_DECIMAL_LABEL: &str = "scaled-decimal";
const DIGEST_LABEL: &str = "digest";
const SINGLE_EXPECTED_LABEL: &str = "single";
const SET_EXPECTED_LABEL: &str = "set";

pub(crate) mod record_id_serde {
    pub fn serialize<S>(id: &mneme_core::RecordId, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&id.to_hex())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<mneme_core::RecordId, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let text = <String as serde::Deserialize>::deserialize(deserializer)?;
        mneme_core::RecordId::from_hex(&text).map_err(serde::de::Error::custom)
    }
}

fn signed_integer_to_i128(integer: &mneme_core::SignedInteger) -> Option<i128> {
    integer.as_bigint().to_string().parse::<i128>().ok()
}

/// Typed error returned when parsing or serializing a [`ValidityEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("invalid validity envelope JSON: {message}")]
    InvalidJson { message: String },
    #[error("invalid validity envelope Preserves value: {message}")]
    InvalidPreservesValue { message: String },
}

/// One typed world-state value used in validity-envelope evaluation.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RegimeValue {
    Text(String),
    Integer(i128),
    ScaledDecimal { value: i128, scale: u32 },
    Digest(String),
    Bool(bool),
}

impl RegimeValue {
    /// Construct a text regime value.
    pub fn text(value: impl Into<String>) -> Self {
        RegimeValue::Text(value.into())
    }

    /// Construct an exact integer regime value.
    pub const fn integer(value: i128) -> Self {
        RegimeValue::Integer(value)
    }

    /// Construct an exact base-10 scaled decimal (`value * 10^(-scale)`).
    pub const fn scaled_decimal(value: i128, scale: u32) -> Self {
        RegimeValue::ScaledDecimal { value, scale }
    }

    /// Construct a cryptographic digest regime value.
    pub fn digest(value: impl Into<String>) -> Self {
        RegimeValue::Digest(value.into())
    }

    /// Extract exact `(value, scale)` when this value is numeric (`Integer` or `ScaledDecimal`).
    pub const fn as_scaled_decimal(&self) -> Option<(i128, u32)> {
        match *self {
            RegimeValue::Integer(value) => Some((value, 0)),
            RegimeValue::ScaledDecimal { value, scale } => Some((value, scale)),
            RegimeValue::Text(_) | RegimeValue::Digest(_) | RegimeValue::Bool(_) => None,
        }
    }

    /// Exact semantic equality: numeric variants (`Integer` and `ScaledDecimal`) compare
    /// by exact rational value (`1 == 1.00`), while non-numeric variants compare by value.
    pub fn semantic_eq(&self, other: &Self) -> bool {
        if let (Some((va, sa)), Some((vb, sb))) =
            (self.as_scaled_decimal(), other.as_scaled_decimal())
        {
            return cmp_scaled_decimal(va, sa, vb, sb) == std::cmp::Ordering::Equal;
        }
        match (self, other) {
            (RegimeValue::Text(a), RegimeValue::Text(b)) => a == b,
            (RegimeValue::Digest(a), RegimeValue::Digest(b)) => a == b,
            (RegimeValue::Bool(a), RegimeValue::Bool(b)) => a == b,
            _ => false,
        }
    }

    /// Encode this value into a canonical Preserves [`mneme_core::Value`].
    pub fn to_preserves_value(&self) -> mneme_core::Value {
        match self {
            RegimeValue::Text(text) => mneme_core::Value::string(text.clone()),
            RegimeValue::Integer(value) => mneme_core::Value::integer(*value),
            RegimeValue::ScaledDecimal { value, scale } => mneme_core::Value::record_named(
                SCALED_DECIMAL_LABEL,
                vec![
                    mneme_core::Value::integer(*value),
                    mneme_core::Value::integer(*scale),
                ],
            ),
            RegimeValue::Digest(digest) => mneme_core::Value::record_named(
                DIGEST_LABEL,
                vec![mneme_core::Value::string(digest.clone())],
            ),
            RegimeValue::Bool(flag) => mneme_core::Value::Boolean(*flag),
        }
    }

    /// Decode a Preserves [`mneme_core::Value`] into a [`RegimeValue`].
    pub fn from_preserves_value(value: &mneme_core::Value) -> Option<Self> {
        match value {
            mneme_core::Value::Boolean(flag) => Some(RegimeValue::Bool(*flag)),
            mneme_core::Value::SignedInteger(integer) => {
                signed_integer_to_i128(integer).map(RegimeValue::Integer)
            }
            mneme_core::Value::String(text) => Some(RegimeValue::Text(text.clone())),
            mneme_core::Value::Symbol(symbol) => {
                Some(RegimeValue::Text(symbol.as_str().to_owned()))
            }
            mneme_core::Value::Record(record) => {
                let label = record.label().as_symbol()?.as_str();
                if label == SCALED_DECIMAL_LABEL
                    && record.fields().len() == SCALED_DECIMAL_FIELD_COUNT
                {
                    let mantissa = signed_integer_to_i128(record.fields().first()?.as_integer()?)?;
                    let scale_i128 = signed_integer_to_i128(record.fields().get(1)?.as_integer()?)?;
                    let scale = u32::try_from(scale_i128).ok()?;
                    return Some(RegimeValue::ScaledDecimal {
                        value: mantissa,
                        scale,
                    });
                }
                if label == DIGEST_LABEL && record.fields().len() == 1 {
                    let digest = record.fields().first()?.as_string()?.to_owned();
                    return Some(RegimeValue::Digest(digest));
                }
                None
            }
            mneme_core::Value::Double(_)
            | mneme_core::Value::ByteString(_)
            | mneme_core::Value::Sequence(_)
            | mneme_core::Value::Set(_)
            | mneme_core::Value::Dictionary(_)
            | mneme_core::Value::Embedded(_) => None,
        }
    }
}

/// Comparison operator for a [`RegimePredicate`].
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RegimeOp {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    InSet,
    MatchesDigest,
}

impl RegimeOp {
    /// Canonical lowercase symbol name.
    pub const fn as_str(self) -> &'static str {
        match self {
            RegimeOp::Eq => "eq",
            RegimeOp::Neq => "neq",
            RegimeOp::Lt => "lt",
            RegimeOp::Lte => "lte",
            RegimeOp::Gt => "gt",
            RegimeOp::Gte => "gte",
            RegimeOp::InSet => "in_set",
            RegimeOp::MatchesDigest => "matches_digest",
        }
    }

    /// Parse a canonical operator symbol.
    pub fn from_symbol(name: &str) -> Option<Self> {
        match name {
            "eq" => Some(RegimeOp::Eq),
            "neq" => Some(RegimeOp::Neq),
            "lt" => Some(RegimeOp::Lt),
            "lte" => Some(RegimeOp::Lte),
            "gt" => Some(RegimeOp::Gt),
            "gte" => Some(RegimeOp::Gte),
            "in_set" => Some(RegimeOp::InSet),
            "matches_digest" => Some(RegimeOp::MatchesDigest),
            _ => None,
        }
    }
}

/// Expected right-hand side of a [`RegimePredicate`].
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RegimeExpected {
    Single(RegimeValue),
    Set(Vec<RegimeValue>),
}

impl RegimeExpected {
    /// Construct a single expected value.
    pub const fn single(value: RegimeValue) -> Self {
        RegimeExpected::Single(value)
    }

    /// Construct a set of allowed values (for [`RegimeOp::InSet`]).
    pub const fn set(values: Vec<RegimeValue>) -> Self {
        RegimeExpected::Set(values)
    }

    /// Encode into a canonical Preserves [`mneme_core::Value`].
    pub fn to_preserves_value(&self) -> mneme_core::Value {
        match self {
            RegimeExpected::Single(value) => mneme_core::Value::record_named(
                SINGLE_EXPECTED_LABEL,
                vec![value.to_preserves_value()],
            ),
            RegimeExpected::Set(values) => mneme_core::Value::record_named(
                SET_EXPECTED_LABEL,
                vec![mneme_core::Value::sequence(
                    values.iter().map(RegimeValue::to_preserves_value).collect(),
                )],
            ),
        }
    }

    /// Decode from a Preserves [`mneme_core::Value`].
    pub fn from_preserves_value(value: &mneme_core::Value) -> Result<Self, EnvelopeError> {
        let Some(record) = value.as_record() else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "expected regime-expected record".to_owned(),
            });
        };
        let Some(label) = record.label().as_symbol().map(mneme_core::Symbol::as_str) else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-expected record label must be a symbol".to_owned(),
            });
        };
        if label == SINGLE_EXPECTED_LABEL {
            let Some(first) = record.fields().first() else {
                return Err(EnvelopeError::InvalidPreservesValue {
                    message: "single regime-expected missing value".to_owned(),
                });
            };
            let decoded = RegimeValue::from_preserves_value(first).ok_or_else(|| {
                EnvelopeError::InvalidPreservesValue {
                    message: "unsupported regime value in single expected".to_owned(),
                }
            })?;
            return Ok(RegimeExpected::Single(decoded));
        }
        if label == SET_EXPECTED_LABEL {
            let Some(first) = record.fields().first() else {
                return Err(EnvelopeError::InvalidPreservesValue {
                    message: "set regime-expected missing sequence".to_owned(),
                });
            };
            let Some(items) = first.as_sequence() else {
                return Err(EnvelopeError::InvalidPreservesValue {
                    message: "set regime-expected value must be a sequence".to_owned(),
                });
            };
            let mut decoded = Vec::with_capacity(items.len());
            for item in items {
                let val = RegimeValue::from_preserves_value(item).ok_or_else(|| {
                    EnvelopeError::InvalidPreservesValue {
                        message: "unsupported regime value in set expected".to_owned(),
                    }
                })?;
                decoded.push(val);
            }
            return Ok(RegimeExpected::Set(decoded));
        }
        Err(EnvelopeError::InvalidPreservesValue {
            message: format!("unknown regime-expected label '{label}'"),
        })
    }
}

impl From<RegimeValue> for RegimeExpected {
    fn from(value: RegimeValue) -> Self {
        RegimeExpected::Single(value)
    }
}

/// One typed predicate over a world-state fact key.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct RegimePredicate {
    pub fact_key: String,
    pub op: RegimeOp,
    pub expected: RegimeExpected,
}

impl RegimePredicate {
    /// Construct a predicate with a single expected value.
    pub fn new(fact_key: impl Into<String>, op: RegimeOp, expected: RegimeExpected) -> Self {
        RegimePredicate {
            fact_key: fact_key.into(),
            op,
            expected,
        }
    }

    /// Encode this predicate into a canonical Preserves [`mneme_core::Value`].
    pub fn to_preserves_value(&self) -> mneme_core::Value {
        mneme_core::Value::record_named(
            PREDICATE_RECORD_LABEL,
            vec![
                mneme_core::Value::string(self.fact_key.clone()),
                mneme_core::Value::symbol(self.op.as_str()),
                self.expected.to_preserves_value(),
            ],
        )
    }

    /// Decode a predicate from a Preserves [`mneme_core::Value`].
    pub fn from_preserves_value(value: &mneme_core::Value) -> Result<Self, EnvelopeError> {
        let Some(record) = value.as_record() else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "expected regime-predicate record".to_owned(),
            });
        };
        let Some(label) = record.label().as_symbol().map(mneme_core::Symbol::as_str) else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-predicate label must be a symbol".to_owned(),
            });
        };
        if label != PREDICATE_RECORD_LABEL || record.fields().len() != PREDICATE_FIELD_COUNT {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-predicate must have 3 fields (fact_key, op, expected)".to_owned(),
            });
        }
        let Some(fact_key) = record
            .fields()
            .first()
            .and_then(mneme_core::Value::as_string)
        else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-predicate fact_key must be a string".to_owned(),
            });
        };
        let Some(op_sym) = record
            .fields()
            .get(1)
            .and_then(mneme_core::Value::as_symbol)
            .map(mneme_core::Symbol::as_str)
        else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-predicate op must be a symbol".to_owned(),
            });
        };
        let Some(op) = RegimeOp::from_symbol(op_sym) else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: format!("unknown regime op '{op_sym}'"),
            });
        };
        let Some(expected_val) = record.fields().get(2) else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "regime-predicate missing expected field".to_owned(),
            });
        };
        let expected = RegimeExpected::from_preserves_value(expected_val)?;
        Ok(RegimePredicate {
            fact_key: fact_key.to_owned(),
            op,
            expected,
        })
    }
}

/// Conjunction of typed regime predicates under which a claim or verdict holds.
#[derive(
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct ValidityEnvelope {
    pub predicates: Vec<RegimePredicate>,
}

impl ValidityEnvelope {
    /// Construct a validity envelope from a list of predicates.
    pub const fn new(predicates: Vec<RegimePredicate>) -> Self {
        ValidityEnvelope { predicates }
    }

    /// Serialize this envelope to canonical JSON.
    pub fn to_canonical_json(&self) -> Result<String, EnvelopeError> {
        let mut canonical = self.clone();
        canonical.predicates.sort();
        serde_json::to_string(&canonical).map_err(|error| EnvelopeError::InvalidJson {
            message: error.to_string(),
        })
    }

    /// Deserialize an envelope from JSON.
    pub fn from_json(text: &str) -> Result<Self, EnvelopeError> {
        serde_json::from_str(text).map_err(|error| EnvelopeError::InvalidJson {
            message: error.to_string(),
        })
    }

    /// Encode this envelope into a canonical Preserves [`mneme_core::Value`].
    pub fn to_preserves_value(&self) -> mneme_core::Value {
        let mut canonical = self.clone();
        canonical.predicates.sort();
        mneme_core::Value::record_named(
            ENVELOPE_RECORD_LABEL,
            vec![mneme_core::Value::sequence(
                canonical
                    .predicates
                    .iter()
                    .map(RegimePredicate::to_preserves_value)
                    .collect(),
            )],
        )
    }

    /// Decode an envelope from a Preserves [`mneme_core::Value`].
    pub fn from_preserves_value(value: &mneme_core::Value) -> Result<Self, EnvelopeError> {
        let Some(record) = value.as_record() else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "expected validity-envelope record".to_owned(),
            });
        };
        let Some(label) = record.label().as_symbol().map(mneme_core::Symbol::as_str) else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "validity-envelope label must be a symbol".to_owned(),
            });
        };
        if label != ENVELOPE_RECORD_LABEL || record.fields().len() != 1 {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "validity-envelope must have 1 field (predicates sequence)".to_owned(),
            });
        }
        let Some(items) = record
            .fields()
            .first()
            .and_then(mneme_core::Value::as_sequence)
        else {
            return Err(EnvelopeError::InvalidPreservesValue {
                message: "validity-envelope predicates must be a sequence".to_owned(),
            });
        };
        let mut predicates = Vec::with_capacity(items.len());
        for item in items {
            predicates.push(RegimePredicate::from_preserves_value(item)?);
        }
        Ok(ValidityEnvelope { predicates })
    }

    /// Parse a `boundary-conditions` text field if it carries a structured JSON
    /// [`ValidityEnvelope`]. Legacy free-text `boundary-conditions` return `None`
    /// without error for 100% backward compatibility.
    pub fn from_boundary_conditions_text(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        if !trimmed.starts_with('{') {
            return None;
        }
        serde_json::from_str::<ValidityEnvelope>(trimmed).ok()
    }

    /// Extract a [`ValidityEnvelope`] from a canonical record envelope if present.
    ///
    /// Checks `validity-envelope` first (Preserves value or JSON string), then falls
    /// back to `boundary-conditions` (Preserves value or structured JSON string,
    /// returning `None` for legacy free-text strings).
    pub fn from_record(record: &mneme_core::RecordEnvelope) -> Option<Self> {
        if let Some(value) = record.payload.get("validity-envelope") {
            if let Ok(envelope) = Self::from_preserves_value(value) {
                return Some(envelope);
            }
            if let Some(text) = value.as_string()
                && let Ok(envelope) = Self::from_json(text)
            {
                return Some(envelope);
            }
        }
        if let Some(value) = record.payload.get("boundary-conditions") {
            if let Ok(envelope) = Self::from_preserves_value(value) {
                return Some(envelope);
            }
            if let Some(text) = value.as_string() {
                return Self::from_boundary_conditions_text(text);
            }
        }
        None
    }
}

/// One violated regime predicate with its observed world-state value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct ViolatedPredicate {
    pub fact_key: String,
    pub op: RegimeOp,
    pub expected: RegimeExpected,
    pub actual: RegimeValue,
    pub reason: String,
}

/// Result of evaluating a [`ValidityEnvelope`] against a world-state snapshot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RegimeStatus {
    Current,
    RegimeDrifted { violated: Vec<ViolatedPredicate> },
    Unverifiable { missing_keys: Vec<String> },
}

/// Exact, zero-float, overflow-free rational comparison of `val_a * 10^(-scale_a)`
/// against `val_b * 10^(-scale_b)`.
pub fn cmp_scaled_decimal(
    val_a: i128,
    scale_a: u32,
    val_b: i128,
    scale_b: u32,
) -> std::cmp::Ordering {
    let sign_a = val_a.signum();
    let sign_b = val_b.signum();
    if sign_a != sign_b {
        return sign_a.cmp(&sign_b);
    }
    if sign_a == 0 {
        return std::cmp::Ordering::Equal;
    }
    let mag_ord = cmp_positive_scaled(val_a.unsigned_abs(), scale_a, val_b.unsigned_abs(), scale_b);
    if sign_a < 0 {
        mag_ord.reverse()
    } else {
        mag_ord
    }
}

fn cmp_positive_scaled(mag_a: u128, scale_a: u32, mag_b: u128, scale_b: u32) -> std::cmp::Ordering {
    if scale_a == scale_b {
        return mag_a.cmp(&mag_b);
    }
    if scale_a > scale_b {
        let diff = scale_a - scale_b;
        match DECIMAL_BASE
            .checked_pow(diff)
            .and_then(|factor| mag_b.checked_mul(factor))
        {
            Some(scaled_b) => mag_a.cmp(&scaled_b),
            // mag_b >= 1 and mag_b * 10^diff > u128::MAX >= mag_a
            None => std::cmp::Ordering::Less,
        }
    } else {
        let diff = scale_b - scale_a;
        match DECIMAL_BASE
            .checked_pow(diff)
            .and_then(|factor| mag_a.checked_mul(factor))
        {
            Some(scaled_a) => scaled_a.cmp(&mag_b),
            // mag_a >= 1 and mag_a * 10^diff > u128::MAX >= mag_b
            None => std::cmp::Ordering::Greater,
        }
    }
}

/// Deterministically evaluate `envelope` against `world_state` with exact rational arithmetic.
///
/// - If any predicate with a known world-state fact fails, returns [`RegimeStatus::RegimeDrifted`].
/// - Otherwise, if any referenced `fact_key` is absent from `world_state`, returns
///   [`RegimeStatus::Unverifiable`] with sorted deduplicated missing keys.
/// - Otherwise returns [`RegimeStatus::Current`].
pub fn evaluate_envelope(
    envelope: &ValidityEnvelope,
    world_state: &std::collections::BTreeMap<String, RegimeValue>,
) -> RegimeStatus {
    let mut violated = Vec::new();
    let mut missing = std::collections::BTreeSet::new();

    for predicate in &envelope.predicates {
        let Some(actual) = world_state.get(&predicate.fact_key) else {
            missing.insert(predicate.fact_key.clone());
            continue;
        };
        if let Some(reason) = check_predicate_violation(predicate, actual) {
            violated.push(ViolatedPredicate {
                fact_key: predicate.fact_key.clone(),
                op: predicate.op,
                expected: predicate.expected.clone(),
                actual: actual.clone(),
                reason,
            });
        }
    }

    if !violated.is_empty() {
        violated.sort();
        return RegimeStatus::RegimeDrifted { violated };
    }
    if !missing.is_empty() {
        return RegimeStatus::Unverifiable {
            missing_keys: missing.into_iter().collect(),
        };
    }
    RegimeStatus::Current
}

fn check_predicate_violation(predicate: &RegimePredicate, actual: &RegimeValue) -> Option<String> {
    match predicate.op {
        RegimeOp::Eq => {
            let RegimeExpected::Single(expected) = &predicate.expected else {
                return Some("eq predicate requires a single expected value".to_owned());
            };
            if actual.semantic_eq(expected) {
                None
            } else {
                Some(format!("expected {expected:?}, observed {actual:?}"))
            }
        }
        RegimeOp::Neq => {
            let RegimeExpected::Single(expected) = &predicate.expected else {
                return Some("neq predicate requires a single expected value".to_owned());
            };
            if actual.semantic_eq(expected) {
                Some(format!("observed forbidden value {actual:?}"))
            } else {
                None
            }
        }
        RegimeOp::Lt | RegimeOp::Lte | RegimeOp::Gt | RegimeOp::Gte => {
            let RegimeExpected::Single(expected) = &predicate.expected else {
                return Some(format!(
                    "{} predicate requires a single numeric expected value",
                    predicate.op.as_str()
                ));
            };
            let (Some((va, sa)), Some((ve, se))) =
                (actual.as_scaled_decimal(), expected.as_scaled_decimal())
            else {
                return Some(format!(
                    "type mismatch for {}: expected numeric value, got actual={actual:?}, expected={expected:?}",
                    predicate.op.as_str()
                ));
            };
            let ord = cmp_scaled_decimal(va, sa, ve, se);
            let satisfied = match predicate.op {
                RegimeOp::Lt => ord == std::cmp::Ordering::Less,
                RegimeOp::Lte => ord != std::cmp::Ordering::Greater,
                RegimeOp::Gt => ord == std::cmp::Ordering::Greater,
                RegimeOp::Gte => ord != std::cmp::Ordering::Less,
                RegimeOp::Eq | RegimeOp::Neq | RegimeOp::InSet | RegimeOp::MatchesDigest => false,
            };
            if satisfied {
                None
            } else {
                Some(format!(
                    "observed {actual:?} violates {} {expected:?}",
                    predicate.op.as_str()
                ))
            }
        }
        RegimeOp::InSet => match &predicate.expected {
            RegimeExpected::Set(items) => {
                if items.iter().any(|item| actual.semantic_eq(item)) {
                    None
                } else {
                    Some(format!("observed {actual:?} is not in allowed set"))
                }
            }
            RegimeExpected::Single(item) => {
                if actual.semantic_eq(item) {
                    None
                } else {
                    Some(format!(
                        "observed {actual:?} is not in singleton set {item:?}"
                    ))
                }
            }
        },
        RegimeOp::MatchesDigest => {
            let RegimeExpected::Single(expected) = &predicate.expected else {
                return Some("matches_digest predicate requires a single digest value".to_owned());
            };
            let (Some(actual_digest), Some(expected_digest)) =
                (digest_text(actual), digest_text(expected))
            else {
                return Some(format!(
                    "type mismatch for matches_digest: actual={actual:?}, expected={expected:?}"
                ));
            };
            if actual_digest.eq_ignore_ascii_case(expected_digest) {
                None
            } else {
                Some(format!(
                    "digest mismatch: expected '{expected_digest}', observed '{actual_digest}'"
                ))
            }
        }
    }
}

fn digest_text(value: &RegimeValue) -> Option<&str> {
    match value {
        RegimeValue::Digest(text) | RegimeValue::Text(text) => Some(text.trim()),
        RegimeValue::Integer(_) | RegimeValue::ScaledDecimal { .. } | RegimeValue::Bool(_) => None,
    }
}

/// Deterministic regime-status transition emitted when a world-state delta changes
/// an envelope's evaluated status.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegimeDriftTransition {
    #[serde(with = "crate::envelopes::record_id_serde")]
    pub record_id: mneme_core::RecordId,
    pub previous: RegimeStatus,
    pub current: RegimeStatus,
}

/// Incremental `O(Delta)` DBSP-style regime-drift tracker indexed by `fact_key -> affected_record_ids`.
#[derive(Clone, Debug, Default)]
pub struct RegimeDriftTracker {
    envelopes: std::collections::BTreeMap<mneme_core::RecordId, ValidityEnvelope>,
    fact_index:
        std::collections::BTreeMap<String, std::collections::BTreeSet<mneme_core::RecordId>>,
    world_state: std::collections::BTreeMap<String, RegimeValue>,
    statuses: std::collections::BTreeMap<mneme_core::RecordId, RegimeStatus>,
    last_evaluated_count: u64,
}

impl RegimeDriftTracker {
    /// Create an empty tracker with an empty world state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a tracker initialized with `world_state`.
    pub fn with_world_state(world_state: std::collections::BTreeMap<String, RegimeValue>) -> Self {
        RegimeDriftTracker {
            envelopes: std::collections::BTreeMap::new(),
            fact_index: std::collections::BTreeMap::new(),
            world_state,
            statuses: std::collections::BTreeMap::new(),
            last_evaluated_count: 0,
        }
    }

    /// Register (or replace) a record's validity envelope, updating the inverted
    /// `fact_key` index and returning its initial [`RegimeStatus`].
    pub fn register_envelope(
        &mut self,
        record_id: mneme_core::RecordId,
        envelope: ValidityEnvelope,
    ) -> RegimeStatus {
        self.remove_from_fact_index(record_id);
        for predicate in &envelope.predicates {
            self.fact_index
                .entry(predicate.fact_key.clone())
                .or_default()
                .insert(record_id);
        }
        let status = evaluate_envelope(&envelope, &self.world_state);
        self.envelopes.insert(record_id, envelope);
        self.statuses.insert(record_id, status.clone());
        status
    }

    /// Remove a record's validity envelope and clean up its inverted index entries.
    pub fn remove_envelope(&mut self, record_id: mneme_core::RecordId) -> Option<ValidityEnvelope> {
        self.remove_from_fact_index(record_id);
        self.statuses.remove(&record_id);
        self.envelopes.remove(&record_id)
    }

    /// Apply a world-state delta (`Some(val)` inserts/updates, `None` retracts) and
    /// re-evaluate ONLY the envelopes referencing keys whose values actually changed.
    ///
    /// Returns deterministic [`RegimeDriftTransition`] events ordered by `record_id`.
    pub fn apply_world_state_delta(
        &mut self,
        delta: &std::collections::BTreeMap<String, Option<RegimeValue>>,
    ) -> Vec<RegimeDriftTransition> {
        let mut affected = std::collections::BTreeSet::new();
        for (fact_key, change) in delta {
            let changed = match change {
                Some(new_value) => self.world_state.get(fact_key) != Some(new_value),
                None => self.world_state.contains_key(fact_key),
            };
            if !changed {
                continue;
            }
            match change {
                Some(new_value) => {
                    self.world_state.insert(fact_key.clone(), new_value.clone());
                }
                None => {
                    self.world_state.remove(fact_key);
                }
            }
            if let Some(records) = self.fact_index.get(fact_key) {
                affected.extend(records.iter().copied());
            }
        }

        self.last_evaluated_count = affected
            .iter()
            .fold(0_u64, |count, _| count.saturating_add(1));
        let mut transitions = Vec::new();
        for record_id in affected {
            let Some(envelope) = self.envelopes.get(&record_id) else {
                continue;
            };
            let current = evaluate_envelope(envelope, &self.world_state);
            let previous = self
                .statuses
                .get(&record_id)
                .cloned()
                .unwrap_or(RegimeStatus::Current);
            if current != previous {
                self.statuses.insert(record_id, current.clone());
                transitions.push(RegimeDriftTransition {
                    record_id,
                    previous,
                    current,
                });
            }
        }
        transitions
    }

    /// Current evaluated status for `record_id`, if registered.
    pub fn status(&self, record_id: mneme_core::RecordId) -> Option<&RegimeStatus> {
        self.statuses.get(&record_id)
    }

    /// All tracked record statuses in deterministic `RecordId` order.
    pub fn statuses(&self) -> &std::collections::BTreeMap<mneme_core::RecordId, RegimeStatus> {
        &self.statuses
    }

    /// Current world-state map.
    pub fn world_state(&self) -> &std::collections::BTreeMap<String, RegimeValue> {
        &self.world_state
    }

    /// Number of envelopes re-evaluated during the most recent `apply_world_state_delta` call.
    pub const fn last_evaluated_count(&self) -> u64 {
        self.last_evaluated_count
    }

    /// Record IDs currently indexed under `fact_key`.
    pub fn affected_records(&self, fact_key: &str) -> Vec<mneme_core::RecordId> {
        self.fact_index
            .get(fact_key)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    fn remove_from_fact_index(&mut self, record_id: mneme_core::RecordId) {
        let Some(existing) = self.envelopes.get(&record_id) else {
            return;
        };
        let mut empty_keys = Vec::new();
        for predicate in &existing.predicates {
            if let Some(records) = self.fact_index.get_mut(&predicate.fact_key) {
                records.remove(&record_id);
                if records.is_empty() {
                    empty_keys.push(predicate.fact_key.clone());
                }
            }
        }
        for key in empty_keys {
            self.fact_index.remove(&key);
        }
    }
}

/// Standing view-synchronized watch over [`RegimeDriftTracker`].
///
/// Tracks envelope registrations and world-state deltas across committed
/// [`mneme_memory::View`] snapshots in `O(Delta)`.
#[derive(Clone, Debug, Default)]
pub struct RegimeDriftWatch {
    tracker: RegimeDriftTracker,
}

impl RegimeDriftWatch {
    /// Create a new empty regime-drift watch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow the underlying incremental [`RegimeDriftTracker`].
    pub fn tracker(&self) -> &RegimeDriftTracker {
        &self.tracker
    }

    /// Synchronize with `view`: registers any new/updated envelopes, removes retired
    /// envelopes, computes the exact world-state delta, and returns emitted
    /// [`RegimeDriftTransition`] events.
    pub fn sync_view(&mut self, view: &mneme_memory::View) -> Vec<RegimeDriftTransition> {
        let mut live_envelopes = std::collections::BTreeMap::new();
        for record in &view.snapshot().records {
            if !is_active_view_record(view, record) {
                continue;
            }
            if let Some(envelope) = ValidityEnvelope::from_record(record) {
                live_envelopes.insert(record.record_id, envelope);
            }
        }

        let removed_ids: Vec<mneme_core::RecordId> = self
            .tracker
            .envelopes
            .keys()
            .copied()
            .filter(|id| !live_envelopes.contains_key(id))
            .collect();
        for id in removed_ids {
            self.tracker.remove_envelope(id);
        }

        for (id, envelope) in live_envelopes {
            if self.tracker.envelopes.get(&id) != Some(&envelope) {
                self.tracker.register_envelope(id, envelope);
            }
        }

        let next_world = extract_world_state_from_view(view);
        let mut delta = std::collections::BTreeMap::new();
        for (key, next_val) in &next_world {
            if self.tracker.world_state.get(key) != Some(next_val) {
                delta.insert(key.clone(), Some(next_val.clone()));
            }
        }
        for existing_key in self.tracker.world_state.keys() {
            if !next_world.contains_key(existing_key) {
                delta.insert(existing_key.clone(), None);
            }
        }
        self.tracker.apply_world_state_delta(&delta)
    }
}

/// Extract current world-state facts from all unsuppressed, authorized records in `view`.
pub fn extract_world_state_from_view(
    view: &mneme_memory::View,
) -> std::collections::BTreeMap<String, RegimeValue> {
    extract_world_state_with_sources(view).0
}

pub(crate) fn is_active_view_record(
    view: &mneme_memory::View,
    record: &mneme_core::RecordEnvelope,
) -> bool {
    if view.suppression_for(record).is_some() || !view.access().allows(&record.scope) {
        return false;
    }
    if record.kind == mneme_core::RecordKind::Assertion
        && matches!(
            record.assertion_lifecycle(),
            Some(mneme_core::Lifecycle::Retracted | mneme_core::Lifecycle::Superseded)
        )
    {
        return false;
    }
    true
}

/// Extract current world-state facts along with the originating [`mneme_core::RecordId`]
/// for each fact key.
pub(crate) fn extract_world_state_with_sources(
    view: &mneme_memory::View,
) -> (
    std::collections::BTreeMap<String, RegimeValue>,
    std::collections::BTreeMap<String, mneme_core::RecordId>,
) {
    let mut world_state = std::collections::BTreeMap::new();
    let mut sources = std::collections::BTreeMap::new();

    for record in &view.snapshot().records {
        if !is_active_view_record(view, record) {
            continue;
        }
        extract_record_world_facts(record, &mut world_state, &mut sources);
    }

    (world_state, sources)
}

fn extract_record_world_facts(
    record: &mneme_core::RecordEnvelope,
    world_state: &mut std::collections::BTreeMap<String, RegimeValue>,
    sources: &mut std::collections::BTreeMap<String, mneme_core::RecordId>,
) {
    if let Some(dict) = record
        .payload
        .get("regime-facts")
        .and_then(mneme_core::Value::as_dictionary)
    {
        for (k, v) in dict {
            let key_text = k
                .as_string()
                .map(str::to_owned)
                .or_else(|| k.as_symbol().map(|sym| sym.as_str().to_owned()));
            if let (Some(key), Some(val)) = (key_text, RegimeValue::from_preserves_value(v)) {
                world_state.insert(key.clone(), val);
                sources.insert(key, record.record_id);
            }
        }
    }

    match record.kind {
        mneme_core::RecordKind::Assertion => {
            let is_denial = record
                .payload
                .get("polarity")
                .and_then(mneme_core::Value::as_symbol)
                .is_some_and(|sym| sym.as_str() == "deny");
            if is_denial {
                return;
            }
            let predicate_key = record.payload.get("predicate").and_then(|val| {
                val.as_string()
                    .map(str::to_owned)
                    .or_else(|| val.as_symbol().map(|sym| sym.as_str().to_owned()))
            });
            let value = record
                .payload
                .get("value")
                .and_then(RegimeValue::from_preserves_value);
            if let (Some(key), Some(val)) = (predicate_key, value) {
                world_state.insert(key.clone(), val);
                sources.insert(key, record.record_id);
            }
        }
        mneme_core::RecordKind::OracleVerdict => {
            if let Ok(payload) = mneme_core::OracleVerdictPayload::from_envelope(record) {
                if !payload.artifact_digest.is_empty() {
                    world_state.insert(
                        "artifact_digest".to_owned(),
                        RegimeValue::Digest(payload.artifact_digest),
                    );
                    sources.insert("artifact_digest".to_owned(), record.record_id);
                }
                if let Some(receipt) = payload.receipt {
                    if !receipt.flake_lock_digest.is_empty() {
                        world_state.insert(
                            "toolchain_digest".to_owned(),
                            RegimeValue::Digest(receipt.flake_lock_digest),
                        );
                        sources.insert("toolchain_digest".to_owned(), record.record_id);
                    }
                    if !receipt.git_rev.is_empty() {
                        world_state
                            .insert("eval_rev".to_owned(), RegimeValue::Text(receipt.git_rev));
                        sources.insert("eval_rev".to_owned(), record.record_id);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Evaluate every structured [`ValidityEnvelope`] present on active, unsuppressed,
/// authorized records in `view` against the view's extracted world state.
pub fn evaluate_view_envelopes(
    view: &mneme_memory::View,
) -> std::collections::BTreeMap<mneme_core::RecordId, RegimeStatus> {
    let world_state = extract_world_state_from_view(view);
    let mut results = std::collections::BTreeMap::new();
    for record in &view.snapshot().records {
        if !is_active_view_record(view, record) {
            continue;
        }
        if let Some(envelope) = ValidityEnvelope::from_record(record) {
            let status = evaluate_envelope(&envelope, &world_state);
            results.insert(record.record_id, status);
        }
    }
    results
}

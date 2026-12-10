//! Quantitative [`MetricBound`] contradiction and attack synthesizer (Wave 16 Cairn #4).
//!
//! Synthesizes deterministic, read-only quantitative attacks between:
//! - [`MetricObservation`] records (including typed `oracle-verdict` measurements) and
//!   [`MetricBound`] claims (`RebutsQuantitativeBound`),
//! - Pairs of mutually incompatible [`MetricBound`] claims in overlapping regimes
//!   (`PairwiseIncompatibleBounds`), and
//! - [`MetricBound`] claims whose [`crate::envelopes::ValidityEnvelope`] has drifted
//!   against the current world state (`UndercutsStaleRegime`).
//!
//! All arithmetic uses exact fixed-point `i128` scaled decimals with explicit unit
//! normalization (`ns`/`us`/`ms`/`s`/`min`/`h`, `B`/`KiB`/`MiB`/`GiB`/`TiB`/`KB`/`MB`/`GB`/`TB`,
//! `%`/`bps`/`ppm`/`ratio`). Incompatible units fail closed and never emit false conflicts.

const TEN_I128: i128 = 10;
const THOUSAND_I128: i128 = 1_000;
const MILLION_I128: i128 = 1_000_000;
const BILLION_I128: i128 = 1_000_000_000;
const TRILLION_I128: i128 = 1_000_000_000_000;
const SECONDS_PER_MINUTE_NS: i128 = 60_000_000_000;
const SECONDS_PER_HOUR_NS: i128 = 3_600_000_000_000;
const KIB_BYTES: i128 = 1_024;
const MIB_BYTES: i128 = 1_048_576;
const GIB_BYTES: i128 = 1_073_741_824;
const TIB_BYTES: i128 = 1_099_511_627_776;
const PERCENT_EXTRA_SCALE: u32 = 2;
const BPS_EXTRA_SCALE: u32 = 4;
const PPM_EXTRA_SCALE: u32 = 6;
const TIME_US_SHIFT: u32 = 3;
const TIME_MS_SHIFT: u32 = 6;
const TIME_S_SHIFT: u32 = 9;
const BYTES_KB_SHIFT: u32 = 3;
const BYTES_MB_SHIFT: u32 = 6;
const BYTES_GB_SHIFT: u32 = 9;
const BYTES_TB_SHIFT: u32 = 12;
const MIN_OVERLAP_PREDICATES: usize = 2;

/// Typed fail-closed error for unit normalization and quantitative comparison.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UnitError {
    #[error("incompatible quantitative units: '{left}' vs '{right}'")]
    IncompatibleUnits { left: String, right: String },
    #[error("quantitative unit conversion overflow for unit '{unit}'")]
    ArithmeticOverflow { unit: String },
}

/// Exact fixed-point quantitative value (`mantissa * 10^(-scale)`) tagged with a unit.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ScaledQuantity {
    pub mantissa: i128,
    pub scale: u32,
    pub unit: String,
}

impl ScaledQuantity {
    /// Construct an exact scaled quantity (`mantissa * 10^(-scale)` in `unit`).
    pub fn new(mantissa: i128, scale: u32, unit: impl Into<String>) -> Self {
        ScaledQuantity {
            mantissa,
            scale,
            unit: unit.into(),
        }
    }

    /// Construct an integer-valued quantity (`scale = 0`).
    pub fn integer(value: i128, unit: impl Into<String>) -> Self {
        ScaledQuantity {
            mantissa: value,
            scale: 0,
            unit: unit.into(),
        }
    }

    /// Format this quantity as an exact decimal string with unit (no float formatting).
    pub fn display_exact(&self) -> String {
        let sign = if self.mantissa < 0 { "-" } else { "" };
        let abs_str = self.mantissa.unsigned_abs().to_string();
        let scale_len = self.scale as usize;
        let numeric = if self.scale == 0 {
            format!("{sign}{abs_str}")
        } else if abs_str.len() <= scale_len {
            let zeros = "0".repeat(scale_len - abs_str.len());
            format!("{sign}0.{zeros}{abs_str}")
        } else {
            let split_at = abs_str.len() - scale_len;
            let (whole, frac) = abs_str.split_at(split_at);
            format!("{sign}{whole}.{frac}")
        };
        if self.unit.is_empty() {
            numeric
        } else {
            format!("{numeric} {}", self.unit)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnitFamily {
    TimeNs,
    Bytes,
    Ratio,
}

#[derive(Clone, Copy, Debug)]
struct UnitConversion {
    family: UnitFamily,
    canonical_unit: &'static str,
    /// Power-of-10 shift applied before non-decimal factor (positive = multiply by 10^shift,
    /// negative = divide by 10^(-shift), i.e., increase `scale`).
    pow10_shift: i32,
    /// Additional exact integer multiplier (1 for pure decimal units).
    multiplier: i128,
}

fn classify_unit(unit: &str) -> Option<UnitConversion> {
    match unit.trim() {
        // Time family -> canonical "ns"
        "ns" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: 0,
            multiplier: 1,
        }),
        "us" | "µs" | "μs" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: TIME_US_SHIFT as i32,
            multiplier: 1,
        }),
        "ms" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: TIME_MS_SHIFT as i32,
            multiplier: 1,
        }),
        "s" | "sec" | "secs" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: TIME_S_SHIFT as i32,
            multiplier: 1,
        }),
        "min" | "mins" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: 0,
            multiplier: SECONDS_PER_MINUTE_NS,
        }),
        "h" | "hr" | "hrs" => Some(UnitConversion {
            family: UnitFamily::TimeNs,
            canonical_unit: "ns",
            pow10_shift: 0,
            multiplier: SECONDS_PER_HOUR_NS,
        }),
        // Byte family -> canonical "B"
        "B" | "bytes" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: 0,
            multiplier: 1,
        }),
        "KiB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: 0,
            multiplier: KIB_BYTES,
        }),
        "MiB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: 0,
            multiplier: MIB_BYTES,
        }),
        "GiB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: 0,
            multiplier: GIB_BYTES,
        }),
        "TiB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: 0,
            multiplier: TIB_BYTES,
        }),
        "KB" | "kB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: BYTES_KB_SHIFT as i32,
            multiplier: 1,
        }),
        "MB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: BYTES_MB_SHIFT as i32,
            multiplier: 1,
        }),
        "GB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: BYTES_GB_SHIFT as i32,
            multiplier: 1,
        }),
        "TB" => Some(UnitConversion {
            family: UnitFamily::Bytes,
            canonical_unit: "B",
            pow10_shift: BYTES_TB_SHIFT as i32,
            multiplier: 1,
        }),
        // Dimensionless ratio / percentage family -> canonical "ratio"
        "ratio" | "1" | "" => Some(UnitConversion {
            family: UnitFamily::Ratio,
            canonical_unit: "ratio",
            pow10_shift: 0,
            multiplier: 1,
        }),
        "%" | "pct" | "percent" => Some(UnitConversion {
            family: UnitFamily::Ratio,
            canonical_unit: "ratio",
            pow10_shift: -(PERCENT_EXTRA_SCALE as i32),
            multiplier: 1,
        }),
        "bps" => Some(UnitConversion {
            family: UnitFamily::Ratio,
            canonical_unit: "ratio",
            pow10_shift: -(BPS_EXTRA_SCALE as i32),
            multiplier: 1,
        }),
        "ppm" => Some(UnitConversion {
            family: UnitFamily::Ratio,
            canonical_unit: "ratio",
            pow10_shift: -(PPM_EXTRA_SCALE as i32),
            multiplier: 1,
        }),
        _ => None,
    }
}

fn apply_conversion(
    quantity: &ScaledQuantity,
    conv: UnitConversion,
) -> Result<ScaledQuantity, UnitError> {
    let mut mantissa = quantity
        .mantissa
        .checked_mul(conv.multiplier)
        .ok_or_else(|| UnitError::ArithmeticOverflow {
            unit: quantity.unit.clone(),
        })?;
    let mut scale = quantity.scale;

    if conv.pow10_shift > 0 {
        let shift = conv.pow10_shift.unsigned_abs();
        if scale >= shift {
            scale -= shift;
        } else {
            let remaining = shift - scale;
            scale = 0;
            let factor = pow10_i128(remaining).ok_or_else(|| UnitError::ArithmeticOverflow {
                unit: quantity.unit.clone(),
            })?;
            mantissa =
                mantissa
                    .checked_mul(factor)
                    .ok_or_else(|| UnitError::ArithmeticOverflow {
                        unit: quantity.unit.clone(),
                    })?;
        }
    } else if conv.pow10_shift < 0 {
        let extra = conv.pow10_shift.unsigned_abs();
        scale = scale
            .checked_add(extra)
            .ok_or_else(|| UnitError::ArithmeticOverflow {
                unit: quantity.unit.clone(),
            })?;
    }

    Ok(ScaledQuantity {
        mantissa,
        scale,
        unit: conv.canonical_unit.to_owned(),
    })
}

fn pow10_i128(exp: u32) -> Option<i128> {
    match exp {
        0 => Some(1),
        TIME_US_SHIFT => Some(THOUSAND_I128),
        TIME_MS_SHIFT => Some(MILLION_I128),
        TIME_S_SHIFT => Some(BILLION_I128),
        BYTES_TB_SHIFT => Some(TRILLION_I128),
        _ => TEN_I128.checked_pow(exp),
    }
}

/// Normalize two [`ScaledQuantity`] values into a shared canonical unit when their units
/// are compatible, failing closed with [`UnitError::IncompatibleUnits`] otherwise.
pub fn normalize_compatible_units(
    a: &ScaledQuantity,
    b: &ScaledQuantity,
) -> Result<(ScaledQuantity, ScaledQuantity), UnitError> {
    let unit_a = a.unit.trim();
    let unit_b = b.unit.trim();
    if let (Some(conv_a), Some(conv_b)) = (classify_unit(unit_a), classify_unit(unit_b)) {
        if conv_a.family != conv_b.family {
            return Err(UnitError::IncompatibleUnits {
                left: a.unit.clone(),
                right: b.unit.clone(),
            });
        }
        return Ok((apply_conversion(a, conv_a)?, apply_conversion(b, conv_b)?));
    }
    if unit_a == unit_b {
        return Ok((
            ScaledQuantity {
                mantissa: a.mantissa,
                scale: a.scale,
                unit: unit_a.to_owned(),
            },
            ScaledQuantity {
                mantissa: b.mantissa,
                scale: b.scale,
                unit: unit_b.to_owned(),
            },
        ));
    }
    Err(UnitError::IncompatibleUnits {
        left: a.unit.clone(),
        right: b.unit.clone(),
    })
}

/// Compare two [`ScaledQuantity`] values with exact unit-checked rational arithmetic.
///
/// Fails closed on incompatible units.
pub fn compare_quantities(
    a: &ScaledQuantity,
    b: &ScaledQuantity,
) -> Result<std::cmp::Ordering, UnitError> {
    let (norm_a, norm_b) = normalize_compatible_units(a, b)?;
    Ok(crate::envelopes::cmp_scaled_decimal(
        norm_a.mantissa,
        norm_a.scale,
        norm_b.mantissa,
        norm_b.scale,
    ))
}

/// Quantitative comparison operator for a [`MetricBound`].
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BoundOp {
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
    Between {
        low: ScaledQuantity,
        high: ScaledQuantity,
    },
}

/// A quantitative claim asserting a bound on `(entity, metric)` within an optional validity regime.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetricBound {
    #[serde(with = "crate::envelopes::record_id_serde")]
    pub record_id: mneme_core::RecordId,
    pub entity: String,
    pub metric: String,
    pub op: BoundOp,
    pub threshold: ScaledQuantity,
    pub regime: Option<crate::envelopes::ValidityEnvelope>,
}

/// A quantitative measurement observed for `(entity, metric)` within an optional validity regime.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MetricObservation {
    #[serde(with = "crate::envelopes::record_id_serde")]
    pub record_id: mneme_core::RecordId,
    pub entity: String,
    pub metric: String,
    pub observed: ScaledQuantity,
    pub regime: Option<crate::envelopes::ValidityEnvelope>,
    pub from_oracle_verdict: bool,
}

/// Category of synthesized quantitative or regime attack.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SynthesizedAttackKind {
    RebutsQuantitativeBound,
    UndercutsStaleRegime,
    PairwiseIncompatibleBounds,
}

/// One deterministic, read-only synthesized argumentation attack edge.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct SynthesizedAttack {
    #[serde(with = "crate::envelopes::record_id_serde")]
    pub attacker: mneme_core::RecordId,
    #[serde(with = "crate::envelopes::record_id_serde")]
    pub target: mneme_core::RecordId,
    pub kind: SynthesizedAttackKind,
    pub entity: String,
    pub metric: String,
    pub explanation: String,
}

/// Overlap classification between two optional [`crate::envelopes::ValidityEnvelope`] regimes.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeOverlap {
    Compatible,
    Disjoint,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NumericEndpoint {
    value: i128,
    scale: u32,
    inclusive: bool,
}

/// Determine whether two optional validity envelopes can simultaneously be satisfied.
///
/// Bounds in mutually [`EnvelopeOverlap::Disjoint`] regimes (for example,
/// `vault_size <= 1000` vs `vault_size >= 10000`, or `os == "linux"` vs `os == "macos"`)
/// do NOT conflict.
pub fn check_envelopes_overlap(
    a: Option<&crate::envelopes::ValidityEnvelope>,
    b: Option<&crate::envelopes::ValidityEnvelope>,
) -> EnvelopeOverlap {
    let (Some(env_a), Some(env_b)) = (a, b) else {
        return EnvelopeOverlap::Compatible;
    };
    if env_a.predicates.is_empty() || env_b.predicates.is_empty() {
        return EnvelopeOverlap::Compatible;
    }

    let mut by_key: std::collections::BTreeMap<&str, Vec<&crate::envelopes::RegimePredicate>> =
        std::collections::BTreeMap::new();
    for pred in &env_a.predicates {
        by_key.entry(pred.fact_key.as_str()).or_default().push(pred);
    }
    for pred in &env_b.predicates {
        by_key.entry(pred.fact_key.as_str()).or_default().push(pred);
    }

    let mut has_unknown = false;
    for predicates in by_key.values() {
        if predicates.len() < MIN_OVERLAP_PREDICATES {
            continue;
        }
        match key_predicates_overlap(predicates) {
            EnvelopeOverlap::Disjoint => return EnvelopeOverlap::Disjoint,
            EnvelopeOverlap::Unknown => {
                has_unknown = true;
            }
            EnvelopeOverlap::Compatible => {}
        }
    }

    if has_unknown {
        EnvelopeOverlap::Unknown
    } else {
        EnvelopeOverlap::Compatible
    }
}

fn key_predicates_overlap(predicates: &[&crate::envelopes::RegimePredicate]) -> EnvelopeOverlap {
    let mut lower: Option<NumericEndpoint> = None;
    let mut upper: Option<NumericEndpoint> = None;
    let mut exact_values: Vec<&crate::envelopes::RegimeValue> = Vec::new();
    let mut forbidden_values: Vec<&crate::envelopes::RegimeValue> = Vec::new();
    let mut allowed_sets: Vec<&[crate::envelopes::RegimeValue]> = Vec::new();
    let mut required_digests: Vec<&str> = Vec::new();
    let mut has_numeric = false;
    let mut has_non_numeric = false;

    for predicate in predicates {
        match predicate.op {
            crate::envelopes::RegimeOp::Eq => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                if let Some((val, scale)) = expected.as_scaled_decimal() {
                    has_numeric = true;
                    tighten_lower(
                        &mut lower,
                        NumericEndpoint {
                            value: val,
                            scale,
                            inclusive: true,
                        },
                    );
                    tighten_upper(
                        &mut upper,
                        NumericEndpoint {
                            value: val,
                            scale,
                            inclusive: true,
                        },
                    );
                } else {
                    has_non_numeric = true;
                }
                exact_values.push(expected);
            }
            crate::envelopes::RegimeOp::Neq => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                forbidden_values.push(expected);
            }
            crate::envelopes::RegimeOp::Lt => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                let Some((val, scale)) = expected.as_scaled_decimal() else {
                    return EnvelopeOverlap::Disjoint;
                };
                has_numeric = true;
                tighten_upper(
                    &mut upper,
                    NumericEndpoint {
                        value: val,
                        scale,
                        inclusive: false,
                    },
                );
            }
            crate::envelopes::RegimeOp::Lte => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                let Some((val, scale)) = expected.as_scaled_decimal() else {
                    return EnvelopeOverlap::Disjoint;
                };
                has_numeric = true;
                tighten_upper(
                    &mut upper,
                    NumericEndpoint {
                        value: val,
                        scale,
                        inclusive: true,
                    },
                );
            }
            crate::envelopes::RegimeOp::Gt => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                let Some((val, scale)) = expected.as_scaled_decimal() else {
                    return EnvelopeOverlap::Disjoint;
                };
                has_numeric = true;
                tighten_lower(
                    &mut lower,
                    NumericEndpoint {
                        value: val,
                        scale,
                        inclusive: false,
                    },
                );
            }
            crate::envelopes::RegimeOp::Gte => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                let Some((val, scale)) = expected.as_scaled_decimal() else {
                    return EnvelopeOverlap::Disjoint;
                };
                has_numeric = true;
                tighten_lower(
                    &mut lower,
                    NumericEndpoint {
                        value: val,
                        scale,
                        inclusive: true,
                    },
                );
            }
            crate::envelopes::RegimeOp::InSet => match &predicate.expected {
                crate::envelopes::RegimeExpected::Set(items) => {
                    if items.is_empty() {
                        return EnvelopeOverlap::Disjoint;
                    }
                    allowed_sets.push(items.as_slice());
                }
                crate::envelopes::RegimeExpected::Single(item) => {
                    exact_values.push(item);
                }
            },
            crate::envelopes::RegimeOp::MatchesDigest => {
                let crate::envelopes::RegimeExpected::Single(expected) = &predicate.expected else {
                    return EnvelopeOverlap::Unknown;
                };
                match expected {
                    crate::envelopes::RegimeValue::Digest(d)
                    | crate::envelopes::RegimeValue::Text(d) => {
                        has_non_numeric = true;
                        required_digests.push(d.trim());
                    }
                    _ => return EnvelopeOverlap::Disjoint,
                }
            }
        }
    }

    if has_numeric && has_non_numeric {
        return EnvelopeOverlap::Disjoint;
    }

    if numeric_interval_is_empty(lower, upper) {
        return EnvelopeOverlap::Disjoint;
    }

    if let Some((first, rest)) = required_digests.split_first() {
        for other in rest {
            if !first.eq_ignore_ascii_case(other) {
                return EnvelopeOverlap::Disjoint;
            }
        }
    }

    if let Some((first, rest)) = exact_values.split_first() {
        for other in rest {
            if !first.semantic_eq(other) {
                return EnvelopeOverlap::Disjoint;
            }
        }
        if forbidden_values.iter().any(|forb| first.semantic_eq(forb)) {
            return EnvelopeOverlap::Disjoint;
        }
        for set in &allowed_sets {
            if !set.iter().any(|item| first.semantic_eq(item)) {
                return EnvelopeOverlap::Disjoint;
            }
        }
        if let Some(d) = required_digests.first() {
            match first {
                crate::envelopes::RegimeValue::Digest(actual)
                | crate::envelopes::RegimeValue::Text(actual) => {
                    if !actual.trim().eq_ignore_ascii_case(d) {
                        return EnvelopeOverlap::Disjoint;
                    }
                }
                _ => return EnvelopeOverlap::Disjoint,
            }
        }
    }

    if let Some((first_set, rest_sets)) = allowed_sets.split_first() {
        let any_witness = first_set.iter().any(|candidate| {
            let in_all_sets = rest_sets
                .iter()
                .all(|set| set.iter().any(|item| candidate.semantic_eq(item)));
            let allowed_by_neq = !forbidden_values
                .iter()
                .any(|forb| candidate.semantic_eq(forb));
            let allowed_by_bounds = match candidate.as_scaled_decimal() {
                Some((v, s)) => point_in_numeric_interval(v, s, lower, upper),
                None => !has_numeric,
            };
            in_all_sets && allowed_by_neq && allowed_by_bounds
        });
        if !any_witness {
            return EnvelopeOverlap::Disjoint;
        }
    }

    // If numeric interval collapses to a single point [x, x] and x is forbidden by Neq.
    if let (Some(lo), Some(hi)) = (lower, upper)
        && lo.inclusive
        && hi.inclusive
        && crate::envelopes::cmp_scaled_decimal(lo.value, lo.scale, hi.value, hi.scale)
            == std::cmp::Ordering::Equal
    {
        let point = crate::envelopes::RegimeValue::ScaledDecimal {
            value: lo.value,
            scale: lo.scale,
        };
        if forbidden_values.iter().any(|forb| point.semantic_eq(forb)) {
            return EnvelopeOverlap::Disjoint;
        }
    }

    EnvelopeOverlap::Compatible
}

fn tighten_lower(current: &mut Option<NumericEndpoint>, candidate: NumericEndpoint) {
    match current {
        None => *current = Some(candidate),
        Some(existing) => {
            let ord = crate::envelopes::cmp_scaled_decimal(
                candidate.value,
                candidate.scale,
                existing.value,
                existing.scale,
            );
            if ord == std::cmp::Ordering::Greater
                || (ord == std::cmp::Ordering::Equal && !candidate.inclusive)
            {
                *existing = candidate;
            }
        }
    }
}

fn tighten_upper(current: &mut Option<NumericEndpoint>, candidate: NumericEndpoint) {
    match current {
        None => *current = Some(candidate),
        Some(existing) => {
            let ord = crate::envelopes::cmp_scaled_decimal(
                candidate.value,
                candidate.scale,
                existing.value,
                existing.scale,
            );
            if ord == std::cmp::Ordering::Less
                || (ord == std::cmp::Ordering::Equal && !candidate.inclusive)
            {
                *existing = candidate;
            }
        }
    }
}

fn numeric_interval_is_empty(
    lower: Option<NumericEndpoint>,
    upper: Option<NumericEndpoint>,
) -> bool {
    let (Some(lo), Some(hi)) = (lower, upper) else {
        return false;
    };
    let ord = crate::envelopes::cmp_scaled_decimal(lo.value, lo.scale, hi.value, hi.scale);
    match ord {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => !(lo.inclusive && hi.inclusive),
        std::cmp::Ordering::Less => false,
    }
}

fn point_in_numeric_interval(
    value: i128,
    scale: u32,
    lower: Option<NumericEndpoint>,
    upper: Option<NumericEndpoint>,
) -> bool {
    if let Some(lo) = lower {
        let ord = crate::envelopes::cmp_scaled_decimal(value, scale, lo.value, lo.scale);
        if ord == std::cmp::Ordering::Less || (ord == std::cmp::Ordering::Equal && !lo.inclusive) {
            return false;
        }
    }
    if let Some(hi) = upper {
        let ord = crate::envelopes::cmp_scaled_decimal(value, scale, hi.value, hi.scale);
        if ord == std::cmp::Ordering::Greater || (ord == std::cmp::Ordering::Equal && !hi.inclusive)
        {
            return false;
        }
    }
    true
}

/// Strictly read-only, deterministic quantitative contradiction and attack synthesizer.
///
/// Detects:
/// 1. `MetricObservation` violating a `MetricBound` on the same `(entity, metric)` in an
///    overlapping regime -> [`SynthesizedAttackKind::RebutsQuantitativeBound`].
/// 2. Two `MetricBound`s on the same `(entity, metric)` in overlapping regimes whose
///    permitted intervals have an empty intersection ->
///    [`SynthesizedAttackKind::PairwiseIncompatibleBounds`].
///
/// Incompatible units fail closed (no false attack is synthesized).
pub fn synthesize_quantitative_attacks(
    bounds: &[MetricBound],
    observations: &[MetricObservation],
) -> Vec<SynthesizedAttack> {
    let mut attacks = Vec::new();

    // 1. Observation vs Bound
    for obs in observations {
        for bound in bounds {
            if obs.record_id == bound.record_id
                || obs.entity != bound.entity
                || obs.metric != bound.metric
            {
                continue;
            }
            if check_envelopes_overlap(obs.regime.as_ref(), bound.regime.as_ref())
                == EnvelopeOverlap::Disjoint
            {
                continue;
            }
            if let Some(explanation) = check_observation_violates_bound(obs, bound) {
                attacks.push(SynthesizedAttack {
                    attacker: obs.record_id,
                    target: bound.record_id,
                    kind: SynthesizedAttackKind::RebutsQuantitativeBound,
                    entity: bound.entity.clone(),
                    metric: bound.metric.clone(),
                    explanation,
                });
            }
        }
    }

    // 2. Pairwise Incompatible Bounds
    for (idx_a, bound_a) in bounds.iter().enumerate() {
        for bound_b in bounds.iter().skip(idx_a + 1) {
            if bound_a.record_id == bound_b.record_id
                || bound_a.entity != bound_b.entity
                || bound_a.metric != bound_b.metric
            {
                continue;
            }
            if check_envelopes_overlap(bound_a.regime.as_ref(), bound_b.regime.as_ref())
                == EnvelopeOverlap::Disjoint
            {
                continue;
            }
            if let Some(explanation) = check_pairwise_bounds_incompatible(bound_a, bound_b) {
                let (attacker, target) = if bound_a.record_id < bound_b.record_id {
                    (bound_a.record_id, bound_b.record_id)
                } else {
                    (bound_b.record_id, bound_a.record_id)
                };
                attacks.push(SynthesizedAttack {
                    attacker,
                    target,
                    kind: SynthesizedAttackKind::PairwiseIncompatibleBounds,
                    entity: bound_a.entity.clone(),
                    metric: bound_a.metric.clone(),
                    explanation,
                });
            }
        }
    }

    attacks.sort();
    attacks.dedup();
    attacks
}

/// Synthesize [`SynthesizedAttackKind::UndercutsStaleRegime`] attacks for any [`MetricBound`]
/// whose validity envelope is [`crate::envelopes::RegimeStatus::RegimeDrifted`] against
/// `world_state`.
pub fn synthesize_stale_regime_attacks(
    bounds: &[MetricBound],
    world_state: &std::collections::BTreeMap<String, crate::envelopes::RegimeValue>,
    fact_sources: &std::collections::BTreeMap<String, mneme_core::RecordId>,
) -> Vec<SynthesizedAttack> {
    let mut attacks = Vec::new();
    for bound in bounds {
        let Some(envelope) = bound.regime.as_ref() else {
            continue;
        };
        if let crate::envelopes::RegimeStatus::RegimeDrifted { violated } =
            crate::envelopes::evaluate_envelope(envelope, world_state)
        {
            for violation in violated {
                let attacker = fact_sources
                    .get(&violation.fact_key)
                    .copied()
                    .unwrap_or(bound.record_id);
                attacks.push(SynthesizedAttack {
                    attacker,
                    target: bound.record_id,
                    kind: SynthesizedAttackKind::UndercutsStaleRegime,
                    entity: bound.entity.clone(),
                    metric: bound.metric.clone(),
                    explanation: format!(
                        "regime predicate '{}' drifted: {}",
                        violation.fact_key, violation.reason
                    ),
                });
            }
        }
    }
    attacks.sort();
    attacks.dedup();
    attacks
}

fn check_observation_violates_bound(
    obs: &MetricObservation,
    bound: &MetricBound,
) -> Option<String> {
    let satisfied = match &bound.op {
        BoundOp::Lt => compare_quantities(&obs.observed, &bound.threshold)
            .ok()
            .map(|ord| ord == std::cmp::Ordering::Less)?,
        BoundOp::Le => compare_quantities(&obs.observed, &bound.threshold)
            .ok()
            .map(|ord| ord != std::cmp::Ordering::Greater)?,
        BoundOp::Eq => compare_quantities(&obs.observed, &bound.threshold)
            .ok()
            .map(|ord| ord == std::cmp::Ordering::Equal)?,
        BoundOp::Ge => compare_quantities(&obs.observed, &bound.threshold)
            .ok()
            .map(|ord| ord != std::cmp::Ordering::Less)?,
        BoundOp::Gt => compare_quantities(&obs.observed, &bound.threshold)
            .ok()
            .map(|ord| ord == std::cmp::Ordering::Greater)?,
        BoundOp::Between { low, high } => {
            let cmp_lo = compare_quantities(&obs.observed, low).ok()?;
            let cmp_hi = compare_quantities(&obs.observed, high).ok()?;
            cmp_lo != std::cmp::Ordering::Less && cmp_hi != std::cmp::Ordering::Greater
        }
    };
    if satisfied {
        return None;
    }
    let source_tag = if obs.from_oracle_verdict {
        "oracle verdict observation"
    } else {
        "observation"
    };
    Some(format!(
        "{source_tag} {} violates bound {} on ({}, {})",
        obs.observed.display_exact(),
        format_bound_expr(&bound.op, &bound.threshold),
        bound.entity,
        bound.metric
    ))
}

fn bound_to_normalized_interval(
    bound: &MetricBound,
    reference: &ScaledQuantity,
) -> Result<(Option<NumericEndpoint>, Option<NumericEndpoint>), UnitError> {
    match &bound.op {
        BoundOp::Lt => {
            let (norm, _) = normalize_compatible_units(&bound.threshold, reference)?;
            Ok((
                None,
                Some(NumericEndpoint {
                    value: norm.mantissa,
                    scale: norm.scale,
                    inclusive: false,
                }),
            ))
        }
        BoundOp::Le => {
            let (norm, _) = normalize_compatible_units(&bound.threshold, reference)?;
            Ok((
                None,
                Some(NumericEndpoint {
                    value: norm.mantissa,
                    scale: norm.scale,
                    inclusive: true,
                }),
            ))
        }
        BoundOp::Eq => {
            let (norm, _) = normalize_compatible_units(&bound.threshold, reference)?;
            let ep = NumericEndpoint {
                value: norm.mantissa,
                scale: norm.scale,
                inclusive: true,
            };
            Ok((Some(ep), Some(ep)))
        }
        BoundOp::Ge => {
            let (norm, _) = normalize_compatible_units(&bound.threshold, reference)?;
            Ok((
                Some(NumericEndpoint {
                    value: norm.mantissa,
                    scale: norm.scale,
                    inclusive: true,
                }),
                None,
            ))
        }
        BoundOp::Gt => {
            let (norm, _) = normalize_compatible_units(&bound.threshold, reference)?;
            Ok((
                Some(NumericEndpoint {
                    value: norm.mantissa,
                    scale: norm.scale,
                    inclusive: false,
                }),
                None,
            ))
        }
        BoundOp::Between { low, high } => {
            let (norm_lo, _) = normalize_compatible_units(low, reference)?;
            let (norm_hi, _) = normalize_compatible_units(high, reference)?;
            Ok((
                Some(NumericEndpoint {
                    value: norm_lo.mantissa,
                    scale: norm_lo.scale,
                    inclusive: true,
                }),
                Some(NumericEndpoint {
                    value: norm_hi.mantissa,
                    scale: norm_hi.scale,
                    inclusive: true,
                }),
            ))
        }
    }
}

fn bound_reference_quantity(bound: &MetricBound) -> &ScaledQuantity {
    match &bound.op {
        BoundOp::Between { low, .. } => low,
        BoundOp::Lt | BoundOp::Le | BoundOp::Eq | BoundOp::Ge | BoundOp::Gt => &bound.threshold,
    }
}

fn check_pairwise_bounds_incompatible(
    bound_a: &MetricBound,
    bound_b: &MetricBound,
) -> Option<String> {
    let ref_qty = bound_reference_quantity(bound_a);
    let (lo_a, hi_a) = bound_to_normalized_interval(bound_a, ref_qty).ok()?;
    let (lo_b, hi_b) = bound_to_normalized_interval(bound_b, ref_qty).ok()?;

    let mut lower = lo_a;
    if let Some(ep) = lo_b {
        tighten_lower(&mut lower, ep);
    }
    let mut upper = hi_a;
    if let Some(ep) = hi_b {
        tighten_upper(&mut upper, ep);
    }

    if numeric_interval_is_empty(lower, upper) {
        Some(format!(
            "incompatible bounds on ({}, {}): {} conflicts with {}",
            bound_a.entity,
            bound_a.metric,
            format_bound_expr(&bound_a.op, &bound_a.threshold),
            format_bound_expr(&bound_b.op, &bound_b.threshold)
        ))
    } else {
        None
    }
}

fn format_bound_expr(op: &BoundOp, threshold: &ScaledQuantity) -> String {
    match op {
        BoundOp::Lt => format!("< {}", threshold.display_exact()),
        BoundOp::Le => format!("<= {}", threshold.display_exact()),
        BoundOp::Eq => format!("== {}", threshold.display_exact()),
        BoundOp::Ge => format!(">= {}", threshold.display_exact()),
        BoundOp::Gt => format!("> {}", threshold.display_exact()),
        BoundOp::Between { low, high } => {
            format!("[{}, {}]", low.display_exact(), high.display_exact())
        }
    }
}

/// Extract structured [`MetricBound`]s and [`MetricObservation`]s from all unsuppressed,
/// authorized records in `view`, then run quantitative contradiction synthesis and
/// stale-regime undercut detection.
pub fn extract_and_check_view_bounds(view: &mneme_memory::View) -> Vec<SynthesizedAttack> {
    let mut bounds = Vec::new();
    let mut observations = Vec::new();

    for record in &view.snapshot().records {
        if view.suppression_for(record).is_some() || !view.access().allows(&record.scope) {
            continue;
        }
        let record_regime = crate::envelopes::ValidityEnvelope::from_record(record);
        if let Some(mut bound) = extract_metric_bound_from_record(record) {
            if bound.regime.is_none() {
                bound.regime.clone_from(&record_regime);
            }
            bounds.push(bound);
        }
        for mut obs in extract_metric_observations_from_record(record) {
            if obs.regime.is_none() {
                obs.regime.clone_from(&record_regime);
            }
            observations.push(obs);
        }
    }

    let mut attacks = synthesize_quantitative_attacks(&bounds, &observations);
    let (world_state, fact_sources) = crate::envelopes::extract_world_state_with_sources(view);
    attacks.extend(synthesize_stale_regime_attacks(
        &bounds,
        &world_state,
        &fact_sources,
    ));
    attacks.sort();
    attacks.dedup();
    attacks
}

fn extract_metric_bound_from_record(record: &mneme_core::RecordEnvelope) -> Option<MetricBound> {
    let value = record.payload.get("metric-bound")?;
    let text = value.as_string()?;
    let mut bound = serde_json::from_str::<MetricBound>(text).ok()?;
    bound.record_id = record.record_id;
    Some(bound)
}

fn extract_metric_observations_from_record(
    record: &mneme_core::RecordEnvelope,
) -> Vec<MetricObservation> {
    let from_oracle_verdict = record.kind == mneme_core::RecordKind::OracleVerdict;
    let mut out = Vec::new();
    if let Some(text) = record
        .payload
        .get("metric-observation")
        .and_then(mneme_core::Value::as_string)
        && let Ok(mut obs) = serde_json::from_str::<MetricObservation>(text)
    {
        obs.record_id = record.record_id;
        obs.from_oracle_verdict = obs.from_oracle_verdict || from_oracle_verdict;
        out.push(obs);
    }
    if let Some(text) = record
        .payload
        .get("metric-observations")
        .and_then(mneme_core::Value::as_string)
        && let Ok(list) = serde_json::from_str::<Vec<MetricObservation>>(text)
    {
        for mut obs in list {
            obs.record_id = record.record_id;
            obs.from_oracle_verdict = obs.from_oracle_verdict || from_oracle_verdict;
            out.push(obs);
        }
    }
    out
}

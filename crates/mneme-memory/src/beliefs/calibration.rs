//! Proper-scoring calibration ledger and Subjective Logic trust discounting
//! (Wave 16 Epistemic Cairn #2).
//!
//! Computes exact fixed-point Brier scores, integer log-loss approximations,
//! false-positive rates, and empirical trust opinions from oracle verdicts and
//! assertion lifecycle outcomes. All math is exact `u128`/`u64` fixed-point
//! arithmetic with zero floating-point operations.

/// Fixed-point probability denominator (`1_000_000` = 1.0).
pub const PROBABILITY_SCALE: u64 = mneme_kernel::opinion::BASE_RATE_SCALE;

/// Fixed-point probability denominator as `u128`.
pub const PROBABILITY_SCALE_U128: u128 = PROBABILITY_SCALE as u128;

/// Fixed-point Brier score scale (`1_000_000` = 1.0).
pub const BRIER_SCALE: u128 = 1_000_000;

/// Threshold at or above which a prediction counts as a positive prediction
/// (`0.5` = `500_000` ppm) for false-positive rate tracking.
pub const POSITIVE_PREDICTION_THRESHOLD_PPM: u64 = 500_000;

/// Default predicted confidence for an accepted assertion without an explicit
/// confidence payload (`0.90`).
const DEFAULT_ACCEPTED_CONFIDENCE_PPM: u64 = 900_000;

/// Default predicted confidence for a non-accepted assertion without an
/// explicit confidence payload (`0.75`).
const DEFAULT_ASSERTED_CONFIDENCE_PPM: u64 = 750_000;

/// Named symbolic confidence levels in parts-per-million.
const SYMBOLIC_HIGH_PPM: u64 = 850_000;
const SYMBOLIC_MEDIUM_PPM: u64 = 500_000;
const SYMBOLIC_LOW_PPM: u64 = 250_000;

/// Percentage conversion factor (`100` -> `1_000_000`).
const PERCENT_MAX: u64 = 100;
const PERCENT_TO_PPM: u64 = 10_000;

/// Decimal base and digit constants for float-free decimal parsing.
const DECIMAL_BASE: u64 = 10;
const MAX_FRAC_DIGITS: u32 = 6;

/// Fallback denominator when rescaling `Opinion`s to prevent `u128` overflow.
const FALLBACK_RESCALE_DENOM: u128 = 1_000_000_000;

/// Unit rational constants.
const UNIT_U128: u128 = 1;
const COUNT_ONE: u64 = 1;
const CONFLICT_FACTOR: u128 = 2;

/// Minimum clamped probability (`0.001` = `1_000` ppm) for integer log-loss.
const LOG_LOSS_MIN_PROB_PPM: u64 = 1_000;

/// Piecewise-linear lookup table of `(prob_ppm, -1000 * ln(prob))` knots for
/// exact float-free integer log-loss in milli-nats.
const LOG_LOSS_KNOTS: [(u64, u64); 21] = [
    (1_000, 6_908),
    (10_000, 4_605),
    (20_000, 3_912),
    (50_000, 2_996),
    (100_000, 2_303),
    (150_000, 1_897),
    (200_000, 1_609),
    (250_000, 1_386),
    (300_000, 1_204),
    (350_000, 1_050),
    (400_000, 916),
    (450_000, 799),
    (500_000, 693),
    (600_000, 511),
    (700_000, 357),
    (800_000, 223),
    (850_000, 163),
    (900_000, 105),
    (950_000, 51),
    (990_000, 10),
    (1_000_000, 0),
];

/// Binary ground-truth outcome for scoring a producer's prediction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeTruth {
    /// Claim was verified (`y = 1`).
    Verified,
    /// Claim was falsified, retracted, or superseded (`y = 0`).
    Falsified,
}

/// Source classification of a [`CalibrationOutcome`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrationSource {
    /// Derived from a typed `oracle-verdict` (`Verified` or `Falsified`).
    OracleVerdict,
    /// Derived from an assertion lifecycle transition (`Retracted` or `Superseded`).
    AssertionLifecycle,
    /// Supplied directly by caller/external audit record.
    Explicit,
}

/// One scored outcome attributing a predicted probability to a producer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibrationOutcome {
    pub producer_id: String,
    pub target_record: Option<mneme_core::RecordId>,
    /// Producer's predicted probability in `[0, PROBABILITY_SCALE]` (`1_000_000` = 1.0).
    pub predicted_prob_ppm: u64,
    /// Observed binary truth (`Verified` => 1, `Falsified` => 0).
    pub truth: OutcomeTruth,
    pub source: CalibrationSource,
}

/// Proper-scoring calibration summary and empirical trust opinion for one
/// producer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerCalibration {
    pub producer_id: String,
    pub sample_count: u64,
    /// Exact rational Brier score numerator (`brier = brier_num / brier_denom` in `[0, 1]`).
    pub brier_num: u128,
    /// Exact rational Brier score denominator (`> 0`).
    pub brier_denom: u128,
    /// Mean negative log-likelihood in milli-nats (`1000 * -ln(p_hit)`).
    pub log_loss_milli: u64,
    /// Number of positive predictions (`p >= 0.5`) that were falsified.
    pub false_positive_num: u64,
    /// Total number of positive predictions (`p >= 0.5`).
    pub false_positive_denom: u64,
    /// Deterministic empirical Subjective Logic trust opinion `(b_t, d_t, u_t, a_t)`.
    pub trust_opinion: crate::beliefs::aspic::Opinion,
}

impl ProducerCalibration {
    /// Cold-start vacuous calibration entry for an unobserved producer.
    pub fn cold_start(producer_id: impl Into<String>) -> Self {
        ProducerCalibration {
            producer_id: producer_id.into(),
            sample_count: 0,
            brier_num: 0,
            brier_denom: UNIT_U128,
            log_loss_milli: 0,
            false_positive_num: 0,
            false_positive_denom: 0,
            trust_opinion: crate::beliefs::aspic::Opinion::vacuous(),
        }
    }

    /// Exact Brier score scaled by [`BRIER_SCALE`] (`1_000_000` = 1.0), rounded
    /// down via integer division.
    pub fn brier_scaled_ppm(&self) -> u128 {
        if self.brier_denom == 0 {
            return 0;
        }
        self.brier_num
            .saturating_mul(BRIER_SCALE)
            .checked_div(self.brier_denom)
            .unwrap_or(0)
    }
}

/// Read-only ledger of per-producer proper-scoring calibration statistics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalibrationLedger {
    producers: std::collections::BTreeMap<String, ProducerCalibration>,
}

impl CalibrationLedger {
    /// Construct an empty calibration ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a calibration ledger from explicit [`CalibrationOutcome`] records.
    pub fn from_outcomes(outcomes: &[CalibrationOutcome]) -> Self {
        let mut grouped: std::collections::BTreeMap<&str, Vec<&CalibrationOutcome>> =
            std::collections::BTreeMap::new();
        for outcome in outcomes {
            grouped
                .entry(outcome.producer_id.as_str())
                .or_default()
                .push(outcome);
        }

        let mut producers = std::collections::BTreeMap::new();
        for (producer_id, items) in grouped {
            let calibration = score_producer(producer_id, &items);
            producers.insert(producer_id.to_owned(), calibration);
        }
        CalibrationLedger { producers }
    }

    /// Extract calibration outcomes from a pinned [`crate::beliefs::View`],
    /// combining `OracleVerdict::{Verified, Falsified}` records and
    /// `Assertion::{Retracted, Superseded}` lifecycle transitions.
    pub fn from_view(view: &crate::beliefs::View) -> Self {
        let mut outcomes = Vec::new();
        let mut verdict_scored_assertions: std::collections::BTreeSet<mneme_core::RecordId> =
            std::collections::BTreeSet::new();

        for envelope in view.all_envelopes() {
            if envelope.kind != mneme_core::RecordKind::OracleVerdict
                || view.suppression_for(envelope).is_some()
            {
                continue;
            }
            let Ok(verdict) = crate::model::OracleVerdictView::parse(envelope.clone()) else {
                continue;
            };
            if matches!(
                verdict.status,
                mneme_core::OracleVerdictStatus::Retracted
                    | mneme_core::OracleVerdictStatus::Superseded
                    | mneme_core::OracleVerdictStatus::Rejected
            ) {
                continue;
            }
            let truth = match verdict.outcome {
                mneme_core::OracleVerdictOutcome::Verified => OutcomeTruth::Verified,
                mneme_core::OracleVerdictOutcome::Falsified => OutcomeTruth::Falsified,
                mneme_core::OracleVerdictOutcome::Inconclusive => continue,
            };
            if let Ok(assertion) = view.assertion(verdict.hypothesis) {
                verdict_scored_assertions.insert(assertion.record.record_id);
                let predicted_prob_ppm = extract_assertion_confidence_ppm(&assertion);
                outcomes.push(CalibrationOutcome {
                    producer_id: assertion.asserted_by,
                    target_record: Some(assertion.record.record_id),
                    predicted_prob_ppm,
                    truth,
                    source: CalibrationSource::OracleVerdict,
                });
            }
        }

        for envelope in view.all_envelopes() {
            if envelope.kind != mneme_core::RecordKind::Assertion
                || view.suppression_for(envelope).is_some()
            {
                continue;
            }
            let Ok(assertion) = crate::model::AssertionView::parse(envelope.clone()) else {
                continue;
            };
            if verdict_scored_assertions.contains(&assertion.record.record_id) {
                continue;
            }
            if matches!(
                assertion.lifecycle,
                mneme_core::Lifecycle::Retracted | mneme_core::Lifecycle::Superseded
            ) {
                let predicted_prob_ppm = extract_assertion_confidence_ppm(&assertion);
                outcomes.push(CalibrationOutcome {
                    producer_id: assertion.asserted_by,
                    target_record: Some(assertion.record.record_id),
                    predicted_prob_ppm,
                    truth: OutcomeTruth::Falsified,
                    source: CalibrationSource::AssertionLifecycle,
                });
            }
        }

        Self::from_outcomes(&outcomes)
    }

    /// Look up calibration statistics for one producer, if observed.
    pub fn get(&self, producer_id: &str) -> Option<&ProducerCalibration> {
        self.producers.get(producer_id)
    }

    /// Return the empirical trust [`crate::beliefs::aspic::Opinion`] for
    /// `producer_id`, or the vacuous cold-start opinion if unobserved.
    pub fn trust_opinion(&self, producer_id: &str) -> crate::beliefs::aspic::Opinion {
        match self.producers.get(producer_id) {
            Some(cal) => cal.trust_opinion,
            None => crate::beliefs::aspic::Opinion::vacuous(),
        }
    }

    /// All scored producers in deterministic lexicographical order.
    pub fn producers(&self) -> &std::collections::BTreeMap<String, ProducerCalibration> {
        &self.producers
    }
}

/// One attributed evidence item for combined lineage + calibration projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalibratedEvidenceItem {
    pub record_id: mneme_core::RecordId,
    pub producer_id: String,
    pub relation: crate::model::SupportRelation,
}

/// Exact fixed-point Subjective Logic Trust Discounting (`trust ⊗ claim`).
///
/// Computes:
/// - `b' = b_t * b_c`
/// - `d' = b_t * d_c`
/// - `u' = (d_t + u_t) * denom_c + b_t * u_c`
/// - `denom' = denom_t * denom_c`
///
/// Guarantees:
/// - Simplex invariant: `b' + d' + u' == denom'` with `denom' > 0`.
/// - Vacuous trust (`b_t == 0`) yields exact vacuous result `(0, 0, 1)`.
/// - Full trust (`b_t == denom_t, d_t == 0, u_t == 0`) yields exact identity `claim`.
/// - Monotonic in `b_t / denom_t` and strictly non-inflating (`b' <= b_c`, `d' <= d_c`, `u' >= u_c`).
pub fn discount_opinion(
    trust: crate::beliefs::aspic::Opinion,
    claim: crate::beliefs::aspic::Opinion,
) -> crate::beliefs::aspic::Opinion {
    if trust.denom == 0 || claim.denom == 0 {
        return crate::beliefs::aspic::Opinion::vacuous_with_base_rate(claim.base_rate);
    }
    let t = reduce_opinion(trust);
    let c = reduce_opinion(claim);

    let (t, c) = if t.denom.checked_mul(c.denom).is_none() {
        (rescale_opinion(t), rescale_opinion(c))
    } else {
        (t, c)
    };

    let b_num = t.b_num.saturating_mul(c.b_num);
    let d_num = t.b_num.saturating_mul(c.d_num);
    let trust_non_belief = t.d_num.saturating_add(t.u_num);
    let u_num = trust_non_belief
        .saturating_mul(c.denom)
        .saturating_add(t.b_num.saturating_mul(c.u_num));
    let denom = b_num.saturating_add(d_num).saturating_add(u_num);
    if denom == 0 {
        return crate::beliefs::aspic::Opinion::vacuous_with_base_rate(c.base_rate);
    }
    let min_bd = if b_num <= d_num { b_num } else { d_num };
    let conflict_num = min_bd.saturating_mul(CONFLICT_FACTOR);
    reduce_opinion(crate::beliefs::aspic::Opinion {
        b_num,
        d_num,
        u_num,
        denom,
        conflict_num,
        base_rate: c.base_rate,
    })
}

/// Project an assertion's opinion combining Cairn #1 read-set lineage collapse
/// (`N_eff`) and Cairn #2 producer trust discounting.
///
/// Within each independent causal dependency component, every member's unit
/// evidence opinion is discounted by its producer's empirical trust opinion
/// from `ledger` and combined via idempotent averaging fusion (`◇`), so
/// echo-chamber paraphrases never inflate belief. Independent components are
/// then combined via cumulative fusion (`⊕`).
pub fn project_calibrated_opinion(
    graph: &crate::beliefs::lineage::ReadSetGraph,
    ledger: &CalibrationLedger,
    items: &[CalibratedEvidenceItem],
    base_rate: u64,
) -> (
    crate::beliefs::aspic::Opinion,
    crate::beliefs::lineage::EffectiveSampleSize,
) {
    let ids: Vec<mneme_core::RecordId> = items.iter().map(|item| item.record_id).collect();
    let eff = crate::beliefs::lineage::compute_effective_sample_size(graph, &ids);

    let mut items_by_id: std::collections::BTreeMap<
        mneme_core::RecordId,
        Vec<&CalibratedEvidenceItem>,
    > = std::collections::BTreeMap::new();
    for item in items {
        items_by_id.entry(item.record_id).or_default().push(item);
    }

    let mut acc = mneme_kernel::opinion::vacuous(base_rate);
    for chain in &eff.collapsed_chains {
        let mut member_evidences: Vec<mneme_kernel::opinion::Evidence> = Vec::new();
        for member_id in &chain.members {
            let Some(member_items) = items_by_id.get(member_id) else {
                continue;
            };
            for item in member_items {
                let unit_cluster = match item.relation {
                    crate::model::SupportRelation::Supports => {
                        mneme_kernel::opinion::averaging_cluster(COUNT_ONE, 0, base_rate)
                    }
                    crate::model::SupportRelation::Challenges => {
                        mneme_kernel::opinion::averaging_cluster(0, COUNT_ONE, base_rate)
                    }
                };
                let unit_opinion = crate::beliefs::aspic::Opinion::from_evidence(unit_cluster);
                let trust = ledger.trust_opinion(&item.producer_id);
                let discounted = discount_opinion(trust, unit_opinion);
                if let Some(ev) = opinion_to_evidence(discounted) {
                    member_evidences.push(ev);
                }
            }
        }
        if let Some(component_ev) = average_evidence_slice(&member_evidences, base_rate) {
            acc = crate::beliefs::lineage::safe_cumulative_fuse(acc, component_ev);
        }
    }

    (crate::beliefs::aspic::Opinion::from_evidence(acc), eff)
}

fn score_producer(producer_id: &str, outcomes: &[&CalibrationOutcome]) -> ProducerCalibration {
    let sample_count = outcomes.len() as u64;
    if sample_count == 0 {
        return ProducerCalibration::cold_start(producer_id);
    }

    let mut brier_sq_sum: u128 = 0;
    let mut log_loss_sum: u128 = 0;
    let mut fp_num: u64 = 0;
    let mut fp_denom: u64 = 0;
    let mut trust_r: u128 = 0;
    let mut trust_s: u128 = 0;

    for outcome in outcomes {
        let p = outcome.predicted_prob_ppm.min(PROBABILITY_SCALE);
        let y = match outcome.truth {
            OutcomeTruth::Verified => PROBABILITY_SCALE,
            OutcomeTruth::Falsified => 0,
        };
        let diff = p.abs_diff(y) as u128;
        let sq = diff.saturating_mul(diff);
        brier_sq_sum = brier_sq_sum.saturating_add(sq);

        let brier_i_ppm = sq.checked_div(PROBABILITY_SCALE_U128).unwrap_or(0);
        let quality_i = BRIER_SCALE.saturating_sub(brier_i_ppm);
        trust_r = trust_r.saturating_add(quality_i);
        trust_s = trust_s.saturating_add(brier_i_ppm);

        let p_hit = match outcome.truth {
            OutcomeTruth::Verified => p,
            OutcomeTruth::Falsified => PROBABILITY_SCALE.saturating_sub(p),
        };
        let ll_i = integer_neg_log_milli(p_hit) as u128;
        log_loss_sum = log_loss_sum.saturating_add(ll_i);

        if p >= POSITIVE_PREDICTION_THRESHOLD_PPM {
            fp_denom = fp_denom.saturating_add(COUNT_ONE);
            if matches!(outcome.truth, OutcomeTruth::Falsified) {
                fp_num = fp_num.saturating_add(COUNT_ONE);
            }
        }
    }

    let raw_denom = (sample_count as u128)
        .saturating_mul(PROBABILITY_SCALE_U128)
        .saturating_mul(PROBABILITY_SCALE_U128);
    let divisor = gcd_u128(brier_sq_sum, raw_denom);
    let (brier_num, brier_denom) = if divisor > UNIT_U128 {
        (
            brier_sq_sum.checked_div(divisor).unwrap_or(brier_sq_sum),
            raw_denom.checked_div(divisor).unwrap_or(raw_denom),
        )
    } else {
        (brier_sq_sum, raw_denom)
    };

    let log_loss_milli = log_loss_sum
        .checked_div(sample_count as u128)
        .unwrap_or(0)
        .min(u64::MAX as u128) as u64;

    let trust_w = mneme_kernel::opinion::PRIOR_WEIGHT.saturating_mul(BRIER_SCALE);
    let trust_ev =
        crate::beliefs::lineage::reduce_kernel_evidence(mneme_kernel::opinion::Evidence {
            r: trust_r,
            s: trust_s,
            w: trust_w,
            base_rate: mneme_kernel::opinion::DEFAULT_BASE_RATE,
        });
    let trust_opinion = crate::beliefs::aspic::Opinion::from_evidence(trust_ev);

    ProducerCalibration {
        producer_id: producer_id.to_owned(),
        sample_count,
        brier_num,
        brier_denom,
        log_loss_milli,
        false_positive_num: fp_num,
        false_positive_denom: fp_denom,
        trust_opinion,
    }
}

/// Exact float-free piecewise-linear approximation of `-1000 * ln(p_ppm / 1e6)`.
fn integer_neg_log_milli(p_ppm: u64) -> u64 {
    let clamped = p_ppm.clamp(LOG_LOSS_MIN_PROB_PPM, PROBABILITY_SCALE);
    let mut idx = 0_usize;
    while idx.saturating_add(1) < LOG_LOSS_KNOTS.len() {
        let (x0, y0) = LOG_LOSS_KNOTS[idx];
        let (x1, y1) = LOG_LOSS_KNOTS[idx.saturating_add(1)];
        if clamped <= x1 {
            let span = x1.saturating_sub(x0);
            if span == 0 {
                return y0;
            }
            let dx = clamped.saturating_sub(x0) as u128;
            let dy = y0.saturating_sub(y1) as u128;
            let drop = dx.saturating_mul(dy).checked_div(span as u128).unwrap_or(0);
            let drop_u64 = drop.min(y0 as u128) as u64;
            return y0.saturating_sub(drop_u64);
        }
        idx = idx.saturating_add(1);
    }
    0
}

fn extract_assertion_confidence_ppm(assertion: &crate::model::AssertionView) -> u64 {
    if let Some(ref val) = assertion.confidence {
        if let Some(v) = val.as_u64() {
            if v <= PERCENT_MAX {
                return v.saturating_mul(PERCENT_TO_PPM);
            }
            return v.min(PROBABILITY_SCALE);
        }
        if let Some(s) = val.as_string()
            && let Some(parsed) = parse_confidence_text_ppm(s)
        {
            return parsed;
        }
        if let Some(sym) = val.as_symbol()
            && let Some(parsed) = parse_confidence_text_ppm(sym.as_str())
        {
            return parsed;
        }
    }
    if matches!(assertion.lifecycle, mneme_core::Lifecycle::Accepted) {
        DEFAULT_ACCEPTED_CONFIDENCE_PPM
    } else {
        DEFAULT_ASSERTED_CONFIDENCE_PPM
    }
}

fn parse_confidence_text_ppm(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    match trimmed {
        "high" => return Some(SYMBOLIC_HIGH_PPM),
        "medium" => return Some(SYMBOLIC_MEDIUM_PPM),
        "low" => return Some(SYMBOLIC_LOW_PPM),
        _ => {}
    }
    let mut parts = trimmed.split('.');
    let whole_str = parts.next()?;
    let frac_str = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let whole: u64 = whole_str.parse().ok()?;
    let mut ppm = whole.saturating_mul(PROBABILITY_SCALE);
    if let Some(frac) = frac_str {
        let mut scale = PROBABILITY_SCALE;
        let mut digits = 0_u32;
        for byte in frac.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            if digits < MAX_FRAC_DIGITS {
                scale = scale.checked_div(DECIMAL_BASE).unwrap_or(0);
                let digit = u64::from(byte.saturating_sub(b'0'));
                ppm = ppm.saturating_add(digit.saturating_mul(scale));
                digits = digits.saturating_add(1);
            }
        }
    }
    Some(ppm.min(PROBABILITY_SCALE))
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let rem = match a.checked_rem(b) {
            Some(r) => r,
            None => 0,
        };
        a = b;
        b = rem;
    }
    a
}

fn reduce_opinion(op: crate::beliefs::aspic::Opinion) -> crate::beliefs::aspic::Opinion {
    let g = gcd_u128(op.b_num, gcd_u128(op.d_num, gcd_u128(op.u_num, op.denom)));
    if g > UNIT_U128 {
        let b_num = op.b_num.checked_div(g).unwrap_or(op.b_num);
        let d_num = op.d_num.checked_div(g).unwrap_or(op.d_num);
        let u_num = op.u_num.checked_div(g).unwrap_or(op.u_num);
        let denom = op.denom.checked_div(g).unwrap_or(op.denom);
        let min_bd = if b_num <= d_num { b_num } else { d_num };
        crate::beliefs::aspic::Opinion {
            b_num,
            d_num,
            u_num,
            denom,
            conflict_num: min_bd.saturating_mul(CONFLICT_FACTOR),
            base_rate: op.base_rate,
        }
    } else {
        op
    }
}

fn rescale_opinion(op: crate::beliefs::aspic::Opinion) -> crate::beliefs::aspic::Opinion {
    if op.denom <= FALLBACK_RESCALE_DENOM {
        return op;
    }
    let scale = op
        .denom
        .checked_div(FALLBACK_RESCALE_DENOM)
        .unwrap_or(UNIT_U128);
    if scale <= UNIT_U128 {
        return op;
    }
    let b_num = op.b_num.checked_div(scale).unwrap_or(0);
    let d_num = op.d_num.checked_div(scale).unwrap_or(0);
    let u_num = op.u_num.checked_div(scale).unwrap_or(0).max(UNIT_U128);
    let denom = b_num.saturating_add(d_num).saturating_add(u_num);
    let min_bd = if b_num <= d_num { b_num } else { d_num };
    crate::beliefs::aspic::Opinion {
        b_num,
        d_num,
        u_num,
        denom,
        conflict_num: min_bd.saturating_mul(CONFLICT_FACTOR),
        base_rate: op.base_rate,
    }
}

fn opinion_to_evidence(
    op: crate::beliefs::aspic::Opinion,
) -> Option<mneme_kernel::opinion::Evidence> {
    if op.u_num == 0 || op.denom == 0 {
        return None;
    }
    Some(crate::beliefs::lineage::reduce_kernel_evidence(
        mneme_kernel::opinion::Evidence {
            r: op.b_num,
            s: op.d_num,
            w: op.u_num,
            base_rate: op.base_rate,
        },
    ))
}

fn average_evidence_slice(
    items: &[mneme_kernel::opinion::Evidence],
    base_rate: u64,
) -> Option<mneme_kernel::opinion::Evidence> {
    let count = items.len() as u128;
    if count == 0 {
        return None;
    }
    let mut acc = mneme_kernel::opinion::vacuous(base_rate);
    for &ev in items {
        acc = crate::beliefs::lineage::safe_cumulative_fuse(acc, ev);
    }
    let averaged = mneme_kernel::opinion::Evidence {
        r: acc.r,
        s: acc.s,
        w: acc.w.saturating_mul(count),
        base_rate: acc.base_rate,
    };
    Some(crate::beliefs::lineage::reduce_kernel_evidence(averaged))
}
